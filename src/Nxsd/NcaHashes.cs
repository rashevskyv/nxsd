using System.Security.Cryptography;
using LibHac.Common;
using LibHac.Common.Keys;
using LibHac.Fs;
using LibHac.Tools.FsSystem;
using LibHac.Tools.FsSystem.NcaUtils;
using Xts = LibHac.Crypto.Aes;

namespace Nxsd;

internal sealed class NcaHashes(KeySet keys) : IDisposable
{
    readonly IncrementalHash source = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
    IncrementalHash flipped;
    bool gameCard;

    // XTS sectors are independent. Only sector 1 changes, including for NCA2.
    public void Append(Span<byte> chunk, long offset, bool normalize)
    {
        source.AppendData(chunk);
        if (offset != 0 || keys == null || chunk.Length < 0x400)
        {
            flipped?.AppendData(chunk);
            return;
        }
        var key = keys.HeaderKey.DataRo;
        Span<byte> iv = stackalloc byte[16];
        iv.Clear();
        iv[^1] = 1;
        Span<byte> sector = stackalloc byte[0x200];
        Xts.DecryptXts128(chunk[0x200..0x400], sector, key[..16], key[16..], iv);
        if (!sector[..3].SequenceEqual("NCA"u8) || sector[4] > 1)
        {
            if (normalize) throw new InvalidDataException("invalid encrypted NCA header or distribution type");
            return;
        }
        gameCard = sector[4] == 1;
        if (normalize && !gameCard) return; // Stored bytes already match the source.
        sector[4] ^= 1;
        Xts.EncryptXts128(sector, sector, key[..16], key[16..], iv);
        flipped = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        flipped.AppendData(chunk[..0x200]);
        flipped.AppendData(sector);
        flipped.AppendData(chunk[0x400..]);
        if (normalize && gameCard) sector.CopyTo(chunk[0x200..]);
    }

    public (string original, string alternate, string stored) Finish()
    {
        string original = Parsers.Hex(source.GetHashAndReset());
        string alternate = flipped == null ? null : Parsers.Hex(flipped.GetHashAndReset());
        return (original, alternate, gameCard ? alternate : original);
    }

    public void Dispose() { source.Dispose(); flipped?.Dispose(); }

    // Damaged = proven damage (refuse). Unverified = everything that can be checked is valid, but part of the NCA cannot be
    // proven without more data (accept with a warning). Valid = fully verified. Damaged is the default value on purpose.
    internal enum SectionCheck { Damaged, Valid, Unverified }

    // Returns null for a content id match, "distribution", "other" (all sections verified) or "unverified" (reason in the out value).
    internal static string Decide(string id, string original, string alternate, Func<(SectionCheck result, string reason)> verify, out string reason)
    {
        reason = null;
        if (original.StartsWith(id, StringComparison.OrdinalIgnoreCase)) return null;
        if (alternate?.StartsWith(id, StringComparison.OrdinalIgnoreCase) == true) return "distribution";
        var (result, why) = verify();
        if (result == SectionCheck.Valid) return "other";
        if (result == SectionCheck.Unverified) { reason = why; return "unverified"; }
        throw new InvalidDataException("SHA-256 does not match its content id and section integrity could not be verified" + (why == null ? "" : " (" + why + ")"));
    }

    internal static string Decide(string id, string original, string alternate, Func<(SectionCheck result, string reason)> verify) =>
        Decide(id, original, alternate, verify, out _);

    internal const string UnusedBytes = "unused bytes are not zero (the console does not read them)";

    internal static (SectionCheck result, string reason) VerifySections(KeySet keys, IStorage storage)
    {
        storage.GetSize(out long size).ThrowIfFailure();
        var nca = new Nca(keys, storage);
        (SectionCheck, string) Damaged(string why) => (SectionCheck.Damaged, why);
        var soft = new List<string>();   // reasons that make the NCA Unverified
        void Soft(string why) { if (!soft.Contains(why)) soft.Add(why); }
        // One rule for every gap (before, between and after sections, between hash levels): zero bytes are clean,
        // other bytes are never read by the console, so they make the NCA Unverified, not Damaged.
        void Gap(IStorage s, long from, long to) { if (!ZeroPadding(s, from, to)) Soft(UnusedBytes); }

        if (size != nca.Header.NcaSize) return Damaged("file size differs from the NCA header size");
        if (size <= 0xc00) return Damaged("file is not larger than the header");
        if (!Enumerable.Range(0, 4).Any(nca.Header.IsSectionEnabled)) return Damaged("no section is enabled");
        long end = 0xc00;   // sections start at or after the end of the header and never overlap
        // Program NCAs store sections out of index order (logo first, ExeFS last): walk them by start offset.
        foreach (int i in Enumerable.Range(0, 4).Where(nca.Header.IsSectionEnabled).OrderBy(nca.Header.GetSectionStartOffset))
        {
            string at = $"section {i}: ";
            if (!nca.CanOpenSection(i)) return Damaged(at + "cannot be opened with the available keys");
            long begin = nca.Header.GetSectionStartOffset(i);
            if (begin < end) return Damaged(at + "overlaps the previous data");
            Gap(storage, end, begin);   // header to first section, or between sections
            end = begin;
            long length = nca.Header.GetSectionSize(i);
            if (length <= 0 || length > size - end) return Damaged(at + "lies outside the file");
            end += length;
            NcaFsHeader fs;
            try { fs = nca.GetFsHeader(i); } catch (Exception) { return Damaged(at + "filesystem header digest is invalid"); }   // LibHac checks the digest here.
            if (fs.IsPatchSection())
            {
                // The data needs the base game. Only check that the patch tables lie inside the section.
                var p = fs.GetPatchInfo();
                if (p.RelocationTreeOffset < 0 || p.RelocationTreeSize < 0 || p.EncryptionTreeOffset < 0 || p.EncryptionTreeSize < 0 ||
                    p.RelocationTreeOffset + p.RelocationTreeSize > length || p.EncryptionTreeOffset + p.EncryptionTreeSize > length)
                    return Damaged(at + "patch tables lie outside the section");
                Soft("BKTR patch data cannot be checked without the base game");
                continue;
            }
            if (fs.ExistsSparseLayer()) { Soft("sparse layer cannot be checked"); continue; }
            if (fs.HashType != NcaHashType.Sha256 && fs.HashType != NcaHashType.Ivfc) { Soft("no hash tree in a section"); continue; }
            // Hash trees omit alignment padding; unexplained bytes between levels are unused bytes.
            using var raw = nca.OpenRawStorage(i);
            long cursor = 0;
            bool shape = true;
            bool Level(long start, long bytes, int block)
            {
                if (bytes <= 0 || start < cursor || start > length - bytes || (bytes - 1) / block >= 1 << 24) { shape = false; return false; }
                Gap(raw, cursor, start);
                cursor = start + bytes;
                return true;
            }
            if (fs.HashType == NcaHashType.Sha256)
            {
                var h = fs.GetIntegrityInfoSha256();
                if (h.LevelCount != 2 || h.BlockSize is < 512 or > (1 << 24) || h.GetLevelSize(0) is <= 0 or > (32 << 20)) { Soft("unsupported hash tree layout"); continue; }
                if (!Level(h.GetLevelOffset(0), h.GetLevelSize(0), (int)h.GetLevelSize(0)) || !Level(h.GetLevelOffset(1), h.GetLevelSize(1), h.BlockSize))
                    return Damaged(at + "hash tree levels lie outside the section");
            }
            else
            {
                var h = fs.GetIntegrityInfoIvfc();
                if (h.LevelCount is < 2 or > 7 || h.MasterHashSize != 32) { Soft("unsupported hash tree layout"); continue; }
                for (int j = 0; j < h.LevelCount - 1; j++)
                {
                    if (h.GetLevelBlockSize(j) is < 9 or > 24) { Soft("unsupported hash tree layout"); shape = false; break; }
                    if (!Level(h.GetLevelOffset(j), h.GetLevelSize(j), 1 << h.GetLevelBlockSize(j))) return Damaged(at + "hash tree levels lie outside the section");
                }
                if (!shape) continue;
            }
            Gap(raw, cursor, length);

            // Require a real integrity tree and an explicit valid result for every block.
            try
            {
                using var section = nca.OpenStorage(i, IntegrityCheckLevel.ErrorOnInvalid, leaveCompressed: true);
                if (section is not HierarchicalIntegrityVerificationStorage tree) { Soft("no hash tree in a section"); continue; }
                if (tree.Validate(true, null) != Validity.Valid ||
                    tree.LevelValidities.Any(level => level.Length == 0 || level.Any(v => v != Validity.Valid)))
                    return Damaged(at + "hash tree is invalid");
            }
            catch (Exception) { return Damaged(at + "hash tree is invalid"); }
        }
        Gap(storage, end, size);   // after the last section (end <= size: every section lies inside the file)
        return soft.Count == 0 ? (SectionCheck.Valid, null) : (SectionCheck.Unverified, string.Join("; ", soft));
    }

    static bool ZeroPadding(IStorage storage, long start, long end)
    {
        Span<byte> bytes = stackalloc byte[0x4000];
        for (long at = start; at < end; at += bytes.Length)
        {
            var chunk = bytes[..(int)Math.Min(bytes.Length, end - at)];
            storage.Read(at, chunk).ThrowIfFailure();
            if (chunk.ContainsAnyExcept((byte)0)) return false;
        }
        return true;
    }
}
