using System.Buffers.Binary;
using System.Security.Cryptography;
using DiscUtils.Fat;
using LibHac.Fs;
using LibHac.FsSystem;
using LibHac.Tools.FsSystem;
using LibHac.Tools.FsSystem.Save;
using Path = System.IO.Path;

namespace Nxsd;

// Move installed applications from the SD card to internal memory (NAND USER): --move HEX16.
// The databases ride the normal stage/apply pipeline: keys leave save 124, the same entries go into save 8000000000000121,
// the application records change storage 5 -> 4, the SD folders go to the trash. Only the NCA copy into USER is new code.

// The USER partition of the emuMMC (FAT32 inside AES-XTS, BIS key 3).
internal sealed class NandUserFs : IDisposable
{
    readonly List<FileStream> own = new();
    readonly CachedStorage plain;
    readonly Stream stream;
    public readonly FatFileSystem Fat;

    // files: the NAND part files. Pass the handles of an open writer, or null to open them read-only here.
    // write: false mounts read-only, so nothing (not even a directory access time) can change on the NAND.
    public NandUserFs(Probe p, IReadOnlyList<FileStream> files = null, bool write = false)
    {
        if (files == null)
        {
            foreach (var f in p.NandFiles) own.Add(new FileStream(f, FileMode.Open, FileAccess.Read, FileShare.ReadWrite));
            files = own;
        }
        var cat = new ConcatenationStorage(files.Select(x => (IStorage)new StreamStorage(x, true)).ToList(), true);
        var part = p.Parts["USER"];
        var xts = new Aes128XtsStorage(new SubStorage(cat, part.Offset, part.Size), p.baseKeys.BisKeys[3].Data.ToArray(), 0x4000, true, true);
        plain = new CachedStorage(xts, 64, true);
        stream = plain.AsStream(write ? FileAccess.ReadWrite : FileAccess.Read);
        Fat = new FatFileSystem(stream);
    }

    public static string NcaFile(string dir, string id) => $@"Contents\registered\{dir}\{id}.nca";

    public long Free() => FreeBytes(stream);

    // Writes src to a new file and returns the SHA-256 of the written bytes.
    public string Add(string path, Stream src, long size, ByteProgress progress, string id)
    {
        Fat.CreateDirectory(path[..path.LastIndexOf('\\')]);
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        using var dst = Fat.OpenFile(path, FileMode.CreateNew, FileAccess.Write);
        var buf = new byte[4 << 20];
        for (long done = 0; done < size;)
        {
            int n = src.ReadAtLeast(buf, (int)Math.Min(buf.Length, size - done), false);
            if (n <= 0) throw new EndOfStreamException("the source NCA is shorter than expected");
            n = (int)Math.Min(n, size - done);
            dst.Write(buf, 0, n); hash.AppendData(buf, 0, n); done += n;
            progress?.Add(id, n);
        }
        return Convert.ToHexString(hash.GetHashAndReset());
    }

    public string Hash(string path, ByteProgress progress, string id)
    {
        using var f = Fat.OpenFile(path, FileMode.Open, FileAccess.Read);
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var buf = new byte[4 << 20];
        for (int n; (n = f.Read(buf, 0, buf.Length)) > 0;) { hash.AppendData(buf, 0, n); progress?.Add(id, n); }
        return Convert.ToHexString(hash.GetHashAndReset());
    }

    // DiscUtils allocates clusters but leaves the FSInfo free-cluster count stale: recount the FAT and store it.
    internal static long FreeBytes(Stream s, bool store = false)
    {
        byte[] Read(long off, int len) { var b = new byte[len]; s.Position = off; s.ReadExactly(b); return b; }
        var boot = Read(0, 512);
        int bps = BinaryPrimitives.ReadUInt16LittleEndian(boot.AsSpan(11)), spc = boot[13], reserved = BinaryPrimitives.ReadUInt16LittleEndian(boot.AsSpan(14)), fats = boot[16];
        uint total = BinaryPrimitives.ReadUInt32LittleEndian(boot.AsSpan(32)), fatSz = BinaryPrimitives.ReadUInt32LittleEndian(boot.AsSpan(36));
        int info = BinaryPrimitives.ReadUInt16LittleEndian(boot.AsSpan(48)), backup = BinaryPrimitives.ReadUInt16LittleEndian(boot.AsSpan(50));
        if (bps is not (512 or 4096) || spc == 0 || fats == 0 || fatSz == 0 || boot[510] != 0x55 || boot[511] != 0xAA)
            throw new InvalidDataException("USER is not a FAT32 volume");
        long clusters = (total - reserved - (long)fats * fatSz) / spc;
        long free = 0;
        const int step = 1 << 20;
        for (long first = 0; first < clusters + 2; first += step / 4)
        {
            var fat = Read((long)reserved * bps + first * 4, (int)Math.Min(step, (clusters + 2 - first) * 4));
            for (int i = 0; i < fat.Length; i += 4)
                if (first + i / 4 >= 2 && (BinaryPrimitives.ReadUInt32LittleEndian(fat.AsSpan(i)) & 0x0FFFFFFF) == 0) free++;
        }
        if (store)
            foreach (int sector in new[] { info, backup == 0 || backup == 0xFFFF ? 0 : backup + info }.Where(x => x > 0).Distinct())
            {
                var sec = Read((long)sector * bps, 512);
                if (BinaryPrimitives.ReadUInt32LittleEndian(sec) != 0x41615252 || BinaryPrimitives.ReadUInt32LittleEndian(sec.AsSpan(484)) != 0x61417272) continue;
                BinaryPrimitives.WriteUInt32LittleEndian(sec.AsSpan(488), (uint)free);
                s.Position = (long)sector * bps; s.Write(sec, 0, sec.Length);
            }
        return free * spc * bps;
    }

    // The end of every write: closes the FAT first (it may still write), stores the free count, pushes every block to disk.
    public void Commit(IReadOnlyList<FileStream> files)
    {
        CloseFat();
        FreeBytes(stream, store: true);
        stream.Flush();
        plain.Flush().ThrowIfFailure();
        foreach (var f in files) f.Flush(true);
    }

    bool fatClosed;   // DiscUtils throws when a FAT volume is disposed twice
    void CloseFat() { if (!fatClosed) { fatClosed = true; Fat.Dispose(); } }

    public void Dispose()
    {
        CloseFat();
        stream.Dispose();
        plain.Dispose();
        foreach (var f in own) f.Dispose();
    }
}

public partial class Stage
{
    internal const string UserDb = "8000000000000121";
    internal const long NcaLimit = 0xFFFF0000;        // one FAT32 file; larger NCAs need split folders, which this path does not write
    internal const long UserReserve = 2L << 30;       // left free on USER for new saves

    public List<ulong> Moves = new();
    readonly HashSet<MetaKey> movedKeys = new();

    void PlanMoveToNand()
    {
        if (Moves.Count == 0) return;
        if (Moves.Distinct().Count() != Moves.Count) throw new ArgumentException("the same --move id is given twice");
        using var img = Img.Plain(Path.Combine(Before, "nand", "8000000000000040"), ks, false, IntegrityCheckLevel.ErrorOnInvalid);
        var live = Recs.ReadIndex(Probe.ReadAll(img.Fs, "/index"), out _).Select(e => BinaryPrimitives.ReadUInt64LittleEndian(e)).ToHashSet();
        foreach (var app in Moves)
        {
            if (!live.Contains(app)) throw new InvalidDataException($"--move {app:x16}: no application record with this id");
            var v = Probe.ReadAll(img.Fs, "/kvs/" + Parsers.KvsName(app) + ".val");
            int n = RecordCount(v);
            for (int i = 0; i < n; i++)
            {
                var r = v.AsSpan(0x208 + i * 24, 24);
                if (r[16] != 5) throw new InvalidDataException($"--move {app:x16}: a record is on storage {r[16]}, not on the SD card (5); refused");
                movedKeys.Add(Parsers.ParseKey(r));
            }
        }
        removedKeys.UnionWith(movedKeys);   // they leave save 124, and their SD folders go to the trash
    }

    // The entries of save 124 as they were before this run (for the verify step).
    List<ImkvEntry> SdEntriesBefore()
    {
        using var img = Img.Nax(Path.Combine(Before, "sdroot"), ks, false, IntegrityCheckLevel.ErrorOnInvalid);
        return Parsers.ParseImkv(ReadArc(img.Fs));
    }

    // Adds the moved entries to the internal-memory database (save 121) and lists the NCAs that apply copies to USER.
    void MoveEntries(List<ImkvEntry> sdEntries)
    {
        if (Moves.Count == 0) return;
        var moved = sdEntries.Where(e => movedKeys.Contains(e.Key)).ToList();
        var missing = movedKeys.Where(k => moved.All(e => e.Key != k)).ToList();
        if (missing.Count > 0) throw new InvalidDataException($"no database entry for {missing[0].Id:x16} v{missing[0].Version}; refused");

        using (var img = Img.Plain(Path.Combine(After, "nand", UserDb), ks, true, IntegrityCheckLevel.ErrorOnInvalid))
        {
            var existing = ReadArc(img.Fs);
            var before = existing ?? Array.Empty<byte>();
            var entries = before.Length == 0 ? new List<ImkvEntry>() : Parsers.ParseImkv(before);
            if (entries.Any(e => movedKeys.Contains(e.Key))) throw new InvalidDataException("internal memory already lists a title of this move; refused");
            long parsed = before.Length == 0 ? 0 : 12 + entries.Sum(e => 12L + 16 + e.ValueSize);
            var bytes = Parsers.BuildImkv(Recs.EditDatabase(entries.Select(e => (e.Key, e.Value)), new(), moved.Select(e => (e.Key, e.Value))));
            var padded = new byte[existing == null || before.Length == parsed ? bytes.Length : Math.Max(before.Length, bytes.Length)];
            bytes.CopyTo(padded, 0);
            WriteArc(img.Fs, existing, padded, long.Parse(Probe.FreeSpace(img.Fs)));
            Finish(img, seedUnique: false);
        }

        var (_, content) = Probe.OpenSd(tgt.FsRoot, ks);
        using var user = new NandUserFs(probe);
        var ncas = new List<(string id, string dir, long size)>();
        var listed = moved.SelectMany(e => e.Contents).GroupBy(c => c.ContentId).ToDictionary(g => g.Key, g => g.First().Size);
        var absent = new List<object>();   // full ids go to the report: error texts redact long hex
        foreach (var value in moved.Select(e => e.Value))
        {
            int ext = BinaryPrimitives.ReadUInt16LittleEndian(value);
            var ids = Recs.ContentIds(value);
            for (int i = 0; i < ids.Count; i++)
            {
                string id = ids[i], dir = VerifyMeta.NcaDir(Convert.FromHexString(id));
                if (ncas.Any(x => x.id == id)) continue;
                string sdPath = Path.Combine(tgt.NintendoDir, "Contents", "registered", dir, id + ".nca");
                if (!Directory.Exists(sdPath) && !File.Exists(sdPath))
                {
                    if (value[8 + ext + i * 0x18 + 0x16] == 6) continue;   // delta fragment: never installed
                    absent.Add(new { id, dir });
                    continue;
                }
                using var f = Probe.OpenRead(content, $"/registered/{dir}/{id}.nca");
                f.GetSize(out long size).ThrowIfFailure();
                if (size >= NcaLimit) throw new InvalidDataException($"NCA {id[..8]}... is {size} bytes: moving files of 4 GiB and more is not supported");
                if (size != listed[id]) throw new InvalidDataException($"NCA {id[..8]}... is {size} bytes on the card, the database lists {listed[id]}; refused");
                if (user.Fat.FileExists(NandUserFs.NcaFile(dir, id))) throw new InvalidDataException($"internal memory already has NCA {id[..8]}...; refused");
                ncas.Add((id, dir, size));
            }
        }
        if (absent.Count > 0)
        {
            R["move_missing"] = absent;
            throw new InvalidDataException($"{absent.Count} NCA(s) of a moved title are not on the card; refused");
        }
        long need = ncas.Sum(x => x.size), free = user.Free();
        if (free - need < UserReserve)
            throw new IOException($"not enough internal memory: the move needs {need} bytes and keeps {UserReserve} free, available {free}");
        R["move"] = new { apps = Moves.Select(a => a.ToString("x16")).ToList(), bytes = need, user_free = free, ncas = ncas.Select(x => new { x.id, x.dir, x.size }).ToList() };
    }
}
