using System.Security.Cryptography;
using System.Text.RegularExpressions;
using LibHac.Common.Keys;
using LibHac.Fs;
using LibHac.FsSystem;
using LibHac.Tools.FsSystem;
using Path = System.IO.Path;

namespace Nxsd;

internal static class VerifyNca
{
    // Only a complete read can produce a mismatch. A short read must never authorize replacement.
    internal static (bool matches, long differences, List<(long start, long end)> ranges, bool converted, bool peerMatches)
        Check(Stream card, string id, Stream peer = null, KeySet keys = null, string stored = null, bool reuse = true,
            ByteProgress progress = null)
    {
        long size = card.Length, other = peer?.Length ?? 0;
        var a = new byte[Math.Clamp(size, 1, 1 << 20)];
        var b = peer == null ? null : new byte[a.Length];
        long differences = 0, start = -1;
        var ranges = new List<(long, long)>();
        using var sha = new NcaHashes(keys);
        using var peerHash = peer != null && keys != null ? IncrementalHash.CreateHash(HashAlgorithmName.SHA256) : null;
        long length = Math.Max(size, other);
        for (long offset = 0; offset < length; offset += a.Length)
        {
            int n = (int)Math.Clamp(size - offset, 0, a.Length);
            int m = (int)Math.Clamp(other - offset, 0, a.Length);
            card.ReadExactly(a.AsSpan(0, n));
            sha.Append(a.AsSpan(0, n), offset, normalize: false);
            progress?.Add(id, n);
            if (peer == null) continue;
            peer.ReadExactly(b.AsSpan(0, m));
            peerHash?.AppendData(b, 0, m);
            if (start < 0 && a.AsSpan(0, n).SequenceEqual(b.AsSpan(0, m))) continue;
            for (int i = 0; i < Math.Max(n, m); i++)
            {
                if (i >= n || i >= m || a[i] != b[i])
                {
                    differences++;
                    if (start < 0) start = offset + i;
                }
                else if (start >= 0)
                {
                    if (ranges.Count < 10) ranges.Add((start, offset + i));
                    start = -1;
                }
            }
        }
        if (start >= 0 && ranges.Count < 10) ranges.Add((start, length));
        var (original, alternate, _) = sha.Finish();
        bool exact = original.StartsWith(id, StringComparison.OrdinalIgnoreCase);
        bool converted = !exact && alternate?.StartsWith(id, StringComparison.OrdinalIgnoreCase) == true;
        bool matches = stored == null ? exact || converted :
            (reuse && exact) || original.Equals(stored, StringComparison.OrdinalIgnoreCase);
        bool peerMatches = differences == 0 || (converted && size == other && peerHash != null &&
            Convert.ToHexString(peerHash.GetHashAndReset()).StartsWith(id, StringComparison.OrdinalIgnoreCase));
        return (matches, differences, ranges, converted, peerMatches);
    }

    public static int Run(string sd, string keysDir, string ids, string nsp)
    {
        var filter = ids?.Split(',', StringSplitOptions.TrimEntries).ToHashSet(StringComparer.OrdinalIgnoreCase);
        if (filter?.Any(id => !Regex.IsMatch(id, @"\A[0-9a-fA-F]{32}\z")) == true)
            throw new ArgumentException("--id requires 32 hex digits per content ID");
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var probe = new Probe(sd, null, keysDir);
        int ok = 0, failed = 0, changed = 0, notVerified = 0;
        bool dbError = false;
        try
        {
            probe.Setup(true);
            var target = probe.targets.Single(t => t.Label == "emuMMC");
            var keys = probe.TargetKeys();
            var (_, content) = Probe.OpenSd(target.FsRoot, keys);
            var sizes = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
            try
            {
                foreach (var c in Stage.ReadContents(target.FsRoot, keys)) sizes[c.ContentId] = c.Size;
            }
            catch (Exception e) { dbError = true; Console.Error.WriteLine("content DB unavailable: " + Probe.Err(e)); }

            using var storage = nsp == null ? null : new LocalStorage(nsp, FileAccess.Read);
            using var pfs = storage == null ? null : new PartitionFileSystem();
            var names = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            if (storage != null)
            {
                pfs.Initialize(storage).ThrowIfFailure();
                foreach (var entry in Probe.Ls(pfs, "/"))
                    if (Regex.IsMatch(entry.Name, @"\A[0-9a-f]{32}(\.cnmt)?\.nca\z", RegexOptions.IgnoreCase))
                        names.Add(entry.Name[..32], entry.Name);
            }

            foreach (string bucket in Directory.EnumerateDirectories(Probe.Reg(target.NintendoDir)).Order())
            foreach (string folder in Directory.EnumerateDirectories(bucket, "*.nca").Order())
            {
                string name = Path.GetFileName(folder), id = name[..^4];
                if (filter != null && !filter.Contains(id)) continue;
                seen.Add(id);
                string db = sizes.TryGetValue(id, out long size) ? size.ToString() : "unknown";
                string logical = "unknown", status;
                try
                {
                    using var file = Probe.OpenRead(content, $"/registered/{Path.GetFileName(bucket)}/{name}");
                    var nax = new FileStorage(file);
                    using var stream = nax.AsStream(FileAccess.Read);
                    logical = stream.Length.ToString();
                    using var entry = names.TryGetValue(id, out var match) ? Probe.OpenRead(pfs, "/" + match) : null;
                    using var peer = entry == null ? null : new FileStorage(entry).AsStream(FileAccess.Read);
                    var result = Check(stream, id, peer, keys);
                    // a changed NCA (content id is not its SHA-256, as stage accepts with converted_header "other")
                    bool sections = false, unverified = false;
                    string why = null;
                    if (!result.matches)
                        try
                        {
                            var (check, reason) = NcaHashes.VerifySections(keys, nax);
                            sections = check == NcaHashes.SectionCheck.Valid;
                            unverified = check == NcaHashes.SectionCheck.Unverified;
                            why = reason;
                        }
                        catch (Exception) { }
                    if (sections) { result.matches = true; changed++; }
                    if (unverified) { result.matches = true; notVerified++; }
                    status = result.converted ? "converted header (distribution)" : sections ? "changed content id, all sections verified" :
                        unverified ? $"changed content id, not fully verified ({why})" : result.matches ? "ok" : "hash mismatch";
                    if (peer != null)
                    {
                        string ranges = result.ranges.Count == 0 ? "none" :
                            string.Join(",", result.ranges.Select(r => $"[0x{r.start:x},0x{r.end:x})"));
                        status += $" NSP size_equal={stream.Length == peer.Length} differing_bytes={result.differences} ranges={ranges}";
                    }
                    if (result.matches && result.peerMatches) ok++;
                    else failed++;
                }
                catch (Exception e) { status = "read error: " + Probe.Err(e); failed++; }
                Console.WriteLine($"{id} logical={logical} db={db} {status}");
            }
            if (filter != null)
                foreach (var id in filter.Where(id => !seen.Contains(id)))
                {
                    string db = sizes.TryGetValue(id, out long size) ? size.ToString() : "unknown";
                    Console.WriteLine($"{id} logical=unknown db={db} read error: folder missing");
                    failed++;
                }
        }
        catch (Exception e) { Console.Error.WriteLine("read error: " + Probe.Err(e)); failed++; }
        finally { probe.CloseNand(); }
        if (changed > 0) Console.WriteLine($"verify-nca: {changed} of the ok NCAs have a changed content id (all sections verified)");
        if (notVerified > 0) Console.WriteLine($"verify-nca: {notVerified} NCAs are changed and not fully verified");
        Console.WriteLine($"verify-nca: {ok} ok, {failed} failed");
        return failed == 0 && !dbError ? 0 : 1;
    }
}
