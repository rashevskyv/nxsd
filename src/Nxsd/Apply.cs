using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using System.Security.Cryptography;
using System.Text.Json;
using LibHac.Fs;
using LibHac.FsSystem;
using LibHac.Tools.FsSystem;
using Microsoft.Win32.SafeHandles;
using Path = System.IO.Path;

namespace Nxsd;

// Writes the staged result to a card (apply) or puts the original bytes back (restore).
// Only whole 0x4000 blocks that differ are written. The FAT of the emuMMC image is never written.
public class Apply
{
    const int Blk = 0x4000;
    readonly string work, sd, keysDir;
    Probe.Target tgt;
    Dictionary<string, object> M = new();
    string ManifestPath => Path.Combine(work, "apply-manifest-" + System.Text.RegularExpressions.Regex.Replace(Norm(sd), "[^A-Za-z0-9]+", "_").Trim('_') + ".json");
    string Reg => Path.Combine(tgt.NintendoDir, "Contents", "registered");
    string emuDir;
    string TrashRoot => Path.Combine(emuDir, "nxsd-trash");
    string Card124 =>Path.Combine(tgt.NintendoDir, "save", "8000000000000124");
    const string S124 = "save_124";

    public Apply(string work, string sd, string keysDir) { this.work = Path.GetFullPath(work); this.sd = Path.GetFullPath(sd); this.keysDir = keysDir; }

    static string Norm(string p) => Path.TrimEndingDirectorySeparator(Path.GetFullPath(p)).ToLowerInvariant();
    static string Sha(string p) { using var f = new FileStream(p, FileMode.Open, FileAccess.Read, FileShare.ReadWrite); return Convert.ToHexString(SHA256.HashData(f)); }
    static string Sha(byte[] b) => Convert.ToHexString(SHA256.HashData(b));
    static void Log(string s) => Console.WriteLine(s);

    // ---- machine-readable progress: PLAN lines first, then STEP n/total lines, BYTES done/total counters ----
    // Lines carry paths, sizes and counts only, never key material.
    int step, steps;
    static void Emit(string line) { Console.WriteLine(line); Console.Out.Flush(); }
    void Step(string verb, string what) => Emit($"STEP {++step}/{steps} {verb} {what}");

    internal static string Size(long n) =>
        n >= 1L << 30 ? FormattableString.Invariant($"{n / (double)(1L << 30):0.0} GB")
        : n >= 1L << 20 ? FormattableString.Invariant($"{n / (double)(1L << 20):0.0} MB")
        : FormattableString.Invariant($"{n / 1024.0:0.0} KB");

    internal static (int files, long bytes) Tree(string dir) =>
        !Directory.Exists(dir) ? (0, 0)
        : Directory.EnumerateFiles(dir, "*", SearchOption.AllDirectories).Aggregate((0, 0L), (a, f) => (a.Item1 + 1, a.Item2 + new FileInfo(f).Length));

    internal static List<string> RestorePlanLines(int delFolders, int delFiles, long delBytes, int trash, int replaced,
        IEnumerable<(string name, int blocks)> saves, int totalSteps)
    {
        var l = new List<string>
        {
            $"PLAN restore delete folders={delFolders} files={delFiles} bytes={delBytes}",
            $"PLAN restore put_back trash={trash} replaced={replaced}"
        };
        l.AddRange(saves.Where(s => s.blocks > 0).Select(s => $"PLAN restore save name={s.name} blocks={s.blocks}"));
        l.Add($"PLAN restore end steps={totalSteps}");
        return l;
    }

    internal static List<string> ApplyPlanLines(int writeFolders, int writeFiles, long writeBytes, int reused, int trash, int replaced,
        IEnumerable<(string name, int blocks)> saves, int totalSteps)
    {
        var l = new List<string>
        {
            $"PLAN apply write folders={writeFolders} files={writeFiles} bytes={writeBytes}",
            $"PLAN apply reuse folders={reused}",
            $"PLAN apply trash folders={trash} replaced={replaced}"
        };
        l.AddRange(saves.Where(s => s.blocks > 0).Select(s => $"PLAN apply save name={s.name} blocks={s.blocks}"));
        l.Add($"PLAN apply end steps={totalSteps}");
        return l;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    static extern Microsoft.Win32.SafeHandles.SafeFileHandle CreateFileW(string path, uint access, FileShare share,
        IntPtr security, FileMode mode, uint flags, IntPtr template);

    [DllImport("ntdll.dll")]
    static extern uint RtlGetLastNtStatus();

    static bool DeletePending(string path)
    {
        // Win32 maps both STATUS_DELETE_PENDING and ordinary permission failures to access denied.
        _ = RtlGetLastNtStatus(); // Resolve the import before the probe can set the thread status.
        using var probe = CreateFileW(path, 0, FileShare.ReadWrite | FileShare.Delete, IntPtr.Zero, FileMode.Open, 0, IntPtr.Zero);
        return RtlGetLastNtStatus() == 0xC0000056 && probe.IsInvalid;
    }

    internal static FileStream LockTarget(string target)
    {
        string path = Path.Combine(target, ".nxsd.lock");
        try
        {
            CheckPath(path);
            return new FileStream(path, FileMode.OpenOrCreate, FileAccess.Write, FileShare.None, 1, FileOptions.DeleteOnClose);
        }
        catch (Exception e) when (e is IOException && (e.HResult & 0xffff) == 32 ||
            e is IOException && !OperatingSystem.IsWindows() && e.HResult is 11 or 35 ||   // EWOULDBLOCK from flock
            e is UnauthorizedAccessException && OperatingSystem.IsWindows() && DeletePending(path))
        {
            throw new InvalidDataException("target is locked by another nxsd process: " + target, e);
        }
    }
    string WorkNand(string which, string n) => Path.Combine(work, which, "nand", n);
    string Work124(string which) => Path.Combine(work, which, "sdroot", "Nintendo", "save", "8000000000000124");

    static List<long> Changed(byte[] a, byte[] b)
    {
        if (a.Length != b.Length) throw new InvalidDataException("before and after images differ in size");
        var r = new List<long>();
        for (long o = 0; o < a.Length; o += Blk)
        {
            int n = (int)Math.Min(Blk, a.Length - o);
            if (!a.AsSpan((int)o, n).SequenceEqual(b.AsSpan((int)o, n))) r.Add(o);
        }
        return r;
    }

    // ---- pure decision logic (selftest covers it) ----
    internal static (HashSet<string> reuse, HashSet<string> copy, HashSet<string> trash, HashSet<string> replace)
        PlanNcas(IReadOnlySet<string> staged, IReadOnlySet<string> referenced, IEnumerable<string> trashCandidates,
            IReadOnlyDictionary<string, bool> existing)
    {
        var reuse = new HashSet<string>();
        var copy = new HashSet<string>();
        var trash = trashCandidates.Where(id => !staged.Contains(id) && !referenced.Contains(id)).ToHashSet();
        var replace = new HashSet<string>();
        foreach (var id in staged)
        {
            // An absent entry means the folder is missing. False means a complete read with a hash mismatch.
            if (!existing.TryGetValue(id, out bool verifies)) copy.Add(id);
            else if (verifies) reuse.Add(id);
            else replace.Add(id);
        }
        return (reuse, copy, trash, replace);
    }

    internal static string BlockState(ReadOnlySpan<byte> cur, ReadOnlySpan<byte> bef, ReadOnlySpan<byte> aft) => cur.SequenceEqual(bef) ? "before" : cur.SequenceEqual(aft) ? "after" : "neither";
    internal static string RestoreAction(bool listed, string state, bool force = false) =>
        listed ? state == "neither" && !force ? "refuse" : "write" : state == "before" ? "keep" : "refuse";

    internal static (bool ok, int nBefore, int nAfter, int nNeither, List<long> write) PlanRestore(
        byte[] cur, byte[] bef, byte[] aft, List<long> listed, bool force = false)
    {
        var write = new List<long>();
        if (cur.Length != bef.Length || aft.Length != bef.Length) return (false, 0, 0, 0, write);
        var set = listed.ToHashSet();
        if (set.Count != listed.Count || listed.Any(o => o < 0 || o >= cur.Length || o % Blk != 0))
            return (false, 0, 0, 0, write);
        int nb = 0, na = 0, nn = 0;
        bool ok = true;
        for (int o = 0; o < cur.Length; o += Blk)
        {
            int n = Math.Min(Blk, cur.Length - o);
            string state = BlockState(cur.AsSpan(o, n), bef.AsSpan(o, n), aft.AsSpan(o, n));
            string action = RestoreAction(set.Contains(o), state, force);
            if (set.Contains(o))
            {
                if (state == "before") nb++;
                else if (state == "after") na++;
                else nn++;
            }
            if (action == "refuse") ok = false;
            else if (action == "write" && state != "before") write.Add(o);
        }
        return (ok, nb, na, nn, write);
    }

    record TrashMove(string from, string to);
    sealed record Replacement(string from, string to)
    {
        // The create intent is recorded before creating the directory, so a partial copy is recoverable.
        public bool new_folder_created { get; set; }
    }

    internal static (bool deleteNew, bool moveBack) PlanMoveBack(bool originalExists, bool trashExists, bool created, bool returning = false)
    {
        if (!trashExists)
        {
            if (!originalExists) throw new InvalidDataException("both the original and its trash copy are missing");
            if (created && !returning) throw new InvalidDataException("the replacement exists but its original trash copy is missing");
            return (false, false);
        }
        if (originalExists && !created)
            throw new InvalidDataException("the original path is occupied and the manifest does not authorize deleting it");
        return (originalExists, true);
    }

    static bool SamePath(string a, string b) => string.Equals(Norm(a), Norm(b), StringComparison.Ordinal);
    static void RequireWithin(string root, string path)
    {
        if (!Probe.Within(root, path) || SamePath(root, path))
            throw new InvalidDataException("path must stay below " + root);
    }

    internal static string NcaPath(string root, string bucket, string id)
    {
        if (bucket == null || id == null || !Regex.IsMatch(bucket, @"\A[0-9A-F]{8}\z") ||
            !Regex.IsMatch(id, @"\A[0-9a-f]{32}\z"))
            throw new InvalidDataException("invalid NCA bucket or content ID syntax");
        string path = Path.GetFullPath(Path.Combine(root, bucket, id + ".nca"));
        RequireWithin(root, path);
        return path;
    }

    // Check every existing component, including the root. A missing component is allowed for new paths.
    internal static void CheckPath(string path)
    {
        for (string part = Path.TrimEndingDirectorySeparator(Path.GetFullPath(path)); part != null; part = Path.GetDirectoryName(part))
        {
            try
            {
                if ((File.GetAttributes(part) & FileAttributes.ReparsePoint) != 0)
                    throw new InvalidDataException("reparse point on write path: " + part);
            }
            catch (FileNotFoundException) { }
            catch (DirectoryNotFoundException) { }
        }
    }

    static void CheckTree(string root)
    {
        CheckPath(root);
        if (!Directory.Exists(root)) return;
        foreach (var path in Directory.EnumerateFileSystemEntries(root))
        {
            var attributes = File.GetAttributes(path);
            if ((attributes & FileAttributes.ReparsePoint) != 0)
                throw new InvalidDataException("reparse point in directory tree: " + path);
            if ((attributes & FileAttributes.Directory) != 0) CheckTree(path);
        }
    }

    [DllImport("kernel32.dll", EntryPoint = "GetVolumeInformationW", CharSet = CharSet.Unicode, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    static extern bool GetVolumeInformation(string root, IntPtr volumeName, uint volumeNameSize, out uint serial,
        out uint maxComponentLength, out uint flags, IntPtr fileSystemName, uint fileSystemNameSize);

    sealed record TargetIdentity(string ini_sha256, uint? volume_serial);

    TargetIdentity Identity()
    {
        string ini = Path.Combine(sd, "emuMMC", "emummc.ini");
        CheckPath(ini);
        uint? serial = OperatingSystem.IsWindows() &&
            GetVolumeInformation(Path.GetPathRoot(sd), IntPtr.Zero, 0, out uint value, out _, out _, IntPtr.Zero, 0)
            ? value : null;
        return new TargetIdentity(Sha(ini), serial);
    }

    internal static bool HasState(JsonElement manifest, string name) =>
        manifest.TryGetProperty(name, out var value) &&
        (value.ValueKind == JsonValueKind.True ||
         (value.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(value.GetString())));

    static string RunName(JsonElement manifest)
    {
        string name = manifest.GetProperty("run_id").GetString();
        if (name == null || !Regex.IsMatch(name, @"\A[0-9]{8}-[0-9]{6}-[0-9a-f]{32}\z"))
            throw new InvalidDataException("invalid manifest run ID");
        return name;
    }

    void CheckIdentity(JsonElement manifest)
    {
        if (!manifest.TryGetProperty("target_identity", out var value) || value.Deserialize<TargetIdentity>() != Identity() ||
            !SamePath(manifest.GetProperty("nintendo_dir").GetString(), tgt.NintendoDir))
            throw new InvalidDataException("manifest target identity does not match this card");
    }

    // FAT32 cluster chain as merged byte extents (relative to the partition start). read(offset, count) returns plain bytes.
    internal static List<(long s, long l)> WalkChain(Func<long, int, byte[]> read, long first, long fileSize)
    {
        var bpb = read(0, 512);
        int bps = BitConverter.ToUInt16(bpb, 11), spc = bpb[13], rsvd = BitConverter.ToUInt16(bpb, 14), nfats = bpb[16];
        long fatSz = BitConverter.ToUInt32(bpb, 36), tot = BitConverter.ToUInt32(bpb, 32);
        if (bps == 0 || spc == 0 || fatSz == 0 || bpb[510] != 0x55 || bpb[511] != 0xAA) throw new InvalidDataException("SYSTEM boot sector is not FAT32");
        if (BitConverter.ToUInt16(bpb, 22) != 0 || BitConverter.ToUInt16(bpb, 17) != 0) throw new InvalidDataException("SYSTEM is not FAT32 (FATSz16 or RootEntCnt is not 0)");
        if (nfats < 2) throw new InvalidDataException("SYSTEM FAT32 has no second FAT copy to verify");
        long cb = (long)bps * spc, fatOff = (long)rsvd * bps, dataSec = rsvd + nfats * fatSz, dataOff = dataSec * bps, clusters = (tot - dataSec) / spc;
        long fatBytes = fatSz * bps;
        if (fileSize < 0 || dataSec > tot) throw new InvalidDataException("invalid FAT geometry or file size");
        long need = fileSize / cb + (fileSize % cb == 0 ? 0 : 1), c = first;
        if (need > clusters) throw new InvalidDataException("file cannot fit in FAT data area");
        var visited = new HashSet<long>();
        var r = new List<(long s, long l)>();
        for (long i = 0; i < need; i++)
        {
            if (c < 2 || c > clusters + 1) throw new InvalidDataException("FAT chain: cluster number out of range");
            if (c >= fatBytes / 4) throw new InvalidDataException("cluster points outside the FAT");
            if (!visited.Add(c)) throw new InvalidDataException("FAT chain contains a loop");
            long o = dataOff + (c - 2) * cb;
            if (r.Count > 0 && r[^1].s + r[^1].l == o) r[^1] = (r[^1].s, r[^1].l + cb); else r.Add((o, cb));
            long next = BitConverter.ToUInt32(read(fatOff + c * 4, 4), 0) & 0x0FFFFFFF;
            long mirror = BitConverter.ToUInt32(read(fatOff + fatBytes + c * 4, 4), 0) & 0x0FFFFFFF;
            if (mirror != next && !(mirror >= 0x0FFFFFF8 && next >= 0x0FFFFFF8))
                throw new InvalidDataException("FAT copies disagree on the file chain");
            bool last = i == need - 1;
            if (next == 0x0FFFFFF7) throw new InvalidDataException("FAT chain: bad cluster");
            if (last != (next >= 0x0FFFFFF8)) throw new InvalidDataException("FAT chain length does not match the file size");
            c = next;
        }
        return r;
    }

    Probe Open()
    {
        var p = new Probe(sd, null, keysDir);
        try
        {
            p.Setup(true);
            tgt = p.targets.FirstOrDefault(t => t.Label == "emuMMC") ?? throw new InvalidDataException("no emuMMC Nintendo folder on the target");
            emuDir = Path.GetDirectoryName(Path.GetFullPath(p.NandDir));
            RequireWithin(sd, emuDir);
            RequireWithin(sd, Reg);
            RequireWithin(sd, Card124);
            foreach (var part in p.NandFiles) RequireWithin(sd, part);
            return p;
        }
        catch { p.CloseNand(); throw; }
    }

    static readonly HashSet<string> SaveNames = new(StringComparer.Ordinal)
    {
        "8000000000000040", "80000000000000e1", "8000000000000045", "8000000000000180", Stage.UserDb
    };

    string[] StagedNand()
    {
        var before = Directory.GetFiles(Path.Combine(work, "before", "nand")).Select(Path.GetFileName).ToHashSet();
        var after = Directory.GetFiles(Path.Combine(work, "after", "nand")).Select(Path.GetFileName).ToHashSet();
        if (!before.Contains("8000000000000040") || !before.SetEquals(after) || !before.IsSubsetOf(SaveNames))
            throw new InvalidDataException("work\\before and work\\after must contain matching supported NAND saves");
        return before.OrderBy(x => x, StringComparer.Ordinal).ToArray();
    }

    void CheckWritePaths(Probe p)
    {
        CheckPath(work);
        CheckPath(ManifestPath);
        CheckPath(Reg);
        CheckPath(Card124);
        CheckPath(TrashRoot);
        if (!Directory.Exists(Reg) || File.Exists(TrashRoot))
            throw new InvalidDataException("registered or trash directory layout is invalid");
        foreach (var path in p.NandFiles) CheckPath(path);
    }

    // ---- NAND image access: decrypted view of SYSTEM, read-write, same key and 0x4000 crypto sector as the reader ----

    sealed class Nand : IDisposable
    {
        readonly List<FileStream> files; readonly IStorage xts; readonly long size;
        public IReadOnlyList<FileStream> Files => files;
        long cacheSec = -1; byte[] cache;
        readonly bool readOnly;
        public Nand(Probe p, bool readOnly = false)
        {
            files = new();
            this.readOnly = readOnly;
            try
            {
                foreach (var f in p.NandFiles)
                    files.Add(readOnly ? new FileStream(f, FileMode.Open, FileAccess.Read, FileShare.ReadWrite)
                        : new FileStream(f, FileMode.Open, FileAccess.ReadWrite, FileShare.Read));
                var cat = new ConcatenationStorage(files.Select(x => (IStorage)new StreamStorage(x, true)).ToList(), true);
                var part = p.Parts["SYSTEM"];
                xts = new Aes128XtsStorage(new SubStorage(cat, part.Offset, part.Size), p.baseKeys.BisKeys[2].Data.ToArray(), Blk, true, true);
                xts.GetSize(out size).ThrowIfFailure();
            }
            catch
            {
                foreach (var file in files) file.Dispose();
                throw;
            }
        }
        bool disposed;
        public void Dispose()
        {
            if (disposed) return; disposed = true;
            var errs = new List<Exception>();
            foreach (var x in files) { try { if (!readOnly) x.Flush(true); } catch (Exception e) { errs.Add(e); } try { x.Dispose(); } catch (Exception e) { errs.Add(e); } }
            if (errs.Count > 0) throw new AggregateException("flushing the NAND part files failed", errs);
        }

        public static IEnumerable<(long po, long fo, long n)> Map(List<(long s, long l)> ext, long fo, long len)
        {
            long pos = 0;
            foreach (var (s, l) in ext)
            {
                long a = Math.Max(fo, pos), b = Math.Min(fo + len, pos + l);
                if (a < b) yield return (s + (a - pos), a, b - a);
                pos += l;
            }
        }

        byte[] Sector(long sec)   // one crypto sector, one-entry cache (cleared by Write)
        {
            if (cacheSec != sec)
            {
                long n = Math.Min(Blk, size - sec * Blk);
                if (n <= 0) throw new InvalidDataException("read lies outside the SYSTEM partition");
                var b = new byte[n]; xts.Read(sec * Blk, b).ThrowIfFailure();   // Aes128XtsStorage handles one crypto sector per call
                cache = b; cacheSec = sec;
            }
            return cache;
        }

        public byte[] ReadAt(long po, long n)
        {
            if (po < 0 || n < 0 || po > size || n > size - po)
                throw new InvalidDataException("read lies outside the SYSTEM partition");
            var r = new byte[n];
            for (long o = 0; o < n;)
            {
                long sec = (po + o) / Blk, inS = (po + o) % Blk, take = Math.Min(n - o, Blk - inS);
                Sector(sec).AsSpan((int)inS, (int)take).CopyTo(r.AsSpan((int)o)); o += take;
            }
            return r;
        }

        public byte[] Read(List<(long s, long l)> ext, long fileSize)
        {
            var buf = new byte[fileSize];
            foreach (var (po, fo, n) in Map(ext, 0, fileSize)) ReadAt(po, n).CopyTo(buf, fo);
            return buf;
        }

        public List<(long s, long l)> Chain(long first, long fileSize)
        {
            var extents = WalkChain(ReadAt2, first, fileSize);
            if (extents.Any(e => e.s < 0 || e.l > (size & ~(Blk - 1L)) - e.s))
                throw new InvalidDataException("FAT chain uses a crypto sector outside the SYSTEM partition");
            return extents;
        }
        byte[] ReadAt2(long po, int n) => ReadAt(po, n);

        // read-modify-write of whole crypto sectors; returns the number of sectors written
        public int Write(List<(long s, long l)> ext, byte[] data, List<long> blocks)
        {
            cacheSec = -1;
            var secs = new SortedDictionary<long, byte[]>();
            foreach (var b in blocks)
                foreach (var (po0, fo0, n0) in Map(ext, b, Math.Min(Blk, data.Length - b)))
                {
                    long po = po0, fo = fo0, n = n0;
                    while (n > 0)
                    {
                        long sec = po & ~(Blk - 1L);
                        if (!secs.TryGetValue(sec, out var buf))
                        {
                            if (sec + Blk > size) throw new InvalidDataException("crypto sector lies past the partition end");
                            buf = new byte[Blk]; xts.Read(sec, buf).ThrowIfFailure(); secs[sec] = buf;
                        }
                        int inS = (int)(po - sec), take = (int)Math.Min(n, Blk - inS);
                        data.AsSpan((int)fo, take).CopyTo(buf.AsSpan(inS));
                        po += take; fo += take; n -= take;
                    }
                }
            foreach (var kv in secs) xts.Write(kv.Key, kv.Value).ThrowIfFailure();
            xts.Flush().ThrowIfFailure();
            return secs.Count;
        }
    }

    static void WriteBlocks(FileStream fs, byte[] data, List<long> blocks)
    {
        foreach (var b in blocks) { fs.Position = b; fs.Write(data, (int)b, (int)Math.Min(Blk, data.Length - b)); }
        fs.Flush(true);
    }

    // Hash the same buffer we write. Flush once per completed part.
    static string HashPart(string src, string dst, ByteProgress progress)
    {
        string id = Path.GetFileNameWithoutExtension(Path.GetDirectoryName(src));
        using var i = new FileStream(src, FileMode.Open, FileAccess.Read, FileShare.Read, 1, FileOptions.SequentialScan);
        using var o = dst == null ? null : new FileStream(dst, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1);
        using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var buffer = System.Buffers.ArrayPool<byte>.Shared.Rent(4 << 20);
        try
        {
            int n;
            while ((n = i.Read(buffer)) != 0)
            {
                sha.AppendData(buffer, 0, n);
                o?.Write(buffer, 0, n);
                progress?.Add(id, n);
            }
            o?.Flush(true);
            return Convert.ToHexString(sha.GetHashAndReset());
        }
        finally { System.Buffers.ArrayPool<byte>.Shared.Return(buffer); }
    }

    internal static void CopyNca(string work, string folder, string[] parts, JsonElement stage, ByteProgress progress = null)
    {
        if (Directory.Exists(folder)) throw new InvalidDataException("NCA folder already exists: " + folder);
        Directory.CreateDirectory(folder);
        var copied = new List<string>();
        var hashes = stage.GetProperty("image_hashes");
        foreach (string part in parts)
        {
            string path = Path.GetRelativePath(work, part).Replace('\\', '/');
            string dst = Path.Combine(folder, Path.GetFileName(part));
            string hash = HashPart(part, dst, progress);
            copied.Add(dst);
            if (hashes.TryGetProperty(path, out var saved) && saved.GetString() == hash) continue;
            foreach (string file in copied) File.Delete(file);
            DeleteEmpty(folder);
            throw new InvalidDataException("missing or mismatched staged hash: " + path);
        }
    }

    const int Edge = 4 << 20;

    // Bytes that the quick check reads from one part: the whole part up to 8 MiB, else its first and last 4 MiB.
    internal static long QuickBytes(long length) => Math.Min(length, 2L * Edge);

    static bool ReadAtLeast(SafeFileHandle file, Span<byte> buffer, long offset, int need)
    {
        int got = 0;
        while (got < need)
        {
            int n = RandomAccess.Read(file, buffer[got..], offset + got);
            if (n == 0) return false;
            got += n;
        }
        return true;
    }

    // Quick NCA check: part count, exact part sizes and the edges of every part, byte for byte against the staged parts.
    // The card side is opened with FILE_FLAG_NO_BUFFERING, so the bytes come from the device and not from the Windows cache.
    internal static bool QuickOk(string folder, string[] parts, string id, ByteProgress progress)
    {
        if (Directory.GetFileSystemEntries(folder).Length != parts.Length) return false;
        var raw = GC.AllocateUninitializedArray<byte>(Edge + 8192, pinned: true);
        int pad = (int)((4096 - ((long)Marshal.UnsafeAddrOfPinnedArrayElement(raw, 0) & 4095)) & 4095);
        var expected = new byte[Edge];
        foreach (string part in parts)
        {
            string dst = Path.Combine(folder, Path.GetFileName(part));
            if (!File.Exists(dst)) return false;
            using var staged = File.OpenHandle(part, FileMode.Open, FileAccess.Read, FileShare.Read, FileOptions.SequentialScan);
            using var card = File.OpenHandle(dst, FileMode.Open, FileAccess.Read, FileShare.Read, (FileOptions)0x20000000);
            Platform.DropCache(card);
            long length = RandomAccess.GetLength(staged);
            if (RandomAccess.GetLength(card) != length) return false;
            long second = Math.Max(Edge, length - Edge);
            foreach (var (start, count) in new[] { (0L, (int)Math.Min(length, Edge)), (second, (int)Math.Max(0, length - second)) })
            {
                if (count == 0) continue;
                int head = (int)(start & 4095), need = head + count;
                var buffer = raw.AsSpan(pad, (need + 4095) & ~4095);
                if (!ReadAtLeast(card, buffer, start - head, need) || !ReadAtLeast(staged, expected.AsSpan(0, count), start, count)) return false;
                if (!buffer.Slice(head, count).SequenceEqual(expected.AsSpan(0, count))) return false;
                progress?.Add(id, count);
            }
        }
        return true;
    }

    // DiscUtils locates the save. The bounded walker supplies the extents used for writes.
    record FatInfo(long First, long Size, long Cluster);
    static FatInfo GetFatInfo(Probe p, string name)
    {
        var fat = p.Fat("SYSTEM");
        string path = "\\save\\" + name;
        return new FatInfo(fat.PathToClusters(path).First().Offset, fat.GetFileLength(path), fat.ClusterSize);
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    static extern bool MoveFileExW(string source, string destination, uint flags);

    void SaveManifest() => SaveManifest(ManifestPath, M);

    internal static void SaveManifest(string path, Dictionary<string, object> state)
    {
        string tmp = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            using (var stream = new FileStream(tmp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                JsonSerializer.Serialize(stream, state, new JsonSerializerOptions { WriteIndented = true });
                stream.Flush(true);
            }
            const uint MOVEFILE_REPLACE_EXISTING = 1, MOVEFILE_WRITE_THROUGH = 8;
            if (!OperatingSystem.IsWindows()) Platform.ReplaceDurably(tmp, path);
            else if (!MoveFileExW(tmp, path, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
        }
        finally { File.Delete(tmp); }
    }

    // known: hashes of NCA parts that were computed already; those parts are not read again (a 38 GB game took minutes per
    // pass, and the card waited). CopyNca compares every part with its hash while it writes, before any database changes.
    internal static Dictionary<string, string> ImageHashes(string work, bool report = false, IReadOnlyDictionary<string, string> known = null)
    {
        var hashes = new Dictionary<string, string>();
        var parts = new List<string>();
        foreach (string side in new[] { "before", "after" })
        {
            string root = Path.Combine(work, side);
            CheckTree(root);
            foreach (string path in Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories))
            {
                if (Regex.IsMatch(Path.GetFileName(Path.GetDirectoryName(path)), @"\A[0-9a-f]{32}\.nca\z"))
                {
                    string key = Path.GetRelativePath(work, path).Replace('\\', '/');
                    if (known != null && known.TryGetValue(key, out var hash)) hashes.Add(key, hash);
                    else parts.Add(path);
                }
                else hashes.Add(Path.GetRelativePath(work, path).Replace('\\', '/'), Sha(path));
            }
        }
        var progress = report ? new ByteProgress("check", parts.Sum(p => new FileInfo(p).Length)) : null;
        foreach (string part in parts)
            hashes.Add(Path.GetRelativePath(work, part).Replace('\\', '/'), HashPart(part, null, progress));
        progress?.Finish();
        return hashes;
    }

    // trustParts: the caller copies the NCA parts with CopyNca, which checks their hashes. Every other image is hashed here.
    internal static void VerifyImages(string work, JsonElement stage, bool report = false, bool trustParts = false)
    {
        if (!stage.TryGetProperty("image_hashes", out var hashes) || hashes.ValueKind != JsonValueKind.Object)
            throw new InvalidDataException("missing staged image hashes; run stage again");
        var actual = ImageHashes(work, report, trustParts ? hashes.EnumerateObject().ToDictionary(p => p.Name, p => p.Value.GetString()) : null);
        foreach (var (path, hash) in actual)
            if (!hashes.TryGetProperty(path, out var saved) || saved.GetString() != hash)
                throw new InvalidDataException("missing or mismatched staged hash: " + path);
        if (actual.Count != hashes.EnumerateObject().Count())
            throw new InvalidDataException("a staged image is missing");
    }

    HashSet<string> CheckSeed(Probe p, out LibHac.Common.Keys.KeySet keys)
    {
        keys = p.TargetKeys();
        Stage.ReadContents(Path.Combine(work, "before", "sdroot"), keys);
        return Stage.ReadContents(Path.Combine(work, "after", "sdroot"), keys).Select(c => c.ContentId).ToHashSet();
    }

    internal sealed record StagedSave(byte[] before, byte[] after, string beforeHash, string afterHash, List<long> changed);
    internal StagedSave LoadSave(string name, JsonElement stage)
    {
        string WorkFile(string which) => name == S124 ? Work124(which) : WorkNand(which, name);
        byte[] Load(string which, out string hash)
        {
            string file = WorkFile(which);
            var bytes = File.ReadAllBytes(file);
            hash = Sha(bytes);
            string path = Path.GetRelativePath(work, file).Replace('\\', '/');
            if (!stage.GetProperty("image_hashes").TryGetProperty(path, out var saved) || saved.GetString() != hash)
                throw new InvalidDataException("missing or mismatched staged hash: " + path);
            return bytes;
        }
        var before = Load("before", out string beforeHash);
        var after = Load("after", out string afterHash);
        return new StagedSave(before, after, beforeHash, afterHash, Changed(before, after));
    }

    internal static void CheckManifest(JsonElement root, Dictionary<string, StagedSave> saves)
    {
        var blocks = root.GetProperty("changed_blocks");
        var hashes = root.GetProperty("save_hashes");
        if (blocks.EnumerateObject().Count() != saves.Count || hashes.EnumerateObject().Count() != saves.Count)
            throw new InvalidDataException("manifest save list does not match staged saves");
        foreach (var (name, save) in saves)
        {
            var hash = hashes.GetProperty(name);
            if (hash.GetProperty("before").GetString() != save.beforeHash ||
                hash.GetProperty("after").GetString() != save.afterHash ||
                !save.changed.SequenceEqual(blocks.GetProperty(name).EnumerateArray().Select(o => o.GetInt64())))
                throw new InvalidDataException($"save {name}: staged images differ from the manifest");
        }
    }

    static byte[] ReadFile(FileStream file)
    {
        var bytes = new byte[file.Length];
        file.Position = 0;
        file.ReadExactly(bytes);
        return bytes;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    static extern bool GetDiskFreeSpaceW(string root, out uint sectors, out uint bytes, out uint free, out uint total);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    static extern bool GetDiskFreeSpaceExW(string path, out ulong available, IntPtr total, IntPtr free);

    internal static long RequiredSpace(IEnumerable<long> lengths, int directories, long cluster)
    {
        if (cluster <= 0) throw new InvalidDataException("invalid target cluster size");
        checked
        {
            long needed = (64L << 20) + directories * cluster;
            foreach (long size in lengths) needed += ((size + cluster - 1) / cluster) * cluster;
            return needed;
        }
    }

    internal static (ulong available, long cluster) CardSpace(string directory)
    {
        if (!OperatingSystem.IsWindows()) return Platform.Space(directory);
        string path = Path.TrimEndingDirectorySeparator(directory) + Path.DirectorySeparatorChar;
        if (!GetDiskFreeSpaceW(Path.GetPathRoot(path), out uint sectors, out uint bytes, out _, out _) ||
            !GetDiskFreeSpaceExW(path, out ulong available, IntPtr.Zero, IntPtr.Zero))
            throw new IOException("cannot read target free space: " + new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error()).Message);
        return (available, checked((long)sectors * bytes));
    }

    internal static void CheckSpace(string directory, IEnumerable<long> lengths, int directories)
    {
        var (available, cluster) = CardSpace(directory);
        long needed = RequiredSpace(lengths, directories, cluster);
        if (available < (ulong)needed) throw new InvalidDataException($"not enough free space: need {needed} bytes including 64 MiB margin");
    }

    // ---- apply -------------------------------------------------------------------------------------------------

    public int Run(bool confirm, bool quick = false)
    {
        if (!confirm) throw new ArgumentException("refusing to write: --confirm-write is required");
        using var targetLock = LockTarget(sd);
        Probe.CheckOut(sd, work);
        CheckTree(Path.Combine(work, "apply-verify"));
        string reportPath = Path.Combine(work, "stage-report.json");
        CheckPath(reportPath);
        using var stageFile = new FileStream(reportPath, FileMode.Open, FileAccess.Read, FileShare.None);
        using var report = JsonDocument.Parse(stageFile);
        var stage = report.RootElement;
        if (!stage.TryGetProperty("all_ok", out var ok) || ok.ValueKind != JsonValueKind.True)
            throw new ArgumentException("stage-report.json does not say all_ok: true; run stage again");
        VerifyImages(work, stage, report: true, trustParts: true);
        if (stage.TryGetProperty("nothing_to_do", out var nothing) && nothing.ValueKind == JsonValueKind.True)
        {
            var target = Open();
            try
            {
                CheckSeed(target, out _);
                var dependencies = stage.GetProperty("store_hashes");
                const string index = "8000000000000040";
                using var file = target.FatFile("SYSTEM", "\\save\\" + index);
                if (Sha(Card124) != dependencies.GetProperty(S124).GetString() ||
                    Convert.ToHexString(SHA256.HashData(file)) != dependencies.GetProperty(index).GetString())
                    throw new InvalidDataException("target changed since stage; run stage again");
            }
            finally { target.CloseNand(); }
            Log("nothing to apply: every title was already installed");
            return 0;
        }

        var p = Open();
        var saves = new Dictionary<string, StagedSave>();
        var fat = new Dictionary<string, FatInfo>();
        TargetIdentity identity;
        bool finished = false;
        bool purged = false;
        string previousRun = null;
        try
        {
            CheckWritePaths(p);
            identity = Identity();
            foreach (var name in StagedNand().Append(S124)) saves.Add(name, LoadSave(name, stage));
            // save 121 (internal memory database) is part of a run only when titles move there
            foreach (var name in SaveNames.Where(n => n != Stage.UserDb || stage.GetProperty("store_hashes").TryGetProperty(n, out _)))
                fat.Add(name, GetFatInfo(p, name));
            if (File.Exists(ManifestPath))
            {
                using var document = JsonDocument.Parse(File.ReadAllText(ManifestPath));
                var previous = document.RootElement;
                if (!HasState(previous, "restored"))
                {
                    CheckIdentity(previous);
                    previousRun = RunName(previous);
                    finished = HasState(previous, "finished");
                    CheckManifest(previous, saves);
                    if (!finished || HasState(previous, "restoring")) throw new InvalidDataException("an earlier apply did not finish; run restore first");
                    purged = previous.GetProperty("trash_moves").EnumerateArray()
                        .Concat(previous.GetProperty("replaced").EnumerateArray())
                        .Any(move => !Directory.Exists(move.GetProperty("to").GetString()));
                }
            }
        }
        finally { p.CloseNand(); }

        string runId = DateTime.UtcNow.ToString("yyyyMMdd-HHmmss") + "-" + Guid.NewGuid().ToString("N");
        string run = Path.Combine(TrashRoot, runId);
        string pending = Path.Combine(run, "PENDING");
        CheckPath(pending);
        if (Directory.Exists(run) || File.Exists(run)) throw new InvalidDataException("trash run path already exists");
        var trashCandidates = new Dictionary<string, (string bucket, string from)>();
        if (stage.TryGetProperty("remove", out var remove))
            foreach (var entry in remove.GetProperty("trash").EnumerateArray())
            {
                string bucket = entry.GetProperty("dir").GetString(), id = entry.GetProperty("id").GetString();
                string from = NcaPath(Reg, bucket, id);
                if (!trashCandidates.TryAdd(id, (bucket, from)) && trashCandidates[id].bucket != bucket)
                    throw new InvalidDataException("conflicting trash buckets for NCA " + id);
            }

        var referenced = CheckSeed(p, out var targetKeys);
        var (_, cardContent) = Probe.OpenSd(tgt.FsRoot, targetKeys);
        var storedHashes = new Dictionary<string, string>();
        bool NcaOk(string bucket, string id, bool reuse, ByteProgress progress = null)
        {
            try
            {
                using var f = Probe.OpenRead(cardContent, $"/registered/{bucket}/{id}.nca");
                using var bytes = new FileStorage(f).AsStream(FileAccess.Read);
                return VerifyNca.Check(bytes, id, stored: storedHashes[id], reuse: reuse, progress: progress).matches;
            }
            catch (Exception e)
            {
                Console.Error.WriteLine($"NCA {NcaPath(Reg, bucket, id)}: read error: {Probe.Err(e)}");
                throw new InvalidDataException("cannot verify existing NCA folder", e);
            }
        }

        string srcReg = Path.Combine(work, "after", "sdroot", "Nintendo", "Contents", "registered");
        CheckPath(srcReg);
        var staged = new HashSet<string>(StringComparer.Ordinal);
        var sizes = new Dictionary<string, long>();
        foreach (var entry in stage.GetProperty("ncas").GetProperty("written").EnumerateArray())
        {
            string relative = entry.GetProperty("path").GetString();
            var parts = relative?.Split('/');
            if (parts == null || parts.Length != 4 || parts[0] != "" || parts[1] != "registered" ||
                !parts[3].EndsWith(".nca", StringComparison.Ordinal))
                throw new InvalidDataException("invalid NCA path in the stage report");
            storedHashes.Add(parts[3][..^4], StoredHash(entry));
            sizes.Add(parts[3][..^4], entry.GetProperty("Size").GetInt64());
            if (!staged.Add(NcaPath(Reg, parts[2], parts[3][..^4])))
                throw new InvalidDataException("duplicate staged NCA in the stage report");
        }
        var folders = new Dictionary<string, (string bucket, string folder, string source)>();
        var existing = new Dictionary<string, bool>();
        foreach (var bucketPath in Directory.EnumerateDirectories(srcReg).Order(StringComparer.Ordinal))
        {
            string bucket = Path.GetFileName(bucketPath);
            if (!Regex.IsMatch(bucket, @"\A[0-9A-F]{8}\z")) throw new InvalidDataException("invalid staged NCA bucket");
            CheckPath(bucketPath);
            foreach (var source in Directory.EnumerateDirectories(bucketPath).Order(StringComparer.Ordinal))
            {
                string name = Path.GetFileName(source);
                if (!name.EndsWith(".nca", StringComparison.Ordinal)) throw new InvalidDataException("invalid staged NCA folder name");
                string id = name[..^4];
                string folder = NcaPath(Reg, bucket, id);
                if (!staged.Remove(folder)) throw new InvalidDataException("staged NCA folder is absent from the stage report");
                CheckPath(source);
                CheckTree(folder);
                if (File.Exists(Path.GetDirectoryName(folder))) throw new InvalidDataException("NCA bucket path is a file");
                if (File.Exists(folder)) throw new InvalidDataException("expected an NCA directory at " + folder);
                if (!folders.TryAdd(id, (bucket, folder, source)))
                    throw new InvalidDataException("duplicate staged content ID in the stage report");
                if (Directory.Exists(folder)) existing.Add(id, NcaOk(bucket, id, true));
            }
        }
        if (staged.Count != 0) throw new InvalidDataException("stage report lists missing NCA folders");
        var plan = PlanNcas(folders.Keys.ToHashSet(), referenced, trashCandidates.Keys, existing);
        var moves = new List<TrashMove>();
        foreach (var id in plan.trash)
        {
            var (bucket, from) = trashCandidates[id];
            CheckTree(from);
            if (File.Exists(from)) throw new InvalidDataException("expected an NCA directory at " + from);
            if (Directory.Exists(from))
                moves.Add(new TrashMove(from, NcaPath(Path.Combine(run, "registered"), bucket, id)));
        }

        var copies = new List<(string bucket, string id, string folder, string[] parts, Replacement replacement)>();
        var reused = new List<string>();
        var lengths = new List<long>();
        foreach (var (id, (bucket, folder, source)) in folders)
        {
            if (plan.reuse.Contains(id))
            {
                reused.Add(folder);
                Log("present and valid, reused: " + folder);
                continue;
            }
            var parts = Directory.GetFiles(source);
            if (parts.Length == 0 || Directory.EnumerateDirectories(source).Any())
                throw new InvalidDataException("invalid staged NCA folder layout");
            foreach (var part in parts)
            {
                CheckPath(part);
                CheckPath(Path.Combine(folder, Path.GetFileName(part)));
                lengths.Add(new FileInfo(part).Length);
            }
            var replacement = plan.replace.Contains(id)
                ? new Replacement(folder, NcaPath(Path.Combine(run, "registered"), bucket, id))
                : null;
            copies.Add((bucket, id, folder, parts, replacement));
        }

        using var card = new FileStream(Card124, FileMode.Open, FileAccess.ReadWrite, FileShare.Read);
        using var nand = new Nand(p);
        var extents = new Dictionary<string, List<(long s, long l)>>();
        var hashes = new Dictionary<string, string> { [S124] = Sha(ReadFile(card)) };
        foreach (var (name, info) in fat)
        {
            var chain = nand.Chain(info.First, info.Size);
            if ((saves.TryGetValue(name, out var stagedSave) && info.Size != stagedSave.before.Length) ||
                chain.Sum(e => e.l) - info.Size >= info.Cluster)
                throw new InvalidDataException($"save {name}: FAT chain size differs from the staged size");
            if (stagedSave != null) extents[name] = chain;
            hashes[name] = Sha(nand.Read(chain, info.Size));
            Log($"save {name}: {chain.Count} extent(s), cluster {info.Cluster}, size {info.Size}");
        }
        var stores = stage.GetProperty("store_hashes");
        foreach (var (name, hash) in hashes)
        {
            string original = stores.GetProperty(name).GetString();
            if ((saves.TryGetValue(name, out var save) && save.beforeHash != original) ||
                hash != (finished && save != null ? save.afterHash : original))
                throw new InvalidDataException($"target or snapshot differs from the staged store {name}; restore or stage again");
        }
        if (finished)
        {
            if (copies.Count != 0 || moves.Count != 0)
                throw new InvalidDataException("a finished manifest exists but the target NCA folders differ from the applied state");
            card.Dispose();
            nand.Dispose();
            string previousPending = Path.Combine(TrashRoot, previousRun, "PENDING");
            CheckPath(previousPending);
            if (File.Exists(previousPending))
            {
                int result = VerifyApplied();
                if (result != 0) return result;
                File.Delete(previousPending);
            }
            Log("already applied: the target equals work\\after and the manifest is complete");
            if (purged) Log("rollback is no longer available: replaced folders were purged");
            return 0;
        }
        // titles moving to internal memory: their NCAs are copied into the USER partition before any database changes
        var userCopies = !stage.TryGetProperty("move", out var move0) ? new() : move0.GetProperty("ncas").EnumerateArray()
            .Select(e => (id: e.GetProperty("id").GetString(), dir: e.GetProperty("dir").GetString(), size: e.GetProperty("size").GetInt64())).ToList();
        foreach (var c in userCopies)
            if (!Regex.IsMatch(c.id, @"\A[0-9a-f]{32}\z") || !Regex.IsMatch(c.dir, @"\A[0-9A-F]{8}\z"))
                throw new InvalidDataException("invalid NCA in the move list");
        long userBytes = userCopies.Sum(c => c.size);
        var writing = new ByteProgress("write", lengths.Sum() + userBytes);
        var verifying = new ByteProgress("verify", userBytes + (quick
            ? copies.Sum(c => c.parts.Sum(part => QuickBytes(new FileInfo(part).Length)))
            : copies.Sum(c => sizes[c.id])));
        // One NCA directory per copy, plus each new bucket and the trash hierarchy.
        int directories = copies.Count + copies.Select(c => c.bucket).Distinct()
            .Count(bucket => !Directory.Exists(Path.Combine(Reg, bucket)));
        var trashBuckets = moves.Select(m => Path.GetDirectoryName(m.to))
            .Concat(copies.Where(c => c.replacement != null).Select(c => Path.GetDirectoryName(c.replacement.to))).Distinct().Count();
        if (trashBuckets > 0)
        {
            directories += trashBuckets + 2 + (Directory.Exists(TrashRoot) ? 0 : 1);
            lengths.Add(1); // PENDING
        }
        CheckSpace(tgt.NintendoDir, lengths, directories);
        if (userCopies.Count > 0)
        {
            using var check = new NandUserFs(p, nand.Files, write: false);
            if (userCopies.Any(c => check.Fat.FileExists(NandUserFs.NcaFile(c.dir, c.id))))
                throw new InvalidDataException("internal memory already has an NCA of this move; restore or stage again");
            if (check.Free() - userBytes < Stage.UserReserve) throw new InvalidDataException("not enough free internal memory");
        }

        var saveBlocks = saves.Select(x => (x.Key, x.Value.changed.Count)).ToList();
        steps = moves.Count + copies.Count + copies.Count(c => c.replacement != null) + (copies.Count > 0 ? 1 : 0)
            + saveBlocks.Count(s => s.Count > 0) + 1 + userCopies.Count + (userCopies.Count > 0 ? 1 : 0);
        foreach (var line in ApplyPlanLines(copies.Count, copies.Sum(c => c.parts.Length), copies.Sum(c => c.parts.Sum(part => new FileInfo(part).Length)),
            reused.Count, moves.Count, copies.Count(c => c.replacement != null), saveBlocks, steps)) Emit(line);
        Platform.RequireAttributes(sd);   // before the first write, not after gigabytes of copying

        var createdBuckets = new List<string>();
        var createdNcas = new List<string>();
        var replaced = new List<Replacement>();
        M = new()
        {
            ["started"] = DateTime.UtcNow.ToString("o"), ["run_id"] = runId, ["target_root"] = sd,
            ["target_identity"] = identity, ["nintendo_dir"] = tgt.NintendoDir,
            ["nca_verify"] = quick ? "quick" : "full", ["trash_moves"] = moves, ["replaced"] = replaced,
            ["created_folders"] = createdBuckets, ["created_nca_dirs"] = createdNcas, ["reused_nca_dirs"] = reused,
            ["changed_blocks"] = saves.ToDictionary(x => x.Key, x => x.Value.changed),
            ["save_hashes"] = saves.ToDictionary(x => x.Key, x => new { before = x.Value.beforeHash, after = x.Value.afterHash }),
            ["nand_ncas"] = userCopies.Select(c => NandUserFs.NcaFile(c.dir, c.id)).ToList()
        };
        SaveManifest();

        if (userCopies.Count > 0)
        {
            var written = new Dictionary<string, string>();
            using (var user = new NandUserFs(p, nand.Files, write: true))
            {
                foreach (var c in userCopies)
                {
                    Step("copying to internal memory", $"{c.id}.nca ({Size(c.size)})");
                    using var f = Probe.OpenRead(cardContent, $"/registered/{c.dir}/{c.id}.nca");
                    var nax = new FileStorage(f);
                    using var source = nax.AsStream(FileAccess.Read);
                    written[c.id] = user.Add(NandUserFs.NcaFile(c.dir, c.id), source, c.size, writing, c.id);
                    // the card copy goes to the trash later, so it must be intact: its hash is the content id, or every section verifies
                    if (written[c.id].StartsWith(c.id, StringComparison.OrdinalIgnoreCase)) continue;
                    source.Position = 0;
                    if (!VerifyNca.Check(source, c.id, keys: targetKeys).matches && NcaHashes.VerifySections(targetKeys, nax).Item1 != NcaHashes.SectionCheck.Valid)
                        throw new InvalidDataException($"NCA {c.id[..8]}... on the card is damaged (hash mismatch); restore, then reinstall this title");
                }
                user.Commit(nand.Files);
            }
            // a fresh read-only mount reads every copy back before any database changes
            Step("verifying internal memory", $"{userCopies.Count} NCA file(s)");
            using (var user = new NandUserFs(p, nand.Files, write: false))
                foreach (var c in userCopies)
                    if (user.Hash(NandUserFs.NcaFile(c.dir, c.id), verifying, c.id) != written[c.id])
                        throw new InvalidDataException("internal memory read-back did not match: " + c.id);
        }

        if (moves.Count > 0 || copies.Any(x => x.replacement != null))
        {
            MarkPending(pending);
        }
        void MoveToTrash(string from, string to)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(to));
            Directory.Move(from, to);
            Log("moved to trash: " + from);
        }
        foreach (var move in moves) { Step("moving to trash", move.from); MoveToTrash(move.from, move.to); }
        Platform.SyncVolume(sd);   // the manifest is durable at once, so the moves it describes must be too
        foreach (var copy in copies)
        {
            if (copy.replacement is { } replacement)
            {
                replaced.Add(replacement);
                SaveManifest();
                Log($"replacing {replacement.from}: SHA-256 does not match the content ID");
                Step("replacing (moving old copy to trash)", replacement.from);
                MoveToTrash(replacement.from, replacement.to);
                Platform.SyncVolume(sd);   // before the manifest says there is a new folder here
            }
            Step("writing", $"{copy.id}.nca ({Size(copy.parts.Sum(part => new FileInfo(part).Length))}, {copy.parts.Length} part(s)) to {copy.folder}");
            string bucket = Path.GetDirectoryName(copy.folder);
            if (!Directory.Exists(bucket))
            {
                createdBuckets.Add(bucket);
                SaveManifest();
                Directory.CreateDirectory(bucket);
            }
            if (copy.replacement != null) copy.replacement.new_folder_created = true;
            else createdNcas.Add(copy.folder);
            SaveManifest();
            CopyNca(work, copy.folder, copy.parts, stage, writing);
            Platform.SetArchive(copy.folder);
            Log("copied " + copy.folder);
        }
        writing.Finish();
        if (copies.Count > 0) Step(quick ? "verifying (quick)" : "verifying (full read-back)", $"{copies.Count} NCA folder(s)");
        foreach (var copy in copies)
        {
            if (quick ? !QuickOk(copy.folder, copy.parts, copy.id, verifying) : !NcaOk(copy.bucket, copy.id, false, verifying))
                throw new InvalidDataException(quick ? "NCA quick check did not match the staged parts" : "NCA read-back did not match its content ID");
        }
        verifying.Finish();
        Log($"NCAs: {reused.Count} reused, {copies.Count} copied, {moves.Count + replaced.Count} moved to trash{(quick ? " (quick check)" : "")}");

        Platform.SyncVolume(sd);   // the NCA folders are on the card before any database names them
        if (saves[S124].changed.Count > 0) Step("writing save", $"{S124} ({saves[S124].changed.Count} block(s))");
        WriteBlocks(card, saves[S124].after, saves[S124].changed);
        card.Dispose();
        var sectors = new Dictionary<string, int>();
        foreach (var (name, chain) in extents)
        {
            var save = saves[name];
            if (save.changed.Count > 0) Step("writing save", $"{name} ({save.changed.Count} block(s))");
            sectors[name] = nand.Write(chain, save.after, save.changed);
            Log($"save {name}: {save.changed.Count} changed block(s), {sectors[name]} crypto sector(s) written");
        }
        nand.Dispose();
        M["crypto_sectors_written"] = sectors;

        Step("checking", "the card against the staged result");
        int rc = VerifyApplied();
        if (rc != 0) return rc;
        Platform.SyncVolume(sd);
        M["finished"] = DateTime.UtcNow.ToString("o");
        SaveManifest();
        if (File.Exists(pending)) File.Delete(pending);
        Log("Done. Use Safely remove to eject the card.");
        return 0;
    }

    int VerifyApplied()
    {
        Check("after");
        int rc = new Probe(sd, Path.Combine(work, "apply-verify"), keysDir).Run();
        Log("probe on target: " + (rc == 0 ? "all steps ok" : "verification failed"));
        return rc;
    }

    // target saves equal work\<which>; SYSTEM and USER mount
    void Check(string which)
    {
        var p = Open();
        try
        {
            var keys = p.TargetKeys();
            foreach (var n in StagedNand())
            {
                using var s = p.FatFile("SYSTEM", "\\save\\" + n);
                if (Convert.ToHexString(SHA256.HashData(s)) != Sha(WorkNand(which, n))) throw new InvalidDataException($"save {n} does not equal work\\{which}");
                s.Position = 0;
                using var storage = new StreamStorage(s, true);
                Stage.HeaderState(storage, keys, null).RequireValid(which == "after");
            }
            var (sdSaves, _) = Probe.OpenSd(tgt.FsRoot, keys);
            using var file = Probe.OpenRead(sdSaves, "/8000000000000124");
            Stage.HeaderState(new FileStorage(file), keys, keys.SeedUniqueSaveMacKey.DataRo.ToArray()).RequireValid(which == "after");
            if (Sha(Card124) != Sha(Work124(which))) throw new InvalidDataException($"save 124 does not equal work\\{which}");
            p.Fat("SYSTEM"); p.Fat("USER");
        }
        finally { p.CloseNand(); }
        Log($"verified: target saves equal work\\{which}; SYSTEM and USER mount");
    }

    // ---- restore -----------------------------------------------------------------------------------------------

    static bool IsPartPrefix(FileInfo file, string staged)
    {
        CheckPath(staged);
        if (!File.Exists(staged)) return false;
        using var source = File.OpenRead(staged);
        using var copy = file.OpenRead();
        if (copy.Length > source.Length) return false;
        byte[] actual = new byte[65536], expected = new byte[65536];
        int count;
        while ((count = copy.Read(actual)) != 0)
        {
            source.ReadExactly(expected, 0, count);
            if (!actual.AsSpan(0, count).SequenceEqual(expected.AsSpan(0, count))) return false;
        }
        return true;
    }

    static string StoredHash(JsonElement entry)
    {
        if (!entry.TryGetProperty("stored_sha256", out var value)) return null; // older reports
        string hash = value.GetString();
        if (hash == null || !Regex.IsMatch(hash, @"\A[0-9a-fA-F]{64}\z"))
            throw new InvalidDataException("invalid stored_sha256 in stage report");
        return hash;
    }

    internal void RemoveCreatedNca(string folder, string run, JsonElement stage, LibHac.Fs.Fsa.IFileSystem content = null)
    {
        string bucket = Path.GetFileName(Path.GetDirectoryName(folder)), name = Path.GetFileName(folder);
        string relative = $"/registered/{bucket}/{name}";
        var files = new DirectoryInfo(folder).GetFiles();
        bool MatchesStage()
        {
            if (!stage.TryGetProperty("ncas", out var ncas) || !ncas.TryGetProperty("written", out var written) ||
                !stage.TryGetProperty("image_hashes", out var hashes)) return false;
            var entry = written.EnumerateArray().FirstOrDefault(e => e.GetProperty("path").GetString() == relative);
            if (entry.ValueKind == JsonValueKind.Undefined || Directory.EnumerateDirectories(folder).Any()) return false;
            string prefix = "after/sdroot/Nintendo/Contents" + relative + "/";
            bool complete = files.Length == entry.GetProperty("parts").GetInt32() &&
                files.Sum(f => f.Length) == entry.GetProperty("Physical").GetInt64();
            foreach (var file in files)
            {
                string path = prefix + file.Name;
                if (!hashes.TryGetProperty(path, out var hash)) return false;
                if (complete ? Sha(file.FullName) != hash.GetString() : !IsPartPrefix(file, Path.Combine(work, path)))
                    return false;
            }
            // without the attribute (power loss, a failed set) it cannot be opened as one file; the part hashes already match
            if (complete && StoredHash(entry) is string stored && Platform.IsArchive(folder))
            {
                if (content == null) return false;
                using var f = Probe.OpenRead(content, relative);
                using var bytes = new FileStorage(f).AsStream(FileAccess.Read);
                return VerifyNca.Check(bytes, name[..^4], stored: stored, reuse: false).matches;
            }
            return true;
        }

        if (MatchesStage())
        {
            foreach (var file in files) file.Delete();
            Directory.Delete(folder);
            return;
        }
        string destination = Path.Combine(run, "foreign", bucket, name);
        if (Directory.Exists(destination) || File.Exists(destination)) destination += "." + Guid.NewGuid().ToString("N");
        CheckPath(destination);
        Directory.CreateDirectory(Path.GetDirectoryName(destination));
        Directory.Move(folder, destination);
        Log("preserved foreign NCA folder: " + destination);
    }

    static void MarkPending(string pending)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(pending));
        using var marker = new FileStream(pending, FileMode.OpenOrCreate, FileAccess.Write, FileShare.None);
        marker.WriteByte(1);
        marker.Flush(true);
    }

    internal static void RestorePending(string pending, string manifest, Dictionary<string, object> state, Action restore)
    {
        MarkPending(pending);
        state["restoring"] = true;
        SaveManifest(manifest, state);
        restore();
        state.Remove("restoring");
        state["restored"] = DateTime.UtcNow.ToString("o");
        SaveManifest(manifest, state);
        File.Delete(pending);
    }

    // dryRun (--plan): print the PLAN lines only. It opens the card files read-only, takes no lock and writes nothing.
    public int Restore(bool confirm, bool force = false, bool dryRun = false)
    {
        if (!confirm && !dryRun) throw new ArgumentException("refusing to write: --confirm-write is required");
        using var targetLock = dryRun ? null : LockTarget(sd);
        Probe.CheckOut(sd, work);
        CheckPath(work);
        CheckPath(ManifestPath);
        string reportPath = Path.Combine(work, "stage-report.json");
        CheckPath(reportPath);
        if (!File.Exists(ManifestPath)) throw new ArgumentException("no manifest for this target: " + ManifestPath);
        using var stageFile = new FileStream(reportPath, FileMode.Open, FileAccess.Read, FileShare.None);
        using var report = JsonDocument.Parse(stageFile);
        string json = File.ReadAllText(ManifestPath);
        M = JsonSerializer.Deserialize<Dictionary<string, object>>(json);
        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;
        if (!SamePath(root.GetProperty("target_root").GetString(), sd))
            throw new InvalidDataException("manifest was made for another target path");
        var saves = StagedNand().Append(S124).ToDictionary(n => n, n => LoadSave(n, report.RootElement));
        CheckManifest(root, saves);

        var p = Open();
        var fat = new Dictionary<string, FatInfo>();
        LibHac.Common.Keys.KeySet restoreKeys;
        try
        {
            CheckWritePaths(p);
            CheckIdentity(root);
            CheckSeed(p, out restoreKeys);
            foreach (var name in saves.Keys.Where(n => n != S124)) fat.Add(name, GetFatInfo(p, name));
        }
        finally { p.CloseNand(); }

        var (_, restoreContent) = Probe.OpenSd(tgt.FsRoot, restoreKeys);
        string run = Path.Combine(TrashRoot, RunName(root));
        string pending = Path.Combine(run, "PENDING");
        CheckPath(pending);
        var returning = root.TryGetProperty("returning_replacements", out var returningPaths)
            ? returningPaths.Deserialize<HashSet<string>>() : new HashSet<string>();
        M["returning_replacements"] = returning;
        var back = new List<(TrashMove move, bool deleteNew, bool replacement)>();
        var originals = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var cleanup = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { run, Path.Combine(run, "registered") };
        void PlanMove(TrashMove move, bool replacement, bool created)
        {
            string original = ManifestNcaPath(Reg, move.from);
            string bucket = Path.GetFileName(Path.GetDirectoryName(original));
            string id = Path.GetFileName(original)[..^4];
            string trash = NcaPath(Path.Combine(run, "registered"), bucket, id);
            if (!SamePath(trash, move.to) || !originals.Add(original))
                throw new InvalidDataException("manifest has an invalid or duplicate trash move");
            CheckTree(original);
            CheckTree(trash);
            if (File.Exists(original) || File.Exists(trash))
                throw new InvalidDataException("trash move path is occupied by a file");
            (bool deleteNew, bool moveBack) action;
            try { action = PlanMoveBack(Directory.Exists(original), Directory.Exists(trash), created, returning.Contains(original)); }
            catch (InvalidDataException e) { throw new InvalidDataException(original + ": " + e.Message); }
            if (action.moveBack) back.Add((new TrashMove(original, trash), action.deleteNew, replacement));
            cleanup.Add(Path.GetDirectoryName(trash));
        }
        foreach (var move in root.GetProperty("trash_moves").Deserialize<List<TrashMove>>()) PlanMove(move, false, false);
        foreach (var replacement in root.GetProperty("replaced").Deserialize<List<Replacement>>())
            PlanMove(new TrashMove(replacement.from, replacement.to), true, replacement.new_folder_created);

        var createdNcas = root.GetProperty("created_nca_dirs").Deserialize<List<string>>()
            .Select(path => ManifestNcaPath(Reg, path)).ToList();
        foreach (var path in createdNcas)
        {
            if (originals.Contains(path)) throw new InvalidDataException("a new NCA path overlaps a trash move");
            CheckTree(path);
        }
        var userNcas = root.TryGetProperty("nand_ncas", out var userList) ? userList.Deserialize<List<string>>() : new List<string>();
        if (userNcas.Any(path => !Regex.IsMatch(path, @"\AContents\\registered\\[0-9A-F]{8}\\[0-9a-f]{32}\.nca\z")))
            throw new InvalidDataException("manifest has an invalid internal memory path");
        var createdBuckets = root.GetProperty("created_folders").Deserialize<List<string>>();
        foreach (var path in createdBuckets)
        {
            string bucket = Path.GetFileName(path);
            if (!Regex.IsMatch(bucket, @"\A[0-9A-F]{8}\z") || !SamePath(path, Path.Combine(Reg, bucket)))
                throw new InvalidDataException("manifest has an invalid registered bucket path");
            CheckPath(path);
        }

        if (HasState(root, "restored"))
        {
            if (back.Count != 0) throw new InvalidDataException("a restored manifest still has folders to return");
            if (!dryRun && File.Exists(pending)) File.Delete(pending);
            if (dryRun) foreach (var line in RestorePlanLines(0, 0, 0, 0, 0, [], 0)) Emit(line);
            Log("already restored");
            return 0;
        }

        // What restore deletes (the NCA folders this apply created) and what it puts back from the trash.
        var deletions = back.Where(b => b.deleteNew).Select(b => b.move.from)
            .Concat(createdNcas.Where(Directory.Exists)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var treeSizes = deletions.ToDictionary(d => d, Tree, StringComparer.OrdinalIgnoreCase);
        long deleteTotal = treeSizes.Values.Sum(t => t.bytes);

        using (var nand = new Nand(p, dryRun))
        using (var card = new FileStream(Card124, FileMode.Open, dryRun ? FileAccess.Read : FileAccess.ReadWrite,
            dryRun ? FileShare.ReadWrite : FileShare.Read))
        {
            var plans = new Dictionary<string, List<long>>();
            var extents = new Dictionary<string, List<(long s, long l)>>();
            foreach (var (name, save) in saves)
            {
                byte[] current;
                if (name == S124) current = ReadFile(card);
                else
                {
                    var info = fat[name];
                    var chain = nand.Chain(info.First, info.Size);
                    extents[name] = chain;
                    current = nand.Read(chain, info.Size);
                }
                var plan = PlanRestore(current, save.before, save.after, save.changed, force);
                if (!plan.ok)
                    throw new InvalidDataException(plan.nNeither > 0 && !force
                        ? $"save {name}: a listed block matches neither before nor after; use --force to overwrite it"
                        : $"save {name}: an unlisted block differs from before or the save size changed; restore refused");
                plans[name] = plan.write;
            }
            steps = plans.Count(x => x.Value.Count > 0) + deletions.Count + back.Count + 1;
            foreach (var line in RestorePlanLines(deletions.Count, treeSizes.Values.Sum(t => t.files), deleteTotal,
                back.Count(b => !b.replacement), back.Count(b => b.replacement),
                plans.Select(x => (x.Key, x.Value.Count)), steps)) Emit(line);
            if (dryRun) return 0;
            long deleted = 0;
            void Deleted(string path)
            {
                Step("deleting", $"{path} ({Size(treeSizes[path].bytes)})");
                RemoveCreatedNca(path, run, report.RootElement, restoreContent);
                deleted += treeSizes[path].bytes;
                if (deleteTotal > 0) Emit($"BYTES {deleted}/{deleteTotal}");
            }
            RestorePending(pending, ManifestPath, M, () =>
            {
                foreach (var (name, write) in plans)
                {
                    if (write.Count == 0) continue;
                    Step("restoring save", $"{name} ({write.Count} block(s))");
                    Log($"save {name}: restoring {write.Count} block(s)");
                    if (name == S124) WriteBlocks(card, saves[name].before, write);
                    else nand.Write(extents[name], saves[name].before, write);
                }
                // copies into internal memory go after the databases that pointed at them are back
                if (userNcas.Count > 0)
                {
                    using var user = new NandUserFs(p, nand.Files, write: true);
                    foreach (string path in userNcas)
                        if (user.Fat.FileExists(path)) user.Fat.DeleteFile(path);
                    user.Commit(nand.Files);
                }
                nand.Dispose();
                card.Dispose();

                foreach (var (move, deleteNew, replacement) in back)
                {
                    if (deleteNew) Deleted(move.from);
                    if (replacement && returning.Add(move.from)) SaveManifest();
                    Step("moving back from trash", move.from);
                    Directory.CreateDirectory(Path.GetDirectoryName(move.from));
                    Directory.Move(move.to, move.from);
                    Log("moved back from trash: " + move.from);
                }
                foreach (var path in createdNcas)
                    if (Directory.Exists(path)) Deleted(path);
                foreach (var path in createdBuckets)
                    DeleteEmpty(path);
                Platform.SyncVolume(sd);   // the moves are on the card before the manifest says restored

                Step("checking", "the card against the saved before-state");
                Check("before");
            });
        }
        foreach (var path in cleanup.OrderByDescending(x => x.Length)) DeleteEmpty(path);
        DeleteEmpty(TrashRoot);
        Log("Done. Use Safely remove to eject the card.");
        return 0;
    }

    static string ManifestNcaPath(string root, string path)
    {
        string filename = Path.GetFileName(path);
        if (!filename.EndsWith(".nca", StringComparison.Ordinal)) throw new InvalidDataException("invalid manifest NCA path");
        string expected = NcaPath(root, Path.GetFileName(Path.GetDirectoryName(path)), filename[..^4]);
        if (!string.Equals(path, expected, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("manifest NCA path is outside registered or is not canonical");
        return expected;
    }

    static void DeleteEmpty(string path)
    {
        if (Directory.Exists(path) && !Directory.EnumerateFileSystemEntries(path).Any()) Directory.Delete(path);
    }

    public int PurgeTrash(bool confirm)
    {
        using var targetLock = LockTarget(sd);
        var p = Open();
        p.CloseNand();
        string trash = Path.GetFullPath(TrashRoot);
        RequireWithin(sd, trash);
        if (!SamePath(Path.GetDirectoryName(trash), emuDir) || Path.GetFileName(trash) != "nxsd-trash")
            throw new InvalidDataException("unexpected trash path");
        return PurgeRuns(trash, confirm, ManifestPath);
    }

    internal static int PurgeRuns(string trash, bool confirm, string manifest = null)
    {
        if (File.Exists(manifest))
        {
            using var doc = JsonDocument.Parse(File.ReadAllText(manifest));
            if (HasState(doc.RootElement, "restoring"))
                throw new InvalidDataException("trash run is pending; restore or finish first");
        }
        CheckTree(trash);
        if (!Directory.Exists(trash)) { Log("no trash folder: " + trash); return 0; }
        foreach (var run in Directory.EnumerateDirectories(trash))
        {
            string pending = Path.Combine(run, "PENDING");
            if (File.Exists(pending) || Directory.Exists(pending))
                throw new InvalidDataException("trash run is pending; restore or finish first");
        }
        var files = new List<FileInfo>();
        var directories = new List<string>();
        void Collect(DirectoryInfo dir)
        {
            files.AddRange(dir.EnumerateFiles());
            foreach (var child in dir.EnumerateDirectories())
                if (child.Name.Equals("foreign", StringComparison.OrdinalIgnoreCase))
                    Log("keeping foreign folder: " + child.FullName);
                else Collect(child);
            directories.Add(dir.FullName);
        }
        Collect(new DirectoryInfo(trash));
        Log($"{trash}: {files.Count} file(s), {files.Sum(f => f.Length)} bytes");
        if (!confirm) throw new ArgumentException("refusing to delete: --confirm-write is required");
        foreach (var file in files) file.Delete();
        foreach (string dir in directories) DeleteEmpty(dir);
        if (!Directory.Exists(trash)) Log("deleted " + trash);
        return 0;
    }

    // ---- pending: does the card, not the work folder, need a restore? Read-only, no lock. ----
    // Last output line: PENDING none | stale <why> | clean <why> | needs-restore <why>
    internal static (string kind, string why) ClassifyPending(JsonElement m, Func<string> staleWhy,
        Func<string, string> saveHash, Func<string, bool> dirExists)
    {
        if (HasState(m, "restored") || (HasState(m, "finished") && !HasState(m, "restoring"))) return ("none", "");
        var hashes = new Dictionary<string, string>();
        string Hash(string name) => hashes.TryGetValue(name, out var h) ? h : hashes[name] = saveHash(name);
        bool Matches(JsonProperty s, string k) => string.Equals(Hash(s.Name), s.Value.GetProperty(k).GetString(), StringComparison.OrdinalIgnoreCase);
        // The identity (ini hash, volume serial, Nintendo folder) can change on the same emuMMC (ini edited, card re-read):
        // a save that still equals this manifest's before or after image proves it is this emuMMC, so the card state decides.
        if (staleWhy() is { } stale && !m.GetProperty("save_hashes").EnumerateObject().Any(s => Matches(s, "before") || Matches(s, "after")))
            return ("stale", stale);
        var bad = new List<string>();
        bool allBefore = true, allAfter = true;
        void Item(string what, bool before, bool after)
        {
            allBefore &= before; allAfter &= after;
            if (!before && !after) bad.Add(what);
        }
        foreach (var s in m.GetProperty("save_hashes").EnumerateObject())
            Item($"save {s.Name} matches neither the before nor the after image", Matches(s, "before"), Matches(s, "after"));
        if (m.TryGetProperty("created_nca_dirs", out var created))
            foreach (var path in created.EnumerateArray().Select(x => x.GetString()))
                Item("", !dirExists(path), dirExists(path));   // present or absent is always before or after; a partly copied folder shows as a mix
        foreach (var key in new[] { "trash_moves", "replaced" })
            if (m.TryGetProperty(key, out var list))
                foreach (var e in list.EnumerateArray())
                {
                    string from = e.GetProperty("from").GetString(), to = e.GetProperty("to").GetString();
                    bool f = dirExists(from), t = dirExists(to);
                    // trash move: before = at home, after = in trash. replaced: the new folder sits at home in both; only the trash copy differs.
                    if (key == "trash_moves") Item($"NCA folder {from}: neither at home nor in trash", f && !t, !f && t);
                    else Item($"NCA folder {from}: replacement state unclear", f && !t, f && t);
                }
        // unfinished move: only a restore removes the copies that may be in internal memory
        if (!allAfter && m.TryGetProperty("nand_ncas", out var userNcas) && userNcas.GetArrayLength() > 0)
            return ("needs-restore", "an unfinished move may have left files in internal memory");
        if (allBefore) return ("clean", "the card equals the state before the apply");
        if (allAfter) return ("clean", "the card equals the state after the apply");
        bad.RemoveAll(string.IsNullOrEmpty);
        return ("needs-restore", bad.Count == 0 ? "some items are in the before state and others in the after state"
            : string.Join("; ", bad.Take(3)) + (bad.Count > 3 ? $" (+{bad.Count - 3} more)" : ""));
    }

    public int Pending()
    {
        var (kind, why, _) = ClassifyCard();
        Console.WriteLine(kind == "none" ? "PENDING none" : $"PENDING {kind} {why}");
        return 0;
    }

    // dismiss: close a harmless leftover so apply and Empty trash work again. It repeats the classification itself.
    // none: nothing. stale, clean: the manifest is renamed aside (never deleted); clean also removes the PENDING marker of this run only.
    // needs-restore: refused (exit 3). Rollback data (work\before) is kept.
    public int Dismiss(bool confirm)
    {
        if (!confirm) throw new ArgumentException("refusing to write: --confirm-write is required");
        using var targetLock = LockTarget(sd);
        var (kind, why, runId) = ClassifyCard();
        if (kind == "needs-restore") { Console.WriteLine($"DISMISS refused needs-restore {why}"); return 3; }
        if (kind == "none") { Console.WriteLine("DISMISS none"); return 0; }
        CloseLeftover(ManifestPath, TrashRoot, runId, kind == "clean");
        Console.WriteLine(kind == "stale" ? "DISMISS stale" : $"DISMISS clean {(why.Contains("state before") ? "before" : "after")}");
        return 0;
    }

    // The aside name must not match "apply-manifest-*.json": stage and the app treat every such file as rollback data.
    internal static string DismissedPath(string manifestPath, string runId) =>
        Path.Combine(Path.GetDirectoryName(manifestPath), "dismissed-" + Path.GetFileNameWithoutExtension(manifestPath) + "-" + runId + ".json");

    internal static void CloseLeftover(string manifestPath, string trashRoot, string runId, bool removeMarker)
    {
        // The manifest goes first: if the marker cannot be removed afterwards, Empty trash still refuses (fail closed).
        string aside = DismissedPath(manifestPath, runId);
        CheckPath(aside);
        File.Move(manifestPath, aside);   // never overwrites
        if (removeMarker)
        {
            string marker = Path.Combine(trashRoot, runId, "PENDING");   // this run only, this one file only
            CheckPath(marker);
            if (File.Exists(marker)) File.Delete(marker);
        }
    }

    (string kind, string why, string runId) ClassifyCard()
    {
        string kind, why, runId = null;
        if (!File.Exists(ManifestPath)) (kind, why) = ("none", "");
        else
        {
            using var doc = JsonDocument.Parse(File.ReadAllText(ManifestPath));
            var root = doc.RootElement;
            Probe p = null;
            try
            {
                (kind, why) = ClassifyPending(root, () =>
                {
                    if (!File.Exists(Path.Combine(sd, "emuMMC", "emummc.ini"))) return "the card has no emuMMC (emummc.ini is missing)";
                    string other = root.TryGetProperty("target_identity", out var id) && id.Deserialize<TargetIdentity>() == Identity()
                        ? null : "the manifest belongs to another emuMMC (ini hash or volume serial differs)";
                    try { p = Open(); }   // also when the identity differs: then the saves decide
                    catch (InvalidDataException e) when (e.Message.StartsWith("no emuMMC Nintendo folder")) { return "the card has no emuMMC Nintendo folder"; }
                    catch (Exception) when (other != null) { return other; }   // another emuMMC that cannot be opened: nothing of this manifest is checkable here
                    if (other != null) return other;
                    return SamePath(root.GetProperty("nintendo_dir").GetString(), tgt.NintendoDir) ? null : "the manifest belongs to another emuMMC (Nintendo folder differs)";
                }, name =>
                {
                    if (p == null) return null;   // no emuMMC on this card: nothing of this manifest is here
                    if (name == S124) return File.Exists(Card124) ? Sha(Card124) : null;
                    try
                    {
                        using var s = p.FatFile("SYSTEM", "\\save\\" + name);
                        return Convert.ToHexString(SHA256.HashData(s));
                    }
                    catch (FileNotFoundException) { return null; }   // matches neither image
                }, Directory.Exists);
            }
            finally { p?.CloseNand(); }
            if (kind is "stale" or "clean") runId = RunName(root);
        }
        return (kind, why, runId);
    }

    // read-only: does the target still equal work\before?
    public int CheckTarget()
    {
        using var doc = JsonDocument.Parse(File.ReadAllText(Path.Combine(work, "stage-report.json")));
        VerifyImages(work, doc.RootElement);
        var p = Open();
        try
        {
            CheckSeed(p, out _);
            Log($"save_124 equals work\\before: {Sha(Card124) == Sha(Work124("before"))}");
            foreach (var n in StagedNand())
            {
                using var s = p.FatFile("SYSTEM", "\\save\\" + n);
                Log($"save {n} (decrypted) equals work\\before: {Convert.ToHexString(SHA256.HashData(s)) == Sha(WorkNand("before", n))}");
            }
        }
        finally { p.CloseNand(); }
        return 0;
    }

    // ---- test helper: leaves save 40 in a mixed state. Only for a folder named 'fakecard'. ----
    public int BreakHalf(bool confirm)
    {
        if (!confirm) throw new ArgumentException("refusing to write: --confirm-write is required");
        if (!string.Equals(Path.GetFileName(Path.TrimEndingDirectorySeparator(sd)), "fakecard", StringComparison.OrdinalIgnoreCase)) throw new ArgumentException("break-half works only on a folder named 'fakecard'");
        try { if (new DriveInfo(Path.GetPathRoot(sd)).DriveType == DriveType.Removable) throw new ArgumentException("break-half refuses a removable drive"); }
        catch (ArgumentException e) when (e.Message.Contains("removable")) { throw; }
        catch (ArgumentException) { }
        { var q = Open(); try { using var s = q.FatFile("SYSTEM", "\\save\\8000000000000040"); if (Convert.ToHexString(SHA256.HashData(s)) != Sha(WorkNand("after", "8000000000000040"))) throw new ArgumentException("break-half needs the target in the 'after' state"); } finally { q.CloseNand(); } }
        using var doc = JsonDocument.Parse(File.ReadAllText(ManifestPath));
        const string n = "8000000000000040";
        var list = doc.RootElement.GetProperty("changed_blocks").GetProperty(n).EnumerateArray().Select(x => x.GetInt64()).ToList();
        var half = list.Where((_, i) => i % 2 == 0).ToList();
        var p = Open(); FatInfo f;
        try { CheckSeed(p, out _); f = GetFatInfo(p, n); } finally { p.CloseNand(); }
        using var nand = new Nand(p);
        nand.Write(nand.Chain(f.First, f.Size), File.ReadAllBytes(WorkNand("before", n)), half);
        Log($"break-half: wrote 'before' into {half.Count} of {list.Count} listed blocks of save {n}");
        return 0;
    }
}
