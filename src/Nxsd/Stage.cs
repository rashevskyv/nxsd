using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using LibHac.Common;
using LibHac.Common.Keys;
using LibHac.Fs;
using LibHac.Fs.Fsa;
using LibHac.FsSystem;
using LibHac.Tools.FsSystem;
using LibHac.Tools.FsSystem.NcaUtils;
using Path = System.IO.Path;

namespace Nxsd;

// Offline install pipeline. Writes only below --work. The SD card is only read.
// Implemented so far: S1 snapshot, S2 NSP parsing, S3 NCA files, S4 meta conversion.
public partial class Stage
{
    internal sealed record NcaItem
    {
        public string Name, IdHex, Role, RightsId;
        public long Size;
        public bool NeedsTicket;
        public NcaContentType ContentType;
        public byte Generation;
    }
    internal sealed class Title
    {
        public string Path, MetaName; public IFileSystem Pfs;
        public byte[] MetaId; public long MetaSize; public Cnmt Cnmt; public Dictionary<string, byte[]> Tickets; public bool HasCert;
        public MetaKey Key; public byte[] Value; public bool Skip;
        public MetaKey PlanKey => new(Cnmt.Id, Cnmt.Version, Cnmt.Type, Cnmt.InstallType);
        public readonly List<NcaItem> Ncas = new();
        public string Name => System.IO.Path.GetFileName(Path);
    }

    readonly string sd, work;
    readonly List<string> nsps;
    readonly Dictionary<string, object> R = new();
    readonly List<(string step, string status, string note)> steps = new();
    Probe probe; KeySet ks; Probe.Target tgt;
    readonly List<Title> titles = new();
    string Before => Path.Combine(work, "before");
    string After => Path.Combine(work, "after");

    readonly string keysDir;
    public const string Marker = ".nxsd-work";

    readonly List<ulong> removes;
    public Stage(string sd, string work, List<string> nsps, string keysDir = null, List<ulong> removes = null, string prestaged = null)
    { this.sd = Path.GetFullPath(sd); this.work = Path.GetFullPath(work); this.nsps = nsps; this.keysDir = keysDir; this.removes = removes ?? new(); this.prestaged = prestaged == null ? null : Path.GetFullPath(prestaged); }

    void Step(string name, Func<string> body)
    {
        string status = "ok", note;
        try { note = body(); }
        catch (Skipped s) { status = "skipped"; note = Probe.Err(s); }
        catch (Exception e) { status = "failed"; note = Probe.Err(e); R[name + "_error"] = note; }
        steps.Add((name, status, note));
        Console.WriteLine($"[{status}] {name}: {note}");
    }

    static string Lower(byte[] b) => Parsers.Hex(b);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    static extern SafeFileHandle CreateFileW(string path, uint access, FileShare share, IntPtr security,
        FileMode mode, uint flags, IntPtr template);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    static extern uint GetFinalPathNameByHandleW(SafeFileHandle handle, StringBuilder path, uint size, uint flags);

    static string FinalPath(string path)
    {
        path = Path.TrimEndingDirectorySeparator(path);
        string parent = Path.GetDirectoryName(path);
        if (!OperatingSystem.IsWindows())
        {
            if (parent == null) return path;
            var dir = new DirectoryInfo(Path.Combine(FinalPath(parent), Path.GetFileName(path)));
            return dir.LinkTarget == null ? dir.FullName : dir.ResolveLinkTarget(true).FullName;
        }
        // Opening the deepest existing directory resolves parent junctions and short names together.
        const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000;
        using var handle = CreateFileW(path, 0, FileShare.ReadWrite | FileShare.Delete, IntPtr.Zero,
            FileMode.Open, FILE_FLAG_BACKUP_SEMANTICS, IntPtr.Zero);
        if (handle.IsInvalid)
        {
            int error = Marshal.GetLastWin32Error();
            if (parent != null && error is 2 or 3) return Path.Combine(FinalPath(parent), Path.GetFileName(path));
            throw new System.ComponentModel.Win32Exception(error);
        }
        var result = new StringBuilder(32768);
        uint length = GetFinalPathNameByHandleW(handle, result, (uint)result.Capacity, 0);
        if (length == 0 || length >= result.Capacity) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
        return result.ToString();
    }

    public int Run(bool discardRollback = false)
    {
        try { return RunStage(discardRollback); }
        finally { ClosePackages(); }
    }

    void ClosePackages()
    {
        foreach (var resource in packages.AsEnumerable().Reverse()) resource.Dispose();
        packages.Clear();
    }

    readonly List<IDisposable> packages = new();

    int RunStage(bool discardRollback)
    {
        string realSd = FinalPath(sd), realWork = FinalPath(work);
        Probe.CheckOut(sd, work);
        Probe.CheckOut(realSd, realWork);
        if (Probe.Within(work, sd) || Probe.Within(realWork, realSd)) throw new ArgumentException("the SD root is inside the work folder");
        Apply.CheckPath(work);
        if (!string.Equals(Path.GetFileName(work.TrimEnd('\\', '/')), "work", StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("--work must be a folder named 'work' (it is wiped and recreated)");
        foreach (var n in nsps)
            if (Probe.Within(work, n)) throw new ArgumentException($"'{n}' is inside the work folder, which would be wiped");
        if (prestaged != null)
        {
            string realPre = FinalPath(prestaged);
            if (Probe.Within(work, prestaged) || Probe.Within(realWork, realPre) || Probe.Within(prestaged, work) || Probe.Within(realPre, realWork) ||
                string.Equals(Path.TrimEndingDirectorySeparator(realPre), Path.TrimEndingDirectorySeparator(realWork), StringComparison.OrdinalIgnoreCase))
                throw new ArgumentException("--prestaged and --work must not contain each other");
            Probe.CheckOut(sd, prestaged);
            foreach (var n in nsps)
                if (Probe.Within(prestaged, n)) throw new ArgumentException($"'{n}' is inside the prestage folder, which is removed");
        }
        Step("S0 card setup", () =>
        {
            probe = new Probe(sd, work, keysDir);
            probe.Setup(true);
            tgt = probe.targets.FirstOrDefault(t => t.Label == "emuMMC") ?? throw new InvalidDataException("no emuMMC Nintendo folder");
            ks = probe.TargetKeys();
            return "keys, targets, NAND and SD seed ready";
        });
        if (steps[0].status != "ok") return 1;
        var packagesReport = new List<object>(); R["nsp"] = packagesReport;
        if (nsps.Count > 0)
        {
            try
            {
                ReadPackages(packagesReport);
                LoadPrestage();
                // NCAs that are adopted by rename need no room again
                long required = checked(titles.SelectMany(t => t.Ncas).DistinctBy(n => n.IdHex)
                    .Where(n => prestage == null || !prestage.TryGetValue(n.IdHex, out var w) || w.Size != n.Size).Sum(n => n.Size) + (64L << 20));
                string root = Path.GetPathRoot(work);
                long free = new DriveInfo(root).AvailableFreeSpace;
                if (free < required)
                    throw new IOException($"not enough space on {root} for stage: need {required} bytes including 64 MiB reserve, available {free}");
            }
            catch (Exception e)
            {
                Console.WriteLine("[failed] S2 parse NSP: " + Probe.Err(e));
                return 1;
            }
        }
        if (Directory.Exists(work))
        {
            if (!File.Exists(Path.Combine(work, Marker))) throw new ArgumentException($"'{work}' exists but has no {Marker} marker; refusing to wipe a folder this tool did not create");
            if (!discardRollback)
                foreach (var path in Directory.EnumerateFiles(work, "apply-manifest-*.json"))
                {
                    using var manifest = JsonDocument.Parse(File.ReadAllText(path));
                    var state = manifest.RootElement;
                    if (!Apply.HasState(state, "restored") &&
                        (Apply.HasState(state, "started") || Apply.HasState(state, "finished")))
                        throw new ArgumentException("work contains rollback data; run restore or pass --discard-rollback");
                }
            Directory.Delete(work, true);
        }
        Directory.CreateDirectory(work);
        File.WriteAllText(Path.Combine(work, Marker), "created by nxsd stage\n");

        // the first step that is not ok stops the run
        var rest = new (string, Func<string>)[] { ("S1 snapshot", Snapshot), ("S2 parse NSP", ParseNsps), ("S3 NCA files", WriteNcas), ("S4 meta conversion", ConvertMeta),
            ("S5 content meta db", InsertMeta), ("S6 app records", AppRecords), ("S6b version stores", VersionStores), ("S7 tickets", TicketsStep), ("S8 verify", Verify) };
        foreach (var (name, body) in rest)
        {
            if (steps.Any(s => s.status != "ok")) { steps.Add((name, "not run", "an earlier step did not succeed")); continue; }
            // S0..S2 ran and every title was already installed
            if (titles.Count == 0 && rplans.Count == 0 && Moves.Count == 0 && steps.Count >= 3) { R["nothing_to_do"] = true; steps.Add((name, "ok", "nothing to install")); RemovePrestage(); continue; }
            Step(name, body);
        }

        // e1 holds plaintext title keys: if it was copied but not changed, remove both copies
        string e1b = Path.Combine(Before, "nand", "80000000000000e1"), e1a = Path.Combine(After, "nand", "80000000000000e1");
        if (File.Exists(e1b) && File.Exists(e1a) && File.ReadAllBytes(e1b).AsSpan().SequenceEqual(File.ReadAllBytes(e1a))) { File.Delete(e1b); File.Delete(e1a); R["e1_staged"] = false; }

        if (steps.All(s => s.status == "ok"))
        {
            R["image_hashes"] = Apply.ImageHashes(work, known: partHashes);
            R["store_hashes"] = storeHashes;
        }

        Console.WriteLine();
        Console.WriteLine("step                 | status  | note");
        foreach (var (s, st, n) in steps) Console.WriteLine($"{s,-20} | {st,-7} | {n}");
        bool allOk = steps.All(s => s.status == "ok");
        R["all_ok"] = allOk;
        R["steps"] = steps.Select(s => new { s.step, s.status, s.note }).ToList();
        File.WriteAllText(Path.Combine(work, "stage-report.json"), JsonSerializer.Serialize(R, new JsonSerializerOptions { WriteIndented = true }));
        Console.WriteLine("work size: " + DirSize(work) / 1024 / 1024 + " MiB");
        return allOk ? 0 : 1;
    }

    static long DirSize(string d) => new DirectoryInfo(d).EnumerateFiles("*", SearchOption.AllDirectories).Sum(f => f.Length);

    static void CopyOut(Stream src, string dest)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(dest));
        using var o = File.Create(dest);
        src.CopyTo(o);
    }

    // ---- S1 ------------------------------------------------------------------------------------------------------

    readonly Dictionary<string, string> storeHashes = new();

    StreamStorage ReadStore(string name)
    {
        var file = probe.FatFile("SYSTEM", "\\save\\" + name);
        var st = new StreamStorage(file, false);
        try
        {
            storeHashes[name] = Convert.ToHexString(SHA256.HashData(file));
            file.Position = 0;
            HeaderState(st, ks, null).RequireValid(false);
            return st;
        }
        catch { st.Dispose(); throw; }
    }

    string Snapshot()
    {
        var d = new Dictionary<string, object>(); R["snapshot"] = d;
        string card124 = Path.Combine(tgt.NintendoDir, "save", "8000000000000124");
        if (!File.Exists(card124)) throw new InvalidDataException("card save 8000000000000124 is not a plain file: " + card124);
        foreach (var x in new[] { Before, After })
        {
            using (var s = new FileStream(card124, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                CopyOut(s, Path.Combine(x, "sdroot", "Nintendo", "save", "8000000000000124"));
            using (var s = probe.FatFile("SYSTEM", "\\save\\8000000000000040")) CopyOut(s, Path.Combine(x, "nand", "8000000000000040"));   // e1 (plaintext title keys) only when a ticket must be written
            if (Moves.Count > 0)
                using (var s = probe.FatFile("SYSTEM", "\\save\\" + UserDb)) CopyOut(s, Path.Combine(x, "nand", UserDb));
        }
        // the copy must equal the card file
        string Sha(string p) { using var f = new FileStream(p, FileMode.Open, FileAccess.Read, FileShare.ReadWrite); return Convert.ToHexString(SHA256.HashData(f)); }
        string cardSha = Sha(card124);
        d["save_124_copy_equals_card"] = Sha(Path.Combine(Before, "sdroot", "Nintendo", "save", "8000000000000124")) == cardSha
                                         && Sha(Path.Combine(After, "sdroot", "Nintendo", "save", "8000000000000124")) == cardSha;
        if (!(bool)d["save_124_copy_equals_card"]) throw new InvalidDataException("copy of save 124 differs from the card file");

        storeHashes["save_124"] = cardSha;
        const string index = "8000000000000040";
        storeHashes[index] = Sha(Path.Combine(Before, "nand", index));
        if (storeHashes[index] != Sha(Path.Combine(After, "nand", index)))
            throw new InvalidDataException("index changed during snapshot");
        if (Moves.Count > 0) storeHashes[UserDb] = Sha(Path.Combine(Before, "nand", UserDb));

        // header A (0x0) and header B (0x4000): equal? (decides how S5 treats the second copy)
        var (axs, _) = Probe.OpenSd(Path.Combine(Before, "sdroot"), ks);
        using (var f = Probe.OpenRead(axs, "/8000000000000124"))
        {
            var header = HeaderState(new FileStorage(f), ks, ks.SeedUniqueSaveMacKey.DataRo.ToArray());
            d["save_124_header_A_equals_B"] = header.a_equals_b;
            header.RequireValid(false);
        }
        using (var st = new LocalStorage(Path.Combine(Before, "nand", "8000000000000040"), FileAccess.Read))
        {
            var header = HeaderState(st, ks, null);
            d["save_8000000000000040_header_A_equals_B"] = header.a_equals_b;
            header.RequireValid(false);
        }
        return "copied 124 (NAX0, relative layout kept) and 40 to before/ and after/; copy equals card file; header A==B: "
               + string.Join(", ", d.Where(p => p.Key.EndsWith("A_equals_B")).Select(p => $"{p.Key.Split('_')[1]}={p.Value}"));
    }

    // ---- S2 ------------------------------------------------------------------------------------------------------

    void ReadPackages(List<object> list)
    {
        foreach (var path in nsps)
        {
            var storage = new LocalStorage(path, FileAccess.Read);
            packages.Add(storage);
            var pfs = Package.Open(storage, ks);
            packages.Add(pfs);
            ReadTitles(path, pfs, ks, titles, list);
        }
    }

    static void ReadTitles(string path, IFileSystem pfs, KeySet ks, List<Title> titles, List<object> list = null)
    {
            bool inspect = list == null;
            var files = Probe.Ls(pfs, "/");
            var tiks = new Dictionary<string, byte[]>();
            foreach (var f in files.Where(f => f.Name.EndsWith(".tik", StringComparison.OrdinalIgnoreCase)))
            {
                if (f.Size is < 0x2c0 or > 0x400) throw new InvalidDataException("invalid ticket size");
                AddTicket(tiks, Probe.ReadAll(pfs, "/" + f.Name));
            }
            foreach (var ticket in tiks.Values)
                if (ticket[0x281] == 0)
                    ks.ExternalKeySet.Add(new RightsId(Tickets.RightsId(ticket)), new LibHac.Spl.AccessKey(ticket.AsSpan(0x180, 16)));
            bool hasCert = files.Any(f => f.Name.EndsWith(".cert", StringComparison.OrdinalIgnoreCase));
            var all = new Dictionary<string, NcaItem>();
            foreach (var f in files.Where(f => Regex.IsMatch(f.Name,
                         @"\A[0-9a-f]{32}(\.cnmt)?\.nc[az]\z", RegexOptions.IgnoreCase)))
            {
                using var file = Probe.OpenRead(pfs, "/" + f.Name);
                if (inspect && ks.HeaderKey.IsZeros()) throw new InvalidDataException("header_key");
                using var storage = new FileStorage(file);
                var header = new LibHac.Tools.FsSystem.NcaUtils.NcaHeader(ks, storage);
                if (inspect) CheckKeys(ks, header);
                string id = f.Name[..32].ToLowerInvariant();
                if (!all.TryAdd(id, new NcaItem
                {
                    Name = f.Name, IdHex = id, Size = header.NcaSize, ContentType = header.ContentType, Generation = header.KeyGeneration,
                    NeedsTicket = header.HasRightsId, RightsId = header.HasRightsId ? Lower(header.RightsId.ToArray()) : null
                })) throw new InvalidDataException("duplicate NCA content ID in package");
            }
            var metas = all.Values.Where(n => n.ContentType == NcaContentType.Meta).ToList();
            if (metas.Count == 0) throw new InvalidDataException(Path.GetFileName(path) + ": no .cnmt.nca");
            foreach (var mfile in metas)
            {
                var t = new Title { Path = path, Pfs = pfs, MetaName = mfile.Name, Tickets = tiks, HasCert = hasCert };
                t.MetaId = Convert.FromHexString(mfile.IdHex);
                t.MetaSize = mfile.Size;
                if (t.MetaSize is < 0xc00 or > (32 << 20)) throw new InvalidDataException("invalid meta NCA size");
                var meta = new byte[t.MetaSize];
                WithSource(t, mfile, src => src.CopyTo((off, chunk) => chunk.CopyTo(meta.AsMemory((int)off))));
                using var image = new MemoryStorage(meta);
                t.Cnmt = Cnmt.Parse(VerifyMeta.ReadCnmt(ks, image));
                if (t.Cnmt.Type is >= 1 and <= 5) continue;
                // this title's NCAs: its meta NCA and every non-delta CNMT content, present in the NSP with the same size
                var wanted = t.Cnmt.Contents.Where(c => c.Type != Cnmt.DeltaFragment).ToDictionary(c => Lower(c.Id), c => c.Size);
                t.Ncas.Add(mfile with { Role = "meta" });
                foreach (var (id, size) in wanted)
                {
                    if (!all.TryGetValue(id, out var n)) throw new InvalidDataException($"{t.Name}: content {id} is not in the NSP");
                    if (n.Size != size) throw new InvalidDataException($"{t.Name}: content {n.IdHex} size {n.Size} differs from CNMT {size}");
                    if (id != mfile.IdHex) t.Ncas.Add(n with { Role = "content" });
                }
                if (t.Ncas.Any(n => n.NeedsTicket && !tiks.ContainsKey(n.RightsId)))
                    throw new InvalidDataException($"{t.Name}: the NSP is missing a required ticket");
                titles.Add(t);
                list?.Add(new
                {
                    file = t.Name, meta = t.MetaName, title_id = t.Cnmt.Id.ToString("x16"), version = t.Cnmt.Version, type = "0x" + t.Cnmt.Type.ToString("x2"), install_type = t.Cnmt.InstallType,
                    ext_header_size = t.Cnmt.ExtSize, contents = t.Cnmt.Contents.Select(c => new { id = Lower(c.Id), c.Size, type = c.Type }).ToList(), meta_infos_hex = t.Cnmt.MetaInfos.Select(Lower).ToList(),
                    has_tik = t.Tickets.Count != 0, has_cert = t.HasCert,
                    ncas = t.Ncas.Select(n => new { n.Name, n.Size, n.Role, ContentType = n.ContentType.ToString(), standard_crypto = !n.NeedsTicket }).ToList()
                });
            }
    }

    static void WithSource(Title t, NcaItem n, Action<NcaSource> use)
    {
        using var file = Probe.OpenRead(t.Pfs, "/" + n.Name);
        using var src = new FileStorage(file).AsStream(FileAccess.Read);
        try { use(new NcaSource(src, n.Size)); }
        catch (EndOfStreamException e) { throw new InvalidDataException($"{n.Name}: truncated NCA or NCZ header", e); }
    }

    string ParseNsps()
    {
        foreach (var t in titles)
        {
            string cnmt = Path.Combine(Directory.CreateDirectory(Path.Combine(work, "cnmt")).FullName, t.MetaName[..32] + ".cnmt");
            if (!File.Exists(cnmt)) File.WriteAllBytes(cnmt, t.Cnmt.Raw);   // the first file in the input order wins
        }
        PlanRemove();
        PlanMoveToNand();
        Plan();
        // The keys of the titles that are used replace everything that ReadTitles added from skipped titles.
        UseKeys(ks, NeededTickets());
        return string.Join("; ", Moves.Select(a => $"move {a:x16} to internal memory").Concat(rplans.Select(r => $"remove {r.App:x16}: {r.Keys.Count(removedKeys.Contains)} database keys to remove")).Concat(titles.Select(t => $"{t.Cnmt.Id:x16} v{t.Cnmt.Version} type 0x{t.Cnmt.Type:x2}: {t.Ncas.Count} NCAs, {(t.Ncas.Any(n => n.NeedsTicket) ? "titlekey crypto" : "standard crypto")}, tik={(t.Tickets.Count != 0 ? "yes" : "no")}")));
    }

    // ---- S3 ------------------------------------------------------------------------------------------------------

    record Layout(string Dir, List<long> Parts, long Physical, long Logical, bool Archive)
    {
        public long Tail => Physical - 0x4000 - Logical;
        public bool Pad16 => Tail == (16 - Logical % 16) % 16;
        public bool Pad4000 => Tail == (0x4000 - Logical % 0x4000) % 0x4000;
        public bool PartsOk => Parts.Take(Parts.Count - 1).All(p => p == 0xFFFF0000) && Parts[^1] <= 0xFFFF0000;
    }

    static Layout LayoutOf(string ncaDir, AesXtsFileSystem axc, string ncaPath)
    {
        var parts = new DirectoryInfo(ncaDir).GetFiles().OrderBy(f => f.Name, StringComparer.Ordinal).Select(f => f.Length).ToList();
        using var f = Probe.OpenRead(axc, ncaPath);
        f.GetSize(out long logical).ThrowIfFailure();
        bool archive = new DirectoryInfo(ncaDir).Attributes.HasFlag(FileAttributes.Archive);
        return new Layout(Path.GetFileName(ncaDir), parts, parts.Sum(), logical, archive);
    }

    string WriteNcas()
    {
        var d = new Dictionary<string, object>(); R["ncas"] = d;

        // 1. layout of real NCAs on the card (read-only): tiny, mid, largest
        var (_, cardC) = Probe.OpenSd(tgt.FsRoot, ks);
        var all = Directory.GetDirectories(Probe.Reg(tgt.NintendoDir)).SelectMany(x => Directory.GetDirectories(x, "*.nca"))
            .Select(x => (dir: x, size: new DirectoryInfo(x).GetFiles().Sum(f => f.Length))).OrderBy(x => x.size).ToList();
        var picks = all.Count == 0 ? new() : new[] { all[0], all[all.Count / 2], all[^1] }.Distinct().ToList();
        var sample = picks.Select(p => LayoutOf(p.dir, cardC, "/registered/" + Path.GetFileName(Path.GetDirectoryName(p.dir)) + "/" + Path.GetFileName(p.dir))).ToList();
        d["card_samples"] = sample;
        if (all.Count == 0) d["card_samples_note"] = "no NCAs on the target (test card): the layout rule proven on the real card is used";   // physical = 0x4000 + logical aligned to 16
        else d["card_largest_over_4gb"] = all[^1].size > 0x100000000L;
        bool pad16 = sample.All(s => s.Pad16), pad4000 = sample.All(s => s.Pad4000);
        d["card_rule_pad16"] = pad16; d["card_rule_pad4000"] = pad4000;
        if (!sample.All(s => s.PartsOk && s.Archive)) throw new InvalidDataException("card NCA directories do not all have the archive attribute and 0xFFFF0000-byte parts");
        if (!pad16) throw new InvalidDataException("card NCAs are not padded to 16 bytes (tail sizes: " + string.Join(",", sample.Select(s => s.Tail)) + "); LibHac CreateFile would not match; stopping");
        string rule = $"physical = 0x4000 + logical size aligned up to 16 (tail 0..15 bytes{(pad4000 ? "; samples also fit 0x4000 alignment" : "; NOT padded to 0x4000")}); parts of 0xFFFF0000 bytes; directory has the archive attribute";
        d["rule"] = rule;

        // 2. write (or adopt from a prestage folder)
        var written = ConvertNcas(Path.Combine(After, "sdroot"), true);
        d["written"] = written;
        RemovePrestage();
        return $"{written.Count} NCA files written as NAX0 under after/sdroot, hash checked on write and on read-back; layout rule: {rule}";
    }

    internal record Written(string path, long Size, long Physical, long Tail, int parts, bool Archive, string stored_sha256, string converted_header, string unverified_reason = null);

    static void WarnUnverified(string package, string nca, string reason) =>
        Console.WriteLine($"WARNING: {package}: {nca}: SHA-256 does not match the content id, and part of the NCA cannot be checked ({reason}). " +
            "Every part that can be checked is valid. The unchecked part may be modified or damaged. If the title does not start, get a new copy of the package.");

    // Converts every distinct NCA of the titles to NAX0 under sdroot (write, hash, read-back, layout check).
    // Shared by stage S3 and prestage. With adopt, NCAs from a valid prestage folder are renamed into place instead.
    List<Written> ConvertNcas(string sdroot, bool adopt)
    {
        Directory.CreateDirectory(Path.Combine(sdroot, "Nintendo", "Contents", "registered"));
        var (_, axc) = Probe.OpenSd(sdroot, ks);
        var distinct = titles.SelectMany(t => t.Ncas.Select(n => (t, n))).DistinctBy(x => x.n.IdHex).ToList();   // same NCA in two NSPs: write once
        var adopted = new Dictionary<string, Written>();
        if (adopt && prestage != null)
        {
            foreach (var (t, n) in distinct)
                if (Adopt(t, n, axc, sdroot) is { } w) adopted[n.IdHex] = w;
            Console.WriteLine($"prestaged: {adopted.Count} of {distinct.Count} NCA files used");
            adoptedCount = adopted.Count;
        }
        var written = new List<Written>();
        var progress = new ByteProgress("stage", distinct.Where(x => !adopted.ContainsKey(x.n.IdHex)).Sum(x => x.n.Size));
        foreach (var (t, n) in distinct)
            {
                if (adopted.TryGetValue(n.IdHex, out var done)) { written.Add(done); continue; }
                var id = Convert.FromHexString(n.IdHex);
                string xx = VerifyMeta.NcaDir(id), path = VerifyMeta.NcaPath(id);
                Directory.CreateDirectory(Path.Combine(sdroot, "Nintendo", "Contents", "registered", xx));
                using var hashes = new NcaHashes(ks);
                WithSource(t, n, src =>
                {
                    var key = RandomNumberGenerator.GetBytes(32);   // fresh per-file NAX0 key
                    using (var p = new LibHac.Fs.Path())
                    {
                        PathFunctions.SetUpFixedPath(ref p.Ref(), Encoding.ASCII.GetBytes(path)).ThrowIfFailure();
                        axc.CreateFile(in p, n.Size, CreateFileOptions.CreateConcatenationFile, key).ThrowIfFailure();
                    }
                    using var dst = Probe.OpenRead(axc, path, OpenMode.Write);
                    src.CopyTo((off, chunk) =>
                    {
                        hashes.Append(chunk.Span, off, normalize: true);
                        dst.Write(off, chunk.Span, WriteOption.None).ThrowIfFailure();
                        progress.Add(n.IdHex, chunk.Length);
                    });
                    dst.Flush().ThrowIfFailure();
                });
                var (original, alternate, stored) = hashes.Finish();
                string conversion, why = null;
                string folder = Path.Combine(sdroot, "Nintendo", "Contents", "registered", xx, n.IdHex + ".nca");
                // At the same time as the read-back: both read the same bytes, so the disk is read once.
                var hashing = Task.Run(() => PartHashes(folder));
                try
                {
                using (var back = Probe.OpenRead(axc, path))
                {
                    using var storage = new FileStorage(back);
                    using var stream = storage.AsStream(FileAccess.Read);
                    // Only try the alternate distribution on read-back if the original ID missed.
                    var retryKeys = alternate == null && !original.StartsWith(n.IdHex, StringComparison.Ordinal) ? ks : null;
                    var check = VerifyNca.Check(stream, n.IdHex, keys: retryKeys, stored: stored, reuse: false);
                    if (stream.Length != n.Size || !check.matches)
                        throw new InvalidDataException($"read-back of {n.Name} does not match");
                    conversion = check.converted ? "distribution" :
                        NcaHashes.Decide(n.IdHex, original, alternate, () => NcaHashes.VerifySections(ks, storage), out why);
                }
                }
                finally { ((IAsyncResult)hashing).AsyncWaitHandle.WaitOne(); }   // no open handle stays when the read-back fails
                foreach (var (name, hash) in hashing.GetAwaiter().GetResult())
                {
                    FlushPart(Path.Combine(folder, name));
                    partHashes[PartKey(folder, name)] = hash;
                }
                if (conversion == "other") Console.WriteLine($"WARNING: {n.Name}: converted_header: other (verified all sections)");
                if (conversion == "unverified") WarnUnverified(t.Name, n.Name, why);
                var lay = LayoutOf(folder, axc, path);
                if (!lay.Pad16 || !lay.PartsOk || !lay.Archive || lay.Logical != n.Size) throw new InvalidDataException($"created {n.Name} does not follow the card layout rule: {lay}");
                written.Add(new Written(path, n.Size, lay.Physical, lay.Tail, lay.Parts.Count, lay.Archive, stored, conversion, why));
            }
        progress.Finish();
        return written;
    }

    // ---- prestage: S3 for the next unit, while the card is busy --------------------------------------------------

    public const string PrestageMarker = ".nxsd-prestage";
    const string PrestageManifest = "prestage.json";
    readonly string prestaged;
    Dictionary<string, Written> prestage;   // content id -> entry of a usable manifest; null when not used
    Dictionary<string, Dictionary<string, string>> prestageParts;   // content id -> part file name -> SHA-256 from prestage
    readonly Dictionary<string, string> partHashes = new();   // image hash key -> SHA-256 of a converted or adopted part
    string PartKey(string folder, string name) => Path.GetRelativePath(work, Path.Combine(folder, name)).Replace('\\', '/');
    int adoptedCount;

    static string Registered(string root, string xx) => Path.Combine(root, "Nintendo", "Contents", "registered", xx);

    // Reads and checks the manifest. Not an error when it is unusable: one line, and everything is converted.
    void LoadPrestage()
    {
        if (prestaged == null) return;
        string reason;
        try { reason = CheckPrestage(); }
        catch (Exception e) { reason = "manifest unreadable: " + e.GetType().Name; }
        if (reason != null) Console.WriteLine($"prestaged: not used ({reason})");
    }

    string CheckPrestage()
    {
        if (!File.Exists(Path.Combine(prestaged, PrestageMarker))) return "no marker file";
        string file = Path.Combine(prestaged, PrestageManifest);
        if (!File.Exists(file)) return "no manifest";
        if (new FileInfo(file).Length > (256 << 20)) return "manifest too large";
        using var doc = JsonDocument.Parse(File.ReadAllBytes(file));
        var root = doc.RootElement;
        if (root.GetProperty("version").GetInt32() != 1) return "unknown manifest version";
        var sources = root.GetProperty("sources").EnumerateArray().ToDictionary(s => s.GetProperty("path").GetString(),
            s => (size: s.GetProperty("size").GetInt64(), mtime: s.GetProperty("mtime_utc_ticks").GetInt64()), StringComparer.OrdinalIgnoreCase);
        foreach (var path in nsps)
        {
            var info = new FileInfo(Path.GetFullPath(path));
            if (!sources.TryGetValue(info.FullName, out var s) || s.size != info.Length || s.mtime != info.LastWriteTimeUtc.Ticks)
                return "source package changed or not prestaged: " + info.Name;
        }
        if (!string.Equals(Path.GetPathRoot(FinalPath(prestaged)), Path.GetPathRoot(FinalPath(work)), StringComparison.OrdinalIgnoreCase))
            return "prestage folder and work folder are on different volumes";
        var ncas = new Dictionary<string, Written>();
        var parts = new Dictionary<string, Dictionary<string, string>>();
        foreach (var e in root.GetProperty("ncas").EnumerateArray())
        {
            string id = e.GetProperty("id").GetString();
            ncas[id] = e.GetProperty("written").Deserialize<Written>();
            parts[id] = e.TryGetProperty("parts", out var p) ? p.Deserialize<Dictionary<string, string>>() : null;
        }
        prestage = ncas;
        prestageParts = parts;
        return null;
    }

    // Renames one prestaged NCA into the stage tree. Null (and nothing left behind) when any check fails; the NCA is then converted.
    Written Adopt(Title t, NcaItem n, AesXtsFileSystem axc, string sdroot)
    {
        if (!prestage.TryGetValue(n.IdHex, out var e) || e.Size != n.Size || string.IsNullOrEmpty(e.stored_sha256) ||
            !prestageParts.TryGetValue(n.IdHex, out var parts) || parts == null || parts.Count == 0) return null;
        string xx = VerifyMeta.NcaDir(Convert.FromHexString(n.IdHex)), path = VerifyMeta.NcaPath(Convert.FromHexString(n.IdHex));
        string from = Path.Combine(Registered(Path.Combine(prestaged, "sdroot"), xx), n.IdHex + ".nca"), to = Path.Combine(Registered(sdroot, xx), n.IdHex + ".nca");
        if (!Directory.Exists(from) || Directory.Exists(to) || File.Exists(to)) return null;
        try
        {
            Apply.CheckPath(from);
            Directory.CreateDirectory(Path.GetDirectoryName(to));
            Directory.Move(from, to);
            // opening it with the current card keys at its registered path proves the same SD seed
            var lay = LayoutOf(to, axc, path);
            var names = Directory.GetFiles(to).Select(Path.GetFileName).ToHashSet(StringComparer.Ordinal);
            if (lay.Pad16 && lay.PartsOk && lay.Archive && lay.Logical == n.Size && lay.Physical == e.Physical && names.SetEquals(parts.Keys))
            {
                foreach (var (name, hash) in parts)
                    partHashes[PartKey(to, name)] = hash;
                if (e.converted_header == "other") Console.WriteLine($"WARNING: {n.Name}: converted_header: other (verified all sections)");
                if (e.converted_header == "unverified") WarnUnverified(t.Name, n.Name, e.unverified_reason);
                return new Written(path, n.Size, lay.Physical, lay.Tail, lay.Parts.Count, lay.Archive, e.stored_sha256, e.converted_header, e.unverified_reason);
            }
        }
        catch (Exception) { }
        try { if (Directory.Exists(to)) Directory.Delete(to, true); } catch (IOException) { }
        return null;
    }

    // Stage removes the prestage folder when S3 is done (only a folder that has the marker).
    void RemovePrestage()
    {
        if (prestaged == null || !File.Exists(Path.Combine(prestaged, PrestageMarker))) return;
        try { Apply.CheckPath(prestaged); Directory.Delete(prestaged, true); }
        catch (Exception e) when (e is IOException or InvalidDataException or UnauthorizedAccessException) { Console.WriteLine("WARNING: prestage folder not removed: " + Probe.Err(e)); }
    }

    // Wipes a folder that has the marker, refuses any other non-empty folder, then creates it with the marker.
    static void PrepareFolder(string dir, string marker)
    {
        if (Directory.Exists(dir))
        {
            if (File.Exists(Path.Combine(dir, marker))) Directory.Delete(dir, true);
            else if (Directory.EnumerateFileSystemEntries(dir).Any())
                throw new ArgumentException($"'{dir}' is not empty and has no {marker} marker; refusing to wipe it");
        }
        Directory.CreateDirectory(dir);
        File.WriteAllText(Path.Combine(dir, marker), "created by nxsd prestage\n");
    }

    // nxsd prestage: reads keys and seed from the card once, closes every handle, then converts jobs from stdin.
    static string cardRealPath;   // set once by PrestageServer before the card handles are closed
    string cardReal => cardRealPath;

    internal static int PrestageServer(string sd, string keysDir, TextReader input)
    {
        KeySet keys;
        try
        {
            cardRealPath = FinalPath(Path.GetFullPath(sd));
            var probe = new Probe(sd, null, keysDir);
            try
            {
                probe.Setup(true);
                keys = probe.TargetKeys();
            }
            finally { probe.CloseNand(); }   // every file handle on the card is closed here
        }
        catch (Exception e)
        {
            Console.WriteLine("[failed] S0 card setup: " + Probe.Err(e));
            return 1;
        }
        Console.WriteLine("prestage ready");
        Console.Out.Flush();
        PrestageJobs(sd, keysDir, keys, input);
        return 0;
    }

    // One JSON object per line: {"id":"..","out":"<dir>","nsp":["<path>",..]}. A job never reads the card.
    internal static void PrestageJobs(string sd, string keysDir, KeySet keys, TextReader input)
    {
        string line;
        while ((line = input.ReadLine()) != null)
        {
            if (string.IsNullOrWhiteSpace(line)) continue;
            string id = "?", dir = null;
            try
            {
                using var doc = JsonDocument.Parse(line);
                id = doc.RootElement.GetProperty("id").GetString() ?? "?";
                dir = doc.RootElement.GetProperty("out").GetString();
                var nsps = doc.RootElement.GetProperty("nsp").EnumerateArray().Select(p => p.GetString()).ToList();
                if (string.IsNullOrEmpty(dir) || nsps.Count == 0 || nsps.Any(string.IsNullOrEmpty)) throw new ArgumentException("job needs out and nsp");
                Console.WriteLine("prestage start " + id);
                Console.Out.Flush();
                keys.ExternalKeySet.Clear();
                var job = new Stage(sd, dir, nsps, keysDir) { ks = keys };
                try { job.PrestageJob(); }
                finally { job.ClosePackages(); }
                Console.WriteLine("prestage done " + id);
            }
            catch (Exception e)
            {
                try { if (dir != null && File.Exists(Path.Combine(dir, PrestageMarker))) Directory.Delete(dir, true); } catch (Exception) { }
                Console.WriteLine("prestage failed " + id + " " + Regex.Replace(Probe.Err(e), @"\s+", " "));
            }
            finally { keys.ExternalKeySet.Clear(); }   // no title keys of this job stay for the next one
            Console.Out.Flush();
        }
    }

    void PrestageJob()
    {
        string dir = work, realSd = cardReal ?? FinalPath(sd), real = FinalPath(dir);   // cardReal: resolved before "prestage ready"; no card access here
        Probe.CheckOut(sd, dir);
        Probe.CheckOut(realSd, real);
        if (Probe.Within(dir, sd) || Probe.Within(real, realSd)) throw new ArgumentException("the SD root is inside the prestage folder");
        Apply.CheckPath(dir);
        foreach (var n in nsps)
        {
            if (Probe.Within(dir, n)) throw new ArgumentException($"'{n}' is inside the prestage folder, which would be wiped");
            if (Probe.Within(sd, n) || Probe.Within(realSd, n)) throw new ArgumentException($"'{n}' is on the card; prestage never reads the card");
        }
        PrepareFolder(dir, PrestageMarker);
        PrestageCore();
    }

    // Everything after "prestage ready"; needs only ks.
    void PrestageCore()
    {
        ReadPackages(new List<object>());
        DropDuplicates(titles);
        UseKeys(ks, NeededTickets());
        long required = checked(titles.SelectMany(t => t.Ncas).DistinctBy(n => n.IdHex).Sum(n => n.Size) + (64L << 20));
        string root = Path.GetPathRoot(work);
        long free = new DriveInfo(root).AvailableFreeSpace;
        if (free < required)
            throw new IOException($"not enough space on {root} for prestage: need {required} bytes including 64 MiB reserve, available {free}");
        var written = ConvertNcas(Path.Combine(work, "sdroot"), false);
        var ids = titles.SelectMany(t => t.Ncas).Select(n => n.IdHex).Distinct().ToList();
        string contents = Path.Combine(work, "sdroot", "Nintendo", "Contents");
        Dictionary<string, string> Parts(string path)
        {
            string folder = Path.Combine(contents, path.TrimStart('/'));
            return Directory.GetFiles(folder).Select(Path.GetFileName).ToDictionary(name => name, name => partHashes[PartKey(folder, name)]);
        }
        var manifest = new Dictionary<string, object>
        {
            ["version"] = 1,
            ["sources"] = nsps.Select(Path.GetFullPath).Select(p => new FileInfo(p)).Select(i => new { path = i.FullName, size = i.Length, mtime_utc_ticks = i.LastWriteTimeUtc.Ticks }).ToList(),
            // parts: SHA-256 of each NAX0 part file from the read-back; stage hands them to apply, which checks them while it copies
            ["ncas"] = ids.Zip(written, (id, w) => new { id, size = w.Size, written = w, parts = Parts(w.path) }).ToList()
        };
        Apply.SaveManifest(Path.Combine(work, PrestageManifest), manifest);   // flushed, write-through rename: the manifest exists only when everything succeeded
        Console.WriteLine($"prestage: {written.Count} NCA files ready");
    }

    // Hashes every part file of one NCA folder.
    static Dictionary<string, string> PartHashes(string dir)
    {
        var hashes = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (string part in Directory.GetFiles(dir).Order(StringComparer.Ordinal))
        {
            using var f = new FileStream(part, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 1 << 20, FileOptions.SequentialScan);
            hashes[Path.GetFileName(part)] = Convert.ToHexString(SHA256.HashData(f));
        }
        return hashes;
    }

    // On the disk before the manifest names it.
    static void FlushPart(string part)
    {
        using var f = new FileStream(part, FileMode.Open, FileAccess.Write, FileShare.Read);
        f.Flush(true);
    }

    // ---- S4 ------------------------------------------------------------------------------------------------------

    string ConvertMeta()
    {
        var list = new List<object>(); R["converted"] = list;
        foreach (var t in titles)
        {
            var (key, val) = t.Cnmt.ToDatabaseValue(t.MetaId, t.MetaSize);
            t.Key = key; t.Value = Cnmt.ApplyInstallerPolicy(key.Type, val, plans.GetValueOrDefault(t.Cnmt.ApplicationId)?.V);
            list.Add(new { title = t.Cnmt.Id.ToString("x16"), key = new { id = key.Id.ToString("x16"), key.Version, key.Type, install_type = key.InstallType },
                value_size = val.Length, verbatim_hex = Parsers.Hex(val), policy_hex = Parsers.Hex(t.Value), meta_infos_hex = t.Cnmt.MetaInfos.Select(Lower).ToList() });
        }
        return $"{titles.Count} database value(s) built";
    }
}
