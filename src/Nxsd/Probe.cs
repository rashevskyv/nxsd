using System.Buffers.Binary;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using DiscUtils.Fat;
using LibHac.Common;
using LibHac.Common.Keys;
using LibHac.Crypto;
using LibHac.Fs;
using LibHac.Fs.Fsa;
using LibHac.FsSystem;
using LibHac.Tools.Fs;
using LibHac.Tools.FsSystem;
using LibHac.Tools.FsSystem.Save;
using Path = System.IO.Path;

namespace Nxsd;

class Skipped(string m) : Exception(m);

// Read-only probe of an SD card. Key material is never printed or written; only names and yes/no results.
public partial class Probe
{
    internal record Target(string Label, string NintendoDir, string FsRoot, byte[] Private);

    string sd, outDir;
    readonly Dictionary<string, object> R = new();
    readonly List<(string step, string status, string note)> steps = new();
    internal KeySet baseKeys;
    internal byte[] prodSeed, emuSeed;
    string iniPath;
    internal readonly List<Target> targets = new();
    IStorage nand;
    List<LocalStorage> nandParts;
    internal void CloseNand() { foreach (var p in nandParts ?? new()) p.Dispose(); fats.Clear(); nand = null; nandParts = null; }   // releases the part files; this object is unusable for NAND afterwards
    readonly Dictionary<string, FatFileSystem> fats = new();

    // Steps 1 to 4 only, for the stage command. Throws on the first failure; writes nothing.
    internal void Setup(bool withNand) { sd = Path.GetFullPath(sd); Keys(); Targets(); if (withNand) { Nand(); SdSeed(); } }
    readonly Dictionary<string, KeySet> validKeys = new();   // target label -> key set whose seed opened the folder

    readonly string keysArg;
    internal string KeysDir => keysArg ?? Path.Combine(sd, "switch");
    internal string NandDir; internal List<string> NandFiles; internal long NandTotal;
    internal readonly Dictionary<string, Parsers.GptPart> Parts = new();
    internal FatFileSystem Fat(string part) => fats.TryGetValue(part, out var f) ? f : throw new Skipped($"{part} FAT not mounted");

    public Probe(string sd, string outDir, string keysDir = null) { this.sd = sd; this.outDir = outDir; keysArg = keysDir; }

    internal static bool Within(string root, string path)
    {
        string fullRoot = Path.TrimEndingDirectorySeparator(Path.GetFullPath(root));
        string prefix = Path.EndsInDirectorySeparator(fullRoot) ? fullRoot : fullRoot + Path.DirectorySeparatorChar;
        return Path.GetFullPath(path).StartsWith(prefix, StringComparison.OrdinalIgnoreCase);
    }

    public static void CheckOut(string sd, string outDir)
    {
        if (Within(sd, outDir) || string.Equals(Path.TrimEndingDirectorySeparator(Path.GetFullPath(sd)),
            Path.TrimEndingDirectorySeparator(Path.GetFullPath(outDir)), StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException($"output folder '{outDir}' is inside the SD root '{sd}'; choose a folder outside it");
    }

    internal static string Err(Exception e)
    {
        string message = Regex.Replace(e.Message, @"(?m)^\s*(?:0x)?[0-9a-fA-F]{4,16}\s*[:|]\s*(?:(?:0x)?[0-9a-fA-F]{2}[\s,|:-]*)+[^\r\n]*", "[redacted byte dump]");
        message = Regex.Replace(message, @"(?i)(?:\\x[0-9a-f]{2})+|(?<![0-9a-f])(?:0x)?[0-9a-f]{16,}(?![0-9a-f])|(?<![0-9a-f])(?:0x)?[0-9a-f]{2}(?:[\s,;:|.-]+(?:0x)?[0-9a-f]{2})+(?![0-9a-f])|(?:\b[0-9]{1,3}\s*,\s*){3,}[0-9]{1,3}|(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{22}==|[A-Za-z0-9+/_-]{40,}={0,2}", "[redacted bytes]");
        return e.GetType().Name + ": " + message;
    }

    bool integrityFailed;
    bool identifierMatches;

    internal KeySet TargetKeys()
    {
        if (integrityFailed) throw new InvalidDataException("SD seed save header integrity check failed");
        if (!identifierMatches) throw new InvalidDataException("SD seed identifier does not match emuMMC Contents/private");
        return MakeKeys(emuSeed);
    }

    void ReportIntegrity(IStorage storage, KeySet keys, Dictionary<string, object> info, bool sdSave = false)
    {
        var headers = Soft(info, "headers", () => Stage.HeaderState(storage, keys,
            sdSave ? keys.SeedUniqueSaveMacKey.DataRo.ToArray() : null));
        info["headers"] = headers;
        if (headers?.Valid(false) != true) integrityFailed = true;
    }

    void Step(string name, Func<string> body)
    {
        integrityFailed = false;
        string status = "ok", note;
        try { note = body(); }
        catch (Skipped s) { status = "skipped"; note = Err(s); }
        catch (Exception e) { status = "failed"; note = Err(e); R[name + "_error"] = Err(e); }
        if (integrityFailed) { status = "fail"; note += "; save integrity check failed"; }
        steps.Add((name, status, note));
        Console.WriteLine($"[{status}] {name}: {note}");
    }

    // Runs f; on error stores the message in d[key + "_error"] and returns default.
    static T Soft<T>(Dictionary<string, object> d, string key, Func<T> f)
    {
        try { return f(); }
        catch (Exception e) { d[key + "_error"] = Err(e); return default; }
    }

    internal static IFile OpenRead(IFileSystem fs, string path, OpenMode mode = OpenMode.Read)
    {
        using var f = new UniqueRef<IFile>();
        fs.OpenFile(ref f.Ref, new U8Span(path), mode).ThrowIfFailure();
        return f.Release();
    }

    internal static byte[] ReadAll(IFileSystem fs, string path)
    {
        using var f = OpenRead(fs, path);
        f.GetSize(out long size).ThrowIfFailure();
        var buf = new byte[size];
        f.Read(out long n, 0, buf).ThrowIfFailure();
        return n == size ? buf : buf[..(int)n];
    }

    internal static List<DirectoryEntryEx> Ls(IFileSystem fs, string path) => fs.EnumerateEntries(path, "*", SearchOptions.Default).ToList();

    static Dictionary<string, object> Facts(object o)
    {
        var d = new Dictionary<string, object>();
        if (o == null) return d;
        bool Simple(Type t) => t.IsPrimitive || t.IsEnum || t == typeof(string);
        foreach (var p in o.GetType().GetProperties().Where(p => p.GetIndexParameters().Length == 0 && Simple(p.PropertyType)))
            try { d[p.Name] = p.GetValue(o)?.ToString(); } catch { }
        foreach (var f in o.GetType().GetFields().Where(f => Simple(f.FieldType)))
            try { d[f.Name] = f.GetValue(o)?.ToString(); } catch { }
        return d;
    }

    // Opens a save image without failing on a bad hash; records the header signature validity instead.
    internal static SaveDataFileSystem OpenSave(KeySet ks, IStorage st, Dictionary<string, object> info)
    {
        var s = new SaveDataFileSystem(ks, st, IntegrityCheckLevel.IgnoreOnInvalid, true);
        info["header_cmac_validity"] = s.Header.SignatureValidity.ToString();
        info["header_hash_validity"] = s.Header.HeaderHashValidity.ToString();
        info["layout"] = Facts(s.Header.Layout);
        info["extra_data"] = Facts(s.Header.ExtraData);
        return s;
    }

    internal static string Reg(string nintendoDir) => Path.Combine(nintendoDir, "Contents", "registered");

    internal static IAttributeFileSystem Local(string root)
    {
        LocalFileSystem.Create(out var lfs, root, LocalFileSystem.PathMode.DefaultCaseSensitivity, false).ThrowIfFailure();   // false: never create the root
        // "sdroot" is nxsd's own staged tree, never a card: only there a parts folder without the attribute counts as one file
        bool staged = Path.GetFileName(Path.TrimEndingDirectorySeparator(root)) == "sdroot";
        return OperatingSystem.IsLinux() ? new UnixAttributeFileSystem(lfs, root, staged) : lfs;
    }

    // Same layering as LibHac's SwitchFs.OpenSdCard. The NAX0 key depends on the path relative to the
    // sub-root, so saves are opened as "/<id>" and contents as "/registered/<dir>/<id>.nca".
    // Not disposed on purpose: the file systems share one owner chain and a double dispose throws.
    internal static (AesXtsFileSystem save, AesXtsFileSystem content) OpenSd(string fsRoot, KeySet ks)
    {
        var lref = new UniqueRef<IAttributeFileSystem>(Local(fsRoot));
        var concat = new ConcatenationFileSystem(ref lref);
        AesXtsFileSystem Sub(string dir, int keyIdx)
        {
            using var p = new LibHac.Fs.Path();
            PathFunctions.SetUpFixedPath(ref p.Ref(), Encoding.ASCII.GetBytes(dir)).ThrowIfFailure();
            var sub = new SubdirectoryFileSystem(concat);
            sub.Initialize(in p).ThrowIfFailure();
            return new AesXtsFileSystem(sub, ks.SdCardEncryptionKeys[keyIdx].DataRo.ToArray(), 0x4000);
        }
        return (Sub("/Nintendo/save", 0), Sub("/Nintendo/Contents", 1));
    }

    // Keys as LibHac loads them, plus the device save MAC key. LibHac 0.19.0 names that key "save_mac_key_00",
    // while Lockpick writes "save_mac_key", so the reader ignores it. Header.ValidateSignature (always
    // DeviceUniqueSaveMacKeys[0]) then compares against an all-zero key. We parse the line ourselves.
    internal KeySet MakeKeys(byte[] seed)
    {
        var ks = KeySet.CreateDefaultKeySet();
        string title = Path.Combine(KeysDir, "title.keys");   // optional: a card with no games has none, installs use the NSP tickets
        ExternalKeyReader.ReadKeyFile(ks, filename: Path.Combine(KeysDir, "prod.keys"), titleKeysFilename: File.Exists(title) ? title : null, consoleKeysFilename: null, logger: null);
        var line = File.ReadLines(Path.Combine(KeysDir, "prod.keys")).Select(l => l.Split('=', 2))
            .FirstOrDefault(p => p.Length == 2 && p[0].Trim() == "save_mac_key");
        if (line != null)
        {
            var b = Convert.FromHexString(line[1].Trim());
            if (b.Length == 16 && ks.DeviceUniqueSaveMacKeys[0].IsZeros()) b.CopyTo(ks.DeviceUniqueSaveMacKeys[0].Data);
        }
        if (seed != null) ks.SetSdSeed(seed);   // derives SD card keys and the seed-unique save MAC key
        return ks;
    }

    internal static bool Zero(ReadOnlySpan<byte> b) => !b.ContainsAnyExcept((byte)0);

    // Header CMAC as the console computes it: AES-CMAC over bytes 0x100..0x300 of the save, first 0x10 bytes hold the MAC.
    internal static bool CmacMatches(IStorage save, ReadOnlySpan<byte> key)
    {
        var data = new byte[0x300];
        save.Read(0, data).ThrowIfFailure();
        Span<byte> mac = stackalloc byte[16];
        Aes.CalculateCmac(mac, data.AsSpan(0x100, 0x200), key);
        return mac.SequenceEqual(data.AsSpan(0, 16));
    }

    internal static string FreeSpace(IFileSystem fs)
    {
        using var p = new LibHac.Fs.Path();
        PathFunctions.SetUpFixedPath(ref p.Ref(), "/"u8).ThrowIfFailure();
        fs.GetFreeSpaceSize(out long free, in p).ThrowIfFailure();
        return free.ToString();
    }

    // /ticket_list.bin: 0x20-byte records (rights id 16, ticket id u64, account id u32, pad). Structure only.
    static Dictionary<string, object> TicketList(IFileSystem fs)
    {
        var b = ReadAll(fs, "/ticket_list.bin");
        return new Dictionary<string, object> { ["total_slots"] = b.Length / 0x20,
            ["used_slots"] = Tickets.UsedSlots(b), ["marker_valid"] = true };
    }

    // ---- main ----------------------------------------------------------------------------------------------------

    public int Run()
    {
        sd = Path.GetFullPath(sd);
        outDir = Path.GetFullPath(outDir);
        CheckOut(sd, outDir);               // before anything is created
        Directory.CreateDirectory(outDir);  // only place we create anything: the out folder
        R["nand_user"] = null;              // {"total","free"} in bytes once step 3 reads the USER partition
        Step("1 keys", Keys);
        Step("2 targets", Targets);
        Step("3 emuMMC NAND", Nand);
        Step("4 SD seed from emuMMC", SdSeed);
        Step("5 seed validation", SeedValidation);
        Step("6 titles", Titles);
        Step("7 SD content meta db", ContentMetaDb);
        Step("8 ns app record db", AppRecDb);

        Console.WriteLine();
        Console.WriteLine("step                         | status  | note");
        foreach (var (s, st, n) in steps) Console.WriteLine($"{s,-28} | {st,-7} | {n}");
        R["steps"] = steps.Select(s => new { s.step, s.status, s.note }).ToList();
        File.WriteAllText(Path.Combine(outDir, "probe.json"),
            JsonSerializer.Serialize(R, new JsonSerializerOptions { WriteIndented = true }));
        Console.WriteLine("wrote " + Path.Combine(outDir, "probe.json"));
        return steps.Any(s => s.status != "ok") ? 1 : 0;
    }

    // ---- step 1 --------------------------------------------------------------------------------------------------

    string Keys()
    {
        string prod = Path.Combine(KeysDir, "prod.keys"), title = Path.Combine(KeysDir, "title.keys");
        // names only: parse "name = value" lines and keep the name
        var names = File.ReadLines(prod).Select(l => l.Split('=', 2)).Where(p => p.Length == 2 && p[1].Trim().Length > 0)
            .Select(p => p[0].Trim()).ToHashSet();
        var want = new[] { "master_key_00", "header_key", "sd_card_kek_source", "sd_card_nca_key_source", "sd_card_save_key_source",
            "save_mac_key", "save_mac_sd_card_kek_source", "save_mac_sd_card_key_source", "bis_key_00", "bis_key_01", "bis_key_02", "bis_key_03", "sd_seed" };
        var present = want.ToDictionary(n => n, n => names.Contains(n));
        int titleKeys = !File.Exists(title) ? 0 : File.ReadLines(title).Count(l => l.Contains('=') && !l.TrimStart().StartsWith(';') && !l.TrimStart().StartsWith('#'));
        R["keys"] = new { present, title_key_count = titleKeys, prod_key_name_count = names.Count };

        baseKeys = MakeKeys(null);
        prodSeed = names.Contains("sd_seed") ? baseKeys.SdCardEncryptionSeed.DataRo.ToArray() : null;
        return $"{present.Count(p => p.Value)}/{want.Length} wanted names present, {titleKeys} title keys, LibHac loaded the key set";
    }

    // ---- step 2 --------------------------------------------------------------------------------------------------

    string Targets()
    {
        var ini = File.ReadLines(Path.Combine(sd, "emuMMC", "emummc.ini")).Select(l => l.Split('=', 2))
            .Where(p => p.Length == 2).ToDictionary(p => p[0].Trim(), p => p[1].Trim());
        var info = new Dictionary<string, object> { ["emummc_ini"] = ini };
        iniPath = ini.GetValueOrDefault("path");
        var cands = new List<(string label, string dir)> { ("root", Path.Combine(sd, "Nintendo")) };
        var found = new List<object>();
        if (ini.TryGetValue("nintendo_path", out var np))
        {
            var rel = np.Trim('/', '\\').Replace('\\', '/').Replace('/', Path.DirectorySeparatorChar);
            if (string.Equals(Path.GetFileName(rel), "Nintendo", StringComparison.OrdinalIgnoreCase)) cands.Add(("emuMMC", Path.Combine(sd, rel)));
            else found.Add(new { label = "emuMMC", error = "nintendo_path does not end in 'Nintendo'; refused" });
        }
        foreach (var (label, dir) in cands)
        {
            if (!Directory.Exists(dir)) { found.Add(new { label, dir, exists = false }); continue; }
            var priv = Path.Combine(dir, "Contents", "private");
            byte[] pb = null;
            if (File.Exists(priv))
            {
                using var fs = new FileStream(priv, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                pb = new byte[fs.Length]; fs.ReadExactly(pb);
            }
            int reg = Directory.Exists(Reg(dir)) ? Directory.GetDirectories(Reg(dir)).Length : -1;
            targets.Add(new Target(label, dir, Path.GetDirectoryName(dir), pb));
            found.Add(new { label, dir, exists = true, registered_subfolders = reg, private_exists = pb != null, private_size = pb?.Length });
        }
        info["nintendo_folders"] = found;
        R["targets"] = info;
        return $"{targets.Count} Nintendo folder(s) usable; emummc enabled={ini.GetValueOrDefault("enabled")}";
    }

    // ---- step 3 --------------------------------------------------------------------------------------------------

    string Nand()
    {
        var d = new Dictionary<string, object>();
        R["nand"] = d;
        if (string.IsNullOrEmpty(iniPath)) throw new InvalidDataException("emummc.ini has no path= value");
        string dir = Path.Combine(sd, iniPath.Trim('/', '\\').Replace('\\', '/').Replace('/', Path.DirectorySeparatorChar), "eMMC");
        var files = Directory.GetFiles(dir).Where(f => Regex.IsMatch(Path.GetFileName(f), @"^\d\d$")).OrderBy(f => Path.GetFileName(f), StringComparer.Ordinal).ToList();
        if (files.Count == 0) throw new FileNotFoundException("no two-digit raw GPP part files in " + dir);
        d["part_files"] = files.Select(f => Path.GetFileName(f)).ToList();
        nandParts = files.Select(f => new LocalStorage(f, FileAccess.Read)).ToList();
        nand = new ConcatenationStorage(nandParts.Select(p => (IStorage)p).ToList(), true);
        nand.GetSize(out long total).ThrowIfFailure();
        d["total_bytes"] = total;

        NandDir = dir; NandFiles = files; NandTotal = total;
        var gpt = Parsers.ParseGpt((off, len) => { var b = new byte[len]; nand.Read(off, b).ThrowIfFailure(); return b; });
        foreach (var gp in gpt) Parts[gp.Name.ToUpperInvariant()] = gp;
        d["partitions"] = gpt.Select(p => new { p.Name, p.FirstLba, p.LastLba, size = p.Size }).ToList();

        var fatInfo = new Dictionary<string, object>();
        d["fat"] = fatInfo;
        foreach (var (name, keyIdx) in new[] { ("SYSTEM", 2), ("USER", 3) })
        {
            var info = new Dictionary<string, object>(); fatInfo[name] = info;
            var part = gpt.FirstOrDefault(p => p.Name.Equals(name, StringComparison.OrdinalIgnoreCase));
            if (part == null) { info["error"] = "partition not in GPT"; continue; }
            if (part.Offset < 0 || part.Size <= 0 || part.Offset + part.Size > total) { info["error"] = "partition lies outside the NAND image"; continue; }
            try
            {
                var sub = new SubStorage(nand, part.Offset, part.Size);
                var xts = new Aes128XtsStorage(sub, baseKeys.BisKeys[keyIdx].Data.ToArray(), 0x4000, true, true);
                // The stream MUST stay FileAccess.Read: DiscUtils writes access times to a writable stream.
                var fat = new FatFileSystem(new CachedStorage(xts, 4, true).AsStream(FileAccess.Read));
                fat.GetDirectories("\\");   // forces a real read; a wrong key throws here
                fats[name] = fat;
                info["fat_mounted"] = true;
                var sf = fat.GetFiles("\\save").ToArray();
                info["save_file_count"] = sf.Length;
                info["save_total_bytes"] = sf.Sum(f => fat.GetFileLength(f));
                if (name == "SYSTEM")
                    info["save_files"] = sf.Select(f => new { name = Path.GetFileName(f), size = fat.GetFileLength(f) }).ToList();
            }
            catch (Exception e) { info["fat_mounted"] = false; info["mount_error"] = Err(e); }
        }
        var user = gpt.FirstOrDefault(p => p.Name.Equals("USER", StringComparison.OrdinalIgnoreCase));
        if (user != null && user.Offset >= 0 && user.Size > 0) NandUser(user, total);
        if (fats.Count == 0) throw new InvalidDataException($"{gpt.Count} GPT partitions, but no FAT partition mounted (see probe.json)");
        return $"{gpt.Count} GPT partitions; FAT mounted: {string.Join(", ", fats.Keys)}";
    }

    // Total and free bytes of a FAT32 volume from the boot sector and FSInfo; the FAT is counted only when FSInfo is unusable.
    // read(offset, length) reads the plain (decrypted) volume. Returns null for anything that is not a sane FAT32 volume.
    internal static (long total, long free)? Fat32Space(Func<long, int, byte[]> read, long volumeSize)
    {
        var b = read(0, 512);
        if (b[510] != 0x55 || b[511] != 0xAA) return null;
        int bps = BinaryPrimitives.ReadUInt16LittleEndian(b.AsSpan(0x0B)), spc = b[0x0D], reserved = BinaryPrimitives.ReadUInt16LittleEndian(b.AsSpan(0x0E)), fats = b[0x10];
        long sectors = BinaryPrimitives.ReadUInt32LittleEndian(b.AsSpan(0x20)), fatSize = BinaryPrimitives.ReadUInt32LittleEndian(b.AsSpan(0x24));
        int info = BinaryPrimitives.ReadUInt16LittleEndian(b.AsSpan(0x30));
        if (bps is not (512 or 1024 or 2048 or 4096) || spc == 0 || (spc & (spc - 1)) != 0 || reserved == 0 || fats is 0 or > 2 || fatSize == 0 ||
            BinaryPrimitives.ReadUInt16LittleEndian(b.AsSpan(0x11)) != 0 || sectors == 0 || sectors * bps > volumeSize) return null;
        long clusters = (sectors - reserved - fats * fatSize) / spc;
        if (clusters < 1 || clusters > 0x0FFFFFF5 || (clusters + 2) * 4 > fatSize * bps) return null;
        long free = -1;
        if (info > 0 && info < reserved)
        {
            var f = read((long)info * bps, 512);
            if (BinaryPrimitives.ReadUInt32LittleEndian(f) == 0x41615252 && BinaryPrimitives.ReadUInt32LittleEndian(f.AsSpan(0x1E4)) == 0x61417272)
            {
                long n = BinaryPrimitives.ReadUInt32LittleEndian(f.AsSpan(0x1E8));
                if (n <= clusters) free = n;   // 0xFFFFFFFF (unknown) and impossible counts fall through
            }
        }
        if (free < 0)
        {
            free = 0;
            long fatStart = (long)reserved * bps, entries = clusters + 2;
            for (long off = 0; off < entries * 4; off += 1 << 20)
            {
                var chunk = read(fatStart + off, (int)Math.Min(1 << 20, entries * 4 - off));
                for (int i = 0; i < chunk.Length; i += 4)
                    if ((BinaryPrimitives.ReadUInt32LittleEndian(chunk.AsSpan(i)) & 0x0FFFFFFF) == 0 && (off + i) / 4 >= 2) free++;
            }
        }
        long bytes = (long)spc * bps;
        return (clusters * bytes, free * bytes);
    }

    // nand_user in probe.json: null unless the USER partition (BIS key 3) reads cleanly from a complete, non-sparse NAND backup.
    void NandUser(Parsers.GptPart part, long total)
    {
        R["nand_user"] = null;
        try
        {
            if (NandFiles.Any(f => (File.GetAttributes(f) & FileAttributes.SparseFile) != 0)) return;
            if (part.Offset + part.Size > total || NandFiles.Sum(f => new FileInfo(f).Length) != total) return;
            var space = Fat32Space(XtsReader(new SubStorage(nand, part.Offset, part.Size), baseKeys.BisKeys[3].Data.ToArray()), part.Size);
            if (space is { } s) R["nand_user"] = new { total = s.total, free = s.free };
        }
        catch (Exception) { }   // stays null; the step status does not change
    }

    // Plain reads of any offset and length from a BIS partition. Aes128XtsStorage alone accepts only whole 0x4000-byte sectors.
    internal static Func<long, int, byte[]> XtsReader(IStorage encrypted, byte[] key)
    {
        var plain = new CachedStorage(new Aes128XtsStorage(encrypted, key, 0x4000, true, true), 4, true);
        return (off, len) => { var buf = new byte[len]; plain.Read(off, buf).ThrowIfFailure(); return buf; };
    }

    internal Stream FatFile(string part, string path)
    {
        if (!fats.TryGetValue(part, out var fat)) throw new Skipped($"{part} FAT not mounted");
        return fat.OpenFile(path, FileMode.Open, FileAccess.Read);
    }

    // ---- step 4 --------------------------------------------------------------------------------------------------

    string SdSeed()
    {
        var d = new Dictionary<string, object>();
        R["sdseed"] = d;
        var info = new Dictionary<string, object>(); d["save_43"] = info;
        using var st = new StreamStorage(FatFile("SYSTEM", "\\save\\8000000000000043"), false);
        ReportIntegrity(st, baseKeys, info);
        using var save = OpenSave(baseKeys, st, info);
        var priv = ReadAll(save, "/private");
        d["private_size"] = priv.Length;
        if (priv.Length < 0x20) throw new InvalidDataException("/private is shorter than 0x20 bytes");
        var id = priv[..16];
        emuSeed = priv[16..32];
        var match = targets.ToDictionary(t => t.Label, t => t.Private != null && t.Private.Length >= 16 && t.Private.AsSpan(0, 16).SequenceEqual(id));
        identifierMatches = match.GetValueOrDefault("emuMMC");
        d["identifier_matches"] = match;
        bool same = prodSeed != null && prodSeed.AsSpan().SequenceEqual(emuSeed);
        d["seed_equals_prod_keys_sd_seed"] = same;
        return "identifier matches: " + string.Join(", ", match.Select(m => $"{m.Key}={(m.Value ? "yes" : "no")}"))
               + "; save seed == prod.keys sd_seed: " + (same ? "yes" : "no");
    }

    // ---- step 5 --------------------------------------------------------------------------------------------------

    string SeedValidation()
    {
        var list = new List<object>();
        R["seed_validation"] = list;
        var seeds = new List<(string name, byte[] seed)>();
        if (prodSeed != null) seeds.Add(("prod.keys", prodSeed));
        if (emuSeed != null) seeds.Add(("emuMMC save", emuSeed));
        var notes = new List<string>();
        foreach (var t in targets)
            foreach (var (sname, seed) in seeds)
            {
                var d = new Dictionary<string, object> { ["folder"] = t.Label, ["seed"] = sname };
                list.Add(d);
                bool saveOk = false;
                try
                {
                    var ks = MakeKeys(seed);
                    var (axs, axc) = OpenSd(t.FsRoot, ks);

                    // save: the NAX0 header check fails on a wrong seed
                    try { using var f = OpenRead(axs, "/8000000000000124"); saveOk = true; }
                    catch (Exception e) { d["save_124_error"] = Err(e); }
                    d["save_124_opens"] = saveOk;

                    // one NCA: first registered/<dir>/<id>.nca
                    var reg = Reg(t.NintendoDir);
                    var nca = Directory.Exists(reg) ? Directory.GetDirectories(reg).OrderBy(x => x, StringComparer.Ordinal)
                        .SelectMany(x => Directory.EnumerateFileSystemEntries(x, "*.nca").OrderBy(y => y, StringComparer.Ordinal)).FirstOrDefault() : null;
                    if (nca == null) d["nca_opens"] = null;
                    else
                    {
                        d["nca_name"] = Path.GetFileName(nca);
                        try { using var f = OpenRead(axc, "/registered/" + Path.GetFileName(Path.GetDirectoryName(nca)) + "/" + Path.GetFileName(nca)); d["nca_opens"] = true; }
                        catch (Exception e) { d["nca_opens"] = false; d["nca_error"] = Err(e); }
                    }
                    if (saveOk && !validKeys.ContainsKey(t.Label)) validKeys[t.Label] = ks;
                }
                catch (Exception e) { d["error"] = Err(e); }
                d["opens"] = saveOk;
                notes.Add($"{t.Label}+{sname}: save={(saveOk ? "yes" : "no")} nca={(d.GetValueOrDefault("nca_opens") is bool b ? (b ? "yes" : "no") : "n/a")}");
            }
        if (notes.Count == 0) throw new Skipped("nothing tested (no Nintendo folder or no seed)");
        if (validKeys.Count == 0) throw new InvalidDataException("no seed opened any folder: " + string.Join("; ", notes));
        return string.Join("; ", notes);
    }

    // ---- step 6 --------------------------------------------------------------------------------------------------

    string Titles()
    {
        if (validKeys.Count == 0) throw new Skipped("no folder opened");
        var all = new Dictionary<string, object>();
        R["titles"] = all;
        var notes = new List<string>();
        int okCount = 0, missing = 0;
        foreach (var (label, ks) in validKeys)
        {
            var d = new Dictionary<string, object>(); all[label] = d;
            var t = targets.First(x => x.Label == label);
            try
            {
                var local = new UniqueRef<IAttributeFileSystem>(Local(t.FsRoot));
                using var sw = SwitchFs.OpenSdCard(ks, ref local);   // once per folder; a missing title key throws here
                d["applications"] = sw.Applications.Values.Select(a => new
                {
                    title_id = a.TitleId.ToString("x16"),
                    name = Soft(d, "app_name", () => a.Name),
                    display_version = Soft(d, "app_version", () => a.DisplayVersion),
                    version = a.Version?.ToString()
                }).ToList();
                d["titles"] = sw.Titles.Values.Select(x => new
                {
                    id = x.Id.ToString("x16"), version = x.Version?.ToString(), version_raw = x.Version?.Version,
                    type = x.Metadata?.Type.ToString(), nca_count = x.Ncas.Count, total_size = Soft(d, "title_size", () => x.GetSize())
                }).ToList();
                var owned = sw.Titles.Values.SelectMany(x => x.Ncas.Select(n => n.NcaId)).ToHashSet();
                int orphans = sw.Ncas.Keys.Count(k => !owned.Contains(k));
                d["nca_total"] = sw.Ncas.Count; d["nca_orphans"] = orphans;
                notes.Add($"{label}: {sw.Applications.Count} apps, {sw.Titles.Count} titles, {sw.Ncas.Count} NCAs ({orphans} orphans)");
                okCount++;
            }
            catch (LibHac.Common.Keys.MissingKeyException e)
            {
                missing++;
                d["switchfs_error"] = Err(e);
                notes.Add($"{label}: SwitchFs needs a missing key ({Err(e)}); content listed from the step 7 database only");
            }
            catch (Exception e) { d["switchfs_error"] = Err(e); notes.Add($"{label}: SwitchFs failed ({Err(e)})"); }
        }
        if (okCount == 0 && missing == 0) throw new InvalidDataException(string.Join("; ", notes));
        return string.Join("; ", notes);
    }

    // ---- step 7 --------------------------------------------------------------------------------------------------

    string ContentMetaDb()
    {
        if (validKeys.Count == 0) throw new Skipped("no folder opened");
        var all = new Dictionary<string, object>();
        R["imkvdb"] = all;
        var notes = new List<string>();
        int okCount = 0;
        foreach (var (label, ks) in validKeys)   // independent of SwitchFs: uses the AES-XTS view from step 5
        {
            var d = new Dictionary<string, object>(); all[label] = d;
            var t = targets.First(x => x.Label == label);
            try
            {
                var si = new Dictionary<string, object>(); d["save"] = si;
                var (axs, _) = OpenSd(t.FsRoot, ks);
                using var st = new FileStorage(OpenRead(axs, "/8000000000000124"));
                ReportIntegrity(st, ks, si, sdSave: true);
                using var save = OpenSave(ks, st, si);
                st.GetSize(out long fileSize).ThrowIfFailure();
                si["save_file_size"] = fileSize;
                // The seed-unique MAC is what the console uses for SD saves; LibHac's Header only tries the device key.
                si["sd_save_cmac_matches"] = Soft(si, "sd_save_cmac", () => CmacMatches(st, ks.SeedUniqueSaveMacKey.DataRo));
                si["free_space"] = Soft(si, "free_space", () => FreeSpace(save));
                si["integrity_verify"] = Soft(si, "integrity_verify", () => save.Verify(null).ToString());
                if (si["sd_save_cmac_matches"] is not true || si["integrity_verify"] is not "Valid") integrityFailed = true;
                d["meta_dir"] = Ls(save, "/meta").Select(e => new { e.Name, e.Size }).ToList();
                var arc = Stage.ReadArc(save);   // null: nothing was ever installed on this SD
                d["imkvdb_arc_size"] = arc?.Length;
                var entries = arc == null || arc.Length == 0 ? new List<ImkvEntry>() : Parsers.ParseImkv(arc);
                var keys = entries.Select(e => e.Key).ToList();
                bool sorted = keys.Zip(keys.Skip(1), (a, b) => (a.Id, a.Version, a.Type, a.InstallType).CompareTo((b.Id, b.Version, b.Type, b.InstallType)) <= 0).All(x => x);
                d["sorted_ascending"] = sorted;
                d["entry_count"] = entries.Count;
                d["entries"] = entries.Select(e => new
                {
                    id = e.Key.Id.ToString("x16"), version = e.Key.Version, type = e.Key.Type, install_type = e.Key.InstallType,
                    value_size = e.ValueSize, ext_header_size = e.ExtHeaderSize, content_count = e.ContentCount, content_meta_count = e.MetaCount,
                    attributes = e.Attributes, platform = e.Platform, contents = e.Contents, value_hex = e.ValueHex
                }).ToList();
                notes.Add($"{label}: {entries.Count} entries, sorted={(sorted ? "yes" : "no")}, verify={si.GetValueOrDefault("integrity_verify")}, sd_save_cmac_matches={si.GetValueOrDefault("sd_save_cmac_matches")}");
                okCount++;
            }
            catch (Exception e) { d["error"] = Err(e); notes.Add($"{label}: failed ({e.GetType().Name})"); }
        }
        if (okCount == 0) throw new InvalidDataException(string.Join("; ", notes));
        return string.Join("; ", notes);
    }

    // ---- step 8 --------------------------------------------------------------------------------------------------

    string AppRecDb()
    {
        var d = new Dictionary<string, object>();
        R["appRecDb"] = d;
        var si = new Dictionary<string, object>(); d["save"] = si;
        using var st = new StreamStorage(FatFile("SYSTEM", "\\save\\8000000000000040"), false);
        ReportIntegrity(st, baseKeys, si);
        using var save = OpenSave(baseKeys, st, si);

        var files = new List<object>();
        void Walk(string p) { foreach (var e in Ls(save, p)) { files.Add(new { path = e.FullPath, type = e.Type.ToString(), e.Size }); if (e.Type == DirectoryEntryType.Directory) Walk(e.FullPath); } }
        Walk("/");
        d["files"] = files;
        si["free_space"] = Soft(si, "free_space", () => FreeSpace(save));

        d["signature_hex"] = Soft(d, "signature", () => Parsers.Hex(ReadAll(save, "/signature")));

        var idx = Soft(d, "index", () => ReadAll(save, "/index"));
        int used = 0;
        if (idx != null && idx.Length >= 16)
        {
            // Live entries are the first entry_count slots; later non-zero slots are stale data.
            uint entryCount = BinaryPrimitives.ReadUInt32LittleEndian(idx.AsSpan(8));
            var slots = new List<(int slot, ulong tid, byte unk, byte flags, ulong seq)>();
            int stale = 0;
            for (int i = 0; i < 8192 && 16 + (i + 1) * 24 <= idx.Length; i++)
            {
                var s = idx.AsSpan(16 + i * 24, 24);
                if (i < entryCount) slots.Add((i, BinaryPrimitives.ReadUInt64LittleEndian(s), s[8], s[9], BinaryPrimitives.ReadUInt64LittleEndian(s[16..])));
                else if (!Zero(s)) stale++;
            }
            used = slots.Count;
            d["index_size"] = idx.Length;
            d["index_header"] = new { sequence_id = BinaryPrimitives.ReadUInt64LittleEndian(idx), entry_count = entryCount,
                pad = BinaryPrimitives.ReadUInt32LittleEndian(idx.AsSpan(12)) };
            d["index_stale_nonzero_slots_after_entry_count"] = stale;
            d["index_used_entries"] = slots.Select(s => new { s.slot, title_id = s.tid.ToString("x16"), s.unk, s.flags, sequence_id = s.seq }).ToList();
            d["index_live_slots_all_nonzero"] = slots.All(s => s.tid != 0);
            d["index_ordered_by_sequence_id"] = slots.Zip(slots.Skip(1), (a, b) => a.seq > b.seq).All(x => x);
        }

        var vals = new List<(string name, byte[] data)>();
        foreach (var e in Soft(d, "kvs_list", () => Ls(save, "/kvs")) ?? new())
            if (e.Type == DirectoryEntryType.File && e.Name.EndsWith(".val"))
                try { vals.Add((e.Name, ReadAll(save, e.FullPath))); }
                catch (Exception ex) { d["val_error_" + e.Name] = Err(ex); }
        d["val_files"] = vals.Select(v =>
        {
            var b = v.data;
            uint n = b.Length >= 4 ? BinaryPrimitives.ReadUInt32LittleEndian(b) : 0;
            long byLength = b.Length >= 0x208 ? (b.Length - 0x208) / 24 : 0;
            var recs = new List<object>();
            for (int i = 0; i < n && 0x208 + (i + 1) * 24 <= b.Length; i++)
            {
                var r = b.AsSpan(0x208 + i * 24, 24);
                var k = Parsers.ParseKey(r[..16]);
                recs.Add(new { id = k.Id.ToString("x16"), k.Version, k.Type, install_type = k.InstallType, storage = r[16], trailing_hex = Parsers.Hex(r[17..]) });
            }
            return new
            {
                v.name, title_id = Soft(d, "val_name", () => Parsers.KvsId(v.name).ToString("x16")), size = b.Length, n,
                n_from_length = byLength, count_mismatch = n != byLength, size_matches = b.Length == 0x208 + (long)n * 24,
                header_hex = Parsers.Hex(b.AsSpan(0, Math.Min(0x208, b.Length))), records = recs
            };
        }).ToList();

        var diff = new StringBuilder();
        for (int o = 0; o < 0x208; o++)
        {
            var seen = vals.Where(v => v.data.Length > o).Select(v => v.data[o]).Distinct().ToList();
            if (seen.Count > 1)
                diff.AppendLine($"0x{o:x3}: {string.Join(" ", seen.OrderBy(x => x).Take(16).Select(x => x.ToString("x2")))}{(seen.Count > 16 ? " ..." : "")}  ({seen.Count} distinct)");
        }
        File.WriteAllText(Path.Combine(outDir, "apprecdb-header-diff.txt"),
            $"# {vals.Count} .val files; offsets 0x000-0x207 where the headers differ\n" + diff);

        foreach (var id in new[] { "80000000000000e1", "80000000000000e2" })
        {
            var info = new Dictionary<string, object>(); d["save_" + id] = info;
            try
            {
                using var s2 = new StreamStorage(FatFile("SYSTEM", "\\save\\" + id), false);
                ReportIntegrity(s2, baseKeys, info);
                using var sv = OpenSave(baseKeys, s2, info);
                var fl = new List<object>();
                void W(string p) { foreach (var e in Ls(sv, p)) { fl.Add(new { path = e.FullPath, e.Size, type = e.Type.ToString() }); if (e.Type == DirectoryEntryType.Directory) W(e.FullPath); } }
                W("/");
                info["files"] = fl;
                info["ticket_list"] = Soft(info, "ticket_list", () => TicketList(sv));   // structure only; ticket.bin is never read
            }
            catch (Exception e) { info["error"] = Err(e); }
        }
        return $"{files.Count} files, {used} used index slots, {vals.Count} .val files";
    }
}
