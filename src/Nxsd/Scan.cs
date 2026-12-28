using System.Text.Json;
using System.Text.RegularExpressions;
using LibHac.Fs;
using LibHac.Fs.Fsa;
using LibHac.FsSystem;
using LibHac.Tools.FsSystem;
using LibHac.Tools.FsSystem.Save;
using Path = System.IO.Path;

namespace Nxsd;

// Read-only research: list the SYSTEM and USER saves of the emuMMC image and search SYSTEM saves for title ids.
// Content of ticket, SD-seed and credential-like saves is never printed (offsets only).
public class Scan
{
    readonly string sd, keysDir, outDir; readonly List<string> ids;
    static readonly HashSet<string> SecretSaves = new() { "80000000000000e1", "80000000000000e2", "8000000000000043" };
    static readonly HashSet<string> Heads = new() { "8000000000000045", "8000000000000049", "800000000000004a", "8000000000000180", "8000000000000040" };
    static readonly Regex SecretName = new("account|credential|cert|key|token|secret|ticket|private|password|nca_?key", RegexOptions.IgnoreCase);

    public Scan(string sd, string keysDir, string outDir, string ids) { this.sd = Path.GetFullPath(sd); this.keysDir = keysDir; this.outDir = Path.GetFullPath(outDir); this.ids = ids.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList(); }

    static string H(ReadOnlySpan<byte> b) => Convert.ToHexString(b).ToLowerInvariant();

    public int Run()
    {
        Probe.CheckOut(sd, outDir);
        Directory.CreateDirectory(outDir);
        // every id is searched as the app id and as app_id | 0x800 (the update id); little-endian
        var needles = new Dictionary<string, byte[]>();
        foreach (var i in ids)
        {
            var b = Convert.FromHexString(i); if (b.Length != 8) throw new ArgumentException("--id needs 16 hex digits: " + i);
            ulong v = System.Buffers.Binary.BinaryPrimitives.ReadUInt64BigEndian(b);
            foreach (var (tag, x) in new[] { (i + " app", v), (i + " update", v | 0x800) }) { var le = new byte[8]; System.Buffers.Binary.BinaryPrimitives.WriteUInt64LittleEndian(le, x); needles[tag] = le; }
        }
        var p = new Probe(sd, null, keysDir); p.Setup(true);
        var res = new Dictionary<string, object>(); var saves = new List<object>(); var hits = new List<object>(); var user = new List<object>();
        res["ids"] = ids; res["saves"] = saves; res["hits"] = hits; res["user_saves"] = user;
        try
        {
            var sys = p.Fat("SYSTEM");
            foreach (var f in sys.GetFiles("\\save").OrderBy(x => x, StringComparer.Ordinal))
            {
                string id = Path.GetFileName(f); long size = sys.GetFileLength(f);
                var e = new Dictionary<string, object> { ["id"] = id, ["size"] = size }; saves.Add(e);
                try
                {
                    using var st = new StreamStorage(p.FatFile("SYSTEM", f), false);
                    var info = new Dictionary<string, object>();
                    using var save = Probe.OpenSave(p.baseKeys, st, info);
                    e["opens"] = true; e["header_cmac"] = info["header_cmac_validity"]; e["header_hash"] = info["header_hash_validity"];
                    var files = save.EnumerateEntries("/", "*", SearchOptions.RecurseSubdirectories).Where(x => x.Type == DirectoryEntryType.File).OrderBy(x => x.FullPath, StringComparer.Ordinal).ToList();
                    e["files"] = files.Select(x => new { path = x.FullPath, size = x.Size }).ToList();
                    foreach (var x in files)
                    {
                        byte[] data;
                        try { data = Probe.ReadAll(save, x.FullPath); } catch (Exception ex) { hits.Add(new { save = id, path = x.FullPath, read_error = ex.GetType().Name }); continue; }
                        bool secret = SecretSaves.Contains(id) || SecretName.IsMatch(x.FullPath);
                        if (!secret && (data.Length <= 64 || Heads.Contains(id)))   // headers of the version stores
                            e["head_" + x.FullPath] = H(data.AsSpan(0, Math.Min(data.Length, 160)));
                        if (!secret && ((id == "8000000000000180" && x.FullPath == "/version_list_db") || (id == "8000000000000045" && x.FullPath == "/req_version_db")))
                        {   // 16-byte entries {u64 id, u32 version, u32 required-or-zero}, until the first all-zero entry
                            var ents = new List<string>();
                            for (int o = 0; o + 16 <= data.Length && BitConverter.ToUInt64(data, o) != 0; o += 16) ents.Add($"{BitConverter.ToUInt64(data, o):x16} {BitConverter.ToUInt32(data, o + 8)} {BitConverter.ToUInt32(data, o + 12)}");
                            e["entries_" + x.FullPath] = ents;
                        }
                        foreach (var (tid, nd) in needles)
                            for (int from = 0; from <= data.Length - 8;)
                            {
                                int at = data.AsSpan(from).IndexOf(nd); if (at < 0) break; at += from; from = at + 1;
                                var h = new Dictionary<string, object> { ["id"] = tid, ["save"] = id, ["path"] = x.FullPath, ["file_size"] = data.Length, ["offset"] = at };
                                if (secret) h["content"] = "withheld (secret save or credential-like file name); offset only";
                                else
                                {
                                    int a = Math.Max(0, at - 64), b = Math.Min(data.Length, at + 8 + 96);
                                    h["u32_after_id"] = Enumerable.Range(0, 4).Where(k => at + 8 + k * 4 + 4 <= data.Length).Select(k => BitConverter.ToUInt32(data, at + 8 + k * 4)).ToList();
                                    h["window_start"] = a; h["hit_at_window_index"] = at - a; h["window_hex"] = H(data.AsSpan(a, b - a));
                                }
                                hits.Add(h);
                            }
                    }
                }
                catch (Exception ex) { e["opens"] = false; e["error"] = ex.GetType().Name; }
            }
            var usr = p.Fat("USER");
            try { foreach (var f in usr.GetFiles("\\save").OrderBy(x => x, StringComparer.Ordinal)) user.Add(new { id = Path.GetFileName(f), size = usr.GetFileLength(f) }); }
            catch (Exception ex) { res["user_error"] = ex.GetType().Name; }
        }
        finally { p.CloseNand(); }
        // add-on content: stored required_application_version (value offset 0x10) against the installed game version
        try
        {
            var ks = p.MakeKeys(p.emuSeed);
            var tgt = p.targets.First(t => t.Label == "emuMMC");
            var (axs, _) = Probe.OpenSd(tgt.FsRoot, ks);
            using var f = Probe.OpenRead(axs, "/8000000000000124");
            using var db = new SaveDataFileSystem(ks, new FileStorage(f), IntegrityCheckLevel.IgnoreOnInvalid, true);
            var ents = Parsers.ParseImkv(Probe.ReadAll(db, "/meta/imkvdb.arc"));
            ulong AppOf(ImkvEntry e) => e.Key.Type == 0x80 ? e.Key.Id : System.Buffers.Binary.BinaryPrimitives.ReadUInt64LittleEndian(e.Value.AsSpan(8));
            var addons = new List<object>();
            foreach (var e in ents.Where(e => e.Key.Type == 0x82))
            {
                ulong app = AppOf(e);
                uint inst = ents.Where(x => x.Key.Type is 0x80 or 0x81 && (AppOf(x) & ~0x800UL) == app).Select(x => x.Key.Version).DefaultIfEmpty(0u).Max();
                addons.Add(new { addon = e.Key.Id.ToString("x16"), addon_version = e.Key.Version, application = app.ToString("x16"), stored_required_application_version = System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(e.Value.AsSpan(0x10)), installed_game_version = inst });
            }
            res["addon_content"] = addons;
            Console.WriteLine("add-on content: " + string.Join("; ", addons.Select(a => a.ToString())));
        }
        catch (Exception ex) { res["addon_error"] = ex.GetType().Name; }
        File.WriteAllText(Path.Combine(outDir, "scan-saves.json"), JsonSerializer.Serialize(res, new JsonSerializerOptions { WriteIndented = true }));

        Console.WriteLine("save id          | size        | opens | cmac    | files");
        foreach (Dictionary<string, object> e in saves.Cast<Dictionary<string, object>>())
            Console.WriteLine($"{e["id"],-16} | {e["size"],11} | {e.GetValueOrDefault("opens"),-5} | {e.GetValueOrDefault("header_cmac"),-7} | {((e.GetValueOrDefault("files") as System.Collections.ICollection)?.Count ?? 0)}");
        Console.WriteLine($"user saves: {user.Count}");
        Console.WriteLine($"hits: {hits.Count}");
        foreach (var h in hits.OfType<Dictionary<string, object>>()) Console.WriteLine($"  {h["id"]} in save {h["save"]} {h["path"]} @{h["offset"]} (file size {h["file_size"]})");
        Console.WriteLine("wrote " + Path.Combine(outDir, "scan-saves.json"));
        return 0;
    }
}
