using System.Buffers.Binary;
using System.Text;
using LibHac;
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

// S5 to S8: edit the copies under work\after, then verify them from scratch.
public partial class Stage
{
    const string Save124 = "/8000000000000124";

    // A save image opened from a file in work\ (plain) or through the NAX0 chain (SD save).
    sealed class Img : IDisposable
    {
        public IStorage St; public SaveDataFileSystem Fs; IFile file;

        public static Img Plain(string path, KeySet ks, bool write, IntegrityCheckLevel level)
        {
            var i = new Img { St = new LocalStorage(path, write ? FileAccess.ReadWrite : FileAccess.Read) };
            i.Fs = new SaveDataFileSystem(ks, i.St, level, true);
            return i;
        }

        public static Img Nax(string sdroot, KeySet ks, bool write, IntegrityCheckLevel level)
        {
            var (axs, _) = Probe.OpenSd(sdroot, ks);
            var i = new Img { file = Probe.OpenRead(axs, Save124, write ? OpenMode.ReadWrite : OpenMode.Read) };
            i.St = new FileStorage(i.file);
            i.Fs = new SaveDataFileSystem(ks, i.St, level, true);
            return i;
        }

        public void Dispose() { Fs?.Dispose(); St?.Flush(); St?.Dispose(); file?.Dispose(); }
    }

    static void FsPath(string path, Func<LibHac.Fs.Path, Result> f)
    {
        using var p = new LibHac.Fs.Path();
        PathFunctions.SetUpFixedPath(ref p.Ref(), Encoding.ASCII.GetBytes(path)).ThrowIfFailure();
        f(p).ThrowIfFailure();
    }

    // Replaces a whole file inside a save (delete if present, create with the exact size, write).
    static void ReplaceFile(IFileSystem fs, string path, byte[] data)
    {
        bool exists = fs.GetEntryType(out _, new U8Span(path)).IsSuccess();
        if (exists) FsPath(path, p => fs.DeleteFile(in p));
        FsPath(path, p => fs.CreateFile(in p, data.Length, CreateFileOptions.None));
        using var f = Probe.OpenRead(fs, path, OpenMode.Write);
        f.Write(0, data, WriteOption.None).ThrowIfFailure();
        f.Flush().ThrowIfFailure();
    }

    static void WriteAt(IFileSystem fs, string path, long offset, byte[] data)
    {
        using var f = Probe.OpenRead(fs, path, OpenMode.Write);
        f.Write(offset, data, WriteOption.None).ThrowIfFailure();
        f.Flush().ThrowIfFailure();
    }

    static byte[] ReadAt(IFile f, long off, int len)
    {
        var b = new byte[len];
        f.Read(out long n, off, b).ThrowIfFailure();
        if (n != len) throw new EndOfStreamException();
        return b;
    }

    // Commit, then (SD save only) sign with the seed-unique key, then mirror header A over header B.
    void Finish(Img img, bool seedUnique)
    {
        img.Fs.Commit(ks).ThrowIfFailure();   // LibHac: flush IVFC, SHA-256 at 0x108, device-key CMAC at 0x0, header B and master hashes B untouched
        var a = new byte[0x4000];
        img.St.Read(0, a).ThrowIfFailure();
        // copy master hash A over B (offsets from the layout), then SHA-256 over 0x300..0x4000, then CMAC over 0x100..0x300
        var lay = img.Fs.Header.Layout;
        int size = Convert.ToInt32(lay.IvfcMasterHashSize);
        a.AsSpan(Convert.ToInt32(lay.IvfcMasterHashOffsetA), size).CopyTo(a.AsSpan(Convert.ToInt32(lay.IvfcMasterHashOffsetB), size));
        if (lay.Version >= 327680) a.AsSpan(Convert.ToInt32(lay.FatIvfcMasterHashA), size).CopyTo(a.AsSpan(Convert.ToInt32(lay.FatIvfcMasterHashB), size));
        System.Security.Cryptography.SHA256.HashData(a.AsSpan(0x300, 0x4000 - 0x300), a.AsSpan(0x108, 32));
        Span<byte> mac = stackalloc byte[16];
        Aes.CalculateCmac(mac, a.AsSpan(0x100, 0x200), seedUnique ? ks.SeedUniqueSaveMacKey.DataRo : ks.DeviceUniqueSaveMacKeys[0].DataRo);
        mac.CopyTo(a);
        img.St.Write(0, a).ThrowIfFailure();
        img.St.Write(0x4000, a).ThrowIfFailure();   // header B = header A
        img.St.Flush().ThrowIfFailure();
    }

    static int CompareKey(MetaKey a, MetaKey b) => (a.Id, a.Version, a.Type, a.InstallType).CompareTo((b.Id, b.Version, b.Type, b.InstallType));

    // ---- S5 ------------------------------------------------------------------------------------------------------

    internal static List<ContentRec> ReadContents(string sdroot, KeySet keys)
    {
        var (saves, _) = Probe.OpenSd(sdroot, keys);
        using var file = Probe.OpenRead(saves, Save124);
        using var storage = new FileStorage(file);
        using var fs = new SaveDataFileSystem(keys, storage, IntegrityCheckLevel.ErrorOnInvalid, true);
        return ContentsFromArc(ReadArc(fs));
    }

    const string Arc = "/meta/imkvdb.arc";

    // The archive bytes, or null when the file does not exist in the save (nothing was ever installed on this SD).
    internal static byte[] ReadArc(IFileSystem fs) =>
        fs.GetEntryType(out _, new U8Span(Arc)) is { } r && ResultFs.PathNotFound.Includes(r) ? null : Probe.ReadAll(fs, Arc);

    // A console that never got a version list has the save (45, 180) but neither of its two files: nothing to lower, null.
    // One file without the other is damage and still fails in ReadAll.
    internal static (byte[] db, byte[] header)? ReadVersionStore(IFileSystem fs, string file, string hdr)
    {
        bool Missing(string p) => fs.GetEntryType(out _, new U8Span(p)) is { } r && ResultFs.PathNotFound.Includes(r);
        if (Missing(file) && Missing(hdr)) return null;
        return (Probe.ReadAll(fs, file), Probe.ReadAll(fs, hdr));
    }

    // A missing or empty archive is an empty list; an archive with only the header is parsed as no entries.
    internal static List<ContentRec> ContentsFromArc(byte[] arc) =>
        arc == null || arc.Length == 0 ? new() : Parsers.ParseImkv(arc).SelectMany(e => e.Contents).ToList();

    // existing == null: /meta/imkvdb.arc does not exist yet. /meta is created only if it is missing, then the file with the exact length.
    // Otherwise the existing file is resized (when needed) and rewritten in place.
    internal static void WriteArc(IFileSystem fs, byte[] existing, byte[] bytes, long free)
    {
        if (existing != null)
        {
            using var f = Probe.OpenRead(fs, Arc, OpenMode.ReadWrite);
            if (bytes.Length != existing.Length) f.SetSize(bytes.Length).ThrowIfFailure();
            f.Write(0, bytes, WriteOption.None).ThrowIfFailure();
            f.Flush().ThrowIfFailure();
            return;
        }
        // the journal needs room for the new file and the changed blocks: refuse early, with a clear message
        long need = 2L * bytes.Length + 0x10000;
        if (free < need) throw new IOException($"save 124 has {free} bytes free, but creating /meta/imkvdb.arc ({bytes.Length} bytes) needs {need}");
        if (!fs.GetEntryType(out _, new U8Span("/meta")).IsSuccess()) FsPath("/meta", p => fs.CreateDirectory(in p));
        ReplaceFile(fs, Arc, bytes);   // creates the file with the exact length and writes it
    }

    string InsertMeta()
    {
        var d = new Dictionary<string, object>(); R["s5"] = d;
        using var img = Img.Nax(Path.Combine(After, "sdroot"), ks, true, IntegrityCheckLevel.ErrorOnInvalid);
        d["free_space_before"] = Probe.FreeSpace(img.Fs);
        // A card where nothing was ever installed has /meta (made by the console) but no archive: it is created below with the exact new length.
        var existing = ReadArc(img.Fs);
        bool create = existing == null;
        var before = existing ?? Array.Empty<byte>();
        bool empty = before.Length == 0;   // a missing or zero-length archive has no entries (as ContentsFromArc reads it)
        var entries = empty ? new List<ImkvEntry>() : Parsers.ParseImkv(before);
        long parsed = empty ? 0 : 12 + entries.Sum(e => 12L + 16 + e.ValueSize);
        d["arc_created"] = create;
        d["arc_size_before"] = before.Length; d["arc_parsed_length_before"] = parsed; d["entries_before"] = entries.Count;
        var list = Recs.EditDatabase(entries.Select(e => (e.Key, e.Value)), removedKeys, titles.Select(t => (t.Key, t.Value)));
        var referenced = list.SelectMany(e => Recs.ContentIds(e.value)).ToHashSet();
        var candidates = entries.Where(e => rplans.Any(r => r.Keys.Contains(e.Key)) || replaced.Any(r => r.old == e.Key) || movedKeys.Contains(e.Key)).ToDictionary(e => e.Key);
        var (trash, _) = Recs.SplitContent(candidates.Values.SelectMany(e => Recs.ContentIds(e.Value)), referenced);
        foreach (var rp in rplans)
        {
            foreach (var key in rp.Keys.Where(k => !candidates.ContainsKey(k)))
                rp.NoDbEntry.Add($"t{key.Type:x2}/v{key.Version}");
            rp.Shared = rp.Keys.Where(candidates.ContainsKey).SelectMany(k => Recs.ContentIds(candidates[k].Value))
                .Where(referenced.Contains).Distinct().ToList();
        }
        R["remove"] = new
        {
            apps = rplans.Select(r => new { app = r.App.ToString("x16"), keys_removed = r.Keys.Count(removedKeys.Contains),
                no_db_entry = r.NoDbEntry, kept_shared = r.Shared }).ToList(),
            trash = trash.Select(id => new { id, dir = VerifyMeta.NcaDir(Convert.FromHexString(id)) }).ToList()
        };
        var bytes = Parsers.BuildImkv(list);
        // exact-size archive stays exact-size; an archive with spare room keeps its size
        long target = create || before.Length == parsed ? bytes.Length : Math.Max(before.Length, bytes.Length);
        var padded = new byte[target]; bytes.CopyTo(padded, 0);
        WriteArc(img.Fs, existing, padded, long.Parse(Probe.FreeSpace(img.Fs)));
        Finish(img, seedUnique: true);
        MoveEntries(entries);
        d["arc_size_after"] = target; d["entries_after"] = list.Count; d["free_space_after"] = Probe.FreeSpace(img.Fs);
        d["added_keys"] = titles.Select(t => $"{t.Key.Id:x16}/v{t.Key.Version}/t{t.Key.Type:x2}").ToList();
        return $"{entries.Count} -> {list.Count} entries, arc {before.Length} -> {target} bytes (exact-size before: {before.Length == parsed}); CMAC re-signed with the seed-unique key; header B mirrored";
    }

    // ---- removal plan: --remove <app id> ------------------------------------------------------------------------------

    sealed class RemovePlan { public ulong App; public List<MetaKey> Keys = new(); public List<string> Shared = new(), NoDbEntry = new(); }
    readonly List<RemovePlan> rplans = new();
    HashSet<MetaKey> removedKeys = new();

    static int RecordCount(byte[] value)
    {
        if (value.Length < 0x208) throw new InvalidDataException(".val header is truncated");
        uint count = BinaryPrimitives.ReadUInt32LittleEndian(value);
        if (value.Length != 0x208 + count * 24L) throw new InvalidDataException(".val size does not match its record count");
        return (int)count;
    }

    void PlanRemove()
    {
        if (removes.Count == 0) return;
        if (removes.Distinct().Count() != removes.Count) throw new ArgumentException("the same --remove id is given twice");
        using var img = Img.Plain(Path.Combine(Before, "nand", "8000000000000040"), ks, false, IntegrityCheckLevel.ErrorOnInvalid);
        var idx = Probe.ReadAll(img.Fs, "/index");
        var live = Recs.ReadIndex(idx, out _).Select(e => BinaryPrimitives.ReadUInt64LittleEndian(e)).ToHashSet();
        foreach (var app in removes)
        {
            if (!live.Contains(app)) throw new InvalidDataException($"--remove {app:x16}: no application record with this id");
            var v = Probe.ReadAll(img.Fs, "/kvs/" + Parsers.KvsName(app) + ".val");
            int n = RecordCount(v);
            var rp = new RemovePlan { App = app };
            for (int i = 0; i < n; i++)
            {
                var r = v.AsSpan(0x208 + i * 24, 24);
                if (r[16] != 5) throw new InvalidDataException($"--remove {app:x16}: a record is on storage {r[16]}, not on the SD card (5); refused");
                rp.Keys.Add(Parsers.ParseKey(r));
            }
            rplans.Add(rp);
        }
        var removedFiles = removes.Select(app => Parsers.KvsName(app) + ".val").ToHashSet(StringComparer.OrdinalIgnoreCase);
        var surviving = new HashSet<MetaKey>();
        foreach (var file in Probe.Ls(img.Fs, "/kvs").Where(e => e.Type == DirectoryEntryType.File &&
                     e.Name.EndsWith(".val", StringComparison.OrdinalIgnoreCase) && !removedFiles.Contains(e.Name)))
        {
            var value = Probe.ReadAll(img.Fs, file.FullPath);
            int count = RecordCount(value);
            for (int i = 0; i < count; i++)
                surviving.Add(Parsers.ParseKey(value.AsSpan(0x208 + i * 24, 16)));
        }
        removedKeys = Recs.RemovedKeys(rplans.SelectMany(r => r.Keys), surviving);
    }

    // ---- plan: which records each application gets (new or existing application) ----------------------------------

    sealed class AppPlan
    {
        public ulong App; public byte[] Header;   // Header == null: new application
        public List<(MetaKey key, byte[] raw)> Recs; public List<MetaKey> Added = new(); public uint? V;
    }
    readonly Dictionary<ulong, AppPlan> plans = new();

    internal static List<string> DropDuplicates(List<Title> titles)
    {
        var seen = new Dictionary<MetaKey, Title>();
        var skipped = new List<string>();
        foreach (var t in titles)
            if (!seen.TryAdd(t.PlanKey, t)) { t.Skip = true; skipped.Add($"{t.Cnmt.Id:x16} v{t.Cnmt.Version} duplicate, already given by {seen[t.PlanKey].Name}"); }
        // two versions of one Patch in one run (a repack plus a newer update): only the highest is installed
        foreach (var grp in titles.Where(t => t.Cnmt.Type == 0x81 && !t.Skip).GroupBy(t => t.Cnmt.Id).Where(g => g.Select(t => t.Cnmt.Version).Distinct().Count() > 1))
            foreach (var t in grp.OrderByDescending(t => t.Cnmt.Version).Skip(1)) { t.Skip = true; skipped.Add($"{t.Cnmt.Id:x16} v{t.Cnmt.Version} superseded by v{grp.Max(x => x.Cnmt.Version)} in this run"); }
        titles.RemoveAll(t => t.Skip);
        return skipped;
    }

    internal static void UseKeys(KeySet keys, Dictionary<string, byte[]> tickets)
    {
        keys.ExternalKeySet.Clear();
        foreach (var ticket in tickets.Values)
            if (ticket[0x281] == 0)
                keys.ExternalKeySet.Add(new RightsId(Tickets.RightsId(ticket)), new LibHac.Spl.AccessKey(ticket.AsSpan(0x180, 16)));
    }

    void Plan()
    {
        using var img = Img.Plain(Path.Combine(Before, "nand", "8000000000000040"), ks, false, IntegrityCheckLevel.ErrorOnInvalid);
        var idx = Probe.ReadAll(img.Fs, "/index");
        var live = Recs.ReadIndex(idx, out _).Select(e => BinaryPrimitives.ReadUInt64LittleEndian(e)).ToHashSet();
        // the same content meta in two files (a game with its DLC plus the separate DLC): the first file in the input order is used
        var skipped = DropDuplicates(titles);   // also drops the older versions of one Patch in this run
        foreach (var g in titles.GroupBy(t => t.Cnmt.ApplicationId).ToList())
        {
            ulong app = g.Key; bool existing = live.Contains(app) && !removes.Contains(app);   // a removed application is installed fresh
            var old = new List<(MetaKey key, byte[] raw)>(); byte[] header = null;
            if (existing)
            {
                var v = Probe.ReadAll(img.Fs, "/kvs/" + Parsers.KvsName(app) + ".val");
                header = v[..0x208];
                uint n0 = BinaryPrimitives.ReadUInt32LittleEndian(v);
                if (v.Length != 0x208 + n0 * 24) throw new InvalidDataException($"{app:x16}: .val size does not match its record count");
                for (int i = 0; i < n0; i++) { var r = v.AsSpan(0x208 + i * 24, 24).ToArray(); old.Add((Parsers.ParseKey(r), r)); }
            }
            else if (!g.Any(t => t.Cnmt.Type == 0x80)) throw new InvalidDataException($"application {app:x16} is not installed and no Application content meta is in this run");
            var (recs, skip, replace) = Recs.Merge(old, g.Select(t => t.PlanKey).ToList());
            foreach (var t in g.Where(t => skip.Contains(t.PlanKey)).ToList())
            {
                t.Skip = true;
                uint have = old.First(o => o.key.Id == t.Cnmt.Id && o.key.Type == t.Cnmt.Type).key.Version;
                skipped.Add($"{t.Cnmt.Id:x16} v{t.Cnmt.Version} " + (have == t.Cnmt.Version ? "already installed" : $"newer version v{have} is installed"));
            }
            foreach (var (was, now) in replace) replaced.Add((app, was, now, g.First(t => t.PlanKey == now).Name));
            var added = g.Where(t => !t.Skip).Select(t => t.PlanKey).ToList();
            if (added.Count == 0) continue;
            plans[app] = new AppPlan { App = app, Header = header, Recs = recs, Added = added, V = Recs.HighestVersion(recs.Select(r => r.key)) };
        }
        titles.RemoveAll(t => t.Skip);
        removedKeys.UnionWith(replaced.Select(r => r.old));   // the old database key goes, its NCAs follow the removal rules in S5
        var replacedReport = replaced.Select(r => new { title_id = r.old.Id.ToString("x16"), app = r.app.ToString("x16"), type = "0x" + r.old.Type.ToString("x2"), old_version = r.old.Version, new_version = r.added.Version, file = r.file }).ToList();
        R["plan"] = new { skipped, replaced = replacedReport, apps = plans.Values.Select(p => new { app = p.App.ToString("x16"), existing = p.Header != null, V = p.V, records = p.Recs.Count, added = p.Added.Count }).ToList() };
        if (skipped.Count > 0) Console.WriteLine("skipped: " + string.Join("; ", skipped));
        if (replaced.Count > 0) Console.WriteLine("replaced: " + string.Join("; ", replaced.Select(r => $"{r.old.Id:x16} v{r.old.Version} -> v{r.added.Version} ({r.file})")));
    }

    readonly List<(ulong app, MetaKey old, MetaKey added, string file)> replaced = new();

    // ---- S6b: lower the avm version stores ---------------------------------------------------------------------------

    readonly List<(string save, Recs.VerChange c)> vchanges = new();

    string VersionStores()
    {
        var d = new Dictionary<string, object>(); R["s6b"] = d;
        var report = new List<object>(); var saved = new List<string>();
        foreach (var (save, file, hdr, isList) in new[] { ("8000000000000045", "/req_version_db", "/req_version_header", false), ("8000000000000180", "/version_list_db", "/version_list_header", true) })
        {
            using var st = ReadStore(save);
            using var fs = new SaveDataFileSystem(ks, st, IntegrityCheckLevel.ErrorOnInvalid, true);
            if (ReadVersionStore(fs, file, hdr) is not var (db, head)) continue;
            int count = Recs.StoreCount(head, db.Length);
            var changes = new List<Recs.VerChange>();
            foreach (var p in plans.Values)
            {
                var found = Recs.Found(db, count, p.App);
                var ch = p.V is uint v ? (isList ? Recs.PlanList(db, count, p.App, v) : Recs.PlanReq(db, count, p.App, v)) : new List<Recs.VerChange>();
                changes.AddRange(ch);
                report.Add(new { save, store = file, app = p.App.ToString("x16"), found, V = p.V, lowered = ch.Select(c => $"{c.Id:x16} {c.Field} {c.Before} -> {c.After}").ToList() });
            }
            if (changes.Count == 0) continue;
            foreach (var x in new[] { Before, After })
                using (var s = probe.FatFile("SYSTEM", "\\save\\" + save)) CopyOut(s, Path.Combine(x, "nand", save));
            using (var img = Img.Plain(Path.Combine(After, "nand", save), ks, true, IntegrityCheckLevel.ErrorOnInvalid))
            {
                foreach (var c in changes) { var b = new byte[4]; BinaryPrimitives.WriteUInt32LittleEndian(b, c.After); WriteAt(img.Fs, file, c.Offset, b); vchanges.Add((save, c)); }
                Finish(img, seedUnique: false);
            }
            saved.Add(save);
        }
        d["apps"] = report; d["saves_edited"] = saved;
        return saved.Count == 0 ? "no version store entry is above V: nothing to change" : $"lowered entries in save(s) {string.Join(", ", saved)}: " + string.Join("; ", vchanges.Select(v => $"{v.c.Id:x16} {v.c.Field} {v.c.Before} -> {v.c.After}"));
    }

    // ---- S6 ------------------------------------------------------------------------------------------------------

    string AppRecords()
    {
        var d = new Dictionary<string, object>(); R["s6"] = d;
        using var img = Img.Plain(Path.Combine(After, "nand", "8000000000000040"), ks, true, IntegrityCheckLevel.ErrorOnInvalid);
        d["free_space_before"] = Probe.FreeSpace(img.Fs);
        var idx = Probe.ReadAll(img.Fs, "/index");
        var live = Recs.ReadIndex(idx, out ulong seq);
        int cnt = live.Count;
        d["header_seq"] = seq; d["live_before"] = cnt;
        if (cnt - rplans.Count + plans.Values.Count(p => p.Header == null) > 8192)
            throw new InvalidDataException("index is full");
        _ = checked(seq + (ulong)plans.Count);

        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var done = new List<object>();
        foreach (var rp in rplans)
        {   // removal: delete the .val, drop the index entry (later entries move up)
            string vp = "/kvs/" + Parsers.KvsName(rp.App) + ".val";
            FsPath(vp, p => img.Fs.DeleteFile(in p));
            if (!Recs.DropApp(live, rp.App)) throw new InvalidDataException($"{rp.App:x16} is not in the index");
            done.Add(new { removed = rp.App.ToString("x16"), records = rp.Keys.Count });
        }
        foreach (var pl in plans.Values)
        {
            string path = "/kvs/" + Parsers.KvsName(pl.App) + ".val";
            // existing application: the old header stays verbatim except N (0x0), the time (0x68) and byte 0x72; launch fields (0x10..0x4F) are never touched
            byte[] header = pl.Header ?? new byte[0x208];
            if (pl.Header == null) new byte[] { 2, 0, 1, 0 }.CopyTo(header, 0x70);
            BinaryPrimitives.WriteUInt32LittleEndian(header, (uint)pl.Recs.Count);
            BinaryPrimitives.WriteUInt64LittleEndian(header.AsSpan(0x68), (ulong)now);
            header[0x72] = Recs.Header72(pl.Recs.Select(r => r.key), pl.Header == null ? null : header[0x72]);
            ReplaceFile(img.Fs, path, header.Concat(pl.Recs.SelectMany(r => r.raw)).ToArray());
            Recs.TouchApp(live, pl.App, ref seq);   // slot 0, LastUpdated = sequence + 1
            done.Add(new { app = pl.App.ToString("x16"), existing = pl.Header != null, records = pl.Recs.Count, added = pl.Added.Select(k => $"t{k.Type:x2}/v{k.Version}").ToList(), byte_0x72 = header[0x72], file = Path.GetFileName(path) });
        }
        foreach (var app in Moves)
        {   // the record only changes its storage id; header and index stay as they are
            string path = "/kvs/" + Parsers.KvsName(app) + ".val";
            var v = Probe.ReadAll(img.Fs, path);
            for (int i = 0; i < RecordCount(v); i++) v[0x208 + i * 24 + 16] = 4;
            WriteAt(img.Fs, path, 0, v);
            done.Add(new { moved = app.ToString("x16"), records = RecordCount(v) });
        }
        Recs.CheckIndex(live, seq, slot0IsNewest: plans.Count > 0);   // the touched entry is slot 0 with LastUpdated = seq; the others keep their order
        BinaryPrimitives.WriteUInt64LittleEndian(idx, seq);
        BinaryPrimitives.WriteUInt32LittleEndian(idx.AsSpan(8), (uint)live.Count);
        for (int i = 0; i < live.Count; i++) live[i].CopyTo(idx, 16 + i * 24);   // stale slots beyond the count stay as they were
        for (int i = live.Count; i < cnt; i++) idx.AsSpan(16 + i * 24, 24).Clear();   // slots freed by a removal are zeroed
        WriteAt(img.Fs, "/index", 0, idx[..(16 + Math.Max(live.Count, cnt) * 24)]);   // only the bytes that change; untouched blocks stay as they are
        Finish(img, seedUnique: false);
        d["apps"] = done; d["live_after"] = live.Count; d["header_seq_after"] = seq; d["free_space_after"] = Probe.FreeSpace(img.Fs);
        return string.Join("; ", done.Select(x => x.ToString())) + $"; live index entries {cnt} -> {live.Count}";
    }

    // ---- S7 ------------------------------------------------------------------------------------------------------

    static void AddTicket(Dictionary<string, byte[]> all, byte[] ticket)
    {
        string rights = Parsers.Hex(Tickets.RightsId(ticket));
        if (!all.TryAdd(rights, ticket) && !all[rights].AsSpan().SequenceEqual(ticket))
            throw new InvalidDataException("NSPs contain different tickets for the same rights ID");
    }

    Dictionary<string, byte[]> NeededTickets() => NeededTickets(titles);

    internal static Dictionary<string, byte[]> NeededTickets(IEnumerable<Title> titles)
    {
        // Only the tickets that the NCAs of a title in this run need. The first title in the input order wins a conflict
        // when the title key block and the key type are equal; a different title key is refused.
        var all = new Dictionary<string, (byte[] ticket, string file)>();
        foreach (var t in titles)
            foreach (string rights in t.Ncas.Where(n => n.NeedsTicket).Select(n => n.RightsId).Distinct())
            {
                var ticket = t.Tickets[rights];
                if (all.TryAdd(rights, (ticket, t.Name))) continue;
                var (first, file) = all[rights];
                if (first.AsSpan(0x180, 0x100).SequenceEqual(ticket.AsSpan(0x180, 0x100)) && first[0x281] == ticket[0x281]) continue;
                throw new InvalidDataException($"{file} and {t.Name} contain tickets with different title keys for the same rights ID");
            }
        return all.ToDictionary(x => x.Key, x => x.Value.ticket);
    }

    string TicketsStep()
    {
        var d = new Dictionary<string, object>(); R["s7"] = d;
        var need = NeededTickets();
        using var studyStream = ReadStore("80000000000000e1");
        using var studyFs = new SaveDataFileSystem(ks, studyStream, IntegrityCheckLevel.ErrorOnInvalid, true);
        var list = Probe.ReadAll(studyFs, "/ticket_list.bin");
        int slots = list.Length / 0x20;
        int marker = Tickets.UsedSlots(list);
        var markerRec = list.AsSpan(marker * 0x20, 0x20).ToArray();
        d["list_slots"] = slots; d["used_records"] = marker; d["marker_valid"] = true;

        // study ticket.bin structure (only the rights id, ticket id, account id, key type and signature type are read; never the key block)
        using var tf = Probe.OpenRead(studyFs, "/ticket.bin");
        tf.GetSize(out long tsize).ThrowIfFailure();
        d["ticket_bin_size"] = tsize; d["ticket_bin_slots_of_0x400"] = tsize / 0x400; d["ticket_bin_size_is_multiple_of_0x400"] = tsize % 0x400 == 0;
        if (tsize % 0x400 != 0 || !Tickets.Fits(marker, 0, slots, tsize / 0x400))
            throw new InvalidDataException("ticket.bin does not have space for the used records and end slot");
        int rightsMatch = 0, common = 0, tidFromTicket = 0, accFromTicket = 0, sig4 = 0;
        var tidList = new HashSet<ulong>(); var accList = new HashSet<uint>(); var unkList = new HashSet<uint>();
        for (int i = 0; i < marker; i++)
        {
            long b = i * 0x400L;
            var rid = ReadAt(tf, b + 0x2A0, 16);
            if (rid.AsSpan().SequenceEqual(list.AsSpan(i * 0x20, 16))) rightsMatch++;
            if (BinaryPrimitives.ReadUInt32LittleEndian(ReadAt(tf, b, 4)) == 0x10004) sig4++;
            if (ReadAt(tf, b + 0x281, 1)[0] != 0) continue;   // personalized ticket: not a model for ours
            common++;
            ulong ltid = BinaryPrimitives.ReadUInt64LittleEndian(list.AsSpan(i * 0x20 + 16)); uint lacc = BinaryPrimitives.ReadUInt32LittleEndian(list.AsSpan(i * 0x20 + 24)), lunk = BinaryPrimitives.ReadUInt32LittleEndian(list.AsSpan(i * 0x20 + 28));
            if (ltid == BinaryPrimitives.ReadUInt64LittleEndian(ReadAt(tf, b + 0x290, 8))) tidFromTicket++;
            if (lacc == BinaryPrimitives.ReadUInt32LittleEndian(ReadAt(tf, b + 0x2B0, 4))) accFromTicket++;
            tidList.Add(ltid); accList.Add(lacc); unkList.Add(lunk);
        }
        d["matching_rights_id_count"] = rightsMatch;
        d["rsa2048_sha256_count"] = sig4;
        d["common_tickets"] = common;
        if (rightsMatch != marker) throw new InvalidDataException("ticket.bin slot i does not hold the ticket of list record i");
        var listed = Enumerable.Range(0, marker).Select(i => Parsers.Hex(list.AsSpan(i * 0x20, 16))).ToList();
        var toWrite = new List<(byte[] tik, int at)>();   // at >= 0: replaces the installed ticket of a replaced title in place
        var replacedIds = replaced.Select(r => r.old.Id.ToString("x16")).ToHashSet();   // the rights ID starts with the title ID
        foreach (var (rights, tik) in need)
        {
            if (tik.Length < 0x2C0 || tik.Length > 0x400 || BinaryPrimitives.ReadUInt32LittleEndian(tik) != 0x10004)
                throw new InvalidDataException("NSP ticket is not a RSA-2048 SHA-256 ticket of 0x2C0..0x400 bytes");
            if (tik[0x281] != 0) throw new InvalidDataException("personalized NSP tickets are unsupported");
            int at = listed.IndexOf(rights);
            if (at < 0) { toWrite.Add((tik, -1)); continue; }
            var installed = ReadAt(tf, at * 0x400L, 0x2C0);
            if (installed.AsSpan(0x180, 0x100).SequenceEqual(tik.AsSpan(0x180, 0x100)) && installed[0x281] == tik[0x281]) continue;   // same title key
            if (!replacedIds.Contains(rights[..16]))
                throw new InvalidDataException($"an installed ticket for rights ID {rights} has another title key and installed content may still need it");
            toWrite.Add((tik, at));
        }
        int appended = toWrite.Count(x => x.at < 0);
        d["identical_existing_count"] = need.Count - toWrite.Count;
        d["added_count"] = appended; d["replaced_count"] = toWrite.Count - appended;
        if (toWrite.Count == 0) return $"{marker} used records; no new tickets";
        if (!Tickets.Fits(marker, appended, slots, tsize / 0x400))
            throw new InvalidDataException("no free ticket slots for all new tickets and the end marker");

        if (common == 0 && marker != 0) throw new InvalidDataException("no common ticket to copy the field conventions from");
        bool tidTicket = tidFromTicket == common, accTicket = accFromTicket == common;
        if (!tidTicket && tidList.Count != 1) throw new InvalidDataException("list ticket_id is neither the ticket's field nor constant");
        if (!accTicket && accList.Count != 1) throw new InvalidDataException("list account_id is neither the ticket's field nor constant");
        if (marker != 0 && unkList.Count != 1) throw new InvalidDataException("list unknown u32 is not constant");

        // a ticket has to be written: now (and only now) e1 is copied into work\ (it holds plaintext title keys)
        foreach (var x in new[] { Before, After })
        {
            using var s = probe.FatFile("SYSTEM", "\\save\\80000000000000e1"); CopyOut(s, Path.Combine(x, "nand", "80000000000000e1"));
        }
        R["e1_staged"] = true;
        using var img = Img.Plain(Path.Combine(After, "nand", "80000000000000e1"), ks, true, IntegrityCheckLevel.ErrorOnInvalid);
        d["free_space_before"] = Probe.FreeSpace(img.Fs);
        int usedBefore = marker;
        foreach (var (tik, at) in toWrite)
        {
            var rid = Tickets.RightsId(tik);
            long number = at >= 0 ? at : marker;
            var slot = new byte[0x400]; tik.CopyTo(slot, 0);
            var rec = new byte[0x20]; rid.CopyTo(rec, 0);
            BinaryPrimitives.WriteUInt64LittleEndian(rec.AsSpan(16), tidTicket ? BinaryPrimitives.ReadUInt64LittleEndian(tik.AsSpan(0x290)) : tidList.First());
            BinaryPrimitives.WriteUInt32LittleEndian(rec.AsSpan(24), accTicket ? BinaryPrimitives.ReadUInt32LittleEndian(tik.AsSpan(0x2B0)) : accList.First());
            BinaryPrimitives.WriteUInt32LittleEndian(rec.AsSpan(28), unkList.SingleOrDefault());
            WriteAt(img.Fs, "/ticket.bin", number * 0x400L, slot);
            WriteAt(img.Fs, "/ticket_list.bin", number * 0x20L, rec);
            if (at >= 0) continue;
            WriteAt(img.Fs, "/ticket_list.bin", (marker + 1) * 0x20L, markerRec);   // same bytes as the existing end marker
            marker++;
        }
        Finish(img, seedUnique: false);
        return $"{usedBefore} -> {marker} used records; {appended} added, {toWrite.Count - appended} replaced";
    }

    // ---- S8 ------------------------------------------------------------------------------------------------------

    internal record Headers(bool a_equals_b, string hash_valid_a, string hash_valid_b,
        string cmac_valid_a, string cmac_valid_b, string key)
    {
        internal bool Valid(bool written) => (!written || a_equals_b) && hash_valid_a == "Valid" &&
            hash_valid_b == "Valid" && cmac_valid_a == "Valid" && cmac_valid_b == "Valid";

        internal void RequireValid(bool written)
        {
            if (!Valid(written)) throw new InvalidDataException("save header hash, CMAC or copy check failed");
        }
    }

    internal static Headers HeaderState(IStorage st, KeySet k, byte[] seedKey)
    {
        var raw = new byte[0x8000];
        st.Read(0, raw).ThrowIfFailure();
        var a = new Header(st, k);
        var b = new Header(st.Slice(0x4000), k);
        string Mac(Header h, IStorage storage) => seedKey == null ? h.SignatureValidity.ToString()
            : Probe.CmacMatches(storage, seedKey) ? "Valid" : "Invalid";
        return new Headers(raw.AsSpan(0, 0x4000).SequenceEqual(raw.AsSpan(0x4000)),
            a.HeaderHashValidity.ToString(), b.HeaderHashValidity.ToString(),
            Mac(a, st), Mac(b, st.Slice(0x4000)), seedKey == null ? "device" : "seed-unique");
    }

    static object Diff(string a, string b)
    {
        using var fa = new FileStream(a, FileMode.Open, FileAccess.Read, FileShare.Read); using var fb = new FileStream(b, FileMode.Open, FileAccess.Read, FileShare.Read);
        long bytes = 0; var blocks = new List<long>();
        var x = new byte[0x4000]; var y = new byte[0x4000];
        for (long off = 0; off < Math.Max(fa.Length, fb.Length); off += 0x4000)
        {
            int na = fa.Read(x, 0, x.Length), nb = fb.Read(y, 0, y.Length);
            int diff = Math.Abs(na - nb);
            for (int i = 0; i < Math.Min(na, nb); i++) if (x[i] != y[i]) diff++;
            if (diff > 0) { bytes += diff; blocks.Add(off); }
        }
        return new { size_before = fa.Length, size_after = fb.Length, differing_bytes = bytes, changed_blocks = blocks.Count, first_block = blocks.Count > 0 ? "0x" + blocks[0].ToString("x") : null, last_block = blocks.Count > 0 ? "0x" + blocks[^1].ToString("x") : null };
    }

    string Verify()
    {
        var d = new Dictionary<string, object>(); R["s8"] = d;
        var fails = new List<string>();
        void Need(bool ok, string what) { if (!ok) fails.Add(what); }
        var ks2 = probe.MakeKeys(probe.emuSeed);   // fresh key set
        var seedKey = ks2.SeedUniqueSaveMacKey.DataRo.ToArray();

        void VerifyImage(Img img, Dictionary<string, object> info, string name, byte[] macKey = null)
        {
            var integrity = img.Fs.Verify(null);
            info["verify"] = integrity.ToString();
            Need(integrity == Validity.Valid, name + " Verify");
            var headers = HeaderState(img.St, ks2, macKey);
            info["header"] = headers;
            Need(headers.Valid(true), name + " header hash, CMAC or copy check");
        }

        // ---- 124
        var meta = new Dictionary<string, object>(); d["save_124"] = meta;
        using (var img = Img.Nax(Path.Combine(After, "sdroot"), ks2, false, IntegrityCheckLevel.ErrorOnInvalid))
        using (var bimg = Img.Nax(Path.Combine(Before, "sdroot"), ks2, false, IntegrityCheckLevel.ErrorOnInvalid))
        {
            VerifyImage(img, meta, "124", seedKey);
            var arc = Probe.ReadAll(img.Fs, "/meta/imkvdb.arc"); var ents = Parsers.ParseImkv(arc);
            var keys = ents.Select(e => e.Key).ToList();
            meta["entries"] = ents.Count; meta["sorted"] = keys.Zip(keys.Skip(1), (a, b) => CompareKey(a, b) < 0).All(x => x);
            meta["contains_new_keys_with_expected_values"] = titles.All(t => ents.Any(e => e.Key == t.Key && e.Value.AsSpan().SequenceEqual(t.Value)));
            Need((bool)meta["sorted"] && (bool)meta["contains_new_keys_with_expected_values"], "124 database content");
            meta["removed_keys_absent"] = removedKeys.All(k => titles.Any(t => t.Key == k) || !ents.Any(e => e.Key == k));
            Need((bool)meta["removed_keys_absent"], "124 removed keys still present");
            var oldArc = ReadArc(bimg.Fs);   // null: the archive did not exist before this run
            var oldEnts = (oldArc == null || oldArc.Length == 0 ? new List<ImkvEntry>() : Parsers.ParseImkv(oldArc)).Where(o => !removedKeys.Contains(o.Key) && !titles.Any(t => t.Key == o.Key)).ToList();
            meta["old_entries_identical"] = $"{oldEnts.Count(o => ents.Any(e => e.Key == o.Key && e.Value.AsSpan().SequenceEqual(o.Value)))}/{oldEnts.Count}";
            Need(oldEnts.All(o => ents.Any(e => e.Key == o.Key && e.Value.AsSpan().SequenceEqual(o.Value))), "124 old entries unchanged");
            meta["free_space_before"] = Probe.FreeSpace(bimg.Fs); meta["free_space_after"] = Probe.FreeSpace(img.Fs);
        }
        meta["file_diff"] = Diff(Path.Combine(Before, "sdroot", "Nintendo", "save", "8000000000000124"), Path.Combine(After, "sdroot", "Nintendo", "save", "8000000000000124"));

        // ---- 40
        var rec = new Dictionary<string, object>(); d["save_40"] = rec;
        string p40 = Path.Combine(After, "nand", "8000000000000040");
        using (var img = Img.Plain(p40, ks2, false, IntegrityCheckLevel.ErrorOnInvalid))
        using (var bimg = Img.Plain(Path.Combine(Before, "nand", "8000000000000040"), ks2, false, IntegrityCheckLevel.ErrorOnInvalid))
        {
            VerifyImage(img, rec, "40");
            var idx = Probe.ReadAll(img.Fs, "/index");
            int cnt = Recs.ReadIndex(idx, out ulong seq).Count;
            rec["index_live"] = cnt; rec["index_header_seq"] = seq; rec["live_descending"] = true;
            rec["slot0_app"] = BinaryPrimitives.ReadUInt64LittleEndian(idx.AsSpan(16)).ToString("x16");
            var vals = new List<object>();
            foreach (var pl in plans.Values)
            {
                var app = pl.App;
                var v = Probe.ReadAll(img.Fs, "/kvs/" + Parsers.KvsName(app) + ".val");
                uint n = BinaryPrimitives.ReadUInt32LittleEndian(v);
                bool sizeOk = v.Length == 0x208 + n * 24;
                var keysInVal = Enumerable.Range(0, (int)n).Select(i => Parsers.ParseKey(v.AsSpan(0x208 + i * 24, 16))).ToList();
                bool has = pl.Added.All(k => keysInVal.Contains(k)) && keysInVal.Count == pl.Recs.Count;
                bool sorted = keysInVal.Zip(keysInVal.Skip(1), (a, b) => Recs.Order(a, b) < 0).All(x => x);
                bool inIndex = Enumerable.Range(0, cnt).Any(i => BinaryPrimitives.ReadUInt64LittleEndian(idx.AsSpan(16 + i * 24)) == app);
                bool hdrOk = true; bool oldRecs = true;
                if (pl.Header != null)
                {   // existing application: old header verbatim except N, the time at 0x68 and byte 0x72; old records still there
                    for (int i = 0; i < 0x208; i++) if (!(i < 4 || (i >= 0x68 && i < 0x70) || i == 0x72) && v[i] != pl.Header[i]) hdrOk = false;
                    var bv = Probe.ReadAll(bimg.Fs, "/kvs/" + Parsers.KvsName(app) + ".val");
                    for (int i = 0; i < BinaryPrimitives.ReadUInt32LittleEndian(bv); i++)
                        if (!replaced.Any(r => r.old == Parsers.ParseKey(bv.AsSpan(0x208 + i * 24, 16))) && !Enumerable.Range(0, (int)n).Any(j => v.AsSpan(0x208 + j * 24, 24).SequenceEqual(bv.AsSpan(0x208 + i * 24, 24)))) oldRecs = false;
                }
                bool b72 = v[0x72] == Recs.Header72(keysInVal, pl.Header == null ? null : pl.Header[0x72]);
                vals.Add(new { app = app.ToString("x16"), records = n, size_ok = sizeOk, has_all_keys = has, sorted, in_index = inIndex, header_ok = hdrOk, old_records_kept = oldRecs, byte_0x72 = v[0x72] });
                Need(sizeOk && has && sorted && inIndex && hdrOk && oldRecs && b72, "40 record " + app.ToString("x16"));
            }
            rec["apps"] = vals;
            // everything that is not a touched application: index entries in the same order, byte-identical; .val files byte-identical
            var removedApps = rplans.Select(r => r.App).ToHashSet();
            var touched = plans.Keys.Concat(removedApps).ToHashSet();
            var bidx = Probe.ReadAll(bimg.Fs, "/index");
            int bcnt = (int)BinaryPrimitives.ReadUInt32LittleEndian(bidx.AsSpan(8));
            List<byte[]> Others(byte[] ix, int c) => Enumerable.Range(0, c).Select(i => ix.AsSpan(16 + i * 24, 24).ToArray()).Where(e => !touched.Contains(BinaryPrimitives.ReadUInt64LittleEndian(e))).ToList();
            var oa = Others(idx, cnt); var ob = Others(bidx, bcnt);
            bool idxSame = oa.Count == ob.Count && oa.Zip(ob).All(p => p.First.SequenceEqual(p.Second));
            bool touchedFront = Enumerable.Range(0, plans.Count).All(i => plans.ContainsKey(BinaryPrimitives.ReadUInt64LittleEndian(idx.AsSpan(16 + i * 24))));
            int newApps = plans.Values.Count(p => p.Header == null);
            bool removedGone = removedApps.Where(a => !plans.ContainsKey(a)).All(a => !Enumerable.Range(0, cnt).Any(i => BinaryPrimitives.ReadUInt64LittleEndian(idx.AsSpan(16 + i * 24)) == a) && !Probe.Ls(img.Fs, "/kvs").Any(e => e.Name == Parsers.KvsName(a) + ".val"));
            bool countOk = cnt == bcnt - removedApps.Count + newApps, seqSame = checked(BinaryPrimitives.ReadUInt64LittleEndian(bidx) + (ulong)plans.Count) == seq;
            bool freedZero = Enumerable.Range(cnt, Math.Max(0, bcnt - cnt)).All(i => !idx.AsSpan(16 + i * 24, 24).ContainsAnyExcept((byte)0));
            rec["removed_apps_gone"] = removedGone; rec["index_count_as_planned"] = countOk; rec["freed_slots_zero"] = freedZero;
            Need(removedGone && countOk && seqSame && freedZero, "40 removal");
            bool lastEvent = Enumerable.Range(0, plans.Count).All(i => idx[16 + i * 24 + 8] == 12);
            var oldVals = Probe.Ls(bimg.Fs, "/kvs").Where(e => e.Name.EndsWith(".val")).ToList();
            var others = oldVals.Where(e => !touched.Concat(Moves).Select(a => Parsers.KvsName(a) + ".val").Contains(e.Name)).ToList();
            foreach (var app in Moves)
            {
                var a = Probe.ReadAll(img.Fs, "/kvs/" + Parsers.KvsName(app) + ".val");
                var b = Probe.ReadAll(bimg.Fs, "/kvs/" + Parsers.KvsName(app) + ".val");
                for (int i = 0; i < RecordCount(b); i++) b[0x208 + i * 24 + 16] = 4;
                Need(a.AsSpan().SequenceEqual(b), "40 moved record " + app.ToString("x16"));
            }
            int valsSame = others.Count(e => Probe.ReadAll(bimg.Fs, e.FullPath).AsSpan().SequenceEqual(Probe.ReadAll(img.Fs, e.FullPath)));
            rec["other_index_entries_identical_in_order"] = idxSame; rec["touched_apps_at_front_with_last_event_12"] = touchedFront && lastEvent; rec["other_val_files_identical"] = $"{valsSame}/{others.Count}";
            Need(idxSame && touchedFront && lastEvent && valsSame == others.Count, "40 other records unchanged");
            rec["free_space_before"] = Probe.FreeSpace(bimg.Fs); rec["free_space_after"] = Probe.FreeSpace(img.Fs);
        }
        rec["file_diff"] = Diff(Path.Combine(Before, "nand", "8000000000000040"), p40);

        // ---- 121 (internal memory database): the moved entries arrive verbatim, the old ones stay
        if (Moves.Count > 0)
        {
            var user = new Dictionary<string, object>(); d["save_121"] = user;
            using var img = Img.Plain(Path.Combine(After, "nand", UserDb), ks2, false, IntegrityCheckLevel.ErrorOnInvalid);
            using var bimg = Img.Plain(Path.Combine(Before, "nand", UserDb), ks2, false, IntegrityCheckLevel.ErrorOnInvalid);
            VerifyImage(img, user, "121");
            var ents = Parsers.ParseImkv(Probe.ReadAll(img.Fs, "/meta/imkvdb.arc"));
            var old = ReadArc(bimg.Fs);
            var oldEnts = old == null || old.Length == 0 ? new List<ImkvEntry>() : Parsers.ParseImkv(old);
            var sdBefore = SdEntriesBefore();
            Need(movedKeys.All(k => ents.Any(e => e.Key == k && sdBefore.Any(s => s.Key == k && s.Value.AsSpan().SequenceEqual(e.Value)))), "121 moved entries");
            Need(oldEnts.All(o => ents.Any(e => e.Key == o.Key && e.Value.AsSpan().SequenceEqual(o.Value))) && ents.Count == oldEnts.Count + movedKeys.Count, "121 old entries unchanged");
            user["entries_before"] = oldEnts.Count; user["entries_after"] = ents.Count;
        }

        // ---- e1
        var tk =new Dictionary<string, object>(); d["save_e1"] = tk;
        string pe1 = Path.Combine(After, "nand", "80000000000000e1");
        if (!File.Exists(pe1)) tk["staged"] = false;
        else
        using (var img = Img.Plain(pe1, ks2, false, IntegrityCheckLevel.ErrorOnInvalid))
        using (var bimg = Img.Plain(Path.Combine(Before, "nand", "80000000000000e1"), ks2, false, IntegrityCheckLevel.ErrorOnInvalid))
        {
            VerifyImage(img, tk, "e1");
            var list = Probe.ReadAll(img.Fs, "/ticket_list.bin");
            int used = Tickets.UsedSlots(list);
            using var tf = Probe.OpenRead(img.Fs, "/ticket.bin");
            int match = Enumerable.Range(0, used).Count(i => ReadAt(tf, i * 0x400L + 0x2A0, 16).AsSpan().SequenceEqual(list.AsSpan(i * 0x20, 16)));
            tk["used_slots"] = used; tk["matching_slot_count"] = match;
            Need(match == used, "e1 slots");
            foreach (var ticket in NeededTickets().Values)
                Need(Enumerable.Range(0, used).Any(i => list.AsSpan(i * 0x20, 16).SequenceEqual(Tickets.RightsId(ticket))), "e1 contains each NSP ticket");
            tk["free_space_before"] = Probe.FreeSpace(bimg.Fs); tk["free_space_after"] = Probe.FreeSpace(img.Fs);
        }
        if (File.Exists(pe1)) tk["file_diff"] = Diff(Path.Combine(Before, "nand", "80000000000000e1"), pe1);

        // ---- version stores (45, 180): only the lowered u32 values differ; header file and all other bytes identical
        foreach (var (save, file, hdr) in new[] { ("8000000000000045", "/req_version_db", "/req_version_header"), ("8000000000000180", "/version_list_db", "/version_list_header") })
        {
            var vs = new Dictionary<string, object>(); d["save_" + save] = vs;
            string pa = Path.Combine(After, "nand", save);
            if (!File.Exists(pa)) { vs["staged"] = false; continue; }
            using var img = Img.Plain(pa, ks2, false, IntegrityCheckLevel.ErrorOnInvalid);
            using var bimg = Img.Plain(Path.Combine(Before, "nand", save), ks2, false, IntegrityCheckLevel.ErrorOnInvalid);
            VerifyImage(img, vs, save);
            var a = Probe.ReadAll(img.Fs, file); var b = Probe.ReadAll(bimg.Fs, file);
            var mine = vchanges.Where(v => v.save == save).Select(v => (int)v.c.Offset).ToHashSet();
            bool same = a.Length == b.Length;
            for (int i = 0; same && i < a.Length; i++) if (a[i] != b[i] && !mine.Any(o => i >= o && i < o + 4)) same = false;
            bool hdrSame = Probe.ReadAll(img.Fs, hdr).AsSpan().SequenceEqual(Probe.ReadAll(bimg.Fs, hdr));
            var changed = vchanges.Where(v => v.save == save).All(v => BinaryPrimitives.ReadUInt32LittleEndian(a.AsSpan((int)v.c.Offset)) == v.c.After);
            vs["only_listed_values_changed"] = same; vs["header_file_identical"] = hdrSame; vs["lowered_values_in_place"] = changed;
            Need(same && hdrSame && changed, save + " other bytes unchanged");
            vs["file_diff"] = Diff(Path.Combine(Before, "nand", save), pa);
        }

        // ---- SwitchFs on the after tree (title keys of common tickets are added in memory only)
        var sw = new Dictionary<string, object>(); d["switchfs"] = sw;
        try
        {
            foreach (var ticket in NeededTickets().Values)
                if (ticket[0x281] == 0)
                    ks2.ExternalKeySet.Add(new RightsId(Tickets.RightsId(ticket)), new LibHac.Spl.AccessKey(ticket.AsSpan(0x180, 16)));
            var local = new UniqueRef<IAttributeFileSystem>(Probe.Local(Path.Combine(After, "sdroot")));
            using var fs = SwitchFs.OpenSdCard(ks2, ref local);
            sw["applications"] = fs.Applications.Values.Select(a => new { id = a.TitleId.ToString("x16"), name = a.Name, display_version = a.DisplayVersion }).ToList();
            sw["titles"] = fs.Titles.Values.Select(t => new { id = t.Id.ToString("x16"), version = t.Version?.ToString(), type = t.Metadata?.Type.ToString(), ncas = t.Ncas.Count }).ToList();
            sw["nca_total"] = fs.Ncas.Count;
        }
        catch (Exception e) { sw["error"] = Probe.Err(e); fails.Add("SwitchFs: " + e.GetType().Name); }

        if (fails.Count > 0) throw new InvalidDataException("verification failed: " + string.Join("; ", fails));
        return "all three saves open with ErrorOnInvalid, Verify() Valid, header CMAC and hash valid and A==B, database/record/ticket parsers agree; SwitchFs listed "
               + ((sw.GetValueOrDefault("titles") as System.Collections.ICollection)?.Count ?? 0) + " title(s)";
    }
}
