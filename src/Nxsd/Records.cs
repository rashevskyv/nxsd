using System.Buffers.Binary;

namespace Nxsd;

// Pure logic of the application records and the avm version stores (no I/O, covered by selftest).
public static class Recs
{
    public record VerChange(ulong Id, string Field, uint Before, uint After, long Offset);

    static int Rank(byte type) => type switch { 0x80 => 0, 0x81 => 1, 0x82 => 2, _ => 3 };

    // order of the records inside a .val: Application, Patch, AddOnContent; then id, then version
    public static int Order(MetaKey a, MetaKey b) => (Rank(a.Type), a.Id, a.Version).CompareTo((Rank(b.Type), b.Id, b.Version));

    // existing + new records. A record that is already there with the same key is skipped ("already installed");
    // a newer version of the same id and type replaces the installed record (reported in "replaced"); an older one is skipped too.
    public static (List<(MetaKey key, byte[] raw)> recs, List<MetaKey> skipped, List<(MetaKey old, MetaKey added)> replaced) Merge(List<(MetaKey key, byte[] raw)> existing, List<MetaKey> add)
    {
        var recs = existing.ToList(); var skipped = new List<MetaKey>(); var seen = new HashSet<(ulong, byte)>();
        var replaced = new List<(MetaKey, MetaKey)>();
        foreach (var k in add)
        {
            if (!seen.Add((k.Id, k.Type))) throw new InvalidDataException($"two content metas for {k.Id:x16} type 0x{k.Type:x2} in one run");
            var same = recs.FindIndex(r => r.key.Id == k.Id && r.key.Type == k.Type);
            if (same >= 0)
            {
                if (recs[same].key.Version >= k.Version) { skipped.Add(k); continue; }
                if (recs[same].raw[16] != 5)
                    throw new InvalidDataException($"{k.Id:x16} type 0x{k.Type:x2}: the installed version {recs[same].key.Version} is on storage {recs[same].raw[16]}, not on the SD card (5); replacing it is refused");
                replaced.Add((recs[same].key, k));
                recs.RemoveAt(same);
            }
            var raw = new byte[24]; Parsers.BuildKey(k).CopyTo(raw, 0); raw[16] = 5;   // storage id 5 = SdCard
            recs.Add((k, raw));
        }
        recs.Sort((x, y) => Order(x.key, y.key));
        return (recs, skipped, replaced);
    }

    // Highest version among Application and Patch records; null when there is none.
    public static uint? HighestVersion(IEnumerable<MetaKey> keys) { var v = keys.Where(k => k.Type is 0x80 or 0x81).Select(k => k.Version).ToList(); return v.Count == 0 ? null : v.Max(); }

    // Byte 0x72 of the .val header. 02 when a Patch record exists, 01 for a new application with only an Application record.
    // The meaning of this byte is unknown (guess from the card: 6 of 8 patched titles have 02, two have 03).
    public static byte Header72(IEnumerable<MetaKey> keys, byte? existing) => keys.Any(k => k.Type == 0x81) ? (byte)2 : existing ?? 1;

    // Moves (or creates) the index entry of an application to slot 0 with LastUpdated = sequence + 1.
    public static void TouchApp(List<byte[]> live, ulong app, ref ulong seq)
    {
        int slot = live.FindIndex(e => BinaryPrimitives.ReadUInt64LittleEndian(e) == app);
        byte[] entry;
        if (slot >= 0) { entry = live[slot]; live.RemoveAt(slot); entry[8] = 12; }   // attributes stay
        else { entry = new byte[24]; BinaryPrimitives.WriteUInt64LittleEndian(entry, app); entry[8] = 12; entry[9] = 8; }
        seq = checked(seq + 1);
        BinaryPrimitives.WriteUInt64LittleEndian(entry.AsSpan(16), seq);
        live.Insert(0, entry);
    }

    internal static List<byte[]> ReadIndex(byte[] index, out ulong sequence)
    {
        if (index.Length != 0x30010) throw new InvalidDataException("/index is not 0x30010 bytes");
        sequence = BinaryPrimitives.ReadUInt64LittleEndian(index);
        uint count = BinaryPrimitives.ReadUInt32LittleEndian(index.AsSpan(8));
        if (count > 8192) throw new InvalidDataException("/index live count exceeds capacity");
        var live = Enumerable.Range(0, (int)count).Select(i => index.AsSpan(16 + i * 24, 24).ToArray()).ToList();
        CheckIndex(live, sequence);
        return live;
    }

    // The console does not keep the index sorted by LastUpdated (only slot 0 is the newest), so the order is not checked.
    // Refused: a LastUpdated above the header sequence, a duplicate LastUpdated, a duplicate app id.
    // written: the list we write; its slot 0 must then be the touched entry with LastUpdated == sequence.
    internal static void CheckIndex(IEnumerable<byte[]> live, ulong sequence, bool slot0IsNewest = false)
    {
        var updatedSeen = new HashSet<ulong>(); var apps = new HashSet<ulong>();
        bool first = true;
        foreach (var entry in live)
        {
            ulong updated = BinaryPrimitives.ReadUInt64LittleEndian(entry.AsSpan(16));
            if (updated > sequence) throw new InvalidDataException("/index LastUpdated cannot exceed the header sequence");
            if (!updatedSeen.Add(updated)) throw new InvalidDataException("/index LastUpdated values must be unique");
            if (!apps.Add(BinaryPrimitives.ReadUInt64LittleEndian(entry))) throw new InvalidDataException("/index has the same application twice");
            if (first && slot0IsNewest && updated != sequence) throw new InvalidDataException("/index slot 0 must hold the newest LastUpdated");
            first = false;
        }
    }

    internal static HashSet<MetaKey> RemovedKeys(IEnumerable<MetaKey> removed, IEnumerable<MetaKey> surviving) =>
        removed.Except(surviving).ToHashSet();

    internal static List<(MetaKey key, byte[] value)> EditDatabase(IEnumerable<(MetaKey key, byte[] value)> entries,
        HashSet<MetaKey> removed, IEnumerable<(MetaKey key, byte[] value)> added)
    {
        var newEntries = added.ToDictionary(x => x.key, x => x.value);
        return entries.Where(x => !removed.Contains(x.key) && !newEntries.ContainsKey(x.key))
            .Concat(newEntries.Select(x => (key: x.Key, value: x.Value)))
            .OrderBy(x => (x.key.Id, x.key.Version, x.key.Type, x.key.InstallType)).ToList();
    }

    // Removes the live index entry of an application; the entries after it move up. Returns false when there is none.
    public static bool DropApp(List<byte[]> live, ulong app)
    {
        int slot = live.FindIndex(e => BinaryPrimitives.ReadUInt64LittleEndian(e) == app);
        if (slot >= 0) live.RemoveAt(slot);
        return slot >= 0;
    }

    // Content ids (lower-case hex) in a content meta database value: header 8 bytes, extended header, then 0x18-byte content records.
    public static List<string> ContentIds(byte[] value)
    {
        int ext = BinaryPrimitives.ReadUInt16LittleEndian(value), n = BinaryPrimitives.ReadUInt16LittleEndian(value.AsSpan(2));
        if (8 + ext + n * 0x18 > value.Length) throw new InvalidDataException("content meta value is shorter than its content records");
        return Enumerable.Range(0, n).Select(i => Parsers.Hex(value.AsSpan(8 + ext + i * 0x18, 16))).ToList();
    }

    // Content ids of removed entries: still referenced by a remaining entry -> shared (kept), else -> trash.
    public static (List<string> trash, List<string> shared) SplitContent(IEnumerable<string> ids, HashSet<string> referenced)
    {
        var d = ids.Distinct().ToList();
        return (d.Where(i => !referenced.Contains(i)).ToList(), d.Where(referenced.Contains).ToList());
    }

    // version stores: 16-byte entries {u64 id, u32 version, u32 required}; /req_version_db has {id, version, 0}.
    // Only lowers existing entries in place; never adds, removes or reorders.
    public static List<VerChange> PlanReq(byte[] db, int count, ulong app, uint v)
    {
        var r = new List<VerChange>();
        for (int i = 0; i < count; i++)
        {
            int o = i * 16;
            ulong id = BinaryPrimitives.ReadUInt64LittleEndian(db.AsSpan(o));
            if (id != app && id != (app | 0x800)) continue;
            uint ver = BinaryPrimitives.ReadUInt32LittleEndian(db.AsSpan(o + 8));
            if (ver > v) r.Add(new VerChange(id, "version", ver, v, o + 8));
        }
        return r;
    }

    public static List<VerChange> PlanList(byte[] db, int count, ulong app, uint v)
    {
        var r = new List<VerChange>();
        for (int i = 0; i < count; i++)
        {
            int o = i * 16;
            ulong id = BinaryPrimitives.ReadUInt64LittleEndian(db.AsSpan(o));
            if (id != app && id != (app | 0x800)) continue;
            uint ver = BinaryPrimitives.ReadUInt32LittleEndian(db.AsSpan(o + 8)), req = BinaryPrimitives.ReadUInt32LittleEndian(db.AsSpan(o + 12));
            if (ver > v) r.Add(new VerChange(id, "version", ver, v, o + 8));
            if (req > v) r.Add(new VerChange(id, "required", req, v, o + 12));
        }
        return r;
    }

    public static void ApplyChanges(byte[] db, IEnumerable<VerChange> changes) { foreach (var c in changes) BinaryPrimitives.WriteUInt32LittleEndian(db.AsSpan((int)c.Offset), c.After); }

    // entries of an application as text, for the report
    public static List<string> Found(byte[] db, int count, ulong app) =>
        Enumerable.Range(0, count).Select(i => i * 16).Where(o => { var id = BinaryPrimitives.ReadUInt64LittleEndian(db.AsSpan(o)); return id == app || id == (app | 0x800); })
            .Select(o => $"{BinaryPrimitives.ReadUInt64LittleEndian(db.AsSpan(o)):x16} {BinaryPrimitives.ReadUInt32LittleEndian(db.AsSpan(o + 8))}/{BinaryPrimitives.ReadUInt32LittleEndian(db.AsSpan(o + 12))}").ToList();

    // store header (24 bytes): u32 1, "VMDB", u64 timestamp, u32 count, u32 capacity; capacity * 16 = file size
    public static int StoreCount(byte[] header, long fileSize)
    {
        if (header.Length != 24 || BinaryPrimitives.ReadUInt32LittleEndian(header) != 1 || header[4] != 'V' || header[5] != 'M' || header[6] != 'D' || header[7] != 'B') throw new InvalidDataException("version store header is not 'VMDB' version 1");
        uint count = BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(16)), cap = BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(20));
        if ((long)cap * 16 != fileSize || count > cap) throw new InvalidDataException("version store header does not match its data file");
        return (int)count;
    }

    // AddOnContent: required_application_version (value offset 0x10) above the game's version V is lowered to V; otherwise verbatim.
    public static byte[] AddonPolicy(byte[] value, uint? v)
    {
        var r = (byte[])value.Clone();
        if (v is uint V && BinaryPrimitives.ReadUInt16LittleEndian(r) >= 0x0C && BinaryPrimitives.ReadUInt32LittleEndian(r.AsSpan(0x10)) > V)
            BinaryPrimitives.WriteUInt32LittleEndian(r.AsSpan(0x10), V);
        return r;
    }
}
