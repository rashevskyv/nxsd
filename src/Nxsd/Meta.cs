using System.Buffers.Binary;

namespace Nxsd;

public static class Tickets
{
    // Offset of the ticket body: after the signature type, the signature and its padding.
    static int Body(byte[] t)
    {
        uint type = BinaryPrimitives.ReadUInt32LittleEndian(t);
        int sig = type switch { 0x10000 or 0x10003 => 0x200, 0x10001 or 0x10004 => 0x100, 0x10002 or 0x10005 => 0x3C, _ => throw new InvalidDataException($"unknown ticket signature type 0x{type:x}") };
        return 4 + sig + (type is 0x10002 or 0x10005 ? 0x40 : 0x3C);
    }

    internal static int UsedSlots(ReadOnlySpan<byte> list)
    {
        if (list.Length % 0x20 != 0) throw new InvalidDataException("ticket list has a partial record");
        for (int offset = 0; offset < list.Length; offset += 0x20)
        {
            var record = list.Slice(offset, 0x20);
            if (!record[..16].ContainsAnyExcept((byte)0xFF))
            {
                if (record[..28].ContainsAnyExcept((byte)0xFF) || record[28..].ContainsAnyExcept((byte)0))
                    throw new InvalidDataException("ticket list end marker is incomplete");
                if (list[(offset + 0x20)..].ContainsAnyExcept((byte)0))
                    throw new InvalidDataException("ticket list has data after its end marker");
                return offset / 0x20;
            }
            if (!record[..16].ContainsAnyExcept((byte)0))
                throw new InvalidDataException("ticket list has an empty record before its end marker");
        }
        throw new InvalidDataException("ticket list is missing its end marker");
    }

    internal static bool Fits(int used, int added, int listSlots, long ticketSlots) =>
        (long)used + added + 1 <= Math.Min(listSlots, ticketSlots);

    public static byte[] RightsId(byte[] ticket) => ticket.AsSpan(Body(ticket) + 0x160, 16).ToArray();
}

public record CnmtContent(byte[] Hash, byte[] Id, long Size, byte Attributes, byte Type, byte IdOffset, byte[] InfoBytes);

// A packaged content meta (the .cnmt file inside a meta NCA).
public class Cnmt
{
    public byte[] Raw;
    public ulong Id; public uint Version; public byte Type, Platform, Attributes, StorageId, InstallType, Committed;
    public ushort ExtSize, ContentCount, MetaCount;
    public byte[] Ext;
    public List<CnmtContent> Contents = new();
    public List<byte[]> MetaInfos = new();   // 0x10 bytes each

    public const byte DeltaFragment = 6;

    public static Cnmt Parse(byte[] b)
    {
        if (b.Length < 0x20) throw new InvalidDataException("CNMT shorter than its header");
        var c = new Cnmt
        {
            Raw = b, Id = BinaryPrimitives.ReadUInt64LittleEndian(b), Version = BinaryPrimitives.ReadUInt32LittleEndian(b.AsSpan(8)),
            Type = b[0xC], Platform = b[0xD], ExtSize = BinaryPrimitives.ReadUInt16LittleEndian(b.AsSpan(0xE)),
            ContentCount = BinaryPrimitives.ReadUInt16LittleEndian(b.AsSpan(0x10)), MetaCount = BinaryPrimitives.ReadUInt16LittleEndian(b.AsSpan(0x12)),
            Attributes = b[0x14], StorageId = b[0x15], InstallType = b[0x16], Committed = b[0x17]
        };
        long need = 0x20L + c.ExtSize + c.ContentCount * 0x38L + c.MetaCount * 0x10L;
        if (need > b.Length) throw new InvalidDataException($"CNMT truncated: needs {need} bytes, has {b.Length}");
        c.Ext = b.AsSpan(0x20, c.ExtSize).ToArray();
        int p = 0x20 + c.ExtSize;
        for (int i = 0; i < c.ContentCount; i++, p += 0x38)
        {
            var info = b.AsSpan(p + 0x20, 0x18).ToArray();
            long size = BinaryPrimitives.ReadUInt32LittleEndian(info.AsSpan(0x10)) | ((long)info[0x14] << 32);
            c.Contents.Add(new CnmtContent(b.AsSpan(p, 0x20).ToArray(), info[..16], size, info[0x15], info[0x16], info[0x17], info));
        }
        for (int i = 0; i < c.MetaCount; i++, p += 0x10) c.MetaInfos.Add(b.AsSpan(p, 0x10).ToArray());
        return c;
    }

    // The application this meta belongs to: Application = its own id; Patch and AddOnContent = application_id in the extended header.
    public ulong ApplicationId => Type switch
    {
        0x80 => Id,
        0x81 or 0x82 when Ext.Length >= 8 => BinaryPrimitives.ReadUInt64LittleEndian(Ext),
        _ => throw new InvalidDataException($"content meta type 0x{Type:x2} has no application id")
    };

    // Installer policy seen on this card ("ignore required firmware"), applied after the verbatim conversion.
    // Application and Patch: only required_system_version (the u32 at ext+8, value offset 0x10) is zeroed.
    // Patch extended_data_size (ext+0xC) stays verbatim: 6 of 8 working patches on the card keep it.
    // AddOnContent and all other types stay verbatim.
    // AddOnContent: required_application_version above the game version appV is lowered to appV (Kefir Hub's rule); otherwise verbatim.
    public static byte[] ApplyInstallerPolicy(byte type, byte[] value, uint? appV = null)
    {
        if (type == 0x82) return Recs.AddonPolicy(value, appV);
        var v = (byte[])value.Clone();
        if (type is 0x80 or 0x81 && BinaryPrimitives.ReadUInt16LittleEndian(v) >= 0x10)
            v.AsSpan(0x10, 4).Clear();   // Patch extended_data_size (value 0x14) stays as in the CNMT
        return v;
    }

    // Atmosphere PackagedContentMetaReader::ConvertToContentMeta, as specified for this project.
    public (MetaKey key, byte[] value) ToDatabaseValue(byte[] metaNcaId, long metaNcaSize)
    {
        var kept = Contents.Where(c => c.Type != DeltaFragment).ToList();
        var v = new List<byte>();
        Span<byte> h = stackalloc byte[8];
        BinaryPrimitives.WriteUInt16LittleEndian(h, ExtSize);
        BinaryPrimitives.WriteUInt16LittleEndian(h[2..], (ushort)(kept.Count + 1));
        BinaryPrimitives.WriteUInt16LittleEndian(h[4..], MetaCount);
        h[6] = Attributes; h[7] = Platform;
        v.AddRange(h.ToArray());
        v.AddRange(Ext);
        var meta = new byte[0x18];
        metaNcaId.CopyTo(meta, 0);
        BinaryPrimitives.WriteUInt32LittleEndian(meta.AsSpan(0x10), (uint)metaNcaSize);
        meta[0x14] = (byte)(metaNcaSize >> 32);   // attributes, type (Meta) and id_offset stay 0
        v.AddRange(meta);
        foreach (var c in kept) v.AddRange(c.InfoBytes);
        foreach (var m in MetaInfos) v.AddRange(m);
        return (new MetaKey(Id, Version, Type, InstallType), v.ToArray());
    }
}
