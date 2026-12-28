using System.Buffers.Binary;
using System.Text;

namespace Nxsd;

public record ContentRec(string ContentId, long Size, int Attributes, int Type, int IdOffset);
public record MetaKey(ulong Id, uint Version, byte Type, byte InstallType);
public record ImkvEntry(MetaKey Key, int ValueSize, int ExtHeaderSize, int ContentCount, int MetaCount, int Attributes, int Platform,
    List<ContentRec> Contents, string ValueHex, byte[] Value);

// Pure parsers and encoders. Everything here works on byte arrays only.
public static class Parsers
{
    public static string Hex(ReadOnlySpan<byte> b) => Convert.ToHexString(b).ToLowerInvariant();

    // kvs file name = title id as 8 little-endian bytes in hex, e.g. 01009B90006DC000 -> 00c06d00909b0001
    public static string KvsName(ulong titleId)
    {
        var b = new byte[8];
        BinaryPrimitives.WriteUInt64LittleEndian(b, titleId);
        return Hex(b);
    }

    public static ulong KvsId(string name)
    {
        if (name.EndsWith(".val")) name = name[..^4];
        return BinaryPrimitives.ReadUInt64LittleEndian(Convert.FromHexString(name));
    }

    public static MetaKey ParseKey(ReadOnlySpan<byte> k) => new(
        BinaryPrimitives.ReadUInt64LittleEndian(k), BinaryPrimitives.ReadUInt32LittleEndian(k[8..]), k[12], k[13]);

    public static byte[] BuildKey(MetaKey k)
    {
        var b = new byte[0x10];
        BinaryPrimitives.WriteUInt64LittleEndian(b, k.Id);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(8), k.Version);
        b[12] = k.Type; b[13] = k.InstallType;
        return b;
    }

    public static List<ImkvEntry> ParseImkv(byte[] d)
    {
        if (d.Length < 12 || Encoding.ASCII.GetString(d, 0, 4) != "IMKV") throw new InvalidDataException("bad IMKV magic");
        int count = (int)BinaryPrimitives.ReadUInt32LittleEndian(d.AsSpan(8));
        var list = new List<ImkvEntry>();
        int p = 12;
        for (int i = 0; i < count; i++)
        {
            if (p + 12 > d.Length || Encoding.ASCII.GetString(d, p, 4) != "IMEN") throw new InvalidDataException($"bad IMEN at 0x{p:x}");
            long ks = BinaryPrimitives.ReadUInt32LittleEndian(d.AsSpan(p + 4));
            long vs = BinaryPrimitives.ReadUInt32LittleEndian(d.AsSpan(p + 8));
            p += 12;
            if (ks != 0x10 || vs < 8 || p + ks + vs > d.Length) throw new InvalidDataException($"bad entry sizes at entry {i}");
            var key = ParseKey(d.AsSpan(p, 0x10));
            var val = d.AsSpan(p + 0x10, (int)vs).ToArray();
            p += 0x10 + (int)vs;
            list.Add(ParseValue(key, val));
        }
        return list;
    }

    static ImkvEntry ParseValue(MetaKey key, byte[] v)
    {
        int ext = BinaryPrimitives.ReadUInt16LittleEndian(v), cc = BinaryPrimitives.ReadUInt16LittleEndian(v.AsSpan(2));
        int mc = BinaryPrimitives.ReadUInt16LittleEndian(v.AsSpan(4));
        var recs = new List<ContentRec>();
        int p = 8 + ext;
        for (int i = 0; i < cc && p + 0x18 <= v.Length; i++, p += 0x18)
        {
            long size = BinaryPrimitives.ReadUInt32LittleEndian(v.AsSpan(p + 0x10)) | ((long)v[p + 0x14] << 32);
            recs.Add(new ContentRec(Hex(v.AsSpan(p, 16)), size, v[p + 0x15], v[p + 0x16], v[p + 0x17]));
        }
        return new ImkvEntry(key, v.Length, ext, cc, mc, v[6], v[7], recs, Hex(v), v);
    }

    // Used by the self-test only: builds an IMKV archive from (key, value) pairs.
    public static byte[] BuildImkv(List<(MetaKey key, byte[] value)> entries)
    {
        var ms = new MemoryStream();
        var w = new BinaryWriter(ms);
        w.Write(Encoding.ASCII.GetBytes("IMKV")); w.Write(0u); w.Write((uint)entries.Count);
        foreach (var (k, v) in entries)
        {
            w.Write(Encoding.ASCII.GetBytes("IMEN")); w.Write(0x10u); w.Write((uint)v.Length);
            w.Write(BuildKey(k)); w.Write(v);
        }
        return ms.ToArray();
    }

    // Used by the self-test only: value with one content record and no extended header.
    public static byte[] BuildValue(byte[] contentId, uint sizeLow, byte sizeHigh, byte type)
    {
        var v = new byte[8 + 0x18];
        v[2] = 1; v[6] = 0; v[7] = 1;
        contentId.CopyTo(v, 8);
        BinaryPrimitives.WriteUInt32LittleEndian(v.AsSpan(8 + 0x10), sizeLow);
        v[8 + 0x14] = sizeHigh; v[8 + 0x16] = type;
        return v;
    }

    public record GptPart(string Name, ulong FirstLba, ulong LastLba)
    {
        public long Offset => (long)FirstLba * 512;
        public long Size => (long)(LastLba - FirstLba + 1) * 512;
    }

    // Primary GPT, 512-byte sectors. `read` reads bytes at a byte offset.
    public static List<GptPart> ParseGpt(Func<long, int, byte[]> read)
    {
        var h = read(512, 512);
        if (Encoding.ASCII.GetString(h, 0, 8) != "EFI PART") throw new InvalidDataException("no EFI PART at LBA 1");
        long entLba = (long)BinaryPrimitives.ReadUInt64LittleEndian(h.AsSpan(0x48));
        long n = BinaryPrimitives.ReadUInt32LittleEndian(h.AsSpan(0x50));
        long sz = BinaryPrimitives.ReadUInt32LittleEndian(h.AsSpan(0x54));
        if (sz < 0x80 || sz > 4096 || n * sz > (1 << 20)) throw new InvalidDataException("implausible GPT entry table");
        var e = read(entLba * 512, (int)(n * sz));
        var res = new List<GptPart>();
        for (int i = 0; i < n; i++)
        {
            var s = e.AsSpan(i * (int)sz, (int)sz);
            if (!s[..16].ContainsAnyExcept((byte)0)) continue;
            var name = Encoding.Unicode.GetString(s.Slice(0x38, 72));
            int nul = name.IndexOf('\0');
            res.Add(new GptPart(nul >= 0 ? name[..nul] : name,
                BinaryPrimitives.ReadUInt64LittleEndian(s[0x20..]), BinaryPrimitives.ReadUInt64LittleEndian(s[0x28..])));
        }
        return res;
    }
}
