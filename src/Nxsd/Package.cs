using System.Buffers.Binary;
using LibHac.Common.Keys;
using LibHac.Fs;
using LibHac.Fs.Fsa;
using LibHac.FsSystem;
using LibHac.Tools.Fs;
using LibHac.Tools.FsSystem;

namespace Nxsd;

internal static class Package
{
    internal static List<string> ReadList(string file)
    {
        var paths = File.ReadLines(file, new System.Text.UTF8Encoding(false, true))
            .Where(line => !string.IsNullOrWhiteSpace(line)).ToList();
        if (paths.Count == 0) throw new ArgumentException("--nsp-list contains no paths");
        return paths;
    }

    // Bound both filesystem tables before LibHac allocates them. The header's nominal card
    // capacity can exceed the image length on trimmed dumps.
    static (long offset, long size) CheckTable(Stream file, long start, long length, bool hfs, bool root = false)
    {
        if (start < 0 || length < 16 || start > file.Length - length)
            throw new InvalidDataException("truncated partition");
        file.Position = start;
        Span<byte> header = stackalloc byte[16];
        file.ReadExactly(header);
        int count = BinaryPrimitives.ReadInt32LittleEndian(header[4..]);
        int strings = BinaryPrimitives.ReadInt32LittleEndian(header[8..]);
        int stride = hfs ? 64 : 24;
        if (!header[..4].SequenceEqual(hfs ? "HFS0"u8 : "PFS0"u8) || count is < 1 or > 65536 ||
            strings is < 1 or > (4 << 20) || 16 + stride * count + strings > length)
            throw new InvalidDataException("invalid HFS0/PFS0 header");
        var entries = new byte[stride * count];
        var names = new byte[strings];
        file.ReadExactly(entries);
        file.ReadExactly(names);
        long data = file.Position, available = start + length - data;
        (long, long) secure = default;
        for (int i = 0; i < count; i++)
        {
            var e = entries.AsSpan(i * stride);
            long offset = BinaryPrimitives.ReadInt64LittleEndian(e), size = BinaryPrimitives.ReadInt64LittleEndian(e[8..]);
            int index = BinaryPrimitives.ReadInt32LittleEndian(e[16..]);
            if (offset < 0 || size < 0 || offset > available - size || (uint)index >= strings)
                throw new InvalidDataException("invalid partition entry range");
            var name = names.AsSpan(index, Math.Min(256, strings - index));
            int end = name.IndexOf((byte)0);
            if (end <= 0 || name[..end].IndexOfAny((byte)'/', (byte)'\\') >= 0)
                throw new InvalidDataException("invalid partition entry name");
            if (root && name[..end].SequenceEqual("secure"u8))
            {
                if (secure != default) throw new InvalidDataException("duplicate secure partition");
                secure = (data + offset, size);
            }
        }
        return secure;
    }

    internal static IFileSystem Open(IStorage storage, KeySet keys)
    {
        using var file = storage.AsStream(FileAccess.Read);
        Span<byte> magic = stackalloc byte[4];
        file.ReadExactly(magic);
        if (magic.SequenceEqual("PFS0"u8))
        {
            CheckTable(file, 0, file.Length, false);
            var fs = new PartitionFileSystem();
            fs.Initialize(storage).ThrowIfFailure();
            return fs;
        }
        foreach (int prefix in new[] { 0, 0x1000 })
        {
            if (file.Length < prefix + 0x200) break;
            file.Position = prefix + 0x100;
            file.ReadExactly(magic);
            if (!magic.SequenceEqual("HEAD"u8)) continue;
            file.Position = prefix + 0x130;
            using var r = new BinaryReader(file, System.Text.Encoding.ASCII, true);
            long root = r.ReadInt64(), headerSize = r.ReadInt64();
            if (root < 0x200 || headerSize is < 16 or > (8 << 20) || root > file.Length - prefix - headerSize)
                throw new InvalidDataException("invalid XCI root header");
            var secure = CheckTable(file, prefix + root, file.Length - prefix - root, true, true);
            CheckTable(file, secure.offset, secure.size, true);
            var xci = new Xci(keys, prefix == 0 ? storage : storage.Slice(prefix));
            return xci.OpenPartition(XciPartitionType.Secure);
        }
        throw new InvalidDataException("expected a PFS0 package or XCI HEAD header");
    }
}
