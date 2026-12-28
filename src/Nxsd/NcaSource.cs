using System.Buffers.Binary;
using System.Text;
using ZstdSharp;

namespace Nxsd;

// The first 16 KiB of an NCZ are already in NCA form. All offsets below are absolute NCA offsets.
internal sealed class NcaSource
{
    const int Prefix = 0x4000;
    readonly Stream input;
    readonly long size, table, blockSize, data;
    readonly uint blocks;
    readonly List<Section> sections = new();
    sealed record Section(long Start, long End, int Type, byte[] Key, byte[] Counter);

    public NcaSource(Stream input, long size)
    {
        this.input = input;
        this.size = size;
        if (size < 0xc00 || size >= 1L << 40 || input.Length < Math.Min(Prefix, size))
            throw new InvalidDataException("invalid or truncated NCA header");
        using var r = new BinaryReader(input, Encoding.ASCII, true);
        input.Position = Math.Min(input.Length, Prefix);
        if (!r.ReadBytes(8).AsSpan().SequenceEqual("NCZSECTN"u8))
        {
            if (input.Length != size) throw new InvalidDataException("NCA length differs from its header or NCZSECTN is missing");
            return;
        }

        long count = r.ReadInt64();
        if (count is < 1 or > 1 << 20 || count * 64 > input.Length - input.Position)   // updates (BKTR) have thousands of sections
            throw new InvalidDataException("invalid NCZ section count");
        long end = 0;
        for (int i = 0; i < count; i++)
        {
            long start = r.ReadInt64(), length = r.ReadInt64(), type = r.ReadInt64(), reserved = r.ReadInt64();
            if (start < end || length <= 0 || start > size - length || type is not (0 or 1 or 3 or 4) || reserved != 0)
                throw new InvalidDataException("invalid NCZ section range or crypto type");
            end = start + length;
            sections.Add(new(start, end, (int)type, r.ReadBytes(16), r.ReadBytes(16)));
        }
        if (end != size || size <= Prefix) throw new InvalidDataException("NCZ sections do not match NCA size");
        data = input.Position;
        if (!r.ReadBytes(8).AsSpan().SequenceEqual("NCZBLOCK"u8)) return;

        if (r.ReadByte() != 2 || r.ReadByte() != 1 || r.ReadByte() != 0)
            throw new InvalidDataException("unsupported NCZ block header");
        int exponent = r.ReadByte();
        if (exponent is < 14 or > 32) throw new InvalidDataException("invalid NCZ block exponent");
        blockSize = 1L << exponent;
        blocks = r.ReadUInt32();
        long total = r.ReadInt64();
        table = input.Position;
        if (total != size - Prefix || blocks != (total + blockSize - 1) / blockSize ||
            blocks * 4L > input.Length - table)
            throw new InvalidDataException("invalid NCZ block count or decompressed size");
        data = table + blocks * 4L;
        long available = input.Length - data;
        foreach (var (_, stored) in Blocks()) available -= stored;
        if (available != 0) throw new InvalidDataException("NCZ block lengths do not match file size");
    }

    // Page the size table separately from the payload. Even a 4 GiB block needs no block-sized buffer.
    IEnumerable<(long plain, uint stored)> Blocks()
    {
        var page = new byte[16384];
        for (long i = 0; i < blocks; i++)
        {
            int index = (int)(i % (page.Length / 4)) * 4;
            if (index == 0)
            {
                long position = input.Position;
                input.Position = table + i * 4;
                input.ReadExactly(page, 0, (int)Math.Min(page.Length, (blocks - i) * 4));
                input.Position = position;
            }
            long plain = Math.Min(blockSize, size - Prefix - i * blockSize);
            uint stored = BinaryPrimitives.ReadUInt32LittleEndian(page.AsSpan(index));
            if (stored == 0 || stored > plain) throw new InvalidDataException("invalid NCZ block size");
            yield return (plain, stored);
        }
    }

    public void CopyTo(Action<long, Memory<byte>> write)
    {
        byte[] buffer = new byte[Math.Min(size, 4 << 20)];
        long offset = 0;
        int section = 0;
        void Copy(Stream source, long remaining)
        {
            while (remaining > 0)
            {
                int n = (int)Math.Min(remaining, buffer.Length);
                source.ReadExactly(buffer, 0, n);
                while (section < sections.Count && offset >= Prefix)
                {
                    var s = sections[section];
                    if (s.Start >= offset + n) break;
                    long start = Math.Max(offset, s.Start), stop = Math.Min(offset + n, s.End);
                    if (s.Type is 3 or 4 && start < stop)
                        Encrypt(buffer.AsSpan((int)(start - offset), (int)(stop - start)), start, s);
                    if (stop < s.End) break;
                    section++;
                }
                write(offset, buffer.AsMemory(0, n));
                offset += n;
                remaining -= n;
            }
        }

        input.Position = 0;
        if (sections.Count == 0) { Copy(input, size); return; }
        Copy(input, Prefix);
        input.Position = data;
        using var decoder = new Decompressor();
        decoder.SetParameter(ZstdSharp.Unsafe.ZSTD_dParameter.ZSTD_d_windowLogMax, 27);
        void Inflate(long plain, long stored)
        {
            decoder.ResetStream();
            using var frame = new Limited(input, stored);
            using var z = new DecompressionStream(frame, decoder, checkEndOfStream: true);
            Copy(z, plain);
            if (z.ReadByte() != -1 || frame.Remaining != 0)
                throw new InvalidDataException("NCZ decompressed size mismatch");
        }
        try
        {
            if (blocks == 0) Inflate(size - Prefix, input.Length - data);
            else foreach (var (plain, stored) in Blocks())
                if (stored == plain) Copy(input, plain);
                else Inflate(plain, stored);
        }
        catch (Exception e) when (e is EndOfStreamException or ZstdException)
        {
            throw new InvalidDataException("truncated or corrupt NCZ data", e);
        }
    }

    static void Encrypt(Span<byte> bytes, long offset, Section s)
    {
        BinaryPrimitives.WriteInt64BigEndian(s.Counter.AsSpan(8), offset >> 4);
        int skip = (int)(offset & 15);
        if (skip != 0)
        {
            Span<byte> first = stackalloc byte[16];
            int n = Math.Min(16 - skip, bytes.Length);
            bytes[..n].CopyTo(first[skip..]);
            LibHac.Crypto.Aes.EncryptCtr128(first, first, s.Key, s.Counter);
            first.Slice(skip, n).CopyTo(bytes);
            bytes = bytes[n..];
            BinaryPrimitives.WriteInt64BigEndian(s.Counter.AsSpan(8), (offset + n) >> 4);
        }
        if (!bytes.IsEmpty) LibHac.Crypto.Aes.EncryptCtr128(bytes, bytes, s.Key, s.Counter);
    }

    sealed class Limited(Stream source, long length) : Stream
    {
        public long Remaining { get; private set; } = length;
        public override int Read(byte[] buffer, int offset, int count)
        {
            if (Remaining == 0) return 0;
            int n = source.Read(buffer, offset, (int)Math.Min(count, Remaining));
            Remaining -= n;
            return n;
        }
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override void Flush() { }
    }
}
