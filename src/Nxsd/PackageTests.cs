using System.Buffers.Binary;
using System.Security.Cryptography;
using LibHac.Common.Keys;
using LibHac.Fs;
using LibHac.Tools.FsSystem;

namespace Nxsd;

public static partial class SelfTest
{
    static void PackageTests()
    {
        const int block = 0x4000;
        byte[] plain = new byte[block * 2 + 71];
        new Random(42).NextBytes(plain.AsSpan(block));
        using var compressor = new ZstdSharp.Compressor();
        byte[] Pack(bool blocks, int type = 3)
        {
            using var output = new MemoryStream();
            using var w = new BinaryWriter(output);
            w.Write(new byte[block]);
            w.Write("NCZSECTN"u8);
            w.Write(1L);
            w.Write(block + 32L);
            w.Write(plain.LongLength - 32);
            w.Write((long)type);
            w.Write(0L);
            w.Write(new byte[16]);
            w.Write(new byte[16]);
            if (!blocks) w.Write(compressor.Wrap(plain));
            else
            {
                var first = compressor.Wrap(plain.AsSpan(0, block)).ToArray();
                w.Write("NCZBLOCK"u8);
                w.Write(new byte[] { 2, 1, 0, 14 });
                w.Write(3);
                w.Write(plain.LongLength);
                w.Write(first.Length);
                w.Write(block);
                w.Write(71);
                w.Write(first);
                w.Write(plain.AsSpan(block));
            }
            return output.ToArray();
        }
        byte[] Unpack(byte[] input)
        {
            using var src = new MemoryStream(input);
            using var result = new MemoryStream();
            new NcaSource(src, block + plain.LongLength).CopyTo((_, chunk) => result.Write(chunk.Span));
            return result.ToArray();
        }

        // Independent CTR oracle using ECB to generate the keystream.
        using var aes = Aes.Create();
        aes.Key = new byte[16];
        byte[] expected = new byte[block].Concat(plain).ToArray();
        byte[] counter = new byte[16];
        for (int i = block + 32; i < expected.Length; i += 16)
        {
            BinaryPrimitives.WriteInt64BigEndian(counter.AsSpan(8), i / 16);
            byte[] mask = aes.EncryptEcb(counter, PaddingMode.None);
            for (int j = 0; j < 16 && i + j < expected.Length; j++) expected[i + j] ^= mask[j];
        }
        byte[] stream = Pack(false), packed = Pack(true, 4);
        Check(Unpack(stream).SequenceEqual(expected), "NCZ stream, pre-section bytes and absolute CTR offset");
        Check(Unpack(packed).SequenceEqual(expected), "NCZ compressed, raw and short final blocks, CTR type 4");
        Check(Throws(() => Unpack(stream[..^1])) && Throws(() => Unpack(packed[..^1])), "truncated NCZ refused");
        BinaryPrimitives.WriteUInt32LittleEndian(packed.AsSpan(block + 80 + 12), uint.MaxValue);
        Check(Throws(() => Unpack(packed)), "absurd NCZ block count refused");
        stream[block + 24]++;
        Check(Throws(() => Unpack(stream)), "NCZ section beyond end refused");

        // Reuse one compressed frame to cross the 32-bit boundary without a large fixture.
        using (var large = new MemoryStream())
        {
            using var writer = new BinaryWriter(large);
            writer.Write(packed.AsSpan(0, block + 16));
            writer.Write((long)block);
            writer.Write(1L << 32);
            writer.Write(1L);
            writer.Write(new byte[40]);
            writer.Write("NCZBLOCK"u8);
            writer.Write(new byte[] { 2, 1, 0, 22 });
            writer.Write(1024);
            writer.Write(1L << 32);
            var frame = compressor.Wrap(new byte[4 << 20]).ToArray();
            for (int i = 0; i < 1024; i++) writer.Write(frame.Length);
            for (int i = 0; i < 1024; i++) writer.Write(frame);
            long total = 0;
            new NcaSource(large, (1L << 32) + block).CopyTo((off, chunk) =>
            {
                if (off != total) throw new InvalidDataException("wrong NCZ offset");
                total += chunk.Length;
            });
            Check(total == (1L << 32) + block, "NCZ streaming beyond 4 GiB");
        }

        byte[] Table(bool hfs, string name, byte[] payload)
        {
            var table = new byte[512 + payload.Length];
            (hfs ? "HFS0"u8 : "PFS0"u8).CopyTo(table);
            table[4] = 1;
            int names = hfs ? 80 : 40;
            BinaryPrimitives.WriteInt32LittleEndian(table.AsSpan(8), 512 - names);
            BinaryPrimitives.WriteInt64LittleEndian(table.AsSpan(24), payload.Length);
            System.Text.Encoding.ASCII.GetBytes(name).CopyTo(table, names);
            payload.CopyTo(table, 512);
            return table;
        }
        var keys = new KeySet();
        void List(byte[] data)
        {
            using var storage = new MemoryStorage(data);
            using var fs = Package.Open(storage, keys);
            Check(Probe.Ls(fs, "/").Single().Name == "test.nca", "package listing");
            using var entry = Probe.OpenRead(fs, "/test.nca");
            using var stream = new FileStorage(entry).AsStream(FileAccess.Read);
            using var decoded = new MemoryStream();
            new NcaSource(stream, expected.Length).CopyTo((_, chunk) => decoded.Write(chunk.Span));
            Check(decoded.ToArray().SequenceEqual(expected), "NCZ by magic through package reader");
        }
        var pfs = Table(false, "test.nca", Pack(false));
        List(pfs);
        pfs[7] = 127;
        Check(Throws(() => List(pfs)), "damaged PFS0 refused");
        var root = Table(true, "secure", Table(true, "test.nca", Pack(true)));
        var card = new byte[0xf000 + root.Length];
        "HEAD"u8.CopyTo(card.AsSpan(0x100));
        BinaryPrimitives.WriteInt64LittleEndian(card.AsSpan(0x130), 0xf000);
        BinaryPrimitives.WriteInt64LittleEndian(card.AsSpan(0x138), 512);
        root.CopyTo(card, 0xf000);
        List(card);
        List(new byte[4096].Concat(card).ToArray());
        card[0xf200] = 0;
        Check(Throws(() => List(card)), "damaged secure HFS0 refused");

        QueueTests();
        DuplicateTests();
        HeaderTests(keys);
    }

    static void HeaderTests(KeySet keys)
    {
        RandomNumberGenerator.Fill(keys.HeaderKey.Data);
        byte[] MakeNca(byte distribution, bool hash = true, int first = 0x4000, bool swap = false, int shift = 0, bool bktr = false, int tail = 0)
        {
            var nca = new byte[first + 0x800 + Math.Max(shift, 0) + tail];
            "NCA3"u8.CopyTo(nca.AsSpan(0x200));
            nca[0x204] = distribution;
            nca[0x205] = 1;
            BinaryPrimitives.WriteInt64LittleEndian(nca.AsSpan(0x208), nca.Length);
            for (int i = 0; i < 2; i++)
            {
                int slot = swap ? 1 - i : i;   // swap: section 0 is stored last
                int offset = first + slot * 0x400 + (slot == 1 ? shift : 0);
                nca[0x240 + i * 16] = (byte)(offset / 512);
                nca[0x244 + i * 16] = (byte)(offset / 512 + 2);
                Span<byte> fs = nca.AsSpan(0x400 + i * 512, 512);
                fs[0] = 2;
                fs[2] = 1;
                fs[3] = (byte)(hash || i == 0 ? 2 : 1);
                fs[4] = (byte)(bktr && i == 1 ? 4 : 1);   // 4 = AesCtrEx (BKTR patch)
                if (bktr && i == 1)   // patch info: relocation tree and subsection tree, both inside the 0x400-byte section
                {
                    BinaryPrimitives.WriteInt64LittleEndian(fs[0x100..], 0x200); BinaryPrimitives.WriteInt64LittleEndian(fs[0x108..], 0x100);
                    BinaryPrimitives.WriteInt64LittleEndian(fs[0x120..], 0x300); BinaryPrimitives.WriteInt64LittleEndian(fs[0x128..], 0x100);
                }
                fs[0x29] = 2; // 512-byte blocks
                fs[0x2c] = 2;
                fs[0x38] = 32;
                fs[0x41] = 2;
                fs[0x49] = 2;
                var data = nca.AsSpan(offset + 512, 512);
                "PFS0"u8.CopyTo(data);
                data[4] = 1;
                data[8] = 24;
                data[24] = 32;
                "test.cnmt"u8.CopyTo(data[40..]);
                data[64 + 12] = 0x80;
                SHA256.HashData(data, nca.AsSpan(offset, 32));
                SHA256.HashData(nca.AsSpan(offset, 32), fs[8..]);
                SHA256.HashData(fs, nca.AsSpan(0x280 + i * 32));
            }
            var key = keys.HeaderKey.DataRo;
            var iv = new byte[16];
            for (byte i = 0; i < 6; i++)
            {
                iv[^1] = i;
                var sector = nca.AsSpan(i * 512, 512);
                LibHac.Crypto.Aes.EncryptXts128(sector, sector, key[..16], key[16..], iv);
            }
            return nca;
        }

        var card = MakeNca(1);
        using (var storage = new MemoryStorage(card))
            Check(Cnmt.Parse(VerifyMeta.ReadCnmt(keys, storage)).Type == 0x80, "read synthetic GameCard CNMT");
        string id = Parsers.Hex(SHA256.HashData(card))[..32];
        using var hashes = new NcaHashes(keys);
        hashes.Append(card, 0, true);
        var (original, alternate, stored) = hashes.Finish();
        Check(card.SequenceEqual(MakeNca(0)) && stored == Parsers.Hex(SHA256.HashData(card)), "only distribution changed");
        Check(NcaHashes.Decide(id, original, alternate, () => default) == null, "content ID match");
        Check(NcaHashes.Decide(id, alternate, original, () => default) == "distribution" &&
            VerifyNca.Check(new MemoryStream(card), id, keys: keys).converted, "converted distribution verified");
        Check(VerifyNca.Check(new MemoryStream(card), id, new MemoryStream(MakeNca(1)), keys).peerMatches,
            "distribution conversion agrees with original peer");
        Check(VerifyNca.Check(new MemoryStream(card), id, stored: stored).matches &&
            VerifyNca.Check(new MemoryStream(MakeNca(1)), id, stored: stored).matches &&
            !VerifyNca.Check(new MemoryStream(MakeNca(1)), id, stored: stored, reuse: false).matches,
            "reuse either hash, require stored_sha256 for read-back");
        string Other(byte[] bytes)
        {
            using var storage = new MemoryStorage(bytes);
            return NcaHashes.Decide(new string('0', 32), original, alternate, () => NcaHashes.VerifySections(keys, storage));
        }
        Check(Other(card) == "other", "converted header with two verified sections");
        card[0x4030]++;
        Check(Other(card) == "unverified", "non-zero padding between hash levels: accepted, not fully verified");
        card[0x4030]--;
        card[^1]++;
        Check(Throws(() => Other(card)), "damaged second section refused");
        Check(Other(MakeNca(0, false)) == "unverified", "section without a hash tree: accepted, not fully verified");
        // first section right after the header (a Meta NCA from a real package), or after a zero gap
        var meta = MakeNca(0, true, 0xc00);
        Check(Other(meta) == "other", "first section at 0xC00 accepted");
        meta[0xc00 + 512 + 100]++;
        Check(Throws(() => Other(meta)), "changed byte in section at 0xC00 refused");
        var gap = MakeNca(0, true, 0xe00);
        Check(Other(gap) == "other", "first section after a zero gap accepted");
        gap[0xc10] = 1;
        Check(Other(gap) == "unverified", "non-zero bytes between header and first section: accepted, not fully verified");
        var swapped = MakeNca(0, true, 0xc00, true);
        Check(Other(swapped) == "other", "sections out of index order accepted");
        swapped[0xc00 + 0x400 + 512 + 100]++;
        Check(Throws(() => Other(swapped)), "changed byte in the section stored last refused");
        // BKTR-marked second section: the rest is checked, the patch data cannot be
        var patch = MakeNca(0, true, 0x4000, false, 0, true);
        var withKeys = new KeySet();   // AesCtrEx needs a key area key to open; the other tests rely on its absence
        keys.HeaderKey.DataRo.CopyTo(withKeys.HeaderKey.Data);
        for (int g = 0; g < 32; g++) for (int t = 0; t < 3; t++) RandomNumberGenerator.Fill(withKeys.KeyAreaKeys[g][t].Data);
        string Patch(byte[] bytes) { using var s = new MemoryStorage(bytes); return NcaHashes.Decide(new string('0', 32), original, alternate, () => NcaHashes.VerifySections(withKeys, s), out var why) + ":" + why; }
        Check(Patch(patch).StartsWith("unverified:") && Patch(patch).Contains("BKTR"), "BKTR section with the rest valid: accepted with a warning");
        patch[0x4000 + 512 + 100]++;
        Check(Throws(() => Patch(patch)), "BKTR section with a damaged checkable section: refused");
        // one gap rule everywhere: zero bytes are clean, other bytes make the NCA unverified, never damaged
        var between = MakeNca(0, true, 0xc00, true, 0x200);
        Check(Other(between) == "other", "zero gap between sections out of index order accepted");
        between[0x1100] = 1;
        Check(Other(between) == "unverified", "non-zero gap between sections: accepted, not fully verified");
        var tail = MakeNca(0, true, 0xc00, tail: 0x200);
        Check(Other(tail) == "other", "zero tail after the last section accepted");
        tail[^1] = 1;
        Check(Other(tail) == "unverified", "non-zero tail after the last section: accepted, not fully verified");
        Check(Throws(() => Other(MakeNca(0, true, 0xc00, true, -0x200))), "overlap between sections out of index order refused");
        InspectTests(keys, (d, h) => MakeNca(d, h));
        Stage.SelfTestPrestage(keys, Pfs0((id + ".cnmt.nca", MakeNca(1))), (ok, what) => Check(ok, what));
    }
}
