using System.Buffers.Binary;
using System.Diagnostics;
using System.Text.Json;

namespace Nxsd;

public static partial class SelfTest
{
    static void Check(bool ok, string what)
    {
        if (!ok) throw new Exception("selftest FAILED: " + what);
        Console.WriteLine("ok  " + what);
    }

    static bool Throws(Action action)
    {
        try { action(); return false; }
        catch (InvalidDataException) { return true; }
    }

    static void SafetyTests()
    {
        string root = Directory.CreateTempSubdirectory("nxsd-test-").FullName;
        try
        {
            string trash = Path.Combine(root, "trash"), run = Path.Combine(trash, "run");
            string pending = Path.Combine(run, "PENDING"), manifest = Path.Combine(root, "manifest");
            string saved = Directory.CreateDirectory(Path.Combine(run, "old.nca")).FullName;
            string original = Path.Combine(root, "old.nca");
            File.WriteAllText(Path.Combine(saved, "00"), "original");
            var state = new Dictionary<string, object> { ["finished"] = true };
            Apply.SaveManifest(manifest, state);
            bool blocked = false;
            using (File.Open(pending, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                try { Apply.RestorePending(pending, manifest, state, () => { }); }
                catch (IOException) { blocked = true; }
            }
            using (var unchanged = JsonDocument.Parse(File.ReadAllText(manifest)))
                Check(blocked && !Apply.HasState(unchanged.RootElement, "restoring"),
                    "failed marker write leaves the manifest unchanged");
            File.Delete(pending);
            Check(Throws(() => Apply.RestorePending(pending, manifest, state, () =>
            {
                using var current = JsonDocument.Parse(File.ReadAllText(manifest));
                Check(Apply.HasState(current.RootElement, "restoring") && File.Exists(pending),
                    "restore marker exists when the manifest says restoring");
                Check(new FileInfo(pending).Length == 1, "restore marker precedes the first write");
                File.WriteAllText(Path.Combine(root, "save"), "before");
                throw new InvalidDataException("simulated interruption");
            })), "restore interrupted before returning the original");
            Check(Throws(() => Apply.PurgeRuns(trash, true)) && Directory.Exists(saved) && !File.ReadAllText(manifest).Contains("restored"),
                "purge refuses interrupted restore and preserves trash");
            File.Delete(pending);
            Check(Throws(() => Apply.PurgeRuns(trash, true, manifest)) && Directory.Exists(saved),
                "purge refuses a restoring manifest even without the marker");
            Apply.RestorePending(pending, manifest, state, () =>
            {
                Directory.Move(saved, original);
                Check(File.Exists(pending), "restore marker remains until the manifest is saved");
            });
            using var restored = JsonDocument.Parse(File.ReadAllText(manifest));
            Check(Apply.HasState(restored.RootElement, "restored") && !File.Exists(pending) &&
                File.ReadAllText(Path.Combine(original, "00")) == "original", "resumed restore completes");

            var saves = new Dictionary<string, Apply.StagedSave> { ["index"] = new([0], [1], "old", "new", [0]) };
            JsonElement Manifest(string before, long offset) => JsonSerializer.SerializeToElement(new
            {
                save_hashes = new { index = new { before, after = "new" } },
                changed_blocks = new { index = new[] { offset } }
            });
            Apply.CheckManifest(Manifest("old", 0), saves);
            Check(Throws(() => Apply.CheckManifest(Manifest("other", 0), saves)) &&
                Throws(() => Apply.CheckManifest(Manifest("old", 1), saves)), "repeat apply and restore reject stale hashes or blocks");

            string work = Directory.CreateDirectory(Path.Combine(root, "work")).FullName;
            string sd = Directory.CreateDirectory(Path.Combine(root, "target")).FullName;
            string lockPath = Path.Combine(sd, ".nxsd.lock");
            File.WriteAllText(lockPath, "stale");
            using (Apply.LockTarget(sd))
            {
                Check(File.Exists(lockPath), "left-over target lock can be acquired");
                var start = new ProcessStartInfo(Environment.ProcessPath) { UseShellExecute = false, RedirectStandardError = true, CreateNoWindow = true };
                if (Path.GetFileNameWithoutExtension(start.FileName).Equals("dotnet", StringComparison.OrdinalIgnoreCase))
                    start.ArgumentList.Add(typeof(SelfTest).Assembly.Location);
                foreach (string arg in new[] { "apply", "--sd", sd, "--work", work, "--confirm-write" }) start.ArgumentList.Add(arg);
                using var child = Process.Start(start);
                string error = child.StandardError.ReadToEnd();
                child.WaitForExit();
                Check(child.ExitCode == 1 && error.Contains("target is locked by another nxsd process"),
                    "second process refused while target lock is held");
            }
            Check(!File.Exists(lockPath), "target lock is removed on close");
            string marker = Path.Combine(work, Stage.Marker);
            File.WriteAllText(marker, "test");
            foreach (string target in new[] { Directory.CreateDirectory(Path.Combine(work, "sd")).FullName, root, work })
            {
                bool refused = false;
                try { new Stage(target, work, new()).Run(); }
                catch (ArgumentException) { refused = true; }
                Check(refused && File.Exists(marker), "stage rejects overlapping roots before cleanup");
            }

            if (OperatingSystem.IsWindows())
            {
                string link = Path.Combine(root, "alias");
                using var junction = Process.Start(new ProcessStartInfo("cmd.exe")
                {
                    UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, WorkingDirectory = root,
                    ArgumentList = { "/d", "/c", "mklink", "/J", "alias", "work" }
                });
                junction.WaitForExit();
                Check(junction.ExitCode == 0, "synthetic junction created");
                bool refused = false;
                try { new Stage(Path.Combine(link, "sd"), work, new()).Run(); }
                catch (ArgumentException e) { refused = e.Message == "the SD root is inside the work folder"; }
                Directory.Delete(link);
                Check(refused && File.Exists(marker), "stage resolves target parent junction before cleanup");
            }

            string before = Directory.CreateDirectory(Path.Combine(work, "before")).FullName;
            string after = Directory.CreateDirectory(Path.Combine(work, "after")).FullName;
            string first = Path.Combine(before, "image"), second = Path.Combine(after, "image");
            File.WriteAllText(first, "before");
            File.WriteAllText(second, "after");
            var hashes = Apply.ImageHashes(work);
            var report = JsonSerializer.SerializeToElement(new { image_hashes = hashes });
            Apply.VerifyImages(work, report);
            File.AppendAllText(second, "!");
            Check(Throws(() => Apply.VerifyImages(work, report)), "changed after image refused");
            File.WriteAllText(second, "after");
            hashes.Remove("before/image");
            Check(Throws(() => Apply.VerifyImages(work, JsonSerializer.SerializeToElement(new { image_hashes = hashes }))),
                "missing before hash refused");
            File.Delete(first);
            Check(Throws(() => Apply.VerifyImages(work, report)), "missing image refused");

            string oldSave = Path.Combine(Directory.CreateDirectory(Path.Combine(before, "nand")).FullName, "index");
            string newSave = Path.Combine(Directory.CreateDirectory(Path.Combine(after, "nand")).FullName, "index");
            File.WriteAllBytes(oldSave, [0]);
            File.WriteAllBytes(newSave, [1]);
            const string bucket = "000000AB", nca = "0123456789abcdef0123456789abcdef.nca";
            string source = Directory.CreateDirectory(Path.Combine(after, "sdroot", "Nintendo", "Contents", "registered", bucket, nca)).FullName;
            string src = Path.Combine(source, "00"), dest = Path.Combine(sd, bucket, nca);
            File.WriteAllText(src, "good");
            var stage = JsonSerializer.SerializeToElement(new
            {
                image_hashes = Apply.ImageHashes(work),
                ncas = new { written = new[] { new { path = $"/registered/{bucket}/{nca}", Physical = 4, parts = 1 } } }
            });
            Apply.VerifyImages(work, stage);
            var apply = new Apply(work, sd, null);
            apply.LoadSave("index", stage);
            File.WriteAllBytes(newSave, [2]);
            Check(Throws(() => apply.LoadSave("index", stage)), "changed save array refused after preflight");
            File.WriteAllBytes(newSave, [1]);
            File.WriteAllBytes(oldSave, [3]);
            Check(Throws(() => apply.LoadSave("index", stage)), "changed before array refused after preflight");
            File.WriteAllText(src, "oops");
            Check(Throws(() => Apply.CopyNca(work, dest, [src], stage)) && !Directory.Exists(dest) && File.Exists(src),
                "changed stream refused and only the partial copy removed");
            File.WriteAllText(src, "good");
            string part00 = Path.Combine(dest, "00");
            foreach (string partial in new[] { null, "", "goo" })
            {
                Directory.CreateDirectory(dest);
                if (partial != null) File.WriteAllText(part00, partial);
                apply.RemoveCreatedNca(dest, run, stage);
                Check(!Directory.Exists(dest) && !Directory.Exists(Path.Combine(run, "foreign")),
                    partial == null ? "empty NCA folder removed" : $"partial NCA removed ({partial.Length} bytes)");
            }
            Apply.CopyNca(work, dest, [src], stage);
            apply.RemoveCreatedNca(dest, run, stage);
            Check(!Directory.Exists(dest) && !Directory.Exists(Path.Combine(run, "foreign")), "unchanged staged NCA removed");
            Apply.CopyNca(work, dest, [src], stage);
            File.WriteAllText(part00, "goXd");
            apply.RemoveCreatedNca(dest, run, stage);
            string kept = Path.Combine(run, "foreign", bucket, nca, "00");
            Check(!Directory.Exists(dest) && File.ReadAllText(kept) == "goXd", "foreign NCA moved intact");
            Apply.CopyNca(work, dest, [src], stage);
            File.WriteAllText(Path.Combine(dest, "extra"), "keep");
            apply.RemoveCreatedNca(dest, run, stage);
            Check(Directory.GetFiles(Path.Combine(run, "foreign"), "extra", SearchOption.AllDirectories).Length == 1,
                "unexpected file preserves the entire folder without overwriting earlier foreign content");
            Apply.CopyNca(work, dest, [src], stage);
            var unlisted = JsonSerializer.SerializeToElement(new
            {
                image_hashes = stage.GetProperty("image_hashes"), ncas = new { written = Array.Empty<object>() }
            });
            apply.RemoveCreatedNca(dest, run, unlisted);
            Check(Directory.GetDirectories(Path.Combine(run, "foreign", bucket)).Length == 3,
                "matching bytes with an unlisted NCA ID are preserved");
            foreach (string foreign in new[] { "goX", "good!" })
            {
                Directory.CreateDirectory(dest);
                File.WriteAllText(part00, foreign);
                apply.RemoveCreatedNca(dest, run, stage);
                Check(!Directory.Exists(dest) && Directory.EnumerateFiles(Path.Combine(run, "foreign"), "00",
                    SearchOption.AllDirectories).Any(f => File.ReadAllText(f) == foreign),
                    $"foreign NCA preserved ({foreign.Length} bytes)");
            }
            File.WriteAllText(Path.Combine(run, "ordinary"), "trash");
            Apply.PurgeRuns(trash, true, manifest);
            Check(File.ReadAllText(kept) == "goXd" && !File.Exists(Path.Combine(run, "ordinary")),
                "purge preserves foreign folders and removes ordinary trash");

            Check(Apply.RequiredSpace([0, 1, 4096, 4097], 3, 4096) == (64L << 20) + 7 * 4096,
                "space rounds each file and includes directories and margin");
            using (var disk = new MemoryStream())
            using (var fat = DiscUtils.Fat.FatFileSystem.FormatFloppy(disk, DiscUtils.FloppyDiskType.HighDensity, "SELFTEST"))
            {
                string inside = NandUserFs.NcaFile("000000AB", "0123456789abcdef0123456789abcdef");
                fat.CreateDirectory(inside[..inside.LastIndexOf('\\')]);
                using (var f = fat.OpenFile(inside, FileMode.CreateNew, FileAccess.Write)) f.WriteByte(1);
                Check(fat.FileExists(inside) && fat.DirectoryExists(@"Contents\registered\000000AB"), "internal memory FAT paths work on this platform");
            }

            Apply.CheckSpace(root, [1], 1);
            bool failed = false;
            try { Apply.CheckSpace(Path.Combine(root, "missing"), [1], 0); }
            catch (IOException) { failed = true; }
            Check(failed, "unavailable free space refused");

            if (OperatingSystem.IsLinux())
            {
                // TMPDIR on a vfat or exfat card runs the FAT branch; elsewhere the refusal is checked
                string folder = Directory.CreateDirectory(Path.Combine(root, "attributes.nca")).FullName;
                string only = Path.Combine(folder, "00"), next = Path.Combine(root, "next");
                File.WriteAllText(only, "old");
                File.WriteAllText(next, "new");
                Check(!Platform.IsArchive(folder), "a new folder has no archive attribute");
                bool fat = !Throws(() => Platform.SetArchive(folder));
                Check(Platform.IsArchive(folder) == fat,
                    fat ? "FAT archive attribute set and read back" : "no FAT attributes here: a card write is refused");
                Check(Platform.IsArchive(folder, staged: true), "a folder of parts counts as archive in the work folder");
                bool refused = false;
                try { Platform.RequireAttributes(root); }
                catch (IOException) { refused = true; }
                Check(refused == !fat && Directory.GetDirectories(root, ".nxsd-attr-*").Length == 0,
                    "a mount that cannot set the attribute is refused before an install");
                string there = Directory.CreateDirectory(Path.Combine(root, "there")).FullName;
                Check(Platform.SameVolume(there, Path.Combine(root, "not-yet")) && Directory.GetDirectories(there).Length == 0, "same volume seen");
                if (Directory.Exists("/proc")) Check(!Platform.SameVolume(there, "/proc"), "another volume seen");
                Platform.SyncVolume(root);
                Platform.ReplaceDurably(next, only);
                using (var replaced = File.OpenHandle(only)) Platform.DropCache(replaced);
                Check(File.ReadAllText(only) == "new" && !File.Exists(next), "a file is replaced and the folder synced");
            }

            byte[] data = new byte[(1 << 20) + 8];
            string id = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(data))[..32];
            string part = Path.Combine(original, "00");
            File.WriteAllBytes(part, data);
            using (var good = File.OpenRead(part))
                Check(VerifyNca.Check(good, id).matches, "valid logical NCA reused");
            using var stream = new MemoryStream(data);
            data[0]++;
            Check(!VerifyNca.Check(stream, id).matches, "full NCA read with a different hash permits replacement");
            stream.Position = 1;
            bool shortRead = false;
            try { VerifyNca.Check(stream, id); }
            catch (EndOfStreamException) { shortRead = true; }
            Check(shortRead, "short NCA read stops instead of authorizing replacement");
            stream.Position = 0;
            data.AsSpan((1 << 20) - 1, 3).Fill(1);
            var diff = VerifyNca.Check(stream, id, new MemoryStream(new byte[data.Length - 1]));
            Check(diff.differences == 5 && diff.ranges.SequenceEqual(new (long, long)[]
                { (0, 1), ((1 << 20) - 1, (1 << 20) + 2), (data.Length - 1, data.Length) }),
                "NSP comparison merges adjacent ranges across buffers and counts the tail");
            for (int i = 0; i < 30; i += 2) data[i] = 1;
            stream.Position = 0;
            diff = VerifyNca.Check(stream, id, new MemoryStream(new byte[data.Length]));
            Check(diff.differences == 18 && diff.ranges.Count == 10, "NSP comparison limits ranges but counts all differences");
            var headers = new Stage.Headers(false, "Valid", "Valid", "Valid", "Valid", "device");
            Check(headers.Valid(false) && !headers.Valid(true) && !(headers with { cmac_valid_b = "Invalid" }).Valid(false)
                && !(headers with { hash_valid_a = "Invalid" }).Valid(false), "only written images require equal valid headers");
        }
        finally { Directory.Delete(root, recursive: true); }
    }

    static void Fat32SpaceTests()
    {
        // 64 MiB volume, 512-byte sectors, 8 sectors per cluster, 32 reserved, 2 FATs of 130 sectors, FSInfo at sector 1
        const int bps = 512, spc = 8, reserved = 32, fatSize = 130;
        long sectors = 64L << 11, clusters = (sectors - reserved - 2 * fatSize) / spc;
        var vol = new byte[sectors * bps];
        void W16(int o, int v) => BinaryPrimitives.WriteUInt16LittleEndian(vol.AsSpan(o), (ushort)v);
        void W32(long o, uint v) => BinaryPrimitives.WriteUInt32LittleEndian(vol.AsSpan((int)o), v);
        W16(0x0B, bps); vol[0x0D] = spc; W16(0x0E, reserved); vol[0x10] = 2; W32(0x20, (uint)sectors); W32(0x24, fatSize); W16(0x30, 1);
        vol[510] = 0x55; vol[511] = 0xAA;
        W32(512, 0x41615252); W32(512 + 0x1E4, 0x61417272);
        (long, long)? Space() => Probe.Fat32Space((o, l) => vol.AsSpan((int)o, l).ToArray(), vol.Length) is { } s ? (s.total, s.free) : null;
        long cb = spc * bps;
        W32(512 + 0x1E8, 1000);
        Check(Space() == (clusters * cb, 1000 * cb), "FAT32 space from FSInfo");
        W32(512 + 0x1E8, 0xFFFFFFFF);
        for (long c = 0; c < clusters + 2; c++) W32((long)reserved * bps + c * 4, c < 2 || c < 100 ? 0x0FFFFFF8u : 0);
        Check(Space() == (clusters * cb, (clusters - 98) * cb), "unknown FSInfo: free entries counted in the FAT");
        W32(512 + 0x1E8, (uint)clusters + 1);
        Check(Space() == (clusters * cb, (clusters - 98) * cb), "impossible FSInfo count: FAT counted");
        // the same volume behind BIS XTS encryption, read as NandUser reads it (unaligned 512-byte reads)
        var bis = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32);
        var encrypted = new byte[vol.Length];
        using (var x = new LibHac.Tools.FsSystem.Aes128XtsStorage(new LibHac.Fs.MemoryStorage(encrypted), bis, 0x4000, true, true))
            for (int o = 0; o < vol.Length; o += 0x4000) x.Write(o, vol.AsSpan(o, 0x4000)).ThrowIfFailure();   // one XTS sector per call
        Check(!encrypted.AsSpan(0, 512).SequenceEqual(vol.AsSpan(0, 512)) &&
              Probe.Fat32Space(Probe.XtsReader(new LibHac.Fs.MemoryStorage(encrypted), bis), vol.Length) is { } xs && xs == (clusters * cb, (clusters - 98) * cb),
            "FAT32 space through BIS XTS decryption");
        vol[510] = 0;
        Check(Space() == null, "no boot signature: null");
        vol[510] = 0x55; W32(0x20, (uint)sectors * 2);
        Check(Space() == null, "volume larger than its partition: null");
    }

    // USER free space after a move: DiscUtils leaves the FSInfo count stale, FreeBytes recounts the FAT and stores it.
    static void NandFreeTests()
    {
        var vol = new byte[64 * 512];
        void W16(int at, int v) => BitConverter.GetBytes((ushort)v).CopyTo(vol, at);
        void W32(int at, uint v) => BitConverter.GetBytes(v).CopyTo(vol, at);
        W16(11, 512); vol[13] = 1; W16(14, 8); vol[16] = 2; W32(32, 64); W32(36, 1); W16(48, 1); W16(50, 6);
        vol[510] = 0x55; vol[511] = 0xAA;
        // 64 - 8 reserved - 2 FAT sectors = 54 clusters; two of them used (entries 2 and 3)
        W32(8 * 512 + 8, 0x0FFFFFFF); W32(8 * 512 + 12, 0x0FFFFFFF);
        foreach (int sec in new[] { 1, 7 }) { W32(sec * 512, 0x41615252); W32(sec * 512 + 484, 0x61417272); W32(sec * 512 + 488, 999); }
        using var s = new MemoryStream(vol);
        Check(NandUserFs.FreeBytes(s) == 52 * 512 && BitConverter.ToUInt32(vol, 512 + 488) == 999, "USER free space: counted from the FAT, read-only");
        NandUserFs.FreeBytes(s, store: true);
        Check(BitConverter.ToUInt32(vol, 512 + 488) == 52 && BitConverter.ToUInt32(vol, 7 * 512 + 488) == 52, "USER free space: stored in FSInfo and its backup");
    }

    public static void Run()
    {
        PackageTests();
        Fat32SpaceTests();
        NandFreeTests();
        var idA = Enumerable.Range(1, 16).Select(i => (byte)i).ToArray();
        var idB = Enumerable.Range(21, 16).Select(i => (byte)i).ToArray();
        var kA = new MetaKey(0x0100000000001000, 0x10000, 1, 0);
        var kB = new MetaKey(0x01009B90006DC000, 0, 0x80, 1);
        var vA = Parsers.BuildValue(idA, 0x1234, 0, 3);
        var vB = Parsers.BuildValue(idB, 0xFFFFFFFF, 2, 0);
        var parsed = Parsers.ParseImkv(Parsers.BuildImkv(new() { (kA, vA), (kB, vB) }));

        Check(parsed.Count == 2, "two entries parsed");
        Check(parsed[0].Key == kA && parsed[1].Key == kB, "keys round-trip");
        Check(parsed[0].Value.SequenceEqual(vA) && parsed[1].Value.SequenceEqual(vB), "values round-trip");
        Check(parsed[0].Contents.Count == 1 && parsed[0].Contents[0].ContentId == Parsers.Hex(idA)
              && parsed[0].Contents[0].Size == 0x1234 && parsed[0].Contents[0].Type == 3, "content record A");
        Check(parsed[1].Contents[0].Size == 0x2FFFFFFFFL, "content size uses size_high");

        Check(Parsers.KvsName(0x01009B90006DC000) == "00c06d00909b0001", "kvs name encode");
        Check(Parsers.KvsId("00c06d00909b0001.val") == 0x01009B90006DC000, "kvs name decode");
        // converter + installer policy on a synthetic Application CNMT: 1 content, non-zero required_system_version
        var cn = new byte[0x20 + 0x10 + 0x38];
        System.Buffers.Binary.BinaryPrimitives.WriteUInt64LittleEndian(cn, 0x0100AAAA0000C000);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(cn.AsSpan(8), 7);
        cn[0xC] = 0x80; cn[0xD] = 1; cn[0xE] = 0x10; cn[0x10] = 1; cn[0x14] = 4; cn[0x16] = 0;
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(cn.AsSpan(0x20 + 8), 0x0c010000);   // required_system_version
        var cid = Enumerable.Range(100, 16).Select(i => (byte)i).ToArray();
        cid.CopyTo(cn, 0x30 + 0x20);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(cn.AsSpan(0x30 + 0x30), 0x1000);
        cn[0x30 + 0x34] = 1; cn[0x30 + 0x36] = 1;   // size high byte 1, type Program
        var meta = Enumerable.Range(1, 16).Select(i => (byte)i).ToArray();
        var (ck, cval) = Cnmt.Parse(cn).ToDatabaseValue(meta, 0x4000);
        Check(ck == new MetaKey(0x0100AAAA0000C000, 7, 0x80, 0), "converter key");
        Check(cval.Length == 8 + 0x10 + 2 * 0x18 && cval[0] == 0x10 && cval[2] == 2 && cval[6] == 4 && cval[7] == 1, "converter value header and length");
        Check(cval.AsSpan(0x18, 16).SequenceEqual(meta) && cval[0x18 + 0x10] == 0x00 && cval[0x18 + 0x11] == 0x40 && cval[0x18 + 0x16] == 0, "converter meta NCA record first");
        Check(cval.AsSpan(0x30, 16).SequenceEqual(cid) && cval[0x30 + 0x14] == 1 && cval[0x30 + 0x16] == 1, "converter content record without hash");
        Check(cval[0x12] == 0x01 && cval[0x13] == 0x0c, "verbatim keeps required_system_version");
        var pv = Cnmt.ApplyInstallerPolicy(0x80, cval);
        Check(pv.AsSpan(0x10, 4).ToArray().All(b => b == 0) && pv.AsSpan(0x14).SequenceEqual(cval.AsSpan(0x14)), "policy zeroes only required_system_version");

        bool Rejects(string o, string s) { try { Probe.CheckOut(s, o); return false; } catch (ArgumentException) { return true; } }
        string card = OperatingSystem.IsWindows() ? @"H:\" : "/mnt/h", disk = OperatingSystem.IsWindows() ? @"D:\" : "/mnt/d";
        Check(Rejects(Path.Combine(card, "x"), card), "--out inside the card root rejected");
        Check(Rejects(Path.Combine(card.ToLowerInvariant(), "out"), card), "--out inside the card root rejected in another letter case");
        Check(!Rejects(Path.Combine(disk, "git", "dev", "nxsd", "out"), card), "--out on another volume accepted");
        Check(Rejects(Path.Combine(disk, "fake", "out"), Path.Combine(disk, "fake")), "--out inside a fake card rejected");
        Check(!Rejects(Path.Combine(disk, "fakeout"), Path.Combine(disk, "fake")), "--out beside a fake card accepted");
        // Patch policy: only required_system_version is zeroed, extended_data_size stays
        var pv0 = new byte[0x30]; pv0[0] = 0x10; pv0[0x10] = 1; pv0[0x14] = 9;
        var pv1 = Cnmt.ApplyInstallerPolicy(0x81, pv0);
        Check(pv1[0x10] == 0 && pv1[0x14] == 9, "patch policy keeps extended_data_size");
        // restore decision per block
        const int B = 0x4000;
        var bef = new byte[B * 4]; var aft = (byte[])bef.Clone(); aft.AsSpan(B, 2 * B).Fill(0x11);
        var listed = new List<long> { B, 2 * B };
        var half = (byte[])bef.Clone(); half.AsSpan(B, B).Fill(0x11);   // block 1 after, block 2 before
        var pl = Apply.PlanRestore(half, bef, aft, listed);
        Check(pl.ok && pl.nBefore == 1 && pl.nAfter == 1 && pl.nNeither == 0 && pl.write.SequenceEqual(new long[] { B }), "restore: mixed state writes only the after block");
        var stray = (byte[])half.Clone(); stray[3 * B] = 9;   // unlisted block differs
        Check(!Apply.PlanRestore(stray, bef, aft, listed).ok, "restore: unlisted block that differs is refused");
        var odd = (byte[])half.Clone(); odd[B] = 7;
        var po = Apply.PlanRestore(odd, bef, aft, listed);
        Check(!po.ok && po.nNeither == 1, "restore: unexpected listed block refused");
        Check(Apply.PlanRestore(odd, bef, aft, listed, force: true).write.SequenceEqual(new long[] { B }),
            "restore: force rewrites an unexpected listed block");
        Check(!Apply.PlanRestore(stray, bef, aft, listed, force: true).ok, "restore: force still refuses an unexpected unlisted block");
        Check(Apply.PlanRestore(bef, bef, aft, listed).write.Count == 0, "restore: already equal to before writes nothing");
        Check(Apply.RestoreAction(false, "before") == "keep" && Apply.RestoreAction(false, "after") == "refuse" && Apply.RestoreAction(true, "neither") == "refuse", "restore action table");

        Check(Apply.PlanMoveBack(true, false, false) == (false, false), "replace rollback: interrupted before move");
        Check(Apply.PlanMoveBack(false, true, false) == (false, true), "replace rollback: interrupted after move");
        Check(Apply.PlanMoveBack(false, true, true) == (false, true), "replace rollback: interrupted before creating the replacement");
        Check(Apply.PlanMoveBack(true, true, true) == (true, true), "replace rollback: interrupted after new copy");
        Check(Apply.PlanMoveBack(true, true, true) == (true, true) &&
            Apply.PlanRestore(aft, bef, aft, listed).write.SequenceEqual(listed), "replace rollback: interrupted after saves");
        Check(Apply.PlanMoveBack(false, true, true, returning: true) == (false, true),
            "replace rollback: interrupted after deleting the new copy");
        Check(Apply.PlanMoveBack(true, false, true, returning: true) == (false, false) &&
            Apply.PlanRestore(bef, bef, aft, listed).write.Count == 0, "replace rollback: already restored");
        Check(Throws(() => Apply.PlanMoveBack(true, false, true)), "replace rollback: purged original refused");
        Check(Throws(() => Apply.PlanMoveBack(false, false, false)), "replace rollback: both paths missing is an error");
        Check(Throws(() => Apply.PlanMoveBack(true, true, false)), "replace rollback: unowned replacement is an error");

        void CheckNcaPlan(string name, string[] staged, string[] referenced, string[] candidates,
            Dictionary<string, bool> existing, string[] reuse, string[] copy, string[] trash, string[] replace)
        {
            var plan = Apply.PlanNcas(staged.ToHashSet(), referenced.ToHashSet(), candidates, existing);
            Check(plan.reuse.SetEquals(reuse) && plan.copy.SetEquals(copy) &&
                plan.trash.SetEquals(trash) && plan.replace.SetEquals(replace), "NCA plan: " + name);
        }

        string[] reinstall = ["program", "control", "meta"];
        var valid = reinstall.ToDictionary(id => id, _ => true);
        CheckNcaPlan("identical reinstall reuses all folders", reinstall, reinstall, reinstall, valid, reinstall, [], [], []);
        valid["meta"] = false;
        CheckNcaPlan("reinstall replaces only the invalid folder", reinstall, reinstall, reinstall, valid,
            ["program", "control"], [], [], ["meta"]);
        CheckNcaPlan("plain removal trashes the old folder", [], [], ["old"], new(), [], [], ["old"], []);
        CheckNcaPlan("plain install copies the missing folder", ["new"], ["new"], [], new(), [], ["new"], [], []);
        CheckNcaPlan("shared content survives removal", [], ["shared"], ["shared"], new(), [], [], [], []);

        const string bucket = "000000A0";
        string nca = new string('a', 32), registered = Path.Combine(Path.GetTempPath(), "registered");
        Check(Apply.NcaPath(registered, bucket, nca) == Path.Combine(registered, bucket, nca + ".nca"), "NCA path: valid syntax");
        Check(Throws(() => Apply.NcaPath(registered, "../" + bucket, nca)) &&
            Throws(() => Apply.NcaPath(registered, bucket, "../" + nca)), "NCA path: traversal refused");
        Check(Throws(() => Apply.NcaPath(registered, Path.Combine(registered, bucket), nca)) &&
            Throws(() => Apply.NcaPath(registered, bucket, Path.Combine(registered, nca))), "NCA path: absolute components refused");
        Check(Throws(() => Apply.NcaPath(registered, bucket.ToLowerInvariant(), nca)) &&
            Throws(() => Apply.NcaPath(registered, bucket, nca.ToUpperInvariant())) &&
            Throws(() => Apply.NcaPath(registered, bucket, nca + "\\n")), "NCA path: wrong syntax refused");
        Check(!Probe.Within(registered, registered + "-sibling/file"), "containment: reject a sibling with the same prefix");

        var ticketList = new byte[3 * 0x20];
        ticketList.AsSpan(0, 28).Fill(0xFF);
        Check(Tickets.UsedSlots(ticketList) == 0 && Tickets.Fits(0, 1, 3, 3), "tickets: empty store accepts an insertion");
        ticketList.AsSpan(0, 0x20).Clear();
        ticketList[0] = 1;
        ticketList.AsSpan(0x20, 16).Fill(0xFF);
        Check(Throws(() => Tickets.UsedSlots(ticketList)), "tickets: 16-byte marker refused");
        ticketList.AsSpan(0x20 + 16, 12).Fill(0xFF);
        Check(Tickets.UsedSlots(ticketList) == 1, "tickets: full marker accepted");
        Check(Tickets.Fits(1, 1, 3, 3), "tickets: used plus new plus marker exactly fits both files");
        Check(!Tickets.Fits(1, 2, 3, 3) && !Tickets.Fits(1, 1, 3, 2) &&
            !Tickets.Fits(1, 1, 2, 3), "tickets: one slot too many in either file");
        ticketList[0x20 + 28] = 1;
        Check(Throws(() => Tickets.UsedSlots(ticketList)), "tickets: nonzero marker trailer refused");
        ticketList[0x20 + 28] = 0;
        ticketList[^1] = 1;
        Check(Throws(() => Tickets.UsedSlots(ticketList)), "tickets: nonzero data after marker refused");

        // FAT32 chain walker on a tiny in-memory image: 512-byte clusters, file in 3 fragments (5-6, 10, 20-21)
        var img = new byte[64 * 512];
        BitConverter.GetBytes((ushort)512).CopyTo(img, 11); img[13] = 1; BitConverter.GetBytes((ushort)2).CopyTo(img, 14); img[16] = 2;
        BitConverter.GetBytes(64u).CopyTo(img, 32); BitConverter.GetBytes(1u).CopyTo(img, 36); img[510] = 0x55; img[511] = 0xAA;
        void Fat(int c, uint v)
        {
            var bytes = BitConverter.GetBytes(v);
            bytes.CopyTo(img, 1024 + c * 4);
            bytes.CopyTo(img, 1536 + c * 4);
        }
        Fat(5, 6); Fat(6, 10); Fat(10, 20); Fat(20, 21); Fat(21, 0x0FFFFFFF);
        byte[] Rd(long o, int n) => img.AsSpan((int)o, n).ToArray();
        var ch = Apply.WalkChain(Rd, 5, 5 * 512);
        Check(ch.Count == 3 && ch[0] == (2048 + 3 * 512, 1024) && ch[1] == (2048 + 8 * 512, 512) && ch[2] == (2048 + 18 * 512, 1024), "fat walker: 3 fragments");
        Check(Throws(() => Apply.WalkChain(Rd, 5, 4 * 512)), "fat walker: chain longer than file rejected");
        Check(Throws(() => Apply.WalkChain(Rd, 5, 6 * 512)), "fat walker: chain shorter than file rejected");
        Check(Throws(() => Apply.WalkChain(Rd, 70, 512)), "fat walker: cluster out of range rejected");
        img[16] = 2;
        img.AsSpan(1024, 512).CopyTo(img.AsSpan(1536));
        Check(Apply.WalkChain(Rd, 5, 5 * 512).Count == 3, "fat walker: matching FAT copies");
        img[1536 + 6 * 4] = 11;
        Check(Throws(() => Apply.WalkChain(Rd, 5, 5 * 512)), "fat walker: mismatched FAT copies refused");
        BitConverter.GetBytes(256u).CopyTo(img, 32);
        Check(Throws(() => Apply.WalkChain(Rd, 128, 512)), "fat walker: cluster lookup beyond the FAT refused");
        img[16] = 1;
        Check(Throws(() => Apply.WalkChain(Rd, 5, 5 * 512)), "fat walker: missing FAT mirror refused");
        img[16] = 2;
        Fat(10, 0x0FFFFFF7); Check(Throws(() => Apply.WalkChain(Rd, 5, 5 * 512)), "fat walker: bad cluster rejected");
        img[22] = 1; Check(Throws(() => Apply.WalkChain(Rd, 5, 512)), "fat walker: FAT16 header rejected");
        // ---- version stores
        const ulong APP = 0x010020d01ad24000;
        var vdb = new byte[16 * 8]; int vcount = 6;
        void Ent(int i, ulong id, uint ver, uint req) { BitConverter.GetBytes(id).CopyTo(vdb, i * 16); BitConverter.GetBytes(ver).CopyTo(vdb, i * 16 + 8); BitConverter.GetBytes(req).CopyTo(vdb, i * 16 + 12); }
        Ent(0, 0x0100000000000000, 5, 5); Ent(1, APP, 458752, 458752); Ent(2, 0x0100000000001000, 9, 9); Ent(3, APP | 0x800, 458752, 100); Ent(4, 0x0100000000002000, 0, 0); Ent(5, 0x0100000000003000, 7, 0);
        var before = (byte[])vdb.Clone();
        var cl = Recs.PlanList(vdb, vcount, APP, 0);
        Check(cl.Count == 4 && cl.All(c => c.After == 0), "version list: both ids lowered, version and required each");
        Recs.ApplyChanges(vdb, cl);
        Check(vdb.AsSpan(0, 16).SequenceEqual(before.AsSpan(0, 16)) && vdb.AsSpan(32, 16).SequenceEqual(before.AsSpan(32, 16)) && vdb.AsSpan(64).SequenceEqual(before.AsSpan(64)), "version list: other entries byte-identical");
        Check(Recs.PlanList(vdb, vcount, APP, 0).Count == 0, "version list: already lowered -> no change");
        Check(Recs.PlanList(vdb, vcount, 0x0100123400000000, 0).Count == 0, "version list: no entry -> no change");
        var vmid = Recs.PlanList(before, vcount, APP, 100); Check(vmid.Count == 3 && vmid.All(c => c.After == 100) && !vmid.Any(c => c.Id == (APP | 0x800) && c.Field == "required"), "version list: a required value equal to V is left alone");
        var rq = new byte[16 * 4]; BitConverter.GetBytes(APP).CopyTo(rq, 16); BitConverter.GetBytes(458752u).CopyTo(rq, 24);
        var rc = Recs.PlanReq(rq, 4, APP, 0); Check(rc.Count == 1 && rc[0].Offset == 24 && rc[0].After == 0, "req db: lowered in place");
        Check(Recs.PlanReq(rq, 4, APP, 458752).Count == 0, "req db: V equal -> no change");
        BitConverter.GetBytes(APP | 0x800).CopyTo(rq, 32);
        BitConverter.GetBytes(10u).CopyTo(rq, 40);
        Check(Recs.PlanReq(rq, 4, APP, 0).Select(c => c.Id).SequenceEqual(new[] { APP, APP | 0x800 }),
            "req db: application and patch IDs both lowered");
        var vh = new byte[24]; BitConverter.GetBytes(1u).CopyTo(vh, 0); "VMDB"u8.CopyTo(vh.AsSpan(4)); BitConverter.GetBytes(3u).CopyTo(vh, 16); BitConverter.GetBytes(4u).CopyTo(vh, 20);
        Check(Recs.StoreCount(vh, 64) == 3, "store header parsed");
        bool Bad(Action a) { try { a(); return false; } catch (InvalidDataException) { return true; } }
        Check(Bad(() => Recs.StoreCount(vh, 65)), "store header with a wrong size is rejected");

        // ---- record merge and order
        MetaKey K(ulong id, uint v, byte t) => new(id, v, t, 0);
        var oldR = new List<(MetaKey, byte[])> { (K(APP, 0, 0x80), new byte[24]) };
        var (mr, sk, _) = Recs.Merge(oldR, new List<MetaKey> { K(APP + 0x1002, 0, 0x82), K(APP | 0x800, 458752, 0x81), K(APP + 0x1001, 0, 0x82) });
        Check(mr.Select(r => r.key.Type).SequenceEqual(new byte[] { 0x80, 0x81, 0x82, 0x82 }) && mr[2].key.Id < mr[3].key.Id && sk.Count == 0, "merge: Application, Patch, then AddOnContent by id");
        Check(Recs.Merge(mr, new List<MetaKey> { K(APP | 0x800, 458752, 0x81) }).skipped.Count == 1, "merge: same key is 'already installed'");
        var up = Recs.Merge(mr, new List<MetaKey> { K(APP | 0x800, 524288, 0x81) });
        Check(up.replaced.Single() == (K(APP | 0x800, 458752, 0x81), K(APP | 0x800, 524288, 0x81)) && up.skipped.Count == 0 &&
              up.recs.Count == mr.Count && up.recs.Any(r => r.key.Version == 524288) && !up.recs.Any(r => r.key.Version == 458752),
            "merge: a newer patch replaces the installed record");
        var down = Recs.Merge(mr, new List<MetaKey> { K(APP | 0x800, 1, 0x81) });
        Check(down.skipped.Count == 1 && down.replaced.Count == 0 && down.recs.Count == mr.Count, "merge: an older patch is skipped");
        Check(Bad(() => Recs.Merge(mr, new List<MetaKey> { K(APP, 1, 0x80) })), "merge: replacing a record that is not on the SD card is refused");
        var dlc = Recs.Merge(mr, new List<MetaKey> { K(APP + 0x1001, 3, 0x82) });
        var dlc2 = Recs.Merge(dlc.recs, new List<MetaKey> { K(APP + 0x1001, 4, 0x82), K(APP + 0x1002, 0, 0x82) });
        Check(dlc2.replaced.Single().old.Version == 3 && dlc2.recs.Count(r => r.key.Type == 0x82) == 2, "merge: an add-on content version replaces the old one, other records stay");

        // replacement, NCA ownership: a shared NCA stays, an NCA that only the old version used goes to the trash
        {
            byte[] Val(params byte[] ids)
            {
                var v = new byte[8 + ids.Length * 0x18];
                BitConverter.GetBytes((ushort)ids.Length).CopyTo(v, 2);
                for (int i = 0; i < ids.Length; i++) v.AsSpan(8 + i * 0x18, 16).Fill(ids[i]);
                return v;
            }
            string Id(byte b) => Parsers.Hex(Enumerable.Repeat(b, 16).ToArray());
            var oldPatch = K(APP | 0x800, 458752, 0x81); var newPatch = K(APP | 0x800, 524288, 0x81);
            var oldDlc = K(APP + 0x1001, 3, 0x82); var newDlc = K(APP + 0x1001, 4, 0x82);
            var other = K(APP + 0x2000, 0, 0x80); var gone = K(APP + 0x3000, 0, 0x80); var goneRecord = K(APP + 0x3800, 0, 0x81);
            var db = new List<(MetaKey, byte[])>
            {
                (oldPatch, Val(1, 2)), (oldDlc, Val(5, 6)), (other, Val(1, 7)), (gone, Val(8, 9)), (goneRecord, Val(9, 10))
            };
            // two replacements and the removal of another application in one run; NCA 1 is shared with an installed title,
            // NCA 5 is reused by the new DLC version, NCA 9 is shared inside the removed application
            var removed = Recs.RemovedKeys(new[] { gone, goneRecord }, Array.Empty<MetaKey>()).Union(new[] { oldPatch, oldDlc }).ToHashSet();
            var list = Recs.EditDatabase(db, removed, new[] { (newPatch, Val(1, 3)), (newDlc, Val(5, 4)) });
            Check(list.Select(x => x.key).ToHashSet().SetEquals(new[] { other, newPatch, newDlc }), "replacement and removal: old keys go, new keys come, others stay");
            var referenced = list.SelectMany(x => Recs.ContentIds(x.value)).ToHashSet();
            var (toTrash, stay) = Recs.SplitContent(db.Where(x => removed.Contains(x.Item1)).SelectMany(x => Recs.ContentIds(x.Item2)), referenced);
            Check(toTrash.ToHashSet().SetEquals(new[] { Id(2), Id(6), Id(8), Id(9), Id(10) }) && stay.ToHashSet().SetEquals(new[] { Id(1), Id(5) }),
                "replacement: the NCA that only the old version used is trashed, shared NCAs stay");
        }
        Check(Bad(() => Recs.Merge(new(), new List<MetaKey> { K(APP, 0, 0x80), K(APP, 1, 0x80) })), "merge: two Application metas in one run refused");
        Check(Recs.Header72(mr.Select(r => r.key), null) == 2 && Recs.Header72(new[] { K(APP, 0, 0x80) }, null) == 1 && Recs.Header72(new[] { K(APP, 0, 0x80) }, 3) == 3, "byte 0x72: 02 with a patch, 01 new without, existing kept");
        Check(Recs.HighestVersion(mr.Select(r => r.key)) == 458752 && Recs.HighestVersion(new[] { K(APP + 0x1001, 9, 0x82) }) == null, "V: highest Application or Patch version");

        // ---- index move to front: entry at slot k
        List<byte[]> Live() => Enumerable.Range(1, 5).Select(i => { var e = new byte[24]; BitConverter.GetBytes((ulong)i).CopyTo(e, 0); e[8] = 16; e[9] = 10; BitConverter.GetBytes((ulong)(100 - i)).CopyTo(e, 16); return e; }).ToList();
        foreach (int k in new[] { 0, 2, 4 })
        {
            var live = Live(); ulong seq = 99; Recs.TouchApp(live, (ulong)(k + 1), ref seq);
            var rest = Enumerable.Range(1, 5).Where(i => i != k + 1).Select(i => (ulong)i).ToList();
            Check(live.Count == 5 && seq == 100 && BitConverter.ToUInt64(live[0], 0) == (ulong)(k + 1) && BitConverter.ToUInt64(live[0], 16) == 100 && live[0][8] == 12 && live[0][9] == 10
                  && live.Skip(1).Select(e => BitConverter.ToUInt64(e, 0)).SequenceEqual(rest), $"index move-to-front from slot {k}");
        }
        { var live = Live(); ulong seq = 99; Recs.TouchApp(live, 77, ref seq); Check(live.Count == 6 && live[0][8] == 12 && live[0][9] == 8, "index: new entry gets LastEvent 12, attributes 8"); }

        {
            var live = Live();
            ulong seq = 99;
            Recs.CheckIndex(live, seq);
            Check(Throws(() => Recs.CheckIndex(live, 98)), "index: sequence below the newest entry refused");
            Check(Throws(() => Recs.CheckIndex(new[] { live[0], live[0] }, seq)), "index: duplicate LastUpdated refused");
            Check(Recs.DropApp(live, 2) && Recs.DropApp(live, 4), "index: combined edit removes both entries");
            Recs.TouchApp(live, 3, ref seq);
            Recs.TouchApp(live, 6, ref seq);
            Recs.TouchApp(live, 7, ref seq);
            Recs.CheckIndex(live, seq);
            Check(seq == 102 && live.Select(e => BitConverter.ToUInt64(e, 0)).SequenceEqual(new ulong[] { 7, 6, 3, 1, 5 }) &&
                live.Select(e => BitConverter.ToUInt64(e, 16)).SequenceEqual(new ulong[] { 102, 101, 100, 99, 95 }),
                "index: combined order and sequence after two removals, one touch and two inserts");
        }
        {   // a real console index is not sorted: slot 0 is the newest, the rest is in any order, values unique and <= sequence
            byte[] E(ulong app, ulong upd) { var e = new byte[24]; BitConverter.GetBytes(app).CopyTo(e, 0); BitConverter.GetBytes(upd).CopyTo(e, 16); return e; }
            var real = new ulong[] { 1891, 1890, 1811, 1803, 1757, 1786, 1791, 1834, 1760, 1761, 1794, 1837 }.Select((u, i) => E((ulong)i + 1, u)).ToList();
            Recs.CheckIndex(real, 1891);
            Check(Throws(() => Recs.CheckIndex(real.Append(E(99, 1891)).ToList(), 1891)) && Throws(() => Recs.CheckIndex(real.Append(E(99, 1892)).ToList(), 1891)) &&
                  Throws(() => Recs.CheckIndex(real.Append(E(3, 1000)).ToList(), 1891)), "index: unsorted real-like order accepted; duplicate value, value above the sequence and duplicate app refused");
            ulong seq = 1891; Recs.TouchApp(real, 5, ref seq);
            Recs.CheckIndex(real, seq, slot0IsNewest: true);
            Check(seq == 1892 && BitConverter.ToUInt64(real[0], 0) == 5 && real.Skip(1).Select(e => BitConverter.ToUInt64(e, 16)).SequenceEqual(new ulong[] { 1891, 1890, 1811, 1803, 1786, 1791, 1834, 1760, 1761, 1794, 1837 }) &&
                  Throws(() => Recs.CheckIndex(real.Skip(1).ToList(), seq, slot0IsNewest: true)), "index: touched entry goes to slot 0 with sequence + 1, the others keep their order");
        }
        {   // S5 on a save that has /meta but no archive (a card where nothing was ever installed): the archive is created with the exact length.
            // Only the file logic is tested here (a local folder stands in for the save); the save header hash and CMAC are written by Finish() as before.
            var root = Directory.CreateTempSubdirectory("nxsd-arc-").FullName;
            try
            {
                var kA3 = new MetaKey(0x0100000000001000, 0x10000, 1, 0);
                var arc = Parsers.BuildImkv(new() { (kA3, Parsers.BuildValue(Enumerable.Range(1, 16).Select(i => (byte)i).ToArray(), 0x1234, 0, 3)) });
                Directory.CreateDirectory(Path.Combine(root, "meta"));
                var fs = Probe.Local(root);
                Stage.WriteArc(fs, null, arc, 10_485_760);
                string file = Path.Combine(root, "meta", "imkvdb.arc");
                Check(new FileInfo(file).Length == arc.Length && Parsers.ParseImkv(File.ReadAllBytes(file)).Single().Key == kA3 && Stage.ReadArc(fs).Length == arc.Length,
                    "S5 creates /meta/imkvdb.arc with the exact length when only /meta exists; the entries read back");
                var bigger = Parsers.BuildImkv(new() { (kA3, Parsers.BuildValue(new byte[16], 1, 0, 3)), (new MetaKey(0x0100000000002000, 0, 1, 0), Parsers.BuildValue(new byte[16], 2, 0, 3)) });
                Stage.WriteArc(fs, File.ReadAllBytes(file), bigger, 10_485_760);
                Check(File.ReadAllBytes(file).SequenceEqual(bigger), "S5 on an existing archive still resizes and rewrites it in place");
                File.Delete(file); Directory.Delete(Path.Combine(root, "meta"));
                Stage.WriteArc(fs, null, arc, 10_485_760);
                bool refused = false;
                File.Delete(file);
                try { Stage.WriteArc(fs, null, arc, 1000); } catch (IOException) { refused = true; }
                Check(File.Exists(Path.Combine(root, "meta")) == false && Directory.Exists(Path.Combine(root, "meta")) && refused && !File.Exists(file),
                    "S5 creates /meta when it is missing too, and refuses when the save has too little free space");
            }
            finally { Directory.Delete(root, true); }
        }
        Check(Stage.InstalledBytes(100, 32768) == 2 * 32768 && Stage.InstalledBytes(100, 1) == 0x4000 + 112 + 1 && Stage.InstalledBytes(0xFFFF0000L - 0x4000, 4096) == 0xFFFF0000L + 4096 &&
              Stage.InstalledBytes(0xFFFF0000L, 4096) == 0xFFFF0000L + 0x4000 + 4096 &&
              Stage.InstalledBytes(100, 32768) == Apply.RequiredSpace([0x4000 + 112], 1, 32768) - (64L << 20),
              "inspect installed_bytes: NAX0 header, 16-byte padding, parts, cluster rounding and the NCA directory, as apply counts it");
        {   // pending: four outcomes on a fake manifest
            using var m = System.Text.Json.JsonDocument.Parse("""
                {"save_hashes":{"save_124":{"before":"AA","after":"BB"},"8000000000000040":{"before":"CC","after":"DD"}},
                 "created_nca_dirs":["N1"],"trash_moves":[{"from":"T1","to":"T2"}],"replaced":[]}
                """);
            using var done = System.Text.Json.JsonDocument.Parse("""{"restored":"2026-12-18"}""");
            using var fin = System.Text.Json.JsonDocument.Parse("""{"finished":"2026-12-18"}""");
            using var halfDoc = System.Text.Json.JsonDocument.Parse("""{"finished":"x","restoring":true,"save_hashes":{}}""");
            static (string, string) C(System.Text.Json.JsonElement e, string stale, Dictionary<string, string> hashes, params string[] dirs) =>
                Apply.ClassifyPending(e, () => stale, n => hashes[n], dirs.Contains);
            var hBefore = new Dictionary<string, string> { ["save_124"] = "aa", ["8000000000000040"] = "CC" };
            var hAfter = new Dictionary<string, string> { ["save_124"] = "BB", ["8000000000000040"] = "DD" };
            var hMixed = new Dictionary<string, string> { ["save_124"] = "BB", ["8000000000000040"] = "CC" };
            var hOdd = new Dictionary<string, string> { ["save_124"] = "ZZ", ["8000000000000040"] = "CC" };
            Check(C(done.RootElement, "x", hBefore).Item1 == "none" && C(fin.RootElement, "x", hBefore).Item1 == "none" &&
                  C(halfDoc.RootElement, "x", hBefore).Item1 == "stale", "pending: none for restored/finished manifests, a finished one with restoring is checked");
            var hOther = new Dictionary<string, string> { ["save_124"] = "ZZ", ["8000000000000040"] = "YY" };
            Check(C(m.RootElement, "other card", hOther).Item1 == "stale", "pending: stale when the identity differs and no save matches");
            Check(C(m.RootElement, "ini edited", hMixed, "T1").Item1 == "needs-restore" && C(m.RootElement, "ini edited", hBefore, "T1").Item1 == "clean",
                "pending: a changed identity with a save of this manifest is not stale; the card state decides");
            Check(C(m.RootElement, null, hBefore, "T1").Item1 == "clean" && C(m.RootElement, null, hAfter, "N1", "T2").Item1 == "clean", "pending: clean before and clean after");
            Check(C(m.RootElement, null, hMixed, "T1").Item1 == "needs-restore" && C(m.RootElement, null, hBefore, "T1", "N1").Item1 == "needs-restore" &&
                  C(m.RootElement, null, hOdd, "T1").Item1 == "needs-restore" && C(m.RootElement, null, hBefore).Item1 == "needs-restore", "pending: needs-restore for a mix, a partial folder, an unknown hash, a lost trash folder");
        }
        {   // dismiss: the file effects. The marker of this run goes, other runs and files stay, the manifest is renamed, Empty trash no longer refuses
            string root = Path.Combine(Path.GetTempPath(), "nxsd-dismiss-" + Guid.NewGuid().ToString("N"));
            try
            {
                string runA = "20261218-101010-" + new string('a', 32), runB = "20261218-111111-" + new string('b', 32);
                string tdir = Path.Combine(root, "emuMMC", "nxsd-trash"), manifest = Path.Combine(root, "work", "apply-manifest-h.json");
                Directory.CreateDirectory(Path.GetDirectoryName(manifest));
                foreach (var run in new[] { runA, runB }) { Directory.CreateDirectory(Path.Combine(tdir, run)); File.WriteAllText(Path.Combine(tdir, run, "PENDING"), "1"); }
                File.WriteAllText(Path.Combine(tdir, runA, "keep.txt"), "x");
                File.WriteAllText(manifest, """{"run_id":"x","restoring":true}""");
                static bool Pending(string t) { try { Apply.PurgeRuns(t, false); return false; } catch (InvalidDataException e) { return e.Message.Contains("pending"); } catch (ArgumentException) { return false; } }
                Check(Pending(tdir), "dismiss: Empty trash refuses while a PENDING marker exists");
                Apply.CloseLeftover(manifest, tdir, runA, true);
                string aside = Path.Combine(root, "work", "dismissed-apply-manifest-h-" + runA + ".json");
                Check(!File.Exists(manifest) && File.Exists(aside) && !File.Exists(Path.Combine(tdir, runA, "PENDING")) &&
                      File.Exists(Path.Combine(tdir, runA, "keep.txt")) && File.Exists(Path.Combine(tdir, runB, "PENDING")),
                      "dismiss clean: manifest renamed, only this run's PENDING removed, other files and runs untouched");
                File.Delete(Path.Combine(tdir, runB, "PENDING"));
                Check(!Pending(tdir), "dismiss clean: Empty trash no longer sees a pending run");
                File.WriteAllText(manifest, "{}");
                Apply.CloseLeftover(manifest, tdir, runB, false);
                Check(!File.Exists(manifest) && File.Exists(Path.Combine(root, "work", "dismissed-apply-manifest-h-" + runB + ".json")) &&
                      !Directory.EnumerateFiles(Path.Combine(root, "work"), "apply-manifest-*.json").Any(), "dismiss stale: manifest renamed out of the apply-manifest-*.json pattern, card untouched");
                File.WriteAllText(manifest, "{}");
                bool refusedOverwrite; try { Apply.CloseLeftover(manifest, tdir, runB, false); refusedOverwrite = false; } catch (IOException) { refusedOverwrite = true; }
                Check(refusedOverwrite && File.Exists(manifest), "dismiss: an earlier dismissed file is never overwritten");
            }
            finally { Directory.Delete(root, true); }
        }
        {   // bench-write: each mode writes the file, reports a rate and leaves nothing behind
            string dir = Path.Combine(Path.GetTempPath(), "nxsd-bench-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dir);
            try
            {
                bool ok = new[] { "cached", "writethrough", "nobuffering" }.All(m => Bench.Write(dir, 8 << 20, 1 << 20, m).totalMBs > 0) && Directory.GetFileSystemEntries(dir).Length == 0;
                static bool BadArg(Action a) { try { a(); return false; } catch (ArgumentException) { return true; } }
                Check(ok && BadArg(() => Bench.Write(dir, 1 << 20, 1000, "cached")) && BadArg(() => Bench.Write(dir, 1 << 20, 4096, "bogus")), "bench-write: three modes, no leftover, bad arguments refused");
            }
            finally { Directory.Delete(dir, true); }
        }
        {   // PLAN lines on a fake tree: sizes come from the files, saves with no blocks are not listed
            string tree = Path.Combine(Path.GetTempPath(), "nxsd-plan-" + Guid.NewGuid().ToString("N"));
            try
            {
                Directory.CreateDirectory(Path.Combine(tree, "a.nca"));
                File.WriteAllBytes(Path.Combine(tree, "a.nca", "00"), new byte[1000]);
                File.WriteAllBytes(Path.Combine(tree, "a.nca", "01"), new byte[24]);
                var (files, bytes) = Apply.Tree(tree);
                var r = Apply.RestorePlanLines(1, files, bytes, 2, 1, [("8000000000000040", 12), ("8000000000000180", 0), ("save_124", 3)], 9);
                var a = Apply.ApplyPlanLines(2, 5, 7, 1, 0, 0, [("save_124", 4)], 6);
                Check(files == 2 && bytes == 1024 && Apply.Tree(Path.Combine(tree, "none")) == (0, 0) && Apply.Size(1536 * 1024 * 1024L) == "1.5 GB", "plan: tree and size helpers");
                Check(r.SequenceEqual(new[]
                {
                    "PLAN restore delete folders=1 files=2 bytes=1024", "PLAN restore put_back trash=2 replaced=1",
                    "PLAN restore save name=8000000000000040 blocks=12", "PLAN restore save name=save_124 blocks=3", "PLAN restore end steps=9"
                }) && a.SequenceEqual(new[]
                {
                    "PLAN apply write folders=2 files=5 bytes=7", "PLAN apply reuse folders=1", "PLAN apply trash folders=0 replaced=0",
                    "PLAN apply save name=save_124 blocks=4", "PLAN apply end steps=6"
                }), "plan: exact PLAN line formats");
            }
            finally { Directory.Delete(tree, true); }
        }
        {   // list-save refuses the secret saves before it touches anything, and a bad id
            static bool BadId() { try { ListSave.Run("no-such-card", null, "12"); return false; } catch (ArgumentException) { return true; } }
            var saved = Console.Out; var text = new StringWriter(); Console.SetOut(text);
            int[] codes;
            try { codes = new[] { "80000000000000E1", "80000000000000e2", "8000000000000043" }.Select(id => ListSave.Run("no-such-card", null, id)).ToArray(); }
            finally { Console.SetOut(saved); }
            Check(codes.All(c => c == 1) && text.ToString().Split('\n').Count(l => l.Trim() == "secret save") == 3 && BadId(),
                "list-save: secret saves refused, bad id refused, nothing opened");
        }
        {   // a fresh SD: no /meta/imkvdb.arc, a zero-length file or a header-only archive are all an empty content list
            var kA2 = new MetaKey(0x0100000000001000, 0x10000, 1, 0);
            var one = Parsers.BuildImkv(new() { (kA2, Parsers.BuildValue(Enumerable.Range(1, 16).Select(i => (byte)i).ToArray(), 0x1234, 0, 3)) });
            Check(Stage.ContentsFromArc(null).Count == 0 && Stage.ContentsFromArc(Array.Empty<byte>()).Count == 0 &&
                  Stage.ContentsFromArc(Parsers.BuildImkv(new())).Count == 0 && Stage.ContentsFromArc(one).Count == 1,
                "content meta archive: missing, empty and header-only are an empty list; one entry is read");
        }
        {   // preflight on a card without keys: fails at the first check, says so on the last line, runs the rest as "not run", writes nothing
            string root = Directory.CreateTempSubdirectory("nxsd-preflight-").FullName;
            var saved = Console.Out;
            var text = new StringWriter();
            Console.SetOut(text);
            int code;
            try { code = new Probe(root, null, Path.Combine(root, "nokeys")).Preflight(); }
            finally { Console.SetOut(saved); }
            var lines = text.ToString().Split('\n', StringSplitOptions.RemoveEmptyEntries).Select(l => l.TrimEnd('\r')).ToList();
            Check(code == 1 && lines[^1].StartsWith("PREFLIGHT FAILED: keys: ") && lines.Count(l => l.StartsWith("[not run]")) == 8 &&
                  !Directory.EnumerateFileSystemEntries(root).Any(), "preflight without keys: failed on the keys check, rest not run, nothing written");
            Directory.Delete(root, true);
        }
        {   // index-dump: sequence 10, three entries; the 2nd equals the 1st and the 3rd is above the sequence
            var dump = new byte[0x30010];
            BitConverter.TryWriteBytes(dump.AsSpan(0), 10UL); BitConverter.TryWriteBytes(dump.AsSpan(8), 3U);
            foreach (var (i, app, upd) in new[] { (0, 0xAUL, 9UL), (1, 0xBUL, 9UL), (2, 0xCUL, 11UL) })
            { BitConverter.TryWriteBytes(dump.AsSpan(16 + i * 24), app); dump[16 + i * 24 + 8] = 12; BitConverter.TryWriteBytes(dump.AsSpan(16 + i * 24 + 16), upd); }
            var text = IndexDump.Format(dump);
            Check(text.Contains("header sequence 10") && text.Contains("count 3") && !text.Any(l => l.StartsWith("0 app") && l.Contains("BREAKS")) &&
                  text.Any(l => l.StartsWith("1 app 000000000000000b attr 0c00000000000000 updated 9") && l.Contains("not below previous")) &&
                  text.Any(l => l.StartsWith("2 app") && l.Contains("above header sequence")), "index-dump marks the entries that break the rule");
        }

        // ---- removal: index (first, middle, last live slot), database values, shared content
        foreach (int k in new[] { 0, 2, 4 })
        {
            var live = Live(); bool had = Recs.DropApp(live, (ulong)(k + 1));
            Check(had && live.Count == 4 && live.Select(e => BitConverter.ToUInt64(e, 0)).SequenceEqual(Enumerable.Range(1, 5).Where(i => i != k + 1).Select(i => (ulong)i)), $"index removal at slot {k}: later entries move up");
        }
        Check(!Recs.DropApp(Live(), 99), "index removal: unknown app returns false");
        var cx = new byte[8 + 4 + 3 * 0x18]; BitConverter.GetBytes((ushort)4).CopyTo(cx, 0); BitConverter.GetBytes((ushort)3).CopyTo(cx, 2);
        for (int i = 0; i < 3; i++) cx.AsSpan(12 + i * 0x18, 16).Fill((byte)(0xA0 + i));
        var cids = Recs.ContentIds(cx);
        Check(cids.Count == 3 && cids[1] == new string('a', 1) + new string('1', 1) + new string('a', 1) + new string('1', 1) + string.Concat(Enumerable.Repeat("a1", 14)),"content ids read after the extended header");
        var (trash, shared) = Recs.SplitContent(cids, new HashSet<string> { cids[1] });
        Check(trash.Count == 2 && shared.Count == 1 && shared[0] == cids[1] && !trash.Contains(cids[1]), "shared content id is kept, the others go to trash");
        Check(Bad(() => Recs.ContentIds(new byte[] { 0, 0, 5, 0, 0, 0, 0, 0 })), "content ids: truncated value rejected");

        var newKey = K(5, 0, 0x80);
        var dropped = Recs.RemovedKeys(new[] { kA, kB }, new[] { kB });
        var final = Recs.EditDatabase(new[] { (kB, vB), (kA, vA) }, dropped, new[] { (newKey, vA) });
        var roundTrip = Parsers.ParseImkv(Parsers.BuildImkv(final));
        Check(roundTrip.Select(x => x.Key).SequenceEqual(new[] { newKey, kB }), "database: removal, insertion and sorting");
        Check(dropped.SetEquals(new[] { kA }) && roundTrip.Any(x => x.Key == kB), "ownership: a surviving record keeps the shared database key");
        var candidates = Recs.ContentIds(vA).Concat(Recs.ContentIds(vB)).Concat(Recs.ContentIds(cx)).Concat(Recs.ContentIds(cx));
        var (unowned, kept) = Recs.SplitContent(candidates, final.SelectMany(x => Recs.ContentIds(x.value)).ToHashSet());
        Check(unowned.SequenceEqual(cids) && kept.Count == 2, "ownership: retained and added entries keep shared content and trash is unique");

        var safe = Probe.Err(new InvalidDataException("Invalid input: 00 11 22 33 / 0x00112233445566778899AABBCCDDEEFF"));
        Check(safe.StartsWith("InvalidDataException: Invalid input") && !safe.Contains("00 11") && !safe.Contains("00112233"),
            "error formatting keeps context and redacts byte dumps");

        // ---- AddOnContent policy
        var av = new byte[0x20]; BitConverter.GetBytes((ushort)0x10).CopyTo(av, 0); BitConverter.GetBytes(0x110000u).CopyTo(av, 0x10);
        Check(BitConverter.ToUInt32(Cnmt.ApplyInstallerPolicy(0x82, av, 0x70000), 0x10) == 0x70000, "AOC: required version above V is lowered to V");
        Check(BitConverter.ToUInt32(Cnmt.ApplyInstallerPolicy(0x82, av, 0x200000), 0x10) == 0x110000 && BitConverter.ToUInt32(Cnmt.ApplyInstallerPolicy(0x82, av, null), 0x10) == 0x110000, "AOC: not above V (or V unknown) stays verbatim");
        SafetyTests();
        Console.WriteLine("selftest passed");
    }
}
