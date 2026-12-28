using System.Security.Cryptography;
using LibHac.Common.Keys;
using LibHac.Fs;
using LibHac.Tools.FsSystem;
using Path = System.IO.Path;

namespace Nxsd;

public partial class Stage
{
    // Selftest of prestage and adoption with synthetic keys. The package holds one meta NCA.
    internal static void SelfTestPrestage(KeySet header, byte[] package, Action<bool, string> check)
    {
        var results = new List<(bool ok, string what)>();
        string root = Directory.CreateTempSubdirectory("nxsd-prestage-").FullName;
        var saved = Console.Out;
        try
        {
            Console.SetOut(TextWriter.Null);
            KeySet Keys(byte seed)
            {
                var keys = new KeySet();
                header.HeaderKey.DataRo.CopyTo(keys.HeaderKey.Data);
                keys.SdCardEncryptionKeys[1].Data.Fill(seed);   // stands for the SD seed
                return keys;
            }
            string sd = Directory.CreateDirectory(Path.Combine(root, "sd")).FullName;
            string nsp = Path.Combine(root, "a.nsp");
            File.WriteAllBytes(nsp, package);
            DateTime stamp = File.GetLastWriteTimeUtc(nsp);

            string Content(KeySet keys, string sdroot, string id)
            {
                var (_, content) = Probe.OpenSd(sdroot, keys);
                using var file = Probe.OpenRead(content, VerifyMeta.NcaPath(Convert.FromHexString(id)));
                using var stream = new FileStorage(file).AsStream(FileAccess.Read);
                return Convert.ToHexString(SHA256.HashData(stream));
            }

            // normal stage: the reference
            string baseline;
            {
                var s = new Stage(sd, Path.Combine(root, "w0"), [nsp]) { ks = Keys(1) };
                s.ReadPackages(new());
                string id = s.titles[0].Ncas[0].IdHex, after = Path.Combine(root, "w0", "after", "sdroot");
                s.ConvertNcas(after, true);
                baseline = Content(s.ks, after, id);
                s.ClosePackages();
            }

            // runs prestage, changes something, runs stage with --prestaged; returns (used, content hash or null, folder removed)
            (bool used, string hash, bool removed, int changed) Run(string tag, byte stageSeed, Action<string> tamper = null, bool skipTitle = false, bool noMarker = false)
            {
                string pre = Path.Combine(root, tag, "pre"), work = Path.Combine(root, tag, "work"), after = Path.Combine(work, "after", "sdroot");
                PrepareFolder(pre, PrestageMarker);
                var p = new Stage(sd, pre, [nsp]) { ks = Keys(1) };
                p.PrestageCore();
                p.ClosePackages();
                if (noMarker) File.Delete(Path.Combine(pre, PrestageMarker));
                tamper?.Invoke(pre);
                Directory.CreateDirectory(work);
                var s = new Stage(sd, work, [nsp], null, null, pre) { ks = Keys(stageSeed) };
                s.ReadPackages(new());
                string id = s.titles[0].Ncas[0].IdHex;
                s.LoadPrestage();
                if (skipTitle) s.titles.Clear();   // what Plan does with a title that is already installed
                s.ConvertNcas(after, true);
                bool fromGone = s.adoptedCount == 1;
                s.RemovePrestage();
                s.ClosePackages();
                bool written = Directory.Exists(Path.Combine(after, "Nintendo", "Contents", "registered", VerifyMeta.NcaDir(Convert.FromHexString(id))));
                Directory.CreateDirectory(Path.Combine(work, "before"));
                // what apply does: the hashes from the read-back are compared while the parts are copied
                int changed = 0;
                using var report = System.Text.Json.JsonDocument.Parse(System.Text.Json.JsonSerializer.Serialize(
                    new { image_hashes = Apply.ImageHashes(work, known: s.partHashes) }));
                Apply.VerifyImages(work, report.RootElement, trustParts: true);
                string copy = Path.Combine(root, tag, "copy");
                if (written)
                    try { Apply.CopyNca(work, copy, Directory.GetFiles(Path.Combine(Registered(after, VerifyMeta.NcaDir(Convert.FromHexString(id))), id + ".nca")), report.RootElement); }
                    catch (InvalidDataException) { changed = Directory.Exists(copy) ? 99 : 1; }   // nothing of it may stay on the card
                return (fromGone && written, written ? Content(s.ks, after, id) : null, !Directory.Exists(pre), changed);
            }
            string Part(string pre) => Directory.GetFiles(pre, "00", SearchOption.AllDirectories).Single();

            var good = Run("good", 1);
            results.Add((good.used && good.hash == baseline && good.removed && good.changed == 0, "prestage output adopted by stage: same NCA content as a normal stage, folder removed"));
            var flip = Run("flip", 1, pre => { using var f = new FileStream(Part(pre), FileMode.Open, FileAccess.ReadWrite); f.Position = 0x4000 + 0x10; int b = f.ReadByte(); f.Position -= 1; f.WriteByte((byte)(b ^ 1)); });
            results.Add((flip.used && flip.changed == 1, "a byte changed in a prestaged part after prestage: adopted, then refused by the copy to the card, nothing of it stays"));
            var seed = Run("seed", 2);            results.Add((!seed.used && seed.hash == baseline, "prestaged NCA made with another seed: not used, converted again"));
            var time = Run("time", 1, _ => File.SetLastWriteTimeUtc(nsp, stamp.AddMinutes(1)));
            File.SetLastWriteTimeUtc(nsp, stamp);
            results.Add((!time.used && time.hash == baseline && time.removed, "changed source mtime: prestage not used"));
            var size = Run("size", 1, _ => { File.AppendAllText(nsp, "\0"); File.SetLastWriteTimeUtc(nsp, stamp); });
            File.WriteAllBytes(nsp, package);
            File.SetLastWriteTimeUtc(nsp, stamp);
            results.Add((!size.used && size.hash == baseline, "changed source size: prestage not used"));
            var cut = Run("cut", 1, pre => { using var f = File.OpenWrite(Part(pre)); f.SetLength(f.Length - 100); });
            results.Add((!cut.used && cut.hash == baseline, "truncated prestaged NCA: converted again"));
            var skipped = Run("skip", 1, null, skipTitle: true);
            results.Add((!skipped.used && skipped.hash == null && skipped.removed, "title skipped by the plan is not adopted"));
            var plain = Run("marker", 1, noMarker: true);
            results.Add((!plain.used && plain.hash == baseline && !plain.removed, "folder without marker is not used and not removed"));
            var broken = Run("broken", 1, pre => File.WriteAllText(Path.Combine(pre, PrestageManifest), "{"));
            results.Add((!broken.used && broken.hash == baseline, "damaged manifest: not used, not an error"));
            var nothing = Run("nomanifest", 1, pre => File.Delete(Path.Combine(pre, PrestageManifest)));
            results.Add((!nothing.used && nothing.hash == baseline, "missing manifest: not used, not an error"));

            // two jobs through one process: the first fails, the second is correct; non-ASCII paths come through a UTF-8 stdin
            string uni = Directory.CreateDirectory(Path.Combine(root, "тест")).FullName, nsp2 = Path.Combine(uni, "ґра файл.nsp");
            File.WriteAllBytes(nsp2, package);
            string out1 = Path.Combine(root, "j1", "out"), out2 = Path.Combine(root, "j2", "out");
            string Job(string id, string target, string source) => System.Text.Json.JsonSerializer.Serialize(new { id, @out = target, nsp = new[] { source } },
                new System.Text.Json.JsonSerializerOptions { Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping });
            var utf8 = new System.Text.UTF8Encoding(false);
            var bytes = utf8.GetBytes(Job("1", out1, Path.Combine(uni, "немає.nsp")) + "\n\n" + Job("2", out2, nsp2) + "\n");
            var captured = new StringWriter();
            Console.SetOut(captured);
            var jobKeys = Keys(1);
            PrestageJobs(sd, null, jobKeys, new StreamReader(new MemoryStream(bytes), utf8));
            Console.SetOut(TextWriter.Null);
            string log = captured.ToString();
            int failedAt = log.IndexOf("prestage failed 1 ", StringComparison.Ordinal);
            results.Add((failedAt >= 0 && failedAt < log.IndexOf("prestage start 2", StringComparison.Ordinal) && log.Contains("prestage done 2") &&
                         !log[failedAt..log.IndexOf("prestage start 2", StringComparison.Ordinal)].TrimEnd().Contains('\n') &&
                         !Directory.Exists(out1) && File.Exists(Path.Combine(out2, PrestageManifest)) && !log.Contains("prestage done 1"),
                "two jobs in one process: the first fails and its folder is removed, the second is done"));
            {
                string work = Path.Combine(root, "j3", "work"), after = Path.Combine(work, "after", "sdroot");
                Directory.CreateDirectory(work);
                var s = new Stage(sd, work, [nsp2], null, null, out2) { ks = Keys(1) };
                s.ReadPackages(new());
                string id = s.titles[0].Ncas[0].IdHex;
                s.LoadPrestage();
                s.ConvertNcas(after, true);
                s.ClosePackages();
                results.Add((s.adoptedCount == 1 && Content(s.ks, after, id) == baseline, "output of the second job (non-ASCII path) is adopted and gives the normal NCA content"));
            }

            string full = Directory.CreateDirectory(Path.Combine(root, "full")).FullName;
            File.WriteAllText(Path.Combine(full, "other.txt"), "x");
            bool refused = false;
            try { PrepareFolder(full, PrestageMarker); }
            catch (ArgumentException) { refused = true; }
            results.Add((refused && File.Exists(Path.Combine(full, "other.txt")), "prestage folder with files and no marker is refused"));
            PrepareFolder(Path.Combine(root, "good", "pre"), PrestageMarker);
            results.Add((Directory.EnumerateFileSystemEntries(Path.Combine(root, "good", "pre")).Count() == 1, "prestage folder with a marker is wiped"));
        }
        finally
        {
            Console.SetOut(saved);
            Directory.Delete(root, true);
        }
        foreach (var (ok, what) in results) check(ok, what);
    }
}
