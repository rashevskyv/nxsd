using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;
using LibHac.Common.Keys;

namespace Nxsd;

public static partial class SelfTest
{
    static byte[] Pfs0(params (string name, byte[] data)[] files)
    {
        byte[] names = files.SelectMany(f => System.Text.Encoding.ASCII.GetBytes(f.name).Append((byte)0)).ToArray();
        int strings = (names.Length + 31) & ~31;
        using var m = new MemoryStream();
        using var w = new BinaryWriter(m);
        w.Write("PFS0"u8);
        w.Write(files.Length);
        w.Write(strings);
        w.Write(0);
        long offset = 0;
        int nameOffset = 0;
        foreach (var (name, data) in files)
        {
            w.Write(offset);
            w.Write((long)data.Length);
            w.Write(nameOffset);
            w.Write(0);
            offset += data.Length;
            nameOffset += name.Length + 1;
        }
        w.Write(names);
        w.Write(new byte[strings - names.Length]);
        foreach (var (_, data) in files) w.Write(data);
        return m.ToArray();
    }

    // Progress lines, quick NCA verification, --nsp-list.
    static void QueueTests()
    {
        string root = Directory.CreateTempSubdirectory("nxsd-queue-").FullName;
        var saved = Console.Out;
        try
        {
            // progress: format, monotonic, last line, bounded rate
            var text = new StringWriter();
            Console.SetOut(text);
            var progress = new ByteProgress("write", 10 << 20);
            for (int i = 0; i < 10; i++) progress.Add("0123456789abcdef0123456789abcdef", 1 << 20);
            progress.Finish();
            Console.SetOut(saved);
            var all = text.ToString().Split('\n', StringSplitOptions.RemoveEmptyEntries).Select(l => l.TrimEnd('\r')).ToArray();
            var lines = all.Where(l => !l.StartsWith("BYTES ")).ToArray();   // each write progress line is followed by "BYTES done/total"
            Check(all.Length == lines.Length * 2 && all.Last() == $"BYTES {10 << 20}/{10 << 20}", "BYTES line follows each write progress line");
            long previous = -1;
            bool format = lines.Length is >= 1 and <= 3;
            foreach (string line in lines)
            {
                var f = line.Split(' ');
                format &= f.Length == 5 && f[0] == "progress" && f[1] == "write" && long.TryParse(f[2], out long done) &&
                          done >= previous && f[3] == (10 << 20).ToString() && f[4] == "0123456789abcdef0123456789abcdef";
                if (format) previous = long.Parse(f[2]);
            }
            Check(format && previous == 10 << 20, "progress lines: format, monotonic, last line is done == total, rate bounded");
            Check(Throws(() => new ByteProgress("write", 5).Finish()) && Throws(() => new ByteProgress("write", 5).Add("x", 6)),
                "progress refuses a phase that ends short or overruns");

            // quick verify: edges byte for byte, size, part count; the middle is covered only by full
            string staged = Directory.CreateDirectory(Path.Combine(root, "staged")).FullName;
            string card = Directory.CreateDirectory(Path.Combine(root, "card")).FullName;
            byte[] data = new byte[(10 << 20) + 777];
            new Random(7).NextBytes(data);
            string source = Path.Combine(staged, "00"), target = Path.Combine(card, "00");
            string id = new string('a', 32);
            string[] parts = [source];
            File.WriteAllBytes(source, data);
            void Card(Action<byte[]> change, int length = -1)
            {
                var copy = (byte[])data.Clone();
                change?.Invoke(copy);
                File.WriteAllBytes(target, length < 0 ? copy : copy[..length]);
            }
            Card(null);
            var counted = new ByteProgress("verify", Apply.QuickBytes(data.Length));
            Console.SetOut(TextWriter.Null);
            bool equal = Apply.QuickOk(card, parts, id, counted);
            counted.Finish();
            Console.SetOut(saved);
            Check(Apply.QuickBytes(data.Length) == 8 << 20 && equal, "quick check accepts an equal NCA and reads exactly the counted bytes");
            Card(null, data.Length - 1);
            Check(!Apply.QuickOk(card, parts, id, null), "quick check detects a wrong size");
            Card(d => d[0]++);
            Check(!Apply.QuickOk(card, parts, id, null), "quick check detects a changed first block");
            Card(d => d[^1]++);
            Check(!Apply.QuickOk(card, parts, id, null), "quick check detects a changed last block");
            Card(d => d[5 << 20]++);
            string stored = Convert.ToHexString(SHA256.HashData(data));
            bool quick = Apply.QuickOk(card, parts, id, null);
            using (var bytes = File.OpenRead(target))
                Check(quick && !VerifyNca.Check(bytes, id, stored: stored, reuse: false).matches,
                    "a change in the middle is not seen by quick (limit) and is seen by full");
            Card(null);
            File.WriteAllText(Path.Combine(card, "01"), "extra");
            Check(!Apply.QuickOk(card, parts, id, null), "quick check detects a wrong part count");
            File.Delete(Path.Combine(card, "01"));
            data = data[..(5 << 20)];
            File.WriteAllBytes(source, data);
            Card(null);
            Check(Apply.QuickOk(card, parts, id, null), "quick check on a small part reads the whole part");
            Card(d => d[(4 << 20) + 100]++);
            Check(!Apply.QuickOk(card, parts, id, null), "quick check covers all of a part under 8 MiB");

            // --nsp-list
            string list = Path.Combine(root, "list.txt"), sd = Directory.CreateDirectory(Path.Combine(root, "sd")).FullName;
            string missing = Path.Combine(root, "missing one.nsp"), output = Path.Combine(root, "out", "inspect.json");
            File.WriteAllLines(list, [missing, "", "  ", missing + "2"]);
            Check(Package.ReadList(list).SequenceEqual([missing, missing + "2"]), "--nsp-list skips blank lines");
            File.WriteAllText(list, "\n");
            bool empty = false;
            try { Package.ReadList(list); }
            catch (ArgumentException) { empty = true; }
            Check(empty, "--nsp-list with no path is refused");
            File.WriteAllLines(list, [missing, missing + "2"]);
            var start = new ProcessStartInfo(Environment.ProcessPath)
            {
                UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, CreateNoWindow = true,
                StandardOutputEncoding = System.Text.Encoding.UTF8
            };
            if (Path.GetFileNameWithoutExtension(start.FileName).Equals("dotnet", StringComparison.OrdinalIgnoreCase))
                start.ArgumentList.Add(typeof(SelfTest).Assembly.Location);
            foreach (string arg in new[] { "inspect", "--sd", sd, "--nsp-list", list, "--out", output }) start.ArgumentList.Add(arg);
            using var child = Process.Start(start);
            string stdout = child.StandardOutput.ReadToEnd();
            child.StandardError.ReadToEnd();
            child.WaitForExit();
            using var json = JsonDocument.Parse(File.ReadAllText(output));
            var files = json.RootElement.GetProperty("files");
            Check(child.ExitCode == 0 && files.GetArrayLength() == 2 && !files[0].GetProperty("ok").GetBoolean() &&
                  files[0].GetProperty("error").ValueKind == JsonValueKind.String &&
                  files[1].GetProperty("file").GetString() == Path.GetFullPath(missing + "2") &&
                  stdout.Contains("inspect 1 2 missing one.nsp") && stdout.Contains("inspect 2 2 missing one.nsp2") &&
                  json.RootElement.GetProperty("card_free_bytes").GetUInt64() > 0 && json.RootElement.GetProperty("allocation_unit").GetInt64() > 0,
                "inspect reads --nsp-list, exits 0 when files fail, one entry per file");
        }
        finally
        {
            Console.SetOut(saved);
            Directory.Delete(root, recursive: true);
        }
    }

    // duplicate content meta, tickets per package, title keys of the used titles
    static void DuplicateTests()
    {
        byte[] Ticket(byte rights, byte key, byte id)
        {
            var t = new byte[0x2c0];
            t[2] = 1; t[0] = 4; // signature type 0x10004
            t.AsSpan(0x180, 16).Fill(key);
            t.AsSpan(0x2a0, 16).Fill(rights);
            t[0x2b8] = id;
            return t;
        }
        string Rights(byte rights) => Parsers.Hex(Enumerable.Repeat(rights, 16).ToArray());
        Stage.Title Title(string file, ulong id, uint version, byte type, params (byte rights, byte key, byte ticketId)[] tickets)
        {
            var t = new Stage.Title { Path = Path.Combine("d", file), Cnmt = new Cnmt { Id = id, Version = version, Type = type }, Tickets = new() };
            foreach (var (rights, key, ticketId) in tickets)
            {
                t.Tickets[Rights(rights)] = Ticket(rights, key, ticketId);
                t.Ncas.Add(new Stage.NcaItem { NeedsTicket = true, RightsId = Rights(rights) });
            }
            return t;
        }

        var game = Title("game.nsp", 0x0100000000001000, 0, 0x80, (1, 11, 1));
        var dlc = Title("dlc.nsp", 0x0100000000001001, 0, 0x82, (2, 22, 1));
        var repack = Title("repack.nsp", 0x0100000000001001, 0, 0x82, (2, 99, 1)); // same meta, other NCAs, other title key
        var titles = new List<Stage.Title> { game, dlc, repack };
        var skipped = Stage.DropDuplicates(titles);
        var words = skipped.Single().Split(' ');
        Check(titles.SequenceEqual([game, dlc]) && words[0] == "0100000000001001" && words[1] == "v0" &&
              skipped.Single().EndsWith("duplicate, already given by dlc.nsp"), "duplicate content meta: the first file is used, the other is listed as skipped");
        var tickets = Stage.NeededTickets(titles);
        Check(tickets[Rights(2)][0x180] == 22, "only the tickets of the used copy count");

        // a package that carries the ticket of a superseded update next to its own title
        var old = Title("both.nsp", 0x0100000000001800, 0, 0x81, (3, 33, 1));
        var both = Title("both.nsp", 0x0100000000001000, 0, 0x80, (1, 11, 1));
        both.Tickets[Rights(3)] = old.Tickets[Rights(3)];
        var newer = Title("update.nsp", 0x0100000000001800, 5, 0x81, (3, 44, 2));
        var used = new List<Stage.Title> { both, newer };
        Check(Stage.NeededTickets(used)[Rights(3)][0x180] == 44, "a ticket that no used title needs does not conflict");

        // same title key and type, other ticket: the first one wins; other title key: refused with both file names
        var same = Title("same.nsp", 0x0100000000001002, 0, 0x82, (1, 11, 7));
        var tickets2 = Stage.NeededTickets([game, same]);
        Check(tickets2[Rights(1)][0x2b8] == 1, "equal title key and type: the first ticket is used");
        var other = Title("other.nsp", 0x0100000000001003, 0, 0x82, (1, 55, 1));
        string message = null;
        try { Stage.NeededTickets([game, other]); }
        catch (InvalidDataException e) { message = e.Message; }
        Check(message != null && message.Contains("game.nsp") && message.Contains("other.nsp") && !message.Contains("37"),
            "different title keys for one rights ID are refused and name both files");

        // keys of the used titles win over keys that an earlier read added from a skipped title
        var keys = new LibHac.Common.Keys.KeySet();
        var rid = new LibHac.Fs.RightsId(Enumerable.Repeat((byte)1, 16).ToArray());
        keys.ExternalKeySet.Add(rid, new LibHac.Spl.AccessKey(Enumerable.Repeat((byte)99, 16).ToArray()));
        Stage.UseKeys(keys, Stage.NeededTickets([game]));
        keys.ExternalKeySet.Get(rid, out var key).ThrowIfFailure();
        Check(key.Value.ToArray().All(b => b == 11), "the title key of the used title replaces the key of a skipped one");
    }

    // inspect on one good and damaged synthetic packages
    static void InspectTests(KeySet header, Func<byte, bool, byte[]> makeNca)
    {
        string root = Directory.CreateTempSubdirectory("nxsd-inspect-").FullName;
        var saved = Console.Out;
        try
        {
            string sd = Directory.CreateDirectory(Path.Combine(root, "sd")).FullName, output = Path.Combine(root, "out", "inspect.json");
            string name = new string('b', 32) + ".cnmt.nca";
            byte[] good = Pfs0((name, makeNca(1, true))), bad = (byte[])good.Clone();
            bad[bad.Length - 0x4800 + 0x200] ^= 0xff; // damages the encrypted header sector that holds the magic
            string goodPath = Path.Combine(root, "good.nsp"), badPath = Path.Combine(root, "bad.nsp");
            File.WriteAllBytes(goodPath, good);
            File.WriteAllBytes(badPath, bad);
            KeySet Keys(bool areaKey)
            {
                var keys = new KeySet();
                header.HeaderKey.DataRo.CopyTo(keys.HeaderKey.Data);
                if (areaKey) RandomNumberGenerator.Fill(keys.KeyAreaKeys[0][0].Data);
                return keys;
            }
            JsonElement Run(KeySet keys, params string[] paths)
            {
                Console.SetOut(TextWriter.Null);
                try { Check(Stage.Inspect(sd, null, paths.ToList(), output, keys) == 0, "inspect exits 0 when the run completes"); }
                finally { Console.SetOut(saved); }
                return JsonDocument.Parse(File.ReadAllText(output)).RootElement.GetProperty("files").Clone();
            }
            var files = Run(Keys(true), goodPath, badPath, goodPath);
            var titles = files[0].GetProperty("titles");
            Check(files.GetArrayLength() == 3 && files[0].GetProperty("ok").GetBoolean() && titles.GetArrayLength() == 1 &&
                  titles[0].GetProperty("size").GetInt64() == 0x4800 && titles[0].GetProperty("type").GetString() == "0x80" &&
                  titles[0].GetProperty("key_generation").GetInt32() == 0 && files[0].GetProperty("file").GetString() == goodPath,
                "inspect reads a good synthetic package");
            Check(!files[1].GetProperty("ok").GetBoolean() && files[1].GetProperty("error").GetString().Length > 0 &&
                  files[2].GetProperty("ok").GetBoolean(), "a damaged package is an error and does not stop the next one");
            files = Run(Keys(false), goodPath);
            Check(!files[0].GetProperty("ok").GetBoolean() && files[0].GetProperty("error").GetString() == "InvalidDataException: key_area_key_application_00",
                "a missing key is reported by name only");
            files = Run(new KeySet(), goodPath);
            Check(files[0].GetProperty("error").GetString() == "InvalidDataException: header_key", "a missing header key is reported by name only");
            // --stream: "inspect ready" first, then one "inspected <json>" line per file (also a failing one), equal to the report entries
            var text = new StringWriter();
            Console.SetOut(text);
            try { Stage.Inspect(sd, null, new List<string> { goodPath, badPath }, output, Keys(true), stream: true); }
            finally { Console.SetOut(saved); }
            var lines = text.ToString().Split('\n', StringSplitOptions.RemoveEmptyEntries).Select(l => l.TrimEnd('\r')).ToList();
            var report = JsonDocument.Parse(File.ReadAllText(output)).RootElement.GetProperty("files");
            var inspected = lines.Where(l => l.StartsWith("inspected ")).Select(l => l["inspected ".Length..]).ToList();
            Check(lines[0] == "inspect ready" && inspected.Count == 2 && inspected[0] == report[0].GetRawText() && inspected[1] == report[1].GetRawText() &&
                  !JsonDocument.Parse(inspected[1]).RootElement.GetProperty("ok").GetBoolean() &&
                  lines.IndexOf(lines.First(l => l.StartsWith("inspected "))) > lines.IndexOf("inspect ready"),
                "inspect --stream: ready line first, one inspected line per file equal to the report entry");
            // a package on the card is not opened; a newline in a name cannot forge an "inspected" line
            string onCard = Path.Combine(sd, "game.nsp"), forged = Path.Combine(root, "x\ninspected {\"ok\":true}é.nsp");
            File.Copy(goodPath, onCard);
            text = new StringWriter();
            Console.SetOut(text);
            try { Stage.Inspect(sd, null, new List<string> { onCard, forged }, output, Keys(true), stream: true); }
            finally { Console.SetOut(saved); }
            inspected = text.ToString().Split('\n').Where(l => l.StartsWith("inspected ")).Select(l => l["inspected ".Length..].TrimEnd('\r')).ToList();
            Check(inspected.Count == 2 && inspected.All(l => l.All(char.IsAscii)) &&
                  JsonDocument.Parse(inspected[0]).RootElement.GetProperty("error").GetString().Contains("on the card") &&
                  JsonDocument.Parse(inspected[1]).RootElement.GetProperty("file").GetString().Contains('\n'),
                "inspect --stream: a package on the card is refused, a name with a newline stays on one ASCII line");
        }
        finally
        {
            Console.SetOut(saved);
            Directory.Delete(root, recursive: true);
        }
    }
}
