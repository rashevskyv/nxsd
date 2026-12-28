using System.Buffers.Binary;
using LibHac.Common.Keys;
using LibHac.Fs;
using LibHac.Fs.Fsa;
using LibHac.FsSystem;
using LibHac.Tools.Fs;
using LibHac.Tools.FsSystem;
using LibHac.Tools.FsSystem.Save;
using Path = System.IO.Path;

namespace Nxsd;

// Read-only check of the keys and every card database that stage and apply use, before anything is prepared.
// It runs the same code paths as stage (Probe steps, Stage.ReadContents, Stage.HeaderState, Recs.ReadIndex, ...), so it cannot pass where S0..S7 would fail.
// Prints only names, yes/no results and redacted error text. Writes nothing, anywhere.
public partial class Probe
{
    // 0 when every check passed. The last stdout line is "PREFLIGHT OK" or "PREFLIGHT FAILED: <check>: <reason>".
    internal int Preflight()
    {
        string failure = null;
        KeySet ks = null;
        string at = null;   // the call that was running when a check failed: name and path
        void At(string call) => at = call;
        void Check(string name, Func<string> body)
        {
            if (failure != null) { Console.WriteLine($"[not run] {name}"); return; }
            at = null;
            try { Console.WriteLine($"[ok] {name}: {body()}"); }
            catch (Exception e)
            {
                string reason = Err(e).ReplaceLineEndings(" ") + (at == null ? "" : " [during: " + at + "]");
                failure = $"{name}: {reason}";
                Console.WriteLine($"[failed] {name}: {reason}");
            }
        }

        Check("keys", () =>
        {
            sd = Path.GetFullPath(sd);   // as Setup() does for stage
            string note = Keys();
            if (baseKeys.BisKeys[2].IsZeros() || baseKeys.BisKeys[3].IsZeros()) throw new InvalidDataException("bis_key_02 or bis_key_03 is missing in prod.keys");
            return note;
        });
        Check("card folders", () => { Targets(); return targets.Any(t => t.Label == "emuMMC") ? $"{targets.Count} Nintendo folder(s), emuMMC found" : throw new InvalidDataException("no emuMMC Nintendo folder"); });
        Check("emuMMC NAND (BIS keys decrypt SYSTEM)", () =>
        {
            At("Nand(): GPT, BIS keys, FAT mount of SYSTEM");
            try { Nand(); }
            catch (Exception e) { throw new InvalidDataException(Err(e) + (FatDetail("SYSTEM") is { } d ? " (" + d + ")" : "")); }
            if (!fats.ContainsKey("SYSTEM")) throw new InvalidDataException("SYSTEM partition does not open" + (FatDetail("SYSTEM") is { } d ? " (" + d + ")" : ""));
            return "SYSTEM FAT opens";
        });
        Check("SD seed (save 43)", () =>
        {
            At("SdSeed(): save 43 /private, then TargetKeys()");
            string note = SdSeed();
            ks = TargetKeys();   // refuses a failed save header check or a seed that does not match the card's private file
            return note;
        });
        var target = targets.FirstOrDefault(t => t.Label == "emuMMC");
        Check("SD folder opens with the seed", () =>
        {
            At("OpenSd " + target.FsRoot + ", open /8000000000000124");
            var (axs, axc) = OpenSd(target.FsRoot, ks);
            using (OpenRead(axs, "/8000000000000124")) { }
            var reg = Reg(target.NintendoDir);
            var nca = Directory.Exists(reg) ? Directory.GetDirectories(reg).OrderBy(x => x, StringComparer.Ordinal)
                .SelectMany(x => Directory.EnumerateFileSystemEntries(x, "*.nca").OrderBy(y => y, StringComparer.Ordinal)).FirstOrDefault() : null;
            if (nca == null) return "save 124 opens (no installed NCA to try)";
            using (OpenRead(axc, "/registered/" + Path.GetFileName(Path.GetDirectoryName(nca)) + "/" + Path.GetFileName(nca))) { }
            return "save 124 and an installed NCA decrypt";
        });
        Check("content meta database (save 124)", () =>
        {
            string card124 = Path.Combine(target.NintendoDir, "save", "8000000000000124");
            if (!File.Exists(card124)) throw new InvalidDataException("card save 8000000000000124 is not a plain file");
            At("OpenSd + OpenRead " + Path.Combine(target.FsRoot, "Nintendo", "save", "8000000000000124"));
            var (axs, _) = OpenSd(target.FsRoot, ks);
            using (var f = OpenRead(axs, "/8000000000000124"))
            {
                At("HeaderState save 124 (seed-unique CMAC)");
                Stage.HeaderState(new FileStorage(f), ks, ks.SeedUniqueSaveMacKey.DataRo.ToArray()).RequireValid(false);
            }
            At("ReadContents: open save 124, read /meta/imkvdb.arc");
            var count = Stage.ReadContents(target.FsRoot, ks).Count;
            return $"header valid, {count} content records" + (count == 0 ? " (empty or no /meta/imkvdb.arc yet: nothing installed on this SD)" : "");
        });
        Check("application records (save 40)", () =>
        {
            At("FatFile SYSTEM \\save\\8000000000000040");
            using var st = new StreamStorage(FatFile("SYSTEM", "\\save\\8000000000000040"), false);
            At("HeaderState save 40");
            Stage.HeaderState(st, ks, null).RequireValid(false);
            At("open save 40");
            using var fs = new SaveDataFileSystem(ks, st, IntegrityCheckLevel.ErrorOnInvalid, true);
            At("ReadAll save 40 /index, Recs.ReadIndex");
            var live = Recs.ReadIndex(ReadAll(fs, "/index"), out ulong sequence);   // includes Recs.CheckIndex
            At("FreeSpace save 40");
            FreeSpace(fs);
            return $"header valid, /index sequence {sequence}, {live.Count} live entries";
        });
        Check("version stores (saves 45 and 180)", () =>
        {
            var notes = new List<string>();
            foreach (var (save, file, hdr) in new[] { ("8000000000000045", "/req_version_db", "/req_version_header"), ("8000000000000180", "/version_list_db", "/version_list_header") })
            {
                At($"FatFile SYSTEM \\save\\{save}");
                using var st = new StreamStorage(FatFile("SYSTEM", "\\save\\" + save), false);
                At($"HeaderState / open save {save}");
                Stage.HeaderState(st, ks, null).RequireValid(false);
                using var fs = new SaveDataFileSystem(ks, st, IntegrityCheckLevel.ErrorOnInvalid, true);
                At($"ReadAll save {save} {file} and {hdr}");
                notes.Add(Stage.ReadVersionStore(fs, file, hdr) is var (db, head)
                    ? $"{save}: {Recs.StoreCount(head, db.Length)} entries" : $"{save}: empty (the console has no version list yet)");
            }
            return string.Join(", ", notes);
        });
        Check("tickets (save e1)", () =>
        {
            At("FatFile SYSTEM \\save\\80000000000000e1");
            using var st = new StreamStorage(FatFile("SYSTEM", "\\save\\80000000000000e1"), false);
            At("HeaderState / open save e1");
            Stage.HeaderState(st, ks, null).RequireValid(false);
            using var fs = new SaveDataFileSystem(ks, st, IntegrityCheckLevel.ErrorOnInvalid, true);
            At("ReadAll save e1 /ticket_list.bin");
            var list = ReadAll(fs, "/ticket_list.bin");
            int slots = list.Length / 0x20, marker = Tickets.UsedSlots(list);
            At("open save e1 /ticket.bin (rights ids only)");
            using var tf = OpenRead(fs, "/ticket.bin");
            tf.GetSize(out long size).ThrowIfFailure();
            if (size % 0x400 != 0 || !Tickets.Fits(marker, 0, slots, size / 0x400)) throw new InvalidDataException("ticket.bin does not have space for the used records and end slot");
            var rid = new byte[16];
            // the S7 rules for writing a ticket (TicketsStep): a common ticket to copy the list fields from, each field from the ticket or constant
            int common = 0, tidFromTicket = 0, accFromTicket = 0;
            var tids = new HashSet<ulong>(); var accs = new HashSet<uint>(); var unks = new HashSet<uint>();
            var field = new byte[8];
            for (int i = 0; i < marker; i++)   // only the rights id, the key type byte, title id and account id are read, never the key block
            {
                tf.Read(out long n, i * 0x400L + 0x2A0, rid).ThrowIfFailure();
                if (n != 16 || !rid.AsSpan().SequenceEqual(list.AsSpan(i * 0x20, 16))) throw new InvalidDataException($"ticket.bin slot {i} does not hold the ticket of list record {i}");
                tf.Read(out n, i * 0x400L + 0x281, field.AsSpan(0, 1)).ThrowIfFailure();
                if (field[0] != 0) continue;   // personalized
                common++;
                ulong ltid = BinaryPrimitives.ReadUInt64LittleEndian(list.AsSpan(i * 0x20 + 16));
                uint lacc = BinaryPrimitives.ReadUInt32LittleEndian(list.AsSpan(i * 0x20 + 24)), lunk = BinaryPrimitives.ReadUInt32LittleEndian(list.AsSpan(i * 0x20 + 28));
                tf.Read(out n, i * 0x400L + 0x290, field).ThrowIfFailure();
                if (ltid == BinaryPrimitives.ReadUInt64LittleEndian(field)) tidFromTicket++;
                tf.Read(out n, i * 0x400L + 0x2B0, field.AsSpan(0, 4)).ThrowIfFailure();
                if (lacc == BinaryPrimitives.ReadUInt32LittleEndian(field)) accFromTicket++;
                tids.Add(ltid); accs.Add(lacc); unks.Add(lunk);
            }
            if (common == 0 && marker != 0) throw new InvalidDataException("no common ticket to copy the field conventions from");
            if (tidFromTicket != common && tids.Count != 1) throw new InvalidDataException("list ticket_id is neither the ticket's field nor constant");
            if (accFromTicket != common && accs.Count != 1) throw new InvalidDataException("list account_id is neither the ticket's field nor constant");
            if (marker != 0 && unks.Count != 1) throw new InvalidDataException("list unknown u32 is not constant");
            long room = Math.Min(slots, size / 0x400) - marker - 1;
            return $"{marker} tickets ({common} common), room for {room} more";
        });

        try { CloseNand(); } catch (Exception) { }   // the last line below must always be printed
        Console.WriteLine(failure == null ? "PREFLIGHT OK" : "PREFLIGHT FAILED: " + failure);
        return failure == null ? 0 : 1;
    }

    // The mount error that Nand() recorded for a partition, or null.
    string FatDetail(string part) =>
        R.GetValueOrDefault("nand") is Dictionary<string, object> n && n.GetValueOrDefault("fat") is Dictionary<string, object> f &&
        f.GetValueOrDefault(part) is Dictionary<string, object> p ? (p.GetValueOrDefault("mount_error") ?? p.GetValueOrDefault("error")) as string : null;
}
