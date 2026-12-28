using System.Security.Cryptography;
using LibHac.Common;
using LibHac.Common.Keys;
using LibHac.Fs;
using LibHac.Fs.Fsa;
using LibHac.Tools.FsSystem;
using LibHac.Tools.FsSystem.NcaUtils;
using Path = System.IO.Path;

namespace Nxsd;

// Read-only: converts the CNMT of every installed meta NCA on the card and compares it with the stored database value.
public static class VerifyMeta
{
    public static string NcaDir(byte[] id16) => ((uint)SHA256.HashData(id16)[0]).ToString("X8");   // "000000XX"

    public static string NcaPath(byte[] id16) => $"/registered/{NcaDir(id16)}/{Parsers.Hex(id16)}.nca";

    // Reads the .cnmt file of a meta NCA. Returns the raw CNMT bytes.
    public static byte[] ReadCnmt(KeySet ks, IFile ncaFile)
    {
        return ReadCnmt(ks, new FileStorage(ncaFile));
    }

    internal static byte[] ReadCnmt(KeySet ks, IStorage storage)
    {
        var nca = new Nca(ks, storage);
        using var fs = nca.OpenFileSystem(NcaSectionType.Data, IntegrityCheckLevel.ErrorOnInvalid);
        var e = Probe.Ls(fs, "/").FirstOrDefault(x => x.Name.EndsWith(".cnmt", StringComparison.OrdinalIgnoreCase))
                ?? throw new InvalidDataException("no .cnmt in meta NCA");
        if (e.Size is < 0x20 or > (32 << 20)) throw new InvalidDataException("invalid CNMT length");
        return Probe.ReadAll(fs, "/" + e.Name);
    }

    // category ("equal", "prefix", "DIFFERENT") and a one-line description
    static (string cat, string text) Classify(byte[] val, byte[] stored)
    {
        if (val.AsSpan().SequenceEqual(stored)) return ("equal", "equal");
        int n = Math.Min(val.Length, stored.Length), d = 0;
        while (d < n && val[d] == stored[d]) d++;
        if (d == val.Length && stored.Length > val.Length)
            return ("prefix", $"equal-prefix, stored longer (converted {val.Length}, stored {stored.Length}, tail all zero: {!stored.AsSpan(val.Length).ContainsAnyExcept((byte)0)})");
        var offs = Enumerable.Range(0, n).Where(i => val[i] != stored[i]).ToList();
        return ("DIFFERENT", $"DIFFERENT first offset 0x{d:x} (converted {val.Length}, stored {stored.Length}); {offs.Count} differing bytes at "
            + string.Join(",", offs.Take(8).Select(i => $"0x{i:x}")));
    }

    public static int Run(string sd, string keysDir = null)
    {
        var probe = new Probe(sd, null, keysDir);
        probe.Setup(false);
        var ks = probe.MakeKeys(probe.prodSeed);   // emuMMC seed equals this one (proved by the probe)
        var t = probe.targets.First(x => x.Label == "emuMMC");
        var (axs, axc) = Probe.OpenSd(t.FsRoot, ks);
        using var st = new FileStorage(Probe.OpenRead(axs, "/8000000000000124"));
        var info = new Dictionary<string, object>();
        using var save = Probe.OpenSave(ks, st, info);
        var arc = Stage.ReadArc(save);   // null or empty: nothing was ever installed on this SD
        var entries = arc == null || arc.Length == 0 ? new List<ImkvEntry>() : Parsers.ParseImkv(arc);
        Console.WriteLine($"{entries.Count} database entries");
        Console.WriteLine("id               type ver        verbatim -> with installer policy");
        var tallyV = new Dictionary<string, int>(); var tallyP = new Dictionary<string, int>();
        var remaining = new List<string>();
        foreach (var e in entries)
        {
            string line;
            try
            {
                var metaRec = e.Contents.FirstOrDefault(c => c.Type == 0);
                if (metaRec == null) { line = "no meta content record in stored value"; tallyV["error"] = tallyV.GetValueOrDefault("error") + 1; tallyP["error"] = tallyP.GetValueOrDefault("error") + 1; }
                else
                {
                    var id = Convert.FromHexString(metaRec.ContentId);
                    using var f = Probe.OpenRead(axc, NcaPath(id));
                    f.GetSize(out long logical).ThrowIfFailure();
                    var cnmt = Cnmt.Parse(ReadCnmt(ks, f));
                    var (key, val) = cnmt.ToDatabaseValue(id, logical);
                    var pol = Cnmt.ApplyInstallerPolicy(key.Type, val);
                    var (cv, tv) = key == e.Key ? Classify(val, e.Value) : ("DIFFERENT", "DIFFERENT key");
                    var (cp, tp) = key == e.Key ? Classify(pol, e.Value) : ("DIFFERENT", "DIFFERENT key");
                    tallyV[cv] = tallyV.GetValueOrDefault(cv) + 1; tallyP[cp] = tallyP.GetValueOrDefault(cp) + 1;
                    line = cv + " -> " + cp;
                    if (cp != "equal") remaining.Add($"{e.Key.Id:x16} type 0x{e.Key.Type:x2}: {tp}");
                }
            }
            catch (Exception ex) { line = "ERROR " + Probe.Err(ex); tallyP["error"] = tallyP.GetValueOrDefault("error") + 1; }
            Console.WriteLine($"{e.Key.Id:x16} 0x{e.Key.Type:x2} {e.Key.Version,-10} {line}");
        }
        Console.WriteLine("verbatim:      " + string.Join(", ", tallyV.Select(p => $"{p.Key}={p.Value}")));
        Console.WriteLine("with policy:   " + string.Join(", ", tallyP.Select(p => $"{p.Key}={p.Value}")));
        Console.WriteLine("still not equal under the policy:");
        foreach (var r in remaining) Console.WriteLine("  " + r);
        return 0;
    }
}
