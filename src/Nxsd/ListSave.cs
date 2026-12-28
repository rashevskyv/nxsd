using System.Text.RegularExpressions;
using LibHac.Fs;
using LibHac.Tools.FsSystem;
using Path = System.IO.Path;

namespace Nxsd;

// Read-only research: names and sizes of one save (SD side first, else NAND SYSTEM). Never file content. Secret saves are refused.
internal static class ListSave
{
    static readonly HashSet<string> Secret = new() { "80000000000000e1", "80000000000000e2", "8000000000000043" };

    internal static int Run(string sd, string keysDir, string id)
    {
        id = id?.ToLowerInvariant();
        if (id == null || !Regex.IsMatch(id, @"\A[0-9a-f]{16}\z")) throw new ArgumentException("--id requires 16 hex digits");
        if (Secret.Contains(id)) { Console.WriteLine("secret save"); return 1; }
        var probe = new Probe(sd, null, keysDir);
        try
        {
            probe.Setup(true);
            var target = probe.targets.First(t => t.Label == "emuMMC");
            var ks = probe.TargetKeys();
            string cardFile = Path.Combine(target.NintendoDir, "save", id);
            var info = new Dictionary<string, object>();
            if (File.Exists(cardFile))
            {
                Console.WriteLine($"save {id}: SD side ({cardFile})");
                var (axs, _) = Probe.OpenSd(target.FsRoot, ks);
                using var file = Probe.OpenRead(axs, "/" + id);
                using var storage = new FileStorage(file);
                return Print(ks, storage, info);
            }
            Console.WriteLine($"save {id}: not on the SD side, trying NAND SYSTEM \\save\\{id}");
            using var st = new StreamStorage(probe.FatFile("SYSTEM", "\\save\\" + id), false);
            return Print(probe.baseKeys, st, info);
        }
        finally { probe.CloseNand(); }
    }

    static int Print(LibHac.Common.Keys.KeySet keys, LibHac.Fs.IStorage storage, Dictionary<string, object> info)
    {
        storage.GetSize(out long size).ThrowIfFailure();
        using var save = Probe.OpenSave(keys, storage, info);
        Console.WriteLine($"storage size {size}");
        try { Console.WriteLine("free space: " + Probe.FreeSpace(save)); } catch (Exception e) { Console.WriteLine("free space: unavailable (" + Probe.Err(e) + ")"); }
        void Walk(string path)
        {
            foreach (var e in Probe.Ls(save, path))
            {
                Console.WriteLine(e.Type == DirectoryEntryType.Directory ? $"dir  {e.FullPath}" : $"file {e.FullPath} {e.Size}");
                if (e.Type == DirectoryEntryType.Directory) Walk(e.FullPath);
            }
        }
        Walk("/");
        return 0;
    }
}
