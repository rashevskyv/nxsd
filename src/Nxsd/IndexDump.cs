using System.Buffers.Binary;
using LibHac.Tools.FsSystem;

namespace Nxsd;

// Read-only research: prints the /index file of the ns application record save (8000000000000040) to stdout.
// Only the header sequence, the count and the live entries (app id, attribute bytes, LastUpdated). Nothing else is read or written.
internal static class IndexDump
{
    internal static int Run(string sd, string keysDir)
    {
        var probe = new Probe(sd, null, keysDir);
        try
        {
            probe.Setup(true);
            using var st = new StreamStorage(probe.FatFile("SYSTEM", "\\save\\8000000000000040"), false);
            using var save = Probe.OpenSave(probe.baseKeys, st, new Dictionary<string, object>());
            foreach (var line in Format(Probe.ReadAll(save, "/index"))) Console.WriteLine(line);
            return 0;
        }
        finally { probe.CloseNand(); }
    }

    // Lines for one /index image. A bad LastUpdated is marked, never an error (this is how the real data is found).
    internal static List<string> Format(byte[] index)
    {
        var lines = new List<string> { $"index size {index.Length} (expected {0x30010})" };
        if (index.Length < 16) return lines;
        ulong sequence = BinaryPrimitives.ReadUInt64LittleEndian(index);
        uint count = BinaryPrimitives.ReadUInt32LittleEndian(index.AsSpan(8));
        lines.Add($"header sequence {sequence}");
        lines.Add($"count {count}{(count > 8192 ? " (exceeds capacity 8192)" : "")}");
        ulong? previous = null;
        for (int i = 0; i < count && 16 + (i + 1) * 24 <= index.Length; i++)
        {
            var e = index.AsSpan(16 + i * 24, 24);
            ulong updated = BinaryPrimitives.ReadUInt64LittleEndian(e[16..]);
            var marks = new List<string>();
            if (updated > sequence) marks.Add("above header sequence");
            if (previous.HasValue && updated >= previous.Value) marks.Add("not below previous entry");
            lines.Add($"{i} app {BinaryPrimitives.ReadUInt64LittleEndian(e):x16} attr {Convert.ToHexString(e.Slice(8, 8)).ToLowerInvariant()} updated {updated}" +
                      (marks.Count == 0 ? "" : "   <-- BREAKS RULE: " + string.Join(", ", marks)));
            previous = updated;
        }
        if (16 + count * 24L > index.Length) lines.Add("count runs past the end of the file");
        return lines;
    }
}
