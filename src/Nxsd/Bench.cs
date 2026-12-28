using System.Diagnostics;
using System.Runtime.InteropServices;

namespace Nxsd;

// bench-write: how fast does this volume take sequential writes? Writes one temp file under ROOT, then deletes it.
// Modes: cached (as apply does), writethrough (FILE_FLAG_WRITE_THROUGH), nobuffering (FILE_FLAG_NO_BUFFERING, device speed).
static class Bench
{
    internal static (double writeMBs, double flushSeconds, double totalMBs) Write(string root, long size, int buffer, string mode)
    {
        FileOptions options = mode switch
        {
            "cached" => FileOptions.None,
            "writethrough" => FileOptions.WriteThrough,
            "nobuffering" => (FileOptions)0x20000000,
            _ => throw new ArgumentException("--mode must be cached, writethrough or nobuffering")
        };
        if (buffer < 4096 || buffer % 4096 != 0 || size < buffer) throw new ArgumentException("--buffer must be a multiple of 4096 and not above --size");
        size -= size % buffer;
        string path = Path.Combine(Path.GetFullPath(root), "nxsd-bench.tmp");
        if (File.Exists(path)) throw new InvalidDataException("bench file already exists: " + path);
        var raw = GC.AllocateUninitializedArray<byte>(buffer + 4096, pinned: true);   // aligned slice, required by no-buffering
        int pad = (int)((4096 - ((long)Marshal.UnsafeAddrOfPinnedArrayElement(raw, 0) & 4095)) & 4095);
        var data = raw.AsMemory(pad, buffer);
        new Random(1).NextBytes(data.Span);
        double write, flush;
        try
        {
            using var f = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1, options);
            var sw = Stopwatch.StartNew();
            for (long done = 0; done < size; done += buffer) f.Write(data.Span);
            write = sw.Elapsed.TotalSeconds;
            sw.Restart();
            f.Flush(true);
            flush = sw.Elapsed.TotalSeconds;
        }
        finally { File.Delete(path); }
        double mb = size / 1048576.0;
        return (mb / write, flush, mb / (write + flush));
    }

    public static int Run(string root, string size, string buffer, string mode)
    {
        static long Parse(string s, long fallback) => s == null ? fallback : s.ToUpperInvariant() switch
        {
            var x when x.EndsWith("G") => long.Parse(x[..^1]) << 30,
            var x when x.EndsWith("M") => long.Parse(x[..^1]) << 20,
            var x when x.EndsWith("K") => long.Parse(x[..^1]) << 10,
            var x => long.Parse(x)
        };
        long total = Parse(size, 1L << 30), buf = Parse(buffer, 4L << 20);
        var r = Write(root, total, (int)buf, mode ?? "cached");
        Console.WriteLine(FormattableString.Invariant($"BENCH mode={mode ?? "cached"} buffer={buf} size={total} write={r.writeMBs:F1} MB/s flush={r.flushSeconds:F1} s total={r.totalMBs:F1} MB/s"));
        return 0;
    }
}
