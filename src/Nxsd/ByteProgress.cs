using System.Diagnostics;

namespace Nxsd;

// The CLI runs one phase at a time. Share the rate limit across phase boundaries.
internal sealed class ByteProgress(string phase, long total)
{
    static long last;
    long done;
    string current;

    public void Add(string id, int count)
    {
        current = id;
        done = checked(done + count);
        if (done > total) throw new InvalidDataException("NCA length changed during " + phase);
        if (done == total || (last != 0 && Stopwatch.GetElapsedTime(last).TotalMilliseconds < 250)) return;
        Print();
        last = Stopwatch.GetTimestamp();
    }

    public void Finish()
    {
        if (done != total) throw new InvalidDataException("NCA length changed during " + phase);
        if (current != null) Print();
    }

    void Print()
    {
        Console.WriteLine(FormattableString.Invariant($"progress {phase} {done} {total} {current}"));
        if (phase == "write") Console.WriteLine(FormattableString.Invariant($"BYTES {done}/{total}"));
        Console.Out.Flush();
    }
}
