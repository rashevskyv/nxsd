using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Nxsd;

// What .NET does not do on Linux: FAT attributes, cluster size, page-cache drop, directory sync.
// macOS is not supported: it has no unprivileged call for the FAT archive attribute, so a card write stops there.
static class Platform
{
    const uint AttrArchive = 0x20;
    const nuint FatGetAttributes = 0x80047210, FatSetAttributes = 0x40047211;   // linux/msdos_fs.h; vfat and exfat

    [DllImport("libc", SetLastError = true)] static extern int open(string path, int flags);
    [DllImport("libc")] static extern int close(int fd);
    [DllImport("libc", SetLastError = true)] static extern int fsync(int fd);
    [DllImport("libc", SetLastError = true)] static extern int syncfs(int fd);
    [DllImport("libc", SetLastError = true)] static extern int ioctl(int fd, nuint request, ref uint value);
    [DllImport("libc", SetLastError = true)] static extern int statvfs(string path, byte[] buffer);
    [DllImport("libc")] static extern int posix_fadvise(SafeFileHandle file, long offset, long length, int advice);

    static IOException Error(string what) => new($"{what}: error {Marshal.GetLastPInvokeError()}");

    static T WithDescriptor<T>(string path, Func<int, T> use)
    {
        int fd = open(path, 0);   // O_RDONLY, also right for a directory
        if (fd < 0) throw Error("cannot open " + path);
        try { return use(fd); }
        finally { close(fd); }
    }

    // null: the file system has no FAT attributes (ext4, tmpfs, a FUSE driver).
    static uint? Fat(int fd, string path)
    {
        uint value = 0;
        if (ioctl(fd, FatGetAttributes, ref value) == 0) return value;
        if (Marshal.GetLastPInvokeError() is 22 or 25 or 95) return null;   // EINVAL, ENOTTY, EOPNOTSUPP
        throw Error("cannot read the FAT attributes of " + path);
    }

    // staged: a folder that nxsd made in its own work folder, which may be on a file system without FAT attributes.
    public static bool IsArchive(string path, bool staged = false)
    {
        if (!OperatingSystem.IsLinux()) return File.GetAttributes(path).HasFlag(FileAttributes.Archive);
        return WithDescriptor(path, fd => Fat(fd, path)) is { } attributes
            ? (attributes & AttrArchive) != 0
            : staged && IsPartsFolder(path);
    }

    // A concatenation file: <id>.nca holding only two-digit part files.
    internal static bool IsPartsFolder(string path) =>
        path.EndsWith(".nca", StringComparison.OrdinalIgnoreCase) && Directory.Exists(path) &&
        Directory.EnumerateFileSystemEntries(path).All(e =>
            Path.GetFileName(e) is [>= '0' and <= '9', >= '0' and <= '9'] && File.Exists(e));

    // staged: false means the Switch must see it, so a file system without FAT attributes is refused.
    public static void SetArchive(string path, bool staged = false)
    {
        if (!OperatingSystem.IsLinux()) File.SetAttributes(path, File.GetAttributes(path) | FileAttributes.Archive);
        else WithDescriptor(path, fd =>
        {
            if (Fat(fd, path) is not { } attributes) return 0;
            attributes |= AttrArchive;
            return ioctl(fd, FatSetAttributes, ref attributes) == 0 ? 0 : throw Error("cannot set the FAT attributes of " + path);
        });
        if (!IsArchive(path, staged)) throw new InvalidDataException("could not set the NCA directory archive attribute (a card needs the vfat or exfat driver): " + path);
    }

    // Before anything is installed: this user on this mount must be able to set the attribute the console needs.
    public static void RequireAttributes(string folder)
    {
        if (OperatingSystem.IsWindows()) return;
        string probe = Path.Combine(folder, $".nxsd-attr-{Guid.NewGuid():N}.nca");
        Directory.CreateDirectory(probe);
        try { SetArchive(probe); }
        catch (Exception e) when (e is IOException or InvalidDataException)
        {
            throw new IOException("nothing was installed: use the kernel vfat or exfat (Linux 6.7 or later) driver " +
                "and mount the card as your own user. " + e.Message);
        }
        finally { Directory.Delete(probe); }
    }

    // Linux holds new folders and attributes in memory; a card that is pulled early would lack them.
    public static void SyncVolume(string folder)
    {
        if (OperatingSystem.IsLinux()) WithDescriptor(folder, fd => syncfs(fd) == 0 ? 0 : throw Error("cannot flush " + folder));
    }

    // Unix has one path root, so ask the kernel: a rename across file systems fails.
    public static bool SameVolume(string a, string b)
    {
        if (OperatingSystem.IsWindows()) return string.Equals(Path.GetPathRoot(a), Path.GetPathRoot(b), StringComparison.OrdinalIgnoreCase);
        while (!Directory.Exists(b)) b = Path.GetDirectoryName(b);
        string name = ".nxsd-volume-" + Guid.NewGuid().ToString("N"), from = Path.Combine(a, name), to = Path.Combine(b, name);
        Directory.CreateDirectory(from);
        try { Directory.Move(from, to); Directory.Delete(to); return true; }
        catch (IOException) { Directory.Delete(from); return false; }
    }

    public static (ulong available, long cluster) Space(string directory)
    {
        var buffer = new byte[256];   // struct statvfs; f_frsize, the cluster size on FAT, is its second 64-bit field
        if (statvfs(directory, buffer) != 0) throw Error("cannot read target free space");
        return ((ulong)new DriveInfo(directory).AvailableFreeSpace, checked((long)BitConverter.ToUInt64(buffer, 8)));
    }

    // Free bytes of the volume that holds a folder, which may not exist yet.
    public static long FreeSpace(string path)
    {
        path = Path.GetFullPath(path);
        if (OperatingSystem.IsWindows()) return new DriveInfo(Path.GetPathRoot(path)).AvailableFreeSpace;
        while (!Directory.Exists(path)) path = Path.GetDirectoryName(path);
        return new DriveInfo(path).AvailableFreeSpace;   // Unix: the mount that holds path, not "/"
    }

    // A read-back must come from the card. Windows opens the file unbuffered; Linux drops the flushed pages.
    public static void DropCache(SafeFileHandle file)
    {
        if (OperatingSystem.IsLinux()) posix_fadvise(file, 0, 0, 4);   // POSIX_FADV_DONTNEED
    }

    // rename(2) is atomic; the folder sync makes it durable.
    public static void ReplaceDurably(string from, string to)
    {
        File.Move(from, to, overwrite: true);
        string folder = Path.GetDirectoryName(Path.GetFullPath(to));
        WithDescriptor(folder, fd => fsync(fd) == 0 ? 0 : throw Error("cannot sync " + folder));
    }
}
