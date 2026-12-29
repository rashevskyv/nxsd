using System.Text;
using LibHac;
using LibHac.Common;
using LibHac.Fs;
using LibHac.Fs.Fsa;
using LibHac.FsSystem;
using LPath = LibHac.Fs.Path;

namespace Nxsd;

// LocalFileSystem on Linux does not see the FAT archive attribute, and LibHac needs it to read an NCA folder
// as one file. Everything else goes to the LocalFileSystem unchanged.
sealed class UnixAttributeFileSystem(LocalFileSystem inner, string root, bool staged) : IAttributeFileSystem
{
    static string Text(ReadOnlySpan<byte> bytes)
    {
        int end = bytes.IndexOf((byte)0);
        return Encoding.UTF8.GetString(end < 0 ? bytes : bytes[..end]);
    }

    string Host(in LPath path) => System.IO.Path.Combine(root, Text(path.GetString()).TrimStart('/'));

    // The work folder may sit on ext4: there an <id>.nca folder of part files counts as archive.
    static NxFileAttributes With(NxFileAttributes attributes, string host, bool staged) =>
        System.IO.Directory.Exists(host) && Platform.IsArchive(host, staged)
            ? attributes | NxFileAttributes.Archive : attributes;

    protected override Result DoGetFileAttributes(out NxFileAttributes attributes, in LPath path)
    {
        var result = inner.GetFileAttributes(out attributes, in path);
        if (result.IsSuccess()) attributes = With(attributes, Host(in path), staged);
        return result;
    }

    protected override Result DoSetFileAttributes(in LPath path, NxFileAttributes attributes)
    {
        var result = inner.SetFileAttributes(in path, attributes);
        if (result.IsSuccess() && (attributes & NxFileAttributes.Archive) != 0) Platform.SetArchive(Host(in path), staged: true);
        return result;
    }

    protected override Result DoCreateDirectory(in LPath path, NxFileAttributes attributes)
    {
        var result = inner.CreateDirectory(in path, attributes);
        if (result.IsSuccess() && (attributes & NxFileAttributes.Archive) != 0) Platform.SetArchive(Host(in path), staged: true);
        return result;
    }

    protected override Result DoOpenDirectory(ref UniqueRef<IDirectory> outDirectory, in LPath path, OpenDirectoryMode mode)
    {
        using var opened = new UniqueRef<IDirectory>();
        var result = inner.OpenDirectory(ref opened.Ref, in path, mode);
        if (result.IsSuccess()) outDirectory.Reset(new Entries(opened.Release(), Host(in path), staged));
        return result;
    }

    sealed class Entries(IDirectory inner, string host, bool staged) : IDirectory
    {
        protected override Result DoRead(out long entriesRead, Span<DirectoryEntry> entries)
        {
            var result = inner.Read(out entriesRead, entries);
            if (result.IsSuccess())
                for (int i = 0; i < entriesRead; i++)
                    if (entries[i].Type == DirectoryEntryType.Directory)
                        entries[i].Attributes = With(entries[i].Attributes, System.IO.Path.Combine(host, Text(entries[i].Name)), staged);
            return result;
        }

        protected override Result DoGetEntryCount(out long entryCount) => inner.GetEntryCount(out entryCount);

        public override void Dispose() { inner.Dispose(); base.Dispose(); }
    }

    protected override Result DoGetFileSize(out long fileSize, in LPath path) => inner.GetFileSize(out fileSize, in path);
    protected override Result DoCreateDirectory(in LPath path) => inner.CreateDirectory(in path);
    protected override Result DoCreateFile(in LPath path, long size, CreateFileOptions option) => inner.CreateFile(in path, size, option);
    protected override Result DoDeleteDirectory(in LPath path) => inner.DeleteDirectory(in path);
    protected override Result DoDeleteDirectoryRecursively(in LPath path) => inner.DeleteDirectoryRecursively(in path);
    protected override Result DoCleanDirectoryRecursively(in LPath path) => inner.CleanDirectoryRecursively(in path);
    protected override Result DoDeleteFile(in LPath path) => inner.DeleteFile(in path);
    protected override Result DoGetEntryType(out DirectoryEntryType entryType, in LPath path) => inner.GetEntryType(out entryType, in path);
    protected override Result DoOpenFile(ref UniqueRef<IFile> outFile, in LPath path, OpenMode mode) => inner.OpenFile(ref outFile, in path, mode);
    protected override Result DoRenameDirectory(in LPath currentPath, in LPath newPath) => inner.RenameDirectory(in currentPath, in newPath);
    protected override Result DoRenameFile(in LPath currentPath, in LPath newPath) => inner.RenameFile(in currentPath, in newPath);
    protected override Result DoCommit() => inner.Commit();
}
