using System.Runtime.InteropServices;

namespace AntiVirs.Core.Privacy;

/// <summary>
/// Lists the files a program holds open for reading. The handles are copied without any right to read,
/// so only the name can be learned from them.
/// </summary>
public static unsafe partial class OpenFiles
{
    private static readonly Lazy<uint> FileType = new(FindFileType);

    public static List<string> Of(int processId)
    {
        var files = new List<string>();
        var process = OpenProcess(0x0400 | 0x0040, 0, processId);           // query information, duplicate handles
        if (process == 0) return files;
        try
        {
            var me = GetCurrentProcess();
            foreach (var (handle, access, type) in Handles(process))
            {
                if (type != FileType.Value || (access & 1) == 0) continue;  // not a file, or not opened to read data
                nint copy;
                if (DuplicateHandle(process, handle, me, &copy, 0x00100000, 0, 0) == 0) continue;   // SYNCHRONIZE only
                try
                {
                    if (GetFileType(copy) == 1 && PathOf(copy) is { } path) files.Add(path);        // 1: on a disk
                }
                finally { _ = CloseHandle(copy); }
            }
        }
        finally { _ = CloseHandle(process); }
        return files;
    }

    private static string? PathOf(nint handle)
    {
        const int size = 2048;
        var buffer = stackalloc char[size];
        var length = GetFinalPathNameByHandle(handle, buffer, size, 0x8 | 0x2);     // as opened, with the device name: no disk access
        return length is > 0 and < size ? DevicePaths.ToDrive(new string(buffer, 0, (int)length)) : null;
    }

    private static List<(nint Handle, uint Access, uint Type)> Handles(nint process)
    {
        var list = new List<(nint, uint, uint)>();
        for (int size = 64 * 1024, attempt = 0; attempt < 6; attempt++)
        {
            var buffer = (byte*)NativeMemory.Alloc((nuint)size);
            try
            {
                int needed;
                var status = NtQueryInformationProcess(process, 51, buffer, size, &needed);
                if (status == unchecked((int)0xC0000004)) { size = Math.Max(needed, size) + 16 * 1024; continue; }
                if (status != 0) return list;
                var count = *(long*)buffer;
                for (long i = 0; i < count; i++)
                {
                    var entry = buffer + 16 + i * 40;
                    list.Add((*(nint*)entry, *(uint*)(entry + 24), *(uint*)(entry + 28)));
                }
                return list;
            }
            finally { NativeMemory.Free(buffer); }
        }
        return list;
    }

    /// <summary>Windows numbers its object types anew in each version. Look ours up on a file we know.</summary>
    private static uint FindFileType()
    {
        using var file = File.OpenHandle(typeof(object).Assembly.Location is { Length: > 0 } known ? known : Environment.ProcessPath!,
            FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        var wanted = file.DangerousGetHandle();
        return Handles(GetCurrentProcess()).FirstOrDefault(h => h.Handle == wanted).Type;
    }

    [LibraryImport("ntdll.dll")]
    private static partial int NtQueryInformationProcess(nint process, int infoClass, void* buffer, int size, int* needed);

    [LibraryImport("kernel32.dll")]
    private static partial nint OpenProcess(uint access, int inherit, int id);

    [LibraryImport("kernel32.dll")]
    private static partial nint GetCurrentProcess();

    [LibraryImport("kernel32.dll")]
    private static partial int DuplicateHandle(nint source, nint handle, nint target, nint* copy, uint access, int inherit, uint options);

    [LibraryImport("kernel32.dll")]
    private static partial uint GetFileType(nint file);

    [LibraryImport("kernel32.dll", EntryPoint = "GetFinalPathNameByHandleW")]
    private static partial uint GetFinalPathNameByHandle(nint file, char* path, uint size, uint flags);

    [LibraryImport("kernel32.dll")]
    private static partial int CloseHandle(nint handle);
}
