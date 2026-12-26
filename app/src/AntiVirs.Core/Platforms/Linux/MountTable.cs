using System.Text;

namespace AntiVirs.Core.Storage;

/// <summary>Which mounted folders hold real, local files.</summary>
internal static class MountTable
{
    internal sealed record Mount(string Device, string Root, string Point, string Type);

    private static readonly HashSet<string> Virtual =
    [
        "proc", "sysfs", "devtmpfs", "devpts", "cgroup", "cgroup2", "pstore", "bpf", "securityfs", "debugfs", "tracefs", "configfs", "fusectl",
        "mqueue", "hugetlbfs", "autofs", "binfmt_misc", "rpc_pipefs", "nsfs", "efivarfs", "ramfs", "selinuxfs",
        "squashfs", "overlay", "erofs", "iso9660",                          // read-only images and container layers
        "nfs", "nfs4", "cifs", "smb3", "smbfs", "9p", "afs", "ceph", "glusterfs", "virtiofs", "drvfs", "vboxsf", "vmhgfs",
    ];

    private static (DateTime Read, HashSet<string> Skip) cache;

    /// <summary>Mount points a scan of the folder above them does not go into.</summary>
    public static HashSet<string> NotLocal
    {
        get
        {
            var (read, skip) = cache;
            if (skip is not null && DateTime.UtcNow - read < TimeSpan.FromSeconds(20)) return skip;
            skip = Skip(All());
            cache = (DateTime.UtcNow, skip);
            return skip;
        }
    }

    internal static HashSet<string> Skip(IReadOnlyList<Mount> mounts)
    {
        var whole = mounts.Where(m => m.Root == "/").Select(m => m.Device).ToHashSet();
        return [.. mounts.Where(m => m.Point != "/" && (Virtual.Contains(m.Type) || m.Type.StartsWith("fuse.", StringComparison.Ordinal)
            || m.Root != "/" && m.Type != "btrfs" && whole.Contains(m.Device))).Select(m => m.Point)];         // a second view of a disk that is scanned anyway
    }

    public static IReadOnlyList<Mount> All()
    {
        try { return Parse(File.ReadAllLines("/proc/self/mountinfo")); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return []; }
    }

    internal static IReadOnlyList<Mount> Parse(IEnumerable<string> lines)
    {
        var mounts = new List<Mount>();
        foreach (var line in lines)
        {
            var halves = line.Split(" - ", 2);
            var left = halves[0].Split(' ');
            if (halves.Length == 2 && left.Length >= 5) mounts.Add(new(left[2], Unescape(left[3]), Unescape(left[4]), halves[1].Split(' ')[0]));
        }
        return mounts;
    }

    /// <summary>Spaces and the like are written as \040.</summary>
    private static string Unescape(string text)
    {
        if (!text.Contains('\\')) return text;
        var result = new StringBuilder();
        for (var i = 0; i < text.Length; i++)
        {
            if (text[i] == '\\' && i + 3 < text.Length && text.AsSpan(i + 1, 3).IndexOfAnyExceptInRange('0', '7') < 0)
            {
                result.Append((char)Convert.ToInt32(text.Substring(i + 1, 3), 8));
                i += 3;
            }
            else result.Append(text[i]);
        }
        return result.ToString();
    }
}
