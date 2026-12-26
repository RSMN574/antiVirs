using System.Diagnostics;

namespace AntiVirs.Core.Privacy;

/// <summary>Names people recognise, and whether the program is signed.</summary>
public static class ProgramNames
{
    public static string Of(string program)
    {
        try
        {
            var info = FileVersionInfo.GetVersionInfo(program);
            if (!string.IsNullOrWhiteSpace(info.FileDescription)) return info.FileDescription.Trim();
        }
        catch (Exception e) when (e is IOException or ArgumentException) { }
        return Path.GetFileName(program);
    }

    public static string OfPackage(string family)
    {
        try
        {
            var package = new Windows.Management.Deployment.PackageManager().FindPackagesForUser("", family).FirstOrDefault();
            if (package is { DisplayName.Length: > 0 }) return package.DisplayName;
        }
        catch (Exception e) when (e is System.Runtime.InteropServices.COMException or UnauthorizedAccessException or ArgumentException) { }
        return family.Split('_')[0];
    }
}
