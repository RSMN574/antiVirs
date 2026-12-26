namespace AntiVirs.Core.Privacy;

/// <summary>Names people recognise.</summary>
public static class ProgramNames
{
    public static string Of(string program) => Path.GetFileName(program);
    public static string OfPackage(string name) => name;
}
