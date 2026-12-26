namespace AntiVirs.Core.Scanning;

public sealed record AutostartEntry(string Location, string Name, string Command)
{
    public string? Program => ScanTargets.ProgramFromCommand(Command);
}
