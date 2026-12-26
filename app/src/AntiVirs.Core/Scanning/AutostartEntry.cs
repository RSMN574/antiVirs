using AntiVirs.Core.Storage;

namespace AntiVirs.Core.Scanning;

public sealed record AutostartEntry(string Location, string Name, string Command)
{
    public string? Program => ScanTargets.ProgramFromCommand(Command);

    /// <summary>The entry that antiVirs makes when the user turns on starting at login.</summary>
    public bool IsOwn => Command.EndsWith(" --tray", StringComparison.Ordinal) && Environment.ProcessPath is { } self && self.Equals(Program, PathRules.Comparison);
}
