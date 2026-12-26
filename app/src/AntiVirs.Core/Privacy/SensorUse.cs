namespace AntiVirs.Core.Privacy;

public enum Sensor { Camera, Microphone, Location, Screen, Contacts }

/// <param name="App">Full path of a desktop program, or the package family name of a Store app.</param>
public sealed record SensorUse(Sensor Sensor, string App, bool Packaged, DateTimeOffset Started, DateTimeOffset? Stopped)
{
    public bool InUse => Stopped is null;
    public string Key => $"{Sensor}|{App}";
}
