using System.Text.Json;
using System.Text.RegularExpressions;
using AntiVirs.Core.Scanning;
using AntiVirs.Core.Storage;

namespace AntiVirs.Core.Privacy;

/// <summary>
/// Who uses the camera, the microphone or records the screen right now. Linux keeps no history of this, so the list
/// only holds what was seen while the app is running.
/// </summary>
public static partial class SensorUsage
{
    public const string Covered = "相機、麥克風與螢幕擷取";
    private static readonly Dictionary<string, SensorUse> Seen = new(StringComparer.Ordinal);
    private static readonly Lock Gate = new();

    /// <summary>Whether sound and screen streams can be seen. The camera can always be checked.</summary>
    public static bool Available { get; private set; } = Tool.Find("pw-dump") is not null || Tool.Find("pactl") is not null;

    public static IReadOnlyList<SensorUse> Read()
    {
        var now = new HashSet<(Sensor, string)>(Devices());
        var known = false;
        if (Tool.Run("pw-dump", ["--no-colors"], TimeSpan.FromSeconds(5)) is { Code: 0 } pipewire)
        {
            now.UnionWith(FromPipeWire(pipewire.Output, ScanTargets.ProcessPath));
            known = true;
        }
        // PipeWire answers for PulseAudio programs too. Asking both would list some of them twice, under different names.
        else if (Tool.Run("pactl", ["list", "source-outputs"], TimeSpan.FromSeconds(5)) is { Code: 0 } pulse)
        {
            now.UnionWith(FromPulseAudio(pulse.Output, ScanTargets.ProcessPath));
            known = true;
        }
        Available = known;
        return Remember(now, DateTimeOffset.Now);
    }

    internal static IReadOnlyList<SensorUse> Remember(IEnumerable<(Sensor Sensor, string App)> now, DateTimeOffset time)
    {
        lock (Gate)
        {
            var current = now.Select(u => new SensorUse(u.Sensor, u.App, !u.App.StartsWith('/'), time, null)).ToDictionary(u => u.Key);
            foreach (var (key, use) in Seen.ToList())
                if (use.InUse && !current.ContainsKey(key)) Seen[key] = use with { Stopped = time };
            foreach (var (key, use) in current)
                if (!Seen.TryGetValue(key, out var old) || !old.InUse) Seen[key] = use;
            return [.. Seen.Values.OrderByDescending(u => u.InUse).ThenByDescending(u => u.Started)];
        }
    }

    /// <summary>Programs that use a camera or a recording device directly.</summary>
    private static IEnumerable<(Sensor, string)> Devices()
    {
        foreach (var id in ScanTargets.ProcessIds())
            foreach (var (_, target) in OpenFiles.Links(id))
            {
                var sensor = target.StartsWith("/dev/video", StringComparison.Ordinal) ? Sensor.Camera : Capture().IsMatch(target) ? Sensor.Microphone : (Sensor?)null;
                if (sensor is null || ScanTargets.ProcessPath(id) is not { } program || Servers.Contains(Path.GetFileName(program))) continue;
                yield return (sensor.Value, program);
            }
    }

    /// <summary>They hold the devices on behalf of others.</summary>
    private static readonly HashSet<string> Servers = new(StringComparer.Ordinal) { "pipewire", "wireplumber", "pulseaudio", "pipewire-pulse", "pipewire-media-session", "xdg-desktop-portal" };

    internal static HashSet<(Sensor, string)> FromPipeWire(string json, Func<int, string?> programOf)
    {
        var uses = new HashSet<(Sensor, string)>();
        try
        {
            using var dump = JsonDocument.Parse(json);
            // The process belongs to the client that owns a stream; the stream itself often has only a name.
            var clients = new Dictionary<string, JsonElement>();
            foreach (var item in dump.RootElement.EnumerateArray())
                if (item.TryGetProperty("id", out var id) && item.TryGetProperty("type", out var type) && type.ValueEquals("PipeWire:Interface:Client")
                    && item.TryGetProperty("info", out var about) && about.ValueKind == JsonValueKind.Object && about.TryGetProperty("props", out var of) && of.ValueKind == JsonValueKind.Object) clients[id.GetRawText()] = of;
            foreach (var item in dump.RootElement.EnumerateArray())
            {
                if (!item.TryGetProperty("info", out var info) || info.ValueKind != JsonValueKind.Object || !info.TryGetProperty("props", out var props) || props.ValueKind != JsonValueKind.Object) continue;
                var kind = Text(props, "media.class");
                if (kind is not ("Stream/Input/Audio" or "Stream/Input/Video") || info.TryGetProperty("state", out var state) && state.ValueKind == JsonValueKind.String && state.GetString() != "running") continue;
                if (IsMeter(Text(props, "stream.monitor"), Text(props, "stream.capture.sink"), Text(props, "media.name"))) continue;
                var sensor = kind == "Stream/Input/Audio" ? Sensor.Microphone : Text(props, "media.role") == "Camera" ? Sensor.Camera : Sensor.Screen;
                var client = Text(props, "client.id") is { } owner && clients.TryGetValue(owner, out var found) ? found : (JsonElement?)null;
                string? Of(string name) => Text(props, name) ?? (client is { } c ? Text(c, name) : null);
                // This number comes from the kernel; a program can write anything into the others.
                var real = client is { } own && int.TryParse(Text(own, "pipewire.sec.pid"), out var process) && programOf(process) is { } program && !Servers.Contains(Path.GetFileName(program)) ? program : null;
                var app = Of("pipewire.access.portal.app_id") is { Length: > 0 } sandboxed ? sandboxed
                    : real ?? Who(Of("application.process.id"), null, Of("application.process.binary"), Of("application.name") ?? Text(props, "node.name"), programOf);
                if (app is not null) uses.Add((sensor, app));
            }
        }
        catch (JsonException) { }
        return uses;
    }

    internal static HashSet<(Sensor, string)> FromPulseAudio(string text, Func<int, string?> programOf)
    {
        var uses = new HashSet<(Sensor, string)>();
        foreach (var block in text.Split("Source Output #").Skip(1))
        {
            string? Of(string key) => Regex.Match(block, $@"^\s*{Regex.Escape(key)} = ""(.*)""\s*$", RegexOptions.Multiline) is { Success: true } m ? m.Groups[1].Value : null;
            if (Corked().IsMatch(block) || IsMeter(Of("stream.monitor"), Of("stream.capture.sink"), Of("media.name"))) continue;
            if (Who(Of("application.process.id"), Of("pipewire.access.portal.app_id"), Of("application.process.binary"), Of("application.name"), programOf) is { } app) uses.Add((Sensor.Microphone, app));
        }
        return uses;
    }

    /// <summary>Volume meters and recordings of what the speakers play do not listen to the microphone.</summary>
    private static bool IsMeter(string? monitor, string? sink, string? name) => monitor == "true" || sink == "true" || name == "Peak detect";

    private static string? Who(string? id, string? sandboxed, string? binary, string? name, Func<int, string?> programOf) =>
        sandboxed is { Length: > 0 } ? sandboxed
        : int.TryParse(id, out var process) && programOf(process) is { } program ? program
        : binary is { Length: > 0 } ? Path.GetFileName(binary) : name;

    private static string? Text(JsonElement props, string name) => !props.TryGetProperty(name, out var value) ? null
        : value.ValueKind == JsonValueKind.String ? value.GetString() : value.GetRawText();

    [GeneratedRegex(@"^/dev/snd/pcmC\d+D\d+c$")]
    private static partial Regex Capture();

    [GeneratedRegex(@"^\s*Corked: yes", RegexOptions.Multiline)]
    private static partial Regex Corked();
}
