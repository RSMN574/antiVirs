using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using AntiVirs.Core.Privacy;
using AntiVirs.Core.Scanning;

namespace AntiVirs.Tests;

public sealed class LinuxPrivacyTests : IDisposable
{
    private readonly Sandbox box = new();
    public void Dispose() => box.Dispose();

    [Theory]
    [InlineData("/home/a/tool", "/home/a/Documents/report.docx", FileInterest.Document)]
    [InlineData("/home/a/Downloads/tool", "/home/a/Downloads/report.docx", FileInterest.Document)]
    [InlineData("/home/a/apps/tool/run", "/home/a/apps/tool/readme.txt", FileInterest.None)]
    [InlineData("/home/a/tool", "/home/a/.config/app/notes.txt", FileInterest.None)]
    [InlineData("/home/a/tool", "/usr/share/dict/words.txt", FileInterest.None)]
    [InlineData("/home/a/tool", "/home/a/.ssh/id_ed25519", FileInterest.Secret)]
    [InlineData("/home/a/tool", "/home/a/.ssh/id_ed25519.pub", FileInterest.None)]
    [InlineData("/home/a/tool", "/home/a/.ssh/known_hosts", FileInterest.None)]
    [InlineData("/usr/bin/ssh", "/home/a/.ssh/id_ed25519", FileInterest.None)]
    [InlineData("/home/a/tool", "/home/a/.gnupg/private-keys-v1.d/x.key", FileInterest.Secret)]
    [InlineData("/home/a/tool", "/home/a/.config/google-chrome/Default/Login Data", FileInterest.Secret)]
    [InlineData("/opt/google/chrome/chrome", "/home/a/.config/google-chrome/Default/Login Data", FileInterest.None)]
    [InlineData("/usr/lib/firefox/firefox", "/home/a/.mozilla/firefox/p/key4.db", FileInterest.None)]
    [InlineData("/home/a/tool", "/home/a/.mozilla/firefox/p/key4.db", FileInterest.Secret)]
    public void Files_are_classified_by_path(string program, string file, FileInterest expected) => Assert.Equal(expected, DocumentRules.Classify(program, file));

    [Theory]
    [InlineData("/usr/bin/python3.13", true)]
    [InlineData("/usr/bin/php8.4", true)]
    [InlineData("/usr/bin/bash", true)]
    [InlineData("/usr/lib/libreoffice/program/soffice.bin", false)]
    public void Knows_programs_that_run_scripts(string program, bool expected) => Assert.Equal(expected, DocumentRules.IsScriptHost(program));

    [Fact]
    public void Files_open_for_writing_only_do_not_count()
    {
        using var written = new FileStream(Path.Combine(box.Files, "out.txt"), FileMode.Create, FileAccess.Write, FileShare.ReadWrite);
        using var read = new FileStream(box.Write("in 文件.txt", "x"), FileMode.Open, FileAccess.Read);
        var files = OpenFiles.Of(Environment.ProcessId);
        Assert.Contains(read.Name, files);
        Assert.DoesNotContain(written.Name, files);
        Assert.Empty(OpenFiles.Of(int.MaxValue - 3));
    }

    private static IPAddress? OwnAddress() => NetworkInterface.GetAllNetworkInterfaces().Where(n => n.OperationalStatus == OperationalStatus.Up)
        .SelectMany(n => n.GetIPProperties().UnicastAddresses).Select(a => a.Address).FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(a));

    /// <summary>The whole way: a program nobody knows holds documents open and sends data; the user gets a warning.</summary>
    [Fact]
    public async Task A_program_that_reads_documents_and_sends_data_is_reported()
    {
        // Traffic to the computer's own address stays inside it, but does not count as local like 127.0.0.1.
        Assert.True(OwnAddress() is not null, "needs a network interface");
        using var listener = new TcpListener(OwnAddress()!, 0);
        listener.Start();
        var received = 0L;
        _ = Task.Run(async () =>
        {
            using var client = await listener.AcceptTcpClientAsync();
            var buffer = new byte[65536];
            int read;
            while ((read = await client.GetStream().ReadAsync(buffer)) > 0) Interlocked.Add(ref received, read);
        });
        var documents = Directory.CreateTempSubdirectory("antivirs-test-");      // the sandbox may lie below /opt, which holds no documents
        for (var i = 0; i < 6; i++) File.WriteAllText(Path.Combine(documents.FullName, $"{i}.docx"), "text");
        var program = box.Executable("reader", File.ReadAllBytes("/bin/bash"));

        using var monitor = new PrivacyMonitor(box.Settings, box.Data);
        var found = new TaskCompletionSource<UploadFinding>();
        monitor.UploadFound += f => { if (f.Program == program && f.Level == PrivacyLevel.Warning) found.TrySetResult(f); };
        monitor.Start();
        var script = $"cd '{documents.FullName}'; for i in 0 1 2 3 4 5; do eval \"exec 1$i<$i.docx\"; done; exec 3>/dev/tcp/{listener.LocalEndpoint.ToString()!.Replace(':', '/')}; sleep 3; "
            + "for n in {1..40}; do printf '%08192d' 0 >&3; done; sleep 60; true";              // without "true", bash would turn into sleep
        await Task.Delay(1500);                                             // the monitor is running before the connection opens, as in real life
        using var process = Process.Start(new ProcessStartInfo(program, ["-c", script]))!;
        try
        {
            var done = await Task.WhenAny(found.Task, Task.Delay(TimeSpan.FromSeconds(20)));
            Assert.True(done == found.Task, $"nothing reported; {received} bytes arrived; exited: {process.HasExited}; open: {string.Join(' ', OpenFiles.Of(process.Id))}");
            var finding = await found.Task;
            Assert.Equal((6, false), (finding.Documents, finding.Trusted));
            Assert.InRange(finding.Sent, 20 * 1024, 40 * 8192 + 1000);
        }
        finally { process.Kill(entireProcessTree: true); documents.Delete(recursive: true); }
    }

    // Cut down from what PipeWire 1.6.8 really prints for pw-record.
    private const string Dump = """
        [{"id":0,"type":"PipeWire:Interface:Core","info":null},
         {"id":46,"type":"PipeWire:Interface:Client","info":{"props":{"application.name":"pw-cat","application.process.id":999,"pipewire.sec.pid":518}}},
         {"id":47,"type":"PipeWire:Interface:Node","info":{"state":"running","props":{"application.name":"pw-record","client.id":46,"media.class":"Stream/Input/Audio","media.name":"x.wav"}}},
         {"id":50,"type":"PipeWire:Interface:Client","info":{"props":{"pipewire.sec.pid":2}}},
         {"id":51,"type":"PipeWire:Interface:Node","info":{"state":"running","props":{"application.process.id":"700","client.id":50,"media.class":"Stream/Input/Audio"}}},
         {"id":52,"type":"PipeWire:Interface:Node","info":{"state":"running","props":{"application.name":"obs","media.class":"Stream/Input/Video"}}},
         {"id":60,"type":"PipeWire:Interface:Client","info":{"props":{"pipewire.sec.pid":518,"pipewire.access.portal.app_id":"org.example.Cheese"}}},
         {"id":61,"type":"PipeWire:Interface:Node","info":{"state":"running","props":{"client.id":60,"media.class":"Stream/Input/Video","media.role":"Camera"}}},
         {"id":70,"type":"PipeWire:Interface:Node","info":{"state":"suspended","props":{"application.name":"paused","media.class":"Stream/Input/Audio"}}},
         {"id":71,"type":"PipeWire:Interface:Node","info":{"state":"running","props":{"application.name":"meter","stream.monitor":true,"media.class":"Stream/Input/Audio"}}},
         {"id":72,"type":"PipeWire:Interface:Node","info":{"state":"running","props":{"application.name":"player","media.class":"Stream/Output/Audio"}}}]
        """;

    private static string? Programs(int id) => id switch { 518 => "/home/a/recorder", 700 => "/usr/bin/chat", 2 => "/usr/bin/pipewire", 999 => "/usr/bin/innocent", _ => null };

    [Fact]
    public void PipeWire_tells_who_listens_and_who_records_the_screen() => Assert.Equal(
        [(Sensor.Camera, "org.example.Cheese"), (Sensor.Microphone, "/home/a/recorder"), (Sensor.Microphone, "/usr/bin/chat"), (Sensor.Screen, "obs")],
        SensorUsage.FromPipeWire(Dump, Programs).Order());

    /// <summary>Needs a sound system with a program that is recording; the variable holds its path.</summary>
    [FactWhen("ANTIVIRS_REAL_SENSOR")]
    public void Sees_a_real_recording()
    {
        var uses = SensorUsage.Read();
        Assert.True(SensorUsage.Available);
        Assert.Contains((Sensor.Microphone, Environment.GetEnvironmentVariable("ANTIVIRS_REAL_SENSOR")!, true), uses.Select(u => (u.Sensor, u.App, u.InUse)));
    }

    [Fact]
    public void PulseAudio_tells_who_listens()
    {
        const string text = "Source Output #5\n\tCorked: no\n\tProperties:\n\t\tapplication.name = \"Chat\"\n\t\tapplication.process.id = \"700\"\n\n"
            + "Source Output #6\n\tCorked: no\n\tProperties:\n\t\tmedia.name = \"Peak detect\"\n\t\tapplication.name = \"Volume\"\n\nSource Output #7\n\tCorked: yes\n\tProperties:\n\t\tapplication.name = \"Paused\"\n";
        Assert.Equal([(Sensor.Microphone, "/usr/bin/chat")], SensorUsage.FromPulseAudio(text, Programs));
        Assert.Empty(SensorUsage.FromPulseAudio("", Programs));
        Assert.Empty(SensorUsage.FromPipeWire("not json", Programs));
    }

    [Fact]
    public void A_use_that_ended_stays_in_the_list_until_the_next_one()
    {
        var app = "/opt/test-" + Guid.NewGuid();
        var start = DateTimeOffset.Now;
        SensorUse Only(IReadOnlyList<SensorUse> all) => all.Single(u => u.App == app);
        Assert.True(Only(SensorUsage.Remember([(Sensor.Microphone, app)], start)).InUse);
        Assert.Equal(start, Only(SensorUsage.Remember([(Sensor.Microphone, app)], start.AddSeconds(2))).Started);
        Assert.Equal(start.AddSeconds(4), Only(SensorUsage.Remember([], start.AddSeconds(4))).Stopped);
        Assert.Equal(start.AddSeconds(6), Only(SensorUsage.Remember([(Sensor.Microphone, app)], start.AddSeconds(6))).Started);
        SensorUsage.Remember([], start.AddSeconds(8));
    }
}
