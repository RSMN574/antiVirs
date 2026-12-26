using Windows.Networking.Connectivity;

namespace AntiVirs.Core.Privacy;

/// <summary>
/// Bytes each program sent, from the usage counters behind the Windows "data usage" page.
/// Windows refreshes them about once a minute. Addresses and content are not visible here.
/// </summary>
public sealed class UploadCounter
{
    /// <summary>How often it is worth asking.</summary>
    public static readonly TimeSpan Interval = TimeSpan.FromSeconds(10);

    private static readonly NetworkUsageStates Any = new() { Roaming = TriStates.DoNotCare, Shared = TriStates.DoNotCare };
    private DateTimeOffset start = DateTimeOffset.Now;
    private Dictionary<string, long>? last;

    /// <summary>Bytes sent since the previous call, by program path.</summary>
    public async Task<IReadOnlyDictionary<string, long>> NextAsync()
    {
        var now = await Totals(start);
        var sent = last is null ? [] : Difference(last, now);
        if (DateTimeOffset.Now - start > TimeSpan.FromHours(1))             // a long period makes the query slow
        {
            start = DateTimeOffset.Now;
            now = await Totals(start);
        }
        last = now;
        return sent;
    }

    internal static Dictionary<string, long> Difference(Dictionary<string, long> before, Dictionary<string, long> now)
    {
        var sent = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
        foreach (var (program, total) in now)
            if (total - before.GetValueOrDefault(program) is > 0 and var more) sent[program] = more;
        return sent;
    }

    private static async Task<Dictionary<string, long>> Totals(DateTimeOffset since)
    {
        var totals = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
        foreach (var profile in NetworkInformation.GetConnectionProfiles())
        {
            if (profile.GetNetworkConnectivityLevel() == NetworkConnectivityLevel.None) continue;
            foreach (var usage in await profile.GetAttributedNetworkUsageAsync(since, DateTimeOffset.Now, Any))
                if (DevicePaths.ToDrive(usage.AttributionId) is { } program)
                    totals[program] = totals.GetValueOrDefault(program) + (long)usage.BytesSent;
        }
        return totals;
    }
}
