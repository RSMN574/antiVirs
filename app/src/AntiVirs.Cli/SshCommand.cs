using AntiVirs.Core.Remote;
using AntiVirs.Core.Storage;

/// <summary>"antivirs-cli ssh": which addresses logged in to this computer. Everything stays on this computer.</summary>
internal static class SshCommand
{
    /// <returns>0 nothing unusual, 1 could not check everything, 2 a login from an address that is not on the list, 64 wrong use.</returns>
    public static int Run(string[] args, KnownSshAddresses known)
    {
        switch (args)
        {
            case ["trust", var text]:
                if (known.Add(text) is not { } added)
                {
                    Console.Error.WriteLine("請輸入 IP 位址，或像 192.168.1.0/24 的網段。範圍太大的網段不接受，因為會連陌生人也一起信任。");
                    return 64;
                }
                Console.WriteLine($"已加入已知位址：{added}");
                return 0;
            case ["forget", var text]:
                if (!known.Remove(text)) { Console.Error.WriteLine("已知位址裡沒有這一筆。"); return 1; }
                Console.WriteLine($"已移除：{text}");
                return 0;
            case ["known"]:
                Console.WriteLine(known.Items.Count == 0 ? "還沒有已知位址。" : string.Join('\n', known.Items));
                return 0;
            case []:
                return Show(30, known);
            case ["--days", var number] when int.TryParse(number, out var days) && days is > 0 and <= 3650:
                return Show(days, known);
            default:
                Console.Error.WriteLine("用法：antivirs-cli ssh [--days N] | ssh trust <IP 或網段> | ssh forget <IP 或網段> | ssh known");
                return 64;
        }
    }

    private static int Show(int days, KnownSshAddresses known)
    {
        var since = DateTimeOffset.Now.AddDays(-days);
        var logs = SshLog.Read(since);
        return Print(logs, SshLogins.Analyse(logs.Events, logs.Sessions, known.Items, SshLog.CurrentClient()), since, Console.Out);
    }

    internal static int Print(SshLogs logs, SshReport report, DateTimeOffset since, TextWriter output)
    {
        if (!logs.ServerInstalled && report.LoggedIn.Count == 0 && logs.Unread.Count == 0)
        {
            output.WriteLine("這台電腦沒有安裝 SSH 伺服器，別人無法用 SSH 登入。");
            return 0;
        }
        if (logs.Sources.Count > 0 || report.LoggedIn.Count > 0) output.WriteLine($"從 {logs.From.ToLocalTime():yyyy-MM-dd HH:mm} 到現在，以 SSH 登入這台電腦的位址"
            + (logs.Sources.Count > 0 ? $"（來源：{string.Join("、", logs.Sources)}）" : ""));
        if (logs.Sources.Count > 0 && logs.From > since.AddHours(1)) output.WriteLine("紀錄只保留到這個時間，更早的登入查不到。");
        if (logs.Sources.Count > 0) output.WriteLine();
        foreach (var a in report.LoggedIn)
        {
            var tags = new List<string>();
            if (a.Unknown) tags.Add("不在已知清單");
            else if (a.Known) tags.Add("已知");
            if (a.IsLocal) tags.Add("這台電腦自己"); else if (a.IsPrivate) tags.Add("區域網路");
            if (a.Active) tags.Add("連線中");
            if (a.Current) tags.Add("你目前的連線");
            output.WriteLine($"{(a.Unknown ? "[!]" : "   ")} {Plain(a.Address)}  {string.Join("，", tags)}");
            var how = a.Methods.Count == 0 ? "" : "，方式 " + string.Join("、", a.Methods.Select(Method));
            output.WriteLine($"      使用者 {(a.Users.Count == 0 ? "無法得知" : string.Join("、", a.Users.Select(Plain)))}"
                + (a.Logins > 0 ? $"，登入 {a.Logins} 次{how}，最近 {a.Last?.ToLocalTime():yyyy-MM-dd HH:mm}" : ""));
            if (a.Guessed) output.WriteLine($"      注意：登入成功之前，這個位址連續失敗過 {a.Failures} 次，可能是猜中了密碼。");
        }
        if (report.LoggedIn.Count == 0) output.WriteLine(logs.Sources.Count > 0 ? "這段期間沒有 SSH 登入成功的紀錄。" : "讀不到登入紀錄，所以無法判斷。");
        if (report.Attackers.Count > 0)
        {
            output.WriteLine($"\n另外有 {report.Attackers.Count:N0} 個位址嘗試登入但沒有成功，共 {report.Attackers.Sum(a => a.Failures):N0} 次。最多的是：");
            foreach (var a in report.Attackers.Take(5)) output.WriteLine($"      {Plain(a.Address)}  {a.Failures:N0} 次");
        }
        if (logs.Note is { } note) output.WriteLine("\n" + note);
        foreach (var problem in logs.Unread) output.WriteLine("\n讀不到 " + problem + "。");
        // With sudo the list belongs to root, so it has to be changed the same way.
        var sudo = Environment.GetEnvironmentVariable("SUDO_USER") is { Length: > 0 } ? "sudo " : "";
        if (report.HasUnknown)
            output.WriteLine($"""

                [!] 的位址不一定有問題，請確認是不是你自己：
                  是自己的：{sudo}antivirs-cli ssh trust <位址>
                  不是的話：先中斷該連線並變更密碼，再檢查 ~/.ssh/authorized_keys 有沒有不認得的金鑰。
                """);
        return report.HasUnknown ? 2 : logs.Complete ? 0 : 1;
    }

    private static string Method(string name) => name switch { "publickey" => "金鑰", "password" => "密碼", "keyboard-interactive/pam" or "keyboard-interactive" => "互動式密碼", _ => Plain(name) };

    /// <summary>Names come from outside. Control characters in them could rewrite what the terminal shows.</summary>
    internal static string Plain(string text) => string.Concat(text.Select(c => char.IsControl(c) || c is '\u202E' or '\u202D' or '\u2066' ? '�' : c));
}
