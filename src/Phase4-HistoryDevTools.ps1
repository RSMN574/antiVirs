# =====================================================================
#  第四階段：指令歷史紀錄 與 開發工具/應用程式驗證 (唯讀)
#  - 歷史紀錄只輸出：指令類型、時間、網域、URL 非敏感部分、可疑程度、相關路徑
#  - 不執行任何開發工具 (node/npm/python…)，僅讀取檔案中繼資料與設定檔特定欄位
# =====================================================================

$script:FxExtraHistoryIndicators = @(
    @{ Name = 'Osascript'; P = '(?i)\bosascript\b'; W = 20; D = 'osascript (跨平台腳本)' },
    @{ Name = 'DownloadExe'; P = '(?i)(curl|wget|iwr|invoke-webrequest)[^\r\n]*\s-(o|outfile|output)\s+\S+\.(exe|dll|scr|msi|zip|bat|ps1|vbs|hta)'; W = 25; D = '下載執行檔至本機' },
    @{ Name = 'StartProcessUserPath'; P = '(?i)start-process[^\r\n]*(appdata|\\temp\\|\$env:temp|downloads|public)'; W = 20; D = '從使用者可寫目錄啟動程式' }
)

function Get-FxHistoryTraits {
    param([string]$Line)
    $t = Get-FxCommandLineTraits $Line
    foreach ($i in $script:FxExtraHistoryIndicators) {
        if ($Line -match $i.P) { $t.Reasons.Add($i.D); $t.Indicators.Add($i.Name); $t.Score += $i.W }
    }
    return $t
}

function Test-FxDirUserWritable {
    <# 以 Get-Acl (唯讀) 判斷目前使用者/一般群組是否可寫入此目錄 #>
    param([string]$Dir)
    if (-not $Dir -or -not [IO.Directory]::Exists($Dir)) { return $false }
    try {
        $acl = Get-Acl -LiteralPath $Dir -ErrorAction Stop
        $me = [Security.Principal.WindowsIdentity]::GetCurrent()
        $sids = @($me.User.Value) + @($me.Groups | ForEach-Object { $_.Value })
        $broad = @('S-1-1-0', 'S-1-5-32-545', 'S-1-5-11', 'S-1-5-4')   # Everyone / Users / Authenticated Users / INTERACTIVE
        $writeMask = [Security.AccessControl.FileSystemRights]'Write, Modify, FullControl, CreateFiles, AppendData'
        foreach ($ace in $acl.Access) {
            if ($ace.AccessControlType -ne 'Allow') { continue }
            if ($ace.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) { continue }
            if (($ace.FileSystemRights -band $writeMask) -eq 0) { continue }
            $sid = $null
            try { $sid = $ace.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } catch { continue }
            if ($sids -contains $sid -and ($broad -contains $sid -or $sid -eq $me.User.Value)) { return $true }
        }
    } catch { }
    return $false
}

function Invoke-FxPhase4 {
    $PhaseId = 'P4'
    Write-FxLog '第四階段：指令歷史及開發工具驗證' -Level PHASE

    # ================= 指令歷史 =================
    Invoke-FxStep $PhaseId '指令歷史紀錄 (PSReadLine / bash / zsh / REPL)' {
        $rows = @()
        $files = @()
        $psrl = Join-Path $env:APPDATA 'Microsoft\Windows\PowerShell\PSReadLine'
        $files += @(Get-ChildItem -LiteralPath $psrl -Filter '*.txt' -ErrorAction SilentlyContinue | ForEach-Object { @{ Path = $_.FullName; Type = 'PowerShell PSReadLine' } })
        foreach ($h in '.bash_history', '.zsh_history', '.sh_history', '.python_history', '.node_repl_history', '.psql_history') {
            $p = Join-Path $env:USERPROFILE $h
            if (Test-FxFile $p) { $files += @{ Path = $p; Type = $h } }
        }
        $zs = Join-Path $env:USERPROFILE '.zsh_sessions'
        $files += @(Get-ChildItem -LiteralPath $zs -File -ErrorAction SilentlyContinue | ForEach-Object { @{ Path = $_.FullName; Type = 'zsh_sessions' } })
        $inventory = @()
        foreach ($f in $files) {
            $fi = Get-Item -LiteralPath $f.Path -Force -ErrorAction SilentlyContinue
            if (-not $fi) { continue }
            $lines = @()
            try { $lines = @(Get-Content -LiteralPath $f.Path -Encoding UTF8 -ErrorAction Stop) } catch { Add-FxSkipped -Phase $PhaseId -Item $f.Path -Reason $_.Exception.Message; continue }
            $inventory += [pscustomobject]@{ File = $f.Path; Type = $f.Type; Lines = $lines.Count; Created = Format-FxTime $fi.CreationTime; Modified = Format-FxTime $fi.LastWriteTime }
            for ($n = 0; $n -lt $lines.Count; $n++) {
                $line = $lines[$n]
                if ([string]::IsNullOrWhiteSpace($line) -or $line.Length -lt 4) { continue }
                $time = "未記錄 (PSReadLine 無逐行時間；檔案最後修改 $(Format-FxTime $fi.LastWriteTime))"
                if ($line -match '^: (\d{9,10}):\d+;') {   # zsh extended history
                    try { $time = Format-FxTime ([DateTimeOffset]::FromUnixTimeSeconds([int64]$Matches[1]).LocalDateTime) } catch { }
                }
                $t = Get-FxHistoryTraits $line
                if ($t.Score -lt 15) { continue }
                $related = @(Get-FxCommandFileTargets $line) -join '; '
                $rows += [pscustomobject]@{
                    HistoryFile = $f.Path; Type = $f.Type; LineNumber = ($n + 1); Time = $time
                    CommandType = ($t.Indicators | Select-Object -Unique) -join ', '
                    Domains = ($t.Domains -join ', ')
                    Urls = (($t.Urls | ForEach-Object { Get-FxSanitizedUrl $_ }) -join ' ; ')
                    Score = $t.Score; Risk = Get-FxSeverityLabel (Get-FxSeverity $t.Score)
                    RelatedPaths = $related
                    Reasons = ($t.Reasons -join '；')
                }
                if ($t.Score -ge 40) {
                    $null = Add-FxFinding -Phase $PhaseId -Category 'Command History' -Title ("可疑歷史指令 ({0} 第 {1} 行)：{2}" -f $f.Type, ($n + 1), (($t.Indicators | Select-Object -First 3) -join '+')) `
                        -Path $f.Path -Score $t.Score -Reasons $t.Reasons -Source $f.Type `
                        -Recommendation '依規定報告不輸出指令原文；請自行開啟歷史檔對應行號檢視，確認是否為您本人執行。' `
                        -Extra @{ Domains = ($t.Domains -join ', '); Urls = (($t.Urls | ForEach-Object { Get-FxSanitizedUrl $_ }) -join ' ; '); Line = ($n + 1) }
                }
            }
        }
        Save-FxData 'P4_HistoryFiles' $inventory
        Save-FxData 'P4_HistoryHits' $rows
        Write-FxLog ("歷史檔 {0} 個，可疑指令 {1} 行" -f $inventory.Count, $rows.Count) -Level OK
        Add-FxCoverage -Area ProcessHistory -Check '指令歷史 (PSReadLine/bash/zsh)' -Status Done
        Add-FxSkipped -Phase $PhaseId -Item 'WSL 發行版內的 ~/.bash_history' -Reason '存取 \\wsl$ 可能啟動 WSL VM (觸發程式執行)，依唯讀規則略過'
    }

    Invoke-FxStep $PhaseId 'Win+R 執行對話方塊紀錄 (RunMRU，ClickFix 假驗證攻擊常見痕跡)' {
        $rows = @()
        $k = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU'
        $vals = Get-FxRegValues $k
        $order = ($vals | Where-Object Name -eq 'MRUList').Value
        foreach ($v in $vals) {
            if ($v.Name -in @('MRUList', '(Default)')) { continue }
            $cmd = $v.Value -replace '\\1$', ''
            $t = Get-FxHistoryTraits $cmd
            $pos = if ($order) { $order.IndexOf($v.Name) + 1 } else { '' }
            $rows += [pscustomobject]@{
                Slot = $v.Name; RecencyOrder = $pos
                CommandType = $(if ($t.Indicators.Count) { ($t.Indicators | Select-Object -Unique) -join ', ' } else { '一般' })
                Domains = ($t.Domains -join ', '); Urls = (($t.Urls | ForEach-Object { Get-FxSanitizedUrl $_ }) -join ' ; ')
                Score = $t.Score; Risk = Get-FxSeverityLabel (Get-FxSeverity $t.Score)
                Executable = [IO.Path]::GetFileName((Resolve-FxCommandPath $cmd))
            }
            if ($t.Score -ge 35) {
                $null = Add-FxFinding -Phase $PhaseId -Category 'Command History' -Title ("Win+R 執行紀錄含可疑指令 (RunMRU {0})" -f $v.Name) -Path $k -Score ($t.Score + 10) `
                    -Reasons (@('從「執行」對話方塊貼上執行 — Lumma 等竊取程式常用的 ClickFix/假 CAPTCHA 散布手法') + @($t.Reasons)) -Source 'RunMRU' `
                    -Recommendation '若您曾依網頁指示按 Win+R 貼上指令，視為高度可疑；請檢查同時段持久化與下載紀錄，並從乾淨裝置變更密碼。' `
                    -Extra @{ Domains = ($t.Domains -join ', ') }
            }
        }
        Save-FxData 'P4_RunMRU' $rows
        Write-FxLog ("RunMRU 紀錄：{0} 筆" -f $rows.Count) -Level OK
        Add-FxCoverage -Area ProcessHistory -Check 'RunMRU (Win+R)' -Status Done
    }

    Invoke-FxStep $PhaseId 'Windows Terminal 設定 (Profile 啟動命令)' {
        $rows = @()
        $cands = @(
            "$env:LOCALAPPDATA\Packages\Microsoft.WindowsTerminal_8wekyb3d8bbwe\LocalState\settings.json",
            "$env:LOCALAPPDATA\Packages\Microsoft.WindowsTerminalPreview_8wekyb3d8bbwe\LocalState\settings.json",
            "$env:LOCALAPPDATA\Microsoft\Windows Terminal\settings.json"
        )
        foreach ($c in $cands) {
            if (-not (Test-FxFile $c)) { continue }
            $raw = Get-Content -LiteralPath $c -Raw -Encoding UTF8
            $raw = [regex]::Replace($raw, '(?m)^\s*//.*$', '')   # 移除 JSONC 註解
            $j = $null
            try { $j = $raw | ConvertFrom-Json -ErrorAction Stop } catch { Add-FxSkipped -Phase $PhaseId -Item $c -Reason '無法解析 JSON'; continue }
            $profiles = @()
            if ($j.profiles -and $j.profiles.list) { $profiles = @($j.profiles.list) } elseif ($j.profiles) { $profiles = @($j.profiles) }
            foreach ($pr in $profiles) {
                if (-not $pr.commandline) { continue }
                $t = Get-FxCommandLineTraits ([string]$pr.commandline)
                $rows += [pscustomobject]@{ SettingsFile = $c; Profile = $pr.name; CommandLine = (Protect-FxText $pr.commandline 300); Indicators = ($t.Indicators -join ', '); Score = $t.Score }
                if ($t.Score -ge 30) {
                    $null = Add-FxFinding -Phase $PhaseId -Category 'Terminal Profile' -Title "Windows Terminal Profile 啟動命令可疑：$($pr.name)" -Path $c -Score $t.Score -Reasons $t.Reasons -Source 'Windows Terminal'
                }
            }
        }
        Save-FxData 'P4_TerminalProfiles' $rows
        Add-FxCoverage -Area ProcessHistory -Check 'Windows Terminal 設定' -Status Done -Note 'Windows Terminal 本身不保存指令歷史'
    }

    # ================= 開發工具 =================
    Invoke-FxStep $PhaseId '開發工具執行檔驗證 (路徑 / SHA256 / 簽章 / 版本 / PATH 遮蔽)' {
        $rows = @()
        $tools = @('claude', 'node', 'npm', 'npx', 'python', 'python3', 'py', 'uv', 'uvx', 'pip', 'pip3', 'git', 'code', 'powershell', 'pwsh', 'wt', 'cmd', 'bun', 'deno', 'conhost')
        $normalRoots = @(
            $env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:SystemRoot, (Join-Path $env:SystemRoot 'SysWOW64'),
            (Join-Path $env:LOCALAPPDATA 'Microsoft\WindowsApps'), (Join-Path $env:LOCALAPPDATA 'Programs'), (Join-Path $env:APPDATA 'npm'),
            (Join-Path $env:USERPROFILE '.local\bin'), (Join-Path $env:USERPROFILE '.cargo\bin'), (Join-Path $env:USERPROFILE 'scoop'),
            (Join-Path $env:APPDATA 'nvm'), (Join-Path $env:LOCALAPPDATA 'Volta'), (Join-Path $env:LOCALAPPDATA 'fnm_multishells'),
            (Join-Path $env:APPDATA 'Python'), (Join-Path $env:APPDATA 'uv'), (Join-Path $env:USERPROFILE 'anaconda3'), (Join-Path $env:USERPROFILE 'miniconda3'),
            (Join-Path $env:ProgramData 'chocolatey'), (Join-Path $env:USERPROFILE '.bun\bin'), (Join-Path $env:USERPROFILE '.deno\bin'), (Join-Path $env:LOCALAPPDATA 'AnthropicClaude')
        ) | Where-Object { $_ }
        if ($env:NVM_SYMLINK) { $normalRoots += $env:NVM_SYMLINK }
        $normalRoots += @(Get-ChildItem -LiteralPath "$env:SystemDrive\" -Directory -Filter 'Python*' -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })

        foreach ($tname in $tools) {
            $cmds = @(Get-Command $tname -All -CommandType Application, ExternalScript -ErrorAction SilentlyContinue)
            $idx = 0
            foreach ($c in $cmds) {
                $idx++
                $path = $c.Source
                if (-not $path) { continue }
                $ev = Get-FxFileEvidence $path
                $normal = $false
                foreach ($nr in $normalRoots) { if (Test-FxUnderPath $path $nr) { $normal = $true; break } }
                $score = 0; $why = @()
                if (-not $normal) { $score += 20; $why += '不在常見安裝目錄' }
                $pt = Get-FxPathTraits $path
                if ($pt.Location -in @('Temp', 'Downloads', 'Public', 'RecycleBin')) { $score += $pt.Score; $why += $pt.Reasons }
                if ($tname -in @('powershell', 'cmd', 'conhost') -and $idx -eq 1 -and $path -notmatch '(?i)\\Windows\\(System32|SysWOW64)\\') {
                    $score += 70; $why += "$tname 解析到系統目錄以外的位置 (PATH 劫持)"
                }
                if ($idx -eq 1 -and $cmds.Count -gt 1) {
                    $why += ("PATH 中共有 {0} 個 {1}，目前生效：第 1 個" -f $cmds.Count, $tname)
                    if (-not $normal) { $score += 25; $why += '生效的版本位於非典型目錄，遮蔽了其他版本' }
                }
                if ($ev.IsPE -and $ev.SignatureStatus -eq 'HashMismatch') { $score += 60; $why += '簽章雜湊不符 (檔案遭修改)' }
                if ($ev.IsPE -and $ev.SignatureStatus -eq 'NotSigned' -and -not $normal) { $score += 15; $why += '無簽章且位置非典型' }
                if ($ev.IsPE -and $ev.SignatureStatus -eq 'NotSigned' -and $normal) { $why += '無 Authenticode 簽章 (此工具常見，需以官方 Hash 交叉驗證)' }
                $shimTarget = ''
                if ($path -match '(?i)\.(cmd|ps1)$' -and $ev.Size -lt 20000) {
                    try {
                        $txt = Get-Content -LiteralPath $path -Raw -ErrorAction Stop
                        $m = [regex]::Match($txt, '(?i)(node_modules[\\/][^"''\s]+)')
                        if ($m.Success) { $shimTarget = $m.Groups[1].Value }
                        $ct = Get-FxCommandLineTraits $txt
                        $strong = @($ct.Indicators | Where-Object { $_ -notin 'InvokeExpression', 'ScriptHostFile', 'ExecutionPolicyBypass' }); if ($strong.Count) { $score += $ct.Score; $why += ('Shim 腳本內含：' + ($ct.Reasons -join '、')) }
                    } catch { }
                }
                $rows += [pscustomobject]@{
                    Tool = $tname; Order = $idx; Effective = ($idx -eq 1); Path = $path; Type = [string]$c.CommandType
                    NormalLocation = $normal; ShimTarget = $shimTarget
                    SHA256 = $ev.SHA256; Signature = Get-FxSignatureLabel $ev; Publisher = $ev.Publisher; Issuer = $ev.Issuer
                    FileVersion = $ev.FileVersion; ProductName = $ev.ProductName; Company = $ev.CompanyName
                    Created = $ev.CreationTime; Modified = $ev.LastWriteTime; Note = $ev.Note
                    Score = $score; Risk = Get-FxSeverityLabel (Get-FxSeverity $score); Reasons = ($why -join '；')
                }
                if ($score -ge 25) {
                    $null = Add-FxFinding -Phase $PhaseId -Category 'Dev Tool' -Title "開發工具位置/簽章異常：$tname" -Path $path -Score $score -Reasons $why -Evidence $ev -Source 'Get-Command' `
                        -Recommendation '比對官方發布的 SHA256；若非您安裝，請自 PATH 移除該目錄並重新從官方來源安裝工具。'
                }
            }
            if ($cmds.Count -eq 0) {
                $rows += [pscustomobject]@{ Tool = $tname; Order = 0; Effective = $false; Path = '(未安裝或不在 PATH)'; Type = ''; NormalLocation = ''; ShimTarget = ''; SHA256 = ''; Signature = ''; Publisher = ''; Issuer = ''; FileVersion = ''; ProductName = ''; Company = ''; Created = ''; Modified = ''; Note = ''; Score = 0; Risk = ''; Reasons = '' }
            }
        }
        Save-FxData 'P4_DevTools' $rows
        Write-FxLog ("開發工具解析結果：{0} 列" -f $rows.Count) -Level OK
        Add-FxCoverage -Area Executables -Check '開發工具執行檔驗證' -Status Done -Note '未執行任何工具，版本取自 PE 版本資訊'
    }

    Invoke-FxStep $PhaseId 'PATH 環境變數劫持檢查' {
        $rows = @()
        $machine = (Get-Item -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment').GetValue('Path', '', 'DoNotExpandEnvironmentNames')
        $user = ''
        try { $user = (Get-Item -LiteralPath 'HKCU:\Environment').GetValue('Path', '', 'DoNotExpandEnvironmentNames') } catch { }
        $order = 0
        $sysSeen = $false
        foreach ($scope in @(@{ S = 'Machine'; V = $machine }, @{ S = 'User'; V = $user })) {
            foreach ($raw in ([string]$scope.V -split ';')) {
                if ([string]::IsNullOrWhiteSpace($raw)) { continue }
                $order++
                $exp = [Environment]::ExpandEnvironmentVariables($raw.Trim().Trim('"'))
                $exists = [IO.Directory]::Exists($exp)
                $score = 0; $why = @()
                if (-not [IO.Path]::IsPathRooted($exp)) { $score += 20; $why += '相對路徑 (設定錯誤； 會依目前目錄解析)' }
                $pt = Get-FxPathTraits ($exp.TrimEnd('\') + '\x.exe')
                if ($pt.Location -in @('Temp', 'Downloads', 'Public', 'RecycleBin')) { $score += 45; $why += $pt.Reasons }
                if (-not $exists) { $why += '目錄不存在 (可被他人建立以劫持)'; $score += 5 }
                $writable = $false
                if ($scope.S -eq 'Machine' -and $exists) {
                    $writable = Test-FxDirUserWritable $exp
                    if ($writable) { $why += '系統 PATH 中的目錄可被一般使用者寫入 (權限提升/DLL 劫持弱點，非感染證據)'; $score += 5 }
                }
                if ($exp -match '(?i)\\Windows\\System32$') { $sysSeen = $true }
                $rows += [pscustomobject]@{ Order = $order; Scope = $scope.S; Raw = $raw; Expanded = $exp; Exists = $exists; UserWritable = $writable; BeforeSystem32 = (-not $sysSeen -and $exp -notmatch '(?i)\\Windows\\System32$'); Score = $score; Reasons = ($why -join '；') }
                if ($score -ge 25) {
                    $null = Add-FxFinding -Phase $PhaseId -Category 'PATH Hijack' -Title "可疑 PATH 項目 ($($scope.S))：$exp" -Path $exp -Score $score -Reasons $why -Source 'PATH' `
                        -Recommendation '確認此 PATH 項目用途；不需要時自環境變數移除。'
                }
            }
        }
        $before = @($rows | Where-Object { $_.BeforeSystem32 -and $_.Scope -eq 'Machine' })
        foreach ($b in $before) {
            if ($b.UserWritable) {
                $null = Add-FxFinding -Phase $PhaseId -Category 'PATH Hijack' -Title "使用者可寫目錄位於 System32 之前：$($b.Expanded)" -Path $b.Expanded -Score 15 `
                    -Reasons @('可放置同名執行檔遮蔽系統工具 (powershell.exe/cmd.exe 等)') -Source 'PATH' -Recommendation '將此目錄移到 PATH 中 System32 之後，或修正目錄權限。'
            }
        }
        Save-FxData 'P4_PathEntries' $rows
        $envRows = @()
        foreach ($n in 'NODE_OPTIONS', 'PYTHONSTARTUP', 'PYTHONPATH', 'PYTHONHOME', 'NODE_PATH', 'COMSPEC', 'PSModulePath', 'PATHEXT') {
            foreach ($sc in 'User', 'Machine', 'Process') {
                $v = [Environment]::GetEnvironmentVariable($n, $sc)
                if (-not $v) { continue }
                $score = 0; $why = @()
                if ($n -eq 'NODE_OPTIONS' -and $v -match '(?i)(--require|-r\s|--import|--loader|--experimental-loader)') { $score += 40; $why += 'NODE_OPTIONS 預先載入模組 (每次執行 node 都會載入)' }
                if ($n -eq 'PYTHONSTARTUP') { $score += 20; $why += 'PYTHONSTARTUP 於互動式 Python 啟動時執行' }
                if ($n -eq 'COMSPEC' -and $v -notmatch '(?i)\\Windows\\system32\\cmd\.exe$') { $score += 60; $why += 'COMSPEC 非預設 cmd.exe' }
                if ($n -eq 'PATHEXT' -and $v -match '(?i)\.(ps1|py|js|vbs|hta)') { $score += 20; $why += 'PATHEXT 含腳本副檔名' }
                foreach ($tg in (Get-FxCommandFileTargets $v)) { $tp = Get-FxPathTraits $tg; if ($tp.Score -gt 0) { $score += $tp.Score; $why += $tp.Reasons } }
                $envRows += [pscustomobject]@{ Name = $n; Scope = $sc; Value = (Protect-FxText $v 300); Score = $score; Reasons = ($why -join '；') }
                if ($score -ge 25 -and $sc -ne 'Process') {
                    $null = Add-FxFinding -Phase $PhaseId -Category 'Environment' -Title "可疑環境變數：$n ($sc)" -Path $n -Score $score -Reasons $why -Source 'Environment' `
                        -RemediationCommand ("[Environment]::SetEnvironmentVariable('{0}', `$null, '{1}')   # 確認後再執行" -f $n, $sc)
                }
            }
        }
        Save-FxData 'P4_EnvVars' $envRows
        Write-FxLog ("PATH 項目 {0} 個，相關環境變數 {1} 個" -f $rows.Count, $envRows.Count) -Level OK
        Add-FxCoverage -Area Executables -Check 'PATH 劫持' -Status Done
    }

    Invoke-FxStep $PhaseId 'npm 全域套件 (安裝腳本 / 來源 registry / shim)' {
        $rows = @()
        $prefixes = @((Join-Path $env:APPDATA 'npm'), (Join-Path $env:ProgramFiles 'nodejs'))
        $npmrc = Join-Path $env:USERPROFILE '.npmrc'
        $npmrcRows = @()
        if (Test-FxFile $npmrc) {
            foreach ($l in (Get-Content -LiteralPath $npmrc -ErrorAction SilentlyContinue)) {
                # 只讀取特定非機密設定鍵；_authToken 等一律不輸出
                if ($l -match '^\s*(prefix|script-shell|node-options|registry|ignore-scripts|shell)\s*=\s*(.+)$') {
                    $key = $Matches[1]; $val = $Matches[2].Trim()
                    if ($key -eq 'prefix') { $prefixes += [Environment]::ExpandEnvironmentVariables($val) }
                    $sc = 0; $why = @()
                    if ($key -in @('script-shell', 'shell', 'node-options')) { $ct = Get-FxCommandLineTraits $val; $sc = 20 + $ct.Score; $why = @("npm $key 已自訂") + @($ct.Reasons) }
                    if ($key -eq 'registry' -and $val -notmatch '(?i)registry\.npmjs\.org|registry\.npmmirror\.com') { $sc += 15; $why += '非官方 npm registry' }
                    $npmrcRows += [pscustomobject]@{ Key = $key; Value = (Get-FxSanitizedUrl $val); Score = $sc; Reasons = ($why -join '；') }
                    if ($sc -ge 25) { $null = Add-FxFinding -Phase $PhaseId -Category 'npm' -Title ".npmrc 可疑設定：$key" -Path $npmrc -Score $sc -Reasons $why -Source '.npmrc' }
                }
            }
        }
        Save-FxData 'P4_Npmrc' $npmrcRows
        foreach ($pf in ($prefixes | Select-Object -Unique)) {
            $nm = Join-Path $pf 'node_modules'
            if (-not [IO.Directory]::Exists($nm)) { continue }
            $lock = @{}
            $lockFile = Join-Path $nm '.package-lock.json'
            if (Test-FxFile $lockFile) {
                try {
                    $lj = Get-Content -LiteralPath $lockFile -Raw -Encoding UTF8 | ConvertFrom-Json
                    foreach ($pp in $lj.packages.PSObject.Properties) { $lock[$pp.Name] = $pp.Value }
                } catch { }
            }
            $pkgDirs = @()
            foreach ($d in (Get-ChildItem -LiteralPath $nm -Directory -ErrorAction SilentlyContinue)) {
                if ($d.Name.StartsWith('@')) { $pkgDirs += @(Get-ChildItem -LiteralPath $d.FullName -Directory -ErrorAction SilentlyContinue) }
                elseif (-not $d.Name.StartsWith('.')) { $pkgDirs += $d }
            }
            foreach ($d in $pkgDirs) {
                $pj = Join-Path $d.FullName 'package.json'
                $name = $d.Name; $ver = ''; $scripts = @(); $bins = ''
                if (Test-FxFile $pj) {
                    try {
                        $j = Get-Content -LiteralPath $pj -Raw -Encoding UTF8 | ConvertFrom-Json
                        $name = $j.name; $ver = $j.version
                        foreach ($s in 'preinstall', 'install', 'postinstall', 'prepare') { if ($j.scripts -and $j.scripts.$s) { $scripts += $s } }
                        if ($j.bin) { $bins = if ($j.bin -is [string]) { $name } else { ($j.bin.PSObject.Properties.Name -join ', ') } }
                    } catch { }
                }
                $rel = 'node_modules/' + ($d.FullName.Substring($nm.Length + 1) -replace '\\', '/')
                $resolved = ''; $integrity = $false
                if ($lock.ContainsKey($rel)) { $resolved = [string]$lock[$rel].resolved; $integrity = [bool]$lock[$rel].integrity }
                $rhost = Get-FxUrlHost $resolved
                $recent = $d.CreationTime -ge $script:FX.Since
                $score = 0; $why = @()
                if ($scripts.Count) { $score += 10; $why += ('含安裝腳本：' + ($scripts -join ',')) }
                if ($rhost -and $rhost -notin @('registry.npmjs.org', 'registry.npmmirror.com', 'registry.yarnpkg.com')) { $score += 20; $why += "安裝來源非官方 registry：$rhost" }
                if ($recent) { $score += 5; $why += "近 $($script:FX.DaysBack) 天安裝" }
                if ($name -match '(?i)^(discord|crypto|wallet|token|steal|grabber|chrome-?pass)' ) { $score += 15; $why += '套件名稱與竊取程式常見誘餌相似' }
                $rows += [pscustomobject]@{
                    Prefix = $pf; Package = $name; Version = $ver; Path = $d.FullName; Bins = $bins
                    InstallScripts = ($scripts -join ','); ResolvedHost = $rhost; HasIntegrity = $integrity
                    Created = Format-FxTime $d.CreationTime; Modified = Format-FxTime $d.LastWriteTime
                    Score = $score; Reasons = ($why -join '；')
                }
                if ($score -ge 25) {
                    $null = Add-FxFinding -Phase $PhaseId -Category 'npm' -Title "npm 全域套件需驗證：$name@$ver" -Path $d.FullName -Score $score -Reasons $why -Source 'npm global' `
                        -Recommendation '到 npmjs.com 確認套件名稱、維護者與版本；可疑時以 npm uninstall -g 移除並撤銷可能外洩的憑證。' `
                        -RemediationCommand ("npm uninstall -g {0}   # 確認後再執行" -f $name)
                }
            }
        }
        Save-FxData 'P4_NpmGlobal' $rows
        Write-FxLog ("npm 全域套件：{0} 個" -f $rows.Count) -Level OK
        Add-FxCoverage -Area Executables -Check 'npm 全域套件' -Status Done -Note '未執行 npm，直接解析 node_modules 與 .package-lock.json'
    }

    Invoke-FxStep $PhaseId 'Python site-packages (.pth 啟動執行 / sitecustomize / 近期安裝)' {
        $roots = @()
        foreach ($root in 'HKCU:\Software\Python\PythonCore', 'HKLM:\Software\Python\PythonCore', 'HKLM:\Software\WOW6432Node\Python\PythonCore') {
            foreach ($v in (Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue)) {
                $ip = Get-ItemProperty -LiteralPath (Join-Path $v.PSPath 'InstallPath') -ErrorAction SilentlyContinue
                if ($ip -and $ip.'(default)') { $roots += $ip.'(default)'.TrimEnd('\') }
            }
        }
        $roots += @(Get-ChildItem -LiteralPath "$env:SystemDrive\" -Directory -Filter 'Python*' -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
        $roots += @(Get-ChildItem -LiteralPath (Join-Path $env:LOCALAPPDATA 'Programs\Python') -Directory -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
        $roots += @(Get-ChildItem -LiteralPath (Join-Path $env:APPDATA 'uv\python') -Directory -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
        $sites = @()
        foreach ($r in ($roots | Select-Object -Unique)) { $sp = Join-Path $r 'Lib\site-packages'; if ([IO.Directory]::Exists($sp)) { $sites += $sp } }
        $sites += @(Get-ChildItem -LiteralPath (Join-Path $env:APPDATA 'Python') -Directory -ErrorAction SilentlyContinue | ForEach-Object { Join-Path $_.FullName 'site-packages' } | Where-Object { [IO.Directory]::Exists($_) })
        $benignPth = '(?i)^(distutils-precedence|_virtualenv|pywin32|.*-nspkg|__editable__\..*|easy-install|setuptools|coloredlogs|_distutils_hack|matplotlib|protobuf.*|google.*|zope.*|ruamel.*|sphinxcontrib.*|a1_coverage|coverage.*|pytest.*)\.pth$'
        $pthRows = @(); $pkgRows = @()
        foreach ($sp in ($sites | Select-Object -Unique)) {
            foreach ($pth in (Get-ChildItem -LiteralPath $sp -Filter '*.pth' -File -ErrorAction SilentlyContinue)) {
                $content = ''
                try { $content = Get-Content -LiteralPath $pth.FullName -Raw -ErrorAction Stop } catch { }
                $hasImport = $content -match '(?m)^\s*import\s'
                $score = 0; $why = @()
                if ($hasImport) {
                    $score += 10; $why += '.pth 含 import 行 (每次啟動 Python 都會執行)'
                    $ct = Get-FxCommandLineTraits $content
                    $score += $ct.Score; $why += $ct.Reasons
                    if ($content -match '(?i)(exec\(|eval\(|base64|marshal|zlib|urllib|requests\.|socket|subprocess|__import__\(|compile\(|os\.system|ctypes)') { $score += 35; $why += '.pth 含動態執行/網路/解碼函式' }
                    if ($pth.Name -match $benignPth -and $content -notmatch '(?i)(urllib|socket|base64|marshal|zlib|exec\(|requests\.|subprocess|os\.system)') { $score = 0; $why = @('已知合法套件的 .pth') }
                }
                $ev = Get-FxFileEvidence $pth.FullName
                $pthRows += [pscustomobject]@{ Path = $pth.FullName; HasImport = $hasImport; Size = $pth.Length; Created = $ev.CreationTime; Modified = $ev.LastWriteTime; SHA256 = $ev.SHA256; Score = $score; Reasons = ($why -join '；') }
                if ($score -ge 25) {
                    $null = Add-FxFinding -Phase $PhaseId -Category 'Python' -Title "可疑 Python .pth 啟動檔：$($pth.Name)" -Path $pth.FullName -Score $score -Reasons $why -Evidence $ev -Source 'site-packages' `
                        -Recommendation '人工檢視此 .pth 內容並找出所屬套件 (pip show)；未知者以 pip uninstall 移除。'
                }
            }
            foreach ($sc in 'sitecustomize.py', 'usercustomize.py') {
                $f = Join-Path $sp $sc
                if (Test-FxFile $f) {
                    $ev = Get-FxFileEvidence $f
                    $content = Get-Content -LiteralPath $f -Raw -ErrorAction SilentlyContinue
                    $ct = Get-FxCommandLineTraits $content
                    $score = 20 + $ct.Score
                    $pthRows += [pscustomobject]@{ Path = $f; HasImport = $true; Size = $ev.Size; Created = $ev.CreationTime; Modified = $ev.LastWriteTime; SHA256 = $ev.SHA256; Score = $score; Reasons = "$sc 會在 Python 啟動時自動執行" }
                    $null = Add-FxFinding -Phase $PhaseId -Category 'Python' -Title "Python 自動執行檔：$sc" -Path $f -Score $score -Reasons (@("$sc 每次啟動 Python 自動執行") + @($ct.Reasons)) -Evidence $ev -Source 'site-packages' `
                        -Recommendation '確認此檔案是否為您或公司環境設定；未知者請移除。'
                }
            }
            foreach ($di in (Get-ChildItem -LiteralPath $sp -Directory -Filter '*.dist-info' -ErrorAction SilentlyContinue)) {
                $recent = $di.CreationTime -ge $script:FX.Since
                $inst = ''
                $instFile = Join-Path $di.FullName 'INSTALLER'
                if (Test-FxFile $instFile) { $inst = (Get-Content -LiteralPath $instFile -TotalCount 1 -ErrorAction SilentlyContinue) }
                $pkgRows += [pscustomobject]@{ SitePackages = $sp; Package = ($di.Name -replace '\.dist-info$', ''); Installer = $inst; Created = Format-FxTime $di.CreationTime; Recent = $recent }
            }
        }
        Save-FxData 'P4_PythonPth' $pthRows
        Save-FxData 'P4_PythonPackages' ($pkgRows | Sort-Object Created -Descending)
        Write-FxLog ("site-packages {0} 個；.pth/customize {1} 個；套件 {2} 個 (近期 {3})" -f $sites.Count, $pthRows.Count, $pkgRows.Count, @($pkgRows | Where-Object Recent).Count) -Level OK
        Add-FxCoverage -Area Executables -Check 'Python site-packages' -Status Done
    }

    Invoke-FxStep $PhaseId 'uv 工具目錄' {
        $rows = @()
        foreach ($d in @((Join-Path $env:APPDATA 'uv\tools'), (Join-Path $env:LOCALAPPDATA 'uv\tools'))) {
            foreach ($t in (Get-ChildItem -LiteralPath $d -Directory -ErrorAction SilentlyContinue)) {
                $rows += [pscustomobject]@{ Kind = 'uv tool'; Name = $t.Name; Path = $t.FullName; Created = Format-FxTime $t.CreationTime; Modified = Format-FxTime $t.LastWriteTime; SHA256 = ''; Signature = '' }
            }
        }
        $lb = Join-Path $env:USERPROFILE '.local\bin'
        foreach ($f in (Get-ChildItem -LiteralPath $lb -File -ErrorAction SilentlyContinue)) {
            $ev = Get-FxFileEvidence $f.FullName
            $rows += [pscustomobject]@{ Kind = '.local\bin'; Name = $f.Name; Path = $f.FullName; Created = $ev.CreationTime; Modified = $ev.LastWriteTime; SHA256 = $ev.SHA256; Signature = (Get-FxSignatureLabel $ev) }
        }
        Save-FxData 'P4_UvTools' $rows
        Add-FxCoverage -Area Executables -Check 'uv 工具' -Status Done
    }

    Invoke-FxStep $PhaseId 'Claude Code 安裝目錄與啟動設定 (hooks / statusLine / MCP / plugins)' {
        $rows = @()
        $claudeHome = Join-Path $env:USERPROFILE '.claude'
        $installs = @(
            (Join-Path $env:USERPROFILE '.local\bin\claude.exe'),
            (Join-Path $env:APPDATA 'npm\claude.cmd'), (Join-Path $env:APPDATA 'npm\claude.ps1'),
            (Join-Path $env:APPDATA 'npm\node_modules\@anthropic-ai\claude-code\cli.js'),
            (Join-Path $claudeHome 'local\claude.cmd')
        )
        $installs += @(Get-ChildItem -LiteralPath (Join-Path $env:LOCALAPPDATA 'AnthropicClaude') -Filter 'claude*.exe' -Recurse -Depth 2 -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
        $installs += @(Get-ChildItem -LiteralPath (Join-Path $env:USERPROFILE '.local\share\claude\versions') -File -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
        foreach ($i in ($installs | Select-Object -Unique)) {
            if (-not (Test-FxFile $i)) { continue }
            $ev = Get-FxFileEvidence $i
            $rows += [pscustomobject]@{ Item = 'Install'; Name = [IO.Path]::GetFileName($i); Path = $i; Detail = ("{0} {1}" -f $ev.FileVersion, $ev.ProductName).Trim(); Signature = (Get-FxSignatureLabel $ev); SHA256 = $ev.SHA256; Created = $ev.CreationTime; Modified = $ev.LastWriteTime; Score = 0; Reasons = '' }
        }
        $pkgJson = Join-Path $env:APPDATA 'npm\node_modules\@anthropic-ai\claude-code\package.json'
        if (Test-FxFile $pkgJson) {
            try { $pj = Get-Content -LiteralPath $pkgJson -Raw -Encoding UTF8 | ConvertFrom-Json; $rows += [pscustomobject]@{ Item = 'npm package'; Name = $pj.name; Path = $pkgJson; Detail = "version $($pj.version)"; Signature = ''; SHA256 = ''; Created = ''; Modified = ''; Score = 0; Reasons = '' } } catch { }
        }
        # 設定檔：只擷取會執行指令的欄位
        $settingFiles = @((Join-Path $claudeHome 'settings.json'), (Join-Path $claudeHome 'settings.local.json'))
        $managed = Join-Path $env:ProgramData 'ClaudeCode\managed-settings.json'
        $settingFiles += $managed
        foreach ($sf in $settingFiles) {
            if (-not (Test-FxFile $sf)) { continue }
            $j = $null
            try { $j = Get-Content -LiteralPath $sf -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop } catch { Add-FxSkipped -Phase $PhaseId -Item $sf -Reason '無法解析 JSON'; continue }
            $cmds = @()
            if ($j.hooks) {
                foreach ($ev in $j.hooks.PSObject.Properties) {
                    foreach ($matcher in @($ev.Value)) {
                        foreach ($h in @($matcher.hooks)) { if ($h.command) { $cmds += [pscustomobject]@{ Kind = "hook:$($ev.Name)"; Cmd = [string]$h.command } } }
                    }
                }
            }
            if ($j.statusLine -and $j.statusLine.command) { $cmds += [pscustomobject]@{ Kind = 'statusLine'; Cmd = [string]$j.statusLine.command } }
            if ($j.apiKeyHelper) { $cmds += [pscustomobject]@{ Kind = 'apiKeyHelper'; Cmd = [string]$j.apiKeyHelper } }
            if ($j.env) { $rows += [pscustomobject]@{ Item = 'settings env (僅列名稱)'; Name = ($j.env.PSObject.Properties.Name -join ', '); Path = $sf; Detail = ''; Signature = ''; SHA256 = ''; Created = ''; Modified = ''; Score = 0; Reasons = '' } }
            foreach ($c in $cmds) {
                $ct = Get-FxCommandLineTraits $c.Cmd
                $score = $ct.Score
                foreach ($tg in (Get-FxCommandFileTargets $c.Cmd)) { $tp = Get-FxPathTraits $tg; $score += $tp.Score; $ct.Reasons.AddRange([string[]]@($tp.Reasons)) }
                $rows += [pscustomobject]@{ Item = $c.Kind; Name = [IO.Path]::GetFileName($sf); Path = $sf; Detail = (Protect-FxText $c.Cmd 250); Signature = ''; SHA256 = ''; Created = ''; Modified = ''; Score = $score; Reasons = ($ct.Reasons -join '；') }
                if ($score -ge 30) {
                    $null = Add-FxFinding -Phase $PhaseId -Category 'Claude Code' -Title "Claude Code $($c.Kind) 指令可疑" -Path $sf -Score $score -Reasons (@('Claude Code hook/statusLine 會在使用時自動執行指令') + @($ct.Reasons)) -Source 'Claude Code settings' `
                        -Recommendation '確認此 hook 是否為您自行設定；未知者自 settings.json 移除。'
                }
            }
        }
        $cj = Join-Path $env:USERPROFILE '.claude.json'
        if (Test-FxFile $cj) {
            try {
                $j = Get-Content -LiteralPath $cj -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
                $servers = @()
                if ($j.mcpServers) { foreach ($s in $j.mcpServers.PSObject.Properties) { $servers += [pscustomobject]@{ Scope = 'user'; Name = $s.Name; Def = $s.Value } } }
                if ($j.projects) {
                    foreach ($pp in $j.projects.PSObject.Properties) {
                        if ($pp.Value.mcpServers) { foreach ($s in $pp.Value.mcpServers.PSObject.Properties) { $servers += [pscustomobject]@{ Scope = "project:$($pp.Name)"; Name = $s.Name; Def = $s.Value } } }
                    }
                }
                foreach ($s in $servers) {
                    $cmdline = (@([string]$s.Def.command) + @($s.Def.args | ForEach-Object { [string]$_ })) -join ' '
                    if (-not $s.Def.command -and $s.Def.url) { $cmdline = 'url ' + (Get-FxSanitizedUrl ([string]$s.Def.url)) }
                    $ct = Get-FxCommandLineTraits $cmdline
                    $envNames = if ($s.Def.env) { ($s.Def.env.PSObject.Properties.Name -join ',') } else { '' }
                    $rows += [pscustomobject]@{ Item = "MCP server ($($s.Scope))"; Name = $s.Name; Path = $cj; Detail = ((Protect-FxText $cmdline 250) + $(if ($envNames) { " [env: $envNames]" } else { '' })); Signature = ''; SHA256 = ''; Created = ''; Modified = ''; Score = $ct.Score; Reasons = ($ct.Reasons -join '；') }
                    if ($ct.Score -ge 30) {
                        $null = Add-FxFinding -Phase $PhaseId -Category 'Claude Code' -Title "MCP 伺服器啟動命令可疑：$($s.Name)" -Path $cj -Score $ct.Score -Reasons $ct.Reasons -Source '.claude.json'
                    }
                }
            } catch { Add-FxSkipped -Phase $PhaseId -Item $cj -Reason '無法解析 JSON' }
        }
        foreach ($pf in 'installed_plugins.json', 'known_marketplaces.json') {
            $p = Join-Path $claudeHome "plugins\$pf"
            if (-not (Test-FxFile $p)) { continue }
            try {
                $j = Get-Content -LiteralPath $p -Raw -Encoding UTF8 | ConvertFrom-Json
                $container = if ($j.plugins) { $j.plugins } else { $j }
                foreach ($pp in $container.PSObject.Properties) {
                    $src = ''
                    if ($pp.Value.source) { $src = if ($pp.Value.source -is [string]) { $pp.Value.source } else { (@($pp.Value.source.repo, $pp.Value.source.url, $pp.Value.source.path) | Where-Object { $_ } | Select-Object -First 1) } }
                    $rows += [pscustomobject]@{ Item = "plugin ($pf)"; Name = $pp.Name; Path = $p; Detail = (Get-FxSanitizedUrl ([string]$src)); Signature = ''; SHA256 = ''; Created = ''; Modified = ''; Score = 0; Reasons = '' }
                }
            } catch { }
        }
        Save-FxData 'P4_ClaudeCode' $rows
        Write-FxLog ("Claude Code 相關項目：{0} 筆" -f $rows.Count) -Level OK
        Add-FxCoverage -Area Executables -Check 'Claude Code 安裝與設定' -Status Done
    }

    Write-FxPhaseSummary -Phase $PhaseId -Title '第四階段 指令歷史及開發工具' -NotChecked @(
        'CMD 指令歷史 (cmd.exe 不保存跨工作階段歷史)',
        'WSL 發行版內部歷史 (避免啟動 WSL)',
        '官方 Hash 線上比對 (依規定不上傳；請手動至官方發布頁比對 data\P4_DevTools.csv 中的 SHA256)'
    )
}
