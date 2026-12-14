# =====================================================================
#  報告：整合分析、資訊外洩風險評估、產生鑑識報告 (Markdown + HTML)
# =====================================================================

$script:Doc = New-Object System.Collections.Generic.List[object]
function Add-DocH { param([int]$Level, [string]$Text) $script:Doc.Add(@{ T = 'h'; L = $Level; X = $Text }) }
function Add-DocP { param([string]$Text) $script:Doc.Add(@{ T = 'p'; X = $Text }) }
function Add-DocNote { param([string]$Text) $script:Doc.Add(@{ T = 'note'; X = $Text }) }
function Add-DocCode { param([string]$Text) $script:Doc.Add(@{ T = 'code'; X = $Text }) }
function Add-DocList { param([string[]]$Items, [switch]$Ordered) if ($Items -and $Items.Count) { $script:Doc.Add(@{ T = 'list'; O = [bool]$Ordered; I = @($Items) }) } }
function Add-DocTable {
    param([string[]]$Headers, $Rows, [string]$Empty = '(無)')
    $r = @($Rows | Where-Object { $null -ne $_ })
    if ($r.Count -eq 0) { Add-DocP "_$($Empty)_"; return }
    $script:Doc.Add(@{ T = 'table'; H = $Headers; R = $r })
}

function ConvertTo-FxDate {
    param([string]$Text)
    if (-not $Text) { return $null }
    try { return [datetime]::ParseExact($Text.Substring(0, [Math]::Min(19, $Text.Length)), 'yyyy-MM-dd HH:mm:ss', $null) } catch { }
    try { return [datetime]::ParseExact($Text.Substring(0, 10), 'yyyy-MM-dd', $null) } catch { }
    return $null
}

function Get-FxShort { param([string]$Text, [int]$Len = 120) if (-not $Text) { return '' }; if ($Text.Length -le $Len) { return $Text }; return $Text.Substring(0, $Len) + '…' }

# ---------------------------------------------------------------------
# 判斷邏輯
# ---------------------------------------------------------------------
function Get-FxEvidenceClass {
    param($Finding)
    switch -Regex ($Finding.Category) {
        '^(Registry Run Keys|Startup Folder|Services|Scheduled Tasks|WMI|PowerShell Profile|Winlogon|IFEO|COM Hijack|AppInit_DLLs|BootExecute|Active Setup|Command Processor AutoRun|Logon Script|Windows Load/Run|Drivers|Autoruns|Service Install|Scheduled Task Event|Screensaver|Browser Extension|BITS Job)$' { return 'Persistence' }
        '^(Suspicious File|IOC File|Download Source)$' { return 'Files' }
        '^(Command History|PowerShell Execution|Process Execution|Running Process|Recent Files|Sysmon Process|Sysmon Behavior|Sysmon Network|Terminal Profile)$' { return 'Execution' }
        '^(Network Connection|DNS Cache|Proxy)$' { return 'Network' }
        '^(Defender|Defender Exclusion|Anti-Forensics|Defense Evasion|Hosts File)$' { return 'Evasion' }
        '^(Defender Detection)$' { return 'Detection' }
        '^(Correlated)$' { return 'Correlated' }
        '^(PATH Hijack|Environment|Risky Behavior)$' { return 'Hardening' }
        default { return 'DevEnv' }
    }
}

function Get-FxVerdict {
    $F = @($script:FX.Findings | ForEach-Object { $_ })
    $defStealer = @($F | Where-Object { $_.Category -eq 'Defender Detection' -and $_.Extra.Stealer })
    $defOther = @($F | Where-Object { $_.Category -eq 'Defender Detection' -and -not $_.Extra.Stealer })
    $crit = @($F | Where-Object { (Get-FxSeverityRank $_.Severity) -ge 5 -and $_.Category -ne 'Defender Detection' })
    $high = @($F | Where-Object { (Get-FxSeverityRank $_.Severity) -ge 4 })
    $med = @($F | Where-Object { (Get-FxSeverityRank $_.Severity) -eq 3 })
    $highClasses = @($high | ForEach-Object { Get-FxEvidenceClass $_ } | Where-Object { $_ -ne 'Hardening' } | Select-Object -Unique)
    $correlated = @($F | Where-Object { $_.Category -eq 'Correlated' })

    $cov = @($script:FX.Coverage | Where-Object { $_.Status -ne 'NotApplicable' })
    $done = @($cov | Where-Object { $_.Status -eq 'Done' }).Count
    $partial = @($cov | Where-Object { $_.Status -eq 'Partial' }).Count
    $covRatio = if ($cov.Count) { ($done + 0.5 * $partial) / $cov.Count } else { 0 }
    $hasDeepTelemetry = ($script:FX.Data['P6_SysmonExec'] -is [hashtable]) -or @($script:FX.Coverage | Where-Object { $_.Check -like 'Security 4688*' -and $_.Status -eq 'Done' }).Count -gt 0

    $basis = New-Object System.Collections.Generic.List[string]
    $verdict = ''; $level = 0
    if ($defStealer.Count -gt 0) {
        $verdict = '發現已確認的惡意程式'; $level = 5
        $basis.Add(("Microsoft Defender 已偵測到資訊竊取/遠控家族：{0}" -f (($defStealer | ForEach-Object { $_.Extra.ThreatName }) -join '、')))
    } elseif ($crit.Count -gt 0 -or $highClasses.Count -ge 2 -or $correlated.Count -gt 0) {
        $verdict = '發現高度疑似資訊竊取型惡意程式'; $level = 4
        if ($crit.Count) { $basis.Add("嚴重等級項目 $($crit.Count) 個") }
        if ($highClasses.Count -ge 2) { $basis.Add("高風險項目分布於 $($highClasses.Count) 類獨立證據：$($highClasses -join '、')") }
        if ($correlated.Count) { $basis.Add("交叉分析中有 $($correlated.Count) 個項目具 3 項以上獨立證據") }
    } elseif ($high.Count -gt 0 -or $med.Count -ge 2 -or $defOther.Count -gt 0) {
        $verdict = '發現可疑活動，需要進一步調查'; $level = 3
        if ($high.Count) { $basis.Add("高風險項目 $($high.Count) 個 (僅單一類別證據：$($highClasses -join '、'))") }
        if ($med.Count) { $basis.Add("中風險項目 $($med.Count) 個") }
        if ($defOther.Count) { $basis.Add("Defender 偵測到非竊取家族威脅 $($defOther.Count) 筆") }
    } elseif ($covRatio -lt 0.6) {
        $verdict = '證據不足，無法判斷'; $level = 1
        $basis.Add(("檢查完整度僅 {0:P0}，多項關鍵檢查被略過" -f $covRatio))
    } else {
        $verdict = '未發現明顯感染證據'; $level = 2
        $basis.Add('各階段未發現中/高風險指標')
        if ($med.Count -eq 1) { $basis.Add('僅 1 個中風險項目，單獨不足以構成感染證據') }
    }
    $conf = if ($level -eq 5) { '高' } elseif ($covRatio -ge 0.85 -and $hasDeepTelemetry) { '高' } elseif ($covRatio -ge 0.6) { '中' } else { '低' }
    if (-not $hasDeepTelemetry -and $level -in 2, 3) { $basis.Add('缺少 Sysmon / 程序建立稽核等歷史遙測，無法排除已自我清除的短暫感染') }
    return [pscustomobject]@{
        Verdict = $verdict; Level = $level; Confidence = $conf; Basis = $basis; CoverageRatio = $covRatio
        Critical = $crit.Count; High = $high.Count; Medium = $med.Count; HighClasses = $highClasses; DeepTelemetry = $hasDeepTelemetry
    }
}

function Get-FxCredentialExposure {
    param($Verdict)
    $stores = @()
    foreach ($s in $script:FX.Indicators.credentialStores) {
        $p = [Environment]::ExpandEnvironmentVariables($s.path)
        $exists = (Test-Path -LiteralPath $p)
        $stores += [pscustomobject]@{ Category = $s.category; Name = $s.name; Path = $p; Exists = $exists }
    }
    # 瀏覽器錢包/密碼管理器擴充功能 (只檢查目錄是否存在)
    $extHits = @()
    foreach ($b in @("$env:LOCALAPPDATA\Google\Chrome\User Data", "$env:LOCALAPPDATA\Microsoft\Edge\User Data", "$env:LOCALAPPDATA\BraveSoftware\Brave-Browser\User Data")) {
        foreach ($prof in (Get-ChildItem -LiteralPath $b -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq 'Default' -or $_.Name -like 'Profile *' })) {
            foreach ($id in $script:FX.Indicators.walletExtensionIds.PSObject.Properties) {
                if ([IO.Directory]::Exists((Join-Path $prof.FullName "Local Extension Settings\$($id.Name)"))) { $extHits += "$($id.Value) ($(Split-Path $b -Parent | Split-Path -Leaf)/$($prof.Name))" }
            }
        }
    }
    $envNames = @()
    foreach ($sc in 'User', 'Machine') {
        $vars = [Environment]::GetEnvironmentVariables($sc)
        foreach ($k in $vars.Keys) { if ($k -match '(?i)(api_?key|token|secret|password|passwd|credential|access_?key|private_?key)') { $envNames += "$k ($sc)" } }
    }
    $script:FX.Data['CredStores'] = $stores
    Save-FxData 'R_CredentialStores' $stores

    # Sysmon 可疑存取線索：使用者目錄程式在憑證儲存位置建立/刪除檔案
    $sysmonHits = @{}
    foreach ($r in @($script:FX.Data['P6_Sysmon_Other'])) {
        if (-not $r) { continue }
        foreach ($s in ($stores | Where-Object Exists)) {
            if ($r.Target -and $r.Target.StartsWith($s.Path, [StringComparison]::OrdinalIgnoreCase) -and (Get-FxPathTraits $r.Image).Score -ge 20) { $sysmonHits[$s.Category] = $true }
        }
    }
    $map = [ordered]@{
        '瀏覽器帳號 (已儲存密碼)' = @('Browser', 'PasswordManager')
        'Cookies / 登入 Session' = @('Browser')
        'Discord / Telegram' = @('Messaging')
        'GitHub' = @('GitHub')
        'SSH' = @('SSH')
        'API Keys' = @('DevEnv', 'Cloud')
        '開發環境憑證' = @('DevEnv', 'Cloud', 'GitHub')
        '加密貨幣錢包' = @('Wallet')
        'Windows Credential Manager' = @('CredentialManager')
    }
    $rows = @()
    foreach ($k in $map.Keys) {
        $cats = $map[$k]
        $present = @($stores | Where-Object { $_.Exists -and $cats -contains $_.Category })
        $presentNames = @($present | ForEach-Object { $_.Name })
        if ($k -eq '加密貨幣錢包' -and $extHits.Count) { $presentNames += $extHits }
        if ($k -eq 'API Keys' -and $envNames.Count) { $presentNames += ("環境變數名稱：" + (($envNames | Select-Object -First 8) -join ', ')) }
        $clue = [bool]($cats | Where-Object { $sysmonHits.ContainsKey($_) })
        $status = ''
        $why = ''
        if ($clue) { $status = '發現可疑存取線索'; $why = 'Sysmon 顯示使用者目錄程式在此類資料位置有檔案活動' }
        elseif ($Verdict.Level -ge 4) {
            if ($presentNames.Count) { $status = '存在暴露風險'; $why = '判定為高度疑似/已確認感染，且本機存在此類資料；資訊竊取程式通常會全面蒐集' }
            else { $status = '未發現證據'; $why = '本機未發現此類資料儲存位置' }
        } elseif ($Verdict.Level -eq 3) {
            if ($presentNames.Count) { $status = '存在暴露風險'; $why = '發現可疑活動且本機存在此類資料 (尚無存取證據)' } else { $status = '未發現證據'; $why = '本機未發現此類資料' }
        } elseif ($Verdict.Level -eq 1) {
            $status = '無法判斷'; $why = '檢查完整度不足'
        } else {
            $status = '未發現證據'; $why = $(if ($presentNames.Count) { '資料存在，但無感染或存取跡象' } else { '本機未發現此類資料' })
        }
        $rows += [pscustomobject]@{ Item = $k; Status = $status; Present = $(if ($presentNames.Count) { ($presentNames -join '、') } else { '未發現' }); Basis = $why }
    }
    return $rows
}

# ---------------------------------------------------------------------
# 時間軸
# ---------------------------------------------------------------------
function Get-FxTimeline {
    $ev = New-Object System.Collections.Generic.List[object]
    $add = { param($t, $e, $obj, $dom, $judge, $sev) $d = ConvertTo-FxDate $t; if ($d) { $ev.Add([pscustomobject]@{ Time = $d; Event = $e; Object = $obj; Domain = $dom; Judgement = $judge; Sev = $sev }) } }
    foreach ($f in $script:FX.Findings) {
        if ((Get-FxSeverityRank $f.Severity) -lt 3) { continue }
        $lab = Get-FxSeverityLabel $f.Severity
        if ($f.Created) { & $add $f.Created "檔案建立 ($($f.Category))" $f.Path '' ("{0}：{1}" -f $lab, (Get-FxShort $f.Title 60)) $f.Severity }
        if ($f.Modified -and $f.Modified -ne $f.Created) { & $add $f.Modified "檔案修改 ($($f.Category))" $f.Path '' ("{0}：{1}" -f $lab, (Get-FxShort $f.Title 60)) $f.Severity }
        if ($f.Extra -and $f.Extra.DetectionTime) { & $add $f.Extra.DetectionTime "事件紀錄 ($($f.Source))" $(if ($f.Path) { $f.Path } else { $f.Title }) ([string]$f.Extra.Domains) ("{0}：{1}" -f $lab, (Get-FxShort $f.Title 60)) $f.Severity }
        if ($f.Extra -and $f.Extra.LastRun) { & $add $f.Extra.LastRun "程式執行 ($($f.Source))" $f.Path '' ("{0}：{1}" -f $lab, (Get-FxShort $f.Title 60)) $f.Severity }
        if ($f.Extra -and $f.Extra.Opened) { & $add $f.Extra.Opened "開啟檔案 ($($f.Source))" $f.Path '' ("{0}：{1}" -f $lab, (Get-FxShort $f.Title 60)) $f.Severity }
        if ($f.Extra -and $f.Extra.ProcessStart) { & $add $f.Extra.ProcessStart '程序啟動 (目前仍在執行)' $f.Path '' ("{0}：{1}" -f $lab, (Get-FxShort $f.Title 60)) $f.Severity }
        if ($f.Extra -and $f.Extra.DownloadTime) { & $add $f.Extra.DownloadTime '瀏覽器下載' $f.Path (Get-FxUrlHost ([string]$f.Extra.SourceUrl)) ("{0}：可疑下載" -f $lab) $f.Severity }
    }
    foreach ($r in @($script:FX.Data['P3_WindowActivity'])) { if ($r -and $r.IsExecutable) { & $add $r.Time "時間窗內檔案$($r.Event)" $r.Path '' "與可疑項目同時段 (錨點 $($r.Anchors))" 'Low' } }
    foreach ($r in @($script:FX.Data['P3_BrowserDownloads'])) {
        if (-not $r -or $r.FileName -notmatch '(?i)\.(exe|msi|zip|rar|7z|iso|js|hta|bat|cmd|ps1|vbs|lnk|scr|dll)$') { continue }
        $d = ConvertTo-FxDate $r.DownloadTime
        if ($d -and $d -ge $script:FX.Since) { & $add $r.DownloadTime "下載 ($($r.Browser))" $r.TargetPath $r.SourceDomain '下載執行檔/壓縮檔' 'Info' }
    }
    foreach ($r in @($script:FX.Data['P3_MOTW'])) {
        if (-not $r -or -not $r.IsExecutable -or -not $r.HasMotw) { continue }
        $d = ConvertTo-FxDate $r.Created
        if ($d -and $d -ge $script:FX.Since) { & $add $r.Created '下載落地 (MOTW)' $r.Path $r.HostDomain "ZoneId=$($r.ZoneId)" 'Info' }
    }
    foreach ($r in @($script:FX.Data['P3_InstalledPrograms'])) { if ($r -and $r.Recent) { & $add $r.InstallDate '軟體安裝' ("{0} {1}" -f $r.DisplayName, $r.Version) '' ("發行者：{0}" -f $r.Publisher) 'Info' } }
    foreach ($r in @($script:FX.Data['P3_PackageManagers'])) { $d = ConvertTo-FxDate $r.Time; if ($r -and $d -and $d -ge $script:FX.Since) { & $add $r.Time "套件管理員 ($($r.Source))" $r.Name '' (Get-FxShort $r.Detail 80) 'Info' } }
    foreach ($src in 'P7_UserAssist', 'P7_BAM') {
        foreach ($r in @($script:FX.Data[$src])) {
            if (-not $r -or $r.Score -lt 10 -or $r.Score -ge 30 -or -not $r.Path) { continue }
            $d = ConvertTo-FxDate $r.LastRun
            if ($d -and $d -ge $script:FX.Since) { & $add $r.LastRun ("程式執行 ({0})" -f ($src -replace '^P7_', '')) $r.Path '' (Get-FxShort $r.Reasons 80) 'Low' }
        }
    }
    foreach ($r in @($script:FX.Data['P7_RecentItems'])) {
        if (-not $r -or $r.Score -lt 10 -or $r.Score -ge 30) { continue }
        $d = ConvertTo-FxDate $r.Opened
        if ($d -and $d -ge $script:FX.Since) { & $add $r.Opened ("開啟檔案 ({0})" -f $r.Source) $r.Target '' (Get-FxShort $r.Reasons 80) 'Low' }
    }
    foreach ($r in @($script:FX.Data['P5_DefenderDetections'])) { if ($r) { & $add $r.DetectionTime 'Defender 偵測' $r.AffectedResources '' ("{0} ({1})" -f $r.ThreatName, $r.Status) $(if ($r.IsStealerFamily) { 'Critical' } else { 'High' }) } }
    return @($ev | Sort-Object Time)
}

# ---------------------------------------------------------------------
# 報告產生
# ---------------------------------------------------------------------
function Build-FxReport {
    $script:Doc.Clear()
    $FX = $script:FX
    $FX.EndTime = Get-Date
    $si = $FX.Data['SystemInfo']
    if (-not $si) { $si = Get-FxSystemInfo }
    $V = Get-FxVerdict
    $script:FX.Data['Verdict'] = $V
    $F = @($FX.Findings | Sort-Object { - (Get-FxSeverityRank $_.Severity) }, { - $_.Score })
    $sevRows = { param($list) foreach ($f in $list) { , @($f.Id, (Get-FxShort $f.Path 90), $f.Created, $f.Modified, $(if ($f.SHA256) { $f.SHA256 } else { '-' }), $(if ($f.Signature) { $f.Signature } else { '-' }), (Get-FxShort $f.Reasons 220), (Get-FxSeverityLabel $f.Severity)) } }

    Add-DocH 1 'Windows 11 Infostealer Forensics Report'
    Add-DocNote ("唯讀鑑識報告 — 產生時間 {0} ({1})。本工具未刪除、修改、隔離任何檔案，未停止任何服務，未修改登錄 (Sysinternals EULA 除外，且僅於使用者明確同意時)。" -f (Format-FxTime $FX.EndTime), $si.UtcOffset)

    # 1. 基本環境
    Add-DocH 2 '1. 基本環境'
    Add-DocTable @('項目', '內容') @(
        , @('電腦名稱', $si.ComputerName)
        , @('Windows 版本', ("{0} {1}" -f $si.OSCaption, $si.DisplayVersion))
        , @('Build Number', $si.Build)
        , @('架構 / 安裝日期 / 上次開機', ("{0} / {1} / {2}" -f $si.Architecture, $si.InstallDate, $si.LastBoot))
        , @('執行帳號 / 使用者權限', ("{0} / {1}" -f $si.UserName, $(if ($si.IsAdmin) { '系統管理員 (已提權)' } else { '一般使用者 (未提權)' })))
        , @('調查時間', ("{0} ~ {1}" -f (Format-FxTime $FX.StartTime), (Format-FxTime $FX.EndTime)))
        , @('時區', ("{0} ({1}, {2})；報告中所有時間皆為當地時間" -f $si.TimeZoneId, $si.TimeZoneName, $si.UtcOffset))
        , @('事件查詢範圍', ("近 {0} 天 (自 {1})，每項查詢最多 {2} 筆" -f $FX.DaysBack, (Format-FxTime $FX.Since), $FX.MaxEvents))
        , @('PowerShell', $si.PSVersion)
    )
    Add-DocP '**檢查範圍：** 開機持久化 (Registry/Startup/Services/Tasks/WMI/Profiles/IFEO/COM/Winlogon)、使用者目錄可疑檔案、時間軸與下載來源、指令歷史、開發工具與套件、Defender 與事件紀錄、執行痕跡 (UserAssist/BAM/Recent/Jump Lists)、執行中程序與 TCP 連線、DNS 快取、hosts、Proxy、瀏覽器擴充功能、BITS 工作、Sysinternals (Autoruns/Sigcheck/Sysmon) 交叉驗證。'
    Add-DocP '**未能檢查的項目：**'
    Add-DocList @($FX.Skipped | ForEach-Object { "[{0}] {1} — {2}" -f $_.Phase, $_.Item, $_.Reason })
    if ($FX.Errors.Count) { Add-DocP ("**執行錯誤：** {0} 項 (詳見附錄)" -f $FX.Errors.Count) }

    # 2. 最終判斷
    Add-DocH 2 '2. 最終判斷'
    Add-DocP ("**判斷結果：{0}**" -f $V.Verdict)
    Add-DocP ("**信心程度：** {0} (檢查完整度 {1:P0}；歷史遙測：{2})" -f $V.Confidence, $V.CoverageRatio, $(if ($V.DeepTelemetry) { '有' } else { '缺少 Sysmon/4688' }))
    Add-DocP '**判斷依據：**'
    Add-DocList @($V.Basis)
    Add-DocP '**主要證據 (前 10 項)：**'
    Add-DocList @($F | Where-Object { (Get-FxSeverityRank $_.Severity) -ge 3 } | Select-Object -First 10 | ForEach-Object { "[{0}] {1} {2} — {3}" -f (Get-FxSeverityLabel $_.Severity), $_.Id, $_.Title, (Get-FxShort $_.Reasons 160) })
    if (-not @($F | Where-Object { (Get-FxSeverityRank $_.Severity) -ge 3 }).Count) { Add-DocP '_無中/高風險證據。_' }
    Add-DocP '**調查限制：**'
    $lim = @('依規定未讀取瀏覽器密碼/Cookie 資料庫與 Credential Manager 內容，無法直接確認憑證是否被讀取。',
        '未上傳任何雜湊或檔案至線上服務 (VirusTotal 等)，簽章與雜湊需自行至官方發布頁比對。',
        '無簽章不等於惡意；有效簽章不等於安全。所有分數為啟發式評估。')
    if (-not $FX.IsAdmin) { $lim += '未以系統管理員執行：Security 記錄、WMI 訂閱、Defender 排除清單、Sysmon 事件、BAM、其他帳號的程序路徑與 BITS 工作等可能無法讀取。' }
    $lim += '執行中程序、TCP 連線與 DNS 快取只是執行當下的快照；已結束的惡意程序不會出現在其中。'
    $psLog = $null; try { $psLog = Get-WinEvent -ListLog 'Microsoft-Windows-PowerShell/Operational' -ErrorAction Stop } catch { }
    if ($psLog) { $lim += ('PowerShell/Operational 記錄為 {0:N0} MB {1} 模式；本工具自己的腳本也會被記錄為 4104 事件，重複執行會覆蓋最舊的事件。4104 中繼資料已保存於 data\P5_PowerShellEvents.csv，請避免短時間內反覆執行。' -f ($psLog.MaximumSizeInBytes / 1MB), $psLog.LogMode) }
    if (-not $V.DeepTelemetry) { $lim += '缺少 Sysmon 歷史遙測資料與程序建立稽核 (4688)，無法完整重建過去的程序執行與網路連線。' }
    Add-DocList $lim

    # 3. 可疑項目清單
    Add-DocH 2 '3. 可疑項目清單'
    $main = @($F | Where-Object { (Get-FxSeverityRank $_.Severity) -ge 3 })
    Add-DocTable @('ID', '路徑', '建立時間', '修改時間', 'SHA256', '簽章', '可疑原因', '風險') @(& $sevRows $main) '未發現中風險以上項目'
    $low = @($F | Where-Object { $_.Severity -eq 'Low' })
    if ($low.Count) { Add-DocP ("另有 {0} 個低風險項目列於附錄 A。" -f $low.Count) }

    # 4. 持久化機制分析
    Add-DocH 2 '4. 持久化機制分析'
    $persist = [ordered]@{
        'Registry Run Keys' = @('P1_RegistryRun'); 'Startup 資料夾' = @('P1_StartupFolder'); 'Services' = @('P1_Services'); 'Scheduled Tasks' = @('P1_ScheduledTasks')
        'WMI 永久事件訂閱' = @('P1_WMI'); 'PowerShell Profiles' = @('P1_PSProfiles')
        '其他 (Winlogon/IFEO/COM/AppInit/BootExecute/Active Setup/驅動程式)' = @('P1_WinlogonAndOthers', 'P1_IFEO', 'P1_COM', 'P1_ActiveSetup', 'P1_Drivers')
    }
    foreach ($k in $persist.Keys) {
        Add-DocH 3 $k
        $rows = @(); foreach ($dk in $persist[$k]) { $rows += @($FX.Data[$dk] | Where-Object { $_ }) }
        $cov = @($FX.Coverage | Where-Object { $_.Area -eq 'Persistence' -and ($persist[$k] | ForEach-Object { $_ }) })
        $skipped = @($FX.Skipped | Where-Object { $_.Item -like "*$($k.Split(' ')[0])*" })
        $flag = @($rows | Where-Object { $_.Score -ge 25 })
        if ($skipped.Count -and $rows.Count -eq 0) { Add-DocP ("**判斷：未能檢查** — {0}" -f $skipped[0].Reason); continue }
        $judge = if (@($flag | Where-Object { $_.Score -ge 50 }).Count) { '發現高風險項目' } elseif ($flag.Count) { '發現需驗證項目' } else { '未發現可疑項目' }
        $nonMs = @($rows | Where-Object { $_.PSObject.Properties['Publisher'] -and $_.Publisher -notmatch '^Microsoft' })
        Add-DocP ("**判斷：{0}** — 共 {1} 項；非 Microsoft 發行 {2} 項；分數 ≥25 的項目 {3} 項。判斷依據：路徑位置、命令列特徵 (編碼/隱藏/下載/腳本直譯器)、Authenticode 簽章、名稱仿冒與檔案存在性。" -f $judge, $rows.Count, $nonMs.Count, $flag.Count)
        $show = if ($k -in @('Registry Run Keys', 'Startup 資料夾', 'PowerShell Profiles')) { $rows } else { $flag }
        if ($k -eq 'WMI 永久事件訂閱') {
            Add-DocTable @('類型', '名稱', '類別', '內容', '分數') @($rows | ForEach-Object { , @($_.Type, $_.Name, $_.Class, (Get-FxShort $_.Detail 150), $_.Score) })
        } elseif ($k -eq 'PowerShell Profiles') {
            Add-DocTable @('路徑', '建立', '修改', 'SHA256', '指標', '分數') @($rows | ForEach-Object { , @($_.Path, $_.Created, $_.Modified, $_.SHA256, $_.Indicators, $_.Score) }) '沒有 PowerShell Profile'
        } else {
            Add-DocTable @('項目', '來源', '執行檔', '簽章', '建立', '風險', '依據') @($show | Sort-Object Score -Descending | Select-Object -First 40 | ForEach-Object { , @((Get-FxShort $_.Entry 60), (Get-FxShort $_.Source 50), (Get-FxShort $_.ImagePath 90), (Get-FxShort $_.Signature 50), $_.Created, $_.Risk, $(if ($_.Reasons) { Get-FxShort $_.Reasons 180 } else { '有效簽章 / 系統位置' })) }) '無需列出的項目'
        }
    }
    $defExcl = @($FX.Data['P5_DefenderExclusions'] | Where-Object { $_ })
    Add-DocH 3 'Defender 排除項目'
    if (@($FX.Skipped | Where-Object { $_.Item -like 'Defender 排除*' }).Count) { Add-DocP '**判斷：未能檢查** — 需要系統管理員權限。' }
    else { Add-DocTable @('類型', '值', '分數') @($defExcl | ForEach-Object { , @($_.Type, $_.Value, $_.Score) }) '無排除項目' }
    Add-DocH 3 '瀏覽器擴充功能'
    $ext = @($FX.Data['P7_BrowserExtensions'] | Where-Object { $_ })
    $extPol = @($FX.Data['P7_ExtensionPolicies'] | Where-Object { $_ })
    if (-not $FX.PhaseSummaries.Contains('P7')) { Add-DocP '**判斷：未檢查** — 未執行第七階段。' }
    else {
        $extFlag = @($ext | Where-Object { $_.Score -ge 25 })
        $polFlag = @($extPol | Where-Object { $_.Score -ge 25 })
        $judge = if (@($extFlag + $polFlag | Where-Object { $_.Score -ge 50 }).Count) { '發現高風險項目' } elseif (($extFlag.Count + $polFlag.Count) -gt 0) { '發現需驗證項目' } else { '未發現可疑項目' }
        Add-DocP ("**判斷：{0}** — 共 {1} 個擴充功能 (非官方商店 {2} 個、可存取所有網站 {3} 個、錢包 {4} 個)；政策強制/登錄安裝 {5} 筆。判斷依據：update_url 來源、權限組合 (cookies/debugger/nativeMessaging + 全網站)、強制安裝政策。" -f $judge, $ext.Count, @($ext | Where-Object { $_.Source -ne '官方商店' }).Count, @($ext | Where-Object { $_.AllSites }).Count, @($ext | Where-Object { $_.Wallet }).Count, $extPol.Count)
        $extShow = @($ext | Where-Object { $_.Score -ge 10 -or $_.Source -ne '官方商店' -or $_.Wallet })
        Add-DocTable @('瀏覽器/設定檔', '名稱', 'ID', '版本', '來源', '全網站', '安裝時間', '風險', '依據') @($extShow | Sort-Object Score -Descending | Select-Object -First 40 | ForEach-Object { , @(("{0}/{1}" -f $_.Browser, $_.Profile), (Get-FxShort $_.Name 40), $_.Id, $_.Version, $_.Source, $(if ($_.AllSites) { '是' } else { '否' }), $_.Installed, $_.Risk, $(if ($_.Reasons) { Get-FxShort $_.Reasons 160 } elseif ($_.Wallet) { "錢包擴充功能 ($($_.Wallet))" } else { '-' })) }) '所有擴充功能皆來自官方商店且無高風險權限組合'
        if ($extPol.Count) { Add-DocTable @('瀏覽器', '類型', 'ID', '來源', '分數', '依據') @($extPol | ForEach-Object { , @($_.Browser, $_.Type, $_.Id, $_.Source, $_.Score, $_.Reasons) }) }
        Add-DocP ("完整清單見 data\P7_BrowserExtensions.csv ({0} 筆)。未讀取瀏覽器 Preferences，開發人員模式載入的未封裝擴充功能不會列出。" -f $ext.Count)
    }
    Add-DocH 3 'BITS 背景傳輸工作'
    $bj = @($FX.Data['P7_BitsJobs'] | Where-Object { $_ })
    $be = @($FX.Data['P7_BitsEvents'] | Where-Object { $_ -and $_.Score -gt 0 })
    if (-not $FX.PhaseSummaries.Contains('P7')) { Add-DocP '**判斷：未檢查** — 未執行第七階段。' }
    else {
        $judge = if (@($bj + $be | Where-Object { $_.Score -ge 50 }).Count) { '發現高風險項目' } elseif (@($bj + $be | Where-Object { $_.Score -ge 25 }).Count) { '發現需驗證項目' } else { '未發現可疑項目' }
        Add-DocP ("**判斷：{0}** — 目前工作 {1} 個{2}；近 {3} 天非常見來源的傳輸事件 {4} 筆。判斷依據：下載來源網域、落地路徑、完成後執行的通知命令列 (SetNotifyCmdLine)。" -f $judge, $bj.Count, $(if ($FX.IsAdmin) { '' } else { ' (僅本帳號)' }), $FX.DaysBack, $be.Count)
        if ($bj.Count) { Add-DocTable @('來源', '名稱', '狀態', '遠端', '本機', '通知命令列', '分數') @($bj | ForEach-Object { , @($_.Source, $_.Name, $_.State, (Get-FxShort $_.Remote 90), (Get-FxShort $_.Local 80), (Get-FxShort $_.NotifyCmd 120), $_.Score) }) }
        if ($be.Count) { Add-DocTable @('時間', '事件', '工作', '網址', '建立程式', '分數', '依據') @($be | Sort-Object Score -Descending | Select-Object -First 30 | ForEach-Object { , @($_.Time, $_.EventId, $_.Job, (Get-FxShort $_.Url 90), (Get-FxShort $_.Process 70), $_.Score, (Get-FxShort $_.Reasons 120)) }) }
    }

    # 5. 入侵時間軸
    Add-DocH 2 '5. 入侵時間軸'
    $tl = @(Get-FxTimeline)
    $susp = @($tl | Where-Object { (Get-FxSeverityRank $_.Sev) -ge 3 })
    $tlShow = @($tl | Where-Object { (Get-FxSeverityRank $_.Sev) -ge 2 -or $_.Time -ge $FX.Since } | Select-Object -Last 150)
    Add-DocTable @('時間', '事件', '檔案/程式', '來源網域', '判斷') @($tlShow | ForEach-Object { , @($_.Time.ToString('yyyy-MM-dd HH:mm:ss'), $_.Event, (Get-FxShort ([string]$_.Object) 100), $(if ($_.Domain) { $_.Domain } else { '-' }), $_.Judgement) }) '時間軸無事件'
    $earliest = if ($susp.Count) { $susp[0].Time.ToString('yyyy-MM-dd HH:mm:ss') } else { '無' }
    $execEv = @($susp | Where-Object { $_.Event -match '事件紀錄|Defender|程式執行|程序啟動|開啟檔案' })
    $likelyExec = if ($execEv.Count) { "{0} ({1})" -f $execEv[0].Time.ToString('yyyy-MM-dd HH:mm:ss'), $execEv[0].Event } elseif ($susp.Count) { "{0} (以最早可疑檔案時間推估，無執行紀錄佐證)" -f $earliest } else { '無' }
    $srcDomains = @()
    foreach ($f in $main) {
        $z = @($FX.Data['P3_MOTW'] | Where-Object { $_ -and $_.Path -ieq $f.Path -and $_.HostDomain })
        $srcDomains += @($z | ForEach-Object { $_.HostDomain })
        $b = @($FX.Data['P3_BrowserDownloads'] | Where-Object { $_ -and $f.Path -and ($_.TargetPath -ieq $f.Path -or ($_.FileName -and $_.FileName -ieq [IO.Path]::GetFileName($f.Path))) })
        $srcDomains += @($b | ForEach-Object { $_.SourceDomain })
        if ($f.Extra -and $f.Extra.Domains) { $srcDomains += ($f.Extra.Domains -split ',\s*') }
    }
    $srcDomains = @($srcDomains | Where-Object { $_ } | Select-Object -Unique)
    $concurrent = @()
    foreach ($w in @($FX.Data['P3_Windows'])) {
        if (-not $w) { continue }
        foreach ($r in @($FX.Data['P3_InstalledPrograms'])) { $d = ConvertTo-FxDate $r.InstallDate; if ($d -and $d -ge $w.Start.Date.AddDays(-1) -and $d -le $w.End.Date.AddDays(1)) { $concurrent += "$($r.DisplayName) ($($r.InstallDate))" } }
        foreach ($r in @($FX.Data['P3_PackageManagers'])) { $d = ConvertTo-FxDate $r.Time; if ($d -and $d -ge $w.Start -and $d -le $w.End) { $concurrent += "$($r.Source): $($r.Name) ($($r.Time))" } }
        foreach ($r in @($FX.Data['P4_NpmGlobal'])) { $d = ConvertTo-FxDate $r.Created; if ($d -and $d -ge $w.Start -and $d -le $w.End) { $concurrent += "npm -g $($r.Package)@$($r.Version) ($($r.Created))" } }
        foreach ($r in @($FX.Data['P4_PythonPackages'])) { $d = ConvertTo-FxDate $r.Created; if ($d -and $d -ge $w.Start -and $d -le $w.End) { $concurrent += "pip $($r.Package) ($($r.Created))" } }
    }
    $persistAfter = @()
    $eDate = if ($susp.Count) { $susp[0].Time } else { $null }
    if ($eDate) { $persistAfter = @($main | Where-Object { (Get-FxEvidenceClass $_) -eq 'Persistence' -and (ConvertTo-FxDate $_.Created) -and (ConvertTo-FxDate $_.Created) -ge $eDate } | ForEach-Object { "$($_.Id) $($_.Title) ($($_.Created))" }) }
    Add-DocP '**推測：**'
    Add-DocList @(
        "最早可疑時間：$earliest",
        "最可能的執行時間：$likelyExec",
        ("可能的安裝來源：{0}" -f $(if ($srcDomains.Count) { $srcDomains -join '、' } else { '無法由 MOTW/瀏覽器紀錄對應 (可能經由壓縮檔、USB、命令列下載或已清除)' })),
        ("同時段安裝的軟體：{0}" -f $(if ($concurrent.Count) { ($concurrent | Select-Object -Unique -First 20) -join '、' } else { '無' })),
        ("後續持久化行為：{0}" -f $(if ($persistAfter.Count) { $persistAfter -join '、' } else { '未發現於最早可疑時間之後建立的持久化項目' }))
    )

    # 6. 資訊外洩風險
    Add-DocH 2 '6. 資訊外洩風險'
    $exp = @(Get-FxCredentialExposure $V)
    Add-DocTable @('項目', '評估', '本機存在的資料 (僅檢查存在與否，未讀取內容)', '依據') @($exp | ForEach-Object { , @($_.Item, $_.Status, (Get-FxShort $_.Present 200), $_.Basis) })
    Add-DocNote '「有外洩證據」需要網路流量或外部通報等證據，本工具不會自動判定；不得僅因程式存在就宣稱資料已外洩。'
    $script:FX.Data['Exposure'] = $exp

    # 7. 建議處理方式
    Add-DocH 2 '7. 建議處理方式'
    Add-DocNote '以下皆為建議，本工具未執行任何清除、隔離或密碼變更。請審閱後明確授權再進行。'
    $fileF = @($F | Where-Object { (Get-FxSeverityRank $_.Severity) -ge 4 -and (Get-FxEvidenceClass $_) -in @('Files', 'Detection', 'Correlated') })
    $perF = @($F | Where-Object { (Get-FxSeverityRank $_.Severity) -ge 3 -and (Get-FxEvidenceClass $_) -eq 'Persistence' })
    $devF = @($F | Where-Object { (Get-FxSeverityRank $_.Severity) -ge 3 -and (Get-FxEvidenceClass $_) -eq 'DevEnv' })
    $present = { param($cat) @($FX.Data['CredStores'] | Where-Object { $_.Exists -and $_.Category -eq $cat } | ForEach-Object { $_.Name }) }
    Add-DocH 3 '7.1 建議刪除或隔離的檔案'
    Add-DocList @($fileF | ForEach-Object { "{0} {1} — 原因：{2}" -f $_.Id, $_.Path, (Get-FxShort $_.Reasons 150) })
    if (-not $fileF.Count) { Add-DocP '目前無高風險檔案需要隔離。' }
    Add-DocH 3 '7.2 建議移除的持久化項目'
    Add-DocList @($perF | ForEach-Object { "{0} [{1}] {2} — 原因：{3}" -f $_.Id, (Get-FxSeverityLabel $_.Severity), $_.Title, (Get-FxShort $_.Reasons 150) })
    if (-not $perF.Count) { Add-DocP '目前無可疑持久化項目需要移除。' }
    Add-DocH 3 '7.3 建議重新安裝的軟體'
    $re = @($devF | ForEach-Object { "{0} {1} — 原因：{2}" -f $_.Id, $_.Title, (Get-FxShort $_.Reasons 120) })
    if ($V.Level -ge 4) { $re += '由於判定為高度疑似/已確認，建議備份資料後重灌 Windows (最可靠的清除方式)，並從官方來源重新安裝瀏覽器與開發工具。' }
    Add-DocList $re; if (-not $re.Count) { Add-DocP '無。' }
    Add-DocH 3 '7.4 建議撤銷的 API Token'
    if ($V.Level -ge 3) {
        $tk = @()
        foreach ($c in 'GitHub', 'Cloud', 'DevEnv') { $n = & $present $c; if ($n.Count) { $tk += ("{0}：{1} — 原因：判定為「{2}」且本機存有此類憑證" -f $c, ($n -join '、'), $V.Verdict) } }
        Add-DocList $tk; if (-not $tk.Count) { Add-DocP '本機未發現常見 Token 儲存位置。' }
    } else { Add-DocP '目前無證據顯示 Token 外洩；建議依一般安全習慣定期輪替。' }
    Add-DocH 3 '7.5 建議更換的密碼'
    if ($V.Level -ge 4) { Add-DocList @('從另一台乾淨的裝置變更：瀏覽器中儲存的所有網站密碼、電子郵件、Microsoft/Google/Apple 帳號、銀行/交易所，並啟用 MFA。原因：資訊竊取程式會一次蒐集瀏覽器儲存的全部密碼。') }
    elseif ($V.Level -eq 3) { Add-DocList @('完成第 7.1/7.2 項驗證前，先變更電子郵件與主要帳號密碼 (從乾淨裝置)，並確認 MFA 已啟用。') }
    else { Add-DocP '目前無需緊急更換；建議使用密碼管理器與 MFA。' }
    Add-DocH 3 '7.6 建議登出的帳號及 Session'
    if ($V.Level -ge 3) {
        $ss = @()
        if ((& $present 'Messaging').Count) { $ss += ('Discord / Telegram / LINE：於設定中「登出所有裝置 / 終止其他工作階段」— 本機存在：' + ((& $present 'Messaging') -join '、')) }
        if ((& $present 'Browser').Count) { $ss += 'Google / Microsoft / GitHub 等網站：「登出所有其他工作階段」，以使被竊 Cookie 失效' }
        Add-DocList $ss
    } else { Add-DocP '無需緊急登出。' }
    Add-DocH 3 '7.7 建議檢查的其他裝置'
    if ($V.Level -ge 4) { Add-DocList @('使用相同瀏覽器同步帳號 (Chrome/Edge Sync) 或相同密碼管理器的其他裝置', '同一網路中共用資料夾的電腦', '曾使用此電腦 SSH 金鑰登入的伺服器 (檢查 authorized_keys 與登入紀錄)') }
    else { Add-DocP '目前無證據需檢查其他裝置。' }
    Add-DocH 3 '7.8 後續安全強化措施'
    Add-DocList @(
        '安裝 Sysmon (搭配社群設定檔) 以保留未來的程序/網路/DNS 歷史遙測 — 本次缺少此資料時為主要盲點',
        '啟用 PowerShell Script Block Logging 與程序建立稽核 (4688 含命令列)',
        '啟用 Defender 竄改防護、雲端防護與 ASR 規則；勿隨意新增排除項目',
        '日常使用非系統管理員帳號；勿依網頁指示按 Win+R 貼上指令 (ClickFix 手法)',
        '瀏覽器勿儲存重要密碼，改用具 MFA 的密碼管理器；開發 Token 設定最小權限與到期日'
    )

    # 8. Sysinternals
    Add-DocH 2 '8. Sysinternals 鑑識結果'
    Add-DocTable @('工具', '狀態', '路徑', '版本') @($FX.Data['P6_ToolStatus'] | Where-Object { $_ } | ForEach-Object { , @($_.Tool, $_.Status, $_.Path, $_.Version) })
    Add-DocH 3 'Autoruns 掃描結果'
    $ar = @($FX.Data['P6_Autoruns'] | Where-Object { $_ })
    if ($ar.Count) {
        $arN = @($FX.Data['P6_AutorunsNonMicrosoft'] | Where-Object { $_ })
        Add-DocP ("完整項目 {0} 個 (保留 Microsoft 項目於 data\P6_Autoruns.csv)；非 Microsoft 已驗證 {1} 個；指向不存在檔案 {2} 個。" -f $ar.Count, $arN.Count, @($ar | Where-Object { $_.Status -eq '檔案不存在' }).Count)
        Add-DocP '**可疑自動啟動項目 (非 Microsoft，依風險排序)：**'
        Add-DocTable @('Entry', 'Category', 'Image Path', 'Publisher', 'Signature', 'Timestamp', 'Status', 'Risk') @($arN | Select-Object -First 40 | ForEach-Object { , @((Get-FxShort $_.Entry 50), $_.Category, (Get-FxShort $_.ImagePath 80), $_.Publisher, $_.Signature, $_.Timestamp, $_.Status, $_.Risk) })
    } else { Add-DocP '未執行 Autoruns (見工具狀態)；持久化分析以第一階段原生查詢為準。' }
    Add-DocH 3 'Sigcheck 簽章驗證結果 (可疑檔案)'
    $sigSus = @($FX.Data['P6_Sigcheck'] | Where-Object { $_ -and ($main.Path -contains $_.Path) })
    Add-DocTable @('檔案', 'Verified', 'Publisher', '憑證鏈', 'Company', 'Version', 'SHA256', '來源') @($sigSus | ForEach-Object { , @($_.Path, $_.Verified, $_.Publisher, (Get-FxShort $_.CertificateChain 120), $_.CompanyName, $_.FileVersion, $_.SHA256, $_.Source) }) '無可疑檔案需驗證'
    Add-DocP ("共驗證 {0} 個執行檔，完整結果見 data\P6_Sigcheck.csv。" -f @($FX.Data['P6_Sigcheck'] | Where-Object { $_ }).Count)
    Add-DocH 3 '可疑檔案 SHA256'
    Add-DocList @($main | Where-Object { $_.SHA256 } | ForEach-Object { "{0}  {1}" -f $_.SHA256, $_.Path })
    Add-DocH 3 'Sysmon 安裝狀態與歷史事件分析'
    $sm = $FX.Data['P6_SysmonStatus']
    if ($sm -and $sm.Installed) {
        Add-DocTable @('項目', '內容') @(@('服務', "$($sm.ServiceName) ($($sm.ServiceState)) $($sm.Version)"), @('驅動程式', "$($sm.DriverName) ($($sm.DriverState))"), @('設定', "Rules 存在：$($sm.ConfigPresent)；$($sm.ConfigDetail)"), @('記錄', "啟用=$($sm.LogEnabled)；$($sm.LogRecords) 筆；上限 $($sm.LogMaxMB) MB；$($sm.LogMode)"), @('保留期間', "$($sm.OldestEvent) ~ $($sm.NewestEvent)"))
        $s1 = @($FX.Data['P6_Sysmon_1_Process'] | Where-Object { $_ }); $s3 = @($FX.Data['P6_Sysmon_3_Network'] | Where-Object { $_ }); $s22 = @($FX.Data['P6_Sysmon_22_DNS'] | Where-Object { $_ }); $so = @($FX.Data['P6_Sysmon_Other'] | Where-Object { $_ })
        Add-DocList @("ID 1 可疑程序建立：$($s1.Count) 筆", "ID 3 使用者目錄程式對外連線：$($s3.Count) 筆", "ID 22 可疑/使用者目錄 DNS 查詢：$($s22.Count) 筆", ("其他事件 (2/6/7/8/10/11/12-14/19-21/23/25)：{0} 筆" -f $so.Count))
        if ($s3.Count) { Add-DocTable @('時間', 'Process', 'PID', 'Destination IP', 'Port', 'Host') @($s3 | Select-Object -First 30 | ForEach-Object { , @($_.Time, $_.ProcessName, $_.ProcessId, $_.DestinationIp, $_.DestinationPort, $_.DestinationHost) }) }
        if ($s22.Count) { Add-DocTable @('時間', 'Process', 'PID', 'DNS Query', '可疑網域') @($s22 | Select-Object -First 30 | ForEach-Object { , @($_.Time, $_.ProcessName, $_.ProcessId, $_.DnsQuery, $_.SuspiciousDomain) }) }
        if (@($FX.Skipped | Where-Object { $_.Item -eq 'Sysmon 事件內容' }).Count) { Add-DocP '**Sysmon 事件內容未能讀取 (需要系統管理員權限)。**' }
    } else {
        Add-DocP '**缺少 Sysmon 歷史遙測資料** — 本機未安裝 Sysmon。依規定未安裝、未啟動、未建立規則；程序與網路歷史改以 Windows 事件記錄、Defender 與 PowerShell 歷史紀錄替代分析。'
    }
    Add-DocH 3 '三項工具交叉驗證結果'
    $corr = @($FX.Data['P6_Correlation'] | Where-Object { $_ })
    Add-DocTable @('啟動項目', '執行檔', '簽章', '歷史執行 (ID1/4688)', '網路活動 (ID3)', 'Defender', '獨立證據數', '判斷') @($corr | Select-Object -First 40 | ForEach-Object { , @((Get-FxShort $_.Entry 50), (Get-FxShort $_.ExecutablePath 80), (Get-FxShort $_.Signature 50), $_.ExecHistory, $_.NetworkActivity, $_.DefenderHit, $_.IndependentEvidence, $_.Risk) }) '無非 Microsoft 啟動項目'
    Add-DocNote '只有在多個獨立證據互相支持時才提高感染判斷等級。'

    # 9. 鑑識完整度
    Add-DocH 2 '9. 鑑識完整度'
    $areas = [ordered]@{ Persistence = '持久化機制檢查'; Executables = '執行檔驗證'; ProcessHistory = '歷史程序紀錄'; Network = '網路活動紀錄'; DownloadSource = '下載來源追溯'; CredentialRisk = '憑證外洩風險評估' }
    Add-FxCoverage -Area CredentialRisk -Check '憑證儲存位置存在性' -Status Done
    Add-FxCoverage -Area CredentialRisk -Check '憑證檔案存取紀錄' -Status $(if ($V.DeepTelemetry) { 'Partial' } else { 'Skipped' }) -Note 'Windows 預設不記錄檔案讀取；Sysmon 亦不記錄讀取'
    if (-not @($FX.Coverage | Where-Object Area -eq 'Network').Count) { Add-FxCoverage -Area Network -Check '歷史網路連線' -Status Skipped -Note '無 Sysmon；Windows 預設不保存歷史連線' }
    $crow = @()
    foreach ($a in $areas.Keys) {
        $c = @($FX.Coverage | Where-Object Area -eq $a)
        $d = @($c | Where-Object Status -eq 'Done').Count; $pp = @($c | Where-Object Status -eq 'Partial').Count; $s = @($c | Where-Object { $_.Status -in 'Skipped', 'Error' }).Count
        $tot = @($c | Where-Object Status -ne 'NotApplicable').Count
        $ratio = if ($tot) { ($d + 0.5 * $pp) / $tot } else { 0 }
        $rating = if ($tot -eq 0) { '未檢查' } elseif ($ratio -ge 0.85) { '完整' } elseif ($ratio -ge 0.5) { '部分' } else { '不足' }
        $notes = @($c | Where-Object { $_.Status -ne 'Done' -and $_.Note } | ForEach-Object { "$($_.Check)：$($_.Note)" })
        $crow += , @($areas[$a], $rating, ("{0:P0}" -f $ratio), ("完成 {0} / 部分 {1} / 略過 {2}" -f $d, $pp, $s), ($notes -join '；'))
    }
    Add-DocTable @('面向', '完整度', '比例', '檢查項', '限制說明') $crow
    Add-DocNote '不得因為某個工具或某個階段沒有發現異常，就宣稱整台電腦安全。'

    # 10. 最終處置建議
    Add-DocH 2 '10. 最終處置建議'
    Add-DocNote '只提供指令與說明，本工具不會執行。請在審閱報告後明確授權，再逐項執行。'
    $p0 = @($F | Where-Object { $_.Severity -eq 'Critical' -or ($_.Category -eq 'Defender Detection' -and $_.Extra.Stealer) -or $_.Category -eq 'Correlated' })
    $p1 = @($F | Where-Object { $_.Severity -eq 'High' -and $p0 -notcontains $_ })
    $p2 = @($F | Where-Object { $_.Severity -eq 'Medium' })
    foreach ($grp in @(@{ N = 'P0：立即注意的高風險證據'; L = $p0 }, @{ N = 'P1：需要優先處理的可疑項目'; L = $p1 }, @{ N = 'P2：需要進一步驗證的項目'; L = $p2 })) {
        Add-DocH 3 $grp.N
        if (-not $grp.L.Count) { Add-DocP '無。'; continue }
        foreach ($f in $grp.L) {
            Add-DocP ("**{0} {1}**" -f $f.Id, $f.Title)
            Add-DocList @(("路徑：{0}" -f $(if ($f.Path) { $f.Path } else { '-' })), ("原因：{0}" -f $f.Reasons), ("建議：{0}" -f $(if ($f.Recommendation) { $f.Recommendation } else { '人工確認來源後再處理。' })))
            if ($f.RemediationCommand) { Add-DocCode $f.RemediationCommand }
        }
    }
    Add-DocH 3 'P3：一般安全強化建議'
    Add-DocCode (@(
            '# 以下指令需系統管理員 PowerShell，請自行評估後執行 (本工具未執行)',
            '# 1) 啟用 PowerShell Script Block Logging',
            "New-Item -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' -Force | Out-Null",
            "Set-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' -Name EnableScriptBlockLogging -Value 1",
            '# 2) 啟用程序建立稽核並記錄命令列',
            'auditpol /set /subcategory:"Process Creation" /success:enable',
            "Set-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' -Name ProcessCreationIncludeCmdLine_Enabled -Value 1",
            '# 3) 安裝 Sysmon (請自官方網站下載並自行審閱設定檔)',
            '#    https://learn.microsoft.com/sysinternals/downloads/sysmon   ->  sysmon64.exe -accepteula -i <config.xml>',
            '# 4) Defender：開啟竄改防護 (Windows 安全性 UI)、確認排除清單',
            'Get-MpPreference | Select-Object ExclusionPath, ExclusionProcess, ExclusionExtension'
        ) -join "`n")

    # 11. 執行痕跡與即時系統狀態
    Add-DocH 2 '11. 執行痕跡與即時系統狀態'
    if (-not $FX.PhaseSummaries.Contains('P7')) { Add-DocP '未執行第七階段。' }
    else {
        Add-DocNote '執行中程序、連線與 DNS 快取是執行當下的快照，已結束的程序不會出現；UserAssist、Recent 與 Jump Lists 只記錄透過檔案總管/開始功能表或支援 Jump List 的程式開啟的項目，且使用者可自行清除。本工具未終止任何程序、未清除 DNS 快取、未進行反向 DNS 查詢。'
        Add-DocH 3 '11.1 程式執行紀錄 (UserAssist / BAM)'
        $ua = @($FX.Data['P7_UserAssist'] | Where-Object { $_ }); $bam = @($FX.Data['P7_BAM'] | Where-Object { $_ })
        $bamNote = if (@($FX.Skipped | Where-Object { $_.Item -eq 'BAM 執行紀錄' }).Count) { 'BAM：未能檢查 (需要系統管理員)' } else { "BAM：$($bam.Count) 筆" }
        Add-DocP ("UserAssist：{0} 筆 (執行檔 {1} 筆)；{2}。以下列出分數 ≥10 的項目：" -f $ua.Count, @($ua | Where-Object { $_.Path }).Count, $bamNote)
        $tr = @(@($ua | ForEach-Object { $_ | Select-Object @{ n = 'Src'; e = { 'UserAssist' } }, Path, RunCount, LastRun, Score, Risk, Reasons }) + @($bam | ForEach-Object { $_ | Select-Object @{ n = 'Src'; e = { 'BAM' } }, Path, RunCount, LastRun, Score, Risk, Reasons }))
        Add-DocTable @('來源', '路徑', '次數', '最後執行', '風險', '依據') @($tr | Where-Object { $_.Score -ge 10 } | Sort-Object Score -Descending | Select-Object -First 30 | ForEach-Object { , @($_.Src, (Get-FxShort $_.Path 100), $_.RunCount, $_.LastRun, $_.Risk, (Get-FxShort $_.Reasons 160)) }) '無分數 ≥10 的執行紀錄'
        Add-DocH 3 '11.2 最近開啟的項目 (Recent / Jump Lists)'
        $ri = @($FX.Data['P7_RecentItems'] | Where-Object { $_ })
        Add-DocP ("共 {0} 筆 (Recent 捷徑 {1}、Jump List {2}、Jump List 工作 {3})；其中執行檔/腳本 {4} 筆、磁碟映像 {5} 筆、壓縮檔 {6} 筆。以下列出分數 ≥10 的項目 (完整清單見 data\P7_RecentItems.csv)：" -f $ri.Count, @($ri | Where-Object Source -eq 'Recent LNK').Count, @($ri | Where-Object Source -eq 'Jump List').Count, @($ri | Where-Object Source -like '*Custom*').Count, @($ri | Where-Object Kind -eq '執行/腳本').Count, @($ri | Where-Object Kind -eq '磁碟映像').Count, @($ri | Where-Object Kind -eq '壓縮檔').Count)
        Add-DocTable @('來源', '程式', '目標', '最後開啟', '次數', '風險', '依據') @($ri | Where-Object { $_.Score -ge 10 } | Select-Object -First 40 | ForEach-Object { , @($_.Source, $_.App, (Get-FxShort $_.Target 100), $_.Opened, $_.AccessCount, $_.Risk, (Get-FxShort $_.Reasons 160)) }) '無分數 ≥10 的項目'
        Add-DocH 3 '11.3 執行中程序'
        $pr = @($FX.Data['P7_Processes'] | Where-Object { $_ })
        $prNote = @($FX.Coverage | Where-Object { $_.Check -eq '執行中程序映像驗證' } | Select-Object -First 1)
        Add-DocP ("不同執行檔 {0} 個；非有效簽章 {1} 個；位於使用者可寫目錄 {2} 個。{3}" -f $pr.Count, @($pr | Where-Object { $_.Signature -notmatch '^(Valid|Catalog)' }).Count, @($pr | Where-Object { $_.Location -in 'Temp', 'Downloads', 'Public', 'AppData', 'UserProfile', 'ProgramData' }).Count, $(if ($prNote.Count -and $prNote[0].Note) { $prNote[0].Note } else { '' }))
        Add-DocTable @('程序', 'PID', '父程序', '路徑', '簽章', '啟動時間', '對外連線', '風險', '依據') @($pr | Where-Object { $_.Score -ge 10 } | Select-Object -First 30 | ForEach-Object { , @($_.Name, $_.PIDs, $_.Parents, (Get-FxShort $_.Path 90), (Get-FxShort $_.Signature 40), $_.Started, $_.PublicConnections, $_.Risk, (Get-FxShort $_.Reasons 160)) }) '無分數 ≥10 的執行中程序'
        Add-DocH 3 '11.4 目前網路連線'
        $tc = @($FX.Data['P7_TcpConnections'] | Where-Object { $_ })
        $pub = @($tc | Where-Object { $_.State -ne 'Listen' -and $_.Scope -eq 'Public' })
        $prMap = @{}; foreach ($x in $pr) { $prMap[([string]$x.Path).ToLowerInvariant()] = $x }
        $pubShow = @($pub | Where-Object { -not $_.Path -or -not $prMap.ContainsKey($_.Path.ToLowerInvariant()) -or $prMap[$_.Path.ToLowerInvariant()].Signature -notmatch '^(Valid|Catalog)' -or $prMap[$_.Path.ToLowerInvariant()].Score -ge 10 })
        Add-DocP ("對外連線 {0} 條 (公開 IP {1} 條)；非本機監聽 {2} 個。下表列出由「非有效簽章或有風險分數」程序建立的公開連線：" -f @($tc | Where-Object { $_.State -ne 'Listen' }).Count, $pub.Count, @($tc | Where-Object { $_.State -eq 'Listen' }).Count)
        Add-DocTable @('程序', 'PID', '路徑', '遠端', '狀態', '建立時間') @($pubShow | Select-Object -First 40 | ForEach-Object { , @($_.Process, $_.PID, (Get-FxShort $_.Path 90), $_.Remote, $_.State, $_.Since) }) '所有公開連線皆來自有效簽章的程式'
        Add-DocH 3 '11.5 DNS 快取'
        $dn = @($FX.Data['P7_DnsCacheFlagged'] | Where-Object { $_ })
        Add-DocP ("快取中 {0} 個網域，標記 {1} 個 (為保護隱私，只輸出被標記的網域)。" -f $FX.Data['P7_DnsCacheCount'], $dn.Count)
        Add-DocTable @('網域', '解析結果', '分數', '原因') @($dn | Sort-Object Score -Descending | ForEach-Object { , @($_.Domain, $_.ResolvedTo, $_.Score, $_.Reason) }) '未發現可疑網域'
        Add-DocH 3 '11.6 hosts 檔案'
        $hs = @($FX.Data['P7_HostsEntries'] | Where-Object { $_ })
        Add-DocP ("有效項目 {0} 筆。" -f $hs.Count)
        Add-DocTable @('行', '位址', '主機名稱', '分類', '分數', '說明') @($hs | Sort-Object Score -Descending | Select-Object -First 40 | ForEach-Object { , @($_.Line, $_.Address, $_.Host, $_.Class, $_.Score, $_.Reason) }) 'hosts 檔沒有有效項目 (預設狀態)'
        Add-DocH 3 '11.7 Proxy 設定'
        $px = @($FX.Data['P7_Proxy'] | Where-Object { $_ })
        Add-DocTable @('範圍', '設定', '值 (帳密已遮蔽)', '分數', '說明') @($px | ForEach-Object { , @($_.Scope, $_.Setting, $_.Value, $_.Score, $_.Reasons) }) '未設定任何 Proxy / PAC'
    }

    # 附錄
    Add-DocH 2 '附錄 A：低風險項目'
    Add-DocTable @('ID', '路徑', '建立時間', '修改時間', 'SHA256', '簽章', '可疑原因', '風險') @(& $sevRows $low) '無'
    Add-DocH 2 '附錄 B：略過項目與錯誤'
    Add-DocTable @('階段', '項目', '原因') @($FX.Skipped | ForEach-Object { , @($_.Phase, $_.Item, $_.Reason) }) '無'
    Add-DocTable @('階段', '項目', '錯誤') @($FX.Errors | ForEach-Object { , @($_.Phase, $_.Item, (Get-FxShort $_.Message 200)) }) '無錯誤'
    Add-DocH 2 '附錄 C：各階段摘要與資料檔'
    Add-DocTable @('階段', '名稱', '發現', '嚴重', '高', '中', '低', '略過', '錯誤') @($FX.PhaseSummaries.Values | ForEach-Object { , @($_.Phase, $_.Title, $_.Findings, $_.Critical, $_.High, $_.Medium, $_.Low, $_.Skipped, $_.Errors) })
    Add-DocList @(Get-ChildItem -LiteralPath $FX.DataDir -File -ErrorAction SilentlyContinue | ForEach-Object { "data\$($_.Name)" })
    Add-DocP '所有查詢動作記錄於 audit.log；完整 Finding 清單見 findings.csv / findings.json。'
}

# ---------------------------------------------------------------------
# 呈現 (Markdown / HTML)
# ---------------------------------------------------------------------
function ConvertTo-FxMarkdown {
    $sb = New-Object System.Text.StringBuilder
    foreach ($b in $script:Doc) {
        switch ($b.T) {
            'h' { [void]$sb.AppendLine(''); [void]$sb.AppendLine(('#' * $b.L) + ' ' + $b.X); [void]$sb.AppendLine('') }
            'p' { [void]$sb.AppendLine($b.X); [void]$sb.AppendLine('') }
            'note' { [void]$sb.AppendLine('> ' + $b.X); [void]$sb.AppendLine('') }
            'code' { [void]$sb.AppendLine('```powershell'); [void]$sb.AppendLine($b.X); [void]$sb.AppendLine('```'); [void]$sb.AppendLine('') }
            'list' { $i = 1; foreach ($it in $b.I) { [void]$sb.AppendLine($(if ($b.O) { "$i. " } else { '- ' }) + ([string]$it -replace "`r?`n", ' ')); $i++ }; [void]$sb.AppendLine('') }
            'table' {
                $esc = { param($v) ([string]$v -replace '\|', '\|' -replace "`r?`n", '<br>') }
                [void]$sb.AppendLine('| ' + (($b.H | ForEach-Object { & $esc $_ }) -join ' | ') + ' |')
                [void]$sb.AppendLine('|' + (($b.H | ForEach-Object { '---' }) -join '|') + '|')
                foreach ($r in $b.R) { [void]$sb.AppendLine('| ' + ((@($r) | ForEach-Object { & $esc $_ }) -join ' | ') + ' |') }
                [void]$sb.AppendLine('')
            }
        }
    }
    return $sb.ToString()
}

function Format-FxInlineHtml {
    param([string]$Text)
    $t = Get-FxHtmlEncode $Text
    $t = [regex]::Replace($t, '\*\*(.+?)\*\*', '<strong>$1</strong>')
    $t = [regex]::Replace($t, '(?<!\w)_(.+?)_(?!\w)', '<em>$1</em>')
    return $t
}

function ConvertTo-FxHtml {
    param($Verdict)
    $sevClass = @{ '嚴重' = 'crit'; '高' = 'high'; '中' = 'med'; '低' = 'low'; '資訊' = 'info' }
    $vClass = switch ($Verdict.Level) { 5 { 'crit' } 4 { 'high' } 3 { 'med' } 2 { 'ok' } default { 'info' } }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine('<!DOCTYPE html><html lang="zh-Hant"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">')
    [void]$sb.AppendLine('<title>Windows 11 Infostealer Forensics Report</title><style>')
    [void]$sb.AppendLine(@'
:root{--bg:#f7f8fa;--fg:#1d2330;--muted:#5b6475;--card:#fff;--line:#e3e6ec;--crit:#8b0000;--high:#c62828;--med:#e08a00;--low:#2e7d32;--info:#607d8b;--ok:#1b7f4b}
@media (prefers-color-scheme:dark){:root{--bg:#14171c;--fg:#e6e9ef;--muted:#9aa3b2;--card:#1c2027;--line:#2c323c}}
*{box-sizing:border-box}body{margin:0;font:14px/1.6 "Segoe UI","Microsoft JhengHei",system-ui,sans-serif;background:var(--bg);color:var(--fg)}
main{max-width:1280px;margin:0 auto;padding:24px}
h1{font-size:26px;margin:8px 0 16px}h2{font-size:20px;margin:36px 0 12px;padding-bottom:6px;border-bottom:2px solid var(--line)}h3{font-size:16px;margin:22px 0 8px}
.verdict{border-radius:10px;padding:16px 20px;margin:16px 0;color:#fff;font-size:18px;font-weight:600}
.verdict.crit{background:var(--crit)}.verdict.high{background:var(--high)}.verdict.med{background:var(--med)}.verdict.ok{background:var(--ok)}.verdict.info{background:var(--info)}
.verdict small{display:block;font-weight:400;font-size:13px;opacity:.9;margin-top:4px}
blockquote{margin:12px 0;padding:10px 14px;border-left:4px solid var(--info);background:var(--card);color:var(--muted)}
.tw{overflow-x:auto;margin:8px 0 14px;border:1px solid var(--line);border-radius:8px;background:var(--card)}
table{border-collapse:collapse;width:100%;font-size:12.5px}th,td{padding:6px 9px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top;word-break:break-word}
th{position:sticky;top:0;background:var(--card);font-weight:600;white-space:nowrap}tr:hover td{background:rgba(127,127,127,.06)}
.sev{display:inline-block;padding:1px 8px;border-radius:10px;color:#fff;font-size:12px;white-space:nowrap}
.sev.crit{background:var(--crit)}.sev.high{background:var(--high)}.sev.med{background:var(--med)}.sev.low{background:var(--low)}.sev.info{background:var(--info)}
pre{background:#0f1720;color:#d7e0ea;padding:12px 14px;border-radius:8px;overflow-x:auto;font:12.5px/1.5 Consolas,monospace}
ul,ol{margin:6px 0 12px 22px;padding:0}li{margin:2px 0}
nav{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:10px 16px;margin:12px 0}nav a{margin-right:14px;color:inherit}
.stats{display:flex;gap:10px;flex-wrap:wrap;margin:8px 0}.stat{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:8px 14px;min-width:110px}.stat b{display:block;font-size:20px}
'@)
    [void]$sb.AppendLine('</style></head><body><main>')
    $hIdx = 0
    $navDone = $false
    foreach ($b in $script:Doc) {
        switch ($b.T) {
            'h' {
                if ($b.L -eq 1) {
                    [void]$sb.AppendLine('<h1>' + (Get-FxHtmlEncode $b.X) + '</h1>')
                    [void]$sb.AppendLine(('<div class="verdict {0}">{1}<small>信心程度：{2} ｜ 檢查完整度 {3:P0} ｜ 嚴重 {4} / 高 {5} / 中 {6}</small></div>' -f $vClass, (Get-FxHtmlEncode $Verdict.Verdict), $Verdict.Confidence, $Verdict.CoverageRatio, $Verdict.Critical, $Verdict.High, $Verdict.Medium))
                    continue
                }
                if ($b.L -eq 2 -and -not $navDone) {
                    $navDone = $true
                    $links = @(); $k = 0
                    foreach ($x in $script:Doc) { if ($x.T -eq 'h' -and $x.L -eq 2) { $k++; $links += ('<a href="#s{0}">{1}</a>' -f $k, (Get-FxHtmlEncode $x.X)) } }
                    [void]$sb.AppendLine('<nav>' + ($links -join ' ') + '</nav>')
                }
                if ($b.L -eq 2) { $hIdx++; [void]$sb.AppendLine(('<h2 id="s{0}">{1}</h2>' -f $hIdx, (Get-FxHtmlEncode $b.X))) }
                else { [void]$sb.AppendLine(('<h{0}>{1}</h{0}>' -f $b.L, (Get-FxHtmlEncode $b.X))) }
            }
            'p' { [void]$sb.AppendLine('<p>' + (Format-FxInlineHtml $b.X) + '</p>') }
            'note' { [void]$sb.AppendLine('<blockquote>' + (Format-FxInlineHtml $b.X) + '</blockquote>') }
            'code' { [void]$sb.AppendLine('<pre>' + (Get-FxHtmlEncode $b.X) + '</pre>') }
            'list' {
                $tag = if ($b.O) { 'ol' } else { 'ul' }
                [void]$sb.Append("<$tag>")
                foreach ($it in $b.I) { [void]$sb.Append('<li>' + (Format-FxInlineHtml ([string]$it)) + '</li>') }
                [void]$sb.AppendLine("</$tag>")
            }
            'table' {
                [void]$sb.Append('<div class="tw"><table><thead><tr>')
                foreach ($h in $b.H) { [void]$sb.Append('<th>' + (Get-FxHtmlEncode $h) + '</th>') }
                [void]$sb.Append('</tr></thead><tbody>')
                foreach ($r in $b.R) {
                    [void]$sb.Append('<tr>')
                    foreach ($c in @($r)) {
                        $s = [string]$c
                        if ($sevClass.ContainsKey($s)) { [void]$sb.Append(('<td><span class="sev {0}">{1}</span></td>' -f $sevClass[$s], $s)) }
                        else { [void]$sb.Append('<td>' + (Get-FxHtmlEncode $s) + '</td>') }
                    }
                    [void]$sb.Append('</tr>')
                }
                [void]$sb.AppendLine('</tbody></table></div>')
            }
        }
    }
    [void]$sb.AppendLine('</main></body></html>')
    return $sb.ToString()
}

function Invoke-FxReport {
    Write-FxLog '整合分析及產生報告' -Level PHASE
    Build-FxReport
    $V = $script:FX.Data['Verdict']
    $md = ConvertTo-FxMarkdown
    $html = ConvertTo-FxHtml -Verdict $V
    $utf8 = New-Object System.Text.UTF8Encoding($true)
    $mdPath = Join-Path $script:FX.OutDir 'Report.md'
    $htmlPath = Join-Path $script:FX.OutDir 'Report.html'
    [IO.File]::WriteAllText($mdPath, $md, $utf8)
    [IO.File]::WriteAllText($htmlPath, $html, $utf8)
    $flat = @($script:FX.Findings | Select-Object Id, Phase, Category, Severity, Score, Title, Path, Source, Created, Modified, SHA256, Signature, Reasons, Recommendation, RemediationCommand)
    if ($flat.Count) {
        $flat | Export-Csv -LiteralPath (Join-Path $script:FX.OutDir 'findings.csv') -NoTypeInformation -Encoding UTF8
    }
    [IO.File]::WriteAllText((Join-Path $script:FX.OutDir 'findings.json'), (ConvertTo-Json -InputObject @($flat) -Depth 4), $utf8)
    if ($script:FX.Skipped.Count) { $script:FX.Skipped | Export-Csv -LiteralPath (Join-Path $script:FX.OutDir 'skipped.csv') -NoTypeInformation -Encoding UTF8 }
    if ($script:FX.Errors.Count) { $script:FX.Errors | Export-Csv -LiteralPath (Join-Path $script:FX.OutDir 'errors.csv') -NoTypeInformation -Encoding UTF8 }
    $script:FX.Coverage | Export-Csv -LiteralPath (Join-Path $script:FX.OutDir 'coverage.csv') -NoTypeInformation -Encoding UTF8
    Write-FxAudit "REPORT $mdPath ; $htmlPath"
    return [pscustomobject]@{ Markdown = $mdPath; Html = $htmlPath; Verdict = $V }
}
