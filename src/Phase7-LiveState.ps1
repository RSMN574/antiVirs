# =====================================================================
#  第七階段：執行痕跡與即時系統狀態 (唯讀)
#    UserAssist / BAM 執行紀錄、執行中程序、TCP 連線、DNS 快取、
#    hosts 檔、Proxy / PAC / WinHTTP、瀏覽器擴充功能、BITS 背景傳輸工作
#  規則：不終止程序、不清除 DNS 快取、不修改 hosts / Proxy、不取消 BITS 工作、
#        不做反向 DNS 查詢 (不產生網路流量)、不讀取瀏覽器 Preferences / Cookies /
#        Login Data (擴充功能只讀 manifest.json 與 Firefox extensions.json)。
# =====================================================================

# ---------------------------------------------------------------------
# 輔助函式
# ---------------------------------------------------------------------
function ConvertFrom-FxRot13 {
    param([string]$Text)
    if (-not $Text) { return $Text }
    $sb = New-Object System.Text.StringBuilder $Text.Length
    foreach ($ch in $Text.ToCharArray()) {
        $c = [int]$ch
        if ($c -ge 65 -and $c -le 90) { [void]$sb.Append([char](65 + (($c - 65 + 13) % 26))) }
        elseif ($c -ge 97 -and $c -le 122) { [void]$sb.Append([char](97 + (($c - 97 + 13) % 26))) }
        else { [void]$sb.Append($ch) }
    }
    return $sb.ToString()
}

function Get-FxKnownFolderMap {
    if ($script:FxKnownFolderMap) { return $script:FxKnownFolderMap }
    $pf86 = ${env:ProgramFiles(x86)}; if (-not $pf86) { $pf86 = $env:ProgramFiles }
    $script:FxKnownFolderMap = @{
        '1AC14E77-02E7-4E5D-B744-2EB1AE5198B7' = "$env:SystemRoot\System32"
        'D65231B0-B2F1-4857-A4CE-A8E7C6EA7D27' = "$env:SystemRoot\SysWOW64"
        'F38BF404-1D43-42F2-9305-67DE0B28FC23' = $env:SystemRoot
        '6D809377-6AF0-444B-8957-A3773F02200E' = $env:ProgramFiles
        '905E63B6-C1BF-494E-B29C-65B732D3D21A' = $env:ProgramFiles
        '7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E' = $pf86
        '62AB5D82-FDC1-4DC3-A9DD-070D1D495D97' = $env:ProgramData
        'F1B32785-6FBA-4FCF-9D55-7B8E7F157091' = $env:LOCALAPPDATA
        '3EB685DB-65F9-4CF6-A03A-E3EF65729F3D' = $env:APPDATA
        '374DE290-123F-4565-9164-39C4925E467B' = (Join-Path $env:USERPROFILE 'Downloads')
        'B4BFCC3A-DB2C-424C-B029-7FE99A87C641' = [Environment]::GetFolderPath('Desktop')
        'FDD39AD0-238F-46AF-ADB4-6C85480369C7' = [Environment]::GetFolderPath('MyDocuments')
        '5E6C858F-0E22-4760-9AFE-EA3317B67173' = $env:USERPROFILE
        'A77F5D77-2E2B-44C3-A6A2-ABA601054A51' = [Environment]::GetFolderPath('Programs')
        '0139D44E-6AFE-49F2-8690-3DAFCAE6FFB8' = [Environment]::GetFolderPath('CommonPrograms')
        '9E3995AB-1F9C-4F13-B827-48B24B6C7174' = "$env:APPDATA\Microsoft\Internet Explorer\Quick Launch\User Pinned"
        'DFDF76A2-C82A-4D63-906A-5644AC457385' = (Join-Path $env:SystemDrive 'Users\Public')
    }
    return $script:FxKnownFolderMap
}

function Resolve-FxKnownFolderPath {
    <# 將 UserAssist 名稱開頭的 {KnownFolderID} 轉為實際路徑 #>
    param([string]$Path)
    if ($Path -match '^\{([0-9A-Fa-f\-]{36})\}(.*)$') {
        $g = $Matches[1].ToUpperInvariant(); $rest = $Matches[2]
        $map = Get-FxKnownFolderMap
        if ($map.ContainsKey($g) -and $map[$g]) { return ($map[$g].TrimEnd('\') + $rest) }
    }
    return $Path
}

function ConvertFrom-FxUserAssistData {
    <# Win7+ 72 位元組格式：offset 4 執行次數、8 焦點次數、12 焦點毫秒、60 最後執行 FILETIME #>
    param([byte[]]$Data)
    $r = @{ RunCount = 0; FocusCount = 0; FocusMs = 0; LastRun = $null }
    if (-not $Data) { return $r }
    $ft = 0
    if ($Data.Length -ge 68) {
        $r.RunCount = [BitConverter]::ToUInt32($Data, 4)
        $r.FocusCount = [BitConverter]::ToUInt32($Data, 8)
        $r.FocusMs = [BitConverter]::ToUInt32($Data, 12)
        $ft = [BitConverter]::ToInt64($Data, 60)
    } elseif ($Data.Length -ge 16) {
        $r.RunCount = [BitConverter]::ToUInt32($Data, 4)
        $ft = [BitConverter]::ToInt64($Data, 8)
    }
    if ($ft -gt 0) { try { $r.LastRun = [DateTime]::FromFileTime($ft) } catch { } }
    return $r
}

function Convert-FxDevicePath {
    <# \Device\HarddiskVolumeN\... -> X:\... (以檔案存在與否推斷磁碟機代號，不呼叫原生 API) #>
    param([string]$Path)
    if ($Path -match '^\\Device\\HarddiskVolume\d+(\\.*)$') {
        $rest = $Matches[1]
        foreach ($d in [IO.DriveInfo]::GetDrives()) {
            if ([string]$d.DriveType -ne 'Fixed') { continue }
            $cand = $d.Name.TrimEnd('\') + $rest
            if (Test-FxFile $cand) { return $cand }
        }
        return ($env:SystemDrive + $rest)
    }
    return $Path
}

function Get-FxAddressScope {
    param([string]$Ip)
    if (-not $Ip) { return 'Unspecified' }
    $a = $Ip
    if ($a -match '^(?i)::ffff:(\d+\.\d+\.\d+\.\d+)$') { $a = $Matches[1] }
    if ($a -in @('0.0.0.0', '::')) { return 'Unspecified' }
    if ($a -eq '::1' -or $a -match '^127\.') { return 'Loopback' }
    if ($a -match '^(?i)fe[89ab][0-9a-f]:' -or $a -match '^169\.254\.') { return 'LinkLocal' }
    if ($a -match '^(?i)f[cd][0-9a-f]{2}:' -or $a -match '^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.' -or (Test-FxPrivateIp $a)) { return 'Private' }
    return 'Public'
}

$script:FxHighSignalDomains = @(
    '(^|\.)api\.telegram\.org$', 'ngrok(-free)?\.(io|app|dev)$', '(^|\.)trycloudflare\.com$', '(^|\.)duckdns\.org$',
    '(^|\.)transfer\.sh$', '(^|\.)temp\.sh$', '(^|\.)file\.io$', '(^|\.)pastebin\.com$', '(^|\.)paste\.ee$',
    '(^|\.)rentry\.(co|org)$', 'ghostbin', 'hastebin', 'anonfiles', '(^|\.)gofile\.io$', '(^|\.)telegra\.ph$'
)

function Test-FxSuspiciousDomain {
    <# 回傳 @{ Score; Reason }；高訊號網域 30，其他可疑模式/TLD 12 #>
    param([string]$Domain)
    $d = ([string]$Domain).ToLowerInvariant().TrimEnd('.')
    if (-not $d) { return @{ Score = 0; Reason = '' } }
    foreach ($p in $script:FxHighSignalDomains) { if ($d -match $p) { return @{ Score = 30; Reason = '常被竊取程式用於回傳資料/下載 payload 的服務' } } }
    foreach ($p in $script:FX.Indicators.suspiciousDomainPatterns) { if ($d -match $p) { return @{ Score = 12; Reason = '檔案分享/短網址/匿名服務 (一般使用也常見)' } } }
    foreach ($t in $script:FX.Indicators.suspiciousTlds) { if ($d.EndsWith($t)) { return @{ Score = 12; Reason = "高風險頂級網域 ($t)" } } }
    return @{ Score = 0; Reason = '' }
}

function ConvertFrom-FxWinHttpSettings {
    <# HKLM\...\Internet Settings\Connections\WinHttpSettings 二進位格式 #>
    param([byte[]]$Data)
    $r = @{ Proxy = ''; Bypass = ''; Direct = $true }
    if (-not $Data -or $Data.Length -lt 16) { return $r }
    try {
        $flags = [BitConverter]::ToUInt32($Data, 8)
        $len = [int][BitConverter]::ToUInt32($Data, 12)
        $off = 16
        if ($len -gt 0 -and ($off + $len) -le $Data.Length) { $r.Proxy = [Text.Encoding]::ASCII.GetString($Data, $off, $len) }
        $off += $len
        if (($off + 4) -le $Data.Length) {
            $bl = [int][BitConverter]::ToUInt32($Data, $off); $off += 4
            if ($bl -gt 0 -and ($off + $bl) -le $Data.Length) { $r.Bypass = [Text.Encoding]::ASCII.GetString($Data, $off, $bl) }
        }
        $r.Direct = -not (($flags -band 2) -and $r.Proxy)
    } catch { }
    return $r
}

function Protect-FxProxyValue {
    param([string]$Value)
    if (-not $Value) { return '' }
    $v = $Value -replace '(?i)(^|[=;\s/])[^\s@/;=:]+:[^\s@/;]+@', '$1[REDACTED]@'
    return (Protect-FxText $v 200)
}

$script:FxOfficialExtUpdateHosts = @('clients2.google.com', 'edge.microsoft.com', 'extension-updates.opera.com', 'clients2.googleusercontent.com')

function Measure-FxExtensionPermissions {
    <# 依權限組合評分。AllHosts = 可存取所有網站 #>
    param([string[]]$Permissions, [bool]$AllHosts)
    $score = 0; $reasons = New-Object System.Collections.Generic.List[string]
    $p = @($Permissions | ForEach-Object { ([string]$_).ToLowerInvariant() })
    if ($AllHosts) {
        if ($p -contains 'cookies') { $score += 15; $reasons.Add('可讀取所有網站 Cookie (cookies + 全網站權限)') }
        if ($p -contains 'debugger') { $score += 20; $reasons.Add('具 debugger 權限 (可攔截任意分頁內容)') }
        if ($p -contains 'nativemessaging') { $score += 10; $reasons.Add('可與本機程式通訊 (nativeMessaging)') }
        if ($p -contains 'proxy') { $score += 10; $reasons.Add('可變更瀏覽器 Proxy') }
        if ($p -contains 'management') { $score += 10; $reasons.Add('可管理/停用其他擴充功能') }
        if ($p -contains 'webrequestblocking') { $score += 5; $reasons.Add('可攔截並修改所有網路請求') }
        if ($p -contains 'clipboardread') { $score += 5; $reasons.Add('可讀取剪貼簿') }
        if ($p -contains 'history') { $score += 5; $reasons.Add('可讀取瀏覽紀錄') }
    } else {
        if ($p -contains 'debugger') { $score += 10; $reasons.Add('具 debugger 權限') }
        if ($p -contains 'management') { $score += 5; $reasons.Add('可管理其他擴充功能') }
    }
    return @{ Score = $score; Reasons = $reasons }
}

function Get-FxChromiumExtensionName {
    param([string]$Dir, $Manifest)
    $name = [string]$Manifest.name
    if ($name -match '^__MSG_(.+)__$') {
        $key = $Matches[1]
        $locs = @()
        if ($Manifest.default_locale) { $locs += [string]$Manifest.default_locale }
        $locs += @('en', 'en_US', 'zh_TW')
        foreach ($l in $locs) {
            $mf = Join-Path $Dir "_locales\$l\messages.json"
            if (-not (Test-FxFile $mf)) { continue }
            try {
                $j = Get-Content -LiteralPath $mf -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
                $prop = $j.PSObject.Properties | Where-Object { $_.Name -ieq $key } | Select-Object -First 1
                if ($prop -and $prop.Value.message) { return [string]$prop.Value.message }
            } catch { }
        }
    }
    return $name
}

function Test-FxInstallerTempPath {
    <# 安裝程式框架解壓縮到 Temp 的暫存執行檔 (執行後自動刪除屬正常) #>
    param([string]$Path)
    if (-not $Path) { return $false }
    return ($Path -match '(?i)\\~nsu\w*\.tmp\\' -or                       # NSIS 解除安裝程式
        $Path -match '(?i)\\\{[0-9A-F\-]{36}\}\\\.(ba|be|cr)\\' -or         # WiX Burn
        $Path -match '(?i)\\is-[0-9A-Z]{5}\.tmp\\' -or                      # Inno Setup
        $Path -match '(?i)\\(7zS|RarSFX|IXP)[0-9A-F]*(\.TMP)?\\' -or        # 自解壓縮 / IExpress
        $Path -match '(?i)\\Temp\\\{[0-9A-F\-]{36}\}\\[^\\]+\.exe$')        # GUID 暫存資料夾中的安裝程式
}

$script:FxCrackRx = '(?i)(crack|keygen|patcher|activator|\bkms|loader\.exe|full[-_ ]?portable|repack|pre-?activated|破解|激活|注册机|註冊機|绿色版|綠色版)'

function Measure-FxExecutionTrace {
    <# UserAssist / BAM 執行紀錄評分。回傳 @{ Score; Reasons; Evidence; Location; Exists; Recent } #>
    param([string]$Path, $LastRun)
    $m = Measure-FxExecutable -CommandLine ('"{0}"' -f $Path) -ImagePath $Path -NoHash
    $score = $m.Score
    $loc = $m.PathTraits.Location
    $exists = [bool]($m.Evidence -and $m.Evidence.Exists)
    if (-not $exists) {
        if (Test-FxInstallerTempPath $Path) {
            $m.Reasons.Add('安裝程式框架 (NSIS/WiX/Inno/自解壓縮) 的暫存執行檔，執行後自動刪除屬正常'); $score = [Math]::Min($score, 10)
        } elseif ($loc -eq 'Temp') {
            if ($Path -match '(?i)\\(Temp\d*_[^\\]+\.(zip|rar|7z)|7zO[0-9A-F]+|Rar\$EX[^\\]+)\\') { $m.Reasons.Add('直接從壓縮檔內執行後消失 (竊取程式最常見的散布方式)'); $score += 10 }
            else { $m.Reasons.Add('Temp 中執行過的程式已消失') }
        } elseif ($loc -in @('AppData', 'Public', 'RecycleBin', 'ProgramData')) {
            $m.Reasons.Add('曾執行的程式已從磁碟消失 (竊取程式常執行後自我刪除)'); $score += 15
        } elseif ($loc -eq 'Downloads') {
            $m.Reasons.Add('下載資料夾中的程式執行後已刪除 (需對照下載紀錄)'); $score = [Math]::Min($score, 20)
        }
    }
    $recent = ($LastRun -is [datetime]) -and $LastRun -ge $script:FX.Since
    if (-not $recent -and $score -ge 25 -and $score -lt 50) { $m.Reasons.Add("最後執行時間早於回溯範圍 ($($script:FX.DaysBack) 天)"); $score = 20 }
    if ($Path -match $script:FxCrackRx) { $m.Reasons.Add('路徑名稱顯示為破解/修改版軟體 (竊取程式最主要的散布管道)'); $score += 20 }
    if ($score -lt 0) { $score = 0 }
    return @{ Score = $score; Reasons = $m.Reasons; Evidence = $m.Evidence; Location = $loc; Exists = $exists; Recent = $recent }
}

$script:FxJumpListAppIds = @{
    '5f7b5f1e01b83767' = '檔案總管 (快速存取)'; 'f01b4d95cf55d32a' = '檔案總管'; '1b4dd67f29cb1962' = '檔案總管'
    '9b9cdc69c1c24e2b' = '記事本'; '7e4dca80246863e3' = '控制台'; '5d696d521de238c3' = 'Google Chrome'
}

function Get-FxOpenHandler {
    <# 某副檔名雙擊時使用的 ProgId (UserChoice 優先，其次 HKCR 預設值；唯讀) #>
    param([string]$Extension)
    if (-not $script:FxHandlerCache) { $script:FxHandlerCache = @{} }
    if ($script:FxHandlerCache.ContainsKey($Extension)) { return $script:FxHandlerCache[$Extension] }
    $v = ''
    try { $v = [string](Get-ItemProperty -LiteralPath "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts\$Extension\UserChoice" -ErrorAction Stop).ProgId } catch { }
    if (-not $v) { try { $v = [string](Get-ItemProperty -LiteralPath "Registry::HKEY_CLASSES_ROOT\$Extension" -ErrorAction Stop).'(default)' } catch { } }
    $script:FxHandlerCache[$Extension] = $v
    return $v
}

$script:FxExecHandlerRx = '^(?i)(JSFile|JSEFile|VBSFile|VBEFile|WSFFile|WSHFile|htafile|batfile|cmdfile|exefile|scrfile|comfile|piffile|cplfile|lnkfile|Msi\.Package)$'

function Measure-FxRecentItem {
    <# 最近開啟項目 (Recent LNK / Jump List) 評分：開啟檔案不等於執行，只對可執行/腳本/映像檔/WebDAV 加分 #>
    param([string]$Target, $Opened, [string]$Arguments = '', [string]$App = '')
    $score = 0; $reasons = New-Object System.Collections.Generic.List[string]; $ev = $null
    if (-not $Target -or $Target -notmatch '^([A-Za-z]:\\|\\\\)') { return @{ Score = 0; Reasons = $reasons; Evidence = $null; Kind = '' } }
    $ext = ''; try { $ext = [IO.Path]::GetExtension($Target).ToLowerInvariant() } catch { }
    $name = ''; try { $name = [IO.Path]::GetFileName($Target) } catch { }
    $kind = '檔案'
    if ($Target -match '(?i)^\\\\[^\\]+@(ssl@)?\d+\\' -or $Target -match '(?i)\\DavWWWRoot\\') {
        $reasons.Add('透過 WebDAV 開啟遠端伺服器上的檔案 (常見的竊取程式投遞手法)'); $score += 40
    }
    if ($ext -in @('.exe', '.scr', '.com', '.pif', '.bat', '.cmd', '.ps1', '.vbs', '.vbe', '.js', '.jse', '.hta', '.wsf', '.msi', '.cpl', '.lnk')) {
        $kind = '執行/腳本'
        if ($Target -match '^\\\\') { $reasons.Add('從網路共用執行程式/腳本'); $score += 20 }
        else {
            $t = Measure-FxExecutionTrace -Path $Target -LastRun $Opened
            $score += $t.Score; foreach ($r in $t.Reasons) { $reasons.Add($r) }; $ev = $t.Evidence
        }
        # 「開啟」不等於「執行」：腳本若預設由編輯器開啟，或由非檔案總管的程式 (編輯器) 的 Jump List 記錄，降為低分
        if ($ext -notin @('.exe', '.scr', '.com', '.pif', '.msi', '.cpl', '.lnk')) {
            $h = Get-FxOpenHandler $ext
            if ($App -and $App -notmatch '檔案總管') { $reasons.Add("由 $App 開啟 (編輯/檢視，非執行)"); $score = [Math]::Min($score, 10) }
            elseif ($h -and $h -notmatch $script:FxExecHandlerRx) { $reasons.Add("此類檔案預設以 $h 開啟 (非 Windows Script Host)，雙擊不會執行"); $score = [Math]::Min($score, 10) }
        }
    } elseif ($ext -in @('.iso', '.img', '.vhd', '.vhdx')) {
        $kind = '磁碟映像'
        $pt = Get-FxPathTraits $Target
        $reasons.Add('開啟磁碟映像檔 (常用來繞過 MOTW 下載標記)'); $score += 15 + [int]($pt.Score * 0.5)
        if ($Target -match $script:FxCrackRx) { $reasons.Add('名稱顯示為破解/修改版軟體'); $score += 20 }
    } elseif ($ext -in @('.zip', '.rar', '.7z')) {
        $kind = '壓縮檔'
        if ($Target -match $script:FxCrackRx) { $reasons.Add('開啟名稱為破解/修改版軟體的壓縮檔 (竊取程式最主要的散布管道)'); $score += 25 }
    } elseif ($name -and (Test-FxDoubleExtension $name)) {
        $reasons.Add("雙副檔名偽裝 ($name)"); $score += 40
    }
    if ($Arguments) {
        $ct = Get-FxCommandLineTraits $Arguments
        if ($ct.Score -gt 0) { foreach ($r in $ct.Reasons) { $reasons.Add("捷徑參數：$r") }; $score += $ct.Score }
    }
    $recent = ($Opened -is [datetime]) -and $Opened -ge $script:FX.Since
    if (-not $recent -and $score -ge 25 -and $score -lt 50 -and -not ($reasons -match '回溯範圍')) { $reasons.Add("最後開啟時間早於回溯範圍 ($($script:FX.DaysBack) 天)"); $score = 20 }
    if ($score -lt 0) { $score = 0 }
    return @{ Score = $score; Reasons = $reasons; Evidence = $ev; Kind = $kind }
}

# ---------------------------------------------------------------------
# 第七階段主程式
# ---------------------------------------------------------------------
function Invoke-FxPhase7 {
    $PhaseId = 'P7'
    Write-FxLog '第七階段：執行痕跡與即時系統狀態' -Level PHASE
    $FX = $script:FX
    $execIndex = @{}   # lower(path) -> @{ Count; Sources }
    $addExec = {
        param([string]$Path, [string]$Source)
        if (-not $Path) { return }
        $k = $Path.ToLowerInvariant()
        if (-not $execIndex.ContainsKey($k)) { $execIndex[$k] = @{ Count = 0; Sources = New-Object System.Collections.Generic.List[string] } }
        $execIndex[$k].Count++
        if (-not $execIndex[$k].Sources.Contains($Source)) { $execIndex[$k].Sources.Add($Source) }
    }
    $traceFinding = {
        param($Row, $Measure, [string]$Source)
        $ev = $Measure.Evidence
        if ($ev -and $ev.Exists -and -not $ev.SHA256 -and $ev.Size -le 1GB) {
            try { $ev = Get-FxFileEvidence -Path $Row.Path; if (-not $ev.SHA256) { $ev.SHA256 = (Get-FileHash -LiteralPath $Row.Path -Algorithm SHA256 -ErrorAction Stop).Hash } } catch { }
        }
        $null = Add-FxFinding -Phase $PhaseId -Category 'Process Execution' -Title ("曾執行的可疑程式 ({0})：{1}" -f $Source, [IO.Path]::GetFileName($Row.Path)) -Path $Row.Path `
            -Score $Row.Score -Reasons @($Measure.Reasons) -Evidence $ev -Source $Source `
            -Recommendation '確認此程式的來源與用途；若無法說明，連同同時段下載/建立的檔案一併調查。' `
            -Extra @{ LastRun = $Row.LastRun; RunCount = $Row.RunCount }
    }

    # ---------------- UserAssist ----------------
    Invoke-FxStep $PhaseId 'UserAssist 執行紀錄 (HKCU，ROT13 解碼)' {
        $base = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist'
        $rows = @()
        $guidType = @{ 'CEBFF5CD-ACE2-4F4F-9178-9926F41749EA' = '執行檔'; 'F4E57C4B-2036-45F0-A9AB-443BCFE33D9F' = '捷徑' }
        foreach ($g in @(Get-ChildItem -LiteralPath $base -ErrorAction Stop)) {
            $gid = $g.PSChildName.Trim('{', '}').ToUpperInvariant()
            if (-not $guidType.ContainsKey($gid)) { continue }
            $key = $null
            try { $key = Get-Item -LiteralPath (Join-Path $g.PSPath 'Count') -ErrorAction Stop } catch { continue }
            foreach ($vn in $key.GetValueNames()) {
                $name = ConvertFrom-FxRot13 $vn
                if ($name -match '^UEME_CTL') { continue }
                $data = $key.GetValue($vn, $null)
                if (-not ($data -is [byte[]])) { continue }
                $d = ConvertFrom-FxUserAssistData $data
                $path = Resolve-FxKnownFolderPath $name
                $isPath = $path -match '^[A-Za-z]:\\'
                $rows += [pscustomobject]@{
                    Type = $guidType[$gid]; Name = $name; Path = $(if ($isPath) { $path } else { '' })
                    RunCount = $d.RunCount; FocusCount = $d.FocusCount; FocusSeconds = [int]($d.FocusMs / 1000)
                    LastRun = Format-FxTime $d.LastRun; LastRunDt = $d.LastRun; Score = 0; Risk = ''; Reasons = ''
                }
            }
        }
        $n = 0
        foreach ($r in $rows) {
            if (-not $r.Path -or $r.Type -ne '執行檔') { continue }
            if ($r.Path -notmatch '(?i)\.(exe|scr|com|pif|bat|cmd|ps1|vbs|vbe|js|jse|hta|wsf|msi|cpl)$') { continue }
            & $addExec $r.Path 'UserAssist'
            $m = Measure-FxExecutionTrace -Path $r.Path -LastRun $r.LastRunDt
            $score = $m.Score
            $r.Score = $score; $r.Risk = Get-FxSeverityLabel (Get-FxSeverity $score); $r.Reasons = (@($m.Reasons) -join '；')
            if ($score -ge 30) { & $traceFinding $r $m 'UserAssist'; $n++ }
        }
        $dl = @($rows | Where-Object { $_.Path -and $_.Type -eq '執行檔' -and $_.Score -ge 10 -and $_.Score -lt 30 -and ($_.LastRunDt -is [datetime]) -and $_.LastRunDt -ge $FX.Since -and $_.Reasons -match 'Downloads' })
        if ($dl.Count -ge 3) {
            $null = Add-FxFinding -Phase $PhaseId -Category 'Risky Behavior' -Title ("近 {0} 天從 Downloads 執行了 {1} 個未簽章或已刪除的程式" -f $FX.DaysBack, $dl.Count) -Path (Join-Path $env:USERPROFILE 'Downloads') -Score 20 `
                -Reasons @('執行來路不明的免安裝程式/遊戲/工具是資訊竊取程式最主要的感染途徑；此項是風險行為，不是感染證據', ('例：' + (($dl | Sort-Object LastRunDt -Descending | Select-Object -First 6 | ForEach-Object { "$([IO.Path]::GetFileName($_.Path)) ($($_.LastRun))" }) -join '、'))) `
                -Source 'UserAssist' -Recommendation '只從官方網站下載軟體；遊戲/工具請優先使用官方商店 (Steam 等)。'
        }
        Save-FxData 'P7_UserAssist' ($rows | Sort-Object Score, LastRunDt -Descending | Select-Object Type, Name, Path, RunCount, FocusCount, FocusSeconds, LastRun, Score, Risk, Reasons)
        Add-FxCoverage -Area ProcessHistory -Check 'UserAssist 執行紀錄' -Status Done -Note '僅記錄透過檔案總管/開始功能表啟動的 GUI 程式'
        Write-FxLog ("UserAssist：{0} 筆，可疑 {1} 筆" -f $rows.Count, $n) -Level OK
    }

    # ---------------- BAM ----------------
    Invoke-FxStep $PhaseId 'BAM 背景活動管理員執行紀錄 (HKLM，唯讀)' {
        $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        $key = $null; $denied = $false
        foreach ($k in @("HKLM:\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings\$sid", "HKLM:\SYSTEM\CurrentControlSet\Services\bam\UserSettings\$sid")) {
            try { $key = Get-Item -LiteralPath $k -ErrorAction Stop; break }
            catch { if ($_.Exception.Message -match '(?i)not allowed|denied|拒絕|不允許') { $denied = $true } }
        }
        if (-not $key) {
            $why = if ($denied) { '登錄機碼權限僅限 SYSTEM / 系統管理員' } else { '找不到 BAM 機碼' }
            Add-FxSkipped -Phase $PhaseId -Item 'BAM 執行紀錄' -Reason $why
            Add-FxCoverage -Area ProcessHistory -Check 'BAM 執行紀錄' -Status Skipped -Note $why
            return
        }
        $rows = @(); $n = 0
        foreach ($vn in $key.GetValueNames()) {
            if ($vn -notmatch '^\\Device\\') { continue }
            $data = $key.GetValue($vn, $null)
            $last = $null
            if ($data -is [byte[]] -and $data.Length -ge 8) { try { $last = [DateTime]::FromFileTime([BitConverter]::ToInt64($data, 0)) } catch { } }
            $path = Convert-FxDevicePath $vn
            $row = [pscustomobject]@{ Path = $path; DevicePath = $vn; LastRun = Format-FxTime $last; LastRunDt = $last; RunCount = ''; Score = 0; Risk = ''; Reasons = '' }
            & $addExec $path 'BAM'
            $m = Measure-FxExecutionTrace -Path $path -LastRun $last
            $score = $m.Score
            $row.Score = $score; $row.Risk = Get-FxSeverityLabel (Get-FxSeverity $score); $row.Reasons = (@($m.Reasons) -join '；')
            if ($score -ge 30) { & $traceFinding $row $m 'BAM'; $n++ }
            $rows += $row
        }
        Save-FxData 'P7_BAM' ($rows | Sort-Object Score, LastRunDt -Descending | Select-Object Path, DevicePath, LastRun, Score, Risk, Reasons)
        Add-FxCoverage -Area ProcessHistory -Check 'BAM 執行紀錄' -Status Done
        Write-FxLog ("BAM：{0} 筆，可疑 {1} 筆" -f $rows.Count, $n) -Level OK
    }


    # ---------------- Recent LNK / Jump Lists ----------------
    Invoke-FxStep $PhaseId '最近使用的項目 (Recent LNK) 與跳躍清單 (Jump Lists)，純位元組解析' {
        $R = Join-Path $env:APPDATA 'Microsoft\Windows\Recent'
        if (-not [IO.Directory]::Exists($R)) { Add-FxCoverage -Area ProcessHistory -Check 'Recent LNK / Jump Lists' -Status NotApplicable -Note '找不到 Recent 資料夾'; return }
        $rows = New-Object System.Collections.Generic.List[object]
        $bad = 0
        foreach ($f in @(Get-ChildItem -LiteralPath $R -Filter '*.lnk' -File -Force -ErrorAction SilentlyContinue)) {
            try { $l = Read-FxLnk (Read-FxFileBytesShared $f.FullName 2MB) } catch { $bad++; continue }
            if (-not $l.Valid) { $bad++; continue }
            $rows.Add([pscustomobject]@{ Source = 'Recent LNK'; App = ''; Target = $l.Target; Arguments = (Protect-FxText $l.Arguments 300); FirstOpened = Format-FxTime $f.CreationTime; Opened = Format-FxTime $f.LastWriteTime; OpenedDt = $f.LastWriteTime; AccessCount = ''; Pinned = ''; Host = $l.MachineId; DriveType = $l.DriveType; Score = 0; Risk = ''; Kind = ''; Reasons = '' })
        }
        $autoDir = Join-Path $R 'AutomaticDestinations'
        foreach ($f in @(Get-ChildItem -LiteralPath $autoDir -Filter '*.automaticDestinations-ms' -File -Force -ErrorAction SilentlyContinue)) {
            $appId = $f.BaseName.Split('.')[0].ToLowerInvariant()
            $app = if ($script:FxJumpListAppIds.ContainsKey($appId)) { $script:FxJumpListAppIds[$appId] } else { "AppID $appId" }
            $st = $null
            try { $st = Read-FxCompoundFile (Read-FxFileBytesShared $f.FullName 20MB) } catch { $bad++; continue }
            if ($st.ContainsKey('DestList')) {
                foreach ($d in @(Read-FxDestList $st['DestList'])) {
                    $args0 = ''
                    $sn = '{0:x}' -f $d.EntryId
                    if ($st.ContainsKey($sn)) { $l = Read-FxLnk $st[$sn]; if ($l.Valid) { $args0 = $l.Arguments; if (-not $d.Path -and $l.Target) { $d.Path = $l.Target } } }
                    $rows.Add([pscustomobject]@{ Source = 'Jump List'; App = $app; Target = $d.Path; Arguments = (Protect-FxText $args0 300); FirstOpened = ''; Opened = Format-FxTime $d.LastAccess; OpenedDt = $d.LastAccess; AccessCount = $d.AccessCount; Pinned = $d.Pinned; Host = $d.Hostname; DriveType = ''; Score = 0; Risk = ''; Kind = ''; Reasons = '' })
                }
            } else {
                foreach ($k in @($st.Keys)) {
                    $l = Read-FxLnk $st[$k]
                    if ($l.Valid -and $l.Target) { $rows.Add([pscustomobject]@{ Source = 'Jump List'; App = $app; Target = $l.Target; Arguments = (Protect-FxText $l.Arguments 300); FirstOpened = ''; Opened = ''; OpenedDt = $null; AccessCount = ''; Pinned = ''; Host = $l.MachineId; DriveType = $l.DriveType; Score = 0; Risk = ''; Kind = ''; Reasons = '' }) }
                }
            }
        }
        foreach ($f in @(Get-ChildItem -LiteralPath (Join-Path $R 'CustomDestinations') -Filter '*.customDestinations-ms' -File -Force -ErrorAction SilentlyContinue)) {
            $appId = $f.BaseName.Split('.')[0].ToLowerInvariant()
            $app = if ($script:FxJumpListAppIds.ContainsKey($appId)) { $script:FxJumpListAppIds[$appId] } else { "AppID $appId" }
            $ls = @(); try { $ls = @(Read-FxCustomDestinations (Read-FxFileBytesShared $f.FullName 20MB)) } catch { $bad++; continue }
            foreach ($l in $ls) {
                if (-not $l.Target) { continue }
                $rows.Add([pscustomobject]@{ Source = 'Jump List 工作 (Custom)'; App = $app; Target = $l.Target; Arguments = (Protect-FxText $l.Arguments 300); FirstOpened = ''; Opened = Format-FxTime $f.LastWriteTime; OpenedDt = $f.LastWriteTime; AccessCount = ''; Pinned = ''; Host = $l.MachineId; DriveType = $l.DriveType; Score = 0; Risk = ''; Kind = ''; Reasons = '' })
            }
        }
        $done = @{}
        foreach ($f0 in $FX.Findings) { if ($f0.Path) { $done[$f0.Path.ToLowerInvariant()] = $true } }   # 其他階段已列出的路徑不重複
        $n = 0
        foreach ($r in $rows) {
            # 參數以遮蔽後的文字評分 (避免任何祕密進入記憶體以外的地方)
            $m = Measure-FxRecentItem -Target $r.Target -Opened $r.OpenedDt -Arguments $r.Arguments -App $r.App
            $r.Score = $m.Score; $r.Kind = $m.Kind; $r.Risk = Get-FxSeverityLabel (Get-FxSeverity $m.Score); $r.Reasons = (@($m.Reasons) -join '；')
            if ($m.Kind -eq '執行/腳本' -and $r.Target -match '^[A-Za-z]:\\') { & $addExec $r.Target $r.Source }
            $key = ([string]$r.Target).ToLowerInvariant()
            if ($m.Score -ge 30 -and -not $done.ContainsKey($key)) {
                $done[$key] = $true; $n++
                $ev = $m.Evidence
                if ($ev -and $ev.Exists -and -not $ev.SHA256 -and $ev.Size -le 1GB) { try { $ev.SHA256 = (Get-FileHash -LiteralPath $r.Target -Algorithm SHA256 -ErrorAction Stop).Hash } catch { } }
                $null = Add-FxFinding -Phase $PhaseId -Category 'Recent Files' -Title ("曾開啟的可疑項目 ({0}{1})：{2}" -f $r.Source, $(if ($r.App) { " / $($r.App)" } else { '' }), [IO.Path]::GetFileName($r.Target)) -Path $r.Target `
                    -Score $m.Score -Reasons @($m.Reasons) -Evidence $ev -Source $r.Source `
                    -Recommendation '確認此檔案的來源；若是從網路下載的破解軟體/映像檔/腳本，連同同時段的其他活動一併調查。' `
                    -Extra @{ Opened = $r.Opened; AccessCount = $r.AccessCount }
            }
        }
        Save-FxData 'P7_RecentItems' ($rows | Sort-Object Score, OpenedDt -Descending | Select-Object Source, App, Kind, Target, Arguments, FirstOpened, Opened, AccessCount, Pinned, Host, DriveType, Score, Risk, Reasons)
        Add-FxCoverage -Area ProcessHistory -Check 'Recent LNK / Jump Lists' -Status Done -Note '只記錄透過檔案總管/支援 Jump List 的程式開啟的項目；使用者可自行清除'
        Add-FxCoverage -Area DownloadSource -Check '最近開啟的下載檔案 (Recent / Jump Lists)' -Status Done
        Write-FxLog ("Recent / Jump Lists：{0} 筆 (Recent {1}、Jump List {2}、Custom {3})，無法解析 {4} 個檔案，可疑 {5} 項" -f $rows.Count, @($rows | Where-Object Source -eq 'Recent LNK').Count, @($rows | Where-Object Source -eq 'Jump List').Count, @($rows | Where-Object Source -like '*Custom*').Count, $bad, $n) -Level OK
    }

    # ---------------- 執行中程序快照 ----------------
    $procs = @(); $byPid = @{}; $selfPids = @{}
    Invoke-FxStep $PhaseId '執行中程序快照 (Win32_Process)' {
        $script:FxProcSnapshot = @(Get-CimInstance -ClassName Win32_Process -ErrorAction Stop)
    }
    $procs = @($script:FxProcSnapshot | Where-Object { $_ })
    foreach ($p in $procs) { $byPid[[int]$p.ProcessId] = $p }
    # 排除本工具自身及其上層程序 (啟動器 / 終端機)
    $cur = [int]$PID; $guard = 0
    while ($cur -and $byPid.ContainsKey($cur) -and $guard -lt 6) { $selfPids[$cur] = $true; $cur = [int]$byPid[$cur].ParentProcessId; $guard++ }

    # ---------------- TCP 連線 ----------------
    $connByPid = @{}; $listenByPid = @{}; $listenByPort = @{}
    Invoke-FxStep $PhaseId '目前 TCP 連線 (Get-NetTCPConnection，不做反向 DNS)' {
        $tcp = @(Get-NetTCPConnection -ErrorAction Stop)
        $rows = @()
        foreach ($c in $tcp) {
            $state = [string]$c.State
            $pidN = [int]$c.OwningProcess
            $p = $byPid[$pidN]
            $pname = if ($p) { [string]$p.Name } else { '' }
            $ppath = if ($p) { [string]$p.ExecutablePath } else { '' }
            if ($state -eq 'Listen') {
                $ls = Get-FxAddressScope $c.LocalAddress
                $listenByPort[[int]$c.LocalPort] = $pidN
                if ($ls -eq 'Loopback') { continue }
                if (-not $listenByPid.ContainsKey($pidN)) { $listenByPid[$pidN] = New-Object System.Collections.Generic.List[string] }
                $listenByPid[$pidN].Add(("{0}:{1}" -f $c.LocalAddress, $c.LocalPort))
                $rows += [pscustomobject]@{ State = $state; Process = $pname; PID = $pidN; Path = $ppath; Local = ("{0}:{1}" -f $c.LocalAddress, $c.LocalPort); Remote = ''; Scope = $ls; Since = Format-FxTime $c.CreationTime }
                continue
            }
            if ($state -notin @('Established', 'SynSent', 'CloseWait')) { continue }
            $rs = Get-FxAddressScope $c.RemoteAddress
            if ($rs -eq 'Loopback') { continue }
            if ($rs -eq 'Public' -and $state -ne 'CloseWait') {
                if (-not $connByPid.ContainsKey($pidN)) { $connByPid[$pidN] = New-Object System.Collections.Generic.List[string] }
                $connByPid[$pidN].Add(("{0}:{1}" -f $c.RemoteAddress, $c.RemotePort))
            }
            $rows += [pscustomobject]@{ State = $state; Process = $pname; PID = $pidN; Path = $ppath; Local = ("{0}:{1}" -f $c.LocalAddress, $c.LocalPort); Remote = ("{0}:{1}" -f $c.RemoteAddress, $c.RemotePort); Scope = $rs; Since = Format-FxTime $c.CreationTime }
        }
        Save-FxData 'P7_TcpConnections' ($rows | Sort-Object Scope, Process)
        Add-FxCoverage -Area Network -Check '目前 TCP 連線快照' -Status Partial -Note '僅為執行當下的快照，無法看到過去的連線'
        Write-FxLog ("TCP：對外連線 {0} 條 (公開 IP {1} 條)，非本機監聽 {2} 個" -f @($rows | Where-Object { $_.State -ne 'Listen' }).Count, @($rows | Where-Object { $_.State -ne 'Listen' -and $_.Scope -eq 'Public' }).Count, @($rows | Where-Object { $_.State -eq 'Listen' }).Count) -Level OK
    }

    # ---------------- 執行中程序評估 ----------------
    Invoke-FxStep $PhaseId '執行中程序評估 (路徑/簽章/命令列/父程序/連線)' {
        if (-not $procs.Count) { Add-FxCoverage -Area Executables -Check '執行中程序映像驗證' -Status Error -Note '無法取得程序清單'; return }
        $officeOrBrowser = '^(?i)(winword|excel|powerpnt|outlook|msaccess|onenote|mspub|visio|acrord32|acrobat|foxitpdfreader|chrome|msedge|firefox|brave|opera|iexplore|thunderbird)\.exe$'
        $shellChild = '^(?i)(powershell|pwsh|cmd|mshta|wscript|cscript|rundll32|regsvr32|bitsadmin|certutil|msiexec|installutil|msbuild)\.exe$'
        $noPath = @($procs | Where-Object { -not $_.ExecutablePath -and [int]$_.ProcessId -gt 4 })
        $groups = @($procs | Where-Object { $_.ExecutablePath -and -not $selfPids.ContainsKey([int]$_.ProcessId) } | Group-Object { ([string]$_.ExecutablePath).ToLowerInvariant() })
        $rows = @(); $n = 0
        foreach ($g in $groups) {
            $items = @($g.Group)
            $path = [string]$items[0].ExecutablePath
            & $addExec $path '執行中'
            $best = $null; $bestCmd = ''
            foreach ($c in @($items | ForEach-Object { [string]$_.CommandLine } | Where-Object { $_ } | Select-Object -Unique -First 25)) {
                $mm = Measure-FxExecutable -CommandLine $c -ImagePath $path -NoHash
                if (-not $best -or $mm.Score -gt $best.Score) { $best = $mm; $bestCmd = $c }
            }
            if (-not $best) { $best = Measure-FxExecutable -CommandLine ('"{0}"' -f $path) -ImagePath $path -NoHash }
            $score = $best.Score
            $ev = $best.Evidence
            $trusted = ($ev -and $ev.SignatureStatus -eq 'Valid' -and (Test-FxTrustedPublisher $ev.Publisher))
            $userLoc = $best.PathTraits.Location -in @('Temp', 'Downloads', 'Public', 'AppData', 'UserProfile', 'RecycleBin', 'ProgramData')
            if ($ev -and -not $ev.Exists) { $best.Reasons.Add('執行中程序的映像檔已不在磁碟上 (執行後自我刪除)'); $score += 30 }
            $parents = @()
            foreach ($it in $items) {
                $pp = $byPid[[int]$it.ParentProcessId]
                if ($pp) { $parents += [string]$pp.Name }
                if ($pp -and ([string]$pp.Name -match $officeOrBrowser) -and ([string]$it.Name -match $shellChild)) {
                    if (-not ($best.Reasons -contains "由 $($pp.Name) 啟動指令直譯器 ($($it.Name))")) { $best.Reasons.Add("由 $($pp.Name) 啟動指令直譯器 ($($it.Name))"); $score += 25 }
                }
            }
            $remote = @(); $listen = @()
            foreach ($it in $items) {
                $pn = [int]$it.ProcessId
                if ($connByPid.ContainsKey($pn)) { $remote += @($connByPid[$pn] | ForEach-Object { $_ }) }
                if ($listenByPid.ContainsKey($pn)) { $listen += @($listenByPid[$pn] | ForEach-Object { $_ }) }
            }
            $remote = @($remote | Select-Object -Unique); $listen = @($listen | Select-Object -Unique)
            if (-not $trusted -and $userLoc) {
                if ($remote.Count) { $best.Reasons.Add(("目前有 {0} 條對外連線 (例：{1})" -f $remote.Count, (($remote | Select-Object -First 3) -join ', '))); $score += 10 }
                if ($listen.Count) { $best.Reasons.Add(("在非本機介面監聽連線埠 ({0})" -f (($listen | Select-Object -First 3) -join ', '))); $score += 10 }
            }
            if ($score -lt 0) { $score = 0 }
            $start = @($items | ForEach-Object { $_.CreationDate } | Where-Object { $_ } | Sort-Object | Select-Object -First 1)
            $row = [pscustomobject]@{
                Name = [string]$items[0].Name; PIDs = ((@($items | ForEach-Object { $_.ProcessId }) | Select-Object -First 10) -join ',')
                Instances = $items.Count; Parents = ((@($parents | Select-Object -Unique)) -join ',')
                Path = $path; Signature = (Get-FxSignatureLabel $ev); Location = $best.PathTraits.Location
                CommandLine = (Protect-FxText $bestCmd 300); Started = $(if ($start.Count) { Format-FxTime $start[0] } else { '' })
                PublicConnections = $remote.Count; RemoteSample = (($remote | Select-Object -First 5) -join ', '); Listening = ($listen -join ', ')
                Score = $score; Risk = Get-FxSeverityLabel (Get-FxSeverity $score); Reasons = (@($best.Reasons | Select-Object -Unique) -join '；')
            }
            $rows += $row
            if ($score -ge 30) {
                $fev = $ev
                if ($ev -and $ev.Exists -and -not $ev.SHA256) { try { $ev.SHA256 = (Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction Stop).Hash } catch { } }
                $null = Add-FxFinding -Phase $PhaseId -Category 'Running Process' -Title ("可疑的執行中程序：{0} (PID {1})" -f $row.Name, $row.PIDs) -Path $path -Score $score `
                    -Reasons @($best.Reasons) -Evidence $fev -Source 'Win32_Process' `
                    -Recommendation '本工具不會終止程序。請確認程式來源；若確認惡意，先中斷網路再處理，並保留記憶體/檔案證據。' `
                    -RemediationCommand ("Stop-Process -Id {0} -Force   # 僅於確認惡意且已授權後執行" -f (($row.PIDs -split ',')[0])) `
                    -Extra @{ ProcessStart = $row.Started; Domains = '' }
                $n++
            }
        }
        Save-FxData 'P7_Processes' ($rows | Sort-Object Score -Descending)
        $st = if ($noPath.Count -gt 0 -and -not $FX.IsAdmin) { 'Partial' } else { 'Done' }
        Add-FxCoverage -Area Executables -Check '執行中程序映像驗證' -Status $st -Note $(if ($st -eq 'Partial') { "$($noPath.Count) 個程序 (系統/其他帳號/已提權) 無法讀取路徑，需要系統管理員" } else { '' })
        Write-FxLog ("執行中程序：{0} 個 (不同映像 {1} 個，無法讀取路徑 {2} 個)，可疑 {3} 個" -f $procs.Count, $groups.Count, $noPath.Count, $n) -Level OK
    }

    # ---------------- DNS 快取 ----------------
    Invoke-FxStep $PhaseId 'DNS 用戶端快取 (Get-DnsClientCache，不清除)' {
        $cache = @(Get-DnsClientCache -ErrorAction Stop)
        $names = @($cache | ForEach-Object { ([string]$_.Entry).ToLowerInvariant().TrimEnd('.') } | Where-Object { $_ } | Select-Object -Unique)
        $hits = @()
        foreach ($d in $names) {
            $t = Test-FxSuspiciousDomain $d
            if ($t.Score -gt 0) {
                $data = @($cache | Where-Object { ([string]$_.Entry).TrimEnd('.') -ieq $d -and $_.Data } | ForEach-Object { [string]$_.Data } | Select-Object -Unique -First 3)
                $hits += [pscustomobject]@{ Domain = $d; ResolvedTo = ($data -join ', '); Score = $t.Score; Reason = $t.Reason }
            }
        }
        Save-FxData 'P7_DnsCacheFlagged' $hits
        $FX.Data['P7_DnsCacheCount'] = $names.Count
        $hi = @($hits | Where-Object { $_.Score -ge 30 })
        $lo = @($hits | Where-Object { $_.Score -lt 30 })
        if ($hi.Count) {
            $null = Add-FxFinding -Phase $PhaseId -Category 'DNS Cache' -Title ("DNS 快取中有竊取程式常用的服務網域 ({0} 個)" -f $hi.Count) -Path (($hi | Select-Object -First 8 | ForEach-Object { $_.Domain }) -join ', ') `
                -Score 30 -Reasons @('近期有程式查詢這些網域：' + (($hi | ForEach-Object { $_.Domain }) -join '、'), $hi[0].Reason, 'DNS 快取無法顯示是哪個程式查詢，需與執行中程序/連線交叉比對') -Source 'DNS Client Cache' `
                -Recommendation '若您未使用 Telegram Bot、ngrok、Pastebin 等服務，請找出查詢這些網域的程式。' -Extra @{ Domains = (($hi | ForEach-Object { $_.Domain }) -join ', ') }
        }
        if ($lo.Count) {
            $null = Add-FxFinding -Phase $PhaseId -Category 'DNS Cache' -Title ("DNS 快取中有檔案分享/高風險 TLD 網域 ({0} 個)" -f $lo.Count) -Path (($lo | Select-Object -First 8 | ForEach-Object { $_.Domain }) -join ', ') `
                -Score 12 -Reasons @('一般使用也常見，僅供交叉比對：' + (($lo | Select-Object -First 15 | ForEach-Object { $_.Domain }) -join '、')) -Source 'DNS Client Cache'
        }
        Add-FxCoverage -Area Network -Check 'DNS 用戶端快取' -Status Partial -Note '只包含 TTL 未過期的記錄，且無法對應到查詢的程式'
        Write-FxLog ("DNS 快取：{0} 個網域，標記 {1} 個 (高訊號 {2})" -f $names.Count, $hits.Count, $hi.Count) -Level OK
    }

    # ---------------- hosts 檔 ----------------
    Invoke-FxStep $PhaseId 'hosts 檔案 (唯讀)' {
        $hp = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
        $ev = Get-FxFileEvidence -Path $hp -NoSignature
        $lines = @(Get-Content -LiteralPath $hp -Encoding UTF8 -ErrorAction Stop)
        $secRx = '(?i)(^|\.)(microsoft\.com|windowsupdate\.(com|microsoft\.com)|update\.microsoft\.com|msftncsi\.com|smartscreen|wdcp\.microsoft|defender|virustotal\.com|malwarebytes|kaspersky|eset\.com|avast\.com|avg\.com|bitdefender|norton|symantec|mcafee|sophos|trendmicro|f-secure|avira|hybrid-analysis|any\.run|clamav|sysinternals)'
        $telemetryRx = '(?i)(telemetry|vortex|watson|settings-win|data\.microsoft\.com|events\.data|diagnostic|oca\.|feedback\.|sqm\.)'
        $licenseRx = '(?i)(adobe|autodesk|jetbrains|corel|wondershare|activation|licens)'
        $sensitiveRx = '(?i)(^|\.)(google\.|gmail\.|facebook\.|instagram\.|microsoft|live\.com|outlook\.|office\.com|apple\.com|icloud\.|paypal\.|binance\.|coinbase\.|kraken\.|metamask\.|github\.com|gitlab\.com|steamcommunity|steampowered|discord|telegram|line\.me|bank|amazon\.|openai\.com|anthropic\.com|claude\.ai)'
        $rows = @(); $groups = @{ Security = @(); Redirect = @(); License = @(); Other = @() }
        $i = 0
        foreach ($l in $lines) {
            $i++
            $t = ($l -replace '#.*$', '').Trim()
            if (-not $t) { continue }
            $parts = @($t -split '\s+')
            if ($parts.Count -lt 2) { continue }
            $ip = $parts[0]
            foreach ($h in $parts[1..($parts.Count - 1)]) {
                $scope = Get-FxAddressScope $ip
                $block = ($scope -in @('Loopback', 'Unspecified'))
                $cls = 'Benign'; $sc = 0; $why = ''
                if ($h -match '(?i)^(localhost|localhost\.localdomain|broadcasthost|ip6-.*)$' -or $h -match '(?i)\.(local|localhost|test|internal|lan|home\.arpa)$' -or $h -match '(?i)(docker|kubernetes)\.internal$') { $cls = 'Benign' }
                elseif ($block -and $h -match $telemetryRx) { $cls = 'Telemetry'; $sc = 5; $why = '封鎖遙測網域 (隱私工具常見)' }
                elseif ($block -and $h -match $secRx) { $cls = 'Security'; $sc = 55; $why = '封鎖資安/系統更新網域 (惡意程式常用來阻止防毒更新)' }
                elseif ($block -and $h -match $licenseRx) { $cls = 'License'; $sc = 20; $why = '封鎖軟體授權驗證網域 (破解軟體常見，而破解軟體是竊取程式主要散布管道)' }
                elseif (-not $block -and $scope -eq 'Public' -and $h -match $sensitiveRx) { $cls = 'Redirect'; $sc = 60; $why = "將重要網域導向其他 IP ($ip)，可能為網域挾持/釣魚" }
                elseif (-not $block -and $scope -eq 'Public') { $cls = 'Other'; $sc = 10; $why = "自訂導向公開 IP ($ip)" }
                elseif ($block) { $cls = 'Block'; $sc = 0; $why = '封鎖 (廣告/一般)' }
                else { $cls = 'Private'; $sc = 0; $why = '導向區網/本機位址' }
                $rows += [pscustomobject]@{ Line = $i; Address = $ip; Host = $h; Class = $cls; Score = $sc; Reason = $why }
                if ($groups.ContainsKey($cls)) { $groups[$cls] += $h }
            }
        }
        Save-FxData 'P7_HostsEntries' $rows
        $recent = $ev -and (ConvertTo-FxDate $ev.LastWriteTime) -and (ConvertTo-FxDate $ev.LastWriteTime) -ge $FX.Since
        $mod = if ($recent) { "hosts 檔於 $($ev.LastWriteTime) 修改 (在回溯範圍內)" } else { '' }
        $mk = {
            param($Hosts, [int]$Score, [string]$Title, [string]$Why, [string]$Rec)
            $null = Add-FxFinding -Phase $PhaseId -Category 'Hosts File' -Title ("{0} ({1} 個)" -f $Title, $Hosts.Count) -Path $hp -Score ($Score + $(if ($recent) { 10 } else { 0 })) `
                -Reasons @($Why, ('網域：' + (($Hosts | Select-Object -Unique -First 12) -join '、')), $mod) -Evidence $ev -Source 'hosts' -Recommendation $Rec `
                -RemediationCommand "notepad `"$hp`"   # 以系統管理員開啟，確認後刪除對應行 (本工具未修改)"
        }
        if ($groups.Security.Count) { & $mk $groups.Security 55 'hosts 封鎖資安/更新網域' '惡意程式常修改 hosts 阻止防毒更新或線上掃描' '確認是否為您自行加入；若否，視為遭竄改。' }
        if ($groups.Redirect.Count) { & $mk $groups.Redirect 60 'hosts 將重要網域導向其他 IP' '可能導向釣魚網站以竊取帳密' '若非您自行設定，請立即移除並從乾淨裝置更換相關帳號密碼。' }
        if ($groups.License.Count) { & $mk $groups.License 20 'hosts 封鎖軟體授權驗證網域' '常見於破解軟體；破解軟體是資訊竊取程式的主要散布管道' '確認是否安裝過破解/來路不明的軟體。' }
        if ($groups.Other.Count) { & $mk $groups.Other 10 'hosts 自訂導向公開 IP' '需確認是否為您自行設定' '確認每一筆導向的用途。' }
        Add-FxCoverage -Area Network -Check 'hosts 檔案' -Status Done
        Write-FxLog ("hosts：有效項目 {0} 筆 (封鎖資安 {1} / 導向重要網域 {2} / 授權封鎖 {3})；最後修改 {4}" -f $rows.Count, $groups.Security.Count, $groups.Redirect.Count, $groups.License.Count, $ev.LastWriteTime) -Level OK
    }

    # ---------------- Proxy ----------------
    Invoke-FxStep $PhaseId 'Proxy / PAC / WinHTTP / 環境變數 Proxy 設定' {
        $rows = @()
        $isTrustedProc = {
            param([int]$Port)
            $lp = $listenByPort[$Port]
            if (-not $lp) { return @{ Known = $false; Label = '找不到監聽此連線埠的程序'; Score = 20 } }
            $p = $byPid[[int]$lp]
            if (-not $p -or -not $p.ExecutablePath) { return @{ Known = $true; Label = "PID $lp (無法讀取路徑)"; Score = 10 } }
            $e = Get-FxFileEvidence -Path $p.ExecutablePath -NoHash
            $pt = Get-FxPathTraits $p.ExecutablePath
            $ok = ($e.SignatureStatus -eq 'Valid')
            $sc = if ($ok) { 0 } elseif ($pt.Location -in @('Temp', 'Downloads', 'Public', 'AppData', 'RecycleBin', 'ProgramData')) { 50 } else { 15 }
            return @{ Known = $true; Label = ("{0} ({1}, {2})" -f $p.Name, $p.ExecutablePath, (Get-FxSignatureLabel $e)); Score = $sc }
        }
        $evalProxy = {
            param([string]$Scope, [string]$Name, [string]$Value)
            $sc = 0; $why = @()
            if (-not $Value) { return }
            if ($Name -match 'AutoConfigURL') {
                if ($Value -match '^(?i)file:' -or $Value -match '^[A-Za-z]:\\') {
                    $pt = Get-FxPathTraits ($Value -replace '^(?i)file:/*', '' -replace '/', '\')
                    $sc = 30 + $pt.Score; $why += '使用本機檔案作為 PAC (惡意程式可藉此導流量)'
                } else {
                    $h = Get-FxUrlHost $Value
                    $s = Get-FxAddressScope $h
                    if ($s -eq 'Loopback') {
                        $port = 80; try { $port = ([Uri]$Value).Port } catch { }
                        $tp = & $isTrustedProc $port
                        $sc = [Math]::Max(15, $tp.Score); $why += "PAC 由本機連線埠 $port 提供：$($tp.Label)"
                    } elseif ($s -in @('Private', 'LinkLocal') -or $h -match '(?i)(^wpad\.|\.(local|lan|corp|internal)$)') { $sc = 10; $why += '區網 PAC (公司/學校網路常見)' }
                    else { $sc = 40; $why += "PAC 來自外部主機 $h (可能將流量導向攻擊者)" }
                }
            } else {
                $first = ($Value -split ';')[0] -replace '^(?i)(https?|socks\d?)=', ''
                $first = $first -replace '^(?i)[a-z0-9]+://', '' -replace '^[^@]*@', ''
                $hp = $first -split ':'
                $h = $hp[0]; $port = 0; if ($hp.Count -gt 1) { [void][int]::TryParse($hp[-1], [ref]$port) }
                $s = Get-FxAddressScope $h
                if ($h -ieq 'localhost') { $s = 'Loopback' }
                if ($s -eq 'Loopback') {
                    $tp = & $isTrustedProc $port
                    $sc = $tp.Score; $why += "本機 Proxy (連線埠 $port) 由 $($tp.Label) 提供"
                    if ($tp.Score -ge 50) { $why += '未簽章且位於使用者可寫目錄的本機 Proxy 可攔截所有瀏覽器流量 (中間人)' }
                } elseif ($s -in @('Private', 'LinkLocal') -or $h -match '(?i)\.(local|lan|corp|internal)$' -or $h -notmatch '\.') { $sc = 5; $why += '區網 Proxy (公司/學校網路常見)' }
                else { $sc = 30; $why += "所有流量經由外部 Proxy：$h" }
            }
            $script:FxProxyRows += [pscustomobject]@{ Scope = $Scope; Setting = $Name; Value = (Protect-FxProxyValue $Value); Score = $sc; Reasons = ($why -join '；') }
        }
        $script:FxProxyRows = @()
        foreach ($k in @(
                @{ S = 'HKCU'; P = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' },
                @{ S = 'HKLM'; P = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings' },
                @{ S = 'HKCU 原則'; P = 'HKCU:\Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings' },
                @{ S = 'HKLM 原則'; P = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings' })) {
            $it = $null; try { $it = Get-ItemProperty -LiteralPath $k.P -ErrorAction Stop } catch { continue }
            $enabled = ($it.PSObject.Properties['ProxyEnable'] -and [int]$it.ProxyEnable -eq 1)
            if ($it.PSObject.Properties['ProxyServer'] -and $it.ProxyServer) {
                if ($enabled) { & $evalProxy $k.S 'ProxyServer (已啟用)' ([string]$it.ProxyServer) }
                else { $script:FxProxyRows += [pscustomobject]@{ Scope = $k.S; Setting = 'ProxyServer (未啟用)'; Value = (Protect-FxProxyValue ([string]$it.ProxyServer)); Score = 0; Reasons = 'ProxyEnable=0，目前未生效' } }
            }
            if ($it.PSObject.Properties['AutoConfigURL'] -and $it.AutoConfigURL) { & $evalProxy $k.S 'AutoConfigURL (PAC)' ([string]$it.AutoConfigURL) }
        }
        try {
            $ws = (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Connections' -ErrorAction Stop).WinHttpSettings
            $w = ConvertFrom-FxWinHttpSettings $ws
            if (-not $w.Direct -and $w.Proxy) { & $evalProxy 'WinHTTP' 'WinHTTP Proxy' $w.Proxy }
            else { $script:FxProxyRows += [pscustomobject]@{ Scope = 'WinHTTP'; Setting = 'WinHTTP Proxy'; Value = '直接連線 (無 Proxy)'; Score = 0; Reasons = '' } }
        } catch { }
        foreach ($sc in 'Process', 'User', 'Machine') {
            foreach ($n in 'HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY') {
                $v = [Environment]::GetEnvironmentVariable($n, $sc)
                if ($v) { & $evalProxy "環境變數 ($sc)" $n $v }
            }
        }
        $rows = @($script:FxProxyRows)
        Save-FxData 'P7_Proxy' $rows
        foreach ($r in @($rows | Where-Object { $_.Score -ge 25 })) {
            $null = Add-FxFinding -Phase $PhaseId -Category 'Proxy' -Title ("可疑 Proxy 設定：{0} {1}" -f $r.Scope, $r.Setting) -Path $r.Value -Score $r.Score -Reasons @($r.Reasons) -Source 'Internet Settings' `
                -Recommendation '確認是否為您自行設定 (VPN/翻牆/開發除錯工具)；若否，可能遭中間人攔截，請從乾淨裝置變更密碼。'
        }
        Add-FxCoverage -Area Network -Check 'Proxy / PAC / WinHTTP 設定' -Status Done
        Write-FxLog ("Proxy：{0} 項設定，可疑 {1} 項" -f $rows.Count, @($rows | Where-Object { $_.Score -ge 25 }).Count) -Level OK
    }

    # ---------------- 瀏覽器擴充功能 ----------------
    Invoke-FxStep $PhaseId '瀏覽器擴充功能 (manifest.json / extensions.json，不讀 Preferences)' {
        $rows = @()
        $wallet = @{}
        foreach ($p in $FX.Indicators.walletExtensionIds.PSObject.Properties) { $wallet[$p.Name] = [string]$p.Value }
        $chromium = @(
            @{ B = 'Chrome'; P = "$env:LOCALAPPDATA\Google\Chrome\User Data" }, @{ B = 'Chrome Beta'; P = "$env:LOCALAPPDATA\Google\Chrome Beta\User Data" },
            @{ B = 'Chrome Canary'; P = "$env:LOCALAPPDATA\Google\Chrome SxS\User Data" }, @{ B = 'Chromium'; P = "$env:LOCALAPPDATA\Chromium\User Data" },
            @{ B = 'Edge'; P = "$env:LOCALAPPDATA\Microsoft\Edge\User Data" }, @{ B = 'Brave'; P = "$env:LOCALAPPDATA\BraveSoftware\Brave-Browser\User Data" },
            @{ B = 'Vivaldi'; P = "$env:LOCALAPPDATA\Vivaldi\User Data" }, @{ B = 'Opera'; P = "$env:APPDATA\Opera Software\Opera Stable"; Flat = $true },
            @{ B = 'Opera GX'; P = "$env:APPDATA\Opera Software\Opera GX Stable"; Flat = $true }
        )
        $profileCount = 0
        foreach ($b in $chromium) {
            if (-not [IO.Directory]::Exists($b.P)) { continue }
            $profiles = if ($b.Flat) { @([pscustomobject]@{ Name = '(預設)'; FullName = $b.P }) } else { @(Get-ChildItem -LiteralPath $b.P -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq 'Default' -or $_.Name -like 'Profile *' }) }
            foreach ($prof in $profiles) {
                $extRoot = Join-Path $prof.FullName 'Extensions'
                if (-not [IO.Directory]::Exists($extRoot)) { continue }
                $profileCount++
                foreach ($ed in @(Get-ChildItem -LiteralPath $extRoot -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^[a-p]{32}$' })) {
                    $ver = @(Get-ChildItem -LiteralPath $ed.FullName -Directory -ErrorAction SilentlyContinue | Where-Object { Test-FxFile (Join-Path $_.FullName 'manifest.json') } | Sort-Object LastWriteTime -Descending | Select-Object -First 1)
                    if (-not $ver.Count) { continue }
                    $vd = $ver[0].FullName
                    $mf = $null
                    try { $mf = Get-Content -LiteralPath (Join-Path $vd 'manifest.json') -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop } catch { continue }
                    $perms = @(); foreach ($x in @($mf.permissions)) { if ($x -is [string]) { $perms += $x } }
                    $hosts = @(); foreach ($x in @($mf.host_permissions)) { if ($x -is [string]) { $hosts += $x } }
                    foreach ($x in @($perms | Where-Object { $_ -match '(://|<all_urls>)' })) { $hosts += $x }
                    foreach ($cs in @($mf.content_scripts)) { if ($cs) { foreach ($x in @($cs.matches)) { if ($x -is [string]) { $hosts += $x } } } }
                    $allHosts = [bool](@($hosts | Where-Object { $_ -in @('<all_urls>', '*://*/*', 'http://*/*', 'https://*/*', '*://*/') }).Count)
                    $upd = [string]$mf.update_url
                    $updHost = Get-FxUrlHost $upd
                    $fromStore = [bool]($updHost -and ($script:FxOfficialExtUpdateHosts -contains $updHost))
                    $score = 0; $why = New-Object System.Collections.Generic.List[string]
                    if (-not $upd) { $score += 25; $why.Add('manifest 不含 update_url (非從官方商店安裝，可能為側載 CRX)') }
                    elseif (-not $fromStore) { $score += 40; $why.Add("從非官方來源更新 ($updHost)") }
                    $pm = Measure-FxExtensionPermissions -Permissions $perms -AllHosts $allHosts
                    $score += $pm.Score; foreach ($r in $pm.Reasons) { $why.Add($r) }
                    if (-not $fromStore -and $allHosts) { $score += 10; $why.Add('非商店擴充功能且可存取所有網站') }
                    $created = Format-FxTime $ed.CreationTime
                    if ($ed.CreationTime -ge $FX.Since -and $score -ge 15) { $score += 5; $why.Add("近期安裝 ($created)") }
                    $name = Get-FxChromiumExtensionName -Dir $vd -Manifest $mf
                    $rows += [pscustomobject]@{
                        Browser = $b.B; Profile = $prof.Name; Id = $ed.Name; Name = (Protect-FxText $name 80); Version = [string]$mf.version; ManifestVersion = [string]$mf.manifest_version
                        Source = $(if ($fromStore) { '官方商店' } elseif ($upd) { "外部：$updHost" } else { '無 update_url' })
                        AllSites = $allHosts; Permissions = (($perms | Where-Object { $_ -notmatch '://' } | Select-Object -First 15) -join ', ')
                        Installed = $created; Wallet = $(if ($wallet.ContainsKey($ed.Name)) { $wallet[$ed.Name] } else { '' })
                        Path = $ed.FullName; Score = $score; Risk = Get-FxSeverityLabel (Get-FxSeverity $score); Reasons = ($why -join '；')
                    }
                }
            }
        }
        # Firefox
        foreach ($pd in @(Get-ChildItem -LiteralPath "$env:APPDATA\Mozilla\Firefox\Profiles" -Directory -ErrorAction SilentlyContinue)) {
            $ej = Join-Path $pd.FullName 'extensions.json'
            if (-not (Test-FxFile $ej)) { continue }
            $profileCount++
            $j = $null; try { $j = Get-Content -LiteralPath $ej -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop } catch { Add-FxSkipped -Phase $PhaseId -Item "Firefox extensions.json ($($pd.Name))" -Reason '無法解析'; continue }
            foreach ($a in @($j.addons)) {
                if (-not $a -or $a.type -ne 'extension') { continue }
                if ([string]$a.location -match '^(app-builtin|app-system-defaults|app-system-addons|app-builtin-addons)') { continue }
                $perms = @($a.userPermissions.permissions | Where-Object { $_ -is [string] })
                $origins = @($a.userPermissions.origins | Where-Object { $_ -is [string] })
                $allHosts = [bool](@($origins | Where-Object { $_ -in @('<all_urls>', '*://*/*', 'http://*/*', 'https://*/*') }).Count)
                $src = [string]$a.sourceURI; $srcHost = Get-FxUrlHost $src
                $amo = (-not $src) -or ($srcHost -match '(?i)(^|\.)(addons\.mozilla\.org|addons\.cdn\.mozilla\.net)$')
                $score = 0; $why = New-Object System.Collections.Generic.List[string]
                if ($null -ne $a.signedState -and [int]$a.signedState -le 0) { $score += 35; $why.Add("未通過 Mozilla 簽署 (signedState=$($a.signedState))") }
                if (-not $amo) { $score += 25; $why.Add("非從 addons.mozilla.org 安裝 ($srcHost)") }
                if ([string]$a.location -eq 'temporary-install') { $score += 10; $why.Add('暫時載入的開發中擴充功能') }
                $pm = Measure-FxExtensionPermissions -Permissions $perms -AllHosts $allHosts
                $score += $pm.Score; foreach ($r in $pm.Reasons) { $why.Add($r) }
                $inst = $null; if ($a.installDate) { try { $inst = [DateTimeOffset]::FromUnixTimeMilliseconds([int64]$a.installDate).LocalDateTime } catch { } }
                $rows += [pscustomobject]@{
                    Browser = 'Firefox'; Profile = $pd.Name; Id = [string]$a.id; Name = (Protect-FxText ([string]$a.defaultLocale.name) 80); Version = [string]$a.version; ManifestVersion = [string]$a.manifestVersion
                    Source = $(if ($amo) { '官方商店' } else { "外部：$srcHost" }); AllSites = $allHosts; Permissions = (($perms | Select-Object -First 15) -join ', ')
                    Installed = Format-FxTime $inst; Wallet = ''; Path = $pd.FullName; Score = $score; Risk = Get-FxSeverityLabel (Get-FxSeverity $score); Reasons = ($why -join '；')
                }
            }
        }
        # 政策強制安裝 / 登錄外部安裝
        $partOfDomain = $false; try { $partOfDomain = [bool](Get-CimInstance Win32_ComputerSystem -ErrorAction Stop).PartOfDomain } catch { }
        $pol = @()
        foreach ($root in 'HKLM:\SOFTWARE\Policies', 'HKCU:\Software\Policies') {
            foreach ($v in @(@{ B = 'Chrome'; K = 'Google\Chrome' }, @{ B = 'Edge'; K = 'Microsoft\Edge' }, @{ B = 'Brave'; K = 'BraveSoftware\Brave' })) {
                $k = "$root\$($v.K)\ExtensionInstallForcelist"
                foreach ($val in @(Get-FxRegValues $k)) {
                    $parts = ([string]$val.Value) -split ';', 2
                    $id = $parts[0].Trim(); $url = if ($parts.Count -gt 1) { $parts[1].Trim() } else { '' }
                    $uh = Get-FxUrlHost $url
                    $official = (-not $url) -or ($script:FxOfficialExtUpdateHosts -contains $uh)
                    $sc = if (-not $official) { 60 } elseif ($partOfDomain) { 5 } else { 30 }
                    $why = if (-not $official) { "政策強制安裝且更新來源非官方商店 ($uh)；ChromeLoader 等惡意程式常用此手法，使用者無法自行移除" } elseif ($partOfDomain) { '網域電腦由組織政策強制安裝 (常見)' } else { '非網域電腦卻有政策強制安裝的擴充功能 (使用者無法自行移除)' }
                    $pol += [pscustomobject]@{ Browser = $v.B; Type = 'ExtensionInstallForcelist'; Key = $k; Id = $id; Source = $(if ($url) { $uh } else { '' }); Score = $sc; Reasons = $why }
                }
            }
        }
        foreach ($root in 'HKLM:\SOFTWARE', 'HKLM:\SOFTWARE\WOW6432Node', 'HKCU:\Software') {
            foreach ($v in @(@{ B = 'Chrome'; K = 'Google\Chrome\Extensions' }, @{ B = 'Edge'; K = 'Microsoft\Edge\Extensions' })) {
                $k = "$root\$($v.K)"
                foreach ($sk in @(Get-ChildItem -LiteralPath $k -ErrorAction SilentlyContinue)) {
                    $p = Get-ItemProperty -LiteralPath $sk.PSPath -ErrorAction SilentlyContinue
                    $crx = if ($p -and $p.PSObject.Properties['path']) { [string]$p.path } else { '' }
                    $url = if ($p -and $p.PSObject.Properties['update_url']) { [string]$p.update_url } else { '' }
                    $uh = Get-FxUrlHost $url
                    if ($crx) { $pt = Get-FxPathTraits $crx; $sc = 45 + $pt.Score; $why = "透過登錄從本機 CRX 檔安裝 ($crx) $($pt.Reasons -join '、')" }
                    elseif ($url -and -not ($script:FxOfficialExtUpdateHosts -contains $uh)) { $sc = 50; $why = "透過登錄安裝，更新來源非官方 ($uh)" }
                    else { $sc = 5; $why = '由其他軟體透過登錄推薦安裝 (官方商店來源，常見於防毒/Office 等)' }
                    $pol += [pscustomobject]@{ Browser = $v.B; Type = 'External Extension (Registry)'; Key = $sk.Name; Id = $sk.PSChildName; Source = $(if ($crx) { $crx } else { $uh }); Score = $sc; Reasons = $why }
                }
            }
        }
        Save-FxData 'P7_BrowserExtensions' ($rows | Sort-Object Score -Descending)
        Save-FxData 'P7_ExtensionPolicies' $pol
        $n = 0
        foreach ($r in @($rows | Where-Object { $_.Score -ge 30 -or ($_.Score -ge 25 -and $_.Source -ne '官方商店') })) {
            $n++
            $null = Add-FxFinding -Phase $PhaseId -Category 'Browser Extension' -Title ("可疑瀏覽器擴充功能：{0} ({1}/{2})" -f $r.Name, $r.Browser, $r.Profile) -Path $r.Path -Score $r.Score `
                -Reasons @($r.Reasons, "ID：$($r.Id)", "來源：$($r.Source)") -Source 'Browser Extensions' `
                -Recommendation ("於 {0} 的擴充功能管理頁確認是否為您自行安裝；惡意擴充功能可直接竊取 Cookie 與表單內容。" -f $r.Browser) -Extra @{ DownloadTime = '' }
        }
        foreach ($r in @($pol | Where-Object { $_.Score -ge 25 })) {
            $n++
            $null = Add-FxFinding -Phase $PhaseId -Category 'Browser Extension' -Title ("瀏覽器擴充功能強制安裝：{0} ({1})" -f $r.Id, $r.Browser) -Path $r.Key -Score $r.Score -Reasons @($r.Reasons) -Source $r.Type `
                -Recommendation '若此電腦非公司/學校管理，強制安裝政策多為惡意軟體所設。' `
                -RemediationCommand ("Get-Item -LiteralPath '{0}'   # 先檢視；確認惡意後再以系統管理員移除對應的值/機碼 (本工具未修改)" -f ($r.Key -replace '^HKEY_LOCAL_MACHINE', 'HKLM:' -replace '^HKEY_CURRENT_USER', 'HKCU:'))
        }
        Add-FxCoverage -Area Persistence -Check '瀏覽器擴充功能 / 強制安裝政策' -Status Done -Note '未讀取 Preferences，開發人員模式載入的未封裝擴充功能不會列出'
        Write-FxLog ("瀏覽器擴充功能：{0} 個設定檔、{1} 個擴充功能、{2} 筆政策/登錄安裝；可疑 {3} 項" -f $profileCount, $rows.Count, $pol.Count, $n) -Level OK
    }

    # ---------------- BITS ----------------
    Invoke-FxStep $PhaseId 'BITS 背景傳輸工作與 Bits-Client 事件' {
        $bitsTrustedRx = '(?i)(^|\.)(microsoft\.com|windowsupdate\.com|windows\.com|windows\.net|msedge\.net|live\.com|office\.com|office\.net|bing\.com|msn\.com|azureedge\.net|akamaized\.net|akamai\.net|gvt1\.com|google\.com|googleapis\.com|dropbox\.com|nvidia\.com|adobe\.com|mozilla\.(net|org)|xboxlive\.com|onedrive\.com|sharepoint\.com|1drv\.com|msftconnecttest\.com|skype\.com|teams\.microsoft\.com|dell\.com|hp\.com|lenovo\.com|intel\.com|amd\.com)$'
        $evalUrl = {
            param([string]$Url)
            $h = Get-FxUrlHost $Url
            if (-not $h -or $h -match $bitsTrustedRx -or (Test-FxTrustedDomain $h)) { return @{ Score = 0; Reasons = @(); Host = $h } }
            $ct = Get-FxCommandLineTraits $Url
            $why = @("BITS 從非常見更新來源下載 ($h)") + @($ct.Reasons | Where-Object { $_ -notmatch '下載' })
            $sc = 15 + (@($ct.Indicators | Where-Object { $_ -in 'SuspiciousDomain', 'SuspiciousTld', 'RawIpUrl' }).Count * 20)
            return @{ Score = $sc; Reasons = $why; Host = $h }
        }
        $jobs = @()
        try {
            Import-Module BitsTransfer -ErrorAction Stop
            $bj = if ($FX.IsAdmin) { @(Get-BitsTransfer -AllUsers -ErrorAction Stop) } else { @(Get-BitsTransfer -ErrorAction Stop) }
            foreach ($j in $bj) {
                $files = @($j.FileList)
                $sc = 0; $why = @()
                foreach ($f in $files) {
                    $e = & $evalUrl ([string]$f.RemoteName)
                    $sc = [Math]::Max($sc, $e.Score); $why += $e.Reasons
                    if ($e.Score -gt 0 -and [string]$f.LocalName -match '(?i)\.(exe|dll|scr|ps1|vbs|js|hta|bat|cmd|msi|zip)$') { $pt = Get-FxPathTraits ([string]$f.LocalName); $sc += [int]($pt.Score * 0.8); $why += $pt.Reasons }
                }
                $jobs += [pscustomobject]@{
                    Source = 'Get-BitsTransfer'; Name = (Protect-FxText ([string]$j.DisplayName) 80); State = [string]$j.JobState; Owner = [string]$j.OwnerAccount
                    Created = Format-FxTime $j.CreationTime; Remote = ((@($files | ForEach-Object { Get-FxSanitizedUrl ([string]$_.RemoteName) }) | Select-Object -First 3) -join ' | ')
                    Local = ((@($files | ForEach-Object { [string]$_.LocalName }) | Select-Object -First 3) -join ' | '); NotifyCmd = ''; Score = $sc; Reasons = (@($why | Select-Object -Unique) -join '；')
                }
            }
        } catch { Add-FxSkipped -Phase $PhaseId -Item 'Get-BitsTransfer' -Reason $_.Exception.Message }
        if (-not $FX.IsAdmin) { Add-FxSkipped -Phase $PhaseId -Item 'BITS 工作 (其他帳號)' -Reason '列出所有帳號的 BITS 工作需要系統管理員；目前只列出本帳號' }

        # bitsadmin /list /verbose：唯讀列出通知命令列 (BITS 持久化手法)
        $ba = Join-Path $env:SystemRoot 'System32\bitsadmin.exe'
        if (Test-FxFile $ba) {
            $baArgs = @('/list', '/verbose'); if ($FX.IsAdmin) { $baArgs += '/allusers' }
            Write-FxAudit ("EXEC (唯讀列舉) {0} {1}" -f $ba, ($baArgs -join ' '))
            $out = @(& $ba @baArgs 2>&1 | ForEach-Object { [string]$_ })
            $curJob = ''
            foreach ($l in $out) {
                if ($l -match "^GUID:\s*(\{[^}]+\})\s+DISPLAY:\s*'?(.*?)'?\s*$") { $curJob = "$($Matches[2]) $($Matches[1])"; continue }
                if ($l -match '^NOTIFICATION COMMAND LINE:\s*(.+)$') {
                    $cmd = $Matches[1].Trim()
                    if ($cmd -and $cmd -notmatch '^(?i)none$') {
                        $ct = Get-FxCommandLineTraits $cmd
                        $sc = 55 + $ct.Score
                        $jobs += [pscustomobject]@{ Source = 'bitsadmin'; Name = (Protect-FxText $curJob 80); State = ''; Owner = ''; Created = ''; Remote = ''; Local = ''; NotifyCmd = (Protect-FxText $cmd 300); Score = $sc; Reasons = ((@('BITS 工作設定了完成後執行的命令列 (已知的持久化手法)') + @($ct.Reasons)) -join '；') }
                    }
                }
            }
        }

        # Bits-Client Operational：3 = 建立工作 (含建立程序)、59 = 開始傳輸 (含 URL)
        $evRows = @()
        $r = Get-FxEvents -LogName 'Microsoft-Windows-Bits-Client/Operational' -Ids @(3, 59)
        if ($r.Ok) {
            foreach ($e in $r.Events) {
                $h = ConvertFrom-FxEventData $e
                $url = @($h.Values | Where-Object { $_ -match '^(?i)(https?|ftp)://' } | Select-Object -First 1)
                $proc = if ($h.ContainsKey('processPath')) { [string]$h['processPath'] } else { '' }
                $name = if ($h.ContainsKey('jobTitle')) { [string]$h['jobTitle'] } elseif ($h.ContainsKey('name')) { [string]$h['name'] } else { '' }
                $sc = 0; $why = @()
                if ($url.Count) { $eu = & $evalUrl $url[0]; $sc = $eu.Score; $why += $eu.Reasons }
                if ($proc) {
                    $pt = Get-FxPathTraits (Expand-FxPath $proc)
                    if ($pt.Score -ge 20) { $sc += $pt.Score; $why += ("建立 BITS 工作的程式 $([IO.Path]::GetFileName($proc)) " + ($pt.Reasons -join '、')) }
                }
                $evRows += [pscustomobject]@{
                    Time = Format-FxTime $e.TimeCreated; EventId = $e.Id; Job = (Protect-FxText $name 80); Url = $(if ($url.Count) { Get-FxSanitizedUrl $url[0] } else { '' })
                    Domain = $(if ($url.Count) { Get-FxUrlHost $url[0] } else { '' }); Process = $proc; Score = $sc; Reasons = (@($why | Select-Object -Unique) -join '；')
                }
            }
            Add-FxCoverage -Area DownloadSource -Check 'BITS 傳輸事件 (Bits-Client 3/59)' -Status Done
        } else {
            Add-FxSkipped -Phase $PhaseId -Item 'Bits-Client Operational 記錄' -Reason $r.Reason
            Add-FxCoverage -Area DownloadSource -Check 'BITS 傳輸事件 (Bits-Client 3/59)' -Status Skipped -Note $r.Reason
        }
        Save-FxData 'P7_BitsJobs' $jobs
        Save-FxData 'P7_BitsEvents' ($evRows | Where-Object { $_.Score -gt 0 -or $_.EventId -eq 3 })
        $n = 0
        foreach ($j in @($jobs | Where-Object { $_.Score -ge 25 })) {
            $n++
            $null = Add-FxFinding -Phase $PhaseId -Category 'BITS Job' -Title ("可疑 BITS 工作：{0}" -f $j.Name) -Path $(if ($j.NotifyCmd) { $j.NotifyCmd } else { $j.Remote }) -Score $j.Score -Reasons @($j.Reasons) -Source $j.Source `
                -Recommendation 'BITS 工作可在重新開機後持續下載並執行程式；確認來源後再處理。' -RemediationCommand 'Get-BitsTransfer | Format-List *   # 確認後：Remove-BitsTransfer (本工具未執行)'
        }
        $evFlag = @($evRows | Where-Object { $_.Score -ge 25 })
        foreach ($g in @($evFlag | Group-Object { if ($_.Domain) { $_.Domain } else { [IO.Path]::GetFileName($_.Process) } })) {
            $n++
            $first = $g.Group[0]
            $null = Add-FxFinding -Phase $PhaseId -Category 'BITS Job' -Title ("BITS 曾從可疑來源下載：{0} ({1} 次)" -f $g.Name, $g.Count) -Path $first.Url -Score ([int](@($g.Group | Measure-Object Score -Maximum).Maximum)) `
                -Reasons @($first.Reasons) -Source 'Bits-Client Operational' -Extra @{ DetectionTime = $first.Time; Domains = $g.Name }
        }
        Add-FxCoverage -Area Persistence -Check 'BITS 工作' -Status $(if ($FX.IsAdmin) { 'Done' } else { 'Partial' }) -Note $(if ($FX.IsAdmin) { '' } else { '僅本帳號的工作' })
        Write-FxLog ("BITS：工作 {0} 個，事件 {1} 筆，可疑 {2} 項" -f $jobs.Count, $evRows.Count, $n) -Level OK
    }

    $FX.Data['P7_ExecIndex'] = $execIndex
    $netIndex = @{}
    foreach ($pidN in $connByPid.Keys) {
        $p = $byPid[[int]$pidN]
        if ($p -and $p.ExecutablePath) { $k = ([string]$p.ExecutablePath).ToLowerInvariant(); if (-not $netIndex.ContainsKey($k)) { $netIndex[$k] = 0 }; $netIndex[$k] += $connByPid[$pidN].Count }
    }
    $FX.Data['P7_NetIndex'] = $netIndex
    $script:FxProcSnapshot = $null

    Write-FxPhaseSummary -Phase $PhaseId -Title '第七階段 執行痕跡與即時系統狀態' -NotChecked @(
        'Prefetch / Amcache / ShimCache / SRUM (需系統管理員或離線解析工具)',
        '歷史網路連線 (Windows 預設不保存；需 Sysmon)',
        '開發人員模式載入的未封裝瀏覽器擴充功能 (需讀取 Preferences，依規定不讀取)'
    )
}
