# =====================================================================
#  Core.ps1 - 共用函式：情境、稽核紀錄、證據收集、風險評分、敏感資料遮蔽
#  原則：所有函式皆為唯讀查詢，只會寫入本工具自己的輸出目錄。
# =====================================================================

$script:FX = $null

# ---------------------------------------------------------------------
# 情境初始化
# ---------------------------------------------------------------------
function Initialize-FxContext {
    param(
        [Parameter(Mandatory)] [string]$OutputRoot,
        [Parameter(Mandatory)] [string]$AppRoot,
        [int]$DaysBack = 30,
        [int]$MaxEventsPerQuery = 5000,
        [hashtable]$Options = @{}
    )
    $now   = Get-Date
    $stamp = $now.ToString('yyyyMMdd_HHmmss')
    $outDir = Join-Path $OutputRoot ('{0}_{1}' -f $stamp, $env:COMPUTERNAME)
    $null = New-Item -ItemType Directory -Path $outDir -Force
    $dataDir = Join-Path $outDir 'data'
    $null = New-Item -ItemType Directory -Path $dataDir -Force

    $indicatorFile = Join-Path $AppRoot 'config\indicators.json'
    $ind = Get-Content -LiteralPath $indicatorFile -Raw -Encoding UTF8 | ConvertFrom-Json

    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())

    $script:FX = [pscustomobject]@{
        AppRoot           = $AppRoot
        OutDir            = (Resolve-Path -LiteralPath $outDir).Path
        DataDir           = $dataDir
        WorkDir           = (Join-Path $outDir '_work')
        AuditLog          = (Join-Path $outDir 'audit.log')
        StartTime         = $now
        EndTime           = $null
        TimeZone          = [System.TimeZoneInfo]::Local
        IsAdmin           = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        UserName          = [Security.Principal.WindowsIdentity]::GetCurrent().Name
        DaysBack          = $DaysBack
        Since             = $now.AddDays(-$DaysBack)
        MaxEvents         = $MaxEventsPerQuery
        Options           = $Options
        Indicators        = $ind
        Findings          = New-Object System.Collections.Generic.List[object]
        Skipped           = New-Object System.Collections.Generic.List[object]
        Errors            = New-Object System.Collections.Generic.List[object]
        Coverage          = New-Object System.Collections.Generic.List[object]
        PhaseSummaries    = [ordered]@{}
        Data              = @{}
        FileCache         = @{}
        NextFindingId     = 1
        ExcludedRoots     = @((Resolve-Path -LiteralPath $outDir).Path, $AppRoot)
    }
    Write-FxAudit "INIT 工具啟動。輸出目錄：$($script:FX.OutDir)"
    Write-FxAudit "INIT 時區：$($script:FX.TimeZone.Id) ($($script:FX.TimeZone.DisplayName))；系統管理員：$($script:FX.IsAdmin)"
    return $script:FX
}

# ---------------------------------------------------------------------
# 記錄 / 稽核
# ---------------------------------------------------------------------
function Format-FxTime {
    param($Value)
    if ($null -eq $Value) { return '' }
    try {
        $dt = [datetime]$Value
        if ($dt.Kind -eq [System.DateTimeKind]::Utc) { $dt = $dt.ToLocalTime() }
        if ($dt.Year -lt 1980) { return '' }
        return $dt.ToString('yyyy-MM-dd HH:mm:ss')
    } catch { return [string]$Value }
}

function Write-FxAudit {
    param([string]$Message)
    if (-not $script:FX) { return }
    $line = '{0} {1}' -f (Get-Date).ToString('yyyy-MM-dd HH:mm:ss'), $Message
    try { Add-Content -LiteralPath $script:FX.AuditLog -Value $line -Encoding UTF8 } catch { }
}

function Write-FxLog {
    param(
        [string]$Message,
        [ValidateSet('INFO', 'STEP', 'OK', 'WARN', 'ERROR', 'PHASE')] [string]$Level = 'INFO'
    )
    $color = switch ($Level) {
        'PHASE' { 'Cyan' } 'STEP' { 'White' } 'OK' { 'Green' } 'WARN' { 'Yellow' } 'ERROR' { 'Red' } default { 'Gray' }
    }
    $prefix = switch ($Level) {
        'PHASE' { "`n=== " } 'STEP' { '  > ' } 'OK' { '  ✓ ' } 'WARN' { '  ! ' } 'ERROR' { '  x ' } default { '    ' }
    }
    Write-Host ($prefix + $Message) -ForegroundColor $color
    Write-FxAudit "$Level $Message"
}

function Add-FxSkipped {
    param([string]$Phase, [string]$Item, [string]$Reason)
    $script:FX.Skipped.Add([pscustomobject]@{ Phase = $Phase; Item = $Item; Reason = $Reason })
    Write-FxLog "略過：$Item — $Reason" -Level WARN
}

function Add-FxError {
    param([string]$Phase, [string]$Item, [string]$Message)
    $script:FX.Errors.Add([pscustomobject]@{ Phase = $Phase; Item = $Item; Message = $Message })
    Write-FxAudit "ERROR [$Phase] $Item : $Message"
}

function Add-FxCoverage {
    param(
        [ValidateSet('Persistence', 'Executables', 'ProcessHistory', 'Network', 'DownloadSource', 'CredentialRisk')] [string]$Area,
        [string]$Check,
        [ValidateSet('Done', 'Partial', 'Skipped', 'Error', 'NotApplicable')] [string]$Status,
        [string]$Note = ''
    )
    $script:FX.Coverage.Add([pscustomobject]@{ Area = $Area; Check = $Check; Status = $Status; Note = $Note })
}

function Invoke-FxStep {
    <# 以 try/catch 包裝檢查步驟；失敗時記錄錯誤並繼續 #>
    param([string]$Phase, [string]$Name, [scriptblock]$Script)
    Write-FxLog $Name -Level STEP
    Write-FxAudit "QUERY [$Phase] $Name"
    try { & $Script }
    catch {
        Add-FxError -Phase $Phase -Item $Name -Message $_.Exception.Message
        Write-FxLog "$Name 執行失敗：$($_.Exception.Message)" -Level ERROR
    }
}

function Save-FxData {
    <# 將原始查詢結果輸出至 data\ 目錄 (CSV + 記憶體保存供報告使用) #>
    param([string]$Name, $Rows)
    $arr = @($Rows | Where-Object { $null -ne $_ })
    $script:FX.Data[$Name] = $arr
    if ($arr.Count -gt 0) {
        $path = Join-Path $script:FX.DataDir ($Name + '.csv')
        try {
            $arr | Select-Object * | Export-Csv -LiteralPath $path -NoTypeInformation -Encoding UTF8
        } catch { Add-FxError -Phase 'Output' -Item $Name -Message $_.Exception.Message }
    }
}

# ---------------------------------------------------------------------
# 敏感資料遮蔽
# ---------------------------------------------------------------------
$script:FxSecretPatterns = @(
    @{ P = '(?i)\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}'; R = '[GITHUB_TOKEN]' },
    @{ P = '(?i)\bgithub_pat_[A-Za-z0-9_]{20,}'; R = '[GITHUB_TOKEN]' },
    @{ P = '\bsk-(ant-)?[A-Za-z0-9_\-]{16,}'; R = '[API_KEY]' },
    @{ P = '\bAKIA[0-9A-Z]{16}\b'; R = '[AWS_KEY]' },
    @{ P = '\bxox[baprs]-[A-Za-z0-9-]{10,}'; R = '[SLACK_TOKEN]' },
    @{ P = '\bAIza[0-9A-Za-z_\-]{35}\b'; R = '[GOOGLE_KEY]' },
    @{ P = '\bnpm_[A-Za-z0-9]{30,}\b'; R = '[NPM_TOKEN]' },
    @{ P = '\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}'; R = '[JWT]' },
    @{ P = '(?i)(bearer|basic)\s+[A-Za-z0-9._~+/=\-]{10,}'; R = '$1 [REDACTED]' },
    @{ P = '(?i)://[^/\s:@]+:[^/\s@]+@'; R = '://[REDACTED]@' },
    @{ P = '(?i)\b(password|passwd|pwd|pass|token|secret|apikey|api_key|api-key|access_key|accesskey|client_secret|auth|authorization|_authToken|private_key)\b(\s*[=:]\s*)("[^"]*"|''[^'']*''|\S+)'; R = '$1$2[REDACTED]' },
    @{ P = '(?i)(-(Password|Token|ApiKey|Secret|Credential|AccessToken|Key)\s+)("[^"]*"|''[^'']*''|\S+)'; R = '$1[REDACTED]' },
    @{ P = '[A-Za-z0-9+/]{60,}={0,2}'; R = '[BASE64_BLOB]' }
)

function Protect-FxText {
    param([string]$Text, [int]$MaxLength = 400)
    if ([string]::IsNullOrEmpty($Text)) { return $Text }
    $t = $Text
    foreach ($p in $script:FxSecretPatterns) { $t = [regex]::Replace($t, $p.P, $p.R) }
    $t = $t -replace '[\r\n]+', ' '
    if ($t.Length -gt $MaxLength) { $t = $t.Substring(0, $MaxLength) + '…(截斷)' }
    return $t
}

function Get-FxSanitizedUrl {
    <# 只保留 scheme://host/path，移除帳密、Query String 與 Fragment #>
    param([string]$Url)
    if ([string]::IsNullOrWhiteSpace($Url)) { return '' }
    try {
        $u = [Uri]$Url
        if (-not $u.IsAbsoluteUri) { return (Protect-FxText $Url 200) }
        if ($u.Scheme -in @('http', 'https', 'ftp')) {
            $path = $u.AbsolutePath
            if ($path.Length -gt 120) { $path = $path.Substring(0, 120) + '…' }
            $suffix = ''
            if ($u.Query) { $suffix = '?[query已移除]' }
            return ('{0}://{1}{2}{3}' -f $u.Scheme, $u.Host, $path, $suffix)
        }
        if ($u.Scheme -eq 'file') { return $u.LocalPath }
        return ($u.Scheme + ':[內容已省略]')
    } catch { return (Protect-FxText $Url 200) }
}

function Get-FxUrlsFromText {
    param([string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return @() }
    $ms = [regex]::Matches($Text, '(?i)\b(https?|ftp)://[^\s''"<>|`)]+')
    $out = foreach ($m in $ms) { $m.Value.TrimEnd('.', ',', ';', ')') }
    # 沒有 scheme 的常見安裝網域 (e.g. "irm get.scoop.sh | iex")
    $ms2 = [regex]::Matches($Text, '(?i)\b(irm|iwr|curl|wget|invoke-restmethod|invoke-webrequest)(\.exe)?\s+(-[A-Za-z]+\s+)*([a-z0-9][a-z0-9\-]*(\.[a-z0-9\-]+)+(/[^\s''"|]*)?)')
    foreach ($m in $ms2) {
        $v = $m.Groups[4].Value
        if ($v -notmatch '^(?i)https?://') { $out += ('https://' + $v) }
    }
    return @($out | Select-Object -Unique)
}

function Get-FxUrlHost {
    param([string]$Url)
    try { return ([Uri]$Url).Host.ToLowerInvariant() } catch { return '' }
}

function Test-FxTrustedDomain {
    param([string]$UrlHost)
    if (-not $UrlHost) { return $false }
    foreach ($d in $script:FX.Indicators.trustedInstallerDomains) {
        if ($UrlHost -eq $d -or $UrlHost.EndsWith('.' + $d)) { return $true }
    }
    return $false
}

# ---------------------------------------------------------------------
# 路徑 / 命令列解析
# ---------------------------------------------------------------------
function Expand-FxPath {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $Path }
    $p = [Environment]::ExpandEnvironmentVariables($Path.Trim())
    $p = $p -replace '^\\\?\?\\', ''
    if ($p -match '^(?i)\\SystemRoot\\') { $p = $env:SystemRoot + $p.Substring(11) }
    elseif ($p -match '^(?i)%?SystemRoot%?\\') { $p = $env:SystemRoot + $p.Substring($p.IndexOf('\')) }
    elseif ($p -match '^(?i)system32\\') { $p = Join-Path $env:SystemRoot $p }
    return $p
}

function Test-FxFile {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    try { return [System.IO.File]::Exists($Path) } catch { return $false }
}

function Resolve-FxCommandPath {
    <# 由命令列字串解析出主要執行檔路徑 (不執行任何東西) #>
    param([string]$CommandLine)
    if ([string]::IsNullOrWhiteSpace($CommandLine)) { return $null }
    $cl = Expand-FxPath $CommandLine
    $path = $null
    if ($cl.StartsWith('"')) {
        $end = $cl.IndexOf('"', 1)
        if ($end -gt 1) { $path = $cl.Substring(1, $end - 1) } else { $path = $cl.Trim('"') }
    } else {
        $parts = $cl -split ' '
        for ($i = 0; $i -lt [Math]::Min($parts.Count, 12); $i++) {
            $cand = ($parts[0..$i] -join ' ').TrimEnd(',')
            if (Test-FxFile $cand) { $path = $cand; break }
            if (Test-FxFile ($cand + '.exe')) { $path = $cand + '.exe'; break }
        }
        if (-not $path) {
            $m = [regex]::Match($cl, '^(?i)(.+?\.(exe|com|bat|cmd|dll|scr|ps1|vbs|js|hta|msc|cpl|lnk))(\s|,|$)')
            if ($m.Success) { $path = $m.Groups[1].Value } else { $path = $parts[0] }
        }
    }
    $path = $path.Trim()
    if ($path -and -not [System.IO.Path]::IsPathRooted($path)) {
        $name = $path
        if (-not [System.IO.Path]::HasExtension($name)) { $name += '.exe' }
        $sys = Join-Path $env:SystemRoot ('System32\' + $name)
        if (Test-FxFile $sys) { $path = $sys }
        else {
            $gc = Get-Command $name -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($gc) { $path = $gc.Source }
        }
    }
    return $path
}

function Get-FxCommandFileTargets {
    <# 從命令列中找出被腳本直譯器/rundll32 等載入的檔案 #>
    param([string]$CommandLine)
    if ([string]::IsNullOrWhiteSpace($CommandLine)) { return @() }
    $cl = Expand-FxPath $CommandLine
    $ms = [regex]::Matches($cl, '(?i)([A-Za-z]:\\[^"<>|*?\r\n,]+?\.(ps1|psm1|vbs|vbe|js|jse|wsf|wsh|hta|bat|cmd|dll|jar|py|pyw|exe|scr|lnk))(?=["\s,]|$)')
    return @($ms | ForEach-Object { $_.Groups[1].Value } | Select-Object -Unique)
}

function Get-FxSystemDirs {
    @($script:FX.Indicators.systemBinaryDirs | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_).TrimEnd('\') })
}

function Test-FxUnderPath {
    param([string]$Path, [string]$Root)
    if (-not $Path -or -not $Root) { return $false }
    $r = $Root.TrimEnd('\') + '\'
    return $Path.StartsWith($r, [System.StringComparison]::OrdinalIgnoreCase)
}

function Get-FxPathTraits {
    <# 回傳 @{ Reasons; Score; Location } 描述路徑本身的風險特徵 #>
    param([string]$Path)
    $reasons = New-Object System.Collections.Generic.List[string]
    $score = 0
    $loc = 'Other'
    if ([string]::IsNullOrWhiteSpace($Path)) { return @{ Reasons = $reasons; Score = 0; Location = 'Unknown' } }
    $p = $Path
    $temp = [System.IO.Path]::GetTempPath().TrimEnd('\')
    $winTemp = Join-Path $env:SystemRoot 'Temp'
    $downloads = Join-Path $env:USERPROFILE 'Downloads'
    $public = Join-Path $env:SystemDrive 'Users\Public'
    $roaming = $env:APPDATA
    $local = $env:LOCALAPPDATA
    $progData = $env:ProgramData

    if ((Test-FxUnderPath $p $temp) -or (Test-FxUnderPath $p $winTemp)) {
        $reasons.Add('位於 Temp 暫存目錄'); $score += 35; $loc = 'Temp'
    } elseif (Test-FxUnderPath $p $downloads) {
        $loc = 'Downloads'
        $rel = $p.Substring($downloads.Length).TrimStart('\')
        if (($rel -split '\\').Count -le 1) { $reasons.Add('位於 Downloads 根目錄'); $score += 25 }
        else { $reasons.Add('位於 Downloads 子資料夾 (解壓縮內容)'); $score += 12 }
    } elseif (Test-FxUnderPath $p $public) {
        $reasons.Add('位於 Users\Public 公用目錄'); $score += 30; $loc = 'Public'
    } elseif ($p -match '(?i)\\\$Recycle\.Bin\\') {
        $reasons.Add('位於資源回收筒'); $score += 40; $loc = 'RecycleBin'
    } elseif ((Test-FxUnderPath $p $roaming) -or (Test-FxUnderPath $p $local)) {
        $loc = 'AppData'
        $base = if (Test-FxUnderPath $p $roaming) { $roaming } else { $local }
        $rel = $p.Substring($base.Length).TrimStart('\')
        $parts = @($rel -split '\\')
        if ($parts.Count -le 1) { $reasons.Add('直接位於 AppData 根目錄 (常見惡意落地位置)'); $score += 25 }
        elseif ($parts.Count -eq 2 -and ((Test-FxRandomName $parts[0]) -or $parts[0].StartsWith('.') -or ($script:FX.Indicators.masqueradeNames -contains $parts[0].ToLowerInvariant()))) {
            $reasons.Add("位於 AppData 下的隨機/偽裝名稱資料夾 ($($parts[0]))"); $score += 20
        } elseif ($rel -match '(?i)\\Temp\\') { $reasons.Add('位於應用程式的 Temp 子目錄'); $score += 15 }
        elseif ($rel -notmatch '^(?i)(Programs|Microsoft|Packages)\\') { $reasons.Add('位於使用者 AppData 目錄'); $score += 5 }
    } elseif (Test-FxUnderPath $p $progData) {
        $loc = 'ProgramData'
        $rel = $p.Substring($progData.Length).TrimStart('\')
        if (($rel -split '\\').Count -le 2) { $reasons.Add('位於 ProgramData 根目錄或第一層'); $score += 20 }
    } elseif (Test-FxUnderPath $p $env:USERPROFILE) {
        $loc = 'UserProfile'
        $rel = $p.Substring($env:USERPROFILE.Length).TrimStart('\')
        if ($rel -match '^\.[^\\]+\\') { $reasons.Add('位於使用者目錄下的隱藏點目錄'); $score += 10 }
    } else {
        foreach ($d in (Get-FxSystemDirs)) { if (Test-FxUnderPath $p $d) { $loc = 'System'; break } }
        if ($loc -ne 'System' -and ($p -match '^(?i)[A-Z]:\\Program Files( \(x86\))?\\')) { $loc = 'ProgramFiles' }
    }
    return @{ Reasons = $reasons; Score = $score; Location = $loc }
}

$script:FxCmdIndicators = @(
    @{ Name = 'EncodedCommand'; P = '(?i)(^|\s)[-/](e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)\s+[A-Za-z0-9+/=]{12,}'; W = 45; D = '使用 -EncodedCommand (Base64 編碼指令)' },
    @{ Name = 'FromBase64'; P = '(?i)frombase64string'; W = 40; D = '執行時解碼 Base64 (FromBase64String)' },
    @{ Name = 'HiddenWindow'; P = '(?i)(^|\s)[-/](w|wi|win|wind|windo|window|windows|windowst|windowsty|windowstyl|windowstyle)\s+(h|hi|hid|hidd|hidde|hidden|1)\b'; W = 20; D = '隱藏視窗執行 (-WindowStyle Hidden)' },
    @{ Name = 'InvokeExpression'; P = '(?i)(\biex\b|invoke-expression|\|\s*iex|&\s*\(\s*\$)'; W = 20; D = '動態執行字串 (IEX / Invoke-Expression)' },
    @{ Name = 'Download'; P = '(?i)(invoke-webrequest|\biwr\b|invoke-restmethod|\birm\b|net\.webclient|downloadstring|downloadfile|downloaddata|start-bitstransfer|bitsadmin|\bcurl(\.exe)?\s|\bwget(\.exe)?\s|msxml2\.xmlhttp|winhttp\.winhttprequest)'; W = 20; D = '從網路下載內容' },
    @{ Name = 'PipeToShell'; P = '(?i)\b(curl|wget)\b[^|\r\n]*\|\s*(ba|z)?sh\b'; W = 40; D = 'curl/wget 直接管線給 shell 執行' },
    @{ Name = 'Certutil'; P = '(?i)certutil(\.exe)?\s+.*(-decode|-urlcache|-decodehex|-split)'; W = 45; D = '使用 certutil 解碼或下載' },
    @{ Name = 'Mshta'; P = '(?i)\bmshta(\.exe)?\b'; W = 45; D = '使用 MSHTA 執行 HTA/腳本' },
    @{ Name = 'WScript'; P = '(?i)\b(wscript|cscript)(\.exe)?\b'; W = 20; D = '使用 WScript/CScript 執行腳本' },
    @{ Name = 'Rundll32Script'; P = '(?i)rundll32(\.exe)?["\s].*(javascript:|vbscript:|url\.dll|shell32\.dll\s*,\s*ShellExec_RunDLL|advpack\.dll|ieadvpack|zipfldr)'; W = 45; D = 'rundll32 執行腳本或間接啟動程式' },
    @{ Name = 'Regsvr32Remote'; P = '(?i)regsvr32.*/i:\s*["]?(https?|\\\\)'; W = 55; D = 'regsvr32 遠端載入 (Squiblydoo)' },
    @{ Name = 'MsiexecRemote'; P = '(?i)msiexec.*(/i|/package|/q).*https?://'; W = 45; D = 'msiexec 從網路安裝' },
    @{ Name = 'DefenderTamper'; P = '(?i)(add-mppreference|set-mppreference).*(exclusion|disablerealtimemonitoring|disablebehaviormonitoring|disableioavprotection|disablescriptscanning)'; W = 65; D = '修改 Defender 排除項目或停用防護' },
    @{ Name = 'ExecutionPolicyBypass'; P = '(?i)(^|\s)[-/](ep|exec|executionpolicy)\s+(bypass|unrestricted)'; W = 8; D = '略過 ExecutionPolicy' },
    @{ Name = 'RawIpUrl'; P = '(?i)https?://\d{1,3}(\.\d{1,3}){3}'; W = 25; D = 'URL 直接使用 IP 位址' },
    @{ Name = 'ClickFixLure'; P = '(?i)(captcha|i am not a robot|i''m not a robot|verification id|verify you are human|recaptcha|cloudflare verification|human verification)'; W = 55; D = '命令包含假驗證 (ClickFix/假 CAPTCHA) 誘餌字樣' },
    @{ Name = 'Reflection'; P = '(?i)(reflection\.assembly|\[system\.reflection\.|::load\()'; W = 40; D = '反射載入 .NET 組件 (記憶體內執行)' },
    @{ Name = 'Compression'; P = '(?i)(io\.compression\.(gzip|deflate)stream|system\.io\.compression)'; W = 20; D = '記憶體內解壓縮 payload' },
    @{ Name = 'CmdChain'; P = '(?i)cmd(\.exe)?\s+/c\s+.*(powershell|mshta|wscript|cscript|curl|bitsadmin|certutil)'; W = 15; D = 'cmd /c 串接其他直譯器' },
    @{ Name = 'ScriptHostFile'; P = '(?i)\.(vbs|vbe|js|jse|hta|wsf)\b'; W = 10; D = '執行腳本檔 (VBS/JS/HTA/WSF)' }
)

function Get-FxCommandLineTraits {
    <# 分析命令列：回傳 @{ Reasons; Score; Indicators; Urls; Domains } #>
    param([string]$CommandLine, [int]$Depth = 0)
    $reasons = New-Object System.Collections.Generic.List[string]
    $names = New-Object System.Collections.Generic.List[string]
    $score = 0
    if ([string]::IsNullOrWhiteSpace($CommandLine)) { return @{ Reasons = $reasons; Score = 0; Indicators = $names; Urls = @(); Domains = @() } }
    foreach ($i in $script:FxCmdIndicators) {
        if ($CommandLine -match $i.P) {
            if ($i.Name -eq 'RawIpUrl') {
                # 私有/本機 IP (區網伺服器) 不計分
                $ips = @([regex]::Matches($CommandLine, '(?i)https?://(\d{1,3}(?:\.\d{1,3}){3})') | ForEach-Object { $_.Groups[1].Value })
                if (-not @($ips | Where-Object { -not (Test-FxPrivateIp $_) }).Count) { continue }
            }
            $reasons.Add($i.D); $names.Add($i.Name); $score += $i.W
        }
    }
    if ($names.Contains('EncodedCommand') -and $Depth -eq 0) {
        # 解碼 -EncodedCommand (UTF-16LE Base64) 並分析內容；只輸出指標，不輸出內容
        $m = [regex]::Match($CommandLine, '(?i)(^|\s)[-/]e[a-z]*\s+([A-Za-z0-9+/=]{12,})')
        $decoded = $null
        if ($m.Success) { try { $decoded = [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($m.Groups[2].Value)) } catch { } }
        if ($decoded) {
            $inner = Get-FxCommandLineTraits -CommandLine $decoded -Depth 1
            if ($inner.Score -lt 15) {
                $score -= 35; $reasons.Add('已解碼 EncodedCommand：內容未見下載/執行等可疑指標 (常見於 IDE、管理工具)')
            } else {
                foreach ($r in $inner.Reasons) { $reasons.Add("解碼後：$r") }
                foreach ($n2 in $inner.Indicators) { $names.Add($n2) }
                $score += $inner.Score
            }
            foreach ($u in $inner.Urls) { $CommandLine += " $u" }
        }
    }
    if ($names.Contains('Download') -and $names.Contains('InvokeExpression')) { $reasons.Add('下載後直接執行 (download + IEX)'); $score += 25; $names.Add('DownloadExecute') }
    $urls = @(Get-FxUrlsFromText $CommandLine)
    $domains = @($urls | ForEach-Object { Get-FxUrlHost $_ } | Where-Object { $_ } | Select-Object -Unique)
    foreach ($d in $domains) {
        $isTrusted = Test-FxTrustedDomain $d
        foreach ($pat in $script:FX.Indicators.suspiciousDomainPatterns) {
            if ($d -match $pat -or ($urls -join ' ') -match $pat) { $reasons.Add("可疑檔案分享/匿名服務網域：$d"); $score += 25; $names.Add('SuspiciousDomain'); break }
        }
        foreach ($tld in $script:FX.Indicators.suspiciousTlds) {
            if ($d.EndsWith($tld)) { $reasons.Add("高風險頂級網域：$d"); $score += 20; $names.Add('SuspiciousTld'); break }
        }
        if ($isTrusted -and ($names.Contains('DownloadExecute') -or $names.Contains('PipeToShell'))) {
            $reasons.Add("下載來源為已知官方安裝網域 ($d)，風險降低"); $score -= 45; $names.Add('TrustedInstaller')
        }
    }
    if ($score -lt 0) { $score = 0 }
    return @{ Reasons = $reasons; Score = $score; Indicators = $names; Urls = $urls; Domains = $domains }
}

# ---------------------------------------------------------------------
# 檔名啟發式
# ---------------------------------------------------------------------
function Test-FxPrivateIp {
    param([string]$Ip)
    return ($Ip -match '^(10\.|127\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.|0\.)')
}

function Test-FxRandomName {
    param([string]$FileName)
    $n = [System.IO.Path]::GetFileNameWithoutExtension($FileName)
    $n = ($n -split '\.')[0]
    if (-not $n -or $n.Length -lt 6) { return $false }
    if ($n -match '[^\x20-\x7E]') { return $false }                                     # 非 ASCII (中文等) 不判斷
    if ($n -match '^[0-9a-f]{12,}$') { return $true }                                  # hex
    if ($n -match '^\{?[0-9a-f]{8}-[0-9a-f]{4}-') { return $false }                     # GUID 常見於合法軟體
    if ($n -match '[\s_\-]') { return $false }
    if ($n -match '^\d+$') { return $false }
    $letters = ($n -replace '[^A-Za-z]', '')
    $digits = ($n -replace '[^0-9]', '')
    if ($letters.Length -ge 6) {
        $vowels = ($letters -replace '[^aeiouAEIOU]', '').Length
        $ratio = $vowels / $letters.Length
        if ($ratio -lt 0.15 -and $n.Length -ge 7) { return $true }
    }
    if ($digits.Length -ge 3 -and $letters.Length -ge 3 -and $n.Length -le 16) {
        # 字母數字交錯次數多 => 隨機
        $switches = ([regex]::Matches($n, '(?<=[A-Za-z])(?=[0-9])|(?<=[0-9])(?=[A-Za-z])')).Count
        if ($switches -ge 4) { return $true }
    }
    return $false
}

function Test-FxMasquerade {
    <# 名稱仿冒系統元件，但不在系統目錄內 #>
    param([string]$Path)
    if (-not $Path) { return $false }
    $n = [System.IO.Path]::GetFileNameWithoutExtension($Path).ToLowerInvariant()
    $isSysDir = $false
    foreach ($d in (Get-FxSystemDirs)) { if (Test-FxUnderPath $Path $d) { $isSysDir = $true; break } }
    if ($isSysDir) { return $false }
    if ($Path -match '^(?i)[A-Z]:\\Program Files( \(x86\))?\\(Windows Defender|Microsoft|Common Files\\microsoft)') { return $false }
    if ($Path -match '^(?i)[A-Z]:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\') { return $false }
    return ($script:FX.Indicators.masqueradeNames -contains $n)
}

function Test-FxDoubleExtension {
    param([string]$FileName)
    return ($FileName -match '(?i)\.(pdf|docx?|xlsx?|pptx?|txt|jpe?g|png|gif|mp4|mp3|zip|rar)\.(exe|scr|com|pif|bat|cmd|js|jse|vbs|vbe|hta|lnk|ps1)$')
}

function Test-FxTrustedPublisher {
    param([string]$Publisher)
    if (-not $Publisher) { return $false }
    foreach ($t in $script:FX.Indicators.trustedPublishers) {
        if ($Publisher -eq $t -or $Publisher.StartsWith($t, [System.StringComparison]::OrdinalIgnoreCase)) { return $true }
    }
    return $false
}

# ---------------------------------------------------------------------
# 檔案證據 (中繼資料、SHA256、簽章、PE 版本資訊、MOTW)
# ---------------------------------------------------------------------
function Get-FxCnFromSubject {
    param([string]$Subject)
    if (-not $Subject) { return '' }
    $m = [regex]::Match($Subject, '(?i)(^|,\s*)CN=("([^"]+)"|([^,]+))')
    if ($m.Success) { if ($m.Groups[3].Value) { return $m.Groups[3].Value } else { return $m.Groups[4].Value.Trim() } }
    return $Subject
}

function Get-FxZoneInfo {
    param([string]$Path)
    $r = [ordered]@{ ZoneId = ''; HostUrl = ''; ReferrerUrl = ''; HostDomain = '' }
    try {
        $lines = Get-Content -LiteralPath $Path -Stream 'Zone.Identifier' -ErrorAction Stop
        foreach ($l in $lines) {
            if ($l -match '^ZoneId=(\d+)') { $r.ZoneId = $Matches[1] }
            elseif ($l -match '^HostUrl=(.+)$') { $r.HostUrl = Get-FxSanitizedUrl $Matches[1]; $r.HostDomain = Get-FxUrlHost $Matches[1] }
            elseif ($l -match '^ReferrerUrl=(.+)$') { $r.ReferrerUrl = Get-FxSanitizedUrl $Matches[1] }
        }
    } catch { }
    return [pscustomobject]$r
}

function Get-FxFileEvidence {
    <#
      讀取檔案中繼資料。注意：時間戳記在計算雜湊前先記錄，
      避免讀取動作影響 LastAccessTime 的觀察值。不執行檔案。
    #>
    param([string]$Path, [switch]$NoHash, [switch]$NoSignature)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $null }
    $key = $Path.ToLowerInvariant()
    if ($script:FX.FileCache.ContainsKey($key)) { return $script:FX.FileCache[$key] }

    $e = [ordered]@{
        Path = $Path; Exists = $false; FileName = [System.IO.Path]::GetFileName($Path); Size = $null
        CreationTime = ''; LastWriteTime = ''; LastAccessTime = ''; Attributes = ''
        SHA256 = ''; IsPE = $false; IsAlias = $false
        SignatureStatus = ''; SignatureType = ''; Publisher = ''; Issuer = ''; CertThumbprint = ''; CertNotAfter = ''; TimeStamper = ''; IsOSBinary = $false
        CompanyName = ''; ProductName = ''; FileDescription = ''; OriginalFilename = ''; FileVersion = ''; InternalName = ''
        ZoneId = ''; HostUrl = ''; ReferrerUrl = ''; HostDomain = ''
        Note = ''
    }
    try {
        $fi = New-Object System.IO.FileInfo($Path)
        if ($fi.Exists) {
            $e.Exists = $true
            $e.Size = $fi.Length
            $e.CreationTime = Format-FxTime $fi.CreationTime
            $e.LastWriteTime = Format-FxTime $fi.LastWriteTime
            $e.LastAccessTime = Format-FxTime $fi.LastAccessTime
            $e.Attributes = $fi.Attributes.ToString()
            if (($fi.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -and $fi.Length -eq 0) {
                $e.IsAlias = $true; $e.Note = 'App Execution Alias / 重新分析點 (0 位元組)，實體檔案位於 WindowsApps'
            }
        }
    } catch { $e.Note = "無法讀取：$($_.Exception.Message)" }

    if ($e.Exists -and -not $e.IsAlias) {
        # PE 檢查：只讀取前 2 個位元組
        try {
            $fs = [System.IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite, Delete')
            try { $b = New-Object byte[] 2; $null = $fs.Read($b, 0, 2); $e.IsPE = ($b[0] -eq 0x4D -and $b[1] -eq 0x5A) } finally { $fs.Dispose() }
        } catch { }
        if (-not $NoHash) {
            if ($e.Size -le 1GB) {
                try { $e.SHA256 = (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash } catch { $e.Note += ' 雜湊失敗' }
            } else { $e.Note += ' 檔案過大未計算雜湊' }
        }
        if ($e.IsPE) {
            try {
                $vi = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($Path)
                $e.CompanyName = [string]$vi.CompanyName; $e.ProductName = [string]$vi.ProductName
                $e.FileDescription = [string]$vi.FileDescription; $e.OriginalFilename = [string]$vi.OriginalFilename
                $e.FileVersion = [string]$vi.FileVersion; $e.InternalName = [string]$vi.InternalName
            } catch { }
        }
        if (-not $NoSignature) {
            $ext = [System.IO.Path]::GetExtension($Path).ToLowerInvariant()
            if ($e.IsPE -or $ext -in @('.ps1', '.psm1', '.psd1', '.vbs', '.js', '.msi', '.cab', '.cat', '.wsf')) {
                try {
                    $sig = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
                    $e.SignatureStatus = [string]$sig.Status
                    if ($sig.PSObject.Properties['SignatureType']) { $e.SignatureType = [string]$sig.SignatureType }
                    if ($sig.PSObject.Properties['IsOSBinary']) { $e.IsOSBinary = [bool]$sig.IsOSBinary }
                    if ($sig.SignerCertificate) {
                        $e.Publisher = Get-FxCnFromSubject $sig.SignerCertificate.Subject
                        $e.Issuer = Get-FxCnFromSubject $sig.SignerCertificate.Issuer
                        $e.CertThumbprint = $sig.SignerCertificate.Thumbprint
                        $e.CertNotAfter = Format-FxTime $sig.SignerCertificate.NotAfter
                    }
                    if ($sig.TimeStamperCertificate) { $e.TimeStamper = Get-FxCnFromSubject $sig.TimeStamperCertificate.Subject }
                } catch { $e.SignatureStatus = 'Error' }
            }
        }
        $z = Get-FxZoneInfo $Path
        $e.ZoneId = $z.ZoneId; $e.HostUrl = $z.HostUrl; $e.ReferrerUrl = $z.ReferrerUrl; $e.HostDomain = $z.HostDomain
    }
    $obj = [pscustomobject]$e
    $script:FX.FileCache[$key] = $obj
    return $obj
}

function Get-FxSignatureLabel {
    param($Evidence)
    if (-not $Evidence) { return '' }
    if (-not $Evidence.Exists) { return '檔案不存在' }
    if ($Evidence.IsAlias) { return 'App Alias' }
    if (-not $Evidence.SignatureStatus) { return '(非 PE/未檢查)' }
    if ($Evidence.SignatureStatus -eq 'Valid') {
        $t = if ($Evidence.SignatureType -eq 'Catalog') { 'Catalog' } else { 'Valid' }
        return ('{0}: {1}' -f $t, $Evidence.Publisher)
    }
    if ($Evidence.Publisher) { return ('{0}: {1}' -f $Evidence.SignatureStatus, $Evidence.Publisher) }
    return $Evidence.SignatureStatus
}

# ---------------------------------------------------------------------
# 風險評分
# ---------------------------------------------------------------------
function Get-FxSeverity {
    param([int]$Score)
    if ($Score -ge 80) { return 'Critical' }
    if ($Score -ge 50) { return 'High' }
    if ($Score -ge 25) { return 'Medium' }
    if ($Score -ge 10) { return 'Low' }
    return 'Info'
}

function Get-FxSeverityRank {
    param([string]$Severity)
    switch ($Severity) { 'Critical' { 5 } 'High' { 4 } 'Medium' { 3 } 'Low' { 2 } 'Info' { 1 } default { 0 } }
}

function Get-FxSeverityLabel {
    param([string]$Severity)
    switch ($Severity) { 'Critical' { '嚴重' } 'High' { '高' } 'Medium' { '中' } 'Low' { '低' } 'Info' { '資訊' } default { $Severity } }
}

function Measure-FxExecutable {
    <#
      綜合評估「某啟動項目/檔案」：路徑特徵 + 命令列特徵 + 簽章 + 名稱。
      回傳 @{ Score; Reasons; Evidence; ImagePath; Targets }
    #>
    param([string]$CommandLine, [string]$ImagePath, [switch]$IsAutostart, [switch]$NoHash)
    $reasons = New-Object System.Collections.Generic.List[string]
    $score = 0
    if (-not $ImagePath) { $ImagePath = Resolve-FxCommandPath $CommandLine }
    $ev = $null
    if ($ImagePath) { $ev = Get-FxFileEvidence -Path $ImagePath -NoHash:$NoHash }

    $pt = Get-FxPathTraits $ImagePath
    foreach ($r in $pt.Reasons) { $reasons.Add($r) }; $score += $pt.Score

    $ct = Get-FxCommandLineTraits $CommandLine
    foreach ($r in $ct.Reasons) { $reasons.Add($r) }; $score += $ct.Score

    $interp = $false
    if ($ImagePath -match '(?i)\\(powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32|conhost|forfiles|msbuild|installutil)\.exe$') {
        $interp = $true
        if ($IsAutostart) { $reasons.Add('啟動項目透過系統直譯器/LOLBin 執行'); $score += 15 }
    }
    # 由直譯器載入的檔案
    $targets = @(Get-FxCommandFileTargets $CommandLine | Where-Object { $_ -ne $ImagePath })
    foreach ($t in $targets) {
        $tp = Get-FxPathTraits $t
        if ($tp.Score -gt 0) { $reasons.Add("載入的檔案 $([System.IO.Path]::GetFileName($t)) $($tp.Reasons -join '、')"); $score += [int]($tp.Score * 0.8) }
        if (-not (Test-FxFile $t)) { $reasons.Add("命令列引用的檔案不存在：$([System.IO.Path]::GetFileName($t))"); $score += 5 }
    }

    if ($ImagePath -and $ev) {
        if (-not $ev.Exists) {
            $reasons.Add('指向已不存在的執行檔'); $score += 10
        } elseif (-not $ev.IsAlias) {
            $name = [System.IO.Path]::GetFileName($ImagePath)
            $trustedSigned = ($ev.SignatureStatus -eq 'Valid' -and (Test-FxTrustedPublisher $ev.Publisher))
            if (-not $trustedSigned) {
                if (Test-FxMasquerade $ImagePath) { $reasons.Add("名稱仿冒系統元件 ($name) 但不在系統目錄"); $score += 40 }
                if (Test-FxRandomName $name) { $reasons.Add("檔名看似隨機產生 ($name)"); $score += 15 }
            }
            if (Test-FxDoubleExtension $name) { $reasons.Add("雙副檔名偽裝 ($name)"); $score += 40 }
            if ($name -match '(?i)\.(js|jse|vbs|vbe|hta|wsf)$' -and $pt.Location -in @('Downloads', 'Temp', 'Public')) {
                $reasons.Add('可由 Windows Script Host 直接雙擊執行的腳本'); $score += 10
            }
            $userPath = $pt.Location -in @('Temp', 'Downloads', 'Public', 'AppData', 'UserProfile', 'RecycleBin', 'ProgramData')
            switch ($ev.SignatureStatus) {
                'Valid' {
                    if (Test-FxTrustedPublisher $ev.Publisher) { $score -= 25 } else { $score -= 10 }
                }
                'NotSigned' {
                    if ($ev.IsPE) {
                        if ($userPath) { $reasons.Add('執行檔無數位簽章且位於使用者可寫目錄'); $score += 15 }
                        else { $reasons.Add('執行檔無數位簽章'); $score += 5 }
                    }
                }
                'HashMismatch' { $reasons.Add('數位簽章雜湊不符 (檔案可能遭竄改)'); $score += 50 }
                'NotTrusted' { $reasons.Add('簽章憑證不受信任'); $score += 25 }
                'UnknownError' { $reasons.Add('簽章驗證發生未知錯誤 (可能為自簽或損毀)'); $score += 15 }
                'NotSupportedFileFormat' { }
                default { }
            }
            if ($ev.CompanyName -match '(?i)microsoft' -and $ev.SignatureStatus -ne 'Valid' -and $ev.IsPE) {
                if ((Test-FxFile (Join-Path $env:SystemRoot "System32\$name")) -and $pt.Location -ne 'System') {
                    $reasons.Add("與系統檔同名 ($name) 且宣稱 Microsoft，但無有效簽章"); $score += 40
                } else {
                    $reasons.Add('版本資訊宣稱 Microsoft 但無有效簽章 (開源/再散布元件常見)'); $score += 10
                }
            }
            if ($ev.ZoneId -in @('3', '4') -and $pt.Location -ne 'Downloads') {
                $reasons.Add("帶有網路下載標記 MOTW (ZoneId=$($ev.ZoneId)，來源 $($ev.HostDomain))"); $score += 10
            }
        }
    }
    if ($score -lt 0) { $score = 0 }
    return @{ Score = $score; Reasons = $reasons; Evidence = $ev; ImagePath = $ImagePath; Targets = $targets; Interpreter = $interp; CmdTraits = $ct; PathTraits = $pt }
}

function Add-FxFinding {
    param(
        [string]$Phase, [string]$Category, [string]$Title, [string]$Path = '',
        [int]$Score = 0, [string]$Severity = '', [string[]]$Reasons = @(), $Evidence = $null,
        [string]$Recommendation = '', [string]$RemediationCommand = '', [string]$Source = '',
        [hashtable]$Extra = @{}
    )
    if (-not $Severity) { $Severity = Get-FxSeverity $Score }
    $f = [pscustomobject]@{
        Id = ('F{0:D3}' -f $script:FX.NextFindingId)
        Phase = $Phase; Category = $Category; Title = $Title; Path = $Path; Source = $Source
        Severity = $Severity; Score = $Score
        Reasons = (@($Reasons | Where-Object { $_ } | Select-Object -Unique) -join '；')
        Created = if ($Evidence) { $Evidence.CreationTime } else { '' }
        Modified = if ($Evidence) { $Evidence.LastWriteTime } else { '' }
        SHA256 = if ($Evidence) { $Evidence.SHA256 } else { '' }
        Signature = if ($Evidence) { Get-FxSignatureLabel $Evidence } else { '' }
        Recommendation = $Recommendation
        RemediationCommand = $RemediationCommand
        Extra = $Extra
    }
    $script:FX.NextFindingId++
    $script:FX.Findings.Add($f)
    return $f
}

function Write-FxPhaseSummary {
    param([string]$Phase, [string]$Title, [string[]]$NotChecked = @())
    $fs = @($script:FX.Findings | Where-Object { $_.Phase -eq $Phase })
    $sk = @($script:FX.Skipped | Where-Object { $_.Phase -eq $Phase })
    $er = @($script:FX.Errors | Where-Object { $_.Phase -eq $Phase })
    $by = @{}
    foreach ($s in 'Critical', 'High', 'Medium', 'Low', 'Info') { $by[$s] = @($fs | Where-Object { $_.Severity -eq $s }).Count }
    $script:FX.PhaseSummaries[$Phase] = [pscustomobject]@{
        Phase = $Phase; Title = $Title; Findings = $fs.Count; Critical = $by.Critical; High = $by.High; Medium = $by.Medium; Low = $by.Low; Info = $by.Info
        Skipped = $sk.Count; Errors = $er.Count; NotChecked = ($NotChecked -join '；')
    }
    Write-Host ''
    Write-Host ("  ── {0} 完成：發現 {1} 項 (嚴重 {2} / 高 {3} / 中 {4} / 低 {5} / 資訊 {6})；略過 {7}；錯誤 {8}" -f $Title, $fs.Count, $by.Critical, $by.High, $by.Medium, $by.Low, $by.Info, $sk.Count, $er.Count) -ForegroundColor Cyan
    $top = @($fs | Where-Object { (Get-FxSeverityRank $_.Severity) -ge 3 } | Sort-Object { - (Get-FxSeverityRank $_.Severity) }, { - $_.Score } | Select-Object -First 8)
    foreach ($t in $top) {
        $c = if ((Get-FxSeverityRank $t.Severity) -ge 4) { 'Red' } else { 'Yellow' }
        Write-Host ("     [{0}] {1} — {2}" -f (Get-FxSeverityLabel $t.Severity), $t.Title, $t.Path) -ForegroundColor $c
    }
    foreach ($n in $NotChecked) { Write-Host "     (未檢查) $n" -ForegroundColor DarkGray }
}

# ---------------------------------------------------------------------
# 有界目錄列舉 (不跟隨 Junction/Symlink，避免無限遞迴)
# ---------------------------------------------------------------------
function Get-FxDirectoryEntries {
    param(
        [string]$Root, [int]$MaxDepth = 3, [int]$MaxEntries = 200000,
        [switch]$FilesOnly, [scriptblock]$Filter = $null, [string[]]$ExcludeDirNames = @()
    )
    $results = New-Object System.Collections.Generic.List[object]
    if (-not $Root -or -not [System.IO.Directory]::Exists($Root)) { return $results }
    $queue = New-Object System.Collections.Generic.Queue[object]
    $queue.Enqueue(@($Root, 0))
    $count = 0
    while ($queue.Count -gt 0) {
        $item = $queue.Dequeue()
        $dir = $item[0]; $depth = $item[1]
        $skip = $false
        foreach ($ex in $script:FX.ExcludedRoots) { if ($ex -and (Test-FxUnderPath ($dir + '\') $ex)) { $skip = $true } }
        if ($skip) { continue }
        try {
            $di = New-Object System.IO.DirectoryInfo($dir)
            $entries = $di.GetFileSystemInfos()
        } catch { continue }
        foreach ($en in $entries) {
            $count++
            if ($count -gt $MaxEntries) { Write-FxAudit "LIMIT 列舉達上限 $MaxEntries：$Root"; return $results }
            $isDir = ($en.Attributes -band [System.IO.FileAttributes]::Directory) -ne 0
            $isReparse = ($en.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0
            if ($isDir) {
                if (-not $FilesOnly) {
                    if (-not $Filter -or (& $Filter $en)) { $results.Add($en) }
                }
                if (-not $isReparse -and $depth -lt $MaxDepth -and ($ExcludeDirNames -notcontains $en.Name)) {
                    $queue.Enqueue(@($en.FullName, ($depth + 1)))
                }
            } else {
                if (-not $Filter -or (& $Filter $en)) { $results.Add($en) }
            }
        }
    }
    return $results
}

function Get-FxRegValues {
    <# 讀取登錄機碼的所有值 (唯讀)，回傳 Name/Value 物件陣列 #>
    param([string]$KeyPath)
    $out = @()
    try {
        $key = Get-Item -LiteralPath $KeyPath -ErrorAction Stop
        foreach ($n in $key.GetValueNames()) {
            $v = $key.GetValue($n, $null, 'DoNotExpandEnvironmentNames')
            if ($v -is [byte[]]) { $v = '[binary ' + $v.Length + ' bytes]' }
            elseif ($v -is [string[]]) { $v = ($v -join ' | ') }
            $out += [pscustomobject]@{ Key = $KeyPath; Name = $(if ($n) { $n } else { '(Default)' }); Value = [string]$v }
        }
    } catch { }
    return $out
}

function Get-FxHtmlEncode {
    param([string]$Text)
    if ($null -eq $Text) { return '' }
    return [System.Net.WebUtility]::HtmlEncode($Text)
}
