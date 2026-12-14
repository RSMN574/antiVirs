# =====================================================================
#  第六階段：Sysinternals 整合 (Autoruns / Sigcheck / Sysmon) + 交叉分析
#  - 只使用具 Microsoft Corporation 有效簽章的官方工具；本工具不會下載任何檔案
#  - 不使用 -v/-vt (VirusTotal 上傳)、不使用 Autoruns 的停用/刪除功能
#  - Sysmon 未安裝時：不安裝、不啟動、不修改設定
# =====================================================================

function Find-FxSysinternalsTool {
    param([string[]]$Names)
    $dirs = @()
    if ($script:FX.Options.SysinternalsPath) { $dirs += $script:FX.Options.SysinternalsPath }
    $dirs += @((Join-Path $script:FX.AppRoot 'tools'), (Join-Path $script:FX.AppRoot 'tools\SysinternalsSuite'),
        "$env:SystemDrive\Sysinternals", "$env:SystemDrive\SysinternalsSuite", "$env:SystemDrive\Tools\Sysinternals", "$env:SystemDrive\Tools\SysinternalsSuite",
        (Join-Path $env:USERPROFILE 'Downloads\SysinternalsSuite'))
    $found = @()
    foreach ($n in $Names) {
        foreach ($d in $dirs) { $p = Join-Path $d $n; if (Test-FxFile $p) { $found += $p } }
        $found += @(Get-Command $n -CommandType Application -ErrorAction SilentlyContinue | Where-Object { $_.Source -notmatch '(?i)\\WindowsApps\\' } | ForEach-Object { $_.Source })
    }
    foreach ($f in ($found | Select-Object -Unique)) {
        $ev = Get-FxFileEvidence $f
        if ($ev.SignatureStatus -eq 'Valid' -and $ev.Publisher -eq 'Microsoft Corporation') {
            return [pscustomobject]@{ Path = $f; Version = $ev.FileVersion; SHA256 = $ev.SHA256; Publisher = $ev.Publisher }
        }
        Write-FxLog "找到 $f 但簽章不是有效的 Microsoft Corporation ($($ev.SignatureStatus) $($ev.Publisher))，不使用" -Level WARN
    }
    return $null
}

function Test-FxSysinternalsEula {
    param([string[]]$KeyNames)
    foreach ($k in $KeyNames) {
        try { if ((Get-ItemProperty -LiteralPath "HKCU:\Software\Sysinternals\$k" -ErrorAction Stop).EulaAccepted -eq 1) { return $true } } catch { }
    }
    return $false
}

function Invoke-FxSysinternals {
    <# 執行已驗證的 Sysinternals 工具，stdout 以原始位元組導向檔案後自動判斷編碼 #>
    param([string]$Exe, [string[]]$Arguments, [string]$OutFile, [int]$TimeoutSec = 900)
    $argLine = ($Arguments | ForEach-Object { if ($_ -match '[\s&|<>^]') { '"' + $_ + '"' } else { $_ } }) -join ' '
    $cmdLine = '/d /c ""{0}" {1} > "{2}" 2>nul"' -f $Exe, $argLine, $OutFile
    Write-FxAudit "EXEC $Exe $argLine"
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = Join-Path $env:SystemRoot 'System32\cmd.exe'
    $psi.Arguments = $cmdLine
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $proc = [System.Diagnostics.Process]::Start($psi)
    if (-not $proc.WaitForExit($TimeoutSec * 1000)) {
        Write-FxAudit "TIMEOUT $Exe 超過 $TimeoutSec 秒 (可能在等待 EULA 對話方塊)，結束本工具啟動的子程序 PID $($proc.Id)"
        try { $proc.Kill() } catch { }
        return $null
    }
    if (-not (Test-FxFile $OutFile)) { return $null }
    $bytes = [IO.File]::ReadAllBytes($OutFile)
    if ($bytes.Length -ge 2 -and $bytes[0] -eq 0xFF -and $bytes[1] -eq 0xFE) { return [Text.Encoding]::Unicode.GetString($bytes, 2, $bytes.Length - 2) }
    if ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) { return [Text.Encoding]::UTF8.GetString($bytes, 3, $bytes.Length - 3) }
    $zeros = 0; $n = [Math]::Min($bytes.Length, 400)
    for ($i = 1; $i -lt $n; $i += 2) { if ($bytes[$i] -eq 0) { $zeros++ } }
    if ($n -gt 0 -and $zeros -gt ($n / 4)) { return [Text.Encoding]::Unicode.GetString($bytes) }
    return [Text.Encoding]::Default.GetString($bytes)
}

function ConvertFrom-FxToolCsv {
    param([string]$Text)
    if (-not $Text) { return @() }
    $lines = @($Text -split "`r?`n" | Where-Object { $_.Trim() })
    if ($lines.Count -lt 1) { return @() }
    return @($lines | ConvertFrom-Csv)
}

function Get-FxCertChain {
    param([string]$Path)
    try {
        $sig = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
        if (-not $sig.SignerCertificate) { return '' }
        $ch = New-Object Security.Cryptography.X509Certificates.X509Chain
        $ch.ChainPolicy.RevocationMode = [Security.Cryptography.X509Certificates.X509RevocationMode]::NoCheck   # 不連網檢查撤銷
        $null = $ch.Build($sig.SignerCertificate)
        $names = @($ch.ChainElements | ForEach-Object { Get-FxCnFromSubject $_.Certificate.Subject })
        $status = @($ch.ChainStatus | ForEach-Object { [string]$_.Status } | Where-Object { $_ -ne 'NoError' }) -join ','
        $exp = if ($sig.SignerCertificate.NotAfter -lt (Get-Date)) { ' [簽署憑證已過期' + $(if ($sig.TimeStamperCertificate) { '，但有時間戳記' } else { '，且無時間戳記' }) + ']' } else { '' }
        return (($names -join ' > ') + $(if ($status) { " [$status]" } else { '' }) + $exp)
    } catch { return '' }
}

function Invoke-FxPhase6 {
    $PhaseId = 'P6'
    Write-FxLog '第六階段：Sysinternals 鑑識工具整合 (Autoruns / Sigcheck / Sysmon)' -Level PHASE
    $null = New-Item -ItemType Directory -Path $script:FX.WorkDir -Force
    $is64 = [Environment]::Is64BitOperatingSystem
    $acceptEula = [bool]$script:FX.Options.AcceptSysinternalsEula
    $script:FX.Data['P6_ToolStatus'] = @()

    # ---------------- Autoruns ----------------
    Invoke-FxStep $PhaseId 'Autorunsc 完整自動啟動項目掃描 (不隱藏 Microsoft 項目)' {
        $names = if ($is64) { @('autorunsc64.exe', 'autorunsc.exe') } else { @('autorunsc.exe') }
        $tool = Find-FxSysinternalsTool $names
        if (-not $tool) {
            Add-FxSkipped -Phase $PhaseId -Item 'Autoruns (autorunsc)' -Reason "找不到具 Microsoft 有效簽章的 autorunsc。請自 https://learn.microsoft.com/sysinternals/downloads/autoruns 下載並放到 $($script:FX.AppRoot)\tools\ 後重新執行 (本工具不自動下載)"
            $script:FX.Data['P6_ToolStatus'] += [pscustomobject]@{ Tool = 'Autoruns'; Status = '未安裝'; Path = ''; Version = '' }
            Add-FxCoverage -Area Persistence -Check 'Autoruns 交叉驗證' -Status Skipped -Note '未找到官方 autorunsc'
            return
        }
        $eulaOk = Test-FxSysinternalsEula @('Autoruns', 'Autorunsc')
        if (-not $eulaOk -and -not $acceptEula) {
            Add-FxSkipped -Phase $PhaseId -Item 'Autoruns (autorunsc)' -Reason '尚未接受 Sysinternals EULA。接受 EULA 會寫入 HKCU\Software\Sysinternals\AutoRuns\EulaAccepted (登錄寫入)；若同意請加上 -AcceptSysinternalsEula 重新執行'
            $script:FX.Data['P6_ToolStatus'] += [pscustomobject]@{ Tool = 'Autoruns'; Status = 'EULA 未接受，略過'; Path = $tool.Path; Version = $tool.Version }
            Add-FxCoverage -Area Persistence -Check 'Autoruns 交叉驗證' -Status Skipped -Note 'EULA 未接受'
            return
        }
        $args2 = @('-nobanner', '-a', '*', '-c', '-h', '-s')
        if (-not $eulaOk) { $args2 = @('-accepteula') + $args2; Write-FxAudit 'REGWRITE 使用者授權：-accepteula 將寫入 HKCU\Software\Sysinternals\AutoRuns\EulaAccepted=1' }
        Write-FxLog "執行 $($tool.Path) (可能需要數分鐘)" -Level INFO
        $out = Join-Path $script:FX.WorkDir 'autorunsc.csv'
        $text = Invoke-FxSysinternals -Exe $tool.Path -Arguments $args2 -OutFile $out -TimeoutSec 1200
        if (-not $text) {
            Add-FxSkipped -Phase $PhaseId -Item 'Autoruns' -Reason 'autorunsc 無輸出或逾時'
            Add-FxCoverage -Area Persistence -Check 'Autoruns 交叉驗證' -Status Error -Note '無輸出'
            return
        }
        Copy-Item -LiteralPath $out -Destination (Join-Path $script:FX.DataDir 'P6_Autoruns_raw.csv') -Force
        $items = ConvertFrom-FxToolCsv $text
        $p1Paths = @{}
        foreach ($k in $script:FX.Data.Keys) {
            if ($k -notlike 'P1_*') { continue }
            foreach ($r in @($script:FX.Data[$k])) { if ($r.PSObject.Properties['ImagePath'] -and $r.ImagePath) { $p1Paths[$r.ImagePath.ToLowerInvariant()] = $true } }
        }
        $rows = @()
        foreach ($it in $items) {
            $img = [string]$it.'Image Path'
            $launch = [string]$it.'Launch String'
            $signer = [string]$it.Signer
            $missing = $img -match '(?i)^File not found' -or (-not $img)
            $imgClean = ($img -replace '(?i)^File not found:\s*', '').Trim()
            $isMsVerified = $signer -match '^\(Verified\) Microsoft'
            $score = 0; $why = @()
            if (-not $isMsVerified) {
                $m = Measure-FxExecutable -CommandLine $(if ($launch) { $launch } else { $imgClean }) -ImagePath $(if ($imgClean) { Expand-FxPath $imgClean } else { '' }) -IsAutostart -NoHash
                $score = $m.Score; $why = @($m.Reasons)
                if ($signer -match '^\(Not verified\)') { $score += 10; $why += "Autoruns 簽章：$signer" }
                elseif (-not $signer -and -not $missing) { $score += 5; $why += 'Autoruns：無簽章資訊' }
            }
            $cross = if ($imgClean -and $p1Paths.ContainsKey((Expand-FxPath $imgClean).ToLowerInvariant())) { '第一階段已列出' } else { '' }
            $rows += [pscustomobject]@{
                Entry = $it.Entry; Category = $it.Category; EntryLocation = $it.'Entry Location'; Enabled = $it.Enabled
                ImagePath = $imgClean; LaunchString = (Protect-FxText $launch 300); Publisher = $it.Company; Signature = $signer
                Timestamp = $it.Time; Status = $(if ($missing) { '檔案不存在' } else { '存在' }); SHA256 = $it.'SHA-256'
                IsMicrosoftVerified = $isMsVerified; Score = $score; Risk = Get-FxSeverityLabel (Get-FxSeverity $score); Reasons = ($why -join '；'); CrossCheck = $cross
            }
            if ($score -ge 35 -and -not $cross) {
                $exists = @($script:FX.Findings | Where-Object { $_.Path -and $imgClean -and $_.Path -ieq (Expand-FxPath $imgClean) })
                if ($exists.Count -eq 0) {
                    $null = Add-FxFinding -Phase $PhaseId -Category 'Autoruns' -Title ("Autoruns：{0} ({1})" -f $it.Entry, $it.Category) -Path (Expand-FxPath $imgClean) -Score $score -Reasons $why -Source 'Autorunsc' `
                        -Recommendation '僅由 Autoruns 發現，請與登錄/服務/排程交叉確認後再處理。'
                }
            }
        }
        Save-FxData 'P6_Autoruns' $rows
        Save-FxData 'P6_AutorunsNonMicrosoft' ($rows | Where-Object { -not $_.IsMicrosoftVerified } | Sort-Object Score -Descending)
        $script:FX.Data['P6_ToolStatus'] += [pscustomobject]@{ Tool = 'Autoruns'; Status = '已執行'; Path = $tool.Path; Version = $tool.Version }
        Write-FxLog ("Autoruns 項目 {0} 個 (非 Microsoft 已驗證 {1} 個)" -f $rows.Count, @($rows | Where-Object { -not $_.IsMicrosoftVerified }).Count) -Level OK
        Add-FxCoverage -Area Persistence -Check 'Autoruns 交叉驗證' -Status Done
    }

    # ---------------- Sigcheck / 憑證鏈 ----------------
    Invoke-FxStep $PhaseId 'Sigcheck 執行檔簽章與來源驗證 (含憑證鏈)' {
        $files = New-Object System.Collections.Generic.List[string]
        $add = { param($p) if ($p -and (Test-FxFile $p) -and -not $files.Contains($p)) { $files.Add($p) } }
        foreach ($f in $script:FX.Findings) { & $add $f.Path }
        foreach ($k in @($script:FX.Data.Keys)) {
            if ($k -notlike 'P1_*') { continue }
            foreach ($r in @($script:FX.Data[$k])) { if ($r.PSObject.Properties['Score'] -and $r.Score -ge 10 -and $r.PSObject.Properties['ImagePath']) { & $add $r.ImagePath } }
        }
        foreach ($r in @($script:FX.Data['P2_CandidateFiles'])) { if ($r -and $r.Score -ge 25) { & $add $r.Path } }
        foreach ($r in @($script:FX.Data['P4_DevTools'])) { if ($r -and $r.Path -match '(?i)\.exe$') { & $add $r.Path } }
        foreach ($r in @($script:FX.Data['P6_AutorunsNonMicrosoft'])) { if ($r -and $r.Status -eq '存在') { & $add (Expand-FxPath $r.ImagePath) } }
        $list = @($files | Where-Object { $_ -match '(?i)\.(exe|dll|sys|scr|ocx|cpl|com|msi|ps1)$' } | Select-Object -First 300)
        $names = if ($is64) { @('sigcheck64.exe', 'sigcheck.exe') } else { @('sigcheck.exe') }
        $tool = Find-FxSysinternalsTool $names
        $useTool = $false
        if (-not $tool) {
            Add-FxSkipped -Phase $PhaseId -Item 'Sigcheck' -Reason "找不到具 Microsoft 有效簽章的 sigcheck；改用 Get-AuthenticodeSignature + X509Chain (離線) 取得同等資訊。官方下載：https://learn.microsoft.com/sysinternals/downloads/sigcheck"
            $script:FX.Data['P6_ToolStatus'] += [pscustomobject]@{ Tool = 'Sigcheck'; Status = '未安裝 (改用內建驗證)'; Path = ''; Version = '' }
        } elseif (-not (Test-FxSysinternalsEula @('Sigcheck')) -and -not $acceptEula) {
            Add-FxSkipped -Phase $PhaseId -Item 'Sigcheck' -Reason 'Sysinternals EULA 未接受 (接受會寫入 HKCU\Software\Sysinternals\SigCheck)；改用內建驗證。同意者請加 -AcceptSysinternalsEula'
            $script:FX.Data['P6_ToolStatus'] += [pscustomobject]@{ Tool = 'Sigcheck'; Status = 'EULA 未接受 (改用內建驗證)'; Path = $tool.Path; Version = $tool.Version }
        } else {
            $useTool = $true
            $script:FX.Data['P6_ToolStatus'] += [pscustomobject]@{ Tool = 'Sigcheck'; Status = '已執行'; Path = $tool.Path; Version = $tool.Version }
        }
        $rows = @()
        $i = 0
        $eulaFlag = if ($useTool -and -not (Test-FxSysinternalsEula @('Sigcheck'))) { @('-accepteula') } else { @() }
        foreach ($f in $list) {
            $i++
            if ($i % 20 -eq 0) { Write-Progress -Activity 'Sigcheck' -Status $f -PercentComplete ([int](100 * $i / [Math]::Max(1, $list.Count))) }
            $ev = Get-FxFileEvidence $f
            $chain = Get-FxCertChain $f
            $sc = $null
            if ($useTool) {
                $out = Join-Path $script:FX.WorkDir 'sigcheck_tmp.csv'
                $txt = Invoke-FxSysinternals -Exe $tool.Path -Arguments (@($eulaFlag) + @('-nobanner', '-c', '-h', '-a', $f)) -OutFile $out -TimeoutSec 120
                if ($eulaFlag.Count) { $eulaFlag = @() }
                $sc = @(ConvertFrom-FxToolCsv $txt) | Select-Object -First 1
            }
            $rows += [pscustomobject]@{
                Path = $f
                FileDescription = if ($sc) { $sc.Description } else { $ev.FileDescription }
                ProductName = if ($sc) { $sc.Product } else { $ev.ProductName }
                CompanyName = if ($sc) { $sc.Company } else { $ev.CompanyName }
                FileVersion = if ($sc) { $sc.'File Version' } else { $ev.FileVersion }
                OriginalName = if ($sc) { $sc.'Original Name' } else { $ev.OriginalFilename }
                MachineType = if ($sc) { $sc.'Machine Type' } else { '' }
                Verified = if ($sc) { $sc.Verified } else { $ev.SignatureStatus }
                SigningDate = if ($sc) { $sc.Date } else { '' }
                Publisher = if ($sc -and $sc.Publisher) { $sc.Publisher } else { $ev.Publisher }
                CertificateChain = $chain
                TimeStamper = $ev.TimeStamper; CertNotAfter = $ev.CertNotAfter
                SHA256 = if ($sc -and $sc.SHA256) { $sc.SHA256 } else { $ev.SHA256 }
                Entropy = if ($sc) { $sc.Entropy } else { '' }
                Source = if ($sc) { 'Sigcheck' } else { 'Get-AuthenticodeSignature' }
            }
        }
        Write-Progress -Activity 'Sigcheck' -Completed
        Remove-Item -LiteralPath (Join-Path $script:FX.WorkDir 'sigcheck_tmp.csv') -Force -ErrorAction SilentlyContinue
        Save-FxData 'P6_Sigcheck' $rows
        Write-FxLog ("簽章驗證：{0} 個檔案 ({1})" -f $rows.Count, $(if ($useTool) { 'Sigcheck' } else { '內建 Authenticode + X509Chain' })) -Level OK
        Add-FxCoverage -Area Executables -Check 'Sigcheck / 憑證鏈驗證' -Status $(if ($useTool) { 'Done' } else { 'Partial' }) -Note $(if ($useTool) { '' } else { '使用內建替代方法' })
    }

    # ---------------- Sysmon ----------------
    Invoke-FxStep $PhaseId 'Sysmon 安裝狀態與設定 (只讀查詢)' {
        $svc = @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Where-Object { $_.Name -like 'Sysmon*' -or $_.Description -match '^System Monitor service' })
        $drv = @(Get-CimInstance Win32_SystemDriver -ErrorAction SilentlyContinue | Where-Object { $_.Name -like 'SysmonDrv*' -or $_.Description -match '^System Monitor driver' })
        $log = Get-FxLogInfo 'Microsoft-Windows-Sysmon/Operational'
        $params = @()
        foreach ($d in $drv) { $params += @(Get-FxRegValues ("HKLM:\SYSTEM\CurrentControlSet\Services\{0}\Parameters" -f $d.Name)) }
        $ver = ''
        if ($svc.Count) { $sp = Resolve-FxCommandPath $svc[0].PathName; if ($sp) { $ver = (Get-FxFileEvidence $sp).FileVersion } }
        $status = [pscustomobject]@{
            Installed = ($svc.Count -gt 0 -or $drv.Count -gt 0)
            ServiceName = ($svc | ForEach-Object { $_.Name }) -join ','; ServiceState = ($svc | ForEach-Object { $_.State }) -join ','
            ServicePath = ($svc | ForEach-Object { $_.PathName }) -join ','; Version = $ver
            DriverName = ($drv | ForEach-Object { $_.Name }) -join ','; DriverState = ($drv | ForEach-Object { $_.State }) -join ','
            ConfigPresent = [bool]($params | Where-Object { $_.Name -eq 'Rules' })
            HashingAlgorithm = ($params | Where-Object Name -eq 'HashingAlgorithm').Value
            Options = ($params | Where-Object Name -eq 'Options').Value
            ConfigDetail = (($params | Where-Object { $_.Name -ne 'Rules' } | ForEach-Object { '{0}={1}' -f $_.Name, $_.Value }) -join '; ')
            LogExists = $log.Exists; LogEnabled = $log.IsEnabled; LogRecords = $log.RecordCount; LogMaxMB = $log.MaxSizeMB; LogMode = $log.LogMode
            OldestEvent = $log.Oldest; NewestEvent = $log.Newest
        }
        $script:FX.Data['P6_SysmonStatus'] = $status
        Save-FxData 'P6_SysmonStatusRow' @($status)
        $script:FX.Data['P6_ToolStatus'] += [pscustomobject]@{ Tool = 'Sysmon'; Status = $(if ($status.Installed) { "已安裝 ($($status.ServiceState))" } else { '未安裝 — 缺少 Sysmon 歷史遙測資料' }); Path = $status.ServicePath; Version = $ver }
        if (-not $status.Installed) {
            Write-FxLog '未安裝 Sysmon：依規定不安裝、不啟動；改以 Windows 事件記錄、Defender、PowerShell 歷史替代分析' -Level WARN
            Add-FxCoverage -Area ProcessHistory -Check 'Sysmon 歷史遙測' -Status Skipped -Note '缺少 Sysmon 歷史遙測資料'
            Add-FxCoverage -Area Network -Check 'Sysmon ID 3/22 網路與 DNS' -Status Skipped -Note '缺少 Sysmon 歷史遙測資料'
        } else {
            Write-FxLog ("Sysmon 已安裝：服務 {0} ({1})，記錄 {2} 筆，最早 {3}" -f $status.ServiceName, $status.ServiceState, $status.LogRecords, $status.OldestEvent) -Level OK
        }
    }

    Invoke-FxStep $PhaseId 'Sysmon 歷史事件分析 (ID 1/2/3/6/7/8/10/11/12-14/19-21/22/23/25)' {
        $st = $script:FX.Data['P6_SysmonStatus']
        if (-not $st -or -not $st.Installed) { return }
        $log = 'Microsoft-Windows-Sysmon/Operational'
        $probe = Get-FxEvents -LogName $log -Max 1
        if (-not $probe.Ok) {
            Add-FxSkipped -Phase $PhaseId -Item 'Sysmon 事件內容' -Reason "$($probe.Reason)。讀取 Sysmon 記錄通常需要系統管理員權限；若同意請以系統管理員重新執行"
            Add-FxCoverage -Area ProcessHistory -Check 'Sysmon 歷史遙測' -Status Skipped -Note '需要系統管理員'
            Add-FxCoverage -Area Network -Check 'Sysmon ID 3/22 網路與 DNS' -Status Skipped -Note '需要系統管理員'
            return
        }
        $exec = @{}; $net = @{}
        $isUserPath = { param($p) (Get-FxPathTraits $p).Location -in @('Temp', 'Downloads', 'Public', 'AppData', 'RecycleBin', 'ProgramData', 'UserProfile') }

        # ID 1
        $rows = @()
        foreach ($e in (Get-FxEvents -LogName $log -Ids @(1)).Events) {
            $d = ConvertFrom-FxEventData $e
            $img = $d['Image']; $k = ([string]$img).ToLowerInvariant()
            if (-not $exec.ContainsKey($k)) { $exec[$k] = @{ Count = 0; First = $e.TimeCreated; Last = $e.TimeCreated } }
            $exec[$k].Count++; if ($e.TimeCreated -lt $exec[$k].First) { $exec[$k].First = $e.TimeCreated }; if ($e.TimeCreated -gt $exec[$k].Last) { $exec[$k].Last = $e.TimeCreated }
            $t = Get-FxCommandLineTraits $d['CommandLine']; $pt = Get-FxPathTraits $img
            $score = $t.Score + $pt.Score
            if ($d['ParentImage'] -match '(?i)\\(winword|excel|powerpnt|outlook|msedge|chrome|firefox|explorer|acrord32)\.exe$' -and $img -match '(?i)\\(powershell|pwsh|mshta|wscript|cscript|cmd|rundll32|regsvr32)\.exe$' -and $t.Score -gt 0) {
                $score += 20; $t.Reasons.Add("可疑父子程序：$([IO.Path]::GetFileName($d['ParentImage'])) → $([IO.Path]::GetFileName($img))")
            }
            if ($score -lt 25) { continue }
            $rows += [pscustomobject]@{ Time = Format-FxTime $e.TimeCreated; ProcessId = $d['ProcessId']; Image = $img; ParentImage = $d['ParentImage']; User = $d['User']; Indicators = ($t.Indicators -join ','); Domains = ($t.Domains -join ','); Hashes = $d['Hashes']; Score = $score; Reasons = ((@($t.Reasons) + @($pt.Reasons)) -join '；') }
            if ($score -ge 50) { $null = Add-FxFinding -Phase $PhaseId -Category 'Sysmon Process' -Title ("Sysmon 可疑程序：{0}" -f [IO.Path]::GetFileName($img)) -Path $img -Score $score -Reasons (@($t.Reasons) + @($pt.Reasons)) -Source 'Sysmon 1' -Extra @{ DetectionTime = (Format-FxTime $e.TimeCreated) } }
        }
        Save-FxData 'P6_Sysmon_1_Process' $rows

        # ID 3 / 22
        $rows = @(); $dns = @()
        foreach ($e in (Get-FxEvents -LogName $log -Ids @(3)).Events) {
            $d = ConvertFrom-FxEventData $e
            $img = [string]$d['Image']; $k = $img.ToLowerInvariant()
            if (-not $net.ContainsKey($k)) { $net[$k] = 0 }; $net[$k]++
            if (-not (& $isUserPath $img)) { continue }
            $rows += [pscustomobject]@{ Time = Format-FxTime $e.TimeCreated; ProcessName = [IO.Path]::GetFileName($img); ProcessId = $d['ProcessId']; Image = $img; DestinationIp = $d['DestinationIp']; DestinationPort = $d['DestinationPort']; DestinationHost = $d['DestinationHostname']; Protocol = $d['Protocol'] }
        }
        foreach ($e in (Get-FxEvents -LogName $log -Ids @(22)).Events) {
            $d = ConvertFrom-FxEventData $e
            $q = [string]$d['QueryName']; $img = [string]$d['Image']
            $sus = $false
            foreach ($pat in $script:FX.Indicators.suspiciousDomainPatterns) { if ($q -match $pat) { $sus = $true; break } }
            foreach ($tld in $script:FX.Indicators.suspiciousTlds) { if ($q.EndsWith($tld)) { $sus = $true; break } }
            if (-not $sus -and -not (& $isUserPath $img)) { continue }
            $dns += [pscustomobject]@{ Time = Format-FxTime $e.TimeCreated; ProcessName = [IO.Path]::GetFileName($img); ProcessId = $d['ProcessId']; Image = $img; DnsQuery = $q; SuspiciousDomain = $sus }
            if ($sus -and (& $isUserPath $img)) { $null = Add-FxFinding -Phase $PhaseId -Category 'Sysmon Network' -Title "使用者目錄程式查詢可疑網域：$q" -Path $img -Score 50 -Reasons @('Sysmon 22：可疑網域 DNS 查詢', '查詢程序位於使用者可寫目錄') -Source 'Sysmon 22' -Extra @{ DetectionTime = (Format-FxTime $e.TimeCreated); Domains = $q } }
        }
        Save-FxData 'P6_Sysmon_3_Network' $rows
        Save-FxData 'P6_Sysmon_22_DNS' $dns
        Add-FxCoverage -Area Network -Check 'Sysmon ID 3/22 網路與 DNS' -Status Done

        # 其他 ID
        $other = @()
        foreach ($e in (Get-FxEvents -LogName $log -Ids @(2, 6, 7, 8, 10, 11, 12, 13, 14, 19, 20, 21, 23, 25) -Max ($script:FX.MaxEvents * 2)).Events) {
            $d = ConvertFrom-FxEventData $e
            $id = $e.Id; $keep = $false; $score = 0; $why = ''
            $img = [string]$(if ($d['Image']) { $d['Image'] } elseif ($d['SourceImage']) { $d['SourceImage'] } else { '' })
            $target = [string]$(if ($d['TargetFilename']) { $d['TargetFilename'] } elseif ($d['TargetObject']) { $d['TargetObject'] } elseif ($d['ImageLoaded']) { $d['ImageLoaded'] } elseif ($d['TargetImage']) { $d['TargetImage'] } else { '' })
            switch ($id) {
                2 { if ($target -match '(?i)\.(exe|dll|ps1|vbs|js)$' -and (& $isUserPath $target)) { $keep = $true; $score = 35; $why = '可執行檔建立時間被竄改 (Timestomping)' } }
                6 { if ($d['Signed'] -eq 'false' -or $d['SignatureStatus'] -ne 'Valid') { $keep = $true; $score = 45; $why = '載入未簽章/無效簽章驅動程式' } }
                7 { if ($d['Signed'] -eq 'false' -and (& $isUserPath $target)) { $keep = $true; $score = 20; $why = '自使用者目錄載入未簽章 DLL' } }
                8 { $keep = $true; $score = $(if (& $isUserPath $img) { 50 } else { 20 }); $why = 'CreateRemoteThread (程序注入)' }
                10 { if ($target -match '(?i)\\lsass\.exe$' -and $img -notmatch '(?i)\\Windows\\(System32|SysWOW64)\\|MsMpEng|MsSense') { $keep = $true; $score = 55; $why = '非系統程序存取 LSASS (憑證傾印)' } }
                11 { if ($target -match '(?i)\.(exe|dll|scr|ps1|vbs|js|hta|bat|cmd|lnk)$' -and ((Get-FxPathTraits $target).Score -ge 20 -or $target -match '(?i)\\Start Menu\\Programs\\Startup\\')) { $keep = $true; $score = $(if ($target -match '(?i)\\Startup\\') { 45 } else { 15 }); $why = '於高風險位置建立可執行檔/腳本' } }
                { $_ -in 12, 13, 14 } { if ($target -match '(?i)\\CurrentVersion\\(Run|RunOnce|Policies\\Explorer\\Run)|\\Winlogon\\|Image File Execution Options|\\Environment\\UserInitMprLogonScript|\\Command Processor\\AutoRun|\\Windows Defender\\Exclusions') { $keep = $true; $t2 = Get-FxPathTraits ([string]$d['Details']); $score = 25 + $t2.Score; $why = '修改自動啟動/防護相關登錄' } }
                { $_ -in 19, 20, 21 } { $keep = $true; $score = 50; $why = 'WMI 事件訂閱活動' }
                23 { if ($target -match '(?i)\.(exe|dll|ps1|vbs|js|zip)$' -and (& $isUserPath $target)) { $keep = $true; $score = 10; $why = '刪除使用者目錄中的執行檔 (可能自我清除)' } }
                25 { $keep = $true; $score = 50; $why = '程序竄改 (Process Hollowing/Herpaderping)' }
            }
            if (-not $keep) { continue }
            $other += [pscustomobject]@{ Time = Format-FxTime $e.TimeCreated; EventId = $id; Image = $img; Target = (Protect-FxText $target 250); Details = (Protect-FxText ([string]$d['Details']) 200); Score = $score; Reasons = $why }
            if ($score -ge 45) { $null = Add-FxFinding -Phase $PhaseId -Category 'Sysmon Behavior' -Title ("Sysmon {0}：{1}" -f $id, $why) -Path $(if ($img) { $img } else { $target }) -Score $score -Reasons @($why, "目標：$(Protect-FxText $target 150)") -Source "Sysmon $id" -Extra @{ DetectionTime = (Format-FxTime $e.TimeCreated) } }
            if ($other.Count -ge 5000) { break }
        }
        Save-FxData 'P6_Sysmon_Other' $other
        $script:FX.Data['P6_SysmonExec'] = $exec
        $script:FX.Data['P6_SysmonNet'] = $net
        Add-FxCoverage -Area ProcessHistory -Check 'Sysmon 歷史遙測' -Status Done
        Write-FxLog ("Sysmon：程序映像 {0} 種，網路程序 {1} 種，其他可疑事件 {2} 筆" -f $exec.Count, $net.Count, $other.Count) -Level OK
    }

    # ---------------- 交叉分析 ----------------
    Invoke-FxStep $PhaseId '三項工具與前五階段交叉關聯' {
        $exec = $script:FX.Data['P6_SysmonExec']; $net = $script:FX.Data['P6_SysmonNet']
        $p7exec = $script:FX.Data['P7_ExecIndex']; if (-not ($p7exec -is [hashtable])) { $p7exec = @{} }
        $p7net = $script:FX.Data['P7_NetIndex']; if (-not ($p7net -is [hashtable])) { $p7net = @{} }
        $sysmonOk = $exec -is [hashtable]
        $sec4688 = @{}
        foreach ($r in @($script:FX.Data['P5_SecurityEvents'])) { if ($r -and $r.EventId -eq 4688) { $k = ([string]$r.Detail).ToLowerInvariant(); if (-not $sec4688.ContainsKey($k)) { $sec4688[$k] = 0 }; $sec4688[$k]++ } }
        $defPaths = @($script:FX.Data['P5_DefenderDetections'] | Where-Object { $_ } | ForEach-Object { ([string]$_.AffectedResources).ToLowerInvariant() })
        $sigMap = @{}
        foreach ($s in @($script:FX.Data['P6_Sigcheck'])) { if ($s) { $sigMap[$s.Path.ToLowerInvariant()] = $s } }

        $items = @()
        $auto = @($script:FX.Data['P6_AutorunsNonMicrosoft'])
        if ($auto.Count -gt 0 -and $auto[0]) {
            foreach ($a in $auto) { $items += [pscustomobject]@{ Entry = $a.Entry; Category = $a.Category; Path = (Expand-FxPath $a.ImagePath); Score = $a.Score; From = 'Autoruns' } }
        }
        foreach ($k in @($script:FX.Data.Keys | Where-Object { $_ -like 'P1_*' })) {
            foreach ($r in @($script:FX.Data[$k])) {
                if (-not $r -or -not $r.PSObject.Properties['ImagePath'] -or -not $r.ImagePath) { continue }
                if ($r.Score -lt 10 -and $r.Publisher -match '^Microsoft') { continue }
                if ($items | Where-Object { $_.Path -ieq $r.ImagePath }) { continue }
                $items += [pscustomobject]@{ Entry = $r.Entry; Category = $r.Category; Path = $r.ImagePath; Score = $r.Score; From = '第一階段' }
            }
        }
        $rows = @()
        foreach ($it in $items) {
            $key = ([string]$it.Path).ToLowerInvariant()
            $sig = $sigMap[$key]
            $ev = if ($it.Path) { Get-FxFileEvidence $it.Path -NoHash } else { $null }
            $publisher = if ($sig) { "$($sig.Verified) $($sig.Publisher)" } elseif ($ev) { Get-FxSignatureLabel $ev } else { '' }
            $execCount = if ($sysmonOk -and $exec.ContainsKey($key)) { $exec[$key].Count } elseif ($sec4688.ContainsKey($key)) { $sec4688[$key] } else { $null }
            $execSrc = ''
            if (-not $execCount -and $p7exec.ContainsKey($key)) { $execCount = $p7exec[$key].Count; $execSrc = ' [' + (($p7exec[$key].Sources | ForEach-Object { $_ }) -join '/') + ']' }
            $netCount = if ($sysmonOk -and $net.ContainsKey($key)) { $net[$key] } else { $null }
            $netSrc = ''
            if (-not $netCount -and $p7net.ContainsKey($key)) { $netCount = $p7net[$key]; $netSrc = ' [目前連線]' }
            $defHit = [bool]($defPaths | Where-Object { $key -and $_.Contains($key) })
            $indep = 0; $why = @()
            if ($it.Score -ge 25) { $indep++; $why += '持久化項目本身具可疑特徵' }
            if ($ev -and $ev.Exists -and $ev.SignatureStatus -ne 'Valid' -and $ev.IsPE) { $indep++; $why += '執行檔無有效簽章' }
            # UserAssist/BAM/執行中 只代表「曾執行」，對自動啟動項目而言不是獨立證據，僅顯示不計分
            if ($execCount -gt 0 -and -not $execSrc) { $indep++; $why += "有執行紀錄 ($execCount 次)" }
            elseif ($execCount -gt 0) { $why += "曾執行$execSrc (不列入獨立證據)" }
            if ($netCount -gt 0) { $indep++; $why += "有對外連線 ($netCount 次$netSrc)" }
            if ($defHit) { $indep += 2; $why += 'Defender 曾偵測此路徑' }
            $combined = $it.Score + $(if ($indep -ge 3) { 30 } elseif ($indep -ge 2) { 10 } else { 0 })
            $rows += [pscustomobject]@{
                Entry = $it.Entry; Category = $it.Category; From = $it.From; ExecutablePath = $it.Path; Signature = $publisher
                ExecHistory = $(if ($null -eq $execCount) { $(if ($sysmonOk) { 0 } else { '無遙測' }) } else { "$execCount$execSrc" })
                NetworkActivity = $(if ($null -eq $netCount) { $(if ($sysmonOk) { 0 } else { '無遙測' }) } else { "$netCount$netSrc" })
                DefenderHit = $defHit; IndependentEvidence = $indep; Score = $combined; Risk = Get-FxSeverityLabel (Get-FxSeverity $combined); Basis = ($why -join '；')
            }
            if ($indep -ge 3 -and $combined -ge 50) {
                $null = Add-FxFinding -Phase $PhaseId -Category 'Correlated' -Title "多重獨立證據指向：$($it.Entry)" -Path $it.Path -Score $combined -Reasons $why -Evidence $ev -Source '交叉分析' `
                    -Recommendation '多項獨立證據互相支持，優先調查並隔離此項目。'
            }
        }
        Save-FxData 'P6_Correlation' ($rows | Sort-Object Score -Descending)
        Write-FxLog ("交叉關聯項目：{0} 個 (≥3 項獨立證據：{1})" -f $rows.Count, @($rows | Where-Object { $_.IndependentEvidence -ge 3 }).Count) -Level OK
    }

    Remove-Item -LiteralPath $script:FX.WorkDir -Recurse -Force -ErrorAction SilentlyContinue
    Write-FxPhaseSummary -Phase $PhaseId -Title '第六階段 Sysinternals 整合' -NotChecked @('VirusTotal 雜湊查詢 (依規定不上傳，未使用 -v/-vt)')
}
