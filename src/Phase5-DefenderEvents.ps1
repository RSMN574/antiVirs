# =====================================================================
#  第五階段：Microsoft Defender 與 Windows 事件紀錄 (唯讀查詢)
#  不修改任何稽核/記錄設定；缺少的記錄僅註明。
# =====================================================================

function ConvertFrom-FxEventData {
    <# 將事件 XML 的 EventData 轉為 hashtable #>
    param($Event)
    $h = @{}
    try {
        $x = [xml]$Event.ToXml()
        foreach ($d in @($x.Event.EventData.Data)) {
            if ($null -eq $d) { continue }
            $n = $d.Name
            if (-not $n) { $n = 'Data' + $h.Count }
            $h[$n] = [string]$d.'#text'
        }
        if ($x.Event.UserData) { $h['UserDataXml'] = $x.Event.UserData.InnerXml }
    } catch { }
    return $h
}

function Get-FxEvents {
    <#
      查詢事件；回傳 @{ Ok; Events; Reason }。
      找不到事件時 Ok=$true / Events 為空；權限不足或記錄不存在時 Ok=$false。
    #>
    param([string]$LogName, [int[]]$Ids = @(), [string]$Provider = '', [datetime]$Since = $script:FX.Since, [int]$Max = $script:FX.MaxEvents, [int[]]$Levels = @())
    $filter = @{ LogName = $LogName; StartTime = $Since }
    if ($Ids.Count) { $filter['Id'] = $Ids }
    if ($Provider) { $filter['ProviderName'] = $Provider }
    if ($Levels.Count) { $filter['Level'] = $Levels }
    Write-FxAudit "QUERY Get-WinEvent $LogName Ids=$($Ids -join ',') Since=$(Format-FxTime $Since)"
    try {
        $ev = @(Get-WinEvent -FilterHashtable $filter -MaxEvents $Max -ErrorAction Stop)
        return @{ Ok = $true; Events = $ev; Reason = '' }
    } catch {
        $msg = $_.Exception.Message
        if ($_.FullyQualifiedErrorId -match 'NoMatchingEventsFound' -or $msg -match '(?i)no events were found|找不到符合') { return @{ Ok = $true; Events = @(); Reason = '' } }
        if ($msg -match '(?i)unauthorized|access is denied|拒絕存取|未經授權') { return @{ Ok = $false; Events = @(); Reason = "權限不足 (需要系統管理員)：$LogName" } }
        if ($msg -match '(?i)no event log|There is not an event log|不存在') { return @{ Ok = $false; Events = @(); Reason = "記錄不存在：$LogName" } }
        return @{ Ok = $false; Events = @(); Reason = $msg }
    }
}

function Get-FxLogInfo {
    param([string]$LogName)
    try {
        $l = Get-WinEvent -ListLog $LogName -ErrorAction Stop
        $oldest = ''; $newest = ''
        try { $oldest = Format-FxTime ((Get-WinEvent -LogName $LogName -MaxEvents 1 -Oldest -ErrorAction Stop).TimeCreated) } catch { }
        try { $newest = Format-FxTime ((Get-WinEvent -LogName $LogName -MaxEvents 1 -ErrorAction Stop).TimeCreated) } catch { }
        return [pscustomobject]@{ LogName = $LogName; Exists = $true; IsEnabled = $l.IsEnabled; RecordCount = $l.RecordCount; MaxSizeMB = [math]::Round($l.MaximumSizeInBytes / 1MB, 1); LogMode = [string]$l.LogMode; Oldest = $oldest; Newest = $newest }
    } catch {
        return [pscustomobject]@{ LogName = $LogName; Exists = $false; IsEnabled = $false; RecordCount = ''; MaxSizeMB = ''; LogMode = ''; Oldest = ''; Newest = ''; Error = $_.Exception.Message }
    }
}

$script:FxThreatStatus = @{ 0 = '未知'; 1 = '已偵測'; 2 = '已清除'; 3 = '已隔離'; 4 = '已移除'; 5 = '已允許'; 6 = '已封鎖'; 102 = '隔離失敗'; 103 = '移除失敗'; 104 = '允許失敗'; 105 = '已放棄'; 107 = '封鎖失敗' }

function Test-FxStealerName {
    param([string]$Name)
    if (-not $Name) { return $false }
    foreach ($f in $script:FX.Indicators.stealerFamilies) { if ($Name -match [regex]::Escape($f)) { return $true } }
    return $false
}

function Invoke-FxPhase5 {
    $PhaseId = 'P5'
    Write-FxLog '第五階段：Defender 與事件紀錄' -Level PHASE

    Invoke-FxStep $PhaseId 'Microsoft Defender 狀態與防毒產品' {
        $st = $null
        try { $st = Get-MpComputerStatus -ErrorAction Stop } catch { Add-FxSkipped -Phase $PhaseId -Item 'Get-MpComputerStatus' -Reason $_.Exception.Message }
        $av = @()
        try { $av = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction Stop | ForEach-Object { [pscustomobject]@{ Name = $_.displayName; State = ('0x{0:X6}' -f [int]$_.productState); Path = $_.pathToSignedProductExe } }) } catch { }
        Save-FxData 'P5_AntivirusProducts' $av
        if ($st) {
            $row = [pscustomobject]@{
                AMServiceEnabled = $st.AMServiceEnabled; AntivirusEnabled = $st.AntivirusEnabled; RealTimeProtectionEnabled = $st.RealTimeProtectionEnabled
                BehaviorMonitorEnabled = $st.BehaviorMonitorEnabled; IoavProtectionEnabled = $st.IoavProtectionEnabled; IsTamperProtected = $st.IsTamperProtected
                AMRunningMode = $st.AMRunningMode; SignatureVersion = $st.AntivirusSignatureVersion; SignatureUpdated = Format-FxTime $st.AntivirusSignatureLastUpdated
                QuickScanEnd = Format-FxTime $st.QuickScanEndTime; FullScanEnd = Format-FxTime $st.FullScanEndTime; EngineVersion = $st.AMEngineVersion
            }
            $script:FX.Data['P5_DefenderStatus'] = $row
            Save-FxData 'P5_DefenderStatusRow' @($row)
            $thirdParty = @($av | Where-Object { $_.Name -notmatch '(?i)Windows Defender|Microsoft Defender' })
            if (-not $st.RealTimeProtectionEnabled -and $thirdParty.Count -eq 0) {
                $null = Add-FxFinding -Phase $PhaseId -Category 'Defender' -Title 'Defender 即時防護已關閉 (且無其他防毒產品)' -Path 'Microsoft Defender' -Score 45 `
                    -Reasons @('資訊竊取程式常停用即時防護以避免偵測') -Source 'Get-MpComputerStatus' -RemediationCommand 'Set-MpPreference -DisableRealtimeMonitoring $false   # 需系統管理員'
            }
            if ($st.PSObject.Properties['IsTamperProtected'] -and -not $st.IsTamperProtected) {
                $null = Add-FxFinding -Phase $PhaseId -Category 'Defender' -Title 'Defender 竄改防護 (Tamper Protection) 未啟用' -Path 'Microsoft Defender' -Score 15 `
                    -Reasons @('未啟用時惡意程式較容易修改 Defender 設定') -Source 'Get-MpComputerStatus' -Recommendation '於「Windows 安全性 > 病毒與威脅防護設定」開啟竄改防護。'
            }
            Write-FxLog ("Defender 即時防護：{0}，竄改防護：{1}，定義檔：{2}" -f $st.RealTimeProtectionEnabled, $st.IsTamperProtected, (Format-FxTime $st.AntivirusSignatureLastUpdated)) -Level OK
        }
    }

    Invoke-FxStep $PhaseId 'Defender 偵測歷史 (Get-MpThreatDetection / Get-MpThreat)' {
        $rows = @()
        try {
            $threats = @{}
            $seenDet = @{}
            foreach ($t in @(Get-MpThreat -ErrorAction Stop)) { $threats[[string]$t.ThreatID] = $t }
            foreach ($d in @(Get-MpThreatDetection -ErrorAction Stop)) {
                $t = $threats[[string]$d.ThreatID]
                $name = if ($t) { $t.ThreatName } else { '' }
                $status = $script:FxThreatStatus[[int]$d.ThreatStatusID]
                $res = @($d.Resources | ForEach-Object { ([string]$_) -replace '^(file|process|regkey|regkeyvalue|containerfile|webfile|behavior|amsi|CmdLine|startup|service)?:_?', '' })
                $stealer = Test-FxStealerName $name
                $executed = $false
                if ($t -and $t.PSObject.Properties['DidThreatExecute']) { $executed = [bool]$t.DidThreatExecute }
                $rows += [pscustomobject]@{
                    DetectionTime = Format-FxTime $d.InitialDetectionTime; LastThreatStatusChange = Format-FxTime $d.LastThreatStatusChangeTime
                    ThreatName = $name; ThreatID = $d.ThreatID; SeverityID = $(if ($t) { $t.SeverityID } else { '' })
                    Status = $status; ActionSuccess = $d.ActionSuccess; DetectionSource = $d.DetectionSourceTypeID; ProcessName = $d.ProcessName
                    DidThreatExecute = $executed; IsActive = $(if ($t) { $t.IsActive } else { '' })
                    AffectedResources = (($res | Select-Object -First 5) -join ' | '); IsStealerFamily = $stealer
                }
                $dk = ('{0}|{1}' -f $name, ($res | Select-Object -First 1))
                if ($seenDet.ContainsKey($dk)) { continue }   # 同一威脅+同一檔案只報一次
                $seenDet[$dk] = $true
                $isPua = $name -match '^(?i)(PUA|PUADlManager|PUAOther|SoftwareBundler|BrowserModifier|Adware)'
                $score = if ($isPua) { 25 } else { 50 }
                $why = @("Defender 偵測：$name ($status)")
                if ($isPua) { $why += '屬於可能不需要的應用程式 (PUA，綁售/廣告軟體)，非資訊竊取家族' }
                if ($stealer) { $score += 30; $why += '威脅名稱屬於資訊竊取/遠端控制家族' }
                if ($executed) { $score += 20; $why += 'Defender 紀錄顯示威脅曾經執行' }
                if (-not $d.ActionSuccess -or ($t -and $t.IsActive)) { $score += 20; $why += '處置未成功或威脅仍為作用中' }
                if ($status -in @('已允許')) { $score += 15; $why += '使用者曾允許此威脅' }
                $null = Add-FxFinding -Phase $PhaseId -Category 'Defender Detection' -Title "Defender 偵測：$name" -Path (($res | Select-Object -First 1)) -Score $score -Reasons $why -Source 'Microsoft Defender' `
                    -Recommendation '檢視 Windows 安全性 > 保護歷程記錄；若曾執行，視為已感染並由乾淨裝置更換所有密碼與 Token。' `
                    -RemediationCommand 'Start-MpScan -ScanType FullScan ; Start-MpWDOScan   # 離線掃描會重新開機，請先存檔' `
                    -Extra @{ DetectionTime = (Format-FxTime $d.InitialDetectionTime); Stealer = $stealer; Executed = $executed; ThreatName = $name }
            }
            Save-FxData 'P5_DefenderDetections' ($rows | Sort-Object DetectionTime -Descending)
            Write-FxLog ("Defender 偵測紀錄：{0} 筆 (竊取程式家族 {1} 筆)" -f $rows.Count, @($rows | Where-Object IsStealerFamily).Count) -Level OK
            Add-FxCoverage -Area ProcessHistory -Check 'Defender 偵測歷史' -Status Done
        } catch {
            Add-FxSkipped -Phase $PhaseId -Item 'Defender 偵測歷史' -Reason $_.Exception.Message
            Add-FxCoverage -Area ProcessHistory -Check 'Defender 偵測歷史' -Status Error -Note $_.Exception.Message
        }
    }

    Invoke-FxStep $PhaseId 'Defender 排除項目 (Get-MpPreference)' {
        try {
            $pref = Get-MpPreference -ErrorAction Stop
            $rows = @()
            foreach ($kind in 'ExclusionPath', 'ExclusionProcess', 'ExclusionExtension', 'ExclusionIpAddress') {
                foreach ($v in @($pref.$kind)) {
                    if (-not $v) { continue }
                    $rows += [pscustomobject]@{ Type = $kind; Value = [string]$v }
                }
            }
            if ($rows | Where-Object { $_.Value -match '(?i)^N/A|must be an? admin' }) {
                Add-FxSkipped -Phase $PhaseId -Item 'Defender 排除項目內容' -Reason '一般使用者無法檢視排除清單 (需要系統管理員權限)'
                Add-FxCoverage -Area Persistence -Check 'Defender 排除項目' -Status Skipped -Note '需要系統管理員'
                $rows = @()
            } else {
                foreach ($r in $rows) {
                    $score = 20; $why = @('Defender 排除項目 (惡意程式常新增排除以躲避掃描)')
                    $val = [Environment]::ExpandEnvironmentVariables($r.Value)
                    if ($r.Type -eq 'ExclusionPath') {
                        $pt = Get-FxPathTraits ($val.TrimEnd('\') + '\x.exe')
                        $score += $pt.Score; $why += $pt.Reasons
                        if ($val -match '^[A-Za-z]:\\?$') { $score += 50; $why += '排除整個磁碟機' }
                        if (Test-FxUnderPath ($val + '\') $env:USERPROFILE) { $score += 15; $why += '排除使用者目錄' }
                    } elseif ($r.Type -eq 'ExclusionProcess' -and $val -match '(?i)(powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32|node|python)') {
                        $score += 40; $why += '排除腳本直譯器程序'
                    } elseif ($r.Type -eq 'ExclusionExtension' -and $val -match '(?i)^\.?(exe|dll|ps1|bat|cmd|vbs|js|hta|scr|tmp)$') {
                        $score += 45; $why += '排除可執行副檔名'
                    }
                    $r | Add-Member -NotePropertyName Score -NotePropertyValue $score
                    if ($score -ge 25) {
                        $null = Add-FxFinding -Phase $PhaseId -Category 'Defender Exclusion' -Title "Defender 排除項目：$($r.Type) = $($r.Value)" -Path $r.Value -Score $score -Reasons $why -Source 'Get-MpPreference' `
                            -RemediationCommand ("Remove-MpPreference -{0} '{1}'   # 需系統管理員；確認非您自行設定後再執行" -f $r.Type, $r.Value)
                    }
                }
                Add-FxCoverage -Area Persistence -Check 'Defender 排除項目' -Status Done
            }
            Save-FxData 'P5_DefenderExclusions' $rows
            Write-FxLog ("Defender 排除項目：{0} 筆" -f $rows.Count) -Level OK
        } catch { Add-FxSkipped -Phase $PhaseId -Item 'Get-MpPreference' -Reason $_.Exception.Message }
    }

    Invoke-FxStep $PhaseId '事件紀錄可用性' {
        $logs = @('Microsoft-Windows-Windows Defender/Operational', 'Microsoft-Windows-PowerShell/Operational', 'Windows PowerShell',
            'Microsoft-Windows-TaskScheduler/Operational', 'Security', 'System', 'Application', 'Microsoft-Windows-Sysmon/Operational')
        $rows = @($logs | ForEach-Object { Get-FxLogInfo $_ })
        Save-FxData 'P5_LogInventory' $rows
        $script:FX.Data['P5_LogInventoryMap'] = @{}
        foreach ($r in $rows) { $script:FX.Data['P5_LogInventoryMap'][$r.LogName] = $r }
        foreach ($r in $rows) { Write-FxLog ("{0}：{1}" -f $r.LogName, $(if ($r.Exists) { "啟用=$($r.IsEnabled) 筆數=$($r.RecordCount) 最早=$($r.Oldest)" } else { '無法存取/不存在' })) -Level INFO }
    }

    Invoke-FxStep $PhaseId 'Defender Operational 事件 (1006/1116/1117/5001/5007…)' {
        $r = Get-FxEvents -LogName 'Microsoft-Windows-Windows Defender/Operational' -Ids @(1006, 1007, 1008, 1015, 1116, 1117, 1118, 1119, 5001, 5004, 5007, 5010, 5012, 5013)
        if (-not $r.Ok) { Add-FxSkipped -Phase $PhaseId -Item 'Defender Operational' -Reason $r.Reason; return }
        $rows = @()
        foreach ($e in $r.Events) {
            $d = ConvertFrom-FxEventData $e
            $detail = ''
            switch ($e.Id) {
                { $_ -in 1006, 1015, 1116, 1117, 1118, 1119 } { $detail = ('{0} | {1} | {2}' -f $d['Threat Name'], $d['Action Name'], (($d['Path'] -split ';')[0] -replace '^\w+:_', '')) }
                5007 { $detail = ('{0} => {1}' -f (Protect-FxText $d['Old Value'] 150), (Protect-FxText $d['New Value'] 150)) }
                default { $detail = (Protect-FxText (($e.Message -split "`n")[0]) 200) }
            }
            $rows += [pscustomobject]@{ Time = Format-FxTime $e.TimeCreated; EventId = $e.Id; Detail = $detail }
            if ($e.Id -eq 5007 -and $detail -match '(?i)\\Exclusions\\(Paths|Processes|Extensions)\\' -and $detail -match '=>\s*\S') {
                $null = Add-FxFinding -Phase $PhaseId -Category 'Defender Exclusion' -Title 'Defender 設定變更：新增排除項目 (事件 5007)' -Path ($detail -replace '^.*\\Exclusions\\', 'Exclusions\') -Score 40 `
                    -Reasons @('事件 5007 顯示 Defender 排除清單被修改') -Source 'Defender Operational 5007' -Extra @{ DetectionTime = (Format-FxTime $e.TimeCreated) }
            }
            if ($e.Id -eq 5001) {
                $null = Add-FxFinding -Phase $PhaseId -Category 'Defender' -Title 'Defender 即時防護曾被關閉 (事件 5001)' -Path 'Microsoft Defender' -Score 30 `
                    -Reasons @('即時防護停用') -Source 'Defender Operational 5001' -Extra @{ DetectionTime = (Format-FxTime $e.TimeCreated) }
            }
        }
        Save-FxData 'P5_DefenderEvents' $rows
        Write-FxLog ("Defender Operational 事件：{0} 筆" -f $rows.Count) -Level OK
    }

    Invoke-FxStep $PhaseId 'PowerShell Script Block Logging (4104) 與引擎啟動 (400)' {
        $rows = @()
        $r = Get-FxEvents -LogName 'Microsoft-Windows-PowerShell/Operational' -Ids @(4104)
        if ($r.Ok) {
            $warnCount = 0
            foreach ($e in $r.Events) {
                if ($e.ProcessId -eq $PID) { continue }                       # 本工具自身
                $d = ConvertFrom-FxEventData $e
                $path = [string]$d['Path']
                if ($path -and (Test-FxUnderPath $path $script:FX.AppRoot)) { continue }
                $text = [string]$d['ScriptBlockText']
                $t = Get-FxCommandLineTraits $text
                $isWarn = ($e.Level -eq 3)
                if ($isWarn) { $warnCount++ }
                if ($t.Score -lt 30 -and -not $isWarn) { continue }
                $score = $t.Score + $(if ($isWarn) { 15 } else { 0 })
                $rows += [pscustomobject]@{
                    Time = Format-FxTime $e.TimeCreated; EventId = 4104; Level = $(if ($isWarn) { 'Warning (系統判定可疑)' } else { 'Verbose' })
                    ScriptBlockId = $d['ScriptBlockId']; ScriptPath = $path; ProcessId = $e.ProcessId
                    Indicators = ($t.Indicators -join ', '); Domains = ($t.Domains -join ', '); Score = $score
                }
                if ($score -ge 45) {
                    $null = Add-FxFinding -Phase $PhaseId -Category 'PowerShell Execution' -Title ("可疑 PowerShell Script Block ({0})" -f (Format-FxTime $e.TimeCreated)) -Path $(if ($path) { $path } else { "ScriptBlockId $($d['ScriptBlockId'])" }) `
                        -Score $score -Reasons (@($(if ($isWarn) { 'PowerShell 自動將此 Script Block 標記為可疑 (Warning)' })) + @($t.Reasons)) -Source 'PowerShell/Operational 4104' `
                        -Recommendation '依規定報告不輸出腳本內容；可在事件檢視器以 ScriptBlockId 檢視完整內容。' `
                        -Extra @{ DetectionTime = (Format-FxTime $e.TimeCreated); Domains = ($t.Domains -join ', ') }
                }
            }
            Write-FxLog ("4104 事件 {0} 筆 (系統標記可疑 {1})" -f $r.Events.Count, $warnCount) -Level OK
            Add-FxCoverage -Area ProcessHistory -Check 'PowerShell 4104' -Status Done -Note '未啟用完整 Script Block Logging 時，僅有系統判定可疑的區塊會記錄'
        } else {
            Add-FxSkipped -Phase $PhaseId -Item 'PowerShell/Operational 4104' -Reason $r.Reason
            Add-FxCoverage -Area ProcessHistory -Check 'PowerShell 4104' -Status Skipped -Note $r.Reason
        }
        $r = Get-FxEvents -LogName 'Windows PowerShell' -Ids @(400)
        $seen400 = @{}
        if ($r.Ok) {
            foreach ($e in $r.Events) {
                $msg = [string]$e.Message
                $m = [regex]::Match($msg, '(?im)^\s*HostApplication=(.+)$')
                if (-not $m.Success) { continue }
                $hostApp = $m.Groups[1].Value.Trim()
                if ($hostApp -match [regex]::Escape($script:FX.AppRoot)) { continue }
                $k400 = '{0}|{1}' -f $e.TimeCreated.ToString('yyyyMMddHHmmss'), $hostApp.GetHashCode()
                if ($seen400.ContainsKey($k400)) { continue }
                $seen400[$k400] = $true
                $t = Get-FxCommandLineTraits $hostApp
                if ($t.Score -lt 20) { continue }
                $rows += [pscustomobject]@{
                    Time = Format-FxTime $e.TimeCreated; EventId = 400; Level = 'Engine Start'; ScriptBlockId = ''; ScriptPath = [IO.Path]::GetFileName((Resolve-FxCommandPath $hostApp)); ProcessId = ''
                    Indicators = ($t.Indicators -join ', '); Domains = ($t.Domains -join ', '); Score = $t.Score
                }
                if ($t.Score -ge 45) {
                    $null = Add-FxFinding -Phase $PhaseId -Category 'PowerShell Execution' -Title ("可疑 PowerShell 啟動參數 ({0})" -f (Format-FxTime $e.TimeCreated)) -Path 'Windows PowerShell 400 HostApplication' `
                        -Score $t.Score -Reasons $t.Reasons -Source 'Windows PowerShell 400' -Extra @{ DetectionTime = (Format-FxTime $e.TimeCreated); Domains = ($t.Domains -join ', ') }
                }
            }
            Add-FxCoverage -Area ProcessHistory -Check 'Windows PowerShell 400 (HostApplication)' -Status Done
        } else { Add-FxSkipped -Phase $PhaseId -Item 'Windows PowerShell 400' -Reason $r.Reason }
        Save-FxData 'P5_PowerShellEvents' ($rows | Sort-Object Time -Descending)
    }

    Invoke-FxStep $PhaseId 'TaskScheduler Operational (106/140/141/129/200)' {
        $inv = $script:FX.Data['P5_LogInventoryMap']['Microsoft-Windows-TaskScheduler/Operational']
        if ($inv -and -not $inv.IsEnabled) {
            Add-FxSkipped -Phase $PhaseId -Item 'TaskScheduler Operational' -Reason '此記錄預設為停用 (未修改設定)；排程工作建立時間改由 Security 4698 / 工作 RegistrationDate 判斷'
            Add-FxCoverage -Area ProcessHistory -Check 'TaskScheduler Operational' -Status Skipped -Note '記錄未啟用'
            return
        }
        $r = Get-FxEvents -LogName 'Microsoft-Windows-TaskScheduler/Operational' -Ids @(106, 140, 141, 129, 200)
        if (-not $r.Ok) { Add-FxSkipped -Phase $PhaseId -Item 'TaskScheduler Operational' -Reason $r.Reason; return }
        $rows = @()
        foreach ($e in $r.Events) {
            $d = ConvertFrom-FxEventData $e
            $task = [string]$d['TaskName']; $action = [string]$(if ($d['ActionName']) { $d['ActionName'] } elseif ($d['Path']) { $d['Path'] } else { '' })
            $pt = Get-FxPathTraits $action
            $rows += [pscustomobject]@{ Time = Format-FxTime $e.TimeCreated; EventId = $e.Id; TaskName = $task; Action = $action; User = $d['UserContext']; Score = $pt.Score; Reasons = ($pt.Reasons -join '；') }
            if ($e.Id -in 106, 140 -and $task -notlike '\Microsoft\*' -and $pt.Score -ge 20) {
                $null = Add-FxFinding -Phase $PhaseId -Category 'Scheduled Task Event' -Title "排程工作建立/更新：$task" -Path $action -Score (20 + $pt.Score) -Reasons (@("事件 $($e.Id)") + @($pt.Reasons)) -Source 'TaskScheduler 106/140' -Extra @{ DetectionTime = (Format-FxTime $e.TimeCreated) }
            }
        }
        Save-FxData 'P5_TaskSchedulerEvents' $rows
        Add-FxCoverage -Area ProcessHistory -Check 'TaskScheduler Operational' -Status Done
    }

    Invoke-FxStep $PhaseId 'System 記錄 (7045 服務安裝 / 7040 / 104 記錄清除)' {
        $r = Get-FxEvents -LogName 'System' -Ids @(7045, 7040, 104)
        if (-not $r.Ok) { Add-FxSkipped -Phase $PhaseId -Item 'System Log' -Reason $r.Reason; return }
        $rows = @()
        foreach ($e in $r.Events) {
            $d = ConvertFrom-FxEventData $e
            switch ($e.Id) {
                7045 {
                    $img = [string]$d['ImagePath']
                    $m = Measure-FxExecutable -CommandLine $img -IsAutostart
                    $rows += [pscustomobject]@{ Time = Format-FxTime $e.TimeCreated; EventId = 7045; Name = $d['ServiceName']; Detail = (Protect-FxText $img 250); Account = $d['AccountName']; Score = $m.Score; Reasons = ($m.Reasons -join '；') }
                    if ($m.Score -ge 25) {
                        $null = Add-FxFinding -Phase $PhaseId -Category 'Service Install' -Title "新安裝服務：$($d['ServiceName'])" -Path $m.ImagePath -Score ($m.Score + 10) -Reasons (@('事件 7045：新服務安裝') + @($m.Reasons)) -Evidence $m.Evidence -Source 'System 7045' -Extra @{ DetectionTime = (Format-FxTime $e.TimeCreated) }
                    }
                }
                7040 {
                    $rows += [pscustomobject]@{ Time = Format-FxTime $e.TimeCreated; EventId = 7040; Name = $d['param1']; Detail = ('{0} -> {1}' -f $d['param2'], $d['param3']); Account = ''; Score = 0; Reasons = '' }
                    if ($d['param1'] -match '(?i)defender|windefend|security center|wscsvc' -and $d['param3'] -match '(?i)disabled|停用') {
                        $null = Add-FxFinding -Phase $PhaseId -Category 'Defender' -Title "安全服務啟動類型被改為停用：$($d['param1'])" -Path $d['param1'] -Score 45 -Reasons @('事件 7040') -Source 'System 7040' -Extra @{ DetectionTime = (Format-FxTime $e.TimeCreated) }
                    }
                }
                104 {
                    $rows += [pscustomobject]@{ Time = Format-FxTime $e.TimeCreated; EventId = 104; Name = 'Log Cleared'; Detail = (Protect-FxText (($e.Message -split "`n")[0]) 200); Account = ''; Score = 30; Reasons = '事件記錄被清除' }
                    $null = Add-FxFinding -Phase $PhaseId -Category 'Anti-Forensics' -Title '事件記錄被清除 (System 104)' -Path 'Event Log' -Score 30 -Reasons @('清除記錄可能為湮滅證據') -Source 'System 104' -Extra @{ DetectionTime = (Format-FxTime $e.TimeCreated) }
                }
            }
        }
        Save-FxData 'P5_SystemEvents' $rows
        Add-FxCoverage -Area Persistence -Check 'System 7045 服務安裝事件' -Status Done
        Write-FxLog ("System 事件：{0} 筆" -f $rows.Count) -Level OK
    }

    Invoke-FxStep $PhaseId 'Security 記錄 (4688/4697/4698/4702/1102)' {
        if (-not $script:FX.IsAdmin) {
            Add-FxSkipped -Phase $PhaseId -Item 'Security Log (4688/4697/4698/4702/1102)' -Reason '讀取 Security 記錄需要系統管理員權限；依規定未自行提權。若您同意，請以系統管理員身分重新執行本工具。'
            Add-FxCoverage -Area ProcessHistory -Check 'Security 4688 Process Creation' -Status Skipped -Note '需要系統管理員'
            return
        }
        $r = Get-FxEvents -LogName 'Security' -Ids @(4688, 4697, 4698, 4702, 1102)
        if (-not $r.Ok) { Add-FxSkipped -Phase $PhaseId -Item 'Security Log' -Reason $r.Reason; return }
        $rows = @()
        $n4688 = 0
        foreach ($e in $r.Events) {
            $d = ConvertFrom-FxEventData $e
            switch ($e.Id) {
                4688 {
                    $n4688++
                    $img = [string]$d['NewProcessName']; $cl = [string]$d['CommandLine']; $parent = [string]$d['ParentProcessName']
                    $t = Get-FxCommandLineTraits $cl
                    $pt = Get-FxPathTraits $img
                    $score = $t.Score + $pt.Score
                    if ($parent -match '(?i)\\(winword|excel|powerpnt|outlook|msedge|chrome|firefox|explorer)\.exe$' -and $img -match '(?i)\\(powershell|pwsh|mshta|wscript|cscript|cmd)\.exe$' -and $t.Score -gt 0) { $score += 20; $t.Reasons.Add("可疑父子程序：$([IO.Path]::GetFileName($parent)) → $([IO.Path]::GetFileName($img))") }
                    if ($score -lt 30) { continue }
                    $rows += [pscustomobject]@{ Time = Format-FxTime $e.TimeCreated; EventId = 4688; Name = [IO.Path]::GetFileName($img); Detail = $img; Parent = $parent; Indicators = ($t.Indicators -join ', '); Domains = ($t.Domains -join ', '); Score = $score }
                    if ($score -ge 45) {
                        $null = Add-FxFinding -Phase $PhaseId -Category 'Process Execution' -Title ("可疑程序執行：{0}" -f [IO.Path]::GetFileName($img)) -Path $img -Score $score -Reasons (@($t.Reasons) + @($pt.Reasons)) -Source 'Security 4688' -Extra @{ DetectionTime = (Format-FxTime $e.TimeCreated); Domains = ($t.Domains -join ', ') }
                    }
                }
                4697 {
                    $m = Measure-FxExecutable -CommandLine ([string]$d['ServiceFileName']) -IsAutostart
                    $rows += [pscustomobject]@{ Time = Format-FxTime $e.TimeCreated; EventId = 4697; Name = $d['ServiceName']; Detail = (Protect-FxText $d['ServiceFileName'] 250); Parent = ''; Indicators = ''; Domains = ''; Score = $m.Score }
                    if ($m.Score -ge 25) { $null = Add-FxFinding -Phase $PhaseId -Category 'Service Install' -Title "服務安裝 (4697)：$($d['ServiceName'])" -Path $m.ImagePath -Score ($m.Score + 10) -Reasons $m.Reasons -Source 'Security 4697' -Extra @{ DetectionTime = (Format-FxTime $e.TimeCreated) } }
                }
                { $_ -in 4698, 4702 } {
                    $xml = [string]$d['TaskContent']; if (-not $xml) { $xml = [string]$d['TaskContentNew'] }
                    $cmd = ([regex]::Match($xml, '<Command>(.*?)</Command>').Groups[1].Value + ' ' + [regex]::Match($xml, '<Arguments>(.*?)</Arguments>').Groups[1].Value).Trim()
                    $cmd = [System.Net.WebUtility]::HtmlDecode($cmd)
                    $m = Measure-FxExecutable -CommandLine $cmd -IsAutostart
                    $rows += [pscustomobject]@{ Time = Format-FxTime $e.TimeCreated; EventId = $e.Id; Name = $d['TaskName']; Detail = (Protect-FxText $cmd 250); Parent = $d['SubjectUserName']; Indicators = ''; Domains = ''; Score = $m.Score }
                    if ($m.Score -ge 25) { $null = Add-FxFinding -Phase $PhaseId -Category 'Scheduled Task Event' -Title "排程工作建立/更新 ($($e.Id))：$($d['TaskName'])" -Path $m.ImagePath -Score ($m.Score + 10) -Reasons $m.Reasons -Source "Security $($e.Id)" -Extra @{ DetectionTime = (Format-FxTime $e.TimeCreated) } }
                }
                1102 {
                    $rows += [pscustomobject]@{ Time = Format-FxTime $e.TimeCreated; EventId = 1102; Name = 'Audit Log Cleared'; Detail = $d['SubjectUserName']; Parent = ''; Indicators = ''; Domains = ''; Score = 45 }
                    $null = Add-FxFinding -Phase $PhaseId -Category 'Anti-Forensics' -Title 'Security 稽核記錄被清除 (1102)' -Path 'Security Log' -Score 45 -Reasons @('清除稽核記錄為常見湮滅證據手法') -Source 'Security 1102' -Extra @{ DetectionTime = (Format-FxTime $e.TimeCreated) }
                }
            }
        }
        Save-FxData 'P5_SecurityEvents' $rows
        if ($n4688 -eq 0) { Add-FxCoverage -Area ProcessHistory -Check 'Security 4688 Process Creation' -Status Partial -Note '未發現 4688 事件 (程序建立稽核可能未啟用)' }
        else { Add-FxCoverage -Area ProcessHistory -Check 'Security 4688 Process Creation' -Status Done }
        Write-FxLog ("Security 事件 (篩選後)：{0} 筆；4688 共 {1} 筆" -f $rows.Count, $n4688) -Level OK
    }

    $notChecked = @('已清除或超出保留期限的事件 (無法回溯)')
    if (-not $script:FX.IsAdmin) { $notChecked += 'Security 記錄 / Defender 排除清單 / WMI 訂閱 (需系統管理員權限)' }
    Write-FxPhaseSummary -Phase $PhaseId -Title '第五階段 Defender 與事件紀錄' -NotChecked $notChecked
}
