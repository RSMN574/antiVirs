# =====================================================================
#  第一階段：系統環境及開機持久化機制 (唯讀)
# =====================================================================

function Get-FxSystemInfo {
    $os = $null
    try { $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop } catch { }
    $cv = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
    $tz = $script:FX.TimeZone
    $offset = $tz.GetUtcOffset((Get-Date))
    [pscustomobject]@{
        ComputerName   = $env:COMPUTERNAME
        UserName       = $script:FX.UserName
        IsAdmin        = $script:FX.IsAdmin
        OSCaption      = if ($os) { $os.Caption } else { $cv.ProductName }
        DisplayVersion = $cv.DisplayVersion
        Build          = ('{0}.{1}' -f $cv.CurrentBuild, $cv.UBR)
        InstallDate    = if ($os) { Format-FxTime $os.InstallDate } else { '' }
        LastBoot       = if ($os) { Format-FxTime $os.LastBootUpTime } else { '' }
        Architecture   = if ($os) { $os.OSArchitecture } else { $env:PROCESSOR_ARCHITECTURE }
        TimeZoneId     = $tz.Id
        TimeZoneName   = $tz.DisplayName
        UtcOffset      = ('UTC{0}{1:hh\:mm}' -f $(if ($offset -lt [TimeSpan]::Zero) { '-' } else { '+' }), $offset)
        PSVersion      = $PSVersionTable.PSVersion.ToString()
        Started        = Format-FxTime $script:FX.StartTime
    }
}

function Add-FxAutostartRow {
    <# 評估單一啟動項目並 (視分數) 產生 Finding；回傳資料列 #>
    param(
        [string]$Phase = 'P1', [string]$Category, [string]$Source, [string]$EntryName, [string]$CommandLine,
        [string]$ImagePath = '', [int]$ExtraScore = 0, [string[]]$ExtraReasons = @(),
        [string]$RemediationCommand = '', [int]$FindingThreshold = 10, [hashtable]$More = @{}
    )
    $m = Measure-FxExecutable -CommandLine $CommandLine -ImagePath $ImagePath -IsAutostart
    $score = $m.Score + $ExtraScore
    $reasons = @($ExtraReasons) + @($m.Reasons)
    $ev = $m.Evidence
    $row = [ordered]@{
        Category = $Category; Source = $Source; Entry = $EntryName
        CommandLine = Protect-FxText $CommandLine 500
        ImagePath = $m.ImagePath
        Exists = if ($ev) { $ev.Exists } else { $false }
        Signature = Get-FxSignatureLabel $ev
        Publisher = if ($ev) { $ev.Publisher } else { '' }
        Company = if ($ev) { $ev.CompanyName } else { '' }
        Created = if ($ev) { $ev.CreationTime } else { '' }
        Modified = if ($ev) { $ev.LastWriteTime } else { '' }
        SHA256 = if ($ev) { $ev.SHA256 } else { '' }
        Score = $score; Risk = Get-FxSeverityLabel (Get-FxSeverity $score)
        Reasons = ($reasons | Where-Object { $_ } | Select-Object -Unique) -join '；'
    }
    foreach ($k in $More.Keys) { $row[$k] = $More[$k] }
    if ($score -ge $FindingThreshold) {
        $null = Add-FxFinding -Phase $Phase -Category $Category -Title ("{0}：{1}" -f $Source, $EntryName) -Path $m.ImagePath `
            -Score $score -Reasons $reasons -Evidence $ev -Source $Source -RemediationCommand $RemediationCommand `
            -Recommendation '確認此啟動項目是否為您安裝的軟體；若無法確認來源，先備份再停用，並以 Defender 離線掃描檢查對應檔案。' `
            -Extra @{ CommandLine = (Protect-FxText $CommandLine 300); Targets = ($m.Targets -join '; ') }
    }
    return [pscustomobject]$row
}

function Invoke-FxPhase1 {
    $PhaseId = 'P1'
    Write-FxLog '第一階段：系統環境及持久化機制' -Level PHASE

    Invoke-FxStep $PhaseId '收集系統環境資訊' {
        $script:FX.Data['SystemInfo'] = Get-FxSystemInfo
        $si = $script:FX.Data['SystemInfo']
        Write-FxLog ("{0} {1} (Build {2})，時區 {3} {4}，系統管理員：{5}" -f $si.OSCaption, $si.DisplayVersion, $si.Build, $si.TimeZoneId, $si.UtcOffset, $si.IsAdmin) -Level INFO
    }

    # ---------------- 1. Registry 自動啟動 ----------------
    Invoke-FxStep $PhaseId 'Registry Run / RunOnce 自動啟動項目' {
        $runKeys = @(
            'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
            'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
            'HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run',
            'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
            'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
            'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run',
            'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
            'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce'
        )
        # StartupApproved：工作管理員中的啟用/停用狀態
        $approved = @{}
        foreach ($ak in 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run',
                        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32',
                        'HKLM:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run',
                        'HKLM:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32') {
            try {
                $k = Get-Item -LiteralPath $ak -ErrorAction Stop
                foreach ($n in $k.GetValueNames()) {
                    $b = $k.GetValue($n)
                    if ($b -is [byte[]] -and $b.Length -gt 0) { $approved[$n] = if (($b[0] % 2) -eq 0) { '啟用' } else { '已停用' } }
                }
            } catch { }
        }
        $rows = @()
        foreach ($k in $runKeys) {
            foreach ($v in (Get-FxRegValues $k)) {
                if ($v.Name -eq '(Default)' -and -not $v.Value) { continue }
                $state = if ($approved.ContainsKey($v.Name)) { $approved[$v.Name] } else { '啟用' }
                $hive = $k.Replace(':', '')
                $rows += Add-FxAutostartRow -Category 'Registry Run Keys' -Source $hive -EntryName $v.Name -CommandLine $v.Value `
                    -RemediationCommand ("Remove-ItemProperty -LiteralPath '{0}' -Name '{1}'   # 先匯出備份：reg export `"{2}`" run_backup.reg" -f $k, $v.Name, $hive) `
                    -More @{ StartupApproved = $state }
            }
        }
        Save-FxData 'P1_RegistryRun' $rows
        Write-FxLog ("Run/RunOnce 項目：{0} 筆" -f $rows.Count) -Level OK
        Add-FxCoverage -Area Persistence -Check 'Registry Run/RunOnce' -Status Done
    }

    Invoke-FxStep $PhaseId 'Winlogon / Windows Load / AppInit / BootExecute / Command Processor' {
        $rows = @()
        # Winlogon Shell / Userinit
        $wl = Get-ItemProperty -LiteralPath 'HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction SilentlyContinue
        $expected = @{ Shell = '^explorer\.exe$'; Userinit = '^(?i)C:\\Windows\\system32\\userinit\.exe,?$' }
        foreach ($name in 'Shell', 'Userinit', 'Taskman', 'AppSetup', 'GinaDLL') {
            $val = if ($wl) { [string]$wl.$name } else { '' }
            if (-not $val) { continue }
            $ok = $expected.ContainsKey($name) -and ($val.Trim() -match $expected[$name])
            $extra = if ($ok) { 0 } else { 45 }
            $reasons = if ($ok) { @() } else { @("Winlogon\$name 非預設值") }
            $rows += Add-FxAutostartRow -Category 'Winlogon' -Source 'HKLM\Winlogon' -EntryName $name -CommandLine $val -ExtraScore $extra -ExtraReasons $reasons `
                -RemediationCommand $(if ($ok) { '' } else { "# 還原預設：Shell=explorer.exe / Userinit=C:\Windows\system32\userinit.exe," }) -FindingThreshold 25
        }
        $wlu = Get-ItemProperty -LiteralPath 'HKCU:\Software\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction SilentlyContinue
        if ($wlu -and $wlu.Shell) {
            $rows += Add-FxAutostartRow -Category 'Winlogon' -Source 'HKCU\Winlogon' -EntryName 'Shell' -CommandLine $wlu.Shell -ExtraScore 50 -ExtraReasons @('HKCU 不應設定 Winlogon Shell') `
                -RemediationCommand "Remove-ItemProperty -LiteralPath 'HKCU:\Software\Microsoft\Windows NT\CurrentVersion\Winlogon' -Name 'Shell'"
        }
        # HKCU\...\Windows Load / Run
        $wn = Get-ItemProperty -LiteralPath 'HKCU:\Software\Microsoft\Windows NT\CurrentVersion\Windows' -ErrorAction SilentlyContinue
        foreach ($name in 'Load', 'Run') {
            if ($wn -and $wn.$name) {
                $rows += Add-FxAutostartRow -Category 'Windows Load/Run' -Source 'HKCU\Windows NT\CurrentVersion\Windows' -EntryName $name -CommandLine $wn.$name -ExtraScore 40 -ExtraReasons @("舊式 $name 自動啟動值 (極少合法使用)") `
                    -RemediationCommand "Remove-ItemProperty -LiteralPath 'HKCU:\Software\Microsoft\Windows NT\CurrentVersion\Windows' -Name '$name'"
            }
        }
        # AppInit_DLLs
        foreach ($k in 'HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Windows', 'HKLM:\Software\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows') {
            $w = Get-ItemProperty -LiteralPath $k -ErrorAction SilentlyContinue
            if ($w -and $w.AppInit_DLLs) {
                $load = [int]$w.LoadAppInit_DLLs
                foreach ($dll in ([string]$w.AppInit_DLLs -split '[,; ]+' | Where-Object { $_ })) {
                    $rows += Add-FxAutostartRow -Category 'AppInit_DLLs' -Source $k.Replace(':', '') -EntryName 'AppInit_DLLs' -CommandLine $dll -ExtraScore $(if ($load -eq 1) { 40 } else { 15 }) `
                        -ExtraReasons @("AppInit_DLLs 已設定 (LoadAppInit_DLLs=$load)")
                }
            }
        }
        # BootExecute
        $sm = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -ErrorAction SilentlyContinue
        if ($sm -and $sm.BootExecute) {
            foreach ($be in @($sm.BootExecute)) {
                if ($be -and $be -notmatch '^(?i)autocheck autochk \*$') {
                    $rows += Add-FxAutostartRow -Category 'BootExecute' -Source 'HKLM\Session Manager' -EntryName 'BootExecute' -CommandLine $be -ExtraScore 30 -ExtraReasons @('BootExecute 含非預設項目')
                }
            }
        }
        # Command Processor AutoRun / Logon Script
        foreach ($k in 'HKCU:\Software\Microsoft\Command Processor', 'HKLM:\Software\Microsoft\Command Processor') {
            $cp = Get-ItemProperty -LiteralPath $k -ErrorAction SilentlyContinue
            if ($cp -and $cp.AutoRun) {
                $rows += Add-FxAutostartRow -Category 'Command Processor AutoRun' -Source $k.Replace(':', '') -EntryName 'AutoRun' -CommandLine $cp.AutoRun -ExtraScore 30 -ExtraReasons @('cmd.exe AutoRun：每次開啟 cmd 都會執行') `
                    -RemediationCommand "Remove-ItemProperty -LiteralPath '$k' -Name 'AutoRun'"
            }
        }
        $envk = Get-ItemProperty -LiteralPath 'HKCU:\Environment' -ErrorAction SilentlyContinue
        if ($envk -and $envk.UserInitMprLogonScript) {
            $rows += Add-FxAutostartRow -Category 'Logon Script' -Source 'HKCU\Environment' -EntryName 'UserInitMprLogonScript' -CommandLine $envk.UserInitMprLogonScript -ExtraScore 40 -ExtraReasons @('使用者登入腳本 (UserInitMprLogonScript)') `
                -RemediationCommand "Remove-ItemProperty -LiteralPath 'HKCU:\Environment' -Name 'UserInitMprLogonScript'"
        }
        $ss = Get-ItemProperty -LiteralPath 'HKCU:\Control Panel\Desktop' -ErrorAction SilentlyContinue
        if ($ss -and $ss.'SCRNSAVE.EXE') {
            $rows += Add-FxAutostartRow -Category 'Screensaver' -Source 'HKCU\Control Panel\Desktop' -EntryName 'SCRNSAVE.EXE' -CommandLine $ss.'SCRNSAVE.EXE' -FindingThreshold 25
        }
        Save-FxData 'P1_WinlogonAndOthers' $rows
        Write-FxLog ("Winlogon/AppInit/其他項目：{0} 筆" -f $rows.Count) -Level OK
        Add-FxCoverage -Area Persistence -Check 'Winlogon / AppInit / BootExecute / Cmd AutoRun' -Status Done
    }

    Invoke-FxStep $PhaseId 'Image File Execution Options (Debugger / SilentProcessExit)' {
        $rows = @()
        foreach ($root in 'HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options',
                          'HKLM:\Software\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options') {
            foreach ($sk in (Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue)) {
                $dbg = $sk.GetValue('Debugger', $null, 'DoNotExpandEnvironmentNames')
                $gf = $sk.GetValue('GlobalFlag', $null)
                if ($dbg) {
                    $extra = 30; $why = @("IFEO Debugger 劫持：執行 $($sk.PSChildName) 時改為啟動此程式")
                    if ($dbg -match '(?i)procexp|vsjitdebugger|windbg|devenv') { $extra = 5; $why = @('IFEO Debugger (常見於 Process Explorer/除錯工具)') }
                    $rows += Add-FxAutostartRow -Category 'IFEO' -Source 'IFEO Debugger' -EntryName $sk.PSChildName -CommandLine ([string]$dbg) -ExtraScore $extra -ExtraReasons $why `
                        -RemediationCommand ("Remove-ItemProperty -LiteralPath '{0}\{1}' -Name 'Debugger'" -f $root, $sk.PSChildName)
                }
                if ($gf -and ([int]$gf -band 0x200)) {
                    $spe = Get-ItemProperty -LiteralPath ("HKLM:\Software\Microsoft\Windows NT\CurrentVersion\SilentProcessExit\" + $sk.PSChildName) -ErrorAction SilentlyContinue
                    if ($spe -and $spe.MonitorProcess) {
                        $rows += Add-FxAutostartRow -Category 'IFEO' -Source 'SilentProcessExit' -EntryName $sk.PSChildName -CommandLine $spe.MonitorProcess -ExtraScore 45 -ExtraReasons @('SilentProcessExit MonitorProcess 持久化')
                    }
                }
            }
        }
        Save-FxData 'P1_IFEO' $rows
        Write-FxLog ("IFEO 可疑設定：{0} 筆" -f $rows.Count) -Level OK
        Add-FxCoverage -Area Persistence -Check 'IFEO Debugger / SilentProcessExit' -Status Done
    }

    Invoke-FxStep $PhaseId 'COM Hijacking (HKCU CLSID 覆寫 HKLM)' {
        $rows = @()
        $root = 'HKCU:\Software\Classes\CLSID'
        foreach ($clsid in (Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue)) {
            foreach ($srv in 'InprocServer32', 'LocalServer32') {
                $sp = Join-Path $clsid.PSPath $srv
                $val = $null
                try { $val = (Get-Item -LiteralPath $sp -ErrorAction Stop).GetValue('', $null, 'DoNotExpandEnvironmentNames') } catch { continue }
                if (-not $val) { continue }
                $hklm = Test-Path -LiteralPath ("HKLM:\Software\Classes\CLSID\{0}" -f $clsid.PSChildName)
                $extra = 0; $why = @()
                if ($hklm) { $extra = 15; $why = @('HKCU 註冊覆寫了 HKLM 既有 CLSID (COM Hijack 手法)') }
                $rows += Add-FxAutostartRow -Category 'COM Hijack' -Source ("HKCU CLSID\{0}\{1}" -f $clsid.PSChildName, $srv) -EntryName $clsid.PSChildName -CommandLine ([string]$val) `
                    -ExtraScore $extra -ExtraReasons $why -FindingThreshold 35 `
                    -RemediationCommand ("Remove-Item -LiteralPath 'HKCU:\Software\Classes\CLSID\{0}' -Recurse   # 先 reg export 備份" -f $clsid.PSChildName) `
                    -More @{ OverridesHKLM = $hklm }
            }
        }
        Save-FxData 'P1_COM' $rows
        Write-FxLog ("HKCU COM 註冊：{0} 筆" -f $rows.Count) -Level OK
        Add-FxCoverage -Area Persistence -Check 'COM Hijacking (HKCU CLSID)' -Status Done
    }

    Invoke-FxStep $PhaseId 'Active Setup StubPath' {
        $rows = @()
        foreach ($root in 'HKLM:\Software\Microsoft\Active Setup\Installed Components', 'HKLM:\Software\WOW6432Node\Microsoft\Active Setup\Installed Components') {
            foreach ($sk in (Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue)) {
                $stub = $sk.GetValue('StubPath', $null, 'DoNotExpandEnvironmentNames')
                if ($stub) {
                    $rows += Add-FxAutostartRow -Category 'Active Setup' -Source 'Active Setup' -EntryName $sk.PSChildName -CommandLine ([string]$stub) -FindingThreshold 30
                }
            }
        }
        Save-FxData 'P1_ActiveSetup' $rows
        Add-FxCoverage -Area Persistence -Check 'Active Setup' -Status Done
    }

    # ---------------- 2. Startup 資料夾 ----------------
    Invoke-FxStep $PhaseId 'Startup 資料夾 (含 LNK 目標解析)' {
        $rows = @()
        $folders = @(
            [Environment]::GetFolderPath('Startup'),
            [Environment]::GetFolderPath('CommonStartup')
        ) | Where-Object { $_ } | Select-Object -Unique
        $shell = $null
        try { $shell = New-Object -ComObject WScript.Shell } catch { }
        foreach ($f in $folders) {
            foreach ($item in (Get-ChildItem -LiteralPath $f -Force -ErrorAction SilentlyContinue)) {
                if ($item.PSIsContainer -or $item.Name -ieq 'desktop.ini') { continue }
                $cmd = $item.FullName; $target = ''; $argStr = ''; $wd = ''; $extra = 0; $why = @()
                if ($item.Extension -ieq '.lnk' -and $shell) {
                    # CreateShortcut 僅讀取既有捷徑，未呼叫 Save() 不會寫入
                    try {
                        $lnk = $shell.CreateShortcut($item.FullName)
                        $target = $lnk.TargetPath; $argStr = $lnk.Arguments; $wd = $lnk.WorkingDirectory
                        $cmd = ('"{0}" {1}' -f $target, $argStr).Trim()
                        if ($lnk.WindowStyle -eq 7) { $why += '捷徑設定為最小化執行' ; $extra += 5 }
                    } catch { $why += '無法解析 LNK' }
                } elseif ($item.Extension -in @('.exe', '.bat', '.cmd', '.vbs', '.vbe', '.js', '.jse', '.ps1', '.hta', '.wsf', '.dll', '.scr')) {
                    $extra += 25; $why += 'Startup 資料夾內直接放置可執行檔/腳本'
                }
                if ($item.Attributes -band [IO.FileAttributes]::Hidden) { $extra += 15; $why += 'Startup 項目具隱藏屬性' }
                $self = Get-FxFileEvidence $item.FullName
                $imagePath = if ($target) { $target } else { $item.FullName }
                $rows += Add-FxAutostartRow -Category 'Startup Folder' -Source $f -EntryName $item.Name -CommandLine $cmd -ImagePath $imagePath -ExtraScore $extra -ExtraReasons $why `
                    -RemediationCommand ("Move-Item -LiteralPath '{0}' -Destination '<隔離資料夾>'   # 確認後再處理" -f $item.FullName) `
                    -More @{ LnkPath = $item.FullName; LnkCreated = $self.CreationTime; LnkModified = $self.LastWriteTime; Target = $target; Arguments = (Protect-FxText $argStr 300); WorkingDirectory = $wd }
            }
        }
        if ($shell) { [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($shell) }
        Save-FxData 'P1_StartupFolder' $rows
        Write-FxLog ("Startup 資料夾項目：{0} 筆" -f $rows.Count) -Level OK
        Add-FxCoverage -Area Persistence -Check 'Startup 資料夾' -Status Done
    }

    # ---------------- 3. Services ----------------
    Invoke-FxStep $PhaseId 'Windows Services (ImagePath / ServiceDll / 簽章)' {
        $rows = @()
        $svcs = @(Get-CimInstance Win32_Service -ErrorAction Stop)
        $i = 0
        foreach ($s in $svcs) {
            $i++
            if ($i % 50 -eq 0) { Write-Progress -Activity '檢查服務' -Status $s.Name -PercentComplete ([int](100 * $i / $svcs.Count)) }
            $cmd = [string]$s.PathName
            $extra = 0; $why = @()
            $dn = [string]$s.DisplayName
            $m0 = Measure-FxExecutable -CommandLine $cmd -IsAutostart
            $ev0 = $m0.Evidence
            if (($dn -match '(?i)(microsoft|windows|defender|security|update)' -or $s.Name -match '(?i)(microsoft|windows|defender|wupdate)') -and
                $ev0 -and $ev0.Exists -and $ev0.SignatureStatus -ne 'Valid' -and $m0.PathTraits.Location -ne 'System') {
                $extra += 30; $why += '服務名稱宣稱為 Microsoft/Windows/安全元件，但執行檔未具有效簽章'
            }
            if ($cmd -match '(?i)\\(powershell|pwsh|cmd|wscript|cscript|mshta)\.exe') { $extra += 25; $why += '服務 ImagePath 直接使用腳本直譯器' }
            $serviceDll = ''
            if ($cmd -match '(?i)svchost\.exe') {
                $base = "HKLM:\SYSTEM\CurrentControlSet\Services\$($s.Name)"
                $pd = Get-ItemProperty -LiteralPath "$base\Parameters" -ErrorAction SilentlyContinue
                if ($pd -and $pd.ServiceDll) { $serviceDll = $pd.ServiceDll }
                else { $sd = Get-ItemProperty -LiteralPath $base -ErrorAction SilentlyContinue; if ($sd -and $sd.ServiceDll) { $serviceDll = $sd.ServiceDll } }
            }
            $more = @{ ServiceName = $s.Name; DisplayName = $dn; StartType = $s.StartMode; State = $s.State; StartName = $s.StartName; ServiceDll = $serviceDll }
            $rows += Add-FxAutostartRow -Category 'Services' -Source 'Service' -EntryName ("{0} ({1})" -f $s.Name, $dn) -CommandLine $cmd -ExtraScore $extra -ExtraReasons $why -FindingThreshold 25 `
                -RemediationCommand ("sc.exe stop `"{0}`" ; sc.exe config `"{0}`" start= disabled   # 確認惡意後再 sc.exe delete `"{0}`"" -f $s.Name) -More $more
            if ($serviceDll) {
                $dllPath = Expand-FxPath $serviceDll
                $rows += Add-FxAutostartRow -Category 'Services' -Source 'ServiceDll' -EntryName ("{0} ServiceDll" -f $s.Name) -CommandLine $dllPath -ImagePath $dllPath -FindingThreshold 25 -More $more
            }
        }
        Write-Progress -Activity '檢查服務' -Completed
        Save-FxData 'P1_Services' $rows
        Write-FxLog ("服務：{0} 個 (含 ServiceDll 共 {1} 列)" -f $svcs.Count, $rows.Count) -Level OK
        Add-FxCoverage -Area Persistence -Check 'Windows Services' -Status Done
    }

    Invoke-FxStep $PhaseId '核心驅動程式路徑 (非系統目錄者)' {
        $rows = @()
        foreach ($d in @(Get-CimInstance Win32_SystemDriver -ErrorAction SilentlyContinue)) {
            $p = Expand-FxPath ([string]$d.PathName)
            if (-not $p) { continue }
            $pt = Get-FxPathTraits $p
            if ($pt.Location -eq 'System') { continue }
            $rows += Add-FxAutostartRow -Category 'Drivers' -Source 'Driver' -EntryName $d.Name -CommandLine $p -ImagePath $p -FindingThreshold 25 `
                -More @{ DisplayName = $d.DisplayName; State = $d.State; StartMode = $d.StartMode }
        }
        Save-FxData 'P1_Drivers' $rows
        Add-FxCoverage -Area Persistence -Check '驅動程式 (非系統目錄)' -Status Done
    }

    # ---------------- 4. Scheduled Tasks ----------------
    Invoke-FxStep $PhaseId '排程工作 (Get-ScheduledTask)' {
        $rows = @()
        $tasks = @(Get-ScheduledTask -ErrorAction Stop)
        $i = 0
        foreach ($t in $tasks) {
            $i++
            if ($i % 25 -eq 0) { Write-Progress -Activity '檢查排程工作' -Status $t.TaskName -PercentComplete ([int](100 * $i / $tasks.Count)) }
            $info = $null
            try { $info = Get-ScheduledTaskInfo -TaskName $t.TaskName -TaskPath $t.TaskPath -ErrorAction Stop } catch { }
            $trig = @(); $logon = $false; $boot = $false; $fastRepeat = $false
            foreach ($tr in @($t.Triggers)) {
                if (-not $tr) { continue }
                $cn = $tr.CimClass.CimClassName -replace '^MSFT_Task', '' -replace 'Trigger$', ''
                $rep = ''
                if ($tr.Repetition -and $tr.Repetition.Interval) {
                    $rep = $tr.Repetition.Interval
                    try { if ([System.Xml.XmlConvert]::ToTimeSpan($rep).TotalMinutes -le 15) { $fastRepeat = $true } } catch { }
                }
                if ($cn -eq 'Logon') { $logon = $true }
                if ($cn -eq 'Boot') { $boot = $true }
                $trig += $(if ($rep) { "$cn(每 $rep)" } else { $cn })
            }
            $principal = ('{0}{1} [{2}]' -f $t.Principal.UserId, $(if ($t.Principal.GroupId) { '/' + $t.Principal.GroupId } else { '' }), $t.Principal.RunLevel)
            $isMsPath = $t.TaskPath -like '\Microsoft\*'
            foreach ($a in @($t.Actions)) {
                if (-not $a) { continue }
                $acn = $a.CimClass.CimClassName
                $exec = ''; $argStr = ''; $wd = ''; $cmd = ''
                if ($acn -eq 'MSFT_TaskExecAction') {
                    $exec = [string]$a.Execute; $argStr = [string]$a.Arguments; $wd = [string]$a.WorkingDirectory
                    $ex = Expand-FxPath $exec
                    $cmd = if ($ex -match '\s' -and -not $ex.StartsWith('"')) { ('"{0}" {1}' -f $ex, $argStr) } else { ('{0} {1}' -f $ex, $argStr) }
                } elseif ($acn -eq 'MSFT_TaskComHandlerAction') {
                    $clsid = [string]$a.ClassId
                    $exec = "COM $clsid"
                    $dll = $null
                    foreach ($hk in 'HKCU:\Software\Classes\CLSID', 'HKLM:\Software\Classes\CLSID') {
                        try { $dll = (Get-Item -LiteralPath "$hk\$clsid\InprocServer32" -ErrorAction Stop).GetValue('', $null, 'DoNotExpandEnvironmentNames'); if ($dll) { break } } catch { }
                    }
                    if (-not $dll) { continue }
                    $cmd = Expand-FxPath ([string]$dll)
                } else { continue }
                $extra = 0; $why = @()
                if ($t.Settings.Hidden) { $extra += 5; $why += '工作設定為隱藏' }
                if (($logon -or $boot) -and -not $isMsPath) { $extra += 5; $why += '登入/開機時觸發' }
                if ($fastRepeat) { $extra += 10; $why += '每 15 分鐘以內重複執行' }
                if (-not $isMsPath -and ($t.TaskName -match '(?i)(microsoft|windows|defender|update|security|onedrive|edge)')) { $why += '工作名稱含系統/知名軟體字樣 (需確認簽章)'; $extra += 5 }
                if (Test-FxRandomName $t.TaskName) { $extra += 10; $why += '工作名稱看似隨機' }
                $rows += Add-FxAutostartRow -Category 'Scheduled Tasks' -Source ('Task ' + $t.TaskPath) -EntryName $t.TaskName -CommandLine $cmd -ExtraScore $extra -ExtraReasons $why -FindingThreshold 25 `
                    -RemediationCommand ("Disable-ScheduledTask -TaskPath '{0}' -TaskName '{1}'   # 確認後：Unregister-ScheduledTask -TaskPath '{0}' -TaskName '{1}' -Confirm" -f $t.TaskPath, $t.TaskName) `
                    -More @{
                        TaskPath = $t.TaskPath; TaskName = $t.TaskName; Author = $t.Author; RegistrationDate = [string]$t.Date; State = [string]$t.State
                        Execute = $exec; Arguments = (Protect-FxText $argStr 300); WorkingDirectory = $wd; Triggers = ($trig -join ', ')
                        Principal = $principal; Hidden = [bool]$t.Settings.Hidden
                        LastRunTime = if ($info) { Format-FxTime $info.LastRunTime } else { '' }
                        LastTaskResult = if ($info) { ('0x{0:X}' -f $info.LastTaskResult) } else { '' }
                        NextRunTime = if ($info) { Format-FxTime $info.NextRunTime } else { '' }
                    }
            }
        }
        Write-Progress -Activity '檢查排程工作' -Completed
        Save-FxData 'P1_ScheduledTasks' $rows
        Write-FxLog ("排程工作：{0} 個 (動作 {1} 列)" -f $tasks.Count, $rows.Count) -Level OK
        Add-FxCoverage -Area Persistence -Check 'Scheduled Tasks' -Status Done
    }

    # ---------------- 5. WMI / PowerShell Profile ----------------
    Invoke-FxStep $PhaseId 'WMI 永久事件訂閱 (root\subscription)' {
        $rows = @()
        try {
            $filters = @(Get-CimInstance -Namespace root/subscription -ClassName __EventFilter -ErrorAction Stop)
            $consumers = @(Get-CimInstance -Namespace root/subscription -ClassName __EventConsumer -ErrorAction Stop)
            $bindings = @(Get-CimInstance -Namespace root/subscription -ClassName __FilterToConsumerBinding -ErrorAction Stop)
            foreach ($f in $filters) {
                $rows += [pscustomobject]@{ Type = '__EventFilter'; Name = $f.Name; Class = $f.CimClass.CimClassName; Detail = (Protect-FxText $f.Query 300); Score = 0 }
            }
            foreach ($c in $consumers) {
                $cls = $c.CimClass.CimClassName
                $detail = ''; $score = 0; $why = @()
                $benign = $c.Name -in @('SCM Event Log Consumer', 'BVTConsumer')
                switch ($cls) {
                    'CommandLineEventConsumer' {
                        $detail = [string]$c.CommandLineTemplate; if (-not $detail) { $detail = [string]$c.ExecutablePath }
                        $m = Measure-FxExecutable -CommandLine $detail -IsAutostart
                        $score = 50 + $m.Score; $why = @('WMI CommandLineEventConsumer 可在事件發生時執行任意程式') + @($m.Reasons)
                    }
                    'ActiveScriptEventConsumer' {
                        $detail = [string]$c.ScriptFileName; $txt = [string]$c.ScriptText
                        $ct = Get-FxCommandLineTraits $txt
                        $score = 55 + $ct.Score; $why = @('WMI ActiveScriptEventConsumer 執行 VBScript/JScript') + @($ct.Reasons)
                        if (-not $detail) { $detail = '[ScriptText 內容不輸出；指標：' + ($ct.Indicators -join ',') + ']' }
                    }
                    default { $detail = $cls }
                }
                if ($benign) { $score = 0 }
                $rows += [pscustomobject]@{ Type = '__EventConsumer'; Name = $c.Name; Class = $cls; Detail = (Protect-FxText $detail 300); Score = $score }
                if ($score -ge 25) {
                    $null = Add-FxFinding -Phase $PhaseId -Category 'WMI' -Title "WMI 事件消費者：$($c.Name) ($cls)" -Path (Protect-FxText $detail 200) -Score $score -Reasons $why -Source 'WMI root\subscription' `
                        -RemediationCommand ("Get-CimInstance -Namespace root/subscription -ClassName {0} -Filter `"Name='{1}'`" | Remove-CimInstance   # 同時移除對應 Filter 與 Binding" -f $cls, $c.Name) `
                        -Recommendation '確認此 WMI 訂閱是否由管理軟體建立；未知者應連同 __EventFilter 與 __FilterToConsumerBinding 一併移除。'
                }
            }
            foreach ($b in $bindings) {
                $rows += [pscustomobject]@{ Type = '__FilterToConsumerBinding'; Name = ''; Class = 'Binding'; Detail = ('{0} -> {1}' -f $b.Filter, $b.Consumer); Score = 0 }
            }
            Save-FxData 'P1_WMI' $rows
            Write-FxLog ("WMI Filter {0} / Consumer {1} / Binding {2}" -f $filters.Count, $consumers.Count, $bindings.Count) -Level OK
            Add-FxCoverage -Area Persistence -Check 'WMI 永久事件訂閱' -Status Done
        } catch {
            Add-FxSkipped -Phase $PhaseId -Item 'WMI 永久事件訂閱' -Reason "存取 root\subscription 失敗 (通常需要系統管理員權限)：$($_.Exception.Message)"
            Add-FxCoverage -Area Persistence -Check 'WMI 永久事件訂閱' -Status Skipped -Note '需要系統管理員權限'
        }
    }

    Invoke-FxStep $PhaseId 'PowerShell Profiles' {
        $rows = @()
        $docs = [Environment]::GetFolderPath('MyDocuments')
        $paths = @(
            "$env:SystemRoot\System32\WindowsPowerShell\v1.0\profile.ps1",
            "$env:SystemRoot\System32\WindowsPowerShell\v1.0\Microsoft.PowerShell_profile.ps1",
            "$env:SystemRoot\SysWOW64\WindowsPowerShell\v1.0\profile.ps1",
            "$env:SystemRoot\SysWOW64\WindowsPowerShell\v1.0\Microsoft.PowerShell_profile.ps1",
            "$docs\WindowsPowerShell\profile.ps1",
            "$docs\WindowsPowerShell\Microsoft.PowerShell_profile.ps1",
            "$docs\WindowsPowerShell\Microsoft.PowerShellISE_profile.ps1",
            "$docs\WindowsPowerShell\Microsoft.VSCode_profile.ps1",
            "$docs\PowerShell\profile.ps1",
            "$docs\PowerShell\Microsoft.PowerShell_profile.ps1",
            "$docs\PowerShell\Microsoft.VSCode_profile.ps1",
            "$env:ProgramFiles\PowerShell\7\profile.ps1",
            "$env:ProgramFiles\PowerShell\7\Microsoft.PowerShell_profile.ps1"
        ) | Select-Object -Unique
        foreach ($p in $paths) {
            if (-not (Test-FxFile $p)) { continue }
            $ev = Get-FxFileEvidence $p
            $content = ''
            try { $content = Get-Content -LiteralPath $p -Raw -ErrorAction Stop } catch { }
            $ct = Get-FxCommandLineTraits $content
            $score = $ct.Score
            if ($p -like "$env:SystemRoot*") { $score += 10 }
            $rows += [pscustomobject]@{
                Path = $p; Size = $ev.Size; Created = $ev.CreationTime; Modified = $ev.LastWriteTime; SHA256 = $ev.SHA256
                Indicators = ($ct.Indicators -join ', '); Domains = ($ct.Domains -join ', '); Score = $score
            }
            if ($score -ge 20) {
                $null = Add-FxFinding -Phase $PhaseId -Category 'PowerShell Profile' -Title "PowerShell Profile 含可疑指令：$([IO.Path]::GetFileName($p))" -Path $p -Score $score `
                    -Reasons (@('PowerShell Profile 會在每次啟動 PowerShell 時自動執行') + @($ct.Reasons)) -Evidence $ev -Source 'PowerShell Profile' `
                    -Recommendation '開啟此 Profile 人工檢視內容；不需要時可改名停用。' -RemediationCommand ("Rename-Item -LiteralPath '{0}' -NewName '{1}.disabled'" -f $p, [IO.Path]::GetFileName($p))
            }
        }
        Save-FxData 'P1_PSProfiles' $rows
        Write-FxLog ("PowerShell Profile：{0} 個存在" -f $rows.Count) -Level OK
        Add-FxCoverage -Area Persistence -Check 'PowerShell Profiles' -Status Done
    }

    Write-FxPhaseSummary -Phase $PhaseId -Title '第一階段 持久化機制' -NotChecked @(
        $(if (-not $script:FX.IsAdmin) { '其他使用者的 HKCU/Startup (需系統管理員權限並載入其他 Hive)' } else { '其他使用者的 HKCU Hive (未載入，避免修改登錄)' }),
        'Explorer Shell Extensions / BHO / Winsock LSP 等 (由 Autoruns 補足)'
    )
}
