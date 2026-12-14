# =====================================================================
#  第二階段：使用者目錄隱藏檔案及可疑執行檔 (唯讀，有界遞迴)
# =====================================================================

$script:FxRenamedInterpreters = @('autoit3.exe', 'autoit3_x64.exe', 'autohotkey.exe', 'autohotkeyu64.exe', 'python.exe', 'pythonw.exe', 'node.exe',
    'wscript.exe', 'cscript.exe', 'powershell.exe', 'pwsh.exe', 'mshta.exe', 'cmd.exe', 'rundll32.exe', 'regsvr32.exe', 'msbuild.exe',
    'installutil.exe', 'nircmd.exe', 'java.exe', 'javaw.exe', 'php.exe', 'lua.exe', 'luajit.exe', 'perl.exe', 'tclsh.exe', 'wish.exe')

function Invoke-FxPhase2 {
    $PhaseId = 'P2'
    Write-FxLog '第二階段：隱藏檔案及可疑執行檔' -Level PHASE
    $ind = $script:FX.Indicators
    $exeExt = @($ind.executableExtensions)
    $scrExt = @($ind.scriptExtensions)
    $iocNames = @($ind.suspiciousFileNames | ForEach-Object { $_.ToLowerInvariant() })
    $tempRoot = [IO.Path]::GetTempPath().TrimEnd('\')

    $roots = @(
        @{ Path = $env:USERPROFILE; Depth = 1; Label = 'USERPROFILE' },
        @{ Path = $env:APPDATA; Depth = 3; Label = 'APPDATA' },
        @{ Path = $env:LOCALAPPDATA; Depth = 3; Label = 'LOCALAPPDATA' },
        @{ Path = $tempRoot; Depth = 4; Label = 'TEMP' },
        @{ Path = $env:ProgramData; Depth = 2; Label = 'PROGRAMDATA' },
        @{ Path = (Join-Path $env:SystemDrive 'Users\Public'); Depth = 3; Label = 'PUBLIC' },
        @{ Path = (Join-Path $env:USERPROFILE 'Downloads'); Depth = 2; Label = 'DOWNLOADS' },
        @{ Path = (Join-Path $env:SystemRoot 'Temp'); Depth = 2; Label = 'WINDOWS_TEMP' }
    )
    $excludeDirs = @('node_modules', '.git', 'Cache', 'Code Cache', 'GPUCache', 'Service Worker', 'IndexedDB', 'CacheStorage', 'WebCache',
        'INetCache', 'Packages', 'WinGet', 'pip', 'uv', 'npm-cache', 'Microsoft\Windows\Explorer', 'ShaderCache', 'DawnCache', 'GrShaderCache',
        'Local Storage', 'Session Storage', 'blob_storage', 'Crashpad', 'Temporary Internet Files', 'History')

    $seen = @{}
    $candidates = New-Object System.Collections.Generic.List[object]
    $dotDirs = New-Object System.Collections.Generic.List[object]
    $hiddenFiles = New-Object System.Collections.Generic.List[object]
    $iocHits = New-Object System.Collections.Generic.List[object]

    Invoke-FxStep $PhaseId '列舉使用者與系統暫存目錄 (有深度限制、不跟隨 Junction)' {
        foreach ($r in $roots) {
            if (-not [IO.Directory]::Exists($r.Path)) { continue }
            Write-FxLog ("掃描 {0} (深度 {1})：{2}" -f $r.Label, $r.Depth, $r.Path) -Level INFO
            $entries = $null
            try {
                $entries = Get-FxDirectoryEntries -Root $r.Path -MaxDepth $r.Depth -ExcludeDirNames $excludeDirs
            } catch {
                Add-FxSkipped -Phase $PhaseId -Item $r.Label -Reason $_.Exception.Message; continue
            }
            if (-not $entries -or $entries.Count -eq 0) {
                if ($r.Label -eq 'WINDOWS_TEMP') { Add-FxSkipped -Phase $PhaseId -Item 'C:\Windows\Temp' -Reason '無法列舉 (通常需要系統管理員權限)' }
                continue
            }
            foreach ($en in $entries) {
                $full = $en.FullName
                $k = $full.ToLowerInvariant()
                if ($seen.ContainsKey($k)) { continue }
                $seen[$k] = $true
                $name = $en.Name
                $lname = $name.ToLowerInvariant()
                $isDir = ($en.Attributes -band [IO.FileAttributes]::Directory) -ne 0
                $hidden = ($en.Attributes -band [IO.FileAttributes]::Hidden) -ne 0

                if ($iocNames -contains $lname) { $iocHits.Add($en) }
                if ($isDir) {
                    if ($r.Label -eq 'USERPROFILE' -and $name.StartsWith('.') -and $en.Parent.FullName -eq $env:USERPROFILE) {
                        $dotDirs.Add([pscustomobject]@{ Path = $full; Created = (Format-FxTime $en.CreationTime); Modified = (Format-FxTime $en.LastWriteTime); Attributes = $en.Attributes.ToString() })
                    }
                    continue
                }
                $ext = $en.Extension.ToLowerInvariant()
                $isExec = ($exeExt -contains $ext) -or ($scrExt -contains $ext)
                if ($hidden -and $en.DirectoryName -and (@($env:USERPROFILE, $env:APPDATA, $env:LOCALAPPDATA, $tempRoot, $env:ProgramData) -contains $en.DirectoryName)) {
                    $hiddenFiles.Add([pscustomobject]@{ Path = $full; Size = $en.Length; Created = (Format-FxTime $en.CreationTime); Modified = (Format-FxTime $en.LastWriteTime); Attributes = $en.Attributes.ToString() })
                }
                if (-not $isExec) { continue }
                if ($ext -eq '.lnk') { continue }   # 捷徑由第一階段 Startup 檢查涵蓋；Recent/Start Menu 捷徑為雜訊

                # 便宜的初篩特徵
                $pre = 0; $pt = Get-FxPathTraits $full
                $pre += $pt.Score
                if (Test-FxRandomName $name) { $pre += 15 }
                if (Test-FxMasquerade $full) { $pre += 40 }
                if (Test-FxDoubleExtension $name) { $pre += 40 }
                if ($hidden) { $pre += 15 }
                if ($en.DirectoryName -match '\\\.[^\\]+$') { $pre += 10 }
                $recent = $en.CreationTime -ge $script:FX.Since -or $en.LastWriteTime -ge $script:FX.Since
                if ($recent) { $pre += 5 }
                if ($ext -eq '.dll' -and $pt.Location -eq 'Temp') {
                    $rel = $full.Substring($tempRoot.Length).TrimStart('\')
                    if (($rel -split '\\').Count -ge 3) { $pre -= 20 }   # 安裝程式解壓縮的深層 DLL 雜訊
                }
                if ($pre -ge 15 -or ($recent -and $pt.Location -in @('Temp', 'Downloads', 'Public', 'AppData', 'ProgramData', 'UserProfile'))) {
                    $candidates.Add([pscustomobject]@{ Info = $en; Pre = $pre; Recent = $recent })
                }
            }
        }
        Write-FxLog ("初篩候選檔案：{0} 個；IOC 名稱命中：{1}；使用者目錄點目錄：{2}" -f $candidates.Count, $iocHits.Count, $dotDirs.Count) -Level OK
        Add-FxCoverage -Area Executables -Check '使用者目錄可疑執行檔列舉' -Status Done -Note '有深度限制，略過快取/node_modules 目錄'
    }

    Invoke-FxStep $PhaseId 'IOC 隱藏檔案/目錄 (.mainhelper/.agent/.helper/.pass/.username/.id)' {
        $rows = @()
        foreach ($h in $iocHits) {
            $isDir = ($h.Attributes -band [IO.FileAttributes]::Directory) -ne 0
            # 不讀取內容、不計算雜湊 (避免讀取可能的憑證檔內容)
            $ev = if ($isDir) { $null } else { Get-FxFileEvidence -Path $h.FullName -NoHash -NoSignature }
            $pt = Get-FxPathTraits $h.FullName
            $score = 40 + $pt.Score
            $why = @("檔名符合資訊竊取程式 (AMOS 類) 已知落地檔名：$($h.Name)") + @($pt.Reasons)
            if ($h.Name -in @('.pass', '.username') ) { $score += 10; $why += '可能為竊取程式暫存之帳密檔 (未讀取內容)' }
            $rows += [pscustomobject]@{
                Path = $h.FullName; IsDirectory = $isDir; Size = $(if ($ev) { $ev.Size } else { '' })
                Created = Format-FxTime $h.CreationTime; Modified = Format-FxTime $h.LastWriteTime; Accessed = Format-FxTime $h.LastAccessTime
                Attributes = $h.Attributes.ToString(); Score = $score
            }
            $null = Add-FxFinding -Phase $PhaseId -Category 'IOC File' -Title "已知竊取程式落地檔名：$($h.Name)" -Path $h.FullName -Score $score -Reasons $why -Evidence $ev `
                -Source 'File System' -Recommendation '此檔名在 Windows 上罕見；請確認是否為您自行建立。依規定未讀取內容。若無法確認，視為潛在憑證外洩跡象。' `
                -RemediationCommand ("# 確認後隔離：Move-Item -LiteralPath '{0}' -Destination '<隔離資料夾>'" -f $h.FullName)
        }
        Save-FxData 'P2_IOCNames' $rows
        Add-FxCoverage -Area Executables -Check 'IOC 隱藏檔名' -Status Done
    }

    Invoke-FxStep $PhaseId '候選檔案完整證據 (SHA256 / Authenticode / PE 版本資訊 / MOTW)' {
        $rows = @()
        $list = @($candidates | Sort-Object Pre -Descending | Select-Object -First 1500)
        if ($candidates.Count -gt 1500) { Add-FxSkipped -Phase $PhaseId -Item '候選檔案數超過 1500' -Reason "僅分析初篩分數最高的 1500 個 (共 $($candidates.Count))" }
        $i = 0
        foreach ($c in $list) {
            $i++
            if ($i % 50 -eq 0) { Write-Progress -Activity '計算檔案證據' -Status $c.Info.Name -PercentComplete ([int](100 * $i / [Math]::Max(1, $list.Count))) }
            $full = $c.Info.FullName
            $m = Measure-FxExecutable -CommandLine ('"' + $full + '"') -ImagePath $full
            $ev = $m.Evidence
            $score = $m.Score
            $why = @($m.Reasons)
            if ($c.Info.Attributes -band [IO.FileAttributes]::Hidden) { $score += 15; $why += '執行檔/腳本具隱藏屬性' }
            if ($c.Info.DirectoryName -match '\\\.[^\\]+$') { $score += 5; $why += '位於點開頭的隱藏目錄' }
            if ($ev -and $ev.OriginalFilename) {
                $orig = $ev.OriginalFilename.ToLowerInvariant() -replace '\.mui$', ''
                if ($orig -ne $c.Info.Name.ToLowerInvariant() -and $script:FxRenamedInterpreters -contains $orig) {
                    $score += 30; $why += "被重新命名的直譯器/腳本引擎 (OriginalFilename=$($ev.OriginalFilename))，常見於 Lumma/DarkGate 等 AutoIt 載入器"
                }
            }
            if ($c.Info.Extension -ieq '.dll' -and $m.PathTraits.Location -eq 'Temp') {
                $rel = $full.Substring($tempRoot.Length).TrimStart('\')
                if (($rel -split '\\').Count -ge 3) { $score -= 20 }
            }
            if ($c.Recent) { $why += "近 $($script:FX.DaysBack) 天內建立或修改" }
            if ($score -lt 0) { $score = 0 }
            $sev = Get-FxSeverity $score
            $rows += [pscustomobject]@{
                Path = $full; FileName = $c.Info.Name; Size = $ev.Size
                Created = $ev.CreationTime; Modified = $ev.LastWriteTime; Accessed = $ev.LastAccessTime; Attributes = $ev.Attributes
                SHA256 = $ev.SHA256; IsPE = $ev.IsPE
                CompanyName = $ev.CompanyName; ProductName = $ev.ProductName; OriginalFilename = $ev.OriginalFilename; FileVersion = $ev.FileVersion
                Signature = Get-FxSignatureLabel $ev; Publisher = $ev.Publisher; Issuer = $ev.Issuer; CertNotAfter = $ev.CertNotAfter; TimeStamper = $ev.TimeStamper
                ZoneId = $ev.ZoneId; HostDomain = $ev.HostDomain; HostUrl = $ev.HostUrl
                Score = $score; Risk = Get-FxSeverityLabel $sev; Reasons = (($why | Where-Object { $_ } | Select-Object -Unique) -join '；')
            }
            if ($score -ge 40) {
                $null = Add-FxFinding -Phase $PhaseId -Category 'Suspicious File' -Title "可疑檔案：$($c.Info.Name)" -Path $full -Score $score -Reasons $why -Evidence $ev -Source 'File System' `
                    -Recommendation '以 Defender 自訂掃描此檔；比對 SHA256 與官方發布值。無法確認來源時，先隔離再觀察。' `
                    -RemediationCommand ("Start-MpScan -ScanType CustomScan -ScanPath '{0}'   # 確認惡意後：Move-Item -LiteralPath '{0}' -Destination '<隔離資料夾>'" -f $full)
            }
        }
        Write-Progress -Activity '計算檔案證據' -Completed
        Save-FxData 'P2_CandidateFiles' $rows
        Save-FxData 'P2_UserDotDirectories' $dotDirs
        Save-FxData 'P2_HiddenFilesInRoots' $hiddenFiles
        Write-FxLog ("完成 {0} 個候選檔案的雜湊與簽章檢查" -f $rows.Count) -Level OK
        Add-FxCoverage -Area Executables -Check 'SHA256 / Authenticode / PE Metadata' -Status Done
    }

    Write-FxPhaseSummary -Phase $PhaseId -Title '第二階段 隱藏檔案及可疑執行檔' -NotChecked @(
        '整個 C 槽無限制遞迴 (依規格不執行；僅掃描高風險目錄且有深度限制)',
        '快取目錄 / node_modules / Packages (雜訊過高，由時間軸階段針對性補查)'
    )
}
