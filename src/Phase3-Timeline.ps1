# =====================================================================
#  第三階段：入侵時間軸、下載來源 (MOTW / 瀏覽器下載紀錄)、近期安裝
# =====================================================================

function Get-FxAnchorWindows {
    <# 以中高風險 Finding 的檔案時間為中心，建立 ±N 分鐘時間窗並合併重疊區段 #>
    param([int]$Minutes = 30, [int]$Max = 15)
    $anchors = @()
    foreach ($f in $script:FX.Findings) {
        if ((Get-FxSeverityRank $f.Severity) -lt 3) { continue }
        foreach ($t in @($f.Created, $f.Modified)) {
            if (-not $t) { continue }
            try { $anchors += [pscustomobject]@{ Time = [datetime]$t; Finding = $f.Id; Path = $f.Path } } catch { }
        }
    }
    $anchors = @($anchors | Sort-Object Time)
    $windows = @()
    foreach ($a in $anchors) {
        $s = $a.Time.AddMinutes(-$Minutes); $e = $a.Time.AddMinutes($Minutes)
        if ($windows.Count -gt 0 -and $s -le $windows[-1].End) {
            if ($e -gt $windows[-1].End) { $windows[-1].End = $e }
            $windows[-1].Anchors += $a.Finding
        } else {
            $windows += [pscustomobject]@{ Start = $s; End = $e; Anchors = @($a.Finding) }
        }
    }
    if ($windows.Count -gt $Max) {
        # 保留含最多錨點的時間窗
        $windows = @($windows | Sort-Object { $_.Anchors.Count } -Descending | Select-Object -First $Max | Sort-Object Start)
    }
    return $windows
}

function Find-FxPython {
    <# 找出具有效 PSF 簽章的 python.exe (用於唯讀查詢 SQLite)；不使用 WindowsApps 別名 #>
    if ($script:FX.Options.PythonPath) {
        if (Test-FxFile $script:FX.Options.PythonPath) { return $script:FX.Options.PythonPath }
    }
    $cands = @()
    $cands += @(Get-Command python.exe -All -CommandType Application -ErrorAction SilentlyContinue | ForEach-Object { $_.Source })
    foreach ($root in 'HKCU:\Software\Python\PythonCore', 'HKLM:\Software\Python\PythonCore') {
        foreach ($v in (Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue)) {
            $ip = (Get-ItemProperty -LiteralPath (Join-Path $v.PSPath 'InstallPath') -ErrorAction SilentlyContinue)
            if ($ip -and $ip.ExecutablePath) { $cands += $ip.ExecutablePath }
            elseif ($ip -and $ip.'(default)') { $cands += (Join-Path $ip.'(default)' 'python.exe') }
        }
    }
    foreach ($c in ($cands | Where-Object { $_ } | Select-Object -Unique)) {
        if ($c -match '(?i)\\WindowsApps\\') { continue }
        if (-not (Test-FxFile $c)) { continue }
        $ev = Get-FxFileEvidence $c
        if ($ev.SignatureStatus -eq 'Valid' -and $ev.Publisher -match '(?i)Python Software Foundation') { return $c }
    }
    return $null
}

function Copy-FxLockedFile {
    <# 以共用讀取模式複製 (不鎖定、不修改來源檔)，複本放在本工具 _work 目錄 #>
    param([string]$Source, [string]$Dest)
    $in = [System.IO.File]::Open($Source, 'Open', 'Read', 'ReadWrite, Delete')
    try {
        $out = [System.IO.File]::Create($Dest)
        try { $in.CopyTo($out) } finally { $out.Dispose() }
    } finally { $in.Dispose() }
}

$script:FxBrowserQueryPy = @'
import sqlite3, json, sys, pathlib
db, kind = sys.argv[1], sys.argv[2]
uri = pathlib.Path(db).resolve().as_uri()
try:
    con = sqlite3.connect(uri + '?mode=ro', uri=True)
    con.execute('SELECT 1 FROM sqlite_master LIMIT 1')
except Exception:
    con = sqlite3.connect(uri + '?mode=ro&immutable=1', uri=True)
out = []
if kind == 'chromium':
    cols = {r[1] for r in con.execute('PRAGMA table_info(downloads)')}
    want = ['id','start_time','end_time','target_path','referrer','tab_url','tab_referrer_url','site_url','mime_type','total_bytes','danger_type','state']
    sel = [c for c in want if c in cols]
    chains = {}
    try:
        for i, idx, url in con.execute('SELECT id, chain_index, url FROM downloads_url_chains ORDER BY id, chain_index'):
            chains.setdefault(i, []).append(url)
    except Exception:
        pass
    for r in con.execute('SELECT ' + ','.join(sel) + ' FROM downloads ORDER BY start_time DESC LIMIT 5000'):
        d = dict(zip(sel, r))
        ch = chains.get(d.get('id'), [])
        d['first_url'] = ch[0] if ch else ''
        d['final_url'] = ch[-1] if ch else ''
        out.append(d)
elif kind == 'firefox':
    q = ("SELECT p.url, a.content, a.dateAdded FROM moz_annos a "
         "JOIN moz_anno_attributes n ON n.id = a.anno_attribute_id "
         "JOIN moz_places p ON p.id = a.place_id "
         "WHERE n.name = 'downloads/destinationFileURI' ORDER BY a.dateAdded DESC LIMIT 5000")
    for url, content, added in con.execute(q):
        out.append({'final_url': url, 'target_uri': content, 'date_added': added})
con.close()
sys.stdout.write(json.dumps(out, ensure_ascii=True))
'@

function Get-FxBrowserDownloads {
    param([string]$PhaseId)
    $rows = @()
    $py = Find-FxPython
    if (-not $py) {
        Add-FxSkipped -Phase $PhaseId -Item '瀏覽器下載紀錄 (SQLite)' -Reason '找不到具 Python Software Foundation 有效簽章的 python.exe，無法安全唯讀開啟 SQLite；可用 -PythonPath 指定'
        Add-FxCoverage -Area DownloadSource -Check '瀏覽器下載紀錄' -Status Skipped -Note '無可信任的 SQLite 引擎'
        return @()
    }
    Write-FxLog "使用 Python 唯讀查詢下載資料表：$py (python -I -S，不載入 site-packages)" -Level INFO
    $scriptDir = Join-Path $script:FX.WorkDir 'scripts'
    $dbDir = Join-Path $script:FX.WorkDir 'db'
    $null = New-Item -ItemType Directory -Path $scriptDir, $dbDir -Force
    $pyFile = Join-Path $scriptDir 'query_downloads.py'
    [IO.File]::WriteAllText($pyFile, $script:FxBrowserQueryPy, (New-Object System.Text.UTF8Encoding($false)))

    $targets = @()
    $chromium = @{
        'Chrome' = "$env:LOCALAPPDATA\Google\Chrome\User Data"; 'Edge' = "$env:LOCALAPPDATA\Microsoft\Edge\User Data"
        'Brave' = "$env:LOCALAPPDATA\BraveSoftware\Brave-Browser\User Data"; 'Vivaldi' = "$env:LOCALAPPDATA\Vivaldi\User Data"
        'Chromium' = "$env:LOCALAPPDATA\Chromium\User Data"
    }
    foreach ($b in $chromium.Keys) {
        $root = $chromium[$b]
        if (-not [IO.Directory]::Exists($root)) { continue }
        foreach ($d in (Get-ChildItem -LiteralPath $root -Directory -ErrorAction SilentlyContinue)) {
            $h = Join-Path $d.FullName 'History'
            if (Test-FxFile $h) { $targets += [pscustomobject]@{ Browser = $b; Profile = $d.Name; Db = $h; Kind = 'chromium' } }
        }
    }
    foreach ($op in "$env:APPDATA\Opera Software\Opera Stable", "$env:APPDATA\Opera Software\Opera GX Stable") {
        $h = Join-Path $op 'History'
        if (Test-FxFile $h) { $targets += [pscustomobject]@{ Browser = 'Opera'; Profile = (Split-Path $op -Leaf); Db = $h; Kind = 'chromium' } }
    }
    foreach ($d in (Get-ChildItem -LiteralPath "$env:APPDATA\Mozilla\Firefox\Profiles" -Directory -ErrorAction SilentlyContinue)) {
        $h = Join-Path $d.FullName 'places.sqlite'
        if (Test-FxFile $h) { $targets += [pscustomobject]@{ Browser = 'Firefox'; Profile = $d.Name; Db = $h; Kind = 'firefox' } }
    }

    $n = 0
    foreach ($t in $targets) {
        $n++
        $copyDir = Join-Path $dbDir ("{0}" -f $n)
        $null = New-Item -ItemType Directory -Path $copyDir -Force
        $copy = Join-Path $copyDir 'db.sqlite'
        try {
            Copy-FxLockedFile -Source $t.Db -Dest $copy
            foreach ($sfx in '-wal', '-journal') { if (Test-FxFile ($t.Db + $sfx)) { Copy-FxLockedFile -Source ($t.Db + $sfx) -Dest ($copy + $sfx) } }
            Write-FxAudit "QUERY 唯讀查詢下載資料表 (複本)：$($t.Browser)/$($t.Profile)"
            $json = & $py -I -S $pyFile $copy $t.Kind 2>$null
            if ($LASTEXITCODE -ne 0 -or -not $json) { throw "Python 查詢失敗 (exit $LASTEXITCODE)" }
            $items = @(($json | Out-String | ConvertFrom-Json) | ForEach-Object { $_ })
            foreach ($it in $items) {
                if ($t.Kind -eq 'chromium') {
                    $time = ''
                    try { if ([int64]$it.start_time -gt 0) { $time = Format-FxTime ([DateTime]::FromFileTimeUtc([int64]$it.start_time * 10).ToLocalTime()) } } catch { }
                    $src = if ($it.final_url) { $it.final_url } elseif ($it.tab_url) { $it.tab_url } else { $it.site_url }
                    $target = [string]$it.target_path
                    $rows += [pscustomobject]@{
                        Browser = $t.Browser; Profile = $t.Profile; DownloadTime = $time
                        FileName = [IO.Path]::GetFileName($target); TargetPath = $target
                        SourceUrl = Get-FxSanitizedUrl $src; SourceDomain = Get-FxUrlHost $src
                        FirstUrlDomain = Get-FxUrlHost ([string]$it.first_url)
                        ReferrerUrl = Get-FxSanitizedUrl ([string]$it.referrer); TabUrl = Get-FxSanitizedUrl ([string]$it.tab_url)
                        MimeType = [string]$it.mime_type; Bytes = $it.total_bytes; DangerType = $it.danger_type
                        TargetExists = (Test-FxFile $target)
                    }
                } else {
                    $time = ''
                    try { $time = Format-FxTime ([DateTimeOffset]::FromUnixTimeMilliseconds([int64]($it.date_added / 1000)).LocalDateTime) } catch { }
                    $target = ''
                    try { $target = ([Uri]$it.target_uri).LocalPath } catch { }
                    $rows += [pscustomobject]@{
                        Browser = 'Firefox'; Profile = $t.Profile; DownloadTime = $time
                        FileName = [IO.Path]::GetFileName($target); TargetPath = $target
                        SourceUrl = Get-FxSanitizedUrl $it.final_url; SourceDomain = Get-FxUrlHost $it.final_url; FirstUrlDomain = ''
                        ReferrerUrl = ''; TabUrl = ''; MimeType = ''; Bytes = ''; DangerType = ''; TargetExists = (Test-FxFile $target)
                    }
                }
            }
            Write-FxLog ("{0}/{1}：{2} 筆下載紀錄" -f $t.Browser, $t.Profile, $items.Count) -Level OK
        } catch {
            Add-FxSkipped -Phase $PhaseId -Item ("瀏覽器下載紀錄 {0}/{1}" -f $t.Browser, $t.Profile) -Reason "無法安全唯讀開啟：$($_.Exception.Message)"
        } finally {
            # 刪除本工具建立的資料庫複本 (含瀏覽紀錄，不保留)
            Remove-Item -LiteralPath $copyDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
    Remove-Item -LiteralPath $pyFile -Force -ErrorAction SilentlyContinue
    if ($targets.Count -gt 0) { Add-FxCoverage -Area DownloadSource -Check '瀏覽器下載紀錄' -Status Done -Note ("{0} 個瀏覽器設定檔" -f $targets.Count) }
    else { Add-FxCoverage -Area DownloadSource -Check '瀏覽器下載紀錄' -Status NotApplicable -Note '未找到瀏覽器下載資料庫' }
    return $rows
}

function Invoke-FxPhase3 {
    $PhaseId = 'P3'
    Write-FxLog '第三階段：時間軸與下載來源' -Level PHASE
    $execExt = '(?i)\.(exe|dll|scr|msi|msix|appx|bat|cmd|ps1|vbs|vbe|js|jse|hta|wsf|lnk|jar|iso|img|vhd|vhdx|zip|rar|7z|cab|py)$'

    Invoke-FxStep $PhaseId '以可疑檔案時間為中心 (±30 分鐘) 搜尋同時段檔案活動' {
        $windows = @(Get-FxAnchorWindows -Minutes 30)
        $script:FX.Data['P3_Windows'] = $windows
        if ($windows.Count -eq 0) {
            Write-FxLog '沒有中/高風險錨點，略過時間窗搜尋；改用近期安裝與下載紀錄建立時間軸' -Level INFO
            Add-FxCoverage -Area DownloadSource -Check '±30 分鐘時間窗搜尋' -Status NotApplicable -Note '無中高風險錨點'
            return
        }
        Write-FxLog ("時間窗 {0} 個" -f $windows.Count) -Level INFO
        $scoop = if ($env:SCOOP) { $env:SCOOP } else { Join-Path $env:USERPROFILE 'scoop' }
        $dirs = @(
            @{ P = (Join-Path $env:USERPROFILE '.claude'); D = 3 }, @{ P = $env:APPDATA; D = 3 }, @{ P = $env:LOCALAPPDATA; D = 3 },
            @{ P = $env:ProgramData; D = 2 }, @{ P = $env:ProgramFiles; D = 2 }, @{ P = ${env:ProgramFiles(x86)}; D = 2 },
            @{ P = (Join-Path $env:SystemDrive 'Users\Public'); D = 3 }, @{ P = (Join-Path $env:SystemRoot 'Temp'); D = 2 },
            @{ P = [IO.Path]::GetTempPath(); D = 3 }, @{ P = (Join-Path $env:USERPROFILE 'Downloads'); D = 2 },
            @{ P = (Join-Path $env:APPDATA 'npm'); D = 3 }, @{ P = (Join-Path $env:ProgramFiles 'nodejs'); D = 2 },
            @{ P = (Join-Path $env:APPDATA 'Python'); D = 4 }, @{ P = (Join-Path $env:LOCALAPPDATA 'Programs\Python'); D = 4 },
            @{ P = (Join-Path $env:APPDATA 'uv'); D = 3 }, @{ P = (Join-Path $env:LOCALAPPDATA 'uv'); D = 2 }, @{ P = (Join-Path $env:USERPROFILE '.local\bin'); D = 1 },
            @{ P = (Join-Path $scoop 'apps'); D = 2 }, @{ P = (Join-Path $env:ProgramData 'chocolatey\lib'); D = 1 },
            @{ P = (Join-Path $env:LOCALAPPDATA 'Microsoft\WinGet\Packages'); D = 2 }, @{ P = (Join-Path $env:USERPROFILE '.cache'); D = 2 },
            @{ P = (Join-Path $env:USERPROFILE '.config'); D = 2 }
        )
        $rows = New-Object System.Collections.Generic.List[object]
        $seen = @{}
        foreach ($d in $dirs) {
            if (-not $d.P -or -not [IO.Directory]::Exists($d.P)) { continue }
            $ents = Get-FxDirectoryEntries -Root $d.P -MaxDepth $d.D -MaxEntries 150000 -ExcludeDirNames @('Cache', 'Code Cache', 'GPUCache', 'Service Worker', 'IndexedDB', 'CacheStorage', 'INetCache')
            foreach ($en in $ents) {
                $k = $en.FullName.ToLowerInvariant()
                if ($seen.ContainsKey($k)) { continue }
                foreach ($w in $windows) {
                    $hitC = $en.CreationTime -ge $w.Start -and $en.CreationTime -le $w.End
                    $hitM = $en.LastWriteTime -ge $w.Start -and $en.LastWriteTime -le $w.End
                    if ($hitC -or $hitM) {
                        $seen[$k] = $true
                        $isDir = ($en.Attributes -band [IO.FileAttributes]::Directory) -ne 0
                        $rows.Add([pscustomobject]@{
                            Time = Format-FxTime $(if ($hitC) { $en.CreationTime } else { $en.LastWriteTime })
                            Event = if ($hitC) { '建立' } else { '修改' }
                            Path = $en.FullName; IsDirectory = $isDir
                            IsExecutable = (-not $isDir -and $en.Name -match $execExt)
                            Created = Format-FxTime $en.CreationTime; Modified = Format-FxTime $en.LastWriteTime
                            Window = ('{0} ~ {1}' -f (Format-FxTime $w.Start), (Format-FxTime $w.End)); Anchors = ($w.Anchors -join ',')
                        })
                        break
                    }
                }
                if ($rows.Count -ge 5000) { break }
            }
        }
        $sorted = @($rows | Sort-Object Time)
        Save-FxData 'P3_WindowActivity' $sorted
        Write-FxLog ("時間窗內檔案活動：{0} 筆 (其中執行檔/腳本 {1} 筆)" -f $sorted.Count, @($sorted | Where-Object IsExecutable).Count) -Level OK
        Add-FxCoverage -Area DownloadSource -Check '±30 分鐘時間窗搜尋' -Status Done
    }

    Invoke-FxStep $PhaseId '已安裝程式 (Uninstall 登錄) 與近期安裝' {
        $rows = @()
        foreach ($root in 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall', 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall') {
            foreach ($k in (Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue)) {
                $p = Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction SilentlyContinue
                if (-not $p -or -not $p.DisplayName) { continue }
                $idate = $null
                if ($p.InstallDate -match '^\d{8}$') { try { $idate = [datetime]::ParseExact($p.InstallDate, 'yyyyMMdd', $null) } catch { } }
                $rows += [pscustomobject]@{
                    Hive = $root.Substring(0, 4); DisplayName = $p.DisplayName; Publisher = $p.Publisher; Version = $p.DisplayVersion
                    InstallDate = if ($idate) { $idate.ToString('yyyy-MM-dd') } else { '' }
                    Recent = [bool]($idate -and $idate -ge $script:FX.Since.Date)
                    InstallLocation = $p.InstallLocation; InstallSource = $p.InstallSource
                    PerUser = ($root -like 'HKCU*')
                }
            }
        }
        Save-FxData 'P3_InstalledPrograms' ($rows | Sort-Object InstallDate -Descending)
        Write-FxLog ("已安裝程式 {0} 個，近 {1} 天安裝 {2} 個" -f $rows.Count, $script:FX.DaysBack, @($rows | Where-Object Recent).Count) -Level OK
        Add-FxCoverage -Area DownloadSource -Check '已安裝程式清單' -Status Done
    }

    Invoke-FxStep $PhaseId 'MSI 安裝事件 (Application Log / MsiInstaller)' {
        $rows = @()
        try {
            $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'MsiInstaller'; StartTime = $script:FX.Since } -MaxEvents $script:FX.MaxEvents -ErrorAction Stop)
            foreach ($e in $ev) {
                if ($e.Id -notin 1033, 1034, 11707, 11724, 11708) { continue }
                $rows += [pscustomobject]@{ Time = Format-FxTime $e.TimeCreated; EventId = $e.Id; Message = (Protect-FxText $e.Message 250) }
            }
        } catch {
            if ($_.Exception.Message -notmatch 'No events') { Add-FxError -Phase $PhaseId -Item 'MsiInstaller' -Message $_.Exception.Message }
        }
        Save-FxData 'P3_MsiEvents' $rows
        Write-FxLog ("MSI 安裝事件：{0} 筆" -f $rows.Count) -Level OK
    }

    Invoke-FxStep $PhaseId '套件管理員安裝紀錄 (winget / Scoop / Chocolatey)' {
        $rows = @()
        $diag = Join-Path $env:LOCALAPPDATA 'Packages\Microsoft.DesktopAppInstaller_8wekyb3d8bbwe\LocalState\DiagOutputDir'
        foreach ($log in (Get-ChildItem -LiteralPath $diag -Filter '*.log' -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $script:FX.Since })) {
            $ids = @()
            try {
                foreach ($line in (Get-Content -LiteralPath $log.FullName -ErrorAction Stop)) {
                    if ($line -match '(?i)(install|found)' -and $line -match '\[([A-Za-z0-9][\w\-]*\.[\w\.\-]+)\]') { $ids += $Matches[1] }
                }
            } catch { }
            $rows += [pscustomobject]@{ Source = 'winget'; Name = $log.Name; Time = Format-FxTime $log.LastWriteTime; Detail = (($ids | Select-Object -Unique) -join ', ') }
        }
        $scoop = if ($env:SCOOP) { $env:SCOOP } else { Join-Path $env:USERPROFILE 'scoop' }
        foreach ($a in (Get-ChildItem -LiteralPath (Join-Path $scoop 'apps') -Directory -ErrorAction SilentlyContinue)) {
            $rows += [pscustomobject]@{ Source = 'scoop'; Name = $a.Name; Time = Format-FxTime $a.LastWriteTime; Detail = ('建立 ' + (Format-FxTime $a.CreationTime)) }
        }
        foreach ($a in (Get-ChildItem -LiteralPath (Join-Path $env:ProgramData 'chocolatey\lib') -Directory -ErrorAction SilentlyContinue)) {
            $rows += [pscustomobject]@{ Source = 'chocolatey'; Name = $a.Name; Time = Format-FxTime $a.LastWriteTime; Detail = ('建立 ' + (Format-FxTime $a.CreationTime)) }
        }
        foreach ($a in (Get-ChildItem -LiteralPath (Join-Path $env:LOCALAPPDATA 'Microsoft\WinGet\Packages') -Directory -ErrorAction SilentlyContinue)) {
            $rows += [pscustomobject]@{ Source = 'winget-portable'; Name = $a.Name; Time = Format-FxTime $a.LastWriteTime; Detail = ('建立 ' + (Format-FxTime $a.CreationTime)) }
        }
        Save-FxData 'P3_PackageManagers' ($rows | Sort-Object Time -Descending)
        Write-FxLog ("套件管理員紀錄：{0} 筆" -f $rows.Count) -Level OK
    }

    Invoke-FxStep $PhaseId 'Mark-of-the-Web (Zone.Identifier) 與 Attachment Manager' {
        $rows = @()
        $att = Get-ItemProperty -LiteralPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\Attachments' -ErrorAction SilentlyContinue
        if ($att -and $att.SaveZoneInformation -eq 1) {
            $null = Add-FxFinding -Phase $PhaseId -Category 'Defense Evasion' -Title 'Attachment Manager 已停用 Zone 資訊 (MOTW)' -Path 'HKCU\...\Policies\Attachments\SaveZoneInformation=1' -Score 35 `
                -Reasons @('下載檔案將不再標記 Mark-of-the-Web，SmartScreen 與 Office 保護檢視失效') -Source 'Registry' `
                -RemediationCommand "Remove-ItemProperty -LiteralPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\Attachments' -Name 'SaveZoneInformation'"
        }
        $dl = Join-Path $env:USERPROFILE 'Downloads'
        $files = Get-FxDirectoryEntries -Root $dl -MaxDepth 2 -FilesOnly -MaxEntries 20000
        foreach ($f in $files) {
            $z = Get-FxZoneInfo $f.FullName
            if (-not $z.ZoneId -and $f.Name -notmatch $execExt) { continue }
            $rows += [pscustomobject]@{
                Path = $f.FullName; FileName = $f.Name; Created = Format-FxTime $f.CreationTime; Modified = Format-FxTime $f.LastWriteTime; Size = $f.Length
                ZoneId = $z.ZoneId; HostUrl = $z.HostUrl; HostDomain = $z.HostDomain; ReferrerUrl = $z.ReferrerUrl
                IsExecutable = ($f.Name -match $execExt); HasMotw = [bool]$z.ZoneId
            }
        }
        # 可疑 Finding 的檔案也補查 MOTW
        foreach ($fd in $script:FX.Findings) {
            if (-not $fd.Path -or -not (Test-FxFile $fd.Path)) { continue }
            if ($rows.Path -contains $fd.Path) { continue }
            $z = Get-FxZoneInfo $fd.Path
            if ($z.ZoneId) {
                $rows += [pscustomobject]@{ Path = $fd.Path; FileName = [IO.Path]::GetFileName($fd.Path); Created = $fd.Created; Modified = $fd.Modified; Size = ''
                    ZoneId = $z.ZoneId; HostUrl = $z.HostUrl; HostDomain = $z.HostDomain; ReferrerUrl = $z.ReferrerUrl; IsExecutable = $true; HasMotw = $true }
            }
        }
        $sorted = @($rows | Sort-Object Created -Descending)
        Save-FxData 'P3_MOTW' $sorted
        foreach ($r in $sorted) {
            if (-not $r.IsExecutable -or -not $r.HostDomain) { continue }
            $ct = Get-FxCommandLineTraits ('irm ' + 'https://' + $r.HostDomain + '/')
            $sc = 0; $why = @()
            foreach ($pat in $script:FX.Indicators.suspiciousDomainPatterns) { if ($r.HostDomain -match $pat -or $r.HostUrl -match $pat) { $sc += 35; $why += "下載來源為檔案分享/匿名服務：$($r.HostDomain)"; break } }
            foreach ($tld in $script:FX.Indicators.suspiciousTlds) { if ($r.HostDomain.EndsWith($tld)) { $sc += 25; $why += "下載來源為高風險頂級網域：$($r.HostDomain)"; break } }
            if ($r.HostDomain -match '^\d{1,3}(\.\d{1,3}){3}$' -and -not (Test-FxPrivateIp $r.HostDomain)) { $sc += 30; $why += '下載來源為 IP 位址' }
            if ($sc -ge 25) {
                $ev = Get-FxFileEvidence $r.Path
                $null = Add-FxFinding -Phase $PhaseId -Category 'Download Source' -Title "可疑來源下載的執行檔：$($r.FileName)" -Path $r.Path -Score $sc -Reasons $why -Evidence $ev -Source 'Zone.Identifier' `
                    -Recommendation '確認是否為您主動下載；來源網域非官方發布站時，請勿執行並以 Defender 掃描。' `
                    -RemediationCommand ("Start-MpScan -ScanType CustomScan -ScanPath '{0}'" -f $r.Path)
            }
        }
        Write-FxLog ("Downloads 檔案 MOTW 紀錄：{0} 筆" -f $sorted.Count) -Level OK
        Add-FxCoverage -Area DownloadSource -Check 'Zone.Identifier / MOTW' -Status Done
    }

    Invoke-FxStep $PhaseId '瀏覽器下載紀錄 (僅 downloads 相關資料表)' {
        if ($script:FX.Options.NoBrowserHistory) {
            Add-FxSkipped -Phase $PhaseId -Item '瀏覽器下載紀錄' -Reason '使用者指定 -NoBrowserHistory'
            Add-FxCoverage -Area DownloadSource -Check '瀏覽器下載紀錄' -Status Skipped -Note '使用者略過'
            return
        }
        $rows = @(Get-FxBrowserDownloads -P $PhaseId)
        $sorted = @($rows | Sort-Object DownloadTime -Descending)
        Save-FxData 'P3_BrowserDownloads' $sorted
        $seenTargets = @{}
        foreach ($r in $sorted) {
            if ($r.FileName -notmatch $execExt) { continue }
            # 只針對回溯期間內的下載，或檔案仍存在於磁碟者產生 Finding (完整歷史保留在 data\P3_BrowserDownloads.csv)
            $dlTime = $null
            try { if ($r.DownloadTime) { $dlTime = [datetime]::ParseExact($r.DownloadTime, 'yyyy-MM-dd HH:mm:ss', $null) } } catch { }
            if (-not $r.TargetExists -and -not ($dlTime -and $dlTime -ge $script:FX.Since)) { continue }
            $tk = ([string]$r.TargetPath).ToLowerInvariant()
            if ($seenTargets.ContainsKey($tk)) { continue }   # 同一目標檔多次下載只報一次
            $seenTargets[$tk] = $true
            $sc = 0; $why = @()
            $dom = [string]$r.SourceDomain
            foreach ($pat in $script:FX.Indicators.suspiciousDomainPatterns) { if ($dom -match $pat -or $r.SourceUrl -match $pat) { $sc += 35; $why += "來源為檔案分享/匿名服務：$dom"; break } }
            foreach ($tld in $script:FX.Indicators.suspiciousTlds) { if ($dom.EndsWith($tld)) { $sc += 25; $why += "來源為高風險頂級網域：$dom"; break } }
            if ($dom -match '^\d{1,3}(\.\d{1,3}){3}$' -and -not (Test-FxPrivateIp $dom)) { $sc += 30; $why += '來源為 IP 位址' }
            if ($r.DangerType -and [int]$r.DangerType -notin 0, 4, 6, 7) { $sc += 20; $why += "瀏覽器標記為危險下載 (danger_type=$($r.DangerType))" }
            if ($sc -ge 25) {
                $ev = if ($r.TargetExists) { Get-FxFileEvidence $r.TargetPath } else { $null }
                $null = Add-FxFinding -Phase $PhaseId -Category 'Download Source' -Title ("可疑下載：{0} ({1})" -f $r.FileName, $r.Browser) -Path $r.TargetPath -Score $sc -Reasons $why -Evidence $ev -Source 'Browser Downloads' `
                    -Recommendation '確認是否為您主動下載；若曾執行，請將下載時間納入時間軸並檢查同時段持久化項目。' -Extra @{ DownloadTime = $r.DownloadTime; SourceUrl = $r.SourceUrl }
            }
        }
    }

    Write-FxPhaseSummary -Phase $PhaseId -Title '第三階段 時間軸與下載來源' -NotChecked @(
        'Prefetch / Amcache / ShimCache (需系統管理員權限或離線解析工具，未納入以維持唯讀)',
        '瀏覽器 Cookies / Login Data (依規定禁止讀取)'
    )
}
