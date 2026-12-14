# =====================================================================
#  LnkParser.ps1 - 純位元組解析 (不使用 COM / Shell，不開啟捷徑目標)
#    Read-FxLnk                : MS-SHLLINK 捷徑 (.lnk)
#    Read-FxCompoundFile       : OLE Compound File (AutomaticDestinations-ms)
#    Read-FxDestList           : Jump List DestList 串流 (Win7 v1 / Win10 v3-4)
#    Read-FxCustomDestinations : CustomDestinations-ms (串接的 LNK)
#    Read-FxFileBytesShared    : 以共用讀取模式讀取檔案 (Explorer 開啟中的檔案也可讀)
# =====================================================================

function Read-FxFileBytesShared {
    param([string]$Path, [int]$MaxBytes = 20MB)
    $fs = [IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite, Delete')
    try {
        if ($fs.Length -gt $MaxBytes) { throw "檔案過大 ($($fs.Length) bytes)" }
        $buf = New-Object byte[] ([int]$fs.Length)
        $read = 0
        while ($read -lt $buf.Length) { $n = $fs.Read($buf, $read, $buf.Length - $read); if ($n -le 0) { break }; $read += $n }
        return , $buf
    } finally { $fs.Dispose() }
}

function Get-FxZString {
    <# 讀取以 NUL 結尾的字串 (ANSI 或 UTF-16LE)，有邊界檢查 #>
    param([byte[]]$B, [int]$Offset, [switch]$Unicode, [int]$Max = 1024)
    if ($null -eq $B -or $Offset -lt 0 -or $Offset -ge $B.Length) { return '' }
    $i = $Offset
    if ($Unicode) {
        $lim = [Math]::Min($B.Length - 1, $Offset + $Max * 2)
        while ($i -lt $lim -and ($B[$i] -ne 0 -or $B[$i + 1] -ne 0)) { $i += 2 }
        return [Text.Encoding]::Unicode.GetString($B, $Offset, $i - $Offset)
    }
    $lim = [Math]::Min($B.Length, $Offset + $Max)
    while ($i -lt $lim -and $B[$i] -ne 0) { $i++ }
    return [Text.Encoding]::Default.GetString($B, $Offset, $i - $Offset)
}

function ConvertFrom-FxFileTimeBytes {
    param([byte[]]$B, [int]$Offset)
    if ($Offset + 8 -gt $B.Length) { return $null }
    $v = [BitConverter]::ToInt64($B, $Offset)
    if ($v -le 0) { return $null }
    try { return [DateTime]::FromFileTime($v) } catch { return $null }
}

function ConvertFrom-FxIdList {
    <# LinkTargetIDList -> 路徑 (只處理磁碟機、已知資料夾與檔案項目；無法還原時回傳空字串) #>
    param([byte[]]$B, [int]$Offset, [int]$Size)
    $parts = New-Object System.Collections.Generic.List[string]
    $p = $Offset; $end = [Math]::Min($B.Length, $Offset + $Size)
    $special = @{ '59031A47-3F72-44A7-89C5-5595FE6B30EE' = $env:USERPROFILE }
    $kf = $null
    if (Get-Command Get-FxKnownFolderMap -ErrorAction SilentlyContinue) { $kf = Get-FxKnownFolderMap }
    while ($p + 2 -le $end) {
        $len = [BitConverter]::ToUInt16($B, $p)
        if ($len -lt 3 -or ($p + $len) -gt $end) { break }
        $type = $B[$p + 2]
        if ($type -eq 0x1F -and $len -ge 20) {
            $gb = New-Object byte[] 16; [Array]::Copy($B, $p + 4, $gb, 0, 16)
            $g = ([Guid]::new($gb)).ToString().ToUpperInvariant()
            $mapped = $null
            if ($special.ContainsKey($g)) { $mapped = $special[$g] } elseif ($kf -and $kf.ContainsKey($g)) { $mapped = $kf[$g] }
            if ($mapped) { $parts.Clear(); $parts.Add($mapped.TrimEnd('\')) }
        } elseif (($type -band 0x70) -eq 0x20) {
            $d = Get-FxZString $B ($p + 3) -Max 4
            if ($d -match '^[A-Za-z]:') { $parts.Clear(); $parts.Add($d.Substring(0, 2)) }
        } elseif (($type -band 0x70) -eq 0x30) {
            $name = ''
            for ($i = $p + 4; $i -le $p + $len - 8; $i++) {
                if ($B[$i] -eq 0x04 -and $B[$i + 1] -eq 0x00 -and $B[$i + 2] -eq 0xEF -and $B[$i + 3] -eq 0xBE) {
                    $bs = $i - 4
                    $ver = [BitConverter]::ToUInt16($B, $bs + 2)
                    $o = $bs + 18
                    if ($ver -ge 7) { $o += 18 }
                    if ($ver -ge 3) { $o += 2 }
                    if ($ver -ge 9) { $o += 4 }
                    if ($ver -ge 8) { $o += 4 }
                    if ($o -lt $p + $len) { $name = Get-FxZString $B $o -Unicode -Max 260 }
                    break
                }
            }
            if (-not $name) { $name = Get-FxZString $B ($p + 14) -Max 260 }
            if ($name) { $parts.Add($name) }
        }
        $p += $len
    }
    if ($parts.Count -eq 0 -or $parts[0] -notmatch '^([A-Za-z]:|\\\\)') { return '' }
    return ($parts -join '\')
}

function Read-FxLnk {
    <# 解析 Shell Link 二進位。回傳 pscustomobject (Valid=$false 表示不是有效 LNK) #>
    param([byte[]]$B, [int]$Offset = 0, [int]$Length = -1)
    $r = [ordered]@{
        Valid = $false; Target = ''; Arguments = ''; WorkingDir = ''; Description = ''; RelativePath = ''; IconLocation = ''
        TargetCreated = $null; TargetAccessed = $null; TargetModified = $null; TargetSize = 0
        DriveType = ''; DriveSerial = ''; NetworkPath = ''; MachineId = ''; EndOffset = 0
    }
    if ($null -eq $B) { return [pscustomobject]$r }
    if ($Length -lt 0) { $Length = $B.Length - $Offset }
    $end = [Math]::Min($B.Length, $Offset + $Length)
    if ($end - $Offset -lt 0x4C) { return [pscustomobject]$r }
    try {
        if ([BitConverter]::ToUInt32($B, $Offset) -ne 0x4C -or $B[$Offset + 4] -ne 0x01 -or $B[$Offset + 5] -ne 0x14 -or $B[$Offset + 6] -ne 0x02) { return [pscustomobject]$r }
        $flags = [BitConverter]::ToUInt32($B, $Offset + 0x14)
        $r.TargetCreated = ConvertFrom-FxFileTimeBytes $B ($Offset + 0x1C)
        $r.TargetAccessed = ConvertFrom-FxFileTimeBytes $B ($Offset + 0x24)
        $r.TargetModified = ConvertFrom-FxFileTimeBytes $B ($Offset + 0x2C)
        $r.TargetSize = [BitConverter]::ToUInt32($B, $Offset + 0x34)
        $p = $Offset + 0x4C
        $idPath = ''; $liPath = ''; $envPath = ''
        if ($flags -band 0x1) {
            $idSize = [BitConverter]::ToUInt16($B, $p)
            $idPath = ConvertFrom-FxIdList $B ($p + 2) $idSize
            $p += 2 + $idSize
        }
        if (($flags -band 0x2) -and $p + 28 -le $end) {
            $liSize = [int][BitConverter]::ToUInt32($B, $p)
            $liHdr = [BitConverter]::ToUInt32($B, $p + 4)
            $liFlags = [BitConverter]::ToUInt32($B, $p + 8)
            $volOff = [int][BitConverter]::ToUInt32($B, $p + 12)
            $lbpOff = [int][BitConverter]::ToUInt32($B, $p + 16)
            $cnrlOff = [int][BitConverter]::ToUInt32($B, $p + 20)
            $cpsOff = [int][BitConverter]::ToUInt32($B, $p + 24)
            $lbpU = 0; $cpsU = 0
            if ($liHdr -ge 0x24) { $lbpU = [int][BitConverter]::ToUInt32($B, $p + 28); $cpsU = [int][BitConverter]::ToUInt32($B, $p + 32) }
            $suffix = if ($cpsU) { Get-FxZString $B ($p + $cpsU) -Unicode } elseif ($cpsOff) { Get-FxZString $B ($p + $cpsOff) } else { '' }
            if ($liFlags -band 1) {
                $base = if ($lbpU) { Get-FxZString $B ($p + $lbpU) -Unicode } else { Get-FxZString $B ($p + $lbpOff) }
                $vp = $p + $volOff
                if ($vp + 12 -le $end) {
                    $dt = [BitConverter]::ToUInt32($B, $vp + 4)
                    $r.DriveType = switch ($dt) { 2 { 'Removable' } 3 { 'Fixed' } 4 { 'Network' } 5 { 'CD-ROM' } 6 { 'RAM' } default { "Type$dt" } }
                    $r.DriveSerial = ('{0:X8}' -f [BitConverter]::ToUInt32($B, $vp + 8))
                }
                $liPath = $base + $suffix
            }
            if (($liFlags -band 2) -and $cnrlOff) {
                $cp = $p + $cnrlOff
                $nnOff = [int][BitConverter]::ToUInt32($B, $cp + 8)
                $net = if ($nnOff -gt 0x14) { Get-FxZString $B ($cp + [int][BitConverter]::ToUInt32($B, $cp + 20)) -Unicode } else { Get-FxZString $B ($cp + $nnOff) }
                $r.NetworkPath = if ($suffix) { $net.TrimEnd('\') + '\' + $suffix } else { $net }
                if (-not $liPath) { $liPath = $r.NetworkPath }
            }
            if ($liSize -gt 0) { $p += $liSize }
        }
        $unicode = ($flags -band 0x80) -ne 0
        foreach ($pair in @(@(0x4, 'Description'), @(0x8, 'RelativePath'), @(0x10, 'WorkingDir'), @(0x20, 'Arguments'), @(0x40, 'IconLocation'))) {
            if (-not ($flags -band $pair[0])) { continue }
            if ($p + 2 -gt $end) { break }
            $cnt = [BitConverter]::ToUInt16($B, $p); $p += 2
            $nb = if ($unicode) { $cnt * 2 } else { $cnt }
            if ($p + $nb -gt $end) { break }
            $r[$pair[1]] = if ($unicode) { [Text.Encoding]::Unicode.GetString($B, $p, $nb) } else { [Text.Encoding]::Default.GetString($B, $p, $nb) }
            $p += $nb
        }
        while ($p + 4 -le $end) {
            $bsz = [int][BitConverter]::ToUInt32($B, $p)
            if ($bsz -lt 4) { $p += 4; break }
            if ($p + 8 -le $end) {
                $sig = [BitConverter]::ToInt32($B, $p + 4)   # 與 0xA000000x (PowerShell 視為 Int32) 比較
                if ($sig -eq 0xA0000003 -and $bsz -ge 0x60 -and $p + 32 -le $end) { $r.MachineId = (Get-FxZString $B ($p + 16) -Max 16) }
                elseif ($sig -eq 0xA0000001 -and $bsz -ge 0x314) {
                    $envPath = Get-FxZString $B ($p + 268) -Unicode -Max 260
                    if (-not $envPath) { $envPath = Get-FxZString $B ($p + 8) -Max 260 }
                }
            }
            $p += $bsz
        }
        $r.EndOffset = [Math]::Min($p, $end)
        $t = if ($liPath) { $liPath } elseif ($idPath) { $idPath } elseif ($envPath) { [Environment]::ExpandEnvironmentVariables($envPath) } else { '' }
        $r.Target = $t
        $r.Valid = $true
    } catch { }
    return [pscustomobject]$r
}

function Read-FxCompoundFile {
    <# 讀取 OLE Compound File，回傳 @{ 串流名稱 = byte[] } (只讀根目錄下的串流) #>
    param([byte[]]$B)
    $streams = @{}
    if ($null -eq $B -or $B.Length -lt 512) { return $streams }
    $magic = [byte[]](0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1)
    for ($i = 0; $i -lt 8; $i++) { if ($B[$i] -ne $magic[$i]) { return $streams } }
    $ss = 1 -shl [BitConverter]::ToUInt16($B, 0x1E)
    $mss = 1 -shl [BitConverter]::ToUInt16($B, 0x20)
    $dirStart = [BitConverter]::ToUInt32($B, 0x30)
    $cutoff = [BitConverter]::ToUInt32($B, 0x38)
    $miniFatStart = [BitConverter]::ToUInt32($B, 0x3C)
    $difStart = [BitConverter]::ToUInt32($B, 0x44)
    $nDif = [BitConverter]::ToUInt32($B, 0x48)
    $END = [uint32]4294967290   # 0xFFFFFFFA 以上為特殊值
    $perSec = [int]($ss / 4)

    $fatSecs = New-Object System.Collections.Generic.List[uint32]
    for ($i = 0; $i -lt 109; $i++) { $v = [BitConverter]::ToUInt32($B, 0x4C + 4 * $i); if ($v -lt $END) { $fatSecs.Add($v) } }
    $d = $difStart; $g = 0
    while ($d -lt $END -and $g -le $nDif) {
        $o = ([int64]$d + 1) * $ss
        if ($o + $ss -gt $B.Length) { break }
        for ($k = 0; $k -lt $perSec - 1; $k++) { $v = [BitConverter]::ToUInt32($B, [int]($o + 4 * $k)); if ($v -lt $END) { $fatSecs.Add($v) } }
        $d = [BitConverter]::ToUInt32($B, [int]($o + $ss - 4)); $g++
    }
    $fat = New-Object System.Collections.Generic.List[uint32]
    foreach ($fs in $fatSecs) {
        $o = ([int64]$fs + 1) * $ss
        if ($o + $ss -gt $B.Length) { continue }
        for ($k = 0; $k -lt $perSec; $k++) { $fat.Add([BitConverter]::ToUInt32($B, [int]($o + 4 * $k))) }
    }
    $readChain = {
        param([uint32]$Start, $Table, [byte[]]$Src, [int]$Unit, [int]$HeaderUnits, [int64]$Size)
        $ms = New-Object IO.MemoryStream
        $s = $Start; $guard = 0
        while ($s -lt $END -and $s -lt $Table.Count -and $guard -lt 200000) {
            $o = ([int64]$s + $HeaderUnits) * $Unit
            if ($o -ge $Src.Length) { break }
            $n = [int][Math]::Min($Unit, $Src.Length - $o)
            $ms.Write($Src, [int]$o, $n)
            if ($Size -ge 0 -and $ms.Length -ge $Size) { break }
            $s = $Table[[int]$s]; $guard++
        }
        $arr = $ms.ToArray()
        if ($Size -ge 0 -and $arr.Length -gt $Size) { $t = New-Object byte[] ([int]$Size); [Array]::Copy($arr, $t, [int]$Size); $arr = $t }
        return , $arr
    }
    $dir = & $readChain $dirStart $fat $B $ss 1 -1
    $entries = @()
    for ($o = 0; $o + 128 -le $dir.Length; $o += 128) {
        $nl = [BitConverter]::ToUInt16($dir, $o + 64)
        $type = $dir[$o + 66]
        if ($type -eq 0) { continue }
        $name = if ($nl -ge 2) { [Text.Encoding]::Unicode.GetString($dir, $o, [Math]::Min(64, $nl) - 2) } else { '' }
        $entries += [pscustomobject]@{ Name = $name; Type = $type; Start = [BitConverter]::ToUInt32($dir, $o + 116); Size = [int64][BitConverter]::ToUInt32($dir, $o + 120) }
    }
    $root = @($entries | Where-Object { $_.Type -eq 5 } | Select-Object -First 1)
    $miniStream = New-Object byte[] 0
    $miniFat = New-Object System.Collections.Generic.List[uint32]
    if ($root.Count -and $root[0].Size -gt 0) { $miniStream = & $readChain $root[0].Start $fat $B $ss 1 $root[0].Size }
    if ($miniFatStart -lt $END) {
        $mf = & $readChain $miniFatStart $fat $B $ss 1 -1
        for ($k = 0; $k + 4 -le $mf.Length; $k += 4) { $miniFat.Add([BitConverter]::ToUInt32($mf, $k)) }
    }
    foreach ($e in @($entries | Where-Object { $_.Type -eq 2 })) {
        if ($e.Size -lt $cutoff) { $streams[$e.Name] = & $readChain $e.Start $miniFat $miniStream $mss 0 $e.Size }
        else { $streams[$e.Name] = & $readChain $e.Start $fat $B $ss 1 $e.Size }
    }
    return $streams
}

function Read-FxDestList {
    <# 解析 DestList 串流；Win10 (v3/v4) 與 Win7/8 (v1) #>
    param([byte[]]$D)
    $out = @()
    if ($null -eq $D -or $D.Length -lt 32) { return $out }
    $ver = [BitConverter]::ToUInt32($D, 0)
    $n = [BitConverter]::ToUInt32($D, 4)
    $p = 32
    for ($i = 0; $i -lt $n -and $p -lt $D.Length; $i++) {
        if ($ver -ge 3) {
            # Win10/11 (v3/v4/v6)：0x58 項目編號、0x64 最後存取 FILETIME、0x6C 釘選、0x74 存取次數、0x80 路徑長度、0x82 路徑
            if ($p + 0x82 -gt $D.Length) { break }
            $hostName = Get-FxZString $D ($p + 0x48) -Max 16
            $entry = [BitConverter]::ToUInt32($D, $p + 0x58)
            $time = ConvertFrom-FxFileTimeBytes $D ($p + 0x64)
            $pin = [BitConverter]::ToInt32($D, $p + 0x6C)
            $count = [BitConverter]::ToUInt32($D, $p + 0x74)
            $len = [BitConverter]::ToUInt16($D, $p + 0x80)
            if ($p + 0x82 + $len * 2 -gt $D.Length) { break }
            $path = [Text.Encoding]::Unicode.GetString($D, $p + 0x82, $len * 2)
            $p += 0x82 + $len * 2 + 4
        } else {
            if ($p + 0x72 -gt $D.Length) { break }
            $hostName = Get-FxZString $D ($p + 0x48) -Max 16
            $entry = [BitConverter]::ToUInt64($D, $p + 0x58)
            $count = [int][BitConverter]::ToSingle($D, $p + 0x60)
            $time = ConvertFrom-FxFileTimeBytes $D ($p + 0x64)
            $pin = [BitConverter]::ToInt32($D, $p + 0x6C)
            $len = [BitConverter]::ToUInt16($D, $p + 0x70)
            if ($p + 0x72 + $len * 2 -gt $D.Length) { break }
            $path = [Text.Encoding]::Unicode.GetString($D, $p + 0x72, $len * 2)
            $p += 0x72 + $len * 2
        }
        $out += [pscustomobject]@{ EntryId = $entry; Path = $path; LastAccess = $time; AccessCount = $count; Pinned = ($pin -ge 0); Hostname = $hostName }
    }
    return $out
}

function Read-FxCustomDestinations {
    <# CustomDestinations-ms：搜尋 LNK 標頭並逐一解析 #>
    param([byte[]]$B)
    $out = @()
    if ($null -eq $B) { return $out }
    $starts = New-Object System.Collections.Generic.List[int]
    $i = 0
    while ($i -ge 0 -and $i -lt $B.Length - 20) {
        $i = [Array]::IndexOf($B, [byte]0x4C, $i)
        if ($i -lt 0 -or $i -gt $B.Length - 20) { break }
        if ($B[$i + 1] -eq 0 -and $B[$i + 2] -eq 0 -and $B[$i + 3] -eq 0 -and $B[$i + 4] -eq 0x01 -and $B[$i + 5] -eq 0x14 -and $B[$i + 6] -eq 0x02 -and $B[$i + 12] -eq 0xC0 -and $B[$i + 19] -eq 0x46) { $starts.Add($i) }
        $i++
    }
    for ($k = 0; $k -lt $starts.Count; $k++) {
        $len = if ($k + 1 -lt $starts.Count) { $starts[$k + 1] - $starts[$k] } else { $B.Length - $starts[$k] }
        $l = Read-FxLnk -B $B -Offset $starts[$k] -Length $len
        if ($l.Valid) { $out += $l }
    }
    return $out
}
