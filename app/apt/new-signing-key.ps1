<#
.SYNOPSIS
  Makes the key that signs the apt repository. Run it once, by the owner of the repository.
.DESCRIPTION
  The secret key goes to the GitHub environment "github-pages", where only the release workflow can use it, and,
  encrypted with a passphrase you choose, to a backup file named after the key. The public key is written to app\apt\antivirs.asc.
  Neither the secret key nor the passphrase is shown, and no other copy stays on this computer.
.PARAMETER DryRun
  Does everything except storing the key at GitHub and writing the public key. Give a -BackupFolder to try the backup.
#>
param(
    [string]$Repository = 'RSMN574/antiVirs',
    [string]$BackupFolder = [Environment]::GetFolderPath('MyDocuments'),
    [switch]$Replace,
    [switch]$DryRun,
    [Security.SecureString]$Passphrase
)
$ErrorActionPreference = 'Stop'
$public = Join-Path $PSScriptRoot 'antivirs.asc'
$keepBackup = -not $DryRun -or $PSBoundParameters.ContainsKey('BackupFolder')

# Git for Windows brings GnuPG.
$gpg = (Get-Command gpg -ErrorAction SilentlyContinue).Source
if (-not $gpg) { $gpg = Join-Path (Split-Path (Split-Path (Get-Command git).Source)) 'usr\bin\gpg.exe' }
if (-not (Test-Path $gpg)) { throw '找不到 gpg。請先安裝 Git for Windows。' }

# Bytes in, bytes out: a PowerShell 5.1 pipe would change line ends and letters on the way. In a UTF-8 console .NET
# Framework writes a byte order mark into the other program's input before anything else, unless told not to.
function Invoke-Raw([string]$Program, [string]$Arguments, [byte[]]$Data) {
    $start = New-Object Diagnostics.ProcessStartInfo $Program, $Arguments
    $start.UseShellExecute = $false; $start.CreateNoWindow = $true
    $start.RedirectStandardInput = $start.RedirectStandardOutput = $start.RedirectStandardError = $true
    $encoding = [Console]::InputEncoding
    try {
        [Console]::InputEncoding = New-Object Text.UTF8Encoding $false
        $process = [Diagnostics.Process]::Start($start)
    }
    finally { [Console]::InputEncoding = $encoding }
    $errors = $process.StandardError.ReadToEndAsync()
    $result = New-Object IO.MemoryStream
    $copy = $process.StandardOutput.BaseStream.CopyToAsync($result)
    if ($Data) { $process.StandardInput.BaseStream.Write($Data, 0, $Data.Length) }
    $process.StandardInput.Close(); $process.WaitForExit(); $copy.Wait()
    if ($process.ExitCode) { throw "$([IO.Path]::GetFileName($Program)): $($errors.Result)" }
    , $result.ToArray()
}

if (-not $DryRun) {
    $stored = gh secret list --repo $Repository --env github-pages --json name --jq '.[].name'
    if ($LASTEXITCODE) { throw '無法讀取 GitHub 設定。請先執行 gh auth login。' }
    if ($stored -contains 'APT_SIGNING_KEY' -and -not $Replace) { throw 'GitHub 上已經有簽章金鑰。換掉它，所有使用者都要重新加入 apt 來源。真的要換，請加上 -Replace。' }
}

if (-not $Passphrase) {
    Write-Host '請設定一組備份密碼（至少 12 個字元，只能用英文、數字和符號）。之後還原金鑰時需要它，請記在密碼管理員裡。'
    $Passphrase = Read-Host '備份密碼' -AsSecureString
    $again = Read-Host '再輸入一次' -AsSecureString
    if ((New-Object Net.NetworkCredential '', $again).Password -cne (New-Object Net.NetworkCredential '', $Passphrase).Password) { throw '兩次輸入的密碼不同。' }
}
$text = (New-Object Net.NetworkCredential '', $Passphrase).Password
if ($text -cnotmatch '^[\x21-\x7E]{12,}$') { throw '密碼至少要 12 個字元，只能用英文、數字和符號，不能有空格。' }
$secretLine = [Text.Encoding]::ASCII.GetBytes($text + "`n")

$work = New-Item -ItemType Directory (Join-Path ([IO.Path]::GetTempPath()) "antivirs-key-$PID")
$before = $env:GNUPGHOME
try {
    # Git's GnuPG wants its own way of writing a path.
    $env:GNUPGHOME = (& (Join-Path (Split-Path $gpg) 'cygpath.exe') -u $work.FullName)
    Write-Host '正在產生金鑰…'
    [void](Invoke-Raw $gpg '--batch --quiet --pinentry-mode loopback --passphrase "" --quick-generate-key "antiVirs apt repository <74419035+RSMN574@users.noreply.github.com>" rsa4096 sign never')
    $open = Invoke-Raw $gpg '--batch --armor --export'
    $key = Invoke-Raw $gpg '--batch --armor --pinentry-mode loopback --passphrase "" --export-secret-keys'
    # Reading the key back the way it will be sent shows that it arrives unchanged.
    $seen = [Text.Encoding]::ASCII.GetString((Invoke-Raw $gpg '--batch --with-colons --show-keys' $key)) -split "`n"
    if (-not ($seen -like 'sec:*')) { throw '產生金鑰失敗。' }
    $print = @($seen -like 'fpr:*')[0].Split(':')[9]
    $Backup = Join-Path $BackupFolder "antiVirs-apt-key-$($print.Substring(32)).gpg"

    $locked = Invoke-Raw $gpg '--batch --quiet --pinentry-mode loopback --passphrase-fd 0 --cipher-algo AES256 --symmetric' ($secretLine + $key)
    $opened = Invoke-Raw $gpg '--batch --quiet --pinentry-mode loopback --passphrase-fd 0 --decrypt' ($secretLine + $locked)
    if ([Convert]::ToBase64String($opened) -cne [Convert]::ToBase64String($key)) { throw '備份檔驗證失敗，沒有存下任何東西。' }
    if ($keepBackup) { [IO.File]::WriteAllBytes($Backup, $locked) }
    if ($DryRun) { Write-Host '測試完成：金鑰、備份和還原都正常。沒有存到 GitHub。' }
    else {
        [void](Invoke-Raw (Get-Command gh).Source "secret set APT_SIGNING_KEY --repo $Repository --env github-pages" $key)
        [IO.File]::WriteAllBytes($public, $open)
        Write-Host "完成。`n  指紋：$print`n  公鑰：$public`n  備份：$Backup`n請把備份檔另外存一份到別的地方，例如隨身碟。"
    }
}
finally {
    # The folder holds the secret key, so it must go whatever else fails. The agent lets go of it after a moment.
    try { [void](Invoke-Raw (Join-Path (Split-Path $gpg) 'gpgconf.exe') '--kill all') } catch { }
    $env:GNUPGHOME = $before
    for ($i = 0; (Test-Path $work) -and $i -lt 10; $i++) { try { Remove-Item $work -Recurse -Force } catch { Start-Sleep -Milliseconds 500 } }
    if (Test-Path $work) { Write-Warning "請手動刪除這個資料夾，裡面有金鑰：$work" }
}
