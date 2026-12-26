<#
.SYNOPSIS
  Builds the Windows release folder and zip: antiVirs.exe and antivirs-cli.exe (no .NET
  installation needed) and the read-only forensic tool in "forensics".
#>
param([string]$Out = (Join-Path $PSScriptRoot '..\dist'))
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$version = ([xml](Get-Content (Join-Path $PSScriptRoot 'Directory.Build.props') -Raw -Encoding UTF8)).Project.PropertyGroup.Version
$name = "antiVirs-$version-win-x64"
$folder = Join-Path $Out $name
if (Get-Process antiVirs -ErrorAction SilentlyContinue | Where-Object { $_.Path -like "$((New-Item -ItemType Directory -Force $Out).FullName)\$name\*" }) {
    throw 'antiVirs is running from the output folder. Close it from the tray icon first, or use -Out with another folder.'
}
if (Test-Path $folder) { Remove-Item $folder -Recurse }

foreach ($program in 'AntiVirs.App', 'AntiVirs.Cli') {
    dotnet publish (Join-Path $PSScriptRoot "src\$program") -c Release -f net10.0-windows10.0.19041.0 -r win-x64 --self-contained -o $folder --nologo -v q `
        -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true -p:DebugType=none
    if ($LASTEXITCODE) { throw "publish failed: $program" }
}

# Named one by one, so that Reports\ and other personal data can never end up in a release.
$tool = New-Item -ItemType Directory (Join-Path $folder 'forensics')
foreach ($item in 'Invoke-InfostealerForensics.ps1', 'Run-Forensics.cmd', 'config', 'src') { Copy-Item (Join-Path $repo $item) $tool -Recurse }
foreach ($item in 'LICENSE', 'README.md', 'README.zh-TW.md', 'app\THIRD-PARTY-NOTICES.txt') { Copy-Item (Join-Path $repo $item) $folder }

$zip = Join-Path $Out "$name.zip"
if (Test-Path $zip) { Remove-Item $zip }
Compress-Archive $folder $zip
$hash = (Get-FileHash $zip -Algorithm SHA256).Hash.ToLowerInvariant()
[IO.File]::WriteAllText("$zip.sha256", "$hash  $name.zip`n")
Get-ChildItem $folder -Recurse -File | ForEach-Object { '{0,8:N1} MB  {1}' -f ($_.Length / 1MB), $_.FullName.Substring($folder.Length + 1) }
"$hash  $name.zip  $([math]::Round((Get-Item $zip).Length / 1MB)) MB"
