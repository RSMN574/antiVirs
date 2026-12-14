#requires -Version 5.1
<#
.SYNOPSIS
    Windows 11 資訊竊取型惡意程式唯讀鑑識工具 (Infostealer Read-only Forensics)

.DESCRIPTION
    針對 RedLine / Lumma / Vidar / Raccoon / AMOS 等資訊竊取程式，以及透過 PowerShell、
    WScript、MSHTA、Node.js、Python 等偽裝執行的惡意程式，進行唯讀鑑識並產生報告。

    絕對規則：
      - 全程唯讀；不刪除/修改/移動/重新命名任何檔案，不修改登錄，不停止服務或程序
      - 不執行找到的可疑程式；不讀取密碼、Cookie、Token、Credential Manager 內容
      - 不上傳任何資料；不自行提權 (需要系統管理員的項目會列為「未能檢查」)
      - 唯一例外：使用者明確加上 -AcceptSysinternalsEula 時，Sysinternals 會寫入
        HKCU\Software\Sysinternals\<Tool>\EulaAccepted (會記錄於 audit.log)

    輸出 (Reports\<時間>_<電腦名稱>\)：
      Report.html / Report.md   完整鑑識報告 (10 個章節)
      findings.csv / .json      所有發現項目
      data\*.csv                各階段原始查詢結果
      audit.log                 本工具執行過的每一個查詢動作

.PARAMETER Phase
    要執行的階段：1 持久化、2 檔案、3 時間軸/下載、4 歷史/開發工具、5 Defender/事件、
    7 執行痕跡/即時狀態 (UserAssist、BAM、Recent/Jump Lists、程序、連線、DNS、hosts、Proxy、擴充功能、BITS)、6 Sysinternals 交叉分析；預設 All。
    第七階段會在第六階段之前執行，以便交叉分析使用其結果。報告一律產生。

.PARAMETER DaysBack
    事件記錄與「近期」判斷的回溯天數 (預設 30)。

.PARAMETER SysinternalsPath
    Sysinternals 工具所在資料夾 (autorunsc64.exe / sigcheck64.exe)。預設也會搜尋 .\tools。

.PARAMETER AcceptSysinternalsEula
    同意 Sysinternals EULA (會寫入 HKCU 一個登錄值)。未指定且先前未接受時，略過 Autoruns/Sigcheck。

.PARAMETER PythonPath
    用來唯讀查詢瀏覽器下載 SQLite 的 python.exe (預設自動尋找具 PSF 有效簽章者)。

.PARAMETER NoBrowserHistory
    不查詢瀏覽器下載紀錄。

.PARAMETER OpenReport
    完成後以預設瀏覽器開啟 Report.html。

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\Invoke-InfostealerForensics.ps1

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\Invoke-InfostealerForensics.ps1 -Phase 1,4 -DaysBack 90
#>
[CmdletBinding()]
param(
    [ValidateSet('1', '2', '3', '4', '5', '6', '7', 'All')]
    [string[]]$Phase = @('All'),
    [string]$OutputPath = '',
    [ValidateRange(1, 3650)] [int]$DaysBack = 30,
    [ValidateRange(100, 100000)] [int]$MaxEvents = 5000,
    [string]$SysinternalsPath = '',
    [switch]$AcceptSysinternalsEula,
    [string]$PythonPath = '',
    [switch]$NoBrowserHistory,
    [switch]$OpenReport
)

$ErrorActionPreference = 'Continue'
$appRoot = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
if (-not $OutputPath) { $OutputPath = Join-Path $appRoot 'Reports' }
foreach ($f in 'Core', 'Phase1-Persistence', 'Phase2-Files', 'Phase3-Timeline', 'Phase4-HistoryDevTools', 'Phase5-DefenderEvents', 'Phase6-Sysinternals', 'LnkParser', 'Phase7-LiveState', 'Report') {
    . (Join-Path $appRoot "src\$f.ps1")
}

Write-Host ''
Write-Host '╔══════════════════════════════════════════════════════════════════╗' -ForegroundColor Cyan
Write-Host '║   Windows 11 Infostealer Forensics — 唯讀鑑識工具                ║' -ForegroundColor Cyan
Write-Host '╚══════════════════════════════════════════════════════════════════╝' -ForegroundColor Cyan
Write-Host '  規則：只讀 · 不刪除/修改/隔離 · 不修改登錄 · 不執行可疑程式 · 不讀取密碼/Cookie/Token · 不上傳' -ForegroundColor DarkGray

$ctx = Initialize-FxContext -OutputRoot $OutputPath -AppRoot $appRoot -DaysBack $DaysBack -MaxEventsPerQuery $MaxEvents -Options @{
    SysinternalsPath = $SysinternalsPath; AcceptSysinternalsEula = [bool]$AcceptSysinternalsEula; PythonPath = $PythonPath; NoBrowserHistory = [bool]$NoBrowserHistory
}
Write-Host ("  輸出目錄：{0}" -f $ctx.OutDir) -ForegroundColor Gray
Write-Host ("  時區：{0} ；回溯 {1} 天" -f $ctx.TimeZone.Id, $DaysBack) -ForegroundColor Gray
if (-not $ctx.IsAdmin) {
    Write-Host ''
    Write-Host '  [注意] 目前以一般使用者執行。以下檢查需要系統管理員權限，將列為「未能檢查」：' -ForegroundColor Yellow
    Write-Host '         Security 記錄 (4688/4697/4698/4702/1102)、WMI 永久訂閱、Defender 排除清單、Sysmon 事件、C:\Windows\Temp、BAM、其他帳號的程序路徑與 BITS 工作' -ForegroundColor Yellow
    Write-Host '         本工具不會自動提權。若您同意，請以「系統管理員身分」重新執行。' -ForegroundColor Yellow
}
if ($AcceptSysinternalsEula) { Write-FxAudit 'USER-CONSENT -AcceptSysinternalsEula：允許 Sysinternals 寫入 HKCU\Software\Sysinternals\*\EulaAccepted' }

# 執行順序：7 在 6 之前 (第六階段的交叉分析會使用第七階段的執行痕跡與連線)
$order = @('1', '2', '3', '4', '5', '7', '6')
$run = if ($Phase -contains 'All') { $order } else { @($order | Where-Object { $Phase -contains $_ }) }
$sw = [Diagnostics.Stopwatch]::StartNew()
foreach ($p in $run) {
    try {
        switch ($p) {
            '1' { Invoke-FxPhase1 }
            '2' { Invoke-FxPhase2 }
            '3' { Invoke-FxPhase3 }
            '4' { Invoke-FxPhase4 }
            '5' { Invoke-FxPhase5 }
            '6' { Invoke-FxPhase6 }
            '7' { Invoke-FxPhase7 }
        }
    } catch {
        Add-FxError -Phase "P$p" -Item '階段執行' -Message $_.Exception.Message
        Write-FxLog "第 $p 階段發生未預期錯誤：$($_.Exception.Message)" -Level ERROR
    }
}
if (-not ($run -contains '1')) { $ctx.Data['SystemInfo'] = Get-FxSystemInfo }

$result = Invoke-FxReport
$sw.Stop()
Remove-Item -LiteralPath $ctx.WorkDir -Recurse -Force -ErrorAction SilentlyContinue

$V = $result.Verdict
$color = switch ($V.Level) { 5 { 'Red' } 4 { 'Red' } 3 { 'Yellow' } 2 { 'Green' } default { 'Gray' } }
Write-Host ''
Write-Host '══════════════════════════════════════════════════════════════════' -ForegroundColor Cyan
Write-Host ("  最終判斷：{0}" -f $V.Verdict) -ForegroundColor $color
Write-Host ("  信心程度：{0} ；檢查完整度 {1:P0} ；嚴重 {2} / 高 {3} / 中 {4}" -f $V.Confidence, $V.CoverageRatio, $V.Critical, $V.High, $V.Medium) -ForegroundColor $color
Write-Host ("  略過項目 {0} ；錯誤 {1} ；耗時 {2:N0} 秒" -f $ctx.Skipped.Count, $ctx.Errors.Count, $sw.Elapsed.TotalSeconds) -ForegroundColor Gray
Write-Host ("  報告：{0}" -f $result.Html) -ForegroundColor White
Write-Host ("        {0}" -f $result.Markdown) -ForegroundColor White
Write-Host '  本工具未執行任何清除動作。請審閱報告後，再明確決定是否進入清除階段。' -ForegroundColor DarkGray
Write-Host '══════════════════════════════════════════════════════════════════' -ForegroundColor Cyan
Write-FxAudit ("DONE verdict={0} elapsed={1:N0}s" -f $V.Verdict, $sw.Elapsed.TotalSeconds)

if ($OpenReport) { Invoke-Item -LiteralPath $result.Html }
