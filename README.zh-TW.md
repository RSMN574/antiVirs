# Windows 11 Infostealer Forensics（唯讀鑑識工具）

[English](README.md) | **繁體中文**

針對資訊竊取型惡意程式（RedLine、Lumma、Vidar、Raccoon、AMOS／Atomic、StealC 等），以及透過 PowerShell、WScript、MSHTA、Node.js、Python、npm、uv 等管道執行的惡意程式，在 Windows 10/11 上進行**完整唯讀鑑識**，並產生中文鑑識報告（HTML + Markdown）。

只需要 Windows 內建的 PowerShell 5.1，不需安裝任何套件。

## 快速開始

雙擊 `Run-Forensics.cmd`，或在 PowerShell 中執行：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\Invoke-InfostealerForensics.ps1 -OpenReport
```

- `-ExecutionPolicy Bypass` 只對這一個程序有效，不會修改系統原則。
- `-NoProfile` 會避免載入可能遭竄改的 PowerShell Profile。
- 以**一般使用者**執行即可；若要讀取 Security 記錄、WMI 訂閱、Defender 排除清單、Sysmon 事件、BAM、其他帳號的程序路徑與 BITS 工作，請自行以「系統管理員身分」執行（本工具不會自動提權）。

### 常用參數

| 參數 | 說明 |
|---|---|
| `-Phase 1,2,...` | 只執行指定階段（1 持久化、2 檔案、3 時間軸/下載、4 歷史/開發工具、5 Defender/事件、7 執行痕跡/即時狀態、6 Sysinternals）。第七階段固定在第六階段之前執行；報告一律產生 |
| `-DaysBack 90` | 事件與「近期」判斷的回溯天數（預設 30） |
| `-SysinternalsPath C:\Tools` | Sysinternals 工具資料夾（預設也搜尋 `.\tools`） |
| `-AcceptSysinternalsEula` | 同意 Sysinternals EULA（會寫入 HKCU 一個登錄值，見 `tools\README.md`） |
| `-PythonPath C:\Python311\python.exe` | 指定用來唯讀查詢瀏覽器下載 SQLite 的 Python |
| `-NoBrowserHistory` | 不查詢瀏覽器下載紀錄 |
| `-OpenReport` | 完成後開啟 HTML 報告 |

## 唯讀保證

| 規則 | 實作方式 |
|---|---|
| 不刪除／修改／移動檔案 | 只使用 `Get-*`、`[IO.FileInfo]`、`Get-FileHash`、`Get-AuthenticodeSignature`；唯一的寫入是本工具自己的 `Reports\` 目錄 |
| 不修改登錄 | 只使用 `Get-Item`／`Get-ItemProperty`；Sysinternals EULA 需使用者明確加上參數 |
| 不停止服務／程序 | 僅 `Get-CimInstance Win32_Service`／`Win32_Process`、`Get-ScheduledTask`、`Get-NetTCPConnection`、`Get-DnsClientCache`（不清除快取、不做反向 DNS）、`Get-BitsTransfer` 與 `bitsadmin /list`（不取消工作）。唯一例外：本工具自己啟動的 Sysinternals 子程序若逾時（例如卡在 EULA 對話方塊），會結束該子程序並記錄於 `audit.log` |
| 不執行可疑程式 | 不執行 node/npm/python 取得版本，版本號取自 PE 版本資訊；`.lnk` 只解析不開啟 |
| 不讀取祕密 | 不開啟 Login Data／Cookies／Web Data／Preferences（瀏覽器擴充功能只讀 `manifest.json` 與 Firefox `extensions.json`）；DNS 快取只輸出被標記的網域；不讀取 Credential Manager；`.pass`／`.username`／`.id` 只取中繼資料、不計算雜湊；`.npmrc`／`.claude.json` 只擷取特定非機密欄位 |
| 輸出自動遮蔽 | Token、API Key、JWT、Bearer、`password=`、URL 帳密與 Query String 一律遮蔽 |
| 不上傳 | 不呼叫任何線上掃描服務；Sigcheck／Autoruns 不使用 `-v`／`-vt` |
| 瀏覽器下載紀錄 | 以共用讀取模式複製資料庫到 `_work\`，用具 PSF 簽章的 Python（`-I -S` 隔離模式）以唯讀方式只查詢 `downloads`、`downloads_url_chains`（Firefox：`moz_annos`），查詢完立即刪除複本 |
| 稽核 | 每一個查詢動作都寫入 `audit.log` |

## 檢查內容

1. **持久化**：Run／RunOnce（含 Policies、WOW6432Node、StartupApproved 狀態）、Winlogon Shell／Userinit、`Windows\Load`／`Run`、AppInit_DLLs、BootExecute、IFEO Debugger／SilentProcessExit、HKCU COM Hijack、Active Setup、Command Processor AutoRun、UserInitMprLogonScript、Startup 資料夾（含 LNK 目標）、服務（含 ServiceDll）、非系統目錄驅動程式、排程工作（觸發條件、重複間隔、主體、最後執行時間）、WMI 永久事件訂閱、PowerShell Profiles
2. **檔案**：在 USERPROFILE／APPDATA／LOCALAPPDATA／TEMP／ProgramData／Public／Downloads 中，以有深度限制、不跟隨 Junction 的方式掃描 IOC 檔名、隨機命名、仿冒系統元件、雙副檔名、隱藏屬性、重新命名的直譯器（AutoIt、Python 等），並收集 SHA256、Authenticode、PE 中繼資料與 MOTW
3. **時間軸／下載來源**：以可疑檔案為中心 ±30 分鐘搜尋同時段活動、已安裝程式、MSI 事件、winget／Scoop／Chocolatey、Zone.Identifier、瀏覽器下載紀錄
4. **指令歷史／開發工具**：PSReadLine／bash／zsh 歷史、**Win+R RunMRU**（ClickFix 假 CAPTCHA 攻擊痕跡）、Windows Terminal Profile；claude／node／npm／python／uv／git／code／powershell 的實際路徑、雜湊、簽章、PATH 遮蔽與劫持；`NODE_OPTIONS` 等環境變數；npm 全域套件（安裝腳本、registry 來源）；Python `.pth`／`sitecustomize`；uv 工具；Claude Code 的 hooks／statusLine／apiKeyHelper／MCP／plugins
5. **Defender／事件**：防護狀態、偵測歷史（比對竊取程式家族）、排除項目、Defender 事件 1116／5001／5007、PowerShell 4104／400、TaskScheduler、System 7045／104、Security 4688／4697／4698／4702／1102
6. **執行痕跡／即時狀態（第七階段，於第六階段之前執行）**：UserAssist（ROT13 解碼、執行次數、最後執行時間）、BAM（需系統管理員）、最近使用的項目（Recent LNK）與跳躍清單（AutomaticDestinations／CustomDestinations，純位元組解析 LNK、OLE 複合檔與 DestList，不使用 COM、不開啟目標；評分重點為執行檔/腳本、磁碟映像、破解軟體壓縮檔、WebDAV 與捷徑參數）、執行中程序（路徑、簽章、命令列、父程序異常、映像已刪除）、目前 TCP 連線、DNS 快取（比對竊取程式常用服務與高風險 TLD）、hosts 檔（封鎖資安網域、重要網域導向）、Proxy／PAC／WinHTTP／環境變數 Proxy（含本機 Proxy 的監聽程式驗證）、Chromium／Firefox 擴充功能（來源、權限組合、錢包）、`ExtensionInstallForcelist` 與登錄外部安裝、BITS 工作（通知命令列）與 Bits-Client 3／59 事件
7. **Sysinternals**：Autorunsc 完整掃描（保留 Microsoft 項目）、Sigcheck（或內建 Authenticode 加離線 X509Chain）、Sysmon 狀態與事件 1／2／3／6／7／8／10／11／12-14／19-21／22／23／25，以及三者與前面各階段的交叉關聯表（UserAssist／BAM 執行紀錄只顯示、不列入獨立證據；目前的對外連線列入）
8. **報告**：依規格產生 10 個章節：基本環境、最終判斷、可疑項目、持久化分析（含瀏覽器擴充功能、BITS）、時間軸（含程式執行時間）、外洩風險、處理建議、Sysinternals、完整度、P0–P3 處置建議，另加第 11 章「執行痕跡與即時系統狀態」

## 判斷原則

- 每個發現都有分數與原因；分數門檻：≥80 嚴重、≥50 高、≥25 中、≥10 低。
- **單一指標不構成感染結論**：「高度疑似」需要至少兩類獨立證據（持久化、檔案、執行、網路、規避、偵測）中都有高風險項目，或交叉關聯中有 3 項以上獨立證據。
- 「已確認」只在 Microsoft Defender 偵測到竊取／遠控家族時使用。
- 無簽章不等於惡意，有效簽章也不等於安全；官方安裝網域（claude.ai、astral.sh、get.scoop.sh 等）的 `irm | iex` 會降低風險。
- 缺少 Sysmon 或程序建立稽核時，報告會明確標註「缺少歷史遙測」，不會宣稱沒有歷史行為。

## 專案結構

```
Invoke-InfostealerForensics.ps1   進入點
Run-Forensics.cmd                 雙擊啟動
config\indicators.json            指標設定（家族名稱、可疑網域、可信發行者、憑證儲存位置）
src\Core.ps1                      共用：稽核、遮蔽、路徑／命令列解析、檔案證據、評分
src\Phase1-Persistence.ps1        第一階段
src\Phase2-Files.ps1              第二階段
src\Phase3-Timeline.ps1           第三階段
src\Phase4-HistoryDevTools.ps1    第四階段
src\Phase5-DefenderEvents.ps1     第五階段
src\Phase6-Sysinternals.ps1       第六階段（Sysinternals 與交叉分析）
src\Phase7-LiveState.ps1          第七階段（執行痕跡、Recent/Jump Lists、程序、連線、DNS、hosts、Proxy、擴充功能、BITS）
src\LnkParser.ps1                 LNK / OLE 複合檔 / DestList 唯讀解析器
src\Report.ps1                    判斷邏輯與 HTML／Markdown 報告
tests\Test-FxHelpers.ps1          自我測試
tools\                            放置 autorunsc64.exe／sigcheck64.exe
Reports\                          輸出
```

## 注意

- PowerShell 會把本工具自己的腳本記錄為 4104 事件 (每次約 85 筆)。PowerShell/Operational 預設是 15 MB 循環記錄，**短時間內反覆執行會覆蓋最舊的歷史事件**；建議只執行一次，並保留產生的報告資料夾 (`data\P5_PowerShellEvents.csv` 保存了當時的 4104 中繼資料)。

報告中的「建議處理方式」與 P0–P3 指令**只是建議**，本工具不會執行任何清除、隔離、修復或密碼變更。請先審閱報告，再自行決定。
