<div align="center">

# 🛡️ antiVirs

**開放原始碼的 Windows 與 Linux 防毒輔助程式，以及 Windows 資訊竊取程式鑑識工具**

即時檢查新檔案 · 由你決定的隔離區 · 持續更新漏洞資料，找出電腦裡該更新的軟體

[![CI](https://github.com/RSMN574/antiVirs/actions/workflows/ci.yml/badge.svg)](https://github.com/RSMN574/antiVirs/actions/workflows/ci.yml)
[![漏洞資料](https://github.com/RSMN574/antiVirs/actions/workflows/feed.yml/badge.svg)](https://github.com/RSMN574/antiVirs/actions/workflows/feed.yml)
[![Release](https://img.shields.io/github/v/release/RSMN574/antiVirs)](https://github.com/RSMN574/antiVirs/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
![Windows 10/11](https://img.shields.io/badge/Windows-10%20%7C%2011-0078D6?logo=windows&logoColor=white)
![Linux](https://img.shields.io/badge/Linux-x64%20%7C%20arm64-FCC624?logo=linux&logoColor=black)

[English](README.md) | **繁體中文**

</div>

---

這個專案有兩個獨立的工具：

| | 做什麼 | 會更動電腦嗎？ |
|---|---|---|
| **[桌面程式](#桌面程式)**（`app/`），Windows 與 Linux | 掃描、監控新威脅、找出有漏洞的軟體 | 只有在你確認隔離時 |
| **[鑑識工具](#鑑識工具)**（PowerShell），Windows | 產生一次性報告：「這台電腦是不是被資訊竊取程式入侵了？」 | 不會，全程唯讀 |

# 桌面程式

到 [Releases](https://github.com/RSMN574/antiVirs/releases/latest) 下載：

- **Windows 10 / 11**：解壓縮後執行 `antiVirs.exe`。不需要安裝，也不需要系統管理員權限。
- **Debian、Ubuntu 與衍生版**：[用 apt 安裝](#用-apt-安裝)，可以選桌面程式或只裝命令列。
- **其他 Linux 發行版**：解開 `.tar.gz`，執行 `./antivirs`。與 Windows 版的差異見 [Linux 版](#linux-版)。

> 程式沒有程式碼簽章，所以 Windows SmartScreen 會跳出警告。你可以比對發佈頁上的 SHA-256，或[自己編譯](#編譯桌面程式)。

- **掃描**：快速、完整，或自選資料夾。使用雜湊特徵碼、內容規則、數位簽章、行為特徵，以及 Windows 內建的防毒功能（AMSI 與 Microsoft Defender）。
- **即時監控**：下載、桌面、暫存與啟動資料夾的新檔案、剛啟動的程式，以及新增的開機自動執行項目。
- **隱私**：查看哪些程式用了相機、麥克風、位置或擷取螢幕，第一次使用時會通知。也會列出讀過文件又同時上傳資料的程式，並在有程式讀取別的瀏覽器的密碼或 Cookie 檔案時警告。
- **隔離區**：檔案加密保存，可以還原，而且一定要你確認才會執行。程式不會自動刪除任何東西，也會拒絕隔離 Windows 元件和有 Microsoft 簽章的檔案。
- **漏洞**：拿 Windows 版本和已安裝的軟體比對公開漏洞資料。已遭利用的排最前面，再依利用機率（EPSS）和嚴重程度（CVSS）排序。

以上說明以 Windows 為準，[Linux 版](#linux-版)使用該系統提供的功能。

## Linux 版

### 用 apt 安裝

適用於 Debian 12 以上、Ubuntu 22.04 以上與衍生版，x64 和 ARM 都可以。先加入來源，只需要做一次：

```bash
sudo curl -fsSLo /etc/apt/sources.list.d/antivirs.sources https://rsmn574.github.io/antiVirs/apt/antivirs.sources
sudo apt update
```

再選一種安裝。之後的更新會跟著 `sudo apt upgrade` 一起安裝。

```bash
sudo apt install antivirs        # 桌面程式，已包含命令列
sudo apt install antivirs-cli    # 只有命令列，適合伺服器
```

完整移除：`sudo apt purge antivirs antivirs-cli`，再執行 `sudo rm /etc/apt/sources.list.d/antivirs.sources`。來源有簽章，而且它的金鑰只用來信任這個來源。不想加入來源的話，也可以到 [Releases](https://github.com/RSMN574/antiVirs/releases/latest) 下載兩個 `.deb`，執行 `sudo apt install ./antivirs*.deb`。

### 與 Windows 版的差異

同樣有六個頁面，差異如下：

- **掃描**：特徵碼、Linux 惡意程式的內容規則、行為特徵。有安裝 ClamAV 時可以一起使用。內容與已安裝套件相同的檔案，只比對特徵碼和規則。
- **即時監控**：下載、桌面、暫存與自動啟動資料夾、剛啟動的程式，以及 XDG 自動啟動、systemd、cron 和登入腳本新增的項目。
- **漏洞**：用 **Debian 和 Ubuntu** 自己的安全資料比對已安裝的套件，所以移植到舊版本的修正也算已修補。程式會顯示更新指令，由你自己執行。Kali 用 Debian sid 比對，只供參考。Fedora、RHEL、Arch、openSUSE 還不支援，畫面會說明。
- **隱私**：麥克風與螢幕錄製來自 PipeWire 或 PulseAudio，相機來自開啟中的裝置。Linux 沒有可靠的位置使用紀錄，也看不到其他使用者的程式。
- **隔離區**：拒絕隔離系統檔案和已安裝套件的檔案，請改為移除套件。
- 桌面程式不能用 root 執行。需要 root 的檢查請用 `sudo antivirs-cli`。
- GNOME 本身不顯示系統匣圖示。在這種桌面關閉視窗時，程式會先問你要不要在背景繼續。

## 命令列

`antivirs-cli`（[Linux](#用-apt-安裝)）或 `antivirs-cli.exe`（在 Windows 下載檔裡）不需要桌面就能做同樣的檢查。它只回報，不會移動或刪除檔案。

| 指令 | |
|---|---|
| `antivirs-cli update` | 下載漏洞資料與特徵碼 |
| `antivirs-cli vuln` | 檢查已安裝軟體的已知漏洞 |
| `antivirs-cli scan --quick`、`--full` 或路徑 | 掃描 |
| `antivirs-cli ssh [--days N]` | 查看有哪些 IP 用 SSH 登入過這台電腦，包含成功與失敗，並標出不認識的 IP |
| `antivirs-cli ssh trust <IP>` | 把自己的 IP 或網段加入已知清單（`forget` 移除，`known` 列出） |
| `antivirs-cli status` | 顯示防護狀態 |

結束代碼 0 表示沒有發現，1 表示有項目無法檢查，2 表示有項目需要處理。不認識的 IP 不等於被入侵，可能是你的手機，或電信業者換了位址。Linux 的 SSH 紀錄通常要用 `sudo` 才能讀取。

## 做不到的事

前面幾點說的是 Windows，其餘兩個系統都適用。

- **它不能取代 Microsoft Defender，請保持 Defender 開啟。** 要在程式執行**之前**攔截，需要經 Microsoft 簽署的核心驅動程式。本程式在一般使用者模式執行，會在檔案出現或程式啟動之後立刻檢查。
- Linux 版同樣在檔案出現之後才檢查，不能在執行前攔截，也沒有核心模組。
- **漏洞資料不是病毒碼。** CVE 說明哪個軟體有漏洞，不能用來辨識惡意程式。軟體有漏洞，也不代表你已經被攻擊。
- **看不到程式上傳了什麼。**「讀取文件並上傳」只表示兩件事在十分鐘內都發生過。雲端硬碟和備份軟體本來就會這樣。
- 預設大約每秒檢查一次開啟中的檔案，讀完就關的檔案可能漏掉；Windows 的上傳統計約每分鐘更新一次。「精確模式」會在讀檔與上傳發生時就記錄，但 Windows 只允許系統管理員使用，所以要由你自己開啟。程式若用「記憶體對應」開啟已在快取中的檔案，仍可能漏掉。
- 相機和麥克風的使用紀錄來自 Windows。取得系統管理員權限的惡意程式可能避開或竄改這些紀錄。
- 沒有設定 abuse.ch 金鑰時，內建特徵碼很少，主要依靠行為特徵、AMSI 和 Defender。
- 只有認得出來的軟體才能檢查漏洞，程式會顯示認得幾個。Office 隨選即用版和 Java 不比對版本。
- 沒有發現問題，不代表電腦一定乾淨。

## 資料來源

GitHub Actions 排定每小時重新整理資料，但 GitHub 常常延後執行，實際大約每幾小時更新一次。程式每小時檢查一次有沒有新版。

| 來源 | 用途 |
|---|---|
| [NVD](https://nvd.nist.gov/) | 嚴重程度與受影響版本 |
| [CVE.org](https://www.cve.org/) | NVD 還沒分析的新 CVE |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | 已確認遭到利用的漏洞 |
| [FIRST EPSS](https://www.first.org/epss/) | 被利用的機率 |
| [Ubuntu](https://ubuntu.com/security/oval) 與 [Debian](https://security-tracker.debian.org/) 的安全資料 | 哪個套件版本修補了哪個漏洞 |
| [MalwareBazaar](https://bazaar.abuse.ch/)（選用） | 近期惡意程式的 SHA-256。需要你自己的免費 abuse.ch Auth-Key，金鑰存在你的電腦：Windows 會加密，Linux 存在只有你能讀取的檔案 |

本產品使用 NVD API 的資料，但未經 NVD 認可或認證。

## 隱私

軟體清單**只在你的電腦上**比對，不會上傳。隱私監控只看檔名和大小，不讀內容，檔名也不會存檔。antiVirs 沒有遙測，也不上傳檔案，只會下載上面的公開資料。Microsoft Defender 依照你的 Windows 設定運作，可能包含雲端檢查。

## 編譯桌面程式

需要 [.NET 10 SDK](https://dotnet.microsoft.com/download)。

```powershell
dotnet test app\AntiVirs.slnx
powershell -NoProfile -ExecutionPolicy Bypass -File .\app\publish.ps1
```

Linux：

```bash
dotnet build app/tests/AntiVirs.Linux.Tests && bash app/tests/run-linux-tests.sh
bash app/package-linux.sh x64     # 或 arm64
```

結果會放在 `dist/`。漏洞資料由 `feed/build_feed.py` 和 `feed/build_linux.py` 產生，只使用 Python 標準函式庫。

---

# 鑑識工具

**全程唯讀，只回答一個問題：「這台 Windows 電腦是不是被資訊竊取程式 (Infostealer) 入侵了？」**

RedLine · Lumma · Vidar · Raccoon · StealC · AMOS/Atomic · ClickFix 假 CAPTCHA · 惡意 npm / Python / Node.js 套件

桌面程式的壓縮檔已經包含這個工具，放在 `forensics` 資料夾，也可以從程式的設定頁執行。

## 為什麼需要這個工具

資訊竊取程式不會把檔案加密，也不會跳出勒索訊息。它們只執行幾秒鐘，就把**瀏覽器儲存的密碼、登入 Cookie、Discord／Telegram Token、加密貨幣錢包、SSH 金鑰、API Token** 全部打包上傳，然後**自我刪除**。防毒軟體顯示「沒有威脅」，並不能告訴你上星期發生過什麼事。

本工具會收集這類程式留下的痕跡，包括開機自動啟動、落地檔案、執行紀錄、下載來源、PowerShell 記錄、瀏覽器擴充功能和網路狀態，然後產生一份**有分數、有依據的中文鑑識報告**。報告裡有明確的判斷結果、入侵時間軸，並列出哪些帳號與憑證有外洩風險。

適合**在開始改密碼之前，想先知道到底有沒有中毒**的人，例如：
- 剛執行過「破解版」安裝程式，或遊戲外掛、免安裝工具
- 曾照著網頁上「我不是機器人／驗證你是人類」的指示，按 `Win+R` 貼上指令
- 開發者懷疑 npm／pip 套件被植入惡意程式
- IT 人員、資安事件處理人員需要快速初步鑑識

## ✨ 特色

- **🛡️ 全程唯讀**：不刪除、不隔離、不結束程序、不修改登錄。每一個查詢動作都寫入 `audit.log`。
- **🔐 不讀取你的秘密**：不開啟瀏覽器的 `Login Data`、`Cookies`，也不讀取 Windows 認證管理員。輸出中出現的 Token、API Key、JWT、密碼會自動遮蔽。
- **📦 免安裝、零相依**：只用 Windows 內建的 PowerShell 5.1，不需要安裝任何東西，也不上傳任何資料。
- **🧠 以證據判斷，不是看到關鍵字就恐慌**：每個發現都有分數與原因。要判定「高度疑似」，必須在**兩類以上獨立證據**中都有高風險項目，或交叉分析中有多項證據互相支持。沒有簽章不等於惡意。
- **🧩 涵蓋現代入侵手法**：ClickFix 假 CAPTCHA（`Win+R` 執行紀錄）、`irm | iex`、`mshta`、系統內建工具濫用 (LOLBin)、npm `postinstall` 惡意腳本、Python `.pth`／`sitecustomize` 劫持、`uv`，以及 AI 程式助理設定（Claude Code hooks／MCP 伺服器）。
- **🗂️ 自行實作的位元組層級解析器**：LNK 捷徑、OLE 複合檔與跳躍清單 `DestList`、UserAssist (ROT13)、WinHTTP Proxy。不使用 COM 物件，也絕不開啟捷徑指向的目標。
- **📊 看得懂、能行動的報告**：輸出 HTML、Markdown、CSV、JSON，內含最終判斷、時間軸、憑證暴露評估、P0–P3 處置建議（只列出，不會執行），以及「檢查完整度」，讓你知道哪些項目**沒有**檢查到。

## 🚀 快速開始

**方法一：下載發佈版（最簡單）**

1. 到 [Releases](https://github.com/RSMN574/antiVirs/releases/latest) 下載壓縮檔並解壓縮。
2. 雙擊 `forensics` 資料夾裡的 **`Run-Forensics.cmd`**。
3. 完成後會自動開啟報告：`Reports\<時間>_<電腦名稱>\Report.html`

**方法二：用 git 下載**

```powershell
git clone https://github.com/RSMN574/antiVirs.git
cd antiVirs
powershell -NoProfile -ExecutionPolicy Bypass -File .\Invoke-InfostealerForensics.ps1 -OpenReport
```

完整掃描約需 **5–8 分鐘**。

> - `-ExecutionPolicy Bypass` 只對這一次執行有效，不會修改系統的執行原則。
> - `-NoProfile` 可避免載入可能遭竄改的 PowerShell 設定檔。
> - 用**一般使用者**執行即可。以「系統管理員身分」執行時，還可以讀取 Security 記錄、WMI 訂閱、Defender 排除清單、BAM 與 Sysmon 事件。本工具**不會自動提權**。

### 常用參數

| 參數 | 說明 |
|---|---|
| `-Phase 1,4,7` | 只執行指定階段（見下表），報告一律產生 |
| `-DaysBack 90` | 事件與「近期」判斷的回溯天數（預設 30） |
| `-SysinternalsPath C:\Tools` | 微軟官方 `autorunsc64.exe`／`sigcheck64.exe` 所在資料夾（也會自動搜尋 `.\tools`） |
| `-AcceptSysinternalsEula` | 同意 Sysinternals 授權條款。會寫入 HKCU 一個登錄值，是唯一的登錄寫入，且只在你明確加上此參數時發生 |
| `-PythonPath <python.exe>` | 用來唯讀查詢瀏覽器**下載紀錄**的 Python（必須具有 Python Software Foundation 有效簽章） |
| `-NoBrowserHistory` | 不查詢瀏覽器下載紀錄 |
| `-OpenReport` | 完成後開啟 HTML 報告 |

## 🔬 檢查內容

| 階段 | 範圍 | 重點 |
|---|---|---|
| **1** | 持久化機制 | Run／RunOnce（含 Policies、WOW64、StartupApproved）、Winlogon、AppInit、BootExecute、IFEO／SilentProcessExit、HKCU COM 劫持、Active Setup、Cmd AutoRun、啟動資料夾（解析捷徑目標）、服務（含 ServiceDll）、非系統目錄驅動程式、排程工作、WMI 永久事件訂閱、PowerShell 設定檔 |
| **2** | 落地檔案 | 在使用者可寫入的位置做有限深度掃描：竊取程式常用檔名（`.agent`、`.pass` 等，只看中繼資料）、隨機檔名、偽裝系統程式、雙副檔名、改名的直譯器；收集 SHA256、數位簽章、PE 資訊與網路下載標記 (MOTW) |
| **3** | 時間軸與下載來源 | 以可疑項目為中心 ±30 分鐘的活動、已安裝程式、MSI 事件、winget／Scoop／Chocolatey、Zone.Identifier、瀏覽器**下載**紀錄（Chromium 系列與 Firefox，只查下載資料表） |
| **4** | 指令歷程與開發工具 | PSReadLine／bash／zsh 歷程、**Win+R 執行紀錄（ClickFix）**、Windows Terminal、node／npm／python／uv／git／claude 的實際路徑與簽章、PATH 劫持、`NODE_OPTIONS`、npm 全域套件與安裝腳本、Python `.pth`／`sitecustomize`、Claude Code hooks／MCP／plugins |
| **5** | Defender 與事件記錄 | Defender 狀態、偵測歷史（比對竊取程式家族）、排除項目、Defender 1116／5001／5007、PowerShell 4104／400、工作排程器、System 7045／104、Security 4688／4697／4698／4702／1102 |
| **7** | 執行痕跡與即時狀態 | UserAssist、BAM、**最近使用的項目與跳躍清單**、執行中程序（路徑、簽章、父程序異常、映像檔已刪除）、目前 TCP 連線、DNS 快取、hosts 檔、Proxy／PAC／WinHTTP、**瀏覽器擴充功能**（來源、危險權限組合、強制安裝政策）、**BITS 背景傳輸工作**（完成後執行的命令） |
| **6** | Sysinternals 與交叉分析 | Autoruns、Sigcheck（沒有工具時改用內建 Authenticode 加離線憑證鏈驗證）、Sysmon 事件 1／3／22 等，並將所有階段的結果交叉比對 |

*（第 7 階段會在第 6 階段之前執行，讓交叉分析能使用它的結果。）*

## 🧾 報告內容

1. 基本環境與檢查範圍（包含**未能檢查**的項目與原因）
2. **最終判斷**：已確認／高度疑似／可疑／未發現明顯證據／證據不足，並附信心程度與判斷依據
3. 可疑項目清單（路徑、建立與修改時間、SHA256、簽章、可疑原因、風險等級）
4. 持久化機制分析（含瀏覽器擴充功能與 BITS）
5. 入侵時間軸
6. **資訊外洩風險**：本機存在哪些憑證儲存位置（只檢查是否存在，絕不讀取內容）
7. 建議處理方式（刪除檔案、移除持久化、撤銷 Token、更換密碼、登出 Session）
8. Sysinternals 結果與交叉驗證
9. 鑑識完整度評分
10. P0–P3 處置計畫（只顯示指令，**絕不執行**）
11. 執行痕跡與即時系統狀態

## ⚖️ 唯讀保證

| 規則 | 實作方式 |
|---|---|
| 不修改檔案 | 只使用 `Get-*`、`[IO.FileInfo]`、共用讀取模式開檔、`Get-FileHash`、`Get-AuthenticodeSignature`；唯一的寫入是本工具自己的 `Reports\` 資料夾 |
| 不修改登錄 | 只使用 `Get-Item`／`Get-ItemProperty`；Sysinternals EULA 需使用者明確加上參數 |
| 不控制程序／服務 | 只列舉；不停止、不結束程序，不清除 DNS 快取，不取消 BITS 工作 |
| 不執行可疑程式 | 工具版本取自 PE 版本資訊，不實際執行；`.lnk` 以位元組解析，不開啟 |
| 不讀取秘密 | 不開啟 `Login Data`／`Cookies`／`Web Data`／瀏覽器 `Preferences`／認證管理員；`.pass`／`.username` 只取中繼資料 |
| 輸出自動遮蔽 | GitHub／npm／AWS／Google／Slack Token、`sk-` 金鑰、JWT、Bearer、`password=`、網址中的帳密與查詢字串 |
| 不上傳 | 不呼叫 VirusTotal 等線上服務；Sigcheck／Autoruns 不使用 `-v`／`-vt` |
| 不自動提權 | 需要系統管理員的檢查會列為「未能檢查」並說明原因 |

## ⚠️ 已知副作用

PowerShell 會把本工具自己的腳本記錄為 **4104 事件**，每次約 85 筆。`PowerShell/Operational` 記錄預設只有 15 MB 且會循環覆寫，因此**短時間內反覆執行，可能會覆蓋較舊的歷史事件**。建議只執行一次並保留報告資料夾；`data\P5_PowerShellEvents.csv` 會保存掃描當時的 4104 中繼資料。

## 🧪 開發

```powershell
# 輔助函式與解析器的自我測試（不需要 Pester）
powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\Test-FxHelpers.ps1
```

```
Invoke-InfostealerForensics.ps1   進入點
Run-Forensics.cmd                 雙擊啟動
config\indicators.json            竊取程式家族、可疑網域／頂級網域、可信任發行者、憑證儲存位置、錢包擴充功能 ID
src\Core.ps1                      稽核記錄、敏感資料遮蔽、路徑／命令列分析、檔案證據、評分
src\Phase1..7-*.ps1               各階段
src\LnkParser.ps1                 LNK／OLE 複合檔／DestList 解析器
src\Report.ps1                    判斷邏輯與 HTML／Markdown 報告
tests\Test-FxHelpers.ps1          自我測試
```

## 🤝 參與貢獻

歡迎提出 Issue 與 Pull Request，特別需要：
- 🌐 報告的英文（或其他語言）在地化
- 🧬 在 `config/indicators.json` 新增指標（竊取程式家族、C2 網域、錢包擴充功能 ID）
- 🧪 整合測試，以及**移除個人資料後**的誤報回報
- 🧩 在 `feed/catalog.json` 加入更多軟體，讓桌面程式認得出來

請先閱讀 [CONTRIBUTING.md](CONTRIBUTING.md)。鑑識工具的唯讀原則沒有例外。

> ⚠️ 回報問題時**請勿貼上完整報告**。`Reports\` 內含使用者名稱、檔案路徑、已安裝軟體與瀏覽痕跡等個人資料。

## ⭐ 如果這個工具幫上了忙

如果它幫你確認了電腦有沒有被入侵，請幫這個專案**按一顆星星**，讓更多人在貼上下一個「驗證你是人類」指令之前就找到它。

## 免責聲明

這是**初步鑑識 (triage)** 工具，不是安全保證。沒有發現問題，不代表電腦一定乾淨；所有分數都是啟發式評估。沒有持久化、執行後自我刪除的惡意程式，在缺少 Sysmon 或程序建立稽核的情況下可能只留下很少痕跡。如果你認為電腦已被入侵，請**用另一台乾淨的裝置更換密碼**，並考慮重新安裝 Windows。請只在你擁有或已獲授權的電腦上使用。

本專案採用 [MIT 授權](LICENSE)。
