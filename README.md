<div align="center">

# 🛡️ antiVirs

**Open-source antivirus companion for Windows and Linux, and infostealer forensics for Windows**

Real-time file checks · quarantine you control · your installed software matched against regularly updated data on known-exploited vulnerabilities

[![CI](https://github.com/RSMN574/antiVirs/actions/workflows/ci.yml/badge.svg)](https://github.com/RSMN574/antiVirs/actions/workflows/ci.yml)
[![Vulnerability feed](https://github.com/RSMN574/antiVirs/actions/workflows/feed.yml/badge.svg)](https://github.com/RSMN574/antiVirs/actions/workflows/feed.yml)
[![Release](https://img.shields.io/github/v/release/RSMN574/antiVirs)](https://github.com/RSMN574/antiVirs/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
![Windows 10/11](https://img.shields.io/badge/Windows-10%20%7C%2011-0078D6?logo=windows&logoColor=white)
![Linux](https://img.shields.io/badge/Linux-x64%20%7C%20arm64-FCC624?logo=linux&logoColor=black)

**English** | [繁體中文](README.zh-TW.md)

</div>

---

This repository holds two separate tools:

| | What it does | Changes your computer? |
|---|---|---|
| **[Desktop app](#desktop-app)** (`app/`), Windows and Linux | Scans, watches for new threats, finds vulnerable software | Only when you confirm a quarantine |
| **[Forensic tool](#forensic-tool)** (PowerShell), Windows | One-off report: "was this PC hit by an infostealer?" | Never. Strictly read-only |

# Desktop app

Downloads are on the [Releases](https://github.com/RSMN574/antiVirs/releases/latest) page. The interface is in Traditional Chinese.

- **Windows 10 / 11**: unzip and start `antiVirs.exe`. There is nothing to install and no administrator rights are needed.
- **Debian, Ubuntu and relatives**: [install with apt](#install-with-apt), the desktop app or only the command line.
- **Other Linux distributions**: unpack the `.tar.gz` and start `./antivirs`. See [Linux](#linux) for what differs.

> The program is not code-signed, so Windows SmartScreen will warn about it. Compare the download with the published SHA-256, or [build it yourself](#build-the-app).

- **Scan**: quick, full, or a folder of your choice. It uses hash signatures, content rules, digital signatures, behaviour traits, and the antivirus already in Windows (AMSI and Microsoft Defender).
- **Real-time monitoring**: new files in Downloads, Desktop, Temp and the startup folders, newly started programs, and new autostart entries.
- **Privacy**: which programs use the camera, microphone, location or screen capture, with an alert on first use. It also lists programs that read your documents and sent data in the same period, and warns when a program reads another browser's password or cookie files.
- **Quarantine**: encrypted, restorable, and only after you confirm. Nothing is ever deleted automatically. Windows components and files signed by Microsoft are refused.
- **Vulnerabilities**: compares your Windows build and installed programs with public vulnerability data. Known-exploited holes come first, then exploitation probability (EPSS), then severity (CVSS).

This list describes Windows. [Linux](#linux) uses what that system offers instead.

## Linux

### Install with apt

For Debian 12 and later, Ubuntu 22.04 and later, and their relatives, on x64 and arm64. Add the repository once:

```bash
sudo curl -fsSLo /etc/apt/sources.list.d/antivirs.sources https://rsmn574.github.io/antiVirs/apt/antivirs.sources
sudo apt update
```

Then install one of the two. Updates come with `sudo apt upgrade`.

```bash
sudo apt install antivirs        # desktop app, includes the command line
sudo apt install antivirs-cli    # command line only, for servers
```

To remove everything: `sudo apt purge antivirs antivirs-cli` and `sudo rm /etc/apt/sources.list.d/antivirs.sources`. The repository is signed, and its key is trusted for this repository only. Without the repository, download both `.deb` files from the [Releases](https://github.com/RSMN574/antiVirs/releases/latest) page and run `sudo apt install ./antivirs*.deb`.

### What differs

The same six pages, with these differences:

- **Scan**: signatures, content rules for Linux malware and behaviour traits. If ClamAV is installed it can be used as well. Files that match an installed package are only checked against signatures and rules.
- **Real-time monitoring**: Downloads, Desktop, temporary and autostart folders, newly started programs, and new entries in XDG autostart, systemd, cron and shell login scripts.
- **Vulnerabilities**: installed packages are compared with the security data of **Debian and Ubuntu** themselves, so a fix that was backported to an older version counts as fixed. The app shows the update command and you run it. Kali is compared with Debian sid, as a rough guide. Fedora, RHEL, Arch and openSUSE are not supported yet, and the page says so.
- **Privacy**: microphone and screen recording from PipeWire or PulseAudio, cameras from open devices. There is no reliable record of location use. Programs of other users are not visible.
- **Quarantine**: files of installed packages and of the system are refused. Remove the package instead.
- The app refuses to run as root. Checks that need it are in `sudo antivirs-cli`.
- GNOME shows no tray icons by itself. The app asks before it goes on in the background there.

## Command line

`antivirs-cli` ([Linux](#install-with-apt)) or `antivirs-cli.exe` (in the Windows download) does the same checks without a desktop. It only reports; it never moves or deletes a file.

| Command | |
|---|---|
| `antivirs-cli update` | Download the vulnerability data and signatures |
| `antivirs-cli vuln` | Known vulnerabilities in the installed software |
| `antivirs-cli scan --quick`, `--full` or a path | Scan |
| `antivirs-cli ssh [--days N]` | Which addresses logged in to this computer over SSH, successful and failed. Unknown addresses are marked |
| `antivirs-cli ssh trust <address>` | Mark your own address or network as known (`forget` removes it, `known` lists them) |
| `antivirs-cli status` | Protection status |

Exit code 0 means nothing was found, 1 that something could not be checked, 2 that something needs attention. An address you do not know is not proof of a break-in: it may be your own phone or a new provider address. On Linux the SSH log usually needs `sudo`.

## What it cannot do

The first points are about Windows; the rest applies to both.

- **It does not replace Microsoft Defender. Keep Defender on.** Blocking a program *before* it runs needs a kernel driver signed by Microsoft. This app runs in user mode and reacts right after a file appears or a program starts.
- On Linux too, files are checked right after they appear, not before they run, and the app has no kernel module.
- **Vulnerability data is not virus signatures.** A CVE says which software has a hole. It does not identify malware, and a vulnerable program does not mean you were attacked.
- **It cannot see what a program sent.** "Read documents and uploaded" means both happened within ten minutes. Cloud drives and backup tools do this all the time.
- By default open files are checked about once a second, so a file that is read and closed at once can be missed. Upload totals from Windows arrive about once a minute. *Precise mode* records reads and uploads as they happen, but Windows only allows it to administrators, so you start it yourself. It can still miss a cached file that a program maps into memory instead of reading.
- Camera and microphone use comes from the records Windows keeps. Malware with administrator rights could avoid or change them.
- Without an abuse.ch key it has only a few built-in signatures and relies on traits, AMSI and Defender.
- Only software it can recognise is checked for vulnerabilities. The app shows how many programs that is. Office click-to-run and Java are not version-matched.
- A clean result is not proof that a computer is clean.

## Where the data comes from

A GitHub Actions workflow is scheduled to rebuild the data every hour, but GitHub often starts it late: expect a new copy every few hours. The app checks for one every hour.

| Source | Used for |
|---|---|
| [NVD](https://nvd.nist.gov/) | Severity and affected versions |
| [CVE.org](https://www.cve.org/) | New CVEs that NVD has not analysed yet |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Vulnerabilities known to be exploited |
| [FIRST EPSS](https://www.first.org/epss/) | Probability of exploitation |
| [Ubuntu](https://ubuntu.com/security/oval) and [Debian](https://security-tracker.debian.org/) security data | Which package version fixes which vulnerability |
| [MalwareBazaar](https://bazaar.abuse.ch/) (optional) | SHA-256 of recent malware. Needs your own free abuse.ch Auth-Key, stored on your PC: encrypted on Windows, in a file only you can read on Linux |

This product uses data from the NVD API but is not endorsed or certified by the NVD.

## Privacy

Your software list is compared **on your PC** and never uploaded. Privacy monitoring looks at file names and sizes, never at the content, and the names are not saved. antiVirs has no telemetry and uploads no files. It only downloads the public data above. Microsoft Defender follows your own Windows settings, which may include cloud checks.

## Build the app

Needs the [.NET 10 SDK](https://dotnet.microsoft.com/download).

```powershell
dotnet test app\AntiVirs.slnx
powershell -NoProfile -ExecutionPolicy Bypass -File .\app\publish.ps1
```

On Linux:

```bash
dotnet build app/tests/AntiVirs.Linux.Tests && bash app/tests/run-linux-tests.sh
bash app/package-linux.sh x64     # or arm64
```

The results are written to `dist/`. The data builders are `feed/build_feed.py` and `feed/build_linux.py` (Python standard library only).

---

# Forensic tool

**A read-only triage tool that answers one question: _"Was this Windows PC hit by an infostealer?"_**

RedLine · Lumma · Vidar · Raccoon · StealC · AMOS/Atomic · fake-CAPTCHA "ClickFix" · malicious npm / Python / Node.js droppers

The app's release zip includes it in the `forensics` folder, and the app can start it from the settings page.

## Why this exists

Infostealers don't encrypt your files or show a ransom note. They run for a few seconds, grab your **browser passwords, session cookies, Discord/Telegram tokens, crypto wallets, SSH keys and API tokens**, upload them, and often **delete themselves**. Antivirus "no threats found" tells you very little about what happened last week.

This tool collects the traces they leave behind (persistence, dropped files, execution history, download origin, PowerShell logs, browser extensions, network state) and produces a **scored, evidence-based report** with a clear verdict, a timeline, and a list of which credentials are at risk.

It is built for **people who need an answer before they start changing passwords**: developers, IT support, incident responders, and anyone who just ran a "cracked" installer or pasted a command from a fake CAPTCHA page.

## ✨ Highlights

- **🛡️ Strictly read-only.** It never deletes, quarantines, kills, or modifies anything, and never touches the registry. Every query is written to `audit.log`.
- **🔐 Never reads your secrets.** It does not open `Login Data`, `Cookies` or Credential Manager. Tokens, API keys, JWTs and passwords in command lines are masked in the output automatically.
- **📦 Zero dependencies.** It runs on the built-in Windows PowerShell 5.1. Nothing to install and nothing is uploaded.
- **🧠 Evidence-based verdict, not keyword panic.** Every finding has a score and a reason. "Highly suspicious" requires high-risk evidence in **two independent evidence classes**, or a cross-correlated item. Unsigned is not the same as malicious.
- **🧩 Covers modern delivery chains**: ClickFix / fake CAPTCHA (`Win+R` RunMRU), `irm | iex`, `mshta`, LOLBins, malicious npm `postinstall` scripts, Python `.pth` / `sitecustomize` hijacks, `uv`, and AI-coding-agent configs (Claude Code hooks / MCP servers).
- **🗂️ Pure byte-level artifact parsers**: LNK, OLE Compound File and Jump List `DestList`, UserAssist (ROT13), WinHTTP proxy blobs. No COM objects, and shortcut targets are never opened.
- **📊 Reports you can act on**: HTML + Markdown + CSV/JSON. Includes a verdict, a timeline, a credential-exposure table, P0–P3 remediation steps (as suggestions only), and a coverage score so you know what was *not* checked.

## 🚀 Quick start

```powershell
# 1. Download / clone this repo
git clone https://github.com/RSMN574/antiVirs.git
cd antiVirs

# 2. Run (as a normal user is fine; admin unlocks Security log, WMI, BAM, Sysmon events)
powershell -NoProfile -ExecutionPolicy Bypass -File .\Invoke-InfostealerForensics.ps1 -OpenReport
```

Or just double-click **`Run-Forensics.cmd`**.

A full scan takes about **5–8 minutes**. The report is written to `Reports\<timestamp>_<computer>\Report.html`.

> `-ExecutionPolicy Bypass` applies only to this one process. It does not change system policy. `-NoProfile` avoids loading a possibly-tampered PowerShell profile.

### Common options

| Option | Description |
|---|---|
| `-Phase 1,4,7` | Run only selected phases (see below). The report is always generated |
| `-DaysBack 90` | Look-back window for events and "recent" activity (default 30) |
| `-SysinternalsPath C:\Tools` | Folder with official `autorunsc64.exe` / `sigcheck64.exe` (also searches `.\tools`) |
| `-AcceptSysinternalsEula` | Opt-in: lets Sysinternals write its EULA flag to HKCU (the only registry write, and only if you ask) |
| `-PythonPath <python.exe>` | Python used to query browser **download history** read-only (it must be PSF-signed) |
| `-NoBrowserHistory` | Skip browser download history |
| `-OpenReport` | Open the HTML report when finished |

## 🔬 What it checks

| Phase | Area | Highlights |
|---|---|---|
| **1** | Persistence | Run/RunOnce (+Policies, WOW64, StartupApproved), Winlogon, AppInit, BootExecute, IFEO / SilentProcessExit, HKCU COM hijack, Active Setup, Cmd AutoRun, Startup folder (LNK targets), services (+ServiceDll), drivers outside System32, scheduled tasks, WMI event subscriptions, PowerShell profiles |
| **2** | Dropped files | Bounded scan of user-writable locations: IOC file names (`.agent`, `.pass`…; metadata only), random names, system-binary masquerading, double extensions, renamed interpreters, SHA256 + Authenticode + PE metadata + Mark-of-the-Web |
| **3** | Timeline & origin | ±30 min activity windows around suspicious items, installed software, MSI events, winget/Scoop/Chocolatey, Zone.Identifier, browser **download** history (Chromium + Firefox; download tables only) |
| **4** | History & dev tools | PSReadLine / bash / zsh history, **RunMRU (ClickFix)**, Windows Terminal, real paths/signatures of node/npm/python/uv/git/claude, PATH hijacking, `NODE_OPTIONS`, npm global packages & install scripts, Python `.pth` / `sitecustomize`, Claude Code hooks / MCP / plugins |
| **5** | Defender & event logs | Defender status, detection history (stealer-family matching), exclusions, Defender 1116/5001/5007, PowerShell 4104/400, Task Scheduler, System 7045/104, Security 4688/4697/4698/4702/1102 |
| **7** | Execution traces & live state | UserAssist, BAM, **Recent LNK & Jump Lists**, running processes (path, signature, parent anomalies, deleted images), live TCP connections, DNS cache, hosts file, proxy/PAC/WinHTTP, **browser extensions** (source, dangerous permission combos, force-install policies), **BITS jobs** (notify command lines) |
| **6** | Sysinternals & correlation | Autoruns, Sigcheck (or a built-in Authenticode + offline X509 chain fallback), Sysmon events 1/3/22/…, and a cross-correlation table across all phases |

*(Phase 7 runs before phase 6 so the correlation step can use its results.)*

## 🧾 The report

1. Environment & scope (including what could **not** be checked and why)
2. **Verdict**: `Confirmed` / `Highly suspicious` / `Suspicious` / `No clear evidence` / `Insufficient evidence`, with confidence and reasoning
3. Suspicious items (path, timestamps, SHA256, signature, reasons, risk)
4. Persistence analysis (incl. browser extensions and BITS)
5. Intrusion timeline
6. **Credential exposure**: which secret stores exist on this machine (existence only, never content)
7. Recommended actions (delete / remove persistence / revoke tokens / change passwords / sign out sessions)
8. Sysinternals results & cross-correlation
9. Forensic coverage score
10. P0–P3 remediation plan (commands are shown, **never executed**)
11. Execution traces & live system state

> The report is currently written in **Traditional Chinese**. English localization is a great first contribution. See [CONTRIBUTING.md](CONTRIBUTING.md).

## ⚖️ Read-only guarantees

| Rule | How |
|---|---|
| No file changes | Only `Get-*`, `[IO.FileInfo]`, shared-read file opens, `Get-FileHash`, `Get-AuthenticodeSignature`. The only writes are to its own `Reports\` folder |
| No registry changes | `Get-Item` / `Get-ItemProperty` only. The Sysinternals EULA write is opt-in |
| No process / service control | Enumerates only; never stops, kills, flushes DNS or cancels BITS jobs |
| Never runs suspicious code | Tool versions come from PE metadata, not from executing them; `.lnk` files are parsed as bytes |
| Never reads secrets | No `Login Data` / `Cookies` / `Web Data` / browser `Preferences` / Credential Manager; `.pass` / `.username` files: metadata only |
| Masked output | GitHub/npm/AWS/Google/Slack tokens, `sk-` keys, JWTs, Bearer, `password=`, URL credentials and query strings |
| Nothing uploaded | No VirusTotal or other online lookups; Sigcheck/Autoruns never use `-v`/`-vt` |
| No self-elevation | Admin-only checks are listed as "not checked" instead |

## ⚠️ Known side effect

PowerShell logs this tool's own scripts as **4104 events** (about 85 per run). The `PowerShell/Operational` log is a 15 MB circular log by default, so **running the tool repeatedly in a short time can push out older history**. Run it once and keep the report folder; `data\P5_PowerShellEvents.csv` preserves the 4104 metadata seen at scan time.

## 🧪 Development

```powershell
# Unit tests for helpers and parsers (no Pester needed)
powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\Test-FxHelpers.ps1
```

```
Invoke-InfostealerForensics.ps1   entry point
Run-Forensics.cmd                 double-click launcher
config\indicators.json            stealer families, suspicious domains/TLDs, trusted publishers, credential stores, wallet extension IDs
src\Core.ps1                      audit log, masking, path/command-line analysis, file evidence, scoring
src\Phase1..7-*.ps1               the phases
src\LnkParser.ps1                 LNK / OLE Compound File / DestList parsers
src\Report.ps1                    verdict logic + HTML/Markdown report
tests\Test-FxHelpers.ps1          self-tests
```

## 🤝 Contributing

Issues and PRs are welcome, especially:
- 🌐 English (or other) report localization
- 🧬 New indicators in `config/indicators.json` (stealer families, C2 domains, wallet extension IDs)
- 🧪 Integration tests and false-positive reports, **with personal data removed**
- 🧩 More programs in `feed/catalog.json`, so the app can recognise them

Please read [CONTRIBUTING.md](CONTRIBUTING.md). The forensic tool's read-only rule is non-negotiable.

## ⭐ If this helped you

If this tool helped you figure out whether a machine was compromised, please **star the repo**. It helps other people find it before they paste the next "verify you are human" command.

## Disclaimer

This is a **triage** tool, not a guarantee. A clean result does not prove a machine is clean; scores are heuristics. Self-deleting malware with no persistence may leave few traces without Sysmon or process-creation auditing. If you believe a machine is compromised, **change passwords from a different, clean device** and consider reinstalling Windows. Use only on systems you own or are authorized to examine.

Licensed under the [MIT License](LICENSE).
