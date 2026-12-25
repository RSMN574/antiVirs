# antiVirs desktop antivirus: design

Approved by the owner on 2026-12-25 ("照這個設計做").

## Intent

Turn antiVirs from a one-shot forensic script into a resident Windows protection app, and keep it
continuously supplied with public vulnerability data. The existing PowerShell forensic tool stays
**read-only and unchanged**; the new app is a separate program that can launch it.

## Goals

- Scan: quick, full and custom. Local hash signatures, content rules, Authenticode, heuristics, AMSI and Defender.
- Real-time monitoring of downloads, desktop, temp, autostart locations and newly started programs.
- Quarantine only after the user confirms. Restorable. Nothing is deleted automatically.
- Match installed software and the Windows build against known vulnerabilities, ordered KEV, then EPSS, then CVSS.
- Vulnerability data rebuilt hourly on GitHub and polled hourly by the app. The software list never leaves the PC.
- Traditional Chinese UI: overview, scan, vulnerabilities, quarantine, settings. Tray icon.

## Non-goals and limits (state these plainly in the UI and README)

- It does not replace Defender. Blocking before execution needs a Microsoft-signed kernel driver. This app is user-mode and detects right after a file appears or a program starts.
- CVE data says which software has a hole. It does not identify viruses.
- No kernel code, no service, no self-elevation, no telemetry, no file upload.
- Windows Server, Java update-style versions and Office click-to-run builds are not version-matched.

## Anti-goals

- Quarantining a Windows component or a validly signed Microsoft file.
- Losing a file: the original is removed only after the quarantined copy has been read back and verified.
- Claiming "your PC is safe". The UI says what was checked and what was found.

## Approaches considered

| Approach | Trade-off | Decision |
|---|---|---|
| C# / .NET desktop app (WPF), user mode | Good UI and speed; detects after the fact | **Chosen** |
| Extend the PowerShell tool | No build step; too slow for resident monitoring, poor UI, breaks its read-only promise | Rejected |
| Kernel minifilter + ELAM | Blocks before execution; needs an EV certificate, Microsoft signing and MVI membership | Rejected |

## Privacy monitoring (added on request, 2026-12-25)

- Camera, microphone, location, screen capture, contacts: read from the Windows consent store every 2 seconds.
- Documents and uploads, normal mode: names of files that programs hold open (handles copied without read access), joined
  with the Windows per-program data usage counters. Each program is sampled at most as often as it is cheap to do so.
- Precise mode: a real-time event trace (Kernel-File, Kernel-Network). Needs administrator rights; the user starts it.
- A finding needs documents read and data sent within 10 minutes. Warning: unsigned program or script host with 5 or more
  documents, or any such program reading another browser's password or cookie files. Everything else is listed quietly.
- It only reports. It never stops a program or changes a Windows permission.

## Data sources

| Source | Used for |
|---|---|
| NVD 2.0 bulk feeds | CVSS, CPE version ranges |
| CVE.org (cvelistV5 releases, hourly deltas) | New CVEs and version ranges NVD has not analysed |
| CISA KEV | Known-exploited flag, date added, ransomware use |
| FIRST EPSS | Exploitation probability |
| MalwareBazaar (optional) | SHA-256 signatures. Needs the user's own free Auth-Key, stored with DPAPI |

CVE Find, ZerodAI and cve.mitre.org repackage the same data and are not fetched.

## Feed

`feed/build_feed.py` (Python standard library only) runs hourly in GitHub Actions. It keeps its state in
the orphan branch `feed`, applies NVD "modified" and CVE.org deltas, and does a full rebuild when the
state is missing, has an old schema, or is more than 6 days behind. Output: `vulndb.json.gz` and `manifest.json`
(SHA-256, size, source timestamps). The app checks the hash before replacing its copy, keeps the old copy on any
failure, and shows a warning when data is older than 24 hours.

## Matching rules

- `feed/catalog.json` maps display names to product keys for common Windows software.
- Otherwise a product matches only if its normalised name equals the product **and** the vendor appears in the publisher.
- An entry with no version bounds is ignored, because it cannot be verified.

## Verdicts

- **Malicious**: known hash, Defender/AMSI detection, or a high-confidence rule.
- **Suspicious**: heuristic score of 50 or more from at least two independent signals. Being unsigned alone is never enough.

## Quarantine

AES-GCM container, key wrapped with DPAPI for the current user. Sequence: open exclusively, encrypt, flush, read back
and compare SHA-256, then delete through the same handle. Refused: Windows directory, valid Microsoft signature, the app itself.
Programs in use are reported; ending them needs a second confirmation. Restore never overwrites an existing file.

## Privacy

Browser password and cookie databases are never opened. Cloud-only files are skipped, not downloaded.
