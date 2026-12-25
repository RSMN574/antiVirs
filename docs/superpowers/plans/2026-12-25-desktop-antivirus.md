# Desktop antivirus implementation plan

**Goal:** the app described in `../specs/2026-12-25-desktop-antivirus-design.md`.
**Architecture:** hourly Python feed builder -> `AntiVirs.Core` class library -> WPF app and a small CLI.
**Tech stack:** .NET 10 (`net10.0-windows`), WPF, xUnit, Python 3 standard library.

## Constraints

- The forensic tool (`src/`, `Invoke-InfostealerForensics.ps1`) is not modified.
- Core has no NuGet dependencies. Every destructive call sits behind an explicit user confirmation in the UI.

## Review focus

1. A locked, vanished or cloud-only file during a scan is skipped and counted, never a crash.
2. A corrupt or truncated feed download leaves the previous database in use.
3. A restore onto an existing file refuses instead of overwriting.
4. Odd versions (`2.6.12-I001`, `6.2.7 (49583)`, `24.08 beta`) never throw or invert a comparison.
5. A zip bomb or password-protected zip stops at the limits.

## Tasks

- [ ] 1. Feed: `feed/build_feed.py`, `feed/catalog.json`, `feed/test_build_feed.py`, `.github/workflows/feed.yml`
- [ ] 2. Core scanning: `Scanning/` (hash store, rules, signature, PE, heuristics, AMSI, Defender, scanner)
- [ ] 3. Core quarantine: `Quarantine/QuarantineStore.cs`, allow list, history
- [ ] 4. Core vulnerabilities: `Vulnerabilities/` (version compare, inventory, matcher), `Updates/FeedUpdater.cs`, `Updates/MalwareBazaarUpdater.cs`
- [ ] 5. Core monitoring: `Monitoring/` (file watcher, process watcher, autostart watcher)
- [ ] 6. App: overview, scan, vulnerabilities, quarantine, settings, tray
- [ ] 7. End-to-end checks, CI, README

Each task ends with its tests passing.
