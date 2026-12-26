# antiVirs Linux Version Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Ship antiVirs v2.1.0 with a Linux desktop app and a command line for both platforms, without changing how the Windows app behaves.

**Architecture:** `AntiVirs.Core` targets `net10.0-windows10.0.19041.0` and `net10.0`. Platform code lives in `Platforms/Windows` and `Platforms/Linux` under the same type names, so shared code needs no runtime switch. `AntiVirs.Desktop` is a new Avalonia app over the same `AppServices` that the WPF app uses.

**Tech Stack:** .NET 10, Avalonia 12.2.2, xUnit 2.9, Python 3 standard library for the feed.

**Spec:** `docs/superpowers/specs/2026-12-26-linux-version-design.md`

## Global Constraints

- Every Windows test keeps passing; tests may only be renamed or moved. No visible change in the WPF app.
- The published feed files `vulndb.json.gz`, `catalog.json`, `rules.json` and `manifest.json` keep their schema and scope. Linux data goes in `linux/`.
- No NuGet packages in Core. No root, no service, no kernel module, no self-elevation.
- Nothing is moved or removed without the user's confirmation. The original goes last, after the container has been read back.
- Never open password, cookie, key, credential or wallet files. Names only.
- UI text is Traditional Chinese. Never claim the computer is safe. Unknown is shown as unknown, never as "none".
- Linux data folder: `$XDG_DATA_HOME/antiVirs`, mode 0700; files 0600.
- Linux builds use `InvariantGlobalization`, because libicu may be missing.

## Review Focus

1. Named pipes, sockets and devices below a scanned folder: never opened in a way that blocks. (Task 2)
2. File names that are not UTF-8 or hold control characters: counted as skipped, no crash. (Task 2)
3. `A.sh` and `a.sh` are different files everywhere: cache, results, exclusions. (Task 2)
4. A path swapped for a symbolic link between scan and quarantine: refused, target untouched. (Task 3)
5. inotify watches used up: the uncovered folders are named; no endless retry. (Task 2)

---

### Task 1: Split Core by platform

**Files:** move Windows-only files to `app/src/AntiVirs.Core/Platforms/Windows/`; create `Platforms/Linux/`; move `AppServices.cs`, the text converter's words and `UseRow` from `AntiVirs.App` to `AntiVirs.Core/App/`.

**Interfaces produced** (one implementation per platform):
- `static SignatureInfo FileTrust.Check(string path)`; new `SignatureState.Packaged`, `SignatureInfo.IsTrusted` (Valid or Packaged)
- `static class ExternalEngine { string Name; IContentEngine? Content(); EngineStatus Status(); Task<EngineScan> ScanAsync(string path, CancellationToken) }`
- `PathRules.Comparer`, `PathRules.Comparison`, `PathRules.IsSystemPath(string)`, `PathRules.IsSecretStore(string)`
- `static class UserSecret { byte[] Protect(byte[]); byte[] Unprotect(byte[]) }`
- `sealed class HeldFile : IDisposable { static HeldFile? Open(string path, out QuarantineResult? problem); string Path; Stream Content; string? Origin; int? Mode; QuarantineResult? Remove(); static void RestoreOrigin(QuarantineItem) }`
- `static class SafeFile { static Stream? OpenRead(string path, out string? skip); static bool IsBeingWritten(string path) }`
- `static class FeedLayout { string Folder; IReadOnlyList<string> Files; void Validate(string name, byte[] data) }`
- `static class SoftwareCheck { VulnerabilityReport? Run(FeedUpdater updater) }`
- `AppServices(Action<Action> post)`

- [ ] Move the code, keep every existing test green: `dotnet test app/AntiVirs.slnx` → 146 passed.
- [ ] `dotnet build app/src/AntiVirs.Core -f net10.0` → no errors.
- [ ] Commit.

### Task 2: Linux scanning and monitoring

**Files:** `Platforms/Linux/{Posix,SafeFile,PathRules.Linux,FileKinds.Linux,DpkgDatabase,FileTrust,ScanTargets,Heuristics.Linux,ElfAnalysis,ExternalEngine}.cs`, `feed/linux/rules.json`, `app/tests/AntiVirs.Linux.Tests/`.

- [ ] Tests: FIFO in a scanned folder returns within 2 s; invalid UTF-8 name is counted as skipped; `A.sh`/`a.sh` both reported; ELF named `invoice.pdf` is suspicious; plain ELF is clean; `.desktop` that looks like a PDF and runs `sh -c` is suspicious; reverse shell script is detected; ordinary install scripts are clean; tar.gz with a known hash is detected; symlink loop ends; `~/.ssh/id_ed25519` is never opened; new user service, autostart entry and `.bashrc` line are listed, with secrets masked; the file monitor names folders it cannot watch.
- [ ] Implement, run on Linux, commit.

### Task 3: Linux quarantine

**Files:** `Platforms/Linux/{HeldFile,FileUsers,UserSecret}.cs`.

- [ ] Tests: round trip keeps content, time and mode without setuid; a path swapped for a link to another file is refused and the other file is intact; package files, `/usr`, `/etc` refused; running program reported, stopped after consent, then quarantined; container and settings are 0600 and the folder 0700.
- [ ] Implement, commit.

### Task 4: Linux vulnerability data and matching

**Files:** `feed/build_linux.py`, `feed/test_build_linux.py`, `.github/workflows/feed.yml`, `Platforms/Linux/{DebianVersion,LinuxDistribution,LinuxVulnerabilities,FeedLayout,SoftwareCheck}.cs`.

**Format** `linux/<id>-<version>.json.gz`: `{schema:1, distro, generated, supportedUntil, cves:{id:{p,d,s,e,k,kr}}, fixes:[{s:source, b:[binaries]|null, f:fixedVersion, c:[cve], pro:bool}], kernels:[{r:regex, f:version, c:[cve]}], open:{source:count}}`. `linux/manifest.json` has the same shape as the main manifest.

- [ ] Tests: version order equals `dpkg --compare-versions` for a table with epochs, `~`, `+`, letters and random pairs; binary with `Source: x (v)` uses the source version; running kernel is matched, newer installed kernel gives "restart"; Pro fixes are marked; unsupported release gives a warning, not "no vulnerabilities"; a failed Linux build leaves the Windows feed published.
- [ ] Implement, build the feed locally from real data, commit.

### Task 5: SSH login check

**Files:** `AntiVirs.Core/Remote/SshLogins.cs`, `Platforms/*/SshLog.cs`, `AntiVirs.Cli/Program.cs`.

**Interfaces:** `SshEvent(DateTimeOffset Time, bool Success, string User, string Address, string Method)`; `static SshEvent? SshLogins.Parse(DateTimeOffset, string message)`; `SshReport SshLogins.Analyse(IEnumerable<SshEvent>, IEnumerable<SshSession>, IReadOnlyList<string> known)`; `SshLog.Read(DateTimeOffset since)` returns events, sources read, and sources that could not be read. `Settings.KnownSshAddresses`.

- [ ] Tests: accepted key, password, keyboard-interactive, failed, invalid user, IPv6, a user name crafted to look like a log line; known address, CIDR, IPv4-mapped IPv6; many failures then success; unreadable log is reported as unknown; exit codes 0, 1 (could not check), 2 (unknown address logged in).
- [ ] Implement, commit.

### Task 6: Linux privacy monitoring

**Files:** `Platforms/Linux/{OpenFiles,UploadCounter,SensorUsage,ProgramNames,DocumentRules.Linux,FileTrace}.cs`.

- [ ] Tests: a child that opens documents for reading and sends 300 KB is reported as a warning; write-only files are ignored; `.ssh/id_*` read by an unknown program is a warning, by `ssh` nothing; PipeWire output with a microphone and a screen stream is parsed; missing PipeWire gives "unknown".
- [ ] Implement, commit.

### Task 7: Linux desktop app

**Files:** `app/src/AntiVirs.Desktop/` with the same six pages.

- [ ] Views, tray with fallback, notifications over D-Bus, single instance, start at login, bundled font.
- [ ] Run under WSLg; screenshots of all pages in light and dark; the quarantine flow from detection to restore.
- [ ] Commit.

### Task 8: Packages, CI and documents

**Files:** `app/package-linux.sh`, `.github/workflows/ci.yml`, `app/publish.ps1` (adds `antivirs-cli.exe`), both READMEs, `SECURITY.md`, `_work/release.md`.

- [ ] `.deb` and `.tar.gz` for x64 and arm64; install, run, remove in clean Debian and Ubuntu containers on CI.
- [ ] CI runs the shared and Linux tests on Ubuntu and all Windows jobs as before.

### Task 9: Checks before release

- [ ] Full scan of a clean Ubuntu desktop package set: 0 detections, or each one explained and fixed.
- [ ] Whole-branch review, then ask before pushing or publishing.
