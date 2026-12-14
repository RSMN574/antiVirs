# Contributing

Thanks for helping! This project has a few hard rules that every change must respect.

## Non-negotiable rules

1. **Read-only.** No file deletes/moves/renames/writes outside the tool's own `Reports\` folder. No registry writes. No stopping services/processes, flushing DNS, cancelling BITS jobs, etc.
2. **Never execute what you are investigating.** Get versions from PE metadata, parse LNK files as bytes, never launch targets.
3. **Never read secrets.** Do not open browser `Login Data`, `Cookies`, `Web Data`, `Preferences`, Credential Manager, or the content of `.pass`/`.username`/`.id` files. Anything that might contain a token must go through `Protect-FxText` before it is written anywhere.
4. **Nothing leaves the machine.** No online lookups (VirusTotal etc.), no telemetry.
5. **No self-elevation.** If a check needs admin, record it with `Add-FxSkipped` / `Add-FxCoverage -Status Skipped`.
6. **Every query is audited.** Use `Invoke-FxStep` / `Write-FxAudit`.
7. **Explain every score.** A finding must have human-readable reasons; one weak signal must not produce a "High".

## Development

- Target **Windows PowerShell 5.1** (the version every Windows 10/11 ships with). Watch out for 5.1 quirks: `@()` around `List[object]`, case-insensitive variable names (`$p` == `$P`), hex literals ≥ `0x80000000` being negative `Int32`.
- Files are **UTF-8 with BOM** (required for non-ASCII text in PowerShell 5.1).
- Run the tests before opening a PR:

  ```powershell
  powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\Test-FxHelpers.ps1
  ```

- Add a test for every new parser or scoring rule.

## Privacy when reporting issues

Never attach a full report. `Reports\` contains user names, paths, installed software and browsing artifacts. Share only the sanitized finding.

## Good first issues

- English localization of the report (`src/Report.ps1`)
- More Jump List AppID → application names (`$script:FxJumpListAppIds`)
- New indicators in `config/indicators.json`
