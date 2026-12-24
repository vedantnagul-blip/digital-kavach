# Phase 7 — Windows acceptance run

Run once from the repository root in PowerShell with the project virtual environment activated.

## Safe acceptance run

```powershell
.\.venv\Scripts\Activate.ps1
Set-ExecutionPolicy -Scope Process Bypass
.\scripts\phase7_windows_acceptance.ps1
```

The script checks the configured live database without changing it, backs it up, restores it to a separate isolated path, checks the restored copy, runs Phase 7 tests on the Windows host, confirms the unauthenticated dashboard refuses non-loopback binding, and records a Windows ACL review. It never restores over the live database.

The report is written under the user's LOCALAPPDATA folder in DigitalKavach\phase7-acceptance\<timestamp>\phase7-acceptance-report.json.

A REVIEW ACL result is deliberately not auto-approved. Inspect owner and inherited permissions in Windows Security or icacls; only the intended Windows account and administrators should have write access to the database and backup directory.

## SMTP delivery test

Set the SMTP variables in the current PowerShell process or inject them from an approved secret store. Do not paste passwords into chat or save them in this repository.

Required: DK_SMTP_HOST, DK_SMTP_PORT (587 for STARTTLS or 465 for implicit TLS), DK_SMTP_FROM and DK_SMTP_TO. Add DK_SMTP_USER and DK_SMTP_PASSWORD only when required by the relay.

Then run:

```powershell
.\scripts\phase7_windows_acceptance.ps1 -SendTestEmail
```

This sends one real email to DK_SMTP_TO. Verify it arrives, including spam/quarantine folders. SMTP submission success alone does not prove inbox delivery.

## Completion evidence

Phase 7 can be signed off only when the live database health check passes, backup and isolated restore pass on the actual Windows host, restored-copy health passes, Phase 7 tests pass on that host, loopback restriction passes, ACL review has no unresolved broad write access, and the test email is received by the monitored mailbox.

Record the report path, test date, Windows host, reviewer and exceptions in the private deployment record. Do not upload database backups, SMTP secrets, real messages or URLs.
