[CmdletBinding()]
param(
    [string]$Python = "python",
    [string]$DatabasePath = "",
    [string]$ModelsPath = "models/saved",
    [string]$EvidenceDirectory = "",
    [switch]$SendTestEmail
)
$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Set-Location $RepoRoot
if (-not $DatabasePath) { if ($env:DK_DB_PATH) { $DatabasePath = $env:DK_DB_PATH } else { $DatabasePath = "data/processed/digital_kavach.db" } }
if (-not [IO.Path]::IsPathRooted($DatabasePath)) { $DatabasePath = Join-Path $RepoRoot $DatabasePath }
if (-not [IO.Path]::IsPathRooted($ModelsPath)) { $ModelsPath = Join-Path $RepoRoot $ModelsPath }
if (-not $EvidenceDirectory) { $EvidenceDirectory = Join-Path $env:LOCALAPPDATA "DigitalKavach\phase7-acceptance" }
New-Item -ItemType Directory -Force -Path $EvidenceDirectory | Out-Null
$stamp = Get-Date -Format "yyyyMMdd-HHmmss"
$work = Join-Path $EvidenceDirectory $stamp
New-Item -ItemType Directory -Force -Path $work | Out-Null
$results = [System.Collections.Generic.List[object]]::new()
function Add-Result([string]$Name, [string]$Status, [string]$Details) {
    $results.Add([pscustomobject]@{ check=$Name; status=$Status; details=$Details; checked_at=(Get-Date).ToUniversalTime().ToString("o") })
}
function Invoke-PythonCheck([string]$Name, [string[]]$Arguments) {
    $output = & $Python @Arguments 2>&1
    $exitCode = $LASTEXITCODE
    $safeOutput = ($output | Out-String).Trim()
    if ($safeOutput.Length -gt 4000) { $safeOutput = $safeOutput.Substring(0,4000) }
    if ($exitCode -eq 0) { Add-Result $Name "PASS" $safeOutput } else { Add-Result $Name "FAIL" ("exit=" + $exitCode + "; " + $safeOutput) }
    return ($exitCode -eq 0)
}
if (Test-Path -LiteralPath $DatabasePath -PathType Leaf) {
    [void](Invoke-PythonCheck "live_database_health" @("scripts/healthcheck.py","--db-path",$DatabasePath,"--models-dir",$ModelsPath))
    $backup = Join-Path $work "live-database-backup.sqlite3"
    $restored = Join-Path $work "isolated-restore.sqlite3"
    $backupOk = Invoke-PythonCheck "backup_live_database" @("scripts/backup_database.py","--source",$DatabasePath,"--output",$backup)
    if ($backupOk) {
        $restoreOk = Invoke-PythonCheck "restore_to_isolated_copy" @("scripts/restore_database.py","--backup",$backup,"--output",$restored)
        if ($restoreOk) { [void](Invoke-PythonCheck "restored_database_health" @("scripts/healthcheck.py","--db-path",$restored,"--models-dir",$ModelsPath)) }
    }
} else { Add-Result "live_database_health" "BLOCKED" ("Database file not found: " + $DatabasePath) }
[void](Invoke-PythonCheck "phase7_targeted_tests" @("-m","pytest","tests/test_phase7_security_backup.py","tests/test_phase7_healthcheck.py","tests/test_phase7_monitor_validation.py","-q","--tb=short"))
$monitorOutput = & $Python "scripts/local_monitor.py" "--host" "0.0.0.0" 2>&1
$monitorExit = $LASTEXITCODE
if ($monitorExit -ne 0 -and (($monitorOutput | Out-String) -match "loopback only")) { Add-Result "monitor_non_loopback_block" "PASS" "Unauthenticated monitor refused 0.0.0.0." } else { Add-Result "monitor_non_loopback_block" "FAIL" ("Unexpected exit=" + $monitorExit) }
foreach ($target in @($DatabasePath,$EvidenceDirectory)) {
    if (Test-Path -LiteralPath $target) {
        $acl = Get-Acl -LiteralPath $target
        $broad = @()
        foreach ($rule in $acl.Access) {
            $sid = $null
            try { $sid = $rule.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value } catch {}
            $write = (($rule.FileSystemRights.ToString()) -match "Write|Modify|FullControl")
            if ($write -and $sid -in @("S-1-1-0","S-1-5-11","S-1-5-32-545")) { $broad += ($rule.IdentityReference.Value + ":" + $rule.FileSystemRights) }
        }
        if ($broad.Count -eq 0) { Add-Result ("acl_review:" + $target) "REVIEW" ("Owner=" + $acl.Owner + "; inspect inherited ACLs manually.") }
        else { Add-Result ("acl_review:" + $target) "FAIL" ("Broad write grants: " + ($broad -join ", ")) }
    }
}
if ($SendTestEmail) {
    $smtp = & $Python "-c" "from scripts.local_monitor import send_email_alert; ok, detail = send_email_alert('[Digital Kavach] Phase 7 acceptance test', 'Operator-requested SMTP test. No message or URL content included.'); print(('PASS:' if ok else 'FAIL:') + detail); raise SystemExit(0 if ok else 2)" 2>&1
    if ($LASTEXITCODE -eq 0) { Add-Result "smtp_submission" "PASS" (($smtp | Out-String).Trim()) } else { Add-Result "smtp_submission" "FAIL" (($smtp | Out-String).Trim()) }
} else { Add-Result "smtp_submission" "NOT_RUN" "Run again with -SendTestEmail after configuring DK_SMTP_* variables. Verify actual inbox receipt." }
$reportPath = Join-Path $work "phase7-acceptance-report.json"
$report = [pscustomobject]@{ project="Digital Kavach"; host=$env:COMPUTERNAME; database_path=$DatabasePath; models_path=$ModelsPath; evidence_directory=$work; results=$results; note="No SMTP credentials or prediction content are collected. REVIEW and NOT_RUN items need operator action." }
$report | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $reportPath -Encoding UTF8
$results | Format-Table -AutoSize
Write-Host ""
Write-Host ("Evidence report: " + $reportPath)
if (@($results | Where-Object { $_.status -eq "FAIL" }).Count -gt 0) { exit 1 }
if (@($results | Where-Object { $_.status -in @("BLOCKED","REVIEW","NOT_RUN") }).Count -gt 0) { exit 2 }
exit 0
