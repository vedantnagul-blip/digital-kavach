[CmdletBinding()]
param(
    [switch]$RunTests,
    [string]$OutputPath = "reports/phase1/local_windows_baseline.json"
)

$ErrorActionPreference = "Continue"
$results = [ordered]@{
    captured_at = (Get-Date).ToString("o")
    computer = $env:COMPUTERNAME
    os = [System.Environment]::OSVersion.VersionString
    working_directory = (Get-Location).Path
    python = $null
    pip = $null
    pytest = $null
    cli_help = $null
    environment_check = $null
    model_artifacts = @()
    model_metadata = @()
    database_files = @()
    local_data_files = @()
    test_run = $null
    limitations = @(
        "This report is generated on the operator's Windows machine; do not replace it with GitHub CI results.",
        "No dataset is downloaded, no model is trained, and no model/database/data file is modified by this script.",
        "Model artifact hashes are calculated only for files already present.",
        "Local raw/processed/external data inventory records path, size and timestamp only; SQLite files are hashed without opening or modifying them."
    )
}

function Invoke-CapturedCommand {
    param([string]$File, [string[]]$Arguments)
    $output = & $File @Arguments 2>&1
    $exitCode = $LASTEXITCODE
    return [ordered]@{
        command = ($File + " " + ($Arguments -join " "))
        exit_code = $exitCode
        output = (($output | Out-String).Trim())
    }
}

$results.python = Invoke-CapturedCommand -File "python" -Arguments @("--version")
$results.pip = Invoke-CapturedCommand -File "python" -Arguments @("-m", "pip", "--version")
$results.pytest = Invoke-CapturedCommand -File "python" -Arguments @("-m", "pytest", "--version")

if (Test-Path ".\main.py") {
    $results.cli_help = Invoke-CapturedCommand -File "python" -Arguments @("main.py", "--help")
    $results.environment_check = Invoke-CapturedCommand -File "python" -Arguments @("-m", "pip", "check")
} else {
    $results.cli_help = @{ error = "main.py not found in current directory; run this script from the Python project root." }
    $results.environment_check = Invoke-CapturedCommand -File "python" -Arguments @("-m", "pip", "check")
}

$modelRoot = Join-Path (Get-Location) "models/saved"
if (Test-Path $modelRoot) {
    Get-ChildItem -LiteralPath $modelRoot -File | ForEach-Object {
        $item = [ordered]@{
            name = $_.Name
            size_bytes = $_.Length
            sha256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash
        }
        if ($_.Extension -eq ".joblib") {
            $results.model_artifacts += $item
        } elseif ($_.Name.EndsWith(".metadata.json")) {
            try {
                $metadata = Get-Content -LiteralPath $_.FullName -Raw | ConvertFrom-Json
                $results.model_metadata += [ordered]@{
                    name = $_.Name
                    sha256 = $item.sha256
                    schema_version = $metadata.schema_version
                    model_sha256_present = [bool]$metadata.model_sha256
                    training_provenance_present = [bool]$metadata.training_provenance
                }
            } catch {
                $results.model_metadata += [ordered]@{
                    name = $_.Name
                    sha256 = $item.sha256
                    parse_error = $_.Exception.Message
                }
            }
        }
    }
}

# Inventory local data artifacts by metadata only. Do not read dataset contents.
foreach ($dataRoot in @("data/raw", "data/processed", "data/external")) {
    $fullRoot = Join-Path (Get-Location) $dataRoot
    if (Test-Path -LiteralPath $fullRoot) {
        Get-ChildItem -LiteralPath $fullRoot -Recurse -File -ErrorAction SilentlyContinue | ForEach-Object {
            $results.local_data_files += [ordered]@{
                relative_path = $_.FullName.Substring((Get-Location).Path.Length).TrimStart([char[]]@([char]92, [char]47))
                size_bytes = $_.Length
                last_write_time_utc = $_.LastWriteTimeUtc.ToString("o")
            }
        }
    }
}

# Hash local SQLite files without opening or modifying the databases.
foreach ($databaseRoot in @("data", "database")) {
    $fullRoot = Join-Path (Get-Location) $databaseRoot
    if (Test-Path -LiteralPath $fullRoot) {
        Get-ChildItem -LiteralPath $fullRoot -Recurse -File -ErrorAction SilentlyContinue |
            Where-Object { $_.Extension -in @(".db", ".sqlite", ".sqlite3") } |
            ForEach-Object {
                $results.database_files += [ordered]@{
                    relative_path = $_.FullName.Substring((Get-Location).Path.Length).TrimStart([char[]]@([char]92, [char]47))
                    size_bytes = $_.Length
                    sha256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash
                }
            }
    }
}

if ($RunTests) {
    $results.test_run = Invoke-CapturedCommand -File "python" -Arguments @("-m", "pytest", "-q")
} else {
    $results.test_run = @{ status = "NOT_RUN"; instruction = "Rerun with -RunTests to execute the repository test suite." }
}

$parent = Split-Path -Parent $OutputPath
if ($parent -and -not (Test-Path $parent)) {
    New-Item -ItemType Directory -Path $parent -Force | Out-Null
}
$results | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $OutputPath -Encoding UTF8
Write-Host "Baseline report written to: $OutputPath"
Write-Host "No datasets were downloaded and no models were trained."
if ($RunTests -and $results.test_run.exit_code -ne 0) { exit $results.test_run.exit_code }
exit 0
