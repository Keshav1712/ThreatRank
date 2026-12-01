# Local Windows scheduler entry point.
# Registered by scripts/register_task.ps1; also safe to run by hand.
$ErrorActionPreference = "Continue"
$root = Split-Path -Parent $PSScriptRoot
$python = Join-Path $root ".venv\Scripts\python.exe"
$log = Join-Path $root "reports\scheduler.log"
$update = Join-Path $root "scripts\update_cves.py"

if (-not (Test-Path $python)) {
    Write-Error "Python venv not found at $python"
    exit 1
}

$stamp = Get-Date -Format "yyyy-MM-ddTHH:mm:ssK"
"[$stamp] starting update" | Out-File -Append -Encoding utf8 $log
& $python $update *>> $log
$code = $LASTEXITCODE
"[$stamp] exit $code" | Out-File -Append -Encoding utf8 $log
exit $code
