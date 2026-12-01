<#
.SYNOPSIS
    Register (or remove) the local Windows Task Scheduler job that runs the
    live CVE update every N hours.

.EXAMPLES
    # Register, every 6 hours, and run once immediately
    powershell -ExecutionPolicy Bypass -File scripts\register_task.ps1 -RunNow

    # Every 2 hours
    powershell -ExecutionPolicy Bypass -File scripts\register_task.ps1 -IntervalHours 2

    # Remove
    powershell -ExecutionPolicy Bypass -File scripts\register_task.ps1 -Unregister

.NOTES
    Run PowerShell as Administrator if Windows refuses to register the task.
#>
param(
    [int]$IntervalHours = 6,
    [string]$TaskName = "ExploitPrediction-Update",
    [switch]$Unregister,
    [switch]$RunNow
)

$root = Split-Path -Parent $PSScriptRoot
$runner = Join-Path $PSScriptRoot "run_update.ps1"

if ($Unregister) {
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
    Write-Host "Removed scheduled task '$TaskName'."
    return
}

if (-not (Test-Path $runner)) {
    throw "Runner not found: $runner"
}
if (-not (Test-Path (Join-Path $root ".venv\Scripts\python.exe"))) {
    throw "Create the venv first: python -m venv .venv; .\.venv\Scripts\pip install -r requirements.txt"
}

$action = New-ScheduledTaskAction `
    -Execute "powershell.exe" `
    -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$runner`"" `
    -WorkingDirectory $root

$trigger = New-ScheduledTaskTrigger `
    -Once -At (Get-Date).AddMinutes(1) `
    -RepetitionInterval (New-TimeSpan -Hours $IntervalHours) `
    -RepetitionDuration ([TimeSpan]::MaxValue)

$settings = New-ScheduledTaskSettingsSet `
    -StartWhenAvailable `
    -DontStopOnIdleEnd `
    -ExecutionTimeLimit (New-TimeSpan -Hours 1) `
    -RestartCount 2 `
    -RestartInterval (New-TimeSpan -Minutes 10)

Register-ScheduledTask `
    -TaskName $TaskName `
    -Action $action `
    -Trigger $trigger `
    -Settings $settings `
    -Description "Ingest, score and reconcile new CVEs every $IntervalHours hours." `
    -Force | Out-Null

Write-Host "Registered '$TaskName' every $IntervalHours hour(s)."
Write-Host "Log: $(Join-Path $root 'reports\scheduler.log')"
Write-Host "Run now: Start-ScheduledTask -TaskName '$TaskName'"

if ($RunNow) {
    Start-ScheduledTask -TaskName $TaskName
    Write-Host "Started the task once."
}
