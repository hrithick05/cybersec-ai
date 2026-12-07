$ErrorActionPreference = 'Stop'

$PidFile = Join-Path $env:LOCALAPPDATA 'AegisMesh\local-run\processes.json'
if (-not (Test-Path $PidFile)) {
    Write-Host 'No AegisMesh-managed process list was found; no processes stopped.'
    return
}

$entries = @()
try {
    $entries = @((Get-Content $PidFile -Raw | ConvertFrom-Json))
} catch {
    throw "Cannot read managed-process state at $PidFile"
}

$orderedEntries = @($entries)
[array]::Reverse($orderedEntries)
foreach ($entry in $orderedEntries) {
    $process = Get-CimInstance Win32_Process `
        -Filter "ProcessId=$($entry.pid)" -ErrorAction SilentlyContinue
    if (-not $process) {
        Write-Host "$($entry.name) PID $($entry.pid) is already stopped"
        continue
    }
    if (-not $process.CommandLine -or
        $process.CommandLine -notlike "*$($entry.matchText)*") {
        Write-Warning "Leaving PID $($entry.pid) untouched because it no longer matches $($entry.name)"
        continue
    }
    Stop-Process -Id ([int]$entry.pid) -Force
    Write-Host "Stopped $($entry.name) PID $($entry.pid)"
}

Remove-Item -Path $PidFile -Force
Write-Host 'Stopped only processes recorded by run_local.ps1. Pre-existing Redis/Kafka services were left untouched.'
