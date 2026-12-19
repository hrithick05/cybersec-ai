param(
    [int]$WaitTimeoutSeconds = 300
)

$ErrorActionPreference = 'Stop'

if ($WaitTimeoutSeconds -lt 30) {
    throw 'WaitTimeoutSeconds must be at least 30.'
}

$Root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$Docker = (Get-Command docker -ErrorAction Stop).Source
$StopLocal = Join-Path $PSScriptRoot 'stop_local.ps1'

function Invoke-DockerCommand {
    param(
        [string[]]$Arguments,
        [switch]$CaptureOutput
    )

    $previousErrorActionPreference = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        if ($CaptureOutput) {
            $rawOutput = @(& $Docker @Arguments 2>&1)
            $output = @($rawOutput | ForEach-Object { $_.ToString() })
        } else {
            & $Docker @Arguments 2>&1 |
                ForEach-Object { Write-Host $_ }
            $output = @()
        }
        $exitCode = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $previousErrorActionPreference
    }

    return [pscustomobject]@{
        ExitCode = $exitCode
        Output = $output
    }
}

Push-Location $Root
try {
    & $Docker info *> $null
    if ($LASTEXITCODE -ne 0) {
        throw 'Docker Desktop is not available.'
    }

    & $StopLocal
    if ($LASTEXITCODE -ne 0) {
        throw "Stopping locally managed AegisMesh processes failed with exit code $LASTEXITCODE."
    }

    Write-Host 'Stopping all AegisMesh Compose services without deleting volumes.'
    $result = Invoke-DockerCommand -Arguments @(
        'compose', '--profile', 'full', '--profile', 'replay', 'down'
    )
    if ($result.ExitCode -ne 0) {
        throw "Docker Compose shutdown failed with exit code $($result.ExitCode)."
    }

    Write-Host 'Building and starting the full application stack; replay producers remain disabled.'
    $result = Invoke-DockerCommand -Arguments @(
        'compose', '--profile', 'full', 'up', '-d', '--build', '--wait',
        '--wait-timeout', [string]$WaitTimeoutSeconds
    )
    if ($result.ExitCode -ne 0) {
        throw "Docker Compose startup failed with exit code $($result.ExitCode)."
    }

    $result = Invoke-DockerCommand -Arguments @(
        'compose', '--profile', 'full', 'config', '--services'
    ) -CaptureOutput
    $services = @($result.Output | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    if ($result.ExitCode -ne 0 -or $services.Count -eq 0) {
        throw 'Could not read the full-profile service list.'
    }

    $result = Invoke-DockerCommand -Arguments @(
        'compose', '--profile', 'full', 'ps',
        '--format', '{{.Service}}|{{.State}}|{{.Health}}'
    ) -CaptureOutput
    $statusLines = $result.Output
    if ($result.ExitCode -ne 0) {
        throw 'Could not read Docker Compose service status.'
    }

    $serviceStates = @{}
    foreach ($line in $statusLines) {
        $parts = $line -split '\|', 3
        if ($parts.Count -eq 3) {
            $serviceStates[$parts[0]] = @{
                State = $parts[1]
                Health = $parts[2]
            }
        }
    }

    $healthyServices = 0
    foreach ($service in $services) {
        if (-not $serviceStates.ContainsKey($service)) {
            throw "Service '$service' is missing from Docker Compose status."
        }
        $state = $serviceStates[$service]
        if ($state.State -ne 'running' -or
            ($state.Health -and $state.Health -ne 'healthy')) {
            throw "Service '$service' is not ready (state=$($state.State), health=$($state.Health))."
        }
        if ($state.Health -eq 'healthy') {
            $healthyServices++
        }
    }

    $frontend = Invoke-WebRequest -UseBasicParsing `
        -Uri 'http://localhost:5173/' -TimeoutSec 15
    $backend = Invoke-RestMethod `
        -Uri 'http://localhost:8080/actuator/health' -TimeoutSec 15
    $aiHealth = Invoke-RestMethod `
        -Uri 'http://localhost:8000/health' -TimeoutSec 15
    $agentStatus = Invoke-RestMethod `
        -Uri 'http://localhost:8000/agent/status' -TimeoutSec 15

    if ([int]$frontend.StatusCode -ne 200 -or $backend.status -ne 'UP' -or
        $aiHealth.status -ne 'healthy' -or
        -not $agentStatus.provider_ready -or
        -not $agentStatus.investigation_consumer_running) {
        throw 'An application endpoint or the live LLM/investigation consumer is not ready.'
    }

    Write-Host "All $($services.Count) full-profile services are running; $healthyServices report healthy checks."
    Write-Host "LLM provider: $($agentStatus.provider) ($($agentStatus.model)); state: $($agentStatus.provider_state)"
    Write-Host 'Frontend: http://localhost:5173/'
} finally {
    Pop-Location
}
