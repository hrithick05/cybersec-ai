param(
    [switch]$SkipProducer,
    [string]$EvalLog = ''
)

$ErrorActionPreference = 'Stop'

$Root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$LocalRoot = Join-Path $env:LOCALAPPDATA 'AegisMesh'
$StateDir = Join-Path $LocalRoot 'local-run'
$LogDir = Join-Path $StateDir 'logs'
$PidFile = Join-Path $StateDir 'processes.json'
New-Item -ItemType Directory -Force -Path $LogDir | Out-Null

$script:Managed = @()
if (Test-Path $PidFile) {
    try {
        $script:Managed = @((Get-Content $PidFile -Raw | ConvertFrom-Json))
    } catch {
        throw "Cannot read managed-process state at $PidFile"
    }
}

function Save-Managed {
    $script:Managed |
        ConvertTo-Json -Depth 4 |
        Set-Content -Path $PidFile -Encoding UTF8
}

function Test-PortListening([int]$Port) {
    return [bool](Get-NetTCPConnection -State Listen -LocalPort $Port `
        -ErrorAction SilentlyContinue | Select-Object -First 1)
}

function Wait-Port([int]$Port, [string]$Name, [int]$TimeoutSeconds = 90) {
    for ($i = 0; $i -lt $TimeoutSeconds; $i++) {
        if (Test-PortListening $Port) {
            Write-Host "$Name is listening on port $Port"
            return
        }
        Start-Sleep -Seconds 1
    }
    throw "$Name did not start listening on port $Port"
}

function Test-ManagedService([string]$Name) {
    foreach ($entry in $script:Managed) {
        if ($entry.name -ne $Name) {
            continue
        }
        $process = Get-CimInstance Win32_Process `
            -Filter "ProcessId=$($entry.pid)" -ErrorAction SilentlyContinue
        if ($process -and $process.CommandLine -like "*$($entry.matchText)*") {
            return $true
        }
    }
    return $false
}

function Start-ManagedService(
    [string]$Name,
    [string]$FilePath,
    [string[]]$Arguments,
    [string]$WorkingDirectory,
    [string]$MatchText,
    [int]$Port = 0
) {
    if (Test-ManagedService $Name) {
        Write-Host "$Name is already managed and running"
        if ($Port -gt 0) {
            Wait-Port $Port $Name
        }
        return
    }
    if ($Port -gt 0 -and (Test-PortListening $Port)) {
        Write-Host "$Name already has a listener on port $Port; leaving it untouched"
        return
    }

    $stdout = Join-Path $LogDir "$Name.stdout.log"
    $stderr = Join-Path $LogDir "$Name.stderr.log"
    $process = Start-Process -FilePath $FilePath -ArgumentList $Arguments `
        -WorkingDirectory $WorkingDirectory -RedirectStandardOutput $stdout `
        -RedirectStandardError $stderr -PassThru
    $script:Managed += [pscustomobject]@{
        name = $Name
        pid = $process.Id
        matchText = $MatchText
    }
    Save-Managed
    Write-Host "Started $Name (PID $($process.Id))"
    if ($Port -gt 0) {
        Wait-Port $Port $Name
    } else {
        Start-Sleep -Seconds 2
        if (-not (Get-Process -Id $process.Id -ErrorAction SilentlyContinue)) {
            throw "$Name exited during startup; see $stderr"
        }
    }
}

function Find-RedisServer {
    $command = Get-Command redis-server -ErrorAction SilentlyContinue
    if ($command) {
        return $command.Source
    }
    $packages = Join-Path $env:LOCALAPPDATA 'Microsoft\WinGet\Packages'
    if (Test-Path $packages) {
        $package = Get-ChildItem $packages -Directory `
            -Filter 'taizod1024.redis-windows-fork*' |
            Select-Object -First 1
        if ($package) {
            $candidate = Get-ChildItem $package.FullName -Filter redis-server.exe `
                -File -Recurse | Select-Object -First 1
            if ($candidate) {
                return $candidate.FullName
            }
        }
    }
    return $null
}

function Start-Redis {
    if (Test-PortListening 6379) {
        Write-Host 'Redis is already listening on port 6379; leaving it untouched'
        return
    }
    $redis = Find-RedisServer
    if (-not $redis) {
        throw 'redis-server.exe was not found. Install the local Redis-compatible server or set it on PATH.'
    }
    $redisData = Join-Path $LocalRoot 'redis-data'
    New-Item -ItemType Directory -Force -Path $redisData | Out-Null
    Start-ManagedService 'redis' $redis @(
        '--bind', '127.0.0.1', '--port', '6379',
        '--protected-mode', 'yes', '--appendonly', 'no',
        '--dir', $redisData
    ) (Split-Path -Parent $redis) 'redis-server.exe' 6379
}

function Start-Kafka {
    if (Test-PortListening 9092) {
        Write-Host 'Kafka is already listening on port 9092; leaving it untouched'
        return
    }
    $kafkaRoot = Join-Path $LocalRoot 'kafka'
    $kafkaHome = $env:AEGISMESH_KAFKA_HOME
    if ([string]::IsNullOrWhiteSpace($kafkaHome)) {
        $kafkaHome = Join-Path $kafkaRoot 'kafka_2.13-4.4.0'
    }
    $properties = Join-Path $kafkaRoot 'server.properties'
    $java = (Get-Command java -ErrorAction Stop).Source
    if (-not (Test-Path (Join-Path $kafkaHome 'libs')) -or
        -not (Test-Path $properties)) {
        throw "Kafka not found under $kafkaRoot. Set AEGISMESH_KAFKA_HOME and provide server.properties."
    }
    $logDir = Join-Path $kafkaRoot 'logs'
    New-Item -ItemType Directory -Force -Path $logDir | Out-Null
    Start-ManagedService 'kafka' $java @(
        '-Xms256m',
        '-Xmx512m',
        "-Dkafka.logs.dir=$logDir",
        "-Dlog4j2.configurationFile=file:$kafkaHome/config/log4j2.yaml",
        '-cp',
        (Join-Path $kafkaHome 'libs\*'),
        'kafka.Kafka',
        $properties
    ) $kafkaRoot 'kafka.Kafka' 9092
}

function Ensure-KafkaTopics([string]$Python) {
    $topicCode = @'
from kafka.admin import KafkaAdminClient, NewTopic
admin = KafkaAdminClient(bootstrap_servers='127.0.0.1:9092', client_id='aegismesh-local-topics')
existing = admin.list_topics()
specs = {
        'network.events': 3,
        'alerts.detected': 3,
        'alerts.detected.dlq': 1,
        'incidents.created': 3,
        'incidents.created.dlq': 1,
        'actions.proposed': 3,
        'actions.proposed.dlq': 1,
        'actions.decided': 3,
}
missing = [
    NewTopic(name=name, num_partitions=partitions, replication_factor=1)
    for name, partitions in specs.items()
    if name not in existing
]
if missing:
    admin.create_topics(new_topics=missing, validate_only=False)
print('Kafka topics ready: ' + ', '.join(sorted(specs)))
admin.close()
'@
    & $Python -c $topicCode
    if ($LASTEXITCODE -ne 0) {
        throw "Kafka topic initialization failed with exit code $LASTEXITCODE"
    }
}

function Restart-ExistingAegisBackend {
    if (-not (Test-PortListening 8080)) {
        return
    }
    $processIds = Get-NetTCPConnection -State Listen -LocalPort 8080 `
        -ErrorAction SilentlyContinue |
        Select-Object -ExpandProperty OwningProcess -Unique
    foreach ($processId in $processIds) {
        $process = Get-CimInstance Win32_Process `
            -Filter "ProcessId=$processId" `
            -ErrorAction SilentlyContinue
        if (-not $process) {
            continue
        }
        if ($process -and
            ($process.CommandLine -match 'com\.aegismesh\.backend\.AegisMeshApplication' -or
             $process.CommandLine -match 'aegismesh-backend-0\.1\.0\.jar')) {
            Write-Host "Restarting existing AegisMesh backend (PID $($process.ProcessId)) for the persistent local profile"
            Stop-Process -Id $process.ProcessId -Force
            for ($i = 0; $i -lt 30 -and (Test-PortListening 8080); $i++) {
                Start-Sleep -Seconds 1
            }
            if (Test-PortListening 8080) {
                throw 'The existing AegisMesh backend did not stop on port 8080.'
            }
        } else {
            throw "Port 8080 is occupied by a process that is not the AegisMesh backend."
        }
    }
}

$PythonCommand = Get-Command python -ErrorAction Stop
$Python = $PythonCommand.Source
$env:PYTHONPATH = Join-Path $Root 'ai-service'

Start-Redis
Start-Kafka
Wait-Port 9092 'Kafka'
Ensure-KafkaTopics $Python

$env:SPRING_PROFILES_ACTIVE = 'local'
$env:AEGISMESH_DB_URL = "jdbc:h2:file:$(Join-Path $LocalRoot 'db\aegismesh');MODE=MySQL;DB_CLOSE_ON_EXIT=FALSE"
$databaseDirectory = Join-Path $LocalRoot 'db'
New-Item -ItemType Directory -Force -Path $databaseDirectory | Out-Null
$env:SERVER_PORT = '8080'
$env:KAFKA_BOOTSTRAP_SERVERS = '127.0.0.1:9092'
if ([string]::IsNullOrWhiteSpace($env:ADMIN_PASSWORD)) {
    throw "Set ADMIN_PASSWORD in the environment before starting the local stack."
}
if ([string]::IsNullOrWhiteSpace($env:ANALYST_PASSWORD)) {
    throw "Set ANALYST_PASSWORD in the environment before starting the local stack."
}
if ([string]::IsNullOrWhiteSpace($env:ANALYST_USERNAME)) {
    $env:ANALYST_USERNAME = 'analyst'
}
if ([string]::IsNullOrWhiteSpace($env:INVESTIGATION_SERVICE_TOKEN)) {
    $tokenBytes = New-Object byte[] 48
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($tokenBytes)
    $env:INVESTIGATION_SERVICE_TOKEN = [Convert]::ToBase64String($tokenBytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')
}

Restart-ExistingAegisBackend
$maven = Get-Command mvn -ErrorAction SilentlyContinue
if ($maven) {
    $mavenPath = $maven.Source
} else {
    $mavenPath = Join-Path $LocalRoot 'tools\apache-maven-3.9.11\bin\mvn.cmd'
    if (-not (Test-Path $mavenPath)) {
        throw 'Maven was not found. Install Maven 3.9.11 or add mvn to PATH.'
    }
}
Push-Location (Join-Path $Root 'backend')
try {
    & $mavenPath -DskipTests package
    if ($LASTEXITCODE -ne 0) {
        throw "Backend package failed with exit code $LASTEXITCODE"
    }
} finally {
    Pop-Location
}
$backendJar = Join-Path $Root 'backend\target\aegismesh-backend-0.1.0.jar'
if (-not (Test-Path $backendJar)) {
    throw "Built backend JAR not found at $backendJar"
}
$java = (Get-Command java -ErrorAction Stop).Source
Start-ManagedService 'backend' $java @('-jar', $backendJar) `
    (Join-Path $Root 'backend') 'aegismesh-backend-0.1.0.jar' 8080

$backendReady = $false
for ($i = 0; $i -lt 90; $i++) {
    try {
        $health = Invoke-RestMethod 'http://127.0.0.1:8080/actuator/health' `
            -TimeoutSec 3
        if ($health.status -eq 'UP') {
            $backendReady = $true
            break
        }
    } catch {
        Start-Sleep -Seconds 1
    }
    Start-Sleep -Seconds 1
}
if (-not $backendReady) {
    throw "Backend health did not become UP; see $(Join-Path $LogDir 'backend.stderr.log')"
}

try {
    $aiHealth = Invoke-RestMethod 'http://127.0.0.1:8000/health' -TimeoutSec 3
    Write-Host "AI service already responds: $($aiHealth.status)"
} catch {
    Start-ManagedService 'ai-service' $Python @(
        '-m', 'uvicorn', 'api.main:app',
        '--host', '127.0.0.1', '--port', '8000'
    ) (Join-Path $Root 'ai-service') 'uvicorn api.main:app' 8000
}

$modelCheck = @'
import json
from detector_service import DetectorService
health = DetectorService().health()['detector']
print(json.dumps(health))
raise SystemExit(0 if health.get('artifact_verified') else 2)
'@
& $Python -c $modelCheck
if ($LASTEXITCODE -ne 0) {
    throw 'The detector model is missing or failed artifact verification.'
}
$detectorArgs = @(
    '-m', 'streaming.detector_service',
    '--bootstrap', '127.0.0.1:9092',
    '--auto-offset-reset', 'earliest'
)
if ([string]::IsNullOrWhiteSpace($env:DETECTOR_EVAL_LOG) -and
    -not [string]::IsNullOrWhiteSpace($EvalLog)) {
    $env:DETECTOR_EVAL_LOG = $EvalLog
}
if (-not [string]::IsNullOrWhiteSpace($env:DETECTOR_EVAL_LOG)) {
    $detectorArgs += @('--eval-log', $env:DETECTOR_EVAL_LOG)
    Write-Host "Detector evaluation log enabled: $env:DETECTOR_EVAL_LOG"
}
Start-ManagedService 'detector' $Python $detectorArgs `
    (Join-Path $Root 'ai-service') 'streaming.detector_service'

if (-not $SkipProducer) {
    Start-ManagedService 'producer' $Python @(
        '-m', 'streaming.producer',
        '--bootstrap', '127.0.0.1:9092',
        '--events-per-second', '20',
        '--attack-ratio', '0.3',
        '--files', 'Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv',
        '--loop',
        '--stats-interval', '10'
    ) (Join-Path $Root 'ai-service') 'streaming.producer'
} else {
    Write-Host 'Demo producer skipped (-SkipProducer): network.events carries only replayed eval traffic'
}

$vite = Join-Path $Root 'frontend\node_modules\vite\bin\vite.js'
$node = Get-Command node -ErrorAction Stop
if (-not (Test-Path $vite)) {
    throw "Frontend dependencies are missing: $vite. Run npm install in frontend."
}
Start-ManagedService 'frontend' $node.Source @(
    $vite, '--host', '127.0.0.1', '--port', '5173'
) (Join-Path $Root 'frontend') 'vite.js' 5173

Write-Host ''
Write-Host 'AegisMesh local demo is running (no Docker).'
Write-Host 'Dashboard: http://127.0.0.1:5173'
Write-Host 'Login: admin / test-secret-password (unless overridden in environment)'
Write-Host "Logs: $LogDir"
Write-Host "Managed PIDs: $PidFile"
