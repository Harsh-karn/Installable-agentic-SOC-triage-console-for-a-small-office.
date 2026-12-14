[CmdletBinding()]
param(
    [switch]$Gpu,
    [switch]$NoSample
)

$ErrorActionPreference = "Stop"

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    Write-Error "Docker is required but was not found on PATH."
    exit 1
}

docker compose version | Out-Null
if ($LASTEXITCODE -ne 0) {
    Write-Error "Docker Compose v2 ('docker compose') is required."
    exit 1
}

function New-RandomHex([int]$NumBytes = 24) {
    $bytes = New-Object byte[] $NumBytes
    [System.Security.Cryptography.RandomNumberGenerator]::Fill($bytes)
    return ($bytes | ForEach-Object { $_.ToString("x2") }) -join ""
}

if (-not (Test-Path "config.yaml")) {
    Copy-Item "config.example.yaml" "config.yaml"
    Write-Host "Created config.yaml from config.example.yaml."
}

$createdEnv = $false
$adminPw = ""
$loadSampleVal = if ($NoSample) { "false" } else { "true" }

if (-not (Test-Path ".env")) {
    $createdEnv = $true
    $pgPw = New-RandomHex 24
    $sessionSec = New-RandomHex 24
    $adminPw = (New-RandomHex 12).Substring(0, 16)

    @"
APP_PORT=8000
POSTGRES_USER=triage
POSTGRES_PASSWORD=$pgPw
POSTGRES_DB=triage
DATABASE_URL=postgresql+psycopg://triage:$pgPw@db:5432/triage
SESSION_SECRET=$sessionSec
ADMIN_USERNAME=admin
ADMIN_PASSWORD=$adminPw
LOAD_SAMPLE=$loadSampleVal
LLM_BASE_URL=http://ollama:11434/v1
LLM_MODEL=qwen2.5:3b
LLM_API_KEY=ollama
"@ | Set-Content -Path ".env" -Encoding UTF8
    Write-Host "Generated .env with random database, session, and admin secrets."
}

$composeArgs = @("compose", "-f", "docker-compose.yml")
if ($Gpu) {
    $composeArgs += @("-f", "docker-compose.gpu.yml")
}

Write-Host "Building and starting SOC Triage Console containers..."
& docker @($composeArgs + @("up", "-d", "--build"))
if ($LASTEXITCODE -ne 0) {
    Write-Error "Docker Compose startup failed."
    exit $LASTEXITCODE
}

$appPort = "8000"
$portLine = Get-Content ".env" | Where-Object { $_ -match "^APP_PORT=" } | Select-Object -Last 1
if ($portLine) {
    $appPort = $portLine.Split("=", 2)[1].Trim()
}
$healthUrl = "http://127.0.0.1:$appPort/api/healthz"

Write-Host "Waiting for web console health check at $healthUrl..."
$ready = $false
$http = [System.Net.Http.HttpClient]::new()
$http.Timeout = [TimeSpan]::FromSeconds(3)
try {
    for ($i = 0; $i -lt 60; $i++) {
        try {
            $resp = $http.GetAsync($healthUrl).GetAwaiter().GetResult()
            if ($resp.IsSuccessStatusCode) {
                $ready = $true
                break
            }
        } catch {
            Start-Sleep -Seconds 2
            continue
        }
        Start-Sleep -Seconds 2
    }
} finally {
    $http.Dispose()
}

if (-not $ready) {
    Write-Warning "Timed out waiting for $healthUrl. Recent logs:"
    & docker @($composeArgs + @("logs", "--tail=40", "init", "app"))
    exit 1
}

Write-Host ""
Write-Host "SOC Triage Console is ready!" -ForegroundColor Green
Write-Host "  URL: http://127.0.0.1:$appPort"
if ($createdEnv) {
    Write-Host "  Admin Username: admin"
    Write-Host "  Admin Password: $adminPw"
    Write-Host "  (Credentials saved in .env; this is the only time the password is printed.)"
} else {
    Write-Host "  Login with ADMIN_USERNAME / ADMIN_PASSWORD in .env."
}
Write-Host ""
Write-Host "Note: The local LLM model is downloading in the background ('model-init')."
Write-Host "Track progress with: docker compose logs -f model-init"
