# start.ps1 - bring the whole PROTEGO platform up on this machine
#
#   .\start.ps1            build (if needed) and start everything
#   .\start.ps1 -Rebuild   force a rebuild of all images
#   .\start.ps1 -Seed      also pre-seed ChromaDB with the 25 synthetic incidents
#
# Prerequisites: Docker Desktop running, .env filled in (copy .env.example),
# Ollama running on the host with `ollama pull qwen2.5:14b`, lab VMs booted.

param(
    [switch]$Rebuild,
    [switch]$Seed
)

$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

if (-not (Test-Path ".env")) {
    Write-Host "No .env found - copy .env.example to .env and fill it in first." -ForegroundColor Red
    exit 1
}
if (-not (Test-Path "secrets\id_ed25519")) {
    Write-Host "WARNING: secrets\id_ed25519 missing - Response/Containment/Verification cannot SSH into the lab VMs." -ForegroundColor Yellow
}

docker info *> $null
if ($LASTEXITCODE -ne 0) {
    Write-Host "Docker is not running - start Docker Desktop first." -ForegroundColor Red
    exit 1
}

$model = "qwen2.5:14b"
$modelLine = Select-String -Path ".env" -Pattern '^\s*OLLAMA_MODEL\s*=\s*([^\s#]+)' | Select-Object -First 1
if ($modelLine) { $model = $modelLine.Matches[0].Groups[1].Value }
try {
    $tags = Invoke-RestMethod -Uri "http://localhost:11434/api/tags" -TimeoutSec 3
    $installed = @($tags.models | ForEach-Object { $_.name })
    if ($installed -contains $model) {
        Write-Host "Ollama reachable on the host, model $model installed." -ForegroundColor Green
    } else {
        Write-Host "WARNING: Ollama model '$model' (OLLAMA_MODEL) is not installed - run: ollama pull $model" -ForegroundColor Yellow
        Write-Host "         Installed: $($installed -join ', ').  Until then the orchestrator uses rule-based fallback plans." -ForegroundColor Yellow
    }
} catch {
    Write-Host "WARNING: Ollama not reachable on localhost:11434 - the orchestrator will fall back to rule-based plans." -ForegroundColor Yellow
}

Write-Host "Starting PROTEGO (infrastructure, pipeline, orchestrator, agents, self-healing)..." -ForegroundColor Green
if ($Rebuild) { docker compose up -d --build } else { docker compose up -d }
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "Waiting for the orchestrator to report healthy..." -ForegroundColor Yellow
$deadline = (Get-Date).AddMinutes(4)
while ((Get-Date) -lt $deadline) {
    try {
        $h = Invoke-RestMethod -Uri "http://localhost:8000/health" -TimeoutSec 3
        if ($h.status -eq "running") { break }
    } catch { }
    Start-Sleep -Seconds 5
}

if ($Seed) {
    Write-Host "Seeding ChromaDB with synthetic historical incidents..." -ForegroundColor Green
    docker compose exec orchestrator python scripts/seed_chromadb.py
    # The seed runs in a separate process; the orchestrator's ChromaDB client only
    # sees the new collections after it reopens the store.
    Write-Host "Restarting the orchestrator so it loads the seeded memory..." -ForegroundColor Green
    docker compose restart orchestrator
}

Write-Host "`nContainer status:" -ForegroundColor Green
docker compose ps --format "table {{.Name}}\t{{.Status}}"

Write-Host "`nKafka topics:" -ForegroundColor Green
docker exec kafka kafka-topics --list --bootstrap-server kafka:29092

Write-Host "`nPROTEGO is up." -ForegroundColor Green
Write-Host "  Orchestrator API : http://localhost:8000/docs"
Write-Host "  Dashboard API    : http://localhost:8001/docs"
Write-Host "  Logs             : docker compose logs -f orchestrator triage response"
