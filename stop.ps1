# stop.ps1 - clean shutdown. Postgres, Redis and ChromaDB data are kept in volumes.
#   .\stop.ps1          stop everything
#   .\stop.ps1 -Wipe    also delete all data volumes (fresh start)
param([switch]$Wipe)
Set-Location $PSScriptRoot
if ($Wipe) {
    docker compose --profile tools --profile ollama down -v
    Write-Host "Stopped and wiped all PROTEGO volumes." -ForegroundColor Yellow
} else {
    docker compose --profile tools --profile ollama down
    Write-Host "Stopped. Data preserved in the postgres-data, redis-data and chromadb-data volumes." -ForegroundColor Green
}
