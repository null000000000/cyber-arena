Set-Location (Split-Path $PSScriptRoot -Parent)
Write-Host ">>> Stopping CYBER ARENA Stack..." -ForegroundColor Yellow
docker compose --profile tunnel down
Write-Host ">>> All CYBER ARENA containers stopped cleanly." -ForegroundColor Green
