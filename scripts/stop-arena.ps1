Set-Location (Split-Path $PSScriptRoot -Parent)
Write-Host ">>> Stopping CYBER ARENA Stack..." -ForegroundColor Yellow
docker compose --profile tunnel --profile multi --profile vpn down
Write-Host ">>> All CYBER ARENA containers stopped cleanly." -ForegroundColor Green
