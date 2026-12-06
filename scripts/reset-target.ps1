param(
  [ValidateSet(1, 2, 3)]
  [int]$Scenario = 1
)
$ErrorActionPreference = "Stop"
Set-Location (Split-Path $PSScriptRoot -Parent)
Write-Host ">>> Fast-Resetting Scenario $Scenario target (target-msf-$Scenario)..." -ForegroundColor Yellow
docker compose up -d --force-recreate "target-msf-$Scenario"
if ($LASTEXITCODE -ne 0) {
  Write-Error "Failed to reset target-msf-$Scenario (exit $LASTEXITCODE)"
  exit $LASTEXITCODE
}
Write-Host ">>> Scenario $Scenario restored to clean state!" -ForegroundColor Green
