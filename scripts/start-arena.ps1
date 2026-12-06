param(
  [switch]$Offline
)

$ErrorActionPreference = "Stop"
Set-Location (Split-Path $PSScriptRoot -Parent)

# Auto-sync current Wi-Fi / LAN IP into .env WG_HOST (non-destructive)
$lanIp = (Get-NetIPAddress -AddressFamily IPv4 |
  Where-Object { $_.InterfaceAlias -notmatch 'Loopback|vEthernet|Docker|WSL|ZeroTier|Tailscale' -and $_.IPAddress -notlike '169.254.*' -and $_.PrefixOrigin -ne 'WellKnown' } |
  Sort-Object InterfaceMetric |
  Select-Object -First 1 -ExpandProperty IPAddress)

if ($lanIp -and (Test-Path ".env")) {
  $envContent = Get-Content ".env" -Raw
  if ($envContent -match "(?m)^WG_HOST=.*$") {
    $newEnv = [regex]::Replace($envContent, "(?m)^WG_HOST=.*$", "WG_HOST=$lanIp")
    if ($newEnv -ne $envContent) {
      Set-Content ".env" -Value $newEnv -NoNewline -Encoding UTF8
      Write-Host ">>> Synced WG_HOST=$lanIp in .env" -ForegroundColor DarkCyan
    }
  }
}

$profiles = @()
if (-not $Offline) { $profiles += "--profile", "tunnel" }

Write-Host ">>> Starting CYBER ARENA Full Production Stack..." -ForegroundColor Cyan
docker compose @profiles up -d

# Wait for portal /health on 127.0.0.1 (IPv4)
Write-Host ">>> Waiting for Portal health check..." -ForegroundColor DarkCyan
for ($i = 0; $i -lt 30; $i++) {
  try {
    $resp = Invoke-WebRequest -Uri "http://127.0.0.1/health" -UseBasicParsing -TimeoutSec 2
    if ($resp.StatusCode -eq 200) { break }
  } catch {}
  Start-Sleep -Seconds 1
}

# Fetch the LATEST live Cloudflare Quick Tunnel URL (Select-Object -Last 1!)
$tunnelUrl = $null
if (-not $Offline) {
  Write-Host ">>> Waiting for live Cloudflare Quick Tunnel URL..." -ForegroundColor DarkCyan
  $prevPref = $ErrorActionPreference
  $ErrorActionPreference = "Continue"
  for ($i = 0; $i -lt 20; $i++) {
    $cfLog = cmd /c "docker logs cyber-arena-cloudflared-1 2>&1" |
      Select-String -Pattern "https://[a-z0-9-]+\.trycloudflare\.com" |
      Select-Object -Last 1
    if ($cfLog -and $cfLog.Matches.Count -gt 0) {
      $tunnelUrl = $cfLog.Matches[0].Value
      break
    }
    Start-Sleep -Seconds 1
  }
  $ErrorActionPreference = $prevPref
}

Write-Host ""
Write-Host "==========================================================" -ForegroundColor Green
Write-Host "  CYBER ARENA IS LIVE!" -ForegroundColor Green
Write-Host "  Local URL:    http://127.0.0.1" -ForegroundColor White
if ($lanIp)     { Write-Host "  LAN Plan-B:   http://$lanIp" -ForegroundColor White }
if ($tunnelUrl) { Write-Host "  Tunnel URL:   $tunnelUrl" -ForegroundColor Yellow }
elseif (-not $Offline) { Write-Host "  Tunnel URL:   (still initializing — check: docker logs cyber-arena-cloudflared-1)" -ForegroundColor DarkYellow }
Write-Host "  Admin Login:  admin / CyberArena2026!" -ForegroundColor Cyan
$lbUrl = if ($tunnelUrl) { "$tunnelUrl/leaderboards" } else { "http://127.0.0.1/leaderboards" }
Write-Host "  Leaderboards: $lbUrl" -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Green
