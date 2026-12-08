param(
  [switch]$Offline
)

$ErrorActionPreference = "Stop"
Set-Location (Split-Path $PSScriptRoot -Parent)

# Auto-sync active Wi-Fi / LAN IP (via default route 0.0.0.0/0, avoiding VirtualBox/WSL adapters) into .env WG_HOST
$defaultIfIndex = (Get-NetRoute -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue |
  Sort-Object RouteMetric, InterfaceMetric |
  Select-Object -First 1 -ExpandProperty InterfaceIndex)

$lanIp = $null
if ($defaultIfIndex) {
  $lanIp = (Get-NetIPAddress -InterfaceIndex $defaultIfIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' } |
    Select-Object -First 1 -ExpandProperty IPAddress)
}
if (-not $lanIp) {
  $lanIp = (Get-NetIPAddress -AddressFamily IPv4 |
    Where-Object { $_.InterfaceAlias -notmatch 'Loopback|vEthernet|Docker|WSL|ZeroTier|Tailscale|VirtualBox|VMware' -and $_.IPAddress -notlike '169.254.*' -and $_.PrefixOrigin -ne 'WellKnown' } |
    Sort-Object InterfaceMetric |
    Select-Object -First 1 -ExpandProperty IPAddress)
}

$wgHostChanged = $false
if ($lanIp -and (Test-Path ".env")) {
  $envContent = Get-Content ".env" -Raw
  if ($envContent -match "(?m)^WG_HOST=.*$") {
    $newEnv = [regex]::Replace($envContent, "(?m)^WG_HOST=.*$", "WG_HOST=$lanIp")
    if ($newEnv -ne $envContent) {
      Set-Content ".env" -Value $newEnv -NoNewline -Encoding UTF8
      $wgHostChanged = $true
      Write-Host ">>> Router/LAN IP changed -> synced WG_HOST=$lanIp in .env" -ForegroundColor DarkCyan
    }
  }
}

$profiles = @()
if (-not $Offline) { $profiles += "--profile", "tunnel" }

Write-Host ">>> Starting CYBER ARENA Full Production Stack..." -ForegroundColor Cyan
docker compose @profiles up -d
if ($wgHostChanged) {
  # Re-attach vpn-policy-sync to wg-easy's recreated network namespace when WG_HOST changes
  docker compose up -d --force-recreate vpn-policy-sync
}

# Check Windows Firewall rules for WireGuard (1194/UDP) and LAN HTTP (80/TCP + Docker Desktop Backend)
$isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if ($isAdmin) {
  if (-not (Get-NetFirewallRule -DisplayName "CYBER-ARENA-WireGuard-1194" -ErrorAction SilentlyContinue)) {
    New-NetFirewallRule -DisplayName "CYBER-ARENA-WireGuard-1194" -Direction Inbound -Protocol UDP -LocalPort 1194 -Action Allow -Profile Any | Out-Null
  }
  if (-not (Get-NetFirewallRule -DisplayName "CYBER-ARENA-HTTP-80" -ErrorAction SilentlyContinue)) {
    New-NetFirewallRule -DisplayName "CYBER-ARENA-HTTP-80" -Direction Inbound -Protocol TCP -LocalPort 80 -Action Allow -Profile Any | Out-Null
  }
  $dockerBin = "C:\Program Files\Docker\Docker\resources\com.docker.backend.exe"
  if ((Test-Path $dockerBin) -and -not (Get-NetFirewallRule -DisplayName "Cyber Arena Docker HTTP 80 (Private/Public)" -ErrorAction SilentlyContinue)) {
    New-NetFirewallRule -DisplayName "Cyber Arena Docker HTTP 80 (Private/Public)" -Direction Inbound -Action Allow -Protocol TCP -LocalPort 80 -Program $dockerBin -Profile Private,Public | Out-Null
  }
  Write-Host ">>> Windows Firewall rules verified (1194/UDP + 80/TCP + Docker Backend)." -ForegroundColor DarkCyan
} else {
  Write-Host ">>> Tip: Run as Administrator once if students on LAN/Wi-Fi need Windows Firewall opened for 1194/UDP & 80/TCP." -ForegroundColor DarkYellow
}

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
Write-Host "  Admin Login:  (configured in .env — ADMIN_USERNAME / ADMIN_PASSWORD)" -ForegroundColor Cyan
$lbUrl = if ($tunnelUrl) { "$tunnelUrl/leaderboards" } else { "http://127.0.0.1/leaderboards" }
Write-Host "  Leaderboards: $lbUrl" -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Green
