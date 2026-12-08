<#
.SYNOPSIS
  Prepares the Windows host laptop safely BEFORE starting CYBER ARENA on a shared venue Wi-Fi.
  - Switches active Wi-Fi/Ethernet network profile to Public (disables Windows File Sharing / Network Discovery).
  - Creates narrowly scoped Inbound Firewall rules ONLY for TCP 80 (Docker Backend) and UDP 1194 (WireGuard).
  - Does NOT touch arena_data, wg_data, or .env secrets.
  Run as Administrator.
#>
$ErrorActionPreference = "Stop"

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
  Write-Error "Please run this script as Administrator."
  exit 1
}

Write-Host "=== 1. Setting Active Network Profile to Public (Blocks Windows SMB/Discovery) ===" -ForegroundColor Cyan
$profiles = Get-NetConnectionProfile -ErrorAction SilentlyContinue | Where-Object { $_.InterfaceAlias -notmatch 'vEthernet|WSL|Docker|Loopback' }
foreach ($p in $profiles) {
  if ($p.NetworkCategory -ne "Public") {
    Set-NetConnectionProfile -InterfaceIndex $p.InterfaceIndex -NetworkCategory Public
    Write-Host "  [OK] Switched '$($p.Name)' ($($p.InterfaceAlias)) -> Public" -ForegroundColor Green
  } else {
    Write-Host "  [OK] '$($p.Name)' ($($p.InterfaceAlias)) is already Public" -ForegroundColor Green
  }
}

Write-Host "`n=== 2. Ensuring Scoped Firewall Rules (TCP 80 & UDP 1194 ONLY) ===" -ForegroundColor Cyan
if (-not (Get-NetFirewallRule -DisplayName "CYBER-ARENA-HTTP-80" -ErrorAction SilentlyContinue)) {
  New-NetFirewallRule -DisplayName "CYBER-ARENA-HTTP-80" -Direction Inbound -Protocol TCP -LocalPort 80 -Action Allow -Profile Any | Out-Null
}
if (-not (Get-NetFirewallRule -DisplayName "CYBER-ARENA-WireGuard-1194" -ErrorAction SilentlyContinue)) {
  New-NetFirewallRule -DisplayName "CYBER-ARENA-WireGuard-1194" -Direction Inbound -Protocol UDP -LocalPort 1194 -Action Allow -Profile Any | Out-Null
}
$dockerBin = "C:\Program Files\Docker\Docker\resources\com.docker.backend.exe"
if ((Test-Path $dockerBin) -and -not (Get-NetFirewallRule -DisplayName "Cyber Arena Docker HTTP 80 (Private/Public)" -ErrorAction SilentlyContinue)) {
  New-NetFirewallRule -DisplayName "Cyber Arena Docker HTTP 80 (Private/Public)" -Direction Inbound -Action Allow -Protocol TCP -LocalPort 80 -Program $dockerBin -Profile Private,Public | Out-Null
}
Write-Host "  [OK] Inbound rules active for TCP 80 and UDP 1194 only." -ForegroundColor Green

Write-Host "`n=== 3. Active Host LAN IP ===" -ForegroundColor Cyan
$idx = (Get-NetRoute -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue | Sort-Object RouteMetric, InterfaceMetric | Select-Object -First 1 -ExpandProperty InterfaceIndex)
$lanIp = if ($idx) { (Get-NetIPAddress -InterfaceIndex $idx -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' } | Select-Object -First 1 -ExpandProperty IPAddress) } else { "UNKNOWN" }
Write-Host "  Active LAN IP: $lanIp" -ForegroundColor Yellow
Write-Host "`nHost preparation complete. Next step: run .\scripts\start-arena.ps1" -ForegroundColor Green
