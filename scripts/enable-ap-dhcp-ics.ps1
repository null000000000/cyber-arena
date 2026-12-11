# ==============================================================================
# CYBER ARENA — Enable Windows Native DHCP (ICS) for AP-Mode Router on Ethernet
# - Uses Microsoft built-in HNetCfg.HNetShare (no custom DHCP server)
# - Targets ONLY physical "Ethernet" (ignores VirtualBox "Ethernet 2" & VMware)
# - Does NOT modify .env, WG_HOST, Docker containers, or arena.db
# ==============================================================================
param(
    [string]$PublicAdapter = "Wi-Fi",
    [string]$PrivateAdapter = "Ethernet"
)

$ErrorActionPreference = "Stop"

# 1. Require Administrator
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host "[!] Elevating to Administrator (UAC)..." -ForegroundColor Yellow
    Start-Process powershell.exe -Verb RunAs -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -PublicAdapter `"$PublicAdapter`" -PrivateAdapter `"$PrivateAdapter`""
    exit 0
}

Write-Host "=== CYBER ARENA: Enable Windows Native DHCP (ICS) ===" -ForegroundColor Cyan

# 2. Verify physical adapters exist
$pubNic = Get-NetAdapter -Name $PublicAdapter -ErrorAction SilentlyContinue
$prvNic = Get-NetAdapter -Name $PrivateAdapter -ErrorAction SilentlyContinue
if (-not $pubNic) { throw "Source adapter '$PublicAdapter' not found." }
if (-not $prvNic) { throw "Target adapter '$PrivateAdapter' not found." }
if ($prvNic.InterfaceDescription -match "VirtualBox|VMware|Hyper-V") {
    throw "Refusing to bind to virtual adapter: $($prvNic.InterfaceDescription)"
}
Write-Host "[OK] Source: $PublicAdapter ($($pubNic.InterfaceDescription))" -ForegroundColor Green
Write-Host "[OK] Target: $PrivateAdapter ($($prvNic.InterfaceDescription), Link=$($prvNic.Status) $($prvNic.LinkSpeed))" -ForegroundColor Green

# 3. Ensure ICS service (SharedAccess) is running
$svc = Get-Service -Name SharedAccess
if ($svc.StartType -eq "Disabled") {
    Set-Service -Name SharedAccess -StartupType Manual
}
if ($svc.Status -ne "Running") {
    Write-Host "[*] Starting SharedAccess (ICS) service..." -ForegroundColor Yellow
    Start-Service -Name SharedAccess
}

# 4. Configure ICS via Microsoft HNetCfg.HNetShare COM API
$m = New-Object -ComObject HNetCfg.HNetShare
$pubCfg = $null
$prvCfg = $null

foreach ($c in $m.EnumEveryConnection) {
    $props = $m.NetConnectionProps($c)
    $cfg = $m.INetSharingConfigurationForINetConnection($c)
    if ($props.Name -eq $PublicAdapter)  { $pubCfg = $cfg }
    if ($props.Name -eq $PrivateAdapter) { $prvCfg = $cfg }
}

if (-not $pubCfg -or -not $prvCfg) {
    throw "Could not resolve HNetShare COM connections for '$PublicAdapter' and '$PrivateAdapter'."
}

# Reset any stale sharing first so EnableSharing succeeds cleanly
if ($pubCfg.SharingEnabled) { $pubCfg.DisableSharing() }
if ($prvCfg.SharingEnabled) { $prvCfg.DisableSharing() }
Start-Sleep -Seconds 1

Write-Host "[*] Enabling ICS: $PublicAdapter (Public) -> $PrivateAdapter (Private 192.168.137.1)..." -ForegroundColor Yellow
$pubCfg.EnableSharing(0)  # 0 = ICSSHARINGTYPE_PUBLIC
$prvCfg.EnableSharing(1)  # 1 = ICSSHARINGTYPE_PRIVATE

# 5. Wait for Windows to assign 192.168.137.1 to Ethernet; force-assign if Windows kept APIPA (169.254.x.x)
$ethIP = $null
for ($i = 0; $i -lt 5; $i++) {
    Start-Sleep -Seconds 1
    $ethIP = (Get-NetIPAddress -InterfaceAlias $PrivateAdapter -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -like "192.168.137.*" } | Select-Object -First 1).IPAddress
    if ($ethIP) { break }
}

if (-not $ethIP) {
    Write-Host "[*] Windows kept APIPA on $PrivateAdapter — explicitly assigning 192.168.137.1/24..." -ForegroundColor Yellow
    Set-NetIPInterface -InterfaceAlias $PrivateAdapter -Dhcp Disabled -ErrorAction SilentlyContinue
    Get-NetIPAddress -InterfaceAlias $PrivateAdapter -AddressFamily IPv4 -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
    New-NetIPAddress -InterfaceAlias $PrivateAdapter -IPAddress "192.168.137.1" -PrefixLength 24 | Out-Null
    Restart-Service -Name SharedAccess -Force -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 2
    $ethIP = (Get-NetIPAddress -InterfaceAlias $PrivateAdapter -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -eq "192.168.137.1" } | Select-Object -First 1).IPAddress
}

if (-not $ethIP) {
    Write-Host "[WARN] Ethernet still does not have 192.168.137.1. Current IPv4:" -ForegroundColor Red
    Get-NetIPAddress -InterfaceAlias $PrivateAdapter -AddressFamily IPv4 | Format-Table InterfaceAlias, IPAddress, PrefixLength
} else {
    Write-Host "[OK] Ethernet IPv4 assigned: $ethIP/24 (Windows DHCP active for 192.168.137.2 - .254)" -ForegroundColor Green
}

# 6. Set Ethernet Network Profile to Private (if present)
try {
    $prof = Get-NetConnectionProfile -InterfaceAlias $PrivateAdapter -ErrorAction SilentlyContinue
    if ($prof -and $prof.NetworkCategory -ne "Private") {
        Set-NetConnectionProfile -InterfaceAlias $PrivateAdapter -NetworkCategory Private
        Write-Host "[OK] Ethernet NetworkCategory set to Private." -ForegroundColor Green
    }
} catch {
    Write-Host "[WARN] Could not switch Ethernet profile to Private yet (normal until a client connects): $($_.Exception.Message)" -ForegroundColor Yellow
}

# 7. Add SCOPED Windows Firewall rules (192.168.137.0/24 ONLY)
$rules = @(
    @{ Name = "CyberArena-AP-Portal-80";     Proto = "TCP"; Port = 80   },
    @{ Name = "CyberArena-AP-WireGuard-1194"; Proto = "UDP"; Port = 1194 }
)
foreach ($r in $rules) {
    Remove-NetFirewallRule -DisplayName $r.Name -ErrorAction SilentlyContinue
    New-NetFirewallRule -DisplayName $r.Name `
        -Direction Inbound `
        -Action Allow `
        -Protocol $r.Proto `
        -LocalPort $r.Port `
        -RemoteAddress "192.168.137.0/24" `
        -InterfaceAlias $PrivateAdapter `
        -Profile Any | Out-Null
    Write-Host "[OK] Firewall Rule Added: $($r.Name) ($($r.Proto) $($r.Port) from 192.168.137.0/24 on $PrivateAdapter)" -ForegroundColor Green
}

# 8. Live local health probe on 192.168.137.1
if ($ethIP) {
    $code = curl.exe -s -m 4 -o NUL -w "%{http_code}" "http://$ethIP/health"
    Write-Host "`n=== LIVE PROBE ===" -ForegroundColor Cyan
    Write-Host "http://$ethIP/health -> HTTP $code" -ForegroundColor $(if ($code -eq "200") { "Green" } else { "Red" })
    Write-Host "`n>>> NEXT STEP: Connect your phone to the Router Wi-Fi and open: http://$ethIP" -ForegroundColor Yellow
}

Write-Host "`n(To revert everything cleanly, run Disable-AP-DHCP-ICS.bat)" -ForegroundColor Gray
Read-Host "Press Enter to close"
