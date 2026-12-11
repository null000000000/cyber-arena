# ==============================================================================
# CYBER ARENA — SCENARIO 2 START: External Router / AP-Mode (Ethernet + Native DHCP)
# All-in-one: UAC Admin -> Verify Physical Ethernet -> Enable Windows ICS DHCP
# (192.168.137.1/24) -> Scoped Firewall (192.168.137.0/24 ONLY) -> Start Docker
# Desktop if Closed -> Atomic .env WG_HOST=192.168.137.1 -> Start Stack -> Verify
# ==============================================================================
param(
    [string]$PublicAdapter = "Wi-Fi",
    [string]$PrivateAdapter = "Ethernet"
)

$ErrorActionPreference = "Stop"
$arenaRoot = Split-Path $PSScriptRoot -Parent

# 1. Auto-Elevate to Administrator (UAC)
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host "[!] Elevating to Administrator (UAC)..." -ForegroundColor Yellow
    Start-Process powershell.exe -Verb RunAs -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -PublicAdapter `"$PublicAdapter`" -PrivateAdapter `"$PrivateAdapter`""
    exit 0
}

Set-Location $arenaRoot
Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "  CYBER ARENA — SCENARIO 2: EXTERNAL ROUTER / AP START" -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan

# 2. Verify Physical Ethernet Adapter & Cable Link
Write-Host "`n[1/7] Verifying Physical Ethernet Cable..." -ForegroundColor Cyan
$pubNic = Get-NetAdapter -Name $PublicAdapter -ErrorAction SilentlyContinue
$prvNic = Get-NetAdapter -Name $PrivateAdapter -ErrorAction SilentlyContinue
if (-not $prvNic) { throw "Adapter '$PrivateAdapter' not found!" }
if ($prvNic.InterfaceDescription -match "VirtualBox|VMware|Hyper-V") {
    throw "Refusing to bind to virtual adapter: $($prvNic.InterfaceDescription)"
}
if ($prvNic.Status -ne "Up") {
    throw "Ethernet cable is NOT connected (Status=$($prvNic.Status))! Plug the Router LAN port into your laptop Ethernet port first."
}
Write-Host "  [OK] Physical Ethernet UP: $($prvNic.InterfaceDescription) ($($prvNic.LinkSpeed))" -ForegroundColor Green

# 3. Enable Windows Native DHCP (ICS) -> 192.168.137.1/24
Write-Host "`n[2/7] Enabling Windows Native DHCP (ICS) on $PrivateAdapter (192.168.137.1/24)..." -ForegroundColor Cyan
$svc = Get-Service -Name SharedAccess
if ($svc.StartType -eq "Disabled") { Set-Service -Name SharedAccess -StartupType Manual }
if ($svc.Status -ne "Running") { Start-Service -Name SharedAccess }

if ($pubNic) {
    $m = New-Object -ComObject HNetCfg.HNetShare
    $pubCfg = $null; $prvCfg = $null
    foreach ($c in $m.EnumEveryConnection) {
        $props = $m.NetConnectionProps($c)
        $cfg = $m.INetSharingConfigurationForINetConnection($c)
        if ($props.Name -eq $PublicAdapter)  { $pubCfg = $cfg }
        if ($props.Name -eq $PrivateAdapter) { $prvCfg = $cfg }
    }
    if ($pubCfg -and $prvCfg) {
        if (-not ($pubCfg.SharingEnabled -and $prvCfg.SharingEnabled)) {
            if ($pubCfg.SharingEnabled) { $pubCfg.DisableSharing() }
            if ($prvCfg.SharingEnabled) { $prvCfg.DisableSharing() }
            Start-Sleep -Seconds 1
            $pubCfg.EnableSharing(0)
            $prvCfg.EnableSharing(1)
        }
    }
}

$ethIP = $null
for ($i = 0; $i -lt 5; $i++) {
    Start-Sleep -Seconds 1
    $ethIP = (Get-NetIPAddress -InterfaceAlias $PrivateAdapter -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -eq "192.168.137.1" } | Select-Object -First 1).IPAddress
    if ($ethIP) { break }
}
if (-not $ethIP) {
    Write-Host "  [*] Explicitly assigning 192.168.137.1/24 to $PrivateAdapter..." -ForegroundColor Yellow
    Set-NetIPInterface -InterfaceAlias $PrivateAdapter -Dhcp Disabled -ErrorAction SilentlyContinue
    Get-NetIPAddress -InterfaceAlias $PrivateAdapter -AddressFamily IPv4 -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
    New-NetIPAddress -InterfaceAlias $PrivateAdapter -IPAddress "192.168.137.1" -PrefixLength 24 | Out-Null
    Restart-Service -Name SharedAccess -Force -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 2
    $ethIP = (Get-NetIPAddress -InterfaceAlias $PrivateAdapter -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -eq "192.168.137.1" } | Select-Object -First 1).IPAddress
}
if ($ethIP -ne "192.168.137.1") { throw "Failed to assign 192.168.137.1 to $PrivateAdapter!" }
Write-Host "  [OK] Ethernet Locked: 192.168.137.1/24 (DHCP active for 192.168.137.2 - .254)" -ForegroundColor Green

# 4. Scoped Firewall Rules (192.168.137.0/24 on Ethernet ONLY)
Write-Host "`n[3/7] Configuring Scoped Firewall Rules (192.168.137.0/24 ONLY)..." -ForegroundColor Cyan
foreach ($r in @(
    @{ Name = "CyberArena-AP-Portal-80";     Proto = "TCP"; Port = 80   },
    @{ Name = "CyberArena-AP-WireGuard-1194"; Proto = "UDP"; Port = 1194 }
)) {
    Remove-NetFirewallRule -DisplayName $r.Name -ErrorAction SilentlyContinue
    New-NetFirewallRule -DisplayName $r.Name -Direction Inbound -Action Allow -Protocol $r.Proto -LocalPort $r.Port -RemoteAddress "192.168.137.0/24" -InterfaceAlias $PrivateAdapter -Profile Any | Out-Null
}
$dockerBin = "C:\Program Files\Docker\Docker\resources\com.docker.backend.exe"
if ((Test-Path $dockerBin) -and -not (Get-NetFirewallRule -DisplayName "Cyber Arena Docker HTTP 80 (Private/Public)" -ErrorAction SilentlyContinue)) {
    New-NetFirewallRule -DisplayName "Cyber Arena Docker HTTP 80 (Private/Public)" -Direction Inbound -Action Allow -Protocol TCP -LocalPort 80 -Program $dockerBin -Profile Private,Public | Out-Null
}
Write-Host "  [OK] Firewall rules active for 192.168.137.0/24 (TCP 80 & UDP 1194)." -ForegroundColor Green

# 5. Ensure Docker Desktop / Engine is running (auto-start if closed)
Write-Host "`n[4/7] Checking Docker Engine..." -ForegroundColor Cyan
$dockerReady = $false
try { docker info *> $null; if ($LASTEXITCODE -eq 0) { $dockerReady = $true } } catch {}
if (-not $dockerReady) {
    $ddExe = "C:\Program Files\Docker\Docker\Docker Desktop.exe"
    if (-not (Test-Path $ddExe)) { throw "Docker Desktop not found at $ddExe" }
    Write-Host "  [*] Docker is closed — launching Docker Desktop and waiting for Engine..." -ForegroundColor Yellow
    Start-Process $ddExe
    for ($i = 0; $i -lt 90; $i++) {
        Start-Sleep -Seconds 2
        try { docker info *> $null; if ($LASTEXITCODE -eq 0) { $dockerReady = $true; break } } catch {}
    }
}
if (-not $dockerReady) { throw "Docker Engine did not become ready within 180 seconds." }
Write-Host "  [OK] Docker Engine is running." -ForegroundColor Green

# 6. Atomic UTF-8 (No-BOM) update of WG_HOST=192.168.137.1 in .env
Write-Host "`n[5/7] Syncing WG_HOST=192.168.137.1 into .env (Atomic, UTF-8 No-BOM)..." -ForegroundColor Cyan
$envPath = Join-Path $arenaRoot ".env"
if (-not (Test-Path $envPath)) { throw ".env not found at $envPath" }
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$envContent = [System.IO.File]::ReadAllText($envPath, $utf8NoBom)
$oldMatch = [regex]::Match($envContent, "(?m)^WG_HOST=(.*)$")
$oldHost = if ($oldMatch.Success) { $oldMatch.Groups[1].Value.Trim() } else { "" }

$wgHostChanged = $false
if ($oldHost -ne "192.168.137.1") {
    $newEnv = if ($oldMatch.Success) { [regex]::Replace($envContent, "(?m)^WG_HOST=.*$", "WG_HOST=192.168.137.1") } else { $envContent.TrimEnd() + "`nWG_HOST=192.168.137.1`n" }
    $bakDir = Join-Path $arenaRoot "backups"
    if (Test-Path $bakDir) { Copy-Item -Path $envPath -Destination (Join-Path $bakDir ".env.lastgood") -Force }
    [System.IO.File]::WriteAllText("$envPath.tmp", $newEnv, $utf8NoBom)
    Move-Item -Path "$envPath.tmp" -Destination $envPath -Force
    $wgHostChanged = $true
    Write-Host "  [OK] Updated .env: WG_HOST $oldHost -> 192.168.137.1" -ForegroundColor Yellow
} else {
    Write-Host "  [OK] .env already synced to WG_HOST=192.168.137.1" -ForegroundColor Green
}

# 7. Start Offline Stack (no cloudflared required) + Re-attach vpn-policy-sync if WG_HOST changed
Write-Host "`n[6/7] Starting CYBER ARENA Offline LAN Stack..." -ForegroundColor Cyan
docker compose up -d
if ($LASTEXITCODE -ne 0) { throw "docker compose up failed!" }
if ($wgHostChanged) {
    Write-Host "  [*] Re-attaching vpn-policy-sync to recreated wg-easy namespace..." -ForegroundColor Yellow
    docker compose up -d --force-recreate vpn-policy-sync
}

# Wait cleanly for Portal + VPN Policy Sync
Write-Host "`n[7/7] Waiting for Portal & VPN Policy Sync to become Healthy..." -ForegroundColor Cyan
for ($i = 0; $i -lt 45; $i++) {
    $pCode = curl.exe -s -m 3 -o NUL -w "%{http_code}" "http://192.168.137.1/health"
    $vStat = (docker inspect --format "{{.State.Health.Status}}" cyber-arena-vpn-policy-sync-1 2>$null)
    if ($pCode -eq "200" -and $vStat -eq "healthy") { break }
    Start-Sleep -Seconds 2
}

$lokiCode = docker exec cyber-arena-portal-1 curl -s -m 5 -o /dev/null -w "%{http_code}" http://loki:3100/ready
$fbCode   = docker exec cyber-arena-portal-1 curl -s -m 5 -o /dev/null -w "%{http_code}" http://10.98.0.20:2020/
$liveWg   = (docker exec cyber-arena-portal-1 printenv WG_HOST 2>$null).Trim()

Write-Host "`n==========================================================" -ForegroundColor Green
Write-Host "  SCENARIO 2 (EXTERNAL ROUTER / OFFLINE AP) — READY!" -ForegroundColor Green
Write-Host "==========================================================" -ForegroundColor Green
Write-Host "  Student Portal URL:  http://192.168.137.1" -ForegroundColor White
Write-Host "  WireGuard Endpoint:  ${liveWg}:1194" -ForegroundColor White
Write-Host "  Student DHCP Pool:   192.168.137.2 - 192.168.137.254" -ForegroundColor Yellow
Write-Host "  Doctor Panel (You):  http://127.0.0.1/doctor" -ForegroundColor Cyan
Write-Host "  Health Probes:       Portal=HTTP $pCode | Loki=HTTP $lokiCode | Fluent-Bit=HTTP $fbCode | VPN-Sync=$vStat" -ForegroundColor Green
Write-Host "==========================================================" -ForegroundColor Green
Read-Host "Press Enter to close"
