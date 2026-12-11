# ==============================================================================
# CYBER ARENA — SCENARIO 1 START: University Wi-Fi / LAN (Peer-to-Peer Allowed)
# All-in-one: UAC Admin -> Firewall & Public Profile -> Start Docker Desktop ->
# Auto-Detect LAN IP -> Atomic .env WG_HOST Sync (No-BOM) -> Start 13 Containers
# -> Wait for Healthy Stack -> Full Health Verification
# ==============================================================================
$ErrorActionPreference = "Stop"
$arenaRoot = Split-Path $PSScriptRoot -Parent

# 1. Auto-Elevate to Administrator (UAC)
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host "[!] Elevating to Administrator (UAC)..." -ForegroundColor Yellow
    Start-Process powershell.exe -Verb RunAs -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`""
    exit 0
}

Set-Location $arenaRoot
Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "  CYBER ARENA — SCENARIO 1: UNIVERSITY LAN / WI-FI START" -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan

# 2. Prep Host: Set active physical NIC profile to Public (blocks Windows SMB/Sharing)
Write-Host "`n[1/6] Hardening Host Network Profile & Windows Firewall..." -ForegroundColor Cyan
$profiles = Get-NetConnectionProfile -ErrorAction SilentlyContinue | Where-Object { $_.InterfaceAlias -notmatch "vEthernet|WSL|Docker|Loopback" }
foreach ($p in $profiles) {
    if ($p.NetworkCategory -ne "Public") {
        Set-NetConnectionProfile -InterfaceIndex $p.InterfaceIndex -NetworkCategory Public -ErrorAction SilentlyContinue
        Write-Host "  [OK] '$($p.Name)' ($($p.InterfaceAlias)) -> Public" -ForegroundColor Green
    } else {
        Write-Host "  [OK] '$($p.Name)' ($($p.InterfaceAlias)) already Public" -ForegroundColor Gray
    }
}

# Scoped Inbound Firewall Rules (TCP 80 + UDP 1194 ONLY)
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
Write-Host "  [OK] Firewall rules active for TCP 80 & UDP 1194 only." -ForegroundColor Green

# 3. Ensure Docker Desktop / Engine is running (auto-start if closed)
Write-Host "`n[2/6] Checking Docker Engine..." -ForegroundColor Cyan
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

# 4. Auto-detect University LAN IP (physical UP adapter, ignoring VirtualBox/VMware/ICS 192.168.137.1)
Write-Host "`n[3/6] Auto-Detecting Active University LAN IP..." -ForegroundColor Cyan
$physAdapters = Get-NetAdapter | Where-Object {
    $_.Status -eq "Up" -and
    $_.InterfaceDescription -notmatch "VirtualBox|VMware|Hyper-V|vEthernet|WSL|Loopback|Bluetooth|TAP-|WireGuard|ZeroTier|Tailscale|Npcap"
}
$defaultIfIndex = (Get-NetRoute -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue | Sort-Object RouteMetric, InterfaceMetric | Select-Object -First 1 -ExpandProperty InterfaceIndex)

$lanIp = $null
$lanNicName = ""
if ($defaultIfIndex) {
    $defNic = $physAdapters | Where-Object { $_.ifIndex -eq $defaultIfIndex } | Select-Object -First 1
    if ($defNic) {
        $lanIp = (Get-NetIPAddress -InterfaceIndex $defNic.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
            Where-Object { $_.IPAddress -notlike "127.*" -and $_.IPAddress -notlike "169.254.*" -and $_.IPAddress -ne "192.168.137.1" } |
            Select-Object -First 1 -ExpandProperty IPAddress)
        $lanNicName = $defNic.Name
    }
}
if (-not $lanIp) {
    foreach ($nic in $physAdapters) {
        $ip = (Get-NetIPAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
            Where-Object { $_.IPAddress -notlike "127.*" -and $_.IPAddress -notlike "169.254.*" -and $_.IPAddress -ne "192.168.137.1" } |
            Select-Object -First 1 -ExpandProperty IPAddress)
        if ($ip) { $lanIp = $ip; $lanNicName = $nic.Name; break }
    }
}
if (-not $lanIp) {
    throw "No active University Wi-Fi/Ethernet IPv4 address found! Connect to the University network first."
}
Write-Host "  [OK] Detected University LAN IP: $lanIp ($lanNicName)" -ForegroundColor Green

# 5. Atomic UTF-8 (No-BOM) update of WG_HOST in .env
Write-Host "`n[4/6] Syncing WG_HOST=$lanIp into .env (Atomic, UTF-8 No-BOM)..." -ForegroundColor Cyan
$envPath = Join-Path $arenaRoot ".env"
if (-not (Test-Path $envPath)) { throw ".env not found at $envPath" }
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$envContent = [System.IO.File]::ReadAllText($envPath, $utf8NoBom)
$oldMatch = [regex]::Match($envContent, "(?m)^WG_HOST=(.*)$")
$oldHost = if ($oldMatch.Success) { $oldMatch.Groups[1].Value.Trim() } else { "" }

$wgHostChanged = $false
if ($oldHost -ne $lanIp) {
    $newEnv = if ($oldMatch.Success) { [regex]::Replace($envContent, "(?m)^WG_HOST=.*$", "WG_HOST=$lanIp") } else { $envContent.TrimEnd() + "`nWG_HOST=$lanIp`n" }
    if ([string]::IsNullOrWhiteSpace($newEnv) -or ($newEnv -notmatch "(?m)^WG_HOST=$([regex]::Escape($lanIp))$")) {
        throw "Refusing to write invalid .env content."
    }
    $bakDir = Join-Path $arenaRoot "backups"
    if (Test-Path $bakDir) { Copy-Item -Path $envPath -Destination (Join-Path $bakDir ".env.lastgood") -Force }
    [System.IO.File]::WriteAllText("$envPath.tmp", $newEnv, $utf8NoBom)
    Move-Item -Path "$envPath.tmp" -Destination $envPath -Force
    $wgHostChanged = $true
    Write-Host "  [OK] Updated .env: WG_HOST $oldHost -> $lanIp" -ForegroundColor Yellow
} else {
    Write-Host "  [OK] .env already synced to WG_HOST=$lanIp" -ForegroundColor Green
}

# 6. Start Full 13-Container Stack + Re-attach vpn-policy-sync if WG_HOST changed
Write-Host "`n[5/6] Starting CYBER ARENA Stack..." -ForegroundColor Cyan
docker compose --profile tunnel up -d
if ($LASTEXITCODE -ne 0) { throw "docker compose up failed!" }
if ($wgHostChanged) {
    Write-Host "  [*] Re-attaching vpn-policy-sync to recreated wg-easy namespace..." -ForegroundColor Yellow
    docker compose up -d --force-recreate vpn-policy-sync
}

# Wait cleanly for portal + vpn-policy-sync to settle (prevents transient startup FAIL)
Write-Host "`n[6/6] Waiting for Portal & VPN Policy Sync to become Healthy..." -ForegroundColor Cyan
for ($i = 0; $i -lt 45; $i++) {
    $pCode = curl.exe -s -m 3 -o NUL -w "%{http_code}" "http://$lanIp/health"
    $vStat = (docker inspect --format "{{.State.Health.Status}}" cyber-arena-vpn-policy-sync-1 2>$null)
    if ($pCode -eq "200" -and $vStat -eq "healthy") { break }
    Start-Sleep -Seconds 2
}

$lokiCode = docker exec cyber-arena-portal-1 curl -s -m 5 -o /dev/null -w "%{http_code}" http://loki:3100/ready
$fbCode   = docker exec cyber-arena-portal-1 curl -s -m 5 -o /dev/null -w "%{http_code}" http://10.98.0.20:2020/
$cfLogs   = cmd /c "docker logs cyber-arena-cloudflared-1 2>&1"
$tunMatch = $cfLogs | Select-String -Pattern "https://(?!api\.)[a-z0-9-]+\.trycloudflare\.com" | Select-Object -Last 1
$tunUrl   = if ($tunMatch) { $tunMatch.Matches.Value } else { "(Offline / Not Ready)" }
$liveWg   = (docker exec cyber-arena-portal-1 printenv WG_HOST 2>$null).Trim()

Write-Host "`n==========================================================" -ForegroundColor Green
Write-Host "  SCENARIO 1 (UNIVERSITY LAN) — READY FOR STUDENTS!" -ForegroundColor Green
Write-Host "==========================================================" -ForegroundColor Green
Write-Host "  Student Portal URL:  http://$lanIp" -ForegroundColor White
Write-Host "  WireGuard Endpoint:  ${liveWg}:1194" -ForegroundColor White
Write-Host "  Backup Tunnel URL:   $tunUrl" -ForegroundColor Yellow
Write-Host "  Doctor Panel (You):  http://127.0.0.1/doctor" -ForegroundColor Cyan
Write-Host "  Health Probes:       Portal=HTTP $pCode | Loki=HTTP $lokiCode | Fluent-Bit=HTTP $fbCode | VPN-Sync=$vStat" -ForegroundColor Green
Write-Host "==========================================================" -ForegroundColor Green
Read-Host "Press Enter to close"
