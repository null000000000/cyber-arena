# ==============================================================================
# CYBER ARENA — Smart Auto-Sync WG_HOST into .env & Apply to Portal/WireGuard
# - Strictly ignores VirtualBox ("Ethernet 2"), VMware, WSL, Hyper-V, Bluetooth
# - Priority:
#     1. Physical Ethernet running ICS/AP mode (192.168.137.1)
#     2. Physical Ethernet with any real LAN IP (not 169.254.x.x)
#     3. Physical Wi-Fi with any real LAN IP
# - Safely updates WG_HOST in .env and recreates ONLY portal, wg-easy, vpn-policy-sync
#   (Zero impact on arena.db, targets S1/S2/S3, or 12/12 flags)
# ==============================================================================
param(
    [switch]$NoPause
)

$ErrorActionPreference = "Stop"
$arenaRoot = Split-Path $PSScriptRoot -Parent
Set-Location $arenaRoot

Write-Host "=== CYBER ARENA: Auto-Detect & Sync WG_HOST ===" -ForegroundColor Cyan

# 1. Enumerate physical UP adapters only (filter by InterfaceDescription!)
$physAdapters = Get-NetAdapter | Where-Object {
    $_.Status -eq "Up" -and
    $_.InterfaceDescription -notmatch "VirtualBox|VMware|Hyper-V|vEthernet|WSL|Loopback|Bluetooth|TAP-|WireGuard|ZeroTier|Tailscale|Npcap"
}

$candidates = @()
foreach ($nic in $physAdapters) {
    $ips = Get-NetIPAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.IPAddress -notlike "127.*" -and $_.IPAddress -notlike "169.254.*" }
    foreach ($ip in $ips) {
        $isWifi = ($nic.Name -match "Wi-Fi|Wireless|WLAN") -or ($nic.InterfaceDescription -match "Wireless|Wi-Fi|802\.11")
        $prio = if (-not $isWifi -and $ip.IPAddress -eq "192.168.137.1") { 1 }
                elseif (-not $isWifi) { 2 }
                else { 3 }
        $candidates += [PSCustomObject]@{
            Priority    = $prio
            Name        = $nic.Name
            Description = $nic.InterfaceDescription
            IP          = $ip.IPAddress
            Mode        = if ($prio -eq 1) { "Ethernet-ICS/AP" } elseif ($prio -eq 2) { "Ethernet-LAN" } else { "Wi-Fi-LAN" }
        }
    }
}

$selected = $candidates | Sort-Object Priority | Select-Object -First 1
if (-not $selected) {
    Write-Host "[FAIL] No active physical Ethernet or Wi-Fi IPv4 address found (all links down or APIPA 169.254.x.x)." -ForegroundColor Red
    if (-not $NoPause) { Read-Host "Press Enter to close" }
    exit 1
}

Write-Host "[OK] Detected Active Adapter: $($selected.Name) [$($selected.Mode)] -> $($selected.IP)" -ForegroundColor Green

# 2. Update WG_HOST in .env atomically (UTF-8 without BOM + backup + validation)
$envPath = Join-Path $arenaRoot ".env"
if (-not (Test-Path $envPath)) { throw ".env file not found at $envPath" }

$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$envContent = [System.IO.File]::ReadAllText($envPath, $utf8NoBom)
$oldMatch = [regex]::Match($envContent, "(?m)^WG_HOST=(.*)$")
$oldHost = if ($oldMatch.Success) { $oldMatch.Groups[1].Value.Trim() } else { "" }

if ($oldHost -eq $selected.IP) {
    Write-Host "[OK] .env already synced: WG_HOST=$($selected.IP) (no container restart needed)." -ForegroundColor Green
} else {
    if ($oldMatch.Success) {
        $newEnv = [regex]::Replace($envContent, "(?m)^WG_HOST=.*$", "WG_HOST=$($selected.IP)")
    } else {
        $newEnv = $envContent.TrimEnd() + "`nWG_HOST=$($selected.IP)`n"
    }
    if ([string]::IsNullOrWhiteSpace($newEnv) -or ($newEnv -notmatch "(?m)^WG_HOST=$([regex]::Escape($selected.IP))$")) {
        throw "Refusing to write invalid .env content — original .env untouched."
    }
    # Keep a safety backup in gitignored backups/ folder + atomic temp-file swap
    $bakDir = Join-Path $arenaRoot "backups"
    if (Test-Path $bakDir) {
        Copy-Item -Path $envPath -Destination (Join-Path $bakDir ".env.lastgood") -Force
    }
    $tmpPath = "$envPath.tmp"
    [System.IO.File]::WriteAllText($tmpPath, $newEnv, $utf8NoBom)
    Move-Item -Path $tmpPath -Destination $envPath -Force
    Write-Host "[OK] Atomically updated .env (UTF-8 no-BOM): WG_HOST $oldHost -> $($selected.IP)" -ForegroundColor Yellow

    # 3. Apply cleanly to portal + wg-easy + vpn-policy-sync (re-attaches shared netns)
    Write-Host "[*] Applying WG_HOST=$($selected.IP) to portal, wg-easy, and vpn-policy-sync..." -ForegroundColor Cyan
    docker compose up -d portal wg-easy
    if ($LASTEXITCODE -ne 0) { throw "Failed to recreate portal / wg-easy" }

    docker compose up -d --force-recreate vpn-policy-sync
    if ($LASTEXITCODE -ne 0) { throw "Failed to re-attach vpn-policy-sync" }

    # 4. Wait for portal /health
    Write-Host "[*] Waiting for Portal health..." -ForegroundColor Cyan
    $healthy = $false
    for ($i = 0; $i -lt 25; $i++) {
        $code = curl.exe -s -m 3 -o NUL -w "%{http_code}" "http://$($selected.IP)/health"
        if ($code -eq "200") { $healthy = $true; break }
        Start-Sleep -Seconds 1
    }
    if (-not $healthy) {
        Write-Host "[WARN] Portal did not return HTTP 200 on http://$($selected.IP)/health within 25s." -ForegroundColor Red
    }
}

# 5. Final Verification
$liveWgHost = (docker exec cyber-arena-portal-1 printenv WG_HOST 2>$null).Trim()
$liveWgPort = (docker exec cyber-arena-portal-1 printenv WG_PORT 2>$null).Trim()
$syncStatus = docker inspect --format "{{.State.Status}} / {{.State.Health.Status}}" cyber-arena-vpn-policy-sync-1 2>$null
$httpCode   = curl.exe -s -m 4 -o NUL -w "%{http_code}" "http://$($selected.IP)/health"

Write-Host "`n=== SYNC VERIFICATION ===" -ForegroundColor Cyan
Write-Host "Portal URL:       http://$($selected.IP) (HTTP $httpCode)" -ForegroundColor $(if ($httpCode -eq "200") { "Green" } else { "Red" })
Write-Host "WireGuard Endpoint: ${liveWgHost}:${liveWgPort}" -ForegroundColor $(if ($liveWgHost -eq $selected.IP) { "Green" } else { "Red" })
Write-Host "vpn-policy-sync:  $syncStatus" -ForegroundColor Green
Write-Host "`n>>> Students can now download fresh WireGuard .conf files pointing to ${liveWgHost}:${liveWgPort}" -ForegroundColor Yellow

if (-not $NoPause) { Read-Host "Press Enter to close" }
