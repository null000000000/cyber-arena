# ==============================================================================
# CYBER ARENA — SCENARIO 2 STOP: External Router / AP Stop, Disable ICS & Cleanup
# - Stops all containers safely (NEVER uses -v; preserves arena_data & wg_data)
# - Disables Windows ICS on Wi-Fi & Ethernet
# - Removes ALL AP & CYBER ARENA Firewall rules
# - Restores Ethernet back to clean Automatic DHCP
# ==============================================================================
param(
    [string]$PublicAdapter = "Wi-Fi",
    [string]$PrivateAdapter = "Ethernet"
)

$ErrorActionPreference = "Continue"
$arenaRoot = Split-Path $PSScriptRoot -Parent

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host "[!] Elevating to Administrator (UAC)..." -ForegroundColor Yellow
    Start-Process powershell.exe -Verb RunAs -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -PublicAdapter `"$PublicAdapter`" -PrivateAdapter `"$PrivateAdapter`""
    exit 0
}

Set-Location $arenaRoot
Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "  CYBER ARENA — SCENARIO 2 STOP & FULL CLEANUP" -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan

Write-Host "`n[1/4] Stopping CYBER ARENA Containers (Data Volumes Preserved)..." -ForegroundColor Yellow
try {
    docker compose --profile tunnel stop
    Write-Host "  [OK] Containers stopped safely." -ForegroundColor Green
} catch {
    Write-Host "  [WARN] Docker may already be stopped: $($_.Exception.Message)" -ForegroundColor Yellow
}

Write-Host "`n[2/4] Disabling Windows Native DHCP (ICS)..." -ForegroundColor Yellow
try {
    $m = New-Object -ComObject HNetCfg.HNetShare
    foreach ($c in $m.EnumEveryConnection) {
        $props = $m.NetConnectionProps($c)
        if ($props.Name -eq $PublicAdapter -or $props.Name -eq $PrivateAdapter) {
            $cfg = $m.INetSharingConfigurationForINetConnection($c)
            if ($cfg.SharingEnabled) {
                $cfg.DisableSharing()
                Write-Host "  [OK] ICS disabled on: $($props.Name)" -ForegroundColor Green
            }
        }
    }
} catch {
    Write-Host "  [WARN] ICS disable warning: $($_.Exception.Message)" -ForegroundColor Yellow
}

Write-Host "`n[3/4] Removing CYBER ARENA & AP Windows Firewall Rules..." -ForegroundColor Yellow
$ruleNames = @(
    "CyberArena-AP-Portal-80",
    "CyberArena-AP-WireGuard-1194",
    "Cyber Arena Docker HTTP 80 (Private/Public)",
    "Cyber Arena HTTP 80",
    "CYBER-ARENA-HTTP-80",
    "CYBER-ARENA-WireGuard-1194"
)
foreach ($name in $ruleNames) {
    if (Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue) {
        Remove-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue
        Write-Host "  [REMOVED] $name" -ForegroundColor Green
    }
}

Write-Host "`n[4/4] Restoring $PrivateAdapter back to Automatic DHCP..." -ForegroundColor Yellow
$staticIps = Get-NetIPAddress -InterfaceAlias $PrivateAdapter -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -like "192.168.137.*" }
foreach ($ip in $staticIps) {
    Remove-NetIPAddress -InterfaceAlias $PrivateAdapter -IPAddress $ip.IPAddress -Confirm:$false -ErrorAction SilentlyContinue
}
Set-NetIPInterface -InterfaceAlias $PrivateAdapter -Dhcp Enabled -ErrorAction SilentlyContinue
Set-DnsClientServerAddress -InterfaceAlias $PrivateAdapter -ResetServerAddresses -ErrorAction SilentlyContinue
Write-Host "  [OK] $PrivateAdapter restored to Automatic DHCP." -ForegroundColor Green

Write-Host "`n=== SCENARIO 2 SHUTDOWN & RESTORE COMPLETE ===" -ForegroundColor Green
Read-Host "Press Enter to close"
