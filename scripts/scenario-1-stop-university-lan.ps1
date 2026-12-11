# ==============================================================================
# CYBER ARENA — SCENARIO 1 STOP: University LAN Stop & Host Firewall Lockdown
# - Stops all containers safely (NEVER uses -v; preserves arena_data & wg_data)
# - Removes all temporary event Windows Firewall rules
# ==============================================================================
$ErrorActionPreference = "Continue"
$arenaRoot = Split-Path $PSScriptRoot -Parent

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host "[!] Elevating to Administrator (UAC)..." -ForegroundColor Yellow
    Start-Process powershell.exe -Verb RunAs -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`""
    exit 0
}

Set-Location $arenaRoot
Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "  CYBER ARENA — SCENARIO 1 STOP & HOST LOCKDOWN" -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan

Write-Host "`n[1/2] Stopping CYBER ARENA Containers (Data Volumes Preserved)..." -ForegroundColor Yellow
try {
    docker compose --profile tunnel stop
    Write-Host "  [OK] Containers stopped safely." -ForegroundColor Green
} catch {
    Write-Host "  [WARN] Docker may already be stopped: $($_.Exception.Message)" -ForegroundColor Yellow
}

Write-Host "`n[2/2] Removing Temporary CYBER ARENA Windows Firewall Rules..." -ForegroundColor Yellow
$ruleNames = @(
    "Cyber Arena Docker HTTP 80 (Private/Public)",
    "Cyber Arena HTTP 80",
    "CYBER-ARENA-HTTP-80",
    "CYBER-ARENA-WireGuard-1194",
    "CyberArena WireGuard",
    "CyberArena WireGuard Docker"
)
foreach ($name in $ruleNames) {
    if (Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue) {
        Remove-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue
        Write-Host "  [REMOVED] $name" -ForegroundColor Green
    }
}

Write-Host "`n=== SCENARIO 1 SHUTDOWN & LOCKDOWN COMPLETE ===" -ForegroundColor Green
Read-Host "Press Enter to close"
