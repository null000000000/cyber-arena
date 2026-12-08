<#
.SYNOPSIS
  Locks down the Windows host laptop AFTER the CYBER ARENA event ends.
  - Removes all temporary CYBER ARENA Inbound Windows Firewall rules (TCP 80 & UDP 1194).
  - Optionally stops the Docker stack cleanly (preserves arena_data & wg_data — NEVER uses -v).
  Run as Administrator.
#>
param(
  [switch]$KeepDockerRunning
)

$ErrorActionPreference = "Continue"

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
  Write-Error "Please run this script as Administrator."
  exit 1
}

Write-Host "=== 1. Removing Temporary CYBER ARENA Windows Firewall Rules ===" -ForegroundColor Cyan
$ruleNames = @(
  "Cyber Arena Docker HTTP 80 (Private/Public)",
  "Cyber Arena HTTP 80",
  "CYBER-ARENA-HTTP-80",
  "CYBER-ARENA-WireGuard-1194",
  "CyberArena WireGuard",
  "CyberArena WireGuard Docker"
)
foreach ($name in $ruleNames) {
  $existing = Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue
  if ($existing) {
    Remove-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue
    Write-Host "  [REMOVED] $name" -ForegroundColor Yellow
  }
}

if (-not $KeepDockerRunning) {
  Write-Host "`n=== 2. Stopping CYBER ARENA Docker Stack (Volumes Preserved) ===" -ForegroundColor Cyan
  Set-Location (Split-Path $PSScriptRoot -Parent)
  docker compose --profile tunnel stop
  Write-Host "  [OK] Containers stopped safely (arena_data & wg_data untouched)." -ForegroundColor Green
} else {
  Write-Host "`n=== 2. Skipped stopping Docker (-KeepDockerRunning specified) ===" -ForegroundColor DarkCyan
}

Write-Host "`nHost lockdown complete. All temporary event ports are closed." -ForegroundColor Green
