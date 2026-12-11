# ==============================================================================
# CYBER ARENA — Disable Windows Native DHCP (ICS) & Restore Ethernet to Clean DHCP
# ==============================================================================
param(
    [string]$PublicAdapter = "Wi-Fi",
    [string]$PrivateAdapter = "Ethernet"
)

$ErrorActionPreference = "Continue"

# 1. Require Administrator
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host "[!] Elevating to Administrator (UAC)..." -ForegroundColor Yellow
    Start-Process powershell.exe -Verb RunAs -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -PublicAdapter `"$PublicAdapter`" -PrivateAdapter `"$PrivateAdapter`""
    exit 0
}

Write-Host "=== CYBER ARENA: Disable Windows Native DHCP (ICS) & Restore ===" -ForegroundColor Cyan

# 2. Disable ICS on both adapters via HNetCfg.HNetShare
try {
    $m = New-Object -ComObject HNetCfg.HNetShare
    foreach ($c in $m.EnumEveryConnection) {
        $props = $m.NetConnectionProps($c)
        if ($props.Name -eq $PublicAdapter -or $props.Name -eq $PrivateAdapter) {
            $cfg = $m.INetSharingConfigurationForINetConnection($c)
            if ($cfg.SharingEnabled) {
                $cfg.DisableSharing()
                Write-Host "[OK] ICS disabled on: $($props.Name)" -ForegroundColor Green
            } else {
                Write-Host "[OK] ICS already disabled on: $($props.Name)" -ForegroundColor Gray
            }
        }
    }
} catch {
    Write-Host "[WARN] HNetShare cleanup warning: $($_.Exception.Message)" -ForegroundColor Yellow
}

# 3. Remove scoped Cyber Arena AP Firewall rules
foreach ($ruleName in @("CyberArena-AP-Portal-80", "CyberArena-AP-WireGuard-1194")) {
    $existing = Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue
    if ($existing) {
        Remove-NetFirewallRule -DisplayName $ruleName
        Write-Host "[OK] Firewall rule removed: $ruleName" -ForegroundColor Green
    } else {
        Write-Host "[OK] Firewall rule already absent: $ruleName" -ForegroundColor Gray
    }
}

# 4. Restore Ethernet back to clean Automatic DHCP (remove static 192.168.137.1)
try {
    $staticIps = Get-NetIPAddress -InterfaceAlias $PrivateAdapter -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -like "192.168.137.*" }
    foreach ($ip in $staticIps) {
        Remove-NetIPAddress -InterfaceAlias $PrivateAdapter -IPAddress $ip.IPAddress -Confirm:$false -ErrorAction SilentlyContinue
    }
    Set-NetIPInterface -InterfaceAlias $PrivateAdapter -Dhcp Enabled -ErrorAction SilentlyContinue
    Set-DnsClientServerAddress -InterfaceAlias $PrivateAdapter -ResetServerAddresses -ErrorAction SilentlyContinue
    Write-Host "[OK] $PrivateAdapter restored to Automatic DHCP." -ForegroundColor Green
} catch {
    Write-Host "[WARN] Ethernet DHCP restore warning: $($_.Exception.Message)" -ForegroundColor Yellow
}

Write-Host "`n=== CLEANUP COMPLETE ===" -ForegroundColor Green
Get-NetIPAddress -InterfaceAlias $PrivateAdapter -AddressFamily IPv4 -ErrorAction SilentlyContinue | Format-Table InterfaceAlias, IPAddress, PrefixLength, PrefixOrigin
Read-Host "Press Enter to close"
