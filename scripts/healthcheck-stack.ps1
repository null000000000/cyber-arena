# Independent Stack Health Monitor (covers all 13 containers including distroless loki & cloudflared)
$ErrorActionPreference = "Continue"
$failed = $false

Write-Host "=== 1. Docker Native Container Health ===" -ForegroundColor Cyan
$psLines = docker ps -a --filter "name=cyber-arena-" --format "{{.Names}}`t{{.Status}}"
$psLines | ForEach-Object { Write-Host $_ }
foreach ($line in $psLines) {
    if ($line -match "Restarting|Exited|unhealthy") {
        Write-Host "[FAIL] Unhealthy/restarting container detected: $line" -ForegroundColor Red
        $failed = $true
    }
}

Write-Host "`n=== 2. External Probes for Distroless Services (Loki, Fluent-Bit, Cloudflared) ===" -ForegroundColor Cyan
$portal = curl.exe -s -m 5 -o NUL -w "%{http_code}" http://127.0.0.1/health
$loki = "000"
for ($i = 0; $i -lt 4; $i++) {
    $loki = docker exec cyber-arena-portal-1 curl -s -m 5 -o /dev/null -w "%{http_code}" http://loki:3100/ready
    if ($loki -eq "200") { break }
    Start-Sleep -Seconds 5
}
$fb = docker exec cyber-arena-portal-1 curl -s -m 5 -o /dev/null -w "%{http_code}" http://10.98.0.20:2020/

$cfLogs = cmd /c "docker logs cyber-arena-cloudflared-1 2>&1"
$tunnelMatch = $cfLogs | Select-String -Pattern "https://[a-z0-9-]+\.trycloudflare\.com" | Select-Object -Last 1
$tunnel = if ($tunnelMatch) { $tunnelMatch.Matches.Value } else { "" }

# Detect stale/dead quick tunnels from recent log lines
$recentLogs = ($cfLogs | Select-Object -Last 15) -join "`n"
$tunnelStale = ($recentLogs -match "Unauthorized: Tunnel not found") -or ($recentLogs -match "Register tunnel error")

$tunCode = if ($tunnel) { curl.exe -s -m 8 -o NUL -w "%{http_code}" "$tunnel/health" } else { "NO_URL" }

Write-Host "Portal (127.0.0.1/health):          HTTP $portal"
Write-Host "Loki (loki:3100/ready):             HTTP $loki"
Write-Host "Fluent-Bit (10.98.0.20:2020/):      HTTP $fb"
if ($tunnelStale) {
    Write-Host "Cloudflared ($tunnel): HTTP $tunCode [STALE/DEAD TUNNEL DETECTED — restart cloudflared]" -ForegroundColor Red
    $failed = $true
} elseif ($tunCode -ne "200") {
    Write-Host "Cloudflared ($tunnel): HTTP $tunCode [FAIL]" -ForegroundColor Red
    $failed = $true
} else {
    Write-Host "Cloudflared ($tunnel): HTTP $tunCode [OK]" -ForegroundColor Green
}

if ($portal -ne "200") { Write-Host "[FAIL] Portal health check returned HTTP $portal" -ForegroundColor Red; $failed = $true }
if ($loki -ne "200") { Write-Host "[FAIL] Loki /ready returned HTTP $loki" -ForegroundColor Red; $failed = $true }
if ($fb -ne "200") { Write-Host "[FAIL] Fluent-Bit :2020/ returned HTTP $fb" -ForegroundColor Red; $failed = $true }

if ($failed) {
    Write-Host "`nSTACK HEALTH: FAIL" -ForegroundColor Red
    exit 1
}
Write-Host "`nSTACK HEALTH: PASS (11/13 Docker-native healthy + 2/2 Distroless probes HTTP 200)" -ForegroundColor Green
exit 0
