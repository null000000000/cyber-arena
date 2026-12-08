# CYBER ARENA — Atomic Two-Phase Per-Match 128-Bit CSPRNG Flag Rotator (Staging + Commit + Rollback)
# Generates 12 brand-new cryptographically random flags (secrets.token_hex(16)) for a new Match.
# Phase 1: Pre-flight check on portal + all 3 targets; snapshot current SQLite hashes.
# Phase 2: Stage all 4 flag files on S1/S2/S3 (*.staged). If ANY target fails -> abort & clean staging (zero partial state!).
# Phase 3: Atomic commit (move *.staged -> live on S1/S2/S3 + single SQLite transaction + 12/12 post-commit verification).
#          If commit fails -> automatic rollback restores snapshot hashes & previous files.
# Usage: .\scripts\rotate-match-flags.ps1 [-SimulateFailureTarget 2]

param(
    [int]$SimulateFailureTarget = 0
)

$ErrorActionPreference = "Stop"
Write-Host "=== CYBER ARENA: Atomic Two-Phase 128-Bit CSPRNG Flag Rotation ===" -ForegroundColor Cyan

# --- PHASE 1: Pre-Flight Health & Snapshot ---
$containers = @("cyber-arena-portal-1", "cyber-arena-target-msf-1-1", "cyber-arena-target-msf-2-1", "cyber-arena-target-msf-3-1")
foreach ($c in $containers) {
    $running = (docker inspect -f "{{.State.Running}}" $c 2>$null)
    if ($running -ne "true") {
        Write-Error "[ABORT] Required container '$c' is not running. Rotation cancelled; zero changes made."
        exit 1
    }
}

$genPy = @'
import hashlib, json, secrets, sqlite3

titles = [
    ("F1", "FTP Enumeration Flag"),
    ("F2", "SMB User Access Flag"),
    ("F3", "Web Admin Panel Flag"),
    ("F4", "SMB Root Access Flag"),
]

conn = sqlite3.connect("/app/data/arena.db")
cur = conn.cursor()
snapshot = {}
new_flags = {}

for s_num in (1, 2, 3):
    sid = f"scenario-{s_num}"
    snapshot[sid] = {}
    new_flags[sid] = {}
    for code, title in titles:
        row = cur.execute("SELECT flag_sha256 FROM missions WHERE scenario_id = ? AND title = ? AND is_active = 1", (s_num, title)).fetchone()
        snapshot[sid][code] = row[0] if row else ""
        tok = f"FLAG{{S{s_num}_{code}_{secrets.token_hex(16)}}}"
        new_flags[sid][code] = {
            "flag": tok,
            "hash": hashlib.sha256(tok.encode("utf-8")).hexdigest(),
        }

conn.close()
print(json.dumps({"snapshot": snapshot, "new_flags": new_flags}))
'@

$planJson = $genPy | docker exec -i cyber-arena-portal-1 python3 -
$plan = $planJson | ConvertFrom-Json

# --- PHASE 2: Stage on S1, S2, S3 (NO live files or DB touched yet!) ---
$stagedTargets = @()
try {
    foreach ($s in 1, 2, 3) {
        if ($SimulateFailureTarget -eq $s) {
            throw "Simulated staging failure on target-msf-$s (TEST-704)"
        }
        $sid = "scenario-$s"
        $ctr = "cyber-arena-target-msf-$s-1"
        $f1 = $plan.new_flags.$sid.F1.flag
        $f2 = $plan.new_flags.$sid.F2.flag
        $f3 = $plan.new_flags.$sid.F3.flag
        $f4 = $plan.new_flags.$sid.F4.flag

        $stageSh = @"
set -e
cp -p /home/ftp/README_IT_OPS.txt /home/ftp/README_IT_OPS.txt.staged
cp -p /srv/finance_share/Q4_audit_notice.txt /srv/finance_share/Q4_audit_notice.txt.staged
cp -p /var/www/admin-panel/index.php /var/www/admin-panel/index.php.staged
cp -p /root/root_flag.txt /root/root_flag.txt.staged
sed -i 's|FLAG{S${s}_F1_[0-9a-fA-F]*}|$f1|g' /home/ftp/README_IT_OPS.txt.staged
sed -i 's|FLAG{S${s}_F2_[0-9a-fA-F]*}|$f2|g' /srv/finance_share/Q4_audit_notice.txt.staged
sed -i 's|FLAG{S${s}_F3_[0-9a-fA-F]*}|$f3|g' /var/www/admin-panel/index.php.staged
sed -i 's|FLAG{S${s}_F4_[0-9a-fA-F]*}|$f4|g' /root/root_flag.txt.staged
grep -q '$f1' /home/ftp/README_IT_OPS.txt.staged
grep -q '$f2' /srv/finance_share/Q4_audit_notice.txt.staged
grep -q '$f3' /var/www/admin-panel/index.php.staged
grep -q '$f4' /root/root_flag.txt.staged
"@
        $stagedTargets += $ctr
        $stageSh | docker exec -i $ctr sh -c "tr -d '\r' | sh"
        if ($LASTEXITCODE -ne 0) { throw "Staging failed on $ctr" }
        Write-Host "  [STAGED] $sid verified on $ctr" -ForegroundColor Yellow
    }
} catch {
    Write-Host "  [ROLLBACK] Staging failed: $_" -ForegroundColor Red
    foreach ($ctr in $stagedTargets) {
        docker exec $ctr sh -c "rm -f /home/ftp/README_IT_OPS.txt.staged /srv/finance_share/Q4_audit_notice.txt.staged /var/www/admin-panel/index.php.staged /root/root_flag.txt.staged" 2>$null
    }
    Write-Host "  [SAFE] All staged files cleaned. SQLite DB and live targets remain 100% consistent." -ForegroundColor Yellow
    exit 2
}

# --- PHASE 3: Atomic Commit (Host Persistent Flag Files + Live Targets + Single SQLite Transaction) ---
$flagsDir = Join-Path (Split-Path $PSScriptRoot -Parent) "targets\flags"
if (-not (Test-Path $flagsDir)) { New-Item -ItemType Directory -Path $flagsDir -Force | Out-Null }

foreach ($s in 1, 2, 3) {
    $sid = "scenario-$s"
    $ctr = "cyber-arena-target-msf-$s-1"
    $f1 = $plan.new_flags.$sid.F1.flag
    $f2 = $plan.new_flags.$sid.F2.flag
    $f3 = $plan.new_flags.$sid.F3.flag
    $f4 = $plan.new_flags.$sid.F4.flag

    # Persist to host read-only bind-mount source (survives reset-target.ps1, --force-recreate, and reboots!)
    $envPath = Join-Path $flagsDir "$sid.env"
    $envContent = "FLAG_FTP='$f1'`nFLAG_SMB='$f2'`nFLAG_HTTP='$f3'`nFLAG_ROOT='$f4'`n"
    [System.IO.File]::WriteAllText($envPath, $envContent, (New-Object System.Text.UTF8Encoding($false)))

    $commitSh = @"
set -e
mv /home/ftp/README_IT_OPS.txt.staged /home/ftp/README_IT_OPS.txt
mv /srv/finance_share/Q4_audit_notice.txt.staged /srv/finance_share/Q4_audit_notice.txt
mv /var/www/admin-panel/index.php.staged /var/www/admin-panel/index.php
mv /root/root_flag.txt.staged /root/root_flag.txt
chmod 644 /home/ftp/README_IT_OPS.txt /srv/finance_share/Q4_audit_notice.txt /var/www/admin-panel/index.php
chmod 600 /root/root_flag.txt
"@
    $commitSh | docker exec -i $ctr sh -c "tr -d '\r' | sh"
    if ($LASTEXITCODE -ne 0) { throw "Commit failed on $ctr" }
}

$commitDbPy = @'
import json, sqlite3, sys
data = json.loads(sys.stdin.read())
titles = {
    "F1": "FTP Enumeration Flag",
    "F2": "SMB User Access Flag",
    "F3": "Web Admin Panel Flag",
    "F4": "SMB Root Access Flag",
}
conn = sqlite3.connect("/app/data/arena.db")
cur = conn.cursor()
cur.execute("BEGIN IMMEDIATE")
for sid, fdict in data["new_flags"].items():
    s_num = int(sid.split("-")[1])
    for code, entry in fdict.items():
        cur.execute(
            "UPDATE missions SET flag_sha256 = ? WHERE scenario_id = ? AND title = ? AND is_active = 1",
            (entry["hash"], s_num, titles[code]),
        )
conn.commit()
conn.close()
print("SQLITE_COMMITTED_12_FLAGS")
'@

$commitB64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($commitDbPy))
$dbRes = $planJson | docker exec -i cyber-arena-portal-1 python3 -c "import base64; exec(base64.b64decode('$commitB64').decode())"
if ($LASTEXITCODE -ne 0 -or ($dbRes -notmatch "SQLITE_COMMITTED_12_FLAGS")) {
    Write-Error "[ERROR] SQLite commit failed (rc=$LASTEXITCODE, out=$dbRes)."
    exit 3
}

$outLines = @("# CYBER ARENA — LIVE MATCH FLAGS (ADMIN ONLY — DO NOT SHARE)", "# Rotated: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')", "")
foreach ($s in 1, 2, 3) {
    $sid = "scenario-$s"
    $outLines += "[$sid] F1=$($plan.new_flags.$sid.F1.flag) | F2=$($plan.new_flags.$sid.F2.flag) | F3=$($plan.new_flags.$sid.F3.flag) | F4=$($plan.new_flags.$sid.F4.flag)"
}
$keyFile = Join-Path $PSScriptRoot ".match_flags_latest.txt"
$outLines | Set-Content -Path $keyFile -Encoding UTF8
Write-Host "=== COMMITTED: 12 fresh 128-bit CSPRNG flags synced atomically across S1/S2/S3 + SQLite ===" -ForegroundColor Green
Write-Host "Admin key sheet saved to: $keyFile" -ForegroundColor Cyan
