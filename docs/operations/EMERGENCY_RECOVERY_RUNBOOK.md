# CYBER ARENA — Emergency Recovery Runbook

## 1. Blue Team Self-Lockout (Target SSH / Firewall Recovery)
- **Self-Service (While Match is `RUNNING`)**: Blue Team clicks **Emergency Firewall Reset** (`-50 pts`). The target agent runs `/usr/local/bin/emergency_firewall_reset.sh`, which deterministically restores `/usr/local/bin/apply_baseline_fw.sh` (preserving `BLUE_SSH`, `VPN_ACL`, cross-container isolation, and backdoor port drops).
- **Manual Admin Override**:
  ```powershell
  docker exec cyber-arena-target-msf-1-1 /usr/local/bin/emergency_firewall_reset.sh
  ```

## 2. Resetting a Single Compromised / Broken Target Container
Only affects the chosen scenario (never touches the other two scenarios or the Portal DB):
```powershell
powershell -ExecutionPolicy Bypass -File scripts\reset-target.ps1 -Scenario 1
```
Or recreate directly:
```powershell
docker compose up -d --force-recreate target-msf-1
```

## 3. Portal, SIEM, or VPN Policy Recovery
- **Portal Restart**: `docker compose restart portal` (SQLite WAL preserves all committed scores).
- **VPN Policy Sync Restart**: `docker compose restart vpn-policy-sync` (re-applies `WG_ACL` and port `51821` block within 10s).
- **Cloudflare Tunnel Dropped**:
  ```powershell
  docker compose --profile tunnel restart cloudflared
  Start-Sleep -Seconds 5
  cmd /c "docker logs cyber-arena-cloudflared-1 2>&1" | Select-String "trycloudflare\.com" | Select-Object -Last 1
  ```
- **Hall Wi-Fi / Internet Outage (Plan-B LAN)**: Switch students to `http://<Host-WiFi-IP>` on local hotspot/router.

## 4. Database Backup & Restore
- **Take Instant Backup**: Click **Backup DB** in `/doctor` or run:
  ```powershell
  docker exec cyber-arena-portal-1 python3 -c "from database import backup_db; print(backup_db())"
  ```
- **Restore from Backup**:
  ```powershell
  docker compose stop portal
  docker cp ".\backups\<backup_file>.db" cyber-arena-portal-1:/app/data/arena.db
  docker compose start portal
  ```
