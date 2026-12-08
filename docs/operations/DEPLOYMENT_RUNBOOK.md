# CYBER ARENA — Canonical Deployment & Operations Runbook

## 1. Pre-Session Checklist (10 Minutes Before Class)
1. Plug the host laptop into AC power and set Windows Sleep/Hibernate to **Never**.
2. Verify `.env` contains rotated production credentials (`ADMIN_PASSWORD`, `WG_PASSWORD`, `ARENA_SECRET_KEY`, `INTERNAL_API_TOKEN`) — never reuse default sample passwords.
3. Double-click **`Start-CyberArena.bat`** (or run `powershell -ExecutionPolicy Bypass -File scripts\start-arena.ps1` as Administrator once to ensure Windows Firewall rules for `1194/UDP` and `80/TCP` are active).
4. Record the printed **Tunnel URL** (`https://<random>.trycloudflare.com`) and **LAN Plan-B IP** (`http://<WiFi-IP>`).

## 2. Health Verification
```powershell
docker ps --format "table {{.Names}}\t{{.Status}}"
curl.exe -s http://127.0.0.1/health
```
Confirm all **13 containers** are `Up` and `cyber-arena-portal-1` reports `(healthy)`.

## 3. Match Operations (Admin Observatory `/doctor`)
1. Log in at `/login` with your `.env` Admin credentials.
2. If starting a fresh competition (only when ready to wipe rehearsal data), click **Start New** and confirm.
3. Have all 6 Squad Leaders create their squads (`Red` / `Blue` in Scenarios `1`, `2`, `3`) and approve their teammates.
4. Click **Start / Resume** so Match state transitions to `RUNNING`.
5. Open `/leaderboards` on the projector screen (auto-refreshes every `15s`, displays Normalized `0–1000` Arena Index + Red/Blue raw scores).
6. Monitor **SOC Evidence** tab:
   - Reports with 100% Blue consensus appear in `PENDING` for manual point verification (`Base Pts` + `+/- Adjust`).
   - If a Blue student goes AFK, use **Force-Promote to Review** (moves to `PENDING` without auto-awarding points).
7. At the end of the session, click **Finish**, click **Backup DB**, and click **Export PDF Report** (or Markdown `.md`).

## 4. Clean Shutdown
Double-click **`Stop-CyberArena.bat`** (runs `docker compose --profile tunnel down`). Persistent volumes (`arena_data`, `loki_data`, `grafana_data`, `wg_data`) are preserved safely.
