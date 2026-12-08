# CYBER ARENA — Graduation Defense & Demo-Day Runbook

## 1. Pre-Flight Checklist (5 Minutes Before Defense)
1. Ensure **Docker Desktop** is running (Linux containers).
2. Open PowerShell in `cyber-arena/`:
   - **Normal Mode (with Cloudflare HTTPS + LAN)**:
     ```powershell
     .\scripts\start-arena.ps1
     ```
   - **Offline University Hall Fail-Safe Mode (Zero Internet Required!)**:
     ```powershell
     .\scripts\start-arena.ps1 -Offline
     ```
   - **Full 3-Scenario Parallel Tournament (6 Teams Simultaneously)**:
     ```powershell
     .\scripts\start-arena.ps1 -Multi -WithVPN
     ```
3. Verify the printed URLs:
   - Localhost: `http://localhost`
   - LAN (for all laptops on same Wi-Fi/Hotspot): `http://<HOST_LAN_IP>`
   - Public HTTPS (if online): `https://<random>.trycloudflare.com`

## 2. Default Doctor / White Team Observatory Credentials
- **Username**: `doctor`
- **Password**: `CyberArena2026!` *(configurable in `.env`)*

## 3. Adding Your Custom Scenario Flags (Before Starting Match)
1. Log in as `doctor` -> click **🚩 Flags & Missions Manager**.
2. Add your custom flags (Easy / Medium / Hard) with MITRE ATT&CK IDs — flags are stored as **SHA-256 hashes** only.
3. To plant a flag immutably (`chattr +i`) inside Scenario 1's `Metasploitable 2`:
   ```powershell
   docker exec cyber-arena-target-msf-1-1 plant-arena-flag /home/msfadmin/user_flag.txt "FLAG{your_flag}"
   ```

## 4. Fast Target Reset (<5 Seconds Between Rounds)
```powershell
.\scripts\reset-target.ps1 -Scenario 1
```

## 5. Emergency Shutdown (Frees All RAM Immediately)
```powershell
.\scripts\stop-arena.ps1
```
