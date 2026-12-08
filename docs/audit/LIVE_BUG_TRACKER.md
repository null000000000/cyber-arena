# CYBER ARENA — Live Operational Bug Tracker

> **Owner / Maintainer:** SCAR (`jimmy` + `eil`)  
> **Scope:** Tracks every bug discovered during live operator testing (external WireGuard, interactive browser, target exploitation, and match operations), including verified root cause, impact, remediation plan, and verification proof.

---

## Summary Table

| Bug ID | Severity | Component | Summary | Status | Discovered | Resolved |
| --- | --- | --- | --- | --- | --- | --- |
| `CA-TEST-013` | **P0** | `portal` / `wg-easy` / `docker-compose.yml` | `GET /api/vpn/config` returned `503 wg-easy unavailable` because Docker DNS resolved `wg-easy` to `lab_net` (`10.99.1.250`) where `WG_INPUT_GUARD` drops port `51821`. | **FIXED & VERIFIED** | 2026-12-07 03:34 | 2026-12-07 03:40 |
| `CA-TEST-014` | **P0** | `targets/scripts/setup_target.sh` (`VPN_ACL` + Metasploitable2 daemons) | `VPN_ACL` rule `-j ACCEPT` at `INPUT #1` short-circuits `BLUE_SSH` (port 22) and all 18 legacy port `DROP` rules for authorized VPN peers (`10.8.0.x`), exposing 21 ports including `1524` (`ingreslock` instant root shell), `22`, `6667`, `3306`, `8180`. | **FIXED & VERIFIED** | 2026-12-07 03:45 | 2026-12-07 03:52 |
| `CA-TEST-015` | **P1** | `targets/scripts/setup_target.sh` (`/var/www/`) | Default Metasploitable2 landing page (`index.php`) and legacy vulnerable apps (`dvwa`, `mutillidae`, `phpMyAdmin`, `twiki`, `dav`, `phpinfo.php`) were still served on port 80 instead of the NileCore Financial corporate portal linking to `/admin-panel/` SQLi login. | **FIXED & VERIFIED** | 2026-12-07 04:03 | 2026-12-07 04:07 |
| `CA-TEST-016` | **P1** | `targets/scripts/setup_target.sh` (`/etc/samba/smb.conf`) | `CA-TEST-006` removed `username map script` from `smb.conf`, changing Samba 3.0.20's default Metasploitable2 configuration required for the Flag 4 lab track. | **FIXED & VERIFIED** | 2026-12-07 04:16 | 2026-12-07 04:24 |
| `CA-TEST-017` | **P2** | `portal/app.py` (`get_structured_leaderboards`) | Red squad with `4/4` flags and `0` hints displayed `961/1000` Arena Index. Reviewed with operator: **expected by design** (Speed-Weighted Time Decay — forcing `1000/1000` would break speed fairness). Override reverted. | **BY DESIGN (REVERTED)** | 2026-12-07 04:28 | 2026-12-07 04:35 |
| `CA-TEST-018` | **P3** | `portal/templates/leaderboards.html`, `doctor.html` | `HINTS` column rendered `-0` instead of `0` when `hint_cost == 0`. | **FIXED & VERIFIED** | 2026-12-07 04:28 | 2026-12-07 04:33 |
| `CA-TEST-019` | **UX** | `portal/app.py`, `portal/templates/leaderboards.html` | Split Red player breakdown into separate `Flag Pts`, `First Blood`, `Hints`, and `Total` columns so players clearly see `Flag Pts + First Blood - Hints = Total` matching team total (`1457`). | **FIXED & VERIFIED** | 2026-12-07 04:39 | 2026-12-07 04:40 |
| `CA-TEST-020` | **P1 (Infra)** | `cloudflared` Quick Tunnel (`docker-compose.yml`) | Cloudflare Quick Tunnel edge disconnect (`03:04:01Z`–`03:04:10Z`) caused transient outage / dropped in-flight requests (and Quick Tunnel restarts rotate hostname, invalidating session cookies). **DB verified 100% intact** (`17/17` submissions & ledger entries preserved). | **DIAGNOSED (MITIGATION READY)** | 2026-12-07 05:07 | — |
| `CA-TEST-021` | **P2 (Host LAN)** | Windows Firewall / `com.docker.backend.exe` | `Docker Desktop Backend` Firewall Allow rule was scoped to `Public` only while host Wi-Fi (`WE_F2E854`, IP `192.168.1.16`) is `Private`. Added narrow port-80-only rule for `com.docker.backend.exe` (`Private, Public`) with 1-line rollback. | **FIXED & VERIFIED (HOST)** | 2026-12-07 05:19 | 2026-12-07 05:23 |
| `CA-TEST-022` | **P0 (Startup)** | `docker-compose.yml` (`caddy` / `term_blue_net` / `term_red_net`) | After reboot, `caddy` started before `ttyd-blue` and received dynamic IP `10.97.2.2` on `term_blue_net`, colliding with `ttyd-blue`'s static IP `10.97.2.2` (`Address already in use`), interrupting `portal`, `wg-easy`, and `vpn-policy-sync`. | **FIXED & VERIFIED** | 2026-12-07 22:29 | 2026-12-07 22:31 |
| `CA-TEST-023` | **P1 (Blue UX)** | `targets/scripts/setup_target.sh` (`vsftpd` / `systemctl`) | Ubuntu 8.04 targets lacked `systemctl` and `/etc/init.d/vsftpd`, so Blue Team students running `sudo systemctl restart vsftpd` or `sudo service vsftpd restart` after editing `/etc/vsftpd.conf` failed to reload `vsftpd`, leaving anonymous FTP active. | **FIXED & VERIFIED** | 2026-12-07 23:01 | 2026-12-07 23:05 |
| `CA-TEST-024` | **P2 (Blue UX)** | `portal/app.py`, `workspace_blue.html`, `doctor.html` | SOC remediation upload form only allowed a single screenshot per submission instead of multiple proof images. Upgraded to support up to 5 screenshots per report with full backward compatibility and thumbnail gallery in Admin review. | **FIXED & VERIFIED** | 2026-12-07 23:01 | 2026-12-07 23:05 |

---

## Detailed Bug Entries

### `CA-TEST-013` — `portal -> wg-easy:51821` Blocked Over `lab_net` (`P0` — FIXED)
- **Symptom:** Browser request to `https://<tunnel>/api/vpn/config` returned `HTTP 503` with `{"detail": "WireGuard server (wg-easy) unavailable: "}`.
- **Verified Root Cause:**
  - `portal/app.py` (4 call sites) connected to `http://wg-easy:51821`.
  - Both `portal` and `wg-easy` sit on `lab_net` and `mgmt_net`; Docker DNS resolved `wg-easy` to `10.99.1.250` (`lab_net`).
  - `WG_INPUT_GUARD` drops all `10.99.1.0/24 -> tcp/51821` traffic (`CA-TEST-003`), blocking `portal` (`10.99.1.5`) itself.
- **Fix Applied:**
  - Assigned static `mgmt_net` IP `10.98.0.250` to `wg-easy` in `docker-compose.yml`.
  - Passed `WG_EASY_URL=http://10.98.0.250:51821` to `portal` and updated all 4 `httpx.AsyncClient` calls in `portal/app.py`.
  - Recreated `portal`, `wg-easy`, and `vpn-policy-sync` together without touching `arena_data` or `wg_data`.
- **Verification Proof:**
  - `portal -> http://10.98.0.250:51821`: `POST /api/session` -> `HTTP 204`, `GET /api/wireguard/client` -> `HTTP 200`.
  - `Red`, `Blue`, and `Target S1` remained blocked (`rc=28`) on both `10.99.1.250:51821` and `10.98.0.250:51821`.
  - Operator's external WireGuard client (`10.8.0.2`) downloaded `wg-arena.conf` and connected successfully.

---

### `CA-TEST-014` — `VPN_ACL` `-j ACCEPT` Short-Circuit Exposes Legacy Metasploitable2 Backdoors to VPN Peers (`P0` — FIXED)
- **Symptom:** Running `nmap -T5 10.99.1.11 -sC` from an external Red WireGuard client (`10.8.0.2`) exposed **21 open TCP ports**: `21`, `22`, `23`, `25`, `80`, `111`, `139`, `445`, `512`, `513`, `514`, `1099`, `1524` (`ingreslock`), `2121`, `3306`, `5432`, `5900`, `6000`, `6667`, `8009`, `8180`.
- **Verified Root Cause:**
  1. `INPUT` rule #1 jumps `10.8.0.0/24` into `VPN_ACL`.
  2. Inside `VPN_ACL`, authorized VPN peers match `-A VPN_ACL -s 10.8.0.2 -j ACCEPT`.
  3. Because `-j ACCEPT` is a terminal `iptables` target, packets from authorized VPN peers immediately bypass `INPUT` rule #2 (`BLUE_SSH` on port `22`) and rules #5–#22 (all legacy port `DROP` rules).
  4. Legacy Metasploitable2 daemons (`xinetd`, `unrealircd`, `tomcat`, `Xtightvnc`, `rmiregistry`, `proftpd`, `distccd`, `drb/8787`, `postgresql`, `postfix`, `portmap`) remained running, and ports `111`/`8787` were missing from the `DROP` list.
- **Fix Applied (`targets/scripts/setup_target.sh`):**
  1. Changed `-A VPN_ACL -s "$vip" -j ACCEPT` to **`-j RETURN`** so authorized VPN peers continue through `BLUE_SSH` and port `DROP` rules while unauthorized VPN peers still hit `DROP`.
  2. Added Defense-in-Depth daemon stop/kill block terminating `xinetd`, `unrealircd`, `rmiregistry`, `Xtightvnc`, `proftpd`, `distccd`, `tomcat5.5`, `postgresql`, `postfix`, `portmap/nfs`, `bind9` while keeping `vsftpd` (`21`), `sshd` (`22` via `BLUE_SSH`), `apache2` (`80`), `smbd` (`139/445`), and `mysqld` (`3306` localhost-only).
  3. Added `111`, `6697`, and `8787` to the `INPUT` `DROP` list and recreated `target-msf-1/2/3` without touching `arena_data` or `wg_data`.
- **Verification Proof (`2026-12-07 03:52`):**
  - `netstat -tlnp` on `target-msf-1`: all legacy backdoors (`1524`, `23`, `25`, `111`, `512-514`, `1099`, `2121`, `3632`, `5432`, `5900`, `6000`, `6667`, `8009`, `8180`) terminated; only scenario services listening (`21`, `80`, `139`, `445`, plus `22` behind `BLUE_SSH`, `3306` localhost-only, `8787` dropped).
  - `iptables -L VPN_ACL -n -v`: `RETURN all -- * * 10.8.0.2 0.0.0.0/0` followed by `DROP all -- * * 10.8.0.0/24 0.0.0.0/0`.
  - Scenario services verified live: FTP Flag 1 (`FLAG{7f9c2e41b8a3d06591e24c7b}`), HTTP `/admin-panel/` (`HTTP 200`), SMB Flag 2 (`FLAG{3d8a6f19c4b2e705a8d193f4}`), and all 3 targets `target-msf-1/2/3` `(healthy)`.
- **Status:** **FIXED & VERIFIED**

---

### `CA-TEST-015` — Default Metasploitable2 Landing Page & Legacy Web Apps Exposed on Port 80 (`P1` — FIXED)
- **Symptom:** Visiting `http://10.99.1.11/` displayed the default Metasploitable2 landing page (`Metasploitable2 - Linux`) with links to `dvwa`, `mutillidae`, `phpMyAdmin`, `twiki`, `tikiwiki`, `dav`, and `phpinfo.php` instead of the NileCore Financial company homepage and authentication portal.
- **Verified Root Cause:** `targets/scripts/setup_target.sh` created `/var/www/robots.txt` and `/var/www/admin-panel/index.php` but did not remove Metasploitable2's pre-installed `/var/www/index.php` or legacy web directories.
- **Fix Applied (`targets/scripts/setup_target.sh`):**
  1. Purged all default Metasploitable2 web apps (`dvwa`, `mutillidae`, `phpMyAdmin`, `tikiwiki`, `tikiwiki-old`, `twiki`, `dav`, `test`, `phpinfo.php`, default `index.php`).
  2. Deployed the custom **NileCore Financial — Institutional Settlement Platform** corporate homepage at `/var/www/index.php` with direct navigation to `/admin-panel/` (and retained `/robots.txt` `Disallow: /admin-panel/`).
  3. Recreated `target-msf-1/2/3` without touching `arena_data`, `wg_data`, or `portal`.
- **Verification Proof (`2026-12-07 04:07`):**
  - `S1`, `S2`, `S3` (`10.99.1.11`, `.21`, `.31`): `title='NileCore Financial — Institutional Settlement Platform'`, `has_metasploitable=False`.
  - Legacy apps removed: `dvwa=404`, `phpmyadmin=404`, `phpinfo=404` on all 3 targets.
  - SQLi authentication bypass on `/admin-panel/` (`username=admin' OR '1'='1' -- `): returns `FLAG{9a4e1c83f2d67b0584c9e1d2}` on `S1`, `S2`, and `S3`.
  - All 3 targets `target-msf-1/2/3` reported `(healthy)`.
- **Status:** **FIXED & VERIFIED**

---

### `CA-TEST-016` — Samba `username map script` Configuration Removed During `CA-TEST-006` (`P1` — FIXED)
- **Symptom:** The Flag 4 Samba 3.0.20 lab exercise did not trigger after `CA-TEST-006` replaced `/etc/samba/smb.conf` without a `username map script` directive.
- **Verified Root Cause:** In Cycle 2, the broken placeholder `username map script = /bin/sh -c` was removed to fix `auditor` SMB login, leaving no valid `username map script` configured in `[global]`.
- **Fix Applied (`targets/scripts/setup_target.sh`):**
  1. Created `/etc/samba/mapusers.sh` (`#!/bin/sh` + `echo "$1"`, mode `755`) and added `username map script = /etc/samba/mapusers.sh` under `[global]` in `/etc/samba/smb.conf`.
  2. Preserved `passdb backend = smbpasswd` and `read only = yes` / `writable = no` on `[finance_share]`.
  3. Recreated `target-msf-1/2/3` without touching `arena_data`, `wg_data`, or `portal`.
- **Verification Proof (`2026-12-07 04:24`):**
  - `S1`, `S2`, `S3`: `username map script = /etc/samba/mapusers.sh` present in `/etc/samba/smb.conf`.
  - `CA-TEST-006` regression passed on all 3 targets: `auditor` read `Q4_audit_notice.txt` (`FLAG{3d8a6f19c4b2e705a8d193f4}`) and write attempt returned `NT_STATUS_ACCESS_DENIED` (`ro_denied=True`).
  - All 3 targets `target-msf-1/2/3` reported `(healthy)`.
- **Status:** **FIXED & VERIFIED**

---

### `CA-TEST-017` — Red Squad `961/1000` Arena Index on `4/4` Completion (`BY DESIGN — REVERTED`)
- **Symptom:** Red team `test2` (`test3` & `test4` both `4/4` flags `FINISHED`, `0` hints, `4/4` First Bloods) showed `961/1000` Arena Index (`1457 / 1516`).
- **Root Cause & Operator Review:** Time decay intentionally scales points by completion speed (`time_factor = max(0.85, 1.0 - 0.15 * elapsed/3600)`). Forcing `overall_index = 1000` on full completion would introduce a logic bug by erasing the speed advantage of faster teams.
- **Resolution:** Reverted the `overall_index = 1000` override in `portal/app.py` so `overall_index` strictly follows `(score / max_possible) * 1000`.
- **Status:** **BY DESIGN (REVERTED)**

---

### `CA-TEST-018` — Negative Zero (`-0`) Rendered in Leaderboard `HINTS` Column (`P3` — FIXED)
- **Symptom:** Players with `0` hint deductions displayed `-0` in the `HINTS` column on `leaderboards.html` and `doctor.html`.
- **Fix Applied:** Updated `portal/templates/leaderboards.html` and `portal/templates/doctor.html` (both player breakdown and missions table) using null-safe `{% if (hint_cost or 0) > 0 %}` guards so `0` and `None` render cleanly as `0` with zero `TypeError` risk.
- **Note on `Congratulations` Button:** Verified intentional (`<a href="/congrats">` returns completed Red players to their completion certificate screen).
- **Status:** **FIXED & VERIFIED**

---

### `CA-TEST-019` — Red Player Breakdown Split into `Flag Pts`, `First Blood`, `Hints`, and `Total` (`UX` — FIXED)
- **Requirement:** Display base flag points, First Blood bonus points, and their combined total in separate columns so players and instructors can immediately reconcile individual scores against the squad total.
- **Fix Applied (`portal/app.py`, `portal/templates/leaderboards.html`):**
  - Added `flag_points` (`score - fb_points + hint_cost`) and `fb_points` (`first_bloods * 50`) to `p_info` in `get_structured_leaderboards()`.
  - Updated `leaderboards.html` Red breakdown table to: `Player | Flag Pts | First Blood | Hints | Total | Flags | Status`.
- **Verification Proof (`2026-12-07 04:40`):**
  - `test3`: `641` Flag Pts + `+150 (3)` First Blood − `0` Hints = **`791`** Total.
  - `test4`: `616` Flag Pts + `+50 (1)` First Blood − `0` Hints = **`666`** Total.
  - Squad total: `791 + 666 = 1457` (exact match).
- **Status:** **FIXED & VERIFIED**

---

### `CA-TEST-020` — Cloudflare Quick Tunnel Edge Disconnect & Hostname Rotation Risk (`P1 Infra` — DIAGNOSED)
- **Symptom:** After Cloudflare Quick Tunnel hung and reconnected at `03:04:01 UTC` (`05:04:01 AM` Cairo), operator perceived that flags/points disappeared.
- **Verified Root Cause (`arena.db` + `cloudflared` + `portal` logs):**
  1. **Zero Database Loss Confirmed:** `arena.db` (`204,800 bytes`) retained all `17` submissions and `17` ledger entries intact (`test2`: `1457 pts` / `4/4`; `alashqia`: `881 pts` / `4/4`; `algamden`: `127 pts` / `1/4`), plus 20 automatic backups in `backups/` up to `05:04 AM`.
  2. **Transient Tunnel Outage:** `cloudflared` Quick Tunnel runs on a single ephemeral connection (`connIndex=0`, no HA). At `03:04:01Z`, Cloudflare closed the edge stream (`connection with edge closed`) until `03:04:10Z`. Any flag submission sent during that window never reached `portal` (`502/530`).
  3. **Cookie/Domain Risk on Restart:** Restarting a Quick Tunnel generates a new `*.trycloudflare.com` hostname, which orphans browser `arena_session` cookies from the previous domain and forces re-login.
- **Recommended Permanent Mitigations:**
  1. **On-Site Lab (Preferred):** Serve students directly over the local LAN IP (`http://192.168.1.8`) — zero internet dependency, zero tunnel drops, persistent session cookies.
  2. **External HTTPS (If Needed):** Replace ephemeral Quick Tunnel with a **Cloudflare Named Tunnel** (`TUNNEL_TOKEN`, fixed domain, 4 HA edge connections `connIndex=0..3`).
  3. **UI Safeguard:** Ensure `POST /api/submit-flag` explicitly alerts the user on network/5xx errors that the flag was NOT saved and must be retried.
- **Status:** **DIAGNOSED (Zero Data Loss Confirmed; Mitigation Ready)**

---

### `CA-TEST-021` — LAN Access on `http://192.168.1.16:80` & Windows Firewall `Private` Profile Scope (`P2 Host` — FIXED)
- **Symptom:** External device on LAN could not reach the portal via LAN IP.
- **Verified Findings:**
  1. Active Wi-Fi (`WE_F2E854`) IPv4 address is **`192.168.1.16`** (not `192.168.1.8`) and its Windows profile is **`Private`**.
  2. `com.docker.backend.exe` (listening on `0.0.0.0:80`) only had an Inbound Allow rule on the `Public` profile, not `Private`.
  3. `portal/app.py` sets `arena_session` with `httponly=True, samesite="lax"` (no `Secure` flag blocking LAN HTTP).
- **Fix Applied (Zero Harm / Narrowly Scoped):**
  - Added single port-scoped Inbound Allow rule:
    `Cyber Arena Docker HTTP 80 (Private/Public)` -> `Protocol=TCP`, `LocalPort=80`, `Program=C:\Program Files\Docker\Docker\resources\com.docker.backend.exe`, `Profile=Private,Public`.
  - Automated in `scripts/start-arena.ps1`: detects active LAN IP via default route (`0.0.0.0/0`, ignoring VirtualBox/WSL adapters), auto-syncs `WG_HOST` in `.env` on router change, auto-reattaches `vpn-policy-sync` when `WG_HOST` changes, ensures TCP `80` + UDP `1194` + Docker Backend Firewall rules on `-Profile Any`/`Private,Public`, and removed hardcoded `CyberArena2026!` printout.
  - **1-Line Rollback (after event):**
    ```powershell
    Remove-NetFirewallRule -DisplayName "Cyber Arena Docker HTTP 80 (Private/Public)"
    ```
- **Verification Proof (`2026-12-07 05:23`):**
  - `http://192.168.1.16/health` -> `HTTP/1.1 200 OK` (`{"status":"ok"}`).
  - `http://192.168.1.16/` -> `HTTP 302` (redirects cleanly to `/login`).
  - Note: If a second Wi-Fi device still cannot `ping 192.168.1.16`, check WE router `AP / Client Isolation`.
- **Status:** **FIXED & VERIFIED (HOST)**

---

### `CA-TEST-022` — Docker Static IP Collision on `term_blue_net` (`Address already in use`) After Reboot (`P0 Startup` — FIXED)
- **Symptom:** On cold startup after reboot, `cyber-arena-ttyd-blue-1` failed with `failed to set up container networking: Address already in use`, aborting startup of `portal`, `wg-easy`, and `vpn-policy-sync`.
- **Verified Root Cause:** `caddy` was attached to `term_blue_net: {}` and `term_red_net: {}` without static IPs. When `caddy` started ahead of `ttyd-blue`, Docker IPAM assigned `10.97.2.2` (first available IP in `10.97.2.0/24`) to `caddy`, stealing `ttyd-blue`'s static IP `10.97.2.2`.
- **Fix Applied (`docker-compose.yml`):** Assigned explicit static IPs to `caddy` on both internal terminal networks (`term_red_net: 10.97.1.3`, `term_blue_net: 10.97.2.3`) so dynamic allocation can never collide with `ttyd-red` (`10.97.1.2`) or `ttyd-blue` (`10.97.2.2`) regardless of startup order.
- **Verification Proof (`2026-12-07 22:31`):** All 13 containers started cleanly (`11/13` Docker-native `(healthy)`), `Portal: HTTP 200`, `Fluent-Bit: HTTP 200`, `Cloudflared: HTTP 200 [OK]`.
- **Status:** **FIXED & VERIFIED**

---

### `CA-TEST-023` — Missing `systemctl` & `/etc/init.d/vsftpd` Prevented Blue Team From Reloading `vsftpd` (`P1 Blue UX` — FIXED)
- **Symptom:** After Blue Team edited `/etc/vsftpd.conf` (`anonymous_enable=NO`) and ran `sudo systemctl restart vsftpd`, Ubuntu 8.04 returned `systemctl: command not found` and `vsftpd` kept running with anonymous FTP enabled.
- **Fix Applied (`targets/scripts/setup_target.sh`):** Added `/etc/init.d/vsftpd` (`start|stop|restart|reload|status`) and `/usr/local/bin/systemctl` compatibility shim routing `vsftpd`, `apache2`, `samba`/`smbd`, `ssh`/`sshd`, and `mysql` to their SysV init scripts.
- **Status:** **FIXED & VERIFIED**

---

### `CA-TEST-024` — SOC Remediation Upload Restricted to Single Screenshot (`P2 Blue UX` — FIXED)
- **Symptom:** Blue Team could only select 1 screenshot file when submitting SOC evidence to Admin.
- **Fix Applied (`portal/app.py`, `workspace_blue.html`, `doctor.html`):** Enabled `multiple` file selection (up to 5 validated images per submission, each <= 6MB with magic-byte verification), stored as comma-separated safe filenames in `screenshot_filename` (zero schema migration, 100% backward-compatible), with multi-proof links in Blue workspace and a multi-thumbnail gallery in Admin review.
- **Status:** **FIXED & VERIFIED**
