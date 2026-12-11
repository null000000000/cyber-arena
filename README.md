# CYBER ARENA — Self-Hosted Parallel Purple Team Cyber Range

![Containers](https://img.shields.io/badge/Docker%20Stack-13%20Containers-0284C7?style=flat-square&logo=docker)
![Footprint](https://img.shields.io/badge/RAM%20Footprint-~744%20MiB-22C55E?style=flat-square)
![Isolation](https://img.shields.io/badge/Network%20Isolation-5%20Subnets%20%7C%206%2F6%20Blocked-EF4444?style=flat-square)
![SIEM](https://img.shields.io/badge/SIEM-Fluent--Bit%20%2B%20Loki%20%2B%20Grafana-F59E0B?style=flat-square&logo=grafana)
![Verification](https://img.shields.io/badge/E2E%20Verified-82%2F82%20PASS-10B981?style=flat-square)

**CYBER ARENA** is a production-hardened, self-hosted **Red Team × Blue Team (Purple Team)** cyber range engineered to run **30 concurrent trainees across 3 completely isolated enterprise scenarios** on a single laptop (`~744 MiB` total stack RAM) — supporting both offline LAN/WireGuard operations and browser-only zero-VPN delivery via Caddy + Web AttackBox (`ttyd`) + Cloudflare Tunnels.

> **Flagship Exercise — Operation: ENTERPRISE BREACH (NileCore Financial):**  
> Simulates a Series-B pre-audit security operations engagement where **Red Teams** execute a realistic 4-stage attack chain (`FTP ➔ SMB Share ➔ Web Admin Portal ➔ Privilege Escalation`), **Blue Teams** detect attacks live in a scenario-scoped **Grafana/Loki SIEM** and apply **Zero-Business-Harm** surgical remediations, and **Purple Team** unified leaderboards score technical execution + instructor assessments.

### Joint Purple Team Security Operations Report (Attack + Defense + Retest)
Full end-to-end Red Team × Blue Team operational report covering all 4 services (FTP, SMB Share, HTTP Admin Panel, and Critical SMB Root Containment `CVE-2007-2447`) with **38 live evidence screenshots**, root-cause analysis, and zero-downtime remediation verification:
- **View Online (Markdown + 38 Evidence Screenshots):** [reports/NileCore_PurpleTeam_SecOps_Report.md](reports/NileCore_PurpleTeam_SecOps_Report.md)
- **Download Executive Report (Word `.docx`):** [reports/NileCore_PurpleTeam_SecOps_Report.docx](reports/NileCore_PurpleTeam_SecOps_Report.docx)

---

## System Architecture & Network Segmentation

```mermaid
flowchart LR
    Trainees["30 Trainees (6 Squads / 3 Purple Teams)"] -->|HTTPS / HTTP :80| Caddy["Caddy Edge Reverse Proxy + forward_auth"]
    Trainees -->|UDP :1194 Split-Tunnel| WGEasy["wg-easy WireGuard VPN (MTU 1280)"]
    Caddy --> Portal["FastAPI Scoring Portal + SQLite (arena.db)"]
    Caddy --> Grafana["Grafana SIEM (Scenario-Scoped RBAC)"]
    Caddy --> TTYDRed["ttyd-red (Red Web AttackBox)"]
    Caddy --> TTYDBlue["ttyd-blue (Blue Web DefenseBox)"]
    WGEasy --> PolicySync["vpn-policy-sync (Fail-Closed Per-Peer ACL)"]
    PolicySync --> Targets["Isolated Targets: S1 (.11) | S2 (.21) | S3 (.31)"]
    Targets -->|Syslog 10.97.3.2:5140| FluentBit["Fluent-Bit Telemetry Collector"]
    FluentBit --> Loki["Grafana Loki Log Store"]
    Loki --> Grafana
```

### Multi-Subnet Isolation Matrix (Zero Overlap)
| Docker Network | Subnet | Role & Security Boundary |
|---|---|---|
| `lab_net` | `10.99.1.0/24` | Isolated target hosts (`S1: .11`, `S2: .21`, `S3: .31`) with `6/6` cross-scenario `iptables` isolation (`S1 ↔ S2 ↔ S3` **BLOCKED**) |
| `mgmt_net` | `10.98.0.0/24` | Internal control plane (`portal`, `loki`, `grafana`, `fluent-bit`, `wg-easy`, `caddy`) — **zero backend ports exposed on host** |
| `telemetry_net` | `10.97.3.0/24` | Dedicated one-way target syslog shipping (`arena_target_agent.py` → `fluent-bit 10.97.3.2:5140`) |
| `term_red_net` / `term_blue_net` | `10.97.1.0/24` · `10.97.2.0/24` | Segmented Web AttackBox networks (`Red → Blue` **BLOCKED**; Caddy `forward_auth` enforces `HTTP 403` across roles) |
| WireGuard VPN Pool | `10.8.0.0/24` | Fail-closed per-peer `WG_ACL` synced dynamically from Portal SQLite (`MTU=1280`, `PersistentKeepalive=25s`, Split-Tunnel) |

---

## Live Screenshots & Purple Team Operations Showcase

### 1. Realistic Enterprise Target Surface (NileCore Financial)
Each isolated scenario hosts a hardened financial settlement portal and an internal Admin Portal (`PBKDF2-SHA256`, least-privilege `nilecore_app@127.0.0.1` MySQL grants, server-side RBAC, and internal `[NileCore-SQLi-Audit]` telemetry):

| Public Settlement Platform (Must Stay Online — `HTTP 200`) | Internal Admin Portal (`v1.1` — Auth & RBAC Target) |
| :---: | :---: |
| ![NileCore Financial Portal](docs/screenshots/01-nilecore-enterprise-portal.png) | ![NileCore Admin Portal](docs/screenshots/02-nilecore-admin-portal.png) |

---

### 2. Real-Time Blue Team SIEM Detection (`Fluent-Bit → Loki → Grafana`)
Every target runs a lightweight telemetry agent shipping `FTP`, `SMB`, `HTTP`, and `SSH` security events to Loki, strictly isolated per scenario (`scenario-1`, `scenario-2`, `scenario-3`) with server-side LogQL and `Referer` anti-bypass enforcement (`HTTP 403` on cross-scenario queries):

![Live Grafana Loki SIEM Alert](docs/screenshots/03-siem-grafana-loki-alert.png)

---

### 3. Zero-Business-Harm Blue Team Remediation & Purple Team Re-Verification
Blue Teams remediate vulnerabilities in **CVSS Risk Priority Order** without causing self-inflicted downtime — verified immediately by Red Team re-testing:

| Surgical Apache Containment (`MAIN_SITE=200` / `ADMIN_PANEL=403`) | Dual-Layer SMB Lockout (`NT_STATUS_ACCOUNT_DISABLED`) |
| :---: | :---: |
| ![Zero-Harm Apache Remediation](docs/screenshots/04-zero-harm-apache-remediation.png) | ![SMB Dual-Layer Lockout](docs/screenshots/05-smb-dual-layer-lockout.png) |

**Critical `CVE-2007-2447` Temporary Containment Verified (Root Session Closed & Re-Test Blocked):**
![Samba RCE Containment Verified](docs/screenshots/06-samba-rce-containment-verified.png)

---

## Engineering & Security Highlights

- **Persistent 128-Bit CSPRNG Flag Architecture:** Atomic two-phase flag rotation (`scripts/rotate-match-flags.ps1`) mounts read-only host flag files into `chmod 700 /root/.arena_flags.env` and hashes them (`SHA-256`) in SQLite — surviving `reset-target.ps1` container recreates and portal restarts (`12/12` verified sync).
- **Purple Team Unified Scoring & Golden Package:** Aggregates Red offensive captures (with First Blood & anti-cheat duplicate/cross-scenario rejection) + Blue SOC screenshot evidence approval + Doctor Final Assessment (`40% Competition + 60% Report/Presentation/Q&A`) into unified Purple Team Leaderboards (`Alpha`, `Bravo`, `Charlie`).
- **Blue Team Operational Guardrails:** Custom `/usr/sbin/ufw` safety wrapper prevents accidental flushing of `VPN_ACL` / `BLUE_SSH` `iptables` chains, while `/etc/init.d/smbd` symlinks ensure seamless service reloads.
- **Verified Production Readiness:**
  - **`82 / 82` Full E2E Automated Checks PASS** across all 6 squads (3 Purple Teams), RBAC, SIEM scoping, flag anti-cheat, SOC approvals, and clean `DRAFT` restoration.
  - **`90 / 90 HTTP 200` in `0.62s`** under 30-concurrent load probing (`AVG=172.9ms`, `0` 5xx, Portal RAM steady at `77.8 MiB`).
  - **One-Click Deployment & Recovery:** Automated Windows/PowerShell scripts for University LAN, External AP-Mode Router (Native DHCP ICS), Atomic UTF-8 (No-BOM) `WG_HOST` auto-sync, single-scenario fast target reset, and post-event firewall lockdown.

---

## Repository Structure

```text
cyber-arena/
├── docker-compose.yml        # 13-container isolated stack (5 Docker networks, healthchecks, resource caps)
├── portal/                   # FastAPI application, SQLite scoring engine, RBAC, SIEM proxy & HUD templates
├── proxy/                    # Caddyfile (single edge reverse proxy + forward_auth gates)
├── siem/                     # Fluent-Bit parsers, Loki config, and provisioned Grafana dashboards
├── targets/                  # Target Dockerfiles & setup_target.sh hardening/telemetry bootstrap
├── attackbox/                # Lightweight Alpine Web AttackBox (ttyd-red & ttyd-blue)
├── scripts/                  # Operator automation (start/stop, healthcheck, flag rotation, target reset, E2E)
├── docs/screenshots/         # Verified live operations screenshots
└── .env.example              # Sanitized environment template (zero secrets committed)
```

---

## Quick Start

1. **Configure Environment:**
   ```powershell
   Copy-Item .env.example .env
   # Set ARENA_SECRET_KEY, ADMIN_PASSWORD, WG_PASSWORD, and INTERNAL_API_TOKEN
   ```
2. **Launch Stack (Windows):**
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\scripts\start-arena.ps1
   ```
   - Automatically detects active physical NIC IP, syncs `WG_HOST`, brings up all 13 containers, and verifies health.
3. **Verify Stack Health (Read-Only):**
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\scripts\healthcheck-stack.ps1
   ```
4. **Fast-Reset a Single Scenario Target (Preserves All Flags & Scores):**
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\scripts\reset-target.ps1 -Scenario 1
   ```

---

## Author
**Ahmed Mahdy** — Cybersecurity & Systems Engineering  
*Built and battle-tested live for Operation: ENTERPRISE BREACH (30 trainees, 3 parallel Purple Teams).*
