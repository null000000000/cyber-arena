# CYBER ARENA — Parallel Red vs. Blue Cyber Range

A zero-budget, self-hosted **Red Team vs. Blue Team** cyber range built with Docker Compose, FastAPI, Caddy (`forward_auth`), WireGuard VPN (`wg-easy`), Grafana + Loki + Fluent-Bit SIEM, and 3 completely isolated Metasploitable 2 lab containers.

## Key Capabilities
- **3 Isolated Parallel Scenarios** (`10.99.1.11`, `10.99.1.21`, `10.99.1.31`) — supports up to 6 squads (48 students) with full filesystem, network, and SIEM isolation.
- **Red Team HUD**: Per-user flag submissions, dynamic speed+solve point decay, First Blood bonuses, Special Help hints, WireGuard VPN `.conf` provisioning, lightweight Web AttackBox (`ttyd`), and individual completion lock-out (`/congrats`).
- **Blue Team SOC Command Center**: Live scenario-scoped SIEM (cross-scenario queries return `HTTP 403`), tiered remediation panels triggered on Red captures, 100% squad consensus (`Approve / Agree`) before Admin review, Emergency Firewall Reset, Web Defense Terminal, and Rules of Engagement (Allow / Disallow).
- **Admin Observatory & Live Leaderboards**: Unified Best-Team Monitor (`/leaderboards`), Red/Blue/Overall rankings, completed-player tracker, SOC evidence review with `+/-` point adjustments, Flags Manager (`SHA-256`), and PDF/Markdown match reports.

## Quick Start (Windows)
1. Copy `.env.example` to `.env` and set your passwords/secret key.
2. Double-click **`Start-CyberArena.bat`** (or run `powershell -ExecutionPolicy Bypass -File scripts\start-arena.ps1`).
   - Auto-syncs your active LAN/Wi-Fi IP into `.env` (`WG_HOST`).
   - Starts all 12 containers + Cloudflare Quick Tunnel and prints your live HTTPS URL.
3. To stop all containers cleanly, double-click **`Stop-CyberArena.bat`** (or run `scripts\stop-arena.ps1`).
