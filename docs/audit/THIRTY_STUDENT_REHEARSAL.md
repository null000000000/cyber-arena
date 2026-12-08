# CYBER ARENA — 30-Student Full-Stack Rehearsal Report

**Date:** 7 December 2026  
**Simulated Cohort:** 30 independent students (`stu_01` – `stu_30`), 6 squads × 5 students (`Red_S1/S2/S3`, `Blue_S1/S2/S3`).

---

## 1. Test Environment & Live Resource Footprint
- **Stack:** 13 Docker containers (`portal`, `caddy`, `cloudflared`, `wg-easy`, `vpn-policy-sync`, `loki`, `fluent-bit`, `grafana`, `ttyd-red`, `ttyd-blue`, `target-msf-1`, `target-msf-2`, `target-msf-3`).
- **Measured Live RAM (All 13 Containers Combined):** `~798 MiB` (`portal`: `47.1 MiB`, `grafana`: `186.1 MiB`, `target-msf-1/2/3`: `131–137 MiB` each, `ttyd-red`: `16.4 MiB`, `ttyd-blue`: `16.4 MiB`, `vpn-policy-sync`: `15.7 MiB`).
- **Measured Live CPU:** `< 16%` total across all 13 containers during boot/checks.

---

## 2. Rehearsal Scenarios & Measured Metrics

| Scenario | Concurrency | Result | Measured Timing / Integrity |
|---|---|---|---|
| 30 Concurrent Student Registrations | 15 workers | **30 / 30 PASS** | `5.04s` total (`0` errors) |
| 6 Squads × 5 Students Formation (Join + Leader Approve) | 30 users | **PASS** | All 6 squads cleanly populated |
| 15 Simultaneous Red Flag 1 Submissions | 15 workers | **15 / 15 PASS** | `3.40s`, exactly `1` First Blood, `0` `SQLITE_BUSY` |
| `PAUSE` (2.2s) → `RESUME` Timer Integrity | Live match | **PASS** | `before=5s`, `after=5s` (0s drift) |
| Blue SOC Workflow (Withdraw, AFK Force-Promote, Duplicate Block) | 5 Blue + Admin | **PASS** | `rev1=200`, `rev2=409`, `0` double-points |
| 4-Flag Completion Lock → 5th Mission Dynamic Re-Open | Red Leader + Admin | **PASS** | Locked on `/congrats` → re-opened (`200`) on 5th flag |
| Live Caddy + Portal 30-Concurrent-User HTTP Burst (150 reqs) | 30 workers | **0 5xx PASS** | `p50=109.8ms`, `p95=197.3ms`, `p99=252.0ms`, `1.37s` wall (`109.5 req/s`) |
| Post-Rehearsal SQLite Database Integrity | Isolated DB | **PASS** | `PRAGMA integrity_check = ok` |

---

## 3. Explicit Limitations (What Was NOT Physically Simulated)
1. **30 Simultaneous Physical WireGuard UDP Tunnels**: Gateway (`WG_ACL` + `dpt:51821` DROP) and target (`VPN_ACL`) iptables enforcement were verified live, and WireGuard return routing (`10.8.0.0/24 via 10.99.1.250`) was verified on all 3 targets, but 30 physical remote WireGuard laptops were not connected simultaneously during this local rehearsal.
2. **30 Simultaneous Interactive Browser PTY WebSockets**: `ttyd` spawns an independent `bash` process + `mktemp -d` directory per WebSocket connection as non-root `operator`/`defender`, verified by container build and process isolation; sustained 30-browser WebSocket load on university Wi-Fi should be spot-checked on-site.
