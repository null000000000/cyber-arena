# CYBER ARENA — Master Remediation Report

**Date:** 7 December 2026  
**Scope:** Full remediation of all confirmed P0, P1, and P2 findings prior to the 30-student (6-team × 5-student) Enterprise Purple Team session.

---

## 1. Confirmed Findings & Final Status

| ID | Finding | Severity | Final Status | Implemented Fix |
|---|---|---|---|---|
| P0-1 | `targets/scripts/setup_target.sh` was `0 bytes` | P0 | **FIXED AND VERIFIED** | Reconstructed 17 KB idempotent pure-LF Python 2.5-compatible target bootstrap; verified on fresh recreate of `target-msf-1/2/3`. |
| P0-2 | Arabic/Unicode username caused `HTTP 500` in `/api/auth/verify` | P0 | **FIXED AND VERIFIED** | Enforced `^[A-Za-z0-9_.-]{3,32}$` on `/register` and URL-encoded `X-Arena-User` header defensively. |
| P0-3 | `ttyd-red` & `ttyd-blue` attached to `mgmt_net` + shared terminal net | P0 | **FIXED AND VERIFIED** | Created isolated `term_red_net` (`10.97.1.0/24`, `internal: true`) and `term_blue_net` (`10.97.2.0/24`, `internal: true`); removed both terminals from `mgmt_net`. |
| P0-4 | `Dockerfile.blue` exposed `S1/S2/S3Blue#26` in `/root/.bashrc` + root shell | P0 | **FIXED AND VERIFIED** | Downgraded `ttyd-blue` to non-root `defender` and `ttyd-red` to non-root `operator` with per-session `mktemp -d` workspaces; removed all hardcoded passwords. |
| P0-5 | WireGuard `WG_POST_UP` allowed cross-scenario access & port `51821` on `wg0` | P0 | **FIXED AND VERIFIED** | Added `vpn-policy-sync` sidecar (`service:wg-easy`, `NET_ADMIN`) enforcing default-deny `WG_ACL` per-peer scenario FORWARD rules + `INPUT DROP wg0 -> 51821`, plus independent target-level `VPN_ACL`. |
| P0-6 | `/api/internal/*` relied only on absence of `X-Forwarded-For` | P0 | **FIXED AND VERIFIED** | Enforced constant-time `X-Arena-Internal-Token` (`INTERNAL_API_TOKEN`) on all `/api/internal/*` routes; unauthenticated requests return `HTTP 403`. |
| P0-7 | SOC workflow bypasses (arbitrary `problem_key`, legacy route, no `RUNNING` gate, concurrent double-points) | P0 | **FIXED AND VERIFIED** | Enforced `match.state == RUNNING`, server-derived canonical `problem_key`, removed legacy unvalidated path, blocked duplicate approvals (`HTTP 409`), and auto-superseded concurrent duplicates. |
| P0-8 | `WG_PASSWORD` not injected into `portal` container | P0 | **FIXED AND VERIFIED** | Injected `WG_PASSWORD` and `INTERNAL_API_TOKEN` into `portal` and `targets` in `docker-compose.yml`. |
| P1-1 | Legacy OWASP Juice Shop flags still accepted (`+200` + First Blood) | P1 | **FIXED AND VERIFIED** | Removed `HIDDEN_JUICESHOP_FLAGS` loader and submission branch completely. |
| P1-2 | Blue 100% consensus deadlock if 1 student is AFK | P1 | **FIXED AND VERIFIED** | Added Admin `Force-Promote to Review` (moves `AWAITING -> PENDING` with full audit log, zero auto-points) and submitter `Withdraw Draft`. |
| P1-3 | Hints & Emergency Reset allowed in `DRAFT`/`PAUSED` | P1 | **FIXED AND VERIFIED** | Enforced `match.state == RUNNING` on `/api/unlock-hint` and `/api/blue/emergency-reset`. |
| P1-4 | `PAUSE -> RESUME` elapsed timer jumped + Leader locked on `/congrats` + 5th flag mismatch | P1 | **FIXED AND VERIFIED** | Shifted `started_at` by pause duration on resume; dynamic `red_completed` calculation; 5th mission re-opens active Red users & WG peers; rendered `pending_requests` on `/congrats`. |
| P1-5 | `emergency_firewall_reset.sh` flushed all chains to wide-open `ACCEPT` | P1 | **FIXED AND VERIFIED** | Replaced with deterministic `/usr/local/bin/apply_baseline_fw.sh` preserving `BLUE_SSH`, `VPN_ACL`, cross-container isolation, and backdoor port drops. |
| P1-6 | Unified Leaderboard Red vs. Blue raw score imbalance | P1 | **FIXED AND VERIFIED** | Implemented Normalized `0–1000` Arena Index using exact `SUM(0.88^k)` Red decay ceiling + First Blood headroom vs. Blue Tier-2 max while preserving raw points. |
| P2-1 | Missing live refresh on `/leaderboards`, `workspace_blue`, `doctor` | P2 | **FIXED AND VERIFIED** | Added 15s auto-refresh on `/leaderboards` and non-destructive live polling banners on `workspace_blue.html` and `doctor.html`. |
| P2-2 | Export Report relied on empty `patch_checks` and `LIMIT 100` ledger | P2 | **FIXED AND VERIFIED** | Updated `/doctor/export-report` & `report.html` to render verified `soc_reports` and `score_ledger LIMIT 1000`. |
| P2-3 | Startup script missing Windows Firewall checks & `stop-arena.ps1` stale profiles | P2 | **FIXED AND VERIFIED** | Added `1194/UDP` + `80/TCP` firewall check in `start-arena.ps1` and cleaned `stop-arena.ps1` to `--profile tunnel`. |

---

## 1b. Independent QA Cycle 2 Findings (`CA-TEST-001` .. `CA-TEST-008`) — All Closed & Verified

| Finding ID | Severity | Issue | Final Status | Reproducible Verification Evidence |
|---|---|---|---|---|
| **`CA-TEST-002`** | **P0** | Red ↔ Blue `ttyd` directly reachable on `lab_net:7681` | **FIXED AND VERIFIED** | Bound `ttyd` strictly to `10.97.x.x` (`term_red_net`/`term_blue_net`), routed Caddy to `10.97.1.2:7681` / `10.97.2.2:7681`; `Red->10.99.1.6:7681` & `Blue->10.99.1.7:7681` both `rc=7 http=000`, Caddy `rc=0` |
| **`CA-TEST-003`** | **P0** | `wg-easy:51821` open on `lab_net` | **FIXED AND VERIFIED** | Added `INPUT DROP -s 10.99.1.0/24 --dport 51821` in `vpn_policy_sync.py`; Red, Blue, and Target S1 all report `CLOSED` (`6` packets dropped in `iptables -L INPUT -n -v`) |
| **`CA-TEST-004`** | **P0** | Red Terminal could forge SIEM logs on `fluent-bit:9880` | **FIXED AND VERIFIED** | Bound Fluent Bit HTTP `9880` & `2020` strictly to `mgmt_net` (`10.98.0.20`); `Red->10.99.1.8:9880` returns `rc=7 http=000`, Portal reaches `10.98.0.20:9880` |
| **`CA-TEST-005`** | **P0** | Anonymous FTP `500 OOPS` (`xinetd` vs `listen=YES`) | **FIXED AND VERIFIED** | Removed `/etc/xinetd.d/vsftpd` & launched standalone `vsftpd` in `setup_target.sh`; S1/S2/S3 FTP Flag 1 & silent Base64 creds all `PASS (rc=0)` |
| **`CA-TEST-006`** | **P0** | SMB `auditor` `NT_STATUS_ACCESS_DENIED` | **FIXED AND VERIFIED** | Configured `passdb backend = smbpasswd` before `smbpasswd -a -s auditor` & removed broken `username map script`; S1/S2/S3 Flag 2 & Admin email download `PASS (rc=0)`, `put` upload `DENIED` |
| **`CA-TEST-007`** | **P1** | Target logs sent UDP while Fluent Bit listened TCP `5140` | **FIXED AND VERIFIED** | Switched `arena_target_agent.py` to TCP RFC3164 + Fluent Bit `modify` filter (`host->scenario`, `ident->service`); real S1 HTTP marker arrived in Loki under `{scenario="scenario-1", service="HTTP"}` with zero leak to `scenario-2` |
| **`CA-TEST-008`** | **P1** | Arena Index denominator changed retroactively on late joiner | **FIXED AND VERIFIED** | Added `teams.frozen_member_count` snapshot on initial `RUNNING` transition; late joiner test confirmed `before=2535 after=2535` |
| **`CA-TEST-001`** | **P3** | Incomplete Docker Health Check coverage | **FIXED AND VERIFIED** | Added active Docker healthchecks to `caddy`, `grafana`, `fluent-bit`, `ttyd-red`, `ttyd-blue` alongside `portal` (`0` unhealthy containers) |

---

## 2. Remaining Operational Risks (External / Human-Owned)
1. **Production Credential Rotation & GitHub Sync**: Per authorization boundary, production `.env` passwords were NOT rotated and GitHub repositories were NOT pushed. Operator must rotate `.env` secrets before Wednesday's public exposure.
2. **University Wi-Fi UDP 1194 / Client Isolation**: Cloudflare Quick Tunnel carries HTTP/HTTPS only (not WireGuard UDP 1194). If university Wi-Fi blocks UDP 1194 or enables client isolation, use a dedicated LAN router/Hotspot Plan-B or browser Web AttackBox/Defense Terminals.
3. **External Student Device VPN Test**: Gateway & target iptables policies were verified live inside Docker; a real external-network WireGuard client handshake should be tested on-site before opening the doors.
