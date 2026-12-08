# CYBER ARENA — Security & Penetration Test Results

**Execution Date:** 7 December 2026  
**Environment:** Live 13-container Docker Compose stack on Windows host + isolated SQLite test fixture (`/tmp/rehearsal_test.db`).

---

## 1. Live Container Network Penetration Matrix (G4)

| Source | Target / Service | Expected | Observed Result | Verdict |
|---|---|---|---|---|
| `ttyd-red` (`operator`, `10.99.1.7`) | `ttyd-blue` (`10.99.1.6:7681`) | Refused (`CA-TEST-002`) | Connection refused (`rc=7`, `http=000`) | **PASS** |
| `ttyd-blue` (`defender`, `10.99.1.6`) | `ttyd-red` (`10.99.1.7:7681`) | Refused (`CA-TEST-002`) | Connection refused (`rc=7`, `http=000`) | **PASS** |
| `ttyd-red` (`operator`, `10.99.1.7`) | `wg-easy` (`10.99.1.250:51821`) | Blocked (`CA-TEST-003`) | `CLOSED` (`lab_net` DROP) | **PASS** |
| `ttyd-blue` (`defender`, `10.99.1.6`) | `wg-easy` (`10.99.1.250:51821`) | Blocked (`CA-TEST-003`) | `CLOSED` (`lab_net` DROP) | **PASS** |
| `target-msf-1` (`10.99.1.11`) | `wg-easy` (`10.99.1.250:51821`) | Blocked (`CA-TEST-003`) | `CLOSED` (`lab_net` DROP) | **PASS** |
| `ttyd-red` (`operator`, `10.99.1.7`) | `fluent-bit` (`10.99.1.8:9880`) | Refused (`CA-TEST-004`) | Connection refused (`rc=7`, `http=000`) | **PASS** |
| `ttyd-red` (`operator`, `10.99.1.7`) | `http://grafana:3000/api/health` | Unreachable | Timeout / DNS fail (`rc=28`) | **PASS** |
| `ttyd-red` (`operator`, `10.99.1.7`) | `http://loki:3100/ready` | Unreachable | Timeout / DNS fail (`rc=28`) | **PASS** |
| `ttyd-red` (`operator`, `10.99.1.7`) | `http://10.99.1.5:8000/api/internal/allowed-vpn-ips/scenario-1` | `HTTP 403` | `HTTP 403` | **PASS** |
| `ttyd-red` (`operator`, `10.99.1.7`) | `10.99.1.11:22` (Target SSH) | Blocked (`BLUE_SSH`) | Refused/Dropped (`rc=1`) | **PASS** |
| `ttyd-red` (`operator`, `10.99.1.7`) | `10.99.1.11:1524` (Backdoor) | Blocked | Dropped (`rc=1`) | **PASS** |
| `ttyd-blue` (`defender`, `10.99.1.6`) | `http://grafana:3000/api/health` | Unreachable | Timeout / DNS fail (`rc=28`) | **PASS** |
| `ttyd-blue` (`defender`, `10.99.1.6`) | `10.99.1.11:22` (Target SSH) | Allowed (`BLUE_SSH`) | Connected (`rc=0`) | **PASS** |
| `ttyd-blue` (`/home/defender/.bashrc`) | Hardcoded `S1/S2/S3Blue#26` | Absent | Zero occurrences | **PASS** |
| `wg-easy` (`wg0` VPN interface) | Port `51821` (wg-easy Admin UI) | Dropped | `INPUT DROP wg0 tcp dpt:51821` active | **PASS** |
| `wg-easy` (`wg0` VPN interface) | Cross-scenario `FORWARD` | Default-deny | `WG_ACL` chain active with `DROP` default | **PASS** |
| `target-msf-1/2/3` | Unauthorized `10.8.0.0/24` VPN peer | Default-deny | `VPN_ACL` chain active on all 3 targets | **PASS** |

---

## 2. Application Security & Abuse Tests (G2 & G5)

| Test Case | Expected | Observed | Verdict |
|---|---|---|---|
| Register Arabic username `أحمد_علي` | Validation reject (no 500) | `HTTP 303` with error banner | **PASS** |
| Unauthenticated `/api/internal/emergency-reset/scenario-1` | `HTTP 403` | `HTTP 403` | **PASS** |
| Wrong `X-Arena-Internal-Token` on `/api/internal/allowed-vpn-ips/scenario-1` | `HTTP 403` | `HTTP 403` | **PASS** |
| Legacy OWASP Juice Shop flag submission | Rejected | `ok: False` | **PASS** |
| Hint unlock / SOC submit / Emergency Reset during `DRAFT` | Blocked | `400` / error redirect | **PASS** |
| Forged `problem_key` (`fake_key_999`) with valid `mission_id` | `HTTP 400` | `HTTP 400` | **PASS** |
| Legacy SOC submission without `mission_id` | `HTTP 400` | `HTTP 400` | **PASS** |
| Non-submitter Blue Draft Withdraw | `HTTP 403` | `HTTP 403` | **PASS** |
| Student invoking Admin Force-Promote | Blocked | `403` / `302` | **PASS** |
| Concurrent duplicate Blue approval for same `problem_key` | 1st `200`, 2nd `409` | `rev1=200`, `rev2=409` | **PASS** |
| Emergency firewall reset on S1 | Restores hardened baseline | `BLUE_SSH`, `VPN_ACL`, `dpt:1524` preserved | **PASS** |
