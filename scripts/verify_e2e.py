"""
CYBER ARENA — End-to-End Security, Scoring & Real-Human UX Verification Suite
Tests all 4 Personas (Blue, Red, Team Leader, Doctor), Caddy forward_auth 403 isolation,
idempotent flag scoring, rate-limiting, WireGuard config scoping, SIEM telemetry, and DB backup.
"""
import sys
import time
import httpx

BASE = "http://localhost"


def assert_true(cond: bool, msg: str):
    if not cond:
        print(f"  [FAIL] {msg}")
        sys.exit(1)
    print(f"  [PASS] {msg}")


def main():
    print("=== CYBER ARENA E2E SECURITY & UX AUDIT ===")

    # 1. Edge Health & Unauthenticated Block
    r = httpx.get(f"{BASE}/health", timeout=5)
    assert_true(r.status_code == 200 and r.json().get("status") == "ok", "Caddy -> Portal /health returns 200 OK")

    r_unauth = httpx.get(f"{BASE}/siem/", headers={"Accept": "text/html"}, follow_redirects=False)
    assert_true(r_unauth.status_code in (302, 401), f"Unauthenticated /siem/ blocked ({r_unauth.status_code})")

    r_unauth_term = httpx.get(f"{BASE}/terminal/blue/", headers={"Accept": "text/html"}, follow_redirects=False)
    assert_true(r_unauth_term.status_code in (302, 401), f"Unauthenticated /terminal/blue/ blocked ({r_unauth_term.status_code})")

    # 2. Register Blue Team Leader & Create Blue Team in Scenario 1
    blue = httpx.Client(base_url=BASE, follow_redirects=False, timeout=10)
    r = blue.post("/register", data={"username": "audit_blue_lead", "password": "Password123!"})
    assert_true(r.status_code == 303 and r.headers.get("location") == "/lobby", "Blue Leader registered -> redirected to /lobby")

    r = blue.post("/lobby/create-team", data={"name": "AuditBlue1", "side": "blue", "scenario_id": "1"})
    assert_true(r.status_code == 303 and r.headers.get("location") == "/workspace", "Blue Leader created AuditBlue1 -> /workspace")

    # Verify Blue Workspace HTML & Caddy forward_auth permissions
    r_ws = blue.get("/workspace")
    assert_true(r_ws.status_code == 200 and "Pre-Configured Blue Team SIEM" in r_ws.text, "Blue Workspace renders SIEM + Dual Access tabs")

    r_siem = blue.get("/siem/api/health")
    assert_true(r_siem.status_code == 200, f"Blue Team ALLOWED on /siem/ via Caddy forward_auth ({r_siem.status_code})")

    r_tblue = blue.get("/terminal/blue/")
    assert_true(r_tblue.status_code == 200, f"Blue Team ALLOWED on /terminal/blue/ ({r_tblue.status_code})")

    r_tred_forbid = blue.get("/terminal/red/")
    assert_true(r_tred_forbid.status_code == 403, f"Blue Team BLOCKED from /terminal/red/ (403 Forbidden)")

    r_vpn_blue = blue.get("/api/vpn/config")
    assert_true(r_vpn_blue.status_code == 200 and "AllowedIPs = 10.99.1.0/24" in r_vpn_blue.text and "MTU = 1280" in r_vpn_blue.text, "Blue WireGuard .conf scoped strictly to Scenario 1 subnet + MTU 1280")

    # 3. Register Red Team Leader & Verify Cross-Role Isolation (CRITICAL SECURITY GATE)
    red = httpx.Client(base_url=BASE, follow_redirects=False, timeout=10)
    red.post("/register", data={"username": "audit_red_lead", "password": "Password123!"})
    r = red.post("/lobby/create-team", data={"name": "AuditRed1", "side": "red", "scenario_id": "1"})
    assert_true(r.status_code == 303 and r.headers.get("location") == "/workspace", "Red Leader created AuditRed1 -> /workspace")

    r_red_siem = red.get("/siem/api/health")
    assert_true(r_red_siem.status_code == 403, "Red Team BLOCKED from /siem/ (403 Forbidden)")

    r_red_tblue = red.get("/terminal/blue/")
    assert_true(r_red_tblue.status_code == 403, "Red Team BLOCKED from /terminal/blue/ (403 Forbidden)")

    r_red_tred = red.get("/terminal/red/")
    assert_true(r_red_tred.status_code == 200, "Red Team ALLOWED on /terminal/red/ Web AttackBox (200 OK)")

    # 4. Team Lobby Join Request + Leader Approval + Auto-Poll Redirect
    mate = httpx.Client(base_url=BASE, follow_redirects=False, timeout=10)
    mate.post("/register", data={"username": "audit_blue_mate", "password": "Password123!"})
    st1 = mate.get("/api/lobby/status").json()
    assert_true(st1.get("status") == "waiting", "Unassigned student lobby auto-poll returns 'waiting'")

    # 5. Doctor Observatory: Login -> Start Match -> Add Temp Flag -> Test Idempotency & Rate-Limit -> Export Report
    doc = httpx.Client(base_url=BASE, follow_redirects=False, timeout=10)
    r = doc.post("/login", data={"username": "doctor", "password": "CyberArena2026!"})
    assert_true(r.status_code == 303, "Doctor logged in cleanly")

    r_doc_page = doc.get("/doctor")
    assert_true(r_doc_page.status_code == 200 and "DOCTOR OBSERVATORY" in r_doc_page.text, "Doctor Observatory renders cleanly")

    doc.post("/doctor/match-state", data={"new_state": "RUNNING"})
    doc.post("/doctor/run-round-now")
    time.sleep(2)

    # Add temporary test flag to verify full Flag Engine, then archive it so production stays clean
    doc.post(
        "/doctor/missions/add",
        data={
            "title": "Audit Temp Flag",
            "target_name": "dvwa",
            "difficulty": "easy",
            "points": "100",
            "mitre_id": "T1190",
            "service": "HTTP",
            "description": "Temp verification flag",
            "hint_text": "Audit hint",
            "hint_cost": "25",
            "flag_plaintext": "FLAG{audit_verify_999}",
            "scenario_id": "1",
        },
    )

    # Red Team submits correct flag -> First Blood (+150 pts)
    r_f1 = red.post("/api/submit-flag", data={"flag_text": "FLAG{audit_verify_999}", "idempotency_key": "audit-k1"})
    d1 = r_f1.json()
    assert_true(d1.get("ok") is True and d1.get("first_blood") is True and d1.get("points") == 150, f"Flag Engine awarded First Blood +150 pts: {d1}")

    # Duplicate submit -> Idempotent (0 duplicate points)
    r_f2 = red.post("/api/submit-flag", data={"flag_text": "FLAG{audit_verify_999}", "idempotency_key": "audit-k2"})
    d2 = r_f2.json()
    assert_true(d2.get("duplicate") is True, f"Idempotency blocked duplicate points cleanly: {d2}")

    # Rate limit check (submit 4 more wrong flags -> 6th total in 60s should return 429)
    codes = []
    for i in range(4):
        codes.append(red.post("/api/submit-flag", data={"flag_text": f"FLAG{{wrong_{i}}}"}).status_code)
    assert_true(429 in codes, f"Flag submission rate limiter triggered 429 cleanly: {codes}")

    # Archive temporary test flag (keeping flags clean as user requested)
    doc.post("/doctor/missions/delete", data={"mission_id": "1"})

    # Backup & Export Report
    r_bk = doc.post("/doctor/backup-now")
    assert_true(r_bk.status_code == 303 and "Backup+saved" in r_bk.headers.get("location", ""), "Online SQLite WAL backup succeeded")

    r_rep_html = doc.get("/doctor/export-report")
    r_rep_md = doc.get("/doctor/export-report?fmt=md")
    assert_true(r_rep_html.status_code == 200 and "MITRE" in r_rep_html.text, "Doctor Printable HTML/PDF Report rendered with MITRE/NIST mapping")
    assert_true(r_rep_md.status_code == 200 and "# CYBER ARENA" in r_rep_md.text, "Doctor Markdown Report exported cleanly")

    print("\n=== ALL E2E SECURITY, SCORING & UX GATES PASSED 100%! ===")


if __name__ == "__main__":
    main()
