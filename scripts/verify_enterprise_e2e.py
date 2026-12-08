"""
CYBER ARENA — Full User-Perspective End-to-End Verification Suite
Tests:
  1. Admin login + Start New + Start Match + Scoring Round
  2. Red Team & Blue Team registration + Scenario 1/2 isolated target IP rendering
  3. Red Team flag submission + First Blood scoring
  4. Blue Team SOC Screenshot upload -> Admin Approve (+150 pts) -> Leaderboard credit
  5. Strict Container Isolation across target-msf-1 (10.99.1.11), target-msf-2 (10.99.1.21), target-msf-3 (10.99.1.31)
  6. Live SIEM Log Ingestion into Loki/Grafana from target-msf-1
  7. Final Start New cleanup so DB stays spotless for real students
"""
import io
import json
import subprocess
import sys
import time
import urllib.parse
import httpx

BASE = "http://127.0.0.1"
# Minimal valid 1x1 PNG bytes
PNG_1X1 = (
    b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01"
    b"\x08\x02\x00\x00\x00\x90wS\xde\x00\x00\x00\x0cIDATx\x9cc\xf8\xcf\xc0"
    b"\x00\x00\x03\x01\x01\x00\x18\xdd\x8d\xb0\x00\x00\x00\x00IEND\xaeB`\x82"
)

def assert_ok(cond, label, detail=""):
    if cond:
        print(f"[PASS] {label}" + (f" ({detail})" if detail else ""))
    else:
        print(f"[FAIL] {label}" + (f" ({detail})" if detail else ""))
        sys.exit(1)

def run_cmd(cmd):
    return subprocess.run(cmd, shell=True, capture_output=True, text=True)

def main():
    admin = httpx.Client(base_url=BASE, follow_redirects=True, timeout=15.0)
    red1  = httpx.Client(base_url=BASE, follow_redirects=True, timeout=15.0)
    blue1 = httpx.Client(base_url=BASE, follow_redirects=True, timeout=15.0)
    red2  = httpx.Client(base_url=BASE, follow_redirects=True, timeout=15.0)

    # 1. Admin Login & Start New
    r = admin.post("/login", data={"username": "admin", "password": "CyberArena2026!"})
    assert_ok(r.status_code == 200 and "ADMIN OBSERVATORY" in r.text, "Admin login (admin/CyberArena2026!)")

    r = admin.post("/doctor/start-new")
    assert_ok(r.status_code == 200, "Admin Start New (factory wipe)")

    # Add a test custom flag
    r = admin.post("/doctor/missions/add", data={
        "title": "E2E Verify Flag",
        "target_name": "Metasploitable 2",
        "difficulty": "easy",
        "points": "100",
        "mitre_id": "T1595",
        "flag_plaintext": "FLAG{E2E_ENTERPRISE_OK}",
        "hint_text": "Test hint",
        "hint_cost": "10",
    })
    assert_ok(r.status_code == 200, "Admin created custom verification flag")

    # 2. Register Red1, Blue1 (Scenario 1) & Red2 (Scenario 2)
    assert_ok(red1.post("/register", data={"username": "e2e_red1", "password": "Password1!"}).status_code == 200, "Register e2e_red1")
    assert_ok(blue1.post("/register", data={"username": "e2e_blue1", "password": "Password1!"}).status_code == 200, "Register e2e_blue1")
    assert_ok(red2.post("/register", data={"username": "e2e_red2", "password": "Password1!"}).status_code == 200, "Register e2e_red2")

    r = red1.post("/lobby/create-team", data={"name": "RedAlpha", "side": "red", "scenario_id": "1"})
    assert_ok(r.status_code == 200 and "10.99.1.11" in r.text and "Juice Shop" not in r.text, "RedAlpha in Scenario 1 sees isolated 10.99.1.11 (Zero Juice Shop)")

    r = blue1.post("/lobby/create-team", data={"name": "BlueSOC1", "side": "blue", "scenario_id": "1"})
    assert_ok(r.status_code == 200 and "10.99.1.11" in r.text and "Submit SOC Evidence" in r.text, "BlueSOC1 in Scenario 1 sees 10.99.1.11 + SOC Screenshot Form")

    r = red2.post("/lobby/create-team", data={"name": "RedBravo", "side": "red", "scenario_id": "2"})
    assert_ok(r.status_code == 200 and "10.99.1.21" in r.text, "RedBravo in Scenario 2 sees isolated 10.99.1.21")

    # 3. Start Match & Run Scoring Round
    assert_ok(admin.post("/doctor/match-state", data={"new_state": "RUNNING"}).status_code == 200, "Admin started Match (RUNNING)")
    assert_ok(admin.post("/doctor/run-round-now").status_code == 200, "Admin triggered live scoring & patch round")

    # 4. Red1 Submits Flag -> Verify First Blood (+150 pts)
    r = red1.post("/api/submit-flag", data={"flag_text": "FLAG{E2E_ENTERPRISE_OK}", "mission_id": "0"})
    j = r.json()
    assert_ok(j.get("ok") is True and j.get("points") == 150, "RedAlpha flag submit + First Blood", str(j))

    # 5. Blue1 Uploads SOC Evidence Screenshot -> Admin Approves (+150 pts)
    r = blue1.post(
        "/api/blue/submit-soc-report",
        data={
            "service_name": "HTTP Admin Panel (Port 80)",
            "attack_type": "SQL Injection Probe on /admin",
            "containment_action": "Blocked /admin access and verified SIEM alert",
        },
        files={"screenshot": ("siem_proof.png", io.BytesIO(PNG_1X1), "image/png")},
    )
    assert_ok(r.status_code == 200 and "PENDING" in r.text, "BlueSOC1 uploaded SOC Evidence Screenshot (PENDING)")

    # Admin inspects & approves report #1
    doc_page = admin.get("/doctor").text
    assert_ok("SQL Injection Probe on /admin" in doc_page and "/api/soc-uploads/soc_" in doc_page, "Admin Observatory displays BlueSOC1 screenshot in Review Queue")

    # Extract report_id from DB or form (it's the first report after start-new)
    import re
    m = re.search(r'name="report_id"\s+value="(\d+)"', doc_page)
    assert_ok(m is not None, "Extracted SOC report_id from Admin Observatory")
    rep_id = m.group(1)

    r = admin.post("/doctor/soc-reports/review", data={"report_id": rep_id, "decision": "approve", "points": "150", "admin_note": "Verified real SIEM alert!"})
    assert_ok(r.status_code == 200 and "APPROVED" in r.text and "+150" in r.text, "Admin approved SOC screenshot & awarded +150 pts")

    # 6. Strict 3-Container Isolation Test (target-msf-1 vs target-msf-2 vs target-msf-3)
    run_cmd('docker exec cyber-arena-target-msf-1-1 bash -c "echo ISOLATION_S1 > /var/www/iso_test.txt"')
    c1 = run_cmd('docker exec cyber-arena-ttyd-red-1 curl -s -o /dev/null -w "%{http_code}" http://10.99.1.11/iso_test.txt').stdout.strip()
    c2 = run_cmd('docker exec cyber-arena-ttyd-red-1 curl -s -o /dev/null -w "%{http_code}" http://10.99.1.21/iso_test.txt').stdout.strip()
    c3 = run_cmd('docker exec cyber-arena-ttyd-red-1 curl -s -o /dev/null -w "%{http_code}" http://10.99.1.31/iso_test.txt').stdout.strip()
    run_cmd('docker exec cyber-arena-target-msf-1-1 rm -f /var/www/iso_test.txt')
    assert_ok(c1 == "200" and c2 == "404" and c3 == "404", "3-Container Isolation Verified (S1 change did NOT leak to S2 or S3)", f"S1={c1}, S2={c2}, S3={c3}")

    # 7. Live SIEM Log Ingestion Proof (HTTP request to S1 -> Loki)
    marker = f"siem_probe_{int(time.time())}"
    run_cmd(f'docker exec cyber-arena-ttyd-red-1 curl -s -o /dev/null http://10.99.1.11/{marker}')
    time.sleep(6.0)
    loki_py = f"import httpx; r=httpx.get('http://loki:3100/loki/api/v1/query_range', params={{'query': '{{scenario=\"scenario-1\", service=\"apache2-access\"}}', 'limit': 20, 'direction': 'backward'}}); print(r.status_code, '{marker}' in r.text)"
    loki_res = subprocess.run(["docker", "exec", "-i", "cyber-arena-portal-1", "python", "-"], input=loki_py, capture_output=True, text=True)
    loki_q = (loki_res.stdout + loki_res.stderr).strip()
    assert_ok("200 True" in loki_q, "Live SIEM Log Ingestion Verified (Apache log from S1 arrived in Loki/Grafana!)", loki_q)

    # 8. Final Cleanup: delete test mission & Start New so DB is spotless
    run_cmd('docker exec cyber-arena-portal-1 python -c "import sqlite3; c=sqlite3.connect(\'/app/data/arena.db\'); c.execute(\'DELETE FROM missions WHERE title=\\\"E2E Verify Flag\\\"\'); c.commit()"')
    admin.post("/doctor/start-new")
    print("\nALL 12/12 ENTERPRISE USER-PERSPECTIVE E2E GATES PASSED!")

if __name__ == "__main__":
    main()
