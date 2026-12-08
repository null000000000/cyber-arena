"""
CYBER ARENA — Benign Blue Team SIEM Telemetry & Alert Simulator
---------------------------------------------------------------
Purpose: Safely sends labeled synthetic test events directly to Fluent Bit -> Loki -> Grafana
so instructors and Blue Team analysts can verify SIEM dashboards, alert panels, and
screenshot submission workflows without running any offensive tools.
"""
import json
import subprocess
import sys
import time

SCENARIO_IPS = {
    "1": ("scenario-1", "10.99.1.11"),
    "2": ("scenario-2", "10.99.1.21"),
    "3": ("scenario-3", "10.99.1.31"),
}


def send_telemetry_batch(scenario_slug: str, target_ip: str) -> None:
    ts = int(time.time())
    events = [
        {
            "scenario": scenario_slug,
            "service": "vsftpd",
            "level": "ALERT",
            "attacker_ip": "10.8.0.99",
            "message": f"[SIEM-SIM-{ts}] vsftpd OK LOGIN: Client 10.8.0.99 anonymous session opened on {target_ip}:21",
        },
        {
            "scenario": scenario_slug,
            "service": "samba",
            "level": "ALERT",
            "attacker_ip": "10.8.0.99",
            "message": f"[SIEM-SIM-{ts}] smbd connect to service finance_share initially as user auditor from 10.8.0.99 on {target_ip}:445",
        },
        {
            "scenario": scenario_slug,
            "service": "apache2-access",
            "level": "ALERT",
            "attacker_ip": "10.8.0.99",
            "message": f'[SIEM-SIM-{ts}] 10.8.0.99 - - "GET /robots.txt HTTP/1.1" 200 72 | "POST /admin-panel/ HTTP/1.1" 200 (SOC drill)',
        },
        {
            "scenario": scenario_slug,
            "service": "auth",
            "level": "ALERT",
            "attacker_ip": "10.8.0.99",
            "message": f"[SIEM-SIM-{ts}] sshd Failed password for invalid user admin from 10.8.0.99 port 51234 ssh2",
        },
    ]

    py_code = (
        "import httpx, json\n"
        f"events = {json.dumps(events)}\n"
        "for ev in events:\n"
        "    r = httpx.post('http://fluent-bit:9880/arena.telemetry', json=ev, timeout=5.0)\n"
        "    print('SHIPPED:', ev['service'], '-> HTTP', r.status_code)\n"
    )
    res = subprocess.run(
        ["docker", "exec", "-i", "cyber-arena-portal-1", "python", "-"],
        input=py_code,
        capture_output=True,
        text=True,
    )
    print(res.stdout.strip())
    if res.stderr.strip():
        print("STDERR:", res.stderr.strip())

    print("[*] Waiting 4s for Fluent Bit -> Loki flush...")
    time.sleep(4)

    verify_code = (
        "import httpx\n"
        f"r = httpx.get('http://loki:3100/loki/api/v1/query_range', params={{'query': '{{scenario=\"{scenario_slug}\"}}', 'limit': 30, 'direction': 'backward'}}, timeout=5.0)\n"
        f"print('LOKI_VERIFIED:', r.status_code == 200 and 'SIEM-SIM-{ts}' in r.text)\n"
    )
    vres = subprocess.run(
        ["docker", "exec", "-i", "cyber-arena-portal-1", "python", "-"],
        input=verify_code,
        capture_output=True,
        text=True,
    )
    print(vres.stdout.strip())


def main():
    if len(sys.argv) > 1 and sys.argv[1] in SCENARIO_IPS:
        choice = sys.argv[1]
    else:
        print("=== CYBER ARENA — Benign SIEM Alert Simulator ===")
        print("  1) Scenario 1 (10.99.1.11)")
        print("  2) Scenario 2 (10.99.1.21)")
        print("  3) Scenario 3 (10.99.1.31)")
        choice = input("Select Scenario [1/2/3]: ").strip() or "1"

    if choice not in SCENARIO_IPS:
        print("Invalid selection. Use 1, 2, or 3.")
        sys.exit(1)

    slug, ip = SCENARIO_IPS[choice]
    print(f"[*] Sending 4 benign SOC drill alerts for {slug} ({ip})...")
    send_telemetry_batch(slug, ip)
    print(f"[+] Done! Open Grafana SIEM scoped to '{slug}' to see all 4 panels light up.")


if __name__ == "__main__":
    main()
