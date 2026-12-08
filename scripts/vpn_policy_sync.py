#!/usr/bin/env python3
"""Narrowly privileged WireGuard gateway policy controller (shares wg-easy netns).
Polls Portal /api/internal/allowed-vpn-ips/all with X-Arena-Internal-Token and enforces:
  1. Fail-closed startup (default-deny WG_ACL before any Portal sync succeeds).
  2. Application-owned chains ONLY (WG_INPUT_GUARD, WG_ACL, WG_ACL_A/B, WG_ACL_FAILCLOSED)
     — NEVER flushes global INPUT or FORWARD chains.
  3. Atomic dual-chain swap (WG_ACL_A <-> WG_ACL_B) so there is zero transient permissive window.
  4. Explicit TTL-bounded Last-Known-Good (LKG) preservation during Portal outages;
     once TTL expires, atomically reverts to fail-closed DROP until Portal recovers.
  5. Uses iptables-legacy (matching weejewel/wg-easy's iptables v1.8.3 legacy backend)
     so WG_POST_UP and vpn-policy-sync operate on the exact same kernel filter table.
"""
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.request

PORTAL_URL = os.environ.get("PORTAL_INTERNAL_URL", "http://10.99.1.5:8000")
TOKEN = os.environ.get("INTERNAL_API_TOKEN", "")
POLL_SECONDS = float(os.environ.get("VPN_POLICY_POLL_SECONDS", "10"))
LKG_TTL_SECONDS = float(os.environ.get("VPN_POLICY_LKG_TTL_SECONDS", "300"))
IPT_BIN = os.environ.get("IPTABLES_BIN") or (
    shutil.which("iptables-legacy") or shutil.which("iptables") or "iptables"
)

ACTIVE_SLOT = None  # "WG_ACL_A" or "WG_ACL_B"


def run_ipt(args, check=False):
    res = subprocess.run(
        [IPT_BIN, "-w", "5"] + args,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    if check and res.returncode != 0:
        raise RuntimeError(f"{IPT_BIN} {' '.join(args)} failed: {res.stderr.strip()}")
    return res


def ensure_chain(name: str):
    run_ipt(["-N", name])


def ensure_jump_at_top(parent: str, target: str, pos: int = 1):
    # Remove any duplicate jumps, then insert cleanly at exact position
    while run_ipt(["-C", parent, "-j", target]).returncode == 0:
        run_ipt(["-D", parent, "-j", target])
    run_ipt(["-I", parent, str(pos), "-j", target], check=True)


def ensure_base_input_lock():
    """Maintain application-owned WG_INPUT_GUARD chain blocking port 51821 from wg0 and lab_net."""
    ensure_chain("WG_INPUT_GUARD")
    stage = "WG_INPUT_GUARD_NEXT"
    ensure_chain(stage)
    run_ipt(["-F", stage], check=True)
    run_ipt(["-A", stage, "-i", "wg0", "-p", "tcp", "--dport", "51821", "-j", "DROP"], check=True)
    run_ipt(["-A", stage, "-s", "10.99.1.0/24", "-p", "tcp", "--dport", "51821", "-j", "DROP"], check=True)
    # Atomic swap inside WG_INPUT_GUARD: insert jump to stage, clean old jumps, then replace
    ensure_jump_at_top("INPUT", "WG_INPUT_GUARD", pos=1)
    # Keep direct rules inside WG_INPUT_GUARD without ever leaving an empty window
    run_ipt(["-I", "WG_INPUT_GUARD", "1", "-j", stage], check=True)
    # Remove any direct rules after rule 1 in WG_INPUT_GUARD except the stage jump
    # Simplest atomic pattern: keep WG_INPUT_GUARD jumping only to stage? Even cleaner:
    # Check if rules exist; if not, insert them first, then remove stage jump.
    if run_ipt(["-C", "WG_INPUT_GUARD", "-i", "wg0", "-p", "tcp", "--dport", "51821", "-j", "DROP"]).returncode != 0:
        run_ipt(["-A", "WG_INPUT_GUARD", "-i", "wg0", "-p", "tcp", "--dport", "51821", "-j", "DROP"], check=True)
    if run_ipt(["-C", "WG_INPUT_GUARD", "-s", "10.99.1.0/24", "-p", "tcp", "--dport", "51821", "-j", "DROP"]).returncode != 0:
        run_ipt(["-A", "WG_INPUT_GUARD", "-s", "10.99.1.0/24", "-p", "tcp", "--dport", "51821", "-j", "DROP"], check=True)
    while run_ipt(["-C", "WG_INPUT_GUARD", "-j", stage]).returncode == 0:
        run_ipt(["-D", "WG_INPUT_GUARD", "-j", stage])
    run_ipt(["-F", stage])
    run_ipt(["-X", stage])


def ensure_failclosed_backstop():
    """Ensure WG_ACL_FAILCLOSED is always anchored right below WG_ACL in FORWARD."""
    ensure_chain("WG_ACL_FAILCLOSED")
    if run_ipt(["-C", "WG_ACL_FAILCLOSED", "-i", "wg0", "-j", "DROP"]).returncode != 0:
        run_ipt(["-A", "WG_ACL_FAILCLOSED", "-i", "wg0", "-j", "DROP"], check=True)
    if run_ipt(["-C", "WG_ACL_FAILCLOSED", "-o", "wg0", "-j", "DROP"]).returncode != 0:
        run_ipt(["-A", "WG_ACL_FAILCLOSED", "-o", "wg0", "-j", "DROP"], check=True)
    ensure_chain("WG_ACL")
    # Anchor WG_ACL_FAILCLOSED first, then WG_ACL above it at position 1
    if run_ipt(["-C", "FORWARD", "-j", "WG_ACL_FAILCLOSED"]).returncode != 0:
        run_ipt(["-I", "FORWARD", "1", "-j", "WG_ACL_FAILCLOSED"], check=True)
    if run_ipt(["-C", "FORWARD", "-j", "WG_ACL"]).returncode != 0:
        run_ipt(["-I", "FORWARD", "1", "-j", "WG_ACL"], check=True)
    else:
        # Ensure WG_ACL stays at position 1 ahead of WG_ACL_FAILCLOSED
        out = run_ipt(["-L", "FORWARD", "--line-numbers", "-n"]).stdout.splitlines()
        first_target = out[2].split()[1] if len(out) > 2 and len(out[2].split()) > 1 else ""
        if first_target != "WG_ACL":
            ensure_jump_at_top("FORWARD", "WG_ACL_FAILCLOSED", pos=1)
            ensure_jump_at_top("FORWARD", "WG_ACL", pos=1)


def detect_current_slot() -> str | None:
    """Inspect live WG_ACL chain to detect which staging slot (WG_ACL_A or WG_ACL_B) is currently active."""
    out = run_ipt(["-S", "WG_ACL"]).stdout.splitlines()
    for line in out:
        if line.strip() == "-A WG_ACL -j WG_ACL_A":
            return "WG_ACL_A"
        if line.strip() == "-A WG_ACL -j WG_ACL_B":
            return "WG_ACL_B"
    return None


def apply_forward_policy_atomic(scenarios: dict | None):
    """Atomically swap WG_ACL active slot (WG_ACL_A <-> WG_ACL_B).
    Inspects live WG_ACL before choosing next_slot so restarts and repeated fail-closed cycles
    NEVER create duplicate jumps or chain growth. Always leaves exactly ONE active jump in WG_ACL.
    """
    global ACTIVE_SLOT
    ensure_failclosed_backstop()

    live_slot = detect_current_slot() or ACTIVE_SLOT
    next_slot = "WG_ACL_B" if live_slot == "WG_ACL_A" else "WG_ACL_A"
    other_slot = "WG_ACL_A" if next_slot == "WG_ACL_B" else "WG_ACL_B"

    # 1. Remove any stray jumps to next_slot before rebuilding it (other_slot + WG_ACL_FAILCLOSED remain active)
    while run_ipt(["-C", "WG_ACL", "-j", next_slot]).returncode == 0:
        run_ipt(["-D", "WG_ACL", "-j", next_slot])

    # 2. Build complete new ruleset into inactive staging chain
    ensure_chain(next_slot)
    run_ipt(["-F", next_slot], check=True)

    if scenarios:
        run_ipt(["-A", next_slot, "-m", "state", "--state", "RELATED,ESTABLISHED", "-j", "ACCEPT"], check=True)
        for _slug, info in sorted(scenarios.items()):
            target_ip = info.get("target_ip", "")
            if not target_ip:
                continue
            for vip in sorted(info.get("all_ips", [])):
                if not vip.startswith("10.8."):
                    continue
                run_ipt(["-A", next_slot, "-i", "wg0", "-s", vip, "-d", target_ip, "-j", "ACCEPT"], check=True)
                run_ipt(["-A", next_slot, "-o", "wg0", "-s", target_ip, "-d", vip, "-j", "ACCEPT"], check=True)

    # Always terminate with explicit default-deny for all wg0 forwarding
    run_ipt(["-A", next_slot, "-i", "wg0", "-j", "DROP"], check=True)
    run_ipt(["-A", next_slot, "-o", "wg0", "-j", "DROP"], check=True)

    # 3. Atomically activate next_slot at position 1 of WG_ACL BEFORE removing other_slot
    run_ipt(["-I", "WG_ACL", "1", "-j", next_slot], check=True)

    # 4. Clean up any legacy direct DROP rules installed by WG_POST_UP inside WG_ACL
    while run_ipt(["-C", "WG_ACL", "-i", "wg0", "-j", "DROP"]).returncode == 0:
        run_ipt(["-D", "WG_ACL", "-i", "wg0", "-j", "DROP"])
    while run_ipt(["-C", "WG_ACL", "-o", "wg0", "-j", "DROP"]).returncode == 0:
        run_ipt(["-D", "WG_ACL", "-o", "wg0", "-j", "DROP"])

    # 5. Remove ALL jumps to other_slot and flush/delete other_slot
    while run_ipt(["-C", "WG_ACL", "-j", other_slot]).returncode == 0:
        run_ipt(["-D", "WG_ACL", "-j", other_slot])
    run_ipt(["-F", other_slot])
    run_ipt(["-X", other_slot])

    ACTIVE_SLOT = next_slot


def fetch_policy():
    if not TOKEN:
        raise RuntimeError("INTERNAL_API_TOKEN is empty (fail-closed)")
    req = urllib.request.Request(
        f"{PORTAL_URL}/api/internal/allowed-vpn-ips/all",
        headers={"X-Arena-Internal-Token": TOKEN},
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        if resp.status == 200:
            return json.loads(resp.read().decode("utf-8"))
        raise RuntimeError(f"Unexpected HTTP status {resp.status}")


def main():
    print(f"[vpn-policy-sync] Starting fail-closed controller (backend={IPT_BIN}, ttl={LKG_TTL_SECONDS}s)", flush=True)
    # 1. Fail-closed immediately on boot BEFORE attempting Portal contact
    ensure_base_input_lock()
    apply_forward_policy_atomic(None)
    print("[vpn-policy-sync] Initial fail-closed WG_ACL installed (all wg0 forwarding DENIED until authenticated sync).", flush=True)

    last_snapshot = None
    last_good_ts = None
    in_fail_closed = True

    while True:
        try:
            ensure_base_input_lock()
            ensure_failclosed_backstop()
            data = fetch_policy()
            if not (data and isinstance(data.get("scenarios"), dict)):
                raise RuntimeError("Malformed policy payload from Portal")
            snap = json.dumps(data["scenarios"], sort_keys=True)
            last_good_ts = time.monotonic()
            if snap != last_snapshot or in_fail_closed:
                apply_forward_policy_atomic(data["scenarios"])
                last_snapshot = snap
                in_fail_closed = False
                print(f"[vpn-policy-sync] Atomically applied per-peer ACL ({ACTIVE_SLOT}): {snap}", flush=True)
        except Exception as exc:
            now = time.monotonic()
            if last_good_ts is None:
                # Never synced cleanly: stay strictly fail-closed
                if not in_fail_closed:
                    apply_forward_policy_atomic(None)
                    in_fail_closed = True
                print(f"[vpn-policy-sync] Poll failed on startup (FAIL-CLOSED active): {exc}", flush=True)
            else:
                age = now - last_good_ts
                if age <= LKG_TTL_SECONDS:
                    rem = max(0.0, LKG_TTL_SECONDS - age)
                    print(f"[vpn-policy-sync] Poll warning (LKG policy preserved, ttl_remaining={rem:.1f}s): {exc}", flush=True)
                else:
                    if not in_fail_closed:
                        apply_forward_policy_atomic(None)
                        in_fail_closed = True
                        last_snapshot = None
                        print(f"[vpn-policy-sync] LKG TTL EXPIRED ({age:.1f}s > {LKG_TTL_SECONDS}s) -> transitioned atomically to FAIL-CLOSED: {exc}", flush=True)
                    else:
                        print(f"[vpn-policy-sync] Still FAIL-CLOSED (LKG expired): {exc}", flush=True)
        if os.environ.get("VPN_POLICY_RUN_ONCE") == "1":
            break
        time.sleep(POLL_SECONDS)


if __name__ == "__main__":
    main()
