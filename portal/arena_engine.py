import asyncio
import logging
import os
import time
from datetime import datetime, timedelta, timezone

import httpx

from database import backup_db, execute_write_tx, get_conn, utc_now

logger = logging.getLogger("arena.scoring")
FLUENT_BIT_URL = os.getenv("FLUENT_BIT_HTTP_URL", "http://fluent-bit:9880/arena.telemetry")

_shared_http_client: httpx.AsyncClient | None = None
_on_round_complete = None


def set_http_client(client: httpx.AsyncClient | None) -> None:
    global _shared_http_client
    _shared_http_client = client


def set_round_callback(cb) -> None:
    global _on_round_complete
    _on_round_complete = cb


async def _post_telemetry(payload) -> bool:
    client = _shared_http_client
    if client is not None:
        await client.post(FLUENT_BIT_URL, json=payload, timeout=2.0)
        return True
    async with httpx.AsyncClient(timeout=2.0) as tmp:
        await tmp.post(FLUENT_BIT_URL, json=payload)
        return True


async def ship_telemetry(payload: dict) -> None:
    try:
        await _post_telemetry(payload)
    except Exception:
        pass


async def check_tcp(host: str, port: int, timeout: float = 2.0) -> tuple[bool, int, str]:
    start = time.monotonic()
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
        banner = ""
        try:
            data = await asyncio.wait_for(reader.read(128), timeout=0.5)
            banner = data.decode("utf-8", errors="ignore").strip()
        except Exception:
            pass
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        ms = int((time.monotonic() - start) * 1000)
        return True, ms, banner or f"TCP {port} open"
    except Exception as exc:
        ms = int((time.monotonic() - start) * 1000)
        return False, ms, str(exc)[:120]


async def check_http(host: str, port: int = 80, path: str = "/", timeout: float = 2.5) -> tuple[bool, int, str]:
    start = time.monotonic()
    url = f"http://{host}:{port}{path}"
    try:
        client = _shared_http_client
        if client is not None:
            resp = await client.get(url, timeout=timeout, follow_redirects=True)
        else:
            async with httpx.AsyncClient(timeout=timeout, follow_redirects=True) as tmp:
                resp = await tmp.get(url)
        ms = int((time.monotonic() - start) * 1000)
        ok = 200 <= resp.status_code < 400
        return ok, ms, f"HTTP {resp.status_code} ({len(resp.text)} bytes)"
    except Exception as exc:
        ms = int((time.monotonic() - start) * 1000)
        return False, ms, str(exc)[:120]


def _read_match_and_scenarios():
    conn = get_conn()
    try:
        match = conn.execute("SELECT * FROM matches LIMIT 1").fetchone()
        if not match or match["state"] != "RUNNING":
            return None, []
        match_dict = dict(match)
        scenarios = [dict(r) for r in conn.execute("SELECT * FROM scenarios WHERE match_id = ?", (match_dict["id"],)).fetchall()]
        return match_dict, scenarios
    finally:
        conn.close()


def _write_scoring_round(match_id: int, new_round: int, next_check: str, round_results: list) -> list[dict]:
    telemetry_batch: list[dict] = []
    now = utc_now()

    def _tx(conn):
        match_row = conn.execute("SELECT state FROM matches WHERE id = ?", (match_id,)).fetchone()
        if not match_row or match_row["state"] != "RUNNING":
            return
        conn.execute(
            "UPDATE matches SET current_round = ?, next_check_at = ? WHERE id = ?",
            (new_round, next_check, match_id),
        )
        live_blue_by_sc = {
            r["id"]: r["blue_team_id"]
            for r in conn.execute(
                """SELECT sc.id, t.id AS blue_team_id
                   FROM scenarios sc
                   LEFT JOIN teams t ON t.id = sc.blue_team_id"""
            ).fetchall()
        }
        for sc_id, sc_slug, _stale_blue_id, svc_checks in round_results:
            if sc_id not in live_blue_by_sc:
                continue
            current_blue_id = live_blue_by_sc[sc_id]
            for svc_name, host, port, (is_up, latency, detail) in svc_checks:
                status = "UP" if is_up else "DOWN"
                conn.execute(
                    """INSERT INTO service_checks (scenario_id, team_id, service_name, host, port, status, latency_ms, detail, checked_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                       ON CONFLICT(scenario_id, service_name) DO UPDATE SET
                         team_id=excluded.team_id, status=excluded.status, latency_ms=excluded.latency_ms,
                         detail=excluded.detail, checked_at=excluded.checked_at""",
                    (sc_id, current_blue_id, svc_name, host, port, status, latency, detail, now),
                )
                telemetry_batch.append(
                    {
                        "scenario": sc_slug,
                        "service": svc_name,
                        "level": "INFO" if is_up else "ALERT",
                        "attacker_ip": "health-monitor",
                        "message": f"[Round {new_round}] {svc_name} ({host}:{port}) -> {status} ({latency}ms) | {detail}",
                    }
                )

    execute_write_tx(_tx)
    return telemetry_batch


async def run_scoring_round() -> None:
    """
    Lightweight live service health monitor (UP/DOWN visibility + SIEM telemetry).
    NOTE: Automated uptime & vulnerability patch auto-scoring have been permanently removed
    per instructor directive — Blue Team points are awarded EXCLUSIVELY via Admin/Doctor
    approval of submitted SOC Evidence Screenshots.
    """
    match_dict, scenarios = await asyncio.to_thread(_read_match_and_scenarios)
    if not match_dict:
        return

    match_id = match_dict["id"]
    new_round = int(match_dict["current_round"]) + 1
    round_sec = int(match_dict["round_seconds"])
    next_check = (datetime.now(timezone.utc) + timedelta(seconds=round_sec)).strftime("%Y-%m-%d %H:%M:%S")

    async def _check_scenario(sc: dict):
        sc_id = sc["id"]
        sc_slug = sc["slug"]
        blue_id = sc["blue_team_id"]
        msf_host = sc["target_msf_host"]

        svc_checks = await asyncio.gather(
            check_http(msf_host, 80),
            check_tcp(msf_host, 22),
            check_tcp(msf_host, 21),
            check_tcp(msf_host, 445),
        )
        labeled = [
            ("HTTP (Port 80)", msf_host, 80, svc_checks[0]),
            ("SSH (Port 22)", msf_host, 22, svc_checks[1]),
            ("FTP (Port 21)", msf_host, 21, svc_checks[2]),
            ("SMB (Port 445)", msf_host, 445, svc_checks[3]),
        ]
        return (sc_id, sc_slug, blue_id, labeled)

    round_results = list(await asyncio.gather(*(_check_scenario(sc) for sc in scenarios)))

    telemetry_batch = []
    try:
        telemetry_batch = await asyncio.to_thread(_write_scoring_round, match_id, new_round, next_check, round_results)
        if _on_round_complete is not None:
            _on_round_complete()
    except Exception as exc:
        logger.exception("Error committing health round: %s", exc)

    if telemetry_batch:
        try:
            await _post_telemetry(telemetry_batch)
        except Exception:
            for item in telemetry_batch:
                await ship_telemetry(item)


def _read_loop_match():
    conn = get_conn()
    try:
        row = conn.execute("SELECT state, round_seconds FROM matches LIMIT 1").fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


async def scoring_loop() -> None:
    last_backup = time.monotonic()
    while True:
        try:
            match = await asyncio.to_thread(_read_loop_match)
            sleep_sec = int(match["round_seconds"]) if match else 25
            if match and match["state"] == "RUNNING":
                await run_scoring_round()
            if time.monotonic() - last_backup >= 300:
                await asyncio.to_thread(backup_db)
                last_backup = time.monotonic()
            await asyncio.sleep(max(5, sleep_sec))
        except asyncio.CancelledError:
            break
        except Exception as exc:
            logger.exception("Health monitor loop exception: %s", exc)
            await asyncio.sleep(10)
