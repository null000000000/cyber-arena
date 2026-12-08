import asyncio
import hashlib
import json
import logging
import os
import posixpath
import re
import secrets
import sqlite3
import time
import urllib.parse
from collections import defaultdict
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx
from fastapi import FastAPI, File, Form, HTTPException, Query, Request, Response, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

logger = logging.getLogger("arena.portal")

INTERNAL_API_TOKEN = os.getenv("INTERNAL_API_TOKEN", "arena-internal-token-2026")
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
SOC_UPLOAD_DIR = Path("/app/data/uploads")
SOC_UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
SCENARIO_TARGET_IPS = {
    "scenario-1": "10.99.1.11",
    "scenario-2": "10.99.1.21",
    "scenario-3": "10.99.1.31",
}


def _require_internal_token(request: Request) -> None:
    tok = (request.headers.get("x-arena-internal-token") or "").strip()
    if not INTERNAL_API_TOKEN or not secrets.compare_digest(tok, INTERNAL_API_TOKEN):
        raise HTTPException(status_code=403, detail="Internal authentication required")


SQLITE_INT64_MIN = -(1 << 63)
SQLITE_INT64_MAX = (1 << 63) - 1


def _parse_int(value: Any, min_val: int | None = None, max_val: int | None = None) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        num = value
    elif value is None:
        return None
    else:
        s = str(value).strip()
        if not re.fullmatch(r"[+-]?[0-9]+", s):
            return None
        try:
            num = int(s)
        except ValueError:
            return None
    if num < SQLITE_INT64_MIN or num > SQLITE_INT64_MAX:
        return None
    if min_val is not None and num < min_val:
        return None
    if max_val is not None and num > max_val:
        return None
    return num


def _validate_image_magic(data: bytes, ext: str) -> bool:
    if ext == ".png":
        return data.startswith(b"\x89PNG\r\n\x1a\n")
    if ext in (".jpg", ".jpeg"):
        return data.startswith(b"\xff\xd8\xff")
    if ext == ".gif":
        return data.startswith((b"GIF87a", b"GIF89a"))
    if ext == ".webp":
        return len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP"
    return False


SPEED_DECAY_WINDOW_SECONDS = 3600


def compute_dynamic_decay_points(
    base_points: int,
    prior_solves: int,
    elapsed_seconds: int = 0,
) -> dict[str, int]:
    """
    Exact Monotonic Speed + Solve Decay Formula (Internal Only):
      solve_factor = 0.88 ** prior_solves
      time_factor  = max(0.85, 1.0 - 0.15 * (elapsed / 3600))
      live_points  = clamp(round(base_points * solve_factor * time_factor), floor(0.30 * base), base)
      fb_bonus     = +50 when prior_solves == 0
    Guarantees live_points <= base_points and strictly decreases as solves or elapsed time grow.
    """
    min_pts = max(25, int(round(base_points * 0.30)))
    solve_factor = 0.88 ** max(0, prior_solves)
    time_ratio = min(1.0, max(0.0, elapsed_seconds) / SPEED_DECAY_WINDOW_SECONDS)
    time_factor = 1.0 - (0.15 * time_ratio)
    decayed_solve = max(min_pts, min(base_points, int(round(base_points * solve_factor))))
    live_points = max(min_pts, min(base_points, int(round(base_points * solve_factor * time_factor))))
    speed_bonus = max(0, live_points - max(min_pts, int(round(base_points * solve_factor * 0.85))))
    fb_bonus = 50 if prior_solves == 0 else 0
    total_points = live_points + fb_bonus
    decay_pct = int(round(max(0.0, (1.0 - (live_points / max(1, base_points))) * 100)))
    return {
        "decayed_base": decayed_solve,
        "speed_bonus": speed_bonus,
        "fb_bonus": fb_bonus,
        "live_points": live_points,
        "total_points": total_points,
        "decay_pct": decay_pct,
    }


BLUE_REMEDIATION_TIERS: dict[str, dict[str, Any]] = {
    "basic": {
        "tier": "basic",
        "label": "Basic Containment",
        "base_points": 100,
        "summary": "Contain the active attack path (restrict access, disable exposed account, or block offending source) while keeping services UP.",
    },
    "advanced": {
        "tier": "advanced",
        "label": "Root-Cause Hardening",
        "base_points": 200,
        "summary": "Eliminate the underlying misconfiguration or vulnerability, rotate exposed credentials, and preserve full service availability.",
    },
}


def compute_blue_remediation_points(
    fix_tier: str,
    k_blue: int,
    elapsed_seconds: int = 0,
) -> dict[str, int]:
    tier = "advanced" if str(fix_tier).lower().strip() == "advanced" else "basic"
    base = 200 if tier == "advanced" else 100
    min_pts = max(30, int(round(base * 0.30)))
    solve_factor = 0.88 ** max(0, k_blue)
    time_ratio = min(1.0, max(0.0, elapsed_seconds) / SPEED_DECAY_WINDOW_SECONDS)
    time_factor = 1.0 - (0.15 * time_ratio)
    decayed_base = max(min_pts, min(base, int(round(base * solve_factor))))
    estimated_points = max(min_pts, min(base, int(round(base * solve_factor * time_factor))))
    speed_bonus = max(0, estimated_points - max(min_pts, int(round(base * solve_factor * 0.85))))
    decay_pct = int(round(max(0.0, (1.0 - (estimated_points / max(1, base))) * 100)))
    return {
        "base_points": base,
        "decayed_base": decayed_base,
        "speed_bonus": speed_bonus,
        "estimated_points": estimated_points,
        "decay_pct": decay_pct,
    }


def _problem_key_for_mission(mission: dict[str, Any]) -> str:
    svc = (mission.get("service") or "").upper().strip()
    mitre = (mission.get("mitre_id") or "").upper().strip()
    title = (mission.get("title") or "").lower()
    if svc == "FTP" or mitre == "T1595.002" or "ftp" in title:
        return "ftp_anon"
    if (svc == "SMB" and mitre == "T1210") or "smb root" in title or "root" in title:
        return "smb_root"
    if svc == "SMB" or mitre == "T1021.002" or "smb" in title:
        return "smb_user"
    if svc == "HTTP" or mitre == "T1190" or "web admin" in title or "sql" in title:
        return "http_admin"
    return f"mission_{mission['id']}"


def _infer_legacy_problem_key(service_name: str, attack_type: str) -> str:
    combo = f"{service_name} {attack_type}".lower()
    if "ftp" in combo:
        return "ftp_anon"
    if "smb" in combo or "samba" in combo:
        return "smb_root" if ("root" in combo or "usermap" in combo or "1210" in combo) else "smb_user"
    if "http" in combo or "sql" in combo or "admin" in combo or "web" in combo:
        return "http_admin"
    slug = re.sub(r"[^a-z0-9]+", "_", combo).strip("_")[:48]
    return slug or "soc_general"

from database import (
    MAX_TEAM_MEMBERS,
    add_ledger_entry,
    assign_next_vpn_ip,
    backup_db,
    execute_write_tx,
    get_conn,
    get_team_score,
    hash_flag,
    hash_password,
    init_db,
    record_event,
    utc_now,
    verify_password,
)
from arena_engine import run_scoring_round, scoring_loop, set_http_client, set_round_callback, ship_telemetry

COOKIE_NAME = "arena_session"
SESSION_TTL_HOURS = 24
templates = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))

# In-memory rate limiter for flag submissions: max 5 wrong attempts per 60s per user
_flag_rate_buckets: dict[int, list[float]] = defaultdict(list)
_wg_lock = asyncio.Lock()
_emergency_reset_seq: dict[str, int] = defaultdict(int)
_emergency_ack_seq: dict[str, int] = defaultdict(int)
_emergency_ack_events: dict[str, asyncio.Event] = {}

# Short-TTL in-memory caches for 26-30 user $0 concurrency (strictly invalidated on mutations)
_USER_CACHE_TTL = 4.0
_USER_CACHE_MAX = 512
_CHART_CACHE_TTL = 4.0
_SUMMARY_GLOBAL_TTL = 4.0
_SUMMARY_USER_TTL = 3.0

_user_cache: dict[str, tuple[float, dict[str, Any]]] = {}
_chart_cache: dict[str, Any] = {"ts": 0.0, "payload": None}
_summary_global_cache: dict[str, Any] = {"ts": 0.0, "payload": None}
_summary_user_cache: dict[tuple[int, int | None], tuple[float, dict[str, Any]]] = {}


def invalidate_user_cache(user_id: int | None = None, token_hash: str | None = None) -> None:
    if token_hash is not None:
        _user_cache.pop(token_hash, None)
        return
    if user_id is None:
        _user_cache.clear()
        return
    stale = [k for k, (_, u) in list(_user_cache.items()) if u.get("id") == user_id]
    for k in stale:
        _user_cache.pop(k, None)


def invalidate_live_caches(user_id: int | None = None, all_users: bool = False) -> None:
    _chart_cache["ts"] = 0.0
    _chart_cache["payload"] = None
    _summary_global_cache["ts"] = 0.0
    _summary_global_cache["payload"] = None
    _summary_user_cache.clear()
    if all_users:
        invalidate_user_cache()
    elif user_id is not None:
        invalidate_user_cache(user_id=user_id)


LEGAL_TRANSITIONS = {
    "DRAFT": {"READY", "RUNNING"},
    "READY": {"RUNNING", "DRAFT"},
    "RUNNING": {"PAUSED", "FINISHED"},
    "PAUSED": {"RUNNING", "FINISHED"},
    "FINISHED": {"DRAFT"},
}


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    http_client = httpx.AsyncClient(
        limits=httpx.Limits(max_connections=100, max_keepalive_connections=30),
        timeout=httpx.Timeout(10.0, connect=3.0),
    )
    _app.state.http_client = http_client
    set_http_client(http_client)
    set_round_callback(invalidate_live_caches)
    task = asyncio.create_task(scoring_loop())
    try:
        yield
    finally:
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass
        set_round_callback(None)
        set_http_client(None)
        await http_client.aclose()


app = FastAPI(title="CYBER ARENA", lifespan=lifespan)


# ---------------------------------------------------------------------------
# Auth & Session Helpers
# ---------------------------------------------------------------------------
def _token_hash(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def _clone_cached_user(u: dict[str, Any]) -> dict[str, Any]:
    copy_u = dict(u)
    if copy_u.get("team") is not None:
        copy_u["team"] = dict(copy_u["team"])
    return copy_u


def _get_red_user_completion(
    conn: sqlite3.Connection,
    user_id: int,
    team: dict[str, Any] | None,
    red_completed_at: str | None = None,
) -> tuple[bool, int, int]:
    if not team or team.get("side") != "red":
        return False, 0, 0
    sc_id = team.get("scenario_id")
    total_missions = int(
        conn.execute(
            """SELECT COUNT(*) FROM missions
               WHERE is_active = 1 AND target_name != 'juiceshop_auto'
                 AND (scenario_id IS NULL OR scenario_id = ?)""",
            (sc_id,),
        ).fetchone()[0]
    )
    solved_count = int(
        conn.execute(
            """SELECT COUNT(DISTINCT sub.mission_id)
               FROM submissions sub
               JOIN missions m ON m.id = sub.mission_id
               WHERE sub.user_id = ?
                 AND sub.is_correct = 1
                 AND m.is_active = 1
                 AND m.target_name != 'juiceshop_auto'
                 AND (m.scenario_id IS NULL OR m.scenario_id = ?)""",
            (user_id, sc_id),
        ).fetchone()[0]
    )
    completed = total_missions > 0 and solved_count >= total_missions
    return completed, solved_count, total_missions


def _get_current_user_sync(raw_token: str | None):
    if not raw_token:
        return None
    tok_h = _token_hash(raw_token)
    entry = _user_cache.get(tok_h)
    if entry is not None:
        ts, cached_u = entry
        if (time.monotonic() - ts) < _USER_CACHE_TTL and cached_u.get("expires_at", "") >= utc_now():
            return _clone_cached_user(cached_u)
        _user_cache.pop(tok_h, None)

    conn = get_conn()
    try:
        row = conn.execute(
            """SELECT u.*, s.expires_at, s.revoked_at
               FROM sessions s
               JOIN users u ON u.id = s.user_id
               WHERE s.token_hash = ?""",
            (tok_h,),
        ).fetchone()
        if not row or row["revoked_at"] is not None or row["status"] != "active":
            return None
        if row["expires_at"] < utc_now():
            return None
        membership = conn.execute(
            """SELECT t.id AS team_id, t.name AS team_name, t.side, t.leader_id, t.scenario_id, t.max_members,
                      sc.slug AS scenario_slug, sc.name AS scenario_name,
                      sc.target_msf_host, sc.target_dvwa_host, sc.subnet_cidr
               FROM team_members tm
               JOIN teams t ON t.id = tm.team_id
               LEFT JOIN scenarios sc ON sc.id = t.scenario_id
               WHERE tm.user_id = ?""",
            (row["id"],),
        ).fetchone()
        user_dict = dict(row)
        team_dict = dict(membership) if membership else None
        user_dict["team"] = team_dict
        completed, solved_cnt, total_m = _get_red_user_completion(
            conn, row["id"], team_dict, row["red_completed_at"] if "red_completed_at" in row.keys() else None
        )
        user_dict["red_completed"] = completed
        user_dict["user_completed"] = completed
        user_dict["red_solved_count"] = solved_cnt
        user_dict["red_total_missions"] = total_m

        if len(_user_cache) >= _USER_CACHE_MAX:
            _user_cache.clear()
        _user_cache[tok_h] = (time.monotonic(), _clone_cached_user(user_dict))
        return user_dict
    finally:
        conn.close()


def get_current_user(request: Request):
    return _get_current_user_sync(request.cookies.get(COOKIE_NAME))


async def get_current_user_async(request: Request):
    raw_token = request.cookies.get(COOKIE_NAME)
    if not raw_token:
        return None
    tok_h = _token_hash(raw_token)
    entry = _user_cache.get(tok_h)
    if entry is not None:
        ts, cached_u = entry
        if (time.monotonic() - ts) < _USER_CACHE_TTL and cached_u.get("expires_at", "") >= utc_now():
            return _clone_cached_user(cached_u)
        _user_cache.pop(tok_h, None)
    return await asyncio.to_thread(_get_current_user_sync, raw_token)


def create_session(conn, user_id: int) -> str:
    raw_token = secrets.token_urlsafe(32)
    expires = (datetime.now(timezone.utc) + timedelta(hours=SESSION_TTL_HOURS)).strftime("%Y-%m-%d %H:%M:%S")
    conn.execute(
        "INSERT INTO sessions (token_hash, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)",
        (_token_hash(raw_token), user_id, expires, utc_now()),
    )
    return raw_token


def get_match_context(conn):
    match = dict(conn.execute("SELECT * FROM matches LIMIT 1").fetchone())
    # Compute live countdown seconds & elapsed stopwatch seconds
    countdown = match["round_seconds"]
    elapsed = 0
    now_dt = datetime.now(timezone.utc)
    if match["state"] == "RUNNING" and match["next_check_at"]:
        try:
            nxt = datetime.strptime(match["next_check_at"], "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
            countdown = max(0, int((nxt - now_dt).total_seconds()))
        except Exception:
            countdown = match["round_seconds"]
    if match["started_at"]:
        try:
            st = datetime.strptime(match["started_at"], "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
            end_dt = now_dt
            if match["state"] == "PAUSED" and match["paused_at"]:
                end_dt = datetime.strptime(match["paused_at"], "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
            elif match["state"] == "FINISHED" and match["finished_at"]:
                end_dt = datetime.strptime(match["finished_at"], "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
            elapsed = max(0, int((end_dt - st).total_seconds()))
        except Exception:
            elapsed = 0
    match["countdown_seconds"] = countdown
    match["elapsed_seconds"] = elapsed
    return match


def format_elapsed(started_at: str | None, event_time: str | None = None) -> str:
    if not started_at:
        return "00:00"
    try:
        st = datetime.strptime(started_at, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
        ev = datetime.strptime(event_time, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc) if event_time else datetime.now(timezone.utc)
        secs = max(0, int((ev - st).total_seconds()))
        mins, rem = divmod(secs, 60)
        hrs, mins = divmod(mins, 60)
        return f"{hrs:02d}:{mins:02d}:{rem:02d}" if hrs else f"{mins:02d}m {rem:02d}s"
    except Exception:
        return "00:00"


def get_leaderboard_data(conn):
    teams = conn.execute(
        """SELECT t.*, sc.name AS scenario_name, sc.slug AS scenario_slug,
                  u.username AS leader_name,
                  (SELECT COUNT(*) FROM team_members tm WHERE tm.team_id = t.id) AS member_count,
                  (SELECT COALESCE(SUM(points_delta), 0) FROM score_ledger sl WHERE sl.team_id = t.id) AS score,
                  (SELECT COUNT(DISTINCT sub.mission_id)
                   FROM submissions sub
                   JOIN missions m ON m.id = sub.mission_id
                   WHERE sub.team_id = t.id
                     AND sub.is_correct = 1
                     AND m.is_active = 1
                     AND m.target_name != 'juiceshop_auto'
                     AND (m.scenario_id IS NULL OR m.scenario_id = t.scenario_id)) AS flags_captured,
                  (SELECT COUNT(*)
                   FROM missions m
                   WHERE m.is_active = 1
                     AND m.target_name != 'juiceshop_auto'
                     AND (m.scenario_id IS NULL OR m.scenario_id = t.scenario_id)) AS total_missions,
                  (SELECT COUNT(DISTINCT CASE WHEN sr.problem_key != '' THEN sr.problem_key ELSE CAST(sr.id AS TEXT) END)
                   FROM soc_reports sr
                   WHERE sr.team_id = t.id AND sr.status = 'APPROVED') AS vulns_patched
           FROM teams t
           JOIN users u ON u.id = t.leader_id
           LEFT JOIN scenarios sc ON sc.id = t.scenario_id
           ORDER BY score DESC, flags_captured DESC, vulns_patched DESC, t.id ASC"""
    ).fetchall()
    return [dict(r) for r in teams]


def get_structured_leaderboards(conn: sqlite3.Connection) -> dict[str, Any]:
    teams = get_leaderboard_data(conn)

    # Active mission counts per scenario
    scenarios = [dict(r) for r in conn.execute("SELECT id, slug, name FROM scenarios ORDER BY id ASC").fetchall()]
    active_missions_by_sc: dict[int, int] = {}
    for sc in scenarios:
        cnt = int(
            conn.execute(
                """SELECT COUNT(*) FROM missions
                   WHERE is_active = 1 AND target_name != 'juiceshop_auto'
                     AND (scenario_id IS NULL OR scenario_id = ?)""",
                (sc["id"],),
            ).fetchone()[0]
        )
        active_missions_by_sc[sc["id"]] = cnt

    # Per-player breakdown for Red teams
    ledger_by_user: dict[tuple[int, int], int] = {}
    for row in conn.execute(
        "SELECT team_id, actor_id, COALESCE(SUM(points_delta), 0) AS pts FROM score_ledger WHERE actor_id IS NOT NULL GROUP BY team_id, actor_id"
    ).fetchall():
        ledger_by_user[(int(row["team_id"]), int(row["actor_id"]))] = int(row["pts"])

    hints_by_user: dict[int, int] = {}
    for row in conn.execute("SELECT unlocked_by, COALESCE(SUM(cost), 0) AS cost FROM hint_unlocks GROUP BY unlocked_by").fetchall():
        hints_by_user[int(row["unlocked_by"])] = int(row["cost"])

    fb_by_user: dict[int, int] = {}
    for row in conn.execute(
        "SELECT user_id, COUNT(*) AS fb FROM submissions WHERE is_correct = 1 AND is_first_blood = 1 GROUP BY user_id"
    ).fetchall():
        fb_by_user[int(row["user_id"])] = int(row["fb"])

    red_members_rows = conn.execute(
        """SELECT u.id AS user_id, u.username, u.red_completed_at, tm.team_id,
                  t.name AS team_name, t.scenario_id, sc.name AS scenario_name,
                  (SELECT COUNT(DISTINCT sub.mission_id)
                   FROM submissions sub
                   JOIN missions m ON m.id = sub.mission_id
                   WHERE sub.user_id = u.id
                     AND sub.is_correct = 1
                     AND m.is_active = 1
                     AND m.target_name != 'juiceshop_auto'
                     AND (m.scenario_id IS NULL OR m.scenario_id = t.scenario_id)) AS flags_solved
           FROM team_members tm
           JOIN users u ON u.id = tm.user_id
           JOIN teams t ON t.id = tm.team_id
           LEFT JOIN scenarios sc ON sc.id = t.scenario_id
           WHERE t.side = 'red' AND u.status = 'active'
           ORDER BY u.id ASC"""
    ).fetchall()

    players_by_team: dict[int, list[dict[str, Any]]] = defaultdict(list)
    finished_red_users: list[dict[str, Any]] = []
    finished_by_scenario: dict[int, int] = defaultdict(int)

    for r in red_members_rows:
        tid = int(r["team_id"])
        uid = int(r["user_id"])
        sc_id = r["scenario_id"]
        total_m = active_missions_by_sc.get(sc_id, int(r["flags_solved"] or 0))
        solved = int(r["flags_solved"] or 0)
        score = ledger_by_user.get((tid, uid), 0)
        completed = bool(r["red_completed_at"]) or (total_m > 0 and solved >= total_m)
        h_cost = hints_by_user.get(uid, 0)
        fb_cnt = fb_by_user.get(uid, 0)
        fb_pts = fb_cnt * 50
        flag_pts = score - fb_pts + h_cost
        p_info = {
            "user_id": uid,
            "username": r["username"],
            "score": score,
            "flag_points": flag_pts,
            "fb_points": fb_pts,
            "flags_solved": solved,
            "total_missions": total_m,
            "hint_cost": h_cost,
            "first_bloods": fb_cnt,
            "completed": completed,
            "completed_at": r["red_completed_at"],
        }
        players_by_team[tid].append(p_info)
        if completed:
            if sc_id is not None:
                finished_by_scenario[int(sc_id)] += 1
            finished_red_users.append(
                {
                    "user_id": uid,
                    "username": r["username"],
                    "team_id": tid,
                    "team_name": r["team_name"],
                    "scenario_id": sc_id,
                    "scenario_name": r["scenario_name"] or "-",
                    "earned_points": score,
                    "flags_solved": solved,
                    "total_missions": total_m,
                    "completed_at": r["red_completed_at"] or "",
                }
            )

    for tid in players_by_team:
        players_by_team[tid].sort(key=lambda p: (-p["score"], -p["flags_solved"], p["username"]))

    red_raw = [dict(t) for t in teams if t["side"] == "red"]
    red_raw.sort(key=lambda t: (-int(t["score"]), -int(t["flags_captured"]), int(t["id"])))
    red_leaderboard = []
    for idx, t in enumerate(red_raw, 1):
        t["rank"] = idx
        t["players"] = players_by_team.get(int(t["id"]), [])
        red_leaderboard.append(t)

    blue_raw = [dict(t) for t in teams if t["side"] == "blue"]
    blue_raw.sort(key=lambda t: (-int(t["score"]), -int(t["vulns_patched"]), int(t["id"])))
    blue_leaderboard = []
    for idx, t in enumerate(blue_raw, 1):
        t["rank"] = idx
        blue_leaderboard.append(t)

    # Exact theoretical maximums per scenario for normalized 0-1000 Arena Index
    base_sum_by_sc: dict[int, int] = {}
    for sc in scenarios:
        s_row = conn.execute(
            """SELECT COALESCE(SUM(points), 0) AS s FROM missions
               WHERE is_active = 1 AND target_name != 'juiceshop_auto'
                 AND (scenario_id IS NULL OR scenario_id = ?)""",
            (sc["id"],),
        ).fetchone()
        base_sum_by_sc[int(sc["id"])] = int(s_row["s"]) if s_row else 700

    unified_raw = []
    for t in teams:
        td = dict(t)
        sc_id = td.get("scenario_id")
        total_m = max(1, int(td.get("total_missions") or 4))
        if td["side"] == "red":
            frozen_n = td.get("frozen_member_count")
            members_n = max(1, int(frozen_n if frozen_n is not None and int(frozen_n) > 0 else (td.get("member_count") or 1)))
            base_sum = max(100, base_sum_by_sc.get(int(sc_id), 700) if sc_id is not None else 700)
            decay_factor_sum = sum(0.88 ** k for k in range(members_n))
            max_possible = (base_sum * decay_factor_sum) + (50.0 * total_m)
        else:
            max_possible = 200.0 * total_m
        td["max_possible"] = int(round(max_possible))
        td["overall_index"] = min(1000, max(0, int(round((int(td["score"]) / max(1.0, max_possible)) * 1000.0))))
        unified_raw.append(td)
    unified_raw.sort(
        key=lambda t: (-int(t["overall_index"]), -int(t["score"]), -(int(t["flags_captured"]) + int(t["vulns_patched"])), int(t["id"]))
    )
    unified_leaderboard = []
    for idx, t in enumerate(unified_raw, 1):
        t["rank"] = idx
        unified_leaderboard.append(t)

    # Scenario 1/2/3 accurate flag counts
    scenario_flag_counts: dict[str, dict[str, Any]] = {}
    for sc in scenarios:
        sc_id = int(sc["id"])
        row_cnt = conn.execute(
            """SELECT COUNT(DISTINCT sub.mission_id) AS captured_flags,
                      COUNT(sub.id) AS total_submissions
               FROM submissions sub
               JOIN teams t ON t.id = sub.team_id
               JOIN missions m ON m.id = sub.mission_id
               WHERE t.scenario_id = ?
                 AND t.side = 'red'
                 AND sub.is_correct = 1
                 AND m.is_active = 1
                 AND m.target_name != 'juiceshop_auto'
                 AND (m.scenario_id IS NULL OR m.scenario_id = t.scenario_id)""",
            (sc_id,),
        ).fetchone()
        scenario_flag_counts[str(sc_id)] = {
            "scenario_id": sc_id,
            "slug": sc["slug"],
            "name": sc["name"],
            "captured_flags": int(row_cnt["captured_flags"]) if row_cnt else 0,
            "total_flags": active_missions_by_sc.get(sc_id, 0),
            "total_submissions": int(row_cnt["total_submissions"]) if row_cnt else 0,
            "finished_users": finished_by_scenario.get(sc_id, 0),
        }

    special_help_log = [
        dict(r)
        for r in conn.execute(
            """SELECT h.id, h.cost, h.unlocked_at, u.username, t.name AS team_name, m.title AS mission_title
               FROM hint_unlocks h
               JOIN users u ON u.id = h.unlocked_by
               JOIN teams t ON t.id = h.team_id
               JOIN missions m ON m.id = h.mission_id
               ORDER BY h.unlocked_at DESC, h.id DESC
               LIMIT 100"""
        ).fetchall()
    ]

    # Purple Team Unified Standings (Scenario 1=Alpha, Scenario 2=Bravo, Scenario 3=Charlie)
    # Aggregates existing Red + Blue teams per scenario without altering VPN/ACL or team isolation.
    purple_names = {
        "scenario-1": "Purple Team Alpha",
        "scenario-2": "Purple Team Bravo",
        "scenario-3": "Purple Team Charlie",
    }
    match_row = conn.execute("SELECT id FROM matches ORDER BY id DESC LIMIT 1").fetchone()
    active_match_id = int(match_row["id"]) if match_row else 1

    red_by_sc = {int(t["scenario_id"]): t for t in red_leaderboard if t.get("scenario_id") is not None}
    blue_by_sc = {int(t["scenario_id"]): t for t in blue_leaderboard if t.get("scenario_id") is not None}

    fb_by_sc: dict[int, int] = {}
    for r in conn.execute(
        """SELECT t.scenario_id, COUNT(sub.id) AS fb_cnt
           FROM submissions sub
           JOIN teams t ON t.id = sub.team_id
           WHERE sub.is_correct = 1 AND sub.is_first_blood = 1 AND t.scenario_id IS NOT NULL
           GROUP BY t.scenario_id"""
    ).fetchall():
        fb_by_sc[int(r["scenario_id"])] = int(r["fb_cnt"] or 0)

    soc_by_sc: dict[int, dict[str, int]] = {}
    for r in conn.execute(
        """SELECT scenario_id,
                  SUM(CASE WHEN status = 'APPROVED' THEN 1 ELSE 0 END) AS verified_cnt,
                  SUM(CASE WHEN status IN ('PENDING', 'AWAITING_TEAM_APPROVAL') THEN 1 ELSE 0 END) AS pending_cnt
           FROM soc_reports
           GROUP BY scenario_id"""
    ).fetchall():
        soc_by_sc[int(r["scenario_id"])] = {
            "verified": int(r["verified_cnt"] or 0),
            "pending": int(r["pending_cnt"] or 0),
        }

    assess_by_sc: dict[int, dict[str, Any]] = {}
    try:
        for r in conn.execute(
            """SELECT scenario_id, report_score, presentation_score, qa_score,
                      instructor_notes, is_finalized, updated_by, updated_at
               FROM final_assessments
               WHERE match_id = ?""",
            (active_match_id,),
        ).fetchall():
            assess_by_sc[int(r["scenario_id"])] = dict(r)
    except Exception:
        assess_by_sc = {}

    sc_rows = conn.execute("SELECT id, slug, name FROM scenarios ORDER BY id ASC").fetchall()
    purple_leaderboard: list[dict[str, Any]] = []
    for sc in sc_rows:
        sc_id = int(sc["id"])
        slug = str(sc["slug"] or f"scenario-{sc_id}")
        rt = red_by_sc.get(sc_id)
        bt = blue_by_sc.get(sc_id)
        red_pts = int(rt["score"]) if rt else 0
        blue_pts = int(bt["score"]) if bt else 0
        comp_score = red_pts + blue_pts
        sc_flags = scenario_flag_counts.get(str(sc_id), {})
        a_row = assess_by_sc.get(sc_id, {})
        rep_s = round(float(a_row.get("report_score", 0.0) or 0.0), 2)
        pres_s = round(float(a_row.get("presentation_score", 0.0) or 0.0), 2)
        qa_s = round(float(a_row.get("qa_score", 0.0) or 0.0), 2)
        assess_total = round(rep_s + pres_s + qa_s, 2)
        purple_leaderboard.append(
            {
                "scenario_id": sc_id,
                "slug": slug,
                "scenario_name": sc["name"],
                "purple_name": purple_names.get(slug, f"Purple Team ({sc['name']})"),
                "red_team_name": rt["name"] if rt else "Unassigned",
                "blue_team_name": bt["name"] if bt else "Unassigned",
                "red_score": red_pts,
                "blue_score": blue_pts,
                "competition_score": comp_score,
                "flags_captured": int(sc_flags.get("captured_flags", 0)),
                "total_flags": int(sc_flags.get("total_flags", 4)),
                "first_bloods": fb_by_sc.get(sc_id, 0),
                "verified_remediations": soc_by_sc.get(sc_id, {}).get("verified", 0),
                "pending_reviews": soc_by_sc.get(sc_id, {}).get("pending", 0),
                "report_score": rep_s,
                "presentation_score": pres_s,
                "qa_score": qa_s,
                "assessment_total": assess_total,
                "instructor_notes": a_row.get("instructor_notes", ""),
                "is_finalized": bool(a_row.get("is_finalized", 0)),
                "updated_by": a_row.get("updated_by", ""),
                "updated_at": a_row.get("updated_at", ""),
            }
        )

    max_comp = max((p["competition_score"] for p in purple_leaderboard), default=0)
    for p in purple_leaderboard:
        norm_comp = round((p["competition_score"] / max_comp) * 100.0, 2) if max_comp > 0 else 0.0
        p["normalized_competition"] = norm_comp
        p["final_score"] = round((norm_comp * 0.4) + (p["assessment_total"] * 0.6), 2)

    purple_leaderboard.sort(
        key=lambda x: (-x["competition_score"], -x["final_score"], x["scenario_id"])
    )
    for idx, p in enumerate(purple_leaderboard, start=1):
        p["rank"] = idx

    arena_champ = max(purple_leaderboard, key=lambda x: x["competition_score"], default=None)
    if arena_champ and arena_champ["competition_score"] <= 0:
        arena_champ = None
    best_analysis = max(purple_leaderboard, key=lambda x: x["assessment_total"], default=None)
    if best_analysis and best_analysis["assessment_total"] <= 0:
        best_analysis = None
    best_purple = max(purple_leaderboard, key=lambda x: x["final_score"], default=None)
    if best_purple and best_purple["final_score"] <= 0:
        best_purple = None

    purple_awards = {
        "arena_champion": arena_champ,
        "best_security_analysis": best_analysis,
        "best_purple_team": best_purple,
    }

    return {
        "leaderboard": teams,
        "red_leaderboard": red_leaderboard,
        "blue_leaderboard": blue_leaderboard,
        "unified_leaderboard": unified_leaderboard,
        "purple_leaderboard": purple_leaderboard,
        "purple_awards": purple_awards,
        "best_red": red_leaderboard[0] if red_leaderboard else None,
        "best_blue": blue_leaderboard[0] if blue_leaderboard else None,
        "best_overall": unified_leaderboard[0] if unified_leaderboard else None,
        "scenario_flag_counts": scenario_flag_counts,
        "finished_red_users": finished_red_users,
        "special_help_log": special_help_log,
    }


# ---------------------------------------------------------------------------
# Health & Caddy forward_auth Gatekeeper (Problem #54)
# ---------------------------------------------------------------------------
@app.get("/health")
async def health():
    def _chk():
        conn = get_conn()
        try:
            conn.execute("SELECT 1")
            return {"status": "ok", "time_utc": utc_now()}
        finally:
            conn.close()
    return await asyncio.to_thread(_chk)


def _unquote_stable(val: str, max_passes: int = 6) -> str:
    cur = val
    for _ in range(max_passes):
        nxt = urllib.parse.unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def _extract_logql_selectors(expr: str) -> list[str] | None:
    """Extract all top-level LogQL `{...}` stream selector bodies, skipping quoted strings and `{{...}}` templates."""
    selectors: list[str] = []
    i = 0
    n = len(expr)
    while i < n:
        ch = expr[i]
        if ch in ('"', "'", "`"):
            q = ch
            i += 1
            while i < n:
                if expr[i] == "\\" and q != "`":
                    i += 2
                    continue
                if expr[i] == q:
                    i += 1
                    break
                i += 1
            continue
        if expr[i : i + 2] == "{{":
            end_tpl = expr.find("}}", i + 2)
            if end_tpl == -1:
                return None
            i = end_tpl + 2
            continue
        if ch == "{":
            start = i + 1
            i += 1
            in_q: str | None = None
            depth = 1
            while i < n and depth > 0:
                c = expr[i]
                if in_q:
                    if c == "\\" and in_q != "`":
                        i += 2
                        continue
                    if c == in_q:
                        in_q = None
                    i += 1
                    continue
                if c in ('"', "'", "`"):
                    in_q = c
                elif c == "{":
                    depth += 1
                elif c == "}":
                    depth -= 1
                    if depth == 0:
                        selectors.append(expr[start:i])
                        i += 1
                        break
                i += 1
            if depth != 0:
                return None
            continue
        i += 1
    return selectors


_LOGQL_MATCHER_RE = re.compile(
    r"""^\s*([A-Za-z_][A-Za-z0-9_]*)\s*(=~|!~|=|!=)\s*(?:"((?:\\.|[^"\\])*)"|`([^`]*)`|'((?:\\.|[^'\\])*)')\s*$"""
)
_REGEX_META_RE = re.compile(r"[.*+?\[\]()|^$\\]")


def _split_logql_matchers(body: str) -> list[str] | None:
    parts: list[str] = []
    cur: list[str] = []
    in_q: str | None = None
    i = 0
    n = len(body)
    while i < n:
        c = body[i]
        if in_q:
            cur.append(c)
            if c == "\\" and in_q != "`" and i + 1 < n:
                i += 1
                cur.append(body[i])
            elif c == in_q:
                in_q = None
            i += 1
            continue
        if c in ('"', "'", "`"):
            in_q = c
            cur.append(c)
        elif c == ",":
            tok = "".join(cur).strip()
            if tok:
                parts.append(tok)
            cur = []
        else:
            cur.append(c)
        i += 1
    if in_q is not None:
        return None
    tail = "".join(cur).strip()
    if tail:
        parts.append(tail)
    return parts


def _validate_logql_expr(expr: str, scenario_slug: str) -> bool:
    if not isinstance(expr, str) or not expr.strip():
        return False
    low = expr.lower()
    if "$scenario" in low or "${scenario}" in low:
        return False
    if any(s != scenario_slug for s in re.findall(r"scenario-\d+", low)):
        return False
    selectors = _extract_logql_selectors(expr)
    if not selectors:
        return False
    for sel in selectors:
        if "`" in sel or "\\x" in sel.lower() or "\\u" in sel.lower():
            return False
        matchers = _split_logql_matchers(sel)
        if not matchers:
            return False
        has_scenario = False
        for m in matchers:
            parsed = _LOGQL_MATCHER_RE.match(m)
            if not parsed:
                return False
            label, op = parsed.group(1), parsed.group(2)
            raw_val = next((g for g in (parsed.group(3), parsed.group(4), parsed.group(5)) if g is not None), "")
            if label == "scenario":
                has_scenario = True
                if op not in ("=", "=~"):
                    return False
                if _REGEX_META_RE.search(raw_val):
                    return False
                if raw_val != scenario_slug:
                    return False
        if not has_scenario:
            return False
    return True


def _validate_siem_payload_obj(obj: Any, scenario_slug: str) -> bool:
    if not isinstance(obj, dict):
        return False
    def _validate_adhoc_filter_list(filters: Any) -> bool:
        if isinstance(filters, dict):
            filters = [filters]
        if not isinstance(filters, list):
            return False
        for f in filters:
            if isinstance(f, dict) and str(f.get("key", "")).strip().lower() == "scenario":
                if f.get("operator") not in ("=", "=~") or f.get("value") != scenario_slug:
                    return False
        return True

    # Reject template variable overrides targeting scenario
    scoped_vars = obj.get("scopedVars")
    if isinstance(scoped_vars, dict):
        for k, v in scoped_vars.items():
            if str(k).strip().lower() == "scenario":
                val = v.get("value") if isinstance(v, dict) else v
                if val != scenario_slug:
                    return False
    adhoc = obj.get("adhocFilters")
    if adhoc is not None and not _validate_adhoc_filter_list(adhoc):
        return False

    queries = obj.get("queries")
    if not isinstance(queries, list) or len(queries) == 0:
        return False

    def _walk_query_fields(node: Any) -> bool:
        if isinstance(node, dict):
            for k, v in node.items():
                kl = str(k).strip().lower()
                if kl in ("expr", "query", "logql", "rawquery", "rawsql"):
                    if not isinstance(v, str) or not _validate_logql_expr(v, scenario_slug):
                        return False
                elif kl == "scopedvars" and isinstance(v, dict):
                    for svk, svv in v.items():
                        if str(svk).strip().lower() == "scenario":
                            val = svv.get("value") if isinstance(svv, dict) else svv
                            if val != scenario_slug:
                                return False
                elif kl == "adhocfilters" and v is not None:
                    if not _validate_adhoc_filter_list(v):
                        return False
                elif isinstance(v, (dict, list)):
                    if not _walk_query_fields(v):
                        return False
        elif isinstance(node, list):
            for item in node:
                if not _walk_query_fields(item):
                    return False
        return True

    for q in queries:
        if not isinstance(q, dict):
            return False
        has_expr_key = any(k in q for k in ("expr", "query", "logql", "rawQuery", "rawSql"))
        if not has_expr_key:
            return False
        if not _walk_query_fields(q):
            return False
    return True


def _check_siem_uri_and_query(raw_uri: str, referer: str, scenario_slug: str) -> tuple[bool, str]:
    parsed = urllib.parse.urlparse(raw_uri)
    path_unquoted = _unquote_stable(parsed.path)
    query_unquoted = _unquote_stable(parsed.query).lower()
    uri_unquoted = _unquote_stable(raw_uri).lower()

    has_bad_chars = (
        "\\" in parsed.path
        or "\\" in path_unquoted
        or "\x00" in path_unquoted
        or "\x00" in query_unquoted
        or ".." in parsed.path.split("/")
        or ".." in path_unquoted.split("/")
    )
    path_collapsed = re.sub(r"/+", "/", path_unquoted)
    path_norm = posixpath.normpath(path_collapsed) if path_collapsed else ""
    if path_norm != "/":
        path_norm = path_norm.rstrip("/")
    path_lower = path_norm.lower()
    if ".." in path_norm.split("/"):
        has_bad_chars = True

    qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
    qs_decoded = urllib.parse.parse_qs(_unquote_stable(parsed.query), keep_blank_values=True)
    var_sc_vals = [v for k, v in qs.items() if k.lower() == "var-scenario"]
    var_sc_dec_vals = [v for k, v in qs_decoded.items() if k.lower() == "var-scenario"]

    bad_query_pattern = bool(
        re.search(r"scenario-[\[(.*+?|]", query_unquoted)
        or re.search(r"scenario-[\[(.*+?|]", uri_unquoted)
        or any(s != scenario_slug for s in re.findall(r"scenario-\d+", uri_unquoted))
        or any(s != scenario_slug for s in re.findall(r"scenario-[a-z0-9_-]+", query_unquoted))
    )
    bad_var_scenario = (
        any(vals != [scenario_slug] for vals in var_sc_vals)
        or any(vals != [scenario_slug] for vals in var_sc_dec_vals)
    )
    if has_bad_chars or bad_query_pattern or bad_var_scenario:
        return False, path_lower

    if referer:
        ref_parsed = urllib.parse.urlparse(referer)
        ref_unquoted = _unquote_stable(referer).lower()
        ref_qs = urllib.parse.parse_qs(ref_parsed.query, keep_blank_values=True)
        ref_var = [v for k, v in ref_qs.items() if k.lower() == "var-scenario"]
        if any(vals != [scenario_slug] for vals in ref_var):
            return False, path_lower
        if re.search(r"scenario-[\[(.*+?|]", ref_unquoted):
            return False, path_lower
        if any(s != scenario_slug for s in re.findall(r"scenario-\d+", ref_unquoted)):
            return False, path_lower

    return True, path_lower


@app.get("/api/auth/verify")
async def caddy_forward_auth(request: Request, scope: str = Query("any")):
    user = await get_current_user_async(request)
    if not user:
        accept = request.headers.get("accept", "")
        if "text/html" in accept:
            return RedirectResponse(url="/login", status_code=302)
        return Response(status_code=401, content="Unauthorized")

    role = user["role"]
    side = user["team"]["side"] if user["team"] else None
    scenario_slug = user["team"]["scenario_slug"] if user["team"] and user["team"]["scenario_slug"] else "scenario-1"

    allowed = False
    if role in ("doctor", "admin"):
        allowed = True
    elif scope == "siem" and side == "blue":
        fwd_uri = request.headers.get("x-forwarded-uri", "") or ""
        referer = request.headers.get("referer", "") or ""
        uri_ok, path_lower = _check_siem_uri_and_query(fwd_uri, referer, scenario_slug)
        parsed = urllib.parse.urlparse(fwd_uri)
        qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        qs_decoded = urllib.parse.parse_qs(_unquote_stable(parsed.query), keep_blank_values=True)

        if uri_ok:
            if (
                path_lower.startswith("/siem/public/")
                or path_lower.startswith("/siem/avatar/")
                or path_lower in ("/siem/robots.txt", "/siem/favicon.ico")
            ):
                allowed = True
            elif (
                path_lower == "/siem/d"
                or path_lower.startswith("/siem/d/")
                or path_lower == "/siem/d-solo"
                or path_lower.startswith("/siem/d-solo/")
            ):
                allowed = (
                    qs.get("var-scenario") == [scenario_slug]
                    and qs_decoded.get("var-scenario") == [scenario_slug]
                )
            elif (
                path_lower in ("/siem/api", "/siem/apis")
                or path_lower.startswith("/siem/api/")
                or path_lower.startswith("/siem/apis/")
            ):
                if (
                    path_lower == "/siem/api/datasources"
                    or path_lower.startswith("/siem/api/datasources/")
                    or "/datasources" in path_lower
                ):
                    allowed = False
                else:
                    ref_parsed = urllib.parse.urlparse(referer)
                    ref_qs = urllib.parse.parse_qs(ref_parsed.query, keep_blank_values=True)
                    ref_scenarios = ref_qs.get("var-scenario", [])
                    ref_unquoted = _unquote_stable(referer).lower()
                    ref_bad_pat = bool(re.search(r"scenario-[\[(.*+?|]", ref_unquoted))
                    ref_other = [
                        s for s in re.findall(r"scenario-\d+", ref_unquoted) if s != scenario_slug
                    ] + [
                        s for s in re.findall(r"scenario-[a-z0-9_-]+", _unquote_stable(ref_parsed.query).lower()) if s != scenario_slug
                    ]
                    allowed = (
                        ref_scenarios == [scenario_slug]
                        and not ref_bad_pat
                        and not ref_other
                    )
    elif scope == "terminal_blue" and side == "blue":
        allowed = True
    elif scope == "terminal_red" and side == "red":
        allowed = not bool(user.get("red_completed"))
    elif scope == "any":
        allowed = True

    if not allowed:
        return HTMLResponse(
            content=(
                "<html><body style='background:#07090E;color:#F87171;font-family:sans-serif;padding:48px;text-align:center'>"
                "<h1>403 Forbidden — Access Denied</h1>"
                f"<p>Your role ({side or role}) is not authorized for scope <code>{scope}</code>.</p>"
                "<p><a href='/' style='color:#38BDF8'>Return to CYBER ARENA</a></p>"
                "</body></html>"
            ),
            status_code=403,
        )

    headers = {
        "X-Arena-User": urllib.parse.quote(str(user["username"]), safe="_.-"),
        "X-Arena-Role": side or role,
        "X-Arena-Scenario": scenario_slug,
    }
    return Response(status_code=200, headers=headers)


_HOP_BY_HOP_REQ_HEADERS = {
    "host",
    "connection",
    "content-length",
    "transfer-encoding",
    "keep-alive",
    "upgrade",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "accept-encoding",
}
_HOP_BY_HOP_RESP_HEADERS = {
    "content-encoding",
    "content-length",
    "transfer-encoding",
    "connection",
    "keep-alive",
    "upgrade",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
}


async def _handle_siem_proxy(request: Request) -> Response:
    user = await get_current_user_async(request)
    if not user:
        return JSONResponse({"error": "Authentication required"}, status_code=401)

    role = user["role"]
    team = user["team"]
    side = team["side"] if team else None
    scenario_slug = (team["scenario_slug"] if team and team.get("scenario_slug") else "") or ""

    body_bytes = await request.body()

    if role not in ("doctor", "admin"):
        if not team or side != "blue" or not re.match(r"^scenario-\d+$", scenario_slug):
            return JSONResponse({"error": "SIEM access restricted to assigned Blue Team"}, status_code=403)

        raw_uri = request.url.path + (f"?{request.url.query}" if request.url.query else "")
        referer = request.headers.get("referer", "") or ""
        uri_ok, path_lower = _check_siem_uri_and_query(raw_uri, referer, scenario_slug)
        if not uri_ok:
            return JSONResponse({"error": "SIEM scenario isolation violation"}, status_code=403)

        # Strictly block raw datasource proxy/resources endpoints for students
        if "/datasources" in path_lower or "/datasource" in path_lower:
            return JSONResponse({"error": "SIEM datasource proxy access denied for students"}, status_code=403)

        # Validate query params if present
        qs_dec = urllib.parse.parse_qs(_unquote_stable(request.url.query), keep_blank_values=True)
        for q_key in ("expr", "query", "logql"):
            for q_val in qs_dec.get(q_key, []):
                if not _validate_logql_expr(q_val, scenario_slug):
                    return JSONResponse({"error": "SIEM LogQL scenario isolation violation"}, status_code=403)

        is_query_endpoint = (
            path_lower.startswith("/siem/api/ds/query")
            or path_lower.startswith("/siem/api/tsdb/query")
        )
        if request.method in ("POST", "PUT", "PATCH"):
            try:
                payload = json.loads(body_bytes.decode("utf-8"))
            except Exception:
                return JSONResponse({"error": "Invalid SIEM query payload"}, status_code=403)
            if not _validate_siem_payload_obj(payload, scenario_slug):
                return JSONResponse({"error": "SIEM query must strictly target your assigned scenario"}, status_code=403)
        elif request.method == "GET":
            if is_query_endpoint:
                has_validated_q = any(qs_dec.get(k) for k in ("expr", "query", "logql"))
                if not has_validated_q:
                    return JSONResponse({"error": "SIEM query method/payload rejected"}, status_code=403)
            elif path_lower.startswith("/siem/apis"):
                if any(tok in path_lower for tok in ("loki", "query", "label", "series", "proxy", "resource")):
                    return JSONResponse({"error": "SIEM API resource access denied for students"}, status_code=403)
        else:
            return JSONResponse({"error": "SIEM method not permitted for students"}, status_code=403)

    target_url = f"http://grafana:3000{request.url.path}"
    if request.url.query:
        target_url = f"{target_url}?{request.url.query}"

    fwd_headers: list[tuple[str, str]] = []
    for k, v in request.headers.raw:
        kl = k.decode("latin-1").lower()
        if kl in _HOP_BY_HOP_REQ_HEADERS or kl.startswith("x-arena-"):
            continue
        fwd_headers.append((k.decode("latin-1"), v.decode("latin-1")))
    fwd_headers.append(("X-Arena-User", user["username"]))
    fwd_headers.append(("X-Arena-Role", side or role))
    fwd_headers.append(("X-Arena-Scenario", scenario_slug or "scenario-1"))

    http_client: httpx.AsyncClient = request.app.state.http_client
    try:
        upstream = await http_client.request(
            request.method,
            target_url,
            headers=fwd_headers,
            content=body_bytes if body_bytes else None,
            timeout=15.0,
        )
    except Exception as exc:
        logger.warning("Grafana upstream proxy error: %s", exc)
        return JSONResponse({"error": "SIEM backend temporarily unavailable"}, status_code=502)

    out_resp = Response(content=upstream.content, status_code=upstream.status_code)
    for hk, hv in upstream.headers.multi_items():
        if hk.lower() in _HOP_BY_HOP_RESP_HEADERS:
            continue
        out_resp.headers.append(hk, hv)
    return out_resp


@app.api_route("/siem/api/ds/query", methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"])
@app.api_route("/siem/api/ds/query/{rest:path}", methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"])
@app.api_route("/siem/api/tsdb/query", methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"])
@app.api_route("/siem/api/tsdb/query/{rest:path}", methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"])
@app.api_route("/siem/apis", methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"])
@app.api_route("/siem/apis/{rest:path}", methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"])
@app.api_route("/siem/api/datasources", methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"])
@app.api_route("/siem/api/datasources/{rest:path}", methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"])
async def siem_query_proxy(request: Request):
    return await _handle_siem_proxy(request)


# ---------------------------------------------------------------------------
# Auth Pages (Login / Register / Logout)
# ---------------------------------------------------------------------------
@app.get("/", response_class=HTMLResponse)
async def root(request: Request):
    user = await get_current_user_async(request)
    if not user:
        return RedirectResponse("/login", status_code=302)
    if user["role"] in ("doctor", "admin"):
        return RedirectResponse("/doctor", status_code=302)
    if user["team"]:
        return RedirectResponse("/workspace", status_code=302)
    return RedirectResponse("/lobby", status_code=302)


@app.get("/login", response_class=HTMLResponse)
async def login_page(request: Request, error: str = "", msg: str = ""):
    user = await get_current_user_async(request)
    if user:
        return RedirectResponse("/", status_code=302)
    return templates.TemplateResponse("login.html", {"request": request, "error": error, "msg": msg})


@app.post("/login")
async def login_submit(username: str = Form(""), password: str = Form("")):
    uname = username.strip()
    if not uname or not password:
        return RedirectResponse("/login?error=Username+and+password+required", status_code=303)

    def _do_login():
        conn = get_conn()
        try:
            user = conn.execute("SELECT * FROM users WHERE username = ?", (uname,)).fetchone()
            if not user or user["status"] != "active" or not verify_password(password, user["password_hash"]):
                return None
            user_id = user["id"]
        finally:
            conn.close()
        return execute_write_tx(lambda wconn: create_session(wconn, user_id))

    token = await asyncio.to_thread(_do_login)
    if not token:
        return RedirectResponse("/login?error=Invalid+credentials+or+account+revoked", status_code=303)
    resp = RedirectResponse("/", status_code=303)
    resp.set_cookie(COOKIE_NAME, token, httponly=True, samesite="lax", max_age=SESSION_TTL_HOURS * 3600)
    return resp


@app.post("/register")
async def register_submit(username: str = Form(""), password: str = Form("")):
    uname = username.strip()
    if not USERNAME_RE.fullmatch(uname):
        return RedirectResponse(
            "/login?error=Username+must+be+3-32+English+letters,+numbers,+._-+only+(no+spaces+or+Arabic)",
            status_code=303,
        )
    if len(password) < 4:
        return RedirectResponse("/login?error=Password+must+be+at+least+4+characters", status_code=303)

    pw_hash = await asyncio.to_thread(hash_password, password)

    def _do_register(conn):
        cur = conn.execute(
            "INSERT INTO users (username, password_hash, role, status, vpn_ip, created_at) VALUES (?, ?, 'student', 'active', NULL, ?)",
            (uname, pw_hash, utc_now()),
        )
        user_id = cur.lastrowid
        match = conn.execute("SELECT id FROM matches LIMIT 1").fetchone()
        if match:
            record_event(conn, match["id"], "USER_REGISTERED", uname, "Registered student account (VPN IP assigned on .conf download)")
        return create_session(conn, user_id)

    try:
        token = await asyncio.to_thread(execute_write_tx, _do_register)
        resp = RedirectResponse("/lobby", status_code=303)
        resp.set_cookie(COOKIE_NAME, token, httponly=True, samesite="lax", max_age=SESSION_TTL_HOURS * 3600)
        return resp
    except sqlite3.IntegrityError as exc:
        msg = "Username+already+taken" if "username" in str(exc).lower() else "Registration+conflict,+please+retry"
        return RedirectResponse(f"/login?error={msg}", status_code=303)
    except Exception as exc:
        logger.exception("Registration failed for %s: %s", uname, exc)
        return RedirectResponse("/login?error=Registration+temporarily+unavailable", status_code=303)


@app.get("/logout")
async def logout(request: Request):
    raw_token = request.cookies.get(COOKIE_NAME)
    if raw_token:
        tok_h = _token_hash(raw_token)
        invalidate_user_cache(token_hash=tok_h)
        await asyncio.to_thread(
            execute_write_tx,
            lambda conn: conn.execute("UPDATE sessions SET revoked_at = ? WHERE token_hash = ?", (utc_now(), tok_h)),
        )
    resp = RedirectResponse("/login?msg=Logged+out+cleanly", status_code=303)
    resp.delete_cookie(COOKIE_NAME)
    return resp


# ---------------------------------------------------------------------------
# Team Lobby & Leader Approval (Problems #4, #11, #45)
# ---------------------------------------------------------------------------
@app.get("/lobby", response_class=HTMLResponse)
async def lobby_page(request: Request, error: str = "", msg: str = ""):
    user = await get_current_user_async(request)
    if not user:
        return RedirectResponse("/login", status_code=302)
    if user["role"] in ("doctor", "admin"):
        return RedirectResponse("/doctor", status_code=302)
    if user["team"]:
        return RedirectResponse("/workspace", status_code=302)

    def _load_lobby():
        conn = get_conn()
        try:
            match = get_match_context(conn)
            teams = get_leaderboard_data(conn)
            scenarios = [dict(r) for r in conn.execute("SELECT * FROM scenarios ORDER BY id ASC").fetchall()]
            pending = {
                r["team_id"]: r["status"]
                for r in conn.execute("SELECT team_id, status FROM join_requests WHERE user_id = ?", (user["id"],)).fetchall()
            }
            return match, teams, scenarios, pending
        finally:
            conn.close()

    match, teams, scenarios, pending = await asyncio.to_thread(_load_lobby)
    return templates.TemplateResponse(
        "lobby.html",
        {
            "request": request,
            "user": user,
            "match": match,
            "teams": teams,
            "scenarios": scenarios,
            "pending": pending,
            "error": error,
            "msg": msg,
        },
    )


@app.post("/lobby/create-team")
async def create_team(request: Request, name: str = Form(""), side: str = Form(""), scenario_id: str = Form("")):
    user = await get_current_user_async(request)
    if not user or user["team"]:
        return RedirectResponse("/", status_code=303)
    side = side.lower().strip()
    if side not in ("red", "blue"):
        return RedirectResponse("/lobby?error=Invalid+side", status_code=303)
    tname = name.strip()
    if len(tname) < 2:
        return RedirectResponse("/lobby?error=Team+name+too+short", status_code=303)
    sc_id = _parse_int(scenario_id)
    if sc_id is None:
        return RedirectResponse("/lobby?error=Invalid+scenario", status_code=303)

    def _do_create(conn):
        # Re-check membership inside serialized write transaction
        if conn.execute("SELECT 1 FROM team_members WHERE user_id = ?", (user["id"],)).fetchone():
            return "already_in_team", ""
        match = conn.execute("SELECT id FROM matches LIMIT 1").fetchone()
        sc = conn.execute("SELECT * FROM scenarios WHERE id = ?", (sc_id,)).fetchone()
        if not sc:
            return "invalid_scenario", ""

        slot_col = "red_team_id" if side == "red" else "blue_team_id"
        if sc[slot_col] is not None:
            return "slot_taken", sc["name"]

        cur = conn.execute(
            "INSERT INTO teams (match_id, scenario_id, name, side, leader_id, max_members, status, created_at) VALUES (?, ?, ?, ?, ?, ?, 'active', ?)",
            (match["id"], sc_id, tname, side, user["id"], MAX_TEAM_MEMBERS, utc_now()),
        )
        team_id = cur.lastrowid
        upd = conn.execute(
            f"UPDATE scenarios SET {slot_col} = ? WHERE id = ? AND {slot_col} IS NULL",
            (team_id, sc_id),
        )
        if upd.rowcount != 1:
            raise ValueError(f"slot_taken:{sc['name']}")
        conn.execute("INSERT INTO team_members (user_id, team_id, joined_at) VALUES (?, ?, ?)", (user["id"], team_id, utc_now()))
        record_event(
            conn,
            match["id"],
            "TEAM_CREATED",
            user["username"],
            f"Created {side.upper()} team '{tname}' in {sc['name']}",
            team_name=tname,
            scenario_id=sc_id,
        )
        return "ok", ""

    try:
        status_code_res, sc_name = await asyncio.to_thread(execute_write_tx, _do_create)
        if status_code_res == "already_in_team":
            return RedirectResponse("/workspace", status_code=303)
        if status_code_res == "invalid_scenario":
            return RedirectResponse("/lobby?error=Invalid+scenario", status_code=303)
        if status_code_res == "slot_taken":
            return RedirectResponse(f"/lobby?error={urllib.parse.quote_plus(sc_name)}+already+has+a+{side.upper()}+team.+Pick+another+scenario+or+join+it.", status_code=303)
        invalidate_live_caches(user_id=user["id"])
        return RedirectResponse("/workspace", status_code=303)
    except ValueError as exc:
        if str(exc).startswith("slot_taken:"):
            sc_name = str(exc).split(":", 1)[1]
            return RedirectResponse(f"/lobby?error={urllib.parse.quote_plus(sc_name)}+already+has+a+{side.upper()}+team.", status_code=303)
        return RedirectResponse("/lobby?error=Could+not+create+team", status_code=303)
    except sqlite3.IntegrityError as exc:
        if "teams.name" in str(exc).lower() or "unique" in str(exc).lower():
            return RedirectResponse("/lobby?error=Team+name+already+exists", status_code=303)
        return RedirectResponse("/lobby?error=Team+creation+conflict", status_code=303)


@app.post("/lobby/request-join")
async def request_join(request: Request, team_id: str = Form("")):
    user = await get_current_user_async(request)
    if not user or user["team"]:
        return RedirectResponse("/", status_code=303)
    tid = _parse_int(team_id)
    if tid is None:
        return RedirectResponse("/lobby?error=Invalid+team+selection", status_code=303)

    def _do_join(conn):
        team = conn.execute("SELECT * FROM teams WHERE id = ?", (tid,)).fetchone()
        if not team:
            return "not_found"
        cnt = conn.execute("SELECT COUNT(*) AS c FROM team_members WHERE team_id = ?", (tid,)).fetchone()["c"]
        if cnt >= team["max_members"]:
            return "full"
        conn.execute(
            """INSERT INTO join_requests (user_id, team_id, status, created_at)
               VALUES (?, ?, 'pending', ?)
               ON CONFLICT(user_id, team_id) DO UPDATE SET status='pending'""",
            (user["id"], tid, utc_now()),
        )
        return "ok"

    res = await asyncio.to_thread(execute_write_tx, _do_join)
    if res == "not_found":
        return RedirectResponse("/lobby?error=Team+not+found", status_code=303)
    if res == "full":
        return RedirectResponse("/lobby?error=Team+is+full", status_code=303)
    return RedirectResponse("/lobby?msg=Join+request+sent+to+Team+Leader", status_code=303)


@app.post("/team/review-request")
async def review_join_request(request: Request, request_id: str = Form(""), decision: str = Form("")):
    user = await get_current_user_async(request)
    if not user:
        return RedirectResponse("/login", status_code=303)
    rid = _parse_int(request_id)
    if rid is None:
        return RedirectResponse("/doctor" if user["role"] in ("doctor", "admin") else "/workspace?error=Invalid+request+ID", status_code=303)
    decision = decision.lower().strip()

    def _do_review(conn):
        jr = conn.execute(
            """SELECT jr.*, t.leader_id, t.name AS team_name, t.max_members, t.scenario_id, t.match_id, u.username
               FROM join_requests jr
               JOIN teams t ON t.id = jr.team_id
               JOIN users u ON u.id = jr.user_id
               WHERE jr.id = ?""",
            (rid,),
        ).fetchone()
        if not jr:
            return "not_found"
        is_allowed = (user["role"] in ("doctor", "admin")) or (user["id"] == jr["leader_id"])
        if not is_allowed:
            return "forbidden"

        if decision == "approve":
            # Ensure target user isn't already on another team
            existing_tm = conn.execute("SELECT team_id FROM team_members WHERE user_id = ?", (jr["user_id"],)).fetchone()
            if existing_tm and existing_tm["team_id"] != jr["team_id"]:
                conn.execute("UPDATE join_requests SET status = 'rejected', reviewed_by = ? WHERE id = ?", (user["id"], rid))
                return "already_assigned"
            cnt = conn.execute("SELECT COUNT(*) AS c FROM team_members WHERE team_id = ?", (jr["team_id"],)).fetchone()["c"]
            if cnt >= jr["max_members"]:
                return "full"
            conn.execute("UPDATE join_requests SET status = 'approved', reviewed_by = ? WHERE id = ?", (user["id"], rid))
            conn.execute(
                "INSERT OR IGNORE INTO team_members (user_id, team_id, joined_at) VALUES (?, ?, ?)",
                (jr["user_id"], jr["team_id"], utc_now()),
            )
            record_event(
                conn,
                jr["match_id"],
                "MEMBER_APPROVED",
                user["username"],
                f"Approved {jr['username']} into '{jr['team_name']}'",
                team_name=jr["team_name"],
                scenario_id=jr["scenario_id"],
            )
            return "ok"
        else:
            conn.execute("UPDATE join_requests SET status = 'rejected', reviewed_by = ? WHERE id = ?", (user["id"], rid))
            return "ok"

    res = await asyncio.to_thread(execute_write_tx, _do_review)
    if res == "forbidden":
        raise HTTPException(status_code=403, detail="Only Team Leader or Doctor can review join requests")
    invalidate_live_caches(all_users=True)
    base_dest = "/doctor" if user["role"] in ("doctor", "admin") else "/workspace"
    if res == "full":
        return RedirectResponse(f"{base_dest}?error=Team+is+full", status_code=303)
    if res == "already_assigned":
        return RedirectResponse(f"{base_dest}?error=Student+already+assigned+to+another+team", status_code=303)
    return RedirectResponse(base_dest, status_code=303)


@app.get("/api/lobby/status")
async def lobby_poll_status(request: Request):
    user = await get_current_user_async(request)
    if not user:
        return JSONResponse({"redirect": "/login"})
    if user["team"]:
        return JSONResponse({"redirect": "/workspace"})
    return JSONResponse({"status": "waiting"})


def _build_red_missions_for_user(
    conn: sqlite3.Connection,
    user_id: int,
    team_id: int,
    scenario_id: int | None,
    elapsed_seconds: int = 0,
) -> list[dict[str, Any]]:
    rows = conn.execute(
        """SELECT m.*,
                  EXISTS(SELECT 1 FROM submissions s WHERE s.mission_id = m.id AND s.user_id = ? AND s.is_correct = 1) AS solved_by_me,
                  EXISTS(SELECT 1 FROM submissions s WHERE s.mission_id = m.id AND s.team_id = ? AND s.is_correct = 1) AS team_solved,
                  (SELECT COUNT(*) FROM submissions s WHERE s.mission_id = m.id AND s.is_correct = 1) AS global_solves,
                  EXISTS(SELECT 1 FROM hint_unlocks h WHERE h.mission_id = m.id AND h.unlocked_by = ?) AS hint_unlocked_by_me
           FROM missions m
           WHERE m.is_active = 1
             AND m.target_name != 'juiceshop_auto'
             AND (m.scenario_id IS NULL OR m.scenario_id = ?)
           ORDER BY CASE m.difficulty WHEN 'easy' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, m.id ASC""",
        (user_id, team_id, user_id, scenario_id),
    ).fetchall()
    out: list[dict[str, Any]] = []
    for r in rows:
        m = dict(r)
        base_pts = int(m["points"])
        g_solves = int(m["global_solves"] or 0)
        decay = compute_dynamic_decay_points(base_pts, g_solves, elapsed_seconds)
        m["base_points"] = base_pts
        m["live_points"] = decay["live_points"]
        m["decayed_base"] = decay["decayed_base"]
        m["speed_bonus"] = decay["speed_bonus"]
        m["decay_pct"] = decay["decay_pct"]
        m["global_solves"] = g_solves
        m["solved_by_me"] = bool(m["solved_by_me"])
        m["team_solved"] = bool(m["team_solved"])
        m["hint_unlocked_by_me"] = bool(m["hint_unlocked_by_me"])
        # Backward-compatible keys for existing workspace_red.html
        m["solved"] = m["solved_by_me"]
        m["any_solved"] = g_solves > 0
        m["hint_unlocked"] = m["hint_unlocked_by_me"]
        out.append(m)
    return out


def _get_teammate_progress(
    conn: sqlite3.Connection,
    team_id: int,
    scenario_id: int | None,
    total_missions: int,
) -> list[dict[str, Any]]:
    rows = conn.execute(
        """SELECT u.id AS user_id, u.username, u.red_completed_at,
                  (SELECT COALESCE(SUM(sl.points_delta), 0) FROM score_ledger sl WHERE sl.team_id = tm.team_id AND sl.actor_id = u.id) AS score,
                  (SELECT COUNT(DISTINCT sub.mission_id)
                   FROM submissions sub
                   JOIN missions m ON m.id = sub.mission_id
                   WHERE sub.user_id = u.id
                     AND sub.is_correct = 1
                     AND m.is_active = 1
                     AND m.target_name != 'juiceshop_auto'
                     AND (m.scenario_id IS NULL OR m.scenario_id = ?)) AS flags_solved
           FROM team_members tm
           JOIN users u ON u.id = tm.user_id
           WHERE tm.team_id = ? AND u.status = 'active'
           ORDER BY score DESC, flags_solved DESC, u.id ASC""",
        (scenario_id, team_id),
    ).fetchall()
    out: list[dict[str, Any]] = []
    for r in rows:
        solved = int(r["flags_solved"] or 0)
        completed = bool(r["red_completed_at"]) or (total_missions > 0 and solved >= total_missions)
        out.append(
            {
                "user_id": int(r["user_id"]),
                "username": r["username"],
                "score": int(r["score"] or 0),
                "flags_solved": solved,
                "total_missions": total_missions,
                "completed": completed,
                "completed_at": r["red_completed_at"] or "",
            }
        )
    return out


def _get_active_blue_members(conn: sqlite3.Connection, team_id: int) -> list[dict[str, Any]]:
    return [
        dict(r)
        for r in conn.execute(
            """SELECT u.id, u.username
               FROM team_members tm
               JOIN users u ON u.id = tm.user_id
               WHERE tm.team_id = ? AND u.status = 'active'
               ORDER BY u.id ASC""",
            (team_id,),
        ).fetchall()
    ]


def _get_blue_soc_reports_enriched(conn: sqlite3.Connection, team_id: int, current_user_id: int) -> list[dict[str, Any]]:
    reports = [
        dict(r)
        for r in conn.execute("SELECT * FROM soc_reports WHERE team_id = ? ORDER BY id DESC", (team_id,)).fetchall()
    ]
    if not reports:
        return []
    active_members = _get_active_blue_members(conn, team_id)
    active_ids = {int(m["id"]) for m in active_members}
    active_count = len(active_members)
    report_ids = [int(r["id"]) for r in reports]
    placeholders = ",".join("?" for _ in report_ids)
    approvals_rows = conn.execute(
        f"""SELECT a.report_id, a.user_id, u.username
            FROM soc_report_approvals a
            JOIN users u ON u.id = a.user_id
            WHERE a.report_id IN ({placeholders})
            ORDER BY a.id ASC""",
        tuple(report_ids),
    ).fetchall()
    approvers_by_rep: dict[int, list[tuple[int, str]]] = defaultdict(list)
    for ar in approvals_rows:
        approvers_by_rep[int(ar["report_id"])].append((int(ar["user_id"]), ar["username"]))
    for rep in reports:
        rid = int(rep["id"])
        app_list = approvers_by_rep.get(rid, [])
        active_approvals = [uname for uid, uname in app_list if uid in active_ids]
        rep["approvals_count"] = len(active_approvals)
        rep["active_member_count"] = active_count
        rep["approved_by_me"] = any(uid == current_user_id for uid, _ in app_list)
        rep["approver_usernames"] = active_approvals
    return reports


def _get_blue_remediation_context(
    conn: sqlite3.Connection,
    scenario_id: int | None,
    team_id: int,
    match: dict[str, Any],
) -> list[dict[str, Any]]:
    red_captures: dict[int, str] = {}
    for r in conn.execute(
        """SELECT s.mission_id, MIN(s.submitted_at) AS first_captured_at
           FROM submissions s
           JOIN teams t ON t.id = s.team_id
           WHERE t.scenario_id = ? AND t.side = 'red' AND s.is_correct = 1 AND s.mission_id IS NOT NULL
           GROUP BY s.mission_id""",
        (scenario_id,),
    ).fetchall():
        red_captures[int(r["mission_id"])] = r["first_captured_at"]

    missions = [
        dict(r)
        for r in conn.execute(
            """SELECT * FROM missions
               WHERE is_active = 1 AND target_name != 'juiceshop_auto'
                 AND (scenario_id IS NULL OR scenario_id = ?)
               ORDER BY CASE difficulty WHEN 'easy' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, id ASC""",
            (scenario_id,),
        ).fetchall()
    ]

    k_blue_map: dict[str, int] = {}
    for r in conn.execute(
        """SELECT problem_key, COUNT(DISTINCT team_id) AS k
           FROM soc_reports
           WHERE status = 'APPROVED' AND problem_key != ''
           GROUP BY problem_key"""
    ).fetchall():
        k_blue_map[r["problem_key"]] = int(r["k"])

    team_status_by_pk: dict[str, dict[str, bool]] = defaultdict(lambda: {"approved": False, "pending": False, "awaiting": False})
    for r in conn.execute(
        "SELECT problem_key, status FROM soc_reports WHERE team_id = ? AND problem_key != ''",
        (team_id,),
    ).fetchall():
        pk = r["problem_key"]
        st = r["status"]
        if st == "APPROVED":
            team_status_by_pk[pk]["approved"] = True
        elif st == "PENDING":
            team_status_by_pk[pk]["pending"] = True
        elif st == "AWAITING_TEAM_APPROVAL":
            team_status_by_pk[pk]["awaiting"] = True

    elapsed = int(match.get("elapsed_seconds") or 0)
    problems: list[dict[str, Any]] = []
    for m in missions:
        mid = int(m["id"])
        pk = _problem_key_for_mission(m)
        k_blue = k_blue_map.get(pk, 0)
        basic_calc = compute_blue_remediation_points("basic", k_blue, elapsed)
        adv_calc = compute_blue_remediation_points("advanced", k_blue, elapsed)
        st_info = team_status_by_pk[pk]
        problems.append(
            {
                "mission_id": mid,
                "problem_key": pk,
                "title": m["title"],
                "service": m["service"],
                "mitre_id": m["mitre_id"],
                "unlocked": mid in red_captures,
                "captured_at": red_captures.get(mid, ""),
                "k_blue": k_blue,
                "already_approved": st_info["approved"],
                "has_pending": st_info["pending"],
                "has_awaiting": st_info["awaiting"],
                "tiers": {
                    "basic": {**BLUE_REMEDIATION_TIERS["basic"], **basic_calc},
                    "advanced": {**BLUE_REMEDIATION_TIERS["advanced"], **adv_calc},
                },
            }
        )
    return problems


# ---------------------------------------------------------------------------
# Unified Role Workspace (Blue Team & Red Team), Congrats & Leaderboards
# ---------------------------------------------------------------------------
@app.get("/workspace", response_class=HTMLResponse)
async def workspace_page(request: Request, msg: str = "", error: str = ""):
    user = await get_current_user_async(request)
    if not user:
        return RedirectResponse("/login", status_code=302)
    if user["role"] in ("doctor", "admin"):
        return RedirectResponse("/doctor", status_code=302)
    if not user["team"]:
        return RedirectResponse("/lobby", status_code=302)
    if user["team"]["side"] == "red" and user.get("red_completed"):
        return RedirectResponse("/congrats", status_code=302)

    def _load_ws():
        conn = get_conn()
        try:
            team = user["team"]
            match = get_match_context(conn)
            team_score = get_team_score(conn, team["team_id"])
            my_score_row = conn.execute(
                "SELECT COALESCE(SUM(points_delta), 0) AS pts FROM score_ledger WHERE team_id = ? AND actor_id = ?",
                (team["team_id"], user["id"]),
            ).fetchone()
            my_score = int(my_score_row["pts"]) if my_score_row else 0
            members = [
                dict(r)
                for r in conn.execute(
                    "SELECT u.id, u.username, u.vpn_ip, tm.joined_at FROM team_members tm JOIN users u ON u.id = tm.user_id WHERE tm.team_id = ?",
                    (team["team_id"],),
                ).fetchall()
            ]
            pending_requests = []
            if user["id"] == team["leader_id"]:
                pending_requests = [
                    dict(r)
                    for r in conn.execute(
                        "SELECT jr.id, u.username, jr.created_at FROM join_requests jr JOIN users u ON u.id = jr.user_id WHERE jr.team_id = ? AND jr.status = 'pending'",
                        (team["team_id"],),
                    ).fetchall()
                ]

            services = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM service_checks WHERE scenario_id = ? ORDER BY service_name ASC",
                    (team["scenario_id"],),
                ).fetchall()
            ]
            patches = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM patch_checks WHERE scenario_id = ? ORDER BY vuln_name ASC",
                    (team["scenario_id"],),
                ).fetchall()
            ]
            missions = _build_red_missions_for_user(
                conn, user["id"], team["team_id"], team["scenario_id"], int(match["elapsed_seconds"])
            )
            teammate_progress = (
                _get_teammate_progress(conn, team["team_id"], team["scenario_id"], len(missions))
                if team["side"] == "red"
                else []
            )
            lb_bundle = get_structured_leaderboards(conn)
            soc_reports = []
            remediation_problems = []
            if team["side"] == "blue":
                soc_reports = _get_blue_soc_reports_enriched(conn, team["team_id"], user["id"])
                remediation_problems = _get_blue_remediation_context(conn, team["scenario_id"], team["team_id"], match)
            return (
                team,
                match,
                team_score,
                my_score,
                members,
                pending_requests,
                services,
                patches,
                missions,
                teammate_progress,
                lb_bundle,
                soc_reports,
                remediation_problems,
            )
        finally:
            conn.close()

    (
        team,
        match,
        team_score,
        my_score,
        members,
        pending_requests,
        services,
        patches,
        missions,
        teammate_progress,
        lb_bundle,
        soc_reports,
        remediation_problems,
    ) = await asyncio.to_thread(_load_ws)
    target_ip = SCENARIO_TARGET_IPS.get(team.get("scenario_slug", "scenario-1"), "10.99.1.11")
    total_missions = len(missions)
    solved_count = sum(1 for m in missions if m.get("solved_by_me"))
    approved_problem_keys = {
        (sr.get("problem_key") or f"id_{sr['id']}") for sr in soc_reports if sr.get("status") == "APPROVED"
    }
    blue_target_count = max(3, len(remediation_problems)) if remediation_problems else 3
    mission_completed = (
        (team["side"] == "red" and total_missions > 0 and solved_count >= total_missions)
        or (team["side"] == "blue" and len(approved_problem_keys) >= blue_target_count)
    )
    if team["side"] == "red" and mission_completed:
        return RedirectResponse("/congrats", status_code=302)

    template_name = "workspace_blue.html" if team["side"] == "blue" else "workspace_red.html"
    max_cap = min(int(team.get("max_members") or MAX_TEAM_MEMBERS), MAX_TEAM_MEMBERS)
    return templates.TemplateResponse(
        template_name,
        {
            "request": request,
            "user": user,
            "team": team,
            "match": match,
            "team_score": team_score,
            "my_score": my_score,
            "members": members,
            "team_member_count": len(members),
            "max_members": max_cap,
            "teammate_progress": teammate_progress,
            "user_completed": bool(user.get("red_completed")),
            "pending_requests": pending_requests,
            "services": services,
            "patches": patches,
            "missions": missions,
            "leaderboard": lb_bundle["leaderboard"],
            "red_leaderboard": lb_bundle["red_leaderboard"],
            "blue_leaderboard": lb_bundle["blue_leaderboard"],
            "unified_leaderboard": lb_bundle["unified_leaderboard"],
            "purple_leaderboard": lb_bundle["purple_leaderboard"],
            "purple_awards": lb_bundle["purple_awards"],
            "best_red": lb_bundle["best_red"],
            "best_blue": lb_bundle["best_blue"],
            "best_overall": lb_bundle["best_overall"],
            "soc_reports": soc_reports,
            "remediation_problems": remediation_problems,
            "target_ip": target_ip,
            "mission_completed": mission_completed,
            "solved_count": solved_count,
            "total_missions": total_missions,
            "msg": msg,
            "error": error,
        },
    )


@app.get("/congrats", response_class=HTMLResponse)
async def congrats_page(request: Request):
    user = await get_current_user_async(request)
    if not user:
        return RedirectResponse("/login", status_code=302)
    if user["role"] in ("doctor", "admin"):
        return RedirectResponse("/doctor", status_code=302)
    if not user["team"]:
        return RedirectResponse("/lobby", status_code=302)
    if user["team"]["side"] != "red" or not user.get("red_completed"):
        return RedirectResponse("/workspace", status_code=302)

    def _load_congrats():
        conn = get_conn()
        try:
            team = user["team"]
            match = get_match_context(conn)
            team_score = get_team_score(conn, team["team_id"])
            my_score_row = conn.execute(
                "SELECT COALESCE(SUM(points_delta), 0) AS pts FROM score_ledger WHERE team_id = ? AND actor_id = ?",
                (team["team_id"], user["id"]),
            ).fetchone()
            my_score = int(my_score_row["pts"]) if my_score_row else 0
            missions = _build_red_missions_for_user(
                conn, user["id"], team["team_id"], team["scenario_id"], int(match["elapsed_seconds"])
            )
            solved_count = sum(1 for m in missions if m.get("solved_by_me"))
            teammate_progress = _get_teammate_progress(conn, team["team_id"], team["scenario_id"], len(missions))
            pending_requests = []
            if user["id"] == team["leader_id"]:
                pending_requests = [
                    dict(r)
                    for r in conn.execute(
                        "SELECT jr.id, u.username, jr.created_at FROM join_requests jr JOIN users u ON u.id = jr.user_id WHERE jr.team_id = ? AND jr.status = 'pending'",
                        (team["team_id"],),
                    ).fetchall()
                ]
            return match, team_score, my_score, missions, solved_count, len(missions), teammate_progress, pending_requests
        finally:
            conn.close()

    match, team_score, my_score, missions, solved_count, total_missions, teammate_progress, pending_requests = await asyncio.to_thread(_load_congrats)
    return templates.TemplateResponse(
        "congrats.html",
        {
            "request": request,
            "user": user,
            "team": user["team"],
            "match": match,
            "my_score": my_score,
            "team_score": team_score,
            "missions": missions,
            "solved_count": solved_count,
            "total_missions": total_missions,
            "teammate_progress": teammate_progress,
            "pending_requests": pending_requests,
        },
    )


@app.get("/leaderboards", response_class=HTMLResponse)
async def leaderboards_page(request: Request):
    user = await get_current_user_async(request)
    if not user:
        return RedirectResponse("/login", status_code=302)

    def _load_lb():
        conn = get_conn()
        try:
            match = get_match_context(conn)
            bundle = get_structured_leaderboards(conn)
            return match, bundle
        finally:
            conn.close()

    match, bundle = await asyncio.to_thread(_load_lb)
    return templates.TemplateResponse(
        "leaderboards.html",
        {
            "request": request,
            "user": user,
            "match": match,
            **bundle,
        },
    )


# ---------------------------------------------------------------------------
# Flag Submission (Idempotent + Rate-Limited + First Blood) & Hints Store
# ---------------------------------------------------------------------------
@app.post("/api/submit-flag")
async def submit_flag(
    request: Request,
    flag_text: str = Form(""),
    mission_id: str = Form("0"),
    idempotency_key: str = Form(""),
):
    user = await get_current_user_async(request)
    if not user or not user["team"] or user["team"]["side"] != "red":
        return JSONResponse({"ok": False, "message": "Only Red Team members can submit flags."}, status_code=403)
    if user.get("red_completed"):
        return JSONResponse(
            {
                "ok": False,
                "completed": True,
                "redirect": "/congrats",
                "message": "Exercise completed — flag submissions locked.",
            },
            status_code=403,
        )

    mid = _parse_int(mission_id)
    if mid is None or mid < 0:
        return JSONResponse({"ok": False, "message": "Invalid mission ID."}, status_code=400)

    raw_flag = flag_text.strip()
    if not raw_flag:
        return JSONResponse({"ok": False, "message": "Flag payload cannot be empty."}, status_code=400)

    team = user["team"]
    team_id = team["team_id"]
    uid = int(user["id"])
    submitted_hash = hash_flag(raw_flag)

    def _preflight_check():
        conn = get_conn()
        try:
            u_row = conn.execute("SELECT red_completed_at FROM users WHERE id = ?", (uid,)).fetchone()
            completed_now, _, _ = _get_red_user_completion(conn, uid, team, u_row["red_completed_at"] if u_row else None)
            if completed_now:
                return ("completed", "", False)
            match = conn.execute("SELECT * FROM matches LIMIT 1").fetchone()
            if not match or match["state"] != "RUNNING":
                state = match["state"] if match else "UNKNOWN"
                return ("locked", state, False)
            if mid:
                m_row = conn.execute(
                    "SELECT id FROM missions WHERE id = ? AND is_active = 1 AND target_name != 'juiceshop_auto' AND flag_sha256 = ? AND (scenario_id IS NULL OR scenario_id = ?)",
                    (mid, submitted_hash, team["scenario_id"]),
                ).fetchone()
            else:
                m_row = conn.execute(
                    "SELECT id FROM missions WHERE is_active = 1 AND target_name != 'juiceshop_auto' AND flag_sha256 = ? AND (scenario_id IS NULL OR scenario_id = ?)",
                    (submitted_hash, team["scenario_id"]),
                ).fetchone()
            if m_row:
                already = conn.execute(
                    "SELECT id FROM submissions WHERE user_id = ? AND mission_id = ? AND is_correct = 1",
                    (uid, m_row["id"]),
                ).fetchone()
                if already:
                    return ("duplicate", "", True)
            return ("proceed", "", False)
        finally:
            conn.close()

    pre_status, pre_state, _ = await asyncio.to_thread(_preflight_check)
    if pre_status == "completed":
        invalidate_user_cache(user_id=uid)
        return JSONResponse(
            {"ok": False, "completed": True, "redirect": "/congrats", "message": "Exercise completed — flag submissions locked."},
            status_code=403,
        )
    if pre_status == "locked":
        return JSONResponse({"ok": False, "message": f"Match is currently {pre_state} — submissions locked."}, status_code=400)
    if pre_status == "duplicate":
        return JSONResponse({"ok": True, "duplicate": True, "message": "You have already submitted this flag."})

    # Rate limit ONLY genuine brute-force/invalid attempts under RUNNING match: max 5 wrong attempts per 60s per user
    now = time.monotonic()
    _flag_rate_buckets[uid] = [t for t in _flag_rate_buckets[uid] if now - t < 60.0]
    if len(_flag_rate_buckets[uid]) >= 5:
        return JSONResponse({"ok": False, "message": "Rate limit exceeded (max 5 attempts/min). Wait a moment."}, status_code=429)

    def _do_submit(conn):
        u_row = conn.execute("SELECT red_completed_at FROM users WHERE id = ?", (uid,)).fetchone()
        if u_row and u_row["red_completed_at"]:
            return {"status": "completed"}

        match_ctx = get_match_context(conn)
        if not match_ctx or match_ctx["state"] != "RUNNING":
            return {"status": "locked", "state": match_ctx["state"] if match_ctx else "UNKNOWN"}

        if mid:
            mission = conn.execute(
                "SELECT * FROM missions WHERE id = ? AND is_active = 1 AND flag_sha256 = ? AND (scenario_id IS NULL OR scenario_id = ?)",
                (mid, submitted_hash, team["scenario_id"]),
            ).fetchone()
        else:
            mission = conn.execute(
                "SELECT * FROM missions WHERE is_active = 1 AND target_name != 'juiceshop_auto' AND flag_sha256 = ? AND (scenario_id IS NULL OR scenario_id = ?)",
                (submitted_hash, team["scenario_id"]),
            ).fetchone()

        if not mission:
            conn.execute(
                """INSERT OR IGNORE INTO submissions (match_id, team_id, user_id, mission_id, idempotency_key, is_correct, points_awarded, submitted_at)
                   VALUES (?, ?, ?, NULL, ?, 0, 0, ?)""",
                (match_ctx["id"], team_id, uid, f"wrong:{secrets.token_hex(8)}", utc_now()),
            )
            if mid:
                mid_row = conn.execute(
                    "SELECT scenario_id FROM missions WHERE id = ? AND is_active = 1",
                    (mid,),
                ).fetchone()
                if not mid_row or (mid_row["scenario_id"] is not None and mid_row["scenario_id"] != team["scenario_id"]):
                    return {"status": "mission_not_found"}
            return {"status": "invalid"}

        raw_idem = idempotency_key.strip()
        idem_key = f"u{uid}:m{mission['id']}:{raw_idem}" if raw_idem else f"sub:{match_ctx['id']}:{uid}:{mission['id']}"

        already = conn.execute(
            "SELECT id FROM submissions WHERE user_id = ? AND mission_id = ? AND is_correct = 1",
            (uid, mission["id"]),
        ).fetchone()
        if already:
            return {"status": "duplicate"}

        idem_exists = conn.execute(
            "SELECT id FROM submissions WHERE idempotency_key = ?",
            (idem_key,),
        ).fetchone()
        if idem_exists:
            return {"status": "duplicate"}

        team_row = conn.execute("SELECT max_members FROM teams WHERE id = ?", (team_id,)).fetchone()
        team_cap = min(int(team_row["max_members"]) if team_row else MAX_TEAM_MEMBERS, MAX_TEAM_MEMBERS)
        team_solves = int(
            conn.execute(
                "SELECT COUNT(DISTINCT user_id) AS c FROM submissions WHERE team_id = ? AND mission_id = ? AND is_correct = 1",
                (team_id, mission["id"]),
            ).fetchone()["c"]
        )
        if team_solves >= team_cap:
            return {"status": "team_cap", "cap": team_cap}

        prior_solves = int(
            conn.execute(
                "SELECT COUNT(*) AS c FROM submissions WHERE mission_id = ? AND is_correct = 1",
                (mission["id"],),
            ).fetchone()["c"]
        )
        first_blood = prior_solves == 0
        elapsed_sec = int(match_ctx.get("elapsed_seconds") or 0)
        base_pts = int(mission["points"])
        decay = compute_dynamic_decay_points(base_pts, prior_solves, elapsed_sec)
        total_pts = decay["total_points"]

        ledger_key = f"flag:{match_ctx['id']}:{team_id}:{uid}:{mission['id']}"
        added = add_ledger_entry(
            conn,
            match_id=match_ctx["id"],
            scenario_id=team["scenario_id"],
            team_id=team_id,
            actor_id=uid,
            event_type="FLAG_FIRST_BLOOD" if first_blood else "FLAG_CAPTURE",
            points_delta=total_pts,
            idempotency_key=ledger_key,
            reference_id=str(mission["id"]),
            evidence=f"Mission '{mission['title']}' ({mission['mitre_id']})",
        )
        if not added:
            return {"status": "duplicate"}

        conn.execute(
            """INSERT INTO submissions
               (match_id, team_id, user_id, mission_id, idempotency_key, is_correct, is_first_blood, points_awarded, submitted_at)
               VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?)""",
            (match_ctx["id"], team_id, uid, mission["id"], idem_key, 1 if first_blood else 0, total_pts, utc_now()),
        )
        fb_tag = " [FIRST BLOOD +50]" if first_blood else ""
        solve_elapsed = format_elapsed(match_ctx["started_at"])
        record_event(
            conn,
            match_ctx["id"],
            "FLAG_CAPTURE",
            user["username"],
            f"Captured '{mission['title']}' in {solve_elapsed} (+{total_pts} pts){fb_tag}",
            team_name=team["team_name"],
            scenario_id=team["scenario_id"],
            framework_tag=f"MITRE {mission['mitre_id']}",
        )

        completed, solved_cnt, total_m = _get_red_user_completion(conn, uid, team, None)
        just_completed = False
        if completed:
            conn.execute(
                "UPDATE users SET red_completed_at = COALESCE(red_completed_at, ?) WHERE id = ?",
                (utc_now(), uid),
            )
            record_event(
                conn,
                match_ctx["id"],
                "USER_COMPLETED",
                user["username"],
                f"Completed all {total_m} flags! WireGuard & AttackBox locked.",
                team_name=team["team_name"],
                scenario_id=team["scenario_id"],
            )
            just_completed = True

        my_score_row = conn.execute(
            "SELECT COALESCE(SUM(points_delta), 0) AS pts FROM score_ledger WHERE team_id = ? AND actor_id = ?",
            (team_id, uid),
        ).fetchone()
        my_score = int(my_score_row["pts"]) if my_score_row else 0
        team_score = get_team_score(conn, team_id)
        next_decay = compute_dynamic_decay_points(base_pts, prior_solves + 1, elapsed_sec)

        return {
            "status": "ok",
            "first_blood": first_blood,
            "total_pts": total_pts,
            "decayed_base": decay["decayed_base"],
            "speed_bonus": decay["speed_bonus"],
            "fb_bonus": decay["fb_bonus"],
            "base_points": base_pts,
            "live_points": next_decay["live_points"],
            "decay_pct": next_decay["decay_pct"],
            "global_solves": prior_solves + 1,
            "my_score": my_score,
            "team_score": team_score,
            "solved_count": solved_cnt,
            "total_missions": total_m,
            "just_completed": just_completed,
            "fb_tag": fb_tag,
            "mission_title": mission["title"],
            "mission_service": mission["service"],
        }

    res = await asyncio.to_thread(execute_write_tx, _do_submit)
    st = res["status"]
    if st == "completed":
        invalidate_user_cache(user_id=uid)
        return JSONResponse(
            {"ok": False, "completed": True, "redirect": "/congrats", "message": "Exercise completed — flag submissions locked."},
            status_code=403,
        )
    if st == "locked":
        return JSONResponse({"ok": False, "message": f"Match is currently {res['state']} — submissions locked."}, status_code=400)
    if st == "mission_not_found":
        _flag_rate_buckets[uid].append(time.monotonic())
        return JSONResponse({"ok": False, "message": "Mission not found for your scenario."}, status_code=404)
    if st == "invalid":
        _flag_rate_buckets[uid].append(time.monotonic())
        remaining_attempts = max(0, 5 - len(_flag_rate_buckets[uid]))
        return JSONResponse({"ok": False, "message": f"Invalid flag. ({remaining_attempts}/5 attempts left this minute)"})
    if st == "duplicate":
        return JSONResponse({"ok": True, "duplicate": True, "message": "You have already submitted this flag."})
    if st == "team_cap":
        return JSONResponse({"ok": False, "message": f"Squad submission cap ({res['cap']}) reached for this flag."}, status_code=403)

    invalidate_live_caches(user_id=uid)
    if res["just_completed"]:
        await _set_wg_peer_enabled(f"{team['side']}-{user['username']}", False)

    await ship_telemetry(
        {
            "scenario": team["scenario_slug"] or "scenario-1",
            "service": res["mission_service"],
            "level": "ALERT",
            "attacker_ip": user["vpn_ip"] or "red-team",
            "message": f"[FLAG CAPTURED] {team['team_name']} ({user['username']}) solved '{res['mission_title']}' (+{res['total_pts']} pts){res['fb_tag']}",
        }
    )
    return JSONResponse(
        {
            "ok": True,
            "first_blood": res["first_blood"],
            "points": res["total_pts"],
            "decayed_base": res["decayed_base"],
            "speed_bonus": res["speed_bonus"],
            "first_blood_bonus": res["fb_bonus"],
            "base_points": res["base_points"],
            "live_points": res["live_points"],
            "decay_pct": res["decay_pct"],
            "global_solves": res["global_solves"],
            "my_score": res["my_score"],
            "team_score": res["team_score"],
            "solved_count": res["solved_count"],
            "total_missions": res["total_missions"],
            "user_completed": res["just_completed"],
            "redirect": "/congrats" if res["just_completed"] else None,
            "message": f"{'FIRST BLOOD! ' if res['first_blood'] else ''}Flag accepted! +{res['total_pts']} pts added to {user['username']} & {team['team_name']}.",
        }
    )


@app.post("/api/unlock-hint")
async def unlock_hint(request: Request, mission_id: str = Form("")):
    wants_json = "application/json" in (request.headers.get("accept", "") or "").lower()
    user = await get_current_user_async(request)
    if not user or not user["team"] or user["team"]["side"] != "red":
        if wants_json:
            return JSONResponse({"ok": False, "message": "Only Red Team members can unlock hints."}, status_code=403)
        return RedirectResponse("/", status_code=303)
    if user.get("red_completed"):
        return JSONResponse({"ok": False, "completed": True, "message": "Exercise completed — hints locked."}, status_code=403)

    mid = _parse_int(mission_id)
    if mid is None or mid <= 0:
        if wants_json:
            return JSONResponse({"ok": False, "message": "Invalid mission ID."}, status_code=400)
        return RedirectResponse("/workspace?error=Invalid+mission", status_code=303)
    team = user["team"]
    uid = int(user["id"])

    def _do_hint(conn):
        u_row = conn.execute("SELECT red_completed_at FROM users WHERE id = ?", (uid,)).fetchone()
        if u_row and u_row["red_completed_at"]:
            return {"status": "completed"}
        match = conn.execute("SELECT id, state FROM matches LIMIT 1").fetchone()
        if not match or match["state"] != "RUNNING":
            return {"status": "locked", "state": match["state"] if match else "DRAFT"}
        mission = conn.execute(
            "SELECT * FROM missions WHERE id = ? AND is_active = 1 AND (scenario_id IS NULL OR scenario_id = ?)",
            (mid, team["scenario_id"]),
        ).fetchone()
        if not mission:
            return {"status": "not_found"}

        already = conn.execute(
            "SELECT 1 FROM hint_unlocks WHERE unlocked_by = ? AND mission_id = ?",
            (uid, mid),
        ).fetchone()
        cost = int(mission["hint_cost"])
        if not already:
            ledger_key = f"hint:{match['id']}:{team['team_id']}:{uid}:{mid}"
            added = True
            if cost > 0:
                added = add_ledger_entry(
                    conn,
                    match_id=match["id"],
                    scenario_id=team["scenario_id"],
                    team_id=team["team_id"],
                    actor_id=uid,
                    event_type="HINT_UNLOCK",
                    points_delta=-cost,
                    idempotency_key=ledger_key,
                    reference_id=str(mid),
                    evidence=f"Unlocked hint for '{mission['title']}'",
                )
            if added:
                conn.execute(
                    "INSERT OR IGNORE INTO hint_unlocks (team_id, mission_id, unlocked_by, cost, unlocked_at) VALUES (?, ?, ?, ?, ?)",
                    (team["team_id"], mid, uid, cost, utc_now()),
                )
                record_event(
                    conn,
                    match["id"],
                    "SPECIAL_HELP" if cost >= 70 else "HINT_UNLOCK",
                    user["username"],
                    f"Unlocked {'Special Help' if cost >= 70 else 'hint'} for '{mission['title']}' (-{cost} pts)",
                    team_name=team["team_name"],
                    scenario_id=team["scenario_id"],
                )
        my_score_row = conn.execute(
            "SELECT COALESCE(SUM(points_delta), 0) AS pts FROM score_ledger WHERE team_id = ? AND actor_id = ?",
            (team["team_id"], uid),
        ).fetchone()
        my_score = int(my_score_row["pts"]) if my_score_row else 0
        team_score = get_team_score(conn, team["team_id"])
        return {
            "status": "ok",
            "already_unlocked": bool(already),
            "hint_text": mission["hint_text"],
            "cost": cost,
            "my_score": my_score,
            "team_score": team_score,
        }

    res = await asyncio.to_thread(execute_write_tx, _do_hint)
    if res["status"] == "locked":
        msg_l = f"Match is currently {res['state']} — hints are only available while RUNNING."
        if wants_json:
            return JSONResponse({"ok": False, "message": msg_l}, status_code=400)
        return RedirectResponse(f"/workspace?error={urllib.parse.quote_plus(msg_l)}", status_code=303)
    if res["status"] == "completed":
        invalidate_user_cache(user_id=uid)
        return JSONResponse({"ok": False, "completed": True, "message": "Exercise completed — hints locked."}, status_code=403)
    if res["status"] == "not_found":
        if wants_json:
            return JSONResponse({"ok": False, "message": "Mission not found."}, status_code=404)
        return RedirectResponse("/workspace?error=Mission+not+found", status_code=303)

    invalidate_live_caches(user_id=uid)
    if wants_json:
        return JSONResponse(
            {
                "ok": True,
                "already_unlocked": res["already_unlocked"],
                "hint_text": res["hint_text"],
                "cost": res["cost"],
                "my_score": res["my_score"],
                "team_score": res["team_score"],
            }
        )
    return RedirectResponse("/workspace?msg=Hint+unlocked", status_code=303)


# ---------------------------------------------------------------------------
# WireGuard Per-User Config Download & Blue Emergency Firewall Reset
# ---------------------------------------------------------------------------
async def _wg_login(client: httpx.AsyncClient) -> bool:
    wg_pass = os.getenv("WG_PASSWORD", "CyberArenaWG2026!")
    s_resp = await client.post("/api/session", json={"password": wg_pass})
    return s_resp.status_code in (200, 204)


WG_EASY_URL = os.getenv("WG_EASY_URL", "http://10.98.0.250:51821")


async def _set_wg_peer_enabled(peer_name: str, enabled: bool) -> bool:
    async with _wg_lock:
        try:
            async with httpx.AsyncClient(base_url=WG_EASY_URL, timeout=8.0) as client:
                if not await _wg_login(client):
                    return False
                c_resp = await client.get("/api/wireguard/client")
                if c_resp.status_code != 200:
                    return False
                peers = c_resp.json()
                peer = next((p for p in peers if p.get("name") == peer_name), None)
                if not peer or not peer.get("id"):
                    return True  # clean no-op if user never created a WG peer
                action = "enable" if enabled else "disable"
                resp = await client.post(f"/api/wireguard/client/{peer['id']}/{action}")
                return resp.status_code in (200, 204)
        except Exception as exc:
            logger.warning("wg-easy %s for %s skipped/failed: %s", "enable" if enabled else "disable", peer_name, exc)
            return False


async def _enable_all_wg_peers() -> int:
    enabled_count = 0
    async with _wg_lock:
        try:
            async with httpx.AsyncClient(base_url=WG_EASY_URL, timeout=8.0) as client:
                if not await _wg_login(client):
                    return 0
                c_resp = await client.get("/api/wireguard/client")
                if c_resp.status_code != 200:
                    return 0
                for p in c_resp.json():
                    if p.get("enabled") is False and p.get("id"):
                        resp = await client.post(f"/api/wireguard/client/{p['id']}/enable")
                        if resp.status_code in (200, 204):
                            enabled_count += 1
        except Exception as exc:
            logger.warning("wg-easy peer re-enable skipped/failed: %s", exc)
    return enabled_count


async def _cleanup_wg_peers() -> int:
    deleted = 0
    async with _wg_lock:
        try:
            async with httpx.AsyncClient(base_url=WG_EASY_URL, timeout=8.0) as client:
                if not await _wg_login(client):
                    logger.warning("wg-easy session login failed during cleanup")
                    return 0
                c_resp = await client.get("/api/wireguard/client")
                if c_resp.status_code != 200:
                    return 0
                peers = c_resp.json()
                for p in peers:
                    pname = (p.get("name") or "").lower()
                    if pname.startswith("admin-") or pname.startswith("doctor-"):
                        continue
                    pid = p.get("id")
                    if pid:
                        d_resp = await client.delete(f"/api/wireguard/client/{pid}")
                        if d_resp.status_code in (200, 204):
                            deleted += 1
        except Exception as exc:
            logger.warning("wg-easy cleanup skipped/failed: %s", exc)
    return deleted


@app.get("/api/vpn/config")
async def download_vpn_config(request: Request):
    user = await get_current_user_async(request)
    if not user or not user["team"]:
        raise HTTPException(status_code=403, detail="Join a team first")
    team = user["team"]
    if team["side"] == "red" and user.get("red_completed"):
        raise HTTPException(status_code=403, detail="Exercise completed — VPN access revoked.")
    wg_pass = os.getenv("WG_PASSWORD", "CyberArenaWG2026!")
    peer_name = f"{team['side']}-{user['username']}"
    filename = "wg-arena.conf"

    try:
        async with _wg_lock:
            async with httpx.AsyncClient(base_url=WG_EASY_URL, timeout=10.0) as client:
                s_resp = await client.post("/api/session", json={"password": wg_pass})
                if s_resp.status_code not in (200, 204):
                    raise RuntimeError(f"wg-easy auth failed (HTTP {s_resp.status_code})")

                clients_resp = await client.get("/api/wireguard/client")
                if clients_resp.status_code != 200:
                    raise RuntimeError(f"wg-easy client list failed (HTTP {clients_resp.status_code})")
                peers = clients_resp.json()
                peer = next((p for p in peers if p.get("name") == peer_name), None)
                if not peer:
                    cr_resp = await client.post("/api/wireguard/client", json={"name": peer_name})
                    if cr_resp.status_code not in (200, 201, 204):
                        raise RuntimeError(f"wg-easy peer create failed (HTTP {cr_resp.status_code})")
                    clients_resp2 = await client.get("/api/wireguard/client")
                    if clients_resp2.status_code != 200:
                        raise RuntimeError(f"wg-easy refresh failed (HTTP {clients_resp2.status_code})")
                    peers = clients_resp2.json()
                    peer = next((p for p in peers if p.get("name") == peer_name), None)

                if not peer:
                    raise RuntimeError("wg-easy did not return created peer")

                peer_ip = (peer.get("address") or "").split("/")[0].strip()
                cfg_resp = await client.get(f"/api/wireguard/client/{peer['id']}/configuration")
                if cfg_resp.status_code != 200 or "[Interface]" not in cfg_resp.text:
                    raise RuntimeError(f"wg-easy config fetch failed (HTTP {cfg_resp.status_code})")
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"WireGuard server (wg-easy) unavailable: {exc}")

    if peer_ip:
        def _sync_vpn_ip(conn):
            conn.execute("UPDATE users SET vpn_ip = NULL WHERE vpn_ip = ? AND id != ?", (peer_ip, user["id"]))
            conn.execute("UPDATE users SET vpn_ip = ? WHERE id = ?", (peer_ip, user["id"]))

        try:
            await asyncio.to_thread(execute_write_tx, _sync_vpn_ip)
            invalidate_live_caches(user_id=user["id"])
        except Exception as exc:
            logger.exception("Failed to sync vpn_ip %s for user %s: %s", peer_ip, user["username"], exc)
            raise HTTPException(status_code=500, detail="Failed to persist VPN IP mapping")

    scoped_ip = SCENARIO_TARGET_IPS.get(team.get("scenario_slug", "scenario-1"), "10.99.1.11")
    out_lines = []
    for line in cfg_resp.text.splitlines():
        sline = line.strip()
        if sline.startswith("DNS ="):
            continue
        if sline.startswith("AllowedIPs ="):
            out_lines.append(f"AllowedIPs = {scoped_ip}/32")
            continue
        out_lines.append(line)
    clean_cfg = "\n".join(out_lines) + "\n"
    return PlainTextResponse(
        content=clean_cfg,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.get("/api/internal/blue-ssh-ips/{scenario_slug}")
async def internal_blue_ssh_ips(request: Request, scenario_slug: str):
    """Internal Docker-network-only endpoint returning authorized Blue Team VPN IPs for a scenario."""
    _require_internal_token(request)

    def _fetch_ips():
        conn = get_conn()
        try:
            rows = conn.execute(
                """SELECT DISTINCT u.vpn_ip
                   FROM users u
                   JOIN team_members tm ON tm.user_id = u.id
                   JOIN teams t ON t.id = tm.team_id
                   JOIN scenarios sc ON sc.id = t.scenario_id
                   WHERE t.side = 'blue' AND sc.slug = ? AND u.vpn_ip IS NOT NULL AND u.vpn_ip != ''""",
                (scenario_slug,),
            ).fetchall()
            return [r["vpn_ip"] for r in rows if r["vpn_ip"].startswith("10.8.")]
        finally:
            conn.close()

    ips = await asyncio.to_thread(_fetch_ips)
    return PlainTextResponse("\n".join(ips) + ("\n" if ips else ""))


@app.get("/api/internal/allowed-vpn-ips/{scenario_slug}")
async def internal_allowed_vpn_ips(request: Request, scenario_slug: str):
    """Internal authenticated endpoint returning authorized VPN peers per scenario (or all scenarios for gateway sync)."""
    _require_internal_token(request)
    slug = scenario_slug.strip().lower()
    if slug != "all" and slug not in SCENARIO_TARGET_IPS:
        raise HTTPException(status_code=400, detail="Invalid scenario slug")

    def _fetch_allowed():
        conn = get_conn()
        try:
            rows = conn.execute(
                """SELECT u.id, u.username, u.vpn_ip, u.red_completed_at, t.side, t.scenario_id, sc.slug AS scenario_slug
                   FROM users u
                   JOIN team_members tm ON tm.user_id = u.id
                   JOIN teams t ON t.id = tm.team_id
                   JOIN scenarios sc ON sc.id = t.scenario_id
                   WHERE u.status = 'active' AND u.vpn_ip IS NOT NULL AND u.vpn_ip != ''"""
                + ("" if slug == "all" else " AND sc.slug = ?"),
                () if slug == "all" else (slug,),
            ).fetchall()
            out_by_sc: dict[str, dict[str, Any]] = {}
            target_slugs = list(SCENARIO_TARGET_IPS.keys()) if slug == "all" else [slug]
            for s in target_slugs:
                out_by_sc[s] = {"scenario": s, "target_ip": SCENARIO_TARGET_IPS[s], "red_ips": [], "blue_ips": [], "all_ips": []}
            for r in rows:
                vip = (r["vpn_ip"] or "").strip()
                if not vip.startswith("10.8."):
                    continue
                s = r["scenario_slug"]
                if s not in out_by_sc:
                    continue
                if r["side"] == "red":
                    # Exclude completed Red peers
                    comp, _, _ = _get_red_user_completion(conn, int(r["id"]), {"side": "red", "scenario_id": r["scenario_id"]}, r["red_completed_at"])
                    if comp:
                        continue
                    if vip not in out_by_sc[s]["red_ips"]:
                        out_by_sc[s]["red_ips"].append(vip)
                elif r["side"] == "blue":
                    if vip not in out_by_sc[s]["blue_ips"]:
                        out_by_sc[s]["blue_ips"].append(vip)
                if vip not in out_by_sc[s]["all_ips"]:
                    out_by_sc[s]["all_ips"].append(vip)
            if slug == "all":
                return {"scenarios": out_by_sc}
            return out_by_sc[slug]
        finally:
            conn.close()

    payload = await asyncio.to_thread(_fetch_allowed)
    return JSONResponse(payload)


@app.get("/api/internal/emergency-reset/{scenario_slug}")
async def internal_emergency_reset_seq(request: Request, scenario_slug: str):
    _require_internal_token(request)

    def _get_seq():
        conn = get_conn()
        try:
            row = conn.execute("SELECT emergency_reset_seq FROM scenarios WHERE slug = ?", (scenario_slug,)).fetchone()
            return int(row["emergency_reset_seq"]) if row else _emergency_reset_seq.get(scenario_slug, 0)
        finally:
            conn.close()

    seq = await asyncio.to_thread(_get_seq)
    _emergency_reset_seq[scenario_slug] = max(_emergency_reset_seq.get(scenario_slug, 0), seq)
    return JSONResponse({"seq": seq})


@app.post("/api/internal/emergency-reset/{scenario_slug}/ack")
async def internal_emergency_reset_ack(request: Request, scenario_slug: str, seq: int = Query(0)):
    _require_internal_token(request)
    raw = (await request.body()).decode("utf-8", errors="ignore").strip()
    seq_val = seq or _parse_int(raw) or _emergency_reset_seq.get(scenario_slug, 0)
    _emergency_ack_seq[scenario_slug] = max(_emergency_ack_seq.get(scenario_slug, 0), seq_val)
    ev = _emergency_ack_events.get(scenario_slug)
    if ev and _emergency_ack_seq[scenario_slug] >= _emergency_reset_seq.get(scenario_slug, 0):
        ev.set()
    return PlainTextResponse("ok")


@app.post("/api/blue/emergency-reset")
async def blue_emergency_firewall_reset(request: Request):
    user = await get_current_user_async(request)
    if not user or not user["team"] or user["team"]["side"] != "blue":
        raise HTTPException(status_code=403, detail="Blue Team only")
    team = user["team"]
    scenario_slug = team.get("scenario_slug") or "scenario-1"

    def _log_reset(conn):
        match = conn.execute("SELECT id, state FROM matches LIMIT 1").fetchone()
        if not match or match["state"] != "RUNNING":
            return {"status": "locked", "state": match["state"] if match else "DRAFT"}
        ts_key = f"panic:{match['id']}:{team['team_id']}:{int(time.time() // 30)}"
        add_ledger_entry(
            conn,
            match_id=match["id"],
            scenario_id=team["scenario_id"],
            team_id=team["team_id"],
            actor_id=user["id"],
            event_type="EMERGENCY_FIREWALL_RESET",
            points_delta=-50,
            idempotency_key=ts_key,
            evidence="Triggered Emergency Firewall Reset (-50 pts)",
        )
        record_event(
            conn,
            match["id"],
            "EMERGENCY_RESET",
            user["username"],
            "Triggered Emergency Firewall Reset (-50 pts)",
            team_name=team["team_name"],
            scenario_id=team["scenario_id"],
            framework_tag="Firewall Recovery",
        )
        conn.execute(
            "UPDATE scenarios SET emergency_reset_seq = emergency_reset_seq + 1 WHERE slug = ?",
            (scenario_slug,),
        )
        row = conn.execute("SELECT emergency_reset_seq FROM scenarios WHERE slug = ?", (scenario_slug,)).fetchone()
        return int(row["emergency_reset_seq"]) if row else 1

    target_seq = await asyncio.to_thread(execute_write_tx, _log_reset)
    if isinstance(target_seq, dict) and target_seq.get("status") == "locked":
        msg_l = f"Match is currently {target_seq.get('state')} — Emergency Reset is only available while RUNNING."
        return RedirectResponse(f"/workspace?error={urllib.parse.quote_plus(msg_l)}", status_code=303)
    invalidate_live_caches()

    # Signal target agent to execute /usr/local/bin/emergency_firewall_reset.sh & wait up to 5.0s for ack
    _emergency_reset_seq[scenario_slug] = target_seq
    ev = _emergency_ack_events.setdefault(scenario_slug, asyncio.Event())
    ev.clear()
    acked = True
    try:
        if _emergency_ack_seq.get(scenario_slug, 0) < target_seq:
            await asyncio.wait_for(ev.wait(), timeout=5.0)
    except asyncio.TimeoutError:
        acked = False
        logger.warning("Timed out waiting for target emergency firewall reset ack on %s (seq=%s)", scenario_slug, target_seq)
    if not acked:
        return RedirectResponse("/workspace?error=Emergency+Reset+queued,+but+target+agent+acknowledgement+timed+out.", status_code=303)

    await ship_telemetry(
        {
            "scenario": scenario_slug,
            "service": "firewall",
            "level": "ALERT",
            "attacker_ip": user["vpn_ip"] or "blue-team",
            "message": f"[EMERGENCY RESET] {team['team_name']} ({user['username']}) executed firewall reset (-50 pts)",
        }
    )
    return RedirectResponse("/workspace?msg=Emergency+Firewall+Reset+executed+(-50+pts).+SSH+access+restored.", status_code=303)


# ---------------------------------------------------------------------------
# Doctor / White Team Observatory (Match Control, Flags Manager, Patch Matrix, PDF/MD Export)
# ---------------------------------------------------------------------------
async def _require_doctor_async(request: Request):
    user = await get_current_user_async(request)
    if not user or user["role"] not in ("doctor", "admin"):
        raise HTTPException(status_code=403, detail="Doctor/Admin access required")
    return user


@app.get("/doctor", response_class=HTMLResponse)
async def doctor_observatory(request: Request, msg: str = "", error: str = ""):
    user = await get_current_user_async(request)
    if not user:
        return RedirectResponse("/login", status_code=302)
    if user["role"] not in ("doctor", "admin"):
        return RedirectResponse("/workspace", status_code=302)

    def _load_doc():
        conn = get_conn()
        try:
            match = get_match_context(conn)
            scenarios = [
                dict(r)
                for r in conn.execute(
                    """SELECT sc.*, rt.name AS red_name, bt.name AS blue_name
                       FROM scenarios sc
                       LEFT JOIN teams rt ON rt.id = sc.red_team_id
                       LEFT JOIN teams bt ON bt.id = sc.blue_team_id
                       ORDER BY sc.id ASC"""
                ).fetchall()
            ]
            leaderboard = get_leaderboard_data(conn)
            events = [dict(r) for r in conn.execute("SELECT * FROM events ORDER BY id DESC LIMIT 40").fetchall()]
            services = [
                dict(r)
                for r in conn.execute(
                    "SELECT s.*, sc.name AS scenario_name FROM service_checks s JOIN scenarios sc ON sc.id = s.scenario_id ORDER BY s.scenario_id, s.service_name"
                ).fetchall()
            ]
            patches = [
                dict(r)
                for r in conn.execute(
                    "SELECT p.*, sc.name AS scenario_name FROM patch_checks p JOIN scenarios sc ON sc.id = p.scenario_id ORDER BY p.scenario_id, p.vuln_name"
                ).fetchall()
            ]
            missions = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM missions WHERE is_active = 1 AND target_name != 'juiceshop_auto' ORDER BY id ASC"
                ).fetchall()
            ]
            pending_requests = [
                dict(r)
                for r in conn.execute(
                    """SELECT jr.id, u.username, t.name AS team_name, t.side, jr.created_at
                       FROM join_requests jr
                       JOIN users u ON u.id = jr.user_id
                       JOIN teams t ON t.id = jr.team_id
                       WHERE jr.status = 'pending' ORDER BY jr.id ASC"""
                ).fetchall()
            ]
            users = [dict(r) for r in conn.execute("SELECT id, username, role, status, vpn_ip, created_at, red_completed_at FROM users ORDER BY id ASC").fetchall()]
            soc_reports = [
                dict(r)
                for r in conn.execute(
                    """SELECT sr.*, t.name AS team_name, sc.name AS scenario_name,
                              (SELECT COUNT(*) FROM soc_report_approvals a
                               JOIN team_members tm ON tm.user_id = a.user_id AND tm.team_id = sr.team_id
                               JOIN users u ON u.id = a.user_id
                               WHERE a.report_id = sr.id AND u.status = 'active') AS approvals_count,
                              (SELECT COUNT(*) FROM team_members tm
                               JOIN users u ON u.id = tm.user_id
                               WHERE tm.team_id = sr.team_id AND u.status = 'active') AS active_member_count
                       FROM soc_reports sr
                       JOIN teams t ON t.id = sr.team_id
                       JOIN scenarios sc ON sc.id = sr.scenario_id
                       WHERE sr.status != 'AWAITING_TEAM_APPROVAL'
                       ORDER BY CASE sr.status WHEN 'PENDING' THEN 0 ELSE 1 END, sr.id DESC"""
                ).fetchall()
            ]
            awaiting_soc_reports = [
                dict(r)
                for r in conn.execute(
                    """SELECT sr.*, t.name AS team_name, sc.name AS scenario_name,
                              (SELECT COUNT(*) FROM soc_report_approvals a
                               JOIN team_members tm ON tm.user_id = a.user_id AND tm.team_id = sr.team_id
                               JOIN users u ON u.id = a.user_id
                               WHERE a.report_id = sr.id AND u.status = 'active') AS approvals_count,
                              (SELECT COUNT(*) FROM team_members tm
                               JOIN users u ON u.id = tm.user_id
                               WHERE tm.team_id = sr.team_id AND u.status = 'active') AS active_member_count
                       FROM soc_reports sr
                       JOIN teams t ON t.id = sr.team_id
                       JOIN scenarios sc ON sc.id = sr.scenario_id
                       WHERE sr.status = 'AWAITING_TEAM_APPROVAL'
                       ORDER BY sr.id DESC"""
                ).fetchall()
            ]
            lb_bundle = get_structured_leaderboards(conn)
            return match, scenarios, lb_bundle, events, services, patches, missions, pending_requests, users, soc_reports, awaiting_soc_reports
        finally:
            conn.close()

    match, scenarios, lb_bundle, events, services, patches, missions, pending_requests, users, soc_reports, awaiting_soc_reports = await asyncio.to_thread(_load_doc)
    return templates.TemplateResponse(
        "doctor.html",
        {
            "request": request,
            "user": user,
            "match": match,
            "scenarios": scenarios,
            "leaderboard": lb_bundle["leaderboard"],
            "red_leaderboard": lb_bundle["red_leaderboard"],
            "blue_leaderboard": lb_bundle["blue_leaderboard"],
            "unified_leaderboard": lb_bundle["unified_leaderboard"],
            "purple_leaderboard": lb_bundle["purple_leaderboard"],
            "purple_awards": lb_bundle["purple_awards"],
            "best_red": lb_bundle["best_red"],
            "best_blue": lb_bundle["best_blue"],
            "best_overall": lb_bundle["best_overall"],
            "scenario_flag_counts": lb_bundle["scenario_flag_counts"],
            "finished_red_users": lb_bundle["finished_red_users"],
            "special_help_log": lb_bundle["special_help_log"],
            "events": events,
            "services": services,
            "patches": patches,
            "missions": missions,
            "pending_requests": pending_requests,
            "users": users,
            "soc_reports": soc_reports,
            "awaiting_soc_reports": awaiting_soc_reports,
            "msg": msg,
            "error": error,
        },
    )


@app.post("/doctor/match-state")
async def doctor_match_state(request: Request, new_state: str = Form("")):
    user = await _require_doctor_async(request)
    new_state = new_state.upper().strip()

    def _update_state(conn):
        match = conn.execute("SELECT * FROM matches LIMIT 1").fetchone()
        cur_state = match["state"]
        if new_state not in LEGAL_TRANSITIONS.get(cur_state, set()):
            return False, cur_state
        now = utc_now()
        if new_state == "RUNNING":
            now_dt = datetime.now(timezone.utc)
            nxt = (now_dt + timedelta(seconds=int(match["round_seconds"]))).strftime("%Y-%m-%d %H:%M:%S")
            new_started_at = match["started_at"] or now
            if cur_state == "PAUSED" and match["started_at"] and match["paused_at"]:
                try:
                    st_dt = datetime.strptime(match["started_at"], "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
                    p_dt = datetime.strptime(match["paused_at"], "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
                    pause_delta = max(timedelta(0), now_dt - p_dt)
                    new_started_at = (st_dt + pause_delta).strftime("%Y-%m-%d %H:%M:%S")
                except Exception:
                    pass
            conn.execute(
                "UPDATE matches SET state='RUNNING', started_at=?, paused_at=NULL, next_check_at=? WHERE id=?",
                (new_started_at, nxt, match["id"]),
            )
            # Freeze eligible roster counts at initial match start (CA-TEST-008)
            if not match["started_at"]:
                conn.execute(
                    """UPDATE teams
                       SET frozen_member_count = (
                           SELECT COUNT(*) FROM team_members tm
                           JOIN users u ON u.id = tm.user_id
                           WHERE tm.team_id = teams.id AND u.status = 'active'
                       )
                       WHERE frozen_member_count IS NULL"""
                )
        elif new_state == "PAUSED":
            conn.execute("UPDATE matches SET state='PAUSED', paused_at=? WHERE id=?", (now, match["id"]))
        elif new_state == "FINISHED":
            conn.execute("UPDATE matches SET state='FINISHED', finished_at=? WHERE id=?", (now, match["id"]))
        else:
            conn.execute("UPDATE matches SET state=? WHERE id=?", (new_state, match["id"]))
        record_event(conn, match["id"], "MATCH_STATE", user["username"], f"Match state changed: {cur_state} -> {new_state}")
        return True, cur_state

    ok, cur_state = await asyncio.to_thread(execute_write_tx, _update_state)
    if not ok:
        return RedirectResponse(f"/doctor?error=Illegal+transition+{cur_state}+->+{new_state}", status_code=303)
    invalidate_live_caches()
    if new_state == "RUNNING":
        asyncio.create_task(run_scoring_round())
    return RedirectResponse(f"/doctor?msg=Match+state+updated+to+{new_state}", status_code=303)


@app.post("/doctor/missions/add")
async def doctor_add_mission(
    request: Request,
    title: str = Form(""),
    target_name: str = Form("metasploitable"),
    difficulty: str = Form("easy"),
    points: str = Form("100"),
    mitre_id: str = Form("T1190"),
    service: str = Form("HTTP"),
    description: str = Form(""),
    hint_text: str = Form(""),
    hint_cost: str = Form("25"),
    flag_plaintext: str = Form(""),
    scenario_id: str = Form(""),
):
    user = await _require_doctor_async(request)
    if not title.strip() or not flag_plaintext.strip():
        return RedirectResponse("/doctor?error=Mission+title+and+flag+are+required", status_code=303)
    points_raw = (points or "").strip()
    if points_raw:
        points_val = _parse_int(points_raw)
        if points_val is None or points_val <= 0 or points_val > 10000:
            return RedirectResponse("/doctor?error=Points+must+be+between+1+and+10000", status_code=303)
        pts = points_val
    else:
        pts = 100
    hcost_val = _parse_int(hint_cost)
    if hcost_val is None or hcost_val < 0:
        hcost_val = 25
    hcost = min(10000, hcost_val)
    sc_id = _parse_int(scenario_id)
    if scenario_id.strip() and sc_id is None:
        return RedirectResponse("/doctor?error=Invalid+scenario+ID", status_code=303)
    diff = difficulty.lower().strip()
    if diff not in ("easy", "medium", "hard"):
        diff = "easy"

    def _add(conn):
        if sc_id is not None and not conn.execute("SELECT 1 FROM scenarios WHERE id = ?", (sc_id,)).fetchone():
            return False
        match = conn.execute("SELECT id FROM matches LIMIT 1").fetchone()
        conn.execute(
            """INSERT INTO missions
               (scenario_id, target_name, title, description, difficulty, points, mitre_id, service, hint_text, hint_cost, flag_sha256, is_active, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)""",
            (sc_id, target_name, title.strip(), description.strip(), diff, pts, mitre_id.strip(), service.strip(), hint_text.strip(), hcost, hash_flag(flag_plaintext), utc_now()),
        )
        record_event(conn, match["id"], "MISSION_ADDED", user["username"], f"Added mission '{title.strip()}' ({pts} pts, {mitre_id})")
        reopen_rows = conn.execute(
            """SELECT u.id, u.username, t.scenario_id
               FROM users u
               JOIN team_members tm ON tm.user_id = u.id
               JOIN teams t ON t.id = tm.team_id
               WHERE u.status = 'active' AND u.red_completed_at IS NOT NULL AND t.side = 'red'"""
            + ("" if sc_id is None else " AND t.scenario_id = ?"),
            () if sc_id is None else (sc_id,),
        ).fetchall()
        reopened_peers = []
        for rr in reopen_rows:
            comp, _, _ = _get_red_user_completion(conn, int(rr["id"]), {"side": "red", "scenario_id": rr["scenario_id"]}, None)
            if not comp:
                conn.execute("UPDATE users SET red_completed_at = NULL WHERE id = ?", (rr["id"],))
                reopened_peers.append(f"red-{rr['username']}")
        return True, reopened_peers

    add_res = await asyncio.to_thread(execute_write_tx, _add)
    if not add_res or (isinstance(add_res, tuple) and not add_res[0]):
        return RedirectResponse("/doctor?error=Invalid+scenario+ID", status_code=303)
    invalidate_live_caches(all_users=True)
    if isinstance(add_res, tuple) and add_res[1]:
        for peer_name in add_res[1]:
            await _set_wg_peer_enabled(peer_name, True)
    return RedirectResponse("/doctor?msg=Mission+and+hashed+flag+added+successfully", status_code=303)


@app.post("/doctor/missions/delete")
async def doctor_delete_mission(request: Request, mission_id: str = Form("")):
    await _require_doctor_async(request)
    mid = _parse_int(mission_id)
    if mid is None:
        return RedirectResponse("/doctor?error=Invalid+mission+ID", status_code=303)
    await asyncio.to_thread(execute_write_tx, lambda conn: conn.execute("UPDATE missions SET is_active = 0 WHERE id = ?", (mid,)))
    invalidate_live_caches(all_users=True)
    return RedirectResponse("/doctor?msg=Mission+archived", status_code=303)


@app.post("/doctor/backup-now")
async def doctor_backup_now(request: Request):
    await _require_doctor_async(request)
    path = await asyncio.to_thread(backup_db)
    return RedirectResponse(f"/doctor?msg=Backup+saved:+{Path(path).name}", status_code=303)


@app.post("/doctor/run-round-now")
async def doctor_run_round_now(request: Request):
    await _require_doctor_async(request)
    await run_scoring_round()
    invalidate_live_caches()
    return RedirectResponse("/doctor?msg=Live+scoring+and+patch+verification+round+executed", status_code=303)


@app.post("/api/blue/submit-soc-report")
async def blue_submit_soc_report(
    request: Request,
    problem_key: str = Form(""),
    mission_id: str = Form(""),
    fix_tier: str = Form("basic"),
    service_name: str = Form(""),
    attack_type: str = Form(""),
    containment_action: str = Form(""),
    screenshot: list[UploadFile] = File(default=[]),
):
    wants_json = "application/json" in (request.headers.get("accept", "") or "").lower()
    user = await get_current_user_async(request)
    if not user or not user["team"] or user["team"]["side"] != "blue":
        raise HTTPException(status_code=403, detail="Only Blue Team members can submit SOC evidence.")

    def _err(msg_text: str, status_code: int = 400):
        if wants_json:
            return JSONResponse({"ok": False, "message": msg_text}, status_code=status_code)
        return RedirectResponse(f"/workspace?error={urllib.parse.quote_plus(msg_text)}", status_code=303)

    valid_uploads = [f for f in (screenshot or []) if f is not None and (f.filename or "").strip()]
    if not valid_uploads:
        return _err("At least one screenshot file is required")
    if len(valid_uploads) > 5:
        return _err("Maximum 5 screenshots allowed per SOC submission")

    if not containment_action.strip():
        return _err("Containment description is required")

    pk_raw = problem_key.strip()
    mid_raw = mission_id.strip()
    if not mid_raw and not pk_raw:
        return _err("A valid unlocked mission/problem must be selected")

    team = user["team"]
    team_id = int(team["team_id"])
    tier_norm = "advanced" if fix_tier.strip().lower() == "advanced" else "basic"

    validated_files: list[tuple[str, bytes]] = []
    for up in valid_uploads:
        ext = Path(up.filename or "proof.png").suffix.lower()
        if ext not in (".png", ".jpg", ".jpeg", ".webp", ".gif"):
            return _err("All screenshots must be PNG, JPG, WEBP, or GIF")
        data = await up.read()
        if not data or len(data) > 6 * 1024 * 1024:
            return _err("Each screenshot must be non-empty and under 6MB")
        if not _validate_image_magic(data, ext):
            return _err("Invalid image file content (magic bytes mismatch)")
        validated_files.append((f"soc_{team_id}_{secrets.token_hex(8)}{ext}", data))

    safe_name = ",".join(fn for fn, _ in validated_files)

    def _validate_and_save():
        def _tx(conn):
            match_ctx = get_match_context(conn)
            if match_ctx.get("state") != "RUNNING":
                return {"status": "error", "msg": f"Match is currently {match_ctx.get('state')} — SOC submissions require RUNNING state"}

            resolved_mission = None
            active_missions = [
                dict(r)
                for r in conn.execute(
                    """SELECT * FROM missions
                       WHERE is_active = 1 AND target_name != 'juiceshop_auto'
                         AND (scenario_id IS NULL OR scenario_id = ?)""",
                    (team["scenario_id"],),
                ).fetchall()
            ]
            if mid_raw:
                mid_parsed = _parse_int(mid_raw)
                if mid_parsed is None or mid_parsed <= 0:
                    return {"status": "error", "msg": "Invalid mission ID"}
                resolved_mission = next((m for m in active_missions if int(m["id"]) == mid_parsed), None)
            if not resolved_mission and pk_raw:
                resolved_mission = next(
                    (m for m in active_missions if _problem_key_for_mission(m) == pk_raw),
                    None,
                )
            if not resolved_mission:
                return {"status": "error", "msg": "Selected remediation problem not found in your scenario"}

            resolved_mid = int(resolved_mission["id"])
            canonical_pk = _problem_key_for_mission(resolved_mission)
            if pk_raw and pk_raw != canonical_pk:
                return {"status": "error", "msg": "Invalid or mismatched problem key for selected mission"}
            resolved_pk = canonical_pk

            captured = conn.execute(
                """SELECT 1
                   FROM submissions s
                   JOIN teams t ON t.id = s.team_id
                   WHERE t.scenario_id = ? AND t.side = 'red' AND s.mission_id = ? AND s.is_correct = 1
                   LIMIT 1""",
                (team["scenario_id"], resolved_mid),
            ).fetchone()
            if not captured:
                return {
                    "status": "error",
                    "msg": "Problem is locked until Red Team captures that flag in your scenario",
                }
            resolved_service = (service_name.strip() or f"{resolved_mission['service']} ({resolved_mission['title']})")[:80]
            resolved_attack = (attack_type.strip() or f"{resolved_mission['title']} ({resolved_mission['mitre_id']})")[:120]

            existing_approved = conn.execute(
                "SELECT id FROM soc_reports WHERE team_id = ? AND problem_key = ? AND status = 'APPROVED' LIMIT 1",
                (team_id, resolved_pk),
            ).fetchone()
            if existing_approved:
                return {
                    "status": "error",
                    "msg": "This remediation problem has already been approved for your squad and cannot be submitted again.",
                }

            SOC_UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
            for fn, raw_bytes in validated_files:
                (SOC_UPLOAD_DIR / fn).write_bytes(raw_bytes)

            is_alternate = 0

            k_blue = int(
                conn.execute(
                    "SELECT COUNT(DISTINCT team_id) AS k FROM soc_reports WHERE problem_key = ? AND status = 'APPROVED'",
                    (resolved_pk,),
                ).fetchone()["k"]
            )
            calc = compute_blue_remediation_points(tier_norm, k_blue, int(match_ctx.get("elapsed_seconds") or 0))
            est_pts = calc["estimated_points"]

            cur = conn.execute(
                """INSERT INTO soc_reports
                   (scenario_id, team_id, user_id, username, mission_id, problem_key, fix_tier, estimated_points, is_alternate,
                    service_name, attack_type, containment_action, screenshot_filename, status, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'AWAITING_TEAM_APPROVAL', ?)""",
                (
                    team["scenario_id"],
                    team_id,
                    user["id"],
                    user["username"],
                    resolved_mid,
                    resolved_pk,
                    tier_norm,
                    est_pts,
                    is_alternate,
                    resolved_service,
                    resolved_attack,
                    containment_action.strip()[:300],
                    safe_name,
                    utc_now(),
                ),
            )
            report_id = cur.lastrowid
            conn.execute(
                "INSERT OR IGNORE INTO soc_report_approvals (report_id, user_id, approved_at) VALUES (?, ?, ?)",
                (report_id, user["id"], utc_now()),
            )
            active_members = _get_active_blue_members(conn, team_id)
            active_count = len(active_members)
            approved_active_count = int(
                conn.execute(
                    """SELECT COUNT(DISTINCT a.user_id) AS c
                       FROM soc_report_approvals a
                       JOIN team_members tm ON tm.user_id = a.user_id AND tm.team_id = ?
                       JOIN users u ON u.id = a.user_id
                       WHERE a.report_id = ? AND u.status = 'active'""",
                    (team_id, report_id),
                ).fetchone()["c"]
            )
            if active_count <= 1 or approved_active_count >= active_count:
                conn.execute("UPDATE soc_reports SET status = 'PENDING' WHERE id = ?", (report_id,))
                final_status = "PENDING"
                record_event(
                    conn,
                    match_ctx["id"],
                    "SOC_EVIDENCE_SUBMITTED",
                    user["username"],
                    f"Submitted SOC screenshot for {resolved_service} ({tier_norm} tier, est {est_pts} pts) — awaiting Admin review",
                    scenario_id=team["scenario_id"],
                    team_name=team["team_name"],
                    framework_tag="SOC-IR",
                )
            else:
                final_status = "AWAITING_TEAM_APPROVAL"
                record_event(
                    conn,
                    match_ctx["id"],
                    "SOC_EVIDENCE_DRAFTED",
                    user["username"],
                    f"Drafted SOC evidence for {resolved_service} ({approved_active_count}/{active_count} team approvals)",
                    scenario_id=team["scenario_id"],
                    team_name=team["team_name"],
                    framework_tag="SOC-IR",
                )
            return {
                "status": "ok",
                "report_id": report_id,
                "report_status": final_status,
                "problem_key": resolved_pk,
                "fix_tier": tier_norm,
                "is_alternate": bool(is_alternate),
                "estimated_points": est_pts,
                "approvals_count": approved_active_count,
                "active_member_count": active_count,
            }

        return execute_write_tx(_tx)

    res = await asyncio.to_thread(_validate_and_save)
    if res["status"] == "error":
        return _err(res["msg"], status_code=400)

    invalidate_live_caches()
    if wants_json:
        return JSONResponse(
            {
                "ok": True,
                "report_id": res["report_id"],
                "status": res["report_status"],
                "problem_key": res["problem_key"],
                "fix_tier": res["fix_tier"],
                "is_alternate": res["is_alternate"],
                "estimated_points": res["estimated_points"],
                "approvals_count": res["approvals_count"],
                "active_member_count": res["active_member_count"],
            }
        )
    if res["report_status"] == "AWAITING_TEAM_APPROVAL":
        return RedirectResponse(
            f"/workspace?msg=SOC+evidence+saved!+Awaiting+Blue+Team+consensus+({res['approvals_count']}/{res['active_member_count']}+agreed).",
            status_code=303,
        )
    return RedirectResponse("/workspace?msg=SOC+Evidence+Screenshot+submitted!+Awaiting+Admin/Doctor+verification.", status_code=303)


@app.post("/api/blue/soc-reports/{report_id}/agree")
async def blue_agree_soc_report(request: Request, report_id: int):
    wants_json = "application/json" in (request.headers.get("accept", "") or "").lower()
    user = await get_current_user_async(request)
    if not user or not user["team"] or user["team"]["side"] != "blue":
        raise HTTPException(status_code=403, detail="Only Blue Team members can agree on SOC reports.")

    team = user["team"]
    team_id = int(team["team_id"])

    def _do_agree(conn):
        rep = conn.execute("SELECT * FROM soc_reports WHERE id = ?", (report_id,)).fetchone()
        if not rep:
            return {"status": "not_found"}
        if int(rep["team_id"]) != team_id:
            return {"status": "forbidden"}
        active_members = _get_active_blue_members(conn, team_id)
        active_count = len(active_members)
        if rep["status"] != "AWAITING_TEAM_APPROVAL":
            approved_active_count = int(
                conn.execute(
                    """SELECT COUNT(DISTINCT a.user_id) AS c
                       FROM soc_report_approvals a
                       JOIN team_members tm ON tm.user_id = a.user_id AND tm.team_id = ?
                       JOIN users u ON u.id = a.user_id
                       WHERE a.report_id = ? AND u.status = 'active'""",
                    (team_id, report_id),
                ).fetchone()["c"]
            )
            return {
                "status": "ok",
                "report_status": rep["status"],
                "already_promoted": True,
                "approvals_count": approved_active_count,
                "active_member_count": active_count,
            }

        conn.execute(
            "INSERT OR IGNORE INTO soc_report_approvals (report_id, user_id, approved_at) VALUES (?, ?, ?)",
            (report_id, user["id"], utc_now()),
        )
        approved_active_count = int(
            conn.execute(
                """SELECT COUNT(DISTINCT a.user_id) AS c
                   FROM soc_report_approvals a
                   JOIN team_members tm ON tm.user_id = a.user_id AND tm.team_id = ?
                   JOIN users u ON u.id = a.user_id
                   WHERE a.report_id = ? AND u.status = 'active'""",
                (team_id, report_id),
            ).fetchone()["c"]
        )
        new_status = "AWAITING_TEAM_APPROVAL"
        if active_count <= 1 or approved_active_count >= active_count:
            upd = conn.execute(
                "UPDATE soc_reports SET status = 'PENDING' WHERE id = ? AND status = 'AWAITING_TEAM_APPROVAL'",
                (report_id,),
            )
            new_status = "PENDING"
            if upd.rowcount == 1:
                match = conn.execute("SELECT id FROM matches LIMIT 1").fetchone()
                record_event(
                    conn,
                    match["id"],
                    "SOC_EVIDENCE_SUBMITTED",
                    user["username"],
                    f"Blue Team consensus reached ({approved_active_count}/{active_count}) on #{report_id} ({rep['service_name']}) — entered Admin review queue",
                    scenario_id=team["scenario_id"],
                    team_name=team["team_name"],
                    framework_tag="SOC-IR",
                )
        return {
            "status": "ok",
            "report_status": new_status,
            "already_promoted": False,
            "approvals_count": approved_active_count,
            "active_member_count": active_count,
        }

    res = await asyncio.to_thread(execute_write_tx, _do_agree)
    if res["status"] == "not_found":
        raise HTTPException(status_code=404, detail="SOC report not found")
    if res["status"] == "forbidden":
        raise HTTPException(status_code=403, detail="Cross-team SOC approval denied")

    invalidate_live_caches()
    if wants_json:
        return JSONResponse(
            {
                "ok": True,
                "report_id": report_id,
                "status": res["report_status"],
                "approvals_count": res["approvals_count"],
                "active_member_count": res["active_member_count"],
            }
        )
    if res["report_status"] == "PENDING":
        return RedirectResponse(f"/workspace?msg=Team+consensus+reached!+Report+%23{report_id}+sent+to+Admin+review+queue.", status_code=303)
    return RedirectResponse(
        f"/workspace?msg=Approval+recorded+({res['approvals_count']}/{res['active_member_count']}+agreed).",
        status_code=303,
    )


@app.post("/api/blue/soc-reports/{report_id}/withdraw")
async def blue_withdraw_soc_report(request: Request, report_id: int):
    """Submitter-only draft withdrawal for stuck/mistaken SOC reports (rejects approved/reviewed)."""
    wants_json = "application/json" in (request.headers.get("accept", "") or "").lower()
    user = await get_current_user_async(request)
    if not user or not user["team"] or user["team"]["side"] != "blue":
        raise HTTPException(status_code=403, detail="Only Blue Team members can withdraw SOC drafts.")

    team = user["team"]
    uid = int(user["id"])

    def _do_withdraw(conn):
        rep = conn.execute("SELECT * FROM soc_reports WHERE id = ?", (report_id,)).fetchone()
        if not rep:
            return "not_found"
        if int(rep["team_id"]) != int(team["team_id"]) or int(rep["user_id"]) != uid:
            return "forbidden"
        if rep["status"] not in ("AWAITING_TEAM_APPROVAL", "PENDING"):
            return "locked"
        upd = conn.execute(
            "UPDATE soc_reports SET status = 'WITHDRAWN', admin_note = 'Withdrawn by submitter' WHERE id = ? AND status IN ('AWAITING_TEAM_APPROVAL', 'PENDING')",
            (report_id,),
        )
        if upd.rowcount != 1:
            return "locked"
        match = conn.execute("SELECT id FROM matches LIMIT 1").fetchone()
        record_event(
            conn,
            match["id"],
            "SOC_EVIDENCE_WITHDRAWN",
            user["username"],
            f"Withdrew SOC draft #{report_id} ({rep['service_name']}, prev={rep['status']})",
            scenario_id=team["scenario_id"],
            team_name=team["team_name"],
            framework_tag="SOC-IR",
        )
        return "ok"

    st = await asyncio.to_thread(execute_write_tx, _do_withdraw)
    if st == "not_found":
        raise HTTPException(status_code=404, detail="SOC report not found")
    if st == "forbidden":
        raise HTTPException(status_code=403, detail="Only the original submitter can withdraw this draft")
    if st == "locked":
        if wants_json:
            return JSONResponse({"ok": False, "message": "Cannot withdraw an already reviewed/approved report"}, status_code=409)
        return RedirectResponse("/workspace?error=Cannot+withdraw+reviewed+report", status_code=303)
    invalidate_live_caches()
    if wants_json:
        return JSONResponse({"ok": True, "report_id": report_id, "status": "WITHDRAWN"})
    return RedirectResponse(f"/workspace?msg=SOC+draft+%23{report_id}+withdrawn.", status_code=303)


@app.post("/doctor/soc-reports/{report_id}/force-promote")
async def doctor_force_promote_soc_report(request: Request, report_id: int, reason: str = Form("Admin AFK consensus override")):
    """Admin-only AFK escape hatch: moves AWAITING_TEAM_APPROVAL -> PENDING (never auto-approves or grants points)."""
    wants_json = "application/json" in (request.headers.get("accept", "") or "").lower()
    user = await _require_doctor_async(request)
    clean_reason = (reason or "Admin AFK consensus override").strip()[:200]

    def _do_promote(conn):
        rep = conn.execute(
            "SELECT sr.*, t.name AS team_name FROM soc_reports sr JOIN teams t ON t.id = sr.team_id WHERE sr.id = ?",
            (report_id,),
        ).fetchone()
        if not rep:
            return "not_found", None
        if rep["status"] != "AWAITING_TEAM_APPROVAL":
            return "not_awaiting", rep["status"]
        upd = conn.execute(
            "UPDATE soc_reports SET status = 'PENDING', admin_note = ? WHERE id = ? AND status = 'AWAITING_TEAM_APPROVAL'",
            (f"Force-promoted by {user['username']} ({utc_now()}): {clean_reason}", report_id),
        )
        if upd.rowcount != 1:
            return "not_awaiting", rep["status"]
        match = conn.execute("SELECT id FROM matches LIMIT 1").fetchone()
        record_event(
            conn,
            match["id"],
            "SOC_FORCE_PROMOTED",
            user["username"],
            f"Force-promoted SOC report #{report_id} ({rep['team_name']}, AWAITING_TEAM_APPROVAL -> PENDING): {clean_reason}",
            scenario_id=rep["scenario_id"],
            team_name=rep["team_name"],
            framework_tag="SOC-IR",
        )
        return "ok", rep["team_name"]

    st, meta = await asyncio.to_thread(execute_write_tx, _do_promote)
    if st == "not_found":
        raise HTTPException(status_code=404, detail="SOC report not found")
    if st == "not_awaiting":
        if wants_json:
            return JSONResponse({"ok": False, "message": f"Report is in state {meta}, not AWAITING_TEAM_APPROVAL"}, status_code=409)
        return RedirectResponse(f"/doctor?error=Report+is+already+{meta}", status_code=303)
    invalidate_live_caches()
    if wants_json:
        return JSONResponse({"ok": True, "report_id": report_id, "previous_status": "AWAITING_TEAM_APPROVAL", "status": "PENDING", "reason": clean_reason})
    return RedirectResponse(f"/doctor?msg=Report+%23{report_id}+force-promoted+to+PENDING+review+queue.", status_code=303)


@app.get("/api/soc-uploads/{filename}")
async def serve_soc_upload(request: Request, filename: str):
    user = await get_current_user_async(request)
    if not user:
        raise HTTPException(status_code=401, detail="Authentication required")
    clean = Path(filename).name
    if user["role"] not in ("doctor", "admin"):
        if not user["team"] or user["team"]["side"] != "blue":
            raise HTTPException(status_code=403, detail="Only Admin or owning Blue Team can access SOC evidence")
        team_id = user["team"]["team_id"]
        if not clean.startswith(f"soc_{team_id}_"):
            raise HTTPException(status_code=403, detail="Cross-team SOC evidence access denied")
    fpath = SOC_UPLOAD_DIR / clean
    if not fpath.exists():
        raise HTTPException(status_code=404, detail="Evidence file not found")
    return FileResponse(str(fpath))


@app.post("/doctor/soc-reports/review")
async def doctor_review_soc_report(
    request: Request,
    report_id: str = Form(""),
    decision: str = Form(""),
    points: str = Form(""),
    points_delta: str = Form("0"),
    revoke_previous: str = Form("0"),
    admin_note: str = Form(""),
):
    wants_json = "application/json" in (request.headers.get("accept", "") or "").lower()
    user = await _require_doctor_async(request)
    rid = _parse_int(report_id)
    if rid is None:
        if wants_json:
            return JSONResponse({"ok": False, "message": "Invalid report ID"}, status_code=400)
        return RedirectResponse("/doctor?error=Invalid+report+ID", status_code=303)
    decision = decision.lower().strip()
    points_delta_raw = (points_delta or "").strip()
    if points_delta_raw != "":
        adj_parsed = _parse_int(points_delta_raw)
        if adj_parsed is None:
            if wants_json:
                return JSONResponse({"ok": False, "message": "Invalid points value"}, status_code=400)
            return RedirectResponse("/doctor?error=Invalid+points+value", status_code=303)
        adj_pts = max(-1000, min(1000, adj_parsed))
    else:
        adj_pts = 0
    points_raw = (points or "").strip()
    pts_val: int | None = None
    if points_raw != "":
        pts_val = _parse_int(points_raw)
        if pts_val is None:
            if wants_json:
                return JSONResponse({"ok": False, "message": "Invalid points value"}, status_code=400)
            return RedirectResponse("/doctor?error=Invalid+points+value", status_code=303)
    revoke_flag = str(revoke_previous).strip().lower() in ("1", "true", "yes", "on")

    def _do_review(conn):
        rep = conn.execute(
            """SELECT sr.*, t.name AS team_name
               FROM soc_reports sr JOIN teams t ON t.id = sr.team_id
               WHERE sr.id = ?""",
            (rid,),
        ).fetchone()
        if not rep:
            return "not_found", None, None, {}
        if rep["status"] == "AWAITING_TEAM_APPROVAL":
            return "awaiting_consensus", None, rep["team_name"], {}
        if rep["status"] != "PENDING":
            return "already", None, None, {}

        match = conn.execute("SELECT id FROM matches LIMIT 1").fetchone()
        now = utc_now()
        pk = (rep["problem_key"] or "").strip()
        existing_approved = []
        if pk:
            existing_approved = conn.execute(
                "SELECT id, points_awarded FROM soc_reports WHERE team_id = ? AND problem_key = ? AND status = 'APPROVED' AND id != ?",
                (rep["team_id"], pk, rid),
            ).fetchall()
        effective_alternate = 1 if (int(rep["is_alternate"] or 0) == 1 or len(existing_approved) > 0) else 0

        if decision == "approve":
            if existing_approved:
                return "already_problem_approved", None, rep["team_name"], {}
            if pts_val is not None:
                base_pts = max(-1000, min(2000, pts_val))
            else:
                base_pts = int(rep["estimated_points"] or 100)

            net_pts = max(-1000, min(2000, base_pts + adj_pts))
            revoked_total = 0

            upd = conn.execute(
                """UPDATE soc_reports
                   SET status='APPROVED', points_awarded=?, points_delta=?, prior_points_revoked=?,
                       is_alternate=0, admin_note=?, reviewed_at=?
                   WHERE id=? AND status='PENDING'""",
                (net_pts, adj_pts, revoked_total, admin_note.strip()[:200], now, rid),
            )
            if upd.rowcount != 1:
                return "already", None, None, {}
            # Auto-close any concurrent duplicate PENDING/AWAITING reports for this same problem_key
            if pk:
                conn.execute(
                    """UPDATE soc_reports
                       SET status='SUPERSEDED', admin_note='Closed automatically (problem already approved)'
                       WHERE team_id = ? AND problem_key = ? AND id != ? AND status IN ('PENDING', 'AWAITING_TEAM_APPROVAL')""",
                    (rep["team_id"], pk, rid),
                )
            if net_pts != 0:
                add_ledger_entry(
                    conn,
                    match_id=match["id"],
                    scenario_id=rep["scenario_id"],
                    team_id=rep["team_id"],
                    event_type="SOC_EVIDENCE_APPROVED",
                    points_delta=net_pts,
                    idempotency_key=f"soc_report:{rid}",
                    reference_id=f"soc-{rid}",
                    evidence=f"Verified SOC Evidence: {rep['service_name']} ({rep['attack_type']})",
                )
            record_event(
                conn,
                match["id"],
                "SOC_EVIDENCE_APPROVED",
                user["username"],
                f"Approved SOC screenshot #{rid} from {rep['team_name']} ({rep['service_name']}) -> {net_pts:+d} pts",
                scenario_id=rep["scenario_id"],
                team_name=rep["team_name"],
                framework_tag="SOC-IR",
            )
            return "approved", net_pts, rep["team_name"], {
                "is_alternate": bool(effective_alternate),
                "prior_points_revoked": revoked_total,
                "points_delta": adj_pts,
            }
        else:
            if adj_pts != 0:
                add_ledger_entry(
                    conn,
                    match_id=match["id"],
                    scenario_id=rep["scenario_id"],
                    team_id=rep["team_id"],
                    event_type="SOC_EVIDENCE_ADJUSTMENT",
                    points_delta=adj_pts,
                    idempotency_key=f"soc_adj:{rid}",
                    reference_id=f"soc-{rid}",
                    evidence=f"SOC Rejection Adjustment: {rep['service_name']} ({adj_pts:+d} pts)",
                )
            upd = conn.execute(
                "UPDATE soc_reports SET status='REJECTED', points_awarded=?, points_delta=?, admin_note=?, reviewed_at=? WHERE id=? AND status='PENDING'",
                (adj_pts, adj_pts, admin_note.strip()[:200] or "Insufficient SIEM/containment evidence", now, rid),
            )
            if upd.rowcount != 1:
                return "already", None, None, {}
            record_event(
                conn,
                match["id"],
                "SOC_EVIDENCE_REJECTED",
                user["username"],
                f"Rejected SOC screenshot #{rid} from {rep['team_name']}" + (f" ({adj_pts:+d} pts)" if adj_pts else ""),
                scenario_id=rep["scenario_id"],
                team_name=rep["team_name"],
                framework_tag="SOC-IR",
            )
            return "rejected", adj_pts, rep["team_name"], {"points_delta": adj_pts}

    status_res, pts_res, tname, meta = await asyncio.to_thread(execute_write_tx, _do_review)
    if status_res == "not_found":
        if wants_json:
            return JSONResponse({"ok": False, "message": "SOC report not found"}, status_code=404)
        return RedirectResponse("/doctor?error=SOC+report+not+found", status_code=303)
    if status_res == "awaiting_consensus":
        if wants_json:
            return JSONResponse({"ok": False, "message": "Cannot review: awaiting full Blue Team consensus"}, status_code=400)
        return RedirectResponse("/doctor?error=Cannot+review:+awaiting+full+Blue+Team+consensus", status_code=303)
    if status_res == "already_problem_approved":
        if wants_json:
            return JSONResponse({"ok": False, "message": "This problem was already approved for this team (duplicate blocked)"}, status_code=409)
        return RedirectResponse("/doctor?error=Problem+already+approved+for+this+team", status_code=303)
    if status_res == "already":
        if wants_json:
            return JSONResponse({"ok": False, "message": "SOC report already reviewed"}, status_code=409)
        return RedirectResponse("/doctor?error=SOC+report+already+reviewed", status_code=303)

    invalidate_live_caches()
    if wants_json:
        return JSONResponse(
            {"ok": True, "status": status_res.upper(), "report_id": rid, "points_awarded": pts_res, **meta}
        )
    if status_res == "approved":
        return RedirectResponse(f"/doctor?msg=Approved+SOC+report+%23{rid}+({pts_res:+d}+pts+for+{urllib.parse.quote_plus(tname or '')})", status_code=303)
    return RedirectResponse(f"/doctor?msg=SOC+report+%23{rid}+rejected", status_code=303)


@app.post("/doctor/reset-session")
async def doctor_reset_session(request: Request):
    user = await _require_doctor_async(request)

    def _do_reset(conn):
        match = conn.execute("SELECT id FROM matches LIMIT 1").fetchone()
        conn.execute("DELETE FROM score_ledger")
        conn.execute("DELETE FROM submissions")
        conn.execute("DELETE FROM hint_unlocks")
        conn.execute("DELETE FROM service_checks")
        conn.execute("DELETE FROM patch_checks")
        conn.execute("DELETE FROM soc_report_approvals")
        conn.execute("DELETE FROM soc_reports")
        conn.execute("DELETE FROM final_assessments")
        conn.execute("DELETE FROM events")
        conn.execute("DELETE FROM missions WHERE target_name = 'juiceshop_auto'")
        conn.execute("UPDATE users SET red_completed_at = NULL")
        conn.execute(
            "UPDATE matches SET state='DRAFT', current_round=0, started_at=NULL, paused_at=NULL, finished_at=NULL, next_check_at=NULL WHERE id=?",
            (match["id"],),
        )
        record_event(conn, match["id"], "SESSION_RESET", user["username"], "Reset session scores, timer, and rounds to 0 (teams & custom flags preserved)")

    await asyncio.to_thread(execute_write_tx, _do_reset)
    _flag_rate_buckets.clear()
    invalidate_live_caches(all_users=True)
    await _enable_all_wg_peers()
    return RedirectResponse("/doctor?msg=Session+reset+to+ZERO+cleanly!+Ready+to+Start+a+new+match.", status_code=303)


@app.post("/doctor/assessment/save")
async def doctor_save_assessment(
    request: Request,
    scenario_id: int = Form(...),
    report_score: float = Form(0.0),
    presentation_score: float = Form(0.0),
    qa_score: float = Form(0.0),
    instructor_notes: str = Form(""),
    is_finalized: str = Form(""),
):
    """Doctor/Admin-only scorecard save for a Purple Team (Scenario 1/2/3). Validates bounds & logs audit event."""
    user = await _require_doctor_async(request)
    rep = max(0.0, min(50.0, round(float(report_score), 2)))
    pres = max(0.0, min(30.0, round(float(presentation_score), 2)))
    qa = max(0.0, min(20.0, round(float(qa_score), 2)))
    notes = (instructor_notes or "").strip()[:2000]
    fin = 1 if str(is_finalized).lower() in ("1", "true", "on", "yes") else 0

    def _do_save(conn):
        match = conn.execute("SELECT id FROM matches ORDER BY id DESC LIMIT 1").fetchone()
        if not match:
            raise HTTPException(status_code=400, detail="No active match")
        sc = conn.execute("SELECT id, slug, name FROM scenarios WHERE id = ?", (scenario_id,)).fetchone()
        if not sc:
            raise HTTPException(status_code=404, detail="Scenario not found")
        now_s = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        conn.execute(
            """INSERT INTO final_assessments
               (match_id, scenario_id, report_score, presentation_score, qa_score, instructor_notes, is_finalized, updated_by, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(match_id, scenario_id) DO UPDATE SET
                 report_score = excluded.report_score,
                 presentation_score = excluded.presentation_score,
                 qa_score = excluded.qa_score,
                 instructor_notes = excluded.instructor_notes,
                 is_finalized = excluded.is_finalized,
                 updated_by = excluded.updated_by,
                 updated_at = excluded.updated_at""",
            (match["id"], scenario_id, rep, pres, qa, notes, fin, user["username"], now_s),
        )
        total = round(rep + pres + qa, 2)
        record_event(
            conn,
            match["id"],
            "ASSESSMENT_SAVED",
            user["username"],
            f"Saved Final Assessment for {sc['name']}: Report={rep}/50, Pres={pres}/30, QA={qa}/20 (Total={total}/100, Finalized={bool(fin)})",
            scenario_id=scenario_id,
        )
        return sc["name"], total

    sc_name, total = await asyncio.to_thread(execute_write_tx, _do_save)
    invalidate_live_caches(all_users=True)
    return RedirectResponse(
        f"/doctor?msg=Saved+assessment+for+{sc_name.replace(' ', '+')}+({total}/100).#final-assessment",
        status_code=303,
    )


@app.post("/doctor/start-new")
async def doctor_start_new(request: Request):
    """Full Factory Wipe: removes all students, teams, join requests, scores, uploads, and wg-easy peers; keeps only Doctor account & custom flags."""
    user = await _require_doctor_async(request)

    def _do_wipe(conn):
        match = conn.execute("SELECT id FROM matches LIMIT 1").fetchone()
        conn.execute("DELETE FROM score_ledger")
        conn.execute("DELETE FROM submissions")
        conn.execute("DELETE FROM hint_unlocks")
        conn.execute("DELETE FROM service_checks")
        conn.execute("DELETE FROM patch_checks")
        conn.execute("DELETE FROM soc_report_approvals")
        conn.execute("DELETE FROM soc_reports")
        conn.execute("DELETE FROM final_assessments")
        conn.execute("DELETE FROM events")
        conn.execute("DELETE FROM join_requests")
        conn.execute("DELETE FROM team_members")
        conn.execute("UPDATE scenarios SET red_team_id=NULL, blue_team_id=NULL, status='ready'")
        conn.execute("DELETE FROM teams")
        conn.execute("DELETE FROM sessions WHERE user_id IN (SELECT id FROM users WHERE role NOT IN ('doctor', 'admin'))")
        conn.execute("DELETE FROM users WHERE role NOT IN ('doctor', 'admin')")
        conn.execute("DELETE FROM missions WHERE target_name = 'juiceshop_auto'")
        conn.execute(
            "UPDATE matches SET state='DRAFT', current_round=0, started_at=NULL, paused_at=NULL, finished_at=NULL, next_check_at=NULL WHERE id=?",
            (match["id"],),
        )
        record_event(conn, match["id"], "START_NEW", user["username"], "Full factory reset: wiped all student accounts, teams, scores, and rounds")

    def _wipe_uploads():
        if SOC_UPLOAD_DIR.exists():
            for f in SOC_UPLOAD_DIR.iterdir():
                if f.is_file():
                    f.unlink(missing_ok=True)

    await asyncio.to_thread(execute_write_tx, _do_wipe)
    await asyncio.to_thread(_wipe_uploads)
    _flag_rate_buckets.clear()
    invalidate_live_caches(all_users=True)
    await _cleanup_wg_peers()
    return RedirectResponse("/doctor?msg=START+NEW+complete!+All+student+accounts,+teams,+and+scores+wiped+clean.", status_code=303)


def _compute_live_elapsed(state: str, started_at: str | None, paused_at: str | None, finished_at: str | None) -> int:
    if not started_at:
        return 0
    try:
        st = datetime.strptime(started_at, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
        end_dt = datetime.now(timezone.utc)
        if state == "PAUSED" and paused_at:
            end_dt = datetime.strptime(paused_at, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
        elif state == "FINISHED" and finished_at:
            end_dt = datetime.strptime(finished_at, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
        return max(0, int((end_dt - st).total_seconds()))
    except Exception:
        return 0


@app.get("/api/live/chart")
async def live_score_chart(request: Request):
    user = await get_current_user_async(request)
    if not user:
        return JSONResponse({"error": "unauthenticated"}, status_code=401)

    now_mono = time.monotonic()
    cached = _chart_cache.get("payload")
    if cached is not None and (now_mono - _chart_cache["ts"]) < _CHART_CACHE_TTL:
        out = dict(cached)
        out["elapsed_seconds"] = _compute_live_elapsed(
            cached["_state"], cached["_started_at"], cached["_paused_at"], cached["_finished_at"]
        )
        return JSONResponse(
            {"elapsed_seconds": out["elapsed_seconds"], "state": out["state"], "series": out["series"]}
        )

    def _load_chart():
        conn = get_conn()
        try:
            match = get_match_context(conn)
            teams = conn.execute("SELECT id, name, side FROM teams ORDER BY id ASC").fetchall()
            ledger = conn.execute("SELECT team_id, points_delta, event_type, created_at FROM score_ledger ORDER BY id ASC").fetchall()
            start_dt = None
            if match["started_at"]:
                start_dt = datetime.strptime(match["started_at"], "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)

            series = []
            for t in teams:
                pts = 0
                points = [{"t": 0, "score": 0, "label": "Start"}]
                for row in ledger:
                    if row["team_id"] != t["id"]:
                        continue
                    pts += int(row["points_delta"])
                    sec = 0
                    if start_dt:
                        try:
                            ev_dt = datetime.strptime(row["created_at"], "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
                            sec = max(1, int((ev_dt - start_dt).total_seconds()))
                        except Exception:
                            sec = 1
                    points.append({"t": sec, "score": pts, "label": f"+{row['points_delta']} ({row['event_type']})"})
                series.append({"team_id": t["id"], "name": t["name"], "side": t["side"], "current_score": pts, "points": points})
            return {
                "elapsed_seconds": match["elapsed_seconds"],
                "state": match["state"],
                "series": series,
                "_state": match["state"],
                "_started_at": match["started_at"],
                "_paused_at": match["paused_at"],
                "_finished_at": match["finished_at"],
            }
        finally:
            conn.close()

    data = await asyncio.to_thread(_load_chart)
    _chart_cache["ts"] = time.monotonic()
    _chart_cache["payload"] = data
    return JSONResponse({"elapsed_seconds": data["elapsed_seconds"], "state": data["state"], "series": data["series"]})


@app.get("/doctor/export-report", response_class=HTMLResponse)
async def export_report(request: Request, fmt: str = Query("html")):
    await _require_doctor_async(request)

    def _load_report():
        conn = get_conn()
        try:
            match = get_match_context(conn)
            leaderboard = get_leaderboard_data(conn)
            soc_remediations = [
                dict(r)
                for r in conn.execute(
                    """SELECT sr.*, t.name AS team_name, sc.name AS scenario_name
                       FROM soc_reports sr
                       JOIN teams t ON t.id = sr.team_id
                       JOIN scenarios sc ON sc.id = sr.scenario_id
                       ORDER BY sr.scenario_id, sr.id ASC"""
                ).fetchall()
            ]
            events = [dict(r) for r in conn.execute("SELECT * FROM events ORDER BY id ASC").fetchall()]
            ledger = [
                dict(r)
                for r in conn.execute(
                    "SELECT sl.*, t.name AS team_name FROM score_ledger sl JOIN teams t ON t.id = sl.team_id ORDER BY sl.id DESC LIMIT 1000"
                ).fetchall()
            ]
            return match, leaderboard, soc_remediations, events, ledger
        finally:
            conn.close()

    match, leaderboard, soc_remediations, events, ledger = await asyncio.to_thread(_load_report)
    if fmt == "md":
        lines = [
            f"# CYBER ARENA — Final Match Report ({match['name']})",
            f"- **State**: `{match['state']}` | **Rounds Completed**: `{match['current_round']}` | **Generated (UTC)**: `{utc_now()}`",
            "",
            "## 1. Final Global Leaderboard",
            "| Rank | Team | Side | Scenario | Score | Flags | Remediated |",
            "|---|---|---|---|---:|---:|---:|",
        ]
        for idx, t in enumerate(leaderboard, 1):
            lines.append(f"| {idx} | {t['name']} | {t['side'].upper()} | {t['scenario_name'] or '-'} | {t['score']} | {t['flags_captured']} | {t['vulns_patched']} |")
        lines += ["", "## 2. Verified Blue Team SOC Remediations", "| Scenario | Squad | Problem | Tier | Status | Points | Action |", "|---|---|---|---|---|---:|---|"]
        for sr in soc_remediations:
            lines.append(f"| {sr['scenario_name']} | {sr['team_name']} | {sr['service_name']} | {(sr['fix_tier'] or 'basic').upper()} | {sr['status']} | {sr['points_awarded'] or 0} | {sr['containment_action']} |")
        lines += ["", "## 3. Chronological Audit Timeline"]
        for e in events:
            lines.append(f"- `{e['created_at']}` | **{e['event_type']}** | {e['actor']} ({e['team_name']}) — {e['description']} `{e['framework_tag']}`")
        return PlainTextResponse(
            "\n".join(lines),
            headers={"Content-Disposition": 'attachment; filename="cyber-arena-final-report.md"'},
        )
    return templates.TemplateResponse(
        "report.html",
        {"request": request, "match": match, "leaderboard": leaderboard, "soc_remediations": soc_remediations, "events": events, "ledger": ledger, "generated_at": utc_now()},
    )


# ---------------------------------------------------------------------------
# Live HTMX Partials & JSON Summary (Short-TTL Cached for 26-30 Users)
# ---------------------------------------------------------------------------
@app.get("/api/live/summary")
async def live_summary(request: Request):
    user = await get_current_user_async(request)
    if not user:
        return JSONResponse({"error": "unauthenticated"}, status_code=401)

    uid = int(user["id"])
    team = user["team"]
    tid = int(team["team_id"]) if team else None
    side = team["side"] if team else None
    sc_id = team["scenario_id"] if team else None

    now_mono = time.monotonic()
    global_data = _summary_global_cache.get("payload")
    if global_data is None or (now_mono - _summary_global_cache["ts"]) >= _SUMMARY_GLOBAL_TTL:
        def _load_global():
            conn = get_conn()
            try:
                match = get_match_context(conn)
                bundle = get_structured_leaderboards(conn)
                return {"match": match, **bundle}
            finally:
                conn.close()

        global_data = await asyncio.to_thread(_load_global)
        _summary_global_cache["ts"] = time.monotonic()
        _summary_global_cache["payload"] = global_data

    user_cache_key = (uid, tid)
    u_entry = _summary_user_cache.get(user_cache_key)
    if u_entry is not None and (now_mono - u_entry[0]) < _SUMMARY_USER_TTL:
        user_slice = u_entry[1]
    else:
        match_snap = global_data["match"]

        def _load_user_slice():
            conn = get_conn()
            try:
                team_score = get_team_score(conn, tid) if tid else 0
                my_score = 0
                if tid:
                    row = conn.execute(
                        "SELECT COALESCE(SUM(points_delta), 0) AS pts FROM score_ledger WHERE team_id = ? AND actor_id = ?",
                        (tid, uid),
                    ).fetchone()
                    my_score = int(row["pts"]) if row else 0
                slice_out: dict[str, Any] = {
                    "team_score": team_score,
                    "my_score": my_score,
                }
                if side == "red" and tid:
                    missions = _build_red_missions_for_user(
                        conn, uid, tid, sc_id, int(match_snap.get("elapsed_seconds") or 0)
                    )
                    teammate_progress = _get_teammate_progress(conn, tid, sc_id, len(missions))
                    completed, solved_cnt, total_m = _get_red_user_completion(
                        conn, uid, team, user.get("red_completed_at")
                    )
                    max_cap = min(int(team.get("max_members") or MAX_TEAM_MEMBERS), MAX_TEAM_MEMBERS)
                    slice_out.update(
                        {
                            "missions": missions,
                            "teammate_progress": teammate_progress,
                            "team_member_count": len(teammate_progress),
                            "max_members": max_cap,
                            "solved_count": solved_cnt,
                            "total_missions": total_m,
                            "user_completed": completed,
                        }
                    )
                elif side == "blue" and tid:
                    slice_out["remediation_problems"] = _get_blue_remediation_context(
                        conn, sc_id, tid, match_snap
                    )
                    slice_out["soc_reports"] = _get_blue_soc_reports_enriched(conn, tid, uid)
                return slice_out
            finally:
                conn.close()

        user_slice = await asyncio.to_thread(_load_user_slice)
        if len(_summary_user_cache) >= _USER_CACHE_MAX:
            _summary_user_cache.clear()
        _summary_user_cache[user_cache_key] = (time.monotonic(), user_slice)

    resp_payload: dict[str, Any] = {
        "match": global_data["match"],
        "team_score": user_slice["team_score"],
        "my_score": user_slice["my_score"],
        "leaderboard": global_data["leaderboard"],
        "red_leaderboard": global_data["red_leaderboard"],
        "blue_leaderboard": global_data["blue_leaderboard"],
        "unified_leaderboard": global_data["unified_leaderboard"],
        "best_red": global_data["best_red"],
        "best_blue": global_data["best_blue"],
        "best_overall": global_data["best_overall"],
        "scenario_flag_counts": global_data["scenario_flag_counts"],
    }
    if side == "red":
        resp_payload.update(
            {
                "missions": user_slice.get("missions", []),
                "teammate_progress": user_slice.get("teammate_progress", []),
                "team_member_count": user_slice.get("team_member_count", 0),
                "max_members": user_slice.get("max_members", MAX_TEAM_MEMBERS),
                "solved_count": user_slice.get("solved_count", 0),
                "total_missions": user_slice.get("total_missions", 0),
                "user_completed": user_slice.get("user_completed", False),
            }
        )
    elif side == "blue":
        resp_payload.update(
            {
                "remediation_problems": user_slice.get("remediation_problems", []),
                "soc_reports": user_slice.get("soc_reports", []),
            }
        )
    if user["role"] in ("doctor", "admin"):
        resp_payload["finished_red_users"] = global_data["finished_red_users"]
        resp_payload["special_help_log"] = global_data["special_help_log"]

    return JSONResponse(resp_payload)
