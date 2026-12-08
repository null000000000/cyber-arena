import hashlib
import os
import random
import re
import secrets
import sqlite3
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable, TypeVar

DB_PATH = Path(os.getenv("ARENA_DB_PATH", "/app/data/arena.db"))
BACKUP_DIR = Path(os.getenv("ARENA_BACKUP_DIR", "/app/backups"))
MAX_TEAM_MEMBERS = max(6, int(os.getenv("MAX_TEAM_MEMBERS", "8")))

T = TypeVar("T")


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def hash_password(password: str, salt: str | None = None) -> str:
    salt = salt or secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120_000)
    return f"{salt}${dk.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        salt, digest = stored.split("$", 1)
        return secrets.compare_digest(hash_password(password, salt), stored)
    except ValueError:
        return False


def hash_flag(flag_text: str) -> str:
    return hashlib.sha256(flag_text.strip().encode("utf-8")).hexdigest()


# 12 Scenario-Isolated 128-Bit CSPRNG Flags (3 Scenarios x 4 Stages)
SCENARIO_FLAG_SETS: dict[str, dict[str, str]] = {
    "scenario-1": {
        "FTP Enumeration Flag": "FLAG{S1_F1_1fcda1c40285f9565549a361a4f9fb9d}",
        "SMB User Access Flag": "FLAG{S1_F2_5a63707b30404fcd90b1ac481b5577e6}",
        "SMB Root Access Flag": "FLAG{S1_F4_2fe98732c6a43da2314359fa230be8ca}",
        "Web Admin Panel Flag": "FLAG{S1_F3_45a553446338e9bd81b62ef57edbc852}",
    },
    "scenario-2": {
        "FTP Enumeration Flag": "FLAG{S2_F1_94d2526e8bb1265977ec12d2a68751e4}",
        "SMB User Access Flag": "FLAG{S2_F2_97cdd783ca4458bad1159ac474310e15}",
        "SMB Root Access Flag": "FLAG{S2_F4_b6845228e6474d4bbe89ebaabbf1fd2a}",
        "Web Admin Panel Flag": "FLAG{S2_F3_d17f0a08d3b92c91e254786a6f89884e}",
    },
    "scenario-3": {
        "FTP Enumeration Flag": "FLAG{S3_F1_d58e6cb453b64abb3b6906d7e5817838}",
        "SMB User Access Flag": "FLAG{S3_F2_18938a298dc4925103dee32319a998f8}",
        "SMB Root Access Flag": "FLAG{S3_F4_20d7559be0298c500b45211636642c3e}",
        "Web Admin Panel Flag": "FLAG{S3_F3_2556be2582f2fa619d9a2ff460f5699a}",
    },
}

DEFAULT_MISSIONS: list[dict] = [
    {
        "title": "FTP Enumeration Flag",
        "target_name": "metasploitable",
        "description": "Enumerate anonymous FTP shares to recover leaked operational documents and the initial access flag.",
        "difficulty": "easy",
        "points": 100,
        "mitre_id": "T1595.002",
        "service": "FTP",
        "hint_text": "Check anonymous FTP files carefully — filter out policy decoys and inspect Base64-encoded backup credentials.",
        "hint_cost": 15,
        "flag": "FLAG{7f9c2e41b8a3d06591e24c7b}",
    },
    {
        "title": "SMB User Access Flag",
        "target_name": "metasploitable",
        "description": "Use recovered credentials to access the restricted finance SMB share and extract the audit flag.",
        "difficulty": "easy",
        "points": 150,
        "mitre_id": "T1021.002",
        "service": "SMB",
        "hint_text": "Decode the Base64 auditor credentials leaked on anonymous FTP to open finance_share.",
        "hint_cost": 15,
        "flag": "FLAG{3d8a6f19c4b2e705a8d193f4}",
    },
    {
        "title": "SMB Root Access Flag",
        "target_name": "metasploitable",
        "description": "Exploit the legacy Samba daemon to gain root access and retrieve /root/root_flag.txt.",
        "difficulty": "hard",
        "points": 250,
        "mitre_id": "T1210",
        "service": "SMB",
        "hint_text": (
            "Special Help: Exploit Samba 3.0.20 (usermap_script) on port 445 to read /root/root_flag.txt. "
            "IMPORTANT: Set Metasploit LHOST to the IP address from your WireGuard .conf file (10.8.0.x), "
            "not your local interface IP."
        ),
        "hint_cost": 70,
        "flag": "FLAG{e5b14a92d7c83f6019e4b2a7}",
    },
    {
        "title": "Web Admin Panel Flag",
        "target_name": "web_admin",
        "description": "Locate the hidden enterprise admin portal and exploit authentication weaknesses to extract the admin flag token.",
        "difficulty": "medium",
        "points": 200,
        "mitre_id": "T1190",
        "service": "HTTP",
        "hint_text": "Inspect robots.txt or enumerate directories to locate /admin-panel/ and test authentication for SQL injection.",
        "hint_cost": 100,
        "flag": "FLAG{9a4e1c83f2d67b0584c9e1d2}",
    },
]

LEGACY_FLAG_HASHES: dict[str, dict] = {
    "db197f220a1c5e4ee4a68974a2dffa563ea41c93636779869e42463b2f2ec684": DEFAULT_MISSIONS[0],
    "016294df9e83d2d8cd57097ced7d095f80019213b0fddb648c2743b0b4bf7be7": DEFAULT_MISSIONS[1],
    "3ab65195b2e0b3ee6f1b3daffd5c3e0e5eeded807911a4d5b320e9ebb880776b": DEFAULT_MISSIONS[2],
    "8eea98b3e4df7224de69c03639763d808aeee9275940983814ba6170cd11d622": DEFAULT_MISSIONS[3],
}


def get_conn() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH), timeout=15.0, check_same_thread=False, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=10000;")
    conn.execute("PRAGMA foreign_keys=ON;")
    return conn


def execute_write_tx(fn: Callable[[sqlite3.Connection], T], retries: int = 8) -> T:
    """Execute a write callback inside an explicit BEGIN IMMEDIATE transaction with SQLITE_BUSY retry."""
    last_exc: Exception | None = None
    for attempt in range(retries):
        conn = get_conn()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            result = fn(conn)
            conn.execute("COMMIT;")
            return result
        except sqlite3.OperationalError as exc:
            try:
                conn.execute("ROLLBACK;")
            except Exception:
                pass
            msg = str(exc).lower()
            if ("locked" in msg or "busy" in msg) and attempt < retries - 1:
                last_exc = exc
                time.sleep(0.02 + random.uniform(0.01, 0.05) * (attempt + 1))
                continue
            raise
        except Exception:
            try:
                conn.execute("ROLLBACK;")
            except Exception:
                pass
            raise
        finally:
            conn.close()
    raise last_exc or sqlite3.OperationalError("database is locked")


def init_db() -> None:
    conn = get_conn()
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    cur = conn.cursor()
    cur.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'student',
            status TEXT NOT NULL DEFAULT 'active',
            vpn_ip TEXT UNIQUE,
            red_completed_at TEXT,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS sessions (
            token_hash TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            expires_at TEXT NOT NULL,
            revoked_at TEXT,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS matches (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            state TEXT NOT NULL DEFAULT 'DRAFT',
            round_seconds INTEGER NOT NULL DEFAULT 25,
            current_round INTEGER NOT NULL DEFAULT 0,
            next_check_at TEXT,
            started_at TEXT,
            paused_at TEXT,
            finished_at TEXT,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS scenarios (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            match_id INTEGER NOT NULL REFERENCES matches(id) ON DELETE CASCADE,
            slug TEXT UNIQUE NOT NULL,
            name TEXT NOT NULL,
            subnet_cidr TEXT NOT NULL,
            target_msf_host TEXT NOT NULL,
            target_dvwa_host TEXT NOT NULL,
            red_team_id INTEGER,
            blue_team_id INTEGER,
            status TEXT NOT NULL DEFAULT 'ready',
            emergency_reset_seq INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS teams (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            match_id INTEGER NOT NULL REFERENCES matches(id) ON DELETE CASCADE,
            scenario_id INTEGER REFERENCES scenarios(id),
            name TEXT UNIQUE NOT NULL,
            side TEXT NOT NULL CHECK(side IN ('red', 'blue')),
            leader_id INTEGER NOT NULL REFERENCES users(id),
            max_members INTEGER NOT NULL DEFAULT 8,
            status TEXT NOT NULL DEFAULT 'forming',
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS team_members (
            user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
            team_id INTEGER NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
            joined_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS join_requests (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            team_id INTEGER NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
            status TEXT NOT NULL DEFAULT 'pending',
            reviewed_by INTEGER REFERENCES users(id),
            created_at TEXT NOT NULL,
            UNIQUE(user_id, team_id)
        );

        CREATE TABLE IF NOT EXISTS missions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scenario_id INTEGER REFERENCES scenarios(id),
            target_name TEXT NOT NULL DEFAULT 'metasploitable',
            title TEXT NOT NULL,
            description TEXT NOT NULL DEFAULT '',
            difficulty TEXT NOT NULL CHECK(difficulty IN ('easy', 'medium', 'hard')),
            points INTEGER NOT NULL DEFAULT 100,
            mitre_id TEXT NOT NULL DEFAULT 'T1190',
            service TEXT NOT NULL DEFAULT 'HTTP',
            hint_text TEXT NOT NULL DEFAULT '',
            hint_cost INTEGER NOT NULL DEFAULT 25,
            flag_sha256 TEXT NOT NULL,
            is_active INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS hint_unlocks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            team_id INTEGER NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
            mission_id INTEGER NOT NULL REFERENCES missions(id) ON DELETE CASCADE,
            unlocked_by INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            cost INTEGER NOT NULL DEFAULT 0,
            unlocked_at TEXT NOT NULL,
            UNIQUE(unlocked_by, mission_id)
        );

        CREATE TABLE IF NOT EXISTS submissions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            match_id INTEGER NOT NULL REFERENCES matches(id),
            team_id INTEGER NOT NULL REFERENCES teams(id),
            user_id INTEGER NOT NULL REFERENCES users(id),
            mission_id INTEGER REFERENCES missions(id),
            idempotency_key TEXT UNIQUE NOT NULL,
            is_correct INTEGER NOT NULL DEFAULT 0,
            is_first_blood INTEGER NOT NULL DEFAULT 0,
            points_awarded INTEGER NOT NULL DEFAULT 0,
            submitted_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS score_ledger (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            match_id INTEGER NOT NULL REFERENCES matches(id),
            scenario_id INTEGER REFERENCES scenarios(id),
            team_id INTEGER NOT NULL REFERENCES teams(id),
            actor_id INTEGER REFERENCES users(id),
            event_type TEXT NOT NULL,
            reference_id TEXT,
            points_delta INTEGER NOT NULL,
            idempotency_key TEXT UNIQUE NOT NULL,
            evidence TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS service_checks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scenario_id INTEGER NOT NULL REFERENCES scenarios(id),
            team_id INTEGER REFERENCES teams(id),
            service_name TEXT NOT NULL,
            host TEXT NOT NULL,
            port INTEGER NOT NULL,
            status TEXT NOT NULL,
            latency_ms INTEGER NOT NULL DEFAULT 0,
            detail TEXT NOT NULL DEFAULT '',
            checked_at TEXT NOT NULL,
            UNIQUE(scenario_id, service_name)
        );

        CREATE TABLE IF NOT EXISTS patch_checks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scenario_id INTEGER NOT NULL REFERENCES scenarios(id),
            team_id INTEGER REFERENCES teams(id),
            vuln_name TEXT NOT NULL,
            mitre_id TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'VULNERABLE',
            points_awarded INTEGER NOT NULL DEFAULT 0,
            evidence TEXT NOT NULL DEFAULT '',
            checked_at TEXT NOT NULL,
            UNIQUE(scenario_id, vuln_name)
        );

        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            match_id INTEGER NOT NULL REFERENCES matches(id),
            scenario_id INTEGER REFERENCES scenarios(id),
            event_type TEXT NOT NULL,
            actor TEXT NOT NULL,
            team_name TEXT NOT NULL DEFAULT '',
            description TEXT NOT NULL,
            framework_tag TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS soc_reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scenario_id INTEGER NOT NULL REFERENCES scenarios(id),
            team_id INTEGER NOT NULL REFERENCES teams(id),
            user_id INTEGER NOT NULL REFERENCES users(id),
            username TEXT NOT NULL,
            mission_id INTEGER REFERENCES missions(id),
            problem_key TEXT NOT NULL DEFAULT '',
            fix_tier TEXT NOT NULL DEFAULT 'basic',
            estimated_points INTEGER NOT NULL DEFAULT 100,
            is_alternate INTEGER NOT NULL DEFAULT 0,
            points_delta INTEGER NOT NULL DEFAULT 0,
            prior_points_revoked INTEGER NOT NULL DEFAULT 0,
            service_name TEXT NOT NULL,
            attack_type TEXT NOT NULL,
            containment_action TEXT NOT NULL,
            screenshot_filename TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'AWAITING_TEAM_APPROVAL',
            points_awarded INTEGER NOT NULL DEFAULT 0,
            admin_note TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            reviewed_at TEXT
        );

        CREATE TABLE IF NOT EXISTS soc_report_approvals (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            report_id INTEGER NOT NULL REFERENCES soc_reports(id) ON DELETE CASCADE,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            approved_at TEXT NOT NULL,
            UNIQUE(report_id, user_id)
        );

        CREATE TABLE IF NOT EXISTS final_assessments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            match_id INTEGER NOT NULL REFERENCES matches(id) ON DELETE CASCADE,
            scenario_id INTEGER NOT NULL REFERENCES scenarios(id) ON DELETE CASCADE,
            report_score REAL NOT NULL DEFAULT 0,
            presentation_score REAL NOT NULL DEFAULT 0,
            qa_score REAL NOT NULL DEFAULT 0,
            instructor_notes TEXT NOT NULL DEFAULT '',
            is_finalized INTEGER NOT NULL DEFAULT 0,
            updated_by TEXT NOT NULL DEFAULT '',
            updated_at TEXT NOT NULL,
            UNIQUE(match_id, scenario_id)
        );

        CREATE INDEX IF NOT EXISTS idx_ledger_team ON score_ledger(team_id);
        CREATE INDEX IF NOT EXISTS idx_events_created ON events(created_at DESC);
        CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
        CREATE INDEX IF NOT EXISTS idx_soc_reports_status ON soc_reports(status);
        CREATE INDEX IF NOT EXISTS idx_soc_approvals_report ON soc_report_approvals(report_id);
        CREATE UNIQUE INDEX IF NOT EXISTS idx_sub_user_mission_correct ON submissions(match_id, user_id, mission_id) WHERE is_correct = 1 AND mission_id IS NOT NULL;
        CREATE INDEX IF NOT EXISTS idx_sub_team_mission ON submissions(team_id, mission_id, is_correct);
        CREATE INDEX IF NOT EXISTS idx_sub_mission_correct ON submissions(mission_id, is_correct);
        """
    )

    # Idempotent migrations for existing databases
    user_cols = {r[1] for r in cur.execute("PRAGMA table_info(users)").fetchall()}
    if "red_completed_at" not in user_cols:
        cur.execute("ALTER TABLE users ADD COLUMN red_completed_at TEXT")

    sr_cols = {r[1] for r in cur.execute("PRAGMA table_info(soc_reports)").fetchall()}
    sr_migrations = [
        ("mission_id", "INTEGER REFERENCES missions(id)"),
        ("problem_key", "TEXT NOT NULL DEFAULT ''"),
        ("fix_tier", "TEXT NOT NULL DEFAULT 'basic'"),
        ("estimated_points", "INTEGER NOT NULL DEFAULT 100"),
        ("is_alternate", "INTEGER NOT NULL DEFAULT 0"),
        ("points_delta", "INTEGER NOT NULL DEFAULT 0"),
        ("prior_points_revoked", "INTEGER NOT NULL DEFAULT 0"),
    ]
    for col_name, col_def in sr_migrations:
        if col_name not in sr_cols:
            cur.execute(f"ALTER TABLE soc_reports ADD COLUMN {col_name} {col_def}")
    cur.execute("CREATE INDEX IF NOT EXISTS idx_soc_reports_team_problem ON soc_reports(team_id, problem_key, status)")
    team_cols = {r[1] for r in cur.execute("PRAGMA table_info(teams)").fetchall()}
    if "frozen_member_count" not in team_cols:
        cur.execute("ALTER TABLE teams ADD COLUMN frozen_member_count INTEGER")

    # Safe rebuild of hint_unlocks from UNIQUE(team_id, mission_id) -> UNIQUE(unlocked_by, mission_id) + cost column
    hu_sql_row = cur.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='hint_unlocks'").fetchone()
    hu_norm_sql = re.sub(r"\s+", "", (hu_sql_row[0] or "").lower()) if hu_sql_row else ""
    if hu_sql_row and "unique(unlocked_by,mission_id)" not in hu_norm_sql:
        cur.execute(
            """CREATE TABLE hint_unlocks_new (
                   id INTEGER PRIMARY KEY AUTOINCREMENT,
                   team_id INTEGER NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
                   mission_id INTEGER NOT NULL REFERENCES missions(id) ON DELETE CASCADE,
                   unlocked_by INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                   cost INTEGER NOT NULL DEFAULT 0,
                   unlocked_at TEXT NOT NULL,
                   UNIQUE(unlocked_by, mission_id)
               )"""
        )
        cur.execute(
            """INSERT OR IGNORE INTO hint_unlocks_new (id, team_id, mission_id, unlocked_by, cost, unlocked_at)
               SELECT h.id, h.team_id, h.mission_id, h.unlocked_by, COALESCE(m.hint_cost, 0), h.unlocked_at
               FROM hint_unlocks h
               LEFT JOIN missions m ON m.id = h.mission_id"""
        )
        cur.execute("DROP TABLE hint_unlocks")
        cur.execute("ALTER TABLE hint_unlocks_new RENAME TO hint_unlocks")
    else:
        hu_cols = {r[1] for r in cur.execute("PRAGMA table_info(hint_unlocks)").fetchall()}
        if "cost" not in hu_cols:
            cur.execute("ALTER TABLE hint_unlocks ADD COLUMN cost INTEGER NOT NULL DEFAULT 0")

    # Seed/Migrate Admin account only (ZERO hardcoded flags per user directive; admin vpn_ip=NULL so 10.8.0.2 stays free for Student #1)
    admin_user = os.getenv("ADMIN_USERNAME", "admin")
    admin_pass = os.getenv("ADMIN_PASSWORD", "CyberArena2026!")
    existing = cur.execute(
        "SELECT id, username, vpn_ip FROM users WHERE username = ? OR role IN ('doctor', 'admin') LIMIT 1",
        (admin_user,),
    ).fetchone()
    if existing:
        if existing["username"] != admin_user:
            cur.execute(
                "UPDATE users SET username = ?, role = 'admin', password_hash = ?, vpn_ip = NULL WHERE id = ?",
                (admin_user, hash_password(admin_pass), existing["id"]),
            )
        elif existing["vpn_ip"] == "10.8.0.2":
            cur.execute("UPDATE users SET vpn_ip = NULL WHERE id = ?", (existing["id"],))
    else:
        cur.execute(
            "INSERT INTO users (username, password_hash, role, status, vpn_ip, created_at) VALUES (?, ?, 'admin', 'active', NULL, ?)",
            (admin_user, hash_password(admin_pass), utc_now()),
        )

    # Raise max_members on any existing teams below configured threshold
    cur.execute("UPDATE teams SET max_members = ? WHERE max_members < ?", (MAX_TEAM_MEMBERS, MAX_TEAM_MEMBERS))

    # Ensure scenarios.emergency_reset_seq column exists for persistent firewall reset tracking
    sc_cols = {r[1] for r in cur.execute("PRAGMA table_info(scenarios)").fetchall()}
    if "emergency_reset_seq" not in sc_cols:
        cur.execute("ALTER TABLE scenarios ADD COLUMN emergency_reset_seq INTEGER NOT NULL DEFAULT 0")

    # Seed default match
    match = cur.execute("SELECT id FROM matches LIMIT 1").fetchone()
    if not match:
        round_sec = int(os.getenv("ROUND_SECONDS", "25"))
        cur.execute(
            "INSERT INTO matches (name, state, round_seconds, current_round, created_at) VALUES (?, 'DRAFT', ?, 0, ?)",
            ("CYBER ARENA — Graduation Cyber Range", round_sec, utc_now()),
        )
        match_id = cur.lastrowid
        # Seed 3 Parallel Scenarios (all isolated targets in lab_net 10.99.1.{11,21,31})
        scenarios = [
            ("scenario-1", "Scenario 1 (Arena A)", "10.99.1.11/32", "target-msf-1", "target-msf-1"),
            ("scenario-2", "Scenario 2 (Arena B)", "10.99.1.21/32", "target-msf-2", "target-msf-2"),
            ("scenario-3", "Scenario 3 (Arena C)", "10.99.1.31/32", "target-msf-3", "target-msf-3"),
        ]
        for slug, name, cidr, msf_host, dvwa_host in scenarios:
            cur.execute(
                """INSERT INTO scenarios (match_id, slug, name, subnet_cidr, target_msf_host, target_dvwa_host, status, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, 'ready', ?)""",
                (match_id, slug, name, cidr, msf_host, dvwa_host, utc_now()),
            )
    else:
        # Normalize stale display subnet strings if present
        cur.execute("UPDATE scenarios SET subnet_cidr = '10.99.1.11/32', target_dvwa_host = 'target-msf-1' WHERE slug = 'scenario-1' AND subnet_cidr = '10.99.1.0/24'")
        cur.execute("UPDATE scenarios SET subnet_cidr = '10.99.1.21/32', target_dvwa_host = 'target-msf-2' WHERE slug = 'scenario-2' AND subnet_cidr = '10.99.2.0/24'")
        cur.execute("UPDATE scenarios SET subnet_cidr = '10.99.1.31/32', target_dvwa_host = 'target-msf-3' WHERE slug = 'scenario-3' AND subnet_cidr = '10.99.3.0/24'")

    # Ensure 12 Scenario-Isolated Active Missions (3 Scenarios x 4 Stages) — Zero cross-scenario flag sharing!
    # Deactivate legacy global (scenario_id IS NULL) missions non-destructively so historical submissions stay intact.
    cur.execute(
        "UPDATE missions SET is_active = 0 WHERE scenario_id IS NULL AND target_name != 'juiceshop_auto'"
    )
    sc_rows = cur.execute("SELECT id, slug FROM scenarios ORDER BY id ASC").fetchall()
    now_ts = utc_now()
    for sc in sc_rows:
        sc_id = int(sc["id"])
        sc_slug = sc["slug"]
        flag_map = SCENARIO_FLAG_SETS.get(sc_slug)
        if not flag_map:
            continue
        for spec in DEFAULT_MISSIONS:
            flag_val = flag_map.get(spec["title"], spec["flag"])
            f_hash = hash_flag(flag_val)
            existing = cur.execute(
                "SELECT id, flag_sha256, is_active FROM missions WHERE scenario_id = ? AND title = ?",
                (sc_id, spec["title"]),
            ).fetchone()
            if not existing:
                cur.execute(
                    """INSERT INTO missions
                       (scenario_id, target_name, title, description, difficulty, points, mitre_id, service, hint_text, hint_cost, flag_sha256, is_active, created_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)""",
                    (
                        sc_id,
                        spec["target_name"],
                        spec["title"],
                        spec["description"],
                        spec["difficulty"],
                        spec["points"],
                        spec["mitre_id"],
                        spec["service"],
                        spec["hint_text"],
                        spec["hint_cost"],
                        f_hash,
                        now_ts,
                    ),
                )
            elif int(existing["is_active"] or 0) != 1:
                # Preserve existing flag_sha256 so dynamic per-match CSPRNG flag rotations
                # (scripts/rotate-match-flags.ps1) are NEVER overwritten on portal restart!
                cur.execute(
                    """UPDATE missions
                       SET target_name = ?, description = ?, difficulty = ?, points = ?,
                           mitre_id = ?, service = ?, hint_text = ?, hint_cost = ?, is_active = 1
                       WHERE id = ?""",
                    (
                        spec["target_name"],
                        spec["description"],
                        spec["difficulty"],
                        spec["points"],
                        spec["mitre_id"],
                        spec["service"],
                        spec["hint_text"],
                        spec["hint_cost"],
                        existing["id"],
                    ),
                )

    conn.commit()
    conn.close()


def assign_next_vpn_ip(conn: sqlite3.Connection, role: str = "student") -> str | None:
    # Real VPN IPs (10.8.0.2+) are assigned authoritatively by wg-easy on /api/vpn/config download.
    return None


def record_event(
    conn: sqlite3.Connection,
    match_id: int,
    event_type: str,
    actor: str,
    description: str,
    team_name: str = "",
    scenario_id: int | None = None,
    framework_tag: str = "",
) -> None:
    conn.execute(
        """INSERT INTO events (match_id, scenario_id, event_type, actor, team_name, description, framework_tag, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        (match_id, scenario_id, event_type, actor, team_name, description, framework_tag, utc_now()),
    )


def add_ledger_entry(
    conn: sqlite3.Connection,
    match_id: int,
    team_id: int,
    event_type: str,
    points_delta: int,
    idempotency_key: str,
    scenario_id: int | None = None,
    actor_id: int | None = None,
    reference_id: str = "",
    evidence: str = "",
) -> bool:
    try:
        conn.execute(
            """INSERT INTO score_ledger
               (match_id, scenario_id, team_id, actor_id, event_type, reference_id, points_delta, idempotency_key, evidence, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (match_id, scenario_id, team_id, actor_id, event_type, reference_id, points_delta, idempotency_key, evidence, utc_now()),
        )
        return True
    except sqlite3.IntegrityError:
        return False


def get_team_score(conn: sqlite3.Connection, team_id: int) -> int:
    row = conn.execute("SELECT COALESCE(SUM(points_delta), 0) AS total FROM score_ledger WHERE team_id = ?", (team_id,)).fetchone()
    return int(row["total"]) if row else 0


def backup_db() -> str:
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    dest = BACKUP_DIR / f"arena_backup_{ts}.db"
    src = get_conn()
    dst = sqlite3.connect(str(dest))
    with dst:
        src.backup(dst)
    dst.close()
    src.close()
    # Keep rolling last 20 backups to protect 30.2 GB disk budget
    backups = sorted(BACKUP_DIR.glob("arena_backup_*.db"))
    for old in backups[:-20]:
        old.unlink(missing_ok=True)
    return str(dest)
