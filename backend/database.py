import sqlite3
from pathlib import Path
from datetime import datetime

BASE = Path(__file__).resolve().parent
DB_PATH = BASE / "data" / "cybershield.db"

def get_connection():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with get_connection() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS security_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_name TEXT NOT NULL,
                prediction TEXT NOT NULL,
                is_attack INTEGER NOT NULL,
                severity TEXT NOT NULL,
                source TEXT DEFAULT 'AI Detection',
                timestamp TEXT NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS prevention_actions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id INTEGER NOT NULL,
                action_type TEXT NOT NULL DEFAULT 'SIMULATED_BLOCK',
                status TEXT NOT NULL DEFAULT 'PENDING',
                reason TEXT NOT NULL,
                requested_at TEXT NOT NULL,
                approved_at TEXT,
                rolled_back_at TEXT,
                FOREIGN KEY(event_id) REFERENCES security_events(id)
            )
        """)

def save_event(event_name, prediction, is_attack, severity="Medium", source="AI Detection"):
    init_db()
    with get_connection() as conn:
        cur = conn.execute("""
            INSERT INTO security_events
            (event_name, prediction, is_attack, severity, source, timestamp)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (event_name, prediction, int(bool(is_attack)), severity, source, datetime.now().isoformat()))
        return cur.lastrowid

def get_events(limit=100):
    init_db()
    with get_connection() as conn:
        rows = conn.execute("SELECT * FROM security_events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(row) for row in rows]

def get_statistics():
    init_db()
    with get_connection() as conn:
        total = conn.execute("SELECT COUNT(*) FROM security_events").fetchone()[0]
        attacks = conn.execute("SELECT COUNT(*) FROM security_events WHERE is_attack=1").fetchone()[0]
        return {"total_events": total, "attacks_detected": attacks, "benign_events": total - attacks}

def clear_events():
    init_db()
    with get_connection() as conn:
        conn.execute("DELETE FROM security_events")

def create_prevention_action(event_id, reason):
    init_db()
    with get_connection() as conn:
        event = conn.execute(
            "SELECT id, is_attack FROM security_events WHERE id = ?", (event_id,)
        ).fetchone()
        if not event:
            return None, "event_not_found"
        if not event["is_attack"]:
            return None, "event_not_attack"
        cur = conn.execute("""
            INSERT INTO prevention_actions
            (event_id, action_type, status, reason, requested_at)
            VALUES (?, 'SIMULATED_BLOCK', 'PENDING', ?, ?)
        """, (event_id, reason, datetime.now().isoformat()))
        row = conn.execute(
            "SELECT * FROM prevention_actions WHERE id = ?", (cur.lastrowid,)
        ).fetchone()
        return dict(row), None


def update_prevention_action(action_id, expected_status, new_status):
    timestamp_column = {
        "SIMULATED_BLOCKED": "approved_at",
        "ROLLED_BACK": "rolled_back_at"
    }.get(new_status)
    if not timestamp_column:
        return None, "invalid_status"
    with get_connection() as conn:
        cur = conn.execute(
            f"UPDATE prevention_actions SET status = ?, {timestamp_column} = ? "
            "WHERE id = ? AND status = ?",
            (new_status, datetime.now().isoformat(), action_id, expected_status)
        )
        if cur.rowcount != 1:
            row = conn.execute(
                "SELECT * FROM prevention_actions WHERE id = ?", (action_id,)
            ).fetchone()
            return (dict(row), "invalid_transition") if row else (None, "action_not_found")
        row = conn.execute(
            "SELECT * FROM prevention_actions WHERE id = ?", (action_id,)
        ).fetchone()
        return dict(row), None


def get_prevention_actions(limit=50):
    init_db()
    with get_connection() as conn:
        rows = conn.execute("""
            SELECT p.*, e.event_name, e.prediction, e.severity, e.source
            FROM prevention_actions p
            JOIN security_events e ON e.id = p.event_id
            ORDER BY p.id DESC LIMIT ?
        """, (limit,)).fetchall()
        return [dict(row) for row in rows]
