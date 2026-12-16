import sqlite3
from pathlib import Path
from datetime import datetime

BASE = Path(__file__).resolve().parent
DB_PATH = BASE / "data" / "cybershield.db"

def get_connection():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=15)
    conn.execute("PRAGMA foreign_keys = ON")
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
            CREATE TABLE IF NOT EXISTS alert_status (
                event_id INTEGER PRIMARY KEY,
                status TEXT NOT NULL DEFAULT 'OPEN',
                note TEXT NOT NULL DEFAULT '',
                updated_at TEXT NOT NULL,
                FOREIGN KEY(event_id) REFERENCES security_events(id)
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

def get_analytics(days=7):
    days = max(1, min(int(days), 30))
    init_db()
    with get_connection() as conn:
        daily_rows = conn.execute("""
            SELECT date(timestamp) AS day,
                   COUNT(*) AS total,
                   SUM(CASE WHEN is_attack = 1 THEN 1 ELSE 0 END) AS attacks,
                   SUM(CASE WHEN is_attack = 0 THEN 1 ELSE 0 END) AS benign
            FROM security_events
            WHERE date(timestamp) >= date('now', ?)
            GROUP BY date(timestamp)
            ORDER BY day ASC
        """, (f"-{days - 1} days",)).fetchall()
        class_rows = conn.execute("""
            SELECT prediction AS label, COUNT(*) AS total
            FROM security_events
            GROUP BY prediction ORDER BY total DESC LIMIT 10
        """).fetchall()
        source_rows = conn.execute("""
            SELECT COALESCE(source, 'Unknown') AS source, COUNT(*) AS total
            FROM security_events
            GROUP BY source ORDER BY total DESC LIMIT 10
        """).fetchall()
    by_day = {row["day"]: dict(row) for row in daily_rows}
    from datetime import date, timedelta
    today = date.today()
    daily = []
    for offset in range(days - 1, -1, -1):
        key = (today - timedelta(days=offset)).isoformat()
        daily.append(by_day.get(key, {"day": key, "total": 0, "attacks": 0, "benign": 0}))
    return {
        "days": daily,
        "class_distribution": [dict(row) for row in class_rows],
        "source_distribution": [dict(row) for row in source_rows]
    }


def get_statistics():
    init_db()
    with get_connection() as conn:
        total = conn.execute("SELECT COUNT(*) FROM security_events").fetchone()[0]
        attacks = conn.execute("SELECT COUNT(*) FROM security_events WHERE is_attack=1").fetchone()[0]
        return {"total_events": total, "attacks_detected": attacks, "benign_events": total - attacks}

def clear_events():
    """Clear all event-linked records before removing events (local maintenance only)."""
    init_db()
    with get_connection() as conn:
        conn.execute("DELETE FROM alert_status")
        conn.execute("DELETE FROM prevention_actions")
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
    init_db()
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


def set_alert_status(event_id, status, note=""):
    if status not in {"ACKNOWLEDGED", "RESOLVED", "OPEN"}:
        return None, "invalid_status"
    init_db()
    with get_connection() as conn:
        event = conn.execute("SELECT id, is_attack FROM security_events WHERE id = ?", (event_id,)).fetchone()
        if not event:
            return None, "event_not_found"
        if not event["is_attack"]:
            return None, "event_not_attack"
        conn.execute("""
            INSERT INTO alert_status (event_id, status, note, updated_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(event_id) DO UPDATE SET
                status = excluded.status,
                note = excluded.note,
                updated_at = excluded.updated_at
        """, (event_id, status, note, datetime.now().isoformat()))
        row = conn.execute("SELECT * FROM alert_status WHERE event_id = ?", (event_id,)).fetchone()
        return dict(row), None


def get_alerts(limit=100):
    init_db()
    with get_connection() as conn:
        rows = conn.execute("""
            SELECT e.*, COALESCE(a.status, 'OPEN') AS alert_status,
                   COALESCE(a.note, '') AS alert_note, a.updated_at AS alert_updated_at
            FROM security_events e
            LEFT JOIN alert_status a ON a.event_id = e.id
            WHERE e.is_attack = 1
            ORDER BY e.id DESC LIMIT ?
        """, (limit,)).fetchall()
        return [dict(row) for row in rows]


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
