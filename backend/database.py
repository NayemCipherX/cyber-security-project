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
