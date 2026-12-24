#!/usr/bin/env python3
"""Local-only web dashboard for STAR SHIELD AI offline sensor events."""
from __future__ import annotations

import argparse
import json
import sqlite3
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

HTML_PATH = Path(__file__).with_name("local_dashboard.html")


def read_events(database: Path, limit: int = 200):
    if not database.is_file():
        return []
    with sqlite3.connect(f"file:{database.resolve()}?mode=ro", uri=True, timeout=5) as conn:
        conn.row_factory = sqlite3.Row
        try:
            rows = conn.execute(
                "SELECT id, prediction, is_attack, confidence, source, timestamp "
                "FROM local_events ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        except sqlite3.OperationalError:
            return []
    return [dict(row) for row in rows]


def make_handler(database: Path):
    class Handler(BaseHTTPRequestHandler):
        def send_bytes(self, status, content_type, payload):
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(payload)

        def do_GET(self):
            route = urlparse(self.path).path
            if route == "/":
                try:
                    payload = HTML_PATH.read_bytes()
                except OSError:
                    self.send_bytes(500, "text/plain; charset=utf-8",
                                    b"Local dashboard HTML file is missing.")
                    return
                self.send_bytes(200, "text/html; charset=utf-8", payload)
                return
            if route == "/api/events":
                try:
                    events = read_events(database)
                    result = {
                        "success": True,
                        "events": events,
                        "total": len(events),
                        "threats": sum(bool(item["is_attack"]) for item in events),
                        "benign": sum(not bool(item["is_attack"]) for item in events),
                    }
                    payload = json.dumps(result).encode("utf-8")
                    self.send_bytes(200, "application/json; charset=utf-8", payload)
                except (OSError, sqlite3.Error) as exc:
                    payload = json.dumps({"success": False, "error": str(exc)}).encode()
                    self.send_bytes(500, "application/json; charset=utf-8", payload)
                return
            self.send_bytes(404, "text/plain; charset=utf-8", b"Not found")

        def log_message(self, fmt, *args):
            print("[LOCAL DASHBOARD]", fmt % args)

    return Handler


def main():
    parser = argparse.ArgumentParser(description="STAR SHIELD AI local dashboard")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--database", type=Path, default=Path("data/starshield_local.db"))
    args = parser.parse_args()
    if args.port < 1 or args.port > 65535:
        parser.error("--port must be between 1 and 65535")
    if args.host not in ("127.0.0.1", "localhost"):
        parser.error("For safety, the local dashboard only binds to localhost.")
    database = args.database.resolve()
    server = ThreadingHTTPServer((args.host, args.port), make_handler(database))
    print("STAR SHIELD AI — Local Offline Dashboard")
    print(f"Dashboard: http://127.0.0.1:{args.port}")
    print(f"Database:  {database}")
    print("Localhost only. Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nLocal dashboard stopped.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
