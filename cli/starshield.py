#!/usr/bin/env python3
"""STAR SHIELD AI command-line client with remote and local workflows."""
from __future__ import annotations

import argparse
import json
import sys
import subprocess
from pathlib import Path
import urllib.error
import urllib.request

DEFAULT_API = "https://cybershield-ai-api-dzrt.onrender.com"
DEFAULT_TIMEOUT = 60
PROJECT_ROOT = Path(__file__).resolve().parents[1]


def project_path(path: Path) -> Path:
    """Resolve relative data/model paths from the repository, not the caller's cwd."""
    return path if path.is_absolute() else PROJECT_ROOT / path


def request_json(url: str, timeout: int = DEFAULT_TIMEOUT):
    req = urllib.request.Request(
        url, headers={"Accept": "application/json", "User-Agent": "star-shield-cli/0.2"}
    )
    with urllib.request.urlopen(req, timeout=timeout) as response:
        return json.loads(response.read().decode("utf-8"))


def show_json(data):
    print(json.dumps(data, indent=2, ensure_ascii=False))


def command_doctor(args):
    base = args.api_url.rstrip("/")
    print("STAR SHIELD AI — System Doctor")
    print("API:", base)
    print(f"Timeout: {args.timeout}s")
    try:
        health = request_json(base + "/health", timeout=args.timeout)
        print("[OK] API is reachable")
        show_json(health)
        if health.get("model_loaded") is False:
            print("[WARN] API is online but its AI model is not loaded.")
            return 2
        return 0
    except urllib.error.HTTPError as exc:
        print(f"[ERROR] API returned HTTP {exc.code}")
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        print(f"[ERROR] API request failed: {exc}")
    return 1


def command_incidents(args):
    try:
        payload = request_json(args.api_url.rstrip("/") + "/events", args.timeout)
    except (urllib.error.URLError, TimeoutError, urllib.error.HTTPError,
            json.JSONDecodeError) as exc:
        print(f"[ERROR] Could not retrieve incidents: {exc}", file=sys.stderr)
        return 1

    events = payload.get("events", []) if isinstance(payload, dict) else []
    if not events:
        print("No incidents found in the API database.")
        return 0

    print(f"STAR SHIELD AI — Latest {min(len(events), args.limit)} events")
    print("-" * 88)
    for event in events[:args.limit]:
        status = "ATTACK" if event.get("is_attack") else "BENIGN"
        print(
            f"#{event.get('id', '?')} | {status:<6} | "
            f"{event.get('prediction', 'UNKNOWN')} | "
            f"{event.get('severity', 'N/A')} | "
            f"{event.get('timestamp', '')}"
        )
        if args.verbose:
            print(f"  Event: {event.get('event_name', 'N/A')}")
            print(f"  Source: {event.get('source', 'N/A')}")
    return 0


def command_stats(args):
    try:
        payload = request_json(args.api_url.rstrip("/") + "/stats", args.timeout)
    except (urllib.error.URLError, TimeoutError, urllib.error.HTTPError,
            json.JSONDecodeError) as exc:
        print(f"[ERROR] Could not retrieve statistics: {exc}", file=sys.stderr)
        return 1
    show_json(payload.get("statistics", payload))
    return 0


def command_local_events(args):
    db_path = project_path(Path(args.database))
    if not db_path.is_file():
        print(f"No local event database found at {db_path}")
        return 0
    import sqlite3
    try:
        with sqlite3.connect(f"file:{db_path.resolve()}?mode=ro", uri=True) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                "SELECT id, prediction, is_attack, confidence, source, timestamp "
                "FROM local_events ORDER BY id DESC LIMIT ?", (args.limit,)
            ).fetchall()
    except sqlite3.Error as exc:
        print(f"[ERROR] Could not read local events: {exc}", file=sys.stderr)
        return 1
    if not rows:
        print("No local offline sensor events recorded yet.")
        return 0
    print(f"STAR SHIELD AI — Latest {len(rows)} local events")
    print("-" * 92)
    for row in rows:
        status = "ATTACK" if row["is_attack"] else "BENIGN"
        confidence = f"{row['confidence']:.1%}" if row["confidence"] is not None else "N/A"
        print(f"#{row['id']} | {status:<6} | {row['prediction']} | {confidence} | {row['timestamp']}")
    print("\nLocal-only records. Model predictions are experimental and require analyst verification.")
    return 0


def command_local_dashboard(args):
    script = Path(__file__).with_name("local_dashboard.py")
    command = [
        sys.executable, str(script),
        "--host", args.host,
        "--port", str(args.port),
        "--database", str(project_path(Path(args.database))),
    ]
    return subprocess.run(command, check=False).returncode


def command_offline_predict(args):
    script = Path(__file__).with_name("offline_predict.py")
    command = [
        sys.executable, str(script),
        "--features", str(args.features),
        "--model", str(project_path(Path(args.model))),
    ]
    return subprocess.run(command, check=False).returncode


def build_parser():
    parser = argparse.ArgumentParser(
        prog="starshield",
        description="STAR SHIELD AI cybersecurity command-line client",
    )
    parser.add_argument("--api-url", default=DEFAULT_API,
                        help=f"API base URL (default: {DEFAULT_API})")
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT,
                        help=f"HTTP timeout in seconds (default: {DEFAULT_TIMEOUT})")
    sub = parser.add_subparsers(dest="command", required=True)

    doctor = sub.add_parser("doctor", help="Check API and model health")
    doctor.set_defaults(func=command_doctor)

    incidents = sub.add_parser("incidents", help="Show recent security events")
    incidents.add_argument("--limit", type=int, default=20)
    incidents.add_argument("--verbose", action="store_true")
    incidents.set_defaults(func=command_incidents)

    stats = sub.add_parser("stats", help="Show detection statistics")
    stats.set_defaults(func=command_stats)

    offline = sub.add_parser(
        "offline-predict", help="Run prediction using the local AI model"
    )
    offline.add_argument("--features", type=Path, required=True,
                         help="JSON file containing all 39 numeric features")
    offline.add_argument(
        "--model", type=Path,
        default=Path("backend/models/cybershield_rf_public.joblib"),
    )
    offline.set_defaults(func=command_offline_predict)

    local_events = sub.add_parser(
        "local-events", help="Show locally stored offline sensor predictions"
    )
    local_events.add_argument("--limit", type=int, default=20)
    local_events.add_argument(
        "--database", type=Path, default=Path("data/starshield_local.db")
    )
    local_events.set_defaults(func=command_local_events)

    local_dashboard = sub.add_parser(
        "local-dashboard", help="Open the local offline detection dashboard"
    )
    local_dashboard.add_argument("--host", default="127.0.0.1",
                                 help="Bind address (default: localhost only)")
    local_dashboard.add_argument("--port", type=int, default=8765)
    local_dashboard.add_argument(
        "--database", type=Path, default=Path("data/starshield_local.db")
    )
    local_dashboard.set_defaults(func=command_local_dashboard)
    return parser


def main():
    parser = build_parser()
    args = parser.parse_args()
    if args.timeout < 1:
        parser.error("--timeout must be at least 1")
    if getattr(args, "limit", 1) < 1:
        parser.error("--limit must be at least 1")
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
