#!/usr/bin/env python3
"""STAR SHIELD AI command-line client.

This release uses the existing remote API. Offline inference is not yet
implemented, so API failures are reported rather than silently treated as
successful local detection.
"""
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


def command_offline_predict(args):
    script = Path(__file__).with_name("offline_predict.py")
    command = [
        sys.executable, str(script),
        "--features", str(args.features),
        "--model", str(args.model),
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
