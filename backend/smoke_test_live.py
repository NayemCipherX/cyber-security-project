#!/usr/bin/env python3
"""Read-only live smoke checks for the deployed CyberShield API.

This script never creates a security event or changes alert/prevention state.
The synthetic /test-predict endpoint does not write to the event log.
"""
import json
import os
import sys
import time
import urllib.error
import urllib.request

BASE = os.environ.get(
    "CYBERSHIELD_API_URL",
    "https://cybershield-ai-api-dzrt.onrender.com"
).rstrip("/")


def request(path, method="GET", payload=None):
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        BASE + path,
        data=data,
        headers={"Accept": "application/json", "Content-Type": "application/json"},
        method=method
    )
    try:
        with urllib.request.urlopen(req, timeout=60) as response:
            raw = response.read().decode("utf-8")
            return response.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            body = json.loads(raw)
        except ValueError:
            body = {"raw": raw}
        return exc.code, body


def check(name, path, expected=200, method="GET", payload=None):
    status, body = request(path, method, payload)
    if status != expected:
        raise AssertionError(f"{name}: expected HTTP {expected}, got {status}: {body}")
    print(f"[PASS] {name}: HTTP {status}")
    return body


def main():
    health = None
    for attempt in range(1, 4):
        try:
            health = check("health", "/health")
            break
        except Exception as exc:
            if attempt == 3:
                raise
            print(f"[WAIT] API startup attempt {attempt}: {exc}")
            time.sleep(15)

    if not health.get("api_online"):
        raise AssertionError(f"API did not report online: {health}")
    if not health.get("model_loaded") or health.get("status") != "ready":
        raise AssertionError(
            "Live API is reachable but its AI model is not loaded. "
            f"Health response: {health}"
        )
    print("[PASS] model loaded")

    for path, key in (
        ("/events", "events"),
        ("/stats", "statistics"),
        ("/alerts", "alerts"),
        ("/prevention/actions", "actions"),
        ("/analytics?days=7", "analytics"),
    ):
        body = check(path, path)
        if body.get("success") is not True or key not in body:
            raise AssertionError(f"{path}: response missing success/{key}: {body}")

    result = check(
        "synthetic model inference",
        "/test-predict",
        method="POST",
        payload={}
    )
    if result.get("success") is not True or result.get("features_tested") != 39:
        raise AssertionError(f"Unexpected model test response: {result}")
    print("[PASS] model accepted the expected 39-feature schema")

    check(
        "invalid prediction payload rejected safely",
        "/predict",
        expected=400,
        method="POST",
        payload={"not_a_model_feature": 1}
    )
    print("Live API smoke checks passed. No event records or workflow states were changed.")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print("[FAIL]", exc, file=sys.stderr)
        raise
