#!/usr/bin/env python3
"""Passive CIC-IoT-style traffic sensor for CyberShield AI.

Captures packet metadata only, aggregates each bidirectional 5-tuple into
non-overlapping packet windows, and sends the model's exact 39 features to
the configured CyberShield API. Payload bytes and IP addresses are never sent.
"""
import argparse
import json
import sqlite3
from datetime import datetime
from pathlib import Path
import statistics
import time
import urllib.error
import urllib.request
from collections import Counter, defaultdict

import joblib
import pandas as pd

from scapy.all import sniff, IP, IPv6, TCP, UDP, ICMP, ARP

API_DEFAULT = "https://cybershield-ai-api-dzrt.onrender.com"
APP_PORTS = {
    "HTTP": {80, 8080, 8000, 8008, 8888},
    "HTTPS": {443, 8443},
    "DNS": {53, 5353},
    "Telnet": {23},
    "SMTP": {25, 465, 587},
    "SSH": {22},
    "IRC": {6665, 6666, 6667, 6668, 6669, 6697},
    "DHCP": {67, 68},
}
FEATURES = [
    "Header_Length", "Protocol Type", "Time_To_Live", "Rate",
    "fin_flag_number", "syn_flag_number", "rst_flag_number",
    "psh_flag_number", "ack_flag_number", "ece_flag_number",
    "cwr_flag_number", "ack_count", "syn_count", "fin_count",
    "rst_count", "HTTP", "HTTPS", "DNS", "Telnet", "SMTP",
    "SSH", "IRC", "TCP", "UDP", "DHCP", "ARP", "ICMP", "IGMP", "IPv",
    "LLC", "Tot sum", "Min", "Max", "AVG", "Std", "Tot size",
    "IAT", "Number", "Variance",
]
buffers = defaultdict(list)
sent_windows = 0


def packet_metadata(pkt):
    now = float(getattr(pkt, "time", time.time()))
    size = len(pkt)
    info = {
        "ts": now, "size": size, "ttl": 0.0, "proto": 0,
        "hdr_len": 0, "l4": "OTHER", "src": None, "dst": None,
        "sport": -1, "dport": -1,
        "flags": {k: 0 for k in ("fin", "syn", "rst", "psh", "ack", "ece", "cwr", "urg")},
        "arp": False, "icmp": False, "igmp": False, "ip": False, "llc": False,
    }

    if IP in pkt:
        layer = pkt[IP]
        info.update(src=layer.src, dst=layer.dst, ttl=float(layer.ttl),
                    proto=int(layer.proto), hdr_len=int(layer.ihl or 5) * 4, ip=True,
                    igmp=(int(layer.proto) == 2))
    elif IPv6 in pkt:
        layer = pkt[IPv6]
        info.update(src=layer.src, dst=layer.dst, ttl=float(layer.hlim),
                    proto=int(layer.nh), hdr_len=40, ip=True)
    elif ARP in pkt:
        layer = pkt[ARP]
        info.update(src=layer.psrc, dst=layer.pdst, arp=True, proto=0, hdr_len=28)
    else:
        return None

    if TCP in pkt:
        tcp = pkt[TCP]
        info["l4"] = "TCP"
        info["sport"], info["dport"] = int(tcp.sport), int(tcp.dport)
        info["hdr_len"] += int(tcp.dataofs or 5) * 4
        f = int(tcp.flags)
        for name, bit in (("fin", 0x01), ("syn", 0x02), ("rst", 0x04),
                          ("psh", 0x08), ("ack", 0x10), ("urg", 0x20),
                          ("ece", 0x40), ("cwr", 0x80)):
            info["flags"][name] = 1 if f & bit else 0
    elif UDP in pkt:
        udp = pkt[UDP]
        info["l4"] = "UDP"
        info["sport"], info["dport"] = int(udp.sport), int(udp.dport)
        info["hdr_len"] += 8
    elif ICMP in pkt:
        info["l4"] = "ICMP"
        info["hdr_len"] += 8
        info["icmp"] = True

    return info


def make_features(window):
    sizes = [p["size"] for p in window]
    ttls = [p["ttl"] for p in window if p["ip"]]
    times = [p["ts"] for p in window]
    duration = max(times) - min(times) if len(times) > 1 else 0.0
    rate = len(window) / max(duration, 1e-9)
    iats = [b - a for a, b in zip(times, times[1:])]
    flags = {name: [p["flags"][name] for p in window]
             for name in ("fin", "syn", "rst", "psh", "ack", "ece", "cwr", "urg")}
    ports = {p for packet in window for p in (packet["sport"], packet["dport"])}
    protocols = Counter(p["proto"] for p in window)
    mean_size = statistics.fmean(sizes)
    variance = statistics.pvariance(sizes) if len(sizes) > 1 else 0.0

    f = {
        "Header_Length": float(sum(p["hdr_len"] for p in window)),
        "Protocol Type": int(protocols.most_common(1)[0][0]),
        "Time_To_Live": statistics.fmean(ttls) if ttls else 0.0,
        "Rate": float(rate),
        "fin_flag_number": statistics.fmean(flags["fin"]),
        "syn_flag_number": statistics.fmean(flags["syn"]),
        "rst_flag_number": statistics.fmean(flags["rst"]),
        "psh_flag_number": statistics.fmean(flags["psh"]),
        "ack_flag_number": statistics.fmean(flags["ack"]),
        "ece_flag_number": statistics.fmean(flags["ece"]),
        "cwr_flag_number": statistics.fmean(flags["cwr"]),
        "ack_count": int(sum(flags["ack"])),
        "syn_count": int(sum(flags["syn"])),
        "fin_count": int(sum(flags["fin"])),
        "rst_count": int(sum(flags["rst"])),
        "HTTP": int(bool(ports & APP_PORTS["HTTP"])),
        "HTTPS": int(bool(ports & APP_PORTS["HTTPS"])),
        "DNS": int(bool(ports & APP_PORTS["DNS"])),
        "Telnet": int(bool(ports & APP_PORTS["Telnet"])),
        "SMTP": int(bool(ports & APP_PORTS["SMTP"])),
        "SSH": int(bool(ports & APP_PORTS["SSH"])),
        "IRC": int(bool(ports & APP_PORTS["IRC"])),
        "TCP": int(any(p["l4"] == "TCP" for p in window)),
        "UDP": int(any(p["l4"] == "UDP" for p in window)),
        "DHCP": int(bool(ports & APP_PORTS["DHCP"])),
        "ARP": int(any(p["arp"] for p in window)),
        "ICMP": int(any(p["icmp"] for p in window)),
        "IGMP": int(any(p["igmp"] for p in window)),
        "IPv": int(any(p["ip"] for p in window)),
        "LLC": int(any(p["llc"] for p in window)),
        "Tot sum": float(sum(sizes)),
        "Min": float(min(sizes)),
        "Max": float(max(sizes)),
        "AVG": float(mean_size),
        "Std": float(statistics.pstdev(sizes)),
        "Tot size": float(mean_size),
        "IAT": float(statistics.fmean(iats) * 1_000_000) if iats else 0.0,
        "Number": len(window),
        "Variance": float(variance),
    }
    assert list(f.keys()) == FEATURES, "Feature order/schema mismatch"
    return f


def post_prediction(api_url, features):
    body = json.dumps(features).encode("utf-8")
    req = urllib.request.Request(
        api_url.rstrip("/") + "/predict", data=body,
        headers={"Content-Type": "application/json"}, method="POST"
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as response:
            result = json.loads(response.read().decode("utf-8"))
            print("[AI]", result.get("prediction"), "| attack:",
                  result.get("is_attack"), "| HTTP", response.status, flush=True)
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        print("[API ERROR]", exc.code, detail, flush=True)
    except Exception as exc:
        print("[API ERROR]", str(exc), flush=True)


def save_local_event(prediction, is_attack, confidence):
    """Persist a privacy-preserving local event; no packet/IP data is stored."""
    db_path = Path(__file__).resolve().parents[1] / "data" / "starshield_local.db"
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(db_path, timeout=10) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS local_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                prediction TEXT NOT NULL,
                is_attack INTEGER NOT NULL,
                confidence REAL,
                source TEXT NOT NULL DEFAULT 'Local Offline Sensor',
                timestamp TEXT NOT NULL
            )
        """)
        conn.execute(
            "INSERT INTO local_events (prediction, is_attack, confidence, source, timestamp) "
            "VALUES (?, ?, ?, ?, ?)",
            (prediction, int(is_attack), confidence, "Local Offline Sensor",
             datetime.now().astimezone().isoformat())
        )


def predict_local(features, model):
    """Run inference locally; no packet data leaves this machine."""
    expected = list(getattr(model, "feature_names_in_", []))
    if not expected or set(expected) != set(FEATURES):
        raise ValueError("Local model feature schema does not match the sensor's 39 features.")
    frame = pd.DataFrame([[features[name] for name in expected]], columns=expected)
    prediction = str(model.predict(frame)[0])
    is_attack = prediction.upper() != "BENIGN"
    confidence = None
    if hasattr(model, "predict_proba"):
        confidence = float(max(model.predict_proba(frame)[0]))
    try:
        save_local_event(prediction, is_attack, confidence)
    except Exception as exc:
        print("[LOCAL STORE ERROR]", str(exc), flush=True)
    suffix = f" | confidence: {confidence:.1%}" if confidence is not None else ""
    print(f"[LOCAL AI] {prediction} | attack: {is_attack}{suffix} | saved locally", flush=True)


def handle_packet(pkt, args):
    global sent_windows
    p = packet_metadata(pkt)
    if not p or not p["src"] or not p["dst"]:
        return

    a = (str(p["src"]), p["sport"])
    b = (str(p["dst"]), p["dport"])
    key = (min(a, b), max(a, b), p["proto"])
    buf = buffers[key]
    buf.append(p)

    if len(buf) >= args.window:
        window = buf[:args.window]
        del buf[:args.window]
        features = make_features(window)
        if args.mode == "local":
            try:
                predict_local(features, args.model_object)
            except Exception as exc:
                print("[LOCAL AI ERROR]", str(exc), flush=True)
        else:
            post_prediction(args.api_url, features)
        sent_windows += 1
        if sent_windows % 10 == 0:
            print(f"[SENSOR] {sent_windows} traffic windows sent", flush=True)


def main():
    parser = argparse.ArgumentParser(description="STAR SHIELD AI passive network traffic sensor")
    parser.add_argument("--interface", required=True, help="Interface shown by: ip -br link")
    parser.add_argument("--api-url", default=API_DEFAULT)
    parser.add_argument("--mode", choices=("api", "local"), default="api",
                        help="api sends metadata features to the remote API; local keeps inference on this machine")
    parser.add_argument("--model", default="backend/models/cybershield_rf_public.joblib",
                        help="Trusted local model path (used with --mode local)")
    parser.add_argument("--window", type=int, default=10, help="Packets per flow window (default: 10)")
    args = parser.parse_args()
    if args.window < 2:
        parser.error("--window must be at least 2")

    args.model_object = None
    if args.mode == "local":
        try:
            args.model_object = joblib.load(args.model)
        except Exception as exc:
            parser.error(f"Could not load trusted local model {args.model!r}: {exc}")
        expected = list(getattr(args.model_object, "feature_names_in_", []))
        if not expected or set(expected) != set(FEATURES):
            parser.error("Local model feature schema does not match the sensor's 39 features.")

    print("STAR SHIELD AI passive sensor starting")
    print("Interface:", args.interface)
    print("Mode:", args.mode)
    if args.mode == "api":
        print("API:", args.api_url)
    else:
        print("Local model:", args.model)
    print("Window:", args.window, "packets per bidirectional flow")
    print("Metadata only; packet payloads are never inspected or uploaded.")
    if args.mode == "local":
        print("Offline mode: inference runs locally; no network features are sent to an API.")
    print("Press Ctrl+C to stop. Only monitor networks you own or are authorized to test.")
    try:
        sniff(iface=args.interface, prn=lambda pkt: handle_packet(pkt, args), store=False)
    except KeyboardInterrupt:
        print("\nSensor stopped. Windows sent:", sent_windows)


if __name__ == "__main__":
    main()
