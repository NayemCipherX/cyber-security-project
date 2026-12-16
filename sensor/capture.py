#!/usr/bin/env python3
"""Passive CIC-IoT-style traffic sensor for CyberShield AI.

Captures packet metadata only, aggregates each bidirectional 5-tuple into
non-overlapping packet windows, and sends the model's exact 39 features to
the configured CyberShield API. Payload bytes and IP addresses are never sent.
"""
import argparse
import json
import statistics
import time
import urllib.error
import urllib.request
from collections import Counter, defaultdict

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
                    proto=int(layer.proto), hdr_len=int(layer.ihl or 5) * 4, ip=True,\n                    igmp=(int(layer.proto) == 2))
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
        "ICMP": int(any(p["icmp"] for p in window)),\n        "IGMP": int(any(p["igmp"] for p in window)),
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
        post_prediction(args.api_url, features)
        sent_windows += 1
        if sent_windows % 10 == 0:
            print(f"[SENSOR] {sent_windows} traffic windows sent", flush=True)


def main():
    parser = argparse.ArgumentParser(description="CyberShield passive network traffic sensor")
    parser.add_argument("--interface", required=True, help="Interface shown by: ip -br link")
    parser.add_argument("--api-url", default=API_DEFAULT)
    parser.add_argument("--window", type=int, default=10, help="Packets per flow window (default: 10)")
    args = parser.parse_args()
    if args.window < 2:
        parser.error("--window must be at least 2")

    print("CyberShield passive sensor starting")
    print("Interface:", args.interface)
    print("API:", args.api_url)
    print("Window:", args.window, "packets per bidirectional flow")
    print("Metadata only; packet payloads and IP addresses are not uploaded.")
    print("Press Ctrl+C to stop. Only monitor networks you own or are authorized to test.")
    try:
        sniff(iface=args.interface, prn=lambda pkt: handle_packet(pkt, args), store=False)
    except KeyboardInterrupt:
        print("\nSensor stopped. Windows sent:", sent_windows)


if __name__ == "__main__":
    main()
