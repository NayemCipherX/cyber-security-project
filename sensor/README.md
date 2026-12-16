# CyberShield AI — Passive Network Sensor

This sensor passively observes packet metadata on a selected local interface, groups packets into non-overlapping windows of a bidirectional 5-tuple, computes the model's exact 39 input columns, and posts those numeric features to the CyberShield API `/predict`.

## Safety and limitations
- Use only on a network/interface you own or are authorized to monitor.
- Passive only: it does not block, modify, or inject packets.
- Packet payloads and IP addresses are not uploaded; only aggregate numeric features are sent.
- Each prediction is based on a 10-packet flow window by default. Flows that do not reach a full window are not submitted.
- This is an experimental CIC-IoT2023-style feature extractor. The public model has about 64% validation accuracy, so predictions are research indicators, not reliable production security verdicts.
- WSL2 may expose only traffic visible inside the WSL virtual interface, not every device on the physical LAN.

## Install in the existing WSL project

From `~/CyberShieldAI`:

```bash
source .venv/bin/activate
python -m pip install scapy
ip -br link
```

Choose the active interface from the output (often `eth0` in WSL), then run:

```bash
sudo .venv/bin/python sensor/capture.py --interface eth0
```

Replace `eth0` with the interface name actually shown on your machine. Stop with Ctrl+C.

## What to expect
The sensor sends a prediction after a flow has collected 10 packets. The dashboard's Security Event Logs should then receive events through the existing API. The dashboard's Synthetic AI Test button remains a separate synthetic test.
