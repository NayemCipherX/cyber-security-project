# CyberShield AI — Passive Network Sensor

This sensor passively observes packet metadata on a selected local interface, groups packets into non-overlapping windows of a bidirectional 5-tuple, computes the model's exact 39 input column names, and posts numeric features to the CyberShield API `/predict`.

## Safety and limitations
- Use only on a network/interface you own or are explicitly authorized to monitor.
- Passive only: it does not block, modify, or inject packets.
- Packet payloads and IP addresses are not uploaded; only aggregate numeric features are sent.
- Default window: 10 packets per bidirectional flow. Incomplete windows are not submitted.
- This is an experimental CIC-IoT-style feature extractor. Feature calculations are approximate and may not match the dataset's original extraction pipeline.
- The public model currently has about 64.05% validation accuracy and 63.59% weighted F1 on its current holdout split. Predictions are research indicators, not reliable production security verdicts.
- WSL2 may expose only traffic visible inside the WSL virtual interface, not every device on the physical LAN.

## Install in the existing WSL project

From `~/CyberShieldAI`:

```bash
source .venv/bin/activate
python -m pip install -r sensor/requirements.txt
ip -br link
```

Choose an interface shown by `ip -br link` (often `eth0` in WSL), then run:

```bash
sudo .venv/bin/python sensor/capture.py --interface eth0 --window 10
```

Replace `eth0` with the interface name shown on your machine. Stop with Ctrl+C.

## Output
A successful prediction looks like:

```text
[AI] BENIGN | attack: False | HTTP 200
[AI] RECON-PORTSCAN | attack: True | HTTP 200
```

HTTP 200 means the API accepted the feature vector and returned a prediction. It does not prove that the prediction is correct. Sensor events are saved by the API with source `Passive Network Sensor` and appear in the dashboard after its next refresh.

The dashboard's **Test AI Prediction** button uses synthetic zero-valued features. It is a separate model connectivity test, not a real traffic sample.
