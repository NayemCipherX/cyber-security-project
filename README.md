# STAR SHIELD AI
## AI-Powered Cybersecurity Detection & Prevention Platform

An open-source, privacy-first cybersecurity detection project. The current release is an experimental network-traffic detection engine with a passive sensor, local offline inference, Flask API, CLI, and dashboards.

CyberShield AI is a university research prototype that combines a compact Random Forest classifier, a passive network-metadata sensor, a Flask API, and a live web dashboard.

> **Research / safety notice:** This is an experimental detector, not production-grade security software. The current public model was evaluated at approximately 64.05% accuracy and 63.59% weighted F1 on its current holdout split. It can produce false positives and false negatives. Do not use its output as the sole basis for blocking users, disconnecting devices, or incident response.

## Live project
- Website: https://nayemcipherx.github.io/cyber-security-project/
- Dashboard: https://nayemcipherx.github.io/cyber-security-project/dashboard.html
- API health: https://cybershield-ai-api-dzrt.onrender.com/health
- API events: https://cybershield-ai-api-dzrt.onrender.com/events
- API statistics: https://cybershield-ai-api-dzrt.onrender.com/stats
- Source repository: https://github.com/NayemCipherX/cyber-security-project
- Model repository: https://huggingface.co/naimul915/cybershield-ai-model

## Architecture
1. The passive sensor reads packet metadata on a selected, authorized interface.
2. It groups packets into bidirectional flow windows and computes 39 numeric features.
3. It sends those features to the Flask `/predict` endpoint over HTTPS. Packet payloads and IP addresses are not sent.
4. The API loads the compact model from Hugging Face and runs inference.
5. Each sensor prediction is stored as an event in the API's SQLite database.
6. The dashboard polls `/events` and `/stats` and displays the server-side records.

The feature extractor is approximate and not guaranteed to reproduce the original dataset's feature-generation semantics. Live sensor predictions must therefore be treated as experimental.

## Features
- 34-class Random Forest model (experimental).
- 39-feature JSON prediction endpoint.
- Passive Scapy sensor for authorized monitoring.
- API health and synthetic model-test endpoints.
- Server-side event, alert-status, prevention-simulation and analytics endpoints.
- Live dashboard event synchronization, alert acknowledgement/resolution, simulated prevention workflow, rolling seven-day analytics, attack-class and source breakdowns.
- Severity filters, search, CSV export, and local view hiding.
- Demo simulation clearly separated from real model inference.

## Developer integration
- Python SDK: `sdk/python/`
- Website integration guide: `docs/WEBSITE_INTEGRATION.md`
- Flask server-side example: `examples/python/flask_integration.py`
- Open-source license: MIT (`LICENSE`)
- Versioned routes: `GET /v1/health`, `GET /v1/schema`, `POST /v1/predict`

The hosted academic API is shared and has no authentication or tenant isolation. Do not use it for real customer or production data. Self-host until per-project API keys, tenant-isolated storage, and durable database support are released.

## API
| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/health`, `/v1/health` | API and model status |
| GET | `/v1/schema` | Active model feature names and class labels |
| POST | `/predict`, `/v1/predict` | Predict from all 39 numeric model features; stores sensor event |
| POST | `/test-predict` | Synthetic zero-feature model check; does not store an event |
| POST | `/simulate` | Stores a labelled demo event; does not run the model |
| GET | `/events` | Latest recorded events |
| GET | `/stats` | Event totals, attacks, and benign count |
| GET | `/alerts` | Attack events with OPEN/ACKNOWLEDGED/RESOLVED status |
| POST | `/alerts/acknowledge`, `/alerts/resolve`, `/alerts/reopen` | Update alert workflow status and optional note |
| GET | `/prevention/actions` | Simulated prevention history |
| POST | `/prevention/request`, `/prevention/approve`, `/prevention/rollback` | Approval-based simulated action lifecycle; no real blocking |
| GET | `/analytics?days=7` | Daily totals and prediction/source distributions |

The API applies a lightweight in-memory rate limit to selected public POST routes. This is an abuse guard for a single-instance prototype, not production-grade distributed rate limiting. The public API does not expose a remote event-delete endpoint. The dashboard's **Clear Current View** hides already-seen event IDs in that browser; it does not erase server records.

**Public demo security note:** The API currently has no user authentication or role-based authorization. Selected POST routes have a lightweight in-memory rate guard; this is not production-grade distributed rate limiting. Do not submit personal, confidential, or sensitive network data. The service is intended for an academic demonstration, not as a trusted multi-user security monitoring platform.

## Install on Kali Linux / Ubuntu

One-command installer and full guide:

```bash
curl -fsSL https://raw.githubusercontent.com/NayemCipherX/cyber-security-project/main/install.sh | bash
```

See [Installation Guide](docs/INSTALL.md) for CLI checks, offline sensor startup, and local dashboard usage. The installer preserves existing project folders and model files rather than overwriting them.

## Run the sensor (WSL / Linux)
From the project root:
```bash
source .venv/bin/activate
python -m pip install -r sensor/requirements.txt
ip -br link
sudo .venv/bin/python sensor/capture.py --interface eth0 --window 10
```
Replace `eth0` with the interface you are authorized to monitor. Stop with Ctrl+C. Use only networks and interfaces you own or have explicit permission to monitor.

WSL2 may only expose traffic visible to the WSL virtual interface, not every device on the physical LAN.

## Model training
Training is an offline task; the full CSV dataset is not loaded by the public API. Use the locally held dataset and the training script in `backend/train_compact_model.py`. Keep the original dataset and model backups. Validate with a leakage-aware split before publishing a replacement model.

## Deployment
- Static website: GitHub Pages, `main` branch.
- API: Render Free web service, root directory `backend`.
- Model artifact: Hugging Face Hub.
- No paid Render plan or AWS resources are required for the current demonstration.

**Persistence warning:** The current API uses SQLite in the service filesystem. It includes `security_events`, `alert_status`, and `prevention_actions` tables. The `/analytics` endpoint reports daily totals and top class/source distributions. The dashboard includes alert workflow controls and clearly labelled simulation-only prevention actions. The public prototype still has no authentication or role-based authorization; state-changing endpoints must not be treated as private admin controls.

The current API uses SQLite in the service filesystem. On Render Free, local filesystem data is not durable across all redeploy/restart scenarios. Treat the hosted event history as demonstration data, not a permanent audit archive. A persistent database requires a separately configured storage service and may have a cost.

## Known limitations / future work
- Improve model validation using a split grouped by source file or capture session; report per-class precision/recall, macro-F1, confusion matrix, and false-positive rate.
- Align live sensor feature calculations exactly with the dataset's original extraction pipeline.
- Test on labelled PCAPs and controlled benign traffic before making accuracy claims about live traffic.
- Add authenticated administrative access and a durable database before any real multi-user deployment.
- Add controlled response only after reliable validation, explicit authorization, and a safe allowlist/rollback design. The current sensor is passive and does not block or modify traffic.
- AWS SNS / AWS cloud deployment remains planned, not implemented in this live deployment.

## Academic project identity
Project: **Artificial Intelligence-Based Cyber Attack Detection and Prevention Using AWS Cloud Security**  
Institution: European University of Bangladesh — Department of CSE  
Submitted by: Md. Naimul Hasan
