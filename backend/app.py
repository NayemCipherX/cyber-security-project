import os
from datetime import datetime

import joblib
import pandas as pd
from collections import defaultdict, deque
from threading import Lock
from flask import Flask, request, jsonify
from flask_cors import CORS
from huggingface_hub import hf_hub_download

from database import (
    init_db, save_event, get_events, get_statistics,
    create_prevention_action, update_prevention_action, get_prevention_actions,
    set_alert_status, get_alerts, get_analytics
)

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 32 * 1024

# Lightweight in-process abuse guard for this single-instance academic prototype.
# For production/multi-instance deployment use a shared Redis-backed limiter.
RATE_LIMITS = {
    "/predict": (120, 60), "/test-predict": (20, 60), "/simulate": (20, 60),
    "/alerts/acknowledge": (30, 60), "/alerts/resolve": (30, 60), "/alerts/reopen": (30, 60),
    "/prevention/request": (20, 60), "/prevention/approve": (20, 60), "/prevention/rollback": (20, 60)
}
_rate_hits = defaultdict(deque)
_rate_lock = Lock()

@app.before_request
def apply_rate_limit():
    rule = RATE_LIMITS.get(request.path)
    if not rule or request.method != "POST":
        return None
    limit, window = rule
    now = datetime.utcnow().timestamp()
    key = (request.remote_addr or "unknown", request.path)
    with _rate_lock:
        hits = _rate_hits[key]
        while hits and now - hits[0] >= window:
            hits.popleft()
        if len(hits) >= limit:
            return jsonify({"success": False, "error": "Rate limit exceeded; retry shortly."}), 429
        hits.append(now)
    return None
CORS(app, resources={r"/*": {"origins": [
    "https://nayemcipherx.github.io",
    "http://127.0.0.1:5500",
    "http://localhost:5500"
]}})

MODEL_REPO = os.environ.get("HF_MODEL_REPO", "naimul915/cybershield-ai-model")
MODEL_FILENAME = os.environ.get("HF_MODEL_FILENAME", "cybershield_rf_public.joblib")
model = None
model_error = None

try:
    model_path = hf_hub_download(repo_id=MODEL_REPO, filename=MODEL_FILENAME)
    model = joblib.load(model_path)
    app.logger.info("Compact AI model loaded: %s", MODEL_FILENAME)
except Exception as exc:
    model_error = str(exc)
    app.logger.warning("AI model unavailable; API will run in demo-only mode: %s", exc)

init_db()

DEMO_LABELS = {
    "Suspicious login attempt": "DICTIONARYBRUTEFORCE",
    "Unusual network traffic": "DDOS-UDP_FLOOD",
    "Unauthorized access attempt": "COMMANDINJECTION",
    "Multiple failed login attempts": "DICTIONARYBRUTEFORCE"
}


@app.route("/", methods=["GET"])
def home():
    return jsonify({
        "project": "CyberShield AI",
        "status": "running",
        "mode": "ai" if model is not None else "demo_only",
        "model": MODEL_FILENAME if model is not None else None
    })


@app.route("/health", methods=["GET"])
@app.route("/v1/health", methods=["GET"])
def health():
    return jsonify({
        "status": "ready" if model is not None else "demo_only",
        "api_online": True,
        "model_loaded": model is not None
    }), 200


@app.route("/v1/schema", methods=["GET"])
def model_schema():
    """Expose the active model schema for developer integrations."""
    if model is None:
        return jsonify({"success": False, "error": "AI model is not loaded"}), 503
    features = list(getattr(model, "feature_names_in_", []))
    classes = [str(label) for label in getattr(model, "classes_", [])]
    return jsonify({
        "success": True,
        "model": MODEL_FILENAME,
        "features": features,
        "feature_count": len(features),
        "classes": classes,
        "class_count": len(classes),
        "note": "Experimental network-traffic model; predictions require analyst verification."
    })


@app.route("/predict", methods=["POST"])
@app.route("/v1/predict", methods=["POST"])
def predict():
    if model is None:
        return jsonify({
            "success": False,
            "error": "AI model is not installed yet. This API is currently in demo-only mode."
        }), 503
    try:
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            app.logger.warning("Rejected /predict request: JSON object required")
            return jsonify({"error": "JSON object required"}), 400
        features = list(model.feature_names_in_)
        missing = [name for name in features if name not in data]
        if missing:
            app.logger.warning("Rejected /predict request: missing features %s", missing)
            return jsonify({
                "error": "Missing required features",
                "missing_features": missing
            }), 400
        import numpy as np
        try:
            values = [float(data[name]) for name in features]
            if not all(np.isfinite(value) for value in values):
                app.logger.warning("Rejected /predict request: non-finite feature value")
                return jsonify({"error": "Feature values must be finite numbers"}), 400
            # Keep the training feature names so sklearn preprocessing receives
            # the same named columns used when the model was fitted.
            row = pd.DataFrame([values], columns=features)
        except (TypeError, ValueError, OverflowError):
            app.logger.warning("Rejected /predict request: non-numeric feature value")
            return jsonify({"error": "All model features must be numeric"}), 400

        prediction = str(model.predict(row)[0])
        is_attack = prediction.upper() != "BENIGN"
        save_event(
            "Network traffic window", prediction, is_attack,
            "High" if is_attack else "Info", "Passive Network Sensor"
        )
        return jsonify({
            "success": True,
            "prediction": prediction,
            "is_attack": is_attack,
            "source": "Random Forest AI",
            "timestamp": datetime.now().isoformat()
        })
    except Exception:
        app.logger.exception("Prediction failed")
        return jsonify({"success": False, "error": "Prediction failed"}), 500


@app.route("/test-predict", methods=["POST"])
def test_predict():
    """Run a clearly labelled synthetic inference using zero-valued features."""
    if model is None:
        return jsonify({"success": False, "error": "AI model is not loaded"}), 503
    try:
        features = list(model.feature_names_in_)
        row = pd.DataFrame([[0.0] * len(features)], columns=features)
        prediction = str(model.predict(row)[0])
        return jsonify({
            "success": True,
            "prediction": prediction,
            "is_attack": prediction.upper() != "BENIGN",
            "source": "Random Forest AI",
            "test_type": "Synthetic test using zero-valued features; not real network traffic",
            "features_tested": len(features),
            "timestamp": datetime.now().isoformat()
        })
    except Exception:
        app.logger.exception("Synthetic AI test failed")
        return jsonify({"success": False, "error": "AI test failed"}), 500


@app.route("/simulate", methods=["POST"])
def simulate():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "JSON object required"}), 400
    event_name = data.get("event_name")
    target_label = DEMO_LABELS.get(event_name)
    if not target_label:
        return jsonify({"error": "Unknown demo event"}), 400

    save_event(event_name, target_label, True, "High", "Demo Simulation")
    return jsonify({
        "success": True,
        "prediction": target_label,
        "is_attack": True,
        "source": "Demo Simulation — not an AI inference",
        "model_used": False,
        "timestamp": datetime.now().isoformat()
    })



@app.route("/alerts", methods=["GET"])
def alerts():
    return jsonify({"success": True, "alerts": get_alerts()})


def update_alert(status):
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"success": False, "error": "JSON object required"}), 400
    try:
        event_id = int(data.get("event_id"))
    except (TypeError, ValueError, OverflowError):
        return jsonify({"success": False, "error": "A valid event_id is required"}), 400
    note = data.get("note", "")
    if not isinstance(note, str) or len(note.strip()) > 240:
        return jsonify({"success": False, "error": "Note must be 240 characters or fewer"}), 400
    result, error = set_alert_status(event_id, status, note.strip())
    if error == "event_not_found":
        return jsonify({"success": False, "error": "Security event not found"}), 404
    return jsonify({"success": True, "alert": result, "message": "Alert status updated to " + status})


@app.route("/alerts/acknowledge", methods=["POST"])
def acknowledge_alert():
    return update_alert("ACKNOWLEDGED")


@app.route("/alerts/resolve", methods=["POST"])
def resolve_alert():
    return update_alert("RESOLVED")


@app.route("/alerts/reopen", methods=["POST"])
def reopen_alert():
    return update_alert("OPEN")


@app.route("/prevention/actions", methods=["GET"])
def prevention_actions():
    return jsonify({"success": True, "actions": get_prevention_actions()})


@app.route("/prevention/request", methods=["POST"])
def request_prevention():
    """Create an approval request for a simulated block; no real traffic is blocked."""
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"success": False, "error": "JSON object required"}), 400
    try:
        event_id = int(data.get("event_id"))
    except (TypeError, ValueError, OverflowError):
        return jsonify({"success": False, "error": "A valid event_id is required"}), 400
    reason = data.get("reason", "Manual review requested")
    if not isinstance(reason, str) or not reason.strip() or len(reason.strip()) > 240:
        return jsonify({"success": False, "error": "Reason must be 1–240 characters"}), 400
    action, error = create_prevention_action(event_id, reason.strip())
    if error == "event_not_found":
        return jsonify({"success": False, "error": "Security event not found"}), 404
    if error == "event_not_attack":
        return jsonify({"success": False, "error": "Only attack events can enter this workflow"}), 409
    return jsonify({"success": True, "message": "Simulated prevention request created; no real traffic was blocked.", "action": action, "simulation_only": True}), 201


@app.route("/prevention/approve", methods=["POST"])
def approve_prevention():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"success": False, "error": "JSON object required"}), 400
    try:
        action_id = int(data.get("action_id"))
    except (TypeError, ValueError, OverflowError):
        return jsonify({"success": False, "error": "A valid action_id is required"}), 400
    action, error = update_prevention_action(action_id, "PENDING", "SIMULATED_BLOCKED")
    if error == "action_not_found":
        return jsonify({"success": False, "error": "Prevention request not found"}), 404
    if error:
        return jsonify({"success": False, "error": "Only pending requests can be approved", "action": action}), 409
    return jsonify({"success": True, "message": "Simulated block approved; no firewall or network control was changed.", "action": action, "simulation_only": True})


@app.route("/prevention/rollback", methods=["POST"])
def rollback_prevention():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"success": False, "error": "JSON object required"}), 400
    try:
        action_id = int(data.get("action_id"))
    except (TypeError, ValueError, OverflowError):
        return jsonify({"success": False, "error": "A valid action_id is required"}), 400
    action, error = update_prevention_action(action_id, "SIMULATED_BLOCKED", "ROLLED_BACK")
    if error == "action_not_found":
        return jsonify({"success": False, "error": "Prevention action not found"}), 404
    if error:
        return jsonify({"success": False, "error": "Only simulated blocks can be rolled back", "action": action}), 409
    return jsonify({"success": True, "message": "Simulation rolled back; no real network control was changed.", "action": action, "simulation_only": True})


@app.route("/events", methods=["GET"])
def events():
    return jsonify({"success": True, "events": get_events()})


@app.route("/stats", methods=["GET"])
def statistics():
    return jsonify({"success": True, "statistics": get_statistics()})


@app.route("/analytics", methods=["GET"])
def analytics():
    try:
        days = int(request.args.get("days", 7))
    except (TypeError, ValueError):
        return jsonify({"success": False, "error": "days must be an integer"}), 400
    if days < 1 or days > 30:
        return jsonify({"success": False, "error": "days must be between 1 and 30"}), 400
    return jsonify({"success": True, "analytics": get_analytics(days)})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)), debug=False)
