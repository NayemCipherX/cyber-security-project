import os
from datetime import datetime

import joblib
import pandas as pd
from flask import Flask, request, jsonify
from flask_cors import CORS
from huggingface_hub import hf_hub_download

from database import init_db, save_event, get_events, get_statistics

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 32 * 1024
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
def health():
    return jsonify({
        "status": "ready" if model is not None else "demo_only",
        "api_online": True,
        "model_loaded": model is not None
    }), 200


@app.route("/predict", methods=["POST"])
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


@app.route("/events", methods=["GET"])
def events():
    return jsonify({"success": True, "events": get_events()})


@app.route("/stats", methods=["GET"])
def statistics():
    return jsonify({"success": True, "statistics": get_statistics()})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)), debug=False)
