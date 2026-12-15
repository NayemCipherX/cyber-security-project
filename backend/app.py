import os
from pathlib import Path
from datetime import datetime

import joblib
import pandas as pd
from flask import Flask, request, jsonify
from flask_cors import CORS
from huggingface_hub import hf_hub_download

from database import init_db, save_event, get_events, get_statistics, clear_events

app = Flask(__name__)
CORS(app, resources={r"/*": {"origins": [
    "https://nayemcipherx.github.io",
    "http://127.0.0.1:5500",
    "http://localhost:5500"
]}})

BASE = Path(__file__).resolve().parent
MODEL_REPO = os.environ.get("HF_MODEL_REPO", "naimul915/cybershield-ai-model")
MODEL_PATH = hf_hub_download(repo_id=MODEL_REPO, filename="cybershield_rf_compact.joblib")
SAMPLE_PATH = hf_hub_download(repo_id=MODEL_REPO, filename="training_sample.csv")

model = joblib.load(MODEL_PATH)
init_db()

DEMO_LABELS = {
    "Suspicious login attempt": "DICTIONARYBRUTEFORCE",
    "Unusual network traffic": "DDOS-UDP_FLOOD",
    "Unauthorized access attempt": "COMMANDINJECTION",
    "Multiple failed login attempts": "DICTIONARYBRUTEFORCE"
}

@app.route("/", methods=["GET"])
def home():
    return jsonify({"project": "CyberShield AI", "status": "Running", "ai_model": "Random Forest"})

@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "healthy", "model_loaded": model is not None})

@app.route("/predict", methods=["POST"])
def predict():
    try:
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify({"error": "JSON object required"}), 400
        features = list(model.feature_names_in_)
        missing = [f for f in features if f not in data]
        if missing:
            return jsonify({"error": "Missing required features", "missing_features": missing}), 400
        row = pd.DataFrame([[data[f] for f in features]], columns=features)
        prediction = str(model.predict(row)[0])
        is_attack = prediction.upper() != "BENIGN"
        save_event("Network traffic prediction", prediction, is_attack, "High" if is_attack else "Info")
        return jsonify({"success": True, "prediction": prediction, "is_attack": is_attack,
                        "timestamp": datetime.now().isoformat()})
    except Exception as exc:
        app.logger.exception("Prediction failed")
        return jsonify({"success": False, "error": str(exc)}), 500

@app.route("/simulate", methods=["POST"])
def simulate():
    try:
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify({"error": "JSON object required"}), 400
        event_name = data.get("event_name")
        target_label = DEMO_LABELS.get(event_name)
        if not target_label:
            return jsonify({"error": "Unknown demo event"}), 400
        sample = None
        # Stream the CSV in small chunks to stay within Render Free RAM.
        for chunk in pd.read_csv(SAMPLE_PATH, chunksize=2000):
            matches = chunk[chunk["Label"] == target_label]
            if not matches.empty:
                sample = matches.iloc[[0]].drop(columns=["Label"])
                break
        if sample is None:
            return jsonify({"error": "No matching sample found for this demo event"}), 404
        prediction = str(model.predict(sample)[0])
        is_attack = prediction.upper() != "BENIGN"
        save_event(event_name, prediction, is_attack, "High" if is_attack else "Info", "Dataset Demo")
        return jsonify({"success": True, "prediction": prediction, "is_attack": is_attack,
                        "input_source": "dataset_demo_sample", "timestamp": datetime.now().isoformat()})
    except Exception as exc:
        app.logger.exception("Simulation failed")
        return jsonify({"success": False, "error": str(exc)}), 500

@app.route("/events", methods=["GET"])
def events():
    return jsonify({"success": True, "events": get_events()})

@app.route("/stats", methods=["GET"])
def statistics():
    return jsonify({"success": True, "statistics": get_statistics()})

@app.route("/events", methods=["DELETE"])
def delete_events():
    clear_events()
    return jsonify({"success": True, "message": "Security logs cleared"})

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)), debug=False)
