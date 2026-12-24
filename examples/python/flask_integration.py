"""Example server-side Flask integration. Development use only."""
import os
from flask import Flask, jsonify, request
from starshield import StarShieldAPIError, StarShieldClient

app = Flask(__name__)
shield = StarShieldClient(os.environ.get("STARSHIELD_API_URL", "http://127.0.0.1:5000"))


@app.get("/security/health")
def security_health():
    try:
        return jsonify(shield.health())
    except StarShieldAPIError as exc:
        return jsonify({"success": False, "error": str(exc)}), 502


@app.post("/security/analyze")
def analyze_security_event():
    body = request.get_json(silent=True)
    if not isinstance(body, dict) or not isinstance(body.get("features"), dict):
        return jsonify({"success": False, "error": "Expected JSON object with a features object"}), 400
    try:
        result = shield.predict(body["features"])
    except StarShieldAPIError as exc:
        return jsonify({"success": False, "error": str(exc)}), 502
    # Treat model output as a signal for human review, never automatic proof.
    return jsonify({
        "success": True,
        "prediction": result.get("prediction"),
        "is_attack": result.get("is_attack"),
        "review_required": bool(result.get("is_attack")),
    })


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8000, debug=True)
