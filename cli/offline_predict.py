#!/usr/bin/env python3
"""Run STAR SHIELD AI inference with the local public model.

Input must be one JSON object containing all model feature names. The model
file must be a trusted STAR SHIELD AI model; joblib files can execute code
when loaded, so never load an untrusted model.
"""
from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path

import joblib
import pandas as pd


DEFAULT_MODEL = Path("backend/models/cybershield_rf_public.joblib")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run one offline prediction with the local STAR SHIELD AI model"
    )
    parser.add_argument("--model", type=Path, default=DEFAULT_MODEL)
    parser.add_argument("--features", type=Path, required=True,
                        help="JSON file containing one object of numeric model features")
    args = parser.parse_args()

    if not args.model.is_file():
        print(f"[ERROR] Local model not found: {args.model}", file=sys.stderr)
        return 2
    if not args.features.is_file():
        print(f"[ERROR] Feature file not found: {args.features}", file=sys.stderr)
        return 2

    try:
        # Only load model artifacts created and trusted by this project.
        model = joblib.load(args.model)
        data = json.loads(args.features.read_text(encoding="utf-8"))
    except Exception as exc:
        print(f"[ERROR] Could not load model or feature JSON: {exc}", file=sys.stderr)
        return 2

    if not isinstance(data, dict):
        print("[ERROR] Feature JSON must contain one object.", file=sys.stderr)
        return 2

    expected = list(getattr(model, "feature_names_in_", []))
    if not expected:
        print("[ERROR] Model does not expose feature_names_in_; refusing unsafe column guessing.",
              file=sys.stderr)
        return 2

    missing = [name for name in expected if name not in data]
    extra = [name for name in data if name not in expected]
    if missing:
        print("[ERROR] Missing features: " + ", ".join(missing), file=sys.stderr)
        return 2

    values = []
    for name in expected:
        try:
            value = float(data[name])
        except (TypeError, ValueError, OverflowError):
            print(f"[ERROR] Feature {name!r} must be numeric.", file=sys.stderr)
            return 2
        if not math.isfinite(value):
            print(f"[ERROR] Feature {name!r} must be finite.", file=sys.stderr)
            return 2
        values.append(value)

    frame = pd.DataFrame([values], columns=expected)
    try:
        prediction = str(model.predict(frame)[0])
        result = {
            "success": True,
            "mode": "offline",
            "prediction": prediction,
            "is_attack": prediction.upper() != "BENIGN",
            "features_used": len(expected),
            "model": str(args.model),
            "extra_features_ignored": extra,
        }
        if hasattr(model, "predict_proba"):
            probabilities = model.predict_proba(frame)[0]
            result["confidence"] = round(float(max(probabilities)), 6)
            result["confidence_note"] = (
                "Model probability, not a guarantee that the prediction is correct."
            )
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 0
    except Exception as exc:
        print(f"[ERROR] Local inference failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
