#!/usr/bin/env python3
"""Train a small public CyberShield model from the local CIC-IoT CSV dataset.

Run from ~/CyberShieldAI:
  python backend/train_compact_model.py --data-dir "/mnt/c/Users/Lenovo 13/Downloads/MERGED_CSV/MERGED_CSV"
"""
import argparse
import glob
import os
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import accuracy_score, classification_report, f1_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline

DEFAULT_MODEL = Path("models/cybershield_rf_compact.joblib")
OUT = Path("backend/models/cybershield_rf_public.joblib")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--data-dir", required=True)
    parser.add_argument("--source-model", default=str(DEFAULT_MODEL))
    parser.add_argument("--per-class", type=int, default=3500)
    parser.add_argument("--trees", type=int, default=10)
    parser.add_argument("--max-depth", type=int, default=14)
    args = parser.parse_args()

    source_path = Path(args.source_model)
    if not source_path.exists():
        raise SystemExit(f"Original model not found: {source_path}")
    print("Loading original model only to reuse its exact feature list...")
    original = joblib.load(source_path)
    features = list(original.feature_names_in_)
    del original

    files = sorted(glob.glob(os.path.join(args.data_dir, "Merged*.csv")))
    if not files:
        raise SystemExit("No Merged*.csv files found in --data-dir")
    print(f"Found {len(files)} CSV files; collecting balanced samples...")

    samples = {}
    for file_index, filename in enumerate(files, 1):
        print(f"[{file_index}/{len(files)}] {Path(filename).name}")
        try:
            reader = pd.read_csv(filename, chunksize=100_000, low_memory=False,
                                 on_bad_lines="skip")
            for chunk in reader:
                if "Label" not in chunk.columns:
                    continue
                available = [c for c in features if c in chunk.columns]
                if len(available) != len(features):
                    continue
                chunk = chunk[features + ["Label"]].copy()
                chunk["Label"] = chunk["Label"].astype(str).str.strip()
                for label, group in chunk.groupby("Label"):
                    if not label or label.lower() == "nan":
                        continue
                    old = samples.get(label)
                    part = group.sample(n=min(len(group), args.per_class),
                                         random_state=42)
                    merged = part if old is None else pd.concat([old, part], ignore_index=True)
                    if len(merged) > args.per_class:
                        merged = merged.sample(n=args.per_class, random_state=42)
                    samples[label] = merged
        except Exception as exc:
            print(f"Skipping unreadable file {filename}: {exc}")

    if not samples:
        raise SystemExit("No usable rows found. Check CSV columns and Label header.")
    data = pd.concat(samples.values(), ignore_index=True)
    data = data.dropna(subset=["Label"])
    y = data.pop("Label").astype(str)
    X = data.replace([np.inf, -np.inf], np.nan)
    for col in X.columns:
        X[col] = pd.to_numeric(X[col], errors="coerce")
    valid = y.value_counts()
    keep = valid[valid >= 2].index
    mask = y.isin(keep)
    X, y = X.loc[mask], y.loc[mask]
    print(f"Training rows: {len(y):,}; classes: {y.nunique()}")
    if y.nunique() < 2:
        raise SystemExit("Need at least two classes to train.")

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )
    pipeline = Pipeline([
        ("imputer", SimpleImputer(strategy="median")),
        ("classifier", RandomForestClassifier(
            n_estimators=args.trees,
            max_depth=args.max_depth,
            min_samples_leaf=4,
            min_samples_split=8,
            max_features="sqrt",
            class_weight="balanced_subsample",
            n_jobs=-1,
            random_state=42
        ))
    ])
    print("Training compact Random Forest...")
    pipeline.fit(X_train, y_train)
    predicted = pipeline.predict(X_test)
    accuracy = accuracy_score(y_test, predicted)
    weighted_f1 = f1_score(y_test, predicted, average="weighted", zero_division=0)
    print(f"Validation accuracy: {accuracy:.4f}")
    print(f"Weighted F1: {weighted_f1:.4f}")
    print(classification_report(y_test, predicted, zero_division=0))

    OUT.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(pipeline, OUT, compress=3)
    size_mb = OUT.stat().st_size / (1024 * 1024)
    print(f"Saved: {OUT}")
    print(f"Model size: {size_mb:.2f} MB")
    print("Only upload this model if its size and validation metrics are acceptable.")


if __name__ == "__main__":
    main()
