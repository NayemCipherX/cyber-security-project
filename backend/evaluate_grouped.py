#!/usr/bin/env python3
"""Group-by-source-file evaluation for the CyberShield Random Forest model.

This is a diagnostic evaluation, not a production performance guarantee.
Run from the repository root:
python backend/evaluate_grouped.py --data-dir "/path/to/MERGED_CSV"
"""
import argparse
import glob
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import (
    accuracy_score, classification_report, confusion_matrix,
    f1_score, precision_score, recall_score
)
from sklearn.model_selection import GroupShuffleSplit
from sklearn.pipeline import Pipeline

MODEL_PATH = Path("backend/models/cybershield_rf_public.joblib")
OUTPUT = Path("backend/reports/grouped_evaluation.json")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--data-dir", required=True)
    parser.add_argument("--per-file-class", type=int, default=500)
    parser.add_argument("--trees", type=int, default=25)
    parser.add_argument("--max-depth", type=int, default=16)
    args = parser.parse_args()

    if not MODEL_PATH.exists():
        raise SystemExit(f"Feature reference model not found: {MODEL_PATH}")
    reference = joblib.load(MODEL_PATH)
    features = list(reference.feature_names_in_)
    del reference

    files = sorted(glob.glob(str(Path(args.data_dir) / "Merged*.csv")))
    if len(files) < 2:
        raise SystemExit("At least two source CSV files are required for grouped evaluation.")

    chunks = []
    for filename in files:
        per_class = {}
        try:
            for frame in pd.read_csv(filename, chunksize=100_000, low_memory=False, on_bad_lines="skip"):
                if "Label" not in frame or not set(features).issubset(frame.columns):
                    continue
                frame = frame[features + ["Label"]].copy()
                frame["Label"] = frame["Label"].astype(str).str.strip()
                for label, group in frame.groupby("Label"):
                    if not label or label.lower() == "nan":
                        continue
                    existing_parts = per_class.get(label, [])
                    already_collected = sum(len(part) for part in existing_parts)
                    left = max(0, args.per_file_class - already_collected)
                    if left:
                        sampled = group.sample(n=min(left, len(group)), random_state=42)
                        per_class.setdefault(label, []).append(sampled)
        except Exception as exc:
            print(f"Skipping {Path(filename).name}: {exc}")
            continue
        for label, parts in per_class.items():
            sample = pd.concat(parts, ignore_index=True)
            sample["__source_file"] = Path(filename).name
            chunks.append(sample)
        print("Loaded", Path(filename).name, "labels:", len(per_class))

    if not chunks:
        raise SystemExit("No usable CSV rows found.")
    data = pd.concat(chunks, ignore_index=True)
    y = data.pop("Label").astype(str)
    groups = data.pop("__source_file")
    X = data.replace([np.inf, -np.inf], np.nan)
    for col in X.columns:
        X[col] = pd.to_numeric(X[col], errors="coerce")

    split = GroupShuffleSplit(n_splits=1, test_size=0.25, random_state=42)
    train_idx, test_idx = next(split.split(X, y, groups))
    X_train, X_test = X.iloc[train_idx], X.iloc[test_idx]
    y_train, y_test = y.iloc[train_idx], y.iloc[test_idx]
    train_classes = set(y_train)
    test_classes = set(y_test)
    unseen = sorted(test_classes - train_classes)
    keep = y_test.isin(train_classes)
    X_test, y_test = X_test.loc[keep], y_test.loc[keep]
    if X_test.empty:
        raise SystemExit("No test labels overlap training labels. Increase per-file sampling or adjust group split.")

    pipeline = Pipeline([
        ("imputer", SimpleImputer(strategy="median")),
        ("classifier", RandomForestClassifier(
            n_estimators=args.trees, max_depth=args.max_depth,
            min_samples_leaf=4, min_samples_split=8,
            max_features="sqrt", class_weight="balanced_subsample",
            n_jobs=-1, random_state=42
        ))
    ])
    pipeline.fit(X_train, y_train)
    predicted = pipeline.predict(X_test)
    labels = sorted(set(y_test) | set(predicted))
    report = classification_report(y_test, predicted, labels=labels, output_dict=True, zero_division=0)
    benign = y_test.eq("BENIGN")
    false_positive_rate = (
        float(((predicted != "BENIGN") & benign).sum() / benign.sum())
        if benign.sum() else None
    )
    result = {
        "split": "GroupShuffleSplit by source CSV file",
        "train_files": sorted(set(groups.iloc[train_idx])),
        "test_files": sorted(set(groups.iloc[test_idx])),
        "train_rows": int(len(train_idx)),
        "test_rows_evaluated": int(len(y_test)),
        "unseen_test_labels_excluded": unseen,
        "accuracy": float(accuracy_score(y_test, predicted)),
        "macro_f1": float(f1_score(y_test, predicted, average="macro", zero_division=0)),
        "weighted_f1": float(f1_score(y_test, predicted, average="weighted", zero_division=0)),
        "macro_precision": float(precision_score(y_test, predicted, average="macro", zero_division=0)),
        "macro_recall": float(recall_score(y_test, predicted, average="macro", zero_division=0)),
        "benign_false_positive_rate": false_positive_rate,
        "per_class": report,
        "confusion_matrix_labels": labels,
        "confusion_matrix": confusion_matrix(y_test, predicted, labels=labels).tolist(),
        "warning": "Evaluation excludes labels absent from the training source files. Results depend on the sampled source-file split and do not guarantee real-world performance."
    }
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps({k: result[k] for k in (
        "split", "train_files", "test_files", "train_rows", "test_rows_evaluated",
        "unseen_test_labels_excluded", "accuracy", "macro_f1", "weighted_f1",
        "macro_precision", "macro_recall", "benign_false_positive_rate"
    )}, indent=2))
    print("Per-class report and confusion matrix:", OUTPUT)


if __name__ == "__main__":
    main()
