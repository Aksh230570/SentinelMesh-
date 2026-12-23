"""
Train the ML baseline on the sampled CSE-CIC-IDS2018 data.

Run (after sample_data.py has finished):   python ml/train_baseline.py

Models:
  - Random Forest   : supervised, predicts the exact class (15 labels).
  - Isolation Forest: unsupervised, trained on Benign only, flags "attack vs normal".

Outputs:
  evaluation/baseline_results.json        headline numbers
  evaluation/rf_classification_report.csv per-class precision / recall / F1
  evaluation/confusion_matrix.png         normalised confusion matrix (Random Forest)
  data/processed/test_predictions.csv     per-row predictions + scores (used later to build alerts)
  data/processed/models/*.joblib          trained models (gitignored with data/processed)
"""
import argparse
import json
from pathlib import Path

import joblib
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import (
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split

ROOT = Path(__file__).resolve().parent.parent
SAMPLE = ROOT / "data" / "processed" / "sample_2018.csv"
MODEL_DIR = ROOT / "data" / "processed" / "models"
EVAL_DIR = ROOT / "evaluation"
METADATA = ["Timestamp", "source_file"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--trees", type=int, default=100)
    ap.add_argument("--test-size", type=float, default=0.2)
    args = ap.parse_args()

    EVAL_DIR.mkdir(exist_ok=True)
    MODEL_DIR.mkdir(parents=True, exist_ok=True)

    df = pd.read_csv(SAMPLE)
    print("Loaded", df.shape)

    # A class needs at least 2 rows to be split into train and test.
    counts = df["Label"].value_counts()
    too_small = counts[counts < 2].index.tolist()
    if too_small:
        print("Dropping classes with <2 rows:", too_small)
        df = df[~df["Label"].isin(too_small)]

    feature_cols = [c for c in df.columns if c not in ["Label"] + METADATA]
    # Constant columns carry no information.
    feature_cols = [c for c in feature_cols if df[c].nunique() > 1]
    print(f"Using {len(feature_cols)} features")

    # Split FIRST, so no test row influences training in any way.
    train_df, test_df = train_test_split(
        df, test_size=args.test_size, stratify=df["Label"], random_state=args.seed
    )
    X_train, y_train = train_df[feature_cols].astype("float32"), train_df["Label"]
    X_test, y_test = test_df[feature_cols].astype("float32"), test_df["Label"]
    print("Train", X_train.shape, "Test", X_test.shape)

    # ---------------- Random Forest (multi-class) ----------------
    print("Training Random Forest...")
    rf = RandomForestClassifier(
        n_estimators=args.trees,
        min_samples_leaf=2,   # keeps trees smaller (less RAM, smaller file)
        n_jobs=2,
        random_state=args.seed,
    )
    rf.fit(X_train, y_train)
    rf_pred = rf.predict(X_test)
    rf_proba = rf.predict_proba(X_test)
    rf_conf = rf_proba.max(axis=1)

    report = classification_report(y_test, rf_pred, output_dict=True, zero_division=0)
    pd.DataFrame(report).T.to_csv(EVAL_DIR / "rf_classification_report.csv")

    labels_sorted = sorted(df["Label"].unique())
    cm = confusion_matrix(y_test, rf_pred, labels=labels_sorted, normalize="true")
    fig, ax = plt.subplots(figsize=(11, 9))
    im = ax.imshow(cm, cmap="Blues", vmin=0, vmax=1)
    ax.set_xticks(range(len(labels_sorted)))
    ax.set_yticks(range(len(labels_sorted)))
    ax.set_xticklabels(labels_sorted, rotation=90, fontsize=8)
    ax.set_yticklabels(labels_sorted, fontsize=8)
    ax.set_xlabel("Predicted")
    ax.set_ylabel("True")
    ax.set_title("Random Forest: normalised confusion matrix (rows sum to 1)")
    fig.colorbar(im)
    fig.tight_layout()
    fig.savefig(EVAL_DIR / "confusion_matrix.png", dpi=150)
    plt.close(fig)

    # ---------------- Isolation Forest (attack vs normal) ----------------
    print("Training Isolation Forest on Benign rows only...")
    benign_train = X_train[y_train.str.lower() == "benign"]
    if len(benign_train) > 100_000:
        benign_train = benign_train.sample(100_000, random_state=args.seed)
    iso = IsolationForest(
        n_estimators=100, contamination="auto", n_jobs=2, random_state=args.seed
    )
    iso.fit(benign_train)
    iso_flag = (iso.predict(X_test) == -1).astype(int)       # 1 = flagged as attack
    iso_score = -iso.score_samples(X_test)                   # higher = more anomalous
    y_true_bin = (y_test.str.lower() != "benign").astype(int)
    rf_bin = (pd.Series(rf_pred, index=y_test.index).str.lower() != "benign").astype(int)

    def binary_metrics(pred):
        return {
            "precision": float(precision_score(y_true_bin, pred, zero_division=0)),
            "recall": float(recall_score(y_true_bin, pred, zero_division=0)),
            "f1": float(f1_score(y_true_bin, pred, zero_division=0)),
        }

    results = {
        "rows_train": int(len(X_train)),
        "rows_test": int(len(X_test)),
        "n_features": len(feature_cols),
        "seed": args.seed,
        "random_forest": {
            "macro_f1": float(f1_score(y_test, rf_pred, average="macro", zero_division=0)),
            "weighted_f1": float(f1_score(y_test, rf_pred, average="weighted", zero_division=0)),
            "accuracy": float((y_test.to_numpy() == rf_pred).mean()),
            "attack_vs_benign": binary_metrics(rf_bin),
        },
        "isolation_forest": {"attack_vs_benign": binary_metrics(iso_flag)},
        "note": "Test set keeps the capped class mix from sample_data.py, not real-world prevalence.",
    }
    (EVAL_DIR / "baseline_results.json").write_text(json.dumps(results, indent=2))

    # Per-row predictions: later used to build alerts for the agents.
    out = test_df[["Label"] + METADATA].copy()
    out.insert(1, "rf_pred", rf_pred)
    out["rf_confidence"] = rf_conf
    out["iso_anomaly_score"] = iso_score
    out["iso_flag"] = iso_flag
    out.to_csv(ROOT / "data" / "processed" / "test_predictions.csv")

    joblib.dump({"model": rf, "features": feature_cols}, MODEL_DIR / "random_forest.joblib", compress=3)
    joblib.dump({"model": iso, "features": feature_cols}, MODEL_DIR / "isolation_forest.joblib", compress=3)

    print("\n=== Summary ===")
    print(json.dumps(results, indent=2))
    print("\nPer-class F1 (Random Forest):")
    per_class = {k: v["f1-score"] for k, v in report.items() if k in labels_sorted}
    for k, v in sorted(per_class.items(), key=lambda kv: kv[1]):
        print(f"  {v:.3f}  {k}")


if __name__ == "__main__":
    main()