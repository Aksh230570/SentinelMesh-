"""
Build a cleaned, class-capped sample of CSE-CIC-IDS2018 (processed CSVs).

Run from anywhere:   python ml/sample_data.py
Optional flags:      --benign-cap 100000 --attack-cap 20000 --seed 42

What it does (and why):
  1. Pass 1 reads ONLY the Label column of every file (cheap on RAM) and counts classes.
  2. Pass 2 reads each file in chunks and keeps each row with probability
     min(1, cap / class_count). That gives a uniform random sample inside each
     class, capped so huge classes (Benign, DDoS) don't drown the rare ones.
  3. Cleans: drops repeated header rows, strips label whitespace, converts
     features to numbers, removes inf/NaN rows, drops exact duplicates.
  4. Drops the 4 identifier columns that only one file has (Flow ID, Src IP,
     Src Port, Dst IP) so every file has the same 79 feature columns + Label.
  5. Writes data/processed/sample_2018.csv and a label-count report.

Timestamp and source_file are kept as METADATA only. Do not train on them.
"""
import argparse
import os
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
RAW_DIR = ROOT / "data" / "raw"
OUT_DIR = ROOT / "data" / "processed"
CHUNK = 100_000
METADATA_COLS = ["Timestamp", "source_file"]


def list_files():
    files = sorted(RAW_DIR.glob("*.csv"))
    if not files:
        raise SystemExit(f"No CSV files found in {RAW_DIR}")
    return files


def common_columns(files):
    """Columns present in every file (order taken from the first file)."""
    ordered, common = None, None
    for f in files:
        header = [c.strip() for c in pd.read_csv(f, nrows=0).columns]
        if ordered is None:
            ordered, common = header, set(header)
        else:
            common &= set(header)
    return [c for c in ordered if c in common]


def read_chunks(path, keep_cols):
    keep = set(keep_cols)
    for chunk in pd.read_csv(path, usecols=lambda c: c.strip() in keep, chunksize=CHUNK):
        chunk.columns = [c.strip() for c in chunk.columns]
        chunk = chunk[keep_cols]  # same column order for every file
        # Some files repeat the header line inside the data. Drop those rows.
        labels = chunk["Label"].astype(str).str.strip()
        chunk = chunk[labels != "Label"].copy()
        chunk["Label"] = labels[labels != "Label"]
        yield chunk


def count_labels(files):
    counts = {}
    for f in files:
        print(f"  counting {f.name}")
        for chunk in read_chunks(f, ["Label"]):
            for label, n in chunk["Label"].value_counts().items():
                counts[label] = counts.get(label, 0) + int(n)
    return counts


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--benign-cap", type=int, default=100_000)
    ap.add_argument("--attack-cap", type=int, default=20_000)
    ap.add_argument("--seed", type=int, default=42)
    args = ap.parse_args()

    rng = np.random.default_rng(args.seed)
    files = list_files()
    cols = common_columns(files)
    print(f"{len(files)} files, {len(cols)} shared columns (incl. Label)")

    print("Pass 1: counting labels")
    counts = count_labels(files)
    probs = {}
    for label, n in counts.items():
        cap = args.benign_cap if label.lower() == "benign" else args.attack_cap
        probs[label] = min(1.0, cap / n)

    print("Pass 2: sampling")
    parts = []
    for f in files:
        print(f"  sampling {f.name}")
        for chunk in read_chunks(f, cols):
            p = chunk["Label"].map(probs).fillna(0.0).to_numpy()
            chunk = chunk[rng.random(len(chunk)) < p]
            if chunk.empty:
                continue
            chunk["source_file"] = f.name
            parts.append(chunk)

    df = pd.concat(parts, ignore_index=True)
    before = len(df)

    feature_cols = [c for c in cols if c not in ("Label", "Timestamp")]
    df[feature_cols] = df[feature_cols].apply(pd.to_numeric, errors="coerce")
    df[feature_cols] = df[feature_cols].replace([np.inf, -np.inf], np.nan)
    df = df.dropna(subset=feature_cols)
    after_nan = len(df)
    df = df.drop_duplicates(subset=feature_cols + ["Label"])
    df[feature_cols] = df[feature_cols].astype("float32")

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    out = OUT_DIR / "sample_2018.csv"
    df.to_csv(out, index=False)

    report = pd.DataFrame(
        {
            "original_count": pd.Series(counts),
            "sampled_count": df["Label"].value_counts(),
        }
    ).fillna(0).astype(int).sort_values("original_count", ascending=False)
    report.to_csv(OUT_DIR / "sample_2018_label_counts.csv")

    print("\nRows sampled:", before)
    print("After removing inf/NaN:", after_nan)
    print("After removing duplicates:", len(df))
    print(f"\nSaved {out}\n")
    print(report.to_string())
    print(f"\nFeature columns: {len(feature_cols)}  | metadata: {METADATA_COLS}")


if __name__ == "__main__":
    main()