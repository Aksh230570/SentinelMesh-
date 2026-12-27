"""
alerts.py - turns real CSE-CIC-IDS2018 test-set rows into Alert objects for the agents.

Each alert comes from a REAL flow in data/processed/sample_2018.csv that the Random Forest
never saw in training (the 20% test split in data/processed/test_predictions.csv):
  * ml_label / ml_confidence  = the Random Forest's prediction for that flow
  * true_label                = the dataset's ground truth (kept for the evaluation)
  * event_summary             = a plain-English description of the flow's real features
                                (port, protocol, duration, packets, rate); it does NOT
                                contain the label, so Triage must combine the evidence.

Two things the processed CSV does not contain, and how we handle them (state both in
the report):
  * IP addresses were dropped as identifier columns, so source_ip = "unavailable".
  * Which machine was hit. We assign a host from the victim machine types documented on
    the CIC-IDS2018 page (same hosts as data/knowledge/assets.csv).

Use:  from backend.alerts import load_alerts
      items = load_alerts(per_label=2)          # list of dicts
      items[0]["alert"], items[0]["ml_label"], items[0]["ml_confidence"], items[0]["true_label"]
"""
import csv
import random
import sys
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from agents.schemas import Alert  # noqa: E402

PRED_CSV = ROOT / "data" / "processed" / "test_predictions.csv"
SAMPLE_CSV = ROOT / "data" / "processed" / "sample_2018.csv"
ASSETS_CSV = ROOT / "data" / "knowledge" / "assets.csv"

# Victim machine per attack type, from the CIC-IDS2018 dataset page (Table 1).
HOST_FOR_LABEL = {
    "ftp-bruteforce": "ubuntu-web-server", "ssh-bruteforce": "ubuntu-web-server",
    "brute force -web": "ubuntu-web-server", "brute force -xss": "ubuntu-web-server",
    "sql injection": "ubuntu-web-server",
    "dos attacks-hulk": "ubuntu-apache", "dos attacks-goldeneye": "ubuntu-apache",
    "dos attacks-slowloris": "ubuntu-apache", "dos attacks-slowhttptest": "ubuntu-apache",
    "ddos attack-hoic": "windows-10", "ddos attacks-loic-http": "windows-10",
    "ddos attack-loic-udp": "windows-10", "bot": "windows-10",
    "infilteration": "windows-vista", "benign": "windows-10",
}

# Feature column -> how we word it. Matched ignoring case and spaces.
FEATURES = ["Dst Port", "Protocol", "Flow Duration", "Tot Fwd Pkts", "Tot Bwd Pkts",
            "Flow Pkts/s", "Flow Byts/s"]


def _norm(s: str) -> str:
    return "".join(s.lower().split())


def _criticality() -> dict:
    out = {}
    with open(ASSETS_CSV, newline="", encoding="utf-8-sig") as f:
        for r in csv.DictReader(f):
            out[r["host"].strip().lower()] = r["criticality"].strip().lower()
    return out


def describe_flow(row: dict) -> str:
    """Plain-English description of one network flow from its features."""
    g = lambda k: row.get(k)  # noqa: E731
    proto = {6: "TCP", 17: "UDP", 0: "HOPOPT"}.get(int(g("Protocol") or 0), f"protocol {g('Protocol')}")
    parts = [f"{proto} flow to destination port {int(g('Dst Port') or 0)}"]
    if g("Flow Duration") is not None:
        parts.append(f"lasting {float(g('Flow Duration')) / 1e6:.2f} s")
    if g("Tot Fwd Pkts") is not None and g("Tot Bwd Pkts") is not None:
        parts.append(f"with {int(g('Tot Fwd Pkts'))} forward and {int(g('Tot Bwd Pkts'))} backward packets")
    if g("Flow Pkts/s") is not None:
        parts.append(f"at {float(g('Flow Pkts/s')):.0f} packets/s")
    if g("Flow Byts/s") is not None:
        parts.append(f"and {float(g('Flow Byts/s')):.0f} bytes/s")
    return " ".join(parts) + "."


def load_alerts(per_label: int = 2, seed: int = 42, labels=None):
    """Pick `per_label` real test flows per TRUE label. Returns a list of dicts."""
    pred = pd.read_csv(PRED_CSV, index_col=0)
    if labels:
        want = {l.lower() for l in labels}
        pred = pred[pred["Label"].str.lower().isin(want)]
    rng = random.Random(seed)
    chosen = []
    for label, grp in pred.groupby("Label"):
        idx = list(grp.index)
        rng.shuffle(idx)
        chosen += idx[:per_label]

    header = pd.read_csv(SAMPLE_CSV, nrows=0).columns
    wanted = {_norm(f): f for f in FEATURES}
    use = [c for c in header if _norm(c) in wanted]
    feats = pd.read_csv(SAMPLE_CSV, usecols=use)
    feats.columns = [wanted[_norm(c)] for c in feats.columns]

    crit = _criticality()
    items = []
    for n, i in enumerate(chosen, 1):
        p = pred.loc[i]
        host = HOST_FOR_LABEL.get(str(p["Label"]).strip().lower(), "windows-10")
        alert = Alert(
            alert_id=f"A{n:04d}",
            timestamp=str(p.get("Timestamp", "")),
            source_ip="unavailable",
            host=host,
            event_summary=describe_flow(feats.loc[i].to_dict()),
            raw_features={k: (float(v) if pd.notna(v) else None) for k, v in feats.loc[i].items()},
            asset_criticality=crit.get(host),
        )
        items.append({"alert": alert, "ml_label": str(p["rf_pred"]),
                      "ml_confidence": float(p["rf_confidence"]),
                      "true_label": str(p["Label"]), "row_index": int(i)})
    rng.shuffle(items)
    return items
