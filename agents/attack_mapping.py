"""Attack Mapping agent: alert -> MITRE ATT&CK technique(s), with citations.

Two paths:
  1. KNOWN LABEL  (ML model predicted a class in data/knowledge/attack_map.csv):
     take the hand-verified technique(s) from the CSV. No LLM, so no hallucination.
  2. UNKNOWN      (no ML label, or a label not in the CSV):
     Gemini rewrites the alert in ATT&CK wording (never allowed to output IDs),
     then semantic search over the ATT&CK store picks the techniques.

Either way, every technique ID is looked up in the ATT&CK store and its official
text is attached as a Citation. An ID not found in the store is dropped.
"""
import csv
import re
import sys
from pathlib import Path
from typing import Optional

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import llm  # noqa: E402
from agents.schemas import Alert, AttackMappingOutput, Citation  # noqa: E402
from rag import common, retrieve  # noqa: E402

MAP_CSV = ROOT / "data" / "knowledge" / "attack_map.csv"
CONF = {"high": 0.9, "medium": 0.7, "low": 0.5}
ID_RE = re.compile(r"T\d{4}(?:\.\d{3})?")

REWRITE_SYSTEM = (
    "You translate SOC alert text into MITRE ATT&CK technique-description wording. "
    "Describe the adversary behaviour in 1-2 sentences. Do NOT output technique IDs."
)

_map_cache = None


def _load_map() -> dict:
    global _map_cache
    if _map_cache is None:
        with open(MAP_CSV, newline="", encoding="utf-8-sig") as f:
            _map_cache = {r["label"].strip().lower(): r for r in csv.DictReader(f)}
    return _map_cache


def _get_technique(tid: str) -> Optional[dict]:
    """Official ATT&CK entry for an ID, or None if the ID is not in the store."""
    col = retrieve._collection(common.ATTACK_COLLECTION)
    res = col.get(ids=[tid], include=["documents", "metadatas"])
    if not res["ids"]:
        return None
    return {"id": tid, "snippet": retrieve._snippet(res["documents"][0]),
            "metadata": res["metadatas"][0]}


def _citations(ids: list[str]):
    """Keep only IDs that exist; return (valid_ids, citations, tactic_of_first)."""
    valid, cites, tactic = [], [], None
    for tid in ids:
        t = _get_technique(tid)
        if t is None:
            continue
        valid.append(tid)
        cites.append(Citation(source="MITRE ATT&CK", reference_id=tid, snippet=t["snippet"]))
        if tactic is None:
            tactic = (t["metadata"].get("tactics") or "").split(",")[0].strip() or None
    return valid, cites, tactic


def _from_map(row: dict, ml_conf) -> AttackMappingOutput:
    ids = [row["primary_technique_id"].strip()] + [
        x.strip() for x in re.split(r"[;,]", row["secondary_technique_ids"]) if x.strip()
    ]
    valid, cites, tactic = _citations(ids)
    conf = CONF.get(row["confidence"].strip().lower(), 0.5)
    if ml_conf is not None:
        conf *= float(ml_conf)
    return AttackMappingOutput(techniques=valid, tactic=tactic,
                               confidence=round(conf, 2), citations=cites)


def _from_search(alert: Alert) -> AttackMappingOutput:
    query = alert.event_summary
    try:
        res = llm.generate(f"Alert: {alert.event_summary}", system=REWRITE_SYSTEM,
                           temperature=0.1)
        query = ID_RE.sub("", res.text).strip() or query
    except Exception:
        pass  # fall back to the raw alert text
    hits = retrieve.search_attack(query, k=3)
    if not hits:
        return AttackMappingOutput(techniques=[], confidence=0.0)
    keep = [h for h in hits if h["score"] >= hits[0]["score"] - 0.05][:2]
    valid, cites, tactic = _citations([h["id"] for h in keep])
    # search similarity is not a probability, so cap it low: this path is a guess
    return AttackMappingOutput(techniques=valid, tactic=tactic,
                               confidence=round(min(0.6, hits[0]["score"]), 2),
                               citations=cites)


def map_attack(alert: Alert, ml_label: Optional[str] = None,
               ml_confidence: Optional[float] = None) -> AttackMappingOutput:
    if ml_label:
        row = _load_map().get(ml_label.strip().lower())
        if row is not None:
            if not row["primary_technique_id"].strip():   # Benign
                return AttackMappingOutput(techniques=[], tactic=None, confidence=1.0)
            return _from_map(row, ml_confidence)
    return _from_search(alert)
