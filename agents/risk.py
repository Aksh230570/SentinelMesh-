"""Risk & Compliance agent: combines all findings into one risk level, compliance
flags and a decision path.

Inputs : Alert + the outputs of Triage, Threat Intel, Vulnerability, Attack Mapping.
Output : RiskOutput (score, compliance_flags, basis, decision_path, escalate_to).

Deliberately NO LLM here. The risk score is a transparent weighted formula, so every
number can be traced and defended, and the weights can be varied for a sensitivity
analysis in the evaluation. Compliance flags come from the published MITRE CTID
mapping of NIST SP 800-53 rev5 controls to ATT&CK techniques (rag/ingest_nist.py).

Risk score (0-100) = 100 x sum(weight x component), each component in 0..1:
  triage priority        0.30   low .25 / medium .50 / high .75 / critical 1.0
  asset criticality      0.20   low .33 / medium .66 / high 1.0 (unknown = medium)
  vulnerability exposure 0.25   max CVSS / 10 if the asset is not patched, else 0
  attack-mapping conf.   0.15   confidence from the Attack Mapping agent
  threat-intel signal    0.10   Threat Intel confidence
Levels: <30 low, <55 medium, <75 high, otherwise critical.
A "discard" verdict from Triage caps the level at low.

Decision path:
  escalate_to_human               high/critical, OR mapping confidence < 0.5
  auto_remediate_pending_approval everything else
In BOTH paths a human must approve before any action (human-in-the-loop).
"""
import csv
import sys
from collections import defaultdict
from pathlib import Path
from typing import Optional

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from agents.schemas import (Alert, AttackMappingOutput, RiskOutput,  # noqa: E402
                            ThreatIntelOutput, TriageOutput, VulnerabilityOutput)

NIST_CSV = ROOT / "data" / "knowledge" / "nist" / "nist_attack_map.csv"

WEIGHTS = {"triage": 0.30, "asset": 0.20, "vuln": 0.25, "mapping": 0.15, "intel": 0.10}
PRIORITY = {"low": 0.25, "medium": 0.50, "high": 0.75, "critical": 1.0}
CRITICALITY = {"low": 0.33, "medium": 0.66, "high": 1.0}
LEVELS = [(30, "low"), (55, "medium"), (75, "high")]   # else critical
MAX_FLAGS = 5

_nist = None   # technique_id -> list of (control_id, control_name)


def _load_nist() -> dict:
    global _nist
    if _nist is None:
        _nist = defaultdict(list)
        if NIST_CSV.exists():
            with open(NIST_CSV, newline="", encoding="utf-8-sig") as f:
                for r in csv.DictReader(f):
                    _nist[r["technique_id"]].append((r["control_id"], r["control_name"]))
    return _nist


def _natural(cid: str):
    """AC-2 sorts before AC-20."""
    import re
    return [int(x) if x.isdigit() else x for x in re.split(r"(\d+)", cid)]


def compliance_flags(technique_ids: list[str], limit: int = MAX_FLAGS) -> list[str]:
    """NIST 800-53 controls that protect against the techniques.

    Ranking: a control that protects against FEW techniques is more specific than one
    that protects against hundreds (e.g. AC-7 'Unsuccessful Logon Attempts' for brute
    force vs a generic baseline-configuration control), so each control is scored by
    sum(1 / number of techniques it covers) over the mapped techniques."""
    nist = _load_nist()
    covers = defaultdict(set)                       # control -> techniques it covers
    for tid, controls in nist.items():
        for cid, _ in controls:
            covers[cid].add(tid)
    score, names = defaultdict(float), {}
    for tid in technique_ids:
        controls = nist.get(tid) or nist.get(tid.split(".")[0], [])   # fall back to parent
        for cid, name in controls:
            score[cid] += 1.0 / len(covers[cid])
            names[cid] = name
    ranked = sorted(score, key=lambda c: (-score[c], _natural(c)))[:limit]
    return [f"NIST 800-53 {c} ({names[c]})" for c in ranked]


def _level(score: float) -> str:
    for limit, name in LEVELS:
        if score < limit:
            return name
    return "critical"


def assess_risk(alert: Alert, triage: TriageOutput, intel: ThreatIntelOutput,
                vuln: VulnerabilityOutput, mapping: AttackMappingOutput) -> RiskOutput:
    comp = {
        "triage": PRIORITY[triage.priority],
        "asset": CRITICALITY.get(alert.asset_criticality or "medium", 0.66),
        "vuln": (min(vuln.max_cvss, 10.0) / 10.0
                 if vuln.max_cvss is not None and vuln.patch_status != "patched" else 0.0),
        "mapping": max(0.0, min(1.0, mapping.confidence)),
        "intel": max(0.0, min(1.0, intel.confidence)),
    }
    score = 100 * sum(WEIGHTS[k] * comp[k] for k in WEIGHTS)
    level = _level(score)
    if triage.verdict == "discard":
        level = "low"

    escalate = level in ("high", "critical") or mapping.confidence < 0.5
    if triage.verdict == "discard":
        escalate = False
    role = None
    if escalate:
        role = "SOC Manager" if level == "critical" else "Tier 2 Responder"

    parts = ", ".join(f"{k} {comp[k]:.2f} x {WEIGHTS[k]:.2f}" for k in WEIGHTS)
    basis = (f"Risk score {score:.0f}/100 = {parts}. "
             f"Level '{level}'. Triage verdict: {triage.verdict}. "
             f"Vulnerability patch status: {vuln.patch_status}"
             + (f", max CVSS {vuln.max_cvss}" if vuln.max_cvss is not None else "")
             + f". Attack-mapping confidence {mapping.confidence:.2f}.")
    if triage.verdict == "discard":
        basis += " Capped at low because Triage discarded the alert."
    if not escalate and mapping.confidence >= 0.5:
        basis += " Human approval is still required before any action."

    return RiskOutput(
        score=level,
        compliance_flags=compliance_flags(mapping.techniques),
        basis=basis,
        decision_path="escalate_to_human" if escalate else "auto_remediate_pending_approval",
        escalate_to=role,
    )
