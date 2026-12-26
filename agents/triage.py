"""Triage agent: decides discard / monitor / escalate for one alert.

Input : an Alert (agents/schemas.py) plus optional ML pre-filter result
        (ml_label, ml_confidence) from the Random Forest baseline.
Output: TriageOutput (verdict, priority, confidence, reasoning).

Design: Gemini does the reasoning, then plain-Python guardrails check it.
If Gemini fails or returns invalid JSON, a rule-based fallback answers, so
the pipeline never stops. Guardrails exist because an LLM must never be the
only thing standing between a real attack and "discard".
"""
import json
import re
from typing import Optional

import llm
from agents.schemas import Alert, TriageOutput

BENIGN = "benign"

SYSTEM = (
    "You are a Tier-1 SOC triage analyst. You decide, for ONE alert, whether to "
    "discard it, monitor it, or escalate it for full investigation. Use only the "
    "evidence given. Do not invent IPs, CVEs or technique IDs. Reply with JSON only."
)

PROMPT = """Alert:
- id: {alert_id}
- time: {timestamp}
- source_ip: {source_ip}
- dest_ip: {dest_ip}
- host: {host}
- asset_criticality: {criticality}
- summary: {summary}

ML pre-filter (Random Forest on network-flow features):
- predicted_label: {ml_label}
- confidence: {ml_conf}

Decide:
- "discard"  = almost certainly benign or noise
- "monitor"  = suspicious but weak or ambiguous, keep watching
- "escalate" = likely real attack, needs full investigation
Priority is one of: low, medium, high, critical.
Higher asset_criticality should raise priority, not change whether it is an attack.

Reply with exactly this JSON:
{{"verdict": "discard|monitor|escalate", "priority": "low|medium|high|critical", "confidence": 0.0-1.0, "reasoning": "2-3 sentences citing the evidence above"}}"""

_ORDER = ["low", "medium", "high", "critical"]


def _is_attack(ml_label: Optional[str]) -> bool:
    return bool(ml_label) and ml_label.strip().lower() != BENIGN


def _rule_based(alert: Alert, ml_label, ml_conf, why: str) -> TriageOutput:
    """Fallback and sanity baseline. Deterministic."""
    conf = float(ml_conf) if ml_conf is not None else 0.0
    crit = alert.asset_criticality or "medium"
    if _is_attack(ml_label) and conf >= 0.8:
        verdict, pri = "escalate", "high"
    elif _is_attack(ml_label):
        verdict, pri = "monitor", "medium"
    elif ml_label is None:
        verdict, pri = "monitor", "medium"
    else:
        verdict, pri = "discard", "low"
    if verdict != "discard" and crit == "high":
        pri = _ORDER[min(_ORDER.index(pri) + 1, 3)]
    return TriageOutput(
        verdict=verdict, priority=pri, confidence=round(conf if conf else 0.5, 2),
        reasoning=f"Rule-based decision ({why}). ML label={ml_label}, confidence={conf:.2f}, "
                  f"asset criticality={crit}.",
    )


def _parse(text: str) -> dict:
    text = text.strip()
    text = re.sub(r"^```(?:json)?|```$", "", text, flags=re.M).strip()
    start, end = text.find("{"), text.rfind("}")
    return json.loads(text[start:end + 1])


def _guardrails(out: TriageOutput, alert: Alert, ml_label, ml_conf) -> TriageOutput:
    """Never let the LLM discard a confident ML attack (escalate instead); keep confidence in [0,1]."""
    out.confidence = max(0.0, min(1.0, float(out.confidence)))
    conf = float(ml_conf) if ml_conf is not None else 0.0
    if out.verdict == "discard" and _is_attack(ml_label) and conf >= 0.8:
        out.verdict = "escalate"
        out.priority = out.priority if out.priority in ("high", "critical") else "high"
        out.reasoning += (" [Guardrail: LLM wanted to discard, but the ML model flagged "
                          f"{ml_label} at {conf:.2f}; changed to escalate.]")
    return out


def triage(alert: Alert, ml_label: Optional[str] = None,
           ml_confidence: Optional[float] = None) -> TriageOutput:
    prompt = PROMPT.format(
        alert_id=alert.alert_id, timestamp=alert.timestamp, source_ip=alert.source_ip,
        dest_ip=alert.dest_ip or "n/a", host=alert.host,
        criticality=alert.asset_criticality or "unknown", summary=alert.event_summary,
        ml_label=ml_label or "not available",
        ml_conf=f"{ml_confidence:.2f}" if ml_confidence is not None else "n/a",
    )
    try:
        res = llm.generate(prompt, system=SYSTEM, temperature=0.1, json_mode=True)
        out = TriageOutput(**_parse(res.text))
    except Exception as e:  # LLM down, rate-limited, or bad JSON
        return _rule_based(alert, ml_label, ml_confidence, f"LLM unavailable: {type(e).__name__}")
    return _guardrails(out, alert, ml_label, ml_confidence)
