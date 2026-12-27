"""Report agent: turns the five agents' findings into one cited investigation report.

Input : Alert + TriageOutput, ThreatIntelOutput, VulnerabilityOutput,
        AttackMappingOutput, RiskOutput.
Output: InvestigationReport (all findings + a written summary + recommended actions).

Gemini writes the summary and the recommended actions, but ONLY from the findings it
is given, and must cite evidence IDs inline, e.g. [T1110.001], [CVE-2026-59797],
[G0007], [AC-7]. Then plain Python checks every ID in the text against the evidence
list the other agents actually produced. If Gemini cites anything else (an invented
ID), it gets one retry; if it fails again, a deterministic template report is used.
So an unsupported citation can never reach the analyst.

Pass stats={} to collect numbers for the evaluation (hallucination rate):
  stats["attempts"], stats["unsupported_ids"] (from the first attempt),
  stats["used_fallback"].
"""
import json
import re
import sys
from pathlib import Path
from typing import Optional

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import llm  # noqa: E402
from agents.schemas import (Alert, AttackMappingOutput, InvestigationReport,  # noqa: E402
                            RiskOutput, ThreatIntelOutput, TriageOutput,
                            VulnerabilityOutput)
from agents.triage import _parse  # noqa: E402

# IDs we recognise in text: ATT&CK techniques, CVEs, ATT&CK groups, NIST controls.
ID_PATTERNS = [
    r"T\d{4}(?:\.\d{3})?",
    r"CVE-\d{4}-\d{4,}",
    r"G\d{4}",
    r"(?<![A-Za-z0-9-])[A-Z]{2}-\d{1,2}(?:\(\d+\))?(?![\d-])",
]
ID_RE = re.compile("|".join(f"(?:{p})" for p in ID_PATTERNS))

SYSTEM = (
    "You are a SOC report writer. You write ONLY from the findings provided. "
    "Never add facts, IDs, IPs, CVEs or technique numbers that are not in the findings. "
    "Cite evidence inline with its ID in square brackets. Cite ONLY evidence IDs "
    "(ATT&CK techniques, CVEs, ATT&CK groups, NIST controls); never cite section names, "
    "agent names or the alert id. Reply with JSON only."
)

PROMPT = """Findings for one security alert (JSON):
{findings}

Allowed evidence IDs (cite ONLY these): {allowed}

Write:
1. "summary": 4-6 sentences for a SOC analyst: what happened, how serious it is and why,
   which ATT&CK technique(s), which vulnerabilities/threat groups are relevant, and the
   risk level. State only what the findings say; do not speculate about attacker intent. Put the supporting ID in square brackets after each claim that has one.
   If a finding is "unknown" or empty, say so; do not guess.
2. "recommended_actions": 3-5 short imperative actions (e.g. block, patch, review logs).
   These are PROPOSALS that need human approval. Cite an ID where one applies.

Reply with exactly: {{"summary": "...", "recommended_actions": ["...", "..."]}}"""

_ENGLISH = {"unpatched": "is unpatched", "patched": "is patched", "unknown": "has unknown patch status"}


def allowed_ids(triage, intel, vuln, mapping, risk) -> set:
    ids = set(mapping.techniques) | set(vuln.cve_ids)
    ids |= {c.reference_id for c in mapping.citations + intel.citations + vuln.citations}
    for flag in risk.compliance_flags:                       # "NIST 800-53 AC-7 (Name)"
        ids |= set(re.findall(r"[A-Z]{2}-\d{1,2}(?:\(\d+\))?", flag.split("(")[0] + " "))
    return ids


def unsupported(text: str, allowed: set) -> list:
    return sorted({m for m in ID_RE.findall(text) if m not in allowed})


def _findings_json(alert, triage, intel, vuln, mapping, risk) -> str:
    return json.dumps({
        "alert": {"id": alert.alert_id, "time": alert.timestamp, "source_ip": alert.source_ip,
                  "host": alert.host, "summary": alert.event_summary,
                  "asset_criticality": alert.asset_criticality},
        "triage": triage.model_dump(),
        "attack_mapping": {"techniques": mapping.techniques, "tactic": mapping.tactic,
                           "confidence": mapping.confidence},
        "threat_intel": {"indicator": intel.indicator, "reputation": intel.reputation,
                         "campaign": intel.campaign, "confidence": intel.confidence},
        "vulnerability": {"asset": vuln.asset, "cves": vuln.cve_ids, "max_cvss": vuln.max_cvss,
                          "patch_status": vuln.patch_status},
        "risk": {"level": risk.score, "decision_path": risk.decision_path,
                 "escalate_to": risk.escalate_to, "compliance_flags": risk.compliance_flags,
                 "basis": risk.basis},
    }, indent=1)


def _template(alert, triage, intel, vuln, mapping, risk) -> tuple:
    """Deterministic report used if Gemini is unavailable or keeps citing unknown IDs."""
    techs = ", ".join(f"[{t}]" for t in mapping.techniques) or "no ATT&CK technique"
    s = (f"Alert {alert.alert_id} on {alert.host}: '{alert.event_summary}'. "
         f"Triage verdict: {triage.verdict} ({triage.priority} priority). "
         f"Mapped to {techs}"
         + (f" (tactic: {mapping.tactic})" if mapping.tactic else "") + ". ")
    if vuln.cve_ids:
        s += (f"The asset {_ENGLISH[vuln.patch_status]}; potentially applicable CVEs include "
              + ", ".join(f"[{c}]" for c in vuln.cve_ids[:3]) + f" (max CVSS {vuln.max_cvss}). ")
    if intel.campaign:
        s += f"Threat intelligence: {intel.campaign}. "
    s += f"Overall risk is {risk.score}; decision path: {risk.decision_path}."
    actions = []
    if risk.decision_path == "escalate_to_human":
        actions.append(f"Escalate to {risk.escalate_to or 'a senior analyst'} for review.")
    if mapping.techniques:
        actions.append(f"Review logs for behaviour matching [{mapping.techniques[0]}].")
    if vuln.cve_ids and vuln.patch_status != "patched":
        actions.append(f"Prioritise patching for [{vuln.cve_ids[0]}] on {alert.host}.")
    for flag in risk.compliance_flags[:2]:
        actions.append(f"Check control: {flag}.")
    actions.append("All actions require human approval before execution.")
    return s, actions


def generate_report(alert: Alert, triage: TriageOutput, intel: ThreatIntelOutput,
                    vuln: VulnerabilityOutput, mapping: AttackMappingOutput,
                    risk: RiskOutput, stats: Optional[dict] = None) -> InvestigationReport:
    stats = stats if stats is not None else {}
    stats.update({"attempts": 0, "unsupported_ids": [], "used_fallback": False})
    allowed = allowed_ids(triage, intel, vuln, mapping, risk)
    prompt = PROMPT.format(findings=_findings_json(alert, triage, intel, vuln, mapping, risk),
                           allowed=", ".join(sorted(allowed)) or "(none)")
    summary = actions = None
    for attempt in (1, 2):
        stats["attempts"] = attempt
        try:
            res = llm.generate(prompt, system=SYSTEM, temperature=0.1, json_mode=True)
            data = _parse(res.text)
            s, a = str(data["summary"]), [str(x) for x in data["recommended_actions"]]
        except Exception:
            continue
        bad = unsupported(s + " " + " ".join(a), allowed)
        if attempt == 1:
            stats["unsupported_ids"] = bad
        if not bad:
            summary, actions = s, a
            break
        prompt += (f"\n\nYour previous answer cited IDs that are not in the allowed list: "
                   f"{', '.join(bad)}. Rewrite using ONLY the allowed IDs.")
    if summary is None:
        stats["used_fallback"] = True
        summary, actions = _template(alert, triage, intel, vuln, mapping, risk)
    return InvestigationReport(alert=alert, triage=triage, threat_intel=intel,
                               vulnerability=vuln, attack_mapping=mapping, risk=risk,
                               summary=summary, recommended_actions=actions)
