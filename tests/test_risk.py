"""Run: python -m tests.test_risk   (no Gemini needed; hand-built agent outputs)"""
from agents.schemas import (Alert, AttackMappingOutput, ThreatIntelOutput,
                            TriageOutput, VulnerabilityOutput)
from agents.risk import assess_risk


def alert(crit): return Alert(alert_id="R1", timestamp="2018-02-14 10:00:00",
                              source_ip="1.2.3.4", host="h", event_summary="x",
                              asset_criticality=crit)

CASES = [
    ("SSH brute force, critical unpatched server",
     alert("high"),
     TriageOutput(verdict="escalate", priority="high", confidence=0.99, reasoning="r"),
     ThreatIntelOutput(indicator="i", reputation="unknown", confidence=0.6),
     VulnerabilityOutput(asset="h", cve_ids=["CVE-1"], max_cvss=9.8, patch_status="unpatched"),
     AttackMappingOutput(techniques=["T1110.001"], confidence=0.89)),
    ("Benign web browsing",
     alert("low"),
     TriageOutput(verdict="discard", priority="low", confidence=0.97, reasoning="r"),
     ThreatIntelOutput(indicator="i", reputation="unknown", confidence=0.0),
     VulnerabilityOutput(asset="h", patch_status="patched"),
     AttackMappingOutput(techniques=[], confidence=1.0)),
    ("Ambiguous infiltration, medium asset",
     alert("medium"),
     TriageOutput(verdict="monitor", priority="medium", confidence=0.55, reasoning="r"),
     ThreatIntelOutput(indicator="i", reputation="unknown", confidence=0.06),
     VulnerabilityOutput(asset="h", cve_ids=["CVE-2"], max_cvss=7.8, patch_status="unpatched"),
     AttackMappingOutput(techniques=["T1046", "T1105"], confidence=0.4)),
]

if __name__ == "__main__":
    for name, a, t, i, v, m in CASES:
        r = assess_risk(a, t, i, v, m)
        print(f"\n== {name}\n   score={r.score} path={r.decision_path} escalate_to={r.escalate_to}")
        print(f"   basis: {r.basis}")
        for f in r.compliance_flags:
            print(f"   flag: {f}")
