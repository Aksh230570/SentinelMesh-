"""End-to-end check of all 6 agents on 3 alerts, with REAL Gemini and REAL stores.
Run: python -m tests.test_pipeline
Saves each full report as JSON in data/processed/sample_reports/ (not committed).
This is the manual version of what the coordinator will automate."""
import time
from pathlib import Path

from agents.schemas import Alert
from agents.triage import triage
from agents.attack_mapping import map_attack, _load_map
from agents.threat_intel import gather_intel
from agents.vulnerability import check_vulnerabilities
from agents.risk import assess_risk
from agents.report import generate_report

OUT = Path("data/processed/sample_reports")

SCENARIOS = [
    (Alert(alert_id="P1", timestamp="2018-02-14 10:32:00", source_ip="18.221.219.4",
           dest_ip="172.31.69.25", host="ubuntu-web-server",
           event_summary="Hundreds of failed SSH logins from one external source in 2 minutes",
           asset_criticality="high"), "SSH-Bruteforce", 0.99),
    (Alert(alert_id="P2", timestamp="2018-03-02 14:05:00", source_ip="172.31.5.9",
           dest_ip="172.31.7.3", host="windows-vista",
           event_summary="Internal host contacting many hosts and ports after a file download",
           asset_criticality="medium"), "Infilteration", 0.62),
    (Alert(alert_id="P3", timestamp="2018-02-14 11:00:00", source_ip="172.31.1.20",
           dest_ip="93.184.216.34", host="windows-10",
           event_summary="Regular HTTPS traffic to a common website",
           asset_criticality="low"), "Benign", 0.97),
]


def run(alert, label, conf):
    t0 = time.time()
    t = triage(alert, label, conf)
    m = map_attack(alert, label, conf)
    i = gather_intel(alert, m.techniques)
    row = _load_map().get(label.lower())
    v = check_vulnerabilities(alert, row["attack_family"] if row else None)
    r = assess_risk(alert, t, i, v, m)
    stats = {}
    rep = generate_report(alert, t, i, v, m, r, stats)
    print(f"\n{'=' * 70}\nALERT {alert.alert_id} on {alert.host}: {alert.event_summary}")
    print(f"  Triage     : {t.verdict} / {t.priority}")
    print(f"  ATT&CK     : {m.techniques} ({m.tactic}) conf {m.confidence}")
    print(f"  Intel      : {i.campaign or 'none'}")
    print(f"  Vuln       : {v.patch_status}, max CVSS {v.max_cvss}, CVEs {v.cve_ids[:3]}")
    print(f"  Risk       : {r.score} -> {r.decision_path} ({r.escalate_to})")
    print(f"  Compliance : {r.compliance_flags[:3]}")
    print(f"\n  REPORT SUMMARY:\n  {rep.summary}")
    print("\n  RECOMMENDED ACTIONS:")
    for a in rep.recommended_actions:
        print(f"   - {a}")
    print(f"\n  citation check: {stats}   total time {time.time() - t0:.1f}s")
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / f"{alert.alert_id}.json").write_text(rep.model_dump_json(indent=2), encoding="utf-8")


if __name__ == "__main__":
    for a, l, c in SCENARIOS:
        run(a, l, c)
