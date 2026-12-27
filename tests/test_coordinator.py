"""Run: python -m tests.test_coordinator
The same 3 alerts as test_pipeline, but through the LangGraph coordinator."""
import time
from pathlib import Path

from coordinator.graph import investigate
from tests.test_pipeline import SCENARIOS

OUT = Path("data/processed/sample_reports")

if __name__ == "__main__":
    OUT.mkdir(parents=True, exist_ok=True)
    for alert, label, conf in SCENARIOS:
        t0 = time.time()
        rep, trace, stats = investigate(alert, label, conf)
        print(f"\n{'=' * 70}\nALERT {alert.alert_id} on {alert.host} ({label} {conf})")
        print("  steps :", " -> ".join(f"{t['agent']} {t['seconds']}s [{t['status']}]" for t in trace))
        print(f"  triage={rep.triage.verdict}  risk={rep.risk.score}  path={rep.risk.decision_path}")
        print(f"  techniques={rep.attack_mapping.techniques}  CVEs={rep.vulnerability.cve_ids[:3]}")
        print(f"  summary: {rep.summary}")
        print(f"  stats: {stats}   total {time.time() - t0:.1f}s")
        (OUT / f"{alert.alert_id}_coordinator.json").write_text(rep.model_dump_json(indent=2), encoding="utf-8")
