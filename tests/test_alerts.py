"""Run: python -m tests.test_alerts   (no Gemini; just shows 6 real alerts)"""
from backend.alerts import load_alerts

if __name__ == "__main__":
    items = load_alerts(per_label=1, labels=["SSH-Bruteforce", "DoS attacks-Hulk", "Infilteration",
                                             "Benign", "Bot", "SQL Injection"])
    for it in items:
        a = it["alert"]
        ok = "OK " if it["ml_label"] == it["true_label"] else "MISS"
        print(f"\n{a.alert_id} [{ok}] true={it['true_label']}  ml={it['ml_label']} ({it['ml_confidence']:.2f})")
        print(f"   host={a.host} criticality={a.asset_criticality} time={a.timestamp}")
        print(f"   {a.event_summary}")
