"""Run: python -m tests.test_attack_mapping"""
from agents.schemas import Alert
from agents.attack_mapping import map_attack

def A(i, s): return Alert(alert_id=i, timestamp="2018-02-14 10:00:00", source_ip="1.2.3.4",
                          host="host-1", event_summary=s)

CASES = [
    ("Known label: SSH brute force", A("M1", "Many failed SSH logins"), "SSH-Bruteforce", 0.99),
    ("Known label: Infilteration", A("M2", "Internal host scanning"), "Infilteration", 0.80),
    ("Known label: Benign", A("M3", "Normal HTTPS"), "Benign", 0.97),
    ("No label: search path", A("M4", "Outbound connections to a rare external server every 60 seconds"), None, None),
]

if __name__ == "__main__":
    for name, alert, label, conf in CASES:
        o = map_attack(alert, label, conf)
        print(f"\n== {name}\n   techniques={o.techniques} tactic={o.tactic} confidence={o.confidence}")
        for c in o.citations:
            print(f"   [{c.reference_id}] {(c.snippet or '').replace(chr(10), ' ')[:110]}")
