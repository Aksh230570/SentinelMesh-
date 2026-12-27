"""Run: python -m tests.test_threat_intel"""
from agents.schemas import Alert
from agents.threat_intel import gather_intel

def A(ip): return Alert(alert_id="T1", timestamp="2018-02-14 10:00:00", source_ip=ip,
                        host="host-1", event_summary="x")

CASES = [
    ("SSH brute force", A("18.221.219.4"), ["T1110.001"]),
    ("Infilteration", A("172.31.69.25"), ["T1046", "T1105"]),
    ("DoS", A("18.218.115.60"), ["T1499.002", "T1498.001"]),
    ("No techniques (benign)", A("172.31.1.20"), []),
]

if __name__ == "__main__":
    for name, alert, techs in CASES:
        o = gather_intel(alert, techs)
        print(f"\n== {name}\n   indicator={o.indicator}\n   reputation={o.reputation} confidence={o.confidence}\n   campaign={o.campaign}")
        for c in o.citations:
            print(f"   [{c.reference_id}] {(c.snippet or '')[:100]}")
