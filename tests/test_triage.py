"""Run: python -m tests.test_triage   (add --live to call Gemini)"""
import sys
from agents.schemas import Alert
from agents.triage import triage

CASES = [
    ("SSH brute force on a critical server",
     Alert(alert_id="A1", timestamp="2018-02-14 10:32:00", source_ip="18.221.219.4",
           dest_ip="172.31.69.25", host="db-server-01",
           event_summary="Hundreds of failed SSH logins from one source in 2 minutes",
           asset_criticality="high"), "SSH-Bruteforce", 0.99),
    ("Normal web browsing",
     Alert(alert_id="A2", timestamp="2018-02-14 11:00:00", source_ip="172.31.1.20",
           dest_ip="93.184.216.34", host="laptop-17",
           event_summary="Regular HTTPS traffic to a common website",
           asset_criticality="low"), "Benign", 0.97),
    ("Ambiguous, model unsure",
     Alert(alert_id="A3", timestamp="2018-03-02 14:05:00", source_ip="172.31.5.9",
           dest_ip="172.31.7.3", host="hr-pc-04",
           event_summary="Internal host contacting many hosts, small packets",
           asset_criticality="medium"), "Infilteration", 0.55),
    ("No ML result available",
     Alert(alert_id="A4", timestamp="2018-03-02 15:00:00", source_ip="10.0.0.5",
           host="web-01", event_summary="Unusual POST requests with SQL keywords"), None, None),
]

if __name__ == "__main__":
    for name, alert, label, conf in CASES:
        out = triage(alert, label, conf)
        print(f"\n== {name}\n   -> {out.verdict} / {out.priority} / conf {out.confidence}\n   {out.reasoning}")
