"""Coordinator: runs one alert through all six agents using a LangGraph state graph.

                    +--> threat_intel --+
 triage --> attack_mapping              +--> risk --> report --> END
      |                +--> vulnerability +
      +--(verdict = discard)--> close_benign --> END

* Triage decides first. A discarded alert skips every other agent (a real SOC does not
  patch-plan a benign flow) and gets a short "closed as benign" report.
* Threat intel and vulnerability run in parallel after attack mapping.
* Every node is wrapped: if one agent crashes, the coordinator records the error in the
  trace, substitutes an empty (clearly marked) result and carries on, so one failing
  agent never stops an investigation.
* The trace (agent, seconds, status) is returned for the dashboard and the audit log.

Use:  from coordinator.graph import investigate
      report, trace = investigate(alert, ml_label="SSH-Bruteforce", ml_confidence=0.99)
"""
import operator
import sys
import time
from pathlib import Path
from typing import Annotated, Optional, TypedDict

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from langgraph.graph import END, START, StateGraph  # noqa: E402

from agents.schemas import (Alert, AttackMappingOutput, InvestigationReport,  # noqa: E402
                            RiskOutput, ThreatIntelOutput, VulnerabilityOutput)
from agents import attack_mapping, report, risk, threat_intel, triage, vulnerability  # noqa: E402


class State(TypedDict, total=False):
    alert: Alert
    ml_label: Optional[str]
    ml_confidence: Optional[float]
    triage: object
    mapping: AttackMappingOutput
    intel: ThreatIntelOutput
    vuln: VulnerabilityOutput
    risk: RiskOutput
    report: InvestigationReport
    stats: dict
    trace: Annotated[list, operator.add]     # parallel nodes append safely


def _timed(name, fn, state, fallback=None):
    """Run fn(state); return (result, trace_entry). Never raises."""
    t0 = time.time()
    try:
        result, status = fn(state), "ok"
    except Exception as e:  # noqa: BLE001 - isolate agent failures
        result, status = fallback, f"error: {type(e).__name__}: {e}"[:200]
    return result, {"agent": name, "seconds": round(time.time() - t0, 2), "status": status}


# ---- nodes ---------------------------------------------------------------------
def n_triage(s):
    res, tr = _timed("triage", lambda st: triage.triage(st["alert"], st.get("ml_label"),
                                                        st.get("ml_confidence")), s)
    if res is None:   # triage crashed: be safe, treat as needing a human
        from agents.schemas import TriageOutput
        res = TriageOutput(verdict="escalate", priority="medium", confidence=0.0,
                           reasoning="Triage agent failed; escalated by default for safety.")
    return {"triage": res, "trace": [tr]}


def n_mapping(s):
    empty = AttackMappingOutput(techniques=[], confidence=0.0)
    res, tr = _timed("attack_mapping", lambda st: attack_mapping.map_attack(
        st["alert"], st.get("ml_label"), st.get("ml_confidence")), s, empty)
    return {"mapping": res, "trace": [tr]}


def n_intel(s):
    a = s["alert"]
    empty = ThreatIntelOutput(indicator=a.source_ip, reputation="unknown", confidence=0.0)
    res, tr = _timed("threat_intel", lambda st: threat_intel.gather_intel(
        st["alert"], st["mapping"].techniques), s, empty)
    return {"intel": res, "trace": [tr]}


def n_vuln(s):
    empty = VulnerabilityOutput(asset=s["alert"].host)

    def run(st):
        row = attack_mapping._load_map().get((st.get("ml_label") or "").lower())
        return vulnerability.check_vulnerabilities(st["alert"], row["attack_family"] if row else None)
    res, tr = _timed("vulnerability", run, s, empty)
    return {"vuln": res, "trace": [tr]}


def n_risk(s):
    fallback = RiskOutput(score="medium", basis="Risk agent failed; defaulted to medium.",
                          decision_path="escalate_to_human", escalate_to="Tier 2 Responder")
    res, tr = _timed("risk", lambda st: risk.assess_risk(
        st["alert"], st["triage"], st["intel"], st["vuln"], st["mapping"]), s, fallback)
    return {"risk": res, "trace": [tr]}


def n_report(s):
    stats = {}

    def run(st):
        return report.generate_report(st["alert"], st["triage"], st["intel"], st["vuln"],
                                      st["mapping"], st["risk"], stats)
    res, tr = _timed("report", run, s)
    return {"report": res, "stats": stats, "trace": [tr]}


def n_close_benign(s):
    a, t = s["alert"], s["triage"]
    summary = (f"Alert {a.alert_id} on {a.host} was closed as benign by Triage "
               f"({t.priority} priority, confidence {t.confidence:.2f}). {t.reasoning} "
               "No further investigation was run. An analyst should confirm the closure.")
    rep = InvestigationReport(
        alert=a, triage=t,
        threat_intel=ThreatIntelOutput(indicator=a.source_ip, reputation="unknown", confidence=0.0),
        vulnerability=VulnerabilityOutput(asset=a.host),
        attack_mapping=AttackMappingOutput(techniques=[], confidence=0.0),
        risk=RiskOutput(score="low", basis="Triage discarded the alert; other agents skipped.",
                        decision_path="auto_remediate_pending_approval"),
        summary=summary,
        recommended_actions=["Close the alert after analyst confirmation."])
    return {"report": rep, "stats": {"skipped_after_triage": True},
            "trace": [{"agent": "close_benign", "seconds": 0.0, "status": "ok"}]}


def _after_triage(s):
    return "close_benign" if s["triage"].verdict == "discard" else "attack_mapping"


def build_graph():
    g = StateGraph(State)
    for name, fn in [("triage", n_triage), ("attack_mapping", n_mapping),
                     ("threat_intel", n_intel), ("vulnerability", n_vuln),
                     ("risk", n_risk), ("report", n_report), ("close_benign", n_close_benign)]:
        g.add_node(name, fn)
    g.add_edge(START, "triage")
    g.add_conditional_edges("triage", _after_triage,
                            {"close_benign": "close_benign", "attack_mapping": "attack_mapping"})
    g.add_edge("attack_mapping", "threat_intel")
    g.add_edge("attack_mapping", "vulnerability")
    g.add_edge(["threat_intel", "vulnerability"], "risk")     # wait for both
    g.add_edge("risk", "report")
    g.add_edge("report", END)
    g.add_edge("close_benign", END)
    return g.compile()


_graph = None


def investigate(alert: Alert, ml_label: Optional[str] = None,
                ml_confidence: Optional[float] = None):
    """Run the full investigation. Returns (InvestigationReport, trace, stats)."""
    global _graph
    if _graph is None:
        _graph = build_graph()
    out = _graph.invoke({"alert": alert, "ml_label": ml_label,
                         "ml_confidence": ml_confidence, "trace": []})
    return out["report"], out["trace"], out.get("stats", {})
