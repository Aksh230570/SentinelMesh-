"""
SentinelMesh REST API (FastAPI).

Run:   uvicorn backend.main:app --reload        (docs at http://127.0.0.1:8000/docs)

Roles (RBAC, see backend/security.py):
  tier1_analyst    load alerts, run investigations, read incidents
  tier2_responder  + approve / reject low, medium, high incidents
  soc_manager      + approve / reject critical incidents, read the audit log
Every login, investigation, decision and denied attempt is written to the audit log.

Incident status:  new -> investigated | closed_benign -> approved | rejected
Approving only records a human decision. SentinelMesh never executes remediation itself.
"""
import json
import statistics
import sys
import threading
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Literal, Optional

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from agents.schemas import Alert  # noqa: E402
from backend import db, security  # noqa: E402
from backend.alerts import load_alerts  # noqa: E402
from coordinator.graph import investigate  # noqa: E402


def _warm_up():
    """Pay the one-time cost of loading the CVE store, embedding model and MITRE file at
    startup (in the background) so the first analyst request is not slow."""
    try:
        from agents import threat_intel, vulnerability
        from rag import common
        common.embed(["warm up"])
        threat_intel._groups_for(["T1110.001"])
        vulnerability.check_vulnerabilities(
            Alert(alert_id="warm", timestamp="", source_ip="unavailable",
                  host="ubuntu-web-server", event_summary="warm up"), None)
    except Exception as e:  # noqa: BLE001
        print("warm-up skipped:", e, file=sys.stderr)


@asynccontextmanager
async def lifespan(app):
    db.init_db()
    threading.Thread(target=_warm_up, daemon=True).start()
    yield


app = FastAPI(title="SentinelMesh API", lifespan=lifespan)
app.add_middleware(CORSMiddleware, allow_origins=["http://localhost:5173", "http://localhost:3000"],
                   allow_methods=["*"], allow_headers=["*"])


# ---- auth ------------------------------------------------------------------------
class LoginBody(BaseModel):
    username: str
    password: str


def current_user(authorization: Optional[str] = Header(None)) -> dict:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(401, "Missing bearer token")
    try:
        data = security.decode_token(authorization.split(" ", 1)[1])
    except Exception:
        raise HTTPException(401, "Invalid or expired token")
    return {"username": data["sub"], "role": data["role"]}


def require(minimum: str):
    def dep(user: dict = Depends(current_user)) -> dict:
        if not security.has_role(user["role"], minimum):
            db.audit(user["username"], user["role"], "access_denied", None, f"needs {minimum}")
            raise HTTPException(403, f"Requires role {minimum} or higher")
        return user
    return dep


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/auth/login")
def login(body: LoginBody):
    u = db.one("SELECT * FROM users WHERE username=?", (body.username,))
    if not u or not security.verify_password(body.password, u["pw_hash"], u["salt"]):
        db.audit(body.username, "-", "login_failed")
        raise HTTPException(401, "Wrong username or password")
    db.audit(u["username"], u["role"], "login")
    return {"token": security.make_token(u["username"], u["role"]),
            "username": u["username"], "role": u["role"]}


# ---- incidents -------------------------------------------------------------------
class LoadBody(BaseModel):
    per_label: int = 1
    seed: int = 42


@app.post("/incidents/load")
def load_incidents(body: LoadBody, user: dict = Depends(require("tier1_analyst"))):
    """Load real CSE-CIC-IDS2018 test flows as new incidents (already-loaded ones are skipped)."""
    added = 0
    for it in load_alerts(per_label=max(1, min(body.per_label, 20)), seed=body.seed):
        iid = f"INC-{it['row_index']}"
        if db.one("SELECT 1 FROM incidents WHERE id=?", (iid,)):
            continue
        alert = it["alert"].model_copy(update={"alert_id": iid})
        db.run("INSERT INTO incidents(id,created_at,alert_json,ml_label,ml_confidence,true_label,status)"
               " VALUES(?,?,?,?,?,?,?)",
               (iid, db.now(), alert.model_dump_json(), it["ml_label"], it["ml_confidence"],
                it["true_label"], "new"))
        added += 1
    db.audit(user["username"], user["role"], "load_incidents", None, f"added {added}")
    return {"added": added}


@app.get("/incidents")
def list_incidents(user: dict = Depends(current_user)):
    rows = db.q("SELECT id,created_at,alert_json,ml_label,ml_confidence,true_label,status,"
                "verdict,risk,decision_path,escalate_to FROM incidents ORDER BY created_at DESC, id")
    for r in rows:
        a = json.loads(r.pop("alert_json"))
        r.update(host=a["host"], summary=a["event_summary"], timestamp=a["timestamp"])
    return rows


@app.get("/incidents/{iid}")
def get_incident(iid: str, user: dict = Depends(current_user)):
    inc = db.one("SELECT * FROM incidents WHERE id=?", (iid,))
    if not inc:
        raise HTTPException(404, "Incident not found")
    rep = db.one("SELECT * FROM reports WHERE incident_id=?", (iid,))
    return {
        "incident": {**{k: v for k, v in inc.items() if k != "alert_json"},
                     "alert": json.loads(inc["alert_json"])},
        "report": json.loads(rep["report_json"]) if rep else None,
        "trace": json.loads(rep["trace_json"]) if rep else [],
        "stats": json.loads(rep["stats_json"]) if rep else {},
        "decisions": db.q("SELECT username,role,decision,note,time FROM decisions "
                          "WHERE incident_id=? ORDER BY id", (iid,)),
    }


@app.post("/incidents/{iid}/investigate")
def run_investigation(iid: str, user: dict = Depends(require("tier1_analyst"))):
    inc = db.one("SELECT * FROM incidents WHERE id=?", (iid,))
    if not inc:
        raise HTTPException(404, "Incident not found")
    if inc["status"] in ("approved", "rejected"):
        raise HTTPException(409, "Incident already decided")
    alert = Alert.model_validate_json(inc["alert_json"])
    rep, trace, stats = investigate(alert, inc["ml_label"], inc["ml_confidence"])
    status = "closed_benign" if rep.triage.verdict == "discard" else "investigated"
    total = round(sum(t["seconds"] for t in trace), 2)
    db.run("INSERT OR REPLACE INTO reports VALUES(?,?,?,?,?)",
           (iid, rep.model_dump_json(), db.jdump(trace), db.jdump(stats), total))
    db.run("UPDATE incidents SET status=?, verdict=?, risk=?, decision_path=?, escalate_to=? WHERE id=?",
           (status, rep.triage.verdict, rep.risk.score, rep.risk.decision_path,
            rep.risk.escalate_to, iid))
    failed = [t["agent"] for t in trace if t["status"] != "ok"]
    db.audit(user["username"], user["role"], "investigate", iid,
             f"risk={rep.risk.score} seconds={total}" + (f" failed_agents={failed}" if failed else ""))
    return {"status": status, "risk": rep.risk.score, "seconds": total}


class DecisionBody(BaseModel):
    decision: Literal["approve", "reject"]
    note: str = ""


@app.post("/incidents/{iid}/decision")
def decide(iid: str, body: DecisionBody, user: dict = Depends(require("tier2_responder"))):
    inc = db.one("SELECT * FROM incidents WHERE id=?", (iid,))
    if not inc:
        raise HTTPException(404, "Incident not found")
    if inc["status"] not in ("investigated", "closed_benign"):
        raise HTTPException(409, f"Cannot decide an incident with status '{inc['status']}'")
    needed = security.APPROVAL_MIN_ROLE[inc["risk"] or "critical"]
    if not security.has_role(user["role"], needed):
        db.audit(user["username"], user["role"], "decision_denied", iid,
                 f"{inc['risk']} risk needs {needed}")
        raise HTTPException(403, f"A {inc['risk']}-risk incident needs role {needed} or higher")
    new_status = "approved" if body.decision == "approve" else "rejected"
    db.run("INSERT INTO decisions(incident_id,username,role,decision,note,time) VALUES(?,?,?,?,?,?)",
           (iid, user["username"], user["role"], body.decision, body.note, db.now()))
    db.run("UPDATE incidents SET status=? WHERE id=?", (new_status, iid))
    db.audit(user["username"], user["role"], body.decision, iid, body.note)
    return {"status": new_status}


# ---- audit and dashboard numbers -------------------------------------------------
@app.get("/audit")
def audit_log(limit: int = 200, user: dict = Depends(require("soc_manager"))):
    return db.q("SELECT time,username,role,action,incident_id,detail FROM audit_log "
                "ORDER BY id DESC LIMIT ?", (max(1, min(limit, 1000)),))


@app.get("/stats")
def stats(user: dict = Depends(current_user)):
    rows = db.q("SELECT status, risk FROM incidents")
    secs = [r["total_seconds"] for r in db.q("SELECT total_seconds FROM reports")]
    by_status = {}
    for r in rows:
        by_status[r["status"]] = by_status.get(r["status"], 0) + 1
    return {
        "total": len(rows),
        "by_status": by_status,
        "open": sum(1 for r in rows if r["status"] in ("new", "investigated")),
        "critical_open": sum(1 for r in rows if r["risk"] == "critical" and r["status"] == "investigated"),
        "awaiting_approval": sum(1 for r in rows if r["status"] in ("investigated", "closed_benign")),
        "closed_as_benign": by_status.get("closed_benign", 0),
        "median_seconds_to_report": round(statistics.median(secs), 2) if secs else None,
    }
