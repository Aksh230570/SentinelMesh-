"""Run: python -m tests.test_api
Exercises the whole API in-process (no server needed) with REAL agents and Gemini on 3
incidents, and checks the role rules. Uses the real database file
data/processed/sentinelmesh.db (not committed)."""
from fastapi.testclient import TestClient

from backend.main import app


def login(c, user):
    r = c.post("/auth/login", json={"username": user, "password": "sentinel-demo"})
    assert r.status_code == 200, r.text
    return {"Authorization": "Bearer " + r.json()["token"]}


if __name__ == "__main__":
    with TestClient(app) as c:
        t1, t2, mgr = login(c, "analyst1"), login(c, "responder1"), login(c, "manager1")
        print("1. wrong password  ->", c.post("/auth/login", json={"username": "analyst1", "password": "x"}).status_code, "(expect 401)")
        print("2. no token        ->", c.get("/incidents").status_code, "(expect 401)")
        print("3. load alerts     ->", c.post("/incidents/load", json={"per_label": 1}, headers=t1).json())

        incs = c.get("/incidents", headers=t1).json()
        attack = [i for i in incs if i["ml_label"].lower() != "benign" and i["status"] == "new"][:2]
        benign = [i for i in incs if i["ml_label"].lower() == "benign" and i["status"] == "new"][:1]
        for i in attack + benign:
            r = c.post(f"/incidents/{i['id']}/investigate", headers=t1).json()
            print(f"4. investigate {i['id']} (ml={i['ml_label']}, true={i['true_label']}) ->", r)

        print("5. analyst approves ->", c.post(f"/incidents/{attack[0]['id']}/decision",
              json={"decision": "approve"}, headers=t1).status_code, "(expect 403)")
        for i in attack:
            d = c.get(f"/incidents/{i['id']}", headers=t1).json()["incident"]
            need = "soc_manager" if d["risk"] == "critical" else "tier2_responder"
            hdr = mgr if need == "soc_manager" else t2
            r = c.post(f"/incidents/{i['id']}/decision",
                       json={"decision": "approve", "note": "test"}, headers=hdr)
            print(f"6. {i['id']} risk={d['risk']} approved by {need} ->", r.status_code, r.json())
        print("7. audit as tier2  ->", c.get("/audit", headers=t2).status_code, "(expect 403)")
        print("8. audit as manager: last 8 entries")
        for a in c.get("/audit", headers=mgr).json()[:8][::-1]:
            print("   ", a["time"], a["username"], a["action"], a["incident_id"] or "", a["detail"])
        print("9. stats ->", c.get("/stats", headers=t1).json())
