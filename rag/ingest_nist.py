"""
ingest_nist.py - builds the ATT&CK -> NIST SP 800-53 control lookup used by the
Risk & Compliance agent.

Source: MITRE Center for Threat-Informed Defense, Mappings Explorer
        (NIST 800-53 rev5 mapped to ATT&CK v14.1, 'protects' mappings only).
Output: data/knowledge/nist/nist_attack_map.csv  (technique_id, control_id,
        control_name, control_family)

Run:  python -m rag.ingest_nist
Note: the mapping is for ATT&CK v14.1 while our ATT&CK store is newer. Technique IDs
      are stable for the techniques we use, and a technique missing from the mapping
      simply gets no compliance flags. State this as a limitation in the report.
"""
import csv
import json
import re
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

URL = ("https://raw.githubusercontent.com/center-for-threat-informed-defense/"
       "mappings-explorer/main/mappings/nist_800_53/attack-14.1/nist_800_53-rev5/"
       "enterprise/nist_800_53-rev5_attack-14.1-enterprise.json")
DIR = ROOT / "data" / "knowledge" / "nist"
RAW = DIR / "nist_800_53_rev5_attack_14_1.json"
OUT = DIR / "nist_attack_map.csv"


def normalize(control_id: str) -> str:
    """'AC-07' -> 'AC-7', 'SC-07(03)' -> 'SC-7(3)' (the usual NIST spelling)."""
    m = re.match(r"^([A-Z]{2})-0*(\d+)(?:\(0*(\d+)\))?$", control_id)
    if not m:
        return control_id
    fam, num, enh = m.groups()
    return f"{fam}-{num}" + (f"({enh})" if enh else "")


def main():
    DIR.mkdir(parents=True, exist_ok=True)
    if not RAW.exists():
        print("Downloading NIST 800-53 -> ATT&CK mapping ...")
        urllib.request.urlretrieve(URL, RAW)
    else:
        print("Using cached", RAW.name)
    data = json.loads(RAW.read_text(encoding="utf-8"))
    families = data["metadata"]["capability_groups"]
    rows, seen = [], set()
    for o in data["mapping_objects"]:
        if o.get("mapping_type") != "protects" or not o.get("capability_id"):
            continue
        key = (o["attack_object_id"], o["capability_id"])
        if key in seen:
            continue
        seen.add(key)
        rows.append({
            "technique_id": o["attack_object_id"],
            "control_id": normalize(o["capability_id"]),
            "control_name": o["capability_description"],
            "control_family": families.get(o.get("capability_group"), ""),
        })
    rows.sort(key=lambda r: (r["technique_id"], r["control_id"]))
    with open(OUT, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    print(f"Wrote {len(rows)} technique->control rows to {OUT}")
    print(f"Techniques covered: {len({r['technique_id'] for r in rows})}")


if __name__ == "__main__":
    main()
