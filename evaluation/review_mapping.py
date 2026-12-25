"""
Print each attack label next to the OFFICIAL ATT&CK text of its mapped technique,
so you can check the mapping row by row.

Run from the project root:   python evaluation/review_mapping.py
"""
import csv
import re
import sys
import textwrap
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from rag import common  # noqa: E402

MAP_PATH = ROOT / "data" / "knowledge" / "attack_map.csv"


def main():
    col = common.get_client().get_collection(common.ATTACK_COLLECTION)
    with MAP_PATH.open(encoding="utf-8-sig") as f:
        rows = list(csv.DictReader(f))
    for n, row in enumerate(rows, 1):
        if not row["primary_technique_id"]:
            continue
        ids = [row["primary_technique_id"]] + [
            i for i in re.split(r"[;, ]+", row.get("secondary_technique_ids") or "") if i
        ]
        print("=" * 78)
        print(f"{n}. LABEL: {row['label']}   [{row['tool_or_note']}]   confidence: {row['confidence']}   verified: {row.get('verified') or '-'}")
        got = col.get(ids=ids)
        found = dict(zip(got["ids"], zip(got["metadatas"], got["documents"])))
        for tid in ids:
            tag = "PRIMARY  " if tid == ids[0] else "secondary"
            if tid not in found:
                print(f"   {tag} {tid}: NOT FOUND in ATT&CK")
                continue
            meta, doc = found[tid]
            body = doc.split("\n", 3)[-1]
            print(f"   {tag} {tid}  {meta['name']}  (tactics: {meta['tactics']})")
            print(textwrap.fill(body[:420] + ("..." if len(body) > 420 else ""), 76, initial_indent="      ", subsequent_indent="      "))
        print(f"   QUESTION: does the PRIMARY technique describe '{row['label']}' traffic? If yes, type 'yes' in the verified column.")
    print("=" * 78)


if __name__ == "__main__":
    main()