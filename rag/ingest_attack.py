"""
Load MITRE ATT&CK (Enterprise) into ChromaDB: one chunk per technique / sub-technique.

Run from the project root:    python -m rag.ingest_attack
Options:                      --refresh   download the STIX file again

Steps (and why):
  1. Download the official STIX JSON once (cached in data/knowledge/mitre_attack/).
  2. Keep only active techniques (skip revoked / deprecated ones, so agents never cite them).
  3. Clean the text (remove "(Citation: ...)" noise and markdown links) and build one
     document per technique: ID + name + tactics + platforms + description.
  4. Embed and store, with the technique ID, name, tactics and URL as metadata. The ID
     is what agents cite, so it must be exact.
  5. Sanity checks: sample searches, and a check that every technique ID in
     data/knowledge/attack_map.csv exists in the store.
"""
import argparse
import csv
import json
import re
import sys
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from rag import common  # noqa: E402

STIX_URL = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
    "enterprise-attack/enterprise-attack.json"
)
KNOWLEDGE_DIR = ROOT / "data" / "knowledge" / "mitre_attack"
STIX_PATH = KNOWLEDGE_DIR / "enterprise-attack.json"
MAP_PATH = ROOT / "data" / "knowledge" / "attack_map.csv"
MAX_DESC_CHARS = 1200  # the embedding model only "reads" roughly the first 1000 characters


def download(force=False):
    if STIX_PATH.exists() and not force:
        print(f"Using cached {STIX_PATH.name}")
        return
    import requests

    print("Downloading ATT&CK STIX data (about 55 MB)...")
    KNOWLEDGE_DIR.mkdir(parents=True, exist_ok=True)
    r = requests.get(STIX_URL, timeout=300)
    r.raise_for_status()
    STIX_PATH.write_bytes(r.content)


def clean(text: str) -> str:
    text = re.sub(r"\(Citation:[^)]*\)", "", text or "")
    text = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", text)  # [label](url) -> label
    text = re.sub(r"</?code>", "", text)
    text = re.sub(r"\s+", " ", text).strip()
    if len(text) > MAX_DESC_CHARS:
        cut = text[:MAX_DESC_CHARS]
        text = cut[: cut.rfind(". ") + 1] if ". " in cut else cut
    return text


def parse(bundle):
    objs = bundle["objects"]
    patterns = [
        o
        for o in objs
        if o["type"] == "attack-pattern"
        and not o.get("revoked")
        and not o.get("x_mitre_deprecated")
    ]

    def ext(o):
        for ref in o.get("external_references", []):
            if ref.get("source_name") == "mitre-attack":
                return ref.get("external_id"), ref.get("url")
        return None, None

    names = {ext(o)[0]: o["name"] for o in patterns if ext(o)[0]}
    out = []
    for o in patterns:
        tid, url = ext(o)
        if not tid:
            continue
        is_sub = bool(o.get("x_mitre_is_subtechnique"))
        parent = tid.split(".")[0] if is_sub else ""
        full_name = f"{names.get(parent, parent)}: {o['name']}" if is_sub else o["name"]
        tactics = [
            p["phase_name"]
            for p in o.get("kill_chain_phases", [])
            if p.get("kill_chain_name") == "mitre-attack"
        ]
        platforms = o.get("x_mitre_platforms", [])
        doc = (
            f"{tid}: {full_name}\n"
            f"Tactics: {', '.join(tactics)}\n"
            f"Platforms: {', '.join(platforms)}\n"
            f"{clean(o.get('description', ''))}"
        )
        out.append(
            {
                "id": tid,
                "document": doc,
                "metadata": {
                    "technique_id": tid,
                    "name": full_name,
                    "tactics": ", ".join(tactics),
                    "platforms": ", ".join(platforms),
                    "is_subtechnique": is_sub,
                    "parent_id": parent,
                    "url": url or "",
                    "source": "MITRE ATT&CK Enterprise",
                },
            }
        )
    ids = [t["id"] for t in out]
    assert len(ids) == len(set(ids)), "Duplicate technique IDs found"
    return out


def check_mapping(all_ids):
    if not MAP_PATH.exists():
        print("(skipping mapping check: data/knowledge/attack_map.csv not found)")
        return
    problems = 0
    with MAP_PATH.open(encoding="utf-8-sig") as f:
        for row in csv.DictReader(f):
            wanted = [row["primary_technique_id"]] + re.split(
                r"[;, ]+", row.get("secondary_technique_ids") or ""
            )
            for tid in [w.strip() for w in wanted if w and w.strip()]:
                if tid not in all_ids:
                    problems += 1
                    print(f"  MISSING in ATT&CK: {tid}  (label: {row['label']})")
    print("Mapping check: all technique IDs exist" if not problems else f"Mapping check: {problems} problem(s)")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--refresh", action="store_true")
    args = ap.parse_args()

    download(force=args.refresh)
    bundle = json.loads(STIX_PATH.read_text(encoding="utf-8"))
    collection_obj = next((o for o in bundle["objects"] if o["type"] == "x-mitre-collection"), {})
    techniques = parse(bundle)
    n_sub = sum(t["metadata"]["is_subtechnique"] for t in techniques)
    print(f"Active techniques: {len(techniques)} ({len(techniques) - n_sub} techniques + {n_sub} sub-techniques)")

    client = common.get_client()
    try:
        client.delete_collection(common.ATTACK_COLLECTION)  # rerunning never creates duplicates
    except Exception:
        pass
    col = client.create_collection(common.ATTACK_COLLECTION, metadata={"hnsw:space": "cosine"})

    print(f"Embedding with '{common.EMBED_MODEL}' (first run downloads the model, about 90 MB)...")
    batch = 100
    for i in range(0, len(techniques), batch):
        chunk = techniques[i : i + batch]
        col.add(
            ids=[t["id"] for t in chunk],
            documents=[t["document"] for t in chunk],
            metadatas=[t["metadata"] for t in chunk],
            embeddings=common.embed([t["document"] for t in chunk]),
        )
        print(f"  stored {min(i + batch, len(techniques))}/{len(techniques)}")

    info = {
        "ingested_on": str(date.today()),
        "attack_version": collection_obj.get("x_mitre_version"),
        "stix_modified": collection_obj.get("modified"),
        "active_techniques": len(techniques),
        "embedding_model": common.EMBED_MODEL,
        "source": STIX_URL,
    }
    (KNOWLEDGE_DIR / "INGEST_INFO.json").write_text(json.dumps(info, indent=2))
    print("\nIngest info:", json.dumps(info, indent=2))

    print("\nSample searches (top 3 technique IDs):")
    for q in [
        "SSH brute force password guessing",
        "HTTP flood denial of service against a web server",
        "SQL injection against a public web application",
        "botnet command and control over HTTP",
        "network port scan service discovery",
    ]:
        res = col.query(query_embeddings=common.embed([q]), n_results=3)
        hits = ", ".join(
            f"{i} ({m['name']})" for i, m in zip(res["ids"][0], res["metadatas"][0])
        )
        print(f"  {q!r}\n    -> {hits}")

    print()
    check_mapping(set(col.get(include=[])["ids"]))
    print(f"\nDone. Vector store: {common.chroma_dir()}")


if __name__ == "__main__":
    main()
