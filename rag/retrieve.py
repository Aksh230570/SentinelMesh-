"""
retrieve.py - the search functions every agent calls.

    from rag.retrieve import search_attack, search_nvd, id_exists

    hits = search_attack("repeated SSH login failures from one source", k=5)
    hits[0] -> {"source": "MITRE ATT&CK", "id": "T1110.001", "title": "Brute Force: Password Guessing",
                "url": "...", "score": 0.71, "snippet": "...", "metadata": {...}}

Every hit carries the exact ID, title, URL and a text snippet, so an agent can cite it.
`id_exists()` checks that an ID the LLM produced really exists in the knowledge base. That
is how we measure the hallucination rate later.

Command line test:
    python -m rag.retrieve "SSH brute force" --source attack -k 5
    python -m rag.retrieve "Apache remote code execution" --source nvd -k 5 --min-cvss 9
"""
import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from rag import common  # noqa: E402

_client = None


def _collection(name):
    global _client
    if _client is None:
        _client = common.get_client()
    return _client.get_collection(name)


def _snippet(document: str, n: int = 300) -> str:
    text = document.split("\n", 3)[-1] if document.count("\n") >= 3 else document
    return text[:n].strip()


def _query(collection_name, query, k, where=None):
    col = _collection(collection_name)
    res = col.query(
        query_embeddings=common.embed([query]),
        n_results=k,
        where=where,
    )
    hits = []
    for id_, doc, meta, dist in zip(
        res["ids"][0], res["documents"][0], res["metadatas"][0], res["distances"][0]
    ):
        hits.append(
            {
                "id": id_,
                "score": round(1.0 - dist, 4),  # cosine similarity, higher is better
                "document": doc,
                "snippet": _snippet(doc),
                "metadata": meta,
            }
        )
    return hits


def search_attack(query: str, k: int = 5) -> list[dict]:
    hits = _query(common.ATTACK_COLLECTION, query, k)
    for h in hits:
        h["source"] = "MITRE ATT&CK"
        h["title"] = h["metadata"]["name"]
        h["url"] = h["metadata"].get("url", "")
    return hits


def search_nvd(query: str, k: int = 5, min_cvss: float | None = None) -> list[dict]:
    where = {"cvss": {"$gte": float(min_cvss)}} if min_cvss is not None else None
    hits = _query(common.NVD_COLLECTION, query, k, where=where)
    for h in hits:
        h["source"] = "NVD"
        h["title"] = f"{h['id']} (CVSS {h['metadata']['cvss']})"
        h["url"] = f"https://nvd.nist.gov/vuln/detail/{h['id']}"
    return hits


def id_exists(source: str, id_: str) -> bool:
    """True if this technique ID ('attack') or CVE ID ('nvd') is in the knowledge base."""
    name = common.ATTACK_COLLECTION if source.lower().startswith("a") else common.NVD_COLLECTION
    return bool(_collection(name).get(ids=[id_], include=[])["ids"])


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("query")
    ap.add_argument("--source", choices=["attack", "nvd"], default="attack")
    ap.add_argument("-k", type=int, default=5)
    ap.add_argument("--min-cvss", type=float, default=None)
    a = ap.parse_args()
    results = (
        search_attack(a.query, a.k)
        if a.source == "attack"
        else search_nvd(a.query, a.k, a.min_cvss)
    )
    for h in results:
        print(f"{h['score']:.3f}  {h['id']:<16} {h['title']}")
