"""
Retrieval test: does the ATT&CK search find the right technique for each attack type?

Run from the project root:
    python evaluation/retrieval_test.py              # plain queries
    python evaluation/retrieval_test.py --rewrite    # an LLM first rewrites each query in ATT&CK wording

For each query we know the correct technique IDs (from data/knowledge/attack_map.csv).
A query is a HIT@k if any correct ID appears in the top k results.

Why two modes: this measures whether letting the LLM rewrite an alert description before
searching (a step the Attack Mapping agent will do) really improves retrieval. The rewrite
prompt forbids technique IDs, so we measure the search, not the LLM's memory.

Outputs: evaluation/retrieval_results.json and evaluation/retrieval_queries.csv
"""
import argparse
import csv
import json
import re
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from rag.retrieve import search_attack  # noqa: E402

MAP_PATH = ROOT / "data" / "knowledge" / "attack_map.csv"
CACHE_PATH = ROOT / "data" / "processed" / "query_rewrites.json"
OUT_DIR = ROOT / "evaluation"

# Two queries per attack type: a plain description, and an alert-style description of
# what the network flows look like. (Written to resemble what the agent will receive.)
QUERIES = {
    "DDOS attack-HOIC": [
        "high-volume HTTP POST flood from many source addresses against a web server",
        "alert: thousands of short HTTP requests per second, web server becoming unresponsive",
    ],
    "DDoS attacks-LOIC-HTTP": [
        "HTTP flood denial of service attack against a website",
        "alert: sustained burst of HTTP GET requests overwhelming the web service",
    ],
    "DDOS attack-LOIC-UDP": [
        "UDP packet flood saturating the target network",
        "alert: very large volume of UDP packets to one host, link saturated",
    ],
    "DoS attacks-Hulk": [
        "HTTP GET flood with randomised URLs to bypass caching",
        "alert: many unique HTTP requests to one server causing resource exhaustion",
    ],
    "DoS attacks-GoldenEye": [
        "HTTP keep-alive connection flood exhausting a web server",
        "alert: many persistent HTTP connections with no-cache headers to one server",
    ],
    "DoS attacks-SlowHTTPTest": [
        "slow HTTP request attack that holds connections open",
        "alert: many connections sending headers and body extremely slowly to a web server",
    ],
    "DoS attacks-Slowloris": [
        "slowloris attack sending partial HTTP requests to keep connections open",
        "alert: many half-open HTTP connections from one host tying up the web server",
    ],
    "Bot": [
        "infected host communicating with a command and control server over HTTP",
        "alert: workstation beaconing at regular intervals to an external server",
    ],
    "FTP-BruteForce": [
        "repeated FTP login attempts guessing passwords",
        "alert: many failed FTP logins from one source address",
    ],
    "SSH-Bruteforce": [
        "repeated SSH login attempts guessing passwords",
        "alert: hundreds of failed SSH authentication attempts from one source",
    ],
    "Brute Force -Web": [
        "password guessing against a web application login form",
        "alert: many rapid HTTP login requests to the same web page with different passwords",
    ],
    "Brute Force -XSS": [
        "cross-site scripting attack against a web application",
        "alert: HTTP requests containing script tags injected into web form fields",
    ],
    "SQL Injection": [
        "SQL injection against a public web application",
        "alert: HTTP requests with SQL syntax in parameters targeting a database-backed site",
    ],
    "Infilteration": [
        "compromised internal host scanning the network after downloading a malicious file",
        "alert: internal machine probing many hosts and ports after an external file download",
    ],
}


def load_expected():
    expected = {}
    with MAP_PATH.open(encoding="utf-8-sig") as f:
        for row in csv.DictReader(f):
            ids = [row["primary_technique_id"]] + re.split(
                r"[;, ]+", row.get("secondary_technique_ids") or ""
            )
            ids = [i.strip() for i in ids if i and i.strip()]
            if ids:
                expected[row["label"]] = {"primary": ids[0], "acceptable": set(ids)}
    return expected


REWRITE_PROMPT = (
    "Rewrite this security alert description as a one or two sentence description of the "
    "adversary technique, using MITRE ATT&CK terminology and wording. Do NOT include any "
    "technique IDs or numbers like T1234.\n\nAlert: {q}"
)


def rewrite(query, cache):
    if query in cache:
        return cache[query]
    import llm

    out = llm.generate(REWRITE_PROMPT.format(q=query), temperature=0.0).text.strip()
    cache[query] = out
    CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
    CACHE_PATH.write_text(json.dumps(cache, indent=2, ensure_ascii=False))
    time.sleep(1)  # be gentle with free-tier rate limits
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rewrite", action="store_true")
    ap.add_argument("-k", type=int, default=5)
    args = ap.parse_args()

    expected = load_expected()
    cache = json.loads(CACHE_PATH.read_text()) if CACHE_PATH.exists() else {}
    rows, ranks = [], []

    for label, queries in QUERIES.items():
        if label not in expected:
            print(f"(skipping {label}: not in attack_map.csv)")
            continue
        exp = expected[label]
        for q in queries:
            used = rewrite(q, cache) if args.rewrite else q
            hits = search_attack(used, k=args.k)
            got = [h["id"] for h in hits]
            rank = next((i + 1 for i, g in enumerate(got) if g in exp["acceptable"]), None)
            ranks.append(rank)
            rows.append(
                {
                    "label": label,
                    "query": q,
                    "searched_text": used,
                    "expected": "|".join(sorted(exp["acceptable"])),
                    "top_results": "|".join(got),
                    "first_correct_rank": rank or "",
                }
            )

    n = len(ranks)
    def hit(k):
        return sum(1 for r in ranks if r is not None and r <= k) / n
    mrr = sum(1 / r for r in ranks if r) / n
    results = {
        "mode": "llm_rewrite" if args.rewrite else "plain",
        "queries": n,
        "hit@1": round(hit(1), 3),
        "hit@3": round(hit(3), 3),
        f"hit@{args.k}": round(hit(args.k), 3),
        "mrr": round(mrr, 3),
    }

    tag = "rewrite" if args.rewrite else "plain"
    OUT_DIR.mkdir(exist_ok=True)
    (OUT_DIR / f"retrieval_results_{tag}.json").write_text(json.dumps(results, indent=2))
    with (OUT_DIR / f"retrieval_queries_{tag}.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)

    print(json.dumps(results, indent=2))
    print("\nMisses (correct technique not in the top results):")
    for r in rows:
        if not r["first_correct_rank"]:
            print(f"  [{r['label']}] {r['query'][:70]}\n     expected {r['expected']}  got {r['top_results']}")


if __name__ == "__main__":
    main()
