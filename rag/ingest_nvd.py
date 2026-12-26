"""
Load recent CVEs from the NVD into ChromaDB (one chunk per CVE).

Run from the project root:   python -m rag.ingest_nvd
Useful options:
    --min-cvss 7.0     keep only CVEs scoring at least this (default 7.0 = High and Critical)
    --years 2025 2026  which yearly feeds to load (default: last year and this year)
    --limit 2000       stop after this many CVEs (quick trial run)
    --refresh          download the feed files again

Source: the fkie-cad/nvd-json-data-feeds project, which republishes the official NVD data
as one compressed JSON file per year.

Why the filters: a SOC cares most about High and Critical vulnerabilities, and keeping the
store smaller makes embedding on a laptop much faster. Rejected CVEs and CVEs with no
English description are skipped so agents never cite them.

Memory note: the 2026 feed is about 780 MB uncompressed, so it is read as a STREAM,
one CVE at a time, instead of loading the whole file (your laptop has little free RAM).
"""
import argparse
import json
import lzma
import re
import sys
import time
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from rag import common  # noqa: E402

FEED_URL = "https://github.com/fkie-cad/nvd-json-data-feeds/releases/latest/download/CVE-{year}.json.xz"
NVD_DIR = ROOT / "data" / "knowledge" / "nvd"
MAX_DESC_CHARS = 900
BATCH = 256


def feed_path(year):
    return NVD_DIR / f"CVE-{year}.json.xz"


def download(year, force=False):
    path = feed_path(year)
    if path.exists() and not force:
        print(f"Using cached {path.name}")
        return True
    import requests

    print(f"Downloading NVD feed for {year}...")
    NVD_DIR.mkdir(parents=True, exist_ok=True)
    r = requests.get(FEED_URL.format(year=year), stream=True, timeout=300)
    if r.status_code == 404:
        print(f"  no feed published for {year} yet, skipping")
        return False
    r.raise_for_status()
    tmp = path.with_suffix(".part")
    done = 0
    with tmp.open("wb") as f:
        for chunk in r.iter_content(1 << 20):
            f.write(chunk)
            done += len(chunk)
            print(f"\r  {done / 1e6:.0f} MB", end="", flush=True)
    tmp.replace(path)
    print()
    return True


def iter_cve_items(path):
    """Yield CVE objects one at a time from the compressed feed (constant memory)."""
    decoder = json.JSONDecoder()
    with lzma.open(path, "rt", encoding="utf-8") as f:
        buf = ""
        while '"cve_items"' not in buf:
            chunk = f.read(1 << 20)
            if not chunk:
                return
            buf += chunk
        buf = buf[buf.index("[", buf.index('"cve_items"')) + 1 :]
        while True:
            buf = buf.lstrip(" \n\r\t,")
            if buf.startswith("]"):
                return
            try:
                obj, end = decoder.raw_decode(buf)
            except json.JSONDecodeError:
                chunk = f.read(1 << 20)
                if not chunk:
                    return
                buf += chunk
                continue
            yield obj
            buf = buf[end:]


def best_score(item):
    """Return (score, severity) using the newest CVSS version available."""
    metrics = item.get("metrics") or {}
    for key in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key)
        if entries:
            entry = next((e for e in entries if e.get("type") == "Primary"), entries[0])
            data = entry["cvssData"]
            severity = data.get("baseSeverity") or entry.get("baseSeverity") or ""
            return float(data["baseScore"]), severity
    return None, ""


def english_description(item):
    for d in item.get("descriptions", []):
        if d.get("lang") == "en":
            return re.sub(r"\s+", " ", d["value"]).strip()
    return ""


def affected_products(item, limit=8):
    seen = []
    for block in item.get("affected") or []:
        for data in block.get("affectedData", []):
            name = f"{data.get('vendor', '')} {data.get('product', '')}".strip()
            if name and name not in seen:
                seen.append(name)
    return seen[:limit]


def cwes(item):
    out = []
    for w in item.get("weaknesses") or []:
        for d in w.get("description", []):
            v = d.get("value", "")
            if v.startswith("CWE-") and v not in out:
                out.append(v)
    return out


def to_record(item, min_cvss):
    if item.get("vulnStatus") == "Rejected":
        return None
    desc = english_description(item)
    if not desc or desc.upper().startswith("** REJECT"):
        return None
    score, severity = best_score(item)
    if score is None or score < min_cvss:
        return None
    if len(desc) > MAX_DESC_CHARS:
        desc = desc[:MAX_DESC_CHARS].rsplit(" ", 1)[0] + " ..."
    cve_id = item["id"]
    products = affected_products(item)
    weaknesses = cwes(item)
    published = (item.get("published") or "")[:10]
    doc = (
        f"{cve_id} (CVSS {score} {severity}, published {published})\n"
        f"Affected: {', '.join(products) if products else 'not listed'}\n"
        f"Weakness: {', '.join(weaknesses) if weaknesses else 'not listed'}\n"
        f"{desc}"
    )
    return {
        "id": cve_id,
        "document": doc,
        "metadata": {
            "cve_id": cve_id,
            "cvss": score,
            "severity": severity,
            "published": published,
            "products": ", ".join(products)[:300],
            "cwes": ", ".join(weaknesses),
            "status": item.get("vulnStatus", ""),
            "source": "NVD",
        },
    }


def main():
    ap = argparse.ArgumentParser()
    this_year = date.today().year
    ap.add_argument("--years", type=int, nargs="+", default=[this_year - 1, this_year])
    ap.add_argument("--min-cvss", type=float, default=7.0)
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--refresh", action="store_true")
    args = ap.parse_args()

    client = common.get_client()
    try:
        client.delete_collection(common.NVD_COLLECTION)  # rerunning never creates duplicates
    except Exception:
        pass
    col = client.create_collection(common.NVD_COLLECTION, metadata={"hnsw:space": "cosine"})

    seen_ids, batch, stored, scanned = set(), [], 0, 0
    start = time.time()

    def flush():
        nonlocal batch, stored
        if not batch:
            return
        col.add(
            ids=[r["id"] for r in batch],
            documents=[r["document"] for r in batch],
            metadatas=[r["metadata"] for r in batch],
            embeddings=common.embed([r["document"] for r in batch]),
        )
        stored += len(batch)
        batch = []
        rate = stored / max(time.time() - start, 1)
        print(f"  stored {stored} CVEs ({rate:.0f}/s, {(time.time() - start) / 60:.1f} min elapsed)", flush=True)

    done = False
    for year in args.years:
        if done or not download(year, force=args.refresh):
            continue
        print(f"Reading {feed_path(year).name} ...")
        for item in iter_cve_items(feed_path(year)):
            scanned += 1
            rec = to_record(item, args.min_cvss)
            if rec is None or rec["id"] in seen_ids:
                continue
            seen_ids.add(rec["id"])
            batch.append(rec)
            if len(batch) >= BATCH:
                flush()
            if args.limit and stored + len(batch) >= args.limit:
                done = True
                break
    flush()

    info = {
        "ingested_on": str(date.today()),
        "years": args.years,
        "min_cvss": args.min_cvss,
        "cves_scanned": scanned,
        "cves_stored": stored,
        "embedding_model": common.EMBED_MODEL,
        "source": "fkie-cad/nvd-json-data-feeds (official NVD data)",
    }
    (NVD_DIR / "INGEST_INFO.json").write_text(json.dumps(info, indent=2))
    print("\nIngest info:", json.dumps(info, indent=2))

    if stored:
        print("\nSample searches (top 3 CVEs):")
        for q in [
            "remote code execution in Apache HTTP Server",
            "OpenSSH authentication bypass",
            "SQL injection in a web application login form",
            "FTP server buffer overflow",
            "denial of service by sending crafted HTTP requests",
        ]:
            res = col.query(query_embeddings=common.embed([q]), n_results=3)
            hits = ", ".join(
                f"{i} (CVSS {m['cvss']}, {m['products'][:35] or 'n/a'})"
                for i, m in zip(res["ids"][0], res["metadatas"][0])
            )
            print(f"  {q!r}\n    -> {hits}")
    print(f"\nDone. Vector store: {common.chroma_dir()}")


if __name__ == "__main__":
    main()
