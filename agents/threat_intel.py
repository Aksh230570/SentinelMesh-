"""Threat Intel agent: which known threat groups use the mapped techniques?

Input : Alert (uses source_ip) and the technique IDs from the Attack Mapping agent.
Output: ThreatIntelOutput (indicator, reputation, campaign, confidence, citations).

Source: the official MITRE ATT&CK STIX file already in data/knowledge/mitre_attack/
('uses' relationships: group -> technique). No LLM and no API key, so nothing is
invented, and every group is cited with its ATT&CK ID (e.g. G0007).

Honest limits (state in the report):
  * The IP address is NOT looked up anywhere. CSE-CIC-IDS2018 attacker IPs are
    testbed machines, so a public reputation feed would say nothing useful.
    reputation is therefore "unknown", never a guess.
  * 'campaign' means "groups documented as using these techniques". That is
    context, not proof that one of those groups performed this attack.
"""
import ipaddress
import json
import re
import sys
from collections import defaultdict
from pathlib import Path
from typing import List

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from agents.schemas import Alert, Citation, ThreatIntelOutput  # noqa: E402

STIX_PATH = ROOT / "data" / "knowledge" / "mitre_attack" / "enterprise-attack.json"
MAX_GROUPS = 3

_index = None   # technique_id -> list of group dicts


def _active(o: dict) -> bool:
    return not o.get("revoked") and not o.get("x_mitre_deprecated")


def _ext_id(o: dict):
    for ref in o.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            return ref.get("external_id"), ref.get("url")
    return None, None


def _build_index() -> dict:
    with open(STIX_PATH, encoding="utf-8") as f:
        objects = json.load(f)["objects"]
    groups, techs, rels = {}, {}, []
    for o in objects:
        if not _active(o):
            continue
        t = o.get("type")
        if t == "intrusion-set":
            gid, url = _ext_id(o)
            if gid:
                desc = " ".join((o.get("description") or "").split())
                desc = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", desc)   # drop markdown links
                groups[o["id"]] = {"id": gid, "name": o["name"], "url": url, "desc": desc}
        elif t == "attack-pattern":
            tid, _ = _ext_id(o)
            if tid:
                techs[o["id"]] = tid
        elif t == "relationship" and o.get("relationship_type") == "uses":
            rels.append((o["source_ref"], o["target_ref"]))
    index = defaultdict(list)
    for src, dst in rels:
        if src in groups and dst in techs:
            index[techs[dst]].append(groups[src])
    return index


def _groups_for(technique_ids: List[str]) -> list:
    """Groups ranked by how many of the given techniques they are documented using."""
    global _index
    if _index is None:
        _index = _build_index()
    count, info = defaultdict(int), {}
    for tid in technique_ids:
        for g in _index.get(tid, []):
            count[g["id"]] += 1
            info[g["id"]] = g
    ranked = sorted(count, key=lambda gid: (-count[gid], info[gid]["name"]))
    return [(info[gid], count[gid]) for gid in ranked]


def _describe_ip(ip: str) -> str:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return "address not available in the dataset"
    return "private (internal) address" if a.is_private else "public address"


def gather_intel(alert: Alert, technique_ids: List[str]) -> ThreatIntelOutput:
    ranked = _groups_for(technique_ids)
    top = ranked[:MAX_GROUPS]
    citations = [
        Citation(source="MITRE ATT&CK", reference_id=g["id"],
                 snippet=f"{g['name']}: {g['desc'][:220]}") for g, _ in top
    ]
    if top:
        names = ", ".join(f"{g['name']} ({g['id']})" for g, _ in top)
        campaign = (f"Groups documented using {', '.join(technique_ids)}: {names}"
                    f" ({len(ranked)} groups in total)")
        coverage = top[0][1] / max(len(technique_ids), 1)
        # A technique used by 100 groups says little about who did this; one used by
        # 3 groups says more. So confidence shrinks as the group count grows, and is
        # capped at 0.6: this is context about the technique, not attribution.
        specificity = 10 / max(10, len(ranked))
        confidence = round(0.6 * coverage * specificity, 2)
    else:
        campaign, confidence = None, 0.0
    return ThreatIntelOutput(
        indicator=f"{alert.source_ip} ({_describe_ip(alert.source_ip)})",
        reputation="unknown",
        campaign=campaign,
        confidence=confidence,
        citations=citations,
    )
