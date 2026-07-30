#!/usr/bin/env python3
"""Derive ttpmap's compact technique index from a MITRE ATT&CK STIX bundle.

The upstream enterprise-attack.json is ~53 MB and mostly relationships we do not
need at query time. This script flattens it to a few MB of exactly what the
matcher reads, so the installed tool runs offline with no STIX parsing cost.

Usage:
    python scripts/build_index.py --bundle enterprise-attack.json
    python scripts/build_index.py --download            # fetch, then build

ATT&CK is (c) The MITRE Corporation, redistributed under the ATT&CK Terms of
Use: https://attack.mitre.org/resources/terms-of-use/
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.request
from collections import defaultdict
from pathlib import Path

BUNDLE_URL = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/"
    "master/enterprise-attack/enterprise-attack.json"
)
REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUT = REPO_ROOT / "data" / "attack_index.json"


def attack_id(obj: dict) -> str | None:
    """Pull the ATT&CK ID (T1055.011, S0002, G0016) out of external_references."""
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
            return ref["external_id"]
    return None


def attack_url(obj: dict) -> str | None:
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            return ref.get("url")
    return None


def is_live(obj: dict) -> bool:
    """Revoked and deprecated objects stay out of the index entirely.

    Mapping a report onto a revoked technique ID produces output that looks
    authoritative and is silently wrong, which is worse than a miss.
    """
    return not obj.get("revoked") and not obj.get("x_mitre_deprecated")


def build(bundle: dict) -> dict:
    objects = bundle["objects"]

    collection = next((o for o in objects if o["type"] == "x-mitre-collection"), None)
    version = collection.get("x_mitre_version", "unknown") if collection else "unknown"

    tactic_names = {
        o["x_mitre_shortname"]: o["name"]
        for o in objects
        if o["type"] == "x-mitre-tactic" and is_live(o)
    }

    # STIX ref -> ATT&CK ID, for resolving relationship endpoints.
    ref_to_id: dict[str, str] = {}
    techniques: dict[str, dict] = {}

    for obj in objects:
        if obj["type"] != "attack-pattern" or not is_live(obj):
            continue
        tid = attack_id(obj)
        if not tid:
            continue
        ref_to_id[obj["id"]] = tid
        tactics = [
            tactic_names.get(p["phase_name"], p["phase_name"])
            for p in obj.get("kill_chain_phases", [])
            if p.get("kill_chain_name") == "mitre-attack"
        ]
        techniques[tid] = {
            "id": tid,
            "name": obj["name"],
            "description": obj.get("description", ""),
            "tactics": tactics,
            "platforms": obj.get("x_mitre_platforms", []),
            "data_sources": obj.get("x_mitre_data_sources", []),
            "detection": obj.get("x_mitre_detection", ""),
            "is_subtechnique": bool(obj.get("x_mitre_is_subtechnique")),
            "parent": tid.split(".")[0] if "." in tid else None,
            "url": attack_url(obj),
        }

    # Software and groups: a report naming "Mimikatz" or "APT29" is evidence for
    # the techniques MITRE documents that entity using. High precision, and
    # citable back to MITRE rather than to our own guesswork.
    entities: dict[str, dict] = {}
    for obj in objects:
        if obj["type"] not in ("malware", "tool", "intrusion-set") or not is_live(obj):
            continue
        eid = attack_id(obj)
        if not eid:
            continue
        ref_to_id[obj["id"]] = eid
        kind = "group" if obj["type"] == "intrusion-set" else "software"
        names = [obj["name"]] + list(obj.get("x_mitre_aliases", []) or [])
        if kind == "group":
            names += list(obj.get("aliases", []) or [])
        seen: set[str] = set()
        aliases = []
        for n in names:
            key = n.casefold()
            if key not in seen:
                seen.add(key)
                aliases.append(n)
        entities[eid] = {
            "id": eid,
            "name": obj["name"],
            "kind": kind,
            "aliases": aliases,
            "techniques": [],
            "url": attack_url(obj),
        }

    # 'uses' edges from software/groups to techniques.
    for obj in objects:
        if obj["type"] != "relationship" or obj.get("relationship_type") != "uses":
            continue
        if not is_live(obj):
            continue
        src = entities.get(ref_to_id.get(obj.get("source_ref"), ""))
        tgt_id = ref_to_id.get(obj.get("target_ref"))
        if src is not None and tgt_id in techniques:
            src["techniques"].append(tgt_id)

    for ent in entities.values():
        ent["techniques"] = sorted(set(ent["techniques"]))

    # Drop entities with no surviving technique edges; they carry no signal.
    entities = {k: v for k, v in entities.items() if v["techniques"]}

    # Sub-technique children, for rollup and parent/child scoring.
    children: dict[str, list[str]] = defaultdict(list)
    for tid, tech in techniques.items():
        if tech["parent"] and tech["parent"] in techniques:
            children[tech["parent"]].append(tid)
    for tid, kids in children.items():
        techniques[tid]["children"] = sorted(kids)

    return {
        "attack_version": version,
        "source": BUNDLE_URL,
        "attribution": (
            "ATT&CK(R) is a registered trademark of The MITRE Corporation. "
            "Data redistributed under the ATT&CK Terms of Use: "
            "https://attack.mitre.org/resources/terms-of-use/"
        ),
        "techniques": dict(sorted(techniques.items())),
        "entities": dict(sorted(entities.items())),
        "tactics": [tactic_names[k] for k in sorted(tactic_names)],
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--bundle", type=Path, help="path to enterprise-attack.json")
    ap.add_argument("--download", action="store_true", help="fetch the bundle first")
    ap.add_argument("--out", type=Path, default=DEFAULT_OUT)
    args = ap.parse_args(argv)

    if args.download:
        print(f"fetching {BUNDLE_URL}", file=sys.stderr)
        with urllib.request.urlopen(BUNDLE_URL, timeout=120) as resp:
            bundle = json.load(resp)
    elif args.bundle:
        bundle = json.loads(args.bundle.read_text(encoding="utf-8"))
    else:
        ap.error("pass --bundle PATH or --download")

    index = build(bundle)
    # Resolve before use: --out may be relative, and relative_to() below raises
    # on any path that is not already under the repo root.
    out = args.out.resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(
        json.dumps(index, separators=(",", ":"), ensure_ascii=False), encoding="utf-8"
    )
    size_mb = out.stat().st_size / 1_048_576
    try:
        shown = out.relative_to(REPO_ROOT)
    except ValueError:
        shown = out
    print(
        f"ATT&CK v{index['attack_version']}: "
        f"{len(index['techniques'])} techniques, {len(index['entities'])} entities "
        f"-> {shown} ({size_mb:.1f} MB)",
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
