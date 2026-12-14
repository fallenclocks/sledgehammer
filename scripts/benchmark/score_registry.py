#!/usr/bin/env python3
"""Scores a `registries` report against the build's MSVC linker map file.

Each registered function is a (name, RVA) pair. The map file says which functions the
linker put at that RVA; a pair is correct when one of them is a member function or
free function whose own name (the first part of the decorated name, `?name@Class@@...`)
equals the registered name, ignoring case. The map file is oracle material and the
tool under test never reads it.

Outcomes per pair:

- correct: a function named like the pair sits at the RVA.
- wrong: functions sit at the RVA and none is named like the pair.
- unscored: the map names no function at the RVA (a thunk, or a folded body whose
  names the linker dropped).

Usage:
  score_registry.py REPORT.json BUILD.map [--json] [--expected N]

`--expected` is the number of names the engine binds (from its class database), so
recall can be printed next to precision. Exits 1 when any pair is wrong.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from score_map import load_map  # noqa: E402


def own_name(decorated: str) -> str:
    """`?add_child@Node@@QEAAXPEAV1@_NW4InternalMode@1@@Z` -> `add_child`."""
    if decorated.startswith("?"):
        return decorated[1:].split("@", 1)[0]
    return decorated.lstrip("_").split("@", 1)[0]


def score(report: dict, at: dict) -> dict:
    counts = {"correct": 0, "wrong": 0, "unscored": 0}
    wrong = []
    for pair in report.get("functions", []):
        name = pair.get("name")
        if name is None:  # a hashed name: nothing to compare with
            counts["unscored"] += 1
            continue
        here = at.get(pair["target"], set())
        if not here:
            counts["unscored"] += 1
        elif any(own_name(n).lower() == name.lower() for n, _ in here):
            counts["correct"] += 1
        else:
            counts["wrong"] += 1
            wrong.append({"name": name, "target": pair["target"], "map": sorted(n for n, _ in here)[:3]})
    return {"counts": counts, "wrong": wrong[:50]}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("report")
    ap.add_argument("map")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--expected", type=int)
    args = ap.parse_args()
    report = json.loads(Path(args.report).read_text(encoding="utf-8"))
    at = load_map(Path(args.map).read_text(encoding="utf-8", errors="replace"))
    result = score(report, at)
    result["registrars"] = len(report.get("registrars", []))
    result["pairs"] = len(report.get("functions", []))
    result["builder_members"] = sum(len(c.get("members", [])) for c in report.get("builder_chains", []))
    if args.expected:
        result["expected"] = args.expected
        result["recall"] = result["counts"]["correct"] / args.expected
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        c = result["counts"]
        print(f"registrars {result['registrars']}, pairs {result['pairs']}, builder members {result['builder_members']}")
        print(f"correct {c['correct']}, wrong {c['wrong']}, unscored {c['unscored']}")
        if args.expected:
            print(f"recall {c['correct']}/{args.expected} = {result['recall']:.1%}")
        for w in result["wrong"][:10]:
            print(f"  wrong: {w['name']} at {w['target']:#x}: {', '.join(w['map'])}")
    return 1 if result["counts"]["wrong"] else 0


if __name__ == "__main__":
    sys.exit(main())
