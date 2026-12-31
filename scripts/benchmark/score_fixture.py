#!/usr/bin/env python3
"""Scores the tools against the generated fixture's oracle (N8 stage B).

Two scores, each read against the linker's map files and the generator's oracle,
neither of which the tools under test ever read:

  score_fixture.py match ROOT REPORT.json [--json]
      `match-builds` report for private/v1/fixture.exe -> private/v2/fixture.exe.
      Outcomes per match reason as in score_map.py, the same outcomes per kind of
      function and per edit (unchanged, changed, shifted, removed, added), and
      coverage: how many of the oracle's functions the report lists at all.
      Folded aliases count as one match. Conflicting label columns are marked mixed.
      Generated function names never rotate, so a different token cannot be a rename.
      Exits 1 when any exact_* match is wrong.

  score_fixture.py carry ROOT CARRY.json [--json]
      `match-builds --carry-registries` report for the same two builds. Every pair
      of every carried registry is checked: its two handlers must be the same
      function (by the map files), and in the hashed commands, whose keys the
      generator salts per build, the old and the new key must belong to the same
      command (by the oracle). Exits 1 on any wrong pair, when the hashed commands
      were not carried through their handlers at all, or when the registry filled
      by static initializers was not carried by key.

  score_fixture.py reflection ROOT BUILD REFLECTION.json [--json]
      `scan-reflection` report for private/BUILD/fixture.exe. Each table cluster is
      a real reflection table, a decoy (same shape, other meaning) or neither; for
      clusters on real tables, each entry's name and offset is checked against the
      true layout. Reports precision and recall; does not fail (the scanner's
      output is an unverified hypothesis by design).

The map files may come from link.exe or lld-link: every public symbol is read, with
or without the function flag, and the generator's tokens say what each one is.
"""

from __future__ import annotations

import argparse
import collections
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import score_map

PUBLIC = re.compile(
    r"^\s*[0-9A-Fa-f]{4}:[0-9A-Fa-f]{8}\s+(?P<name>\S+)\s+(?P<va>[0-9A-Fa-f]{16})"
    r"(?:\s+f)?(?:\s+i)?\s+(?P<obj>\S+)\s*$"
)
TOKEN = re.compile(r"fx\d{5}")
METHOD = re.compile(r"^\?(?P<token>fx\d{5})@(?P<owner>\w+)@@")

Key = tuple[str, str]
BUILDS = ("v1", "v2")
FIXTURE_OUTCOMES = ("correct", "wrong", "missed", "rightly_unmatched")


def load_publics(text: str) -> dict[int, set[str]]:
    """RVA -> every public name the linker put there (functions and data)."""
    base = None
    at: dict[int, set[str]] = collections.defaultdict(set)
    for line in text.splitlines():
        if base is None:
            m = score_map.BASE.match(line)
            if m:
                base = int(m.group(1), 16)
            continue
        m = PUBLIC.match(line)
        if not m:
            continue
        va = int(m.group("va"), 16)
        if va >= base:
            at[va - base].add(m.group("name"))
    if base is None:
        raise ValueError("not a map file: no 'Preferred load address' line")
    return dict(at)


def key_of(name: str) -> Key | None:
    """The oracle row a decorated or plain name belongs to."""
    m = METHOD.match(name)
    if m:
        return (m.group("token"), m.group("owner"))
    t = TOKEN.search(name)
    return (t.group(), "") if t else None


def oracle_index(oracle: dict) -> dict[Key, dict]:
    return {(f["token"], f.get("owner", "") if f["kind"] == "method" else ""): f for f in oracle["functions"]}


def label(rows: list[dict]) -> str:
    """One row per address. Only report attributes that all folded symbols share."""
    parts = [(r["kind"], r["edit"], "leaf" if r["leaf"] else "frame") for r in rows]
    return "/".join(values[0] if len(set(values)) == 1 else "mixed" for values in zip(*parts))


def score_match(report: dict, old: dict[int, set[str]], new: dict[int, set[str]], oracle: dict) -> dict:
    as_ids = lambda at: {rva: {(n, "") for n in names} for rva, names in at.items()}  # noqa: E731
    old_ids, new_ids = as_ids(old), as_ids(new)
    index = oracle_index(oracle)
    everything_new = set().union(*new_ids.values())

    by_label: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    by_fixture_reason: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    fixed_names: set[int] = set()
    listed: set[Key] = set()
    for entry in report["matches"]:
        address = int(entry["old_rva"])
        names = {n: key for n in old.get(address, ()) if (key := key_of(n)) in index}
        if not names:
            continue
        listed.update(names.values())
        fixed_names.add(address)
        # A shared, unrelated linker symbol cannot stand in for the generated identity.
        ids = {(n, "") for n in names}
        old_ids[address] = ids
        new_rva = entry.get("new_rva")
        if new_rva is None:
            outcome = "missed" if ids & everything_new else "rightly_unmatched"
        elif ids & new_ids.get(int(new_rva), set()):
            outcome = "correct"
        else:
            outcome = "wrong"
        by_label[label([index[k] for k in names.values()])][outcome] += 1
        by_fixture_reason[str(entry.get("grade", entry["reason"]))][outcome] += 1

    by_reason = score_map.score(report, old_ids, new_ids, fixed_names=fixed_names)
    # Coverage: oracle functions present in the old build, listed by the report or not.
    in_old = {k for names in old.values() for k in map(key_of, names) if k in index}
    coverage: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    for k in in_old:
        row = index[k]
        coverage[f"{row['kind']}/{'leaf' if row['leaf'] else 'frame'}"][
            "listed" if k in listed else "not_listed"
        ] += 1
    return {
        "by_reason": {r: dict(c) for r, c in sorted(by_reason.items())},
        "by_fixture_reason": {r: dict(c) for r, c in sorted(by_fixture_reason.items())},
        "by_label": {r: dict(c) for r, c in sorted(by_label.items())},
        "coverage": {r: dict(c) for r, c in sorted(coverage.items())},
        "failing_wrong": score_map.failing(by_reason, None),
        "wrong_examples": score_map.wrong_examples(report, old_ids, new_ids, fixed_names=fixed_names),
    }


def score_carry(carry: dict, old: dict[int, set[str]], new: dict[int, set[str]], oracle: dict) -> dict:
    tokens = lambda at, rva: {t.group() for n in at.get(rva, ()) for t in [TOKEN.search(n)] if t}  # noqa: E731
    hashed = {b: {int(r["key"]): r["token"] for r in oracle.get("hashed_registry", {}).get(b, [])} for b in BUILDS}
    out = collections.Counter()
    wrong = []
    for reg in carry["registries"]:
        if reg.get("new_index") is None:
            out["registries_not_carried"] += 1
            continue
        case = reg.get("case", "")
        out[f"registries_{reg['keys']}_{case}"] += 1
        for p in reg["pairs"]:
            a, b = tokens(old, int(p["old"]["func"])), tokens(new, int(p["new"]["func"]))
            ok = bool(a & b)
            if reg["keys"] == "hash":
                ka, kb = hashed["v1"].get(int(p["old"]["key"])), hashed["v2"].get(int(p["new"]["key"]))
                if ka is not None or kb is not None:
                    ok = ok and ka is not None and ka == kb
                    out[f"hashed_pairs_via_{p['via']}"] += 1
            out[f"pairs_{'right' if ok else 'wrong'}"] += 1
            if not ok:
                wrong.append({"keys": reg["keys"], "via": p["via"], "old": sorted(a), "new": sorted(b)})
        out["unresolved"] += len(reg["unresolved"])
        out["conflicts"] += len(reg["conflicts"])
    return {"counts": dict(sorted(out.items())), "wrong": wrong[:10], "wrong_total": len(wrong)}


def score_reflection(scan: dict, at: dict[int, set[str]], oracle: dict, build: str) -> dict:
    by_symbol = {n: rva for rva, names in at.items() for n in names}
    spans = []  # (start, end, table)
    for t in oracle["tables"]:
        rva = by_symbol.get(t["symbol"])
        if rva is None:
            continue
        count = t["entries"][build] if t["real"] else t["entries"]
        spans.append((rva, rva + count * t["stride"], t))

    def table_at(rva: int) -> dict | None:
        for start, end, t in spans:
            if start <= rva < end:
                return t
        return None

    # A cluster is classified by where it starts; each of its entries by the table
    # its own address falls in, since one cluster can run on into the next table.
    counts = collections.Counter()
    found_real: set[str] = set()
    entries = collections.Counter()
    for cluster in scan.get("clusters", []):
        if cluster["kind"] != "table":
            counts["call_site_clusters"] += 1
            continue
        t = table_at(int(cluster["registrar_rva"]))
        if t is None:
            counts["clusters_on_other_data"] += 1
        elif not t["real"]:
            counts[f"clusters_on_decoy_{t['kind']}"] += 1
        else:
            counts["clusters_on_real_tables"] += 1
        for e in cluster["entries"]:
            t = table_at(int(e["site_rva"]))
            if t is None:
                entries["entry_on_other_data"] += 1
                continue
            if not t["real"]:
                entries["entry_on_decoy"] += 1
                continue
            found_real.add(t["symbol"])
            truth = {f["name"]: f["offset"] for f in oracle["layouts"][build][t["struct"]]["fields"]}
            if truth.get(e["field_name"]) == e["offset"]:
                entries["entry_correct"] += 1
            else:
                entries["entry_wrong"] += 1
    real = [t for t in oracle["tables"] if t["real"]]
    table_clusters = sum(v for k, v in counts.items() if k.startswith("clusters_"))
    return {
        "build": build,
        "clusters": dict(sorted(counts.items())),
        "entries": dict(sorted(entries.items())),
        "tables_in_map": len(spans),
        "real_tables": len(real),
        "real_tables_found": len(found_real),
        "decoy_tables": sum(1 for t in oracle["tables"] if not t["real"]),
        "precision": counts["clusters_on_real_tables"] / table_clusters if table_clusters else None,
        "entry_precision": entries["entry_correct"] / sum(entries.values()) if entries else None,
        "recall": len(found_real) / len(real) if real else None,
    }


def render_counts(title: str, rows: dict[str, dict], columns: tuple[str, ...]) -> str:
    lines = [f"{title:34} " + " ".join(f"{c:>17}" for c in columns)]
    for r, c in rows.items():
        lines.append(f"{r:34} " + " ".join(f"{c.get(o, 0):>17}" for o in columns))
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    m = sub.add_parser("match")
    m.add_argument("root", type=Path)
    m.add_argument("report", type=Path)
    m.add_argument("--json", action="store_true")
    c = sub.add_parser("carry")
    c.add_argument("root", type=Path)
    c.add_argument("carry", type=Path)
    c.add_argument("--json", action="store_true")
    r = sub.add_parser("reflection")
    r.add_argument("root", type=Path)
    r.add_argument("build", choices=("v1", "v2"))
    r.add_argument("scan", type=Path)
    r.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    private = args.root / "private"
    oracle = json.loads((private / "oracle.json").read_text(encoding="utf-8"))
    read_map = lambda b: load_publics((private / b / "fixture.map").read_text(encoding="utf-8", errors="replace"))  # noqa: E731

    if args.command == "match":
        result = score_match(json.loads(args.report.read_text(encoding="utf-8")), read_map("v1"), read_map("v2"), oracle)
        if args.json:
            print(json.dumps({"schema": "sledgehammer.fixture-match-score/1", **result}, indent=2, sort_keys=True))
        else:
            by_reason = {k: collections.Counter(v) for k, v in result["by_reason"].items()}
            print(score_map.render(by_reason))
            print()
            print(render_counts("fixture functions by reason", result["by_fixture_reason"], FIXTURE_OUTCOMES))
            print()
            print(render_counts("kind/edit/frame", result["by_label"], FIXTURE_OUTCOMES))
            print()
            print(render_counts("coverage (old build)", result["coverage"], ("listed", "not_listed")))
            for ex in result["wrong_examples"]:
                print(f"wrong ({ex['reason']}): {ex['old_rva']} {ex['old']} -> {ex['new_rva']} {ex['new']}")
        return 1 if result["failing_wrong"] else 0

    if args.command == "carry":
        result = score_carry(json.loads(args.carry.read_text(encoding="utf-8")), read_map("v1"), read_map("v2"), oracle)
        if args.json:
            print(json.dumps({"schema": "sledgehammer.fixture-carry-score/1", **result}, indent=2, sort_keys=True))
        else:
            print(f"registry carry: {result['counts'].get('pairs_right', 0)} pairs right, {result['wrong_total']} wrong")
            for k, v in result["counts"].items():
                print(f"  {k:34} {v}")
            for w in result["wrong"]:
                print(f"  wrong ({w['keys']}, via {w['via']}): {w['old']} -> {w['new']}")
        carried_by_handler = result["counts"].get("hashed_pairs_via_function", 0)
        if carried_by_handler == 0:
            print("the hashed commands were not carried through their handlers")
        # The text-keyed commands are registered by static initializers, which MSVC
        # compiles to leaf thunks that tail-jump to the registrar.
        text_carried = result["counts"].get("registries_text_keys_survive", 0)
        if text_carried == 0:
            print("the commands registered by static initializers were not carried")
        return 1 if result["wrong_total"] or carried_by_handler == 0 or text_carried == 0 else 0

    result = score_reflection(json.loads(args.scan.read_text(encoding="utf-8")), read_map(args.build), oracle, args.build)
    if args.json:
        print(json.dumps({"schema": "sledgehammer.fixture-reflection-score/1", **result}, indent=2, sort_keys=True))
    else:
        fmt = lambda v: "n/a" if v is None else f"{v:.1%}"  # noqa: E731
        print(f"scan-reflection on {args.build}: {result['real_tables_found']}/{result['real_tables']} real tables found "
              f"(recall {fmt(result['recall'])}), precision {fmt(result['precision'])} "
              f"against {result['decoy_tables']} decoys; entries right {fmt(result['entry_precision'])}")
        print(f"  {'tables found in the map':34} {result['tables_in_map']} of {len(oracle['tables'])}")
        for k, v in result["clusters"].items():
            print(f"  {k:34} {v}")
        for k, v in result["entries"].items():
            print(f"  {k:34} {v}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
