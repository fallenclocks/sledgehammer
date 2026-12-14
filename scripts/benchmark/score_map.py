#!/usr/bin/env python3
"""Scores a `match-builds` report against the two builds' MSVC linker map files.

The linker writes every function's name and address into its map file (`/MAP`), and
names that share an address are exactly the functions it folded (`/OPT:ICF`). That
makes the two map files a function-level oracle for the matcher: for each old function
the report places, the old map says what it is and the new map says what sits at the
place it was put.

The map files are oracle material. They stay in the benchmark's private folder, and
the tool under test never reads them.

Outcomes per old function, counted per match reason:

- correct: the new address holds the same function (one of the names at the old
  address is among the names at the new one).
- wrong: the new address holds a different function. A silent wrong match.
- missed: left unmatched although the function exists in the new build.
- rightly_unmatched: left unmatched, and the function is gone from the new build.
- unscored: the old address is not a function start in the old map (a funclet,
  padding, a thunk the linker does not name).

Usage:
  score_map.py REPORT.json OLD.map NEW.map [--json] [--fail-on REASON ...]
  score_map.py --describe MAP...   (counts of publics with and without the function flag)

Exits 1 when any match with a reason named by --fail-on (default: every `exact_*`
reason) is wrong.
"""

from __future__ import annotations

import argparse
import collections
import json
import re
import sys
from pathlib import Path

BASE = re.compile(r"^\s*Preferred load address is ([0-9A-Fa-f]+)\s*$")
# " 0001:00000020       ?foo@@YAHXZ   0000000140001020 f   main.obj"
# " 0001:00000040       inlined       0000000140001040 f i main.obj"
SYMBOL = re.compile(
    r"^\s*[0-9A-Fa-f]{4}:[0-9A-Fa-f]{8}\s+(?P<name>\S+)\s+(?P<va>[0-9A-Fa-f]{16})"
    r"\s+f\s+(?:i\s+)?(?P<obj>\S+)\s*$"
)
STATIC_HEADER = re.compile(r"^\s*Static symbols\s*$")

OUTCOMES = ("correct", "wrong", "missed", "rightly_unmatched", "unscored")

Identity = tuple[str, str]


def load_map(text: str) -> dict[int, set[Identity]]:
    """RVA -> the functions the linker put there.

    A public function is identified by its (decorated) name; a static one by its name
    and the object file it came from, since two objects can each have their own.
    """
    base = None
    static = False
    at: dict[int, set[Identity]] = collections.defaultdict(set)
    for line in text.splitlines():
        if base is None:
            m = BASE.match(line)
            if m:
                base = int(m.group(1), 16)
            continue
        if STATIC_HEADER.match(line):
            static = True
            continue
        m = SYMBOL.match(line)
        if not m:
            continue
        va = int(m.group("va"), 16)
        if va < base:
            continue
        who = (m.group("name"), m.group("obj") if static else "")
        at[va - base].add(who)
    if base is None:
        raise ValueError("not an MSVC map file: no 'Preferred load address' line")
    return dict(at)


def load_map_file(path: Path) -> dict[int, set[Identity]]:
    return load_map(path.read_text(encoding="utf-8", errors="replace"))


def score(
    report: dict, old_map: dict[int, set[Identity]], new_map: dict[int, set[Identity]]
) -> dict[str, collections.Counter]:
    """Outcome counts per match reason."""
    everything_new: set[Identity] = set().union(*new_map.values()) if new_map else set()
    rows: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    for entry in report["matches"]:
        reason = str(entry.get("grade", entry["reason"]))
        old = old_map.get(int(entry["old_rva"]))
        new_rva = entry.get("new_rva")
        if not old:
            outcome = "unscored"
        elif new_rva is None:
            outcome = "missed" if old & everything_new else "rightly_unmatched"
        elif old & new_map.get(int(new_rva), set()):
            outcome = "correct"
        else:
            outcome = "wrong"
        rows[reason][outcome] += 1
    return dict(rows)


def wrong_examples(
    report: dict,
    old_map: dict[int, set[Identity]],
    new_map: dict[int, set[Identity]],
    limit: int = 20,
) -> list[dict]:
    """The first wrong matches, with the names on both sides, for the log."""
    out = []
    for entry in report["matches"]:
        old = old_map.get(int(entry["old_rva"]))
        new_rva = entry.get("new_rva")
        if not old or new_rva is None:
            continue
        new = new_map.get(int(new_rva), set())
        if old & new:
            continue
        out.append(
            {
                "reason": str(entry.get("grade", entry["reason"])),
                "old_rva": f"0x{int(entry['old_rva']):x}",
                "old": sorted(n for n, _ in old),
                "new_rva": f"0x{int(new_rva):x}",
                "new": sorted(n for n, _ in new) or ["(no function starts here)"],
            }
        )
        if len(out) >= limit:
            break
    return out


def render(rows: dict[str, collections.Counter]) -> str:
    lines = [f"{'reason':24} " + " ".join(f"{o:>17}" for o in OUTCOMES)]
    total: collections.Counter = collections.Counter()
    for reason in sorted(rows):
        c = rows[reason]
        total.update(c)
        lines.append(f"{reason:24} " + " ".join(f"{c[o]:>17}" for o in OUTCOMES))
    lines.append(f"{'total':24} " + " ".join(f"{total[o]:>17}" for o in OUTCOMES))
    scored = total["correct"] + total["wrong"]
    summary = f"{total['wrong']} wrong of {scored} scored matches"
    if scored and total["wrong"] == 0:
        # With no wrong match in n tries, the true rate is below about 3/n (95%).
        summary += f"; the wrong rate is below about {3 / scored:.2%} (95% confidence)"
    lines.append(summary)
    return "\n".join(lines)


def failing(rows: dict[str, collections.Counter], fail_on: list[str] | None) -> int:
    """Wrong matches among the reasons that must never be wrong."""
    return sum(
        c["wrong"]
        for reason, c in rows.items()
        if (reason in fail_on if fail_on else reason.startswith("exact"))
    )


ANY_PUBLIC = re.compile(
    r"^\s*(?P<sect>[0-9A-Fa-f]{4}):[0-9A-Fa-f]{8}\s+(?P<name>\S+)\s+(?P<va>[0-9A-Fa-f]{16})(?P<rest>.*)$"
)


def describe(text: str, samples: int = 8) -> dict:
    """How a map lists its publics: how many carry the function flag, and samples of
    those that do not, by section. For checking a new linker's map format."""
    by_section: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    unflagged: dict[str, list[str]] = collections.defaultdict(list)
    for line in text.splitlines():
        m = ANY_PUBLIC.match(line)
        if not m:
            continue
        flagged = SYMBOL.match(line) is not None
        sect = m.group("sect")
        by_section[sect]["function_flag" if flagged else "no_flag"] += 1
        if not flagged and len(unflagged[sect]) < samples:
            unflagged[sect].append(line.rstrip())
    return {"by_section": {k: dict(v) for k, v in sorted(by_section.items())}, "unflagged_samples": dict(unflagged)}


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["--describe"]:
        for path in argv[1:]:
            print(f"== {path}")
            print(json.dumps(describe(Path(path).read_text(encoding="utf-8", errors="replace")), indent=2))
        return 0
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("report", type=Path)
    parser.add_argument("old_map", type=Path)
    parser.add_argument("new_map", type=Path)
    parser.add_argument("--json", action="store_true", help="print JSON instead of a table")
    parser.add_argument(
        "--fail-on",
        nargs="*",
        default=None,
        help="reasons whose wrong matches fail the run (default: every exact_* reason)",
    )
    args = parser.parse_args(argv)
    report = json.loads(args.report.read_text(encoding="utf-8"))
    old_map = load_map_file(args.old_map)
    new_map = load_map_file(args.new_map)
    rows = score(report, old_map, new_map)
    bad = failing(rows, args.fail_on)
    if args.json:
        print(
            json.dumps(
                {
                    "schema": "sledgehammer.match-score/1",
                    "by_reason": {r: dict(c) for r, c in sorted(rows.items())},
                    "wrong_examples": wrong_examples(report, old_map, new_map),
                    "failing_wrong": bad,
                },
                indent=2,
                sort_keys=True,
            )
        )
    else:
        print(render(rows))
        for ex in wrong_examples(report, old_map, new_map):
            print(f"wrong ({ex['reason']}): {ex['old_rva']} {ex['old']} -> {ex['new_rva']} {ex['new']}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
