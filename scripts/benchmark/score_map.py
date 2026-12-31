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
- renamed: the old function's exact name is gone from the new build, and the new
  address holds one whose scoped name reads the same once case, underscores, digits
  and the signature are set aside (`core_bind::OS::get_locale` and
  `CoreBind::OS::get_locale`, `icu_76_godot` and `icu_77_godot`, a static whose
  object file moved, a changed parameter list). The same function, edited or
  renamed; not counted as wrong, and listed so a reader can check.
- unscored: also a wrong-looking pair where either side has only names the linker
  shortened to a hash (`??@<md5>@`), which cannot be compared.
- missed: left unmatched although the function exists in the new build.
- rightly_unmatched: left unmatched, and the function is gone from the new build.
- unscored: the old address is not a function start in the old map (a funclet,
  padding, a thunk the linker does not name).

Usage:
  score_map.py REPORT.json OLD.map NEW.map [--json] [--fail-on REASON ...]
              [--allow-ppm REASON=PPM ...] [--examples N]
  score_map.py --describe MAP...   (counts of publics with and without the function flag)

OLD.map and NEW.map can each be the text of
`llvm-pdbutil dump -section-headers -publics FILE.pdb` instead.

Exits 1 when any match with a reason named by --fail-on (default: every `exact_*`
reason) is wrong. `--allow-ppm REASON=PPM` sets a known limit for one reason: its
wrong matches fail the run only when they are more than PPM per million of its
scored pairs (correct plus wrong).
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
# `llvm-pdbutil dump -section-headers -publics` of a PDB, for a binary that ships one.
PDB_SECTION = re.compile(r"^\s*SECTION HEADER #(?P<n>\d+)\s*$")
PDB_SECTION_VA = re.compile(r"^\s*(?P<va>[0-9A-Fa-f]+) virtual address\s*$")
PDB_PUBLIC = re.compile(r"\| S_PUB32 \[size = \d+\] `(?P<name>.*)`\s*$")
PDB_ADDR = re.compile(r"^\s*flags = (?P<flags>.*), addr = (?P<sect>\d+):(?P<off>\d+)\s*$")
ANON_NAMESPACE = re.compile(r"\?A0x[0-9a-fA-F]{8}")
STATIC_HEADER = re.compile(r"^\s*Static symbols\s*$")

OUTCOMES = ("correct", "wrong", "renamed", "missed", "rightly_unmatched", "unscored")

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


def load_pdb_dump(text: str) -> dict[int, set[Identity]]:
    """RVA -> the public functions there, from `llvm-pdbutil dump -section-headers
    -publics`. Anonymous namespaces lose their per-build hash. A public PDB leaves
    static functions out, so those stay unscored."""
    sections: dict[int, int] = {}
    functions: list[tuple[int, int, str]] = []
    current, name = None, None
    for line in text.splitlines():
        if m := PDB_SECTION.match(line):
            current = int(m.group("n"))
        elif current is not None and (m := PDB_SECTION_VA.match(line)):
            sections[current] = int(m.group("va"), 16)
            current = None
        elif m := PDB_PUBLIC.search(line):
            name = ANON_NAMESPACE.sub("?A0x", m.group("name"))
        elif name is not None and (m := PDB_ADDR.match(line)):
            if "function" in m.group("flags"):
                functions.append((int(m.group("sect")), int(m.group("off")), name))
            name = None
    # The section headers follow the symbols, so addresses are resolved last.
    if functions and not sections:
        raise ValueError("the dump has no section headers: pass -section-headers too")
    at: dict[int, set[Identity]] = collections.defaultdict(set)
    for section, offset, name in functions:
        at[sections[section] + offset].add((name, ""))
    return dict(at)


def load_map_file(path: Path) -> dict[int, set[Identity]]:
    text = path.read_text(encoding="utf-8", errors="replace")
    return load_pdb_dump(text) if "S_PUB32" in text else load_map(text)


def loose_name(name: str) -> str:
    """The scoped name without its signature, lowercase, with underscores dropped and
    digit runs folded: `?get_locale@OS@core_bind@@QEBA?AVString@@XZ` -> `?getlocale@os@corebind@@`."""
    cut = name.find("@@")
    scoped = name[: cut + 2] if cut > 0 else name
    return re.sub(r"[0-9]+", "#", scoped.lower().replace("_", ""))


HASHED = re.compile(r"^\?\?@[0-9a-f]{32}@$")


def only_hashed(names: set[Identity]) -> bool:
    return bool(names) and all(HASHED.match(n) for n, _ in names)


def own_name(name: str) -> str:
    """`?insert@?$Vector@UVector3@@@@QEAA...` -> `insert`, loosened like `loose_name`."""
    if name.startswith("??") and not name.startswith("??$"):
        # A special member (`??0` constructor, `??1` destructor, `??_G` deleting
        # destructor, an operator): its code is its own name.
        return name[2:4] if name[2:3] == "_" else name[2:3]
    elif name.startswith("?"):
        own = name[1:].split("@", 1)[0]
    else:
        own = name.split("@", 1)[0]
    return re.sub(r"[0-9]+", "#", own.lower().replace("_", ""))


def same_function_edited(
    old: set[Identity],
    new: set[Identity],
    everything_new: set[Identity],
    everything_old: set[Identity] | None = None,
) -> bool:
    """The same function under an edited name, when the old name is gone: the scoped
    names read the same once loosened, or (with `everything_old`) the function's own
    name is the same and the new name did not exist before either (a class or a
    template argument renamed: `SortArray<_DefaultComparator>::sort` and
    `SortArray<Comparator>::sort`). A pair of names that both existed in both builds
    is never a rename."""
    if old & everything_new:
        return False
    if {loose_name(n) for n, _ in old} & {loose_name(n) for n, _ in new}:
        return True
    if everything_old is None or new & everything_old:
        return False
    return bool({own_name(n) for n, _ in old} & {own_name(n) for n, _ in new})


def score(
    report: dict, old_map: dict[int, set[Identity]], new_map: dict[int, set[Identity]],
    *, fixed_names: set[int] | None = None,
) -> dict[str, collections.Counter]:
    """Outcome counts per match reason. A fixture can pin names at specific old RVAs."""
    everything_new: set[Identity] = set().union(*new_map.values()) if new_map else set()
    everything_old: set[Identity] = set().union(*old_map.values()) if old_map else set()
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
        elif fixed_names and int(entry["old_rva"]) in fixed_names:
            outcome = "wrong"
        elif same_function_edited(
            old, new_map.get(int(new_rva), set()), everything_new, everything_old
        ):
            outcome = "renamed"
        elif only_hashed(old) or only_hashed(new_map.get(int(new_rva), set())):
            outcome = "unscored"
        else:
            outcome = "wrong"
        rows[reason][outcome] += 1
    return dict(rows)


def wrong_examples(
    report: dict,
    old_map: dict[int, set[Identity]],
    new_map: dict[int, set[Identity]],
    limit: int = 20,
    per_reason: int = 0,
    *,
    fixed_names: set[int] | None = None,
) -> list[dict]:
    """Wrong matches, with the names on both sides, for the log: the first `limit`, or
    with `per_reason`, up to that many of each reason spread over the whole report."""
    everything_new: set[Identity] = set().union(*new_map.values()) if new_map else set()
    everything_old: set[Identity] = set().union(*old_map.values()) if old_map else set()
    wrong = []
    for entry in report["matches"]:
        old = old_map.get(int(entry["old_rva"]))
        new_rva = entry.get("new_rva")
        if not old or new_rva is None:
            continue
        new = new_map.get(int(new_rva), set())
        if old & new:
            continue
        if (not fixed_names or int(entry["old_rva"]) not in fixed_names) and (
            same_function_edited(old, new, everything_new, everything_old)
            or only_hashed(old)
            or only_hashed(new)
        ):
            continue
        wrong.append((entry, old, new_rva, new))
    if per_reason:
        by_reason: dict[str, list] = collections.defaultdict(list)
        for w in wrong:
            by_reason[str(w[0].get("grade", w[0]["reason"]))].append(w)
        picked = []
        for reason in sorted(by_reason):
            items = by_reason[reason]
            step = max(1, len(items) // per_reason)
            picked.extend(items[::step][:per_reason])
        wrong = picked
        limit = len(picked)
    out = []
    for entry, old, new_rva, new in wrong:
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


def failing(
    rows: dict[str, collections.Counter],
    fail_on: list[str] | None,
    allow_ppm: dict[str, float] | None = None,
) -> int:
    """Wrong matches among the reasons that must never be wrong. A reason with an
    allowance counts only when its wrong rate is above that many per million."""
    allow_ppm = allow_ppm or {}
    bad = 0
    for reason, c in rows.items():
        if not (reason in fail_on if fail_on else reason.startswith("exact")):
            continue
        if reason in allow_ppm:
            scored = c["correct"] + c["wrong"]
            if scored and c["wrong"] * 1_000_000 <= allow_ppm[reason] * scored:
                continue
        bad += c["wrong"]
    return bad


def parse_allowances(items: list[str]) -> dict[str, float]:
    """`REASON=PPM` pairs from the command line."""
    out: dict[str, float] = {}
    for item in items:
        reason, sep, ppm = item.partition("=")
        if not sep or not reason:
            raise ValueError(f"--allow-ppm wants REASON=PPM, got {item!r}")
        out[reason] = float(ppm)
    return out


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
    parser.add_argument(
        "--allow-ppm",
        nargs="*",
        default=[],
        metavar="REASON=PPM",
        help="a known limit: wrong matches of REASON fail only above PPM per million scored",
    )
    parser.add_argument(
        "--examples",
        type=int,
        default=0,
        help="list up to this many wrong matches of each reason, spread over the report",
    )
    args = parser.parse_args(argv)
    report = json.loads(args.report.read_text(encoding="utf-8"))
    old_map = load_map_file(args.old_map)
    new_map = load_map_file(args.new_map)
    rows = score(report, old_map, new_map)
    try:
        allow = parse_allowances(args.allow_ppm)
    except ValueError as err:
        parser.error(str(err))
    bad = failing(rows, args.fail_on, allow)
    if args.json:
        print(
            json.dumps(
                {
                    "schema": "sledgehammer.match-score/1",
                    "by_reason": {r: dict(c) for r, c in sorted(rows.items())},
                    "wrong_examples": wrong_examples(
                        report, old_map, new_map, per_reason=args.examples
                    ),
                    "failing_wrong": bad,
                },
                indent=2,
                sort_keys=True,
            )
        )
    else:
        print(render(rows))
        for ex in wrong_examples(report, old_map, new_map, per_reason=args.examples):
            print(f"wrong ({ex['reason']}): {ex['old_rva']} {ex['old']} -> {ex['new_rva']} {ex['new']}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
