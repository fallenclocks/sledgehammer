"""Build two generated Windows programs per variant and compare cold static analyses.

The programs are inputs to the file reader only. They are never started. Only the
scorer sees the generator's answer key and the linker maps.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

import generated_fixture as fixture

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]


def digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def run(*args, seed: int, allow_wrong=False) -> bytes:
    result = subprocess.run(
        args, env={**os.environ, "PYTHONHASHSEED": str(seed)}, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, timeout=600, check=False,
    )
    if result.returncode != 0 and not (allow_wrong and result.returncode == 1):
        result.check_returncode()
    return result.stdout


def check_match(report: dict, builds: dict) -> None:
    if (report["schema"] != "sledgehammer.match-builds/1" or report["old_build"] != builds["v1"]
            or report["new_build"] != builds["v2"] or builds["v1"] == builds["v2"]):
        raise ValueError("match report does not identify the two generated builds")
    rows = report["matches"]
    old = [row["old_rva"] for row in rows]
    new = [row["new_rva"] for row in rows if row.get("new_rva") is not None]
    if (not old or len(old) != len(set(old)) or len(old) != report["counts"]["old_functions"]
            or len(new) != len(set(new)) or len(new) != report["counts"]["matched_total"]):
        raise ValueError("incomplete or non-unique match report")


def analyze(root: Path, tool: Path, folder: Path, builds: dict, seed: int) -> dict:
    folder.mkdir()
    binaries = {v: root / "private" / v / fixture.EXE_NAME for v in fixture.BUILDS}
    match = folder / "match.json"
    run(tool, "match-builds", "--old-exe", binaries["v1"], "--new-exe", binaries["v2"],
        "--out-report", match, seed=seed)
    check_match(json.loads(match.read_bytes()), builds)
    scorer = HERE / "score_fixture.py"
    raw = run(sys.executable, scorer, "match", root, match, "--json", seed=seed, allow_wrong=True)
    score = json.loads(raw)
    if score["schema"] != "sledgehammer.fixture-match-score/1" or not score["by_fixture_reason"]:
        raise ValueError("no generated identities were scored")
    (folder / "matches-scored.json").write_bytes(raw)
    totals, exact, errors = Counter(), Counter(), {}
    for reason, counts in score["by_fixture_reason"].items():
        totals.update(counts)
        if reason.startswith("exact_"):
            exact.update(counts)
        if counts.get("wrong"):
            errors[reason] = counts["wrong"]
    reflection = {}
    for version, exe in binaries.items():
        path = folder / f"{version}.json"
        run(tool, "scan-reflection", "--exe", exe, "--out", path, seed=seed)
        scan = json.loads(path.read_bytes())
        if (scan["schema"] != "sledgehammer.reflection-scan/1" or scan["build"] != builds[version]
                or scan["verified"] is not False):
            raise ValueError("reflection report has a different build or an unexpected verification claim")
        raw = run(sys.executable, scorer, "reflection", root, version, path, "--json", seed=seed)
        reflection[version] = json.loads(raw)
        if (reflection[version]["schema"] != "sledgehammer.fixture-reflection-score/1"
                or reflection[version]["build"] != version or not reflection[version]["real_tables"]):
            raise ValueError("invalid reflection score")
        (folder / f"{version}-scored.json").write_bytes(raw)
    return {
        "functions": dict(totals),
        "exact": dict(exact),
        "wrong_by_reason": errors,
        "exact_gate_errors": score["failing_wrong"],
        "reflection": reflection,
        "files": {p.name: digest(p) for p in sorted(folder.glob("*.json"))},
    }


def replay(root: Path, tools: list[Path], variant: str, seed: int, modules: int) -> dict:
    oracle = fixture.generate(root, modules=modules, seed=seed, variant=variant)
    fixture.build(root, variant=variant, seed=seed)
    inputs = [root / "private/oracle.json"]
    inputs.extend(root / "private" / v / name for v in fixture.BUILDS for name in (fixture.EXE_NAME, fixture.MAP_NAME))
    before = {p: digest(p) for p in inputs}
    builds = {v: before[root / "private" / v / fixture.EXE_NAME] for v in fixture.BUILDS}
    # Each run is a new process. Keep compiler timestamps fixed while varying Python's hash seed.
    first = analyze(root, tools[0], root / "first", builds, 1)
    repeat = analyze(root, tools[0], root / "repeat", builds, 2)
    comparison = analyze(root, tools[1], root / "comparison", builds, 83) if len(tools) == 2 else None
    if any(digest(p) != before[p] for p in inputs):
        raise ValueError("fixture changed during replay")
    return dict(variant=oracle["variant"], builds=builds, repeated=first == repeat,
                comparison_equal=first == comparison if comparison is not None else None, **first)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tool", type=Path, default=ROOT / "target/release/sledgehammer-discover.exe")
    parser.add_argument("--compare-tool", type=Path, help="also require identical reports from this trusted executable")
    parser.add_argument("--variant", action="append", choices=fixture.VARIANTS, help="repeatable, default all six")
    parser.add_argument("--seed", type=int, default=270)
    parser.add_argument("--modules", type=int, default=40)
    args = parser.parse_args()
    if args.modules < 1:
        parser.error("--modules must be positive")
    tools = [p.resolve(strict=True) for p in (args.tool, args.compare_tool) if p]
    fingerprints = [digest(p) for p in tools]
    private = ROOT / ".sledgehammer-local"
    private.mkdir(exist_ok=True)
    home = Path(tempfile.mkdtemp(dir=private, prefix="static-replay-"))
    print(home, file=sys.stderr, flush=True)
    rows = []
    for variant in dict.fromkeys(args.variant or fixture.VARIANTS):
        print(f"Building and checking {variant}", file=sys.stderr, flush=True)
        row = replay(home / variant, tools, variant, args.seed, args.modules)
        rows.append(row)
        status = f"repeat {row['repeated']}"
        if row["comparison_equal"] is not None:
            status += f" comparison {row['comparison_equal']}"
        print(variant, row["functions"], "exact", row["exact"], status, flush=True)
    if fingerprints != [digest(p) for p in tools]:
        raise ValueError("discovery tool changed during replay")
    result = {
        "schema": "sledgehammer.static-replay/1", "scope": "synthetic",
        "seed": args.seed, "modules": args.modules, "tools": fingerprints,
        "variants": rows, "release_allowed": False,
    }
    (home / "score.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"Results in {home / 'score.json'}. Non-exact matches are suggestions only.")
    return int(any(not row["repeated"] or row["comparison_equal"] is False or row["exact_gate_errors"]
                   for row in rows))


if __name__ == "__main__":
    sys.exit(main())
