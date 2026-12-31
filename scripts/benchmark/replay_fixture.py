"""Build two generated Windows programs per variant and compare cold static analyses.

The programs are inputs to the file reader only. They are never started. Only the
scorer sees the generator's answer key and the linker maps.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

import generated_fixture as fixture
from verify_fixture_ids import check_migration

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
INPUTS = ("private/oracle.json", *(f"private/{v}/{name}" for v in fixture.BUILDS
                                   for name in (fixture.EXE_NAME, fixture.MAP_NAME)))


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


def score_matches(root: Path, match: Path, scored: Path, seed: int) -> dict:
    raw = run(sys.executable, HERE / "score_fixture.py", "match", root, match, "--json",
              seed=seed, allow_wrong=True)
    score = json.loads(raw)
    if score["schema"] != "sledgehammer.fixture-match-score/1" or not score["by_fixture_reason"]:
        raise ValueError("no generated identities were scored")
    scored.write_bytes(raw)
    totals, exact, errors = Counter(), Counter(), {}
    for reason, counts in score["by_fixture_reason"].items():
        totals.update(counts)
        if reason.startswith("exact_"):
            exact.update(counts)
        if counts.get("wrong"):
            errors[reason] = counts["wrong"]
    return {"functions": dict(totals), "exact": dict(exact), "wrong_by_reason": errors,
            "exact_gate_errors": score["failing_wrong"]}


def migrate(root: Path, tool: Path, folder: Path, binaries: dict, report: dict, seed: int) -> dict:
    """Exercise both migration paths and check saved records against fresh indexes."""
    paths = {v: folder / f"{v}-db.json" for v in binaries}
    for version, path in paths.items():
        run(tool, "address-db", "--exe", binaries[version], "--out", path, seed=seed)
    old, fresh = (json.loads(paths[v].read_bytes()) for v in ("v1", "v2"))
    builds = {"v1": report["old_build"], "v2": report["new_build"]}
    checks = {}
    for label, extra in (("with_image", ["--old-exe", binaries["v1"]]), ("db_only", [])):
        db, match = folder / f"{label}-db.json", folder / f"{label}-match.json"
        run(tool, "match-builds", *extra, "--old-db", paths["v1"], "--new-exe", binaries["v2"],
            "--out-report", match, "--out-db", db, seed=seed)
        decisions = json.loads(match.read_bytes())
        check_match(decisions, builds)
        checks[label] = check_migration(old, fresh, json.loads(db.read_bytes()), decisions)
        if extra:
            for row in decisions["matches"]:
                del row["old_id"]
            if decisions != report:
                raise ValueError("migrating with both images changed the original match decisions")
        else:
            checks[label].update(score_matches(root, match, folder / "db-only-scored.json", seed))
    return checks


def analyze(root: Path, tool: Path, folder: Path, builds: dict, seed: int) -> dict:
    folder.mkdir()
    binaries = {v: root / "private" / v / fixture.EXE_NAME for v in fixture.BUILDS}
    match = folder / "match.json"
    run(tool, "match-builds", "--old-exe", binaries["v1"], "--new-exe", binaries["v2"],
        "--out-report", match, seed=seed)
    report = json.loads(match.read_bytes())
    check_match(report, builds)
    score = score_matches(root, match, folder / "matches-scored.json", seed)
    migration = migrate(root, tool, folder, binaries, report, seed)
    reflection = {}
    for version, exe in binaries.items():
        path = folder / f"{version}.json"
        run(tool, "scan-reflection", "--exe", exe, "--out", path, seed=seed)
        scan = json.loads(path.read_bytes())
        if (scan["schema"] != "sledgehammer.reflection-scan/1" or scan["build"] != builds[version]
                or scan["verified"] is not False):
            raise ValueError("reflection report has a different build or an unexpected verification claim")
        raw = run(sys.executable, HERE / "score_fixture.py", "reflection", root, version, path, "--json", seed=seed)
        reflection[version] = json.loads(raw)
        if (reflection[version]["schema"] != "sledgehammer.fixture-reflection-score/1"
                or reflection[version]["build"] != version or not reflection[version]["real_tables"]):
            raise ValueError("invalid reflection score")
        (folder / f"{version}-scored.json").write_bytes(raw)
    return {
        **score,
        "migration": migration,
        "reflection": reflection,
        "files": {p.name: digest(p) for p in sorted(folder.glob("*.json"))},
    }


def saved_inputs(path: Path) -> tuple[int, int, dict]:
    """Accept only a private synthetic score. Never take tools or file names from a receipt."""
    score = json.loads(path.read_bytes())
    if (score["schema"] != "sledgehammer.static-replay/1" or score["scope"] != "synthetic"
            or score["release_allowed"] is not False or not score["variants"]
            or type(score["seed"]) is not int or type(score["modules"]) is not int or score["modules"] < 1):
        raise ValueError("expected a private static replay score")
    saved = {}
    for row in score["variants"]:
        variant = row["variant"]
        if variant not in fixture.VARIANTS or variant in saved or set(row.get("inputs", {})) != set(INPUTS):
            raise ValueError("expected distinct generated variants and all five input digests")
        if row["builds"] != {v: row["inputs"][f"private/{v}/{fixture.EXE_NAME}"] for v in fixture.BUILDS}:
            raise ValueError("saved build and input digests disagree")
        saved[variant] = (path.parent, row["inputs"])
    return score["seed"], score["modules"], saved


def replay(root: Path, tools: list[Path], variant: str, seed: int, modules: int, reuse=None) -> dict:
    if reuse is None:
        fixture.generate(root, modules=modules, seed=seed, variant=variant)
        fixture.build(root, variant=variant, seed=seed)
    else:
        source, expected = reuse
        for name in INPUTS:
            original = (source / variant / name).resolve(strict=True)
            if not original.is_relative_to(source.resolve()) or not original.is_file():
                raise ValueError("saved input is outside its private run")
            target = root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(original, target)
    before = {name: digest(root / name) for name in INPUTS}
    if reuse is not None and before != expected:
        raise ValueError("saved input changed since the original run")
    builds = {v: before[f"private/{v}/{fixture.EXE_NAME}"] for v in fixture.BUILDS}
    # Each run is a new process. Keep compiler timestamps fixed while varying Python's hash seed.
    first = analyze(root, tools[0], root / "first", builds, 1)
    repeat = analyze(root, tools[0], root / "repeat", builds, 2)
    comparison = analyze(root, tools[1], root / "comparison", builds, 83) if len(tools) == 2 else None
    if any(digest(root / name) != before[name] for name in INPUTS):
        raise ValueError("fixture changed during replay")
    return dict(variant=variant, inputs=before, builds=builds, repeated=first == repeat,
                comparison_equal=first == comparison if comparison is not None else None, **first)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tool", type=Path, default=ROOT / "target/release/sledgehammer-discover.exe")
    parser.add_argument("--compare-tool", type=Path, help="also require identical reports from this trusted executable")
    parser.add_argument("--variant", action="append", choices=fixture.VARIANTS, help="repeatable, default all six")
    parser.add_argument("--reuse", type=Path, metavar="SCORE", help="reuse the exact saved inputs without a compiler")
    parser.add_argument("--seed", type=int, help="generator seed (default 270)")
    parser.add_argument("--modules", type=int, help="number of generated modules (default 40)")
    args = parser.parse_args()
    saved = {}
    if args.reuse:
        if args.modules is not None or args.seed is not None:
            parser.error("--reuse takes its seed and module count from the saved score")
        try:
            args.seed, args.modules, saved = saved_inputs(args.reuse.resolve(strict=True))
        except (OSError, KeyError, TypeError, ValueError) as exc:
            parser.error(f"cannot reuse score: {exc}")
        if set(args.variant or ()) - saved.keys():
            parser.error("requested variant is missing from the saved run")
    else:
        args.seed = 270 if args.seed is None else args.seed
        args.modules = 40 if args.modules is None else args.modules
    if args.modules < 1:
        parser.error("--modules must be positive")
    tools = [p.resolve(strict=True) for p in (args.tool, args.compare_tool) if p]
    fingerprints = [digest(p) for p in tools]
    private = ROOT / ".sledgehammer-local"
    private.mkdir(exist_ok=True)
    home = Path(tempfile.mkdtemp(dir=private, prefix="static-replay-"))
    print(home, file=sys.stderr, flush=True)
    rows = []
    for variant in dict.fromkeys(args.variant or saved or fixture.VARIANTS):
        action = "Reusing" if saved else "Building"
        print(f"{action} and checking {variant}", file=sys.stderr, flush=True)
        row = replay(home / variant, tools, variant, args.seed, args.modules, saved.get(variant))
        rows.append(row)
        status = f"repeat {row['repeated']}"
        if row["comparison_equal"] is not None:
            status += f" comparison {row['comparison_equal']}"
        print(variant, row["functions"], "exact", row["exact"],
              "database-only exact", row["migration"]["db_only"]["exact"], status, flush=True)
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
                   or row["migration"]["db_only"]["exact_gate_errors"]
                   for row in rows))


if __name__ == "__main__":
    sys.exit(main())
