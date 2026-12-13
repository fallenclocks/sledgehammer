"""Exercise both local checkouts on generated inputs only. Requires Python 3.10+."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parents[1]
# Independent of the exported manifest and outside the generated images.
TRUTH = {"A": (4096, 4160, 32), "B": (4160, 4224, 32), "C": (4160, 4224, 40)}
IDS = ("health.get", "health.set", "health.value")


def check(ok, message):
    if not ok:
        raise SystemExit(message)


def run(repo, *cmd, env=None, expected=0, reason=None):
    result = subprocess.run(cmd, cwd=repo, env=env, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE if reason else None)
    if result.returncode != expected:
        print(result.stdout.decode(errors="replace")[-3000:])
        raise SystemExit(f"{cmd[0]} {cmd[1]} exited {result.returncode}, expected {expected}")
    if reason:
        check(reason in result.stderr, f'Unexpected rejection: {result.stderr!r}')
    return result.stdout


def test(repo, package, suite, name, **env):
    out = run(repo, "cargo", "test", "--locked", "-p", package, "--test", suite,
              name, "--", "--exact", "--include-ignored", "--nocapture",
              env={**os.environ, **env})
    check(b"1 passed;" in out, f"{name} did not run")
    print(f"PASS {name}", flush=True)


def check_patch(cli, root, source, previous, label, case, *, steam=None, infer=False):
    old = root / previous / "sample.exe"
    exe = root / label / "sample.exe"
    before = source.read_bytes()
    report = root / label / f"report-{case}.json"
    args = [] if infer else ["--old-exe", old]
    cli("patch", "--table", source, "--exe", exe, *args, "--apply", "none", "--report-json", report)
    check(source.read_bytes() == before, f"{case} patch changed source")
    patch = json.loads(report.read_bytes())
    baseline = patch["baseline"]
    check(baseline["exe_sha256"] == hashlib.sha256(old.read_bytes()).hexdigest()
          and baseline.get("steam_build_id") == steam and baseline["exe_available"] == (not infer)
          and patch["new_build"]["exe_sha256"] == hashlib.sha256(exe.read_bytes()).hexdigest()
          and not patch["needs_attention"] and len(patch["ids"]) == len(IDS),
          f"{case} expected {previous} to {label}, got baseline {baseline}")
    for key, build in [("old_rva", previous), ("new_rva", label)]:
        values = {row["id"]: int(row[key], 16) for row in patch["ids"]}
        check(values == dict(zip(IDS, TRUTH[build], strict=True)), f"{case} wrong {key}: {values}")


def check_history(cli, root):
    folder = root / "C"
    a, b, c = [root / label / "sample.exe" for label in TRUTH]
    sha_a, sha_b = [hashlib.sha256(path.read_bytes()).hexdigest() for path in (a, b)]
    source = root / "B" / "table.json"
    data = json.loads(source.read_bytes())
    check(set(data["builds"]) == {sha_a, sha_b} and sha_a > sha_b, "need A last in digest order")
    check(all(entry.get("steam_build_id") is None for entry in data["builds"].values()),
          "expected missing Steam IDs")
    unknown = folder / "unknown.exe"
    unknown.write_bytes(b.read_bytes() + b"\0")

    def refuse(path, previous, reason):
        before = path.read_bytes()
        report = folder / "rejected.json"
        args = ["--old-exe", previous] if previous else []
        out = cli("patch", "--table", path, "--exe", c, *args,
                  "--apply", "none", "--report-json", report, expected=1, reason=reason)
        check(path.read_bytes() == before and not report.exists() and not out.strip(),
              "rejected baseline changed the table or emitted a report")

    check_patch(cli, root, source, "B", "C", "missing")
    tied = folder / "tied.json"
    for entry in data["builds"].values():
        entry["steam_build_id"] = 100
    tied.write_text(json.dumps(data), encoding="utf8")
    check_patch(cli, root, tied, "B", "C", "tied", steam=100)
    for path in (source, tied):
        refuse(path, None, b"ambiguous baseline")
        refuse(path, unknown, b"absent from the table")
        refuse(path, c, b"matches the target")

    data["builds"][sha_b]["steam_build_id"] = 200
    ordered = folder / "ordered.json"
    ordered.write_text(json.dumps(data), encoding="utf8")
    check_patch(cli, root, ordered, "B", "C", "ordered", steam=200, infer=True)
    refuse(ordered, a, b"older than")
    before = ordered.read_bytes()
    cli("patch", "--table", ordered, "--exe", c, "--apply", "none", "--report-json", ordered,
        expected=1, reason=b"different from --table")
    check(ordered.read_bytes() == before, "report overwrote the source table")
    print("PASS full A/B history, missing, tied and ordered Steam IDs, invalid predecessors", flush=True)


def verify(fable, root):
    test(HERE, "sledgehammer-discover", "patch_review",
         "address_reuse_and_field_movement_require_fresh_evidence",
         SLEDGEHAMMER_PATCH_FIXTURES=str(root))

    def cli(*args, **options):
        return run(fable, "cargo", "run", "--quiet", "--locked", "-p", "fablex-cli",
                   "--bin", "fablex", "--", "addrlib", *args, **options)

    # Do not use or modify the checked-in game table.
    baseline = root / "empty.json"
    baseline.write_text(json.dumps(dict(format=1, game="fable", table_version=1,
                                        ids={}, builds={})), encoding="utf8")
    old = None
    history = {}
    for n, (label, values) in enumerate(TRUTH.items(), start=2):
        folder = root / label
        exe = folder / "sample.exe"
        digest = hashlib.sha256(exe.read_bytes()).hexdigest()
        expected = dict(zip(IDS, values, strict=True))
        original = baseline.read_bytes()
        args = ["preview-review", "--table", baseline, "--bundle", folder / "bundle.json",
                "--selection", folder / "selection.json", "--review", folder / "review.json"]
        table = folder / "table.json"
        table.write_bytes(cli(*args, "--exe", exe))
        data = json.loads(table.read_bytes())
        check(data["table_version"] == n and len(data["builds"]) == n - 1, "revision mismatch")
        check(all(data["builds"].get(k) == v for k, v in history.items()), "old build changed")
        history[digest] = data["builds"][digest]
        cli("validate", table)
        scan = json.loads(cli("scan", "--table", table, "--exe", exe, "--json"))
        check(scan["known_build"] and scan["exe_sha256"] == digest and not scan["failed"],
              "wrong build or failed scan")
        found = {k: int(v["rva"], 16) for k, v in scan["resolved"].items()}
        check(found == expected, f"{label} scan mismatch")
        if old:
            if label == "B":
                check_patch(cli, root, baseline, "A", "B", "single")
            else:
                check_history(cli, root)
            rejected = cli(*args, "--exe", old, expected=1, reason=b"input digest")
            check(not rejected.strip(), "wrong-build preview emitted")
        check(baseline.read_bytes() == original, "baseline changed")
        print(f"PASS {label} preview, validation and scan" +
              (", patch and stale-build rejection" if old else ""), flush=True)
        baseline, old = table, exe

    # Exercise both the historical records and the final fallback definitions.
    fallback = root / "fallback.json"
    data["builds"] = {}
    fallback.write_text(json.dumps(data), encoding="utf8")
    for label, values in TRUTH.items():
        for path, source in [(baseline, "table"), (fallback, "scan")]:
            scan = json.loads(cli("scan", "--table", path, "--exe", root / label / "sample.exe", "--json"))
            found = {k: int(v["rva"], 16) for k, v in scan["resolved"].items()}
            check(not scan["failed"] and found == dict(zip(IDS, values, strict=True))
                  and all(v["source"] == source for v in scan["resolved"].values()),
                  f"final {source} regression on {label}")
    print("PASS historical offsets and final fallback signatures on A/B/C", flush=True)

    test(fable, "fablex-script", "gameplay_suite", "synthetic_health_from_exported_patch_previews",
         FABLEX_PATCH_FIXTURES=str(root))
    test(fable, "fablex-script", "gameplay_suite", "synthetic_health_is_read_only_across_builds")
    test(fable, "fablex-script", "gameplay_suite", "synthetic_health_rejects_invalid_buffers")
    test(fable, "fablex-bridge-api", "quest_replay",
         "only_a_scoped_committed_transition_reaches_world_hooks")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fable-ext", type=Path, default=HERE.parent / "fable-ext")
    repo = parser.parse_args().fable_ext.resolve()
    check((repo / "crates/fablex-cli/Cargo.toml").is_file(), "Pass --fable-ext PATH to your checkout")
    with tempfile.TemporaryDirectory(prefix="reviewed-patch-") as temp:
        verify(repo, Path(temp).resolve() / "generated")
    print("PASS offline rehearsal on three generated builds")
