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
    last_values = None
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
            # Restrict the dry run to the immediate predecessor. The generic
            # patcher breaks ties by digest when no Steam build IDs exist.
            prior = json.loads(original)
            old_hash = hashlib.sha256(old.read_bytes()).hexdigest()
            prior["builds"] = {old_hash: prior["builds"][old_hash]}
            source = folder / "prior.json"
            source.write_text(json.dumps(prior), encoding="utf8")
            before = source.read_bytes()
            report = folder / "patch.json"
            cli("patch", "--table", source, "--old-exe", old, "--exe", exe,
                "--apply", "none", "--report-json", report)
            patch = json.loads(report.read_bytes())
            check(source.read_bytes() == before and patch["needs_attention"] == 0
                  and patch["baseline"]["exe_sha256"] == old_hash
                  and patch["new_build"]["exe_sha256"] == digest
                  and len(patch["ids"]) == len(IDS)
                  and {i["id"]: int(i["old_rva"], 16) for i in patch["ids"]} == last_values
                  and {i["id"]: int(i["new_rva"], 16) for i in patch["ids"]} == expected,
                  f"{label} patch mismatch")
            rejected = cli(*args, "--exe", old, expected=1, reason=b"input digest")
            check(not rejected.strip(), "wrong-build preview emitted")
        check(baseline.read_bytes() == original, "baseline changed")
        print(f"PASS {label} preview, validation and scan" +
              (", patch and stale-build rejection" if old else ""), flush=True)
        baseline, old, last_values = table, exe, expected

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
