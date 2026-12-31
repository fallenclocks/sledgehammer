"""Inspect a private draft and run the consumer's offline checks. No publication or approval."""
from collections import Counter
import json
from pathlib import Path
import subprocess

from bridge import fingerprint, unique, write
from ledger import document, private_reads, require


def invoke(command, log, *, codes=(0,), as_json=False, timeout=180):
    """A machine-readable call must have exactly one JSON response. Keep diagnostics private."""
    result = subprocess.run(command, capture_output=True, stdin=subprocess.DEVNULL, timeout=timeout)
    log.write_bytes(result.stderr)
    if result.returncode not in codes:
        log.write_bytes(result.stderr + b"\n" + result.stdout)
        raise RuntimeError(f"{Path(command[0]).name} exited {result.returncode}. See {log}")
    if as_json:
        return json.loads(result.stdout.decode("utf-8-sig"), object_pairs_hook=unique)
    return result


def request_index(wanted):
    """A role can use a root or an alternative getter. System names are a separate inventory."""
    requests = {}
    for group in ("things", "values", "functions"):
        for role, spec in wanted.get(group, {}).items():
            require(role not in requests, "duplicate_request")
            ids = [spec.get("root", role)] if group == "things" else [role]
            if spec.get("reads"):
                ids.append(spec["reads"])
            requests[role] = dict(group=group, need=spec.get("need", "should"), ids=ids)
    return requests


def required(wanted):
    return {key: row for key, row in request_index(wanted).items() if row["need"] == "must"}


def current_table(root, build, want):
    """Only the current evidence snapshot can supply a draft, even after a previous success."""
    pointer = document(root / "current.json")
    require(pointer["build"] == build and pointer["status"] == "private_draft", "inactive_candidate")
    snapshot = root / "evidence.json"
    evidence = document(snapshot)
    require(evidence["build"] == build and fingerprint(snapshot) == pointer["evidence_sha256"]
            and evidence["wanted_sha256"] == fingerprint(want)
            and evidence["observations_sha256"] == fingerprint(root / "observations.jsonl")
            and not evidence["summary"]["blocked"], "stale_candidate")
    path = (root / pointer["table"]).resolve(strict=True)
    base = (root / "libraries" / pointer["evidence_sha256"]).resolve(strict=True)
    require(base.is_relative_to(root.resolve()) and path == base / "ids.json"
            and fingerprint(path) == pointer["ids_sha256"], "stale_table")
    entries = [d for d in evidence["decisions"] if d["eligible"]]
    ids = [d["role"] for d in entries]
    table = document(path)
    if any("location_sha256" in row for row in entries):
        private_reads(table, build, entries)
        return path
    require(set(table["builds"]) == {build} and len(set(ids)) == len(ids)
            and set(table["ids"]) == set(ids) == set(table["builds"][build]["offsets"])
            and all(d["reason"] == "reviewable" and len(set(d["starts"])) >= 3 for d in entries),
            "unexpected_draft_roles")
    return path


def inspect_recipes(rows, build):
    """Reject colliding behavior offsets and conflicting reads for one role."""
    roles, functions = set(), set()
    for row in rows:
        require(row["build"] == build, "different_build")
        require(row["role"] not in roles, "duplicate_role")
        roles.add(row["role"])
        if row["kind"] == "function":
            require(row["offset"] not in functions, "duplicate_function")
            functions.add(row["offset"])
        elif row["kind"] == "field_offset":
            require(row.get("field", {}).get("type") in {
                "ptr", "i8", "u8", "i16", "u16", "i32", "u32", "i64", "u64", "f32", "f64"
            } and not row.get("calls") and 0 <= row["offset"] < 2**32, "invalid_field_recipe")
        else:
            require(row["kind"] == "data" and not row.get("calls"), "conflicting_recipe")


def hold(wanted, table, build, readiness, events):
    """An offline rehearsal can explain a hold. It can never sign off on a commercial build."""
    require(set(table["builds"]) == {build} and readiness["exe_sha256"] == build
            and events["build"] == build, "different_build")
    offsets = table["builds"][build]["offsets"]
    require(set(offsets) == set(table["ids"]), "missing_id_or_offset")
    inspect_recipes([dict(build=build, role=name, offset=int(str(offset), 0),
                          kind=table["ids"][name]["kind"], field=table["ids"][name].get("field", {}))
                     for name, offset in offsets.items()], build)
    review = {}
    for role, spec in required(wanted).items():
        present = sorted(set(spec["ids"]) & offsets.keys())
        status = "private_read" if present else "absent"
        gaps = ["independent_real_build_evidence", "maintainer_review"]
        if spec["group"] == "functions":
            gaps.extend(["calling_contract", "owner_confirmed_outcomes"])
            if events["events"].get(role, {}).get("status") == "fixture_supported":
                status = "synthetic_association"
        else:
            gaps.append("live_owner_and_read_checks")
        review[role] = dict(requested_ids=spec["ids"], present_ids=present, status=status, gaps=gaps)
    return dict(schema="sledgehammer.release-hold/1", build=build, requests=review, required=len(review),
                table_ids=len(offsets), distinct_requested_ids=len({i for r in review.values()
                                                                  for i in r["requested_ids"]}),
                covered_requests=sum(bool(r["present_ids"]) for r in review.values()),
                verified_requests=0, readiness=readiness["passed"], canary=readiness["canary"],
                blockers=["synthetic_only", "no_production_canary", "no_maintainer_review",
                          *readiness["blockers"]], release_allowed=False, status="private_draft")


def consumer(folder, fx, exe, candidate, wanted, events):
    """Use an isolated empty table. Never modify the consumer checkout or its real tables."""
    build = fingerprint(exe)
    table = folder / "fablex-ids.json"
    write(table, dict(format=1, game=wanted["game"], table_version=1, ids={}, builds={}))
    tool = [fx, "addrlib"]
    invoke([*tool, "merge", "--table", table, "--from", candidate, "--exe", exe, "--write"],
           folder / "merge.log")
    invoke([*tool, "validate", table, "--exe", exe], folder / "validate.log")
    readiness = invoke([*tool, "readiness", "--table", table, "--exe", exe, "--json"],
                       folder / "readiness.log", codes=(2,), as_json=True)
    require(readiness["known_build"] and not readiness["passed"] and
            readiness["table_digest"] == "sha256:" + fingerprint(table), "unexpected_readiness")
    write(folder / "readiness.json", readiness)
    # A deliberately invalid negative test. Never produce a passing mock canary.
    stale = folder / "invalid-canary.json"
    write(stale, dict(schema="fablex.canary-report/1", exe_sha256=build, passed=False, checks=[],
                      table_digest="sha256:" + "0" * 64))
    result = invoke([*tool, "verify-canary", "--table", table, "--report", stale, "--exe-sha256", build],
                    folder / "rejected-canary.log", codes=(1, 2))
    require(b"table_digest mismatch" in result.stderr + result.stdout, "stale_canary_not_diagnosed")
    report = hold(wanted, document(table), build, readiness, events)
    report["negative_tests"] = dict(stale_canary="rejected")
    report["consumer_sha256"] = fingerprint(fx)
    report["table_sha256"] = fingerprint(table)
    write(folder / "release-hold.json", report)
    return report
