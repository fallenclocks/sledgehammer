"""Prepare a private address library from an install and optional completed reviews. Offline only."""
import argparse
from contextlib import redirect_stdout
import json
import os
from pathlib import Path
import subprocess
import sys

from acceptance import invoke, request_index
from bridge import fingerprint, unique
from ledger import HEX, atomic, combine, document, offline_library, private_reads, require
from passive import PRIVATE, ROOT, TOOLS, monitor
from prepare_status import Progress, writer
from questions import decide
from review_cache import digest, encode


def parse(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("game", type=Path, help="installation folder")
    selection = parser.add_mutually_exclusive_group()
    selection.add_argument("--exe", type=Path, help="choose an executable inside the installation")
    selection.add_argument("--candidate-offset", type=int, help="next page from an ambiguous installation")
    parser.add_argument("--tools", type=Path, default=TOOLS)
    parser.add_argument("--workspace", type=Path, default=PRIVATE / "preparation")
    inputs = parser.add_mutually_exclusive_group()
    inputs.add_argument("--framework", type=Path, help="trusted FableExt checkout (default ../fable-ext)")
    inputs.add_argument("--want", type=Path, help="custom wanted manifest instead of FableExt")
    parser.add_argument("--pack", type=Path, action="append", default=[], help="additional engine pack")
    parser.add_argument("--fablex", type=Path, help="trusted fablex.exe for offline checks")
    parser.add_argument("--review", type=Path, action="append", default=[],
                        help="completed review directory to remember for this build (repeatable)")
    parser.add_argument("--recordings", type=Path, help="also find matching finished passive-play-* reviews here")
    parser.add_argument("--menu", type=Path, help="saved main-menu snapshot folder or types.json")
    parser.add_argument("--idle", type=Path, help="saved idle-world snapshot folder or types.json")
    parser.add_argument("--watch", action="store_true", help="optional read-only Blood monitor")
    parser.add_argument("--json", action="store_true", help="emit one JSON result, progress goes to stderr")
    return parser.parse_args(argv)


def location(game, workspace):
    """Keep every build under one install lock. A patch invalidates the previous active pointer."""
    key = digest(encode(os.path.normcase(str(game))))[:20]
    folder = (workspace / key).resolve()
    require(not workspace.is_relative_to(game) and folder.parent == workspace, "unsafe_workspace")
    return folder


def child(folder, name):
    path = folder / name
    require(path.resolve() == path, "redirected_workspace")
    return path


def inputs(args, game):
    packs = list(args.pack)
    fx = args.fablex
    want = args.want
    if want is None:
        framework = (args.framework or ROOT.parent / "fable-ext").resolve(strict=True)
        want = framework / "data/wanted-ids.json"
        packs.insert(0, framework / "engine-packs/forzatech.json")
        if fx is None:
            fx = framework / "target/release/fablex.exe"
    want = want.resolve(strict=True)
    packs = sorted({p.resolve(strict=True) for p in packs})
    if fx is not None:
        fx = fx.resolve()
        require(not fx.is_relative_to(game), "validator_inside_install")
    tools = args.tools.resolve(strict=True)
    for tool in ("sledgehammer-discover.exe", "sledgehammer-autopilot.exe"):
        path = (tools / tool).resolve(strict=True)
        require(path.is_file() and not path.is_relative_to(game), "tool_inside_install")
    return tools, want, packs, fx


def find_reviews(parent, build):
    """Only the explicitly selected recording root is searched. Never mix games or launches."""
    for folder in sorted(parent.glob("passive-play-*")):
        if not folder.is_dir() or folder.resolve().parent != parent:
            continue
        if not (folder / "status.json").is_file() or not (folder / "session.json").is_file():
            continue
        if document(folder / "status.json").get("status") != "finished":
            continue
        session = document(folder / "session.json")
        if session.get("build") != build:
            continue
        screens = session.get("schema") == "sledgehammer.screens/1"
        # A later OCR replay must not silently replace the analysis of the original recording.
        eligible = [d for d in sorted(folder.glob("review*")) if d.resolve().parent == folder
                    and (d / "sources.json").is_file() and (screens or (d / "analysis.json").is_file())]
        require(len(eligible) == 1, "missing_or_ambiguous_review")
        yield eligible[0]


def remember(home, build, args):
    index = child(home, "reviews.json")
    saved = document(index) if index.exists() else dict(build=build, paths=[])
    require(saved["build"] == build and isinstance(saved["paths"], list), "changed_review_history")
    paths = {Path(p) for p in saved["paths"]}
    roots = {Path(p) for p in saved.get("roots", [])}
    additions = list(args.review)
    if args.recordings:
        root = args.recordings.resolve(strict=True)
        require(root.is_dir(), "missing_recording_root")
        roots.add(root)
        # Keep the selected root even if an unfinished or ambiguous review stops this attempt.
        # A retry without flags must not silently re-activate a contradicted result.
        atomic(index, dict(saved, roots=sorted(map(str, roots))))
    for root in sorted(roots):
        require(root.is_dir() and root.resolve() == root, "missing_recording_root")
        additions.extend(find_reviews(root, build))
    for review in additions:
        review = review.resolve(strict=True)
        source = document(review / "sources.json")
        require(source["build"] == build or (source["screens_only"] and not source["build"]),
                "review_for_another_build")
        paths.add(review)
    atomic(index, dict(build=build, paths=sorted(map(str, paths)), roots=sorted(map(str, roots))))
    return sorted(paths)


def saved_types(home, args):
    """Reuse only unchanged reports. The Rust reader checks schema and exact build before use."""
    index = child(home, "snapshots.json")
    previous = document(index) if index.exists() else {}
    snapshots = {}
    for stage in ("menu", "idle"):
        supplied = getattr(args, stage)
        if supplied is None and stage not in previous:
            continue
        path = (supplied or Path(previous[stage]["path"])).resolve(strict=True)
        if path.is_dir():
            path = (path / "types.json").resolve(strict=True)
        item = dict(path=str(path), sha256=fingerprint(path))
        if not supplied:
            require(item == previous[stage], "changed_snapshot")
        snapshots[stage] = item
    return snapshots


def next_action(data):
    """Recommend one follow-up. A recommendation never enables live access."""
    if data["status"] == "blocked":
        return "Restore the missing or inconsistent review before using a previous result."
    if data["status"] == "unavailable":
        return "Supply a trusted FableExt CLI with --fablex to validate this exact build."
    if data.get("next"):
        return data["next"]["reason"]
    if not data.get("launches"):
        if "menu" not in data.get("snapshots", {}):
            return "Compare a saved main-menu type report with --menu before collecting gameplay."
        if "idle" not in data["snapshots"]:
            return "Compare a saved idle-world type report with --idle."
        return "Add completed reviews with --review or --recordings to compare independent launches."
    return "Review the open requests. Repeating identical observations cannot verify them."


def check_consumer(fx, exe, table, build, home, before):
    """Structural validation and release readiness are separate, even for an empty table."""
    if fx is None or not fx.is_file():
        return dict(validated=False, passed=False, blockers=["no_validator"])
    tool = [fx, "addrlib"]
    validator = fingerprint(fx)
    invoke([*tool, "validate", table, "--exe", exe], child(home, "validate.log"))
    status = invoke([*tool, "readiness", "--table", table, "--exe", exe, "--json"],
                    child(home, "readiness.log"), codes=(0, 2))
    result = json.loads(status.stdout, object_pairs_hook=unique)
    require(result["schema"] == "fablex.addrlib-readiness/1" and result["scope"] == "exact_exe"
            and result["known_build"] is True and result["exe_sha256"] == build
            and result["table_digest"] == "sha256:" + before and fingerprint(table) == before
            and fingerprint(fx) == validator
            and result["passed"] is (status.returncode == 0) and bool(result["blockers"]) != result["passed"],
            "inconsistent_readiness")
    atomic(child(home, "readiness.json"), result)
    return dict(validated=True, passed=result["passed"], blockers=result["blockers"],
                canary=result["canary"], validator_sha256=validator)


def check_table(path, build, wanted, result, ledger):
    table = document(path)
    reads = private_reads(table, build, ledger["decisions"])
    getters = {}
    for decision in ledger["decisions"]:
        role = decision["role"]
        if not decision["eligible"] or not (name := wanted["values"][role].get("reads")):
            continue
        require(name not in getters, "duplicate_getter")
        value = decision["representation"]
        require(type(value["divide"]) is int and value["divide"] >= 1
                and (isinstance(reads[role], int) or value["type"] == reads[role]["type"]),
                "unexpected_read_type_or_scale")
        scale = dict(divide=value["divide"]) if value["divide"] > 1 else {}
        if isinstance(reads[role], int):
            getters[name] = dict(kind="global", parts=[dict(data=role, type=value["type"], **scale)])
        else:
            root = role + "_root"
            objects = [root, *(f"{root}_way_{i+1}" for i in range(len(reads[role]["steps"])))]
            getters[name] = dict(kind="field", object=objects, field=role, **scale)
    require(table["game"] == wanted["game"] and len(table["ids"]) == result["ids"]
            and len(reads) == result["drafts"] and table.get("gameplay", {}).get("functions", {}) == getters,
            "unexpected_draft")
    return sorted(reads), sorted(set(table["ids"]) - set(reads))


def coverage(wanted, ids, reasons):
    """Inventory every request. Keep the required subset and the systems count separate."""
    requests, present = {}, {}
    for role, spec in sorted(request_index(wanted).items()):
        found = sorted(set(spec["ids"]).intersection(ids))
        if spec["need"] == "must":
            present[role] = found
        reason = {"things": "missing_owner", "functions": "missing_behavior",
                  "values": "missing_observation"}[spec["group"]]
        requests[role] = dict(**spec, present=found,
                              reason="private_read" if found else reasons.get(role, reason))
    return dict(requests=requests, requested_systems=len(wanted.get("systems", {})),
                required=len(present), covered=sum(bool(v) for v in present.values()),
                verified=0, present=present, missing=[k for k, v in present.items() if not v])


def draft(home, progress, game, kickoff, tools, want, packs, fx, args):
    build = kickoff["build"]
    exe = (game / kickoff["selected"]).resolve(strict=True)
    require(exe.is_relative_to(game) and exe.samefile(kickoff["local"]["exe"])
            and HEX.fullmatch(build) and fingerprint(exe) == build, "selection_changed")
    wanted = document(want)
    progress.step("reviews", required=sum(r["need"] == "must" for r in request_index(wanted).values()),
                  suggestions=kickoff["progress"]["suggestions"])
    home = child(home, build)
    home.mkdir(exist_ok=True)
    reviews = remember(home, build, args)
    snapshots = saved_types(home, args)
    reports = {s["sha256"]: Path(s["path"]) for s in snapshots.values()}
    ledger, played, added = combine(reviews, want, build, home)
    totals = ledger["summary"]
    advice = child(home, "questions.json")
    question = decide(ledger, wanted, document(advice) if advice.exists() else None)
    atomic(advice, question)
    data = dict(build=build, installation=kickoff["installation_digest"],
                snapshots={k: v["sha256"] for k, v in snapshots.items()}, distinct_snapshots=len(reports),
                wanted_sha256=ledger["wanted_sha256"], evidence_sha256=fingerprint(home / "evidence.json"),
                launches=totals["launches"], screens_only=totals["screens_only"], added=added,
                suggestions=kickoff["progress"]["suggestions"], next=question["next"], stop=question["stop"],
                review_rejections=totals["rejected"], evidence=totals["labels"],
                reasons={d["role"]: d["reason"] for d in ledger["decisions"]},
                injected=any(s["reader"] == "injected" for s in ledger["sources"]),
                checks=dict(validated=False, passed=False, blockers=[]), ids=[], supporting_ids=[])
    if totals["blocked"]:
        return dict(data, status="blocked", **coverage(wanted, [], data["reasons"]))
    progress.step("search", launches=totals["launches"])
    config = [data[k] for k in ("installation", "wanted_sha256", "evidence_sha256")]
    config.append(data["snapshots"])
    readers = [tools / "sledgehammer-discover.exe", *packs]
    inputs_at_start = [fingerprint(p) for p in readers]
    config.extend(inputs_at_start)
    work = child(home, digest(encode(config))[:20])
    result = offline_library(tools, game, want, work, child(home, "library.log"),
                            evidence=home / "evidence.json" if played else None,
                            played=played, exe=kickoff["selected"], packs=packs, types=reports.values())
    state = document(work / "state.json")
    require(state["build"] == build and exe.samefile(state["exe"]), "library_build_mismatch")
    table = child(work, "ids.json")
    table_hash = fingerprint(table)
    ids, support = check_table(table, build, wanted, result, ledger)
    data.update(coverage(wanted, ids, data["reasons"]), ids=ids, supporting_ids=support,
                systems=result["systems"], types=result["types"])
    progress.step("validate", ids=len(ids), supporting=len(support), covered=data["covered"])
    checks = check_consumer(fx, exe, table, build, work, table_hash)
    require(fingerprint(exe) == build and fingerprint(want) == data["wanted_sha256"]
            and fingerprint(table) == table_hash and [fingerprint(p) for p in readers] == inputs_at_start
            and all(fingerprint(Path(s["path"])) == s["sha256"] for s in snapshots.values())
            and fingerprint(home / "evidence.json") == data["evidence_sha256"]
            and fingerprint(home / "observations.jsonl") == ledger["observations_sha256"],
            "inputs_changed_during_review")
    atomic(child(home, "snapshots.json"), snapshots)
    data.update(checks=checks, reports=work.relative_to(home.parent).as_posix(),
                discovery_sha256=inputs_at_start[0], pack_sha256=inputs_at_start[1:])
    if not checks["validated"]:
        return dict(data, status="unavailable")
    if not ids:
        return dict(data, status="empty")
    return dict(data, status="private", table=table.relative_to(home.parent).as_posix(),
                table_sha256=table_hash)


def execute(args):
    game = args.game.resolve()
    folder = location(game, args.workspace.resolve())
    folder.mkdir(parents=True, exist_ok=True)
    print(f"Private workspace   {folder}", file=sys.stderr, flush=True)
    with writer(folder):
        active = child(folder, "current.json")
        base = dict(schema="sledgehammer.preparation/1", release_allowed=False, recording=False)
        atomic(active, dict(base, status="working"))
        try:
            with Progress(folder) as progress:
                require(game.is_dir(), "missing_installation")
                tools, want, packs, fx = inputs(args, game)
                if args.watch:
                    try:
                        with redirect_stdout(sys.stderr):
                            monitor(tools, folder)
                    except (OSError, RuntimeError) as error:
                        print(f"Viewer unavailable. {error}", file=sys.stderr)
                cmd = [tools / "sledgehammer-discover.exe", "game", game, "--workspace",
                       child(folder, "projects"), "--json"]
                if args.exe:
                    cmd += ["--exe", args.exe]
                if args.candidate_offset is not None:
                    require(args.candidate_offset >= 0, "negative_candidate_offset")
                    cmd += ["--candidate-offset", str(args.candidate_offset)]
                kickoff = invoke(cmd, child(folder, "kickoff.log"), codes=(0, 2), as_json=True, timeout=900)
                require(kickoff["schema"] == "sledgehammer.game/1", "unsupported_kickoff")
                atomic(child(folder, "kickoff.json"), kickoff)
                stage = kickoff["status"]
                if stage == "ready":
                    require(kickoff["files"]["recording"] is False and kickoff["progress"]["finished"]
                            and not kickoff["progress"]["stale"], "incomplete_kickoff")
                    result = draft(folder, progress, game, kickoff, tools, want, packs, fx, args)
                    result["next_action"] = next_action(result)
                else:
                    require(stage in {"no_exe", "needs_exe", "paused", "stopped", "preparing"},
                            "unsupported_kickoff_status")
                    result = dict(status=stage, next_action=kickoff["next_action"])
                    if stage == "needs_exe":
                        for item in ("candidates", "candidate_count", "candidate_offset", "next_offset"):
                            result[item] = kickoff[item]
                result.update(base)
                atomic(active, result)
                # Only fixed local advice may reach the viewer. Filename choices stay private.
                hint = result["next_action"] if result["status"] in ("empty", "private") else ""
                progress.step(result["status"], finished=True, hint=hint)
        except BaseException:
            atomic(active, dict(base, status="failed"))
            raise
    return folder, result


def main(argv):
    args = parse(argv)
    try:
        folder, result = execute(args)
    except (OSError, RuntimeError, KeyError, ValueError, TypeError, AttributeError,
            subprocess.SubprocessError) as error:
        print(f"Preparation stopped. {error}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(dict(result, workspace=str(folder)), sort_keys=True))
    else:
        if "required" in result:
            print(f"{result['covered']}/{result['required']} required requests have private candidates. "
                  f"0 verified. {result['launches']} recorded launches.")
            print(f"{len(result['requests'])} requests and {result['requested_systems']} systems inventoried.")
            if result["missing"]:
                print("Still missing   " + ", ".join(result["missing"]))
            if result.get("table"):
                print(f"Private draft   {folder / result['table']}")
        for candidate in result.get("candidates", []):
            if candidate.get("path"):
                print("  " + json.dumps(candidate["path"], ensure_ascii=False))
        print(result["next_action"])
        print(f"Release withheld. See {folder / 'current.json'}")
    return 0 if result["status"] in ("private", "empty") else 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
