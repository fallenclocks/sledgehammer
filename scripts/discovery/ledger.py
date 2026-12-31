"""Rebuild a private ledger from completed local reviews. Never opens a game."""
from collections import Counter, defaultdict
import json
from pathlib import Path
import re
import subprocess
import tempfile
import time

from bridge import fingerprint, frames, unique
from review_cache import analysis_inputs, digest, encode
from roles import Labels, evaluate
from questions import decide
from timeline import entries

HEX = re.compile("[0-9a-f]{64}")


def atomic(path, data):
    tmp = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
            tmp = Path(stream.name)
            stream.write(encode(data) + b"\n")
        for attempt in range(5):
            try:
                tmp.replace(path)
                break
            except PermissionError:
                if attempt == 4:
                    raise
                time.sleep(0.05)
    finally:
        if tmp:
            tmp.unlink(missing_ok=True)


def document(path):
    if not path.is_file() or path.stat().st_size > 64 << 20:
        raise ValueError("missing_or_oversize_report")
    return json.loads(path.read_text(encoding="utf-8-sig"), object_pairs_hook=unique)


def require(ok, code):
    if not ok:
        raise ValueError(code)


def inspect(review, build, wanted, observations):
    review = review.resolve(strict=True)
    folder = review.parent
    source = document(review / "sources.json")
    session = document(folder / "session.json")
    screens = session["schema"] == "sledgehammer.screens/1"
    require(source["schema"] == "sledgehammer.passive-sources/1" and
            (screens or session["schema"] == "sledgehammer.play/1"), "unsupported_schema")
    require(source["build"] == session.get("build") and (source["build"] == build
            or screens and not source["build"]), "wrong_build")
    require(type(session["start"]) is int and session["start"] > 0
            and source["start"] == session["start"], "invalid_launch")
    start, end = (0, session["ms"]) if screens else (session["from_ms"], session.get("memory_ms"))
    require(type(start) is int and type(end) is int and 0 <= start < end <= session["ms"]
            and (source["from_ms"], source["until_ms"], source["screens_only"]) ==
            (start, end, screens), "stale_checkpoint")
    for name, path in [("session", folder / "session.json"), ("visual", folder / "visual.jsonl"),
                       ("timeline", review / "timeline.jsonl"), ("notes", review / "notes.jsonl")]:
        require(fingerprint(path) == source[name + "_sha256"], "stale_" + name)
    require(source["reader"] in ("windows-ocr/1", "injected"), "unsupported_reader")
    source.update(learned_sha256=None, earlier=None, values={})
    if not screens:
        info = document(review / "analysis.json")
        require(info["schema"] == "sledgehammer.passive-analysis/1"
                and (info["build"], info["start"]) == (build, source["start"]), "invalid_receipt")
        require(info.get("inputs") == analysis_inputs(review), "stale_checkpoint")
        learned = folder / "learned.json"
        result = document(learned)
        require(info["learned_sha256"] == fingerprint(learned) and result["schema"] == "sledgehammer.learned/1"
                and (result["build"], result["start"]) == (build, source["start"])
                and sorted(result["values"]) == info["labels"], "stale_analysis")
        source.update(learned_sha256=info["learned_sha256"], earlier=info.get("earlier_sha256"),
                      values=result["values"], inputs=info["inputs"])
    pictures = sorted(frames(folder, session))
    require(len(pictures) == source["frames"] > 0, "incomplete_capture")
    labels = Labels(wanted)
    notes = iter(entries(review / "notes.jsonl"))
    note = next(notes, None)
    sequences = defaultdict(dict)
    frame_digests = []
    for event, (t, path) in zip(entries(review / "timeline.jsonl"), pictures, strict=True):
        require(event["t_ms"] == t and event["file"] == path.relative_to(folder).as_posix() and
                path.stat().st_size <= 8 << 20 and fingerprint(path) == event["image_sha256"], "stale_frame")
        frame_digests.append((t, event["image_sha256"]))
        labels.frame(event, source, observations)
        seen = set()
        while note is not None and note["t_ms"] == t:
            name = note["id"]
            require(start <= t <= end and name not in seen and note["shows"] == event["values"].get(name),
                    "inconsistent_note")
            seen.add(name)
            sequences[name][note["shows"]] = None
            note = next(notes, None)
    require(note is None, "missing_frame")
    for key, value in source["values"].items():
        require(value["shown"] == list(sequences[key]), "inconsistent_learned_values")
    source["frame_digest"] = digest(encode(frame_digests))
    source["labels"] = labels.finish(source["values"])
    source["gaps"] = Counter(row.get("reason", "unspecified") for row in entries(folder / "visual.jsonl")
                             if row["type"] == "gap")
    source["warmup_ms"] = start
    source["truncated"] = not screens and end < session["ms"]
    return source


def code_for(error):
    if isinstance(error, FileNotFoundError):
        return "missing_artifact"
    if isinstance(error, OSError):
        return "unreadable_artifact"
    if type(error) is ValueError and re.fullmatch("[a-z_]+", str(error)):
        return str(error)
    return "invalid_artifact"


def combine(reviews, want, build, out):
    """Replace a complete snapshot. Import order and paths never determine a winner."""
    wanted = document(want)
    require(wanted["schema"] == "sledgehammer.wanted/1" and HEX.fullmatch(build), "invalid_build_or_manifest")
    out = out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    path = out / "evidence.json"
    previous = document(path) if path.is_file() else {"build": build, "sources": []}
    require(previous["build"] == build, "different_output_build")
    before = {s["session_sha256"] for s in previous["sources"]}
    # A later contradiction must survive a retry that accidentally leaves
    # out the contrary launch. Persist the identities even on failed retries.
    known = set(previous.get("recorded_sessions", [])) | {
        s["session_sha256"] for s in previous["sources"] if not s["screens_only"]}
    require(all(isinstance(s, str) and HEX.fullmatch(s) for s in known), "invalid_session_history")
    rejected, accepted, played, starts = [], [], [], defaultdict(dict)
    with tempfile.TemporaryDirectory(dir=out) as tmp:
        tmp = Path(tmp)
        for index, review in enumerate(reviews):
            scratch = tmp / f"{index}.jsonl"
            try:
                with scratch.open("x", encoding="utf-8", newline="\n") as stream:
                    source = inspect(review, build, wanted, stream)
            except (OSError, ValueError, KeyError, TypeError, IndexError, AttributeError) as error:
                rejected.append(dict(index=index, reason=code_for(error)))
                continue
            # Distinct descriptions of one launch cannot vote for each other.
            key = (source["screens_only"], source["start"])
            identity = digest(encode(source))
            if identity in starts[key]:
                rejected.append(dict(index=index, reason="duplicate_launch"))
                continue
            starts[key][identity] = (source, scratch, review.parent / "learned.json", index)
        observations = tmp / "observations.jsonl"
        copies = Counter(s["frame_digest"] for group in starts.values() for s, *_ in group.values()
                         if not s["screens_only"])
        with observations.open("xb") as stream:
            for key in sorted(starts):
                group = starts[key]
                for source, scratch, learned, index in group.values():
                    if len(group) != 1 or copies[source["frame_digest"]] > 1:
                        reason = "conflicting_launch" if len(group) != 1 else "replayed_frames"
                        rejected.append(dict(index=index, reason=reason))
                        continue
                    accepted.append(source)
                    if not source["screens_only"]:
                        played.append(learned)
                    with scratch.open("rb") as lines:
                        for chunk in iter(lambda: lines.read(1 << 20), b""):
                            stream.write(chunk)
        recorded = {s["session_sha256"] for s in accepted if not s["screens_only"]}
        for missing in sorted(known - recorded):
            rejected.append(dict(session_sha256=missing, reason="missing_session"))
        decisions = evaluate(accepted)
        blocked = any(r["reason"] != "duplicate_launch" for r in rejected)
        if blocked:
            for decision in decisions:
                if decision["eligible"]:
                    decision.update(eligible=False, reason="incomplete_import")
        for source in accepted:
            del source["values"]
        added = len({s["session_sha256"] for s in accepted} - (before | known))
        counts = Counter(row["status"] for s in accepted for row in s["labels"])
        summary = dict(schema="sledgehammer.import-summary/1", launches=len(played),
                       screens_only=len(accepted)-len(played), labels=dict(sorted(counts.items())),
                       rejected=dict(Counter(r["reason"] for r in rejected)), blocked=blocked,
                       drafts=sum(d["eligible"] for d in decisions), gaps=sum(sum(s["gaps"].values()) for s in accepted),
                       truncated=sum(s["truncated"] for s in accepted))
        ledger = dict(schema="sledgehammer.review-ledger/1", build=build, wanted_sha256=fingerprint(want),
                      observations_sha256=fingerprint(observations), sources=accepted,
                      recorded_sessions=sorted(known | recorded),
                      rejections=rejected, decisions=decisions, summary=summary)
        observations.replace(out / "observations.jsonl")
        atomic(path, ledger)
        atomic(out / "summary.json", summary)
    return ledger, played, added


def private_reads(table, build, decisions):
    """Project the emitted IDs back into complete reads, rejecting any unaccounted dependencies."""
    require(set(table["builds"]) == {build}, "different_table_build")
    offsets, ids = table["builds"][build]["offsets"], table["ids"]
    require(set(ids) == set(offsets) and not table.get("gameplay", {}).get("items")
            and not table.get("records"), "unexpected_draft")
    used, reads = set(), {}

    def take(key, kind, field=None):
        require(key not in used and key in ids and ids[key]["kind"] == kind, "unexpected_dependency")
        if field is not None:
            require(ids[key]["field"]["type"] == field, "unexpected_pointer_type")
        used.add(key)
        number = int(str(offsets[key]), 0)
        require(0 <= number < 2**32, "unexpected_offset")
        return number

    for decision in decisions:
        if not decision["eligible"]:
            continue
        key = decision["role"]
        require(decision["reason"] == "reviewable" and len(set(decision["starts"])) >= 3
                and key in ids and key not in reads, "unexpected_draft_roles")
        if ids[key]["kind"] == "data":
            location = take(key, "data")
        else:
            root = key + "_root"
            base = take(root, "data")
            steps = []
            while (hop := f"{root}_way_{len(steps)+1}") in ids:
                steps.append(take(hop, "field_offset", "ptr"))
            location = dict(root=base, steps=steps, offset=take(key, "field_offset"),
                            type=ids[key]["field"]["type"])
        require(digest(encode(location)) == decision["location_sha256"], "changed_read_location")
        reads[key] = location
    require(used == set(ids), "unexpected_dependency")
    return reads


def offline_library(tools, game, want, work, log, *, evidence=None, played=(), exe=None, packs=(), types=()):
    """The only path from reviewed play to a private table. Never attach to a process."""
    cmd = [tools / "sledgehammer-discover.exe", "library", game, "--offline",
           "--work", work, "--want", want, "--json"]
    if exe:
        cmd.extend(["--exe", exe])
    for pack in packs:
        cmd.extend(["--pack", pack])
    for report in types:
        cmd.extend(["--types", report])
    if evidence:
        cmd.extend(["--evidence", evidence])
    for path in played:
        cmd.extend(["--played", path])
    with log.open("wb") as output:
        proc = subprocess.run(cmd, stderr=output, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, timeout=600)
    if proc.returncode:
        raise RuntimeError(f"Library declined the request. See {log}")
    reply = json.loads(proc.stdout, object_pairs_hook=unique)
    require(reply["schema"] == "sledgehammer.library-next/1", "unsupported_library")
    return reply


def run(args):
    # Revoke an older pointer before any work that can fail, including
    # parsing a new manifest. Never replace another build's private draft.
    args.out.mkdir(parents=True, exist_ok=True)
    active = args.out / "current.json"
    if active.exists():
        require(document(active).get("build") == args.build, "different_output_build")
    atomic(active, dict(status="withheld", build=args.build))
    ledger, played, added = combine(args.reviews, args.want, args.build, args.out)
    summary = dict(ledger["summary"], added=added)
    where = args.out / "questions.json"
    question = decide(ledger, document(args.want), document(where) if where.exists() else None,
                      skip=args.skip, enabled=not args.no_suggestions, capture=not args.no_capture)
    atomic(where, question)
    summary.update(next=question["next"], stop=question["stop"])
    if args.game:
        if not played or summary["blocked"]:
            summary["library"] = "withheld"
        else:
            snapshot = fingerprint(args.out / "evidence.json")
            work = args.out / "libraries" / snapshot
            reply = offline_library(args.tools, args.game, args.want, work, args.out / "library.log",
                                    evidence=args.out / "evidence.json", played=played)
            summary["library"] = dict(ids=reply["ids"], drafts=reply["drafts"])
            if reply["drafts"]:
                private_reads(document(work / "ids.json"), args.build, ledger["decisions"])
                atomic(active, dict(status="private_draft", build=args.build, evidence_sha256=snapshot,
                                    ids_sha256=fingerprint(work / "ids.json"),
                                    table=(work / "ids.json").relative_to(args.out).as_posix()))
    print(json.dumps(summary, sort_keys=True))
    return 1 if summary["blocked"] else 0
