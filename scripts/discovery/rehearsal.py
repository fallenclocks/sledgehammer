"""Run the Windows two-build rehearsal. Only locally built synthetic subjects are started."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from acceptance import consumer, current_table, invoke
from bridge import fingerprint, HERE, read, write
from hypotheses import compare, prepare
from ledger import document, require
from lifecycle import simulate
from passive import PRIVATE, TOOLS
from transfer import score as score_transfer
from wallet import trial


def response(discover, game, manifest, work, log, *options):
    cmd = [discover, "library", game, "--work", work, "--want", manifest, "--json", *options]
    result = invoke(cmd, log, as_json=True, timeout=240)
    require(result["schema"] == "sledgehammer.library-next/1" and
            result["next"]["do"] and result["next"]["text"], "invalid_library_response")
    return result


def observations(folder, discover, manifest, subject):
    """Exercise live flags only against our own subprocess, in an empty install directory."""
    folder.mkdir()
    game = folder / "install"
    game.mkdir()
    exe = game / "ObservationFixture.exe"
    shutil.copyfile(subject, exe)
    with subprocess.Popen([exe], stdout=subprocess.PIPE, stdin=subprocess.PIPE, text=True) as proc:
        def signal(command=None):
            if command:
                proc.stdin.write(command + "\n")
                proc.stdin.flush()
            return proc.stdout.readline().strip()

        def call(label, *flags):
            require(proc.poll() is None, "fixture_stopped")
            return response(discover, game, manifest, folder / "work", folder / f"{label}.log",
                            "--pid", str(proc.pid), *flags)
        try:
            require(signal() == "balance 7331", "unexpected_fixture")
            moving = call("moving", "--walks", "player")
            require(moving["next"]["do"] == "resume", "missing_deferred_step")
            signal("stand")
            first = call("first", "--shown", "player.gold=7331")
            require(signal("purchase") == "balance 7022", "failed_fixture_purchase")
            second = call("second", "--shown", "player.gold=7022")
            before = first["screen_matches"]["player.gold"]
            after = second["screen_matches"]["player.gold"]
            require(not before["unique_match"] and not after["unique_match"] and
                    before["readings"] == 1 and after["readings"] == 2, "premature_screen_match")
            return dict(deferred=moving["next"]["do"], first=before, changed=after)
        finally:
            if proc.poll() is None:
                try:
                    proc.stdin.write("end\n")
                    proc.stdin.flush()
                    proc.wait(timeout=5)
                except (BrokenPipeError, subprocess.TimeoutExpired):
                    proc.kill()
                    proc.wait()


def assemble(home, tools, game, reports, manifest, build, *, blocked=False):
    cmd = [sys.executable, HERE / "passive.py", "--tools", tools, "combine", *reports,
           "--want", manifest, "--build", build, "--game", game, "--out", home]
    log = home.parent / f"{home.name}-{len(reports)}{'-blocked' if blocked else ''}.log"
    return invoke(cmd, log, as_json=True, codes=(int(blocked),))


def contract(root, tools, game, reports, manifest, build):
    root.mkdir()
    api = tools / "sledgehammer-discover.exe"
    played = reports[0].parent / "learned.json"
    raw = response(api, game, manifest, root / "raw", root / "raw.log", "--offline",
                   "--played", played, "--accept", "all")
    repeat = response(api, game, manifest, root / "raw", root / "repeat.log", "--offline", "--played", played)
    require(raw["unmapped_labels"] and raw["imported_sessions"] == repeat["imported_sessions"] == 1
            and not raw["drafts"] and not raw["ids"], "raw_import_changed_role")
    for flag, value in (("--walks", "player"), ("--shown", "player.gold=7331")):
        refused = invoke([api, "library", game, "--want", manifest, "--work", root / "raw",
                          "--offline", flag, value, "--json"], root / f"{flag}.log", codes=(1, 2))
        require(b"--offline" in refused.stderr, "offline_live_flag_not_refused")
    destination = root / "reviewed"
    summary = assemble(destination, tools, game, reports[:3], manifest, build)
    candidate = current_table(destination, build, manifest)
    require(summary["library"] == {"drafts": 1, "ids": 1} and
            set(document(candidate)["ids"]) == {"player.gold"}, "wrong_draft")
    repeated = assemble(destination, tools, game, list(reversed(reports[:3])), manifest, build)
    require(repeated["added"] == 0 and current_table(destination, build, manifest) == candidate,
            "reimport_changed_candidate")
    # Exercise rollback in a separate folder to retain the valid before/after pair for inspection.
    challenge = root / "challenge"
    assemble(challenge, tools, game, reports[:3], manifest, build)
    current_table(challenge, build, manifest)
    final = assemble(challenge, tools, game, reports, manifest, build)
    require(read(challenge / "current.json")["status"] == "withheld" and not final["drafts"],
            "counterevidence_not_applied")
    omitted = assemble(challenge, tools, game, reports[:3], manifest, build, blocked=True)
    require(omitted["blocked"] and omitted["rejected"].get("missing_session") == 1
            and read(challenge / "current.json")["status"] == "withheld", "prior_draft_reactivated")
    restored = assemble(challenge, tools, game, reports, manifest, build)
    require(restored["added"] == 0 and not restored["drafts"]
            and read(challenge / "current.json")["status"] == "withheld", "restored_evidence_lost")
    return dict(raw_launches=repeat["imported_sessions"], unmapped=raw["unmapped_labels"],
                next=raw["next"]["do"], drafts=summary["library"]["drafts"],
                repeated_added=repeated["added"], withdrawn=True), candidate


def rehearse(root, tools, want, fx, *, ocr=True):
    root.mkdir()
    wanted = document(want)
    require("systems" in wanted and wanted["game"] == "fable", "expected_extended_manifest")
    legacy = root / "original.json"
    write(legacy, {k: v for k, v in wanted.items() if k != "systems"})
    manifests = {"original": legacy, "extended": want}
    discover = tools / "sledgehammer-discover.exe"
    revision = fingerprint(discover)
    result = dict(schema="sledgehammer.rehearsal/1", scope="synthetic", discovery_sha256=revision,
                  manifest_sha256=fingerprint(want), builds=[], live_flags={}, release_allowed=False)
    for title, manifest in manifests.items():
        print(f"Checking {title} manifest on a generated subject", flush=True)
        result["live_flags"][title] = observations(root / f"observation-{title}", discover, manifest,
                                                  tools / "examples/observation_fixture.exe")
    prior = None
    for version in (1, 2):
        home = root / f"build-{version}"
        home.mkdir()
        print(f"Build {version}, wallet and controls", flush=True)
        shop = home / "wallet"
        groups = trial(shop, tools, want, version, ocr=ocr)
        require(all(g["correct_wallet"] and not g["false_accepts"] and g["withdrawn"] for g in groups.values()),
                "wallet_calibration_failure")
        modality = "ocr" if ocr else "control"
        game = shop / "install"
        exe = game / "WalletFixture.exe"
        build = fingerprint(exe)
        reports = [shop / modality / str(n) / "review" for n in range(1, 5)]
        print(f"Build {version}, frozen predictions and fresh event trials", flush=True)
        events = simulate(home / "events", tools, version, revision)
        require(events["correct"] == 3 and not events["false_accepts"]
                and events["build"] == build, "unresolved_fixture_events")
        print(f"Build {version}, missing labels, reading conflicts and metadata profiles", flush=True)
        matrix = score_transfer(home / "transfer", shop, wanted, build, version)
        for name, source, kinds in [("review", None, {"unnamed_function": 3}),
                                    ("review-mixed", home / "transfer/fields_only",
                                     {"unnamed_class": 2, "unnamed_function": 1})]:
            packet = home / name
            packet.mkdir()
            prepare(packet, events=home / "events", inventory=source)
            baseline = compare(packet, events=home / "events", inventory=source)
            require(baseline["baseline"]["correct"] == 3 and not baseline["approvals"]
                    and baseline["judged_by_kind"] == kinds, "review_baseline_failed")
            write(packet / "baseline.json", baseline)
        contracts = {}
        for name, manifest in manifests.items():
            print(f"Build {version}, {name} manifest", flush=True)
            contracts[name], candidate = contract(home / name, tools, game, reports, manifest, build)
        entry = consumer(home, fx, exe, candidate, wanted, events)
        targets = {role: body["candidate"] for role, body in events["events"].items()}
        gold = document(candidate)["builds"][build]["offsets"]["player.gold"]
        if prior:
            old_table, old_build, old_gold, old_targets = prior
            require(old_build != build and old_gold != gold
                    and all(old_targets[k] != v for k, v in targets.items()), "fixture_did_not_move")
            stale = invoke([fx, "addrlib", "readiness", "--table", old_table, "--exe", exe, "--json"],
                           home / "previous-table.log", codes=(2,), as_json=True)
            require(not stale["known_build"] and not stale["passed"], "old_build_accepted")
            result["patch"] = dict(previous_table="rejected", moved_roles=4, inherited_approvals=0)
        prior = home / "fablex-ids.json", build, gold, targets
        result["builds"].append(dict(build=build, manifests=contracts, events=events["correct"],
                                     metadata_profiles=len(matrix["type_profiles"]),
                                     reading_controls=len(matrix["reading_controls"]),
                                     owner_confirmed=False, control_wallet=groups["control"]["correct_wallet"],
                                     ocr_wallet=groups.get("ocr", {}).get("correct_wallet"),
                                     false_accepts=events["false_accepts"] + groups[modality]["false_accepts"],
                                     required=entry["required"], draft_requests=entry["covered_requests"],
                                     verified_requests=entry["verified_requests"], table_ids=entry["table_ids"],
                                     consumer_ready=entry["readiness"], release_allowed=False))
    require(fingerprint(discover) == revision and fingerprint(want) == result["manifest_sha256"],
            "inputs_changed_during_rehearsal")
    write(root / "score.json", result)
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tools", type=Path, default=TOOLS)
    parser.add_argument("--want", type=Path, required=True, help="extended data/wanted-ids.json")
    parser.add_argument("--fablex", type=Path, required=True, help="built fablex.exe")
    parser.add_argument("--no-ocr", action="store_true", help="run the ground-truth control alone")
    options = parser.parse_args()
    PRIVATE.mkdir(exist_ok=True)
    output = Path(tempfile.mkdtemp(dir=PRIVATE, prefix="rehearsal-")) / "trial"
    print(output, flush=True)
    score = rehearse(output, options.tools.resolve(), options.want.resolve(), options.fablex.resolve(),
                     ocr=not options.no_ocr)
    print(json.dumps(score["builds"], indent=2))
