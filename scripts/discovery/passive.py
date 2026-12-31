"""Passive discovery from files, a single data snapshot, or ordinary play."""
import argparse
import csv
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

import snapshot_progress as progress
from bridge import HERE, fingerprint, plan, read, write
from knowledge import baseline, catalog, load
from review_cache import analysis_inputs
from timeline import entries, page, review

ROOT = HERE.parents[1]
PRIVATE = ROOT / ".sledgehammer-local"
TOOLS = ROOT / "target/release"
HIDDEN = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def command(args, log, *, display=None, question=None):
    if not Path(args[0]).is_file():
        raise FileNotFoundError(f"Build the release tools first. Missing {args[0]}")
    with log.open("x", encoding="utf-8") as output:
        with subprocess.Popen(args, stdout=output, stderr=subprocess.STDOUT,
                              creationflags=HIDDEN) as result:
            if log.name == "recorder.log":
                while result.poll() is None:
                    if (log.parent / "session.json").exists():
                        if question is not None:
                            from questions import monitor_prompt
                            try:
                                prompt = monitor_prompt(question, read(log.parent / "session.json"))
                                write(log.parent / "advice.json", prompt)
                                if not prompt["quiet"]:
                                    print(f'Optional. {prompt["title"]}. {prompt["detail"]}', flush=True)
                            except (OSError, ValueError, AttributeError):
                                print("Could not display the suggestion. Recording continues.", flush=True)
                        status(log.parent, "recording", recorder=result.pid)
                        break
                    time.sleep(0.25)
            if display:
                while result.poll() is None:
                    display.scan(log.parent)
                    try:
                        result.wait(timeout=0.5)
                    except subprocess.TimeoutExpired:
                        continue
            result.wait()
    if result.returncode:
        lines = log.read_text(encoding="utf-8", errors="replace").strip().splitlines()
        errors = [line for line in lines if line.startswith("error:")]
        reason = (errors or lines)[-1][:400] if lines else f"exit {result.returncode}"
        raise RuntimeError(f"{Path(args[0]).name} stopped. {reason} See {log}")


def status(folder, phase, *, display=None, **details):
    state = dict(status=phase, worker=os.getpid(), **details)
    if display:
        state.update(started=display.began, updated=time.time())
    temp = folder / "status.part"
    temp.write_text(json.dumps(state), encoding="utf-8")
    # Windows can briefly deny replacement while a terminal is reading the old file.
    for attempt in range(5):
        try:
            temp.replace(folder / "status.json")
            break
        except PermissionError:
            if attempt == 4:
                raise
            time.sleep(0.05)
    if display:
        display.update(folder, state)
    return state


def files(discover, game, folder, exe=None):
    first = folder / "first-look.json"
    selected = ["--exe", exe] if exe else []
    command([discover, "first-look", game, *selected, "--no-save", "--counts", "--out", first],
            folder / "first-look.log")
    inventory = read(first)
    if inventory["schema"] != "sledgehammer.first-look/1":
        raise ValueError("unexpected installation report")
    main = (game / inventory["main"]).resolve(strict=True)
    home = (game / inventory["home"]).resolve(strict=True)
    if not all(p.is_relative_to(game.resolve()) for p in [main, home]):
        raise ValueError("program must be inside the game directory")
    result = dict(modules=len(inventory["modules"]), left_out=inventory["modules_left_out"],
                  databases=len(inventory["databases"]), type_maps=len(inventory["type_maps"]),
                  live_refused=bool(inventory.get("live_refused")),
                  offline_steps=[s["what"] for s in inventory["plan"] if not s["needs_game"]])
    if home != main:
        module = folder / "home"
        module.mkdir()
        result["home_inventory"] = scan_types(discover, home, module, {})
    scan_types(discover, main, folder, result)
    print(json.dumps({k: v for k, v in result.items() if k not in ("offline_steps", "build", "home_inventory")}))
    print(folder / "index.html")


def scan_types(discover, main, folder, result):
    sources = {}
    for name, opts in (("program", []), ("data", ["--data-only"])):
        path = folder / f"{name}.json"
        log = folder / f"{name}.log"
        try:
            command([discover, "types", main, *opts, "--counts", "--out", path], log)
        except RuntimeError:
            why = log.read_text(encoding="utf-8", errors="replace")
            if "no list of types" not in why:
                raise
            result[name] = "no list detected"
        else:
            sources[name] = path
    return catalog(folder, sources, result)


def running(name):
    output = subprocess.check_output(["tasklist.exe", "/FI", f"IMAGENAME eq {name}", "/FO", "CSV", "/NH"],
                                     creationflags=HIDDEN, timeout=15).decode("mbcs", errors="replace")
    matches = [r for r in csv.reader(output.splitlines()) if r and r[0].lower() == name.lower()]
    if len(matches) > 1:
        raise ValueError("more than one matching game")
    return int(matches[0][1]) if matches else None


def wait_for_game(name, seconds, delay, folder, display=None):
    stop = folder / "stop"
    if not seconds and not delay:
        return not stop.exists()
    until = time.monotonic() + seconds
    if seconds:
        state = status(folder, "waiting for game", display=display, game=name,
                       deadline=time.time() + seconds)
    while not stop.exists():
        pid = running(name)
        if pid is not None:
            break
        if time.monotonic() >= until:
            raise TimeoutError("game did not open in the requested time")
        if display and seconds:
            display.update(folder, state)
        time.sleep(min(2, max(0, until - time.monotonic())))
    else:
        return False
    if delay:
        state = status(folder, "letting the game load", display=display, game=name,
                       game_pid=pid, deadline=time.time() + delay)
        ready = time.monotonic() + delay
        while time.monotonic() < ready:
            if stop.exists():
                return False
            if display:
                display.update(folder, state)
            time.sleep(min(0.5, max(0, ready - time.monotonic())))
        if running(name) != pid:
            raise RuntimeError("the game closed or restarted during the loading delay")
    return not stop.exists()


def earlier_match(root, folder, session, notes):
    """Reuse only a completed local run with matching provenance and an overlapping label."""
    if not session.get("build") or not session.get("start"):
        return None
    wanted = {n["id"] for n in entries(notes)}
    sessions = sorted(root.glob("passive-play-*"), key=lambda p: p.stat().st_mtime, reverse=True)
    for previous in sessions:
        if previous == folder or previous.resolve().parent != root.resolve():
            continue
        learned = previous / "learned.json"
        if not learned.is_file():
            continue
        try:
            if read(previous / "status.json")["status"] != "finished":
                continue
            candidate = read(previous / "session.json")
            if (candidate["schema"] != "sledgehammer.play/1" or candidate["build"] != session["build"]
                    or not candidate["start"] or candidate["start"] == session["start"]):
                continue
            receipts = previous.glob("review*/analysis.json")
            for receipt in receipts:
                info = read(receipt)
                if (info["schema"] == "sledgehammer.passive-analysis/1" and info["build"] == session["build"]
                        and info["start"] == candidate["start"] and wanted.intersection(info["labels"])
                        and info["learned_sha256"] == fingerprint(learned)
                        and info.get("inputs") == analysis_inputs(receipt.parent)):
                    return learned
        except (KeyError, OSError, ValueError, TypeError):
            continue
    return None


def analyze(discover, folder, learn, earlier, *, auto_compare=False, scanner=None, metrics=None):
    output = folder / "review"
    index = 1
    while output.exists():
        index += 1
        output = folder / f"review-{index}"
    session = read(folder / "session.json")
    if earlier:
        prior = read(earlier)
        if (prior["schema"] != "sledgehammer.learned/1" or prior["build"] != session["build"]
                or not prior["start"] or not session["start"] or prior["start"] == session["start"]):
            raise ValueError("expected a different start of the same build")
    if not (folder / "visual.jsonl").is_file():
        raise RuntimeError("no game frames captured, check foreground and borderless mode")
    began = time.perf_counter()
    totals = review(folder, output, scanner) if scanner else review(folder, output)
    if metrics is not None:
        metrics["cold_review_s"] = round(time.perf_counter() - began, 3)
    print(output / "index.html", flush=True)
    print(json.dumps(totals), flush=True)
    if not totals["frames"]:
        raise RuntimeError("no game frames captured, check foreground and borderless mode")
    if not learn or not totals["notes"] or session["schema"] == "sledgehammer.screens/1":
        return
    if any((folder / f).exists() for f in ("learned.json", "moments.md", "learned.md")):
        print("Preserved existing play results. Review the new notes separately.")
        return
    if auto_compare and not earlier:
        earlier = earlier_match(PRIVATE, folder, session, output / "notes.jsonl")
    args = [discover, "play", folder, "--notes", output / "notes.jsonl"]
    if earlier:
        print(f"Comparing with {earlier}", flush=True)
        args.extend(["--earlier", earlier])
    inputs = analysis_inputs(output)
    earlier_sha256 = fingerprint(earlier) if earlier else None
    command(args, output / "learn.log")
    learned = folder / "learned.json"
    result = read(learned)
    if (result["schema"] != "sledgehammer.learned/1" or result["build"] != session["build"]
            or result["start"] != session["start"]):
        raise ValueError("analysis does not belong to this recording")
    questions = plan(result)
    write(output / "questions.json", questions)
    info = dict(schema="sledgehammer.passive-analysis/1", build=session["build"], start=session["start"],
                earlier=str(earlier) if earlier else None, labels=sorted(result["values"]),
                inputs=inputs, earlier_sha256=earlier_sha256,
                learned_sha256=fingerprint(learned),
                unique_held=sum(q["held"] and q["places"] == q["routes"] == 1 for q in questions["questions"]))
    write(output / "analysis.json", info)
    page(output, entries(output / "timeline.jsonl"), totals, session, analysis=info)
    print(f'{len(info["labels"])} labels, {info["unique_held"]} unique matches across starts.')


def execute(args, folder, *, display=None):
    discover = args.tools / "sledgehammer-discover.exe"
    if args.mode == "files":
        status(folder, "scanning files")
        files(discover, args.game.resolve(strict=True), folder, args.exe)
    elif args.mode == "snapshot":
        if not wait_for_game(args.game, args.wait, args.delay, folder, display):
            return "cancelled"
        status(folder, progress.COPYING, display=display, game=args.game)
        path = folder / "types.json"
        log = folder / "snapshot.log"
        try:
            command([discover, "types", "--process", args.game, "--data-only", "--counts", "--out", path],
                    log, display=display)
        except RuntimeError as exc:
            if "no list of types found in this game's data" not in str(exc):
                raise
            catalog(folder, {}, dict(snapshot="no list detected", **progress.copied(log)))
        else:
            status(folder, "checking for a matching file scan", display=display)
            parsed = {path: load(path)}
            earlier = args.compare or baseline(PRIVATE, parsed[path]["build"], reports=parsed)
            phase = "comparing reports and writing the inventory" if earlier else "writing the inventory"
            status(folder, phase, display=display)
            catalog(folder, {"snapshot": path}, progress.copied(log), earlier, parsed=parsed)
    elif args.mode == "review":
        analyze(discover, folder, args.learn, args.earlier)
    else:
        status(folder, "starting recorder")
        cmd = [args.tools / "sledgehammer-play.exe", args.game, "--out", folder,
               "--minutes", str(args.minutes), "--picture-size", str(args.size),
               "--pictures", str(args.interval)]
        if args.screens_only:
            cmd.append("--screens-only")
        if args.offload:
            cmd.append("--offload")
        if args.save_minutes is not None:
            cmd.extend(["--save", str(args.save_minutes)])
        if args.voice:
            cmd.append("--voice")
        if args.earlier:
            cmd.extend(["--follow", args.earlier])
        question = read(args.questions) if args.questions else {} if args.no_suggestions else None
        command(cmd, folder / "recorder.log", **({"question": question} if question is not None else {}))
        outcome = folder / "capture.json"
        if outcome.is_file() and read(outcome).get("low_memory"):
            print("Saved early because available RAM was low. Review after closing the game.")
            return "saved under memory pressure"
        if not args.capture_only:
            status(folder, "reviewing screenshots")
            analyze(discover, folder, not args.screens_only, args.earlier, auto_compare=not args.fresh)


def parse(argv):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--tools", type=Path, default=TOOLS)
    modes = p.add_subparsers(dest="mode", required=True)
    imports = modes.add_parser("combine", help="review completed sessions together without opening a game")
    imports.add_argument("reviews", type=Path, nargs="+", help="all review directories for this build")
    imports.add_argument("--want", type=Path, required=True)
    imports.add_argument("--build", required=True, help="exact SHA-256 in the session report")
    imports.add_argument("--out", type=Path, required=True, help="private directory for this evidence set")
    imports.add_argument("--game", type=Path, help="also assemble a private offline library from this folder")
    imports.add_argument("--skip", action="store_true", help="dismiss the current suggestion until evidence changes")
    imports.add_argument("--no-suggestions", action="store_true")
    imports.add_argument("--no-capture", action="store_true", help="suggest only offline observations")
    watch = modes.add_parser("watch", help="follow a snapshot or open a play monitor")
    watch.add_argument("folder", type=Path, nargs="?", help="run folder, defaults to the newest snapshot")
    watch.add_argument("--once", action="store_true", help="show the current state and exit")
    source = watch.add_mutually_exclusive_group()
    source.add_argument("--play", action="store_true", help="open the newest play recording by default")
    source.add_argument("--demo", action="store_true", help="preview the play monitor with simulated counts")
    disk = modes.add_parser("files")
    disk.add_argument("game", type=Path, help="installation directory")
    disk.add_argument("--exe", type=Path, help="main program inside the game directory when ambiguous")
    shot = modes.add_parser("snapshot")
    shot.add_argument("--wait", type=int, default=0, help="seconds to wait for the game to appear")
    shot.add_argument("--delay", type=int, default=0, help="seconds to let the title load")
    shot.add_argument("--compare", type=Path, help="earlier type report, defaults to a matching file scan")
    shot.add_argument("--detach", action="store_true", help="run in the background and return immediately")
    record = modes.add_parser("play")
    for mode in [shot, record]:
        mode.add_argument("game", help="running single-player executable name")
        mode.add_argument("--story-mode", action="store_true", help="confirm offline Story Mode only for RDR2")
        mode.add_argument("--background", action="store_true",
                          help=("run in a worker and show progress in an interactive terminal"
                                if mode is shot else "start a recording and return immediately"))
    record.add_argument("--minutes", type=int, default=30)
    record.add_argument("--size", type=int, default=1600)
    record.add_argument("--interval", type=int, default=3)
    record.add_argument("--voice", action="store_true",
                        help="record the default microphone locally and monitor its signal")
    record.add_argument("--screens-only", action="store_true")
    record.add_argument("--offload", action="store_true",
                        help="cache read-only pages on disk and compress quiet pages when RAM runs low")
    record.add_argument("--save-minutes", type=int, help="minutes between memory checkpoints (default 20)")
    record.add_argument("--capture-only", action="store_true")
    suggestions = record.add_mutually_exclusive_group()
    suggestions.add_argument("--questions", type=Path, help="optional questions.json from combine for this build")
    suggestions.add_argument("--no-suggestions", action="store_true", help="only show recorder status and warnings")
    record.add_argument("--watch", action="store_true",
                        help="start a background recording with a separate live monitor")
    offline = modes.add_parser("review")
    offline.add_argument("folder", type=Path)
    offline.add_argument("--learn", action="store_true")
    prior = record.add_mutually_exclusive_group()
    prior.add_argument("--earlier", type=Path, help="mark changes and compare with this learned.json")
    prior.add_argument("--fresh", action="store_true", help="skip automatic post-recording comparison")
    offline.add_argument("--earlier", type=Path)
    a = p.parse_args(argv)
    if a.mode == "watch" and a.demo and a.folder:
        p.error("--demo does not read a recording folder")
    if a.mode == "play" and a.watch:
        a.background = True
    if a.mode == "snapshot" and a.detach:
        a.background = True
    if a.mode in ("play", "snapshot"):
        if (not a.game.lower().endswith(".exe") or Path(a.game).name != a.game
                or a.game.startswith("-") or any(c in a.game for c in '*?/:\\\"')):
            p.error("pass only the executable name, e.g. RDR2.exe")
        if a.game.lower() == "rdr2.exe" and not a.story_mode:
            p.error("RDR2 requires --story-mode and an offline Story Mode session")
    if a.mode == "play":
        if not (1 <= a.minutes <= 1000 and 640 <= a.size <= 2560 and 1 <= a.interval <= 600):
            p.error("invalid duration, picture size or interval")
        if a.screens_only and a.earlier:
            p.error("screens-only cannot follow previous memory observations")
        if a.screens_only and (a.offload or a.save_minutes is not None):
            p.error("--offload and --save-minutes require memory recording")
        if a.save_minutes is not None and not 1 <= a.save_minutes <= 1000:
            p.error("--save-minutes must be between 1 and 1000")
    if a.mode == "review" and a.earlier and not a.learn:
        p.error("--earlier requires --learn when reviewing a recording")
    if a.mode == "snapshot" and not (0 <= a.wait <= 3600 and 0 <= a.delay <= 600):
        p.error("invalid wait or delay")
    return a


def monitor_binary(tools):
    binary = (tools / "sledgehammer-watch.exe").resolve()
    if not binary.is_file():
        raise FileNotFoundError("Build the play monitor with pwsh -File scripts/discovery/build-monitor.ps1")
    return binary


def monitor(tools, folder, *, once=False):
    """Open a read-only display in a separate process. Closing it cannot stop the recorder."""
    cmd = [monitor_binary(tools), str(folder) if folder else "--demo"]
    if once:
        return subprocess.run([*cmd, "--once"]).returncode
    process = subprocess.Popen(cmd, creationflags=HIDDEN, stdin=subprocess.DEVNULL,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        code = process.wait(timeout=0.35)
    except subprocess.TimeoutExpired:
        print(f"Play monitor {process.pid} open. Closing it leaves the recording alone." if folder else
              f"Play monitor {process.pid} preview. All counts are simulated.")
        return 0
    if code:
        raise RuntimeError(f"Play monitor could not open (exit {code}).")
    return 0


def watch_run(args):
    folder = args.folder
    if args.demo:
        return monitor(args.tools, None, once=args.once)
    if folder and (folder / "status.json").is_file() and (folder / "status.json").stat().st_size <= 8192:
        if read(folder / "status.json").get("schema") == "sledgehammer.offline-status/1":
            return monitor(args.tools, folder.resolve(strict=True), once=args.once)
    if args.play or (folder and folder.name.startswith("passive-play-")):
        if folder is None:
            runs = (p for p in PRIVATE.glob("passive-play-*") if (p / "status.json").is_file())
            folder = max(runs, key=progress.started, default=None)
            if folder is None:
                raise FileNotFoundError("No play recordings found.")
        folder = folder.resolve(strict=True)
        if not (folder / "status.json").is_file() or not folder.name.startswith("passive-play-"):
            raise ValueError("Choose the passive-play folder printed by the recorder.")
        print(folder, flush=True)
        return monitor(args.tools, folder, once=args.once)
    return progress.watch(progress.locate(PRIVATE, folder), once=args.once)


def main(argv):
    args = parse(argv)
    if args.mode == "combine":
        import ledger
        return ledger.run(args)
    if args.mode == "watch":
        return watch_run(args)
    if args.mode == "review":
        execute(args, args.folder.resolve(strict=True))
        return
    worker = os.environ.get("SLEDGEHAMMER_PASSIVE_WORKER")
    if args.mode == "play" and args.watch and not worker:
        monitor_binary(args.tools)
    PRIVATE.mkdir(exist_ok=True)
    if worker:
        folder = Path(worker).resolve(strict=True)
        if folder.parent != PRIVATE.resolve() or not folder.name.startswith("passive-"):
            raise ValueError("invalid private worker directory")
    else:
        folder = Path(tempfile.mkdtemp(dir=PRIVATE, prefix="passive-" + args.mode + "-"))
        print(folder, flush=True)
    if getattr(args, "background", False) and not worker:
        env = dict(os.environ, SLEDGEHAMMER_PASSIVE_WORKER=str(folder))
        with (folder / "progress.log").open("xb") as stream:
            proc = subprocess.Popen([sys.executable, "-u", Path(__file__).resolve(), *argv],
                                    stdin=subprocess.DEVNULL, stdout=stream, stderr=subprocess.STDOUT,
                                    creationflags=HIDDEN, env=env)
        follow = args.mode == "snapshot" and sys.stdout.isatty() and not args.detach
        until = time.monotonic() + 3
        while proc.poll() is None and time.monotonic() < until:
            if ((args.mode == "play" and (folder / "status.json").exists()
                 and read(folder / "status.json")["status"] == "recording") or
                    (args.mode == "snapshot" and (folder / "status.json").exists())):
                break
            time.sleep(0.1)
        if args.mode == "snapshot" and (folder / "status.json").is_file():
            if proc.poll() is not None:
                return progress.watch(folder, once=True, heading=False)
            if follow:
                print("Watching the background snapshot. Ctrl+C detaches this display.", flush=True)
                return progress.watch(folder, heading=False, worker=proc)
            print(f'Worker {proc.pid} started. Follow it with')
            print(f'python "{Path(__file__).resolve()}" watch "{folder}"')
            return progress.watch(folder, once=True, heading=False)
        if proc.poll() is not None:
            if proc.returncode:
                info = folder / "status.json"
                reason = read(info).get("reason", "See progress.log") if info.exists() else "See progress.log"
                raise RuntimeError(reason)
            print("Completed. See status.json in the printed folder.")
        else:
            print(f"Worker {proc.pid} is running. Check progress.log and status.json in the printed folder.")
            if args.mode == "play":
                print("Keep the game in front. Tap F8 to mark a moment, hold F8 for two seconds to stop.")
                if args.watch:
                    try:
                        return monitor(args.tools, folder)
                    except (OSError, RuntimeError) as exc:
                        print(f"Recording continues. {exc} Reattach with watch --play.", file=sys.stderr)
                        return 1
        return
    display = progress.Display(time.time()) if args.mode == "snapshot" else None
    try:
        result = execute(args, folder, display=display)
    except KeyboardInterrupt:
        if not display:
            raise
        status(folder, "interrupted", display=display)
        return 130
    except Exception as exc:
        status(folder, "failed", display=display, reason=str(exc))
        if display and isinstance(exc, (OSError, RuntimeError, ValueError, subprocess.SubprocessError)):
            return 1
        raise
    details = {"capture_only": args.capture_only} if args.mode == "play" else {}
    status(folder, result or "finished", display=display, **details)


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
        sys.exit(f"Error: {exc}")
