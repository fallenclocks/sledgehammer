"""Windows offline kickoff probe. Only use generated images and locally built fixture programs."""
import argparse
import json
from pathlib import Path
from queue import Queue
import shutil
import subprocess
import tempfile
import threading
import time

from bridge import fingerprint, unique, write
from ledger import document, require
from passive import PRIVATE, TOOLS
from timeline import entries


def start(exe, game, workspace, *, flags=(), expected=0, detached=False):
    """Record the first stderr milestone separately from the one stdout response."""
    first = []
    messages = []
    before = time.perf_counter()
    with tempfile.TemporaryFile() as output:
        with subprocess.Popen([exe, "game", game, "--workspace", workspace, "--json", *flags],
                              stdin=subprocess.DEVNULL, stdout=output,
                              stderr=subprocess.DEVNULL if detached else subprocess.PIPE,
                              creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)) as child:
            def drain():
                for line in child.stderr:
                    if not first and line.startswith(b"[offline]"):
                        first.append(round(1000 * (time.perf_counter() - before), 2))
                    messages.append(line)
            reader = None
            if child.stderr:
                reader = threading.Thread(target=drain)
                reader.start()
            try:
                code = child.wait(timeout=180)
            except subprocess.TimeoutExpired:
                child.kill()
                raise
            finally:
                if reader:
                    reader.join(timeout=5)
            require(code == expected, f"unexpected_kickoff_exit_{code}")
        elapsed = round(1000 * (time.perf_counter() - before), 2)
        output.seek(0)
        answer = json.loads(output.read(), object_pairs_hook=unique)
    require(first or detached, "no_terminal_feedback")
    metrics = dict(first_status_ms=first[0] if first else None, elapsed_ms=elapsed,
                   status=answer["status"], viewer_fallback=b"Viewer unavailable" in b"".join(messages))
    if answer["status"] == "ready":
        status = answer["progress"]
        require(status["finished"] and not status["stale"] and status["phase"] == "ready"
                and not answer["files"]["recording"], "invalid_offline_finish")
        folder = Path(answer["local"]["discovery"])
        require(document(folder / "status.json") == status, "different_terminal_page")
        events = [row for row in entries(folder / "events.jsonl") if row["run"] == status["run"]]
        require(events[-1] == status and [row["seq"] for row in events] == list(range(1, status["seq"] + 1))
                and sum(row["finished"] for row in events) == 1, "inconsistent_milestones")
        for text in (str(game), str(workspace), answer["selected"]):
            require(text not in json.dumps(events, ensure_ascii=False), "local_path_in_event")
        metrics.update(cached=status["cached"], events=len(events))
    return answer, metrics


def assistant(exe, game, workspace):
    """Exercise the actual JSON-RPC entry point without a model or a network client."""
    replies = Queue()
    begun = time.perf_counter()
    with subprocess.Popen([exe, "--game-dir", game, "--workspace", workspace],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)) as child:
        def drain():
            for line in child.stdout:
                replies.put(line)
            replies.put(None)

        reader = threading.Thread(target=drain)
        reader.start()
        previous = None
        marks = []
        completed = False
        first = None
        try:
            for index in range(180):
                request = dict(jsonrpc="2.0", id=index, method="tools/call",
                               params=dict(name="game_start", arguments={}))
                child.stdin.write(json.dumps(request).encode() + b"\n")
                child.stdin.flush()
                line = replies.get(timeout=10)
                require(line, "assistant_disconnected")
                result = json.loads(line, object_pairs_hook=unique)
                require(result["id"] == index and not result["result"].get("isError"), "assistant_failed")
                response = result["result"]["structuredContent"]
                page = response["progress"]
                if first is None:
                    first = round(1000 * (time.perf_counter() - begun), 2)
                require("local" not in response and not any(p in json.dumps(page) for p in
                        (game.name, workspace.name, "WalletFixture", str(game.parent))), "private_progress")
                key = page["run"], page["seq"]
                if completed:
                    require(response["status"] == "ready" and key == previous, "replayed_terminal_event")
                    return dict(first_status_ms=first, polls=index + 1, distinct_progress=len(marks),
                                milestones=marks, refreshed=True)
                if previous != key:
                    require(not previous or previous[0] == key[0] and previous[1] < key[1],
                            "unordered_progress")
                    marks.append(page["phase"])
                    previous = key
                if response["status"] == "ready":
                    require(page["finished"] and page["phase"] == "ready"
                            and not response["files"]["recording"], "unexpected_assistant_finish")
                    completed = True
                else:
                    require(response["status"] == "preparing" and response["retry_after_ms"] == 1000,
                            "unexpected_assistant_step")
                    time.sleep(1)
            raise TimeoutError("assistant did not finish the test image")
        finally:
            child.stdin.close()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
            reader.join(timeout=5)


def check(root, tools, examples):
    root.mkdir()
    auto = tools / "sledgehammer-autopilot.exe"
    discover = tools / "sledgehammer-discover.exe"
    watch = tools / "sledgehammer-watch.exe"
    game, work = root / "install", root / "workspace"
    measurements = {}
    # The data-only wallet image has no usable program and is an intentional
    # negative control. Use a real compiled test program for the two cache hits.
    opaque = root / "opaque"
    subprocess.run([examples / "hud_fixture.exe", opaque, "--install", "1"], check=True,
                   stdout=subprocess.DEVNULL, timeout=30)
    game.mkdir()
    images = [examples / "observation_fixture.exe", examples / "lifecycle_fixture.exe"]
    destination = game / "WalletFixture.exe"
    shutil.copyfile(images[0], destination)
    initial = fingerprint(destination)
    cold, measurements["cold"] = start(auto, game, work)
    warm, measurements["warm"] = start(discover, game, work)
    require(cold["build"] == warm["build"] and cold["files"]["cached"] == 0
            and warm["files"]["cached"] == 2, "unreliable_cache")
    folder = Path(warm["local"]["discovery"])
    require(not cold["files"]["systems"]["program"]["cached"]
            and warm["files"]["systems"]["program"]["cached"]
            and warm["progress"]["suggestions"] == len(document(folder / "systems.json")["systems"])
            and (folder / "systems.md").is_file(), "unreliable_systems")
    before = fingerprint(folder / "events.jsonl")
    for _ in range(2):
        viewed = subprocess.run([watch, folder, "--once"], capture_output=True, timeout=15, check=True)
        require(b"[offline]" in viewed.stdout and b"WalletFixture" not in viewed.stdout, "wrong_monitor")
    require(fingerprint(folder / "events.jsonl") == before, "viewer_mutated_run")
    late = root / "late"
    late.mkdir()
    write(late / "status.json", dict(warm["progress"], updated=1, phase="indexing", finished=False))
    viewed = subprocess.run([watch, late, "--once"], capture_output=True, timeout=15)
    require(b"No signal" in viewed.stdout, "missing_stale_warning")
    _, measurements["detached"] = start(auto, game, work, detached=True)
    # Check the CLI fallback in an isolated folder with no viewer or handoff tools.
    minimal = root / "minimal"
    minimal.mkdir()
    shutil.copyfile(auto, minimal / auto.name)
    _, fallback = start(minimal / auto.name, game, work, flags=("--watch",))
    require(fallback["viewer_fallback"], "missing_viewer_not_reported")
    measurements["no_viewer"] = fallback
    measurements["assistant"] = assistant(tools / "sledgehammer-mcp.exe", game, root / "rpc-workspace")
    require(fingerprint(destination) == initial, "installation_edited")
    shutil.copyfile(images[1], destination)
    patched, measurements["patch"] = start(auto, game, work)
    require(cold["build"] != patched["build"] and patched["files"]["cached"] == 0,
            "stale_build_reused")
    closed, measurements["unreadable"] = start(auto, opaque, work)
    require(not closed["files"]["systems"]
            and all(row["status"] == "withheld" for row in closed["files"]["sources"].values()),
            "unreadable_source_used")
    for name, files, status in (("empty", (), "no_exe"), ("helper", ("CrashReporter.exe",), "needs_exe"),
                                ("ambiguous", ("One.exe", "Two.exe"), "needs_exe")):
        source = root / name
        source.mkdir()
        for file in files:
            shutil.copyfile(images[0], source / file)
        unused = root / f"{name}-workspace"
        result, measurements[name] = start(auto, source, unused, expected=2)
        require(result["status"] == status and not unused.exists(), "unsafe_automatic_selection")
    metrics = dict(schema="sledgehammer.kickoff-check/1", scope="synthetic", measurements=measurements,
                   stale_warning=True, reconnect_writes=0, approvals=0, recording=False,
                   first_status_under_one_second=all(row["first_status_ms"] < 1000 for row in measurements.values()
                                                    if row["first_status_ms"] is not None))
    write(root / "score.json", metrics)
    return metrics


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tools", type=Path, default=TOOLS)
    parser.add_argument("--examples", type=Path, default=TOOLS / "examples")
    args = parser.parse_args()
    PRIVATE.mkdir(exist_ok=True)
    base = Path(tempfile.mkdtemp(prefix="kickoff-", dir=PRIVATE)) / "trial"
    print(base, flush=True)
    score = check(base, args.tools.resolve(), args.examples.resolve())
    print(json.dumps(score, indent=2))
