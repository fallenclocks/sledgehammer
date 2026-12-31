"""Headless recorder soak. Synthetic data only, no game, microphone or desktop access.

Build the release recording_budget example first. The short runs use identical
scheduling. With --viewer, the second pass reverses order and paints offscreen.
The longer run crosses the sweep clock wrap and checkpoint boundaries.
Host frame intervals measure scheduling pressure, not a game's render time.
"""
import argparse
import ctypes
import json
import math
import os
from pathlib import Path
import shutil
from statistics import median
import subprocess
import tempfile
import time
import zlib
from array import array

from bridge import fingerprint, unique

ROOT = Path(__file__).resolve().parents[2]
TOOL = ROOT / "target/release/examples" / ("recording_budget.exe" if os.name == "nt" else "recording_budget")
MIB = 1 << 20
PROFILES = ("baseline", "screens", "resident", "offloaded", "compact")


class ProcessMemory(ctypes.Structure):
    _fields_ = [("size", ctypes.c_uint32), ("faults", ctypes.c_uint32)] + [
        (k, ctypes.c_size_t) for k in ("peak_rss", "rss", "peak_paged", "paged", "peak_nonpaged",
                                      "nonpaged", "committed", "peak_commit", "private")]


class PerformanceInfo(ctypes.Structure):
    _fields_ = ([("size", ctypes.c_uint32)] + [(k, ctypes.c_size_t) for k in (
        "commit", "limit", "peak", "physical", "available", "cache", "kernel", "paged", "nonpaged", "page")]
        + [(k, ctypes.c_uint32) for k in ("handles", "processes", "threads")])


def system_memory():
    if os.name != "nt":
        return {}
    info = PerformanceInfo()
    info.size = ctypes.sizeof(info)
    if not ctypes.windll.psapi.GetPerformanceInfo(ctypes.byref(info), info.size):
        return {}
    return dict(system_commit=info.commit * info.page, system_limit=info.limit * info.page,
                system_used=(info.physical - info.available) * info.page)


def memory(process):
    """Counters for our own workload only. Unavailable counters stay unknown."""
    if os.name != "nt":
        return {}
    result = ProcessMemory()
    result.size = ctypes.sizeof(result)
    handle = int(process._handle) if process else -1
    if not ctypes.windll.psapi.GetProcessMemoryInfo(ctypes.c_void_p(handle),
                                                    ctypes.byref(result), result.size):
        return {}
    return {k: getattr(result, k) for k in ("peak_rss", "peak_commit", "private")}


def cpu_ms(process):
    """Final CPU time for an owned child, including its last save and replay checks."""
    if os.name != "nt":
        return None
    times = [ctypes.c_uint64() for _ in range(4)]
    if not ctypes.windll.kernel32.GetProcessTimes(ctypes.c_void_p(int(process._handle)),
                                                 *(ctypes.byref(t) for t in times)):
        return None
    return round((times[2].value + times[3].value) / 10000, 3)


def quantile(data, q):
    return round(sorted(data)[max(0, math.ceil(q * len(data)) - 1)], 3) if data else None


def write(path, obj):
    # Do not reuse a staging filename that an earlier reader may still hold.
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        temp = Path(stream.name)
        stream.write((json.dumps(obj, indent=2) + "\n").encode("utf-8"))
    try:
        for attempt in range(6):
            try:
                temp.replace(path)
                return attempt
            except PermissionError:
                if attempt == 5:
                    raise
                time.sleep(.005 * 2 ** attempt)
    finally:
        temp.unlink(missing_ok=True)


def sample(mode, seconds, out, args, *, viewer=False):
    """Measure frame scheduling, storage pressure and Rust checkpoint integrity."""
    native = mode in ("resident", "offloaded", "compact")
    sweeps = max(1, math.ceil(seconds / args.every))
    period = round(seconds * 1000 / sweeps)
    every = max(1, min(sweeps // 2, round(1200000 / period)))
    command = [str(args.tool), mode, str(args.mib), str(sweeps), str(period), str(every)]
    data = dict(mode=mode, duration_s=seconds, fields_mib=args.mib, audio="disabled", audio_gaps=None,
                monitor="offscreen" if viewer else "off", monitor_paints=0, missed_heartbeats=0,
                longest_update_gap=0, heartbeat_retries=0,
                frame_source="synthetic 60 Hz scheduler", frames=0, missed_ticks=0,
                screen_samples=0, screen_bytes=0, missed_samples=0, samples=[], peak={})
    # Use the same repeatable synthetic scene in every mode. Simulate the cost of
    # persisting new frames. This is zlib, not a measurement of the JPEG encoder.
    scene = bytes(range(256)) * 2025
    frame_ms = array("f")
    with tempfile.TemporaryDirectory(dir=out) as short:
        temp = Path(short)
        if shutil.disk_usage(temp).free < args.reserve_mib * MIB + args.mib * MIB * 4:
            raise RuntimeError("insufficient spare storage for this workload")
        proc = monitor = None
        # Write the same synthetic status on both legs to isolate the viewer's cost.
        def heartbeat(elapsed):
            return write(temp / "live.json", dict(schema="sledgehammer.live/1", ms=int(1000 * elapsed),
                  updated=int(time.time()), limit_s=seconds, foreground=True,
                  pictures=data["screen_samples"], screens_only=not native,
                  offload=mode in ("offloaded", "compact"), feed="saved", warmup=6,
                  memory=dict(looks=int(elapsed * sweeps / seconds) if native else 0)))

        if args.viewer:
            write(temp / "status.json", dict(status="recording"))
            heartbeat(0)
        start_cpu = time.process_time()
        begin = previous = time.perf_counter()
        screen = poll = tick = late = 0
        try:
            if viewer:
                monitor = subprocess.Popen([args.viewer, temp, "--offscreen"], stdout=subprocess.PIPE,
                                           stdin=subprocess.DEVNULL)
            if native:
                proc = subprocess.Popen(command, stdout=subprocess.PIPE, stdin=subprocess.DEVNULL,
                                        env=dict(os.environ, TEMP=short, TMP=short, TMPDIR=short))
            while True:
                now = time.perf_counter()
                elapsed = now - begin
                if elapsed >= seconds:
                    break
                if tick:
                    frame_ms.append((now - previous) * 1000)
                previous = now
                tick += 1
                due = int(elapsed * 60) + 1
                if due > tick:
                    data["missed_ticks"] += due - tick
                    tick = due
                data["frames"] += 1
                if elapsed >= screen * 3 and mode != "baseline":
                    data["missed_samples"] += max(0, int(elapsed // 3) - screen)
                    screen = int(elapsed // 3) + 1
                    payload = zlib.compress(scene + screen.to_bytes(4, "little"), level=1)
                    (temp / f"frame-{screen}").write_bytes(payload)
                    data["screen_bytes"] += len(payload)
                    data["screen_samples"] += 1
                if elapsed >= poll:
                    poll = int(elapsed) + 1
                    if proc and proc.poll() not in (None, 0):
                        raise RuntimeError(f"recorder example failed with exit code {proc.returncode}")
                    if args.viewer:
                        # A busy reader must not abort the recording on one lost
                        # update. Keep the old page intact and count any gap.
                        try:
                            data["heartbeat_retries"] += heartbeat(elapsed)
                            late = 0
                        except PermissionError:
                            late += 1
                            data["missed_heartbeats"] += 1
                            data["longest_update_gap"] = max(late, data["longest_update_gap"])
                            print(f"{mode} at {poll - 1}s, status write missed ({late} in a row)", flush=True)
                            # The viewer itself stops at 15 seconds without a
                            # heartbeat. Its process and paint count are checked below.
                            if late >= 15:
                                raise
                    usage = {**memory(None), **system_memory()}
                    if monitor:
                        if monitor.poll() is not None:
                            raise RuntimeError("offscreen monitor ended prematurely")
                        usage.update({"monitor_" + k: v for k, v in memory(monitor).items()})
                    if proc:
                        usage.update({"recorder_" + k: v for k, v in memory(proc).items()})
                    for name, amount in usage.items():
                        data["peak"][name] = max(data["peak"].get(name, 0), amount)
                    if usage.get("recorder_private", 0) > args.cap_mib * MIB:
                        raise RuntimeError("recorder private memory exceeded the configured limit")
                    if shutil.disk_usage(temp).free < args.reserve_mib * MIB:
                        raise RuntimeError("free disk space fell below the configured reserve")
                    if poll % 60 == 1:
                        data["samples"].append(dict(second=poll - 1, **usage))
                        write(out / "progress.json", dict(mode=mode, monitor=data["monitor"], elapsed_s=int(elapsed),
                                                            duration_s=seconds, frames=data["frames"]))
                time.sleep(max(0, begin + tick / 60 - time.perf_counter()))
            if monitor:
                write(temp / "status.json", dict(status="finished"))
                paints, _ = monitor.communicate(timeout=10)
                if monitor.returncode or not paints.strip().isdigit() or int(paints) < 1:
                    raise RuntimeError("failed to draw the offscreen monitor")
                data["monitor_paints"] = int(paints)
                data["monitor_cpu_ms"] = cpu_ms(monitor)
            if proc:
                text, _ = proc.communicate(timeout=120)
                if proc.returncode:
                    raise RuntimeError(f"recording_budget exited with {proc.returncode}")
                result = json.loads(text)
                if (result.get("period_ms") != period or result["profile"] != mode
                        or result["sweeps"] != sweeps or result["replay_page_bytes"] != args.mib * MIB
                        or result["page_bytes_disk"] != (args.mib // 2 if mode != "resident" else 0) * MIB
                        or result["left_out_bytes"] or result["dropped"] or not result.get("trace_sha256")):
                    raise RuntimeError("check the recording_budget build or offload status")
                data["recorder"] = result
                data["recorder_cpu_ms"] = cpu_ms(proc)
        finally:
            for worker in (proc, monitor):
                if worker:
                    if worker.poll() is None:
                        worker.kill()
                        worker.wait()
                    worker.stdout.close()
    kept = data["screen_bytes"] + data.get("recorder", {}).get("trace_bytes", 0)
    data["growth_bytes_per_hour"] = round(3600 * kept / seconds)
    data["scheduler_cpu_ms"] = round(1000 * (time.process_time() - start_cpu), 3)
    data.update(p95_ms=quantile(frame_ms, .95), p99_ms=quantile(frame_ms, .99),
                elapsed_s=round(time.perf_counter() - begin, 3))
    return data


def summarize(results, seconds):
    paired = [r for r in results if r["duration_s"] == seconds]
    hashes = {r["recorder"]["trace_sha256"] for r in paired if "recorder" in r}
    if len(hashes) != 1:
        raise RuntimeError("recorded change logs differ across profiles")
    baselines = {r["monitor"]: r["p95_ms"] for r in paired if r["mode"] == "baseline"}
    if not all(r["p95_ms"] and r["p95_ms"] > 0 for r in paired):
        raise ValueError("missing scheduler intervals")
    return [dict(mode=row["mode"], monitor=row["monitor"],
                 scheduler_p95_change_pct=round(100 * (row["p95_ms"] / baselines[row["monitor"]] - 1), 2),
                 missed_samples=row["missed_samples"]) for row in paired]


def rotated(viewer):
    """Every mode occupies every position once. Pair the two viewer states consecutively."""
    for cycle in range(len(PROFILES)):
        for offset in (0, 1, -1, 2, -2):
            index = (cycle + offset) % len(PROFILES)
            first = bool((cycle + index) % 2)
            for enabled in ((first, not first) if viewer else (False,)):
                yield PROFILES[index], enabled


def repeated_table(report):
    """Compare medians of paired differences, retaining the spread and raw observations."""
    rows = report["runs"]
    viewer = bool(report.get("viewer_sha256"))
    order = [(m, "offscreen" if on else "off") for m, on in rotated(viewer)]
    if ([(r["mode"], r["monitor"]) for r in rows] != order
            or len({(r["duration_s"], r["fields_mib"]) for r in rows}) != 1):
        raise ValueError("incomplete rotation")
    size = len(PROFILES) * (2 if viewer else 1)
    summarize(rows, rows[0]["duration_s"])
    groups = []
    for pos in range(0, len(rows), size):
        trial = rows[pos:pos+size]
        groups.append({(r["mode"], r["monitor"]): r for r in trial})

    def middle(numbers):
        return "unknown" if None in numbers else f"{median(numbers):.2f}"

    def changes(values, reference):
        delta = [100 * (r["p95_ms"] / b["p95_ms"] - 1) for r, b in zip(values, reference, strict=True)]
        return f"{median(delta):+.2f}% ({min(delta):+.2f} to {max(delta):+.2f})"

    lines = ["# Rotated recording costs", "",
             f"Each workload ran {len(groups)} times for {rows[0]['duration_s']} seconds per run. "
             "Each percentage is the median of the five within-round changes. Parentheses show the minimum and maximum "
             "percentage changes. The scheduler is synthetic. Audio and game frame times remain unmeasured.", "",
             "All recorder profiles restored every page and produced identical change logs. "
             "The missed counts cover all rounds. Other measurements are medians.", "",
             "| Mode | Viewer | p95 ms | p99 ms | Capture vs baseline | Viewer vs off | Peak recorder MiB | CPU ms | Missed ticks | Missed pictures |",
             "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for name in PROFILES:
        for monitor in (["off", "offscreen"] if viewer else ["off"]):
            values = [g[name, monitor] for g in groups]
            capture = changes(values, [g["baseline", monitor] for g in groups])
            view = changes(values, [g[name, "off"] for g in groups]) if monitor != "off" else "-"
            ram = middle([r["peak"]["recorder_private"] / MIB if "recorder_private" in r["peak"] else None
                          for r in values]) if "recorder" in values[0] else "-"
            cpu = middle([r.get("recorder_cpu_ms") for r in values]) if "recorder" in values[0] else "-"
            lines.append(f'| {name} | {monitor} | {middle([r["p95_ms"] for r in values])} | '
                         f'{middle([r["p99_ms"] for r in values])} | {capture} | {view} | {ram} | {cpu} | '
                         f'{sum(r["missed_ticks"] for r in values)} | {sum(r["missed_samples"] for r in values)} |')
    return "\n".join(lines) + "\n"


def validate_runs(runs):
    for row in runs:
        if (row.get("audio") != "disabled" or row.get("audio_gaps") is not None
                or row["monitor"] == "offscreen" and row["monitor_paints"] < 1):
            raise ValueError("unexpected audio or viewer evidence")
        if row["mode"] in ("baseline", "screens"):
            if "recorder" in row:
                raise ValueError("unexpected recorder in control")
            continue
        result = row["recorder"]
        if (result["profile"] != row["mode"] or result["replay_page_bytes"] != row["fields_mib"] * MIB
                or not result["trace_sha256"] or result["dropped"] or result["left_out_bytes"]):
            raise ValueError("incomplete recorder evidence")


def table(report):
    """Recheck comparisons and isolate the viewer cost from each same-viewer baseline."""
    if report.get("schema") != "sledgehammer.synthetic-soak/2" or report.get("status") != "complete":
        raise ValueError("a completed version 2 cost report is required")
    validate_runs(report["runs"])
    if report.get("rotated"):
        return repeated_table(report)
    monitors = ["off", "offscreen"] if report.get("viewer_sha256") else ["off"]
    runs = report["runs"]
    count = len(monitors) * len(PROFILES)
    pairs = runs[:count]
    keyed = {(r["monitor"], r["mode"]): r for r in pairs}
    if (set(keyed) != {(m, p) for m in monitors for p in PROFILES}
            or len({(r["duration_s"], r["fields_mib"]) for r in pairs}) != 1
            or len(runs) > count + 1
            or any(r["mode"] != "offloaded" or r["monitor"] != "off" for r in runs[count:])):
        raise ValueError("missing or unmatched comparison")
    summarize(pairs, pairs[0]["duration_s"])

    def number(value, divisor=1):
        return "unknown" if value is None else f"{value / divisor:.2f}"

    def relative(row, other):
        if not row["p95_ms"] or not other["p95_ms"]:
            return "unknown"
        return f'{100 * (row["p95_ms"] / other["p95_ms"] - 1):+.2f}%'

    lines = ["# Synthetic recording costs", "",
             "Intervals measure the 60 Hz scheduler. A game frame-time comparison still requires matched play. "
             "Audio was disabled. Audio gaps are unknown.", "",
             "The capture delta compares each row with its own monitor baseline. "
             "The viewer delta compares the same workload with the viewer off. "
             "Change logs matched across the paired runs. All recorder runs restored every page.", "",
             "| Mode | Viewer | Seconds | p95 ms | p99 ms | Capture delta | Viewer delta | Missed ticks | Pictures | Missed pictures |",
             "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for index, row in enumerate(runs):
        mode, monitor = row["mode"], row["monitor"]
        capture = relative(row, keyed[monitor, "baseline"]) if index < count else "-"
        viewer = relative(row, keyed["off", mode]) if monitor != "off" else "-"
        lines.append(f'| {mode} | {monitor} | {row["duration_s"]} | {row["p95_ms"]} | {row["p99_ms"]} | '
                     f'{capture} | {viewer} | {row["missed_ticks"]} | {row["screen_samples"]} | {row["missed_samples"]} |')
    lines += ["", "## Resource use", "",
              "Peaks use one-second samples. Typical recorder memory is the median of minute samples after the first minute. "
              "Growth covers pictures and the change log. "
              "The temporary page cache and replacement checkpoints need additional free space.", "",
              "| Mode | Viewer | Seconds | Recorder peak MiB | Typical MiB | Viewer peak MiB | System commit GiB | Growth MiB/h | Recorder CPU s | Viewer CPU s | Paints |",
              "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for row in runs:
        peak = row["peak"]
        ram = number(peak.get("recorder_private"), MIB) if "recorder" in row else "-"
        steady = [s["recorder_private"] for s in row.get("samples", [])
                  if s["second"] >= 60 and "recorder_private" in s]
        typical = number(median(steady), MIB) if steady else "-"
        viewer = number(peak.get("monitor_private"), MIB) if row["monitor"] != "off" else "-"
        cpu = number(row.get("recorder_cpu_ms"), 1000) if "recorder" in row else "-"
        view_cpu = number(row.get("monitor_cpu_ms"), 1000) if row["monitor"] != "off" else "-"
        lines.append(f'| {row["mode"]} | {row["monitor"]} | {row["duration_s"]} | {ram} | {typical} | {viewer} | '
                     f'{number(peak.get("system_commit"), 1024 * MIB)} | {number(row["growth_bytes_per_hour"], MIB)} | '
                     f'{cpu} | {view_cpu} | {row["monitor_paints"]} |')
    lines += ["", "## Replay and recovery", "",
              "| Mode | Viewer | Sweeps | Changes | Pages in RAM MiB | Scratch MiB | Sweep p95 ms | Gap p95 ms | Max gap ms | Longest save ms |",
              "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for row in runs:
        if result := row.get("recorder"):
            longest = max([*result["checkpoints_ms"], result["save_ms"]])
            lines.append(f'| {row["mode"]} | {row["monitor"]} | {result["sweeps"]} | {result["changes"]} | '
                         f'{number(result["page_bytes_ram"], MIB)} | {number(result["page_bytes_disk"], MIB)} | '
                         f'{number(result["p95_sweep_us"], 1000)} | {number(result["p95_gap_us"], 1000)} | '
                         f'{result["max_gap_ms"]} | {longest} |')
    return "\n".join(lines) + "\n"


def recover(earlier, report, plan, args):
    """Only completed legs are reusable. Keep the interrupted report intact."""
    old = json.loads(earlier.read_bytes(), object_pairs_hook=unique)
    rows = old["runs"]
    if (old.get("status") != "interrupted" or old.get("rotated", False) != args.rotate
            or len(rows) > len(plan) or old.get("plan", report["plan"]) != report["plan"]
            or any(old.get(k) != report[k] for k in ("schema", "recorder_sha256", "viewer_sha256", "limits"))):
        raise ValueError("different or active experiment")
    validate_runs(rows)
    for row, (mode, seconds, viewer) in zip(rows, plan):
        sweeps = max(1, math.ceil(seconds / args.every))
        if ((row["mode"], row["duration_s"], row["monitor"], row["fields_mib"])
                != (mode, seconds, "offscreen" if viewer else "off", args.mib)
                or "recorder" in row and (row["recorder"]["sweeps"] != sweeps
                    or row["recorder"]["period_ms"] != round(seconds * 1000 / sweeps))):
            raise ValueError("different comparison settings")
    report["runs"].extend(rows)
    report["resumed"] = dict(source_sha256=fingerprint(earlier), completed=len(rows), reason=old.get("reason"))


def run(args):
    if (not 2 <= args.short <= 3600 or not 0 <= args.long <= 86400
            or not 1 <= args.every <= 60 or args.long > args.every * 10000
            or not 2 <= args.mib <= 1024 or not args.mib < args.cap_mib or args.reserve_mib < 64
            or args.rotate and args.long):
        raise ValueError("check durations, per-sweep interval and RAM/disk budgets")
    if not args.tool.is_file():
        raise FileNotFoundError("cargo build --release --locked -p sledgehammer-discover --example recording_budget")
    if args.viewer and not args.viewer.is_file():
        raise FileNotFoundError("build the optional monitor before measuring its cost")
    home = ROOT / ".sledgehammer-local"
    home.mkdir(exist_ok=True)
    folder = Path(tempfile.mkdtemp(dir=home, prefix="soak-"))
    print(folder, flush=True)
    results = []
    report = dict(schema="sledgehammer.synthetic-soak/2", status="running", runs=results, rotated=args.rotate,
                  recorder_sha256=fingerprint(args.tool), viewer_sha256=fingerprint(args.viewer) if args.viewer else None,
                  limits=dict(recorder_private_mib=args.cap_mib, reserve_mib=args.reserve_mib))
    try:
        plan = [(name, args.short, False) for name in PROFILES]
        if args.viewer:
            plan.extend((name, args.short, True) for name in reversed(PROFILES))
        if args.rotate:
            plan = [(name, args.short, enabled) for name, enabled in rotated(bool(args.viewer))]
        if args.long:
            plan.append(("offloaded", args.long, False))
        report["plan"] = dict(short=args.short, long=args.long, every=args.every, mib=args.mib)
        if args.resume:
            recover(args.resume, report, plan, args)
            print(f"Checked {len(results)} completed runs. The previous report is unchanged.", flush=True)
        write(folder / "cost.json", report)
        for n, (mode, secs, viewer) in enumerate(plan, 1):
            if n <= len(results):
                continue
            print(f"{n}/{len(plan)} {mode} for {secs} seconds, offscreen viewer {viewer}", flush=True)
            row = sample(mode, secs, folder, args, viewer=viewer)
            results.append(row)
            write(folder / "cost.json", report)
        width = len(PROFILES) * (2 if args.viewer else 1)
        report["comparison"] = [dict(row, round=cycle+1)
                                for cycle in range(len(PROFILES) if args.rotate else 1)
                                for row in summarize(results[cycle*width:(cycle+1)*width], args.short)]
        if (fingerprint(args.tool) != report["recorder_sha256"]
                or args.viewer and fingerprint(args.viewer) != report["viewer_sha256"]):
            raise RuntimeError("a measured tool changed during the experiment")
        report["status"] = "complete"
        (folder / "cost.md").write_text(table(report), encoding="utf-8")
    except BaseException as error:
        report.update(status="interrupted", reason=type(error).__name__)
        raise
    finally:
        write(folder / "cost.json", report)
        write(folder / "progress.json", dict(status=report["status"], completed=len(results)))
    print(folder / "cost.json")
    print(folder / "cost.md")
    return folder


def parse(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--report", type=Path, help="print the tables from an existing cost.json without running a test")
    p.add_argument("--resume", type=Path, help="reuse completed legs from an interrupted cost.json in a new folder")
    p.add_argument("--tool", type=Path, default=TOOL)
    p.add_argument("--viewer", type=Path, help="repeat the comparison with the Blood monitor drawing to RAM")
    p.add_argument("--short", type=int, default=60, help="seconds per comparison profile")
    p.add_argument("--rotate", action="store_true", help="five balanced rounds of short comparisons only")
    p.add_argument("--long", type=int, help="seconds for the long offload run, default 7200 or zero with --rotate")
    p.add_argument("--every", type=int, default=10, help="target seconds per sweep")
    p.add_argument("--mib", type=int, default=64)
    p.add_argument("--cap-mib", type=int, default=384)
    p.add_argument("--reserve-mib", type=int, default=1024)
    args = p.parse_args(argv)
    if args.long is None:
        args.long = 0 if args.rotate else 7200
    return args


if __name__ == "__main__":
    args = parse()
    if args.report:
        print(table(json.loads(args.report.read_text(encoding="utf-8-sig"))), end="")
    else:
        run(args)
