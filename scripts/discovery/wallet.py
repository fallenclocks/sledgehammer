"""A three-launch offline shop challenge. The fixture scorer sees answers only after prediction."""
import argparse
from contextlib import redirect_stdout
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from bridge import fingerprint, invoke, powershell, read, write
from ledger import combine
from passive import PRIVATE, TOOLS, analyze
from timeline import entries, interpret, review


def setup(root, tools, version):
    root.mkdir()
    game = root / "install"
    base = int(subprocess.check_output([tools / "examples/hud_fixture.exe", game,
                                        "--install", str(version)], timeout=20))
    return game, base, fingerprint(game / "WalletFixture.exe")


def record(folder, tools, build, version, launch, *, layout=None, separate_health=False,
           vocabulary=("Gold", "HP"), shift=0, indirect=False):
    slots = layout or ([17, 32, 48, 54, 70, 86, 105] if version == 1 else [97, 31, 58, 69, 40, 26, 13])
    pictures, frames, rows, lines = [], [], [], []
    for i in range(15):
        # Isolated interventions in simulation. NPC selection changes, then the panel closes.
        gold = 460 + launch * 31 + (i // 2) * 7 + shift
        price = 125 + launch * 21 + ((i + 1) // 2) * 3 + shift // 3
        hp = 325 + launch * 15 - (i // 3) * 6 + shift // 2
        other = 208 - launch * 8 + ((i + 1) // 3) * 5 + (i // 5) * 19 + shift // 4
        limit = 650 + launch * 19
        money, vitality = vocabulary
        displayed = [f"Player {money} {gold}", f"Price {price}", f"Player {vitality} {hp}", f"Max HP {limit}"]
        if i < 12:
            displayed.append(f"NPC {vitality} {other}")
        if launch >= 3:
            displayed = displayed[2:] + displayed[:2]
        lines.append([*displayed, "Buy"])
        row = [0] * 128
        wealth = gold if launch != 4 else 897 + i
        mirror = gold if launch in (1, 4) else 725 + i
        # A second control lets a display copy diverge after discovery. The
        # fourth launch switches the true location, invalidating the old route.
        health = 873 + i if separate_health and launch == 4 else hp
        duplicate = 672 + i if separate_health and launch in (2, 3) else hp
        for slot, value in zip(slots, (wealth, price, health, duplicate, other, limit, mirror), strict=True):
            row[slot] = value
        rows.append(row)
        name = f"frames/{i}.jpg"
        frames.append(dict(path=str(folder / name), lines=lines[-1]))
        pictures.append(dict(type="frame", captured_ms=i * 1000 + 500, file=name,
                             game_window=True, session=f"shop-{launch}", written_ms=i * 1000 + 600, keep="rolling"))
    payload = dict(build=build, start=launch, rows=rows, installed=True)
    if indirect:
        payload["indirect"] = True
    invoke([tools / "examples/hud_fixture.exe", folder], payload)
    (folder / "frames").mkdir()
    invoke(powershell("render.ps1"), dict(frames=frames, font="Calibri" if launch >= 3 else "Arial",
                                         x=91 if launch >= 3 else 25))
    (folder / "visual.jsonl").write_text("".join(json.dumps(x) + "\n" for x in pictures), encoding="utf-8")

    def exact(items):
        for t, path in items:
            tokens = [dict(text=line, x=170, y=50 + j * 150) for j, line in enumerate(lines[t // 1000])]
            yield t, path, [tokens, tokens]
    return exact, slots


def trial(root, tools, want, version, *, ocr=True):
    game, base, build = setup(root, tools, version)
    discover = tools / "sledgehammer-discover.exe"
    groups = {}
    for mode in (["control", "ocr"] if ocr else ["control"]):
        home = root / mode
        home.mkdir()
        reports, measurements = [], []
        for launch in range(1, 5):
            print(mode, launch, flush=True)
            folder = home / str(launch)
            exact, slots = record(folder, tools, build, version, launch)
            before = time.perf_counter()
            metric = dict(launch=launch)
            with redirect_stdout(sys.stderr):
                analyze(discover, folder, True, reports[0].parent / "learned.json" if reports else None,
                        scanner=None if mode == "ocr" else exact, metrics=metric)
            cold = time.perf_counter() - before
            out = folder / "review"
            reports.append(out)
            expected = [(t, interpret(tokens)[1]) for t, _, tokens in exact(
                (i * 1000 + 500, None) for i in range(15))]
            got = [(r["t_ms"], r["values"]) for r in entries(out / "timeline.jsonl")]
            correct = sum(v == readings.get(k) for (t, readings), (u, real) in zip(got, expected, strict=True)
                          for k, v in real.items() if t == u)
            metric.update(cold_with_analysis_s=round(cold, 3), correct=correct,
                          expected=sum(len(v) for _, v in expected), emitted=sum(len(v) for _, v in got))
            if mode == "ocr" and launch == 1:
                before = time.perf_counter()
                stats = review(folder, folder / "repeated")
                metric.update(warm_review_s=round(time.perf_counter() - before, 3), reused=stats["reused_frames"])
                for name in ("timeline.jsonl", "notes.jsonl", "sources.json"):
                    if fingerprint(out / name) != fingerprint(folder / "repeated" / name):
                        raise RuntimeError("resumed output differs")
            measurements.append(metric)
            snapshot, _, _ = combine(reports, want, build, home / f"after-{launch}")
            if launch == 1:
                write(home / "frozen.json", dict(build=build, candidates=read(folder / "learned.json")["values"]))
            if launch == 3:
                decisions = snapshot["decisions"]
                repeated, _, added = combine([*reversed(reports), *reports], want, build, home / "after-3")
                if added or decisions != repeated["decisions"]:
                    raise RuntimeError("duplicates altered the evidence")
                snapshot, _, _ = combine(reports, want, build, home / "after-3")
                judged = [d for d in decisions if d["eligible"]]
                right = len(judged) == 1 and judged[0]["role"] == "player.gold" and (
                    read(folder / "learned.json")["values"][judged[0]["label"]]["spots"][0].get("global")
                    == base + slots[0] * 4)
                groups[mode] = dict(decisions=decisions, measurements=measurements, correct_wallet=right,
                                    false_accepts=len(judged)-int(right), build=build)
            if launch == 4:
                groups[mode]["withdrawn"] = not any(d["eligible"] for d in snapshot["decisions"])
    write(root / "score.json", groups)
    return groups


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--want", required=True, type=Path)
    p.add_argument("--tools", type=Path, default=TOOLS)
    p.add_argument("--version", type=int, choices=(1, 2), default=1)
    p.add_argument("--no-ocr", action="store_true")
    args = p.parse_args()
    PRIVATE.mkdir(exist_ok=True)
    root = Path(tempfile.mkdtemp(dir=PRIVATE, prefix="wallet-")) / "trial"
    print(root, flush=True)
    groups = trial(root, args.tools, args.want, args.version, ocr=not args.no_ocr)
    print(json.dumps(groups, indent=2))
    return int(not all(g["correct_wallet"] and not g["false_accepts"] and g["withdrawn"] for g in groups.values()))


if __name__ == "__main__":
    sys.exit(main())
