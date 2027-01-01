#!/usr/bin/env python3
"""The standing exam: from a game's folder to a draft address library, on games whose answers are known.

    exam.py key  --games <folder> --built <folder> --shelf <folder>     make the answer keys once
    exam.py run  --tool <sledgehammer-discover.exe> --want <wanted-ids.json> --shelf <folder> --out <folder>
    exam.py compare <old score.json> <new score.json>

Linux with Wine. See docs/EXAM.md.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
from pathlib import Path
import shutil
import subprocess
import sys
import time

import key as keys
import score
from live import Desk, Running, put_save

HERE = Path(__file__).resolve().parent
RULES = 2  # Raise it whenever the operator or the scoring changes. Old scores then stop comparing.
STEP = 420  # Seconds for one call of the tool.


def load_games(folders):
    games = {}
    for folder in folders:
        for path in sorted(Path(folder).glob("*.json")):
            game = json.loads(path.read_text())
            if game.get("schema") != "sledgehammer.exam-game/1":
                continue
            if game["id"] in games:
                raise SystemExit(f"two games are called {game['id']}")
            game["home"] = path.parent
            games[game["id"]] = game
    return list(games.values())


def write(path, what):
    path.write_text(json.dumps(what, indent=1, sort_keys=True) + "\n")


class Tool:
    """Calls `library` the way its guide tells, and keeps the time."""

    def __init__(self, args, game, desk, work, log):
        self.args, self.game, self.desk, self.work, self.log = args, game, desk, work, log
        self.seconds, self.calls, self.problems = 0.0, 0, []
        self.matches, self.asks = {}, []
        self.folder = args.shelf / "games" / game["id"]

    @staticmethod
    def windows(path):
        return "Z:" + str(Path(path).resolve()).replace("/", "\\")

    def run(self, *more):
        command = ["wine", str(self.args.tool), "library", self.windows(self.folder), "--want",
                   self.windows(self.args.want), "--work", self.windows(self.work), "--exe",
                   self.windows(self.folder / self.game["exe"]), "--json", *more]
        self.calls += 1
        start = time.time()
        try:
            done = subprocess.run(command, env=self.desk.env, capture_output=True, timeout=STEP,
                                  check=False)
            out, err, code = done.stdout, done.stderr, done.returncode
        except subprocess.TimeoutExpired as late:
            out, err, code = b"", late.stderr or b"", "timeout"
        self.seconds += time.time() - start
        with open(self.log, "ab") as log:
            log.write(f"\n== {' '.join(more)} -> {code}, {time.time() - start:.0f} s\n".encode() + err + out)
        if code != 0:
            why = err.decode(errors="replace").strip().splitlines()
            self.problems.append(f"{' '.join(more) or 'names at the menu'}: {why[-1] if why else code}")
            return None
        said = json.loads(out)
        self.asks = said["next"].get("about", [])
        return said

    def read(self, name):
        path = self.work / name
        return json.loads(path.read_text(encoding="utf-8-sig")) if path.exists() else None


def decide(tool, wanted):
    """The operator. It takes only what the tool itself settles, by the same rules for every game.

    A person or a model could do better by thinking. This measures the tool, and it always decides
    the same way. It never sees the key.
    """
    state, candidates, answers = (tool.read(n) for n in ("state.json", "candidates.json", "answers.json"))
    if not (state and candidates and answers):
        return
    # `unique_match` of the tool: one field that changed with the screen, and held. It may be written
    # in several ways: as a member of a kind of thing, or as a full way from a global.
    settled = {n: v["places"] for n, v in state.get("numbers", {}).items()
               if n in wanted["values"] and n not in answers["values"] and tool.matches.get(n)}
    leads = [[thing for thing, _ in spots[0].get("from", [])] for spots in settled.values() if "kind" in spots[0]]
    player = answers["things"].get("player")
    if len(leads) > 1 and not player:
        # What leads to every number of the player, the nearest first. One number alone would only
        # give the thing that holds it, such as a purse.
        common = [k for k in leads[0] if all(k in other for other in leads)]
        if common:
            player = answers["things"]["player"] = dict(kind=common[0], why="leads to the numbers on the screen")
    if len(settled) > 1 and not player:
        # The same where the map has no kind for it: one thing behind a global that holds them all.
        held = [{(s["global"], tuple(s["steps"])) for s in spots if "steps" in s} for spots in settled.values()]
        common = sorted(set.intersection(*held), key=lambda way: (len(way[1]), way))
        if common:
            player = answers["things"]["player"] = dict(
                {"global": f"{common[0][0]:#x}"}, steps=list(common[0][1]), why="holds the numbers on the screen")
    for name, spots in settled.items():
        # A member needs the player to start from. Without one, the full way says it all.
        spot = spots[0] if player else next((s for s in spots if "global" in s), spots[0])
        answer = {k: spot[k] for k in ("kind", "offset", "type", "divide", "minutes_behind", "steps") if k in spot}
        if "global" in spot:
            answer["global"] = f"{spot['global']:#x}"
            if "steps" not in spot:
                answer.pop("offset", None)
        answers["values"][name] = dict(answer, why="the only place that changed with the screen")
    for name, found in candidates["functions"].items():
        # Only a name that says exactly this, and only when no other says it as well.
        best = [c for c in found if c["score"] == found[0]["score"]]
        # An answer stands until the tool itself asks for it again.
        open_ = name not in answers["functions"] or name in tool.asks
        if len(best) == 1 and best[0]["score"] >= 35 and open_:
            answers["functions"][name] = dict(rva=best[0]["rva"], why=best[0].get("from", "its own name says so"))
    write(tool.work / "answers.json", answers)


class Player:
    """Plays: starts the game, loads the exam's save and reads the screen's numbers."""

    def __init__(self, game, key, tool, desk, folder):
        self.game, self.key, self.tool, self.desk, self.folder = game, key, tool, desk, folder
        self.turn, self.running, self.held = 0, None, False

    def start(self, how):
        self.stop()
        self.held = False
        game, spec = self.game, self.game[how]
        if "save" in game:
            target = (self.tool.folder / game["save"]["in_game"] if "in_game" in game["save"]
                      else self.desk.appdata() / game["save"]["to"])
            put_save(game["home"] / "saves" / game["save"]["from"], target, game["save"].get("clean"))
        self.running = Running(self.desk, self.tool.folder, game["exe"], spec.get("args", []),
                               self.folder / "game.log")
        time.sleep(spec.get("wait", 5))
        for step in spec.get("do", []):
            if "keys" in step:
                self.desk.keys(*step["keys"], window=game.get("window"))
            elif "file" in step:
                (self.tool.folder / step["file"]).touch()
            elif "click" in step:
                self.desk.click(*step["click"])
            time.sleep(step.get("wait", 1))
        self.desk.picture(self.folder / f"{how}.png")
        if not self.running.alive():
            raise RuntimeError(f"the game ended by itself ({how})")
        if how == "load":
            for name, play in game["play"].items():
                number = self.value(name)  # Fails when no save is loaded.
                if "loaded" in play and abs(number - play["loaded"]) > 0.5:
                    raise RuntimeError(f"the save has {number} for {name}, not {play['loaded']}")

    def value(self, name):
        spec = self.key["values"][name]
        return self.running.number(self.running.follow(spec["at"][0]), spec["type"]) / spec["divide"]

    def change(self):
        """Lets each number be another, as playing would. Some games stand still while they are read."""
        window = self.game.get("window")
        if self.held:
            self.desk.keys(*self.game["hold"], window=window)
        for name, play in self.game["play"].items():
            number = play["set"][self.turn % len(play["set"])]
            value = self.key["values"][name]
            place = self.key["write"].get(name) or dict(at=value["at"][0], type=value["type"])
            self.running.write(self.running.follow(place["at"]), place["type"], round(number * value["divide"]))
        self.turn += 1
        if "after" in self.game:
            self.desk.keys(*self.game["after"], window=window)
        time.sleep(1)
        if "hold" in self.game:
            self.desk.keys(*self.game["hold"], window=window)
            self.held = True
            time.sleep(0.5)

    def show(self):
        self.change()
        shown = []
        for name in self.game["play"]:
            number = self.value(name)
            cents = self.key["values"][name]["divide"] == 100
            shown += ["--shown", f"{name}={number:.2f}" if cents else f"{name}={int(number)}"]
        said = self.tool.run("--loaded", "--copy", "pause", *shown)
        if said:
            self.tool.matches = {n: m["unique_match"] for n, m in said["screen_matches"].items()}
        return said

    def stop(self):
        if self.running:
            self.running.stop()
            self.running = None


def sit(args, game, number):
    """One game, from its folder to the scored table."""
    folder = args.out / "games" / game["id"]
    folder.mkdir(parents=True)
    result = dict(id=game["id"], set=game["set"], stages={})
    desk = player = None
    began = time.time()
    try:
        key = json.loads((args.shelf / "keys" / f"{game['id']}.json").read_text())
        exe = args.shelf / "games" / game["id"] / game["exe"]
        if keys.sha256(exe) != key["build"]:
            raise RuntimeError("the key is of another build")
        desk = Desk(number, args.shelf / "wine" / str(number))
        tool = Tool(args, game, desk, folder / "work", folder / "tool.log")
        player = Player(game, key, tool, desk, folder)
        wanted = args.wanted
        ledger = {}

        def grade(stage):
            """Keeps what the tool has now. The judge looks at all of it later, in a fresh start."""
            files = {n: tool.read(n) for n in ("ids.json", "candidates.json", "systems.json", "state.json")}
            ledger[stage] = dict(files, seconds=round(tool.seconds), calls=tool.calls)

        tool.run("--offline")
        decide(tool, wanted)
        tool.run("--offline")
        grade("files")
        player.start("menu")
        tool.run("--copy", "pause")
        decide(tool, wanted)
        grade("menu")
        player.start("load")
        tool.run("--loaded", "--copy", "pause")
        player.show()
        player.show()
        # The second start shows which ways hold.
        player.start("load")
        tool.run("--loaded", "--copy", "pause")
        player.show()
        player.show()
        decide(tool, wanted)
        tool.run("--loaded", "--copy", "pause")
        player.show()
        grade("play")
        # The judge: a start that the tool never sees.
        player.start("load")
        player.change()
        for stage, seen in ledger.items():
            table = seen["ids.json"] or dict(ids={}, builds={})
            claims = score.places(table, wanted)
            asked = [n for n in key["values"] if n not in score.REQUIRED]
            follow = player.running.follow
            required, more = score.judge(claims, key, follow), score.judge(claims, key, follow, asked)
            places = dict(score.ranks(seen["candidates.json"] or dict(functions={}), key),
                          **score.number_ranks(seen["state.json"] or {}, key, tool.read("world-1.json"), follow))
            # What is answered leaves the list of suggestions.
            places.update({n: 1 for n, r in {**required, **more}.items() if r == "right" and n in places})
            result["stages"][stage] = dict(
                required=required, more=more, ranks=places,
                systems=score.systems(seen["systems.json"] or dict(systems=[]), game["systems"]),
                seconds=seen["seconds"], calls=seen["calls"])
        result["problems"] = tool.problems
    except Exception as error:  # noqa: BLE001 - one broken game must not end the exam
        result["error"] = f"{type(error).__name__}: {error}"
    finally:
        if player:
            player.stop()
        if desk:
            desk.close()
    result["minutes"] = round((time.time() - began) / 60, 1)
    write(folder / "result.json", result)
    return result


def seal(result):
    """What may be told about a held-out game: that it was there, and whether it finished."""
    return dict(id="held-out", set=result["set"], minutes=result["minutes"], finished="error" not in result)


def places_of(shelf, game):
    """The key without the program's own hash, which another build of the same source changes."""
    key = json.loads((shelf / "keys" / f"{game['id']}.json").read_text())
    return {k: v for k, v in key.items() if k != "build"}


def run(args):
    args.shelf, args.out, args.tool, args.want = (p.resolve() for p in (args.shelf, args.out, args.tool, args.want))
    args.wanted = json.loads(args.want.read_text())
    games = [g for g in load_games(args.games) if args.set in ("all", g["set"])]
    if args.only:
        games = [g for g in games if g["id"] in args.only]
        if any(g["set"] == "held-out" for g in games) and not args.open:
            raise SystemExit("a held-out game never sits alone, because that would tell its result")
    if not games:
        raise SystemExit("no games")
    args.out.mkdir(parents=True)
    with ThreadPoolExecutor(args.jobs) as pool:
        results = list(pool.map(lambda x: sit(args, x[1], 90 + x[0]), enumerate(games)))
    sets = {s: score.total([r for r in results if r["set"] == s]) for s in sorted({g["set"] for g in games})}
    exam = keys.hashlib.sha256(json.dumps([RULES, sorted(
        (g["id"], keys.sha256(g["home"] / f"{g['id']}.json"), places_of(args.shelf, g)) for g in games)]
    ).encode()).hexdigest()
    shown = [r if r["set"] != "held-out" or args.open else seal(r) for r in results]
    out = dict(schema=score.SCHEMA, exam=exam, rules=RULES, label=args.label, tool_sha256=keys.sha256(args.tool),
               wanted_sha256=keys.sha256(args.want), games=shown, sets=sets,
               failed=sum("error" in r for r in results),
               at=datetime.now(timezone.utc).isoformat(timespec="seconds"))
    write(args.out / "score.json", out)
    if any(r["set"] == "held-out" for r in results):
        homes = {g["home"] for g in games if g["set"] == "held-out"}
        for home in homes:
            with open(home / "ledger.jsonl", "a") as ledger:
                ledger.write(json.dumps(dict(at=out["at"], label=args.label, exam=exam, opened=args.open,
                                             totals=sets["held-out"], failed=out["failed"])) + "\n")
        if not args.open:
            for r in results:
                if r["set"] == "held-out":
                    shutil.rmtree(args.out / "games" / r["id"])
    show(out)
    return 1 if out["failed"] else 0


def show(out):
    for name, stages in out["sets"].items():
        count = sum(g["set"] == name for g in out["games"])
        print(f"\n{name}: {count} games")
        for stage, t in stages.items():
            r, s, near = t["required"], t["systems"], t["ranks"]
            there = sum(r.values()) - r["not_in_game"]
            print(f"  {stage:6} required addresses: {r['right']} of {there} right, {r['wrong']} wrong, "
                  f"{r['incomplete']} incomplete, {r['missed']} missed | right one first {near['first']}, "
                  f"in the first five {near['five']} | systems: {s.get('named', 0)} of {s.get('expected', 0)} "
                  f"named, {s.get('hint', 0)} hints, {s.get('missed', 0)} missed, {s.get('not_on_list', 0)} "
                  "named that are not on our list")
    for g in out["games"]:
        if "error" in g:
            print(f"  {g['id']} did not finish: {g['error']}")
        elif g.get("finished") is False:
            print("  a held-out game did not finish")
    print()


def make_keys(args):
    (args.shelf / "keys").mkdir(parents=True, exist_ok=True)
    for game in load_games(args.games):
        if args.only and game["id"] not in args.only:
            continue
        made = keys.make(game, args.built / f"{game['id']}.exe", args.shelf / "games" / game["id"] / game["exe"])
        write(args.shelf / "keys" / f"{game['id']}.json", made)
        print(f"{game['id']}: {len(made['values'])} values, {sum(map(len, made['functions'].values()))} functions")
    return 0


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parts = parser.add_subparsers(dest="part", required=True)
    for name in ("key", "run"):
        part = parts.add_parser(name)
        part.add_argument("--games", type=Path, action="append", default=[HERE / "games"],
                          help="another folder of games, such as the held-out ones (repeatable)")
        part.add_argument("--shelf", type=Path, required=True, help="the built games, their keys and Wine")
        part.add_argument("--only", action="append", help="this game only (repeatable)")
        if name == "key":
            part.add_argument("--built", type=Path, required=True, help="<id>.exe with debug information")
            continue
        part.add_argument("--tool", type=Path, required=True)
        part.add_argument("--want", type=Path, required=True)
        part.add_argument("--out", type=Path, required=True, help="a new folder")
        part.add_argument("--set", choices=["practice", "held-out", "all"], default="practice")
        part.add_argument("--label", default="", help="such as the commit that is examined")
        part.add_argument("--jobs", type=int, default=2)
        part.add_argument("--open", action="store_true",
                          help="show held-out details. The game is burnt after that: move it to practice")
    part = parts.add_parser("compare")
    part.add_argument("old", type=Path)
    part.add_argument("new", type=Path)
    args = parser.parse_args(argv)
    if args.part == "key":
        return make_keys(args)
    if args.part == "run":
        return run(args)
    lines, worse = score.compare(*(json.loads(p.read_text()) for p in (args.old, args.new)))
    print("\n".join(lines))
    print(f"\nWorse: {', '.join(worse)}" if worse else "\nNothing got worse.")
    return 1 if worse else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
