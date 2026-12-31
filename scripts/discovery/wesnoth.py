"""Offline engine rehearsal. The detector receives permuted numbers and intervention names only.

Uses Wesnoth's own scenario test interface, no process reader, UI automation or network.
Copy just this script and wesnoth-protocol.json to a Linux host with the core game installed.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import random
import re
import shutil
import subprocess
import tempfile

PROTOCOL = Path(__file__).with_name("wesnoth-protocol.json")
SIGNALS = {"side.treasury": "wesnoth.sides[1].gold", "first.health": "a.hitpoints",
           "second.health": "b.hitpoints", "selected_health": "selected.hitpoints",
           "second_treasury": "wesnoth.sides[2].gold", "maximum_health": "a.max_hitpoints",
           "recruit_price": 'wesnoth.unit_types["Spearman"].cost', "unit_count": "count"}
HEADER = "SHOWNER"


def save(path, value):
    with path.open("x", encoding="utf-8") as stream:
        json.dump(value, stream, indent=2, sort_keys=True)


def fingerprint(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def infer(protocol, rows):
    """All channels use exactly the same test, with no preference for a location or magnitude."""
    roles = protocol["roles"]
    unknown = {role: None for role in roles}
    names = [row["event"] for row in rows]
    expected = ["initial", *roles.values(), *protocol["controls"]]
    if sorted(names) != sorted(expected) or names[0] != "initial":
        return unknown
    if any(len(r["values"]) != protocol["channels"] or
           any(type(v) is not int for v in r["values"]) for r in rows):
        return unknown
    choices = {}
    for role, action in roles.items():
        eligible = []
        for column in range(protocol["channels"]):
            diffs = [(n["event"], n["values"][column] - p["values"][column])
                     for p, n in zip(rows, rows[1:])]
            if all(delta < 0 if event == action else delta == 0 for event, delta in diffs):
                eligible.append(column)
        choices[role] = eligible[0] if len(eligible) == 1 else None
    return {k: v if list(choices.values()).count(v) == 1 else None for k, v in choices.items()}


def scenario(run, positions):
    """Engine-owned recruitment, two separate targets, one independent side and two view switches."""
    expressions = ", ".join(SIGNALS[k] for k in positions)

    def observe(name, selected):
        return f"""
        [lua]
            code=<<
                local find = wesnoth.units and wesnoth.units.find_on_map or wesnoth.get_units
                local a = find{{id="first"}}[1]
                local b = find{{id="second"}}[1]
                local count = #find{{side=1}}
                local selected = {selected}
                local values = {{{expressions}}}
                for i,v in ipairs(values) do values[i] = string.format("%d", v) end
                local line = "{HEADER}|{name}|" .. table.concat(values, ",")
                wesnoth.wml_actions.wml_message{{logger="warning",message=line}}
            >>
        [/lua]
"""
    actions = {
        "recruit": """
        [do_command]
            [recruit]
                type=Spearman
                x,y=3,2
                [from]
                    x,y=2,2
                [/from]
            [/recruit]
        [/do_command]
""",
        "other_side": """
        [gold]
            side=2
            amount=7
        [/gold]
"""}
    for who in ("first", "second"):
        actions["injure_" + who] = f"""
        [harm_unit]
            [filter]
                id={who}
            [/filter]
            amount={3 + run + int(who == 'second')}
            animate=no
            kill=no
            experience=no
        [/harm_unit]
"""
    events = ["initial", "focus_second", "recruit", "injure_first", "focus_first", "injure_second", "other_side"]
    if run % 2:
        events = ["initial", "injure_second", "focus_second", "other_side", "injure_first", "focus_first", "recruit"]
    sequence = ""
    focus = "a"
    for event in events:
        focus = {"focus_first": "a", "focus_second": "b"}.get(event, focus)
        sequence += actions.get(event, "") + observe(event, focus)
    source = f"""#ifdef TEST
[test]
    id=sledgehammer_owner
    name="Owner check"
    turns=2
    victory_when_enemies_defeated=no
    map_data="Gg, Gg, Gg, Gg, Gg, Gg, Gg, Gg
Gg, Gg, Gg, Gg, Gg, Gg, Gg, Gg
Gg, Gg, 1 Kh, Ch, Gg, Gg, Gg, Gg
Gg, Gg, Gg, Gg, Gg, Gg, Gg, Gg
Gg, Gg, Gg, Gg, Gg, Gg, Gg, Gg
Gg, Gg, Gg, Gg, Gg, 2 Kh, Gg, Gg
Gg, Gg, Gg, Gg, Gg, Gg, Gg, Gg
Gg, Gg, Gg, Gg, Gg, Gg, Gg, Gg"
    [side]
        side=1
        controller=human
        type=Lieutenant
        id=leader
        canrecruit=yes
        recruit=Spearman
        gold={173 + run * 23}
        [unit]
            type=Spearman
            id=first
            random_traits=no
            hitpoints={19+run}
            x,y=1,3
        [/unit]
        [unit]
            type=Spearman
            id=second
            random_traits=no
            hitpoints={29-run}
            x,y=2,4
        [/unit]
    [/side]
    [side]
        side=2
        controller=ai
        type=Orcish Grunt
        id=other
        canrecruit=yes
        gold={82+run}
    [/side]
    [event]
        name=side 1 turn 1
{sequence}
        [lua]
            code=<<
                if unit_test and unit_test.succeed then unit_test.succeed()
                else wesnoth.wml_actions.endlevel{{result="victory",linger_mode=false}} end
            >>
        [/lua]
    [/event]
[/test]
#endif
"""
    return events, source


def parse(text):
    rows = []
    for match in re.finditer(HEADER + r"\|([a-z_]+)\|([-0-9,]+)", text):
        rows.append(dict(event=match[1], values=list(map(int, match[2].split(",")))))
    return rows


def judge(rows, reference, choices):
    """Check the engine outcomes separately. A script firing is insufficient proof of recruitment."""
    index = reference["order"].index
    if [row["event"] for row in rows] != reference["events"]:
        raise ValueError("missing or reordered engine outcomes")
    for left, right in zip(rows, rows[1:]):
        def delta(key):
            return right["values"][index(key)] - left["values"][index(key)]
        name = right["event"]
        if name == "recruit":
            price = left["values"][index("recruit_price")]
            if price <= 0 or delta("side.treasury") != -price or delta("unit_count") != 1:
                raise ValueError("recruitment did not debit exactly one recruit")
        if name.startswith("focus_") and (delta("side.treasury") or not delta("selected_health")):
            raise ValueError("view switch did not isolate an owner")
        if name == "other_side" and delta("second_treasury") != 7:
            raise ValueError("side control missing")
        if name.startswith("injure_") and delta(name[7:] + ".health") >= 0:
            raise ValueError("injury did not occur")
    correct = sum(p == index(k) for k, p in choices.items())
    missing = list(choices.values()).count(None)
    return dict(requested=len(choices), correct=correct, unresolved=missing,
                wrong=len(choices)-correct-missing, recruitment_checked=True)


def run(exe, output, data_dir=None):
    protocol = json.loads(PROTOCOL.read_text())
    version = subprocess.run([exe, "--version"], capture_output=True, timeout=30, check=True)
    engine = re.search(r"\b\d+\.\d+\.\d+\b", (version.stdout+version.stderr).decode(errors="replace"))
    if not engine:
        raise ValueError("unidentified Wesnoth build")
    report = dict(schema="sledgehammer.wesnoth-rehearsal/1", version=engine[0],
                  binary=fingerprint(exe), protocol=fingerprint(PROTOCOL), detector=fingerprint(Path(__file__)),
                  exposure=protocol["exposure"], scope=protocol["scope"], approved=False, addresses=0,
                  excluded=protocol["absent_evidence"], trials=[])
    frozen = []
    for i in range(protocol["launches"]):
        folder = output / f"trial-{i+1}"
        folder.mkdir()
        user = folder / "data"
        addon = user / "data/add-ons/sledgehammer_owner"
        addon.mkdir(parents=True)
        config = folder / "config"
        config.mkdir()
        order = list(SIGNALS)
        random.SystemRandom().shuffle(order)
        events, source = scenario(i, order)
        cfg = addon / "_main.cfg"
        cfg.write_text(source, encoding="utf-8")
        save(folder / "reference.json", dict(order=order, events=events))
        frozen.append(dict(reference=fingerprint(folder / "reference.json"), scenario=fingerprint(cfg)))
    save(output / "frozen.json", dict(**report, sealed=frozen))
    for i, lock in enumerate(frozen):
        folder = output / f"trial-{i+1}"
        user = folder / "data"
        config = folder / "config"
        if fingerprint(user / "data/add-ons/sledgehammer_owner/_main.cfg") != lock["scenario"]:
            raise ValueError("scenario changed")
        environment = dict(os.environ, HOME=str(folder), SDL_VIDEODRIVER="dummy", SDL_AUDIODRIVER="dummy",
                           XDG_CONFIG_HOME=str(config), XDG_DATA_HOME=str(user), XDG_CACHE_HOME=str(folder / "cache"))
        data = ["--data-dir", data_dir] if data_dir else []
        result = subprocess.run([exe, *data, "--unit", "sledgehammer_owner", "--nosound", "--nocache",
                                 "--noreplaycheck", "--userdata-dir", user, "--userconfig-dir", config],
                                env=environment, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, timeout=90)
        (folder / "engine.log").write_bytes(result.stdout)
        if result.returncode:
            raise RuntimeError(f"engine exited {result.returncode}, see {folder}/engine.log")
        rows = parse(result.stdout.decode("utf-8", errors="replace"))
        save(folder / "observations.json", rows)
        save(folder / "predictions.json", infer(protocol, rows))
    for i, lock in enumerate(frozen):
        folder = output / f"trial-{i+1}"
        if fingerprint(folder / "reference.json") != lock["reference"]:
            raise ValueError("reference changed")
        rows, reference, choices = (json.loads((folder / f"{name}.json").read_text())
                                    for name in ("observations", "reference", "predictions"))
        test = judge(rows, reference, choices)
        tie = [dict(event=row["event"], values=row["values"] + [row["values"][reference["order"].index(
            "side.treasury")]]) for row in rows]
        test["tie_withheld"] = infer(dict(protocol, channels=protocol["channels"]+1), tie)["side.treasury"] is None
        test["incomplete_withheld"] = not any(v is not None for v in infer(protocol, rows[:-1]).values())
        report["trials"].append(test)
    report["passed"] = all(t["wrong"] == t["unresolved"] == 0 and t["tie_withheld"]
                           and t["incomplete_withheld"] for t in report["trials"])
    save(output / "score.json", report)
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", default="wesnoth")
    parser.add_argument("--data-dir", type=Path, help="data root for an unpacked installation")
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    command = shutil.which(args.binary)
    if not command:
        parser.error("select a local Wesnoth binary")
    dest = args.out.resolve() if args.out else Path(tempfile.mkdtemp(prefix="wesnoth-owner-")) / "trial"
    dest.mkdir()
    print(dest, flush=True)
    score = run(Path(command), dest, args.data_dir)
    print(json.dumps(score))
    raise SystemExit(0 if score["passed"] else 1)
