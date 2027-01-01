"""Scores what the tool wrote against the key, and compares two exams."""

SCHEMA = "sledgehammer.exam-score/1"
REQUIRED = ("player", "character.health", "player.gold", "game.save_game", "game.load_game",
            "game.world_loaded")
RESULTS = ("right", "wrong", "incomplete", "missed", "not_in_game")
TRUSTED = ("proven", "sure", "likely")


class Unusable(Exception):
    """The table has a part of the way, and not all of it."""


def offsets(table):
    build = next(iter(table["builds"].values()), dict(offsets={}))
    return {n: int(o, 16) for n, o in build["offsets"].items()}


def recipe(table, wanted, name):
    """How the table says that a value is read: the list of IDs, ending in the place itself, the scale,
    and the type when it does not stand with the ID."""
    value, play = wanted["values"][name], table.get("gameplay", {})
    found = (play.get("functions", {}).get(value.get("reads"))
             or play.get("items", {}).get(value.get("item")))
    if found and found["kind"] == "field":
        return [*found["object"], found["field"]], found.get("divide", 1), None
    if found and found["kind"] == "global":
        part = found["parts"][0]
        return [part["data"]], part.get("divide", 1), part.get("type")
    if table["ids"][name]["kind"] == "data":
        return [name], None, None
    # An item without a recipe can still have its way written out.
    root = f"{name}_root"
    if root in table["ids"]:
        return [*way(table, root), name], None, None
    raise Unusable


def way(table, root):
    ids, n = [root], 1
    while (step := f"{root}_way_{n}") in table["ids"]:
        ids.append(step)
        n += 1
    return ids


def places(table, wanted):
    """What the table claims: the path to follow for each ID, with the type and scale, or a function."""
    at, claims = offsets(table), {}
    for name, thing in wanted["things"].items():
        if thing.get("one") and thing["root"] in table["ids"]:
            claims[name] = dict(at=[at[i] for i in way(table, thing["root"])] + [0])
    for name in wanted["values"]:
        if name in table["ids"]:
            try:
                ids, divide, kind = recipe(table, wanted, name)
                field = table["ids"][name].get("field", {})
                claims[name] = dict(at=[at[i] for i in ids], divide=divide, type=field.get("type") or kind)
            except Unusable:
                claims[name] = None
    for name in wanted["functions"]:
        if name in table["ids"]:
            claims[name] = at[name]
    return claims


def reads_alike(claim, truth):
    """The right place read as another type or on another scale gives a wrong number."""
    def plain(kind):
        return kind.replace("u", "i") if kind else kind

    return truth is not None and claim["divide"] in (None, truth["divide"]) and (
        claim["type"] is None or plain(claim["type"]) == plain(truth["type"]))


def truths(key, name):
    """Every right way to a number. Where the exam writes it is the game's own place for it, and the
    others can be copies that the game makes of it. A place of another type or scale does not count."""
    truth = key["values"].get(name, {})
    place = key.get("write", {}).get(name)
    same = place and place["type"] == truth.get("type")
    return [*truth.get("at", []), *([place["at"]] if same else [])]


def judge(claims, key, follow, asked=REQUIRED):
    """One result for each. `follow` walks a path in a start of the game that the tool never saw."""
    def ends(paths):
        out = set()
        for path in paths:
            try:
                out.add(follow(path))
            except OSError:
                pass
        return out

    results = {}
    for name in asked:
        if name in key["functions"]:
            right = set(key["functions"][name])
            given = {claims[name]} if name in claims else set()
        else:
            paths = key["player"] if name == "player" else truths(key, name)
            right = ends(paths) if name in claims else set(map(tuple, paths))
            given = ends([claims[name]["at"]]) if claims.get(name) else set()
            if given and name != "player" and not reads_alike(claims[name], key["values"].get(name)):
                given = set()
        if name not in claims:
            results[name] = "missed" if right else "not_in_game"
        elif claims[name] is None:
            results[name] = "incomplete"
        else:
            results[name] = "right" if given and given <= right else "wrong"
    return results


def ranks(candidates, key):
    """Where the right function stands in the tool's list of suggestions. 0 when it is not there."""
    out = {}
    for name, right in key["functions"].items():
        listed = [int(c["rva"], 16) for c in candidates["functions"].get(name, [])]
        out[name] = next((i + 1 for i, rva in enumerate(listed) if rva in right), 0)
    return out


def number_ranks(state, key, world, follow):
    """The same for the places that the screen's numbers left. A tie that the tool keeps open is no
    answer, but the right one can still stand first."""
    out = {}
    for name, truth in key["values"].items():
        right = set()
        for path in truths(key, name):
            try:
                right.add(follow(path))
            except OSError:
                pass
        for i, spot in enumerate(state.get("numbers", {}).get(name, {}).get("places", [])):
            paths = []
            if "global" in spot:
                paths = [[spot["global"], *spot["steps"], spot["offset"]] if "steps" in spot else [spot["global"]]]
            elif world:
                for thing, more in spot.get("from", []):
                    for found in world["kinds"][thing].get("ways", []):
                        if "list" not in found:
                            paths.append([found["global"], *(s["offset"] for s in found.get("steps", [])), *more, spot["offset"]])
            claim = dict(divide=spot.get("divide", 1), type=spot["type"])
            ends = set()
            for path in paths:
                try:
                    ends.add(follow(path))
                except OSError:
                    pass
            if ends & right and reads_alike(claim, truth):
                out[name] = i + 1
                break
        else:
            out[name] = 0
    return out


def systems(found, expected):
    trust = {s["id"]: s["trust"] for s in found["systems"] if s.get("from") != "own_word"}
    named = {i for i, t in trust.items() if t in TRUSTED}
    hinted = {i for i, t in trust.items() if t == "hint"}
    wanted = set(expected)
    return dict(expected=len(wanted), named=len(wanted & named), hint=len(wanted & hinted),
                missed=len(wanted - named - hinted), not_on_list=len(named - wanted))


def total(games):
    """Adds up. The parts that a set hides are never in here."""
    out = {}
    for game in games:
        for stage, result in game.get("stages", {}).items():
            into = out.setdefault(stage, dict(required={r: 0 for r in RESULTS}, systems={},
                                              ranks=dict(first=0, five=0)))
            for r in result["required"].values():
                into["required"][r] += 1
            asked = [n for name, n in result["ranks"].items() if name in REQUIRED]
            into["ranks"]["first"] += asked.count(1)
            into["ranks"]["five"] += sum(1 <= n <= 5 for n in asked)
            for k, n in result["systems"].items():
                into["systems"][k] = into["systems"].get(k, 0) + n
    return out


def compare(old, new):
    """What changed from one exam to another, and whether anything got worse."""
    lines, worse = [], []
    if old["exam"] != new["exam"]:
        lines.append("The exam itself changed in between (games, keys or rules), so the numbers do not compare.")
        worse.append("exam")
    if old["wanted_sha256"] != new["wanted_sha256"]:
        lines.append("The list of what is wanted changed in between.")
    rows = [(f"all of {s}", old["sets"][s], new["sets"][s]) for s in new["sets"] if s in old["sets"]]
    for title, before, after in rows:
        for stage in after:
            if stage not in before:
                continue
            a, b = before[stage]["required"], after[stage]["required"]
            lines.append(f"{title}, {stage}: right {a['right']} -> {b['right']}, wrong {a['wrong']} -> "
                         f"{b['wrong']}, missed {a['missed']} -> {b['missed']}, right one in the first five "
                         f"{before[stage]['ranks']['five']} -> {after[stage]['ranks']['five']}, systems named "
                         f"{before[stage]['systems'].get('named', 0)} -> {after[stage]['systems'].get('named', 0)}")
            if b["wrong"] > a["wrong"] or b["right"] < a["right"]:
                worse.append(f"{title}, {stage}")
    was = {g["id"]: g for g in old["games"]}
    for game in new["games"]:
        for stage, result in game.get("stages", {}).items():
            before = was.get(game["id"], {}).get("stages", {}).get(stage)
            for name, r in result["required"].items():
                b = before and before["required"].get(name)
                if b and b != r:
                    lines.append(f"  {game['id']}, {stage}, {name}: {b} -> {r}")
                    if r == "wrong" or b == "right":
                        worse.append(f"{game['id']}, {name}")
    if set(was) - {g["id"] for g in new["games"]} or new["failed"] > old["failed"]:
        worse.append("a game did not finish")
        lines.append("A game that finished before did not finish now.")
    return lines, worse
