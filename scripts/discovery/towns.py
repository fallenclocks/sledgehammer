"""Paired, name-blind social-system tests. Only the scorer gets the reference graph."""
from collections import Counter, defaultdict
import itertools
import json
from pathlib import Path
import random
import tempfile

from bridge import HERE, fingerprint, read, write

DAYS = range(1, 9)
VERSION = "social-controls/2"


def pair(a, b):
    return tuple(sorted((a, b)))


def generate(seed, variant):
    """Equal populations and visit counts, with different underlying relationships."""
    rng = random.Random(seed)
    keys = [f"p{n:04}" for n in rng.sample(range(1000, 9999), 14)]
    if variant:
        keys[:12] = keys[6:12] + keys[:6]
    # One resident is unloaded. A second cannot be matched unambiguously after a restart.
    entries = []
    scalar = rng.randrange(8)
    home, destination = ("east", "north") if variant else ("north", "east")
    job, next_job = ("forge", "market") if variant else ("market", "forge")
    days_off = (1, 6) if variant else (3, 7)
    reaction = 4 if variant else 3
    for day in DAYS:
        epoch = int(day > 4)
        def add(kind, *actors, **extra):
            entries.append(dict(day=day, epoch=epoch, kind=kind, actors=[keys[i] for i in actors], **extra))
        for i in (*range(12), 13):
            add("person", i, instances=2 if i == 13 and epoch else 1)
        for a, b in [(0, 1), (2, 3), (4, 5), (6, 7), (6, 8), (10, 11)]:
            # Kin, roommates and non-exclusive ties look equally close.
            add("link", a, b)
            add("link", b, a)
        if day == 2:
            add("pair_registered", 0, 1)
            add("kinship", 2, 3)
            add("pair_registered", 6, 7)
            add("pair_registered", 10, 11)
            add("incident", 9, witnesses=[keys[4], keys[5]], remote=[keys[8]])
        if day == (5 if variant else 4):
            add("pair_cancelled", 10, 11)
        for a in (0, 1, 2, 3, 6):
            room = home if not epoch or a != 0 else destination
            add("rest", a, place=room)
            if a == 0:
                add("household", a, place=room)
            elif a == 1:
                add("visit", a, place=room)
            elif a == 2:
                add("household", a, place="south")
        if day not in days_off:
            for i in (3, 7, 8):
                site = job if not epoch else next_job
                add("shift", i, place=site, activity=i != 8)
                add("payment", i, place=site, delta=5 if i == 3 else -5 if i == 7 else 0,
                    follows_shift=i != 8)
        for actor in (4, 5, 8):
            # One sustained, delayed response, one transient reaction and one distant bystander.
            reacts = (actor == 4 and day >= reaction) or (actor == 5 and day == reaction)
            metrics = [30 + (day + col + actor) % 11 for col in range(8)]
            metrics[scalar] = 16 if reacts else 21
            add("attitude", actor, 9, fields=metrics)
        # The bystander is absent from the event. This object is not a person.
        entries.append(dict(day=day, epoch=epoch, kind="object", actors=["p0000"], instances=1))
        add("link", 1, 13)
    for i, row in enumerate(entries):
        row["id"] = f"e{i:04}"
    records = dict(schema="sledgehammer.social-observations/1", evidence=entries)
    truth = dict(people=sorted(keys), links=[
        ["registered_pair", *pair(keys[0], keys[1])], ["residence", keys[0], destination],
        ["job", keys[3], next_job], ["witness_opinion", keys[4], keys[9]]],
        transitions=[["move", keys[0], home, destination], ["job_change", keys[3], job, next_job]],
        scalar=scalar, absent=[keys[12]], ambiguous=[keys[13]],
        controls=["kin", "visitor", "shared_room", "customer", "commuter", "day_off",
                  "nonexclusive", "cancelled", "unrelated", "temporary_hostility", "remote", "missing"])
    return records, truth


def sustained(rows):
    return len({r["day"] for r in rows}) >= 3 and len({r["epoch"] for r in rows}) >= 2


def detect(records):
    """Use only event and ownership observations. Keep weak descriptions outside the scored graph."""
    if records.get("schema") != "sledgehammer.social-observations/1":
        raise ValueError("unknown social evidence")
    entries = records["evidence"]
    if len({r["id"] for r in entries}) != len(entries):
        raise ValueError("repeated observation id")
    owners, by_kind = defaultdict(list), defaultdict(list)
    for row in sorted(entries, key=lambda e: (e["day"], e["id"])):
        by_kind[row["kind"]].append(row)
        if row["kind"] == "person":
            owners[row["actors"][0]].append(row)
    people = {p for p, rows in owners.items() if sustained(rows) and all(r["instances"] == 1 for r in rows)
              and len({(r["day"], r["epoch"]) for r in rows}) == len(rows)}
    links, changes, weak = [], [], []
    def claim(out, role, args, support, counter):
        out.append(dict(relation=[role, *args], evidence=sorted({r["id"] for r in support}),
                        control=counter, rule=VERSION, status="simulation_only"))
    directed = defaultdict(list)
    for e in by_kind["link"]:
        a, b = e["actors"]
        if a in people and b in people and a != b:
            directed[a, b].append(e)
    partners = defaultdict(set)
    for (a, b), rows in directed.items():
        if sustained(rows) and sustained(directed.get((b, a), [])):
            partners[a].add(b)
    for a, b in itertools.combinations(sorted(people), 2):
        if b not in partners[a]:
            continue
        def events(kind):
            return [r for r in by_kind[kind] if pair(*r["actors"]) == (a, b)]
        certificate = events("pair_registered")
        reciprocal = {r["day"] for r in directed[b, a]}
        after = [r for r in directed[a, b] if certificate and r["day"] > certificate[0]["day"]
                 and r["day"] in reciprocal]
        if (len(certificate) == 1 and not events("pair_cancelled") and not events("kinship")
                and len(partners[a]) == len(partners[b]) == 1 and sustained(after)):
            claim(links, "registered_pair", (a, b), certificate + after + directed[b, a], "kin_or_roommate")
        else:
            weak.append(["stable_pair", a, b])
    # Repeated rest alone permits a visit. A payment must be positive and follow work at the same site.
    for person in sorted(people):
        def owned(kind):
            return [r for r in by_kind[kind] if r["actors"] == [person]]
        for role, activity, other, transition in (
                ("residence", "rest", "household", "move"), ("job", "shift", "payment", "job_change")):
            matches = defaultdict(list)
            for row in owned(activity):
                for signal in owned(other):
                    if (signal["day"], signal["epoch"], signal["place"]) != (
                            row["day"], row["epoch"], row["place"]):
                        continue
                    if role == "job" and not (row["activity"] and signal["follows_shift"] and signal["delta"] > 0):
                        continue
                    matches[row["epoch"], row["place"]].extend([row, signal])
            strong = [(epoch, site) for (epoch, site), rows in matches.items() if len({r["day"] for r in rows}) >= 3]
            contradictory = any(len({r["place"] for r in owned(other) if r["day"] == day and
                                      (role == "residence" or r["delta"] > 0)}) > 1
                                for day in {r["day"] for r in owned(other)})
            if len(strong) != 2 or {e for e, _ in strong} != {0, 1} or contradictory:
                if sustained(owned(activity)):
                    weak.append(["recurring_visit" if role == "residence" else "routine", person])
                continue
            before, after = dict(strong)[0], dict(strong)[1]
            proof = matches[0, before] + matches[1, after]
            if before != after:
                claim(changes, transition, (person, before, after), proof, "continued_visit")
            if role == "residence" or before != after:
                claim(links, role, (person, after), proof, "visitor" if role == "residence" else "customer")
    scalar = {}
    for incident in by_kind["incident"]:
        subject = incident["actors"][0]
        day = incident["day"]
        for viewer in incident["witnesses"]:
            if (not {subject, viewer} <= people or viewer == subject or not incident["remote"]
                    or set(incident["remote"]) & {subject, *incident["witnesses"]}
                    or not set(incident["remote"]) <= people):
                continue
            def samples(actor):
                return [r for r in by_kind["attitude"] if r["actors"] == [actor, subject]]
            rows = samples(viewer)
            pre, post = [r for r in rows if r["day"] <= day], [r for r in rows if r["day"] > day]
            control = [samples(person) for person in incident["remote"]]
            when = {r["day"] for r in rows}
            if (len({r["day"] for r in pre}) < 2 or not sustained(post)
                    or len(when) != len(rows) or any({r["day"] for r in ref} != when
                                                    or len(ref) != len(rows) for ref in control)
                    or len({len(r["fields"]) for cohort in [rows, *control] for r in cohort}) != 1):
                continue
            def values(records, index):
                return {r["fields"][index] for r in records}
            def response(j):
                # Permit one day of lag. A transient change or a changed remote control fails.
                changed = [r for r in post if r["fields"][j] != pre[0]["fields"][j]]
                return (len(values(pre, j)) == 1 and sustained(changed)
                        and changed[0]["day"] <= day + 2 and changed == post[-len(changed):]
                        and len(values(changed, j)) == 1
                        and all(len(values(ref, j)) == 1 for ref in control))
            possible = [j for j in range(len(pre[0]["fields"])) if response(j)]
            if len(possible) == 1:
                claim(links, "witness_opinion", (viewer, subject),
                      [incident, *rows, *itertools.chain.from_iterable(control)], "hostility")
                scalar[viewer] = possible[0]
    return dict(people=sorted(people), links=links, transitions=changes, descriptions=weak,
                scalar=scalar, release_allowed=False)


def judge(prediction, truth):
    scores, invalid = {}, set()
    for name in ("people", "links", "transitions"):
        actual = prediction[name] if name == "people" else [row["relation"] for row in prediction[name]]
        found = Counter(tuple(r) if isinstance(r, list) else r for r in actual)
        expected = Counter(tuple(r) if isinstance(r, list) else r for r in truth[name])
        wrong = found - expected
        if name == "people" and wrong:
            invalid.add("person")
        elif name != "people":
            invalid.update(r[0] for r in wrong)
        scores[name] = dict(correct=(found & expected).total(), possible=expected.total(), wrong=wrong.total(),
                            unresolved=(expected - found).total())
    witnesses = {link[1] for link in truth["links"] if link[0] == "witness_opinion"}
    if any(k not in witnesses or value != truth["scalar"] for k, value in prediction["scalar"].items()):
        invalid.add("witness_opinion")
    return dict(**scores, blocked_rules=sorted(invalid), controls=truth["controls"],
                unknown_people=len(truth["absent"])+len(truth["ambiguous"]), release_allowed=False)


def rehearse(root):
    scores = []
    for index, seed in enumerate((81, 92)):
        for variant in range(2):
            folder = root / f"town-{index}-{variant}"
            folder.mkdir()
            records, truth = generate(seed, variant)
            write(folder / "observations.json", records)
            write(folder / "sealed.json", truth)
            original = fingerprint(folder / "sealed.json")
            write(folder / "predictions.json", detect(read(folder / "observations.json")))
            if original != fingerprint(folder / "sealed.json"):
                raise ValueError("reference changed")
            scores.append(judge(read(folder / "predictions.json"), read(folder / "sealed.json")))
    write(root / "score.json", scores)
    return scores


if __name__ == "__main__":
    private = HERE.parents[1] / ".sledgehammer-local"
    private.mkdir(exist_ok=True)
    output = Path(tempfile.mkdtemp(prefix="towns-", dir=private))
    print(output)
    runs = rehearse(output)
    print(json.dumps(runs[0], indent=2))
    raise SystemExit(int(any(r["blocked_rules"] or r["people"]["unresolved"] != r["unknown_people"]
                             or any(r[k]["unresolved"] for k in ("links", "transitions"))
                             for r in runs)))
