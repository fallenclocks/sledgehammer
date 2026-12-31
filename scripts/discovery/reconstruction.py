"""Private inventory of observed records and reversible, unverified role suggestions."""
import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import re
import tempfile

from bridge import HERE, fingerprint, read, write
from review_cache import digest, encode

VERSION = "relationships/1"
STAGES = ("program", "data", "menu", "idle", "snapshot", "play")
GAPS = ("unavailable", "unsupported", "withheld")
# These tokens are clues about the record, never the identity of its owner.
RULES = {
    "balance": ({"cash", "gold", "coins", "wallet", "balance", "currency", "money"},
                "price", "Vary a price while the same owner's balance stays fixed."),
    "price": ({"price", "cost", "discount", "offer", "sale", "vendor"},
              "balance", "Compare a cancelled purchase with a completed one."),
    "vitals": ({"health", "damage", "stamina", "hp", "energy", "armor"},
               "display_copy", "Switch selected actors without changing their health."),
    "household": ({"home", "resident", "residence", "household", "family", "bed"},
                  "visitor", "Check repeated returns and a move against a visitor."),
    "relationship": ({"affinity", "opinion", "relation", "partner", "friend", "spouse"},
                     "shared_location", "Change a relationship while location stays fixed."),
    "schedule": ({"job", "work", "shift", "start", "hours", "schedule", "wage"},
                 "routine", "Compare a shift change with a visit to the same location."),
    "save_record": ({"save", "slot", "checkpoint", "timestamp", "autosave", "thumbnail"},
                    "preview", "Compare a confirmed save with cancellation and a preview."),
}


def named(name):
    return isinstance(name, str) and bool(name.strip()) and not name.lstrip().startswith("#")


def identity(report):
    """Canonical content, independent of paths, key order and whitespace."""
    state = hashlib.sha256()
    encoder = json.JSONEncoder(sort_keys=True, separators=(",", ":"), allow_nan=False)
    for part in encoder.iterencode(report):
        state.update(part.encode("utf-8"))
    return state.hexdigest()


def words(text):
    return set(re.findall("[a-z]+", re.sub("([a-z])([A-Z])", r"\1 \2", text).lower()))


def conflicts(fields):
    positions = defaultdict(set)
    names = defaultdict(set)
    for field in fields:
        if field.get("part") or field.get("offset") is None or not named(field.get("name")):
            continue
        key = (field["offset"], field.get("bit"), field.get("apart", False))
        positions[key].add(field["name"])
        names[field["name"]].add(key)
    return {i for i, field in enumerate(fields)
            if not field.get("part") and (named(field.get("name")) and field.get("offset") is not None
            and (len(names[field["name"]]) > 1 or len(positions[
                field["offset"], field.get("bit"), field.get("apart", False)]) > 1))}


def inventory(folder, reports, *, gaps=None, expected_build=None):
    """Write local provenance in source order. Counts are observations, never inferred totals."""
    gaps = gaps or {}
    if any(value not in GAPS for value in gaps.values()) or set(reports) & set(gaps):
        raise ValueError("invalid source disposition")
    if any(r.get("schema") != "sledgehammer.frozen-types/1" or not r.get("build")
           or not isinstance(r.get("types"), list) for r in reports.values()):
        raise ValueError("expected structured type reports")
    builds = {report["build"] for report in reports.values()}
    if expected_build:
        builds.add(expected_build)
    if len(builds) > 1:
        raise ValueError("a reconstruction cannot mix builds")
    build = next(iter(builds), None)
    stages = {key: dict(status=gaps.get(key, "unavailable"), observed=None)
              for key in sorted(set(STAGES) | set(gaps))}
    sources, dispositions, kinds, leads = {}, Counter(), Counter(), Counter()
    with (folder / "records.jsonl").open("xb") as records, (folder / "aliases.jsonl").open("xb") as aliases:
        def record(pointer, kind, data, owner=None, conflict=False):
            name = data.get("name")
            status = ("conflicting" if conflict else "named" if named(name) else "unnamed")
            rid = source + ":" + pointer
            row = dict(id=rid, kind=kind, owner=owner, name=name, disposition=status)
            for key in ("offset", "grade", "bit", "doubt", "other_names", "other_name", "parent", "of"):
                if key in data:
                    row[key] = data[key]
            records.write(encode(row) + b"\n")
            dispositions[status] += 1
            kinds[kind] += 1
            return rid

        def suggest(target, proposed, rival, support, against, check):
            gaps = ["fresh_control"]
            if not against:
                gaps.append("no_counterexample_observed")
            aliases.write(encode(dict(target=target, proposal=proposed, rival=rival,
                                     support=sorted(set(support)), opposing=sorted(set(against)),
                                     gaps=gaps, falsifier=check, status="hypothesis", rule=VERSION)) + b"\n")
            leads[proposed] += 1

        for stage, report in reports.items():
            source = identity(report)
            if source in sources:
                stages[stage] = dict(status="duplicate", of=sources[source], observed=0, digest=source)
                continue
            sources[source] = stage
            before = dispositions.copy()
            uncertain = 0
            classes = report["types"]
            owners = defaultdict(list)
            for i, item in enumerate(classes):
                if named(item.get("name")):
                    owners[item["name"]].append(f"{source}:/types/{i}")
            for i, item in enumerate(classes):
                path = f"/types/{i}"
                tid = record(path, "class", item)
                fields = item.get("fields", [])
                disputed = conflicts(fields)
                locations, support, relationships = defaultdict(list), defaultdict(set), set()
                for j, field in enumerate(fields):
                    fid = record(f"{path}/fields/{j}", "field", field, tid, j in disputed)
                    uncertain += int(bool(field.get("doubt")) or field.get("grade") == "lead")
                    if j in disputed or field.get("part"):
                        continue
                    if (field.get("offset") is not None and not field.get("apart")
                            and not field.get("doubt") and field.get("grade") != "lead"):
                        locations[field["offset"]].append((fid, field))
                    if named(field.get("name")):
                        tokens = words(field["name"])
                        for role, (keys, _, _) in RULES.items():
                            if keys & tokens:
                                support[role].add(fid)
                    related = owners.get(field.get("kind"), [])
                    if len(related) == 1 and related[0] != tid:
                        relationships.add((fid, related[0]))
                if not named(item.get("name")):
                    for role in sorted(support, key=lambda k: (-len(support[k]), k)):
                        if len(support[role]) < 2:
                            continue
                        _, rival, check = RULES[role]
                        # A related object is context, not an extra vote for this role.
                        links = [other for field, other in relationships if field in support[role]]
                        suggest(tid, role, rival, [tid, *support[role], *links],
                                support.get(rival, ()), check)
                for j, fn in enumerate(item.get("functions", [])):
                    function = record(f"{path}/functions/{j}", "method", fn, tid)
                    for n, param in enumerate(fn.get("parameters", [])):
                        record(f"{path}/functions/{j}/parameters/{n}", "parameter", param, function)
                    ret = fn.get("returns") or {}
                    fields_at = locations.get(ret.get("offset"), [])
                    if not ret.get("exact") or ret.get("through") or len(fields_at) != 1:
                        continue
                    fid, field = fields_at[0]
                    if field.get("bit") is not None or field.get("size") != ret.get("len") or not ret.get("len"):
                        continue
                    if not named(fn.get("name")) and named(field.get("name")):
                        suggest(function, "field_reader", "display_copy", [tid, fid, function], [],
                                "Compare the returned value to the same owner after a change.")
                    if named(fn.get("name")) and not named(field.get("name")):
                        suggest(fid, "returned_member", "temporary", [tid, function, fid], [],
                                "Check the same member after the object is recreated.")
            for i, fn in enumerate(report.get("functions", [])):
                record(f"/functions/{i}", "function", fn)
            for i, group in enumerate(report.get("values", [])):
                owner = record(f"/values/{i}", "value_set", group)
                for j, pair in enumerate(group["values"]):
                    record(f"/values/{i}/values/{j}", "choice", {"name": pair[0]}, owner)
            for i, place in enumerate(report.get("places", [])):
                record(f"/places/{i}", "place", place)
            delta = dispositions - before
            stages[stage] = dict(status="observed", digest=source, observed=delta.total(),
                                 disposition=dict(delta), uncertain_locations=uncertain)
    result = dict(schema="sledgehammer.reconstruction/1", build=build, rule=VERSION, stages=stages,
                  records=dispositions.total(), by_kind=dict(kinds), disposition=dict(dispositions),
                  records_sha256=fingerprint(folder / "records.jsonl"),
                  aliases_sha256=fingerprint(folder / "aliases.jsonl"),
                  possible_records=None, code_readability=None, aliases=leads.total(),
                  verified_roles=0, approved=False)
    write(folder / "reconstruction.json", result)
    return result


def event_lead(binding, training):
    """A frozen synthetic event can propose an alias. A negative or missing trial remains visible."""
    support = [r["id"] for r in training["observations"] if r["expected"] and r["observed"] == 1]
    opposing = [r["id"] for r in training["observations"] if r["observed"] != int(r["expected"])]
    return dict(rule=VERSION, build=binding["build"], target=binding["candidate"],
                rival=binding["rival"], proposal=binding["goal"], status="hypothesis",
                support=support, opposing=opposing, gaps=[*training["missing_cohorts"], "fresh_control"],
                binding=digest(encode(binding)), falsifier="Reject on a missed, duplicate or control event.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for phase in STAGES:
        parser.add_argument("--" + phase, type=Path)
    parser.add_argument("--withheld", choices=STAGES, action="append", default=[])
    args = parser.parse_args()
    private = HERE.parents[1] / ".sledgehammer-local"
    private.mkdir(exist_ok=True)
    destination = Path(tempfile.mkdtemp(prefix="reconstruction-", dir=private))
    summary = inventory(destination, {s: read(getattr(args, s)) for s in STAGES if getattr(args, s)},
                        gaps={s: "withheld" for s in args.withheld})
    print(destination)
    print(json.dumps({k: summary[k] for k in ("records", "disposition", "aliases", "verified_roles")}))
