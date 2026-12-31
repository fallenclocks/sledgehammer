"""Measure loss of evidence on the synthetic shop. Never write an address or mutate a recording."""
import argparse
from collections import Counter
import io
from pathlib import Path
import tempfile

from bridge import HERE, fingerprint, write
from ledger import document, inspect, require
from reconstruction import identity, inventory
from roles import Labels, evaluate
from timeline import entries, interpret


PROFILES = ("named", "fields_only", "partial", "anonymous")
CHALLENGES = ("observed", "localized", "digit_conflict", "currency_conflict", "duplicate",
              "owner_missing", "label_missing", "no_memory")
FIELDS = {
    "balance": ("Wallet", "Gold", "Cash"),
    "price": ("ShopOffer", "Price", "Cost"),
    "vitals": ("Vitals", "Health", "Damage"),
}


def metadata(build, version, profile):
    """An independent type-report fixture with the same three owners and rotated field layout."""
    groups = list(FIELDS.items())
    if version == 2:
        groups.reverse()
    types = []
    key = {}
    for index, (role, (name, first, second)) in enumerate(groups):
        key[f"/types/{index}"] = role
        fields = [dict(name=first if profile != "anonymous" else "", grade="sure", size=4,
                       offset=8 * version),
                  dict(name=second if profile in ("named", "fields_only") else "", grade="sure",
                       size=4, offset=8 * version + 4)]
        types.append(dict(name=name if profile == "named" else f"#{1000*version+index}", fields=fields))
    return dict(build=build, schema="sledgehammer.frozen-types/1", types=types), key


def class_reference(folder, build):
    """Read the answer key only for the exact, reproducible synthetic type fixture."""
    frozen = document(folder / "masked-types.json")
    version, profile = frozen.get("version"), frozen.get("profile")
    require(frozen.get("schema") == "sledgehammer.masked-types/1" and frozen.get("build") == build
            and type(version) is int and version in (1, 2) and profile in PROFILES
            and frozen.get("report_sha256") == fingerprint(folder / "report.json")
            and frozen.get("reference_sha256") == fingerprint(folder / "reference.json"),
            "changed_type_trial")
    report, key = metadata(build, version, profile)
    require(report == document(folder / "report.json") and key == document(folder / "reference.json"),
            "different_type_fixture")
    source = identity(report)
    return {f"{source}:{path}": role for path, role in key.items()}


def masked_types(root, build, version):
    scores = {}
    for profile in PROFILES:
        folder = root / profile
        folder.mkdir()
        report, key = metadata(build, version, profile)
        write(folder / "report.json", report)
        write(folder / "reference.json", key)
        write(folder / "masked-types.json",
              dict(schema="sledgehammer.masked-types/1", build=build, version=version, profile=profile,
                   report_sha256=fingerprint(folder / "report.json"),
                   reference_sha256=fingerprint(folder / "reference.json")))
        result = inventory(folder, {"program": report})
        predicted = list(entries(folder / "aliases.jsonl"))
        expected = class_reference(folder, build)
        correct = {a["target"] for a in predicted if expected.get(a["target"]) == a["proposal"]}
        wrong = len(predicted) - len(correct)
        require(not wrong and result["verified_roles"] == 0, "incorrect_type_alias")
        require(len(correct) == (len(expected) if profile == "fields_only" else 0), "unexpected_type_result")
        scores[profile] = dict(owners=len(expected), named=sum(not t["name"].startswith("#") for t in report["types"]),
                               records=result["records"], proposed=len(predicted), correct=len(correct),
                               wrong=wrong, verified=0)
    return scores


def tokens(frame, variant, index):
    """Perturb exact text from the simulator at the final restart, before the paired reader."""
    scales = [[dict(text="Buy", x=10, y=800)] for _ in range(2)]
    for key, observations in frame["observations"].items():
        for item in observations:
            raw, scale = item["raw"], item["scale"]
            if key == "shop.player_gold":
                if variant == "label_missing":
                    continue
                if variant == "localized":
                    raw = raw.replace("Player Gold", "Crédits Joueur")
                if variant == "owner_missing":
                    raw = raw.replace("Player Gold", "Gold")
                if index == 2:
                    if variant == "digit_conflict" and scale == 1:
                        raw = raw[:-1] + str((int(raw[-1]) + 1) % 10)
                    if variant == "currency_conflict":
                        raw = raw.replace("Gold ", "Gold $" if scale else "Gold €")
                    if variant == "duplicate":
                        scales[scale].append(dict(text=raw, x=800, y=900))
            scales[scale].append(dict(text=raw, x=item["x"], y=item["y"]))
    return scales


def challenge(source, frames, wanted, variant):
    """Only unchanged labels may consult the original memory report. No modified notes are written."""
    labels = Labels(wanted)
    output = io.StringIO()
    for index, row in enumerate(frames):
        evidence = {}
        scene, values, uncertain = interpret(tokens(row, variant, index), evidence)
        frame = dict(row, scene=scene, values=values, uncertain=uncertain, observations=evidence)
        labels.frame(frame, source, output)
    memory = {} if variant == "no_memory" else {k: v for k, v in source["values"].items() if k in labels.labels}
    return dict(source, labels=labels.finish(memory), values=memory,
                learned_sha256=source["learned_sha256"] if memory else None)


def score(root, shop, wanted, build, version):
    root.mkdir()
    control = shop / "control"
    trials, frames = [], []
    for i in range(1, 4):
        review = control / str(i) / "review"
        source = inspect(review, build, wanted, io.StringIO())
        require(source["start"] == i and source["reader"] == "injected", "expected_exact_shop_fixture")
        trials.append(source)
        frames.append(list(entries(review / "timeline.jsonl")))
    scenarios = {}
    for variant in CHALLENGES:
        tests = [challenge(source, rows, wanted, variant if i == 2 or variant == "no_memory" else "observed")
                 for i, (source, rows) in enumerate(zip(trials, frames, strict=True))]
        decisions = evaluate(tests)
        eligible = [d["role"] for d in decisions if d["eligible"]]
        require(eligible == (["player.gold"] if variant == "observed" else []), "unexpected_ownership")
        if variant == "localized":
            require(any(row["label"] == "shop.crédits_joueur" and row["status"] == "unmapped"
                        for row in tests[2]["labels"]), "lost_localized_label")
        scenarios[variant] = dict(eligible=eligible, rejected=Counter(
            r["reason"] for r in decisions if not r["eligible"]),
            labels=Counter(r["status"] for r in tests[2]["labels"]))
    result = dict(schema="sledgehammer.transfer-controls/1", scope="synthetic",
                  type_profiles=masked_types(root, build, version), reading_controls=scenarios,
                  verified_roles=0, release_allowed=False)
    write(root / "score.json", result)
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("trial", type=Path, help="completed two-build rehearsal")
    parser.add_argument("--want", type=Path, required=True)
    args = parser.parse_args()
    rehearsal = document(args.trial / "score.json")
    require(rehearsal["scope"] == "synthetic" and rehearsal["manifest_sha256"] == fingerprint(args.want)
            and len(rehearsal["builds"]) == 2, "unexpected_rehearsal")
    home = HERE.parents[1] / ".sledgehammer-local"
    home.mkdir(exist_ok=True)
    dest = Path(tempfile.mkdtemp(prefix="transfer-", dir=home))
    print(dest, flush=True)
    for n, run in enumerate(rehearsal["builds"], 1):
        sample = score(dest / str(n), args.trial / f"build-{n}/wallet", document(args.want), run["build"], n)
        print(f"Build {n} passed {len(sample['type_profiles'])} type profiles and "
              f"{len(sample['reading_controls'])} reading controls.")
