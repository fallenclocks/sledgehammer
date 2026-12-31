"""Optional local review of redacted evidence. No network, code execution or approval path."""
import argparse
from collections import Counter
import json
from pathlib import Path
import secrets
import tempfile

from bridge import HERE, fingerprint, write
from ledger import document, require
from lifecycle import PROTOCOL, compare_events, labels
from reconstruction import RULES, VERSION, event_lead, words
from review_cache import digest, encode
from timeline import entries
from transfer import class_reference

EVENTS = {
    "game.save_game": ("save_request", "cancel_or_fail_save"),
    "game.load_game": ("slot_preview", "browse_without_loading"),
    "game.world_loaded": ("loading_overlay", "close_menu_without_new_world"),
}
# The same pair must get the same experiment whichever way the rules voted.
CONTROLS = {
    frozenset(("balance", "price")): "vary_price_without_spending",
    frozenset(("vitals", "display_copy")): "select_another_actor",
    frozenset(("household", "visitor")): "compare_a_visitor",
    frozenset(("relationship", "shared_location")): "change_location",
    frozenset(("schedule", "routine")): "visit_without_work",
    frozenset(("save_record", "preview")): "preview_only",
    **{frozenset((role, rival)): test for role, (rival, test) in EVENTS.items()},
}
TERMS = set.union(*(spec[0] for spec in RULES.values()))


def training(events, role):
    """Rebuild the public counts from the frozen train split only."""
    base = events / role
    rules = document(PROTOCOL)
    rule = next(x for x in rules["roles"] if x["id"] == role)
    binding = document(base / "binding.json")
    raw = document(base / "differential-input.json")
    frozen = document(base / "freeze.json")
    pred = document(base / "freeze-input.json")
    ranked = document(base / "differential.json")["candidates"]
    markers = document(events / "train/scoring/outcomes.json")
    calls = document(events / "train/events.json")
    # Rust emits the default zero uncertainty on each exact simulated marker.
    canonical = dict(raw, labels=[dict(uncertainty_ms=0, **marker) for marker in raw["labels"]])
    require(binding["schema"] == "sledgehammer.simulated-prediction/1"
            and binding["goal"] == role and binding["build"] == calls["build"] == raw["exe_sha256"]
            and binding["protocol"] == fingerprint(PROTOCOL) and document(events / "protocol.json") == rules
            and binding["frozen"] == fingerprint(base / "freeze.json")
            and binding["commitment"] == frozen["commitment"]
            and frozen["frozen"]["prediction"] == dict(pred, training=canonical) and pred["training"] == raw
            and pred["candidate_rva"] == binding["candidate"] != binding["rival"] == pred["rival_rva"]
            and [c["rva"] for c in ranked] == [binding["candidate"]]
            and raw["criteria"] == rules["criteria"] and raw["labels"] == labels(markers, rule),
            "changed_training_evidence")
    alias = event_lead(binding, compare_events(calls["events"], markers, rule,
                                               binding["candidate"], rules["criteria"]))
    require(alias == document(base / "alias.json"), "changed_training_alias")
    mapping = {r["trace"]: r["launch"] for r in markers}
    evidence = []
    for cohort, n in sorted(Counter(row["cohort"] for row in raw["labels"]).items()):
        group = [f'{mapping[r["trace"]]}/{r["t_ms"]}' for r in raw["labels"] if r["cohort"] == cohort]
        evidence.append((group, dict(outcome=cohort, trials=n, matched_positive=sum(
            mark in alias["support"] for mark in group), exceptions=sum(mark in alias["opposing"] for mark in group))))
    return alias["binding"], evidence


def inventory_binding(inventory):
    """Freeze the source and its optional fixture receipt without opening any answers."""
    meta = document(inventory / "reconstruction.json")
    require(meta["schema"] == "sledgehammer.reconstruction/1" and meta["rule"] == VERSION
            and not meta["approved"] and meta.get("records_sha256") == fingerprint(inventory / "records.jsonl")
            and meta.get("aliases_sha256") == fingerprint(inventory / "aliases.jsonl"), "stale_inventory")
    trial = inventory / "masked-types.json"
    return dict(build=meta["build"], reconstruction=fingerprint(inventory / "reconstruction.json"),
                fixture=fingerprint(trial) if trial.is_file() else None)


def class_facts(proposal, facts):
    """Preserve rival clues within the citation budget without revealing the grouping."""
    def belonging(group):
        return sorted({key for key in proposal[group]
                       if key in facts and facts[key][0] == proposal["target"]})

    support, opposing = belonging("support"), belonging("opposing")
    if len(support) < 2:
        return []
    # Choose from both sides before filling unused slots. A field mentioning
    # both meanings is still just one citation. Order by public content.
    chosen = set(support[:4]) | set(opposing[:4])
    for key in sorted(set(support + opposing) - chosen):
        if len(chosen) == 8:
            break
        chosen.add(key)
    return [(key, facts[key][1]) for key in sorted(chosen, key=lambda k: (encode(facts[k][1]), k))]


def prepare(out, *, inventory=None, events=None):
    """Bounded selection of anonymous targets. Keep the provenance lookup private and separate."""
    cases, private, baseline = [], {}, {}
    binding = inventory_binding(inventory) if inventory else None
    build = None
    def add(kind, options, facts, source):
        number = len(cases) + 1
        target = f"t{number}"
        public = []
        private[target] = dict(provenance=source, citations={})
        for key, features in facts[:8]:
            ref = f"t{number}r{len(public)+1}"
            private[target]["citations"][ref] = key
            public.append(dict(id=ref, evidence=features))
        baseline[target] = options[0]
        # An option's position must not disclose which hypothesis the rules preferred.
        cases.append(dict(target=target, kind=kind, options=sorted(options), facts=public))
    if inventory:
        build = binding["build"]
        proposals = []
        for row in entries(inventory / "aliases.jsonl"):
            if row["proposal"] not in RULES or row["status"] != "hypothesis":
                continue
            if all(a["target"] != row["target"] for a in proposals):
                proposals.append(row)
            if len(proposals) >= (2 if events else 3):
                break
        relevant = {ref for p in proposals for ref in p["support"] + p["opposing"]}
        facts = {}
        for row in entries(inventory / "records.jsonl"):
            if row["id"] in relevant and row["kind"] == "field":
                # Only vocabulary from the fixed rules is ever copied to the packet.
                tags = sorted(TERMS & words(row.get("name") or ""))
                if tags:
                    facts[row["id"]] = (row["owner"], dict(terms=tags, located=row.get("grade") == "sure"))
        for proposal in proposals:
            role = proposal["proposal"]
            selected = class_facts(proposal, facts)
            if selected:
                add("unnamed_class", [role, RULES[role][1]], selected, proposal["target"])
    if events:
        # Only pre-holdout, anonymized outcome counts are visible in this view.
        for role, (rival, _) in EVENTS.items():
            if len(cases) >= 3:
                break
            base = events / role
            if not (base / "alias.json").is_file():
                continue
            current = document(base / "binding.json")["build"]
            require(build is None or build == current, "different_review_build")
            build = current
            source, evidence = training(events, role)
            add("unnamed_function", [role, rival], evidence, source)
    require(bool(cases), "no_supported_targets")
    locked = dict(nonce=secrets.token_hex(16), inventory=binding, targets=private, baseline=baseline)
    packet = dict(schema="sledgehammer.redacted-review/1", batch=digest(encode(locked)),
                  targets=cases, max_proposals=3,
                  falsifiers={c["target"]: CONTROLS[frozenset(c["options"])] for c in cases})
    token = digest(encode(packet))
    write(out / "packet.json", packet)
    write(out / "private.json", dict(locked, packet=token))
    return token


def review(packet, reply):
    """Never accept model-supplied evidence, tool calls, addresses, confidence or status."""
    require(type(reply) is dict and set(reply) == {"schema", "packet", "proposals"} and
            reply["schema"] == "sledgehammer.proposals/1"
            and reply["packet"] == digest(encode(packet)), "different_packet")
    proposals = reply["proposals"]
    require(type(proposals) is list and len(proposals) <= 3, "proposal_budget")
    targets = {case["target"]: case for case in packet["targets"]}
    seen = set()
    results = []
    for proposal in proposals:
        require(type(proposal) is dict and
                set(proposal) == {"target", "role", "rival", "support", "opposing", "falsifier"}
                and all(type(proposal[k]) is str for k in ("target", "role", "rival", "falsifier")),
                "unsupported_field")
        target = proposal["target"]
        require(target in targets and target not in seen, "invalid_target")
        seen.add(target)
        case = targets[target]
        require({proposal["role"], proposal["rival"]} == set(case["options"])
                and proposal["falsifier"] == packet["falsifiers"][target], "unsupported_explanation")
        allowed = {fact["id"] for fact in case["facts"]}
        support, opposing = proposal["support"], proposal["opposing"]
        require(isinstance(support, list) and isinstance(opposing, list) and 1 <= len(support) <= 8
                and len(opposing) <= 8 and all(type(x) is str for x in support + opposing)
                and len(set(support + opposing)) == len(support + opposing)
                and set(support + opposing) <= allowed, "invalid_citation")
        results.append(dict(proposal, status="hypothesis", gaps=[] if opposing else ["no_opposition_cited"]))
    return results


def outcomes(events, packet, private, inventory):
    """Open the simulator references only after locking both sets of answers."""
    truth = {}
    if inventory is not None:
        binding = inventory_binding(inventory)
        require(binding == private["inventory"], "different_review_inventory")
        if binding["fixture"]:
            answers = class_reference(inventory, binding["build"])
            for case in packet["targets"]:
                if case["kind"] == "unnamed_class":
                    key = case["target"]
                    source = private["targets"][key]["provenance"]
                    require(source in answers, "different_type_fixture")
                    truth[key] = answers[source]
    if events is None:
        return truth
    score = document(events / "score.json")
    require(score["schema"] == "sledgehammer.simulated-lifecycle/1" and score["scope"] == "synthetic"
            and not score["owner_confirmed"] and not score["release_allowed"]
            and score["events"] == document(events / "predictions.json"), "different_experiment")
    answers = document(events / "test/scoring/answers.json")
    train = document(events / "train/scoring/outcomes.json")
    test = document(events / "test/scoring/outcomes.json")
    calls = document(events / "test/events.json")
    require({m["launch"] for m in train}.isdisjoint(m["launch"] for m in test)
            and {m["trace"] for m in train}.isdisjoint(m["trace"] for m in test),
            "repeated_holdout")
    rules = document(PROTOCOL)
    for case in packet["targets"]:
        if case["kind"] != "unnamed_function":
            continue
        key = case["target"]
        role = private["baseline"][key]
        item = score["events"][role]
        source, facts = training(events, role)
        rule = next(x for x in rules["roles"] if x["id"] == role)
        binding = document(events / role / "binding.json")
        require(source == private["targets"][key]["provenance"] == item["commitment"]
                and [x["evidence"] for x in case["facts"]] == [x[1] for x in facts]
                and binding["build"] == calls["build"] == score["build"]
                and item["candidate"] == binding["candidate"] and item["rival"] == binding["rival"],
                "different_experiment")
        held = compare_events(calls["events"], test, rule, item["candidate"], rules["criteria"])
        other = compare_events(calls["events"], test, rule, item["rival"], rules["criteria"])
        require(held == item["test"] and other == item["control"], "changed_holdout")
        if held["supported"] != other["supported"]:
            winner = item["candidate"] if held["supported"] else item["rival"]
            require(answers[role] == winner, "contradictory_reference")
            if held["supported"] and item["status"] == "fixture_supported":
                truth[key] = role
    return truth


def compare(folder, reply=None, *, events=None, inventory=None, manual_actions=0, baseline_actions=0):
    packet, private = (document(folder / f"{name}.json") for name in ("packet", "private"))
    require(private["packet"] == digest(encode(packet)) and packet["batch"] ==
            digest(encode({k: v for k, v in private.items() if k != "packet"})), "changed_packet")
    require(all(type(n) is int and n >= 0 for n in (manual_actions, baseline_actions)), "invalid_cost")
    proposals = [] if reply is None else review(packet, reply)
    choices = {p["target"]: p["role"] for p in proposals}
    truth = outcomes(events, packet, private, inventory)
    def measure(picks):
        judged = sum(key in picks for key in truth)
        correct = sum(picks.get(k) == v for k, v in truth.items() if k in picks)
        return dict(correct=correct, judged=judged, wrong=judged-correct, abstained=len(truth)-judged)
    baseline = measure(private["baseline"])
    assisted = measure({**private["baseline"], **choices})
    improves = assisted["correct"] > baseline["correct"] or manual_actions < baseline_actions
    # This indicates a possible benefit to study, never a promotion.
    retain = (bool(proposals) and len(truth) == len(private["baseline"]) and improves
              and assisted["wrong"] <= baseline["wrong"] and assisted["correct"] >= baseline["correct"])
    return dict(schema="sledgehammer.review-comparison/1", packet=private["packet"],
                imported_batches=int(reply is not None), external_model_calls=0, manual_actions=manual_actions,
                unjudged=len(private["baseline"]) - len(truth),
                baseline_actions=baseline_actions, baseline=baseline, assisted=assisted,
                judged_by_kind=Counter(c["kind"] for c in packet["targets"] if c["target"] in truth),
                proposals=proposals, retain_for_study=retain, verified_roles=0, approvals=0)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    new = modes.add_parser("prepare")
    new.add_argument("--inventory", type=Path)
    new.add_argument("--events", type=Path)
    test = modes.add_parser("compare")
    test.add_argument("folder", type=Path)
    test.add_argument("--reply", type=Path)
    test.add_argument("--events", type=Path)
    test.add_argument("--inventory", type=Path)
    test.add_argument("--manual-actions", type=int, default=0)
    test.add_argument("--baseline-actions", type=int, default=0)
    args = parser.parse_args()
    if args.mode == "prepare":
        base = HERE.parents[1] / ".sledgehammer-local"
        base.mkdir(exist_ok=True)
        dest = Path(tempfile.mkdtemp(prefix="hypotheses-", dir=base))
        print(dest)
        print(prepare(dest, inventory=args.inventory, events=args.events))
    else:
        answers = document(args.reply) if args.reply else None
        print(json.dumps(compare(args.folder, answers, events=args.events, inventory=args.inventory,
                                 manual_actions=args.manual_actions, baseline_actions=args.baseline_actions),
                         sort_keys=True))
