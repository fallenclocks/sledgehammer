"""Conservative label resolution. Only a controlled, explicit owner can support a draft."""
from collections import Counter

from review_cache import digest, encode


def name_of(label):
    return label.split(".", 1)[-1].replace("_", " ").lower()


def unit_of(key, raw):
    if key.endswith("_percent"):
        return "percent"
    if "clock_" in key:
        return "clock"
    return next((symbol for symbol in "$€£" if symbol in raw), "number")


def alternatives(label, wanted):
    name = name_of(label)
    words = set(name.split())
    candidates, against = [], []
    for role, spec in sorted(wanted["values"].items()):
        synonyms = [w.lower() for w in spec["words"]]
        if not any(set(option.split()) <= words for option in synonyms):
            continue
        owner = spec["of"]
        owners = [owner, *wanted["things"][owner]["words"]]
        explicit = any(name == f"{o.lower()} {s}" for o in owners for s in synonyms)
        negative = set(spec.get("not", [])) & words
        negative |= ({"price", "cost", "npc", "enemy", "target"} & words if owner == "player" else set())
        if any(x in words for x in ("max", "maximum")) and not any(
                set(s.split()) <= words and {"max", "maximum"} & set(s.split()) for s in synonyms):
            negative.add("maximum")
        option = dict(id=role, owner=owner, explicit=explicit, against=sorted(negative))
        (against if negative else candidates).append(option)
    return candidates, against


def observation_id(session, t, key):
    return digest(encode([session, t, key]))


def control_for(name):
    if name in ("player gold", "player coins", "player cash", "player money", "player currency"):
        return "price"
    if name in ("player health", "player hp", "player vitality"):
        return "npc " + name.split()[1]
    return None


class Labels:
    """Bounded per-label state, with raw readings streamed separately."""
    def __init__(self, wanted):
        self.wanted = wanted
        self.labels = {}
        self.last = {}

    def frame(self, event, source, output):
        t = event["t_ms"]
        inside = source["from_ms"] <= t <= source["until_ms"]
        values = event["values"]
        session = source["session_sha256"]
        if set(event["observations"]) != set(values) | set(event["uncertain"]):
            raise ValueError("incomplete observations")
        for key, passes in sorted(event["observations"].items()):
            obs = observation_id(session, t, key)
            if key not in self.labels:
                matches, exclusions = alternatives(key, self.wanted)
                self.labels[key] = dict(label=key, alternatives=matches, exclusions=exclusions,
                                        support=[], opposing=[], controls={}, counts=Counter())
            group = self.labels[key]
            value = values.get(key)
            unit = unit_of(key, passes[0]["raw"])
            reason = "outside_checkpoint" if not inside else "ocr_disagreement" if value is None else "read"
            if value is not None and (len(passes) != 2 or {p["scale"] for p in passes} != {0, 1}
                                      or any(p["value"] != value or unit_of(key, p["raw"]) != unit for p in passes)
                                      or any(abs(passes[0][a] - passes[1][a]) > 50 for a in ("x", "y"))):
                raise ValueError("inconsistent paired reading")
            if group["exclusions"] and not group["alternatives"] and reason == "read":
                reason = "excluded_context"
            if group.setdefault("unit", unit) != unit:
                reason = "unit_changed"
            group["counts"][reason] += 1
            links = group["support" if reason == "read" else "opposing"]
            if len(links) < 8:
                links.append(obs)
            print(encode(dict(id=obs, start=source["start"], t_ms=t, scene=event["scene"],
                              image=event["image_sha256"], label=key, value=value, unit=unit,
                              readings=passes, outcome=reason)).decode(), file=output)
            rival = control_for(name_of(key))
            if not rival or reason != "read":
                self.last.pop(key, None)
                continue
            control = key.split(".", 1)[0] + "." + rival.replace(" ", "_")
            if control not in values or control in event["uncertain"]:
                self.last.pop(key, None)
                continue
            current = dict(id=obs, control=observation_id(session, t, control), t_ms=t,
                           value=value, other=values[control])
            previous = self.last.get(key)
            if previous:
                changed = current["value"] != previous["value"]
                other = current["other"] != previous["other"]
                if changed != other:
                    group["controls"].setdefault("target" if changed else "rival", [previous, current])
            self.last[key] = current

    def finish(self, learned):
        for key in set(learned) - set(self.labels):
            raise ValueError("unknown learned label")
        results = []
        for key, label in sorted(self.labels.items()):
            choices = label["alternatives"]
            need = label["counts"]
            role = choices[0]["id"] if len(choices) == 1 else None
            if not label["support"]:
                verdict, reason = "rejected", "context_or_ocr"
            elif not choices:
                verdict, reason = "unmapped", "no_requested_label"
            elif not role or not choices[0]["explicit"]:
                verdict, reason = "ambiguous", "owner_unknown"
            elif not self.wanted["things"][choices[0]["owner"]].get("one"):
                verdict, reason = "ambiguous", "multiple_owners"
            elif need["ocr_disagreement"] or need["unit_changed"]:
                verdict, reason = "ambiguous", "review_reading"
            elif set(label["controls"]) != {"target", "rival"}:
                verdict, reason = "ambiguous", "missing_control"
            else:
                verdict, reason = "mapped", "owner_and_controls"
            report = learned.get(key, {})
            label.update(status=verdict, reason=reason, role=role, places=report.get("places"),
                         held=bool(report.get("held")), routes=len(report.get("spots", [])))
            results.append(label)
        return results


def route(spot):
    return tuple(str(spot.get(k, default)) for k, default in
                 (("global", None), ("steps", None), ("offset", 0), ("type", None),
                  ("divide", 1), ("minutes_behind", False)))


def evaluate(sources):
    """Freeze alternatives on launch one. Every later launch must retain the same unique field."""
    by_role = {}
    launches = set()
    for source in sources:
        if not source.get("learned_sha256"):
            continue
        launches.add(source["start"])
        for row in source["labels"]:
            if row["role"] and row["status"] in ("mapped", "ambiguous"):
                by_role.setdefault(row["role"], {}).setdefault(row["label"], []).append((source, row))
    decisions = []
    for role, labels in sorted(by_role.items()):
        for label, trials in sorted(labels.items()):
            reason = "reviewable"
            frozen, held = None, None
            for i, (source, row) in enumerate(trials):
                value = source["values"].get(label)
                if row["status"] != "mapped":
                    reason = row["reason"]
                elif not value or not value["spots"]:
                    reason = "no_route"
                elif (value.get("wrong") or value.get("passed") or value.get("fits_again")
                      or value.get("look_at") or len(set(value["shown"])) < 2):
                    reason = "weak_reading"
                elif i == 0:
                    frozen = {route(s) for s in value["spots"] if s.get("moved") and s.get("global") is not None}
                    if not frozen or value["held"] or source["earlier"]:
                        reason = "missing_discovery"
                elif source["earlier"] not in {s["learned_sha256"] for s, _ in trials[:i]}:
                    reason = "unlinked_restart"
                elif not value["held"] or value["places"] != 1 or len(value["spots"]) != 1:
                    reason = "field_ambiguous"
                else:
                    spot = value["spots"][0]
                    current = route(spot)
                    if not spot.get("moved") or current not in frozen or (held and held != current):
                        reason = "field_changed"
                    held = current
                if reason != "reviewable":
                    break
            if reason == "reviewable" and len(trials) < 3:
                reason = "need_restart" if len(trials) < 2 else "need_holdout"
            if len(trials) != len(launches) or {s["start"] for s, _ in trials} != launches:
                reason = "missing_label"
            if len(labels) > 1:
                reason = "competing_labels"
            decisions.append(dict(role=role, label=label, reason=reason, starts=[s["start"] for s, _ in trials],
                                  eligible=reason == "reviewable"))
    return decisions
