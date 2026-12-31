"""One optional, deterministic next observation. No input, network or model calls."""
from review_cache import digest, encode

# Increased separating power wins within the same requiredness. Cost breaks ties.
IDEAS = {
    "price": (3, 1, "Browse without buying",
              "Choose another item while your balance stays fixed. This separates a price from your wallet."),
    "owner": (3, 1, "Change the selected character",
              "Compare your own display with another character, then close the panel. This can separate their values."),
    "copies": (3, 2, "Compare the HUD with a menu",
               "Watch the value while one panel is closed. A display copy may stop updating while the original changes."),
    "restart": (2, 3, "Check on a later launch",
                "During your next normal session, compare the same display at a different value to test the route."),
    "reading": (2, 0, "Check a saved frame",
                "The readings disagreed. Inspect the saved highlight before collecting more data."),
    "value": (1, 1, "Keep one counter in view",
              "Two different values on the same display can rule out unrelated fields."),
}


def choose(row):
    reason = row["reason"]
    if reason in ("weak_reading", "review_reading", "missing_label"):
        return "reading"
    if reason in ("need_restart", "need_holdout", "missing_discovery", "unlinked_restart"):
        return "restart"
    if reason in ("field_ambiguous", "field_changed", "competing_labels"):
        return "copies"
    if reason in ("missing_control", "owner_unknown"):
        return "price" if any(k in row["label"] for k in ("gold", "cash", "money", "coins", "currency")) else "owner"
    return "value"


def decide(ledger, wanted, previous=None, *, skip=False, enabled=True, capture=True):
    build = ledger["build"]
    candidates = []
    for row in ledger["decisions"]:
        if row["eligible"]:
            continue
        idea = choose(row)
        gain, cost, _, _ = IDEAS[idea]
        priority = {"must": 0, "should": 1, "nice": 2}.get(wanted["values"][row["role"]].get("need"), 1)
        candidates.append((priority, -gain, cost, row["role"], idea))
    candidates.sort()
    available = [item for item in candidates if capture or item[-1] == "reading"]
    # A new directory, another copy, a duplicate run or a changed timestamp is not progress.
    state = digest(encode([build, ledger["wanted_sha256"], candidates,
                           [(d["role"], d["reason"]) for d in ledger["decisions"]]]))
    same = previous and previous.get("state") == state
    # Time spent with suggestions disabled must neither consume the first
    # suggestion nor rearm it after the user has already seen it.
    offered = bool(same and (previous.get("offered") or previous.get("next")))
    no_progress = min(2, previous.get("no_progress", 0) + 1) if offered else 0
    result = dict(schema="sledgehammer.next-observation/1", build=build, state=state,
                  no_progress=no_progress, offered=offered, model_calls=0, next=None, stop=None)
    if skip or (same and previous.get("stop") == "skipped"):
        result["stop"] = "skipped"
    elif not enabled:
        result["stop"] = "disabled"
    elif ledger["summary"]["blocked"]:
        result["stop"] = "review_rejections"
    elif not candidates:
        result["stop"] = "no_actionable_observation"
    elif not available:
        result["stop"] = "capture_disabled"
    elif no_progress >= 2:
        result["stop"] = "no_progress"
    elif offered:
        result["stop"] = "unchanged"
    else:
        _, _, _, role, code = available[0]
        _, _, title, detail = IDEAS[code]
        result["offered"] = True
        result["next"] = dict(role=role, code=code, title=title, reason=detail, optional=True)
    return result


def monitor_prompt(question, session):
    """Only fixed copy is shown. Ignore advice from other builds or unknown producers."""
    quiet = dict(schema="sledgehammer.prompt/1", quiet=True)
    if (not isinstance(question, dict) or question.get("schema") != "sledgehammer.next-observation/1"
            or not session.get("build") or session["build"] != question.get("build")
            or not isinstance(question.get("next"), dict) or question.get("stop")):
        return quiet
    code = question["next"].get("code")
    if not isinstance(code, str) or code not in IDEAS or code == "reading":
        return quiet
    _, _, title, detail = IDEAS[code]
    return dict(schema="sledgehammer.prompt/1", quiet=False, title=title, detail=detail)
