"""Compare a generated pair's migrated database with independently indexed images.

This checks the bookkeeping that turns a match decision into a persistent ID.
Only the external map scorer judges the identity of a function.
"""
from __future__ import annotations


def records(db: dict, build: str) -> dict:
    if db["schema"] != "sledgehammer.address-db/1" or db["build"] != build:
        raise ValueError("address database identifies another build")
    by_id = {}
    for kind in ("functions", "vtables"):
        for row in db[kind]:
            uid = row["id"]
            if type(uid) is not int or not 0 < uid < db["next_id"] or uid in by_id:
                raise ValueError("invalid or repeated address ID")
            if type(row["rva"]) is not int or row["rva"] < 0 or row["quarantined"] is not (row["rva"] == 0):
                raise ValueError("inconsistent address and quarantine flag")
            by_id[uid] = (kind, row)
    return by_id


def active_rows(db: dict, kind: str) -> dict:
    active = {}
    for row in db[kind]:
        if not row["quarantined"]:
            if row["rva"] in active:
                raise ValueError("an active address has multiple IDs")
            active[row["rva"]] = {k: v for k, v in row.items() if k != "id"}
    return active


def check_migration(old: dict, fresh: dict, migrated: dict, report: dict) -> dict:
    """Check fresh, single-hop generated migrations, including held IDs and new allocations."""
    previous = records(old, report["old_build"])
    records(fresh, report["new_build"])
    current = records(migrated, report["new_build"])
    if (migrated["revision"] != old["revision"] + 1 or migrated["next_id"] < old["next_id"]
            or any(uid < old["next_id"] for uid in current.keys() - previous.keys())):
        raise ValueError("migration reused an ID or failed to advance the revision")
    for kind in ("functions", "vtables"):
        if active_rows(fresh, kind) != active_rows(migrated, kind):
            raise ValueError(f"migrated {kind} disagree with the independent new index")
    decisions = {entry["old_id"]: entry for entry in report["matches"]}
    if len(decisions) != len(report["matches"]) or set(decisions) != {f["id"] for f in old["functions"]}:
        raise ValueError("match report does not account for each original function ID once")
    held = 0
    for uid, (kind, before) in previous.items():
        if uid not in current or current[uid][0] != kind:
            raise ValueError("original ID lost or reassigned to another kind")
        after = current[uid][1]
        if kind == "vtables":
            if (after["class_hash"], after["offset"]) != (before["class_hash"], before["offset"]):
                raise ValueError("a vtable ID changed class or offset")
            continue
        decision = decisions[uid]
        target = decision.get("new_rva")
        if (decision["old_rva"] != before["rva"] or before["quarantined"]
                or (target is None) != (decision["reason"] in ("ambiguous", "unmatched"))
                or (target is not None and (type(target) is not int or target <= 0))
                or after["rva"] != (target or 0)):
            raise ValueError("stored function ID disagrees with the match decision")
        held += target is None
    added = sum(f["id"] not in previous for f in migrated["functions"])
    kept = len(decisions) - held
    if (held != migrated["counts"]["quarantined_functions"] or kept != report["counts"]["matched_total"]
            or kept + added != report["counts"]["new_functions"]):
        raise ValueError("inconsistent counts for held, carried or new function IDs")
    return {"held": held, "carried": kept, "new": added}
