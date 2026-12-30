"""Compare discrete player trials with screen readings, independent of memory results."""
from collections import defaultdict
from decimal import Decimal
import re

ACTION = re.compile(r"[A-Za-z][A-Za-z0-9_.-]{0,63}")


def effects(notes, trials, ms):
    """Only accept explicit, non-overlapping intervals with exact frame timestamps."""
    by_time = defaultdict(dict)
    for n in notes:
        by_time[n["t_ms"]][n["id"]] = Decimal(n["shows"])
    samples = defaultdict(list)
    end = 0
    for trial in trials:
        if set(trial) != {"action", "before_ms", "after_ms"}:
            raise ValueError("expected an action between two frame timestamps")
        action, a, b = trial["action"], trial["before_ms"], trial["after_ms"]
        if (not isinstance(action, str) or not ACTION.fullmatch(action) or type(a) is not int
                or type(b) is not int or not end <= a < b <= ms):
            raise ValueError("invalid action or overlapping trial")
        end = b
        for key in by_time[a].keys() & by_time[b].keys():
            samples[action, key].append(by_time[b][key] - by_time[a][key])
    return samples


def predict(samples):
    return [dict(action=a, id=k, delta=str(ds[0])) for (a, k), ds in sorted(samples.items())
            if len(ds) >= 2 and len(set(ds)) == 1]


def verify(predictions, samples):
    checks = []
    for p in predictions:
        ds = samples.get((p["action"], p["id"]), [])
        if any(d != Decimal(p["delta"]) for d in ds):
            status = "contradicted"
        elif len(ds) >= 2:
            status = "reproduced"
        else:
            status = "unresolved"
        checks.append(dict(**p, status=status, observations=len(ds)))
    return checks
