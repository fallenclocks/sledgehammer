"""Optional private voice output for a running guide, using its progress journal."""
import argparse
from pathlib import Path
import time

from session import Voice, read


def message(state, prior, actions):
    phase = state["phase"]
    if phase == "done":
        return "Session complete. Quit to desktop."
    if phase == "confirm":
        return "Confirm now if successful."
    if phase != "ready":
        return None
    prefix = ""
    if prior and len(state["trials"]) > len(prior["trials"]):
        prefix = "Saved. Reset. "
    elif prior and len(state["rejected"]) > len(prior["rejected"]):
        prefix = "Not counted. Reset. "
    return prefix + actions[state["pending"][0]] + ". Pause when ready."


def follow(plan, split):
    cfg = read(plan)
    journal = plan.parent / f"{split}-progress.json"
    voice = Voice()
    previous = None
    stop = time.monotonic() + 45 * 60
    try:
        while time.monotonic() < stop:
            if (plan.parent / "stop-voice").exists():
                return
            try:
                state = read(journal)
            except PermissionError:
                time.sleep(.1)
                continue
            if previous != state:
                cue = message(state, previous, cfg["actions"])
                if cue:
                    voice.say(cue)
                previous = state
            if state["phase"] == "done":
                return
            time.sleep(.1)
    finally:
        voice.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", type=Path)
    parser.add_argument("split", choices=["train", "test"])
    args = parser.parse_args()
    follow(args.config.resolve(), args.split)
