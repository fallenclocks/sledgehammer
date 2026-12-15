"""Tests for the CI driver of an AI session (scripts/selftest/tests/ai_session_smoke.py).

A hosted runner shows only one of the driver's two paths in a run: the game window in
front, or not. A stand-in for the server and the game runs both here, and the faults
the driver must catch.
"""

import base64
import json
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "scripts" / "selftest" / "tests"))

import ai_session_smoke as smoke  # noqa: E402


def jpeg(width: int, height: int) -> bytes:
    """The smallest file the driver reads as a JPEG of this size: start, frame header, end."""
    frame = bytes([8]) + height.to_bytes(2, "big") + width.to_bytes(2, "big") + bytes([1, 1, 0x11, 0])
    return b"\xff\xd8" + b"\xff\xc0" + (len(frame) + 2).to_bytes(2, "big") + frame + b"\xff\xd9"


def answer(data: dict) -> dict:
    return {"content": [{"type": "text", "text": str(data)}], "structuredContent": data}


def error(text: str) -> dict:
    return {"content": [{"type": "text", "text": text}], "isError": True}


# What sledgehammer-mcp answers to a press it refuses, copied from the real server.
# A name the server does not know is no refusal of the key: it is an unknown key.
REFUSALS = {
    "ALT+F4": "ALT+F4 is not allowed: Alt+F4 closes the game: the harness ends the session",
    "VK_0x5B": "VK_0x5B is not allowed: the Windows key leaves the game",
    "VK_0x13": "VK_0x13 is not allowed: Pause is the developer's key: it marks moments in the trace and starts a script",
    "SHIFT+TAB": "SHIFT+TAB is not allowed: Shift+Tab opens the Steam or GOG overlay",
    "HYPER": "unknown key 'HYPER'",
    "LWIN": "unknown key 'LWIN'",
    "PAUSE": "unknown key 'PAUSE'",
}


class Clock:
    """Time that passes only when the driver sleeps."""

    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += seconds


class FakeGame:
    """Answers tool calls the way sledgehammer-mcp does with an AI session behind it."""

    def __init__(self, in_front: bool, never_starts: bool = False) -> None:
        self.in_front = in_front
        self.never_starts = never_starts
        self.status_calls = 0
        self.trace_calls = 0
        self.plays = 0
        self.pictures = 0
        self.ended = False
        self.markers: dict[str, int] = {}
        self.last_play: dict = {"playing": False}
        self.client_size = (624, 321)
        # Faults a test turns on.
        self.wrong_jpeg_size = False
        self.extra_marker = False
        self.pictures_after_end = False
        self.stuck_play = False
        self.allows_the_windows_key = False

    def __call__(self, name: str, args: dict) -> dict:
        return getattr(self, name)(args)

    def live_status(self, _args: dict) -> dict:
        self.status_calls += 1
        if self.never_starts or self.status_calls <= 2:
            return error("no game with the live link at \\\\.\\pipe\\sledgehammer-live")
        if self.status_calls == 3:
            return answer({"ok": True, "session": None})
        session = {
            "input": True,
            "held": False,
            "trace": "C:\\game\\Sledgehammer\\_runtime\\traces\\abc.shtrace",
            "t_ms": 1000,
            "plays": self.plays,
            "screenshots": self.pictures,
            "playing": False,
            "ended": self.ended,
        }
        return answer({"ok": True, "session": session})

    def live_screenshot(self, args: dict) -> dict:
        label = args.get("label", "shot")
        if not all(c.isalnum() or c in "._-" for c in label):
            return error("label must be 1 to 40 of a-z A-Z 0-9 . _ -")
        max_side = args.get("max_side", 1280)
        if not 320 <= max_side <= 3840:
            return error("max_side must be 320 to 3840")
        if self.ended and not self.pictures_after_end:
            return error("the session has ended")
        if not self.in_front:
            return error("the game window is not in front, so no picture was taken")
        width, height = self.client_size
        if width > max_side:
            width, height = max_side, round(height * max_side / width)
        raw = jpeg(width + (1 if self.wrong_jpeg_size else 0), height)
        self.pictures += 1
        data = {
            "ok": True,
            "file": f"frames/abc-{self.pictures:06}-{label}.jpg",
            "path": f"C:\\game\\frames\\abc-{self.pictures:06}-{label}.jpg",
            "t_ms": 1200,
            "width": width,
            "height": height,
            "bytes": len(raw),
            "blank": True,
            "fingerprint": "0" * 16,
            "changed_bits": None if self.pictures == 1 else 0,
        }
        out = answer(data)
        out["content"].append({"type": "image", "data": base64.b64encode(raw).decode(), "mimeType": "image/jpeg"})
        return out

    def live_play(self, args: dict) -> dict:
        steps = args["script"]["steps"]
        for step in steps:
            why = REFUSALS.get(step.get("press"))
            if why and not (self.allows_the_windows_key and step["press"] == "VK_0x5B"):
                return error(f"steps[0]: {why}")
        if self.ended:
            return error("the session has ended")
        self.plays += 1
        has_keys = any("press" in s for s in steps)
        for marker in ["smoke_key"] if has_keys else ["smoke_a", "smoke_b", "smoke_b"]:
            self.markers[marker] = self.markers.get(marker, 0) + 1
        if self.extra_marker and not has_keys:
            self.markers["smoke_b"] += 1
        if has_keys and not self.in_front:
            self.last_play = {"playing": True, "actions": 3, "sent": 1, "waiting_for": smoke.NOT_IN_FRONT}
            return answer(dict(self.last_play))
        if self.stuck_play:
            return answer({"playing": True, "actions": 4, "sent": 2, "waiting_for": None})
        taken = 1 if self.in_front and not has_keys else 0
        self.pictures += taken
        actions = 3 if has_keys else 4
        self.last_play = {
            "playing": False,
            "actions": actions,
            "sent": actions,
            "waiting_for": None,
            "completed": True,
            "paused_ms": 0,
            "refused_clicks": 0,
            "screenshots": taken,
        }
        return answer(dict(self.last_play))

    def live_play_status(self, args: dict) -> dict:
        if args.get("stop") and self.last_play.get("playing"):
            self.last_play = {"playing": False, "actions": 3, "sent": 1, "waiting_for": None, "completed": False}
        return answer(dict(self.last_play))

    def live_trace(self, _args: dict) -> dict:
        self.trace_calls += 1
        if self.trace_calls == 1:
            return error("the trace file is not there yet")
        # The recorder writes once a window: the second read is still short of the last marker.
        shown = dict(self.markers)
        if self.trace_calls == 2:
            shown.pop("smoke_key", None)
        events = [{"detail": d, "count": c, "last_ms": 1} for d, c in sorted(shown.items())]
        return answer({"trace": 0, "windows": 12, "events": 9, "end_ms": 3000, "script_events": events})

    def trace_around(self, args: dict) -> dict:
        if args != {"trace": 0, "event": "script", "detail": "smoke_b"}:
            return error(f"unexpected arguments {args}")
        return answer({"functions": []})

    def live_end(self, _args: dict) -> dict:
        self.ended = True
        return answer({"ended": True, "trace": None})


def run(game: FakeGame, wait_s: float = 60.0) -> dict:
    clock = Clock()
    return smoke.run_session(game, wait_s=wait_s, log=lambda _line: None, sleep=clock.sleep, clock=clock)


class SessionTests(unittest.TestCase):
    def test_with_the_window_in_front_it_checks_pictures_and_input(self):
        game = FakeGame(in_front=True)
        self.assertEqual(run(game), {"pictures": 3, "plays": 2, "in_front": True, "input_sent": True})
        self.assertTrue(game.ended)
        self.assertGreaterEqual(game.trace_calls, 3, "it reads the trace again until the markers are in")

    def test_without_the_window_in_front_input_waits_and_is_stopped(self):
        game = FakeGame(in_front=False)
        self.assertEqual(run(game), {"pictures": 0, "plays": 2, "in_front": False, "input_sent": False})
        self.assertEqual(game.last_play.get("completed"), False, "the waiting play was stopped")
        self.assertTrue(game.ended)

    def test_a_session_that_never_starts_fails_after_the_wait(self):
        with self.assertRaisesRegex(smoke.Failure, "no AI session within 5 s: no game with the live link"):
            run(FakeGame(in_front=True, never_starts=True), wait_s=5.0)

    def test_faults_are_caught(self):
        cases = [
            ("wrong_jpeg_size", "the JPEG is 625x321, the answer says 624x321"),
            ("extra_marker", "marker smoke_b 3 times, expected 2"),
            ("pictures_after_end", "a picture was taken after the end"),
            ("stuck_play", "the markers play did not complete"),
            ("allows_the_windows_key", "live_play should have been refused"),
        ]
        for fault, message in cases:
            with self.subTest(fault=fault):
                game = FakeGame(in_front=True)
                setattr(game, fault, True)
                with self.assertRaisesRegex(smoke.Failure, message):
                    run(game)


# The run directions CI passes for the dummy host: the driver follows this very file.
DIRECTIONS = json.loads((REPO_ROOT / "scripts" / "selftest" / "tests" / "dummy-directions.json").read_text(encoding="utf-8"))
JOURNAL_NAME = "ai-session-dummy-host-abc-12345678.json"
JOURNAL_PATH = ".sledgehammer-local\\" + JOURNAL_NAME


class FakeDirected:
    """Answers the session tools the way sledgehammer-mcp does with run directions and
    an AI session behind it: one action at a time, from a confirmed state, each with
    its picture and its verdict."""

    def __init__(self, in_front: bool) -> None:
        self.in_front = in_front
        self.status_calls = 0
        self.score_calls = 0
        self.pictures = 0
        self.now_ms = 1000
        self.believed: str | None = None
        self.fresh_look = False
        self.pending: int | None = None
        self.trials: list[dict] = []
        self.ended = False
        wish = DIRECTIONS["wishes"][0]
        self.wish = wish
        self.actions = {a["id"]: a for a in DIRECTIONS["actions"]}
        self.states = [s["id"] for s in DIRECTIONS["states"]]
        self.wanted = {wish["action"]: wish["repeats"], wish["negative"]: wish["repeats"]}
        # What a test turns on.
        self.loses_front_at: int | None = None
        self.paused_at: int | None = None
        self.acts_unseen = False
        self.acts_before_verdict = False
        self.acts_after_end = False
        self.counts_a_paused_trial = False
        self.never_done = False
        self.loses_a_marker = False
        self.miscounts_at_the_end = False
        self.picture_in_journal = False
        self.forgets_the_journal = False
        self.finished_trace_lost_a_trial = False

    def __call__(self, name: str, args: dict) -> dict:
        return getattr(self, name)(args)

    # What the plan still wants, and what comes next.

    def counted(self, action: str) -> int:
        return sum(1 for t in self.trials if t["counted"] and t["action"] == action)

    def progress(self) -> list[dict]:
        action, negative = self.wish["action"], self.wish["negative"]
        controls = {negative: {"counted": self.counted(negative), "wanted": self.wanted[negative]}}
        return [{"wish": self.wish["id"], "action": action, "counted": self.counted(action), "wanted": self.wanted[action], "given_up": 0, "controls": controls}]

    def next(self) -> dict:
        if self.ended:
            return {"do": "nothing", "why": smoke.ENDED}
        if self.pending is not None or self.fresh_look:
            return {"do": "session_confirm" if self.fresh_look else "session_look", "why": "a picture to judge"}
        if self.believed is None:
            return {"do": "session_look", "why": "the state of the game is not known yet"}
        # Rounds: the wish's action, then its negative.
        for round_no in range(self.wish["repeats"]):
            for action in self.wanted:
                if self.counted(action) <= round_no or self.never_done:
                    a = self.actions[action]
                    return {"do": "session_act", "action": action, "input": "", "from": a["from"], "to": a["to"], "why": "planned"}
        return {"do": "session_score", "why": "every planned trial is done or given up"}

    def picture(self, label: str) -> dict:
        self.pictures += 1
        self.now_ms += 20
        raw = jpeg(624, 321)
        data = {
            "ok": True,
            "file": f"frames/abc-{self.pictures:06}-{label}.jpg",
            "t_ms": self.now_ms,
            "width": 624,
            "height": 321,
            "bytes": len(raw),
            "blank": True,
            "fingerprint": "0" * 16,
            "changed_bits": None if self.pictures == 1 else 0,
        }
        out = answer(data)
        out["content"].append({"type": "image", "data": base64.b64encode(raw).decode(), "mimeType": "image/jpeg"})
        return out

    # The tools.

    def live_status(self, _args: dict) -> dict:
        self.status_calls += 1
        if self.status_calls == 1:
            return error("no game with the live link at \\\\.\\pipe\\sledgehammer-live")
        session = {"input": True, "held": False, "trace": "C:\\game\\traces\\abc.shtrace", "t_ms": self.now_ms, "plays": len(self.trials), "screenshots": self.pictures, "playing": False, "ended": self.ended}
        return answer({"ok": True, "session": session})

    def session_brief(self, _args: dict) -> dict:
        words = [*self.states, *self.actions, self.wish["id"]]
        plan = {"wishes": [self.wish["id"]], "unscripted": [], "seed": 0, "trials": sum(self.wanted.values()), "about_minutes": 1, "progress": self.progress()}
        directions = {"id": DIRECTIONS["id"], "version": DIRECTIONS["version"], "exe": DIRECTIONS["game"]["exe"]}
        journals = [] if self.forgets_the_journal else [JOURNAL_NAME]
        return answer({"journals": journals, "directions": directions, "brief": " ".join(words), "warnings": [], "plan": plan, "next": self.next()})

    def session_look(self, args: dict) -> dict:
        if self.ended:
            return error(smoke.ENDED)
        if self.pending is not None and self.trials[self.pending]["completed"] is None and args.get("stop"):
            self.trials[self.pending]["completed"] = False
        if not self.in_front:
            return error("the game window is not in front, so no picture was taken. There is nothing to judge yet: session_look takes the picture")
        if self.pending is None:
            out = self.picture("look")
        else:
            trial = self.trials[self.pending]
            out = self.picture(f"t{trial['n']:04}-{trial['action']}")
            trial["picture"] = out["structuredContent"]["file"]
            out["structuredContent"].update(self.about(trial))
        self.fresh_look = True
        out["structuredContent"]["states"] = [{"id": s["id"], "looks_like": s["looks_like"]} for s in DIRECTIONS["states"]]
        out["structuredContent"]["next"] = self.next()
        return out

    def about(self, trial: dict) -> dict:
        play = {"completed": trial["completed"], "paused_ms": trial["paused_ms"], "refused_clicks": 0}
        return {"trial": trial["n"], "action": trial["action"], "play": play, "expected": {"state": trial["expected"], "looks_like": "..."}}

    def session_confirm(self, args: dict) -> dict:
        if self.ended:
            return error(smoke.ENDED)
        state = args["state"]
        if state not in self.states:
            return error(f"\"{state}\" is not a state of these directions: answer one of {', '.join(self.states)}, or unknown")
        if not self.fresh_look:
            return error("there is no new picture to judge: session_look takes one")
        self.fresh_look = False
        out = {"saw": state, "state": state}
        if self.pending is not None:
            trial = self.trials[self.pending]
            self.pending = None
            clean = trial["completed"] is True and trial["paused_ms"] == 0
            trial.update(saw=state, verdict="as_expected", counted=clean or self.counts_a_paused_trial)
            out.update(trial=trial["n"], action=trial["action"], expected=trial["expected"], verdict="as_expected", counted=trial["counted"])
            if not trial["counted"]:
                out["not_counted"] = "its input waited"
        self.believed = state
        out["next"] = self.next()
        return answer(out)

    def session_act(self, args: dict) -> dict:
        if self.ended and not self.acts_after_end:
            return error(smoke.ENDED)
        if self.pending is not None and not self.acts_before_verdict:
            trial = self.trials[self.pending]
            return error(f"trial {trial['n']} ({trial['action']}) has no verdict yet: session_confirm says which state its picture shows. Nothing else is sent before that")
        action = self.actions.get(args["action"])
        if action is None:
            return error(f"\"{args['action']}\" is not an action of these directions. Only listed actions are sent: session_next names the next one")
        if self.believed is None and not self.acts_unseen:
            return error(f"{action['id']} starts in state {action['from']}, and the state of the game is not known: session_look, then session_confirm")
        n = len(self.trials)
        self.now_ms += 1800
        trial = {"n": n, "action": action["id"], "from": self.believed, "expected": action["to"], "t_ms": self.now_ms - 1800, "completed": True, "paused_ms": 40 if n == self.paused_at else 0, "refused_clicks": 0, "picture": None, "saw": None, "verdict": None, "counted": False}
        self.trials.append(trial)
        self.pending = n
        self.fresh_look = False
        sent = {"trial": n, "action": action["id"], "input": "", "expected": {"state": action["to"], "looks_like": "..."}}
        if n == self.loses_front_at:
            # Another window came in front: the input waits.
            self.in_front = False
            trial["completed"] = None
            sent.update(playing=True, sent=1, actions=4, waiting_for=smoke.NOT_IN_FRONT, next={"do": "session_look", "why": "the play is waiting"})
            return answer(sent)
        out = self.picture(f"t{n:04}-{action['id']}")
        trial["picture"] = out["structuredContent"]["file"]
        self.fresh_look = True
        out["structuredContent"].update(sent)
        out["structuredContent"].update(self.about(trial))
        out["structuredContent"]["next"] = self.next()
        return out

    def score(self, finished: bool) -> dict:
        self.score_calls += 1
        action, negative = self.wish["action"], self.wish["negative"]
        trials = {f"positive/{action}": self.counted(action), f"matched_negative/{negative}": self.counted(negative)}
        # The recorder writes once a window: the first read is short of the last trial.
        behind = not finished and (self.score_calls == 1 or self.loses_a_marker) and self.counted(negative) > 0
        if behind or (finished and self.finished_trace_lost_a_trial):
            trials[f"matched_negative/{negative}"] -= 1
        trials = {group: count for group, count in trials.items() if count > 0}
        positives = trials.get(f"positive/{action}", 0)
        status = "insufficient_controls" if len(trials) - (1 if positives else 0) == 0 else "scored" if positives >= 2 else "exploratory"
        row = {"status": status, "can_certify": False, "count": "leaf", "trials": trials, "dropped": {"incomplete": 0, "overlapping": 0}, "functions": [], "wish": self.wish["id"], "action": action, "not_in_trace": 1 if behind else 0}
        return {"trace": 0, "end_ms": self.now_ms - (400 if behind else -600), "actions_sent": len(self.trials), "counted": sum(1 for t in self.trials if t["counted"]), "wishes": [row], "legend": "..."}

    def session_score(self, args: dict) -> dict:
        if args.get("wish") not in (None, self.wish["id"]):
            return error(f"\"{args['wish']}\" is not a wish of these directions")
        if "journal" in args:
            if args["journal"] != JOURNAL_NAME:
                return error(f".sledgehammer-local/{args['journal']}: No such file or directory (os error 2)")
            return answer(self.score(finished=True))
        out = self.score(finished=False)
        out["progress"] = self.progress()
        return answer(out)

    def session_end(self, _args: dict) -> dict:
        if self.ended:
            return error(smoke.ENDED)
        self.ended = True
        counted = sum(1 for t in self.trials if t["counted"]) + (1 if self.miscounts_at_the_end else 0)
        return answer({"ended": True, "actions_sent": len(self.trials), "counted": counted, "progress": self.progress(), "journal": JOURNAL_PATH})

    def journal(self, path: str) -> bytes:
        assert path == JOURNAL_PATH, path
        journal = {
            "schema": "sledgehammer.ai-session/1",
            "directions": DIRECTIONS["id"],
            "version": DIRECTIONS["version"],
            "directions_sha256": "12345678" * 8,
            "exe": DIRECTIONS["game"]["exe"],
            "exe_sha256": "ab" * 32,
            "trace": "abc.shtrace",
            "lead_ms": 1500,
            "seed": 0,
            "wishes": [self.wish["id"]],
            "ended": self.ended,
            "trials": self.trials,
        }
        if self.picture_in_journal:
            journal["trials"] = [dict(t, jpeg_base64="/9j/4AAQ") for t in self.trials]
        return json.dumps(journal).encode("utf-8")


def run_directed(game: FakeDirected, wait_s: float = 60.0) -> dict:
    clock = Clock()
    return smoke.run_directed(game, DIRECTIONS, wait_s=wait_s, log=lambda _line: None, sleep=clock.sleep, clock=clock, read=game.journal)


class DirectedTests(unittest.TestCase):
    def test_with_the_window_in_front_it_follows_the_plan_to_the_score(self):
        game = FakeDirected(in_front=True)
        report = run_directed(game)
        self.assertEqual(
            report,
            {
                "directed": True,
                "in_front": True,
                "pictures": 7,
                "plays": 6,
                "keys": 3,
                "counted": 6,
                "counted_by_action": {"tap": 3, "idle": 3},
                "last_picture_ms": game.now_ms,
                "score": {"status": "scored", "trials": {"positive/tap": 3, "matched_negative/idle": 3}, "dropped": 0, "functions": 0},
                "journal": JOURNAL_NAME,
            },
        )
        self.assertEqual([t["action"] for t in game.trials], ["tap", "idle"] * 3)
        self.assertTrue(game.ended)
        self.assertGreaterEqual(game.score_calls, 2, "it asks for the score again until the trace has caught up")

    def test_without_the_window_in_front_nothing_is_sent(self):
        game = FakeDirected(in_front=False)
        self.assertEqual(
            run_directed(game),
            {"directed": True, "in_front": False, "pictures": 0, "plays": 0, "keys": 0, "counted": 0, "counted_by_action": {}, "journal": JOURNAL_NAME},
        )
        self.assertEqual(game.trials, [])
        self.assertTrue(game.ended)

    def test_a_trial_whose_input_waited_does_not_count_and_is_done_again(self):
        game = FakeDirected(in_front=True)
        game.paused_at = 2
        report = run_directed(game)
        self.assertEqual((report["plays"], report["counted"], report["keys"]), (7, 6, 4))
        self.assertEqual([t["action"] for t in game.trials], ["tap", "idle", "tap", "tap", "idle", "tap", "idle"])
        self.assertEqual(report["score"]["trials"], {"positive/tap": 3, "matched_negative/idle": 3})

    def test_a_window_that_goes_behind_stops_the_session_without_a_score(self):
        game = FakeDirected(in_front=True)
        game.loses_front_at = 3
        report = run_directed(game)
        self.assertEqual((report["plays"], report["counted"], report.get("lost_front")), (4, 3, True))
        self.assertNotIn("score", report)
        self.assertEqual(game.trials[3]["completed"], False, "the waiting play was stopped")
        self.assertTrue(game.ended)

    def test_faults_are_caught(self):
        cases = [
            ("acts_unseen", "session_act should have been refused"),
            ("acts_before_verdict", "session_act should have been refused"),
            ("acts_after_end", "session_act should have been refused"),
            ("counts_a_paused_trial", r"trial 1 \(idle\) counted: True"),
            ("never_done", "the plan did not end within 60 actions"),
            ("loses_a_marker", "the trace did not reach past the last trial within 30 s"),
            ("miscounts_at_the_end", "session_end counts 7 of 6 actions"),
            ("picture_in_journal", "the journal holds a picture"),
        ]
        for fault, message in cases:
            with self.subTest(fault=fault):
                game = FakeDirected(in_front=True)
                setattr(game, fault, True)
                game.paused_at = 1 if fault == "counts_a_paused_trial" else None
                with self.assertRaisesRegex(smoke.Failure, message):
                    run_directed(game)

    def test_an_earlier_session_is_read_back_from_its_journal(self):
        game = FakeDirected(in_front=True)
        earlier = run_directed(game)
        review = smoke.review_session(game, DIRECTIONS, earlier, log=lambda _line: None)
        self.assertEqual(review, {"review": True, "journal": JOURNAL_NAME, "score": earlier["score"]})
        # A session in which nothing was sent reads back as nothing.
        quiet = FakeDirected(in_front=False)
        nothing = smoke.review_session(quiet, DIRECTIONS, run_directed(quiet), log=lambda _line: None)
        self.assertEqual(nothing["score"]["trials"], {})

    def test_a_review_that_does_not_match_the_session_fails(self):
        cases = [
            ("forgets_the_journal", "session_brief does not list the journal"),
            ("finished_trace_lost_a_trial", "6 trials counted for the wish, the score has"),
        ]
        for fault, message in cases:
            with self.subTest(fault=fault):
                game = FakeDirected(in_front=True)
                earlier = run_directed(game)
                setattr(game, fault, True)
                with self.assertRaisesRegex(smoke.Failure, message):
                    smoke.review_session(game, DIRECTIONS, earlier, log=lambda _line: None)

    def test_the_trials_a_plan_wants_are_counted_by_action(self):
        plan = {"progress": [
            {"action": "map.open", "wanted": 6, "controls": {"idle": {"wanted": 6}, "bag.open": {"wanted": 6}}},
            {"action": "bag.open", "wanted": 6, "controls": {"idle": {"wanted": 6}}},
        ]}
        self.assertEqual(smoke.planned_trials(plan), {"map.open": 6, "idle": 6, "bag.open": 6})


class JpegTests(unittest.TestCase):
    def test_the_size_comes_from_the_frame_header(self):
        self.assertEqual(smoke.jpeg_size(jpeg(624, 321)), (624, 321))
        # A segment before the frame header is stepped over.
        app0 = b"\xff\xe0" + (7).to_bytes(2, "big") + b"JFIF\0"
        self.assertEqual(smoke.jpeg_size(b"\xff\xd8" + app0 + jpeg(40, 30)[2:]), (40, 30))

    def test_what_is_not_a_whole_jpeg_is_refused(self):
        for bad in (b"", b"\xff\xd8\xff\xd9", jpeg(4, 4)[:-2], b"GIF89a" + jpeg(4, 4)):
            with self.subTest(bad=bad[:8]):
                with self.assertRaises(smoke.Failure):
                    smoke.jpeg_size(bad)


if __name__ == "__main__":
    unittest.main()
