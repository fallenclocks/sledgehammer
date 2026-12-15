"""Tests for the CI driver of an AI session (scripts/selftest/tests/ai_session_smoke.py).

A hosted runner shows only one of the driver's two paths in a run: the game window in
front, or not. A stand-in for the server and the game runs both here, and the faults
the driver must catch.
"""

import base64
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
