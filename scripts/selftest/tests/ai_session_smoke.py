#!/usr/bin/env python3
"""Drives one AI session through sledgehammer-mcp, the way an MCP client does.

For CI, with the dummy host standing in for a game. The developer's side
(selftest.ps1 -Scenario record -AiSession) is starting or already running; this
script starts the MCP server on the game's EXE, waits for the session, and checks
every answer on the way. It runs one of three things:

* Free play (the default): the server is started with --free-play; the script looks,
  plays scripts of its own, reads the growing trace and ends the session.
* A directed session (--directions FILE): the server is started with the game's run
  directions; the script reads the brief, looks, and then does what the session
  tools say comes next, one listed action at a time with its picture and its
  verdict, until the plan is done. It reads the score of the wish, ends the session
  and checks the journal the server wrote. The script cannot see: it answers every
  picture with the state the directions expect, which is right for the dummy host,
  whose window never changes.
* A review (--directions FILE --review REPORT --recordings DIR): no game. The server
  loads the finished recording, and the script reads the directed session of an
  earlier report back from its journal.

A hosted runner cannot promise that the game's window is in front. With the window
in front the script checks the pictures and that input goes out; without it, it
checks that a picture is refused and that nothing is sent. The report says which of
the two it saw.

usage: ai_session_smoke.py <sledgehammer-mcp> <game.exe> [--wait-s N] [--report FILE]
       ai_session_smoke.py <sledgehammer-mcp> <game.exe> --directions FILE [--wait-s N] [--report FILE]
       ai_session_smoke.py <sledgehammer-mcp> <game.exe> --directions FILE --review REPORT --recordings DIR
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import queue
import re
import subprocess
import sys
import threading
import time
from typing import Any, Callable

NOT_IN_FRONT = "the game window is not in front"

# Markers, a picture and waits: this runs whether or not the game is in front.
MARKERS = {
    "name": "smoke markers",
    "steps": [
        {"marker": "smoke_a"},
        {"wait_ms": 300},
        {"screenshot": "smoke_step"},
        {"repeat": 2, "steps": [{"marker": "smoke_b"}, {"wait_ms": 200}]},
    ],
}
MARKERS_ACTIONS = 4
# One key press: it goes out only while the game is in front.
KEYS = {
    "name": "smoke keys",
    "steps": [{"marker": "smoke_key"}, {"press": "SPACE"}, {"wait_ms": 200}],
}
WANTED_MARKERS = {"smoke_a": 1, "smoke_b": 2, "smoke_key": 1}

# Keys a session never sends, as a script writes them, and what the server answers.
# A key with no name of its own is written by its number.
REFUSED_KEYS = (
    ("ALT+F4", "ALT+F4 is not allowed: Alt+F4 closes the game"),
    ("VK_0x5B", "VK_0x5B is not allowed: the Windows key leaves the game"),
    ("VK_0x13", "VK_0x13 is not allowed: Pause is the developer's key"),
    ("SHIFT+TAB", "SHIFT+TAB is not allowed: Shift+Tab opens the Steam or GOG overlay"),
    ("HYPER", "unknown key 'HYPER'"),
)

# The tools a server started with run directions adds.
SESSION_TOOLS = ("session_brief", "session_look", "session_confirm", "session_next", "session_act", "session_score", "session_end")
ENDED = "the session has ended"
JOURNAL_SCHEMA = "sledgehammer.ai-session/1"
# Quiet time the server puts before every action's marker.
LEAD_MS = 1500
# The span after a marker that the score reads.
AFTER_MS = 500
# Far more actions than the plan of the dummy host's directions holds.
MAX_DIRECTED_ACTIONS = 60
# A journal names its pictures and holds none: it stays small.
MAX_JOURNAL_BYTES = 256 * 1024

ToolCall = Callable[[str, dict[str, Any]], dict[str, Any]]


class Failure(Exception):
    """A check did not hold."""


def expect(ok: bool, message: str) -> None:
    if not ok:
        raise Failure(message)


def is_error(result: dict[str, Any]) -> bool:
    return result.get("isError") is True


def text_of(result: dict[str, Any]) -> str:
    return " ".join(str(c.get("text", "")) for c in result.get("content", []) if c.get("type") == "text")


def data_of(name: str, result: dict[str, Any]) -> dict[str, Any]:
    """The structured answer of a tool call that must have worked."""
    expect(not is_error(result), f"{name} failed: {text_of(result)}")
    data = result.get("structuredContent")
    expect(isinstance(data, dict), f"{name} answered without structured content")
    return data


def refused(name: str, result: dict[str, Any], phrase: str) -> None:
    expect(is_error(result), f"{name} should have been refused, but answered {text_of(result)[:200]}")
    expect(phrase in text_of(result), f"{name} was refused with '{text_of(result)}', expected '{phrase}'")


def jpeg_size(data: bytes) -> tuple[int, int]:
    """Width and height from the frame header of a whole baseline JPEG file."""
    expect(data[:2] == b"\xff\xd8" and data[-2:] == b"\xff\xd9", "the picture is not a whole JPEG file")
    at = 2
    while at + 9 <= len(data):
        expect(data[at] == 0xFF, f"the JPEG has no marker at byte {at}")
        marker = data[at + 1]
        if marker == 0xC0:
            return int.from_bytes(data[at + 7 : at + 9], "big"), int.from_bytes(data[at + 5 : at + 7], "big")
        if marker == 0xDA:
            break
        at += 2 + int.from_bytes(data[at + 2 : at + 4], "big")
    raise Failure("the JPEG has no baseline frame header")


def check_picture(name: str, result: dict[str, Any], label: str, max_side: int) -> dict[str, Any]:
    """A picture answer: one JPEG image block that matches what the text says about it."""
    data = data_of(name, result)
    images = [c for c in result.get("content", []) if c.get("type") == "image"]
    expect(len(images) == 1, f"{name} answered with {len(images)} image blocks, expected 1")
    expect(images[0].get("mimeType") == "image/jpeg", f"{name}: the image is {images[0].get('mimeType')}")
    expect("jpeg_base64" not in data, f"{name}: the picture is repeated as text")
    raw = base64.b64decode(images[0].get("data", ""), validate=True)
    width, height = jpeg_size(raw)
    expect(
        (width, height) == (data.get("width"), data.get("height")),
        f"{name}: the JPEG is {width}x{height}, the answer says {data.get('width')}x{data.get('height')}",
    )
    expect(min(width, height) >= 32 and max(width, height) <= max_side, f"{name}: {width}x{height} is outside 32..{max_side}")
    expect(data.get("bytes") == len(raw), f"{name}: the file has {data.get('bytes')} bytes, the image {len(raw)}")
    file = str(data.get("file", ""))
    expect(label in file and file.endswith(".jpg"), f"{name}: unexpected file name '{file}'")
    expect(isinstance(data.get("blank"), bool), f"{name}: blank is not true or false")
    expect(len(str(data.get("fingerprint", ""))) == 16, f"{name}: the fingerprint is not 16 hex digits")
    changed = data.get("changed_bits")
    expect(changed is None or 0 <= changed <= 64, f"{name}: changed_bits is {changed}")
    return data


def wait_for_session(call: ToolCall, wait_s: float, sleep: Callable[[float], None], clock: Callable[[], float]) -> dict[str, Any]:
    """Asks until the game answers with an AI session (it is still starting at first)."""
    deadline = clock() + wait_s
    last = "nothing asked yet"
    while True:
        result = call("live_status", {})
        if is_error(result):
            last = text_of(result)
        else:
            session = (result.get("structuredContent") or {}).get("session")
            if isinstance(session, dict):
                return session
            last = "the game answered, but not as an AI session"
        expect(clock() < deadline, f"no AI session within {wait_s:.0f} s: {last}")
        sleep(1.0)


def wait_for_markers(
    call: ToolCall, wanted: dict[str, int], wait_s: float, sleep: Callable[[float], None], clock: Callable[[], float]
) -> dict[str, Any]:
    """Loads the growing trace until it holds every wanted marker (the recorder writes once a window)."""
    deadline = clock() + wait_s
    last = "nothing loaded yet"
    while True:
        result = call("live_trace", {})
        if is_error(result):
            last = text_of(result)
        else:
            data = data_of("live_trace", result)
            seen = {e.get("detail"): e.get("count") for e in data.get("script_events", [])}
            if all(seen.get(marker, 0) >= count for marker, count in wanted.items()):
                for marker, count in wanted.items():
                    expect(seen[marker] == count, f"the trace has marker {marker} {seen[marker]} times, expected {count}")
                return data
            last = f"script events so far: {seen}"
        expect(clock() < deadline, f"the trace did not show the markers {wanted} within {wait_s:.0f} s: {last}")
        sleep(0.5)


def run_session(
    call: ToolCall,
    wait_s: float = 120.0,
    log: Callable[[str], None] = print,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    """One whole session. Returns what it saw; raises Failure on the first check that does not hold."""
    report: dict[str, Any] = {"pictures": 0, "plays": 0}

    session = wait_for_session(call, wait_s, sleep, clock)
    log(f"session: {json.dumps(session)}")
    expect(session.get("input") is True, "the session does not allow input")
    expect(session.get("ended") is False and session.get("playing") is False, "the session is not fresh")
    expect(str(session.get("trace", "")).lower().endswith(".shtrace"), f"no trace file is named: {session.get('trace')}")

    # Look: a picture, or the refusal when another window is in front.
    look = call("live_screenshot", {"label": "smoke"})
    if is_error(look):
        refused("live_screenshot", look, NOT_IN_FRONT)
        report["in_front"] = False
        log("the game window is not in front: no picture, as it should be")
    else:
        first = check_picture("live_screenshot", look, "smoke", 1280)
        report["in_front"] = True
        report["pictures"] += 1
        log(f"picture: {first['width']}x{first['height']}, {first['bytes']} bytes, blank {first['blank']}")
        small = check_picture("live_screenshot (max_side 320)", call("live_screenshot", {"label": "smoke-small", "max_side": 320}), "smoke-small", 320)
        report["pictures"] += 1
        expect(small.get("changed_bits") is not None, "the second picture was not compared with the first")
        log(f"scaled picture: {small['width']}x{small['height']}, {small['changed_bits']} of 64 bits changed")

    # What the server refuses before anything reaches the game.
    refused("live_screenshot", call("live_screenshot", {"label": "../outside"}), "label must be")
    refused("live_screenshot", call("live_screenshot", {"max_side": 100000}), "max_side must be")
    for combo, why in REFUSED_KEYS:
        refused("live_play", call("live_play", {"script": {"name": "refused", "steps": [{"press": combo}]}}), why)

    # Play markers, a picture step and waits.
    play = data_of("live_play", call("live_play", {"script": MARKERS, "wait_s": 20}))
    report["plays"] += 1
    log(f"markers play: {json.dumps(play)}")
    expect(play.get("playing") is False and play.get("completed") is True, f"the markers play did not complete: {play}")
    expect(play.get("actions") == MARKERS_ACTIONS and play.get("sent") == MARKERS_ACTIONS, f"expected {MARKERS_ACTIONS} actions sent: {play}")
    expect(play.get("refused_clicks") == 0, f"a play without clicks refused clicks: {play}")
    script_pictures = play.get("screenshots")
    expect(script_pictures in (0, 1), f"the play took {script_pictures} pictures, expected 0 or 1")
    report["pictures"] += script_pictures

    # A key press: out at once with the game in front; waiting, then stopped, without.
    keys = data_of("live_play", call("live_play", {"script": KEYS, "wait_s": 5}))
    report["plays"] += 1
    log(f"keys play: {json.dumps(keys)}")
    if keys.get("playing") is True:
        expect(keys.get("waiting_for") == NOT_IN_FRONT, f"the keys play is still running but not waiting for the window: {keys}")
        stopped = data_of("live_play_status", call("live_play_status", {"stop": True}))
        expect(stopped.get("playing") is False and stopped.get("completed") is False, f"the stopped play reads {stopped}")
        report["input_sent"] = False
        log("input waited for the game window and was stopped")
    else:
        expect(keys.get("completed") is True, f"the keys play did not complete: {keys}")
        report["input_sent"] = True
        log("the key press went out")
    idle = data_of("live_play_status", call("live_play_status", {}))
    expect(idle.get("playing") is False, f"a play is still running: {idle}")

    # The trace so far holds the markers, and the trace tools read it.
    trace = wait_for_markers(call, WANTED_MARKERS, 30.0, sleep, clock)
    log(f"trace: {trace.get('windows')} windows, {trace.get('events')} events, to {trace.get('end_ms')} ms")
    index = trace.get("trace")
    expect(isinstance(index, int), f"live_trace named no trace index: {trace}")
    around = {"trace": index, "event": "script", "detail": "smoke_b"}
    data_of("trace_around", call("trace_around", around))

    status = data_of("live_status", call("live_status", {})).get("session") or {}
    expect(status.get("plays") == report["plays"], f"the game counted {status.get('plays')} plays, this script started {report['plays']}")
    expect(
        isinstance(status.get("screenshots"), int) and status["screenshots"] >= report["pictures"],
        f"the game counted {status.get('screenshots')} pictures, this script took {report['pictures']}",
    )

    # The end: nothing more can be played or looked at, and the loaded trace stays readable.
    end = data_of("live_end", call("live_end", {}))
    expect(end.get("ended") is True, f"live_end answered {end}")
    log("the session has ended")
    expect(is_error(call("live_screenshot", {})), "a picture was taken after the end")
    expect(is_error(call("live_play", {"script": MARKERS, "wait_s": 0})), "a play started after the end")
    data_of("trace_around after the end", call("trace_around", around))
    return report


def planned_trials(plan: dict[str, Any]) -> dict[str, int]:
    """Trials a plan wants, by action: each wish's own action and its controls."""
    wanted: dict[str, int] = {}
    for row in plan.get("progress") or []:
        wanted[str(row.get("action"))] = int(row.get("wanted", 0))
        for control, count in (row.get("controls") or {}).items():
            wanted[str(control)] = int((count or {}).get("wanted", 0))
    return wanted


def labelled_actions(wish: dict[str, Any]) -> list[str]:
    """The actions whose trials are labels for a wish: its own, its negative, its competing ones."""
    return [a for a in [wish.get("action"), wish.get("negative"), *wish.get("competing", [])] if a]


def follow_plan(call: ToolCall, step: dict[str, Any], by_id: dict[str, Any], report: dict[str, Any], log: Callable[[str], None]) -> None:
    """Does what the session tools say comes next until the plan is done: one listed
    action, the picture taken after it, and the verdict on that picture."""
    while step.get("do") != "session_score":
        expect(step.get("do") == "session_act", f"the plan asked for {step.get('do')}: {step.get('why')}")
        action = str(step.get("action"))
        expect(action in by_id, f"the plan asked for {action}, which the directions do not list")
        n = report["plays"]
        expect(n < MAX_DIRECTED_ACTIONS, f"the plan did not end within {MAX_DIRECTED_ACTIONS} actions")
        result = call("session_act", {"action": action})
        sent = data_of("session_act", result)
        report["plays"] += 1
        expect((sent.get("trial"), sent.get("action")) == (n, action), f"action {n} ({action}) was answered as {sent.get('trial')} ({sent.get('action')})")
        if sent.get("playing") is True or "picture_error" in sent:
            # Another window came in front of the game while the session ran: the
            # input waits or the picture is refused. Give the trial up and stop.
            log(f"trial {n} ({action}) lost the game window: {sent.get('waiting_for') or sent.get('picture_error')}")
            call("session_look", {"stop": True, "wait_s": 0})
            report["lost_front"] = True
            return
        picture = check_picture(f"session_act {action}", result, f"t{n:04}-{action}", 1280)
        report["pictures"] += 1
        report["last_picture_ms"] = picture.get("t_ms")
        expected = (picture.get("expected") or {}).get("state")
        expect(expected == by_id[action]["to"], f"{action} ends in {by_id[action]['to']}, the answer expects {expected}")
        play = picture.get("play") or {}
        if n == 0:
            # One action at a time: the next one waits for this one's verdict.
            refused("session_act", call("session_act", {"action": action}), "has no verdict yet")
        verdict = data_of("session_confirm", call("session_confirm", {"state": expected, "note": f"smoke: after {action}"}))
        expect((verdict.get("trial"), verdict.get("verdict")) == (n, "as_expected"), f"trial {n} ({action}) was judged {verdict}")
        clean = play.get("completed") is True and play.get("paused_ms") == 0 and play.get("refused_clicks") == 0
        expect(verdict.get("counted") is clean, f"trial {n} ({action}) counted: {verdict.get('counted')}, its play: {play}")
        if play.get("completed") is True:
            report["keys"] += sum(1 for s in by_id[action]["steps"] if "press" in s)
        if clean:
            report["counted"] += 1
            report["counted_by_action"][action] = report["counted_by_action"].get(action, 0) + 1
        else:
            log(f"trial {n} ({action}) does not count: {verdict.get('not_counted')}")
        step = verdict.get("next") or {}


def check_score(name: str, score: dict[str, Any], wish: dict[str, Any], report: dict[str, Any]) -> dict[str, Any]:
    """One wish's score against what this script saw counted. Returns the wish's row."""
    rows = score.get("wishes") or []
    expect(len(rows) == 1 and rows[0].get("wish") == wish["id"], f"{name} did not answer for wish {wish['id']}: {rows}")
    row = rows[0]
    expect(
        (score.get("actions_sent"), score.get("counted")) == (report["plays"], report["counted"]),
        f"{name} counts {score.get('counted')} of {score.get('actions_sent')} actions, this script saw {report['counted']} of {report['plays']}",
    )
    return row


def check_tally(name: str, row: dict[str, Any], wish: dict[str, Any], report: dict[str, Any]) -> dict[str, Any]:
    """Every counted trial of the wish is in the score: as a valid trial, or left out with a reason."""
    labelled = sum(report["counted_by_action"].get(a, 0) for a in labelled_actions(wish))
    trials = row.get("trials") or {}
    dropped = sum((row.get("dropped") or {}).values())
    expect(row.get("not_in_trace") == 0, f"{name}: the trace lacks the marker of {row.get('not_in_trace')} counted trials")
    expect(
        sum(trials.values()) + dropped == labelled,
        f"{name}: {labelled} trials counted for the wish, the score has {trials} and {dropped} left out",
    )
    expect(isinstance(row.get("functions"), list), f"{name} lists no functions: {row}")
    positives = trials.get(f"positive/{wish['action']}", 0)
    controls = sum(count for group, count in trials.items() if not group.startswith("positive/"))
    if positives >= 2 and controls >= 1:
        expect(row.get("status") == "scored", f"{name}: {positives} positive trials and {controls} controls, but the status is {row.get('status')}")
    return {"status": row.get("status"), "trials": trials, "dropped": dropped, "functions": len(row["functions"])}


def wait_for_score(
    call: ToolCall, wish: dict[str, Any], report: dict[str, Any], wait_s: float, sleep: Callable[[float], None], clock: Callable[[], float]
) -> dict[str, Any]:
    """Asks for the wish's score until the growing trace reaches past the last trial
    (the recorder writes once a window)."""
    deadline = clock() + wait_s
    reach = int(report.get("last_picture_ms") or 0) + AFTER_MS
    while True:
        score = data_of("session_score", call("session_score", {"wish": wish["id"]}))
        row = check_score("session_score", score, wish, report)
        if row.get("not_in_trace") == 0 and int(score.get("end_ms") or 0) >= reach:
            return row
        expect(
            clock() < deadline,
            f"the trace did not reach past the last trial within {wait_s:.0f} s: it ends at {score.get('end_ms')} ms, needed {reach}; {row.get('not_in_trace')} markers missing",
        )
        sleep(0.5)


def read_file(path: str) -> bytes:
    with open(path, "rb") as file:
        return file.read()


def check_journal(raw: bytes, directions: dict[str, Any], by_id: dict[str, Any], report: dict[str, Any]) -> None:
    """The journal the server wrote: every action as sent and as judged, and no picture."""
    expect(len(raw) <= MAX_JOURNAL_BYTES and b"jpeg_base64" not in raw and b"/9j/" not in raw, "the journal holds a picture")
    journal = json.loads(raw.decode("utf-8"))
    expect(journal.get("schema") == JOURNAL_SCHEMA, f"the journal's schema is {journal.get('schema')}")
    expect(
        (journal.get("directions"), journal.get("version")) == (directions["id"], directions["version"]),
        f"the journal is of directions {journal.get('directions')} v{journal.get('version')}",
    )
    expect(journal.get("ended") is True, "the journal of an ended session does not say so")
    expect(journal.get("lead_ms") == LEAD_MS, f"the journal's lead is {journal.get('lead_ms')} ms")
    expect(str(journal.get("trace", "")).lower().endswith(".shtrace"), f"the journal names no trace: {journal.get('trace')}")
    trials = journal.get("trials") or []
    expect(len(trials) == report["plays"], f"the journal has {len(trials)} actions, this script sent {report['plays']}")
    counted = [t for t in trials if t.get("counted") is True]
    expect(len(counted) == report["counted"], f"the journal counts {len(counted)} trials, this script saw {report['counted']}")
    for n, trial in enumerate(trials):
        expect(trial.get("n") == n and trial.get("action") in by_id, f"journal entry {n} is {trial.get('n')} ({trial.get('action')})")
    for trial in counted:
        expect(
            (trial.get("verdict"), trial.get("saw"), trial.get("completed"), trial.get("paused_ms")) == ("as_expected", by_id[trial["action"]]["to"], True, 0),
            f"the journal counts a trial that was not clean: {trial}",
        )
        expect(str(trial.get("picture", "")).endswith(".jpg"), f"a counted trial has no picture: {trial}")


def run_directed(
    call: ToolCall,
    directions: dict[str, Any],
    wait_s: float = 120.0,
    log: Callable[[str], None] = print,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
    read: Callable[[str], bytes] = read_file,
) -> dict[str, Any]:
    """One whole directed session. Returns what it saw; raises Failure on the first check that does not hold."""
    report: dict[str, Any] = {"directed": True, "pictures": 0, "plays": 0, "keys": 0, "counted": 0, "counted_by_action": {}}
    by_id = {a["id"]: a for a in directions["actions"]}
    states = [s["id"] for s in directions["states"]]
    start = directions["start"]
    wish = next(w for w in directions["wishes"] if w.get("action"))

    session = wait_for_session(call, wait_s, sleep, clock)
    log(f"session: {json.dumps(session)}")
    expect(session.get("input") is True, "the session does not allow input")
    expect(session.get("ended") is False and session.get("playing") is False, "the session is not fresh")

    # The brief: these directions as text, and a plan made from their wishes.
    brief = data_of("session_brief", call("session_brief", {}))
    named = brief.get("directions") or {}
    expect(
        (named.get("id"), named.get("version")) == (directions["id"], directions["version"]),
        f"the brief is of directions {named.get('id')} v{named.get('version')}",
    )
    text = str(brief.get("brief", ""))
    for word in [*states, *by_id, wish["id"]]:
        expect(word in text, f"the brief does not mention {word}")
    plan = brief.get("plan") or {}
    wanted = planned_trials(plan)
    expect(plan.get("trials") == sum(wanted.values()) and wanted, f"the plan has {plan.get('trials')} trials, its wishes want {wanted}")
    expect(wanted.get(wish["action"]) == wish.get("repeats", 6), f"wish {wish['id']} repeats {wish.get('repeats', 6)} times, the plan wants {wanted}")
    expect((brief.get("next") or {}).get("do") == "session_look", f"a fresh session should look first: {brief.get('next')}")
    log(f"plan: {plan.get('trials')} trials: {json.dumps(wanted)}")

    # Nothing is sent before the model has said which state the game shows.
    refused("session_act", call("session_act", {"action": wish["action"]}), "the state of the game is not known")
    refused("session_act", call("session_act", {"action": "no.such.action"}), "is not an action of these directions")
    refused("session_confirm", call("session_confirm", {"state": start}), "there is no new picture to judge")

    look = call("session_look", {})
    if is_error(look):
        refused("session_look", look, NOT_IN_FRONT)
        report["in_front"] = False
        log("the game window is not in front: no picture, so no state and no action")
        refused("session_act", call("session_act", {"action": wish["action"]}), "the state of the game is not known")
    else:
        first = check_picture("session_look", look, "look", 1280)
        report["in_front"] = True
        report["pictures"] += 1
        listed = [s.get("id") for s in first.get("states") or []]
        expect(listed == states, f"session_look lists the states {listed}, the directions have {states}")
        expect((first.get("next") or {}).get("do") == "session_confirm", f"a picture should be judged next: {first.get('next')}")
        refused("session_confirm", call("session_confirm", {"state": "no.such.state"}), "is not a state of these directions")
        seen = data_of("session_confirm", call("session_confirm", {"state": start, "note": "smoke: the first look"}))
        expect(seen.get("state") == start, f"the confirmed state is {seen.get('state')}")
        follow_plan(call, seen.get("next") or {}, by_id, report, log)
        log(f"plan followed: {report['plays']} actions, {report['counted']} counted: {json.dumps(report['counted_by_action'])}")

    # The result of the wish, once the trace has caught up with the last trial.
    scored = report["in_front"] and not report.get("lost_front")
    if scored:
        row = wait_for_score(call, wish, report, 30.0, sleep, clock)
        report["score"] = check_tally("session_score", row, wish, report)
        log(f"score: {json.dumps(report['score'])}")

    # The end: nothing more is sent or looked at, and the journal is closed.
    end = data_of("session_end", call("session_end", {}))
    expect(end.get("ended") is True, f"session_end answered {end}")
    expect(
        (end.get("actions_sent"), end.get("counted")) == (report["plays"], report["counted"]),
        f"session_end counts {end.get('counted')} of {end.get('actions_sent')} actions, this script saw {report['counted']} of {report['plays']}",
    )
    log("the session has ended")
    refused("session_act", call("session_act", {"action": wish["action"]}), ENDED)
    refused("session_look", call("session_look", {}), ENDED)
    refused("session_confirm", call("session_confirm", {"state": start}), ENDED)
    if scored:
        check_score("session_score after the end", data_of("session_score after the end", call("session_score", {"wish": wish["id"]})), wish, report)
    path = end.get("journal")
    expect(isinstance(path, str) and path.endswith(".json"), f"session_end names no journal: {path}")
    check_journal(read(path), directions, by_id, report)
    report["journal"] = re.split(r"[\\/]", path)[-1]
    log(f"journal: {report['journal']}")
    return report


def review_session(call: ToolCall, directions: dict[str, Any], earlier: dict[str, Any], log: Callable[[str], None] = print) -> dict[str, Any]:
    """Reads an earlier directed session back from its journal and its finished trace, with no game."""
    wish = next(w for w in directions["wishes"] if w.get("action"))
    name = earlier.get("journal")
    expect(isinstance(name, str) and name, f"the earlier report names no journal: {earlier}")
    brief = data_of("session_brief", call("session_brief", {}))
    expect(name in (brief.get("journals") or []), f"session_brief does not list the journal {name}: {brief.get('journals')}")
    refused("session_score", call("session_score", {"journal": "no-such-journal.json"}), "no-such-journal.json")
    score = data_of("session_score", call("session_score", {"journal": name, "wish": wish["id"]}))
    row = check_score("session_score of the journal", score, wish, earlier)
    expect("progress" not in score, "the score of an earlier session reports the progress of this one")
    tally = check_tally("session_score of the journal", row, wish, earlier)
    # The finished trace holds at least what the growing one held.
    for group, count in ((earlier.get("score") or {}).get("trials") or {}).items():
        expect(tally["trials"].get(group, 0) >= count, f"the finished trace has {tally['trials'].get(group, 0)} trials of {group}, the session had {count}")
    log(f"score from the journal: {json.dumps(tally)}")
    # With no game, nothing can be looked at or sent.
    expect(is_error(call("session_look", {})), "a picture was taken with no game")
    expect(is_error(call("session_act", {"action": wish["action"]})), "an action was sent with no game")
    return {"review": True, "journal": name, "score": tally}


class StdioClient:
    """JSON-RPC with an MCP server over its stdin and stdout, one message a line."""

    def __init__(self, argv: list[str]) -> None:
        # Bytes, not text: no newline translation on Windows.
        self.proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE)  # noqa: S603
        self.lines: queue.Queue[bytes | None] = queue.Queue()
        self.notifications: list[dict[str, Any]] = []
        self.last_id = 0
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self) -> None:
        assert self.proc.stdout is not None
        for line in self.proc.stdout:
            self.lines.put(line)
        self.lines.put(None)

    def _send(self, message: dict[str, Any]) -> None:
        assert self.proc.stdin is not None
        self.proc.stdin.write((json.dumps(message) + "\n").encode("utf-8"))
        self.proc.stdin.flush()

    def notify(self, method: str) -> None:
        self._send({"jsonrpc": "2.0", "method": method})

    def request(self, method: str, params: dict[str, Any] | None = None, timeout: float = 90.0) -> dict[str, Any]:
        self.last_id += 1
        message: dict[str, Any] = {"jsonrpc": "2.0", "id": self.last_id, "method": method}
        if params is not None:
            message["params"] = params
        self._send(message)
        deadline = time.monotonic() + timeout
        while True:
            try:
                line = self.lines.get(timeout=max(0.01, deadline - time.monotonic()))
            except queue.Empty:
                raise Failure(f"no answer to {method} within {timeout:.0f} s") from None
            expect(line is not None, f"the server closed its output before answering {method}")
            if not line.strip():
                continue
            reply = json.loads(line.decode("utf-8"))
            if "id" not in reply:
                self.notifications.append(reply)
            elif reply["id"] == self.last_id:
                expect("error" not in reply, f"{method}: {reply.get('error')}")
                return reply.get("result") or {}

    def call(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        return self.request("tools/call", {"name": name, "arguments": arguments})

    def close(self) -> int:
        """Ends the input, which ends the server. Returns its exit code."""
        assert self.proc.stdin is not None
        try:
            self.proc.stdin.close()
        except OSError:
            pass
        try:
            return self.proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            raise Failure("the server did not exit when its input ended") from None


def handshake(client: StdioClient) -> list[str]:
    """Initializes the server and returns the names of its tools."""
    init = client.request(
        "initialize",
        {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "ai-session-smoke", "version": "0"}},
    )
    tools_capability = (init.get("capabilities") or {}).get("tools") or {}
    expect(tools_capability.get("listChanged") is True, f"the server does not announce tool list changes: {init}")
    client.notify("notifications/initialized")
    return [str(t.get("name")) for t in client.request("tools/list").get("tools", [])]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n", maxsplit=1)[0])
    parser.add_argument("mcp", help="sledgehammer-mcp(.exe)")
    parser.add_argument("exe", help="the game EXE the developer's harness is running")
    parser.add_argument("--wait-s", type=float, default=120.0, help="how long to wait for the session to come up")
    parser.add_argument("--report", help="write what was seen to this JSON file")
    parser.add_argument("--directions", help="run directions of the game: follow them through the session_* tools")
    parser.add_argument("--review", metavar="REPORT", help="with --directions and --recordings: read the session of this report back from its journal, with no game")
    parser.add_argument("--recordings", metavar="DIR", help="with --review: the folder that holds the session's run folder")
    args = parser.parse_args(argv)
    if (args.review or args.recordings) and not (args.directions and args.review and args.recordings):
        parser.error("--review goes with --directions and --recordings")

    # Whole paths: the server is started without a shell, whatever the folder.
    mcp, exe = os.path.abspath(args.mcp), os.path.abspath(args.exe)
    files = [mcp, exe] + [os.path.abspath(p) for p in (args.directions, args.review) if p]
    for path in files:
        if not os.path.isfile(path):
            print(f"FAILED: no file at {path}", file=sys.stderr)
            return 1
    command = [mcp, exe]
    wanted = ["live_status", "live_screenshot", "live_trace", "live_end", "trace_around"]
    unwanted: list[str] = []
    directions: dict[str, Any] = {}
    earlier: dict[str, Any] = {}
    if args.directions:
        with open(args.directions, encoding="utf-8") as file:
            directions = json.load(file)
        command += ["--directions", os.path.abspath(args.directions)]
        # A directed session sends the listed actions and no script of the model's own.
        wanted += SESSION_TOOLS
        unwanted += ["live_play", "live_play_status"]
    else:
        command.append("--free-play")
        wanted += ["live_play", "live_play_status"]
        unwanted += SESSION_TOOLS
    if args.review:
        with open(args.review, encoding="utf-8") as file:
            earlier = json.load(file)
        command += ["--recordings", os.path.abspath(args.recordings)]
    client = StdioClient(command)
    try:
        tools = handshake(client)
        for name in wanted:
            expect(name in tools, f"the server does not list {name}: {tools}")
        for name in unwanted:
            expect(name not in tools, f"the server lists {name}: {tools}")
        if args.review:
            report = review_session(client.call, directions, earlier)
        elif args.directions:
            report = run_directed(client.call, directions, wait_s=args.wait_s)
        else:
            report = run_session(client.call, wait_s=args.wait_s)
        report["notifications"] = [str(n.get("method")) for n in client.notifications]
        code = client.close()
        expect(code == 0, f"the server exited with code {code}")
    except Failure as failure:
        print(f"FAILED: {failure}", file=sys.stderr)
        if client.proc.poll() is None:
            client.proc.kill()
        return 1
    if args.report:
        with open(args.report, "w", encoding="utf-8") as out:
            json.dump(report, out)
    print(f"ai session smoke passed: {json.dumps(report)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
