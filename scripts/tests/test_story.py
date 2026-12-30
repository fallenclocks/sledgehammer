"""Offline tests for the screen-only Story Mode coach."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "discovery"))
from story import Coach, classify


class StoryTests(unittest.TestCase):
    def test_cues(self):
        for text in ("map", "zoom zoom", "read use", "satchel", "index",
                     "Find the world map. Leave its controls visible.",
                     "Find the satchel. View only. Do not use items."):
            with self.subTest(text=text):
                self.assertEqual(classify(text)[0], "unknown")
        self.assertEqual(classify("INDEX  Zoom")[0], "map")
        self.assertEqual(classify("SATCHEL / Tonics")[0], "satchel")
        self.assertEqual(classify("Set waypoint SATCHEL Tonics")[0], "unknown")

    def test_held_screens_and_revisits(self):
        c = Coach()
        for index, text in enumerate(["set waypoint", "satchel provisions"] * 2):
            for n in range(3):
                c.accept(classify(text), index*4+n)
                self.assertEqual(len(c.visits), index + (n > 0))
        self.assertEqual(c.reason, "complete")
        self.assertTrue(c.message().startswith("STOP"))

    def test_no_recount_after_a_gap(self):
        c = Coach()
        for i, text in enumerate(["index zoom", "", "index zoom", "index zoom",
                                   "", "index zoom", "index zoom"]):
            c.accept(classify(text), i)
        self.assertEqual(len(c.visits), 1)
        c.accept(classify("index zoom"), 130)
        self.assertIn("no new", c.reason)

    def test_hazards_win_and_stop_latches(self):
        for hazard in ["Online", "Join session", "Wanted", "Are you sure?", "purchase"]:
            c = Coach()
            c.accept(classify("INDEX Zoom " + hazard), 1)
            c.accept(classify("INDEX Zoom"), 2)
            c.accept(classify("INDEX Zoom"), 3)
            self.assertTrue(c.message().startswith("STOP"))
            self.assertFalse(c.visits)

    def test_two_unrelated_map_cues_are_insufficient(self):
        c = Coach()
        c.accept(classify("INDEX zoom"), 1)
        c.accept(classify("set waypoint"), 2)
        self.assertFalse(c.visits)
