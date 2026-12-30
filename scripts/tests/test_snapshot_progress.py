"""Progress stays useful for snapshots started before the terminal viewer existed."""
from contextlib import redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "discovery"))
import bridge
import passive
import snapshot_progress as progress


class Terminal(StringIO):
    def isatty(self):
        return True


class SnapshotProgress(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        self.run_dir = self.root / "passive-snapshot-example"
        self.run_dir.mkdir()
        self.log = self.run_dir / "snapshot.log"
        self.out = StringIO()

    def state(self, phase, **kwargs):
        raw = json.dumps(dict(status=phase, worker=os.getpid(), **kwargs))
        (self.run_dir / "status.json").write_text(raw, encoding="utf-8")

    def finish(self):
        self.state("finished", started=100, updated=226)
        bridge.write(self.run_dir / "summary.json", dict(
            snapshot=dict(types=4, fields=1200, named_types=2, named_fields=30),
            comparison=dict(added=1, new_field_names=5)))
        (self.run_dir / "index.html").touch()

    def test_watch_legacy_snapshot_to_completion(self):
        def advance():
            self.state("letting the game load", game_pid=12)
            yield
            self.state(progress.COPYING)
            yield
            self.log.write_text("  1.0 s  2100 MB of data copied, 2 MB of them could not be read\n"
                                "  2.5 s  names and pointers marked\n", encoding="utf-8")
            yield
            with self.log.open("a", encoding="utf-8") as stream:
                stream.write("candidate diagnostic\n" * 4000)
                stream.write("  15.1 s  unnamed lists: 40% scanned\n  32.5 s  list owners: 10% scanned\n")
            yield
            self.finish()
            yield

        self.state("waiting for game")
        with patch.object(progress.time, "sleep", side_effect=advance()), \
                patch.object(passive, "command") as command, redirect_stdout(self.out):
            self.assertEqual(passive.main(["watch", str(self.run_dir)]), 0)
        command.assert_not_called()
        text = self.out.getvalue()
        for label in ("Waiting for the game", "PID 12", "copying data", "2,100 MiB", "2 MiB unreadable",
                      "Scanning named lists", "Checking list owners  10%", "[02:06] Snapshot finished.",
                      "1,200 fields", "2 types and 30 fields", "5 new field names", "index.html"):
            self.assertIn(label, text)
        self.assertEqual(text.count("You can close the game"), 1)
        self.assertNotIn("candidate diagnostic", text)

    def test_default_and_explicit_selection(self):
        with self.assertRaises(FileNotFoundError):
            progress.locate(self.root, None)
        self.state("cancelled")
        older = self.root / "passive-snapshot-older"
        older.mkdir()
        passive.status(older, "finished")
        with patch.object(progress, "started", side_effect=lambda p: int(p == self.run_dir)):
            self.assertEqual(progress.locate(self.root, None), self.run_dir)
            self.assertEqual(progress.locate(self.root, older), older)
        with patch.object(passive, "PRIVATE", self.root), redirect_stdout(self.out), \
                patch.object(progress.time, "sleep") as sleep:
            self.assertEqual(passive.main(["watch", str(self.run_dir), "--once"]), 0)
            sleep.assert_not_called()
            self.assertIn("Cancelled", self.out.getvalue())

    def test_once_is_read_only_and_shows_the_remaining_delay(self):
        self.state("letting the game load", started=20, game="Example.exe", game_pid=8, deadline=90)
        with redirect_stdout(self.out), patch.object(progress.time, "time", return_value=68.9), \
                patch.object(progress.time, "sleep") as sleep, patch.object(progress, "worker_exited") as probe:
            self.assertEqual(progress.watch(self.run_dir, once=True), 0)
        sleep.assert_not_called()
        probe.assert_not_called()
        self.assertIn("[00:48] Found Example.exe (PID 8). Loading  (00:22 left)", self.out.getvalue())
        self.assertEqual(list(self.run_dir.iterdir()), [self.run_dir / "status.json"])

    def test_terminal_refresh_and_sparse_redirected_output(self):
        with redirect_stdout(Terminal()) as tty, \
                patch.object(progress.shutil, "get_terminal_size", return_value=os.terminal_size((80, 25))):
            display = progress.Display(10)
            display.show("Scanning  5%", end=11)
            display.show("Scanning  10%", end=12)
            display.show("Writing", end=13, final=True)
        self.assertIn("\r[00:02] Scanning  10%\n[00:03] Writing\n", tty.getvalue())
        with redirect_stdout(self.out):
            display = progress.Display(0)
            for t in range(18):
                display.show("Waiting", end=t)
        self.assertEqual(self.out.getvalue().splitlines(), ["[00:00] Waiting", "[00:15] Waiting"])

    def test_interrupt_detaches_and_dead_worker_is_reported(self):
        self.state("waiting for game")
        with redirect_stdout(self.out), patch.object(progress.time, "sleep", side_effect=KeyboardInterrupt):
            self.assertEqual(progress.watch(self.run_dir), 0)
        self.assertFalse((self.run_dir / "stop").exists())
        self.assertEqual(bridge.read(self.run_dir / "status.json")["status"], "waiting for game")
        with redirect_stdout(self.out), patch.object(progress, "worker_exited", return_value=True):
            self.assertEqual(progress.watch(self.run_dir), 1)
        self.assertIn("Worker exited", self.out.getvalue())
        self.assertNotIn("finished", self.out.getvalue())

    def test_worker_exit_rereads_final_status(self):
        self.state("waiting for game")
        def done():
            self.finish()
            return 0
        with redirect_stdout(self.out):
            self.assertEqual(progress.watch(self.run_dir, worker=Mock(poll=done)), 0)
        self.assertIn("Snapshot finished.", self.out.getvalue())

    def test_missing_report_and_failed_attempt_do_not_announce_success(self):
        with redirect_stdout(self.out):
            self.state("finished")
            with self.assertRaises(FileNotFoundError):
                progress.watch(self.run_dir)
            self.state("failed", reason="game did not open")
            self.assertEqual(progress.watch(self.run_dir), 1)
        self.assertIn("Failed. game did not open", self.out.getvalue())
        self.assertNotIn("Snapshot finished", self.out.getvalue())

    def test_foreground_snapshot_handles_an_empty_result(self):
        def no_list(args, log, **kwargs):
            log.write_text("8 MB of data copied, 0 MB of them could not be read", encoding="utf-8")
            raise RuntimeError("no list of types found in this game's data")

        with patch.object(passive, "PRIVATE", self.root), redirect_stdout(self.out), \
                patch.object(passive, "command", side_effect=no_list):
            self.assertIsNone(passive.main(["snapshot", "Example.exe"]))
        self.assertIn("No type list detected", self.out.getvalue())
        self.assertIn("8 MiB", self.out.getvalue())
        self.assertIn("index.html", self.out.getvalue())

    def test_background_follows_only_when_interactive_and_not_detached(self):
        def launch(*args, **kwargs):
            folder = Path(kwargs["env"]["SLEDGEHAMMER_PASSIVE_WORKER"])
            passive.status(folder, "waiting for game")
            return Mock(pid=32, poll=Mock(return_value=None))

        for flags, console, follow in [(["--background"], Terminal(), True),
                                       (["--background"], StringIO(), False), (["--detach"], Terminal(), False)]:
            with self.subTest(flags=flags, follow=follow), patch.object(passive, "PRIVATE", self.root), \
                    patch.object(passive.subprocess, "Popen", side_effect=launch), \
                    patch.object(progress, "watch", return_value=0) as watch, redirect_stdout(console):
                self.assertEqual(passive.main(["snapshot", "Example.exe", *flags]), 0)
                self.assertEqual(watch.call_args.kwargs.get("once", False), not follow)
                self.assertEqual("Ctrl+C" in console.getvalue(), follow)
