"""The play monitor never owns the recording or opts the player into audio."""
from contextlib import ExitStack, redirect_stderr, redirect_stdout
from io import StringIO
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "discovery"))
import passive


class PlayMonitor(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        stack = ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(patch.object(passive, "PRIVATE", self.root))
        # Clearing and restoring the process environment can delete empty
        # values on Windows, interfering with other tests that invoke Git.
        stack.enter_context(patch.object(os, "environ", dict(os.environ)))
        stack.enter_context(redirect_stdout(StringIO()))
        stack.enter_context(redirect_stderr(StringIO()))
        os.environ.pop("SLEDGEHAMMER_PASSIVE_WORKER", None)
        self.play = ["play", "RDR2.exe", "--story-mode", "--watch"]

    def test_launch_options_are_independent(self):
        options = passive.parse(self.play)
        self.assertTrue(options.background)
        self.assertFalse(options.voice or options.offload)
        self.assertIsNone(options.save_minutes)
        options = passive.parse(["play", "Game.exe"])
        self.assertFalse(options.background or options.watch)
        for invalid in (["play", "RDR2.exe", "--watch"], [*self.play, "--save-minutes", "0"],
                        [*self.play, "--save-minutes", "1001"], [*self.play, "--screens-only", "--offload"],
                        [*self.play, "--screens-only", "--save-minutes", "10"], ["watch", "run", "--demo"]):
            with self.subTest(invalid=invalid), self.assertRaises(SystemExit):
                passive.parse(invalid)

    def test_missing_viewer_fails_before_recording(self):
        with patch.object(passive.subprocess, "Popen") as launch, self.assertRaisesRegex(
                FileNotFoundError, "build-monitor"):
            passive.main(["--tools", str(self.root), *self.play])
        launch.assert_not_called()
        self.assertFalse(list(self.root.iterdir()))

    def test_preview_and_reattach_never_start_a_recorder(self):
        with patch.object(passive, "monitor", return_value=0) as show, \
                patch.object(passive, "execute") as execute, patch.object(passive.subprocess, "Popen") as launch:
            self.assertEqual(passive.main(["watch", "--demo", "--once"]), 0)
            show.assert_called_once_with(passive.TOOLS, None, once=True)
            with self.assertRaises(FileNotFoundError):
                passive.main(["watch", "--play"])
            old, new, empty, other = [self.root / name for name in
                                     ("passive-play-old", "passive-play-new", "passive-play-empty", "passive-files-a")]
            for folder in (old, new, empty, other):
                folder.mkdir()
                if folder != empty:
                    passive.status(folder, "recording")
            with patch.object(passive.progress, "started", side_effect=lambda p: int(p == new)):
                self.assertEqual(passive.main(["watch", "--play"]), 0)
                show.assert_called_with(passive.TOOLS, new, once=False)
                self.assertEqual(passive.main(["watch", str(old), "--once"]), 0)
                show.assert_called_with(passive.TOOLS, old, once=True)
            with self.assertRaises(ValueError):
                passive.main(["watch", "--play", str(other)])
            execute.assert_not_called()
            launch.assert_not_called()

    def test_one_background_worker_one_monitor(self):
        def start(cmd, **kwargs):
            folder = Path(kwargs["env"]["SLEDGEHAMMER_PASSIVE_WORKER"])
            self.assertEqual(folder.parent, self.root)
            self.assertEqual(cmd[-len(self.play):], self.play)
            passive.status(folder, "recording", recorder=555)
            return Mock(pid=555, **{"poll.return_value": None})

        with patch.object(passive, "monitor_binary"), patch.object(passive, "monitor", return_value=0) as show, \
                patch.object(passive.subprocess, "Popen", side_effect=start) as launch:
            self.assertEqual(passive.main(self.play), 0)
            folder, = self.root.iterdir()
            show.assert_called_once_with(passive.TOOLS, folder)
            os.environ["SLEDGEHAMMER_PASSIVE_WORKER"] = str(folder)
            with patch.object(passive, "command") as record:
                passive.main([*self.play, "--offload", "--save-minutes", "10", "--voice", "--capture-only"])
            cmd, log = record.call_args.args
            self.assertEqual(cmd[-4:], ["--offload", "--save", "10", "--voice"])
            self.assertNotIn("--watch", cmd)
            self.assertEqual(log, folder / "recorder.log")
            self.assertTrue(passive.read(folder / "status.json")["capture_only"])
            show.assert_called_once()
            launch.assert_called_once()

    def test_worker_exits_before_setting_a_reason(self):
        def start(cmd, **kwargs):
            passive.status(Path(kwargs["env"]["SLEDGEHAMMER_PASSIVE_WORKER"]), "starting recorder")
            return Mock(returncode=1, **{"poll.return_value": 1})

        with patch.object(passive, "monitor_binary"), patch.object(passive, "monitor") as show, \
                patch.object(passive.subprocess, "Popen", side_effect=start), \
                self.assertRaisesRegex(RuntimeError, "progress.log"):
            passive.main(self.play)
        show.assert_not_called()


if __name__ == "__main__":
    unittest.main()
