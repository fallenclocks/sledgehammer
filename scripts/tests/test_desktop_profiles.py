"""Data-only Windows distribution staging. No programs are launched by these tests."""
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest import mock
import stat
import sys

spec = importlib.util.spec_from_file_location("profiles", Path(__file__).parents[1] / "check-desktop-profiles.py")
profiles = importlib.util.module_from_spec(spec)
spec.loader.exec_module(profiles)

BASIC = """schema=1
id="demo"
name="Demo"
[[profiles]]
id="sample"
title="Sample"
exe="Sample.exe"
"""
PAIR = """directions="metadata/directions.json"
engine_pack="metadata/engine.json"
check="project-check-v1"
"""


class Staging(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.bundle = Path(temp.name) / "bundle"
        self.bundle.mkdir()
        self.root = Path(temp.name) / "root"
        (self.root / "metadata").mkdir(parents=True)
        self.manifest = self.root / profiles.MANIFEST
        self.manifest.write_text(BASIC, encoding="utf-8")
        for name in ("directions", "engine"):
            (self.root / f"metadata/{name}.json").write_bytes(b'{"sample": 1}\r\n')
        self.helper = self.root / "program.exe"
        self.helper.write_bytes(profiles.synthetic_image())

    def test_explicit_data_only_and_shared_pair(self):
        (self.root / "LICENSE").write_bytes(b"example\r\n")
        self.manifest.write_text('licenses=["LICENSE"]\n' + BASIC + PAIR +
                                 '[[profiles]]\nid="other"\ntitle="Second"\nexe="Sample.exe"\n' + PAIR,
                                 encoding="utf-8")
        profiles.prepare(self.bundle, [self.root], [])
        target = self.bundle / "profiles/demo"
        files = {p.relative_to(target).as_posix() for p in target.rglob("*") if p.is_file()}
        self.assertEqual(files, {"LICENSE", profiles.MANIFEST, "metadata/engine.json", "metadata/directions.json"})
        for name in files:
            self.assertEqual((target / name).read_bytes(), (self.root / name).read_bytes())
        self.assertFalse((self.bundle / "checkers").exists())
        with self.assertRaises(ValueError):
            profiles.prepare(self.bundle, [self.root], [])

    def test_checker_requires_explicit_mapping_and_enabled_manifest(self):
        mapping = f"demo={self.helper}"
        with self.assertRaises(ValueError):
            profiles.prepare(self.bundle, [self.root], [mapping])
        self.manifest.write_text(BASIC + PAIR, encoding="utf-8")
        for entries in [[mapping, mapping], ["demo=relative.exe"], [f"other={self.helper}"]]:
            with self.assertRaises(ValueError):
                profiles.prepare(self.bundle, [self.root], entries)
        profiles.prepare(self.bundle, [self.root], [mapping])
        staged = self.bundle / "checkers/demo.exe"
        self.assertEqual(staged.read_bytes(), self.helper.read_bytes())
        staged.write_bytes(b"changed")
        with self.assertRaises(ValueError):
            profiles.prepare(self.bundle, [], [mapping])

    def test_reject_paths_binary_names_and_collisions(self):
        for name in ["../LICENSE", "/LICENSE", "C:/LICENSE", "sub//LICENSE", "sub\\LICENSE",
                     "aux.txt", "path./LICENSE", "program.exe", "file:stream.txt"]:
            with self.subTest(name=name), self.assertRaises(ValueError):
                profiles.relative(name, True)
        (self.root / "LICENSE").write_bytes(self.helper.read_bytes())
        for extra in ['licenses=["LICENSE"]', 'licenses=["../LICENSE"]', 'command="other"',
                      'licenses=["metadata/engine.json"]']:
            self.manifest.write_text(extra + "\n" + BASIC, encoding="utf-8")
            with self.assertRaises(ValueError):
                profiles.prepare(self.bundle, [self.root], [])
        self.manifest.write_text(BASIC + PAIR.replace("metadata/engine", "Metadata/engine"), encoding="utf-8")
        with self.assertRaises(ValueError):
            profiles.prepare(self.bundle, [self.root], [])
        self.assertEqual(list(self.bundle.iterdir()), [])

    def test_no_pair_and_duplicate_ids(self):
        with self.assertRaises(ValueError):
            profiles.prepare(self.bundle, [self.root, self.root], [])
        profiles.prepare(self.bundle, [self.root], [])
        self.assertEqual(list((self.bundle / "profiles/demo").iterdir()),
                         [self.bundle / "profiles/demo/sledgehammer.toml"])

    def test_existing_bundle_rejects_extras_and_unrecognized_checker(self):
        profiles.prepare(self.bundle, [self.root], [])
        profiles.prepare(self.bundle, [], [])
        for name in ["profiles/demo/hidden.exe", "profiles/demo/LICENSE", "profiles/unlisted.txt",
                     "profiles/NOTICE.txt", "checkers/demo.exe", "checkers/other.exe", "checkers/other.dll"]:
            with self.subTest(name=name):
                path = self.bundle / name
                path.parent.mkdir(exist_ok=True)
                path.write_bytes(profiles.synthetic_image())
                with self.assertRaises(ValueError):
                    profiles.prepare(self.bundle, [], [])
                path.unlink()

    def test_existing_bundle_checks_notice_and_multiple_profiles(self):
        second = self.root.parent / "extra"
        second.mkdir()
        (second / profiles.MANIFEST).write_text('notice="Second"\n' +
            BASIC.replace("demo", "second").replace("sample", "sample-2"), encoding="utf-8")
        self.manifest.write_text('notice="First"\n' + BASIC + PAIR +
            '[[profiles]]\nid="mode-2"\ntitle="Another"\nexe="Sample.exe"\n' + PAIR, encoding="utf-8")
        profiles.prepare(self.bundle, [second, self.root], [])
        profiles.prepare(self.bundle, [], [])
        notice = self.bundle / "profiles/NOTICE.txt"
        notice.unlink()
        with self.assertRaisesRegex(ValueError, "NOTICE.txt"):
            profiles.prepare(self.bundle, [], [])
        notice.write_bytes(profiles.synthetic_image())
        with self.assertRaisesRegex(ValueError, "notice"):
            profiles.prepare(self.bundle, [], [])

    def test_launcher_exclusion_is_profile_specific(self):
        launcher = Path("Launch.exe")
        smoke = mock.Mock()
        profiles.verify_launcher(smoke, launcher, "first", {})
        smoke.assert_called_once_with("--inspect", launcher, reject=True)
        smoke.reset_mock()
        smoke.return_value = {"kind": "game", "slug": "second"}
        profiles.verify_launcher(smoke, launcher, "first", {"launch.exe": {"second"}})
        smoke.assert_called_once_with("--inspect", launcher)
        targets = {"launch.exe": {"second", "third"}}
        with self.assertRaisesRegex(ValueError, "launcher routing"):
            profiles.verify_launcher(smoke, launcher, "first", targets)
        smoke.return_value = {"kind": "choices", "profiles": [{"slug": "second"}, {"slug": "third"}]}
        profiles.verify_launcher(smoke, launcher, "first", targets)
        smoke.return_value["profiles"].append({"slug": "first"})
        with self.assertRaisesRegex(ValueError, "launcher routing"):
            profiles.verify_launcher(smoke, launcher, "first", targets)

    def test_checker_requires_separate_opt_in(self):
        self.manifest.write_text(BASIC + PAIR, encoding="utf-8")
        mapping = f"demo={self.helper}"
        profiles.prepare(self.bundle, [self.root], [mapping])
        base = ["check", str(self.bundle)]
        for extra, allowed in [([], False), (["--checker", mapping], False),
                               (["--checker", mapping, "--exercise-checkers"], True)]:
            with mock.patch.object(sys, "argv", base + extra), mock.patch.object(profiles, "exercise") as run:
                profiles.main()
                self.assertEqual(run.call_args.args[-1], {"demo": self.helper.read_bytes()} if allowed else {})
        with mock.patch.object(sys, "argv", base + ["--exercise-checkers"]), mock.patch("sys.stderr"):
            with self.assertRaises(SystemExit):
                profiles.main()

    def test_mocked_reparse_point(self):
        profiles.prepare(self.bundle, [self.root], [])
        target = self.bundle / "profiles/demo"
        original = Path.lstat

        def linked(path):
            if path == target:
                return mock.Mock(st_mode=stat.S_IFDIR, st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT)
            return original(path)

        with mock.patch.object(Path, "lstat", linked):
            with self.assertRaisesRegex(ValueError, "Linked input"):
                profiles.prepare(self.bundle, [], [])

    def test_oversize_and_links(self):
        self.manifest.write_bytes(b"x" * 65537)
        with self.assertRaises(ValueError):
            profiles.prepare(self.bundle, [self.root], [])
        self.manifest.write_text('licenses=["LICENSE"]\n' + BASIC, encoding="utf-8")
        try:
            (self.root / "LICENSE").symlink_to(self.root / "metadata/engine.json")
        except OSError:
            self.skipTest("Cannot create symbolic links on this host")
        with self.assertRaises(ValueError):
            profiles.prepare(self.bundle, [self.root], [])

    def test_sync_section_allows_checker_and_rejects_unsafe_fields(self):
        sync_toml = (
            '[profiles.sync]\n'
            'protocol="package-sync-v1"\n'
            'library="demo.core"\n'
            'table_path="data/addrlib/demo-ids.json"\n'
            'branch_prefix="sledgehammer"\n'
        )
        self.manifest.write_text(BASIC + sync_toml, encoding="utf-8")
        mapping = f"demo={self.helper}"
        profiles.prepare(self.bundle, [self.root], [mapping])
        self.assertEqual(
            (self.bundle / "checkers/demo.exe").read_bytes(),
            self.helper.read_bytes(),
        )
        # Validate existing bundle with sync-enabled profile and checker.
        profiles.prepare(self.bundle, [], [mapping])

        for bad in [
            sync_toml + 'command="cmd.exe"\n',
            sync_toml.replace("package-sync-v1", "shell-v1"),
            sync_toml.replace("data/addrlib/demo-ids.json", "../escape.json"),
            sync_toml.replace("sledgehammer", "main"),
            sync_toml.replace("demo.core", "-bad"),
        ]:
            fresh = self.bundle.parent / "bad-bundle"
            fresh.mkdir(exist_ok=True)
            self.manifest.write_text(BASIC + bad, encoding="utf-8")
            with self.assertRaises(ValueError, msg=bad):
                profiles.prepare(fresh, [self.root], [])

