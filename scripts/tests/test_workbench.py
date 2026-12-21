"""Check the workbench gate independently of any Rust binaries."""
import importlib.util
import json
import tempfile
from pathlib import Path
import unittest


spec = importlib.util.spec_from_file_location("workbench", Path(__file__).parents[1] / "check-workbench.py")
workbench = importlib.util.module_from_spec(spec)
spec.loader.exec_module(workbench)


class GameGate(unittest.TestCase):
    def test_only_expected_redacted_brief_is_allowed(self):
        root = Path("game check").resolve()
        discover, project, exe = root / "discover", root / "project", root / "target.exe"
        argv = [str(discover), "goals", "brief", "--project", str(project), "--exe",
                str(exe), "--goal", "sample", "--redact", "--json"]
        workbench.check_brief_args(argv, discover, project, exe)
        for index, value in ((0, str(exe)), (2, "approve"), (4, str(root)), (6, str(discover)),
                             (8, "--live"), (9, "--verbose")):
            with self.subTest(index=index), self.assertRaises(ValueError):
                workbench.check_brief_args(argv[:index] + [value] + argv[index + 1:], discover, project, exe)


class NumericGate(unittest.TestCase):
    def setUp(self):
        self.truth = {"health.get": 100, "health.set": 200, "health.value": 40}
        self.report = dict(trust="unsigned", compatible=False, features=[
            dict(name="health.get", enabled=True, dependencies=[
                dict(id=90, optional=False, location=100, reason=None),
                dict(id=91, optional=True, reason="held")]),
            dict(name="health.set", enabled=False, dependencies=[
                dict(id=91, optional=False, reason="held")]),
            dict(name="health.value", enabled=True, dependencies=[
                dict(id=75, optional=False, location=40, reason=None)])])

    def test_optional_hold(self):
        workbench.verify_numeric(self.report, self.truth, True)
        self.report["features"][0]["dependencies"][1]["location"] = 200
        with self.assertRaisesRegex(ValueError, "held"):
            workbench.verify_numeric(self.report, self.truth, True)

    def test_stale_offset(self):
        self.report["features"][2]["dependencies"][0]["location"] = 32
        with self.assertRaisesRegex(ValueError, "wrong numeric"):
            workbench.verify_numeric(self.report, self.truth, True)

    def test_disabled_reader(self):
        self.report["features"][0]["enabled"] = False
        with self.assertRaisesRegex(ValueError, "isolation"):
            workbench.verify_numeric(self.report, self.truth, True)


class ExampleGate(unittest.TestCase):
    def test_export_is_selective_and_exclusive(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            req = root / "requirements.json"
            req.write_text("{}")
            dest = root / "example with spaces"
            revision = "a" * 64
            for version in "ABC":
                folder = root / version
                project = folder / "project"
                snapshot = project / "revisions" / revision
                snapshot.mkdir(parents=True)
                (project / "project.json").write_text(json.dumps(dict(revision=revision)))
                for name in ("sources.jsonl", "summary.json", "observations.json", "extra.json"):
                    (snapshot / name).write_text("{}")
                (folder / "package").mkdir()
                for name in ("package/manifest.json", "package/table.shrt", "sample.exe",
                             "compatibility.json", "project/cache.bin", "package/notes.txt"):
                    (folder / name).write_text("synthetic")
            (root / "D/package").mkdir(parents=True)
            for name in ("package/manifest.json", "package/table.shrt", "compatibility.json"):
                (root / "D" / name).write_text("restored")
            workbench.save_example(dest, root, req, None)
            self.assertFalse((dest / "D/project").exists())
            self.assertIn("--project C/project --package D/package", (dest / "README.md").read_text())
            files = [f.name for f in dest.rglob("*") if f.is_file()]
            self.assertEqual(len(files), 26)
            self.assertEqual(files.count("table.shrt"), 4)
            self.assertFalse({"extra.json", "sample.exe", "cache.bin", "notes.txt"} & set(files))
            (dest / "README.md").write_text("keep")
            with self.assertRaises(FileExistsError):
                workbench.save_example(dest, root, req, None)
            self.assertEqual((dest / "README.md").read_text(), "keep")

    def test_required_hold_must_not_disable_optional_reader(self):
        page = dict(build="digest", total=4, headline="demo.health release 3 2 of 3 features enabled",
                    note="Unsigned local preview. Parent digest checked.",
                    rows=[["Enabled", ""], ["Enabled held (optional)", ""],
                          ["Withheld held (required)", ""], ["Enabled", "Field offset changed"]])
        workbench.verify_page(page, "C", "digest")
        page["rows"][1][0] = "Withheld held (optional)"
        with self.assertRaisesRegex(ValueError, "hold"):
            workbench.verify_page(page, "C", "digest")

    def test_restoration_requires_same_build_and_both_requests(self):
        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp) / "C/package"
            parent.mkdir(parents=True)
            (parent / "manifest.json").write_text("C")
            (parent.parent / "sample.exe").write_text("synthetic")
            build = workbench.digest(parent.parent / "sample.exe")
            rows = [dict(feature=f"health.{feature}", id=number, optional=i == 1,
                         enabled=True, reason=None, change=change, address_reused=False)
                    for i, (feature, number, change) in enumerate([
                        ("get", "90", "unchanged"), ("get", "91", "restored"),
                        ("set", "91", "restored"), ("value", "75", "unchanged")])]
            impact = dict(schema="sledgehammer.package-impact/1", library="demo.health",
                          build=build, previous_build=build, release=4, rows=rows,
                          parent_sha256=workbench.digest(parent / "manifest.json"),
                          totals=dict(required=3, available=3, optional=1, optional_available=1,
                                      held=0, missing=0, unscored=4))
            workbench.verify_impact(impact, "D", build, parent)
            for i in (1, 2):
                rows[i]["change"] = "unchanged"
                with self.assertRaisesRegex(ValueError, "dependency impact"):
                    workbench.verify_impact(impact, "D", build, parent)
                rows[i]["change"] = "restored"
            impact["build"] = "other"
            with self.assertRaisesRegex(ValueError, "changed build"):
                workbench.verify_impact(impact, "D", "other", parent)

    def test_resolve_tools_reuses_and_validates_prebuilt_bin_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "target/release"
            bins = root / "prebuilt"
            bins.mkdir()
            # Default (no bin_dir) resolves under target without requiring files yet.
            desktop, discover, mcp = workbench.resolve_tools(target, ext=".exe")
            self.assertEqual((desktop, discover, mcp), (
                target / "sledgehammer-desktop.exe",
                target / "sledgehammer-discover.exe",
                target / "sledgehammer-mcp.exe",
            ))
            # Prebuilt bin_dir fails closed when any tool is missing.
            with self.assertRaisesRegex(ValueError, "missing prebuilt tool"):
                workbench.resolve_tools(target, bin_dir=bins, ext=".exe")
            for name in ("sledgehammer-desktop.exe", "sledgehammer-discover.exe", "sledgehammer-mcp.exe"):
                (bins / name).write_bytes(b"stub")
            resolved_bins = workbench.resolve_tools(target, bin_dir=bins, ext=".exe")
            self.assertEqual(resolved_bins, (
                bins / "sledgehammer-desktop.exe",
                bins / "sledgehammer-discover.exe",
                bins / "sledgehammer-mcp.exe",
            ))

