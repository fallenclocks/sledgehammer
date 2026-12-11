"""Tests for scripts/release-guard.py. Run: python3 -m unittest discover -s scripts/tests

Each test builds a throwaway Cargo workspace or git repo in a temp directory, so the
guard is exercised against real `cargo metadata` and `cargo tree` output.
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import os
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "release-guard.py"
spec = importlib.util.spec_from_file_location("release_guard", SCRIPT)
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)

# Built by concatenation so this file never carries a real port header itself.
MARK = "Ported from " + "fable-ext:"

WORKSPACE = """\
[workspace]
resolver = "2"
members = [{members}]

[workspace.package]
version = "0.0.0"
edition = "2021"

[workspace.metadata.sledgehammer.release-guard]
developer-feature-prefix = "dev-"
forbidden-binary-strings = ["invoke_sandbox", "ConnectNamedPipe"]
"""


def crate_toml(name: str, ships: str | None, deps: str = "", features: str = "",
               dev_deps: str = "") -> str:
    out = f'[package]\nname = "{name}"\nversion.workspace = true\nedition.workspace = true\n'
    if ships:
        out += f'\n[package.metadata.sledgehammer]\nships = "{ships}"\n'
    out += f"\n[dependencies]\n{deps}\n[features]\n{features}\n"
    if dev_deps:
        out += f"\n[dev-dependencies]\n{dev_deps}\n"
    return out


class Workspace:
    """A temp Cargo workspace. `crates` maps name -> Cargo.toml text."""

    def __init__(self, crates: dict[str, str]):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        members = ", ".join(f'"crates/{n}"' for n in crates)
        (self.root / "Cargo.toml").write_text(WORKSPACE.format(members=members))
        for name, toml in crates.items():
            src = self.root / "crates" / name / "src"
            src.mkdir(parents=True)
            (src / "lib.rs").write_text("")
            (src.parent / "Cargo.toml").write_text(toml)
        subprocess.run(["cargo", "generate-lockfile", "--offline"], cwd=self.root,
                       check=True, capture_output=True)

    def run(self, fn, *args) -> tuple[int, str]:
        buf = io.StringIO()
        cwd = os.getcwd()
        os.chdir(self.root)
        try:
            with contextlib.redirect_stdout(buf):
                code = fn(self.root, *args)
        finally:
            os.chdir(cwd)
        return code, buf.getvalue()

    def close(self):
        self.tmp.cleanup()


DEV_PATH = 'sh-dev = { path = "../sh-dev", optional = true }\n'
DEV_FEATURE = 'dev-probes = ["dep:sh-dev"]\n'


class DepsTests(unittest.TestCase):
    def check(self, crates: dict[str, str]) -> tuple[int, str]:
        ws = Workspace(crates)
        self.addCleanup(ws.close)
        return ws.run(guard.check_deps)

    def test_clean_workspace_passes(self):
        code, out = self.check({
            "sh-rt": crate_toml("sh-rt", "player", DEV_PATH, DEV_FEATURE),
            "sh-dev": crate_toml("sh-dev", "developer"),
        })
        self.assertEqual(code, 0, out)
        self.assertIn("1 player crate(s), 1 developer crate(s)", out)

    def test_developer_feature_in_default_fails(self):
        code, out = self.check({
            "sh-rt": crate_toml("sh-rt", "player", DEV_PATH,
                                'default = ["probes"]\nprobes = ["dev-probes"]\n' + DEV_FEATURE),
            "sh-dev": crate_toml("sh-dev", "developer"),
        })
        self.assertEqual(code, 1)
        self.assertIn("default features enable developer feature `dev-probes`", out)
        self.assertIn("pulls in developer crate `sh-dev`", out)

    def test_player_enabling_developer_feature_of_another_player_fails(self):
        code, out = self.check({
            "sh-rt": crate_toml("sh-rt", "player", DEV_PATH, DEV_FEATURE),
            "sh-io": crate_toml("sh-io", "player",
                                'sh-rt = { path = "../sh-rt", features = ["dev-probes"] }\n'),
            "sh-dev": crate_toml("sh-dev", "developer"),
        })
        self.assertEqual(code, 1)
        self.assertIn("enables developer feature `sh-rt/dev-probes`", out)

    def test_direct_dependency_on_developer_crate_fails(self):
        code, out = self.check({
            "sh-rt": crate_toml("sh-rt", "player", 'sh-dev = { path = "../sh-dev" }\n'),
            "sh-dev": crate_toml("sh-dev", "developer"),
        })
        self.assertEqual(code, 1)
        self.assertIn("pulls in developer crate `sh-dev`", out)

    def test_dev_dependency_on_developer_crate_passes(self):
        code, out = self.check({
            "sh-rt": crate_toml("sh-rt", "player",
                                dev_deps='sh-dev = { path = "../sh-dev" }\n'),
            "sh-dev": crate_toml("sh-dev", "developer"),
        })
        self.assertEqual(code, 0, out)

    def test_developer_crate_may_enable_developer_features(self):
        code, out = self.check({
            "sh-rt": crate_toml("sh-rt", "player", DEV_PATH, DEV_FEATURE),
            "sh-dev": crate_toml("sh-dev", "developer"),
            "sh-forge": crate_toml("sh-forge", "developer",
                                   'sh-rt = { path = "../sh-rt", features = ["dev-probes"] }\n'),
        })
        self.assertEqual(code, 0, out)

    def test_crate_without_ships_fails(self):
        code, out = self.check({"sh-rt": crate_toml("sh-rt", None)})
        self.assertEqual(code, 1)
        self.assertIn('sh-rt: set [package.metadata.sledgehammer] ships = "player"', out)


class BinaryTests(unittest.TestCase):
    def test_scan_finds_ascii_and_utf16(self):
        needles = ["invoke_sandbox", "ConnectNamedPipe"]
        data = b"MZ\0\0ConnectNamedPipe\0" + "invoke_sandbox".encode("utf-16-le")
        self.assertEqual(guard.scan_binary(data, needles), needles)
        self.assertEqual(guard.scan_binary(b"MZ\0\0CreateFileW\0", needles), [])

    def test_directory_scan(self):
        ws = Workspace({"sh-rt": crate_toml("sh-rt", "player")})
        self.addCleanup(ws.close)
        out_dir = ws.root / "out"
        out_dir.mkdir()
        (out_dir / "clean.dll").write_bytes(b"MZ\0\0CreateFileW\0")
        code, out = ws.run(guard.check_binaries, out_dir)
        self.assertEqual(code, 0, out)
        self.assertIn("1 binary(ies) clean: clean.dll", out)

        (out_dir / "probe.exe").write_bytes(b"MZ\0\0invoke_sandbox\0")
        (out_dir / "notes.txt").write_bytes(b"invoke_sandbox")
        code, out = ws.run(guard.check_binaries, out_dir)
        self.assertEqual(code, 1)
        self.assertIn("probe.exe contains developer-only string `invoke_sandbox`", out)
        self.assertNotIn("notes.txt", out)


TABLE = """\
# Third-party code and provenance

## Code ported from fable-ext

| Sledgehammer path | fable-ext source | fable-ext commit |
| --- | --- | --- |
{rows}
## Vendored and linked libraries

| Library | License | Used by |
| --- | --- | --- |
| MinHook | BSD-2-Clause | sledgehammer-hook |
"""


class ProvenanceTests(unittest.TestCase):
    def repo(self, rows: str, files: dict[str, str]) -> tuple[int, str]:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        (root / "THIRD-PARTY.md").write_text(TABLE.format(rows=rows))
        for name, body in files.items():
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            (root / name).write_text(body)
        subprocess.run(["git", "init", "-q"], cwd=root, check=True)
        subprocess.run(["git", "add", "-A"], cwd=root, check=True)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = guard.check_provenance(root)
        return code, buf.getvalue()

    HEADER = f"// {MARK} crates/fablex-proxy/src/iat.rs @ fb986d3\n"
    ROW = "| `crates/sh-proxy/src/iat.rs` | `crates/fablex-proxy/src/iat.rs` | `fb986d3` |\n"

    def test_matching_header_and_row_pass(self):
        code, out = self.repo(self.ROW, {"crates/sh-proxy/src/iat.rs": self.HEADER})
        self.assertEqual(code, 0, out)
        self.assertIn("1 ported file(s) recorded", out)

    def test_empty_table_passes(self):
        code, out = self.repo("", {"crates/sh-proxy/src/lib.rs": "// ours\n"})
        self.assertEqual(code, 0, out)

    def test_header_without_row_fails(self):
        code, out = self.repo("", {"crates/sh-proxy/src/iat.rs": self.HEADER})
        self.assertEqual(code, 1)
        self.assertIn("missing from the table in THIRD-PARTY.md", out)

    def test_row_without_file_fails(self):
        code, out = self.repo(self.ROW, {})
        self.assertEqual(code, 1)
        self.assertIn("is not tracked in git", out)

    def test_row_without_header_fails(self):
        code, out = self.repo(self.ROW, {"crates/sh-proxy/src/iat.rs": "// no header\n"})
        self.assertEqual(code, 1)
        self.assertIn("has no 'Ported from fable-ext", out)

    def test_commit_mismatch_fails(self):
        row = self.ROW.replace("fb986d3", "04c7aa3")
        code, out = self.repo(row, {"crates/sh-proxy/src/iat.rs": self.HEADER})
        self.assertEqual(code, 1)
        self.assertIn("header says commit fb986d3", out)

    def test_full_hash_in_table_matches_short_header(self):
        row = self.ROW.replace("fb986d3", "fb986d3" + "0" * 33)
        code, out = self.repo(row, {"crates/sh-proxy/src/iat.rs": self.HEADER})
        self.assertEqual(code, 0, out)

    def test_source_mismatch_fails(self):
        row = self.ROW.replace("fablex-proxy/src/iat.rs`", "fablex-proxy/src/chain.rs`")
        code, out = self.repo(row, {"crates/sh-proxy/src/iat.rs": self.HEADER})
        self.assertEqual(code, 1)
        self.assertIn("THIRD-PARTY.md says crates/fablex-proxy/src/chain.rs", out)

    def test_bad_commit_fails(self):
        row = self.ROW.replace("fb986d3", "main")
        code, out = self.repo(row, {"crates/sh-proxy/src/iat.rs": self.HEADER})
        self.assertEqual(code, 1)
        self.assertIn("is not a git hash", out)


if __name__ == "__main__":
    unittest.main()
