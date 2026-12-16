#!/usr/bin/env python3
"""Release guards: developer tooling never ships to players.

Every workspace crate declares who it ships to in its Cargo.toml:

    [package.metadata.sledgehammer]
    ships = "player"      # linked into framework downloads
    # or
    ships = "developer"   # recon, analysis and live-probe tooling, never in a player download

Developer-only Cargo features (live probes, the probe pipe server and the like) are
named with the prefix in [workspace.metadata.sledgehammer.release-guard]
(`dev-` by default), so a release build can be checked by name.

Subcommands (run from the repository root; standard library only):

  deps          Resolve the release build of every player crate (default features,
                normal and build dependencies, x86_64-pc-windows-msvc) and fail if it
                pulls in a developer crate or enables a developer feature on any
                workspace crate. Also fails on crates that declare no `ships` value.
  binaries DIR  Scan every .dll and .exe directly in DIR (for example target/release)
                for the forbidden strings listed in the workspace metadata, as ASCII
                and UTF-16LE. Catches probe exports, pipe-server imports and pipe names.
  provenance    Check THIRD-PARTY.md against the source tree: every file with a
                "Ported from fable-ext: <path> @ <commit>" header has a matching row in
                the ported-code table, and every row names a tracked path.
  player-crates Print the player crates as `-p name` arguments for cargo.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

RELEASE_TARGET = "x86_64-pc-windows-msvc"
DEFAULT_DEV_PREFIX = "dev-"
PORT_MARKER = re.compile(
    r"Ported from fable-ext:\s*(?P<source>\S+)\s*@\s*(?P<commit>[0-9a-fA-F]{7,40})\b"
)
PORT_HEADER_LINES = 20
TABLE_HEADING = "## Code ported from fable-ext"
SHIPS_VALUES = ("player", "developer")


class GuardError(Exception):
    pass


def error(msg: str, file: str | None = None) -> None:
    where = f" file={file}" if file else ""
    print(f"::error{where}::{msg}")


def run(cmd: list[str], cwd: Path) -> str:
    proc = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise GuardError(f"`{' '.join(cmd)}` failed:\n{proc.stderr.strip()}")
    return proc.stdout


# --- workspace metadata -------------------------------------------------------


def load_metadata(root: Path) -> dict:
    return json.loads(
        run(["cargo", "metadata", "--format-version", "1", "--no-deps", "--locked"], root)
    )


def guard_settings(meta: dict) -> dict:
    ws = (meta.get("metadata") or {}).get("sledgehammer") or {}
    return ws.get("release-guard") or {}


def dev_prefix(meta: dict) -> str:
    return guard_settings(meta).get("developer-feature-prefix", DEFAULT_DEV_PREFIX)


def workspace_packages(meta: dict) -> list[dict]:
    members = set(meta["workspace_members"])
    return [p for p in meta["packages"] if p["id"] in members]


def ships(pkg: dict) -> str | None:
    return ((pkg.get("metadata") or {}).get("sledgehammer") or {}).get("ships")


def classify(meta: dict) -> tuple[dict[str, str], list[str]]:
    """Map crate name -> ships value; return problems for undeclared crates."""
    tiers: dict[str, str] = {}
    problems: list[str] = []
    for pkg in workspace_packages(meta):
        value = ships(pkg)
        if value not in SHIPS_VALUES:
            problems.append(
                f"{pkg['name']}: set [package.metadata.sledgehammer] ships = "
                f"\"player\" or \"developer\" in {rel(pkg['manifest_path'], meta)}"
            )
            continue
        tiers[pkg["name"]] = value
    return tiers, problems


def rel(path: str, meta: dict) -> str:
    try:
        return str(Path(path).relative_to(meta["workspace_root"])).replace(os.sep, "/")
    except ValueError:
        return path


def default_feature_closure(pkg: dict) -> set[str]:
    """Features of `pkg` itself that its `default` feature turns on."""
    features = pkg.get("features") or {}
    seen: set[str] = set()
    stack = ["default"] if "default" in features else []
    while stack:
        name = stack.pop()
        if name in seen:
            continue
        seen.add(name)
        for item in features.get(name, []):
            # Plain names refer to this crate's own features; "dep:x" and "x/y" do not.
            if ":" in item or "/" in item:
                continue
            if item in features:
                stack.append(item)
    seen.discard("default")
    return seen


# --- deps ---------------------------------------------------------------------


def resolved_release_graph(root: Path, players: list[str]) -> list[tuple[str, set[str]]]:
    """(crate name, enabled features) for every crate in the player release build."""
    cmd = ["cargo", "tree", "--locked", "--target", RELEASE_TARGET, "-e", "normal,build"]
    cmd += ["--prefix", "none", "--format", "{p}|{f}"]
    for name in players:
        cmd += ["-p", name]
    out: list[tuple[str, set[str]]] = []
    for line in run(cmd, root).splitlines():
        line = line.strip()
        if not line or "|" not in line:
            continue
        pkg, feats = line.split("|", 1)
        name = pkg.split()[0]
        # cargo tree marks repeated subtrees with " (*)"; drop it from the feature list.
        feats = feats.replace("(*)", "").strip()
        out.append((name, {f for f in feats.split(",") if f}))
    return out


def check_separate_workspaces(root: Path) -> list[str]:
    """Out-of-workspace developer crates keep their GUI stack out of the player lockfile."""
    problems = []
    manifest = root / "crates" / "sledgehammer-desktop" / "Cargo.toml"
    if manifest.is_file():
        text = manifest.read_text(encoding="utf-8")
        if not re.search(r'(?m)^ships\s*=\s*"developer"', text):
            problems.append("sledgehammer-desktop must declare ships = \"developer\"")
        if not re.search(r"(?m)^\[workspace\]", text):
            problems.append("sledgehammer-desktop must be a workspace of its own")
        lock = (root / "Cargo.lock").read_text(encoding="utf-8")
        for gui in ("eframe", "egui", "winit"):
            if f'name = "{gui}"' in lock:
                problems.append(f"the player lockfile contains the GUI crate `{gui}`")
    return problems


def check_deps(root: Path) -> int:
    meta = load_metadata(root)
    for problem in check_separate_workspaces(root):
        error(problem)
        return 1
    tiers, problems = classify(meta)
    prefix = dev_prefix(meta)
    for p in problems:
        error(p)

    by_name = {p["name"]: p for p in workspace_packages(meta)}
    players = sorted(n for n, t in tiers.items() if t == "player")
    developers = {n for n, t in tiers.items() if t == "developer"}

    for name in players:
        bad = sorted(f for f in default_feature_closure(by_name[name]) if f.startswith(prefix))
        for feat in bad:
            error(
                f"{name}: default features enable developer feature `{feat}`",
                rel(by_name[name]["manifest_path"], meta),
            )
            problems.append(feat)

    if players:
        for name, feats in resolved_release_graph(root, players):
            if name in developers:
                error(f"release build of player crates pulls in developer crate `{name}`")
                problems.append(name)
            if name in tiers:
                for feat in sorted(f for f in feats if f.startswith(prefix)):
                    error(f"release build enables developer feature `{name}/{feat}`")
                    problems.append(f"{name}/{feat}")

    if problems:
        return 1
    print(
        f"release guard (deps): ok, {len(players)} player crate(s), "
        f"{len(developers)} developer crate(s), developer features `{prefix}*`"
    )
    return 0


# --- binaries -----------------------------------------------------------------


def forbidden_strings(meta: dict) -> list[str]:
    strings = guard_settings(meta).get("forbidden-binary-strings") or []
    if not strings:
        raise GuardError(
            "no forbidden-binary-strings in [workspace.metadata.sledgehammer.release-guard]"
        )
    return strings


def scan_binary(data: bytes, needles: list[str]) -> list[str]:
    hits = []
    for needle in needles:
        if needle.encode("ascii") in data or needle.encode("utf-16-le") in data:
            hits.append(needle)
    return hits


def check_binaries(root: Path, directory: Path) -> int:
    meta = load_metadata(root)
    needles = forbidden_strings(meta)
    if not directory.is_dir():
        raise GuardError(f"{directory} is not a directory; build the release first")
    files = sorted(
        p for p in directory.iterdir() if p.is_file() and p.suffix.lower() in (".dll", ".exe")
    )
    bad = 0
    for path in files:
        hits = scan_binary(path.read_bytes(), needles)
        for hit in hits:
            error(f"release binary {path.name} contains developer-only string `{hit}`")
        bad += bool(hits)
    if bad:
        return 1
    if not files:
        print(f"release guard (binaries): ok, no .dll or .exe in {directory} yet")
    else:
        names = ", ".join(p.name for p in files)
        print(f"release guard (binaries): ok, {len(files)} binary(ies) clean: {names}")
    return 0


# --- provenance ---------------------------------------------------------------


def tracked_files(root: Path) -> list[str]:
    return [f for f in run(["git", "ls-files", "-z"], root).split("\0") if f]


def parse_port_table(text: str) -> list[dict]:
    """Rows of the ported-code table: sledgehammer path, fable-ext source, commit."""
    rows = []
    in_section = False
    for lineno, line in enumerate(text.splitlines(), 1):
        if line.startswith("## "):
            in_section = line.strip() == TABLE_HEADING
            continue
        if not in_section or not line.startswith("|"):
            continue
        cells = [c.strip().strip("`").strip() for c in line.strip().strip("|").split("|")]
        if len(cells) < 3 or set(cells[0]) <= set("-: ") or cells[0] == "Sledgehammer path":
            continue
        rows.append({"path": cells[0], "source": cells[1], "commit": cells[2], "line": lineno})
    return rows


def port_markers(root: Path, files: list[str]) -> dict[str, dict]:
    markers = {}
    for f in files:
        path = root / f
        if not path.is_file():
            continue
        try:
            with open(path, encoding="utf-8", errors="strict") as fh:
                head = "".join(next(fh, "") for _ in range(PORT_HEADER_LINES))
        except (UnicodeDecodeError, OSError):
            continue
        m = PORT_MARKER.search(head)
        if m:
            markers[f] = {"source": m["source"], "commit": m["commit"].lower()}
    return markers


def check_provenance(root: Path) -> int:
    doc = root / "THIRD-PARTY.md"
    text = doc.read_text(encoding="utf-8")
    if TABLE_HEADING not in text:
        raise GuardError(f"THIRD-PARTY.md has no '{TABLE_HEADING}' section")
    rows = parse_port_table(text)
    files = tracked_files(root)
    tracked = set(files)
    markers = port_markers(root, [f for f in files if f != "THIRD-PARTY.md"])
    problems = 0

    by_path: dict[str, dict] = {}
    for row in rows:
        where = f"THIRD-PARTY.md,line={row['line']}"
        if row["path"] in by_path:
            error(f"{row['path']} is listed twice", where)
            problems += 1
        by_path[row["path"]] = row
        if row["path"] not in tracked:
            error(f"{row['path']} is listed as ported but is not tracked in git", where)
            problems += 1
        if not re.fullmatch(r"[0-9a-fA-F]{7,40}", row["commit"]):
            error(f"{row['path']}: fable-ext commit `{row['commit']}` is not a git hash", where)
            problems += 1
        elif row["path"] in tracked and row["path"] not in markers:
            error(
                f"{row['path']} is listed as ported but has no "
                "'Ported from fable-ext: <path> @ <commit>' header",
                row["path"],
            )
            problems += 1

    for path, mark in sorted(markers.items()):
        row = by_path.get(path)
        if row is None:
            error(
                f"ported from fable-ext {mark['source']} @ {mark['commit']} but missing "
                "from the table in THIRD-PARTY.md",
                path,
            )
            problems += 1
            continue
        if row["source"] != mark["source"]:
            error(
                f"header says source {mark['source']}, THIRD-PARTY.md says {row['source']}",
                path,
            )
            problems += 1
        commit = row["commit"].lower()
        if not (commit.startswith(mark["commit"]) or mark["commit"].startswith(commit)):
            error(
                f"header says commit {mark['commit']}, THIRD-PARTY.md says {row['commit']}",
                path,
            )
            problems += 1

    if problems:
        return 1
    print(f"release guard (provenance): ok, {len(rows)} ported file(s) recorded")
    return 0


# --- entry point --------------------------------------------------------------


def player_crates(root: Path) -> int:
    tiers, problems = classify(load_metadata(root))
    if problems:
        for p in problems:
            error(p)
        return 1
    print(" ".join(f"-p {n}" for n, t in sorted(tiers.items()) if t == "player"))
    return 0


def main(argv: list[str]) -> int:
    root = Path.cwd()
    if not argv:
        print(__doc__)
        return 2
    cmd, rest = argv[0], argv[1:]
    try:
        if cmd == "deps" and not rest:
            return check_deps(root)
        if cmd == "binaries" and len(rest) == 1:
            return check_binaries(root, Path(rest[0]))
        if cmd == "provenance" and not rest:
            return check_provenance(root)
        if cmd == "player-crates" and not rest:
            return player_crates(root)
    except GuardError as exc:
        error(str(exc))
        return 1
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
