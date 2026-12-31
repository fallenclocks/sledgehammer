#!/usr/bin/env python3
"""Checks the guides: links between files lead somewhere, and no command lacks a guide.

A link to a file must point at a file in the repository, and the part after `#` at one of
its headings. Every command that `sledgehammer-discover help` lists must stand in a guide.
Links to other sites are not opened, so the check needs no network.

Usage: python3 scripts/check-docs.py [repository root]
"""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path
from urllib.parse import unquote

FENCE = re.compile(r"^\s*(```+|~~~+)")
HEADING = re.compile(r"^#{1,6}\s+(.*?)\s*#*\s*$")
LINK = re.compile(r"\]\(\s*<?([^)\s>]+)>?(?:\s+\"[^\"]*\")?\s*\)")
REFERENCE = re.compile(r"^\s*\[[^\]]+\]:\s+<?(\S+?)>?(?:\s|$)")
HTML = re.compile(r"\b(?:href|src|srcset)=\"([^\"\s]+)\"")
CODE = re.compile(r"(`+)(?!`).*?(?<!`)\1(?!`)")
ANCHOR = re.compile(r"\b(?:id|name)=\"([^\"]+)\"")
SCHEME = re.compile(r"^[a-z][a-z0-9+.-]*:", re.I)

COMMANDS = "crates/sledgehammer-discover/src/main.rs"
# Commands that another program runs. A person has no use for them.
INTERNAL = {"guide-stream"}


def slug(heading: str) -> str:
    """The anchor that GitHub gives a heading."""
    text = re.sub(r"!?\[([^\]]*)\]\([^)]*\)", r"\1", heading)
    text = re.sub(r"<[^>]+>", "", text) if "`" not in text else text
    return re.sub(r"[^\w\- ]", "", text.lower()).replace(" ", "-")


def prose(text: str):
    """The lines outside code blocks, with their numbers."""
    fence = None
    for number, line in enumerate(text.splitlines(), 1):
        mark = FENCE.match(line)
        if mark and fence is None:
            fence = mark[1]
        elif mark and mark[1].startswith(fence) and not line.strip().strip(fence[0]):
            fence = None
        elif fence is None:
            yield number, line


def anchors(text: str) -> set[str]:
    found: set[str] = set()
    for _, line in prose(text):
        found.update(ANCHOR.findall(line))
        heading = HEADING.match(line)
        if heading:
            base = name = slug(heading[1])
            count = 0
            while name in found:
                count += 1
                name = f"{base}-{count}"
            found.add(name)
    return found


def links(text: str):
    for number, line in prose(text):
        line = CODE.sub(lambda code: "`" * len(code[0]), line)
        for pattern in (LINK, REFERENCE, HTML):
            for match in pattern.finditer(line):
                yield number, match[1]


def broken_links(root: Path, files: list[str]) -> list[str]:
    problems = []
    known = {name: anchors((root / name).read_text("utf-8")) for name in files}
    for name in files:
        for number, link in links((root / name).read_text("utf-8")):
            if SCHEME.match(link) or link.startswith("//"):
                continue
            path, _, anchor = unquote(link).partition("#")
            target = (root / name).parent / path if path else root / name
            where = f"{name}:{number}"
            if not target.exists():
                problems.append(f"{where}: {link} leads to no file")
                continue
            try:
                inside = target.resolve().relative_to(root.resolve()).as_posix()
            except ValueError:
                problems.append(f"{where}: {link} leaves the repository")
                continue
            if anchor and inside in known and anchor not in known[inside]:
                problems.append(f"{where}: {link} names no heading of {inside}")
    return problems


def listed_commands(source: str) -> list[str]:
    """The commands in the text that `help` prints."""
    usage = source.split("usage: sledgehammer-discover <command>", 1)[1].split('";', 1)[0]
    return sorted(set(re.findall(r"^  ([a-z][a-z0-9-]*)(?= |$)", usage, re.M)))


def missing_guides(source: str, guides: str) -> list[str]:
    missing = []
    for command in listed_commands(source):
        name = re.escape(command)
        # In backticks, or run in an example.
        shown = rf"`(?:sledgehammer-discover )?{name}[` ]|(?:-- |discover(?:\.exe)?'? |\$\w+ ){name}(?![\w-])"
        if command not in INTERNAL and not re.search(shown, guides):
            missing.append(command)
    return missing


def main() -> int:
    root = Path(sys.argv[1] if len(sys.argv) > 1 else ".")
    listed = subprocess.run(
        ["git", "-C", str(root), "ls-files", "-z", "--", "*.md"],
        check=True, capture_output=True,
    ).stdout.decode("utf-8")
    files = [name for name in listed.split("\0") if name and "/fixtures/" not in name]
    problems = broken_links(root, files)
    guides = "\n".join(
        (root / name).read_text("utf-8") for name in files
        if name == "README.md" or name.startswith("docs/")
    )
    source = (root / COMMANDS).read_text("utf-8")
    problems += [
        f"{COMMANDS}: no guide shows the command `{command}`"
        for command in missing_guides(source, guides)
    ]
    for problem in problems:
        print(f"error: {problem}")
    if not problems:
        print(f"docs: {len(files)} pages, every link and command checked")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
