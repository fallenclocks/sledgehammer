"""Smoke-test a trusted CI Desktop ZIP on Windows before uploading it."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import zipfile


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def smoke(archive):
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        with zipfile.ZipFile(archive) as bundle:
            bundle.extractall(root)
        files = {p.relative_to(root).as_posix(): p for p in root.rglob("*") if p.is_file()}
        manifest = files.pop("SHA256SUMS").read_text(encoding="utf-8").splitlines()
        if sorted(manifest) != sorted(f"{digest(p)}  {name}" for name, p in files.items()):
            raise ValueError("Extracted files do not match SHA256SUMS")
        notices = files.get("NOTICES.md")
        notice_text = notices.read_text(encoding="utf-8") if notices else ""
        if not all(f"## {name} " in notice_text for name in ("eframe", "toml")):
            raise ValueError("Missing third-party notices")
        guides = ("CAPABILITY-SCORING", "DIFFERENTIAL", "COMPARISONS", "DISCOVERY-REHEARSAL")
        if not all(f"docs/{guide}.md" in files for guide in guides):
            raise ValueError("Missing offline scoring or evidence guides")
        tools = {f"sledgehammer-{tool}.exe" for tool in ("desktop", "discover", "mcp", "autopilot")}
        if {name for name in files if name.lower().endswith(".exe")} != tools:
            raise ValueError("Unexpected executable set")
        if any(name.startswith(("profiles/", "checkers/")) or name.endswith("/framework.json")
               for name in files):
            raise ValueError("Unexpected framework content")
        for tool in ("discover", "mcp", "autopilot"):
            subprocess.run([root / f"sledgehammer-{tool}.exe", "--help"], cwd=root,
                           check=True, capture_output=True, timeout=30)
        subprocess.run([root / "sledgehammer-discover.exe", "game", "--help"], cwd=root,
                       check=True, capture_output=True, timeout=30)
        desktop = root / "sledgehammer-desktop.exe"
        subprocess.run([desktop, "--smoke", "--demo", "ledger"], cwd=root, check=True,
                       stdout=subprocess.DEVNULL, timeout=30)
        for release in "ABCD":
            page = subprocess.check_output([desktop, "--smoke", "--patch-example", release],
                                           cwd=root, timeout=30)
            if json.loads(page)["total"] != 4:
                raise ValueError(f"Invalid patch example {release}")
    checksum = f"{digest(archive)}  {archive.name}\n"
    archive.with_suffix(".zip.sha256").write_text(checksum, encoding="ascii", newline="\n")
    print(checksum, end="")


if __name__ == "__main__":
    smoke(Path(sys.argv[1]))
