"""Write the third-party notices of the Desktop and optional companion tools, from their lockfiles.

Run from the repository root. It needs the crate sources that Cargo has fetched,
because the licence texts are read from them. Dev-dependencies are left out.
"""

import argparse
import json
from pathlib import Path
import subprocess
import sys

TEXT_NAMES = ("LICENSE", "LICENCE", "COPYING", "NOTICE", "UNLICENSE")


def reachable(meta, root_name):
    by_id = {p["id"]: p for p in meta["packages"]}
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
    roots = [p["id"] for p in meta["packages"] if p["name"] == root_name]
    if len(roots) != 1:
        raise SystemExit(f"expected one package named {root_name}")
    seen, stack = set(), roots[:]
    while stack:
        pid = stack.pop()
        if pid in seen:
            continue
        seen.add(pid)
        for dep in nodes[pid]["deps"]:
            if any(k["kind"] in (None, "build") for k in dep["dep_kinds"]):
                stack.append(dep["pkg"])
    return sorted((by_id[i] for i in seen if i not in roots), key=lambda p: (p["name"], p["version"]))


def dependencies(roots, target):
    packages = {}
    for manifest, name in roots:
        meta = json.loads(subprocess.check_output(
            ["cargo", "metadata", "--locked", "--format-version", "1", "--filter-platform", target,
             "--manifest-path", manifest]))
        for pkg in reachable(meta, name):
            if pkg["source"] is not None:
                packages[(pkg["name"], pkg["version"], pkg["source"])] = pkg
    return [packages[key] for key in sorted(packages)]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--package", default="sledgehammer-desktop")
    ap.add_argument("--manifest-path", default="Cargo.toml")
    ap.add_argument("--target", default="x86_64-pc-windows-msvc")
    ap.add_argument("--include", nargs=2, action="append", default=[], metavar=("MANIFEST", "PACKAGE"),
                    help="also include this tool's locked dependencies (repeatable)")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    roots = [(a.manifest_path, a.package), *a.include]
    out = ["# Third-party notices", "",
           "Crates linked into the Sledgehammer developer tools, generated from Cargo.lock.",
           "Each entry names the licence the crate declares and carries the licence and",
           "notice files shipped in its source.", ""]
    count = 0
    for pkg in dependencies(roots, a.target):
        if not pkg.get("license") and not pkg.get("license_file"):
            raise SystemExit(f"{pkg['name']} {pkg['version']} declares no licence")
        count += 1
        folder = Path(pkg["manifest_path"]).parent
        out += [f"## {pkg['name']} {pkg['version']}", "",
                f"Licence: {pkg.get('license') or pkg['license_file']}"]
        if pkg.get("repository"):
            out.append(f"Source: {pkg['repository']}")
        texts = sorted(f for f in folder.iterdir()
                       if f.is_file() and f.name.upper().startswith(TEXT_NAMES))
        if pkg["name"] == "epaint_default_fonts":
            texts += sorted((folder / "fonts").glob("*.txt"))
        for f in texts:
            out += ["", f"### {f.name}", "", "```text",
                    f.read_text(encoding="utf-8", errors="replace").strip(), "```"]
        if not texts:
            out += ["", "No licence file is shipped in this crate's source."]
        out.append("")
    if count < 50:
        raise SystemExit(f"only {count} crates found; the lockfile or sources look wrong")
    Path(a.out).write_text("\n".join(out), encoding="utf-8", newline="\n")
    print(f"wrote {count} crate notices to {a.out}", file=sys.stderr)


if __name__ == "__main__":
    main()
