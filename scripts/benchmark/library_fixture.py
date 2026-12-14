#!/usr/bin/env python3
"""Library subtraction fixture (E12): zlib linked into a generated "game".

Two binaries, both built here with MSVC from zlib's own sources:

- private/ref/zlib_ref.exe: our reference build. zlib plus a small driver that keeps
  every public entry point. Its map file names the library's functions.
- private/game/game.exe: the generated fixture's build 1 (scripts/benchmark/
  generated_fixture.py) with zlib linked into the middle of it, called from code of
  its own that uses only part of the API. Its map file is the oracle.

`subtract-library` matches the reference against the game and names the game's zlib
functions; `score` checks every name against the game's map file.

Commands:
  library_fixture.py prepare ROOT --zlib DIR
      builds both binaries (Windows, MSVC) from zlib sources in DIR
  library_fixture.py names ROOT
      writes ROOT/private/ref-names.json (sledgehammer.library-names/1) from the
      reference build's map file
  library_fixture.py score ROOT REPORT.json [--json]
      scores a sledgehammer.library-match/1 report against the game's map file.
      Exits 1 on any wrong name, or when nothing was named.

Nothing it writes is committed. zlib is fetched by CI at a fixed tag.
"""

from __future__ import annotations

import argparse
import collections
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ZLIB_VERSION = "1.3.1"
ZLIB_SOURCES = (
    "adler32.c", "compress.c", "crc32.c", "deflate.c", "infback.c", "inffast.c",
    "inflate.c", "inftrees.c", "trees.c", "uncompr.c", "zutil.c",
)
ZLIB_OBJS = {Path(s).with_suffix(".obj").name.lower() for s in ZLIB_SOURCES}
PUBLIC_API = (
    "adler32", "adler32_z", "adler32_combine", "crc32", "crc32_z", "crc32_combine",
    "get_crc_table", "compress", "compress2", "compressBound", "uncompress",
    "uncompress2", "deflateInit_", "deflateInit2_", "deflate", "deflateEnd",
    "deflateReset", "deflateParams", "deflateBound", "deflateSetDictionary",
    "deflateCopy", "deflatePrime", "deflateTune", "deflateSetHeader",
    "deflatePending", "deflateGetDictionary", "inflateInit_", "inflateInit2_",
    "inflate", "inflateEnd", "inflateReset", "inflateReset2", "inflateSetDictionary",
    "inflateGetDictionary", "inflateSync", "inflateCopy", "inflatePrime",
    "inflateMark", "inflateGetHeader", "inflateBackInit_", "inflateBack",
    "inflateBackEnd", "zlibVersion", "zlibCompileFlags", "zError",
)

BASE = re.compile(r"^\s*Preferred load address is ([0-9A-Fa-f]+)\s*$")
SYMBOL = re.compile(
    r"^\s*(?P<sec>[0-9A-Fa-f]{4}):[0-9A-Fa-f]{8}\s+(?P<name>\S+)\s+(?P<va>[0-9A-Fa-f]{16})"
    r"(?P<flags>(?:\s+[fi])*)\s+(?P<obj>\S+)\s*$"
)

REF_DRIVER = """\
/* Reference driver: keeps every public zlib entry point (our own code). */
#include "zlib.h"
typedef void (*any_fn)(void);
static any_fn volatile keep[] = {
%s
};
int main(int argc, char **argv) {
    (void)argv;
    return keep[argc %% (int)(sizeof keep / sizeof keep[0])] != 0;
}
"""

GAME_ZLIB = """\
/* The generated game's own use of zlib (our own code). */
#include <string.h>
#include "zlib.h"
#pragma comment(linker, "/include:game_zlib_use")
static unsigned char buf_in[4096], buf_z[8192], buf_out[4096];
int game_zlib_use(int seed) {
    uLongf zlen = sizeof buf_z, olen = sizeof buf_out;
    z_stream s;
    int i, rc;
    for (i = 0; i < (int)sizeof buf_in; i++) buf_in[i] = (unsigned char)((i * 7 + seed) & 0x3f);
    rc = compress2(buf_z, &zlen, buf_in, sizeof buf_in, 6);
    if (rc != Z_OK) return rc;
    rc = uncompress(buf_out, &olen, buf_z, zlen);
    if (rc != Z_OK || memcmp(buf_in, buf_out, sizeof buf_in) != 0) return -100;
    memset(&s, 0, sizeof s);
    if (deflateInit2(&s, 9, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY) != Z_OK) return -101;
    s.next_in = buf_in; s.avail_in = sizeof buf_in;
    s.next_out = buf_z; s.avail_out = (uInt)deflateBound(&s, sizeof buf_in);
    deflate(&s, Z_FINISH);
    zlen = s.total_out;
    deflateEnd(&s);
    memset(&s, 0, sizeof s);
    if (inflateInit2(&s, -15) != Z_OK) return -102;
    s.next_in = buf_z; s.avail_in = (uInt)zlen;
    s.next_out = buf_out; s.avail_out = sizeof buf_out;
    inflate(&s, Z_FINISH);
    inflateEnd(&s);
    return (int)(crc32(0, buf_out, sizeof buf_out) ^ adler32(1, buf_out, sizeof buf_out));
}
"""


def msvc() -> tuple[str, dict[str, str]]:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from rtti_benchmark import find_msvc_env  # noqa: E402

    env = find_msvc_env()
    cl = shutil.which("cl.exe", path=env.get("PATH") or env.get("Path") or "")
    if not cl:
        raise RuntimeError("cl.exe not found")
    return cl, env


def run(cmd: list[str], cwd: Path, env: dict[str, str], what: str) -> None:
    proc = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"{what} failed:\n{proc.stdout}\n{proc.stderr}")


def compile_zlib(cl: str, env: dict[str, str], zlib: Path, out: Path) -> list[str]:
    """Compiles zlib's sources with the flags both builds share; returns the objs."""
    out.mkdir(parents=True, exist_ok=True)
    srcs = [str(zlib / s) for s in ZLIB_SOURCES]
    run([cl, "/nologo", "/c", "/O2", "/DNDEBUG", "/D_CRT_SECURE_NO_DEPRECATE", "/W1",
         f"/I{zlib}", f"/Fo{out}\\", *srcs], out, env, "zlib compile")
    return [str(out / Path(s).with_suffix(".obj").name) for s in ZLIB_SOURCES]


def prepare(root: Path, zlib: Path) -> None:
    if not (zlib / "zlib.h").is_file():
        raise RuntimeError(f"{zlib} has no zlib.h")
    header = (zlib / "zlib.h").read_text(encoding="latin-1")
    if f'#define ZLIB_VERSION "{ZLIB_VERSION}' not in header:
        raise RuntimeError(f"expected zlib {ZLIB_VERSION} in {zlib}")
    cl, env = msvc()
    private = root / "private"

    ref = private / "ref"
    ref.mkdir(parents=True, exist_ok=True)
    (ref / "zlib_ref.c").write_text(
        REF_DRIVER % "\n".join(f"    (any_fn){n}," for n in PUBLIC_API), encoding="utf-8"
    )
    with tempfile.TemporaryDirectory() as tmp:
        objs = compile_zlib(cl, env, zlib, Path(tmp) / "z")
        run([cl, "/nologo", "/O2", "/DNDEBUG", f"/I{zlib}", f"/Fo{tmp}\\",
             f"/Fe:{ref / 'zlib_ref.exe'}", str(ref / "zlib_ref.c"), *objs,
             "/link", "/OPT:REF", "/INCREMENTAL:NO", f"/MAP:{ref / 'zlib_ref.map'}"],
            Path(tmp), env, "reference build")

    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import generated_fixture  # noqa: E402

    generated_fixture.generate(root)
    game = private / "game"
    game.mkdir(parents=True, exist_ok=True)
    (game / "game_zlib.c").write_text(GAME_ZLIB, encoding="utf-8")
    cpp = sorted(str(p) for p in (private / "src" / "v1").glob("*.cpp"))
    half = len(cpp) // 2
    with tempfile.TemporaryDirectory() as tmp:
        objs = compile_zlib(cl, env, zlib, Path(tmp) / "z")
        run([cl, "/nologo", "/c", "/O2", "/DNDEBUG", f"/I{zlib}", f"/Fo{tmp}\\",
             str(game / "game_zlib.c")], Path(tmp), env, "game zlib driver")
        run([cl, "/nologo", "/c", "/O2", "/GR", "/EHsc", "/DNDEBUG", "/std:c++17",
             f"/Fo{tmp}\\", *cpp], Path(tmp), env, "game modules")
        mod_objs = [str(Path(tmp) / Path(c).with_suffix(".obj").name) for c in cpp]
        # zlib in the middle of the game's own objects, as a linked library would be.
        link = [*mod_objs[:half], *objs, str(Path(tmp) / "game_zlib.obj"), *mod_objs[half:]]
        run([cl, "/nologo", f"/Fe:{game / 'game.exe'}", *link,
             "/link", "/OPT:REF", "/INCREMENTAL:NO", f"/MAP:{game / 'game.map'}"],
            Path(tmp), env, "game build")
    print(f"built {ref / 'zlib_ref.exe'} and {game / 'game.exe'}")


def library_functions(text: str) -> dict[int, set[str]]:
    """RVA -> names of functions the map puts in a zlib object file."""
    base = None
    at: dict[int, set[str]] = collections.defaultdict(set)
    for line in text.splitlines():
        m = BASE.match(line)
        if m:
            base = int(m.group(1), 16)
            continue
        m = SYMBOL.match(line)
        # link.exe marks functions with "f"; lld-link marks nothing, so a symbol in
        # the first (code) section counts there.
        if not m or base is None or not ("f" in m.group("flags") or m.group("sec") == "0001"):
            continue
        obj = m.group("obj").split(":")[-1].lower()
        if obj not in ZLIB_OBJS:
            continue
        at[int(m.group("va"), 16) - base].add(m.group("name"))
    if base is None:
        raise ValueError("not an MSVC map file: no 'Preferred load address' line")
    return at


def names(root: Path) -> Path:
    ref = root / "private" / "ref"
    funcs = library_functions((ref / "zlib_ref.map").read_text(encoding="utf-8", errors="replace"))
    rows = [{"rva": rva, "name": n} for rva in sorted(funcs) for n in sorted(funcs[rva])]
    doc = {
        "schema": "sledgehammer.library-names/1",
        "library": "zlib",
        "version": ZLIB_VERSION,
        "build": hashlib.sha256((ref / "zlib_ref.exe").read_bytes()).hexdigest(),
        "functions": rows,
    }
    out = root / "private" / "ref-names.json"
    out.write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
    print(f"{len(rows)} zlib function names at {len(funcs)} RVAs -> {out}")
    return out


def score(root: Path, report_path: Path) -> dict:
    report = json.loads(report_path.read_text(encoding="utf-8"))
    if report.get("schema") != "sledgehammer.library-match/1":
        raise ValueError(f"{report_path}: not a sledgehammer.library-match/1 report")
    truth = library_functions(
        (root / "private" / "game" / "game.map").read_text(encoding="utf-8", errors="replace")
    )
    right, wrong, examples = 0, 0, []
    for row in report["names"]:
        name = row["name"].split("::", 1)[1]
        if name in truth.get(row["game_rva"], set()):
            right += 1
        else:
            wrong += 1
            if len(examples) < 10:
                got = sorted(truth.get(row["game_rva"], set())) or ["(not a zlib function)"]
                examples.append(f"{row['game_rva']:#x}: named {name}, map says {', '.join(got)}")
    return {
        "named": len(report["names"]),
        "right": right,
        "wrong": wrong,
        "game_zlib_functions": len(truth),
        "counts": report["counts"],
        "examples": examples,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("command", choices=("prepare", "names", "score"))
    parser.add_argument("root", type=Path)
    parser.add_argument("report", type=Path, nargs="?")
    parser.add_argument("--zlib", type=Path)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    if args.command == "prepare":
        if not args.zlib:
            parser.error("prepare needs --zlib DIR")
        prepare(args.root, args.zlib)
        return 0
    if args.command == "names":
        names(args.root)
        return 0
    if not args.report:
        parser.error("score needs REPORT.json")
    s = score(args.root, args.report)
    if args.json:
        print(json.dumps(s, indent=1))
    else:
        print(
            f"library subtraction: {s['named']} named, {s['right']} right, {s['wrong']} wrong; "
            f"the game has {s['game_zlib_functions']} zlib functions in its map "
            f"(recall {s['right'] / max(1, s['game_zlib_functions']):.0%})"
        )
        for e in s["examples"]:
            print("  wrong:", e)
    return 1 if s["wrong"] or not s["named"] else 0


if __name__ == "__main__":
    sys.exit(main())
