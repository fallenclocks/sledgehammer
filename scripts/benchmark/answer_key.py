#!/usr/bin/env python3
"""Scores the tools against an answer key that ships with a game (E7). Counts only.

Cyberpunk 2077 installs `bin/x64/cyberpunk2077_addresses.json`, which its loader
reads to find functions. Joined across two builds on its hash field, it gives true
old-to-new pairs for every function with a unique entry in both, at the scale of a
real table and with no dependence on our own evidence. That makes it the answer key
the hold-out calibration (E6) lacks.

Rules (the owner's rules for hidden lists, December 12):
  * The key is a game file. It is read on the owner's machine only: never committed,
    uploaded, attached, pasted into a prompt or shown to the naming tools. This
    script refuses a key that sits inside this repository.
  * Output is counts and field names only: no hash, no symbol, no address. The
    symbol field is never read.

Commands:
  answer_key.py inspect KEY.json [--exe GAME.exe]
      Confirms the file's shape before anything is built on it: top-level layout,
      which fields entries carry and how often, how many offsets parse as
      `section:offset`, how many hashes are unique, and (with --exe) how many entries
      fall in executable sections.

  answer_key.py index KEY.json GAME.exe ADDRESS_DB.json
      Function index coverage: of the key's entries in code, how many are function
      starts in `build-address-db` output (and how many of those are leaves). The
      ones it misses are sorted by what sits there (see `classify_missing`).

  answer_key.py match OLD_KEY OLD.exe NEW_KEY NEW.exe MATCH_REPORT.json
                [--calibration CAL.json] [--gate-ppm 100]
      Joins the two keys on hash and scores every `match-builds` pass: correct,
      wrong, missed, rightly unmatched, unscored, and a 95% upper bound on the wrong
      rate. With --calibration, prints the hold-out bound beside the key's bound per
      road. Exits 1 when an exact_* match is wrong.

Every command takes --json for a machine-readable count file.
"""

from __future__ import annotations

import argparse
import collections
import json
import math
import re
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import score_map  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[2]
SECTION_OFFSET = re.compile(r"^\s*([0-9A-Fa-f]{1,4})\s*:\s*(?:0x)?([0-9A-Fa-f]{1,16})\s*$")
SCN_MEM_EXECUTE = 0x2000_0000

Entry = tuple[str, str]  # (hash, offset text)


class KeyShapeError(ValueError):
    """The file is not shaped like an answer key this script understands."""


def refuse_inside_repo(path: Path) -> None:
    try:
        path.resolve().relative_to(REPO_ROOT)
    except ValueError:
        return
    raise SystemExit(f"refusing to read an answer key inside the repository: {path.name}")


def entries_of(doc) -> tuple[str, list]:
    """The list of entries and a description of where it was found."""
    if isinstance(doc, list):
        return "list", doc
    if isinstance(doc, dict):
        lists = [(k, v) for k, v in doc.items() if isinstance(v, list)]
        if len(lists) == 1:
            return f"object with one list field '{lists[0][0]}'", lists[0][1]
        raise KeyShapeError(f"object with {len(lists)} list fields; expected one")
    raise KeyShapeError(f"top level is {type(doc).__name__}; expected a list or object")


def field(entry: dict, name: str):
    """A field by name, ignoring case and separators. Never used for the symbol."""
    want = name.replace("_", "").replace(" ", "").lower()
    for k, v in entry.items():
        if k.replace("_", "").replace(" ", "").lower() == want:
            return v
    return None


def load_key(path: Path) -> list[Entry]:
    refuse_inside_repo(path)
    doc = json.loads(path.read_text(encoding="utf-8"))
    _, raw = entries_of(doc)
    out = []
    for e in raw:
        if not isinstance(e, dict):
            continue
        h, off = field(e, "hash"), field(e, "offset")
        if h is None or off is None:
            continue
        out.append((str(h), str(off)))
    return out


def pe_sections(exe: bytes) -> list[tuple[int, int, int]]:
    """(virtual address, virtual size, characteristics) per section, in order."""
    if exe[:2] != b"MZ":
        raise ValueError("not a PE file")
    pe = struct.unpack_from("<I", exe, 0x3C)[0]
    if exe[pe : pe + 4] != b"PE\0\0":
        raise ValueError("not a PE file")
    count = struct.unpack_from("<H", exe, pe + 6)[0]
    opt_size = struct.unpack_from("<H", exe, pe + 20)[0]
    table = pe + 24 + opt_size
    out = []
    for i in range(count):
        base = table + i * 40
        vsize, va = struct.unpack_from("<II", exe, base + 8)
        rawsize = struct.unpack_from("<I", exe, base + 16)[0]
        chars = struct.unpack_from("<I", exe, base + 36)[0]
        out.append((va, max(vsize, rawsize), chars))
    return out


def rva_of(offset: str, sections: list[tuple[int, int, int]]) -> tuple[int, bool] | None:
    """`section:offset` (1-based section, as the linker writes it) to (RVA, in code)."""
    m = SECTION_OFFSET.match(offset)
    if not m:
        return None
    index, off = int(m.group(1), 16), int(m.group(2), 16)
    if not 1 <= index <= len(sections):
        return None
    va, size, chars = sections[index - 1]
    if off >= size:
        return None
    return va + off, bool(chars & SCN_MEM_EXECUTE)


def unique_by_hash(entries: list[Entry]) -> dict[str, str]:
    counts = collections.Counter(h for h, _ in entries)
    return {h: off for h, off in entries if counts[h] == 1}


def code_starts(entries: list[Entry], sections) -> dict[int, set[tuple[str, str]]]:
    """RVA -> identities, for entries with a unique hash that land in code."""
    at: dict[int, set[tuple[str, str]]] = collections.defaultdict(set)
    for h, off in unique_by_hash(entries).items():
        r = rva_of(off, sections)
        if r and r[1]:
            at[r[0]].add((h, ""))
    return dict(at)


def at_most(k: int, n: int, p: float) -> float:
    if p <= 0.0:
        return 1.0
    if p >= 1.0:
        return 1.0 if k >= n else 0.0
    ln_p, ln_q = math.log(p), math.log1p(-p)
    terms, ln_choose = [], 0.0
    for i in range(k + 1):
        if i:
            ln_choose += math.log(n - i + 1) - math.log(i)
        terms.append(ln_choose + i * ln_p + (n - i) * ln_q)
    top = max(terms)
    return min(1.0, math.exp(top + math.log(sum(math.exp(t - top) for t in terms))))


def upper_bound_95(errors: int, trials: int) -> float:
    """One-sided 95% Clopper-Pearson bound, as `calibration::upper_bound_95`."""
    if trials == 0 or errors >= trials:
        return 1.0
    lo, hi = 0.0, 1.0
    for _ in range(200):
        mid = (lo + hi) / 2
        if at_most(errors, trials, mid) > 0.05:
            lo = mid
        else:
            hi = mid
    return hi


def inspect(key: Path, exe: Path | None) -> dict:
    refuse_inside_repo(key)
    doc = json.loads(key.read_text(encoding="utf-8"))
    layout, raw = entries_of(doc)
    fields: collections.Counter = collections.Counter()
    for e in raw:
        if isinstance(e, dict):
            fields.update(e.keys())
    entries = load_key(key)
    parsed = sum(1 for _, off in entries if SECTION_OFFSET.match(off))
    hashes = collections.Counter(h for h, _ in entries)
    out = {
        "layout": layout,
        "entries": len(raw),
        "fields": dict(sorted(fields.items())),
        "entries_with_hash_and_offset": len(entries),
        "offsets_section_colon_offset": parsed,
        "unique_hashes": sum(1 for c in hashes.values() if c == 1),
        "repeated_hashes": sum(1 for c in hashes.values() if c > 1),
    }
    if exe is not None:
        sections = pe_sections(exe.read_bytes())
        kinds = collections.Counter()
        for _, off in entries:
            r = rva_of(off, sections)
            kinds["unmapped" if r is None else ("code" if r[1] else "data")] += 1
        out["by_section_kind"] = dict(sorted(kinds.items()))
    return out


UNW_FLAG_CHAININFO = 0x4


def pe_layout(exe: bytes) -> tuple[list[tuple[int, int, int, int]], tuple[int, int] | None]:
    """Sections as (virtual address, virtual size, raw pointer, raw size), and the
    exception directory (RVA, size) when the optional header has one."""
    pe = struct.unpack_from("<I", exe, 0x3C)[0]
    count = struct.unpack_from("<H", exe, pe + 6)[0]
    opt_size = struct.unpack_from("<H", exe, pe + 20)[0]
    opt = pe + 24
    exception = None
    if opt_size >= 112 + 4 * 8 and struct.unpack_from("<H", exe, opt)[0] == 0x20B:
        dirs = struct.unpack_from("<I", exe, opt + 108)[0]
        if dirs > 3:
            exception = struct.unpack_from("<II", exe, opt + 112 + 3 * 8)
    sections = []
    for i in range(count):
        base = opt + opt_size + i * 40
        vsize, va, rawsize, rawptr = struct.unpack_from("<IIII", exe, base + 8)
        sections.append((va, max(vsize, rawsize), rawptr, rawsize))
    return sections, exception


def read_at(exe: bytes, sections, rva: int, n: int) -> bytes:
    for va, size, rawptr, rawsize in sections:
        if va <= rva < va + size:
            off = rva - va
            if off >= rawsize:
                return b""
            return exe[rawptr + off : rawptr + min(off + n, rawsize)]
    return b""


def runtime_functions(exe: bytes, sections, exception) -> list[tuple[int, int, bool]]:
    """(begin, end, is a chained chunk) for each `.pdata` entry, sorted."""
    if not exception or not exception[1]:
        return []
    raw = read_at(exe, sections, exception[0], exception[1])
    out = []
    for i in range(len(raw) // 12):
        begin, end, unwind = struct.unpack_from("<III", raw, i * 12)
        if not begin or end <= begin:
            continue
        if unwind & 1:
            chained = True  # points at another RUNTIME_FUNCTION
        else:
            head = read_at(exe, sections, unwind, 1)
            chained = bool(head) and bool((head[0] >> 3) & UNW_FLAG_CHAININFO)
        out.append((begin, end, chained))
    out.sort()
    return out


def jump_thunk(code: bytes) -> bool:
    """`jmp rel32`, `jmp rel8`, `jmp [rip+x]` or `rex.w jmp [rip+x]`."""
    return (code[:1] in (b"\xe9", b"\xeb") or code[:2] == b"\xff\x25"
            or code[:3] == b"\x48\xff\x25")


def classify_missing(missing: list[int], exe: bytes, db_functions: list[dict]) -> dict:
    """Why a key entry in code is not one of our function starts, by what is there:

    * inside_indexed_function: inside one of our functions, past its start (a label,
      a funclet or a cold part the key names on its own).
    * pdata_chained_chunk: the start of a `.pdata` entry that continues another
      function (UNW_FLAG_CHAININFO); we fold those into their parent.
    * pdata_primary_start: the start of a primary `.pdata` entry that we did not list
      (should be zero: a defect in the index).
    * inside_pdata_range: inside a `.pdata` range past its start, where our function
      record does not reach.
    * no_unwind_jump_thunk / no_unwind_other: no unwind data covers it, so it is a
      leaf (or a thunk) the leaf pass did not find or rejected.
    """
    import bisect

    sections, exception = pe_layout(exe)
    rf = runtime_functions(exe, sections, exception)
    rf_begins = [b for b, _, _ in rf]
    rf_at = {b: chained for b, _, chained in rf}
    ours = sorted((int(f["rva"]), int(f.get("size") or 0)) for f in db_functions)
    our_starts = [r for r, _ in ours]
    out = collections.Counter()
    for r in missing:
        i = bisect.bisect_right(our_starts, r) - 1
        if i >= 0 and r < ours[i][0] + ours[i][1]:
            out["inside_indexed_function"] += 1
            continue
        if r in rf_at:
            out["pdata_chained_chunk" if rf_at[r] else "pdata_primary_start"] += 1
            continue
        j = bisect.bisect_right(rf_begins, r) - 1
        if j >= 0 and r < rf[j][1]:
            out["inside_pdata_range"] += 1
            continue
        code = read_at(exe, sections, r, 3)
        out["no_unwind_jump_thunk" if jump_thunk(code) else "no_unwind_other"] += 1
    return dict(sorted(out.items()))


def index(key: Path, exe: Path, db_path: Path) -> dict:
    refuse_inside_repo(key)
    exe_bytes = exe.read_bytes()
    sections = pe_sections(exe_bytes)
    starts = code_starts(load_key(key), sections)
    db = json.loads(db_path.read_text(encoding="utf-8"))
    live = [f for f in db["functions"] if not f.get("quarantined")]
    ours = {int(f["rva"]): bool(f.get("leaf")) for f in live}
    found = [r for r in starts if r in ours]
    missing = [r for r in starts if r not in ours]
    return {
        "key_code_entries": len(starts),
        "indexed": len(found),
        "indexed_as_leaf": sum(1 for r in found if ours[r]),
        "not_indexed": len(starts) - len(found),
        "indexed_not_in_key": sum(1 for r in ours if r not in starts),
        "coverage_bps": (len(found) * 10_000) // len(starts) if starts else 0,
        "not_indexed_by_kind": classify_missing(missing, exe_bytes, live),
    }


def match(old_key: Path, old_exe: Path, new_key: Path, new_exe: Path, report_path: Path,
          calibration: Path | None, gate_ppm: float) -> dict:
    old = code_starts(load_key(old_key), pe_sections(old_exe.read_bytes()))
    new = code_starts(load_key(new_key), pe_sections(new_exe.read_bytes()))
    report = json.loads(report_path.read_text(encoding="utf-8"))
    rows = score_map.score(report, old, new)
    joined = len({i for s in old.values() for i in s} & {i for s in new.values() for i in s})
    roads = {}
    for reason, c in sorted(rows.items()):
        scored = c["correct"] + c["wrong"]
        bound = upper_bound_95(c["wrong"], scored) * 1e6
        roads[reason] = {
            **{o: c[o] for o in score_map.OUTCOMES},
            "wrong_ppm_upper": round(bound, 3),
            "clears_gate": scored > 0 and bound <= gate_ppm,
        }
    out = {"joined_pairs": joined, "gate_wrong_ppm": gate_ppm, "roads": roads,
           "failing_wrong": score_map.failing(rows, None)}
    if calibration is not None:
        cal = json.loads(calibration.read_text(encoding="utf-8"))
        for r in cal.get("roads", []):
            road = r["road"]
            roads.setdefault(road, {})["holdout_wrong_ppm_upper"] = round(r["wrong_ppm_upper"], 3)
            roads[road]["holdout_clears_gate"] = r["clears_gate"]
    return out


SHRT_MAGIC = b"\x89SHRT\r\n\x1a"
SHRT_HEADER_LEN = 88
SHRT_DIR_ENTRY_LEN = 24
SHRT_KINDS = ("function", "data", "vtable", "field_offset")


def _fnv64_skip(data: bytes, skip_lo: int, skip_hi: int) -> int:
    h = 0xCBF2_9CE4_8422_2325
    prime = 0x0000_0100_0000_01B3
    mask = 0xFFFF_FFFF_FFFF_FFFF
    for idx, byte in enumerate(data):
        b = 0 if skip_lo <= idx < skip_hi else byte
        h = ((h ^ b) * prime) & mask
    return h


def parse_shrt_slots(raw: bytes) -> dict:
    """Minimal read-only parser for `.shrt` format 1 (magic, checksum, build, RVA/META)."""
    if len(raw) < SHRT_HEADER_LEN or raw[:8] != SHRT_MAGIC:
        raise KeyShapeError("invalid SHRT magic or truncated header")
    major = struct.unpack_from("<H", raw, 8)[0]
    if major != 1:
        raise KeyShapeError(f"unsupported SHRT major version {major}")
    header_len, file_len, checksum, table_version, section_count = struct.unpack_from("<IQQII", raw, 12)
    if header_len < SHRT_HEADER_LEN or (header_len & 7) != 0 or file_len != len(raw):
        raise KeyShapeError("malformed SHRT header or file length")
    if checksum != _fnv64_skip(raw, 24, 32):
        raise KeyShapeError("SHRT FNV-64 checksum mismatch")
    build_hex = raw[40:72].hex()
    id_base, id_count = struct.unpack_from("<QI", raw, 72)
    dir_end = header_len + section_count * SHRT_DIR_ENTRY_LEN
    if dir_end > len(raw):
        raise KeyShapeError("truncated SHRT section directory")

    rva_off = None
    meta_off = None
    for i in range(section_count):
        base = header_len + i * SHRT_DIR_ENTRY_LEN
        tag = raw[base : base + 4]
        _flags, off, length = struct.unpack_from("<IQQ", raw, base + 4)
        if off + length > len(raw):
            raise KeyShapeError("SHRT section out of bounds")
        if tag == b"RVA " and length == id_count * 4:
            rva_off = off
        elif tag == b"META" and length == id_count * 4:
            meta_off = off
    if rva_off is None or meta_off is None:
        raise KeyShapeError("SHRT missing required RVA or META section")

    slots = {}
    for idx in range(id_count):
        value = struct.unpack_from("<I", raw, rva_off + idx * 4)[0]
        meta = struct.unpack_from("<I", raw, meta_off + idx * 4)[0]
        if meta & (1 << 7):  # META_PRESENT
            slots[id_base + idx] = {
                "value": value,
                "kind": SHRT_KINDS[meta & 0b11],
                "quarantined": bool(meta & (1 << 2)),
            }
    return {
        "build": build_hex,
        "table_version": table_version,
        "id_base": id_base,
        "id_count": id_count,
        "slots": slots,
    }


def section_kind_of(rva: int, sections: list[tuple[int, int, int]]) -> str:
    for va, size, chars in sections:
        if va <= rva < va + size:
            return "code" if (chars & SCN_MEM_EXECUTE) else "data"
    return "unmapped"


def key_rvas_by_kind(entries: list[Entry], sections) -> tuple[set[int], set[int]]:
    """All code RVAs and data RVAs listed in the answer key (values never printed)."""
    code_rvas: set[int] = set()
    data_rvas: set[int] = set()
    for _, off in entries:
        r = rva_of(off, sections)
        if r is None:
            continue
        if r[1]:
            code_rvas.add(r[0])
        else:
            data_rvas.add(r[0])
    return code_rvas, data_rvas


def _summarize_goals(goals_path: Path) -> dict:
    doc = json.loads(goals_path.read_text(encoding="utf-8"))
    goals = doc.get("goals", [])
    by_status = collections.Counter(g.get("status", "unknown") for g in goals)
    conflicts = sum(
        1
        for g in goals
        if any(e.get("stance") == "contradictory" for e in g.get("evidence", []))
    )
    stale = sum(
        1 for g in goals if any(e.get("stale") for e in g.get("evidence", []))
    )
    total = len(goals)
    approved = by_status.get("approved", 0)
    return {
        "total": total,
        "approved": approved,
        "held": by_status.get("held", 0),
        "observed_live": by_status.get("observed_live", 0),
        "lead": by_status.get("lead", 0),
        "pending": by_status.get("pending", 0),
        "conflicts": conflicts,
        "stale": stale,
        "approval_coverage_bps": (approved * 10_000) // total if total else 0,
    }


def bundle(
    key: Path,
    exe: Path,
    bundle_dir: Path,
    goals_path: Path | None = None,
    review_seconds: int | None = None,
) -> dict:
    """Scores a portable export bundle (`dist/package/` or package dir) against the shipped
    answer key and PE layout. Prints counts only; exits non-zero on any wrong public binding."""
    import hashlib

    refuse_inside_repo(key)
    exe_bytes = exe.read_bytes()
    exe_sha = hashlib.sha256(exe_bytes).hexdigest()
    sections = pe_sections(exe_bytes)
    layout_secs, exception = pe_layout(exe_bytes)
    rf = runtime_functions(exe_bytes, layout_secs, exception)
    pdata_starts = {b for b, _, _ in rf}
    code_key, data_key = key_rvas_by_kind(load_key(key), sections)

    pkg_dir = bundle_dir / "dist" / "package"
    if not (pkg_dir / "manifest.json").is_file():
        pkg_dir = bundle_dir
    manifest_bytes = (pkg_dir / "manifest.json").read_bytes()
    shrt_bytes = (pkg_dir / "table.shrt").read_bytes()
    manifest = json.loads(manifest_bytes.decode("utf-8"))
    shrt = parse_shrt_slots(shrt_bytes)

    if manifest.get("schema") != "sledgehammer.address-package/1":
        raise KeyShapeError("unexpected package manifest schema")
    if hashlib.sha256(shrt_bytes).hexdigest() != manifest.get("payload_sha256"):
        raise KeyShapeError("manifest payload_sha256 does not match table.shrt")
    if manifest.get("build") != exe_sha or shrt["build"] != exe_sha:
        raise KeyShapeError("bundle build SHA-256 does not match the selected executable")

    approved_total = 0
    held_total = 0
    retired_total = 0
    in_answer_key = 0
    valid_outside_key = 0
    wrong_public_bindings = 0
    by_kind: dict[str, dict[str, int]] = {}

    for sym in manifest.get("symbols", []):
        status = sym.get("status")
        kind = sym.get("kind", "unknown")
        sym_id = sym.get("id")
        slot = shrt["slots"].get(sym_id)
        if slot is None or slot["kind"] != kind:
            raise KeyShapeError("manifest symbol does not match table.shrt slot")
        if status == "held":
            if not slot["quarantined"]:
                raise KeyShapeError("held symbol is not quarantined in table.shrt")
            held_total += 1
            continue
        if status == "retired":
            if not slot["quarantined"]:
                raise KeyShapeError("retired symbol is not quarantined in table.shrt")
            retired_total += 1
            continue
        if status != "available" or slot["quarantined"]:
            raise KeyShapeError("inconsistent available symbol state in table.shrt")

        approved_total += 1
        val = slot["value"]
        bucket = by_kind.setdefault(kind, {"in_answer_key": 0, "valid_outside_key": 0, "wrong": 0})
        if kind == "function":
            sec = section_kind_of(val, sections)
            if val in code_key:
                in_answer_key += 1
                bucket["in_answer_key"] += 1
            elif sec == "code" and (not pdata_starts or val in pdata_starts):
                valid_outside_key += 1
                bucket["valid_outside_key"] += 1
            else:
                wrong_public_bindings += 1
                bucket["wrong"] += 1
        elif kind == "data":
            sec = section_kind_of(val, sections)
            if val in data_key:
                in_answer_key += 1
                bucket["in_answer_key"] += 1
            elif sec == "data":
                valid_outside_key += 1
                bucket["valid_outside_key"] += 1
            else:
                wrong_public_bindings += 1
                bucket["wrong"] += 1
        elif kind == "vtable":
            sec = section_kind_of(val, sections)
            if val in data_key:
                in_answer_key += 1
                bucket["in_answer_key"] += 1
            elif sec == "data":
                valid_outside_key += 1
                bucket["valid_outside_key"] += 1
            else:
                wrong_public_bindings += 1
                bucket["wrong"] += 1
        elif kind == "field_offset":
            if val < 0x1000_0000:
                valid_outside_key += 1
                bucket["valid_outside_key"] += 1
            else:
                wrong_public_bindings += 1
                bucket["wrong"] += 1
        else:
            wrong_public_bindings += 1
            bucket["wrong"] += 1

    out: dict = {
        "release": manifest.get("release"),
        "approved_total": approved_total,
        "held_total": held_total,
        "retired_total": retired_total,
        "in_answer_key": in_answer_key,
        "valid_outside_key": valid_outside_key,
        "wrong_public_bindings": wrong_public_bindings,
        "clears_zero_wrong_gate": approved_total > 0 and wrong_public_bindings == 0,
        "failing_wrong": wrong_public_bindings,
        "by_kind": dict(sorted(by_kind.items())),
        "active_review_seconds": review_seconds,
    }
    if goals_path is not None:
        out["goals"] = _summarize_goals(goals_path)
    return out


def render(title: str, data: dict) -> str:
    lines = [title]
    for k, v in data.items():
        if isinstance(v, dict):
            lines.append(f"  {k}:")
            for k2, v2 in v.items():
                lines.append(f"    {k2}: {v2}")
        else:
            lines.append(f"  {k}: {v}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    i = sub.add_parser("inspect")
    i.add_argument("key", type=Path)
    i.add_argument("--exe", type=Path)
    x = sub.add_parser("index")
    x.add_argument("key", type=Path)
    x.add_argument("exe", type=Path)
    x.add_argument("db", type=Path)
    m = sub.add_parser("match")
    for name in ("old_key", "old_exe", "new_key", "new_exe", "report"):
        m.add_argument(name, type=Path)
    m.add_argument("--calibration", type=Path)
    m.add_argument("--gate-ppm", type=float, default=100.0)
    b = sub.add_parser("bundle")
    b.add_argument("key", type=Path)
    b.add_argument("exe", type=Path)
    b.add_argument("bundle", type=Path)
    b.add_argument("--goals", type=Path)
    b.add_argument("--review-seconds", type=int)
    for p in (i, x, m, b):
        p.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    if args.command == "inspect":
        result, schema = inspect(args.key, args.exe), "sledgehammer.answer-key-inspect/1"
    elif args.command == "index":
        result, schema = index(args.key, args.exe, args.db), "sledgehammer.answer-key-index/1"
    elif args.command == "bundle":
        result = bundle(args.key, args.exe, args.bundle, args.goals, args.review_seconds)
        schema = "sledgehammer.answer-key-bundle/1"
    else:
        result = match(args.old_key, args.old_exe, args.new_key, args.new_exe, args.report,
                       args.calibration, args.gate_ppm)
        schema = "sledgehammer.answer-key-match/1"
    if args.json:
        print(json.dumps({"schema": schema, **result}, indent=2, sort_keys=True))
    else:
        print(render(f"answer key: {args.command}", result))
    return 1 if result.get("failing_wrong") else 0


if __name__ == "__main__":
    sys.exit(main())
