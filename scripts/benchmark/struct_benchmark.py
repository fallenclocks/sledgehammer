"""Leak-free two-build struct-discovery benchmark harness."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import tempfile
import time
from pathlib import Path


BENCH_DIR = Path(__file__).resolve().parent
LAYOUT_SOURCE = BENCH_DIR / "struct_layout.rs"
FIXTURE_SOURCE = BENCH_DIR / "struct_fixture.rs"
ORACLE_SOURCE = BENCH_DIR / "struct_oracle.rs"
EXE_NAME = "fixture.exe" if os.name == "nt" else "fixture"
ORACLE_EXE_NAME = "oracle.exe" if os.name == "nt" else "oracle"
BUILDS = ("v1", "v2")
FUNC_IDS = ("f01", "f02", "f03", "f04", "f05", "f06", "f07", "f08")
FORBIDDEN_TOKENS = (
    b"oracle",
    b"health",
    b"armor",
    b"mana",
    b"decoy",
    b"stamina",
    b"Weather",
    b"SubStats",
    b"Actor",
    b"crit_rate",
    b"wind",
)


def save_json(path: Path, value: object) -> None:
    path.write_bytes(
        (json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")
    )


def parse_json(data: bytes) -> object:
    def unique(items: list[tuple[str, object]]) -> dict[str, object]:
        result = dict(items)
        if len(result) != len(items):
            raise ValueError("duplicate JSON key")
        return result

    return json.loads(data.decode("utf-8"), object_pairs_hook=unique)


def load_json(path: Path) -> object:
    return parse_json(path.read_bytes())


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


VALUE_KIND_ALIASES = {
    "ptr": "pointer",
    "vec16": "vector",
}


def _normalize_value_kind(value: object) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(f"invalid value_kind: {value!r}")
    return VALUE_KIND_ALIASES.get(value, value)


def _is_std_wind_ascii(data: bytes, pos: int) -> bool:
    ctx = data[max(0, pos - 3) : pos + 8].lower()
    return b"windows" in ctx or b"unwind" in ctx


def _is_std_wind_utf16(data: bytes, pos: int) -> bool:
    start = max(0, pos - 6)
    end = min(len(data), pos + 16)
    if (pos - start) % 2:
        start += 1
    chunk = data[start:end]
    if len(chunk) % 2:
        chunk = chunk[:-1]
    text = chunk.decode("utf-16-le", errors="ignore").lower()
    return "windows" in text or "unwind" in text


def _check_wind_bytes(data: bytes, needle: bytes, exempt_fn, label: str, encoding_tag: str) -> None:
    idx = 0
    while True:
        pos = data.find(needle, idx)
        if pos < 0:
            return
        if not exempt_fn(data, pos):
            prefix = f"{encoding_tag} " if encoding_tag else ""
            raise ValueError(f"oracle leakage detected in {label}: found {prefix}b'wind'")
        idx = pos + 1


def check_no_oracle_leakage(binary_bytes: bytes, label: str) -> None:
    for token in FORBIDDEN_TOKENS:
        utf16 = token.decode("ascii").encode("utf-16-le")
        if token == b"wind":
            # Rust std/CRT on Windows legitimately embeds "windows" and "unwind"/"Unwind".
            # Reject any ASCII or UTF-16LE occurrence of "wind" outside those identifiers.
            _check_wind_bytes(binary_bytes, token, _is_std_wind_ascii, label, "")
            _check_wind_bytes(binary_bytes, utf16, _is_std_wind_utf16, label, "UTF-16LE")
        else:
            if token in binary_bytes:
                raise ValueError(f"oracle leakage detected in {label}: found {token!r}")
            if utf16 in binary_bytes:
                raise ValueError(f"oracle leakage detected in {label}: found UTF-16LE {token!r}")


def _rva_to_file_offset(sections: list[tuple[int, int, int, int]], rva: int) -> int:
    for vaddr, vsize, raw_size, raw_ptr in sections:
        span = max(vsize, raw_size)
        if vaddr <= rva < vaddr + span:
            return raw_ptr + (rva - vaddr)
    raise ValueError(f"RVA 0x{rva:X} does not map into any PE section")


def parse_pe_exports(data: bytes) -> dict[str, int]:
    """Extract exported symbol RVAs from a PE32+ executable."""
    if len(data) < 64 or data[:2] != b"MZ":
        raise ValueError("not a PE executable")
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_off + 24 > len(data) or data[pe_off : pe_off + 4] != b"PE\x00\x00":
        raise ValueError("invalid PE header")
    num_sections = struct.unpack_from("<H", data, pe_off + 6)[0]
    opt_size = struct.unpack_from("<H", data, pe_off + 20)[0]
    opt_off = pe_off + 24
    if opt_off + opt_size > len(data) or opt_size < 120:
        raise ValueError("invalid PE optional header")
    magic = struct.unpack_from("<H", data, opt_off)[0]
    if magic != 0x020B:
        raise ValueError(f"expected PE32+ (0x020B), got 0x{magic:04X}")
    num_dirs = struct.unpack_from("<I", data, opt_off + 108)[0]
    if num_dirs < 1:
        raise ValueError("PE has no data directories")
    export_rva, export_size = struct.unpack_from("<II", data, opt_off + 112)
    if export_rva == 0 or export_size == 0:
        raise ValueError("PE has empty export directory")

    sec_off = opt_off + opt_size
    sections: list[tuple[int, int, int, int]] = []
    for idx in range(num_sections):
        entry = sec_off + idx * 40
        vsize, vaddr, raw_size, raw_ptr = struct.unpack_from("<IIII", data, entry + 8)
        sections.append((vaddr, vsize, raw_size, raw_ptr))

    exp_off = _rva_to_file_offset(sections, export_rva)
    num_funcs, num_names, addr_funcs_rva, addr_names_rva, addr_ords_rva = struct.unpack_from(
        "<IIIII", data, exp_off + 20
    )
    funcs_off = _rva_to_file_offset(sections, addr_funcs_rva)
    names_off = _rva_to_file_offset(sections, addr_names_rva)
    ords_off = _rva_to_file_offset(sections, addr_ords_rva)

    exports: dict[str, int] = {}
    for i in range(num_names):
        name_rva = struct.unpack_from("<I", data, names_off + 4 * i)[0]
        name_file_off = _rva_to_file_offset(sections, name_rva)
        end = data.index(b"\x00", name_file_off)
        name = data[name_file_off:end].decode("ascii", errors="replace")
        ord_idx = struct.unpack_from("<H", data, ords_off + 2 * i)[0]
        if ord_idx >= num_funcs:
            continue
        func_rva = struct.unpack_from("<I", data, funcs_off + 4 * ord_idx)[0]
        if func_rva:
            exports[name] = func_rva
    return exports


def parse_elf_exports(data: bytes) -> dict[str, int]:
    """Extract exported symbol RVAs from an ELF64 binary (.dynsym / .symtab)."""
    if len(data) < 64 or data[:4] != b"\x7fELF":
        raise ValueError("not an ELF executable")
    if data[4] != 2 or data[5] != 1:
        raise ValueError("expected 64-bit little-endian ELF")
    e_type = struct.unpack_from("<H", data, 16)[0]
    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_shentsize, e_shnum = struct.unpack_from("<HH", data, 58)
    sections = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_type = struct.unpack_from("<I", data, off + 4)[0]
        sh_offset, sh_size = struct.unpack_from("<QQ", data, off + 24)
        sh_link = struct.unpack_from("<I", data, off + 40)[0]
        sh_entsize = struct.unpack_from("<Q", data, off + 56)[0]
        sections.append((sh_type, sh_offset, sh_size, sh_link, sh_entsize))

    base_vaddr = 0
    if e_type == 2:  # ET_EXEC
        e_phoff = struct.unpack_from("<Q", data, 32)[0]
        e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)
        loads = []
        for i in range(e_phnum):
            off = e_phoff + i * e_phentsize
            p_type = struct.unpack_from("<I", data, off)[0]
            if p_type == 1:
                p_vaddr = struct.unpack_from("<Q", data, off + 16)[0]
                loads.append(p_vaddr)
        if loads:
            base_vaddr = min(loads)

    symbols: dict[str, int] = {}
    for sh_type, sh_offset, sh_size, sh_link, sh_entsize in sections:
        if sh_type not in (2, 11) or sh_entsize == 0:
            continue
        _, str_off, str_size, _, _ = sections[sh_link]
        strtab = data[str_off : str_off + str_size]
        count = sh_size // sh_entsize
        for idx in range(count):
            entry = sh_offset + idx * sh_entsize
            st_name, _, _, _ = struct.unpack_from("<IBBH", data, entry)
            st_value = struct.unpack_from("<Q", data, entry + 8)[0]
            if st_name == 0 or st_value == 0:
                continue
            end = strtab.index(b"\x00", st_name)
            name = strtab[st_name:end].decode("ascii", errors="replace")
            symbols[name] = st_value - base_vaddr
    return symbols


def extract_function_rvas(exe_path: Path) -> dict[str, int]:
    data = exe_path.read_bytes()
    if data[:2] == b"MZ":
        table = parse_pe_exports(data)
    elif data[:4] == b"\x7fELF":
        table = parse_elf_exports(data)
    else:
        raise ValueError(f"unsupported binary format: {exe_path}")
    rvas: dict[str, int] = {}
    for fid in FUNC_IDS:
        if fid not in table or table[fid] <= 0:
            raise ValueError(f"missing exported symbol {fid} in {exe_path}")
        rvas[fid] = table[fid]
    if len(set(rvas.values())) != len(FUNC_IDS):
        raise ValueError(f"duplicate function RVAs in {exe_path}")
    return rvas


def compile_fixture(version: str, out_exe: Path) -> None:
    flags = ["--cfg", "v2"] if version == "v2" else []
    if os.name == "nt":
        export_flags = [f"-C", *(arg for fid in FUNC_IDS for arg in ("link-arg=/EXPORT:" + fid, "-C"))][:-1]
    else:
        export_flags = [
            item
            for fid in FUNC_IDS
            for item in ("-C", f"link-arg=-Wl,--export-dynamic-symbol={fid}")
        ]
    cmd = [
        "rustc",
        "--edition=2021",
        "-Cstrip=symbols",
        "-Copt-level=2",
        *flags,
        *export_flags,
        str(FIXTURE_SOURCE),
        "-o",
        str(out_exe),
    ]
    subprocess.run(cmd, check=True)


def run_oracle_layout(version: str) -> dict[str, object]:
    flags = ["--cfg", "v2"] if version == "v2" else []
    with tempfile.TemporaryDirectory() as tmp:
        oracle_exe = Path(tmp) / ORACLE_EXE_NAME
        subprocess.run(
            ["rustc", "--edition=2021", "-Copt-level=2", *flags, str(ORACLE_SOURCE), "-o", str(oracle_exe)],
            check=True,
        )
        out = subprocess.check_output([str(oracle_exe)], text=True)
    return json.loads(out)


def _function_specs(layout: dict[str, object], rvas: dict[str, int]) -> dict[str, dict[str, object]]:
    structs = layout["structs"]
    actor = structs["Actor"]["fields"]
    sub = structs["SubStats"]["fields"]
    weather = structs["Weather"]["fields"]
    sub_off = actor["sub"]["offset"]

    def entry(
        fid: str,
        category: str,
        arg_owner: str,
        expected: list[dict[str, object]],
    ) -> dict[str, object]:
        rva = rvas[fid]
        return {
            "id": fid,
            "rva": rva,
            "rva_hex": f"0x{rva:X}",
            "category": category,
            "arg_owner": arg_owner,
            "target_param_index": 0,
            "expected": expected,
        }

    return {
        "f01": entry(
            "f01",
            "clean",
            "Actor",
            [
                {
                    "owner": "Actor",
                    "field": "health",
                    "path": [],
                    "offset": actor["health"]["offset"],
                    "width": actor["health"]["width"],
                    "kinds": ["read", "write"],
                    "value_kind": actor["health"]["value_kind"],
                    "arg": 1,
                }
            ],
        ),
        "f02": entry(
            "f02",
            "clean",
            "Actor",
            [
                {
                    "owner": "Actor",
                    "field": "mana",
                    "path": [],
                    "offset": actor["mana"]["offset"],
                    "width": actor["mana"]["width"],
                    "kinds": ["write"],
                    "value_kind": actor["mana"]["value_kind"],
                    "arg": 1,
                }
            ],
        ),
        "f03": entry(
            "f03",
            "helper_unfollowed",
            "Actor",
            [
                {
                    "owner": "Actor",
                    "field": "armor",
                    "path": [],
                    "offset": actor["armor"]["offset"],
                    "width": actor["armor"]["width"],
                    "kinds": ["read"],
                    "value_kind": actor["armor"]["value_kind"],
                    "arg": 1,
                },
                {
                    "owner": "Actor",
                    "field": "health",
                    "path": [],
                    "offset": actor["health"]["offset"],
                    "width": actor["health"]["width"],
                    "kinds": ["write"],
                    "value_kind": actor["health"]["value_kind"],
                    "arg": 1,
                },
            ],
        ),
        "f04": entry(
            "f04",
            "nested_deref",
            "Actor",
            [
                {
                    "owner": "Actor",
                    "field": "sub",
                    "path": [],
                    "offset": sub_off,
                    "width": actor["sub"]["width"],
                    "kinds": ["read"],
                    "value_kind": actor["sub"]["value_kind"],
                    "arg": 1,
                },
                {
                    "owner": "Actor",
                    "field": "sub.crit_rate",
                    "path": [sub_off],
                    "offset": sub["crit_rate"]["offset"],
                    "width": sub["crit_rate"]["width"],
                    "kinds": ["read", "write"],
                    "value_kind": sub["crit_rate"]["value_kind"],
                    "arg": 1,
                },
                {
                    "owner": "Actor",
                    "field": "sub.power",
                    "path": [sub_off],
                    "offset": sub["power"]["offset"],
                    "width": sub["power"]["width"],
                    "kinds": ["read"],
                    "value_kind": sub["power"]["value_kind"],
                    "arg": 1,
                },
            ],
        ),
        "f05": entry(
            "f05",
            "vec16",
            "Actor",
            [
                {
                    "owner": "Actor",
                    "field": "vec4",
                    "path": [],
                    "offset": actor["vec4"]["offset"],
                    "width": actor["vec4"]["width"],
                    "kinds": ["read", "write"],
                    "value_kind": actor["vec4"]["value_kind"],
                    "arg": 1,
                }
            ],
        ),
        "f06": entry(
            "f06",
            "decoy_equal_width",
            "Actor",
            [
                {
                    "owner": "Actor",
                    "field": "decoy_count",
                    "path": [],
                    "offset": actor["decoy_count"]["offset"],
                    "width": actor["decoy_count"]["width"],
                    "kinds": ["read", "write"],
                    "value_kind": actor["decoy_count"]["value_kind"],
                    "arg": 1,
                }
            ],
        ),
        "f07": entry(
            "f07",
            "decoy_same_offset",
            "Weather",
            [
                {
                    "owner": "Weather",
                    "field": "wind",
                    "path": [],
                    "offset": weather["wind"]["offset"],
                    "width": weather["wind"]["width"],
                    "kinds": ["read", "write"],
                    "value_kind": weather["wind"]["value_kind"],
                    "arg": 1,
                }
            ],
        ),
        "f08": entry(
            "f08",
            "clean",
            "Weather",
            [
                {
                    "owner": "Weather",
                    "field": "rain",
                    "path": [],
                    "offset": weather["rain"]["offset"],
                    "width": weather["rain"]["width"],
                    "kinds": ["read", "write"],
                    "value_kind": weather["rain"]["value_kind"],
                    "arg": 1,
                }
            ],
        ),
    }


def _build_shift_map(v1_layout: dict[str, object], v2_layout: dict[str, object]) -> dict[str, dict[str, object]]:
    s1 = v1_layout["structs"]
    s2 = v2_layout["structs"]
    shifts: dict[str, dict[str, object]] = {}

    for owner in ("Actor", "Weather"):
        f1 = s1[owner]["fields"]
        f2 = s2[owner]["fields"]
        for name, meta1 in f1.items():
            meta2 = f2[name]
            shifts[f"{owner}.{name}"] = {
                "owner": owner,
                "field": name,
                "v1_path": [],
                "v2_path": [],
                "v1_offset": meta1["offset"],
                "v2_offset": meta2["offset"],
                "delta": meta2["offset"] - meta1["offset"],
                "width": meta1["width"],
                "value_kind": meta1["value_kind"],
            }

    sub1_off = s1["Actor"]["fields"]["sub"]["offset"]
    sub2_off = s2["Actor"]["fields"]["sub"]["offset"]
    for name, meta1 in s1["SubStats"]["fields"].items():
        meta2 = s2["SubStats"]["fields"][name]
        shifts[f"Actor.sub.{name}"] = {
            "owner": "Actor",
            "field": f"sub.{name}",
            "v1_path": [sub1_off],
            "v2_path": [sub2_off],
            "v1_offset": meta1["offset"],
            "v2_offset": meta2["offset"],
            "delta": meta2["offset"] - meta1["offset"],
            "width": meta1["width"],
            "value_kind": meta1["value_kind"],
        }
    return shifts


def run_native_baseline(root: Path, oracle: dict[str, object], tool: Path) -> dict[str, object]:
    t0 = time.perf_counter()
    native_builds: dict[str, dict[str, object]] = {}
    for version in BUILDS:
        build_info = oracle["builds"][version]
        folder = root / "private" / version
        exe = root / build_info["exe"]
        project = root / "private" / f"project_{version}"
        if project.exists():
            shutil.rmtree(project)
        subprocess.run(
            [str(tool), "index", str(folder), "--out", str(project), "--exe", str(exe)],
            check=True,
            capture_output=True,
            text=True,
        )
        packets: dict[str, dict[str, object]] = {}
        sha = build_info["exe_sha256"]
        for fid, fspec in build_info["functions"].items():
            subject = f"{sha}+0x{fspec['rva']:X}"
            raw = subprocess.check_output(
                [
                    str(tool),
                    "structure",
                    "--project",
                    str(project),
                    "--function",
                    subject,
                    "--depth",
                    "2",
                    "--exe",
                    str(exe),
                    "--json",
                ],
                text=True,
            )
            parsed = json.loads(raw)
            packets[fid] = {
                "rva": fspec["rva"],
                "native": parsed.get("native"),
            }
        native_builds[version] = {
            "build": sha,
            "packets": packets,
        }
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)

    baseline = {
        "schema": "sledgehammer.struct_native_baseline/1",
        "tool": str(tool),
        "elapsed_ms": elapsed_ms,
        "builds": native_builds,
    }
    scored = score_predictions(oracle, baseline, native_baseline=None)
    baseline["metrics"] = {
        "precision": scored["precision"],
        "coverage": scored["coverage"],
        "exact_matches": scored["exact_matches"],
        "wrong_assignments": scored["wrong_assignments"],
        "abstentions": scored["abstentions"],
        "conflicts": scored["conflicts"],
        "decoy_wrong_assignments": scored["decoy_wrong_assignments"],
        "cross_build_shift_matches": scored["cross_build_shift_matches"],
        "total_expected": scored["total_expected"],
        "elapsed_ms": elapsed_ms,
        "by_category": scored["by_category"],
        "by_build": scored["by_build"],
    }
    return baseline


def prepare(root: Path, tool: Path | None = None, native: bool | None = None) -> dict[str, object]:
    """Build both fixture versions and the oracle under `root`.

    The native baseline (`sledgehammer-discover index` over each build) runs when
    `native` is true, or, when it is None, when a tool is given or
    SLEDGEHAMMER_BENCH_TOOL is set. It needs a PE fixture, so only Windows can run it.
    """
    root.mkdir(parents=True)
    blind = root / "blind"
    blind.mkdir()

    builds_oracle: dict[str, dict[str, object]] = {}
    builds_blind: dict[str, dict[str, object]] = {}

    for version in BUILDS:
        folder = root / "private" / version
        folder.mkdir(parents=True)
        exe = folder / EXE_NAME
        compile_fixture(version, exe)
        exe_bytes = exe.read_bytes()
        check_no_oracle_leakage(exe_bytes, f"{version}/{EXE_NAME}")

        exe_sha = sha256_bytes(exe_bytes)
        rvas = extract_function_rvas(exe)
        layout = run_oracle_layout(version)
        functions = _function_specs(layout, rvas)

        builds_oracle[version] = {
            "exe": exe.relative_to(root).as_posix(),
            "exe_sha256": exe_sha,
            "layout": layout,
            "functions": functions,
        }
        builds_blind[version] = {
            "exe_sha256": exe_sha,
            "functions": [
                {
                    "id": fid,
                    "rva": rvas[fid],
                    "rva_hex": f"0x{rvas[fid]:X}",
                    "target_param_index": 0,
                }
                for fid in FUNC_IDS
            ],
        }

    if builds_oracle["v1"]["exe_sha256"] == builds_oracle["v2"]["exe_sha256"]:
        raise ValueError("expected distinct v1 and v2 binaries")

    v1_layout = builds_oracle["v1"]["layout"]
    v2_layout = builds_oracle["v2"]["layout"]
    v1_actor = v1_layout["structs"]["Actor"]["fields"]
    v2_actor = v2_layout["structs"]["Actor"]["fields"]
    v1_weather = v1_layout["structs"]["Weather"]["fields"]
    v2_weather = v2_layout["structs"]["Weather"]["fields"]

    if v1_actor["mana"]["offset"] > 0x74 or v2_actor["mana"]["offset"] < 0x88:
        raise ValueError(
            f"mana shift invariant failed: v1=0x{v1_actor['mana']['offset']:X}, "
            f"v2=0x{v2_actor['mana']['offset']:X}"
        )
    if v1_actor["health"]["offset"] != v1_weather["wind"]["offset"]:
        raise ValueError("v1 Actor::health and Weather::wind must share the same offset")
    if v2_actor["health"]["offset"] == v2_weather["wind"]["offset"]:
        raise ValueError("v2 Actor::health and Weather::wind must differ in offset")

    shifts = _build_shift_map(v1_layout, v2_layout)
    oracle = {
        "schema": "sledgehammer.struct_oracle/1",
        "builds": builds_oracle,
        "shifts": shifts,
    }
    save_json(root / "private" / "oracle.json", oracle)
    save_json(blind / "manifest.json", {"schema": 1, "builds": builds_blind})

    resolved_tool = tool
    if resolved_tool is None and native is not False:
        env_tool = os.environ.get("SLEDGEHAMMER_BENCH_TOOL")
        if env_tool:
            resolved_tool = Path(env_tool).resolve()
    if native is False:
        resolved_tool = None
    elif native and resolved_tool is None:
        raise ValueError("native baseline asked for, but no sledgehammer-discover tool was given")

    if resolved_tool is not None:
        if os.name != "nt":
            raise ValueError(
                "the native baseline indexes the fixture as a PE image, so it runs on Windows only"
            )
        baseline = run_native_baseline(root, oracle, resolved_tool)
        save_json(root / "private" / "native_baseline.json", baseline)

    return oracle


def _parse_int(value: object) -> int:
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    if isinstance(value, str) and value.startswith(("0x", "0X")):
        return int(value, 16)
    raise ValueError(f"expected int or 0x hex string, got {value!r}")


def _new_bucket() -> dict[str, int]:
    return {
        "total_expected": 0,
        "exact_matches": 0,
        "wrong_assignments": 0,
        "decoy_wrong_assignments": 0,
        "abstentions": 0,
        "conflicts": 0,
    }


def _finalize_bucket(bucket: dict[str, int]) -> dict[str, object]:
    attempted = bucket["exact_matches"] + bucket["wrong_assignments"]
    total = bucket["total_expected"]
    return {
        **bucket,
        "precision": bucket["exact_matches"] / attempted if attempted else None,
        "coverage": (total - bucket["abstentions"]) / total if total else 0.0,
    }


def _is_decoy_wrong(
    hyp: dict[str, object],
    fn_spec: dict[str, object],
    build_layout: dict[str, object],
) -> bool:
    category = fn_spec["category"]
    if category in ("decoy_equal_width", "decoy_same_offset"):
        return True
    owner = hyp.get("owner")
    arg_owner = fn_spec["arg_owner"]
    if owner != arg_owner:
        return True
    actor_fields = build_layout["structs"]["Actor"]["fields"]
    if arg_owner == "Actor" and not hyp.get("path"):
        decoy_off = actor_fields["decoy_count"]["offset"]
        if hyp.get("offset") == decoy_off:
            return True
    return False


def _score_native(
    oracle: dict[str, object],
    pred: dict[str, object],
) -> tuple[dict[str, int], dict[str, dict[str, int]], dict[str, dict[str, int]], set[tuple[str, str, str]]]:
    overall = _new_bucket()
    by_build: dict[str, dict[str, int]] = {v: _new_bucket() for v in BUILDS}
    by_category: dict[str, dict[str, int]] = {}
    matched_fields: set[tuple[str, str, str]] = set()

    for version in BUILDS:
        o_build = oracle["builds"][version]
        p_build = pred["builds"][version]
        if p_build["build"] != o_build["exe_sha256"]:
            raise ValueError(f"build digest mismatch for {version}")
        packets = p_build["packets"]
        for fid, fn_spec in o_build["functions"].items():
            cat = fn_spec["category"]
            cat_bucket = by_category.setdefault(cat, _new_bucket())
            expected = fn_spec["expected"]
            packet = (packets.get(fid) or {}).get("native")

            overall["total_expected"] += len(expected)
            by_build[version]["total_expected"] += len(expected)
            cat_bucket["total_expected"] += len(expected)

            if not packet or packet.get("status") == "unavailable" or packet.get("issues"):
                abstained = len(expected)
                uncertain = (packet or {}).get("unresolved_hypotheses") or []
                conflicts = sum(1 for u in uncertain if u.get("alternative_count", 0) > 1)
                for b in (overall, by_build[version], cat_bucket):
                    b["abstentions"] += abstained
                    b["conflicts"] += conflicts
                continue

            arg_fields = [
                f for f in packet.get("fields", []) if f.get("argument") == 1
            ]
            unmatched_native = list(arg_fields)
            exact = 0
            for exp in expected:
                key = (tuple(exp["path"]), exp["offset"], exp["width"])
                hit_idx = next(
                    (
                        idx
                        for idx, nf in enumerate(unmatched_native)
                        if (tuple(nf.get("path", [])), nf.get("offset"), nf.get("width")) == key
                    ),
                    None,
                )
                if hit_idx is not None:
                    exact += 1
                    unmatched_native.pop(hit_idx)
                    matched_fields.add((version, exp["owner"], exp["field"]))

            wrong = len(unmatched_native)
            abstained = max(0, len(expected) - exact - wrong)
            for b in (overall, by_build[version], cat_bucket):
                b["exact_matches"] += exact
                b["wrong_assignments"] += wrong
                b["abstentions"] += abstained

    return overall, by_build, by_category, matched_fields


def _extract_param_index(raw: dict[str, object]) -> int | None:
    if "param_index" in raw and raw["param_index"] is not None:
        return _parse_int(raw["param_index"])
    if "arg" in raw and raw["arg"] is not None:
        arg_val = _parse_int(raw["arg"])
        if arg_val < 1:
            raise ValueError(f"1-based arg must be >= 1, got {arg_val}")
        return arg_val - 1
    owner = raw.get("owner")
    if isinstance(owner, dict) and owner.get("kind") in ("param", "rtti_this"):
        idx = owner.get("index")
        if idx is not None:
            return _parse_int(idx)
    return None


def _has_abstain_conflict(raw: dict[str, object]) -> bool:
    if raw.get("conflict") is True:
        return True
    alts = raw.get("alternatives")
    return isinstance(alts, list) and len(alts) > 1


def _normalize_hypothesis(
    raw: dict[str, object], target_param_index: int
) -> tuple[dict[str, object] | None, int]:
    param_idx = _extract_param_index(raw)
    if param_idx is not None and param_idx != target_param_index:
        return None, 0

    conflict = 1 if _has_abstain_conflict(raw) else 0
    raw_owner = raw.get("owner")
    if raw.get("abstain") is True or raw_owner is None or raw.get("offset") is None:
        return None, conflict

    owner_name: str | None
    if isinstance(raw_owner, str):
        if not raw_owner:
            raise ValueError("invalid empty hypothesis owner")
        owner_name = raw_owner
    elif isinstance(raw_owner, dict):
        okind = raw_owner.get("kind")
        if okind == "unknown":
            return None, conflict
        if okind == "global":
            owner_name = "__global__"
        elif okind in ("param", "rtti_this"):
            type_name = raw_owner.get("type_name")
            owner_name = type_name if isinstance(type_name, str) and type_name else None
        else:
            raise ValueError(f"invalid owner kind: {okind!r}")
    else:
        raise ValueError(f"invalid hypothesis owner: {raw_owner!r}")

    path = [_parse_int(p) for p in raw.get("path", raw.get("deref_path", []))]
    offset = _parse_int(raw["offset"])
    width = _parse_int(raw["width"])
    kind = raw.get("kind", raw.get("access"))
    if kind is not None and kind not in ("read", "write", "read_write", "address"):
        raise ValueError(f"invalid hypothesis kind: {kind!r}")
    if kind == "address":
        return None, conflict

    return (
        {
            "owner": owner_name,
            "path": path,
            "offset": offset,
            "width": width,
            "kind": kind,
            "value_kind": _normalize_value_kind(raw.get("value_kind")),
        },
        conflict,
    )


def _kind_matches(pred_kind: str | None, expected_kinds: list[str]) -> bool:
    if pred_kind is None:
        return True
    if pred_kind == "read_write":
        return "read_write" in expected_kinds or set(expected_kinds) == {"read", "write"}
    return pred_kind in expected_kinds


def _score_function_claims(
    version: str,
    fn_spec: dict[str, object],
    o_build: dict[str, object],
    claims: list[dict[str, object]],
    extra_conflicts: int,
    overall: dict[str, int],
    by_build: dict[str, dict[str, int]],
    by_category: dict[str, dict[str, int]],
    matched_fields: set[tuple[str, str, str]],
) -> None:
    cat = fn_spec["category"]
    cat_bucket = by_category.setdefault(cat, _new_bucket())
    expected = fn_spec["expected"]

    overall["total_expected"] += len(expected)
    by_build[version]["total_expected"] += len(expected)
    cat_bucket["total_expected"] += len(expected)

    conflicts = extra_conflicts
    named_owners = {c["owner"] for c in claims if c["owner"] is not None}
    if len(named_owners) > 1:
        conflicts += 1
    by_slot: dict[tuple[tuple[int, ...], int, int], set[tuple[str | None, str | None]]] = {}
    for c in claims:
        slot_key = (tuple(c["path"]), c["offset"], c["width"])
        by_slot.setdefault(slot_key, set()).add((c["owner"], c["value_kind"]))
    for vals in by_slot.values():
        if len(vals) > 1 and len(named_owners) <= 1:
            conflicts += 1

    def _matches_exp(c: dict[str, object], exp: dict[str, object]) -> bool:
        exp_vk = _normalize_value_kind(exp["value_kind"])
        return (
            (c["owner"] is None or c["owner"] == exp["owner"])
            and c["path"] == exp["path"]
            and c["offset"] == exp["offset"]
            and c["width"] == exp["width"]
            and _kind_matches(c["kind"], exp["kinds"])
            and (c["value_kind"] is None or c["value_kind"] == exp_vk)
        )

    exact = 0
    matched_indices: set[int] = set()
    for exp in expected:
        hits = [idx for idx, c in enumerate(claims) if _matches_exp(c, exp)]
        if hits:
            exact += 1
            matched_indices.update(hits)
            matched_fields.add((version, exp["owner"], exp["field"]))

    remaining = [c for idx, c in enumerate(claims) if idx not in matched_indices]
    wrong = len(remaining)
    decoy_wrong = sum(
        1 for c in remaining if _is_decoy_wrong(c, fn_spec, o_build["layout"])
    )
    abstained = max(0, len(expected) - exact - wrong)

    for b in (overall, by_build[version], cat_bucket):
        b["exact_matches"] += exact
        b["wrong_assignments"] += wrong
        b["decoy_wrong_assignments"] += decoy_wrong
        b["abstentions"] += abstained
        b["conflicts"] += conflicts


def _score_raw_structure2_build(
    version: str,
    o_build: dict[str, object],
    p_build: dict[str, object],
    overall: dict[str, int],
    by_build: dict[str, dict[str, int]],
    by_category: dict[str, dict[str, int]],
    matched_fields: set[tuple[str, str, str]],
) -> None:
    if p_build.get("build") != o_build["exe_sha256"]:
        raise ValueError(f"build digest mismatch for {version}")
    raw_funcs = p_build.get("functions")
    if not isinstance(raw_funcs, list):
        raise ValueError(f"expected functions list in structure/2 batch for {version}")

    known_rvas = {fn["rva"] for fn in o_build["functions"].values()}
    funcs_by_rva: dict[int, dict[str, object]] = {}
    for rec in raw_funcs:
        rva = _parse_int(rec["entry_rva"])
        if rva in funcs_by_rva:
            raise ValueError(f"duplicate function entry_rva 0x{rva:X} for {version}")
        funcs_by_rva[rva] = rec

    for fn_spec in o_build["functions"].values():
        rva = fn_spec["rva"]
        target_param = fn_spec.get("target_param_index", 0)
        rec = funcs_by_rva.get(rva)
        if rec is None:
            _score_function_claims(
                version, fn_spec, o_build, [], 0,
                overall, by_build, by_category, matched_fields,
            )
            continue

        sites = rec.get("sites", [])
        if rec.get("status") != "ok":
            abstain_conflicts = sum(1 for s in sites if _has_abstain_conflict(s))
            _score_function_claims(
                version, fn_spec, o_build, [], abstain_conflicts,
                overall, by_build, by_category, matched_fields,
            )
            continue

        claims: list[dict[str, object]] = []
        extra_conflicts = 0
        for site in sites:
            if site.get("access") == "address":
                continue
            norm, conflict = _normalize_hypothesis(site, target_param)
            extra_conflicts += conflict
            if norm is not None:
                claims.append(norm)

        _score_function_claims(
            version, fn_spec, o_build, claims, extra_conflicts,
            overall, by_build, by_category, matched_fields,
        )

    for rva in funcs_by_rva:
        if rva not in known_rvas:
            raise ValueError(f"unknown function RVA 0x{rva:X} for {version}")


def _score_structure2(
    oracle: dict[str, object],
    pred: dict[str, object],
) -> tuple[dict[str, int], dict[str, dict[str, int]], dict[str, dict[str, int]], set[tuple[str, str, str]]]:
    overall = _new_bucket()
    by_build: dict[str, dict[str, int]] = {v: _new_bucket() for v in BUILDS}
    by_category: dict[str, dict[str, int]] = {}
    matched_fields: set[tuple[str, str, str]] = set()

    # Single-build raw sledgehammer.structure/2 document (has "functions" list).
    if "functions" in pred and "builds" not in pred:
        build_sha = pred.get("build")
        matched_version = next(
            (v for v in BUILDS if oracle["builds"][v]["exe_sha256"] == build_sha),
            None,
        )
        if matched_version is None:
            raise ValueError("build digest mismatch for single-build structure/2 batch")
        _score_raw_structure2_build(
            matched_version, oracle["builds"][matched_version], pred,
            overall, by_build, by_category, matched_fields,
        )
        return overall, by_build, by_category, matched_fields

    builds = pred.get("builds")
    if not isinstance(builds, dict) or set(builds) != set(BUILDS):
        raise ValueError("sledgehammer.structure/2 must provide builds 'v1' and 'v2'")

    for version in BUILDS:
        o_build = oracle["builds"][version]
        p_build = builds[version]
        if p_build.get("build") != o_build["exe_sha256"]:
            raise ValueError(f"build digest mismatch for {version}")

        # Raw structure/2 batch nested inside builds (e.g. sledgehammer.structure_eval/2).
        if "functions" in p_build:
            if p_build.get("schema") not in (None, "sledgehammer.structure/2"):
                raise ValueError(f"unexpected nested batch schema for {version}")
            _score_raw_structure2_build(
                version, o_build, p_build,
                overall, by_build, by_category, matched_fields,
            )
            continue

        raw_hyps = p_build.get("hypotheses", [])
        if not isinstance(raw_hyps, list):
            raise ValueError(f"expected hypotheses list for {version}")

        known_rvas = {fn["rva"] for fn in o_build["functions"].values()}
        spec_by_rva = {fn["rva"]: fn for fn in o_build["functions"].values()}
        by_rva: dict[int, list[dict[str, object]]] = {}
        conflicts_by_rva: dict[int, int] = {}
        for item in raw_hyps:
            fn_rva = _parse_int(item["function"])
            if fn_rva not in known_rvas:
                raise ValueError(f"unknown function RVA 0x{fn_rva:X} for {version}")
            target_param = spec_by_rva[fn_rva].get("target_param_index", 0)
            norm, conflict = _normalize_hypothesis(item, target_param)
            if conflict:
                conflicts_by_rva[fn_rva] = conflicts_by_rva.get(fn_rva, 0) + conflict
            if norm is not None:
                by_rva.setdefault(fn_rva, []).append(norm)

        for fn_spec in o_build["functions"].values():
            rva = fn_spec["rva"]
            _score_function_claims(
                version, fn_spec, o_build,
                by_rva.get(rva, []),
                conflicts_by_rva.get(rva, 0),
                overall, by_build, by_category, matched_fields,
            )

    return overall, by_build, by_category, matched_fields


def score_predictions(
    oracle: dict[str, object],
    pred: dict[str, object],
    native_baseline: dict[str, object] | None = None,
) -> dict[str, object]:
    schema = pred.get("schema")
    if schema == "sledgehammer.struct_native_baseline/1":
        overall, by_build, by_category, matched_fields = _score_native(oracle, pred)
    elif schema in ("sledgehammer.structure/2", "sledgehammer.structure_eval/2"):
        overall, by_build, by_category, matched_fields = _score_structure2(oracle, pred)
    else:
        raise ValueError(f"unsupported predictions schema: {schema!r}")

    shift_matches = sum(
        1
        for meta in oracle["shifts"].values()
        if ("v1", meta["owner"], meta["field"]) in matched_fields
        and ("v2", meta["owner"], meta["field"]) in matched_fields
    )

    final = _finalize_bucket(overall)
    result: dict[str, object] = {
        **final,
        "cross_build_shift_matches": shift_matches,
        "total_shifts": len(oracle["shifts"]),
        "by_build": {k: _finalize_bucket(v) for k, v in by_build.items()},
        "by_category": {k: _finalize_bucket(v) for k, v in by_category.items()},
    }

    if native_baseline is not None and "metrics" in native_baseline:
        base = native_baseline["metrics"]
        p_cur = result["precision"]
        p_base = base["precision"]
        delta_precision = (
            None if p_cur is None or p_base is None else round(p_cur - p_base, 6)
        )
        result["delta_vs_native"] = {
            "exact_matches": result["exact_matches"] - base["exact_matches"],
            "wrong_assignments": result["wrong_assignments"] - base["wrong_assignments"],
            "decoy_wrong_assignments": (
                result["decoy_wrong_assignments"] - base["decoy_wrong_assignments"]
            ),
            "abstentions": result["abstentions"] - base["abstentions"],
            "precision": delta_precision,
            "coverage": round(result["coverage"] - base["coverage"], 6),
            "cross_build_shift_matches": (
                result["cross_build_shift_matches"] - base["cross_build_shift_matches"]
            ),
        }
    return result


def score(root: Path, predictions_path: Path) -> dict[str, object]:
    oracle = load_json(root / "private" / "oracle.json")
    pred = load_json(predictions_path)
    baseline_path = root / "private" / "native_baseline.json"
    native_baseline = load_json(baseline_path) if baseline_path.exists() else None
    return score_predictions(oracle, pred, native_baseline=native_baseline)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(required=True, dest="command")

    prep = commands.add_parser("prepare")
    prep.add_argument("root", type=Path)
    prep.add_argument("--tool", type=Path, default=None)

    sc = commands.add_parser("score")
    sc.add_argument("root", type=Path)
    sc.add_argument("predictions", type=Path)

    args = parser.parse_args()
    root = args.root.resolve()
    try:
        if args.command == "prepare":
            tool = args.tool.resolve() if args.tool else None
            prepare(root, tool=tool)
            print(root / "blind")
        else:
            result = score(root, args.predictions.resolve())
            print(json.dumps(result, indent=2))
    except (
        ValueError,
        OSError,
        KeyError,
        TypeError,
        AttributeError,
        subprocess.CalledProcessError,
    ) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
