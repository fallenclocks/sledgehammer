"""Clean-room two-build C++ RTTI + World singleton + reflection benchmark harness."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path


BENCH_DIR = Path(__file__).resolve().parent
LAYOUT_SOURCE = BENCH_DIR / "rtti_fixture_layout.hpp"
FIXTURE_SOURCE = BENCH_DIR / "rtti_fixture.cpp"
ORACLE_SOURCE = BENCH_DIR / "rtti_oracle.cpp"

EXE_NAME = "rtti_fixture.exe"
ORACLE_EXE_NAME = "rtti_oracle.exe"
MAP_NAME = "rtti_fixture.map"
BUILDS = ("v1", "v2")
FUNC_IDS = ("ep01", "ep02", "ep03", "ep04")

VSWHERE_DEFAULT = Path(
    r"C:\Program Files (x86)\Microsoft Visual Studio\Installer\vswhere.exe"
)

FORBIDDEN_TOKENS = (
    b"oracle",
    b"health",
    b"armor",
    b"ammo",
    b"stamina_cap",
    b"stamina",
)

EXPECTED_RTTI_SYMBOLS = (
    b".?AVEntity@sh_rtti@@",
    b".?AVPlayer@sh_rtti@@",
    b".?AVHorse@sh_rtti@@",
    b".?AVWorld@sh_rtti@@",
)

REQUIRED_SHIFT_FIELDS = (
    ("Entity", "health"),
    ("Player", "health"),
    ("Player", "armor"),
    ("Player", "ammo"),
    ("Player", "stamina_cap"),
    ("Horse", "health"),
    ("Horse", "stamina"),
    ("World", "player"),
    ("World", "horse"),
)


class MSVCUnavailable(RuntimeError):
    """Raised when MSVC cl.exe / Build Tools are unavailable on this host."""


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


def check_no_oracle_leakage(binary_bytes: bytes, label: str) -> None:
    for token in FORBIDDEN_TOKENS:
        if token in binary_bytes:
            raise ValueError(f"oracle leakage detected in {label}: found {token!r}")
        utf16 = token.decode("ascii").encode("utf-16-le")
        if utf16 in binary_bytes:
            raise ValueError(f"oracle leakage detected in {label}: found UTF-16LE {token!r}")


def check_rtti_present(binary_bytes: bytes, label: str) -> None:
    for symbol in EXPECTED_RTTI_SYMBOLS:
        if symbol not in binary_bytes:
            raise ValueError(f"missing expected MSVC RTTI TypeDescriptor {symbol!r} in {label}")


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


def extract_entrypoint_rvas(exe_path: Path) -> dict[str, int]:
    table = parse_pe_exports(exe_path.read_bytes())
    rvas: dict[str, int] = {}
    for fid in FUNC_IDS:
        if fid not in table or table[fid] <= 0:
            raise ValueError(f"missing exported symbol {fid} in {exe_path}")
        rvas[fid] = table[fid]
    if len(set(rvas.values())) != len(FUNC_IDS):
        raise ValueError(f"duplicate entrypoint RVAs in {exe_path}")
    return rvas


def find_msvc_env() -> dict[str, str]:
    """Locate MSVC x64 cl.exe environment via PATH or vswhere.exe + vcvars64.bat."""
    if os.name != "nt":
        raise MSVCUnavailable("MSVC cl.exe is only supported on Windows")

    cl_in_path = shutil.which("cl.exe")
    if cl_in_path and os.environ.get("INCLUDE") and os.environ.get("LIB"):
        return os.environ.copy()

    vswhere = (
        VSWHERE_DEFAULT
        if VSWHERE_DEFAULT.is_file()
        else (Path(shutil.which("vswhere.exe")) if shutil.which("vswhere.exe") else None)
    )
    if vswhere is None or not vswhere.is_file():
        raise MSVCUnavailable("cl.exe not on PATH and vswhere.exe not found")

    probe = subprocess.run(
        [
            str(vswhere),
            "-latest",
            "-products",
            "*",
            "-requires",
            "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
            "-property",
            "installationPath",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    install_path = probe.stdout.strip().splitlines()[0].strip() if probe.stdout.strip() else ""
    if probe.returncode != 0 or not install_path:
        raise MSVCUnavailable("vswhere.exe did not find an x64 VC tools installation")

    vcvars = Path(install_path) / "VC" / "Auxiliary" / "Build" / "vcvars64.bat"
    if not vcvars.is_file():
        raise MSVCUnavailable(f"missing vcvars64.bat at {vcvars}")

    with tempfile.TemporaryDirectory() as tmp:
        helper_bat = Path(tmp) / "capture_env.bat"
        helper_bat.write_text(
            f'@echo off\r\ncall "{vcvars}" >nul 2>&1 || exit /b 1\r\nset\r\n',
            encoding="ascii",
        )
        env_proc = subprocess.run(
            ["cmd.exe", "/d", "/c", str(helper_bat)],
            capture_output=True,
            text=True,
            check=False,
        )
    if env_proc.returncode != 0:
        raise MSVCUnavailable(f"failed to initialize vcvars64.bat: {env_proc.stderr.strip()}")

    env: dict[str, str] = {}
    for line in env_proc.stdout.splitlines():
        if "=" in line:
            key, val = line.split("=", 1)
            if key:
                env[key] = val

    path_val = env.get("PATH") or env.get("Path") or ""
    if not shutil.which("cl.exe", path=path_val):
        raise MSVCUnavailable("cl.exe not found after initializing vcvars64.bat")
    return env


def msvc_available() -> bool:
    try:
        find_msvc_env()
        return True
    except MSVCUnavailable:
        return False


def _compile_msvc_cpp(
    source: Path,
    version: str,
    out_exe: Path,
    msvc_env: dict[str, str],
    map_path: Path | None = None,
    ltcg: bool = False,
) -> None:
    """Builds `source` for `version`. `map_path` asks the linker for a map file (the
    function oracle, see score_map.py); `ltcg` builds the way shipped games are built:
    whole-program optimisation, link-time code generation and identical-code folding."""
    if version not in BUILDS:
        raise ValueError(f"unsupported build version: {version!r}")
    cl_path = shutil.which("cl.exe", path=msvc_env.get("PATH") or msvc_env.get("Path") or "")
    if not cl_path:
        raise MSVCUnavailable("cl.exe not found in resolved MSVC environment")
    out_exe.parent.mkdir(parents=True, exist_ok=True)
    defines = ["/DBUILD_V2"] if version == "v2" else []
    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        obj_dir = str(tmp_dir) + "\\"
        cmd = [
            cl_path,
            "/nologo",
            "/O2",
            "/GR",
            "/EHsc",
            "/DNDEBUG",
            *(["/GL"] if ltcg else []),
            *defines,
            f"/I{BENCH_DIR}",
            f"/Fo{obj_dir}",
            f"/Fe:{out_exe}",
            str(source),
            "/link",
            "/OPT:REF",
            "/INCREMENTAL:NO",
            *(["/LTCG", "/OPT:ICF"] if ltcg else []),
            *([f"/MAP:{map_path}"] if map_path is not None else []),
        ]
        proc = subprocess.run(
            cmd,
            cwd=tmp_dir,
            env=msvc_env,
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"MSVC compilation failed for {source.name} ({version}):\n"
                f"{proc.stdout}\n{proc.stderr}"
            )


def compile_fixture(
    version: str,
    out_exe: Path,
    msvc_env: dict[str, str] | None = None,
    map_path: Path | None = None,
    ltcg: bool = False,
) -> None:
    env = msvc_env if msvc_env is not None else find_msvc_env()
    _compile_msvc_cpp(FIXTURE_SOURCE, version, out_exe, env, map_path=map_path, ltcg=ltcg)


def run_oracle_and_reflection(
    version: str,
    msvc_env: dict[str, str] | None = None,
) -> tuple[dict[str, object], str]:
    env = msvc_env if msvc_env is not None else find_msvc_env()
    with tempfile.TemporaryDirectory() as tmp:
        oracle_exe = Path(tmp) / ORACLE_EXE_NAME
        _compile_msvc_cpp(ORACLE_SOURCE, version, oracle_exe, env)
        oracle_out = subprocess.check_output([str(oracle_exe)], text=True)
        refl_out = subprocess.check_output([str(oracle_exe), "--reflection"], text=True)
    layout = json.loads(oracle_out)
    # Normalize reflection JSONL to LF line endings and validate each line.
    lines = [line.strip() for line in refl_out.splitlines() if line.strip()]
    for line in lines:
        rec = json.loads(line)
        for key in ("class_name", "field_name", "offset", "size", "type_tag"):
            if key not in rec:
                raise ValueError(f"reflection line missing key {key!r}: {line}")
    reflection_text = "\n".join(lines) + "\n"
    return layout, reflection_text


def _build_shift_map(
    v1_layout: dict[str, object],
    v2_layout: dict[str, object],
) -> dict[str, dict[str, object]]:
    c1 = v1_layout["classes"]
    c2 = v2_layout["classes"]
    shifts: dict[str, dict[str, object]] = {}
    for cls_name, field_name in REQUIRED_SHIFT_FIELDS:
        f1 = c1[cls_name]["fields"][field_name]
        f2 = c2[cls_name]["fields"][field_name]
        shifts[f"{cls_name}::{field_name}"] = {
            "class": cls_name,
            "field": field_name,
            "v1_offset": f1["offset"],
            "v2_offset": f2["offset"],
            "delta": f2["offset"] - f1["offset"],
            "size": f1["size"],
            "type_tag": f1["type_tag"],
        }
    return shifts


def check_layout(oracle: dict[str, object]) -> dict[str, object]:
    """Verify required v1 -> v2 layout shifts and stamina_cap disp8/disp32 crossing."""
    builds = oracle.get("builds")
    if not isinstance(builds, dict) or not set(BUILDS).issubset(builds):
        raise ValueError("oracle JSON must contain builds 'v1' and 'v2'")

    v1_build = builds["v1"]
    v2_build = builds["v2"]
    if (
        isinstance(v1_build.get("exe_sha256"), str)
        and isinstance(v2_build.get("exe_sha256"), str)
        and v1_build["exe_sha256"] == v2_build["exe_sha256"]
    ):
        raise ValueError("expected distinct v1 and v2 executable SHA-256 digests")

    try:
        c1 = v1_build["layout"]["classes"]
        c2 = v2_build["layout"]["classes"]
    except (KeyError, TypeError) as exc:
        raise ValueError(f"invalid oracle layout structure: {exc}") from exc

    checked: dict[str, dict[str, int]] = {}
    for cls_name, field_name in REQUIRED_SHIFT_FIELDS:
        try:
            off1 = int(c1[cls_name]["fields"][field_name]["offset"])
            off2 = int(c2[cls_name]["fields"][field_name]["offset"])
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError(f"missing layout offset for {cls_name}::{field_name}") from exc
        if off2 <= off1:
            raise ValueError(
                f"expected positive v1->v2 shift for {cls_name}::{field_name}: "
                f"v1=0x{off1:X}, v2=0x{off2:X}"
            )
        checked[f"{cls_name}::{field_name}"] = {
            "v1_offset": off1,
            "v2_offset": off2,
            "delta": off2 - off1,
        }

    if checked["Player::health"]["v1_offset"] != checked["Entity::health"]["v1_offset"]:
        raise ValueError("v1 Player::health offset does not match Entity::health")
    if checked["Player::health"]["v2_offset"] != checked["Entity::health"]["v2_offset"]:
        raise ValueError("v2 Player::health offset does not match Entity::health")
    if checked["Horse::health"]["v1_offset"] != checked["Entity::health"]["v1_offset"]:
        raise ValueError("v1 Horse::health offset does not match Entity::health")
    if checked["Horse::health"]["v2_offset"] != checked["Entity::health"]["v2_offset"]:
        raise ValueError("v2 Horse::health offset does not match Entity::health")

    stam_v1 = checked["Player::stamina_cap"]["v1_offset"]
    stam_v2 = checked["Player::stamina_cap"]["v2_offset"]
    if stam_v1 > 0x74 or stam_v1 > 0x7F or stam_v2 < 0x88 or stam_v2 < 0x80:
        raise ValueError(
            f"Player::stamina_cap crossing invariant failed: "
            f"v1=0x{stam_v1:X} (need <= 0x74 / <= 0x7F), "
            f"v2=0x{stam_v2:X} (need >= 0x88 / >= 0x80)"
        )

    return {
        "ok": True,
        "shifts": checked,
    }


def prepare(root: Path, ltcg: bool = False) -> dict[str, object]:
    msvc_env = find_msvc_env()
    root.mkdir(parents=True)
    blind = root / "blind"
    blind.mkdir()

    builds_oracle: dict[str, dict[str, object]] = {}
    builds_blind: dict[str, dict[str, object]] = {}

    for version in BUILDS:
        version_dir = root / "private" / version
        version_dir.mkdir(parents=True)
        exe_path = version_dir / EXE_NAME
        # The linker's map file is the function oracle; it stays in private/.
        map_path = version_dir / MAP_NAME
        compile_fixture(version, exe_path, msvc_env=msvc_env, map_path=map_path, ltcg=ltcg)

        exe_bytes = exe_path.read_bytes()
        check_no_oracle_leakage(exe_bytes, f"{version}/{EXE_NAME}")
        check_rtti_present(exe_bytes, f"{version}/{EXE_NAME}")

        exe_sha = sha256_bytes(exe_bytes)
        rvas = extract_entrypoint_rvas(exe_path)
        layout, reflection_text = run_oracle_and_reflection(version, msvc_env=msvc_env)

        refl_path = version_dir / "install" / "data" / "reflection.jsonl"
        refl_path.parent.mkdir(parents=True, exist_ok=True)
        refl_bytes = reflection_text.encode("utf-8")
        refl_path.write_bytes(refl_bytes)

        builds_oracle[version] = {
            "exe": exe_path.relative_to(root).as_posix(),
            "exe_sha256": exe_sha,
            "map": map_path.relative_to(root).as_posix(),
            "reflection": refl_path.relative_to(root).as_posix(),
            "reflection_sha256": sha256_bytes(refl_bytes),
            "entrypoints": {
                fid: {"rva": rvas[fid], "rva_hex": f"0x{rvas[fid]:X}"}
                for fid in FUNC_IDS
            },
            "layout": layout,
        }
        builds_blind[version] = {
            "exe_sha256": exe_sha,
            "entrypoints": [
                {"id": fid, "rva": rvas[fid], "rva_hex": f"0x{rvas[fid]:X}"}
                for fid in FUNC_IDS
            ],
        }

    oracle = {
        "schema": "sledgehammer.rtti_oracle/1",
        "builds": builds_oracle,
        "shifts": _build_shift_map(
            builds_oracle["v1"]["layout"],
            builds_oracle["v2"]["layout"],
        ),
    }
    check_layout(oracle)

    manifest = {
        "schema": "sledgehammer.rtti_manifest/1",
        "builds": builds_blind,
    }
    save_json(root / "private" / "oracle.json", oracle)
    save_json(blind / "manifest.json", manifest)
    return oracle


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(required=True, dest="command")

    prep = commands.add_parser("prepare")
    prep.add_argument("root", type=Path)
    prep.add_argument(
        "--ltcg",
        action="store_true",
        help="build like a shipped game: /GL, /LTCG and /OPT:ICF",
    )

    chk = commands.add_parser("check-layout")
    chk.add_argument("oracle_json", type=Path)

    args = parser.parse_args()
    try:
        if args.command == "prepare":
            root = args.root.resolve()
            prepare(root, ltcg=args.ltcg)
            print(root / "blind")
        elif args.command == "check-layout":
            oracle = load_json(args.oracle_json.resolve())
            result = check_layout(oracle)
            print(json.dumps(result, indent=2, sort_keys=True))
    except (
        MSVCUnavailable,
        ValueError,
        OSError,
        KeyError,
        TypeError,
        RuntimeError,
        subprocess.CalledProcessError,
    ) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
