"""Offline CI-safe static and structural tests for scripts/ghidra/ExportSledgehammerPcode.java."""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

EXPORTER_PATH = Path(__file__).resolve().parents[1] / "ghidra" / "ExportSledgehammerPcode.java"


def _strip_comments_and_strings(source: str) -> str:
    """Return Java source with comments and string/char literals blanked to spaces."""
    out: list[str] = []
    i = 0
    n = len(source)
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/":
            out.append("  ")
            i += 2
            while i < n and source[i] != "\n":
                out.append(" ")
                i += 1
        elif ch == "/" and nxt == "*":
            out.append("  ")
            i += 2
            while i + 1 < n and not (source[i] == "*" and source[i + 1] == "/"):
                out.append("\n" if source[i] == "\n" else " ")
                i += 1
            if i + 1 < n:
                out.append("  ")
                i += 2
        elif ch in ('"', "'"):
            quote = ch
            out.append(" ")
            i += 1
            while i < n:
                cur = source[i]
                out.append("\n" if cur == "\n" else " ")
                i += 1
                if cur == "\\" and i < n:
                    out.append("\n" if source[i] == "\n" else " ")
                    i += 1
                elif cur == quote:
                    break
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _extract_finally_blocks(code_only: str) -> list[str]:
    """Extract the body text of every `finally { ... }` block from stripped Java code."""
    blocks: list[str] = []
    for match in re.finditer(r"\bfinally\s*\{", code_only):
        start = match.end()
        depth = 1
        idx = start
        while idx < len(code_only) and depth > 0:
            c = code_only[idx]
            if c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
            idx += 1
        if depth == 0:
            blocks.append(code_only[start : idx - 1])
    return blocks


class GhidraExporterTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.raw = EXPORTER_PATH.read_bytes()
        cls.source = cls.raw.decode("utf-8")
        cls.code_only = _strip_comments_and_strings(cls.source)

    def test_exists_clean_room_lf_and_stable_sha256(self) -> None:
        self.assertTrue(EXPORTER_PATH.is_file(), f"missing {EXPORTER_PATH}")
        self.assertGreater(len(self.raw), 0)
        self.assertLess(len(self.raw), 1024 * 1024, "exporter exceeds 1 MiB content guard limit")
        self.assertFalse(self.raw.startswith((b"MZ", b"\x7fELF")))
        self.assertNotIn(b"\r\n", self.raw, "Java exporter must use LF line endings")
        self.assertNotIn("@category", self.source, "avoid @category metadata clutter")
        self.assertNotRegex(self.code_only, r"^\s*package\s+", "Ghidra headless scripts use default package")

        digest_raw = hashlib.sha256(self.raw).hexdigest()
        digest_lf = hashlib.sha256(self.source.replace("\r\n", "\n").encode("utf-8")).hexdigest()
        self.assertRegex(digest_raw, r"^[0-9a-f]{64}$")
        self.assertEqual(digest_raw, digest_lf)

    def test_zero_third_party_imports_and_no_c_pseudocode(self) -> None:
        imports = re.findall(r"^\s*import\s+(?:static\s+)?([A-Za-z0-9_.*]+)\s*;", self.code_only, re.M)
        self.assertGreater(len(imports), 0)
        for imp in imports:
            self.assertTrue(
                imp.startswith("java.") or imp.startswith("ghidra."),
                f"forbidden third-party or non-standard import: {imp}",
            )

        for forbidden in ("getCCodeMarkup", "getDecompiledFunction", ".getC("):
            self.assertNotIn(forbidden, self.source)

    def test_decompiler_lifecycle_and_finally_dispose(self) -> None:
        self.assertIn("public class ExportSledgehammerPcode extends GhidraScript", self.code_only)
        self.assertIn("new DecompInterface()", self.code_only)
        self.assertIn("new DecompileOptions()", self.code_only)
        self.assertIn("decomp.toggleCCode(false)", self.code_only)
        self.assertIn("decomp.toggleSyntaxTree(true)", self.code_only)
        self.assertIn('setSimplificationStyle(SIMPLIFY_STYLE)', self.code_only)
        self.assertIn('"decompile"', self.source)
        self.assertIn("openProgram(currentProgram)", self.code_only)
        self.assertIn("decompileFunction(", self.code_only)

        finally_blocks = _extract_finally_blocks(self.code_only)
        self.assertTrue(
            any("decomp.dispose()" in block for block in finally_blocks),
            "decomp.dispose() must be invoked inside a finally block",
        )

    def test_address_validation_targeted_disassembly_and_atomic_write(self) -> None:
        for method in (
            "isMemoryAddress()",
            "isStackAddress()",
            "isRegisterAddress()",
            "isExternalAddress()",
            "isConstantAddress()",
            "isUniqueAddress()",
            "isMemorySpace()",
            "isStackSpace()",
            "isRegisterSpace()",
            "isExternalSpace()",
        ):
            self.assertIn(method, self.code_only, f"missing address space guard: {method}")

        self.assertIn("disassemble(entry)", self.code_only)
        self.assertIn("createFunction(entry, null)", self.code_only)
        self.assertIn("startTransaction(", self.code_only)
        self.assertIn("endTransaction(", self.code_only)
        self.assertIn("block.isLoaded()", self.code_only)
        self.assertIn('"EXTERNAL"', self.source)
        self.assertIn("getExecutableSHA256()", self.code_only)
        self.assertIn('"Program SHA-256 does not match request build', self.source)
        self.assertIn("Long.compareUnsigned(targetVa, imageBase) < 0", self.code_only)
        self.assertIn("computeIsWin64()", self.code_only)
        self.assertIn("if (isWin64)", self.code_only)

        self.assertIn('.tmp"', self.source)
        self.assertIn("Files.move(", self.code_only)
        self.assertIn("StandardCopyOption.REPLACE_EXISTING", self.code_only)

    def test_bounds_timeouts_and_schema_v2_fields(self) -> None:
        for bound in (
            "MAX_TRACE_DEPTH = 16",
            "MAX_DEREF_DEPTH = 4",
            "MAX_PHI_ALTERNATIVES = 4",
            "MAX_CALL_ARGS = 6",
            "MAX_REASON_LEN = 240",
            "MAX_FUNCTIONS_LIMIT = 50_000",
        ):
            self.assertIn(bound, self.code_only)

        self.assertIn("traceConstAdd(", self.code_only)
        self.assertIn(
            "!otherState.hasConcretePointerBase() && !otherState.isAllStackOrConst()",
            self.code_only,
        )
        self.assertIn("coalesceSimdSites(", self.code_only)
        self.assertIn("SimdGroupKey", self.code_only)
        self.assertIn("isContiguousSimdLanes(", self.code_only)
        self.assertIn("mergeSimdGroup(", self.code_only)
        self.assertIn("isIntConversionVarnode(", self.code_only)
        self.assertIn("PcodeOp.FLOAT_INT2FLOAT", self.code_only)
        self.assertIn("PcodeOp.FLOAT_TRUNC", self.code_only)
        self.assertIn("PcodeOp.PIECE", self.code_only)
        self.assertIn("isFloatCallArg(", self.code_only)
        self.assertIn("isScalarFloatInstruction(", self.code_only)
        self.assertIn("hasFloatVectorOperand(", self.code_only)
        self.assertIn('"MOVSS"', self.source)
        self.assertIn('"MOVSD"', self.source)

        # Ensure FLOAT_INT2FLOAT / FLOAT_TRUNC integer classification precedes AbstractFloatDataType.
        int_conv_idx = self.code_only.index("isIntConversionVarnode(vn)")
        float_dt_idx = self.code_only.index("dt instanceof AbstractFloatDataType")
        self.assertLess(int_conv_idx, float_dt_idx)

        self.assertIn("res.isTimedOut()", self.code_only)
        self.assertIn("res.decompileCompleted()", self.code_only)
        self.assertIn("res.getHighFunction()", self.code_only)
        self.assertIn("res.getErrorMessage()", self.code_only)
        self.assertIn('"batch deadline exceeded"', self.source)

        expected_literals = (
            '"sledgehammer.structure/2"',
            '"ghidra.pcode"',
            '"simplify_style"',
            '"c_output"',
            '"tool_version"',
            '"jdk_version"',
            '"exporter_sha256"',
            '"image_base"',
            '"functions"',
            '"entry_rva"',
            '"unmapped"',
            '"unsupported"',
            '"timeout"',
            '"incomplete"',
            '"address not in executable memory"',
            '"could not form function at entry"',
            '"site_rva"',
            '"value_kind"',
            '"deref_path"',
            '"alternatives"',
            '"limitations"',
            '"phi_alternatives"',
            '"untraced_base"',
            '"decompiler_param"',
            '"rtti_this"',
            '"type_hint"',
            '"global_ref"',
            '"read_write"',
            '"callee_rva"',
            '"indirect"',
            '"arg_flows"',
            '"param_field"',
            '"global_deref"',
            '"calling_convention"',
            '"param_count"',
            '"return_storage"',
            '"return_size"',
            '"return_kind"',
            '"mutates_memory"',
        )
        for literal in expected_literals:
            self.assertIn(literal, self.source, f"missing schema literal: {literal}")

    def test_balanced_delimiters(self) -> None:
        pairs = {"(": ")", "[": "]", "{": "}"}
        closing = {v: k for k, v in pairs.items()}
        stack: list[str] = []
        for ch in self.code_only:
            if ch in pairs:
                stack.append(ch)
            elif ch in closing:
                self.assertTrue(stack, f"unexpected closing delimiter {ch!r}")
                self.assertEqual(stack.pop(), closing[ch], f"mismatched delimiter for {ch!r}")
        self.assertEqual(stack, [], f"unclosed delimiters: {stack}")

    @unittest.skipUnless(
        bool(shutil.which("javac") and os.environ.get("GHIDRA_INSTALL_DIR")),
        "requires JDK javac and GHIDRA_INSTALL_DIR",
    )
    def test_optional_live_ghidra_javac_compile(self) -> None:
        ghidra_dir = Path(os.environ["GHIDRA_INSTALL_DIR"])
        jars = [str(p) for p in sorted(ghidra_dir.rglob("*.jar"))]
        if not jars:
            self.skipTest(f"no Ghidra jars found under {ghidra_dir}")
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            classes_dir = tmp_path / "classes"
            classes_dir.mkdir()
            argfile = tmp_path / "javac-args.txt"
            cp = os.pathsep.join(Path(j).as_posix() for j in jars)
            arg_lines = [
                "-Xlint:all",
                "-cp",
                f'"{cp}"',
                "-d",
                f'"{classes_dir.as_posix()}"',
                f'"{EXPORTER_PATH.as_posix()}"',
            ]
            argfile.write_text("\n".join(arg_lines) + "\n", encoding="utf-8")
            proc = subprocess.run(
                ["javac", f"@{argfile}"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
