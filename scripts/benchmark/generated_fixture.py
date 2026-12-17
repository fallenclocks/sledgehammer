#!/usr/bin/env python3
"""Generated two-build C++ fixture with a full oracle (N8 stage B).

One seeded description produces the C++ source of two builds and the truth about
them. The fixture holds the shapes that make matching and scanning hard:

- families of small functions that differ only in a field offset or a constant;
- classes with virtual methods and multiple inheritance;
- template instantiations, some with identical bodies (folded by /OPT:ICF);
- a registry filled by static initializers (text keys, the same in both builds);
- hashed commands registered by calls (key, function) whose keys are salted per
  build, so every key rotates
  between v1 and v2 while the handlers stay (registry carry, E5);
- reflection tables (name, field offset, size) and decoy tables of the same shape
  that hold status codes, option indexes and buffer sizes instead of offsets;
- edits from build 1 to build 2: functions changed, removed and added, definitions
  reordered, and fields inserted into structs so that later offsets shift.

The oracle (`private/oracle.json`) records every function, every table and the true
layout of every struct in both builds. Every scored function carries a unique token
`fx` + five digits in its name, so the scorer can find it in the linker's map file;
the token never appears in the binary itself (checked after each build).

Commands:
  generated_fixture.py generate ROOT [--modules N] [--seed S] [--variant V]
      writes ROOT/private/src/{v1,v2}/*.cpp and ROOT/private/oracle.json
  generated_fixture.py prepare ROOT [--modules N] [--seed S] [--variant V | --ltcg]
      generates, then builds both with MSVC (Windows only) into
      ROOT/private/{v1,v2}/fixture.exe with a map file next to each

Variants:
  plain           /O2 /GR (default)
  ltcg            /O2 /GR /GL /LTCG /OPT:ICF
  scrambled-rtti  /O2 /GR, then RTTI TypeDescriptor names overwritten post-link with
                  deterministic random opaque bytes that differ between v1 and v2
  no-rtti         /O2 /GR- (vtables intact, no RTTI descriptors)
  thunked         /O2 /GR, every direct call routed through a generated single-jump
                  thunk, plus runtime-masked computed-jump / indirect-call dispatchers
  aggressive-icf  /O2 /GR /Gy /Gw /GL /LTCG /OPT:ICF=10 with extra cross-class
                  identical virtual methods and template instantiations to stress folding

Nothing it writes is committed: the generator is the committed artifact.
"""

from __future__ import annotations

import argparse
import json
import random
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

ORACLE_SCHEMA = "sledgehammer.generated-fixture-oracle/1"
BUILDS = ("v1", "v2")
VARIANTS = ("plain", "ltcg", "scrambled-rtti", "no-rtti", "thunked", "aggressive-icf")
EXE_NAME = "fixture.exe"
MAP_NAME = "fixture.map"
TOKEN = re.compile(rb"fx\d{5}")
RTTI_NAME = re.compile(rb"\.\?A[UV][A-Za-z0-9_@$?]+@@\x00")
SCRAMBLE_ALPHABET = b"abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789_"

# (C++ type, size, alignment)
FIELD_TYPES = (
    ("int", 4, 4),
    ("float", 4, 4),
    ("long long", 8, 8),
    ("void*", 8, 8),
    ("short", 2, 2),
    ("unsigned char", 1, 1),
)

# Decoy tables have the reflection table's exact shape; the number column is not a
# field offset. (kind, name prefix, value of entry k, size column)
DECOY_KINDS = (
    ("status_codes", "st", lambda k, r: 400 + 7 * k + r.randrange(3), 0),
    ("option_index", "opt", lambda k, r: k, 1),
    ("buffer_sizes", "buf", lambda k, r: 64 << (k % 10), 8),
)

SYLLABLES = ("ka", "lo", "mi", "ne", "ru", "ta", "vo", "zi", "pe", "su", "do", "fa")


@dataclass
class Field:
    name: str
    ctype: str
    size: int
    align: int
    inserted: bool = False  # only in v2


@dataclass
class Struct:
    name: str
    fields: list[Field]
    table_token: str = ""


@dataclass
class Function:
    token: str
    kind: str  # accessor, constant, method, template_fold, template_distinct, command, driver
    edit: str = "unchanged"  # unchanged, changed, shifted, removed, added
    body: dict[str, str] = field(default_factory=dict)  # build -> full definition
    owner: str = ""  # class for methods, struct for accessors
    leaf: bool = True  # False: calls the module's helper, so it has an unwind entry
    command: str = ""  # registry name for commands


@dataclass
class Module:
    index: int
    structs: list[Struct] = field(default_factory=list)
    functions: list[Function] = field(default_factory=list)
    decls: dict[str, list[str]] = field(default_factory=dict)  # build -> type/decl text
    tables: list[dict] = field(default_factory=list)
    reordered: bool = False


class Ids:
    def __init__(self) -> None:
        self.next = 0

    def token(self) -> str:
        self.next += 1
        if self.next > 99999:
            raise ValueError("too many generated functions")
        return f"fx{self.next:05d}"


def layout(fields: list[Field]) -> tuple[list[dict], int]:
    """Natural MSVC x64 layout: each field at its alignment, size rounded to the
    largest alignment."""
    offset, biggest, out = 0, 1, []
    for f in fields:
        offset = (offset + f.align - 1) // f.align * f.align
        out.append({"name": f.name, "type": f.ctype, "offset": offset, "size": f.size})
        offset += f.size
        biggest = max(biggest, f.align)
    return out, (offset + biggest - 1) // biggest * biggest


def word(rng: random.Random, used: set[str], prefix: str) -> str:
    tries = 0
    while True:
        tries += 1
        name = prefix + "_" + "".join(rng.choice(SYLLABLES) for _ in range(3 if tries < 50 else 5))
        if name not in used:
            used.add(name)
            return name


def as_int(expr: str, ctype: str) -> str:
    if ctype == "void*":
        return f"(int)(long long)({expr})"
    return f"(int)({expr})"


def struct_fields(s: Struct, build: str) -> list[Field]:
    return [f for f in s.fields if build == "v2" or not f.inserted]


def generate_module(
    index: int, rng: random.Random, ids: Ids, names: set[str], variant: str = "plain"
) -> Module:
    m = Module(index=index)
    decls = {b: [] for b in BUILDS}
    thunked = variant == "thunked"
    aggressive_icf = variant == "aggressive-icf"

    def thunk_name(tok: str) -> str:
        return f"sh_thunk_{tok.replace('fx', 'm' + str(index) + '_')}"

    def call_target(tok: str) -> str:
        return thunk_name(tok) if thunked else tok

    # Structs, with a field inserted in v2 for about half of them.
    for k in range(3):
        fields = []
        for _ in range(rng.randint(6, 11)):
            ctype, size, align = rng.choice(FIELD_TYPES)
            fields.append(Field(word(rng, names, "f"), ctype, size, align))
        if rng.random() < 0.5:
            ctype, size, align = rng.choice(FIELD_TYPES)
            fields.insert(
                rng.randrange(len(fields)),
                Field(word(rng, names, "f"), ctype, size, align, inserted=True),
            )
        m.structs.append(Struct(f"S{index}_{k}", fields, table_token=ids.token()))

    for s in m.structs:
        for b in BUILDS:
            fs = struct_fields(s, b)
            lay, size = layout(fs)
            text = [f"struct {s.name} {{"]
            text += [f"    {f.ctype} {f.name};" for f in fs]
            text.append("};")
            text += [
                f'static_assert(__builtin_offsetof({s.name}, {e["name"]}) == {e["offset"]}, "layout");'
                for e in lay
            ]
            text.append(f'static_assert(sizeof({s.name}) == {size}, "layout");')
            text.append(f"static {s.name} g_{s.name};")
            decls[b].append("\n".join(text))

    # A helper that the non-leaf variants call. MSVC gives a leaf function that needs
    # no stack no unwind entry, and tools that list functions from .pdata never see
    # it, so each family below comes in both kinds.
    helper = Function(ids.token(), "helper")
    k_h = rng.randrange(3, 31)
    text = f"extern \"C\" __declspec(noinline) int {helper.token}(int v)\n{{\n    return v * {k_h} + 1;\n}}"
    helper.body = {"v1": text, "v2": text}
    m.functions.append(helper)

    def wrap(expr: str, leaf: bool) -> str:
        return expr if leaf else f"{call_target(helper.token)}({expr})"

    # Accessors: one per field, all with the same shape. A field inserted before
    # another shifts its offset in v2, which changes the accessor's bytes.
    for s in m.structs:
        lay1 = {e["name"]: e["offset"] for e in layout(struct_fields(s, "v1"))[0]}
        lay2 = {e["name"]: e["offset"] for e in layout(struct_fields(s, "v2"))[0]}
        scale = rng.choice((1, 3))
        leaf = rng.random() < 0.5
        for f in s.fields:
            fn = Function(ids.token(), "accessor", owner=s.name, leaf=leaf)
            text = (
                f"extern \"C\" __declspec(noinline) int {fn.token}(const {s.name}* s, int x)\n"
                f"{{\n    return {wrap(as_int('s->' + f.name, f.ctype), leaf)} * {scale} + x;\n}}"
            )
            if f.inserted:
                fn.edit = "added"
                fn.body = {"v2": text}
            else:
                fn.edit = "shifted" if lay1[f.name] != lay2[f.name] else "unchanged"
                fn.body = {"v1": text, "v2": text}
            m.functions.append(fn)

    # A family of constant functions: identical shape, different constants.
    for _ in range(12):
        fn = Function(ids.token(), "constant", leaf=rng.random() < 0.5)
        k, d = rng.randrange(3, 97), rng.randrange(1, 4096)

        def const_body(kk: int, dd: int, tok: str = fn.token, lf: bool = fn.leaf) -> str:
            return f"extern \"C\" __declspec(noinline) int {tok}(int x)\n{{\n    return {wrap(f'x * {kk}', lf)} + {dd};\n}}"

        roll = rng.random()
        if roll < 0.15:
            fn.edit = "changed"
            fn.body = {"v1": const_body(k, d), "v2": const_body(k + 2, d)}
        elif roll < 0.25:
            fn.edit = "removed"
            fn.body = {"v1": const_body(k, d)}
        else:
            fn.body = {"v1": const_body(k, d), "v2": const_body(k, d)}
        m.functions.append(fn)
    for _ in range(2):
        fn = Function(ids.token(), "constant", edit="added", leaf=rng.random() < 0.5)
        fn.body = {
            "v2": f"extern \"C\" __declspec(noinline) int {fn.token}(int x)\n"
            f"{{\n    return {wrap(f'x * {rng.randrange(3, 97)}', fn.leaf)} + {rng.randrange(1, 4096)};\n}}"
        }
        m.functions.append(fn)

    # Classes: a base and a mixin with virtual methods, derived classes inheriting
    # both and overriding some of them.
    base, mixin = f"Node{index}", f"Mixin{index}"
    va, vb, vc = ids.token(), ids.token(), ids.token()
    vshared = ids.token() if aggressive_icf else None
    derived = [f"Node{index}_{i}" for i in range(rng.randint(3, 5))]
    shared_decl = f"\n    virtual int {vshared}(int x);" if vshared else ""
    class_text = [
        f"struct {base} {{\n    virtual int {va}(int x);\n    virtual int {vb}(int x);{shared_decl}\n    int a; int b;\n}};",
        f"struct {mixin} {{\n    virtual int {vc}(int x);{shared_decl}\n    int c;\n}};",
    ]
    methods: list[tuple[str, str, str]] = [(base, va, "a"), (base, vb, "b"), (mixin, vc, "c")]
    overrides: dict[str, list[str]] = {}
    for d in derived:
        own = [t for t in (va, vb, vc) if rng.random() < 0.6] or [va]
        overrides[d] = own
        lines = [f"struct {d} : {base}, {mixin} {{"]
        lines += [f"    int {t}(int x) override;" for t in own]
        if vshared:
            lines.append(f"    int {vshared}(int x) override;")
        lines.append("    int d;\n};")
        class_text.append("\n".join(lines))
        for t in own:
            methods.append((d, t, rng.choice(("a", "b", "c", "d"))))
    for b in BUILDS:
        decls[b] += class_text
        decls[b] += [f"static {d} g_{d};" for d in derived]
    for cls, name, member in methods:
        # An override shares its virtual's name, so a method is (token, class).
        fn = Function(name, "method", owner=cls, leaf=rng.random() < 0.5)
        k = rng.randrange(2, 50)

        def method_body(kk: int, c: str = cls, n: str = name, mem: str = member, lf: bool = fn.leaf) -> str:
            return f"__declspec(noinline) int {c}::{n}(int x)\n{{\n    return x + {wrap(f'{mem} * {kk}', lf)};\n}}"

        if rng.random() < 0.15:
            fn.edit = "changed"
            fn.body = {"v1": method_body(k), "v2": method_body(k + 1)}
        else:
            fn.body = {"v1": method_body(k), "v2": method_body(k)}
        m.functions.append(fn)
    if vshared:
        # Identical virtual method body across every class in every module so /OPT:ICF
        # folds them into a single shared implementation sitting in many unrelated vtables.
        for cls in (base, mixin, *derived):
            fn = Function(vshared, "method", owner=cls, leaf=True)
            body = f"__declspec(noinline) int {cls}::{vshared}(int x)\n{{\n    return (x ^ 0x1337) + 7;\n}}"
            fn.body = {"v1": body, "v2": body}
            m.functions.append(fn)

    # Templates: one family whose instantiations have identical bodies (ICF folds
    # them), one whose bodies differ by the template argument.
    fold, distinct = ids.token(), ids.token()
    n_inst = rng.randint(6, 10) if aggressive_icf else rng.randint(3, 6)
    for b in BUILDS:
        decls[b].append(
            f"template <int N> __declspec(noinline) int {fold}(int x)\n{{\n    return (x ^ 0x5a) + 3;\n}}"
        )
        decls[b].append(
            f"template <int N> __declspec(noinline) int {distinct}(int x)\n{{\n    return x * (N + 3) + N;\n}}"
        )
    m.functions.append(Function(fold, "template_fold", body={"v1": "", "v2": ""}))
    m.functions.append(Function(distinct, "template_distinct", body={"v1": "", "v2": ""}))

    # Commands registered by static initializers.
    for i in range(6):
        fn = Function(ids.token(), "command", command=f"cmd_{index}_{i}")
        k = rng.randrange(5, 200)
        fn.leaf = rng.random() < 0.5
        text = (
            f"extern \"C\" __declspec(noinline) int {fn.token}(int x)\n{{\n    return {wrap('x * 4', fn.leaf)} - {k};\n}}\n"
            f'static ShRegistrar reg_{fn.token}("{fn.command}", &{fn.token});'
        )
        if i == 5 and rng.random() < 0.5:
            fn.edit = "removed"
            fn.body = {"v1": text}
        else:
            fn.body = {"v1": text, "v2": text}
        m.functions.append(fn)

    # Reflection tables, one per struct, and decoy tables of the same shape.
    for s in m.structs:
        bodies = {}
        for b in BUILDS:
            rows = [
                f'    {{"{f.name}", __builtin_offsetof({s.name}, {f.name}), sizeof({f.ctype})}},'
                for f in struct_fields(s, b)
            ]
            bodies[b] = f'extern "C" const ShFieldDesc {s.table_token}[] = {{\n' + "\n".join(rows) + "\n};"
        for b in BUILDS:
            decls[b].append(bodies[b])
        m.tables.append(
            {"symbol": s.table_token, "real": True, "kind": "fields", "struct": s.name, "stride": 16}
        )
    for kind, prefix, value, size in rng.sample(DECOY_KINDS, 2):
        tok = ids.token()
        count = rng.randint(5, 10)
        rows = "\n".join(
            f'    {{"{word(rng, names, prefix)}", {value(k, rng)}, {size}}},' for k in range(count)
        )
        text = f'extern "C" const ShFieldDesc {tok}[] = {{\n{rows}\n}};'
        for b in BUILDS:
            decls[b].append(text)
        m.tables.append({"symbol": tok, "real": False, "kind": kind, "entries": count, "stride": 16})

    # The driver calls everything, through volatile pointers so nothing is
    # devirtualised, folded into a constant or dropped by /OPT:REF.
    drv = Function(ids.token(), "driver", leaf=False)
    for b in BUILDS:
        lines = [f'extern "C" __declspec(noinline) int {drv.token}(int x)', "{"]
        computed_targets: list[str] = []
        for fn in m.functions:
            if b not in fn.body:
                continue
            if fn.kind == "accessor":
                lines.append(f"    x += {call_target(fn.token)}(&g_{fn.owner}, x);")
            elif fn.kind in ("constant", "command"):
                lines.append(f"    x += {call_target(fn.token)}(x);")
                if thunked and len(computed_targets) < 4:
                    computed_targets.append(fn.token)
        if thunked and computed_targets:
            lines.append(f"    x += sh_computed_jmp_{index}(x, x + 1);")
            lines.append(f"    x += sh_computed_call_{index}(x + 1, x);")
        for t in (fold, distinct):
            for n in range(n_inst):
                lines.append(f"    x += {t}<{n}>(x);")
        for d in derived:
            extra_base = f" + p->{vshared}(x)" if vshared else ""
            extra_mixin = f" + q->{vshared}(x)" if vshared else ""
            lines.append(f"    {{ {base}* volatile p = &g_{d}; x += p->{va}(x) + p->{vb}(x){extra_base}; }}")
            lines.append(f"    {{ {mixin}* volatile q = &g_{d}; x += q->{vc}(x){extra_mixin}; }}")
        extra_base = f" + p->{vshared}(x)" if vshared else ""
        extra_mixin = f" + q->{vshared}(x)" if vshared else ""
        lines.append(f"    {{ {base} b0; {base}* volatile p = &b0; x += p->{va}(x) + p->{vb}(x){extra_base}; }}")
        lines.append(f"    {{ {mixin} c0; {mixin}* volatile q = &c0; x += q->{vc}(x){extra_mixin}; }}")
        for t in m.tables:
            lines.append(
                f"    {{ const ShFieldDesc* volatile t = {t['symbol']}; x += (int)t[x & 3].offset + t[1].name[0]; }}"
            )
        lines.append("    return x;\n}")
        drv.body[b] = "\n".join(lines)
    m.functions.append(drv)

    # Reorder about a third of the modules' definitions in v2.
    m.reordered = rng.random() < 0.35
    m.decls = decls
    return m


HEADER = """// Generated by scripts/benchmark/generated_fixture.py. Not committed.
struct ShFieldDesc { const char* name; unsigned offset; unsigned size; };
typedef int (*ShCmd)(int);
struct ShRegistrar { ShRegistrar(const char* name, ShCmd fn); };
"""


def module_source(m: Module, build: str, rng: random.Random, variant: str = "plain") -> str:
    thunked = variant == "thunked"
    defs = [fn for fn in m.functions if fn.kind not in ("template_fold", "template_distinct", "driver") and build in fn.body]
    if build == "v2" and m.reordered:
        rng.shuffle(defs)
    driver = next(fn for fn in m.functions if fn.kind == "driver")
    protos = [
        f'extern "C" int {fn.token}(const {fn.owner}* s, int x);'
        if fn.kind == "accessor"
        else f'extern "C" int {fn.token}(int x);'
        for fn in defs
        if fn.kind in ("accessor", "constant", "command", "helper")
    ]
    thunk_protos: list[str] = []
    thunk_defs: list[str] = []
    computed_defs: list[str] = []
    if thunked:
        for fn in defs:
            if fn.kind not in ("accessor", "constant", "command", "helper"):
                continue
            tname = f"sh_thunk_{fn.token.replace('fx', 'm' + str(m.index) + '_')}"
            if fn.kind == "accessor":
                thunk_protos.append(f'extern "C" __declspec(noinline) int {tname}(const {fn.owner}* s, int x);')
                thunk_defs.append(
                    f'extern "C" __declspec(noinline) int {tname}(const {fn.owner}* s, int x)\n{{\n    return {fn.token}(s, x);\n}}'
                )
            else:
                thunk_protos.append(f'extern "C" __declspec(noinline) int {tname}(int x);')
                thunk_defs.append(
                    f'extern "C" __declspec(noinline) int {tname}(int x)\n{{\n    return {fn.token}(x);\n}}'
                )
        computed_targets = [
            fn.token for fn in m.functions if fn.kind in ("constant", "command") and build in fn.body
        ][:4]
        if computed_targets:
            mask = 0x5A5A3C3C12340000 | (m.index + 1)
            entries = ", ".join(
                f"reinterpret_cast<unsigned long long>(&{tok}) ^ 0x{mask:016X}ULL"
                for tok in computed_targets
            )
            n = len(computed_targets)
            computed_defs.append(
                f"""static volatile unsigned long long g_sh_mask_{m.index} = 0x{mask:016X}ULL;
extern "C" __declspec(noinline) int sh_computed_jmp_{m.index}(int sel, int x)
{{
    static const unsigned long long enc[{n}] = {{ {entries} }};
    ShCmd target = reinterpret_cast<ShCmd>(enc[(unsigned)sel % {n}u] ^ g_sh_mask_{m.index});
    return target(x);
}}
extern "C" __declspec(noinline) int sh_computed_call_{m.index}(int sel, int x)
{{
    static const unsigned long long enc[{n}] = {{ {entries} }};
    ShCmd target = reinterpret_cast<ShCmd>(enc[(unsigned)sel % {n}u] ^ g_sh_mask_{m.index});
    return target(x) ^ (sel & 1);
}}"""
            )
    parts = [
        HEADER,
        *m.decls[build],
        *protos,
        *thunk_protos,
        *(fn.body[build] for fn in defs),
        *thunk_defs,
        *computed_defs,
        driver.body[build],
    ]
    return "\n\n".join(parts) + "\n"


def fnv1a64(data: bytes) -> int:
    h = 0xCBF29CE484222325
    for b in data:
        h ^= b
        h = (h * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return h


def hashed_key(build: str, command: str) -> int:
    """The command's key in BUILD: salted by the build, so every key rotates.

    Re-salted until it looks like a hash to the catalog (16 to 48 bits set) and
    cannot be read as an address inside the image."""
    salt = build
    while True:
        key = fnv1a64(f"{salt}:{command}".encode())
        if 16 <= bin(key).count("1") <= 48 and not (0x13F000000 <= key < 0x150000000):
            return key
        salt += "#"


def hashed_commands(modules: list[Module], build: str) -> list[tuple[int, str]]:
    """(key, token) for every command present in BUILD, in a fixed order."""
    return [
        (hashed_key(build, fn.command), fn.token)
        for m in modules
        for fn in m.functions
        if fn.kind == "command" and build in fn.body
    ]


def main_source(modules: list[Module], build: str) -> str:
    drivers = [next(fn.token for fn in m.functions if fn.kind == "driver") for m in modules]
    hashed = hashed_commands(modules, build)
    lines = [HEADER]
    lines += [f'extern "C" int {d}(int x);' for d in drivers]
    lines += [f'extern "C" int {t}(int x);' for _, t in hashed]
    # Registered by calls with a constant key and a function pointer, the shape
    # engines use for hashed natives (and the shape the catalog reads).
    lines.append(
        """static unsigned long long g_hkeys[4096];
static ShCmd g_hcmds[4096];
static int g_hcount;

__declspec(noinline) void sh_register_hashed(unsigned long long key, ShCmd fn)
{
    if (g_hcount < 4096) { g_hkeys[g_hcount] = key; g_hcmds[g_hcount] = fn; ++g_hcount; }
}

__declspec(noinline) void sh_register_all_hashed()
{"""
    )
    lines += [f"    sh_register_hashed(0x{k:016X}ULL, &{t});" for k, t in hashed]
    lines.append("}")
    lines.append(
        """static const char* g_names[4096];
static ShCmd g_cmds[4096];
static int g_count;

__declspec(noinline) ShRegistrar::ShRegistrar(const char* name, ShCmd fn)
{
    if (g_count < 4096) { g_names[g_count] = name; g_cmds[g_count] = fn; ++g_count; }
}

int main(int argc, char** argv)
{
    (void)argv;
    int x = argc;
    sh_register_all_hashed();"""
    )
    lines += [f"    x += {d}(x);" for d in drivers]
    lines.append(
        """    for (int i = 0; i < g_count; ++i) x += g_cmds[i](x) + g_names[i][0];
    for (int i = 0; i < g_hcount; ++i) x += g_hcmds[i](x) + (int)(g_hkeys[i] & 1);
    return x & 0x7f;
}"""
    )
    return "\n".join(lines) + "\n"


def oracle_of(modules: list[Module], seed: int, variant: str = "plain") -> dict:
    functions, tables, registry, layouts = [], [], [], {b: {} for b in BUILDS}
    for m in modules:
        for fn in m.functions:
            row = {
                "token": fn.token, "module": m.index, "kind": fn.kind, "edit": fn.edit, "leaf": fn.leaf
            }
            if fn.owner:
                row["owner"] = fn.owner
            if fn.command:
                row["command"] = fn.command
                if "v2" in fn.body:
                    registry.append({"name": fn.command, "token": fn.token})
            functions.append(row)
        for t in m.tables:
            tables.append({**t, "module": m.index})
        for s in m.structs:
            for b in BUILDS:
                lay, size = layout(struct_fields(s, b))
                layouts[b][s.name] = {"size": size, "fields": lay, "table": s.table_token}
    for t in tables:
        if t["real"]:
            t["entries"] = {b: len(layouts[b][t["struct"]]["fields"]) for b in BUILDS}
    out = {
        "schema": ORACLE_SCHEMA,
        "seed": seed,
        "variant": variant,
        "modules": len(modules),
        "functions": functions,
        "tables": tables,
        "registry_v2": registry,
        "hashed_registry": {
            b: [{"key": k, "token": t} for k, t in hashed_commands(modules, b)] for b in BUILDS
        },
        "layouts": layouts,
        "reordered_modules": [m.index for m in modules if m.reordered],
    }
    if variant == "thunked":
        out["computed_dispatchers"] = [
            f"sh_computed_{kind}_{m.index}"
            for m in modules
            for kind in ("jmp", "call")
        ]
    return out


def generate(root: Path, modules: int = 40, seed: int = 1, variant: str = "plain") -> dict:
    """Writes both builds' sources and the oracle under ROOT/private/."""
    if variant not in VARIANTS:
        raise ValueError(f"unknown variant {variant!r}; expected one of {VARIANTS}")
    rng = random.Random(seed)
    ids, names = Ids(), set()
    mods = [generate_module(i, rng, ids, names, variant=variant) for i in range(modules)]
    private = root / "private"
    for b in BUILDS:
        src = private / "src" / b
        src.mkdir(parents=True, exist_ok=True)
        order_rng = random.Random(f"{seed}-{b}")
        for m in mods:
            (src / f"mod{m.index:03d}.cpp").write_text(
                module_source(m, b, order_rng, variant=variant), encoding="utf-8"
            )
        (src / "main.cpp").write_text(main_source(mods, b), encoding="utf-8")
    oracle = oracle_of(mods, seed, variant=variant)
    (private / "oracle.json").write_text(json.dumps(oracle, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    return oracle


def scramble_rtti_bytes(data: bytes, seed: int, build: str) -> tuple[bytes, int]:
    """Replaces MSVC RTTI TypeDescriptor names (`.?AV...@@\\0` / `.?AU...@@\\0`) in place
    with deterministic random opaque bytes of the exact same length. Different builds
    receive distinct random bytes so names are unstable across builds."""
    rng = random.Random(f"scramble-rtti-{seed}-{build}")
    buf = bytearray(data)
    count = 0
    for match in RTTI_NAME.finditer(data):
        start = match.start()
        name_len = match.end() - start - 1  # keep trailing NUL intact
        while True:
            # First byte is a letter (never '.') so standard `.?A` filters reject it.
            first = bytes([rng.choice(b"abcdefghjkmnpqrstuvwxyz")])
            rest = bytes(rng.choice(SCRAMBLE_ALPHABET) for _ in range(name_len - 1))
            replacement = first + rest
            if not TOKEN.search(replacement):
                break
        buf[start : start + name_len] = replacement
        count += 1
    return bytes(buf), count


def build(root: Path, ltcg: bool = False, variant: str | None = None, seed: int = 1) -> None:
    """Builds both versions with MSVC according to VARIANT."""
    if variant is None:
        variant = "ltcg" if ltcg else "plain"
    if variant not in VARIANTS:
        raise ValueError(f"unknown variant {variant!r}; expected one of {VARIANTS}")

    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from rtti_benchmark import find_msvc_env  # noqa: E402

    env = find_msvc_env()
    cl = shutil.which("cl.exe", path=env.get("PATH") or env.get("Path") or "")
    if not cl:
        raise RuntimeError("cl.exe not found")
    use_rtti = variant != "no-rtti"
    use_ltcg = variant in ("ltcg", "aggressive-icf")
    for b in BUILDS:
        src = root / "private" / "src" / b
        out = root / "private" / b
        out.mkdir(parents=True, exist_ok=True)
        sources = sorted(str(p) for p in src.glob("*.cpp"))
        with tempfile.TemporaryDirectory() as tmp:
            cl_flags = [
                cl, "/nologo", "/O2", "/GR" if use_rtti else "/GR-", "/EHsc", "/DNDEBUG", "/std:c++17",
            ]
            if variant == "aggressive-icf":
                cl_flags += ["/Gy", "/Gw", "/GL"]
            elif use_ltcg:
                cl_flags += ["/GL"]
            link_flags = ["/link", "/OPT:REF", "/INCREMENTAL:NO"]
            if variant == "aggressive-icf":
                link_flags += ["/LTCG", "/OPT:ICF=10"]
            elif use_ltcg:
                link_flags += ["/LTCG", "/OPT:ICF"]
            elif variant == "thunked":
                link_flags += ["/OPT:NOICF"]
            cmd = [
                *cl_flags,
                f"/Fo{tmp}\\", f"/Fe:{out / EXE_NAME}", *sources,
                *link_flags,
                f"/MAP:{out / MAP_NAME}",
            ]
            proc = subprocess.run(cmd, cwd=tmp, env=env, capture_output=True, text=True, check=False)
            if proc.returncode != 0:
                raise RuntimeError(f"MSVC build of {b} ({variant}) failed:\n{proc.stdout}\n{proc.stderr}")
        exe_path = out / EXE_NAME
        raw = exe_path.read_bytes()
        if variant == "scrambled-rtti":
            raw, scrambled = scramble_rtti_bytes(raw, seed=seed, build=b)
            if scrambled == 0:
                raise RuntimeError(f"{b}/{EXE_NAME} had no RTTI descriptors to scramble")
            exe_path.write_bytes(raw)
        elif variant == "no-rtti":
            if re.search(rb"\.\?A[UV](?:Node|Mixin)\d+@@", raw):
                raise RuntimeError(f"{b}/{EXE_NAME} unexpectedly retained fixture RTTI under /GR-")
        leak = TOKEN.search(raw)
        if leak:
            raise RuntimeError(f"{b}/{EXE_NAME} contains oracle token {leak.group().decode()}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("command", choices=("generate", "prepare"))
    parser.add_argument("root", type=Path)
    parser.add_argument("--modules", type=int, default=40)
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--ltcg", action="store_true", help="alias for --variant ltcg")
    parser.add_argument("--variant", choices=VARIANTS, default=None)
    args = parser.parse_args(argv)
    if args.ltcg and args.variant not in (None, "ltcg"):
        parser.error("--ltcg cannot be combined with a different --variant")
    variant = args.variant or ("ltcg" if args.ltcg else "plain")
    oracle = generate(args.root, args.modules, args.seed, variant=variant)
    if args.command == "prepare":
        build(args.root, variant=variant, seed=args.seed)
    kinds: dict[str, int] = {}
    for f in oracle["functions"]:
        kinds[f["kind"]] = kinds.get(f["kind"], 0) + 1
    print(f"generated [{variant}] {len(oracle['functions'])} function rows {kinds}, {len(oracle['tables'])} tables")
    return 0


if __name__ == "__main__":
    sys.exit(main())
