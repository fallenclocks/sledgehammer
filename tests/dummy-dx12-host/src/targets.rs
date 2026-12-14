//! Hook targets compiled into the host, each with a known return value so a test can
//! tell hooked from unhooked. They are written in assembly so their bytes are exact
//! and don't change with the compiler version:
//!
//! - `get_health`, `apply_damage`: marked 12-byte prologue (`0F 1F 80 58 4C 42 xx`
//!   then `jmp rel32`) that a byte pattern can find. Easy targets.
//! - `short_ret`: a 3-byte function (`xor eax, eax; ret`) followed directly by
//!   `short_neighbor`, with no padding. A 5-byte patch on it would corrupt its
//!   neighbour, so a hook engine must refuse it or relocate safely.
//! - `pre_detoured`: starts with a `jmp rel32` into an "existing detour" (as if
//!   another mod hooked it first) that adds 1 to the argument and jumps to the real
//!   body, which doubles it.
//! - `rip_relative`: starts with a RIP-relative load, so a trampoline must fix up
//!   the displacement when it relocates the prologue.
//!
//! All use the Win64 calling convention with four integer arguments. The hook
//! fixture (`hook-plugin`) hooks all but the short pair through `sledgehammer-hook`.
//!
//! Three more serve the self-test's `primitives` scenario (see [`crate::primitives`]),
//! not the target table:
//!
//! - `caller`: calls `apply_damage` with its own arguments. The `E8` is at +4, so its
//!   operand lies inside one cache line and a call-site hook can replace it atomically.
//! - `straddle`: calls `get_health`. The `E8` is at +60 of a 64-byte-aligned start, so
//!   its operand crosses a cache line and a call-site hook must refuse it.
//! - `detour`: returns 777. It is in the host's own image, so a `rel32` call in the host
//!   always reaches it.
//!
//! `caller` and `straddle` move the stack pointer, so they carry unwind information;
//! they are the host's only hand-written functions with a `.pdata` entry.

#![allow(unsafe_code)]

/// Signature shared by every target.
pub type TargetFn = unsafe extern "C" fn(u64, u64, u64, u64) -> u64;

#[cfg(all(windows, target_arch = "x86_64"))]
core::arch::global_asm!(
    ".text",
    // get_health: marked prologue, returns 100.
    ".p2align 4",
    ".globl sh_dummy_get_health",
    "sh_dummy_get_health:",
    ".byte 0x0F, 0x1F, 0x80, 0x58, 0x4C, 0x42, 0x01, 0xE9",
    ".long .Lsh_get_health_body - . - 4",
    "int3",
    "int3",
    "int3",
    "int3",
    ".Lsh_get_health_body:",
    "mov eax, 100",
    "ret",
    // apply_damage: marked prologue, returns its second argument.
    ".p2align 4",
    ".globl sh_dummy_apply_damage",
    "sh_dummy_apply_damage:",
    ".byte 0x0F, 0x1F, 0x80, 0x58, 0x4C, 0x42, 0x02, 0xE9",
    ".long .Lsh_apply_damage_body - . - 4",
    "int3",
    "int3",
    "int3",
    "int3",
    ".Lsh_apply_damage_body:",
    "mov rax, rdx",
    "ret",
    // short_ret: 3 bytes, returns 0. short_neighbor follows with no padding, returns 7.
    ".p2align 4",
    ".globl sh_dummy_short_ret",
    "sh_dummy_short_ret:",
    "xor eax, eax",
    "ret",
    ".globl sh_dummy_short_neighbor",
    "sh_dummy_short_neighbor:",
    "mov eax, 7",
    "ret",
    // pre_detoured: already jumps into another detour. Returns 2 * (a + 1).
    ".p2align 4",
    ".globl sh_dummy_pre_detoured",
    "sh_dummy_pre_detoured:",
    ".byte 0xE9",
    ".long .Lsh_existing_detour - . - 4",
    "nop",
    "nop",
    "nop",
    ".Lsh_pre_detoured_body:",
    "lea rax, [rcx + rcx]",
    "ret",
    "int3",
    ".Lsh_existing_detour:",
    "add rcx, 1",
    "jmp .Lsh_pre_detoured_body",
    // rip_relative: returns a + 40, loading 40 RIP-relative from read-only data.
    ".p2align 4",
    ".globl sh_dummy_rip_relative",
    "sh_dummy_rip_relative:",
    "mov rax, qword ptr [rip + sh_dummy_rip_const]",
    "add rax, rcx",
    "ret",
    ".section .rdata,\"dr\"",
    ".p2align 3",
    "sh_dummy_rip_const:",
    ".quad 40",
    ".text",
    // caller: calls apply_damage. The E8 is at +4, its operand at +5..+8.
    ".p2align 6",
    ".globl sh_dummy_caller",
    "sh_dummy_caller:",
    ".seh_proc sh_dummy_caller",
    "sub rsp, 40",
    ".seh_stackalloc 40",
    ".seh_endprologue",
    "call sh_dummy_apply_damage",
    "add rsp, 40",
    "ret",
    ".seh_endproc",
    // straddle: the E8 is at +60, so its operand (+61..+64) crosses the cache line.
    ".p2align 6",
    ".globl sh_dummy_straddle",
    "sh_dummy_straddle:",
    ".seh_proc sh_dummy_straddle",
    "sub rsp, 40",
    ".seh_stackalloc 40",
    ".seh_endprologue",
    ".fill 56, 1, 0x90",
    "call sh_dummy_get_health",
    "add rsp, 40",
    "ret",
    ".seh_endproc",
    // detour: returns 777.
    ".p2align 4",
    ".globl sh_dummy_detour",
    "sh_dummy_detour:",
    "mov eax, 777",
    "ret",
);

#[cfg(all(windows, target_arch = "x86_64"))]
extern "C" {
    pub(crate) fn sh_dummy_get_health(a: u64, b: u64, c: u64, d: u64) -> u64;
    pub(crate) fn sh_dummy_apply_damage(a: u64, b: u64, c: u64, d: u64) -> u64;
    fn sh_dummy_short_ret(a: u64, b: u64, c: u64, d: u64) -> u64;
    fn sh_dummy_short_neighbor(a: u64, b: u64, c: u64, d: u64) -> u64;
    fn sh_dummy_pre_detoured(a: u64, b: u64, c: u64, d: u64) -> u64;
    fn sh_dummy_rip_relative(a: u64, b: u64, c: u64, d: u64) -> u64;
    pub(crate) fn sh_dummy_caller(a: u64, b: u64, c: u64, d: u64) -> u64;
    pub(crate) fn sh_dummy_straddle(a: u64, b: u64, c: u64, d: u64) -> u64;
    pub(crate) fn sh_dummy_detour(a: u64, b: u64, c: u64, d: u64) -> u64;
}

/// One named target and the result it gives for [`Target::args`] when unhooked.
pub struct Target {
    /// Name plugins pass to `find_target`.
    pub name: &'static str,
    /// The function.
    pub func: TargetFn,
    /// Arguments used for the self-check.
    pub args: [u64; 4],
    /// Unhooked result for `args`.
    pub expected: u64,
}

impl Target {
    /// Address plugins patch.
    pub fn addr(&self) -> usize {
        self.func as usize
    }

    /// Calls the target with its self-check arguments.
    pub fn call(&self) -> u64 {
        let f = core::hint::black_box(self.func);
        let [a, b, c, d] = self.args;
        // SAFETY: Every target is a self-contained Win64 function of this signature.
        unsafe { f(a, b, c, d) }
    }
}

/// Every target the host exposes, by name.
#[cfg(all(windows, target_arch = "x86_64"))]
pub static TARGETS: &[Target] = &[
    Target {
        name: "get_health",
        func: sh_dummy_get_health,
        args: [1, 0, 0, 0],
        expected: 100,
    },
    Target {
        name: "apply_damage",
        func: sh_dummy_apply_damage,
        args: [1, 50, 0, 0],
        expected: 50,
    },
    Target {
        name: "short_ret",
        func: sh_dummy_short_ret,
        args: [0; 4],
        expected: 0,
    },
    Target {
        name: "short_neighbor",
        func: sh_dummy_short_neighbor,
        args: [0; 4],
        expected: 7,
    },
    Target {
        name: "pre_detoured",
        func: sh_dummy_pre_detoured,
        args: [5, 0, 0, 0],
        expected: 12,
    },
    Target {
        name: "rip_relative",
        func: sh_dummy_rip_relative,
        args: [2, 0, 0, 0],
        expected: 42,
    },
];

/// No targets off Windows x64: the host only runs there.
#[cfg(not(all(windows, target_arch = "x86_64")))]
pub static TARGETS: &[Target] = &[];

/// Looks a target up by name.
pub fn find(name: &str) -> Option<&'static Target> {
    TARGETS.iter().find(|t| t.name == name)
}

/// Checks every target against `expect`, which overrides the unhooked result by name.
pub fn check(expect: &[(&str, u64)], context: &str) -> Result<(), String> {
    let mut bad = Vec::new();
    for t in TARGETS {
        let want = expect
            .iter()
            .find(|(n, _)| *n == t.name)
            .map_or(t.expected, |(_, v)| *v);
        let got = t.call();
        if got != want {
            bad.push(format!("{} returned {got}, expected {want}", t.name));
        }
    }
    if bad.is_empty() {
        println!("dummy-dx12-host: {context}: {} targets ok", TARGETS.len());
        Ok(())
    } else {
        Err(format!("{context}: {}", bad.join("; ")))
    }
}
