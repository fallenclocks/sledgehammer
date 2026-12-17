//! Registries built by static initializers (`N12`, source 2 and 3).
//!
//! The C runtime calls every global constructor through a table of function pointers
//! before `main` (`_initterm(first, last)` over the `.CRT$XCU` range). Engines register
//! their script functions, console commands and reflected types from exactly those
//! constructors. This module:
//!
//! 1. finds initializer tables: a `call` whose first two arguments are `lea`s of a
//!    `[first, last)` range of 8-byte slots in a data section, every slot holding zero
//!    or the address of code ([`find_initializer_tables`]);
//! 2. evaluates each initializer as straight-line code as far as its calls: which
//!    constants go into which argument register ([`evaluate_initializer`]);
//! 3. names a function a registrar when nine in ten of the calls it receives agree on
//!    one argument position holding text (or a hash constant) and another holding a
//!    code address ([`registrars`]); every such call is one registered name;
//! 4. recovers fluent builder chains, where each call's result is the next call's
//!    `this`: `Class("Player").method("heal", &Player::heal).field("health", 0x280)`
//!    ([`builder_chains`]).
//!
//! Evidence grade: an entry read from the engine's own registration code is
//! `registry_name` (or `registry_hash` for a hashed name). Nothing here is a guess,
//! and a function that does not meet the agreement threshold is reported, not used.

use std::collections::{BTreeMap, BTreeSet};

use iced_x86::{
    Decoder, DecoderOptions, FlowControl, Instruction, InstructionInfoFactory, Mnemonic, OpAccess,
    OpKind, Register,
};
use serde::{Deserialize, Serialize};
use sledgehammer_scan::{PeImage, Rva};

/// Most bytes one initializer is evaluated over.
pub const MAX_INITIALIZER_BYTES: usize = 0x4000;

/// Most slots in one initializer table.
pub const MAX_TABLE_SLOTS: usize = 1 << 20;

/// Longest text read for one name, in bytes.
pub const MAX_NAME_BYTES: usize = 256;

/// What an argument register held at a call, as far as straight-line evaluation knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum ArgValue {
    /// Not known.
    Unknown,
    /// A constant.
    Imm(u64),
    /// RVA of printable, NUL-terminated text in a section that is not executable.
    Text(u32),
    /// RVA of code (a function start, when the image has an exception table).
    Code(u32),
    /// RVA of other data inside the image.
    Data(u32),
    /// The value the previous call in the same initializer returned.
    PrevResult,
}

/// One direct call an initializer makes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InitCall {
    /// RVA of the initializer.
    pub from: u32,
    /// RVA of the call instruction.
    pub at: u32,
    /// RVA of the callee.
    pub callee: u32,
    /// What `rcx`, `rdx`, `r8` and `r9` held at the call.
    pub args: [ArgValue; 4],
    /// `true` when `rcx` is the previous call's return value (a builder chain).
    pub chained: bool,
}

/// A `[first, last)` range of initializer pointers and the code they point at.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InitializerTable {
    /// RVA of the first slot.
    pub first: u32,
    /// RVA one past the last slot.
    pub last: u32,
    /// RVA of the call that walks the table.
    pub walked_at: u32,
    /// RVAs of the initializers, in table order (empty slots skipped).
    pub initializers: Vec<u32>,
}

/// How a registrar's name argument is given.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NameKind {
    /// A pointer to text.
    Text,
    /// A 32-bit or 64-bit hash constant.
    Hash,
}

/// A function that many initializers call with a name in one argument position and a
/// code address in another.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Registrar {
    /// RVA of the registrar.
    pub callee: u32,
    /// Argument position (0 = `rcx` .. 3 = `r9`) of the name.
    pub name_arg: usize,
    /// How the name is given.
    pub name_kind: NameKind,
    /// Argument position of the registered function.
    pub target_arg: usize,
    /// Calls the registrar receives from initializers.
    pub calls: usize,
    /// Calls that do not fit the agreed positions; their pairs are not used.
    pub disagreeing: usize,
}

/// One name-to-function pair read from a registrar call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisteredFunction {
    /// The registrar called.
    pub registrar: u32,
    /// The initializer that made the call.
    pub initializer: u32,
    /// The name, when it is text.
    pub name: Option<String>,
    /// The hash constant, when the name is hashed.
    pub name_hash: Option<u64>,
    /// RVA of the registered function.
    pub target: u32,
    /// `registry_name` or `registry_hash`.
    pub grade: &'static str,
}

/// One link of a builder chain after its head.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuilderMember {
    /// The method called on the builder.
    pub callee: u32,
    /// The member's name.
    pub name: String,
    /// The value registered with it: a function, or a constant such as a field offset.
    pub value: ArgValue,
}

/// A fluent registration chain: a head call that names the owner, then members.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuilderChain {
    /// The initializer the chain runs in.
    pub initializer: u32,
    /// The head call's callee.
    pub head: u32,
    /// The owner's name (the head call's text argument).
    pub owner: String,
    /// The calls chained onto the head, in order.
    pub members: Vec<BuilderMember>,
}

/// Finds the initializer tables of `image`.
///
/// Looks for any direct call whose `rcx` and `rdx` were last set by RIP-relative `lea`
/// to a `[first, last)` range of 8-byte slots in a section that is not executable,
/// where every slot is zero or points at code. This is how `_initterm` and
/// `_initterm_e` are called; it does not depend on following the entry point through
/// the C runtime's start-up code.
#[must_use]
pub fn find_initializer_tables(image: &PeImage<'_>) -> Vec<InitializerTable> {
    let mut found: BTreeMap<(u32, u32), InitializerTable> = BTreeMap::new();
    for (section, bytes) in image.code_sections() {
        let mut decoder = Decoder::with_ip(
            64,
            bytes,
            u64::from(section.virtual_address),
            DecoderOptions::NONE,
        );
        let mut insn = Instruction::default();
        let (mut rcx, mut rdx): (Option<u32>, Option<u32>) = (None, None);
        while decoder.can_decode() {
            decoder.decode_out(&mut insn);
            if insn.is_invalid() {
                rcx = None;
                rdx = None;
                continue;
            }
            if insn.mnemonic() == Mnemonic::Lea && insn.is_ip_rel_memory_operand() {
                let target = u32::try_from(insn.ip_rel_memory_address()).ok();
                match insn.op0_register() {
                    Register::RCX => rcx = target,
                    Register::RDX => rdx = target,
                    _ => {}
                }
                continue;
            }
            match insn.flow_control() {
                FlowControl::Call => {
                    if let (Some(first), Some(last)) = (rcx, rdx) {
                        if let Some(table) = read_table(image, first, last, insn.ip() as u32) {
                            found.entry((first, last)).or_insert(table);
                        }
                    }
                    rcx = None;
                    rdx = None;
                }
                FlowControl::Next => {}
                _ => {
                    rcx = None;
                    rdx = None;
                }
            }
        }
    }
    found.into_values().collect()
}

fn read_table(
    image: &PeImage<'_>,
    first: u32,
    last: u32,
    walked_at: u32,
) -> Option<InitializerTable> {
    if last <= first
        || !(last - first).is_multiple_of(8)
        || ((last - first) / 8) as usize > MAX_TABLE_SLOTS
    {
        return None;
    }
    let section = image.section_for(u64::from(first))?;
    if section.is_executable() || !section.contains(u64::from(last - 1)) {
        return None;
    }
    let base = image.image_base();
    let mut initializers = Vec::new();
    let mut rva = first;
    while rva < last {
        let slot = image.read_u64(Rva(rva))?;
        if slot != 0 {
            let target = u32::try_from(slot.checked_sub(base)?).ok()?;
            if !image.is_code(u64::from(target)) {
                return None;
            }
            initializers.push(target);
        }
        rva += 8;
    }
    (!initializers.is_empty()).then_some(InitializerTable {
        first,
        last,
        walked_at,
        initializers,
    })
}

/// What straight-line evaluation tracks per register.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Val {
    Unknown,
    Imm(u64),
    Addr(u32),
    /// The return value of call number `n` in this initializer.
    Result(usize),
}

const ARG_REGS: [Register; 4] = [Register::RCX, Register::RDX, Register::R8, Register::R9];
const VOLATILE: [Register; 7] = [
    Register::RAX,
    Register::RCX,
    Register::RDX,
    Register::R8,
    Register::R9,
    Register::R10,
    Register::R11,
];

/// Index of a full 64-bit general-purpose register, or `None`.
fn gpr(reg: Register) -> Option<usize> {
    let full = reg.full_register();
    (full.is_gpr64()).then(|| full as usize - Register::RAX as usize)
}

/// Evaluates the initializer at `rva` as straight-line code: follows `lea reg, [rip+x]`,
/// `mov reg, imm`, `mov reg, reg` and `xor reg, reg`; forgets a register when anything
/// else writes it; stops at the first return, jump, conditional branch or `int3`.
/// After a call, `rax` holds that call's result and the other volatile registers are
/// unknown.
#[must_use]
pub fn evaluate_initializer(image: &PeImage<'_>, rva: u32) -> Vec<InitCall> {
    let Some(section) = image.section_for(u64::from(rva)) else {
        return Vec::new();
    };
    let Some(section_bytes) = image.section_bytes(section) else {
        return Vec::new();
    };
    let start = (rva - section.virtual_address) as usize;
    let Some(bytes) = section_bytes.get(start..) else {
        return Vec::new();
    };
    let bytes = &bytes[..bytes.len().min(MAX_INITIALIZER_BYTES)];

    let mut regs = [Val::Unknown; 16];
    let mut calls = Vec::new();
    let mut factory = InstructionInfoFactory::new();
    let mut decoder = Decoder::with_ip(64, bytes, u64::from(rva), DecoderOptions::NONE);
    let mut insn = Instruction::default();
    while decoder.can_decode() {
        decoder.decode_out(&mut insn);
        if insn.is_invalid() || insn.mnemonic() == Mnemonic::Int3 {
            break;
        }
        match insn.flow_control() {
            FlowControl::Call => {
                let callee = insn.near_branch_target();
                if let Ok(callee) = u32::try_from(callee) {
                    let index = calls.len();
                    let args = ARG_REGS.map(|r| {
                        gpr(r).map_or(ArgValue::Unknown, |i| classify(image, regs[i], index))
                    });
                    let chained = gpr(Register::RCX)
                        .is_some_and(|i| index > 0 && regs[i] == Val::Result(index - 1));
                    calls.push(InitCall {
                        from: rva,
                        at: insn.ip() as u32,
                        callee,
                        args,
                        chained,
                    });
                    after_call(&mut regs, Some(index));
                } else {
                    after_call(&mut regs, None);
                }
                continue;
            }
            FlowControl::UnconditionalBranch => {
                // MSVC `/O2` commonly compiles `.CRT$XCU` dynamic initializers as tail-call
                // `jmp registrar` rather than `call registrar; ret`. Record inter-function
                // tail jumps with the same calling convention, then stop evaluating.
                if let Some(callee) = u32::try_from(insn.near_branch_target())
                    .ok()
                    .filter(|&c| image.is_code(u64::from(c)))
                {
                    let same_fn = image.function_start(rva).is_some()
                        && image.function_start(callee) == image.function_start(rva);
                    if !same_fn {
                        let index = calls.len();
                        let args = ARG_REGS.map(|r| {
                            gpr(r).map_or(ArgValue::Unknown, |i| classify(image, regs[i], index))
                        });
                        let chained = gpr(Register::RCX)
                            .is_some_and(|i| index > 0 && regs[i] == Val::Result(index - 1));
                        calls.push(InitCall {
                            from: rva,
                            at: insn.ip() as u32,
                            callee,
                            args,
                            chained,
                        });
                    }
                }
                break;
            }
            FlowControl::IndirectCall => {
                // A result nobody can name: it starts no chain.
                after_call(&mut regs, None);
                continue;
            }
            FlowControl::Next => {}
            _ => break,
        }
        if let Some((dst, value)) = simple_assignment(&insn, &regs) {
            regs[dst] = value;
            continue;
        }
        let info = factory.info(&insn);
        for used in info.used_registers() {
            if matches!(
                used.access(),
                OpAccess::Write
                    | OpAccess::ReadWrite
                    | OpAccess::CondWrite
                    | OpAccess::ReadCondWrite
            ) {
                if let Some(i) = gpr(used.register()) {
                    regs[i] = Val::Unknown;
                }
            }
        }
    }
    calls
}

fn after_call(regs: &mut [Val; 16], index: Option<usize>) {
    for reg in VOLATILE {
        if let Some(i) = gpr(reg) {
            regs[i] = Val::Unknown;
        }
    }
    if let (Some(i), Some(n)) = (gpr(Register::RAX), index) {
        regs[i] = Val::Result(n);
    }
}

/// `lea r64, [rip+x]`, `mov r, imm`, `mov r64, r64` and `xor r32, r32` (same register).
fn simple_assignment(insn: &Instruction, regs: &[Val; 16]) -> Option<(usize, Val)> {
    if insn.op_count() != 2 || insn.op0_kind() != OpKind::Register {
        return None;
    }
    let dst_reg = insn.op0_register();
    let dst = gpr(dst_reg)?;
    // A write to an 8- or 16-bit part keeps the rest of the register: not tracked.
    let full_write = dst_reg.is_gpr64() || dst_reg.is_gpr32();
    match insn.mnemonic() {
        Mnemonic::Lea if insn.is_ip_rel_memory_operand() && dst_reg.is_gpr64() => Some((
            dst,
            u32::try_from(insn.ip_rel_memory_address()).map_or(Val::Unknown, Val::Addr),
        )),
        Mnemonic::Mov if full_write => match insn.op1_kind() {
            OpKind::Immediate32 | OpKind::Immediate64 | OpKind::Immediate32to64 => {
                let value = insn.immediate(1);
                let value = if dst_reg.is_gpr32() {
                    value & 0xFFFF_FFFF
                } else {
                    value
                };
                Some((dst, Val::Imm(value)))
            }
            OpKind::Register if dst_reg.is_gpr64() && insn.op1_register().is_gpr64() => Some((
                dst,
                gpr(insn.op1_register()).map_or(Val::Unknown, |s| regs[s]),
            )),
            _ => None,
        },
        Mnemonic::Xor
            if full_write
                && insn.op1_kind() == OpKind::Register
                && insn.op1_register() == dst_reg =>
        {
            Some((dst, Val::Imm(0)))
        }
        _ => None,
    }
}

fn classify(image: &PeImage<'_>, value: Val, call_index: usize) -> ArgValue {
    match value {
        Val::Unknown => ArgValue::Unknown,
        Val::Imm(v) => ArgValue::Imm(v),
        Val::Result(n) if call_index > 0 && n == call_index - 1 => ArgValue::PrevResult,
        Val::Result(_) => ArgValue::Unknown,
        Val::Addr(rva) => {
            let Some(section) = image.section_for(u64::from(rva)) else {
                return ArgValue::Unknown;
            };
            if section.is_executable() {
                let is_start = image.runtime_function_count() == 0
                    || image.function_start(rva) == Some(Rva(rva));
                if is_start {
                    ArgValue::Code(rva)
                } else {
                    ArgValue::Data(rva)
                }
            } else if read_text(image, rva).is_some() {
                ArgValue::Text(rva)
            } else {
                ArgValue::Data(rva)
            }
        }
    }
}

/// Printable ASCII text at `rva`, NUL-terminated, 1 to [`MAX_NAME_BYTES`] bytes.
#[must_use]
pub fn read_text(image: &PeImage<'_>, rva: u32) -> Option<String> {
    let mut out = Vec::new();
    for i in 0..=MAX_NAME_BYTES as u32 {
        let byte = *image.read(Rva(rva.checked_add(i)?), 1)?.first()?;
        if byte == 0 {
            break;
        }
        if !(0x20..0x7F).contains(&byte) || out.len() == MAX_NAME_BYTES {
            return None;
        }
        out.push(byte);
    }
    (!out.is_empty())
        .then(|| String::from_utf8(out).ok())
        .flatten()
}

/// Evaluates every initializer of every table.
#[must_use]
pub fn initializer_calls(image: &PeImage<'_>, tables: &[InitializerTable]) -> Vec<InitCall> {
    let unique: BTreeSet<u32> = tables
        .iter()
        .flat_map(|t| t.initializers.iter().copied())
        .collect();
    unique
        .into_iter()
        .flat_map(|rva| evaluate_initializer(image, rva))
        .collect()
}

/// Callees that at least `min_callers` initializer calls reach, where nine in ten of
/// those calls agree on one position holding a name (text, or else a non-zero hash
/// constant) and another holding a code address.
#[must_use]
pub fn registrars(calls: &[InitCall], min_callers: usize) -> Vec<Registrar> {
    let mut by_callee: BTreeMap<u32, Vec<&InitCall>> = BTreeMap::new();
    for call in calls {
        by_callee.entry(call.callee).or_default().push(call);
    }
    by_callee
        .into_iter()
        .filter(|(_, calls)| calls.len() >= min_callers.max(1))
        .filter_map(|(callee, calls)| {
            let agree = |i: usize, want: fn(&ArgValue) -> bool| {
                calls.iter().filter(|c| want(&c.args[i])).count() * 10 >= calls.len() * 9
            };
            let position = |want: fn(&ArgValue) -> bool| (0..4).find(|&i| agree(i, want));
            let is_text = |a: &ArgValue| matches!(a, ArgValue::Text(_));
            let is_hash = |a: &ArgValue| matches!(a, ArgValue::Imm(v) if *v > 0xFFFF);
            let is_code = |a: &ArgValue| matches!(a, ArgValue::Code(_));
            let (name_arg, name_kind) = position(is_text)
                .map(|i| (i, NameKind::Text))
                .or_else(|| position(is_hash).map(|i| (i, NameKind::Hash)))?;
            let target_arg = position(is_code).filter(|&i| i != name_arg)?;
            let name_ok = match name_kind {
                NameKind::Text => is_text,
                NameKind::Hash => is_hash,
            };
            let disagreeing = calls
                .iter()
                .filter(|c| !(name_ok(&c.args[name_arg]) && is_code(&c.args[target_arg])))
                .count();
            Some(Registrar {
                callee,
                name_arg,
                name_kind,
                target_arg,
                calls: calls.len(),
                disagreeing,
            })
        })
        .collect()
}

/// The name-to-function pairs of every call to one of `registrars` that fits the
/// registrar's agreed positions.
#[must_use]
pub fn registered_functions(
    image: &PeImage<'_>,
    calls: &[InitCall],
    registrars: &[Registrar],
) -> Vec<RegisteredFunction> {
    let by_callee: BTreeMap<u32, &Registrar> = registrars.iter().map(|r| (r.callee, r)).collect();
    calls
        .iter()
        .filter_map(|call| {
            let reg = by_callee.get(&call.callee)?;
            let ArgValue::Code(target) = call.args[reg.target_arg] else {
                return None;
            };
            match (reg.name_kind, call.args[reg.name_arg]) {
                (NameKind::Text, ArgValue::Text(rva)) => Some(RegisteredFunction {
                    registrar: reg.callee,
                    initializer: call.from,
                    name: Some(read_text(image, rva)?),
                    name_hash: None,
                    target,
                    grade: "registry_name",
                }),
                (NameKind::Hash, ArgValue::Imm(hash)) if hash > 0xFFFF => {
                    Some(RegisteredFunction {
                        registrar: reg.callee,
                        initializer: call.from,
                        name: None,
                        name_hash: Some(hash),
                        target,
                        grade: "registry_hash",
                    })
                }
                _ => None,
            }
        })
        .collect()
}

/// Builder chains in `calls`: a call that names its owner in a text argument and does
/// not itself continue a chain, followed by calls whose `rcx` is the previous call's
/// result and that carry a name and a value. Chains with no member are left out.
#[must_use]
pub fn builder_chains(image: &PeImage<'_>, calls: &[InitCall]) -> Vec<BuilderChain> {
    let mut chains = Vec::new();
    let mut current: Option<BuilderChain> = None;
    for call in calls {
        let continues =
            call.chained && current.as_ref().is_some_and(|c| c.initializer == call.from);
        if continues {
            let name = call.args[1..].iter().find_map(|a| match a {
                ArgValue::Text(rva) => read_text(image, *rva),
                _ => None,
            });
            let value = call.args[1..]
                .iter()
                .copied()
                .find(|a| matches!(a, ArgValue::Code(_) | ArgValue::Imm(_)));
            if let (Some(chain), Some(name), Some(value)) = (current.as_mut(), name, value) {
                chain.members.push(BuilderMember {
                    callee: call.callee,
                    name,
                    value,
                });
                continue;
            }
        }
        if let Some(done) = current.take() {
            if !done.members.is_empty() {
                chains.push(done);
            }
        }
        if !call.chained {
            let owner = call.args.iter().find_map(|a| match a {
                ArgValue::Text(rva) => read_text(image, *rva),
                _ => None,
            });
            current = owner.map(|owner| BuilderChain {
                initializer: call.from,
                head: call.callee,
                owner,
                members: Vec::new(),
            });
        }
    }
    if let Some(done) = current {
        if !done.members.is_empty() {
            chains.push(done);
        }
    }
    chains
}

/// Runs the initializer pipeline (`find_initializer_tables` → `initializer_calls` →
/// `registrars` + `builder_chains`) and converts discovered name-to-function pairs into
/// [`crate::catalog::Registry`] records suitable for [`crate::catalog::harvest`],
/// [`crate::naming::rule_names`], and [`crate::dehash::dehash`].
#[must_use]
pub fn discover_registries(
    image: &PeImage<'_>,
    min_callers: usize,
) -> Vec<crate::catalog::Registry> {
    use crate::catalog::{EntryName, Registry, RegistryEntry, RegistryShape};

    let tables = find_initializer_tables(image);
    if tables.is_empty() {
        return Vec::new();
    }
    let calls = initializer_calls(image, &tables);
    if calls.is_empty() {
        return Vec::new();
    }

    let mut by_registrar: BTreeMap<u32, BTreeSet<(EntryName, Rva)>> = BTreeMap::new();

    let regs = registrars(&calls, min_callers);
    for func in registered_functions(image, &calls, &regs) {
        let name = if let Some(text) = func.name {
            EntryName::Text(text)
        } else if let Some(hash) = func.name_hash {
            EntryName::Hash(hash)
        } else {
            continue;
        };
        by_registrar
            .entry(func.registrar)
            .or_default()
            .insert((name, Rva(func.target)));
    }

    for chain in builder_chains(image, &calls) {
        for member in chain.members {
            if let ArgValue::Code(target) = member.value {
                let qualified = format!("{}::{}", chain.owner, member.name);
                by_registrar
                    .entry(member.callee)
                    .or_default()
                    .insert((EntryName::Text(qualified), Rva(target)));
            }
        }
    }

    by_registrar
        .into_iter()
        .filter(|(_, entries)| !entries.is_empty())
        .map(|(registrar, entries)| Registry {
            shape: RegistryShape::CallSites {
                function: Rva(registrar),
            },
            entries: entries
                .into_iter()
                .map(|(name, target)| RegistryEntry { name, target })
                .collect(),
        })
        .collect()
}

/// Recovers reflected field offsets from fluent initializer [`builder_chains`] that
/// [`discover_registries`] ignores (both direct [`ArgValue::Imm`] offsets and
/// [`ArgValue::Code`] setter/getter bodies whose field offset is recovered via
/// [`crate::reflection_scan::extract_accessor_offset`]).
#[must_use]
pub fn discover_builder_fields(
    image: &PeImage<'_>,
) -> Vec<crate::reflection_scan::ReflectedCluster> {
    use crate::reflection_scan::{
        extract_accessor_offset, ReflectedCluster, ScannedField, MAX_FIELDS_PER_CLUSTER,
    };
    use sledgehammer_scan::sig::MAX_FIELD_OFFSET;

    let tables = find_initializer_tables(image);
    if tables.is_empty() {
        return Vec::new();
    }
    let calls = initializer_calls(image, &tables);
    if calls.is_empty() {
        return Vec::new();
    }

    let mut by_callee: BTreeMap<u32, Vec<ScannedField>> = BTreeMap::new();
    let mut seen: BTreeSet<(u32, String, String, u32)> = BTreeSet::new();

    for chain in builder_chains(image, &calls) {
        for member in chain.members {
            let (offset, size, target_kind) = match member.value {
                ArgValue::Imm(off) if off <= u64::from(MAX_FIELD_OFFSET) => {
                    (off as u32, None, "offset")
                }
                ArgValue::Code(target) => {
                    let Some((off, size, kind)) = extract_accessor_offset(image, target) else {
                        continue;
                    };
                    (off, size, kind)
                }
                _ => continue,
            };
            let key = (
                member.callee,
                chain.owner.clone(),
                member.name.clone(),
                offset,
            );
            if !seen.insert(key) {
                continue;
            }
            let list = by_callee.entry(member.callee).or_default();
            if list.len() < MAX_FIELDS_PER_CLUSTER {
                list.push(ScannedField {
                    class_name: Some(chain.owner.clone()),
                    field_name: member.name,
                    offset,
                    size,
                    type_tag: None,
                    site_rva: chain.initializer,
                    key_kind: Some("ascii".to_owned()),
                    target_kind: Some(target_kind.to_owned()),
                });
            }
        }
    }

    by_callee
        .into_iter()
        .filter(|(_, entries)| !entries.is_empty())
        .map(|(registrar_rva, mut entries)| {
            entries.sort_by(|a, b| {
                a.class_name
                    .cmp(&b.class_name)
                    .then(a.offset.cmp(&b.offset))
                    .then(a.field_name.cmp(&b.field_name))
            });
            ReflectedCluster {
                registrar_rva,
                kind: "builder_chain".to_owned(),
                entries,
            }
        })
        .collect()
}
