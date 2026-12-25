//! Protected builds: the address database from the running game (N11).
//!
//! Some games keep their code scrambled on disk and restore it in memory. Everything
//! that reads the file fingerprints scrambled bytes for such a game. The recorder
//! already copies the game module out of its own process (pages it cannot read stay
//! unread); [`harvest_memory_db`] builds the address database from that copy, keeps
//! only functions whose bytes it can show are real code, and writes no code bytes.
//!
//! *Plaintext from scrambled bytes without a reference.* Windows itself uses the
//! exception table and its unwind information, so they are right in memory. For a
//! function with unwind codes, those codes describe its prologue: which registers it
//! pushes, how much stack it reserves, where it saves what. [`prologue_agrees`]
//! decodes the first bytes and compares. Two agreeing steps, or one push and one
//! allocation, prove the bytes are the function's own code. Functions without codes
//! get a weaker test ([`body_decodes`]): the whole body decodes to ordinary
//! instructions and ends in a return, a jump or a call that does not return.
//!
//! *Virtualised functions.* An entry that jumps straight out of its own section into
//! another executable section (a protector's) has no native body to fingerprint or to
//! hook inline. It is listed, and its identity comes from its callers.
//!
//! The harvest only reads what the game has already made readable. It never changes
//! a page's protection or acts on the protection in any way.

use std::collections::BTreeMap;

use iced_x86::{
    Code, Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind, Register,
};
use serde::{Deserialize, Serialize};
use sledgehammer_scan::pe::RuntimeFunction;
use sledgehammer_scan::{PeImage, Rva};

use crate::address_db::{build_address_db, compute_counts, AddressDb};

/// Schema of the report written next to a memory-harvested database.
pub const MEMORY_DB_REPORT_SCHEMA: &str = "sledgehammer.memory-db-report/1";

/// Push a non-volatile register.
const UWOP_PUSH_NONVOL: u8 = 0;
/// `sub rsp` with a large size (1 or 2 extra slots).
const UWOP_ALLOC_LARGE: u8 = 1;
/// `sub rsp, info * 8 + 8`.
const UWOP_ALLOC_SMALL: u8 = 2;
/// Establish the frame register.
const UWOP_SET_FPREG: u8 = 3;
/// `mov [rsp + slot * 8], reg` (1 extra slot).
const UWOP_SAVE_NONVOL: u8 = 4;
/// The same with a 32-bit offset (2 extra slots).
const UWOP_SAVE_NONVOL_FAR: u8 = 5;
/// Epilog marker of version 2 (1 slot in total, describes no prologue instruction).
const UWOP_EPILOG: u8 = 6;
/// Spare code of version 2 (2 slots in total).
const UWOP_SPARE_CODE: u8 = 7;
/// `movaps [rsp + slot * 16], xmm` (1 extra slot).
const UWOP_SAVE_XMM128: u8 = 8;
/// The same with a 32-bit offset (2 extra slots).
const UWOP_SAVE_XMM128_FAR: u8 = 9;
/// Machine frame of an interrupt or exception handler.
const UWOP_PUSH_MACHFRAME: u8 = 10;

/// `UNW_FLAG_CHAININFO`.
const UNW_FLAG_CHAININFO: u8 = 0x4;

/// Most bytes the weak test decodes.
const MAX_BODY: usize = 64 * 1024;

/// One decoded unwind code: the operation and where in the prologue it ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrologStep {
    /// Offset of the first byte after the instruction that does it.
    pub end: u8,
    /// Operation.
    pub op: u8,
    /// Operation info (the register for pushes and saves).
    pub info: u8,
    /// Allocation size, or save offset from the frame base, when the operation has one.
    pub value: u32,
}

/// The prologue described by an `UNWIND_INFO`: its size and its steps, in the order
/// the codes list them (last instruction first). `None` for chained info, an unknown
/// version or codes that run past the buffer.
///
/// Layout (x64): byte 0 = version (low 3 bits) and flags, byte 1 = size of prologue,
/// byte 2 = count of 2-byte code slots, byte 3 = frame register (low 4 bits) and
/// scaled frame offset, then the slots: end offset, then op (low 4 bits) and info.
#[must_use]
pub fn prolog_steps(unwind: &[u8]) -> Option<(u8, Vec<PrologStep>)> {
    let version = unwind.first()? & 0x7;
    let flags = unwind.first()? >> 3;
    if !(1..=2).contains(&version) || flags & UNW_FLAG_CHAININFO != 0 {
        return None;
    }
    let size_of_prolog = *unwind.get(1)?;
    let count = usize::from(*unwind.get(2)?);
    let slot = |i: usize| -> Option<u16> {
        let at = 4 + 2 * i;
        Some(u16::from_le_bytes([*unwind.get(at)?, *unwind.get(at + 1)?]))
    };
    let mut steps = Vec::new();
    let mut i = 0;
    while i < count {
        let raw = slot(i)?;
        let end = (raw & 0xFF) as u8;
        let op = ((raw >> 8) & 0xF) as u8;
        let info = (raw >> 12) as u8;
        let (value, used) = match op {
            UWOP_PUSH_NONVOL | UWOP_SET_FPREG => (0, 1),
            UWOP_ALLOC_SMALL => (u32::from(info) * 8 + 8, 1),
            UWOP_ALLOC_LARGE if info == 0 => (u32::from(slot(i + 1)?) * 8, 2),
            UWOP_ALLOC_LARGE => (u32::from(slot(i + 1)?) | (u32::from(slot(i + 2)?) << 16), 3),
            UWOP_SAVE_NONVOL => (u32::from(slot(i + 1)?) * 8, 2),
            UWOP_SAVE_NONVOL_FAR | UWOP_SAVE_XMM128_FAR => {
                (u32::from(slot(i + 1)?) | (u32::from(slot(i + 2)?) << 16), 3)
            }
            UWOP_SAVE_XMM128 => (u32::from(slot(i + 1)?) * 16, 2),
            UWOP_EPILOG | UWOP_PUSH_MACHFRAME => (0, 1),
            UWOP_SPARE_CODE => (0, 2),
            _ => return None,
        };
        if op != UWOP_EPILOG && op != UWOP_SPARE_CODE {
            steps.push(PrologStep {
                end,
                op,
                info,
                value,
            });
        }
        i += used;
    }
    Some((size_of_prolog, steps))
}

/// The unwind-code number of a 64-bit general register (RAX 0 ... R15 15).
fn register_number(reg: Register) -> Option<u8> {
    let full = reg.full_register();
    let n = match full {
        Register::RAX => 0,
        Register::RCX => 1,
        Register::RDX => 2,
        Register::RBX => 3,
        Register::RSP => 4,
        Register::RBP => 5,
        Register::RSI => 6,
        Register::RDI => 7,
        Register::R8 => 8,
        Register::R9 => 9,
        Register::R10 => 10,
        Register::R11 => 11,
        Register::R12 => 12,
        Register::R13 => 13,
        Register::R14 => 14,
        Register::R15 => 15,
        _ => return None,
    };
    Some(n)
}

/// What the unwind codes say about a function's first bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrologueCheck {
    /// The bytes are the prologue the codes describe: two steps agree, or a push and
    /// an allocation.
    Proven,
    /// They agree, but on too little to prove anything (one `sub rsp`, say).
    TooFew,
    /// They are not that prologue: scrambled, hooked or virtualised.
    Disagrees,
    /// No codes to compare with.
    NoCodes,
}

/// Stack that the steps after `end` reserve: what a save before them must add to
/// its displacement to land at the frame offset the codes give.
fn reserved_after(steps: &[PrologStep], end: u8) -> u32 {
    steps
        .iter()
        .filter(|s| s.end > end)
        .map(|s| match s.op {
            UWOP_PUSH_NONVOL => 8,
            UWOP_ALLOC_SMALL | UWOP_ALLOC_LARGE => s.value,
            _ => 0,
        })
        .sum()
}

fn agrees(step: &PrologStep, insn: &Instruction, frame_reg: u8) -> bool {
    match step.op {
        UWOP_PUSH_NONVOL => {
            insn.mnemonic() == Mnemonic::Push
                && insn.op0_kind() == OpKind::Register
                && register_number(insn.op0_register()) == Some(step.info)
        }
        // LLVM reserves 8 bytes with `push rax`: a push of any register.
        UWOP_ALLOC_SMALL
            if step.value == 8
                && insn.mnemonic() == Mnemonic::Push
                && insn.op0_kind() == OpKind::Register
                && register_number(insn.op0_register()).is_some() =>
        {
            true
        }
        UWOP_ALLOC_SMALL | UWOP_ALLOC_LARGE => {
            // `sub rsp, imm`, or `sub rsp, rax` after `mov eax, imm; call __chkstk`.
            insn.mnemonic() == Mnemonic::Sub
                && insn.op0_kind() == OpKind::Register
                && insn.op0_register() == Register::RSP
                && (insn.op1_kind() == OpKind::Register
                    || insn.immediate(1) == u64::from(step.value))
        }
        UWOP_SET_FPREG => {
            matches!(insn.mnemonic(), Mnemonic::Lea | Mnemonic::Mov)
                && insn.op0_kind() == OpKind::Register
                && register_number(insn.op0_register()) == Some(frame_reg)
        }
        // Operations this test does not model do not count against it.
        _ => true,
    }
}

/// A register saved in the prologue: its number, whether it is a vector register, and
/// where from the final stack pointer it went.
type Saved = (u8, bool, i64);

/// The registers that the prologue saves. Compilers save through the stack pointer and
/// through copies of it, such as `mov rax, rsp` or `lea r11, [rsp+80h]`.
fn saves(prologue: &BTreeMap<usize, Instruction>, steps: &[PrologStep]) -> Vec<Saved> {
    let mut copies: Vec<(Register, i64)> = Vec::new();
    let mut out = Vec::new();
    for (&end, insn) in prologue {
        let end = u8::try_from(end).unwrap_or(u8::MAX);
        let from_final = |base: Register| {
            if base == Register::RSP {
                return Some(i64::from(reserved_after(steps, end)));
            }
            copies.iter().rev().find(|c| c.0 == base).map(|c| c.1)
        };
        let displaced = || {
            let displacement = insn.memory_displacement64() as i64;
            Some(from_final(insn.memory_base())? + displacement)
        };
        let to = insn.op0_register();
        match insn.mnemonic() {
            Mnemonic::Mov
                if insn.op0_kind() == OpKind::Register && insn.op1_register() == Register::RSP =>
            {
                copies.extend(from_final(Register::RSP).map(|at| (to, at)));
            }
            Mnemonic::Lea => {
                let at = displaced();
                copies.extend(at.map(|at| (to, at)));
            }
            Mnemonic::Mov
            | Mnemonic::Movaps
            | Mnemonic::Movups
            | Mnemonic::Movdqa
            | Mnemonic::Movdqu
            | Mnemonic::Vmovaps
            | Mnemonic::Vmovups
            | Mnemonic::Vmovdqa
            | Mnemonic::Vmovdqu
                if insn.op0_kind() == OpKind::Memory && insn.op1_kind() == OpKind::Register =>
            {
                let from = insn.op1_register();
                let number = if from.is_xmm() {
                    u8::try_from(from.number()).ok()
                } else {
                    register_number(from)
                };
                if let (Some(number), Some(at)) = (number, displaced()) {
                    out.push((number, from.is_xmm(), at));
                }
            }
            _ => {}
        }
    }
    out
}

/// Compares a function's first bytes with the prologue its unwind codes describe.
#[must_use]
pub fn prologue_agrees(code: &[u8], unwind: &[u8]) -> PrologueCheck {
    let Some((size, steps)) = prolog_steps(unwind) else {
        return PrologueCheck::NoCodes;
    };
    if steps.is_empty() {
        return PrologueCheck::NoCodes;
    }
    let frame_reg = unwind.get(3).map_or(0, |b| b & 0xF);
    let mut ends: BTreeMap<usize, Instruction> = BTreeMap::new();
    let mut decoder = Decoder::with_ip(64, code, 0, DecoderOptions::NONE);
    while decoder.position() < usize::from(size) && decoder.can_decode() {
        let insn = decoder.decode();
        if insn.is_invalid() {
            return PrologueCheck::Disagrees;
        }
        ends.insert(decoder.position(), insn);
    }
    let saved = saves(&ends, &steps);
    let modelled = |s: &&PrologStep| {
        matches!(
            s.op,
            UWOP_PUSH_NONVOL
                | UWOP_ALLOC_SMALL
                | UWOP_ALLOC_LARGE
                | UWOP_SET_FPREG
                | UWOP_SAVE_NONVOL
                | UWOP_SAVE_NONVOL_FAR
                | UWOP_SAVE_XMM128
                | UWOP_SAVE_XMM128_FAR
        )
    };
    let mut agreed = 0usize;
    let (mut push, mut alloc) = (false, false);
    for step in steps.iter().filter(modelled) {
        let vector = matches!(step.op, UWOP_SAVE_XMM128 | UWOP_SAVE_XMM128_FAR);
        let ok = if vector || matches!(step.op, UWOP_SAVE_NONVOL | UWOP_SAVE_NONVOL_FAR) {
            // Microsoft's compiler saves registers first and gives all these steps the end
            // of the prologue, so a step's own end does not find its instruction.
            saved.contains(&(step.info, vector, i64::from(step.value)))
        } else {
            ends.get(&usize::from(step.end))
                .is_some_and(|insn| agrees(step, insn, frame_reg))
        };
        if !ok {
            return PrologueCheck::Disagrees;
        }
        agreed += 1;
        push |= step.op == UWOP_PUSH_NONVOL;
        alloc |= matches!(step.op, UWOP_ALLOC_SMALL | UWOP_ALLOC_LARGE);
    }
    if agreed >= 2 || (push && alloc) {
        PrologueCheck::Proven
    } else if agreed == 0 {
        PrologueCheck::NoCodes
    } else {
        PrologueCheck::TooFew
    }
}

/// The weak test: every instruction of `code` decodes and is ordinary (no
/// privileged or I/O instruction), and the last one returns, jumps, or ends a path
/// that does not return.
#[must_use]
pub fn body_decodes(code: &[u8]) -> bool {
    let code = &code[..code.len().min(MAX_BODY)];
    if code.is_empty() {
        return false;
    }
    let mut decoder = Decoder::with_ip(64, code, 0, DecoderOptions::NONE);
    let mut last = None;
    while decoder.can_decode() {
        let insn = decoder.decode();
        if insn.is_invalid() || insn.is_privileged() {
            return false;
        }
        if matches!(
            insn.mnemonic(),
            Mnemonic::In | Mnemonic::Out | Mnemonic::Insb | Mnemonic::Outsb
        ) {
            return false;
        }
        last = Some(insn);
    }
    // A body may end in a return or a jump, or after a call that does not return:
    // the call itself, a trap (`ud2`, which LLVM puts after such calls) or `int3`.
    last.is_some_and(|i| {
        matches!(
            i.flow_control(),
            FlowControl::Return
                | FlowControl::UnconditionalBranch
                | FlowControl::IndirectBranch
                | FlowControl::Call
                | FlowControl::Exception
        ) || matches!(i.code(), Code::Int3 | Code::Int_imm8)
    })
}

/// What the harvest made of one function.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Plaintext {
    /// The unwind codes prove the bytes are its code.
    Proven,
    /// It passed the weak test only.
    Weak,
    /// Its bytes are not plaintext yet (scrambled, or hooked): skipped this pass.
    Scrambled,
    /// Its entry leaves its section for another executable section.
    Virtualised,
    /// Some of its bytes could not be read: skipped this pass.
    Unreadable,
}

fn touches(holes: &[(u32, u32)], begin: u32, end: u32) -> bool {
    holes.iter().any(|(lo, hi)| *lo < end && begin < *hi)
}

/// Where the first instruction of a function goes when it is a direct jump or call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EntryJump {
    /// Into another executable section of the module: a protector's.
    OtherSection,
    /// Out of the module. No compiler does that: a mod hooked the function.
    OutOfModule,
}

/// Whether the first instruction of a function at `rva` jumps (or calls) straight out
/// of its own section, and where to.
fn entry_jump(image: &PeImage<'_>, rva: u32, code: &[u8]) -> Option<EntryJump> {
    let mut decoder = Decoder::with_ip(64, code, u64::from(rva), DecoderOptions::NONE);
    let insn = decoder.decode();
    if insn.is_invalid()
        || !matches!(
            insn.flow_control(),
            FlowControl::UnconditionalBranch | FlowControl::Call
        )
        || insn.op0_kind() != OpKind::NearBranch64
    {
        return None;
    }
    let target = insn.near_branch_target();
    let here = image.section_for(u64::from(rva)).map(|s| s.virtual_address);
    match image.section_for(target) {
        Some(s) if !s.is_executable() || Some(s.virtual_address) == here => None,
        Some(_) => Some(EntryJump::OtherSection),
        None => Some(EntryJump::OutOfModule),
    }
}

/// Classifies one function: `begin..end` its range, `unwind` the RVA of its
/// `UNWIND_INFO` (0 for a leaf without unwind data).
#[must_use]
pub fn classify(
    image: &PeImage<'_>,
    holes: &[(u32, u32)],
    begin: u32,
    end: u32,
    unwind: u32,
) -> Plaintext {
    if touches(holes, begin, end) {
        return Plaintext::Unreadable;
    }
    let len = usize::try_from(end.saturating_sub(begin)).unwrap_or(0);
    let Some(code) = image.read(Rva(begin), len) else {
        return Plaintext::Unreadable;
    };
    match entry_jump(image, begin, code) {
        Some(EntryJump::OtherSection) => return Plaintext::Virtualised,
        Some(EntryJump::OutOfModule) => return Plaintext::Scrambled,
        None => {}
    }
    let check = if unwind == 0 || touches(holes, unwind, unwind.saturating_add(4)) {
        PrologueCheck::NoCodes
    } else {
        let count = image.read(Rva(unwind), 4).map_or(0, |h| usize::from(h[2]));
        image
            .read(Rva(unwind), 4 + 2 * count)
            .filter(|_| {
                !touches(
                    holes,
                    unwind,
                    unwind + 4 + 2 * u32::try_from(count).unwrap_or(0),
                )
            })
            .map_or(PrologueCheck::NoCodes, |u| prologue_agrees(code, u))
    };
    match check {
        PrologueCheck::Proven => Plaintext::Proven,
        PrologueCheck::Disagrees => Plaintext::Scrambled,
        PrologueCheck::TooFew | PrologueCheck::NoCodes => {
            if body_decodes(code) {
                Plaintext::Weak
            } else {
                Plaintext::Scrambled
            }
        }
    }
}

/// Counts of one memory harvest, by class.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlaintextCounts {
    /// Proven by their unwind codes.
    pub proven: usize,
    /// Passed the weak test.
    pub weak: usize,
    /// Not plaintext yet.
    pub scrambled: usize,
    /// Leave their section on entry.
    pub virtualised: usize,
    /// Not fully readable.
    pub unreadable: usize,
}

/// The report written next to a memory-harvested database. RVAs of one build: keep
/// it private.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryDbReport {
    /// Always [`MEMORY_DB_REPORT_SCHEMA`].
    pub schema: String,
    /// SHA-256 of the build.
    pub build: String,
    /// Always `memory`: the database was harvested from the running game, so its
    /// invariants are those of the running image, not of the file.
    pub image_source: String,
    /// Bytes of the module that could not be read.
    pub unreadable_bytes: u64,
    /// Functions by class. Only `proven` and `weak` are in the database.
    pub counts: PlaintextCounts,
    /// Entries that leave their section for another executable one: no native body to
    /// fingerprint or hook inline; their identity comes from their callers.
    pub virtualised: Vec<u32>,
}

/// Builds the address database from a copy of the running game's module, laid out
/// as mapped (`image` from [`PeImage::from_mapped`]), with the `[start, end)` RVA
/// ranges the copy could not read.
///
/// Every function is classified ([`classify`]); only `proven` and `weak` ones stay.
/// No record keeps prologue bytes: nothing of a protected game's code reaches the
/// disk. Records keep the IDs the full harvest gave them, so a later pass that can
/// read more fills gaps without renumbering.
///
/// # Errors
/// `exe_sha256` is not a SHA-256.
pub fn harvest_memory_db(
    image: &PeImage<'_>,
    exe_sha256: &str,
    holes: &[(u32, u32)],
) -> Result<(AddressDb, MemoryDbReport), String> {
    let mut db = build_address_db(image, exe_sha256)?;
    let mut counts = PlaintextCounts::default();
    let mut virtualised = Vec::new();
    db.functions.retain_mut(|f| {
        f.prologue = None;
        if f.quarantined {
            return true;
        }
        let rf = if f.leaf {
            RuntimeFunction {
                begin: f.rva,
                end: f.rva.saturating_add(f.size),
                unwind: 0,
            }
        } else {
            match image.runtime_function_for(f.rva) {
                Some(rf) if rf.begin == f.rva => rf,
                _ => RuntimeFunction {
                    begin: f.rva,
                    end: f.rva.saturating_add(f.size),
                    unwind: 0,
                },
            }
        };
        let class = classify(image, holes, rf.begin, rf.end, rf.unwind);
        match class {
            Plaintext::Proven => counts.proven += 1,
            Plaintext::Weak => counts.weak += 1,
            Plaintext::Scrambled => counts.scrambled += 1,
            Plaintext::Virtualised => {
                counts.virtualised += 1;
                virtualised.push(f.rva);
            }
            Plaintext::Unreadable => counts.unreadable += 1,
        }
        matches!(class, Plaintext::Proven | Plaintext::Weak)
    });
    db.counts = compute_counts(&db.functions, &db.vtables);
    let report = MemoryDbReport {
        schema: MEMORY_DB_REPORT_SCHEMA.into(),
        build: db.build.clone(),
        image_source: "memory".into(),
        unreadable_bytes: holes.iter().map(|(lo, hi)| u64::from(hi - lo)).sum(),
        counts,
        virtualised,
    };
    Ok((db, report))
}

/// Merges a later pass into an earlier one: records of the later pass win, records
/// only the earlier pass could read stay. Both must be of one build.
///
/// # Errors
/// Two builds.
pub fn merge_passes(earlier: &AddressDb, later: &mut AddressDb) -> Result<(), String> {
    if earlier.build != later.build {
        return Err("two passes of two builds".into());
    }
    let have: std::collections::BTreeSet<u64> = later.functions.iter().map(|f| f.id).collect();
    later.functions.extend(
        earlier
            .functions
            .iter()
            .filter(|f| !have.contains(&f.id))
            .cloned(),
    );
    later.functions.sort_by_key(|f| f.id);
    later.counts = compute_counts(&later.functions, &later.vtables);
    Ok(())
}

#[cfg(test)]
mod tests {
    use sledgehammer_scan::testing::{
        section_rva, Blob, PeBuilder, DEFAULT_IMAGE_BASE, SCN_CODE, SCN_RDATA,
    };

    use super::*;

    /// `mov [rsp+8], rbx; push rdi; sub rsp, 20h; ...; add rsp, 20h; pop rdi; ret`
    const BODY: [u8; 21] = [
        0x48, 0x89, 0x5C, 0x24, 0x08, // mov [rsp+8], rbx   (ends at 5)
        0x57, // push rdi                (ends at 6)
        0x48, 0x83, 0xEC, 0x20, // sub rsp, 20h            (ends at 10)
        0x31, 0xC0, // xor eax, eax
        0x48, 0x83, 0xC4, 0x20, // add rsp, 20h
        0x5F, // pop rdi
        0x48, 0x8B, 0x5C, 0x24, // (padding start of a mov, never reached)
    ];

    /// The unwind info `BODY` really has: three steps, listed last first.
    fn unwind() -> Vec<u8> {
        let slot = |end: u8, op: u8, info: u8| {
            u16::from(end) | (u16::from(op) << 8) | (u16::from(info) << 12)
        };
        // The save's offset is from the frame after the prologue: 8 + 8 + 0x20.
        let slots = [
            slot(10, UWOP_ALLOC_SMALL, 3),
            slot(6, UWOP_PUSH_NONVOL, 7),
            slot(5, UWOP_SAVE_NONVOL, 3),
            (8 + 8 + 0x20) / 8,
        ];
        let mut out = vec![1, 10, u8::try_from(slots.len()).unwrap(), 0];
        for s in slots {
            out.extend_from_slice(&s.to_le_bytes());
        }
        out
    }

    fn body() -> Vec<u8> {
        let mut b = BODY[..17].to_vec();
        b.push(0xC3);
        b
    }

    #[test]
    fn a_real_prologue_agrees_with_its_unwind_codes() {
        let (size, steps) = prolog_steps(&unwind()).unwrap();
        assert_eq!(size, 10);
        assert_eq!(steps.len(), 3);
        assert_eq!(steps[2].value, 0x30);
        assert_eq!(prologue_agrees(&body(), &unwind()), PrologueCheck::Proven);
        assert!(body_decodes(&body()));
    }

    /// `(end, operation, info, value)`, as Microsoft's compiler lists them.
    fn codes(size: u8, steps: &[(u8, u8, u8, Option<u16>)]) -> Vec<u8> {
        let slots: Vec<u16> = steps
            .iter()
            .flat_map(|&(end, op, info, value)| {
                let first = u16::from(end) | u16::from(op) << 8 | u16::from(info) << 12;
                [Some(first), value].into_iter().flatten()
            })
            .collect();
        let mut out = vec![1, size, u8::try_from(slots.len()).unwrap(), 0];
        out.extend(slots.iter().flat_map(|s| s.to_le_bytes()));
        out
    }

    #[test]
    fn saves_that_carry_the_end_of_the_prologue_are_found() {
        // mov [rsp+18h], rbx; push rdi; sub rsp, 20h
        let code = [0x48, 0x89, 0x5C, 0x24, 0x18, 0x57, 0x48, 0x83, 0xEC, 0x20];
        let saved_at = |slot| {
            let save = (10, UWOP_SAVE_NONVOL, 3, Some(slot));
            let rest = [
                (10, UWOP_ALLOC_SMALL, 3, None),
                (6, UWOP_PUSH_NONVOL, 7, None),
            ];
            prologue_agrees(&code, &codes(10, &[&[save][..], &rest].concat()))
        };
        assert_eq!(saved_at((0x18 + 8 + 0x20) / 8), PrologueCheck::Proven);
        assert_eq!(saved_at((0x20 + 8 + 0x20) / 8), PrologueCheck::Disagrees);
    }

    #[test]
    fn saves_through_a_copy_of_the_stack_pointer_are_found() {
        // mov rax, rsp; mov [rax+10h], rbx; push rdi; sub rsp, 20h; movaps [rax-18h], xmm6
        let code = [
            0x48, 0x8B, 0xC4, 0x48, 0x89, 0x58, 0x10, 0x57, 0x48, 0x83, 0xEC, 0x20, 0x0F, 0x29,
            0x70, 0xE8,
        ];
        let unwind = codes(
            16,
            &[
                (16, UWOP_SAVE_XMM128, 6, Some(1)),
                (16, UWOP_SAVE_NONVOL, 3, Some(7)),
                (12, UWOP_ALLOC_SMALL, 3, None),
                (8, UWOP_PUSH_NONVOL, 7, None),
            ],
        );
        assert_eq!(prologue_agrees(&code, &unwind), PrologueCheck::Proven);
        let mut other = code;
        other[5] = 0x70; // rsi instead of rbx
        assert_eq!(prologue_agrees(&other, &unwind), PrologueCheck::Disagrees);
    }

    #[test]
    fn scrambled_bytes_do_not() {
        let scrambled: Vec<u8> = body().iter().map(|b| b ^ 0x5A).collect();
        assert_eq!(
            prologue_agrees(&scrambled, &unwind()),
            PrologueCheck::Disagrees
        );
        // A save at the wrong offset is not the described prologue either.
        let mut moved = body();
        moved[4] = 0x10;
        assert_eq!(prologue_agrees(&moved, &unwind()), PrologueCheck::Disagrees);
        // Pushing another register is not either.
        let mut other = body();
        other[5] = 0x56; // push rsi
        assert_eq!(prologue_agrees(&other, &unwind()), PrologueCheck::Disagrees);
    }

    #[test]
    fn a_hooked_entry_is_not_plaintext() {
        let mut hooked = body();
        hooked[..5].copy_from_slice(&[0xE9, 0x00, 0x10, 0x00, 0x00]);
        assert_eq!(
            prologue_agrees(&hooked, &unwind()),
            PrologueCheck::Disagrees
        );
    }

    #[test]
    fn one_allocation_alone_proves_nothing_and_chained_info_has_no_codes() {
        let only_alloc = [1u8, 4, 1, 0, 4, 0x32];
        let code = [0x48, 0x83, 0xEC, 0x20, 0x48, 0x83, 0xC4, 0x20, 0xC3];
        assert_eq!(prologue_agrees(&code, &only_alloc), PrologueCheck::TooFew);
        let chained = [1u8 | (UNW_FLAG_CHAININFO << 3), 0, 0, 0];
        assert_eq!(prologue_agrees(&code, &chained), PrologueCheck::NoCodes);
        assert!(body_decodes(&code));
        assert!(!body_decodes(&[0x48, 0x83, 0xEC, 0x20])); // runs off the end
        assert!(!body_decodes(&[0xFA, 0xC3])); // cli: privileged
                                               // LLVM's 8-byte reservation: `push rax`, described as `alloc 8`.
        let push_rax = [0x50, 0x48, 0x89, 0x0C, 0x24, 0x59, 0xC3];
        assert_eq!(
            prologue_agrees(&push_rax, &[0x01, 0x01, 0x01, 0x00, 0x01, 0x02]),
            PrologueCheck::TooFew
        );
        // A call that does not return, then LLVM's trap.
        assert!(body_decodes(&[0xE8, 0, 0, 0, 0, 0x0F, 0x0B]));
    }

    /// A module: `.text` with a real function, a scrambled one and one that jumps
    /// into `.vmp0`; `.rdata` with the unwind info; `.pdata`.
    struct Fixture {
        file: Vec<u8>,
        mapped: Vec<u8>,
        real: u32,
        scrambled: u32,
        virtualised: u32,
    }

    fn fixture() -> Fixture {
        let text_rva = section_rva(0);
        let rdata_rva = section_rva(1);
        let pdata_rva = section_rva(2);
        let vmp_rva = section_rva(3);
        let mut text = Blob::code(text_rva, 0x400);
        let mut rdata = Blob::data(rdata_rva, 0x100);
        let info = rdata.put(0x10, &unwind());
        let real = text.put(0x20, &body());
        let scrambled_bytes: Vec<u8> = body().iter().map(|b| b ^ 0x5A).collect();
        let scrambled = text.put(0x80, &scrambled_bytes);
        let mut vmp = Blob::code(vmp_rva, 0x100);
        vmp.put(0x40, &[0xC3]);
        let virtualised = text.put(0x100, &[0xE9, 0, 0, 0, 0, 0xCC]);
        let disp = i64::from(vmp_rva + 0x40) - i64::from(virtualised + 5);
        text.put(0x101, &i32::try_from(disp).unwrap().to_le_bytes());
        let mut pdata = Blob::data(pdata_rva, 36);
        let len = u32::try_from(body().len()).unwrap();
        for (i, (b, e, u)) in [
            (real, real + len, info),
            (scrambled, scrambled + len, info),
            (virtualised, virtualised + 6, info),
        ]
        .into_iter()
        .enumerate()
        {
            pdata.put_u32(i * 12, b);
            pdata.put_u32(i * 12 + 4, e);
            pdata.put_u32(i * 12 + 8, u);
        }
        let builder = PeBuilder::new()
            .section(".text", SCN_CODE, text.bytes)
            .section(".rdata", SCN_RDATA, rdata.bytes)
            .section(".pdata", SCN_RDATA, pdata.bytes)
            .section(".vmp0", SCN_CODE, vmp.bytes)
            .data_directory(3, pdata_rva, 36);
        Fixture {
            file: builder.build_file(),
            mapped: builder.build_mapped(),
            real,
            scrambled,
            virtualised,
        }
    }

    const SHA: &str = "abababababababababababababababababababababababababababababababab";

    #[test]
    fn the_memory_database_keeps_plaintext_flags_the_rest_and_holds_no_code_bytes() {
        let fx = fixture();
        let image = PeImage::from_mapped(&fx.mapped, DEFAULT_IMAGE_BASE).unwrap();
        let (db, report) = harvest_memory_db(&image, SHA, &[]).unwrap();
        let rvas: Vec<u32> = db.functions.iter().map(|f| f.rva).collect();
        assert!(rvas.contains(&fx.real), "{rvas:x?}");
        assert!(!rvas.contains(&fx.scrambled));
        assert!(!rvas.contains(&fx.virtualised));
        assert_eq!(report.virtualised, vec![fx.virtualised]);
        assert_eq!(report.counts.proven, 1);
        assert_eq!(report.counts.scrambled, 1);
        assert_eq!(report.image_source, "memory");
        assert!(db.functions.iter().all(|f| f.prologue.is_none()));
        assert!(!serde_json::to_string(&db).unwrap().contains("\"prologue\""));
    }

    /// A small function has no unwind codes to compare with, so what is left of its body
    /// behind a mod's hook can pass for code. No compiler jumps out of the module.
    #[test]
    fn a_hooked_leaf_is_not_taken_for_plaintext() {
        let fx = fixture();
        let leaf = fx.virtualised + 0x40;
        // mov eax, 7; mov [rcx+8], eax; ret
        let code = [0xB8, 0x07, 0, 0, 0, 0x89, 0x41, 0x08, 0xC3];
        let seen = |entry: &[u8]| {
            let mut mapped = fx.mapped.clone();
            let at = leaf as usize;
            mapped[at..at + code.len()].copy_from_slice(&code);
            mapped[at..at + entry.len()].copy_from_slice(entry);
            let image = PeImage::from_mapped(&mapped, DEFAULT_IMAGE_BASE).unwrap();
            classify(&image, &[], leaf, leaf + 9, 0)
        };
        assert_eq!(seen(&[]), Plaintext::Weak);
        // MinHook's `jmp rel32` to a stub it allocated near the module, either side of it.
        assert_eq!(
            seen(&[0xE9, 0x00, 0x00, 0x00, 0x01]),
            Plaintext::Scrambled,
            "a hook above the module"
        );
        assert_eq!(
            seen(&[0xE9, 0x00, 0x00, 0x00, 0xF0]),
            Plaintext::Scrambled,
            "a hook below the module"
        );
    }

    #[test]
    fn unreadable_pages_are_skipped_and_picked_up_later() {
        let fx = fixture();
        let image = PeImage::from_mapped(&fx.mapped, DEFAULT_IMAGE_BASE).unwrap();
        // First pass: the page holding the real function was not readable yet.
        let hole = [(fx.real, fx.real + 0x10)];
        let (first, report) = harvest_memory_db(&image, SHA, &hole).unwrap();
        assert!(!first.functions.iter().any(|f| f.rva == fx.real));
        assert_eq!(report.counts.unreadable, 1);
        assert_eq!(report.unreadable_bytes, 0x10);
        // Second pass: readable now. The merge keeps one record per ID.
        let (mut second, _) = harvest_memory_db(&image, SHA, &[]).unwrap();
        merge_passes(&first, &mut second).unwrap();
        assert_eq!(
            second.functions.iter().filter(|f| f.rva == fx.real).count(),
            1
        );
        let ids: Vec<u64> = second.functions.iter().map(|f| f.id).collect();
        let mut sorted = ids.clone();
        sorted.dedup();
        assert_eq!(ids, sorted);
    }

    #[test]
    fn a_memory_database_matches_its_file_database_on_an_unprotected_host() {
        let fx = fixture();
        let file = PeImage::from_file_bytes(&fx.file).unwrap();
        let from_file = build_address_db(&file, SHA).unwrap();
        let mapped = PeImage::from_mapped(&fx.mapped, DEFAULT_IMAGE_BASE).unwrap();
        let (from_memory, _) = harvest_memory_db(&mapped, SHA, &[]).unwrap();
        // Every function the memory harvest kept is in the file database with the same
        // ID, range and fingerprint; only the prologue bytes are left out.
        for f in &from_memory.functions {
            let mut g = from_file
                .functions
                .iter()
                .find(|g| g.id == f.id)
                .unwrap()
                .clone();
            g.prologue = None;
            assert_eq!(&g, f);
        }
        assert_eq!(from_memory.vtables, from_file.vtables);
    }
}
