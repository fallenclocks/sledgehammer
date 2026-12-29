//! Functions that have no unwind data.
//!
//! On x64 Windows a leaf function that moves no stack pointer and saves no register
//! needs no `.pdata` entry, and MSVC gives it none. Every index built from the
//! exception directory misses those functions: N8 stage B's generated fixture lost
//! about 1,100 of roughly 2,400 functions that way.
//!
//! [`find`] recovers them from what points at them. A start is a candidate only when
//! another piece of evidence says code begins there: a direct call from a function
//! with unwind data, an RTTI vtable slot, a registry entry, a 64-bit pointer stored
//! in data, a `lea` of its address, a jump into it from a function with unwind data,
//! or a jump into it from a leaf already found (followed for a few rounds). Starts that an unwind
//! range already covers are not leaves. Each candidate is then decoded along its own
//! control flow, bounded by the next start anyone knows about, and kept only when
//! every path ends in a `ret` or a jump to code outside it, through a pointer included
//! when the jump is marked as the function's end. A call, any other indirect jump, an
//! undecodable byte or a path that runs into the bound rejects it: a leaf
//! cannot call (calling moves the stack pointer, which requires unwind data), and
//! anything else this decoder cannot follow is not counted.

use std::collections::BTreeSet;

use iced_x86::{Code, Decoder, DecoderOptions, Instruction, Mnemonic, OpKind, Register};
use sledgehammer_scan::pe::PeImage;
use sledgehammer_scan::rva::Rva;

use crate::cfg::{self, Exit, Graph};

/// Largest leaf function indexed. Leaf functions are small by nature; a longer run
/// with no unwind data is more likely data or a decoding error than a function.
pub const MAX_LEAF_BYTES: u32 = 4096;

/// What pointed at a leaf function. A function can have several.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LeafEvidence {
    /// A direct `call` from a function with unwind data.
    Call,
    /// A slot of an RTTI vtable.
    VtableSlot,
    /// The function of a registry entry.
    Registry,
    /// A 64-bit pointer to it stored in a data section.
    DataPointer,
    /// A `lea` of its address, or a jump into it, from a function with unwind data.
    CodeReference,
    /// A jump into it from a leaf function already found.
    LeafTail,
}

/// Rounds of following jumps out of found leaves to more leaves.
const TAIL_ROUNDS: usize = 4;

/// One recovered function with no unwind data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeafFunction {
    /// First byte.
    pub start: u32,
    /// One past the last byte of the last reachable instruction.
    pub end: u32,
}

/// The outcome of [`find`], with counts of what was rejected and why.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LeafScan {
    /// Accepted functions, sorted by start, never overlapping.
    pub functions: Vec<LeafFunction>,
    /// Candidate starts outside unwind data that were considered.
    pub candidates: usize,
    /// Rejected: a path calls, jumps through a register without leaving, or does something the
    /// decoder does not follow.
    pub rejected_flow: usize,
    /// Rejected: a path runs past the bound (the next known start, the end of the
    /// section, or [`MAX_LEAF_BYTES`]) or into bytes that do not decode.
    pub rejected_bound: usize,
}

impl LeafScan {
    /// The leaf whose bytes contain `rva`, if any.
    #[must_use]
    pub fn containing(&self, rva: u32) -> Option<&LeafFunction> {
        let idx = self.functions.partition_point(|f| f.start <= rva);
        let f = self.functions.get(idx.checked_sub(1)?)?;
        (rva < f.end).then_some(f)
    }
}

/// Recovers functions with no unwind data from `candidates`: starts that a call, a
/// vtable slot or a registry entry points at. See the module documentation.
#[must_use]
pub fn find(image: &PeImage<'_>, candidates: impl IntoIterator<Item = u32>) -> LeafScan {
    let mut starts: BTreeSet<u32> = candidates
        .into_iter()
        .filter(|&rva| outside_unwind_code(image, rva))
        .collect();
    let mut scan = scan_once(image, &starts);
    // A leaf often ends in a jump to another leaf. Follow those for a few rounds; a
    // target inside a leaf already found is a branch within it, not a new start.
    for _ in 0..TAIL_ROUNDS {
        let fresh: Vec<u32> = scan
            .tails
            .iter()
            .copied()
            .filter(|&t| outside_unwind_code(image, t))
            .filter(|t| !starts.contains(t) && scan.scan.containing(*t).is_none())
            .collect();
        if fresh.is_empty() {
            break;
        }
        starts.extend(fresh);
        scan = scan_once(image, &starts);
    }
    scan.scan
}

/// Start alignment MSVC gives functions, with `int3` before it.
const ALIGN: u32 = 16;

/// The function without unwind data that runs the instruction at `rva`, from the padding
/// around it. For one known instruction (a watchpoint hit) nothing says where its function
/// starts, so the start is the last aligned address before it that follows padding, or the
/// end of the function with unwind data before it. The next such start bounds it. `None`
/// when a path from that start does not end as [`find`] requires, or none reaches `rva`.
#[must_use]
pub fn around(image: &PeImage<'_>, rva: u32) -> Option<LeafFunction> {
    let (gap_start, gap_end) = gap_around(image, rva)?;

    let byte = |at: u32| image.read(Rva(at), 1).map(|b| b[0]);
    let starts_here = |at: u32| {
        byte(at).is_some_and(|b| b != 0xCC)
            && (at == gap_start || byte(at.wrapping_sub(1)) == Some(0xCC))
    };
    let first = gap_start.max(rva.saturating_sub(MAX_LEAF_BYTES));
    let start = (first / ALIGN..=rva / ALIGN)
        .rev()
        .map(|n| n * ALIGN)
        .find(|&at| at >= first && starts_here(at))?;
    let last = gap_end.min(start.saturating_add(MAX_LEAF_BYTES));
    let bound = (rva / ALIGN + 1..=last / ALIGN)
        .map(|n| n * ALIGN)
        .find(|&at| at < last && starts_here(at))
        .unwrap_or(last);

    let (end, _, graph) = decode_leaf(image, start, &[bound]).ok()?;
    graph
        .blocks
        .values()
        .flat_map(|b| &b.instructions)
        .any(|i| i.ip() == u64::from(rva))
        .then_some(LeafFunction { start, end })
}

/// What a function that only hands out a member says about it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Getter {
    /// Which argument the object is, 0 for the first.
    pub argument: u8,
    /// Where the member stands in it.
    pub place: u32,
}

/// Reads the function at `rva`, when it does nothing but return a member of one of its first
/// two arguments, or the address of one.
#[must_use]
pub fn getter(image: &PeImage<'_>, rva: u32) -> Option<Getter> {
    /// One instruction of up to nine bytes, and `ret`.
    const LONGEST: usize = 12;
    if !image.is_code(u64::from(rva)) {
        return None;
    }
    let bytes = (2..=LONGEST).rev().find_map(|n| image.read(Rva(rva), n))?;
    let mut decoder = Decoder::with_ip(64, bytes, u64::from(rva), DecoderOptions::NONE);
    let (load, ret) = (decoder.decode(), decoder.decode());
    let result = load.op0_register().full_register();
    let hands_out = match load.mnemonic() {
        Mnemonic::Lea => load.op0_register() == Register::RAX,
        Mnemonic::Mov | Mnemonic::Movzx | Mnemonic::Movsx | Mnemonic::Movsxd => {
            result == Register::RAX
        }
        Mnemonic::Movss | Mnemonic::Movsd => result == Register::ZMM0,
        _ => false,
    };
    let plain = load.op_count() == 2
        && load.op1_kind() == OpKind::Memory
        && load.memory_index() == Register::None
        && load.segment_prefix() == Register::None;
    let argument = match load.memory_base() {
        Register::RCX => 0,
        Register::RDX => 1,
        _ => return None,
    };
    (hands_out && plain && ret.mnemonic() == Mnemonic::Ret && ret.op_count() == 0).then_some(())?;
    Some(Getter {
        argument,
        place: u32::try_from(load.memory_displacement64()).ok()?,
    })
}

/// The stretch of code without unwind data around `rva`: the end of the function with unwind
/// data before it and the start of the one after it. `None` inside a function with unwind
/// data and outside code.
pub(crate) fn gap_around(image: &PeImage<'_>, rva: u32) -> Option<(u32, u32)> {
    if !outside_unwind_code(image, rva) {
        return None;
    }
    // The table is sorted by `begin`.
    let (mut lo, mut hi) = (0usize, image.runtime_function_count());
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if image.runtime_function(mid)?.begin <= rva {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    let start = match lo.checked_sub(1) {
        Some(i) => image.runtime_function(i)?.end,
        None => 0,
    };
    let end = image.runtime_function(lo).map_or(u32::MAX, |rf| rf.begin);
    Some((start, end))
}

fn outside_unwind_code(image: &PeImage<'_>, rva: u32) -> bool {
    rva != 0 && image.is_code(u64::from(rva)) && image.runtime_function_for(rva).is_none()
}

struct Round {
    scan: LeafScan,
    /// Jump targets out of accepted leaves.
    tails: BTreeSet<u32>,
}

fn scan_once(image: &PeImage<'_>, starts: &BTreeSet<u32>) -> Round {
    // Every start anyone knows about bounds the bytes a candidate may own.
    let mut bounds: Vec<u32> = (0..image.runtime_function_count())
        .filter_map(|i| image.runtime_function(i))
        .map(|rf| rf.begin)
        .chain(starts.iter().copied())
        .collect();
    bounds.sort_unstable();
    bounds.dedup();

    let mut round = Round {
        scan: LeafScan {
            candidates: starts.len(),
            ..LeafScan::default()
        },
        tails: BTreeSet::new(),
    };
    for &start in starts {
        match decode_leaf(image, start, &bounds) {
            Ok((end, tails, _)) => {
                round.scan.functions.push(LeafFunction { start, end });
                round.tails.extend(tails);
            }
            Err(Reject::Flow) => round.scan.rejected_flow += 1,
            Err(Reject::Bound) => round.scan.rejected_bound += 1,
        }
    }
    round
}

/// Whether `last` is an indirect jump that leaves the function, not one into a table of
/// its own. A jump through one fixed pointer (an import, the control flow guard's check)
/// has no table. For a jump through a register the Windows x64 convention asks compilers
/// for a REX.W prefix, which changes nothing else, so that an unwinder can tell the end
/// of a function from a `switch`.
fn leaves_for_good(last: &Instruction, start: u32, bytes: &[u8]) -> bool {
    if last.is_ip_rel_memory_operand() {
        return last.code() == Code::Jmp_rm64;
    }
    // Other prefixes (`bnd`, `notrack`) stand before the REX one.
    let at = usize::try_from(last.ip().saturating_sub(u64::from(start)));
    let rex = at
        .ok()
        .and_then(|at| bytes.get(at..)?.iter().find(|b| !matches!(b, 0xF2 | 0x3E)));
    last.code() == Code::Jmp_rm64 && rex.is_some_and(|b| b & 0xF8 == 0x48)
}

enum Reject {
    Flow,
    Bound,
}

fn decode_leaf(
    image: &PeImage<'_>,
    start: u32,
    bounds: &[u32],
) -> Result<(u32, Vec<u32>, Graph), Reject> {
    let section = image.section_for(u64::from(start)).ok_or(Reject::Bound)?;
    let section_end = section
        .virtual_address
        .saturating_add(section.virtual_size.max(section.raw_size));
    let next_start = bounds
        .get(bounds.partition_point(|&b| b <= start))
        .copied()
        .unwrap_or(u32::MAX);
    let limit = section_end
        .min(next_start)
        .min(start.saturating_add(MAX_LEAF_BYTES));
    // A file layout may back fewer bytes than the section's virtual size.
    let mut len = limit.saturating_sub(start) as usize;
    let bytes = loop {
        if len == 0 {
            return Err(Reject::Bound);
        }
        if let Some(bytes) = image.read(Rva(start), len) {
            break bytes;
        }
        let backed = image
            .section_bytes(section)
            .map_or(0, |b| b.len())
            .saturating_sub((start - section.virtual_address) as usize);
        if backed >= len {
            return Err(Reject::Bound);
        }
        len = backed;
    };
    let graph = cfg::build(start, bytes).map_err(|_| Reject::Bound)?;
    let entry = graph.blocks.get(&start).ok_or(Reject::Bound)?;
    if entry.instructions.is_empty() {
        return Err(Reject::Bound);
    }
    let mut end = start;
    let mut tails = Vec::new();
    for block in graph.blocks.values() {
        match block.exit {
            Exit::Return | Exit::Branch | Exit::Next => {}
            // A jump out of the leaf must land on code that is not part of it.
            Exit::Tail(target) if image.is_code(u64::from(target)) => tails.push(target),
            Exit::Unresolved
                if block
                    .instructions
                    .last()
                    .is_some_and(|i| leaves_for_good(i, start, bytes)) => {}
            Exit::Gap => return Err(Reject::Bound),
            Exit::Call(_) | Exit::Tail(_) | Exit::Unresolved => return Err(Reject::Flow),
        }
        if let Some(last) = block.instructions.last() {
            let next = u32::try_from(last.next_ip()).map_err(|_| Reject::Bound)?;
            end = end.max(next);
        }
    }
    Ok((end, tails, graph))
}

#[cfg(test)]
mod tests {
    use sledgehammer_scan::testing::{section_rva, PeBuilder, SCN_CODE};

    use super::*;

    fn read(code: &[u8]) -> Option<Getter> {
        let file = PeBuilder::new()
            .section(".text", SCN_CODE, [code, &[0xCC; 32]].concat())
            .build_file();
        getter(&PeImage::from_file_bytes(&file).unwrap(), section_rva(0))
    }

    #[test]
    fn a_getter_tells_the_place_of_its_member() {
        let of = |argument, place| Some(Getter { argument, place });
        // lea rax, [rdx+0x128]
        assert_eq!(read(b"\x48\x8D\x82\x28\x01\0\0\xC3"), of(1, 0x128));
        // movzx eax, byte ptr [rcx+0x19]
        assert_eq!(read(b"\x0F\xB6\x41\x19\xC3"), of(0, 0x19));
        // mov rax, [rcx]
        assert_eq!(read(b"\x48\x8B\x01\xC3"), of(0, 0));
        // movss xmm0, [rdx+0x40]
        assert_eq!(read(b"\xF3\x0F\x10\x42\x40\xC3"), of(1, 0x40));
    }

    #[test]
    fn other_small_functions_tell_nothing() {
        for code in [
            &b"\x48\x8B\x41\x08\x90\xC3"[..], // something more before the return
            b"\x48\x8B\x44\xD1\x08\xC3",      // an element of a list
            b"\x48\x8B\x49\x08\xC3",          // loads into another register
            b"\x48\x89\x41\x08\xC3",          // writes
            b"\x48\x8D\x05\x10\0\0\0\xC3",    // a fixed address
            b"\x48\x8D\x41\xF8\xC3",          // before the object
            b"\xB8\x01\0\0\0\xC3",            // a number
        ] {
            assert_eq!(read(code), None, "{code:02X?}");
        }
    }
}
