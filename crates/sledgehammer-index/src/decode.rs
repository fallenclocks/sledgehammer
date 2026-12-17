//! One decoding pass over an image's code, shared by the call graph and the catalog.
//!
//! Each function with unwind data is decoded from its first byte to its end, so an
//! instruction is never read from the middle of another (a byte-sliding search finds
//! `E8` inside immediates and displacements). Code between those ranges (padding, leaf
//! functions without unwind data) is decoded linearly too, with no owning function.

use iced_x86::{Decoder, DecoderOptions, Instruction};
use sledgehammer_scan::pe::PeImage;
use sledgehammer_scan::rva::Rva;

/// Calls `f` with every decoded instruction (its `ip()` is its RVA) and the function it
/// belongs to, when the exception directory knows it. Invalid bytes are skipped.
pub fn walk(image: &PeImage<'_>, f: impl FnMut(&Instruction, Option<Rva>)) {
    walk_with_invalid(image, f, |_, _, _| {});
}

/// Like [`walk`], also reporting contiguous byte runs `[start_rva, end_rva)` that failed to
/// decode (`insn.is_invalid()`) together with their enclosing function, if any (`S-09`).
pub fn walk_with_invalid(
    image: &PeImage<'_>,
    mut f: impl FnMut(&Instruction, Option<Rva>),
    mut on_invalid: impl FnMut(u32, u32, Option<Rva>),
) {
    // Function ranges, in order, clipped to their code section.
    let mut ranges: Vec<(u32, u32)> = (0..image.runtime_function_count())
        .filter_map(|i| image.runtime_function(i))
        .filter(|rf| rf.end > rf.begin && image.is_code(u64::from(rf.begin)))
        .map(|rf| (rf.begin, rf.end))
        .collect();
    ranges.sort_unstable();
    ranges.dedup();

    let mut insn = Instruction::default();
    let mut decode = |from: u32,
                      to: u32,
                      owner: Option<Rva>,
                      f: &mut dyn FnMut(&Instruction, Option<Rva>),
                      on_invalid: &mut dyn FnMut(u32, u32, Option<Rva>)| {
        if to <= from {
            return;
        }
        let Some(bytes) = image.read(Rva(from), (to - from) as usize) else {
            return;
        };
        let mut d = Decoder::with_ip(64, bytes, u64::from(from), DecoderOptions::NONE);
        let mut bad_span: Option<(u32, u32)> = None;
        while d.can_decode() {
            d.decode_out(&mut insn);
            if insn.is_invalid() {
                let s = insn.ip() as u32;
                let e = (insn.ip() as u32).saturating_add(insn.len().max(1) as u32);
                bad_span = match bad_span {
                    Some((bs, be)) if be == s => Some((bs, e)),
                    Some((bs, be)) => {
                        on_invalid(bs, be, owner);
                        Some((s, e))
                    }
                    None => Some((s, e)),
                };
            } else {
                if let Some((bs, be)) = bad_span.take() {
                    on_invalid(bs, be, owner);
                }
                f(&insn, owner);
            }
        }
        if let Some((bs, be)) = bad_span.take() {
            on_invalid(bs, be, owner);
        }
    };

    for (section, bytes) in image.code_sections() {
        let start = section.virtual_address;
        let end = start.saturating_add(u32::try_from(bytes.len()).unwrap_or(u32::MAX));
        let mut at = start;
        let first = ranges.partition_point(|r| r.0 < start);
        for &(b, e) in ranges[first..].iter().take_while(|r| r.0 < end) {
            let e = e.min(end);
            if b > at {
                decode(at, b, None, &mut f, &mut on_invalid);
            }
            if e > at.max(b) {
                let owner = image.function_start(b);
                decode(at.max(b), e, owner, &mut f, &mut on_invalid);
                at = e;
            }
        }
        decode(at, end, None, &mut f, &mut on_invalid);
    }
}

/// Collect branch destinations before tracing operands so a backward edge
/// cannot silently join an already-processed straight-line block.
/// Scope each destination to its source function. In particular, linear
/// decoding of unowned bytes must not split an unrelated unwind range.
pub(crate) fn branch_targets(image: &PeImage<'_>) -> std::collections::HashSet<(Option<Rva>, u64)> {
    use iced_x86::{FlowControl, OpKind};
    let mut targets = std::collections::HashSet::new();
    walk(image, |i, owner| {
        if matches!(
            i.flow_control(),
            FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch
        ) && i.op0_kind() == OpKind::NearBranch64
        {
            targets.insert((owner, i.near_branch_target()));
        }
    });
    targets
}
