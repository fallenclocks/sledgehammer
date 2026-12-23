//! One decoding pass over an image's code, shared by the call graph and the catalog.
//!
//! Each function with unwind data is decoded from its first byte to its end, so an
//! instruction is never read from the middle of another (a byte-sliding search finds
//! `E8` inside immediates and displacements). Code between those ranges (padding, leaf
//! functions without unwind data) is decoded linearly too, with no owning function.
//!
//! [`in_parts`] splits the same pass over the processor's cores.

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
    f: impl FnMut(&Instruction, Option<Rva>),
    on_invalid: impl FnMut(u32, u32, Option<Rva>),
) {
    Part {
        image,
        spans: &spans(image),
    }
    .walk_with_invalid(f, on_invalid);
}

/// Code `[from, to)` decoded in one go, and the function it belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Span {
    from: u32,
    to: u32,
    owner: Option<Rva>,
}

/// Every span of the code sections, in order.
fn spans(image: &PeImage<'_>) -> Vec<Span> {
    // Function ranges, in order, clipped to their code section.
    let mut ranges: Vec<(u32, u32)> = (0..image.runtime_function_count())
        .filter_map(|i| image.runtime_function(i))
        .filter(|rf| rf.end > rf.begin && image.is_code(u64::from(rf.begin)))
        .map(|rf| (rf.begin, rf.end))
        .collect();
    ranges.sort_unstable();
    ranges.dedup();

    let mut spans = Vec::new();
    let mut push = |from: u32, to: u32, owner: Option<Rva>| {
        if to > from {
            spans.push(Span { from, to, owner });
        }
    };
    for (section, bytes) in image.code_sections() {
        let start = section.virtual_address;
        let end = start.saturating_add(u32::try_from(bytes.len()).unwrap_or(u32::MAX));
        let mut at = start;
        let first = ranges.partition_point(|r| r.0 < start);
        for &(b, e) in ranges[first..].iter().take_while(|r| r.0 < end) {
            let e = e.min(end);
            push(at, b, None);
            if e > at.max(b) {
                push(at.max(b), e, image.function_start(b));
                at = e;
            }
        }
        push(at, end, None);
    }
    spans
}

/// A run of whole spans of an image's code.
pub(crate) struct Part<'a, 'b> {
    image: &'a PeImage<'b>,
    spans: &'a [Span],
}

impl Part<'_, '_> {
    /// [`walk`] over this part.
    pub(crate) fn walk(&self, f: impl FnMut(&Instruction, Option<Rva>)) {
        self.walk_with_invalid(f, |_, _, _| {});
    }

    /// [`walk_with_invalid`] over this part.
    pub(crate) fn walk_with_invalid(
        &self,
        mut f: impl FnMut(&Instruction, Option<Rva>),
        mut on_invalid: impl FnMut(u32, u32, Option<Rva>),
    ) {
        let mut insn = Instruction::default();
        for &Span { from, to, owner } in self.spans {
            let Some(bytes) = self.image.read(Rva(from), (to - from) as usize) else {
                continue;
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
        }
    }
}

/// Less code than this is not worth a thread of its own.
const MIN_PART_BYTES: u64 = 256 * 1024;

/// Where to cut `spans` into at most `parts` runs of about the same number of bytes, none
/// for less than `smallest` bytes each. Two
/// neighbouring spans of one function stay together, so a pass that carries state from one
/// instruction to the next within a function sees what it sees in one [`walk`].
fn cuts(spans: &[Span], parts: usize, smallest: u64) -> Vec<std::ops::Range<usize>> {
    let size = |s: &Span| u64::from(s.to - s.from);
    let total: u64 = spans.iter().map(size).sum();
    let parts = u64::try_from(parts)
        .unwrap_or(1)
        .min(total / smallest)
        .max(1);
    let goal = total.div_ceil(parts).max(1);
    let mut out = Vec::new();
    let (mut first, mut bytes) = (0, 0);
    for i in 0..spans.len() {
        if bytes >= goal && spans[i].owner != spans[i - 1].owner {
            out.push(first..i);
            (first, bytes) = (i, 0);
        }
        bytes += size(&spans[i]);
    }
    out.push(first..spans.len());
    out
}

/// Runs `job` over all code, split into one part per core, and returns the results in
/// address order. Every instruction is in exactly one part.
pub(crate) fn in_parts<T: Send>(
    image: &PeImage<'_>,
    job: impl Fn(&Part<'_, '_>) -> T + Sync,
) -> Vec<T> {
    let cores = std::thread::available_parallelism().map_or(1, usize::from);
    in_parts_of(image, cores, MIN_PART_BYTES, job)
}

fn in_parts_of<T: Send>(
    image: &PeImage<'_>,
    parts: usize,
    smallest: u64,
    job: impl Fn(&Part<'_, '_>) -> T + Sync,
) -> Vec<T> {
    let spans = spans(image);
    let parts: Vec<Part<'_, '_>> = cuts(&spans, parts, smallest)
        .into_iter()
        .map(|r| Part {
            image,
            spans: &spans[r],
        })
        .collect();
    if let [only] = parts.as_slice() {
        return vec![job(only)];
    }
    std::thread::scope(|scope| {
        let workers: Vec<_> = parts.iter().map(|part| scope.spawn(|| job(part))).collect();
        workers
            .into_iter()
            .map(|w| w.join().unwrap_or_else(|e| std::panic::resume_unwind(e)))
            .collect()
    })
}

/// Collect branch destinations before tracing operands so a backward edge
/// cannot silently join an already-processed straight-line block.
/// Scope each destination to its source function. In particular, linear
/// decoding of unowned bytes must not split an unrelated unwind range.
pub(crate) fn branch_targets(image: &PeImage<'_>) -> std::collections::HashSet<(Option<Rva>, u64)> {
    use iced_x86::{FlowControl, OpKind};
    let parts = in_parts(image, |part| {
        let mut targets = std::collections::HashSet::new();
        part.walk(|i, owner| {
            if matches!(
                i.flow_control(),
                FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch
            ) && i.op0_kind() == OpKind::NearBranch64
            {
                targets.insert((owner, i.near_branch_target()));
            }
        });
        targets
    });
    let mut parts = parts.into_iter();
    let mut all = parts.next().unwrap_or_default();
    for part in parts {
        all.extend(part);
    }
    all
}

#[cfg(test)]
mod tests {
    use super::*;
    use sledgehammer_scan::testing::{section_rva, PeBuilder, SCN_CODE, SCN_RDATA};

    /// 64 KiB of code: functions of 48 bytes, every third one in two ranges of 24 bytes that
    /// belong together, with 16 bytes of padding after each.
    fn image() -> Vec<u8> {
        const SIZE: u32 = 64 * 1024;
        let text = section_rva(0);
        let pdata_rva = section_rva(1);
        // A byte that does not decode here and there, among short instructions.
        let code: Vec<u8> = (0..SIZE)
            .map(|i| match i % 64 {
                48.. => 0xCC,
                n if n == 20 && i % 7 == 0 => 0x06,
                n if n % 5 == 0 => 0xC3,
                _ => 0x90,
            })
            .collect();
        let count = SIZE / 64;
        let entries: Vec<(u32, u32, u32)> = (0..count)
            .flat_map(|n| {
                let at = text + n * 64;
                if n % 3 == 0 {
                    vec![(at, at + 24, 0), (at + 24, at + 48, 1)]
                } else {
                    vec![(at, at + 48, 0)]
                }
            })
            .collect();
        let table = u32::try_from(entries.len() * 12).unwrap();
        let mut pdata = Vec::new();
        let mut unwind = Vec::new();
        let base = pdata_rva + table;
        // Unwind data of a whole function, shared.
        unwind.extend([1u8, 0, 0, 0]);
        for &(begin, end, chained) in &entries {
            let info = if chained == 1 {
                // Chained to the range before it.
                let at = base + u32::try_from(unwind.len()).unwrap();
                unwind.extend([0x21u8, 0, 0, 0]);
                for v in [begin - 24, begin, base] {
                    unwind.extend(v.to_le_bytes());
                }
                at
            } else {
                base
            };
            for v in [begin, end, info] {
                pdata.extend(v.to_le_bytes());
            }
        }
        pdata.extend(unwind);
        PeBuilder::new()
            .section(".text", SCN_CODE, code)
            .section(".pdata", SCN_RDATA, pdata)
            .data_directory(3, pdata_rva, table)
            .build_file()
    }

    type Seen = (Vec<(u64, Option<Rva>)>, Vec<(u32, u32, Option<Rva>)>);

    fn seen(part: &Part<'_, '_>) -> Seen {
        let (mut good, mut bad) = (Vec::new(), Vec::new());
        part.walk_with_invalid(|i, o| good.push((i.ip(), o)), |s, e, o| bad.push((s, e, o)));
        (good, bad)
    }

    #[test]
    fn the_parts_together_are_the_one_pass() {
        let exe = image();
        let pe = PeImage::from_file_bytes(&exe).unwrap();
        let text = section_rva(0);
        assert_eq!(pe.function_start(text + 24), Some(Rva(text)));
        let (mut good, mut bad) = (Vec::new(), Vec::new());
        walk_with_invalid(
            &pe,
            |i, o| good.push((i.ip(), o)),
            |s, e, o| bad.push((s, e, o)),
        );
        assert!(good.len() > 30_000 && !bad.is_empty());
        for n in [1, 2, 3, 4] {
            let parts = in_parts_of(&pe, n, 1024, seen);
            assert_eq!(parts.len(), n);
            // About the same work in each.
            for (part, _) in &parts {
                assert!(part.len() * n < good.len() * 11 / 10);
            }
            let (a, b): (Vec<_>, Vec<_>) = parts.into_iter().unzip();
            assert!(a.concat() == good && b.concat() == bad, "{n} parts");
        }
        // Too little code for more threads than this.
        assert_eq!(in_parts_of(&pe, 64, 16 * 1024, |_| ()).len(), 4);
    }

    #[test]
    fn ranges_of_one_function_stay_in_one_part() {
        let owned = |from, owner| Span {
            from,
            to: from + 200_000,
            owner: Some(Rva(owner)),
        };
        // The middle of the bytes falls between two ranges of function 2.
        let spans = [
            owned(0, 1),
            owned(200_000, 2),
            owned(400_000, 2),
            owned(600_000, 3),
        ];
        assert_eq!(cuts(&spans, 2, 1000), [0..3, 3..4]);
        assert_eq!(cuts(&spans, 1, 1000).first(), Some(&(0..4)));
        assert_eq!(cuts(&[], 4, 1000).first(), Some(&(0..0)));
    }

    #[test]
    fn a_job_that_panics_is_not_lost() {
        let exe = image();
        let pe = PeImage::from_file_bytes(&exe).unwrap();
        let run = || in_parts_of(&pe, 2, 1024, |_| -> u32 { panic!("damaged") });
        assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(run)).is_err());
    }
}
