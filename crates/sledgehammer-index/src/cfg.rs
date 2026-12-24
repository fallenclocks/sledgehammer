//! Reachable control flow inside one caller-validated x64 function range.
//!
//! Unlike the catalog's coverage walk, this traversal enters bytes only through
//! an established local edge. A missing edge is not evidence that a path exits.

use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction, OpKind};
use sledgehammer_scan::{PeImage, RuntimeFunction, Rva};
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// Maximum total byte size across a function's primary and chained `.pdata` ranges.
pub const MAX_FUNCTION_BYTES: usize = 64 * 1024;

/// How a basic block ends. Only local continuation edges appear in the graph.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Exit {
    /// Fallthrough to a block also reached by another edge.
    Next,
    /// Conditional or unconditional local transfer.
    Branch,
    /// Call with an optional direct destination. Its only local edge is the
    /// return continuation, when that instruction can be decoded.
    Call(Option<u32>),
    /// Direct jump outside this range, a possible tail transfer.
    Tail(u32),
    /// A return instruction.
    Return,
    /// Unknown destination or unsupported transfer. Known arms are retained.
    Unresolved,
    /// Decoding stopped or fell off the end of the supplied range.
    Gap,
}

/// A contiguous run of decoded instructions including the final transfer.
#[derive(Clone, Debug)]
pub struct Block {
    /// In execution order. Empty only for an undecodable function entry.
    pub instructions: Vec<Instruction>,
    /// Distinct local block start RVAs, fallthrough first, then taken edge.
    pub successors: Vec<u32>,
    /// Transfer classification.
    pub exit: Exit,
}

/// A graph of locally reachable instructions. No edges enter a callee.
#[derive(Clone, Debug)]
pub struct Graph {
    /// First instruction RVA.
    pub entry: u32,
    /// Blocks by start RVA.
    pub blocks: BTreeMap<u32, Block>,
}

struct Step {
    instruction: Instruction,
    exit: Exit,
    // Preserve which arm is which even when only one successor is known.
    fallthrough: Option<u32>,
    taken: Option<u32>,
}

fn range_for<'a>(bounds: &[(u32, u32, &'a [u8])], rva: u32) -> Option<(u32, u32, &'a [u8])> {
    let idx = bounds.partition_point(|&(start, _, _)| start <= rva);
    let &(start, end, bytes) = bounds.get(idx.checked_sub(1)?)?;
    (rva < end).then_some((start, end, bytes))
}

impl Step {
    fn new(instruction: Instruction, bounds: &[(u32, u32, &[u8])]) -> Self {
        let flow = instruction.flow_control();
        let direct = (instruction.op0_kind() == OpKind::NearBranch64)
            .then(|| u32::try_from(instruction.near_branch_target()).ok())
            .flatten();
        let local = direct.filter(|&target| range_for(bounds, target).is_some());
        let next = u32::try_from(instruction.next_ip()).ok();
        let fallthrough = next.filter(|&n| range_for(bounds, n).is_some());
        let (exit, fallthrough, taken) = match flow {
            FlowControl::Next => (Exit::Next, fallthrough, None),
            FlowControl::Call | FlowControl::IndirectCall => {
                (Exit::Call(direct), fallthrough, None)
            }
            FlowControl::ConditionalBranch => (Exit::Branch, fallthrough, local),
            FlowControl::UnconditionalBranch => match (local, direct) {
                (Some(target), _) => (Exit::Branch, None, Some(target)),
                (_, Some(target)) => (Exit::Tail(target), None, None),
                _ => (Exit::Unresolved, None, None),
            },
            FlowControl::Return => (Exit::Return, None, None),
            _ => (Exit::Unresolved, None, None),
        };
        Self {
            instruction,
            exit,
            fallthrough,
            taken,
        }
    }

    fn edges(&self) -> impl Iterator<Item = u32> {
        self.fallthrough.into_iter().chain(self.taken)
    }
}

/// Build a graph from a known `entry` and one or more sorted, non-overlapping
/// owned byte ranges (such as a primary `.pdata` chunk and its chained cold
/// fragments). Each instruction start is decoded at most once within its chunk.
/// Branches into any owned range are local edges (`Exit::Branch`); branches
/// into instruction interiors are unresolved.
///
/// # Errors
/// Rejects empty range lists, empty chunks, total byte lengths over 64 KiB,
/// RVA overflows, unsorted or overlapping ranges, and an `entry` that does not
/// match the start of any supplied range.
pub fn build_ranges(entry: u32, ranges: &[(u32, &[u8])]) -> Result<Graph, String> {
    if ranges.is_empty() {
        return Err("expected between 1 and 65536 function bytes".into());
    }
    let mut total_bytes: usize = 0;
    let mut bounds: Vec<(u32, u32, &[u8])> = Vec::with_capacity(ranges.len());
    let mut prev_end: Option<u32> = None;
    let mut entry_matched = false;
    for &(start, bytes) in ranges {
        if bytes.is_empty() {
            return Err("expected between 1 and 65536 function bytes".into());
        }
        total_bytes = total_bytes
            .checked_add(bytes.len())
            .filter(|&total| total <= MAX_FUNCTION_BYTES)
            .ok_or("expected between 1 and 65536 function bytes")?;
        let len_u32 = u32::try_from(bytes.len())
            .map_err(|_| "expected between 1 and 65536 function bytes".to_owned())?;
        let end = start
            .checked_add(len_u32)
            .ok_or("function range overflows RVA")?;
        if let Some(pe) = prev_end {
            if start < pe {
                return Err(
                    "function ranges must be sorted by start RVA and non-overlapping".into(),
                );
            }
        }
        prev_end = Some(end);
        if start == entry {
            entry_matched = true;
        }
        bounds.push((start, end, bytes));
    }
    if !entry_matched {
        return Err("entry RVA must match the start of one of the supplied ranges".into());
    }

    let mut pending = BTreeSet::from([entry]);
    let mut seen = BTreeSet::new();
    let mut steps = BTreeMap::<u32, Step>::new();
    // Process lower RVAs first to decode fallthrough before a forward
    // destination that might land inside the fallthrough instruction.
    while let Some(ip) = pending.pop_first() {
        if !seen.insert(ip) {
            continue;
        }
        let Some((chunk_start, chunk_end, chunk_bytes)) = range_for(&bounds, ip) else {
            continue;
        };
        if steps
            .range(..ip)
            .next_back()
            .is_some_and(|(_, s)| s.instruction.next_ip() > u64::from(ip))
        {
            continue;
        }
        let mut decoder = Decoder::with_ip(
            64,
            &chunk_bytes[(ip - chunk_start) as usize..],
            u64::from(ip),
            DecoderOptions::NONE,
        );
        let instruction = decoder.decode();
        if instruction.is_invalid() {
            continue;
        }
        let Ok(next_ip) = u32::try_from(instruction.next_ip()) else {
            continue;
        };
        if next_ip > chunk_end || steps.range(ip..next_ip).next().is_some() {
            continue;
        }
        let step = Step::new(instruction, &bounds);
        pending.extend(step.edges());
        steps.insert(ip, step);
    }

    // Partition only after finding back edges, which can split an earlier run.
    let mut leaders = BTreeSet::from([entry]);
    for step in steps.values().filter(|s| s.exit != Exit::Next) {
        leaders.extend(step.edges().filter(|ip| steps.contains_key(ip)));
    }
    let mut blocks = BTreeMap::new();
    for &leader in &leaders {
        let mut block = Block {
            instructions: Vec::new(),
            successors: Vec::new(),
            exit: Exit::Gap,
        };
        let mut ip = leader;
        while let Some(step) = steps.get(&ip) {
            block.instructions.push(step.instruction);
            if step.exit == Exit::Next {
                if let Some(next) = step.fallthrough {
                    if !leaders.contains(&next) {
                        ip = next;
                        continue;
                    }
                }
            }
            block
                .successors
                .extend(step.edges().filter(|r| steps.contains_key(r)));
            block.successors.dedup();
            block.exit = match step.exit {
                Exit::Next if block.successors.is_empty() => Exit::Gap,
                Exit::Branch
                    if step.taken.is_none()
                        || step.edges().any(|r| !steps.contains_key(&r))
                        || (step.instruction.flow_control() == FlowControl::ConditionalBranch
                            && step.fallthrough.is_none()) =>
                {
                    Exit::Unresolved
                }
                other => other,
            };
            break;
        }
        blocks.insert(leader, block);
    }
    Ok(Graph { entry, blocks })
}

/// Build a graph from a known entry and its complete, contiguous function bytes.
/// Each instruction start is decoded at most once. Branches into instruction
/// interiors are unresolved. The caller supplies the function's ownership.
///
/// # Errors
/// Rejects empty slices, functions over 64 KiB, and ranges whose exclusive
/// end cannot be represented as a 32-bit RVA.
pub fn build(start: u32, bytes: &[u8]) -> Result<Graph, String> {
    build_ranges(start, &[(start, bytes)])
}

/// Pre-indexed `.pdata` ranges grouped by primary function RVA in a single O(N) pass.
#[derive(Debug, Clone, Default)]
pub struct FunctionIndex {
    by_primary: HashMap<u32, Vec<RuntimeFunction>>,
}

impl FunctionIndex {
    /// Scans the image's exception directory once and groups valid executable
    /// `.pdata` fragments (`UNW_FLAG_CHAININFO` chains resolved via
    /// [`PeImage::primary_function_start`]) by primary function start RVA.
    #[must_use]
    pub fn from_image(image: &PeImage<'_>) -> Self {
        let mut by_primary: HashMap<u32, Vec<RuntimeFunction>> = HashMap::new();
        for index in 0..image.runtime_function_count() {
            let Some(rf) = image.runtime_function(index) else {
                continue;
            };
            if rf.begin >= rf.end {
                continue;
            }
            let in_exec_section = image
                .section_for(u64::from(rf.begin))
                .is_some_and(|sec| sec.is_executable() && sec.contains(u64::from(rf.end - 1)));
            if !in_exec_section {
                continue;
            }
            let Some(primary) = image.primary_function_start(rf) else {
                continue;
            };
            by_primary.entry(primary.0).or_default().push(rf);
        }
        for chunks in by_primary.values_mut() {
            chunks.sort_by_key(|rf| (rf.begin, rf.end, rf.unwind));
            chunks.dedup();
        }
        Self { by_primary }
    }

    /// Every primary function start, in address order.
    #[must_use]
    pub fn starts(&self) -> Vec<Rva> {
        let mut starts: Vec<Rva> = self.by_primary.keys().copied().map(Rva).collect();
        starts.sort_unstable();
        starts
    }

    /// Returns all sorted, deduplicated `.pdata` ranges belonging to `primary`.
    #[must_use]
    pub fn ranges(&self, primary: Rva) -> &[RuntimeFunction] {
        self.by_primary.get(&primary.0).map_or(&[], Vec::as_slice)
    }
}

fn from_image_with_ranges(
    image: &PeImage<'_>,
    ranges: &[RuntimeFunction],
    entry: Rva,
) -> Result<Graph, String> {
    if image.function_start(entry.0) != Some(entry) {
        return Err("expected a primary runtime function entry".into());
    }
    if !ranges.iter().any(|rf| rf.begin == entry.0) {
        return Err("function range is not contained in one code section".into());
    }

    let mut total_bytes: usize = 0;
    let mut slices: Vec<(u32, &[u8])> = Vec::with_capacity(ranges.len());
    for &rf in ranges {
        let len = usize::try_from(rf.end.saturating_sub(rf.begin))
            .map_err(|_| "expected between 1 and 65536 function bytes".to_owned())?;
        if len == 0 {
            return Err("expected between 1 and 65536 function bytes".into());
        }
        total_bytes = total_bytes
            .checked_add(len)
            .filter(|&total| total <= MAX_FUNCTION_BYTES)
            .ok_or_else(|| "expected between 1 and 65536 function bytes".to_owned())?;
        let bytes = image
            .read(Rva(rf.begin), len)
            .ok_or("unreadable function bytes")?;
        slices.push((rf.begin, bytes));
    }

    slices.sort_by_key(|&(start, _)| start);
    build_ranges(entry.0, &slices)
}

/// Decode a primary runtime function and all chained `.pdata` fragments using a
/// precomputed [`FunctionIndex`], failing closed (`None`) if any range is missing,
/// unreadable, inconsistent, or total bytes across chained chunks exceed
/// [`MAX_FUNCTION_BYTES`].
#[must_use]
pub fn from_image_indexed(image: &PeImage<'_>, index: &FunctionIndex, entry: Rva) -> Option<Graph> {
    from_image_with_ranges(image, index.ranges(entry), entry).ok()
}

/// Decode a primary runtime function and all chained `.pdata` fragments
/// (`UNW_FLAG_CHAININFO`) contained in executable code sections.
/// Leaf functions with no recorded range require separate evidence and are
/// deliberately excluded from this entry point.
///
/// # Errors
/// Rejects missing or inconsistent ownership, section crossings, unreadable
/// bytes, total chained byte lengths exceeding [`MAX_FUNCTION_BYTES`], and any
/// range rejected by [`build_ranges`].
pub fn from_image(image: &PeImage<'_>, entry: Rva) -> Result<Graph, String> {
    if image.function_start(entry.0) != Some(entry) {
        return Err("expected a primary runtime function entry".into());
    }
    let ranges = image.function_ranges(entry);
    from_image_with_ranges(image, &ranges, entry)
}
