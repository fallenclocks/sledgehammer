//! Reachable control flow inside one caller-validated x64 function range.
//!
//! Unlike the catalog's coverage walk, this traversal enters bytes only through
//! an established local edge. A missing edge is not evidence that a path exits.

use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction, OpKind};
use std::collections::{BTreeMap, BTreeSet};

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

impl Step {
    fn new(instruction: Instruction, start: u32, end: u32) -> Self {
        let flow = instruction.flow_control();
        let direct = (instruction.op0_kind() == OpKind::NearBranch64)
            .then(|| u32::try_from(instruction.near_branch_target()).ok())
            .flatten();
        let local = direct.filter(|target| (start..end).contains(target));
        let next = instruction.next_ip() as u32;
        let fallthrough = (next < end).then_some(next);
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

/// Build a graph from a known entry and its complete, contiguous function bytes.
/// Each instruction start is decoded at most once. Branches into instruction
/// interiors are unresolved. The caller supplies the function's ownership.
///
/// # Errors
/// Rejects empty slices, functions over 64 KiB, and ranges whose exclusive
/// end cannot be represented as a 32-bit RVA.
pub fn build(start: u32, bytes: &[u8]) -> Result<Graph, String> {
    if bytes.is_empty() || bytes.len() > 64 * 1024 {
        return Err("expected between 1 and 65536 function bytes".into());
    }
    let end = start
        .checked_add(bytes.len() as u32)
        .ok_or("function range overflows RVA")?;
    let mut pending = BTreeSet::from([start]);
    let mut seen = BTreeSet::new();
    let mut steps = BTreeMap::<u32, Step>::new();
    // Process lower RVAs first to decode fallthrough before a forward
    // destination that might land inside the fallthrough instruction.
    while let Some(ip) = pending.pop_first() {
        if !seen.insert(ip) {
            continue;
        }
        if steps
            .range(..ip)
            .next_back()
            .is_some_and(|(_, s)| s.instruction.next_ip() > u64::from(ip))
        {
            continue;
        }
        let mut decoder = Decoder::with_ip(
            64,
            &bytes[(ip - start) as usize..],
            u64::from(ip),
            DecoderOptions::NONE,
        );
        let instruction = decoder.decode();
        if instruction.is_invalid()
            || steps
                .range(ip..instruction.next_ip() as u32)
                .next()
                .is_some()
        {
            continue;
        }
        let step = Step::new(instruction, start, end);
        pending.extend(step.edges());
        steps.insert(ip, step);
    }

    // Partition only after finding back edges, which can split an earlier run.
    let mut leaders = BTreeSet::from([start]);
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
    Ok(Graph {
        entry: start,
        blocks,
    })
}

/// Decode a primary runtime function wholly contained in one code section.
/// Leaf functions with no recorded range require separate evidence and are
/// deliberately excluded from this entry point.
///
/// # Errors
/// Rejects missing or inconsistent ownership, section crossings, unreadable
/// bytes and any range rejected by [`build`].
pub fn from_image(
    image: &sledgehammer_scan::PeImage<'_>,
    entry: sledgehammer_scan::Rva,
) -> Result<Graph, String> {
    let range = image
        .runtime_function_for(entry.0)
        .filter(|r| {
            r.begin == entry.0 && r.end > r.begin && image.function_start(entry.0) == Some(entry)
        })
        .ok_or("expected a primary runtime function entry")?;
    image
        .section_for(u64::from(entry.0))
        .filter(|section| section.is_executable() && section.contains(u64::from(range.end - 1)))
        .ok_or("function range is not contained in one code section")?;
    let bytes = image
        .read(entry, (range.end - range.begin) as usize)
        .ok_or("unreadable function bytes")?;
    build(entry.0, bytes)
}
