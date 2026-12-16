//! Who calls whom, and which globals each function touches.
//!
//! Context is what lets the naming stage label functions that reveal nothing on their
//! own: an unnamed function called only from a named one, or one that writes the same
//! global as a named one, is no longer a blank. [`CallGraph::build`] decodes the code
//! once and records every direct call, every tail call, and every RIP-relative
//! reference to writable data, noting which of those write it.

use std::collections::{BTreeSet, HashMap};

use iced_x86::{FlowControl, InstructionInfoFactory, Mnemonic, OpAccess, OpKind};
use serde::{Deserialize, Serialize};
use sledgehammer_scan::pe::PeImage;
use sledgehammer_scan::rva::Rva;

/// `IMAGE_SCN_MEM_WRITE`.
const SCN_MEM_WRITE: u32 = 0x8000_0000;

/// A [`CallGraph`] as plain edge lists, for saving it to a file (see
/// [`crate::live::Harvest`]).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphEdges {
    /// `(caller, callee)` function starts.
    pub calls: Vec<(u32, u32)>,
    /// `(function, global)`: the function reads, writes or takes the address of the
    /// writable data address.
    pub globals: Vec<(u32, u32)>,
    /// `(function, global)`: the subset of `globals` the function writes. Empty in files
    /// written before it was recorded.
    #[serde(default)]
    pub global_writes: Vec<(u32, u32)>,
}

/// Calls and global references, keyed by function start.
#[derive(Debug, Clone, Default)]
pub struct CallGraph {
    callees: HashMap<u32, BTreeSet<u32>>,
    callers: HashMap<u32, BTreeSet<u32>>,
    globals: HashMap<u32, BTreeSet<u32>>,
    users: HashMap<u32, BTreeSet<u32>>,
    /// The subset of `globals` the function writes.
    writes: HashMap<u32, BTreeSet<u32>>,
    /// Code that functions with unwind data point at without calling it: the target
    /// of a `lea`, or of a jump that leaves the function for code no unwind range
    /// covers. Candidates for [`crate::leaf`]. Not saved by [`CallGraph::to_edges`].
    code_refs: BTreeSet<u32>,
}

impl CallGraph {
    /// Reads every direct call, tail call (`jmp` to another function's start) and
    /// RIP-relative reference to writable data in `image`, decoding each function from
    /// its start (see [`crate::decode::walk`]).
    ///
    /// Callers and global users are known only for code inside a function with unwind
    /// data; a call from a leaf function without unwind data is skipped.
    #[must_use]
    pub fn build(image: &PeImage<'_>) -> Self {
        let mut g = Self::default();
        let mut info = InstructionInfoFactory::new();
        crate::decode::walk(image, |insn, owner| {
            let Some(from) = owner else { return };
            let flow = insn.flow_control();
            if matches!(flow, FlowControl::Call | FlowControl::UnconditionalBranch)
                && insn.op0_kind() == OpKind::NearBranch64
            {
                let Ok(target) = u32::try_from(insn.near_branch_target()) else {
                    return;
                };
                let call = flow == FlowControl::Call && image.is_code(u64::from(target));
                // A jmp is a tail call when it lands on the start of another function.
                let tail = flow == FlowControl::UnconditionalBranch
                    && target != from.0
                    && image.function_start(target) == Some(Rva(target))
                    && image.function_start(target) != image.function_start(insn.ip() as u32);
                if call || tail {
                    g.callees.entry(from.0).or_default().insert(target);
                    g.callers.entry(target).or_default().insert(from.0);
                }
                // A jump to code that no unwind range covers leaves this function
                // for one without unwind data.
                if flow == FlowControl::UnconditionalBranch
                    && image.is_code(u64::from(target))
                    && image.runtime_function_for(target).is_none()
                {
                    g.code_refs.insert(target);
                }
                return;
            }
            if !insn.is_ip_rel_memory_operand() {
                return;
            }
            let Ok(target) = u32::try_from(insn.ip_rel_memory_address()) else {
                return;
            };
            if insn.mnemonic() == Mnemonic::Lea && image.is_code(u64::from(target)) {
                g.code_refs.insert(target);
                return;
            }
            // Writable data only: mutable state. Constants and strings in read-only
            // sections are not "globals".
            let data = image
                .section_for(u64::from(target))
                .is_some_and(|s| !s.is_executable() && s.characteristics & SCN_MEM_WRITE != 0);
            if !data {
                return;
            }
            g.globals.entry(from.0).or_default().insert(target);
            g.users.entry(target).or_default().insert(from.0);
            if insn.mnemonic() == Mnemonic::Lea {
                return;
            }
            let writes = info.info(insn).used_memory().iter().any(|m| {
                matches!(
                    m.access(),
                    OpAccess::Write
                        | OpAccess::CondWrite
                        | OpAccess::ReadWrite
                        | OpAccess::ReadCondWrite
                )
            });
            if writes {
                g.writes.entry(from.0).or_default().insert(target);
            }
        });
        g
    }

    /// Code that functions with unwind data take the address of (`lea`) or jump to
    /// outside any unwind range, sorted. Empty for a graph read back from edges.
    #[must_use]
    pub fn code_references(&self) -> &BTreeSet<u32> {
        &self.code_refs
    }

    /// The graph as edge lists, sorted.
    #[must_use]
    pub fn to_edges(&self) -> GraphEdges {
        let flat = |m: &HashMap<u32, BTreeSet<u32>>| {
            let mut v: Vec<(u32, u32)> = m
                .iter()
                .flat_map(|(k, s)| s.iter().map(move |x| (*k, *x)))
                .collect();
            v.sort_unstable();
            v
        };
        GraphEdges {
            calls: flat(&self.callees),
            globals: flat(&self.globals),
            global_writes: flat(&self.writes),
        }
    }

    /// Rebuilds a graph from [`CallGraph::to_edges`].
    #[must_use]
    pub fn from_edges(edges: &GraphEdges) -> Self {
        let mut g = Self::default();
        g.extend_edges(edges);
        g
    }

    /// Internal cross-crate helper: merge a [`GraphEdges`] set into this call graph.
    #[doc(hidden)]
    pub fn extend_edges(&mut self, edges: &GraphEdges) {
        let g = self;
        for &(from, to) in &edges.calls {
            g.callees.entry(from).or_default().insert(to);
            g.callers.entry(to).or_default().insert(from);
        }
        for &(from, global) in &edges.globals {
            g.globals.entry(from).or_default().insert(global);
            g.users.entry(global).or_default().insert(from);
        }
        for &(from, global) in &edges.global_writes {
            g.writes.entry(from).or_default().insert(global);
        }
    }

    /// Sample direct transfers in both directions without copying an entire hub.
    #[doc(hidden)]
    pub fn adjacent(&self, rva: u32, incoming: bool) -> impl Iterator<Item = u32> + '_ {
        let map = if incoming {
            &self.callers
        } else {
            &self.callees
        };
        map.get(&rva).into_iter().flatten().copied()
    }

    /// Functions `function` calls directly.
    #[must_use]
    pub fn callees(&self, function: Rva) -> Vec<Rva> {
        Self::get(&self.callees, function)
    }

    /// Functions that call `function` directly.
    #[must_use]
    pub fn callers(&self, function: Rva) -> Vec<Rva> {
        Self::get(&self.callers, function)
    }

    /// Writable data addresses `function` reads, writes or takes the address of.
    #[must_use]
    pub fn globals(&self, function: Rva) -> Vec<Rva> {
        Self::get(&self.globals, function)
    }

    /// Functions that touch the data address `global`.
    #[must_use]
    pub fn users(&self, global: Rva) -> Vec<Rva> {
        Self::get(&self.users, global)
    }

    /// `true` when `function` writes `global` (not only reads it or takes its address).
    #[must_use]
    pub fn writes(&self, function: Rva, global: Rva) -> bool {
        self.writes
            .get(&function.0)
            .is_some_and(|s| s.contains(&global.0))
    }

    /// Every function that calls or is called by something, in RVA order.
    #[must_use]
    pub fn functions(&self) -> Vec<Rva> {
        let all: BTreeSet<u32> = self
            .callees
            .keys()
            .chain(self.callers.keys())
            .chain(self.globals.keys())
            .copied()
            .collect();
        all.into_iter().map(Rva).collect()
    }

    /// Number of distinct call edges.
    #[must_use]
    pub fn call_edges(&self) -> usize {
        self.callees.values().map(BTreeSet::len).sum()
    }

    fn get(map: &HashMap<u32, BTreeSet<u32>>, key: Rva) -> Vec<Rva> {
        map.get(&key.0)
            .map(|s| s.iter().copied().map(Rva).collect())
            .unwrap_or_default()
    }
}
