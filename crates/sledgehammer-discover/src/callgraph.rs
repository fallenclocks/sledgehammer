//! Who calls whom, and which globals each function touches.
//!
//! Context is what lets the naming stage label functions that reveal nothing on their
//! own: an unnamed function called only from a named one, or one that writes the same
//! global as a named one, is no longer a blank. [`CallGraph::build`] reads every
//! `call rel32` and every RIP-relative `mov`/`lea` into writable data in the code once.

use std::collections::{BTreeSet, HashMap};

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
}

/// Calls and global references, keyed by function start.
#[derive(Debug, Clone, Default)]
pub struct CallGraph {
    callees: HashMap<u32, BTreeSet<u32>>,
    callers: HashMap<u32, BTreeSet<u32>>,
    globals: HashMap<u32, BTreeSet<u32>>,
    users: HashMap<u32, BTreeSet<u32>>,
}

impl CallGraph {
    /// Reads every direct call and RIP-relative data reference in `image`.
    ///
    /// Callers and global users are known only for code inside a function with unwind
    /// data; a call from a leaf function without unwind data is skipped.
    #[must_use]
    pub fn build(image: &PeImage<'_>) -> Self {
        let mut g = Self::default();
        for (section, bytes) in image.code_sections() {
            let base = i64::from(section.virtual_address);
            let mut i = 0usize;
            while i + 5 <= bytes.len() {
                let insn = base + i as i64;
                if bytes[i] == 0xE8 {
                    let disp = i32::from_le_bytes([
                        bytes[i + 1],
                        bytes[i + 2],
                        bytes[i + 3],
                        bytes[i + 4],
                    ]);
                    if let Ok(target) = u32::try_from(insn + 5 + i64::from(disp)) {
                        if image.is_code(u64::from(target)) {
                            if let Some(from) = image.function_start(insn as u32) {
                                g.callees.entry(from.0).or_default().insert(target);
                                g.callers.entry(target).or_default().insert(from.0);
                                i += 5;
                                continue;
                            }
                        }
                    }
                }
                // REX.W mov r64,[rip+d] / mov [rip+d],r64 / lea r64,[rip+d], and the
                // 32-bit forms without REX.
                let (op_at, len) = if matches!(bytes[i], 0x48 | 0x4C) {
                    (i + 1, 7)
                } else {
                    (i, 6)
                };
                if op_at + 5 < bytes.len()
                    && matches!(bytes[op_at], 0x8B | 0x89 | 0x8D)
                    && bytes[op_at + 1] & 0xC7 == 0x05
                    && i + len <= bytes.len()
                {
                    let d = op_at + 2;
                    let disp =
                        i32::from_le_bytes([bytes[d], bytes[d + 1], bytes[d + 2], bytes[d + 3]]);
                    if let Ok(target) = u32::try_from(insn + len as i64 + i64::from(disp)) {
                        // Writable data only: mutable state. Constants and strings in
                        // read-only sections are not "globals".
                        let data = image.section_for(u64::from(target)).is_some_and(|s| {
                            !s.is_executable() && s.characteristics & SCN_MEM_WRITE != 0
                        });
                        if data {
                            if let Some(from) = image.function_start(insn as u32) {
                                g.globals.entry(from.0).or_default().insert(target);
                                g.users.entry(target).or_default().insert(from.0);
                            }
                        }
                    }
                    i += len;
                    continue;
                }
                i += 1;
            }
        }
        g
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
        }
    }

    /// Rebuilds a graph from [`CallGraph::to_edges`].
    #[must_use]
    pub fn from_edges(edges: &GraphEdges) -> Self {
        let mut g = Self::default();
        for &(from, to) in &edges.calls {
            g.callees.entry(from).or_default().insert(to);
            g.callers.entry(to).or_default().insert(from);
        }
        for &(from, global) in &edges.globals {
            g.globals.entry(from).or_default().insert(global);
            g.users.entry(global).or_default().insert(from);
        }
        g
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
