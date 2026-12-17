//! Static analysis fog list (`sledgehammer.fog/1`, Appendix B.6, work order `S-09`).
//!
//! Records every place where offline static analysis must stop without guessing:
//!
//! * [`FogEntry::ComputedTransfer`]: an indirect/computed jump (`jmp reg`, `jmp [mem]` outside
//!   the IAT) — never emulated, decoded, or patched; cleared by an `entry_observation` at the
//!   destination or enclosing boundary.
//! * [`FogEntry::IndirectUnresolved`]: an indirect call (`call reg`, `call [mem]` outside the
//!   IAT) whose receiver type is not yet known — cleared by a `typed_receiver`.
//! * [`FogEntry::UndecodableRange`]: a contiguous byte range inside a function that fails to
//!   decode — cleared by `none` (left untouched under clean-room rules).
//! * [`FogEntry::UnwindlessFunction`]: a code target lacking `.pdata` unwind data that could
//!   not be safely recovered as a leaf function.
//!
//! Together with [`FogCoverage`], this feeds `next_session::recommend_with_fog` so live
//! sessions target exactly what static analysis could not reach.

use std::collections::{BTreeSet, VecDeque};

use serde::{Deserialize, Serialize};
use sledgehammer_scan::pe::PeImage;
use sledgehammer_scan::rva::Rva;

use crate::callgraph::CallGraph;

/// Schema identifier for serialized fog reports (Appendix B.6).
pub const FOG_SCHEMA: &str = "sledgehammer.fog/1";

/// Maximum fog entries retained in one report.
pub const MAX_FOG_ENTRIES: usize = 50_000;

/// What kind of observation would let analysis continue past a fog entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FogClearance {
    /// Observing an ordinary function's entry live (trace or breakpoint outside protected code).
    EntryObservation,
    /// Learning the concrete receiver class/type of an indirect or virtual call.
    TypedReceiver,
    /// Nothing this project will do (e.g. protected or undecodable bytes).
    None,
}

impl FogClearance {
    /// Lowercase machine label used in reports and recommendations.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EntryObservation => "entry_observation",
            Self::TypedReceiver => "typed_receiver",
            Self::None => "none",
        }
    }
}

/// One place where static analysis stopped (`sledgehammer.fog/1`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FogEntry {
    /// Indirect or computed jump whose target is not statically determined.
    ComputedTransfer {
        /// RVA of the indirect jump instruction.
        site_rva: u32,
        /// Start RVA of the enclosing function.
        function_rva: u32,
        /// Observation kind that can clear this stop.
        cleared_by: FogClearance,
    },
    /// Indirect call whose target set has not been resolved.
    IndirectUnresolved {
        /// RVA of the indirect call instruction.
        site_rva: u32,
        /// Start RVA of the enclosing function.
        function_rva: u32,
        /// Observation kind that can clear this stop.
        cleared_by: FogClearance,
    },
    /// Byte range inside a function that failed to decode.
    UndecodableRange {
        /// First undecodable byte RVA.
        start_rva: u32,
        /// One past the last undecodable byte RVA.
        end_rva: u32,
        /// Always [`FogClearance::None`].
        cleared_by: FogClearance,
    },
    /// Code target outside `.pdata` unwind tables that was not recovered statically.
    UnwindlessFunction {
        /// Candidate function start RVA.
        function_rva: u32,
        /// Observation kind that can clear this stop.
        cleared_by: FogClearance,
    },
}

impl FogEntry {
    /// Enclosing or primary function RVA for this fog entry, if any.
    #[must_use]
    pub const fn function_rva(&self) -> Option<u32> {
        match *self {
            Self::ComputedTransfer { function_rva, .. }
            | Self::IndirectUnresolved { function_rva, .. }
            | Self::UnwindlessFunction { function_rva, .. } => Some(function_rva),
            Self::UndecodableRange { .. } => None,
        }
    }

    /// Site RVA for this fog entry.
    #[must_use]
    pub const fn site_rva(&self) -> u32 {
        match *self {
            Self::ComputedTransfer { site_rva, .. } | Self::IndirectUnresolved { site_rva, .. } => {
                site_rva
            }
            Self::UndecodableRange { start_rva, .. } => start_rva,
            Self::UnwindlessFunction { function_rva, .. } => function_rva,
        }
    }

    /// Clearance action required to see past this entry.
    #[must_use]
    pub const fn cleared_by(&self) -> FogClearance {
        match *self {
            Self::ComputedTransfer { cleared_by, .. }
            | Self::IndirectUnresolved { cleared_by, .. }
            | Self::UndecodableRange { cleared_by, .. }
            | Self::UnwindlessFunction { cleared_by, .. } => cleared_by,
        }
    }

    /// Plain-English one-line description for recommendations and CLI output.
    #[must_use]
    pub fn describe(&self) -> String {
        match *self {
            Self::ComputedTransfer {
                site_rva,
                function_rva,
                cleared_by,
            } => format!(
                "computed_transfer at 0x{site_rva:X} in fn 0x{function_rva:X} (cleared by {})",
                cleared_by.as_str()
            ),
            Self::IndirectUnresolved {
                site_rva,
                function_rva,
                cleared_by,
            } => format!(
                "indirect_unresolved at 0x{site_rva:X} in fn 0x{function_rva:X} (cleared by {})",
                cleared_by.as_str()
            ),
            Self::UndecodableRange {
                start_rva,
                end_rva,
                cleared_by,
            } => format!(
                "undecodable_range 0x{start_rva:X}..0x{end_rva:X} (cleared by {})",
                cleared_by.as_str()
            ),
            Self::UnwindlessFunction {
                function_rva,
                cleared_by,
            } => format!(
                "unwindless_function 0x{function_rva:X} (cleared by {})",
                cleared_by.as_str()
            ),
        }
    }
}

/// Reachability and fog coverage summary inside [`FogReport`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FogCoverage {
    /// Total indexed functions in the executable.
    pub functions: usize,
    /// Functions reachable from the supplied seeds via direct call edges.
    pub reached_from_seeds: usize,
    /// Distinct functions containing at least one unresolved fog stop (or reachable functions
    /// halted by fog when seeds are provided).
    pub behind_fog: usize,
}

/// Complete offline fog list (`sledgehammer.fog/1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FogReport {
    /// Always [`FOG_SCHEMA`].
    pub schema: String,
    /// Lowercase hex SHA-256 of the analysed executable.
    pub exe_sha256: String,
    /// Aggregate reachability and fog counts.
    pub coverage: FogCoverage,
    /// Deterministic sorted list of static analysis stop sites.
    pub entries: Vec<FogEntry>,
}

impl FogReport {
    /// One-line shareable coverage summary for Day-1 measurement and `next_session`.
    #[must_use]
    pub fn coverage_line(&self) -> String {
        format!(
            "coverage: {} functions, {} reached from seeds, {} behind fog ({} fog entries)",
            self.coverage.functions,
            self.coverage.reached_from_seeds,
            self.coverage.behind_fog,
            self.entries.len()
        )
    }

    /// Returns the first actionable fog entry (`cleared_by != FogClearance::None`), preferring
    /// computed transfers and unresolved indirect calls over unwindless functions.
    #[must_use]
    pub fn first_actionable(&self) -> Option<&FogEntry> {
        self.entries
            .iter()
            .find(|e| matches!(e, FogEntry::ComputedTransfer { .. }))
            .or_else(|| {
                self.entries
                    .iter()
                    .find(|e| matches!(e, FogEntry::IndirectUnresolved { .. }))
            })
            .or_else(|| {
                self.entries
                    .iter()
                    .find(|e| e.cleared_by() != FogClearance::None)
            })
    }
}

/// Collects a [`FogReport`] from `image`, its [`CallGraph`], optional `seeds` (function RVAs
/// used to compute `reached_from_seeds`), and `resolved_indirect_sites` (instruction RVAs
/// whose indirect calls were statically resolved by typed virtual call propagation).
#[must_use]
pub fn collect_fog(
    image: &PeImage<'_>,
    exe_sha256: &str,
    call_graph: &CallGraph,
    seeds: &[u32],
    resolved_indirect_sites: &BTreeSet<u32>,
) -> FogReport {
    let mut entries = Vec::new();
    let mut fog_functions = BTreeSet::<u32>::new();

    for &site in call_graph.computed_transfers() {
        fog_functions.insert(site.function_rva);
        entries.push(FogEntry::ComputedTransfer {
            site_rva: site.site_rva,
            function_rva: site.function_rva,
            cleared_by: FogClearance::EntryObservation,
        });
    }

    for &site in call_graph.indirect_calls() {
        if resolved_indirect_sites.contains(&site.site_rva) {
            continue;
        }
        fog_functions.insert(site.function_rva);
        entries.push(FogEntry::IndirectUnresolved {
            site_rva: site.site_rva,
            function_rva: site.function_rva,
            cleared_by: FogClearance::TypedReceiver,
        });
    }

    for &(start_rva, end_rva) in call_graph.undecodable_ranges() {
        entries.push(FogEntry::UndecodableRange {
            start_rva,
            end_rva,
            cleared_by: FogClearance::None,
        });
    }

    entries.sort();
    entries.dedup();
    entries.truncate(MAX_FOG_ENTRIES);

    // Count unique primary functions in `.pdata` union call-graph functions.
    let mut all_funcs: BTreeSet<u32> = (0..image.runtime_function_count())
        .filter_map(|i| image.runtime_function(i))
        .filter_map(|rf| image.function_start(rf.begin).map(|r| r.0))
        .collect();
    for f in call_graph.functions() {
        all_funcs.insert(f.0);
    }

    // BFS reachability from seeds over direct call edges.
    let mut reached = BTreeSet::<u32>::new();
    let mut queue = VecDeque::<u32>::new();
    for &seed in seeds {
        let canon = call_graph.resolve_alias(Rva(seed)).0;
        if canon != 0 && reached.insert(canon) {
            queue.push_back(canon);
        }
    }
    while let Some(cur) = queue.pop_front() {
        for callee in call_graph.callees(Rva(cur)) {
            if reached.insert(callee.0) {
                queue.push_back(callee.0);
            }
        }
    }

    let behind_fog = if seeds.is_empty() {
        fog_functions.len()
    } else {
        reached.intersection(&fog_functions).count()
    };

    FogReport {
        schema: FOG_SCHEMA.to_owned(),
        exe_sha256: exe_sha256.to_ascii_lowercase(),
        coverage: FogCoverage {
            functions: all_funcs.len(),
            reached_from_seeds: reached.len(),
            behind_fog,
        },
        entries,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sledgehammer_scan::testing::{section_rva, PeBuilder, SCN_CODE, SCN_RDATA};

    /// Builds a tiny PE64 image with:
    /// - caller at 0x1000 calling thunk at 0x1020
    /// - thunk at 0x1020 doing a single direct `jmp 0x1040`
    /// - target at 0x1040 (`mov eax, 42; ret`)
    /// - computed dispatcher at 0x1060 (`jmp rax`) and indirect caller at 0x1080 (`call rcx; ret`)
    #[test]
    fn collapses_single_jump_thunk_and_records_computed_and_indirect_fog() {
        let text = section_rva(0);
        let pdata_rva = section_rva(1);
        let mut code = vec![0xCCu8; 0x100];

        // 0x1000: call 0x1020 (rel32 = 0x1020 - 0x1005 = 0x1B); ret
        code[0x00] = 0xE8;
        code[0x01..0x05].copy_from_slice(&0x1Bi32.to_le_bytes());
        code[0x05] = 0xC3;

        // 0x1020: jmp 0x1040 (rel32 = 0x1040 - 0x1025 = 0x1B) — pure single-jump thunk
        code[0x20] = 0xE9;
        code[0x21..0x25].copy_from_slice(&0x1Bi32.to_le_bytes());

        // 0x1040: mov eax, 42; ret
        code[0x40..0x46].copy_from_slice(&[0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3]);

        // 0x1060: jmp rax (FF E0) — computed transfer
        code[0x60..0x62].copy_from_slice(&[0xFF, 0xE0]);

        // 0x1080: call rcx (FF D1); ret (C3) — unresolved indirect call
        code[0x80..0x83].copy_from_slice(&[0xFF, 0xD1, 0xC3]);

        let mut pdata = Vec::new();
        let unwind_rva = pdata_rva + 5 * 12;
        for (start, end) in [
            (text, text + 0x06),
            (text + 0x20, text + 0x25),
            (text + 0x40, text + 0x46),
            (text + 0x60, text + 0x62),
            (text + 0x80, text + 0x83),
        ] {
            pdata.extend_from_slice(&start.to_le_bytes());
            pdata.extend_from_slice(&end.to_le_bytes());
            pdata.extend_from_slice(&unwind_rva.to_le_bytes());
        }
        let pdata_len = pdata.len() as u32;
        // Minimal valid UNWIND_INFO header (version = 1, flags = 0, prolog = 0, codes = 0).
        pdata.extend_from_slice(&[1, 0, 0, 0]);

        let bytes = PeBuilder::new()
            .section(".text", SCN_CODE, code)
            .section(".pdata", SCN_RDATA, pdata)
            .data_directory(3, pdata_rva, pdata_len)
            .build_file();
        let img = PeImage::from_file_bytes(&bytes).unwrap();
        let cg = CallGraph::build(&img);

        // Thunk collapsed: caller directly calls 0x1040, and 0x1020 aliases 0x1040.
        assert_eq!(cg.thunk_aliases().get(&(text + 0x20)), Some(&(text + 0x40)));
        assert_eq!(cg.callees(Rva(text)), vec![Rva(text + 0x40)]);
        assert_eq!(cg.callers(Rva(text + 0x40)), vec![Rva(text)]);

        // Computed jump and indirect call recorded with no target assigned.
        let report = collect_fog(
            &img,
            &"aa".repeat(32),
            &cg,
            &[text, text + 0x60, text + 0x80],
            &BTreeSet::new(),
        );
        assert_eq!(report.schema, FOG_SCHEMA);
        assert_eq!(report.coverage.reached_from_seeds, 4); // 0x1000, 0x1040, 0x1060, 0x1080
        assert_eq!(report.coverage.behind_fog, 2); // 0x1060 and 0x1080
        assert!(report.entries.contains(&FogEntry::ComputedTransfer {
            site_rva: text + 0x60,
            function_rva: text + 0x60,
            cleared_by: FogClearance::EntryObservation,
        }));
        assert!(report.entries.contains(&FogEntry::IndirectUnresolved {
            site_rva: text + 0x80,
            function_rva: text + 0x80,
            cleared_by: FogClearance::TypedReceiver,
        }));
        assert!(report.first_actionable().is_some());
    }
}
