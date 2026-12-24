//! Developer-only cross-build matching, structural diffing, patch-day anchor
//! regeneration/repair, middleware library subtraction, and engine-pack verification.
//!
//! Never linked into a player/framework download (`ships = "developer"`).
//! Re-exported through `sledgehammer-discover` for backward-compatible callers.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod behaviour;
pub mod calibration;
pub mod carry;
mod confirm;
pub mod field_moves;
pub mod held_out;
pub mod library_match;
pub mod match_builds;
pub mod pack_verify;
pub mod patch;
pub mod regen;
pub mod registry_carry;
pub mod repair;
pub mod roads;
pub mod struct_diff;
pub mod use_pairs;
mod witness;

pub use patch::{
    drill, drill_table, patch, patch_with_structure_diff, triage_packets, Accept, ApplyPolicy,
    DrillGroup, DrillReport, DrillScore, PatchEntry, PatchOptions, PatchReport, PatchStatus,
    TriageCandidate, TriagePacket, MAX_TRIAGE_PACKETS, PATCH_REPORT_SCHEMA,
};
pub use regen::{regenerate, DiffEntry, DiffReport, DiffStatus, NewBuild};
pub use repair::{Candidate, Confidence, Repair, RepairContext, RepairOptions, Source};
