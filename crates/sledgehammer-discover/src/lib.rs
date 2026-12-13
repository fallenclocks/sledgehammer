//! Discovery and patch-day tooling for any game. Developer-only: never linked into a
//! framework download.
//!
//! * [`catalog`] harvests everything an image reveals without a hand-written list:
//!   RTTI classes, code-referenced strings and name/function registries. It is the
//!   first stage of the discovery pipeline.
//! * [`callgraph`] and [`naming`] give every function context (callers, callees,
//!   globals) and a name graded by its evidence: rules first, then AI, then the game.
//! * [`bindings`] turns graded names into an [`AnchorTable`] with checked signatures
//!   and generates typed Rust bindings for a framework: the last pipeline stage.
//! * [`live`] harvests an image as mapped in a running game, for EXEs whose code is
//!   protected on disk, and saves only what the harvest derives.
//! * [`discover`] finds candidate functions in a game EXE (strings and the code that
//!   references them, vtable slots, field reads) and proposes signatures that resolve
//!   back to them. [`discover::self_check`] proves the pipeline on a game before anyone
//!   needs it.
//! * [`regen`] rescans every anchor of an [`AnchorTable`] against a new build and diffs
//!   it against the last known build.
//! * [`repair`] finds broken anchors again by comparing the old and new builds: pieces
//!   of the old function body, the strings it used, and the shift of its neighbours.
//! * [`patch`](mod@patch) runs patch day end to end (regenerate, check, repair, apply) and writes a
//!   report that holds names, RVAs and scores only. [`patch::drill`] rehearses repair on
//!   two real builds of any game with no table at all.
//! * [`evidence`] answers bounded, paged, read-only queries over a project revision
//!   for the CLI and the MCP server.
//! * [`audit`] checks a naming proposal against those facts without a model:
//!   cited IDs, selectors, field shapes and the Windows x64 argument registers.
//! * [`worker`] optionally asks a local loopback model to name every queued function
//!   from bounded packets, checkpointing each audited answer for review.
//! * [`trace`] joins stored registration sites and field accesses into routes
//!   and writes the observation query can follow, from explicit bindings.
//! * [`recordings`] imports existing self-test traces and in-game harvests without
//!   launching anything, checks each against the selected build and keeps every
//!   source separately countable.
//! * [`next_session`] recommends the smallest useful next session, or none, and
//!   launches nothing.
//!
//! Everything reads images through `sledgehammer-scan`; nothing here runs game code.
//! Keep private projects, reports, proposals and drill tables on the developer's
//! machine. Only aggregate counts are suitable for sharing.
//!
//! The `sledgehammer-discover` binary wraps these for quick runs against any EXE.
//!
//! [`AnchorTable`]: sledgehammer_scan::AnchorTable

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod access;
pub mod audit;
pub mod bindings;
pub mod callgraph;
pub mod catalog;
pub mod cfg;
pub mod comparison;
pub mod contract;
pub mod decode;
pub mod dehash;
pub mod differential;
pub mod discover;
pub mod evidence;
pub mod experiment;
pub mod explorer;
pub mod export;
pub mod flow;
pub mod inventory;
pub mod live;
mod locator_review;
pub mod module_index;
pub mod naming;
pub mod next_session;
pub mod observations;
pub mod patch;
pub mod project;
pub mod readers;
pub mod recordings;
pub mod regen;
pub mod repair;
pub mod structure;
pub mod trace;
pub mod worker;

pub use patch::{
    drill, drill_table, patch, Accept, ApplyPolicy, DrillReport, DrillScore, PatchEntry,
    PatchOptions, PatchReport, PatchStatus, PATCH_REPORT_SCHEMA,
};
pub use regen::{regenerate, DiffEntry, DiffReport, DiffStatus, NewBuild};
pub use repair::{Candidate, Confidence, Repair, RepairContext, RepairOptions};
