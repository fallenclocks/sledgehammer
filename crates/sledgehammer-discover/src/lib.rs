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
//! * [`registry_carry`] carries registries across two builds by key, or by handler when
//!   the keys rotate (a crossmap), with the build matcher as the second witness.
//! * [`library_match`] names a public library a game links in, from our own build of
//!   it: exact matches only, inside one contiguous block (`archive_matched`).
//! * [`evidence`] answers bounded, paged, read-only queries over a project revision
//!   for the CLI and the MCP server.
//! * [`audit`] checks a naming proposal against those facts without a model:
//!   cited IDs, selectors, field shapes and the Windows x64 argument registers.
//! * [`lifecycle`] picks the function that stands for an event the operating system
//!   saw (a save, a load) from call paths captured at that moment, and checks the
//!   choice on a fresh session.
//! * [`living`] works out what a running game's world is made of while nobody plays: the
//!   kinds of things, what each of their values does and who belongs to whom, and finds
//!   them again after a patch.
//! * [`watch_observation`] holds watchpoint observations: a recorded locator and a
//!   label whose evidence grade is kept apart from it.
//! * [`worker`] optionally asks a local loopback model to name every queued function
//!   from bounded packets, checkpointing each audited answer for review.
//! * [`trace`] joins stored registration sites and field accesses into routes
//!   and writes the observation query can follow, from explicit bindings.
//! * [`recordings`] imports existing self-test traces and in-game harvests without
//!   launching anything, checks each against the selected build and keeps every
//!   source separately countable.
//! * [`next_session`] recommends the smallest useful next session, or none, and
//!   launches nothing.
//! * [`toolchain`] manages opt-in developer-only external analysis tools (pinned
//!   Ghidra and Temurin JDK 25), verified strictly offline/via HTTPS SHA-256 before
//!   extraction.
//! * [`ghidra`] runs bounded Ghidra headless P-Code extraction (`-noanalysis` by
//!   default, zero C output) and caches validated results per project build.
//! * [`goals`] manages private per-project Goal Catalogs (`sledgehammer.goals/1`),
//!   framework wish/table imports, built-in Starter Goal Packs, and the 5-state lifecycle.
//! * [`goal_carry`] carries approved goals to a new build when two independent roads agree
//!   on where each went.
//! * [`live_registry`] reads registries as the game built them: descriptor objects in
//!   the running process, grouped by vtable, read as name and function or offset.
//! * [`shrt_writer`] writes the binary runtime table (`.shrt`) that
//!   `sledgehammer-scan` reads, packs a JSON runtime table into it and dumps one back
//!   to JSON for review.
//! * [`structure_v2`] defines the typed `sledgehammer.structure/2` hypothesis schema
//!   and indexed batch provider.
//! * [`frozen`] reports which functions change the numbers on the screen in a frozen copy
//!   of the running game, where `sledgehammer-emu` calls them all.
//! * [`saves`] reports which functions save the game and load it, found by letting them do it
//!   in such a copy.
//! * [`frozen_types`] reports the game's own list of types, found in such a copy: what the
//!   game calls the fields of its objects, and which members its script functions return.
//! * [`program_types`] reports the same list as far as the program file holds it, with no
//!   game running, and says how sure each part is.
//! * [`member_lists`] finds such a list in the data of a running game, without its code, so
//!   that scrambled code does not matter.
//! * [`engine_pack`] loads and checks engine packs (`sledgehammer.engine-pack/1`),
//!   runs their bounded recipes and identifies which pack applies to a game.
//! * [`run_directions`] loads and checks run directions
//!   (`sledgehammer.run-directions/1`): a game's screens, the input that moves between
//!   them and the actions a framework wants named, as data an AI session follows; it
//!   plans sessions and compiles them to play scripts.
//! * [`struct_diff`] compares two builds cleanly without mutating either single-build
//!   project, classifying correspondences across the five strict epistemic buckets.
//!
//! Everything reads images through `sledgehammer-scan`; nothing here runs game code
//! except as data, in the interpreter of `sledgehammer-emu`.
//! Keep private projects, reports, proposals and drill tables on the developer's
//! machine. Only aggregate counts are suitable for sharing.
//!
//! The `sledgehammer-discover` binary wraps these for quick runs against any EXE.
//!
//! [`AnchorTable`]: sledgehammer_scan::AnchorTable

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use sledgehammer_index::locator_review;

pub use sledgehammer_diff::{
    calibration, carry, held_out, library_match, match_builds, pack_verify, patch, regen,
    registry_carry, repair, roads, struct_diff,
};
pub use sledgehammer_goals::{
    approvals, attest, export_bundle, goals, goals_ops, live_watch, model_approval, policy, skill,
    sync,
};
pub use sledgehammer_index::{
    access, address_db, anchor_queue, api_anchors, audit, bindings, callgraph, catalog, cfg,
    contract, decode, dehash, discover, evidence, flow, fog, ghidra, il2cpp, initializers,
    inventory, leaf, live, live_registry, locator_synth, marked_save, memory_db, module_index,
    naming, object_graph, observations, pieces, project, recordings, reflection, reflection_live,
    reflection_scan, registered, run_directions, self_names, shrt_writer, static_vtables,
    structure, structure_v2, toolchain, trace, unreal, watch_observation, watch_promote,
};

/// Engine packs (`sledgehammer.engine-pack/1`) plus cross-build verification (`verify`).
pub mod engine_pack {
    pub use sledgehammer_diff::pack_verify as verify;
    pub use sledgehammer_index::engine_pack::*;
}

pub mod activity;
pub mod auto_bind;
pub mod comparison;
pub mod differential;
pub mod experiment;
pub mod explorer;
pub mod export;
pub mod first_look;
pub mod frozen;
pub mod frozen_types;
pub mod goal_carry;
pub mod goals_trace;
pub mod library;
pub mod lifecycle;
pub mod living;
pub mod marks;
pub mod member_lists;
pub mod narration_report;
pub mod narration_trials;
pub mod next_session;
pub mod offline;
pub mod package;
pub mod play;
pub mod program_types;
pub mod propagate;
pub mod readers;
pub mod saves;
pub mod snapshot;
pub mod worker;

pub use sledgehammer_diff::{
    drill, drill_table, patch_with_structure_diff, regenerate, triage_packets, Accept, ApplyPolicy,
    Candidate, Confidence, DiffEntry, DiffReport, DiffStatus, DrillGroup, DrillReport, DrillScore,
    NewBuild, PatchEntry, PatchOptions, PatchReport, PatchStatus, Repair, RepairContext,
    RepairOptions, Source, TriageCandidate, TriagePacket, MAX_TRIAGE_PACKETS, PATCH_REPORT_SCHEMA,
};
