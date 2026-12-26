//! Developer-only single-build indexing, harvesting, project store, evidence,
//! reflection, object graph, and engine-pack runtime for Sledgehammer.
//!
//! Never linked into a player/framework download (`ships = "developer"`).
//! Re-exported through `sledgehammer-discover` for backward-compatible callers.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod access;
pub mod address_db;
pub mod anchor_queue;
pub mod api_anchors;
pub mod audit;
pub mod bindings;
pub mod callgraph;
pub mod catalog;
pub mod cfg;
pub mod classes;
pub mod contract;
pub mod decode;
pub mod dehash;
pub mod discover;
pub mod engine_pack;
pub mod evidence;
pub mod flow;
pub mod fog;
pub mod ghidra;
pub mod il2cpp;
pub mod initializers;
pub mod inventory;
pub mod leaf;
pub mod live;
pub mod live_registry;
#[doc(hidden)]
pub mod locator_review;
pub mod locator_synth;
pub mod marked_save;
pub mod memory_db;
pub mod module_index;
pub mod naming;
pub mod object_graph;
pub mod observations;
pub mod pieces;
pub mod project;
pub mod recordings;
pub mod reflection;
pub mod reflection_live;
pub mod reflection_scan;
pub mod registered;
pub mod run_directions;
pub mod self_names;
pub mod shrt_writer;
pub mod static_vtables;
pub mod structure;
pub mod structure_v2;
pub mod toolchain;
pub mod trace;
pub mod type_list;
pub mod type_names;
pub mod unreal;
mod values;
pub mod watch_observation;
pub mod watch_promote;
