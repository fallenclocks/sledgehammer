//! Developer-only Goal Catalogs (`sledgehammer.goals/1`), shared offline goal
//! operations (`goals_ops`), evidence attestation (`attest`), the Autopilot approval policy
//! (`policy`) and the model approvals it governs (`model_approval`), and portable
//! address-library export bundles (`export_bundle`).
//!
//! Never linked into a player/framework download (`ships = "developer"`).
//! Re-exported through `sledgehammer-discover` for backward-compatible callers.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod approvals;
pub mod attest;
pub mod export_bundle;
pub mod goals;
pub mod goals_ops;
pub mod live_watch;
pub mod model_approval;
pub mod policy;
pub mod skill;
pub mod sync;
