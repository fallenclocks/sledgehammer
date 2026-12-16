//! Sledgehammer runtime: build identity, PE import scan, staged boot and verified O(1)
//! runtime sessions.
//!
//! * [`build_id`]: SHA-256, file version and Steam build of the game EXE, cached between
//!   launches.
//! * [`pe_imports`]: the EXE's static import table, to see which proxy DLLs and other
//!   loaders it pulls in.
//! * [`boot`]: Stage 0 at bootstrap and Stage 1 at the first `Present`, with the
//!   single-player safety gate at both, for frameworks that link Sledgehammer.
//! * [`exe_filter`]: which executables a framework boots in.
//! * [`session`]: unified [`RuntimeSession`] boot orchestrator over a stripped
//!   [`sledgehammer_scan::RuntimeTable`].
//!
//! A framework links this crate into its own core DLL. Its bootstrap export (the proxy
//! config's `bootstrap_symbol`) calls [`StagedBoot::stage0`]; its `Present` callback calls
//! [`StagedBoot::on_present`].

#![deny(missing_docs)]

pub mod boot;
pub mod build_id;
pub mod exe_filter;
pub mod pe_imports;
pub mod session;

pub use boot::{
    BootError, BootEvent, BootOptions, BootStage, Framework, GateCheck, GateProbe, Stage0Context,
    Stage1Trigger, StagedBoot, DEFAULT_STAGE1_FALLBACK, STAGE1_FALLBACK_STACK_SIZE,
};
pub use build_id::{
    gating_build_string, probe_build_identity, probe_current_process, BuildIdentity, GameBuild,
};
pub use exe_filter::{ExeFilter, ExeRefusal, BUILTIN_DENIED_EXES};
pub use pe_imports::{
    parse_pe64_imports_from_file_bytes, parse_pe64_imports_from_mapped_image, read_exe_imports,
    PeImportEntry, PeImportSlot, PeImportTable,
};
#[cfg(windows)]
pub use session::PATCH_LEDGER_SNAPSHOT_SLOT;
pub use session::{RuntimeSession, RuntimeSessionError};
pub use sledgehammer_gate::{GateProfile, OnlineState, Verdict};
