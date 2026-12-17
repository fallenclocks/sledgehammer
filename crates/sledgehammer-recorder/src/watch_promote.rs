//! Watchpoint-to-`FieldInsn` promotion (re-exported from `sledgehammer_discover::watch_promote`).
//!
//! The implementation lives in `sledgehammer-index` (re-exported by `sledgehammer-discover`)
//! so `sledgehammer-recorder`, `sledgehammer-goals`, `sledgehammer-discover`, and
//! `sledgehammer-mcp` share one canonical, `unsafe`-free promotion engine.

pub use sledgehammer_discover::watch_promote::{
    promote_recorded_hit, promote_watchpoint_hit, watch_kind_word, RecordedHit,
    WatchpointObservation, WatchpointObservationBatch, WATCHPOINT_OBSERVATION_SCHEMA,
    WATCHPOINT_OBSERVATION_SCHEMA_V1,
};
