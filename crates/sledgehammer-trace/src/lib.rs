//! Gameplay traces for the verify stage of the discovery pipeline. Developer-only.
//!
//! A background recorder samples which functions run while someone plays, together
//! with their inputs, loading screens and markers, and writes it all with
//! [`TraceWriter`] in a compact binary [format](mod@format). Nobody reads the file itself: an AI
//! model asks [query](mod@query) questions through the MCP server and gets short ranked answers
//! with function names attached.
//!
//! RVAs, counts and timings only. The trace holds no game code or strings; screenshots
//! stay on the developer's machine.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod companion;
pub mod format;
pub mod narration;
pub mod occurrence;
pub mod profiles;
pub mod query;
pub mod script;
pub mod transitions;

pub use format::{
    Event, Input, QpcAnchor, Screenshot, Trace, TraceError, TraceWriter, Window,
    QPC_ANCHOR_EVENT_KIND,
};
pub use narration::{
    align_with_trace, extract_query_trials, parse_native_json, parse_srt, parse_transcript,
    parse_vtt, parse_whisper_json, AlignedSegment, NarrationCorrelateOptions, NarrationFunctionHit,
    NarrationSegment, NarrationTranscript, NarrationTrialGroup, NARRATION_SCHEMA,
};
pub use query::{
    around, around_by, contrast, contrast_by, episodes, has_leaf, timeline, Around, Contrast,
    Count, Episode, Trigger,
};
pub use transitions::{detect, review, Detection, Direction, Moment, Params, Review};
