//! Engine packs (`sledgehammer.engine-pack/1`): what a family of games has in common,
//! as data a tool can check and run. One strict JSON file per engine family holds
//! the signals that recognise it, a ledger of every outside source and the lane it
//! was filed under, the name hashes it uses, recipes that read its own tables,
//! hazards the tools must obey, its titles and its local answer keys. A pack holds no
//! addresses and no game bytes.
//!
//! * [`source`]: the six lanes of the source ledger and what each allows. Lists of
//!   names score the pipeline and nothing else unless a pack says `suggestion_only`.
//! * [`pack`]: the file format, its loader and checks, recognition and hazards.
//! * [`recipe`]: the bounded recipe language. A recipe reads; it cannot write, call
//!   or run anything, and one failed invariant rejects its whole output.
//! * [`apply`]: `pack run`, the recipes of a pack against one build: label recipes
//!   over the harvested catalog, walk recipes over the image.
//! * [`build_epoch`]: the linker version and "Rich" tool record of a build, and
//!   whether the toolset changed between two builds.
//! * [`identify`]: which pack applies to an installation, whether its code is
//!   readable on disk, and which hazards bind.
//!
//! * [`verify`]: `pack verify`, whether a recipe is knowledge: invariants, controls,
//!   repeat, backtest and agreement with `match-builds`.
//!
//! The format and the runner live here. Packs live with the framework that earns the
//! knowledge; this repository keeps the known-answer and REDengine 4 packs as test
//! material under `packs/`.

pub mod apply;
pub mod build_epoch;
pub mod identify;
pub mod pack;
pub mod recipe;
pub mod source;
pub use crate::pack_verify as verify;

pub use pack::{Effect, Pack, PACK_SCHEMA};
