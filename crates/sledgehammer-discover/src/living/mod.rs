//! What a game's world is made of, found while it runs by itself.
//!
//! Nobody plays. A few copies of the game's memory, some seconds apart, are enough to tell
//! which kinds of things the game keeps many of, what each of their values does, and which
//! things belong together: who is married to whom, who lives and works where. It takes no
//! name from the game, so it also works where the game gives none.
//!
//! - [`Moment`] is one copy, read in pieces.
//! - [`Kinds`] are the kinds of things, found by structure.
//! - [`Values`] are what their members hold.
//! - [`Ties`] are who belongs to whom.
//! - [`map`](mod@map) puts them into a report.
//! - [`carry`](mod@carry) finds the kinds of a report again in another version of the game.
//!
//! What comes out are leads. "One each, and the other one points back" is what a marriage
//! looks like, and so does any other pair. Look at a few in the running game before relying
//! on one.

pub mod carry;
pub mod kinds;
pub mod map;
pub mod memory;
#[cfg(test)]
mod tests;
pub mod ties;
pub mod values;

pub use kinds::Kinds;
pub use memory::Moment;
pub use ties::Ties;
pub use values::Values;
