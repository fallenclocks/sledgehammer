//! What a game's world is made of, found while it runs by itself.
//!
//! Nobody plays. Looking at the game's memory a few times, some seconds apart, is enough to tell
//! which kinds of things the game keeps many of, what each of their values does, and which
//! things belong together: who is married to whom, who lives and works where. It takes no
//! name from the game, so it also works where the game gives none.
//!
//! - [`Moment`] is the game's memory, read in pieces.
//! - [`Looks`] are the copies of it, or the running game that is read again and again.
//! - [`Kinds`] are the kinds of things, found by structure.
//! - [`Values`] are what their members hold.
//! - [`Ties`] are who belongs to whom.
//! - [`ways`] lead from the program's own globals to the player and to lists of people.
//! - [`trace`] finds a single place by what it does, such as the player's position while the
//!   player walks, and how the program gets there.
//! - [`map`](mod@map) puts them into a report.
//! - [`code`](mod@code) finds the functions that change what is in it.
//! - [`carry`](mod@carry) finds the kinds of a report again in another version of the game.
//!
//! What comes out are leads. "One each, and the other one points back" is what a marriage
//! looks like, and so does any other pair. Look at a few in the running game before relying
//! on one.

mod alone;
pub mod carry;
pub mod code;
pub mod kinds;
pub mod map;
pub mod memory;
pub mod names;
pub mod parts;
pub mod pools;
pub mod review;
pub mod tables;
#[cfg(test)]
pub(crate) mod tests;
pub mod ties;
pub mod trace;
mod types;
pub mod values;
pub mod watch;
pub mod ways;
pub(crate) mod world;

pub use kinds::Kinds;
pub use memory::Moment;
pub use ties::Ties;
pub use values::Values;
pub use watch::Looks;
