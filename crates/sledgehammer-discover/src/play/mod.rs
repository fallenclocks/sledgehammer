//! Finds values while somebody simply plays.
//!
//! The other ways to a value without a name need somebody to act for the tool: walk now, stand
//! still now, buy something now. This one watches a normal game instead, and works out
//! afterwards which places in memory went along with what happened.
//!
//! - [`Keeper`] looks over all of the game's memory again and again while the game runs, and
//!   writes down what changed. What changes all the time is left out.
//! - [`log`](mod@log) are the files that it writes, and the last look at the memory itself, so
//!   that nothing after that needs the game.
//! - [`Note`] is something that somebody saw or said: the screen showed 450 gold, a villager got
//!   angry.
//! - [`learn`](mod@learn) puts the two together.
//!
//! What comes out are leads, like everything that rests on one start of the game.

use serde::{Deserialize, Serialize};

mod events;
mod fit;
pub mod keeper;
pub mod learn;
pub mod lists;
pub mod log;
mod pages;
#[cfg(test)]
mod tests;
mod together;
mod values;

pub use keeper::Keeper;

/// Schema of [`Session`].
pub const PLAY_SCHEMA: &str = "sledgehammer.play/1";

/// Files in the folder of a session.
pub mod files {
    /// [`Session`](super::Session).
    pub const SESSION: &str = "session.json";
    /// Every change that was kept, see [`log`](mod@super::log).
    pub const CHANGES: &str = "changes.bin";
    /// The game's memory at the end.
    pub const MEMORY: &str = "memory.bin";
    /// One [`Mark`](super::Mark) for each line.
    pub const MARKS: &str = "marks.jsonl";
    /// What was said, as sound.
    pub const VOICE: &str = "voice.wav";
    /// What was said, as text, when somebody made it from the sound.
    pub const SAID: &str = "voice.srt";
    /// One [`Note`](super::Note) for each line.
    pub const NOTES: &str = "notes.jsonl";
}

/// What a recording is about.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Session {
    /// Always [`PLAY_SCHEMA`].
    pub schema: String,
    /// The program file.
    pub exe: String,
    /// SHA-256 of it.
    pub build: String,
    /// When the game was started, which tells two starts apart.
    pub start: u64,
    /// When the recording began, in milliseconds since 1970. Save files have such a time too.
    pub began: u64,
    /// Address of the program.
    pub base: u64,
    /// Length of the recording so far.
    pub ms: u32,
    /// From when on changes were written down. Before that the keeper only learned what
    /// changes all the time.
    pub from_ms: u32,
    /// Looks over the memory, and how long one takes.
    pub looks: u32,
    /// Milliseconds from one look to the next, on average.
    pub every_ms: u32,
    /// Changes that were written down.
    pub changes: u64,
    /// Changes that were more than there is room for.
    pub dropped: u64,
    /// Bytes of the game that did not fit into the memory of the recorder.
    pub left_out: u64,
    /// When the copy of the game's memory was made. None when there is none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_ms: Option<u32>,
}

/// A moment that was marked while the game ran.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mark {
    /// When, from the start of the recording.
    pub t_ms: u32,
    /// Who marked it.
    pub by: MarkedBy,
    /// The ID of the value that jumped, with what it was and is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<(String, f64, f64)>,
}

/// Who marked a moment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MarkedBy {
    /// The player pressed the key.
    Key,
    /// Somebody began to speak.
    Voice,
    /// A value that is followed jumped.
    Value,
}

/// Something that the screen showed or that somebody said, with the time.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Note {
    /// When, in milliseconds from the start of the recording.
    pub t_ms: u32,
    /// It happened between `t_ms` and this.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until_ms: Option<u32>,
    /// Which value this is about, such as `player.gold`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// What the screen showed for it: a number such as `450` or `138,451`, an amount such as `41.25`
    /// or a time such as `12:16`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shows: Option<String>,
    /// By how much it changed, such as -50 when something for 50 was bought.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by: Option<f64>,
    /// What happened, in the same words each time, such as `villager gets angry`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub what: Option<String>,
}

impl Note {
    /// Whether the note says something that can be used.
    ///
    /// # Errors
    /// Says what is missing.
    pub fn check(&self) -> Result<(), String> {
        let said = [self.shows.is_some(), self.by.is_some(), self.what.is_some()];
        if said.iter().filter(|s| **s).count() != 1 {
            return Err("a note has one of `shows`, `by` and `what`".into());
        }
        if self.what.is_some() == self.id.is_some() {
            return Err("`shows` and `by` need the `id` of a value, and `what` has none".into());
        }
        if self.until_ms.is_some_and(|until| until < self.t_ms) {
            return Err("`until_ms` is before `t_ms`".into());
        }
        if self.by.is_some_and(|by| !by.is_finite() || by == 0.0) {
            return Err("`by` is a number other than 0".into());
        }
        use crate::library::numbers::Shown;
        if (self.shows.as_ref()).is_some_and(|s| Shown::parse(s).is_none()) {
            return Err("`shows` is a number such as 450 or 41.25, or a time such as 12:16".into());
        }
        Ok(())
    }
}
