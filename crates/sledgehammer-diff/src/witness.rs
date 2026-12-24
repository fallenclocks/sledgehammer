//! The build matcher as a second opinion on where a function went.
//!
//! A signature and a repair both go by a function's own bytes. When a member is added to an
//! enum, every near-copy that differs only in that number changes places: the bytes one
//! function had on the old build are now the next one's. A signature still matches exactly one
//! place then, and it is the wrong function. The matcher ([`crate::match_builds`]) also goes by
//! callers, callees and vtables, which do not move with the number.

use std::collections::BTreeMap;

use crate::match_builds::{match_builds, MatchReason, MatchReport};
use sledgehammer_scan::pe::PeImage;

/// Where the matcher puts each function it could match.
#[derive(Debug, Default)]
pub(crate) struct Witness {
    new_of: BTreeMap<u32, Paired>,
    old_of: BTreeMap<u32, u32>,
}

/// Where the matcher puts one old function, and what for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Paired {
    pub(crate) new: u32,
    pub(crate) grounds: Grounds,
}

/// How much the matcher's reason for a pair is worth to [`crate::confirm`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Grounds {
    /// Its place in the file, its behaviour alone, or a function without unwind data.
    Weak,
    /// The same slot of the same class.
    Slot,
    /// Any other: strings, a registry, the same code, or callers and callees.
    Fair,
}

/// What the matcher says about one claim that an old function is now at some place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// It puts the function there too.
    Agrees,
    /// It matched neither the old function nor the place.
    Silent,
    /// It puts the old function at this other place.
    Elsewhere(u32),
    /// It gives the place to this other function of the old build.
    Taken(u32),
}

impl Witness {
    /// Runs the matcher on both files. `None` when it has nothing to go by, for example
    /// without unwind data on either build.
    pub(crate) fn run(
        old: &PeImage<'_>,
        old_sha256: &str,
        new: &PeImage<'_>,
        new_sha256: &str,
    ) -> Result<Option<Self>, String> {
        if old.runtime_function_count() == 0 || new.runtime_function_count() == 0 {
            return Ok(None);
        }
        Ok(Self::of(&match_builds(old, old_sha256, new, new_sha256)?))
    }

    /// The pairs of a report that was made earlier. `None` when it has none.
    pub(crate) fn of(report: &MatchReport) -> Option<Self> {
        let pairs = report.matches.iter().filter_map(|e| {
            let grounds = match e.reason {
                _ if e.leaf => Grounds::Weak,
                MatchReason::LayoutOrder | MatchReason::Behaviour => Grounds::Weak,
                MatchReason::ExactRttiSlot => Grounds::Slot,
                _ => Grounds::Fair,
            };
            Some((e.old_rva, e.new_rva?, grounds))
        });
        let witness = Self::from_pairs(pairs);
        (!witness.new_of.is_empty()).then_some(witness)
    }

    /// From `(old, new)` pairs and what they rest on.
    pub(crate) fn from_pairs(pairs: impl IntoIterator<Item = (u32, u32, Grounds)>) -> Self {
        let mut witness = Self::default();
        for (old, new, grounds) in pairs {
            witness.new_of.insert(old, Paired { new, grounds });
            witness.old_of.insert(new, old);
        }
        witness
    }

    /// Every `(old, new)` pair.
    pub(crate) fn pairs(&self) -> impl Iterator<Item = (u32, u32)> + '_ {
        self.new_of.iter().map(|(old, at)| (*old, at.new))
    }

    /// Where the old function that starts at `old` is now.
    pub(crate) fn pair(&self, old: u32) -> Option<Paired> {
        self.new_of.get(&old).copied()
    }

    /// The old function that is at `new` now.
    pub(crate) fn old_of(&self, new: u32) -> Option<u32> {
        self.old_of.get(&new).copied()
    }

    /// What it says about the old function that starts at `old` being at `new` now.
    pub(crate) fn verdict(&self, old: u32, new: u32) -> Verdict {
        match (
            self.new_of.get(&old).map(|at| at.new),
            self.old_of.get(&new),
        ) {
            (Some(at), _) if at == new => Verdict::Agrees,
            (Some(at), _) => Verdict::Elsewhere(at),
            (None, Some(&owner)) => Verdict::Taken(owner),
            (None, None) => Verdict::Silent,
        }
    }
}

impl Verdict {
    /// Why the claim should not be believed, when the matcher contradicts it.
    pub(crate) fn objection(self) -> Option<String> {
        match self {
            Self::Agrees | Self::Silent => None,
            Self::Elsewhere(at) => Some(format!(
                "the build matcher puts the old function at 0x{at:X}"
            )),
            Self::Taken(owner) => Some(format!(
                "the build matcher says this is the function that was at 0x{owner:X}"
            )),
        }
    }
}
