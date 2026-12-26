//! What the members of the kinds hold at several moments: from copies of the game, or from
//! the running game itself.
//!
//! A copy of a large game can take more memory than a PC has left, and Windows does not copy
//! every game. The running game can be read instead: the kinds are looked for once, and then
//! only some members of each are read again a few times. Most of what they hold stays as it
//! is, so only what changed is kept.

use std::time::Instant;

use super::kinds::{spread, Kinds};
use super::memory::{in_parallel, Changes, Moment, Rows};

/// Members of a kind whose values are read.
const SAMPLE: usize = 1500;
/// Fewest that are watched, for a game that has too many kinds to keep that much of each.
const SMALLEST_SAMPLE: usize = 100;
/// Bytes of members that are kept, unless the smallest samples take more.
const ROOM: usize = 256 << 20;

/// Where a game is seen at several moments.
pub enum Looks<'a, 's> {
    /// Copies of its memory, the last one last.
    Copies(&'a [Moment<'s>]),
    /// The game itself, which goes on while it is read.
    Running {
        /// Its memory.
        game: &'a Moment<'s>,
        /// How many times the members are read.
        times: usize,
        /// Called between two of them, to let time pass.
        wait: &'a dyn Fn(),
    },
}

impl<'a, 's> Looks<'a, 's> {
    /// The game as it is last seen.
    #[must_use]
    pub fn last(&self) -> Option<&'a Moment<'s>> {
        match self {
            Self::Copies(moments) => moments.last(),
            Self::Running { game, .. } => Some(game),
        }
    }
}

/// Some members of every kind, at each moment.
pub(super) enum Seen<'a, 's> {
    Copies(&'a [Moment<'s>]),
    Kept {
        game: &'a Moment<'s>,
        /// For each kind, what it was at first and what had changed at each later moment.
        kinds: Vec<Option<(Rows, Vec<Changes>)>>,
    },
}

impl<'a, 's> Seen<'a, 's> {
    /// Gets ready to tell about the kinds in `chosen`. For a running game this takes as long
    /// as it is watched, and gives back the seconds from the first moment to each.
    pub(super) fn new(looks: &Looks<'a, 's>, kinds: &Kinds, chosen: &[usize]) -> (Self, Vec<f64>) {
        let (game, times, wait) = match *looks {
            Looks::Copies(moments) => return (Self::Copies(moments), Vec::new()),
            Looks::Running { game, times, wait } => (game, times, wait),
        };
        let most = sample_size(chosen.iter().map(|&k| {
            let kind = &kinds.kinds[k];
            (kind.members.len(), kind.size)
        }));
        let read = |k: usize| gather(game, kinds, k, most);
        let start = Instant::now();
        let mut at = vec![0.0];
        let first = in_parallel(chosen.len(), |i| read(chosen[i]));
        let mut kept: Vec<_> = first.into_iter().map(|rows| (rows, Vec::new())).collect();
        for _ in 1..times {
            wait();
            at.push(start.elapsed().as_secs_f64());
            let changes = in_parallel(chosen.len(), |i| kept[i].0.changes(&read(chosen[i])));
            for (kept, changes) in kept.iter_mut().zip(changes) {
                kept.1.push(changes);
            }
        }
        let mut all: Vec<_> = kinds.kinds.iter().map(|_| None).collect();
        for (&k, kept) in chosen.iter().zip(kept) {
            all[k] = Some(kept);
        }
        (Self::Kept { game, kinds: all }, at)
    }

    /// More members of kind `k` as they are now, when only `watched` of them were kept.
    pub(super) fn more(&self, kinds: &Kinds, k: usize, watched: usize) -> Option<Rows> {
        match self {
            Self::Kept { game, .. } if watched < kinds.kinds[k].members.len().min(SAMPLE) => {
                Some(gather(game, kinds, k, SAMPLE))
            }
            _ => None,
        }
    }

    /// The same members of kind `k` at each moment.
    pub(super) fn rows(&self, kinds: &Kinds, k: usize) -> Vec<Rows> {
        match self {
            Self::Copies(moments) => moments
                .iter()
                .map(|m| gather(m, kinds, k, SAMPLE))
                .collect(),
            Self::Kept { kinds: kept, .. } => {
                let (first, later) = kept[k].as_ref().expect("only chosen kinds are asked for");
                let later = later.iter().map(|changes| first.with(changes));
                std::iter::once(first.clone()).chain(later).collect()
            }
        }
    }
}

fn gather(moment: &Moment<'_>, kinds: &Kinds, k: usize, most: usize) -> Rows {
    let kind = &kinds.kinds[k];
    moment.gather(&spread(&kind.members, most), kind.size / 8 * 8)
}

/// How many members of each kind can be kept, given how many there are and their size.
fn sample_size(kinds: impl Iterator<Item = (usize, usize)> + Clone) -> usize {
    let mut most = SAMPLE;
    while most > SMALLEST_SAMPLE {
        let bytes: usize = kinds.clone().map(|(n, size)| n.min(most) * size).sum();
        if bytes <= ROOM {
            break;
        }
        most = (most * 3 / 4).max(SMALLEST_SAMPLE);
    }
    most
}

#[cfg(test)]
mod tests {
    use super::{sample_size, ROOM, SAMPLE, SMALLEST_SAMPLE};

    #[test]
    fn a_game_with_many_large_kinds_gets_smaller_samples() {
        let kinds = |count: usize| (0..count).map(|_| (100_000, 0x400));
        assert_eq!(sample_size(kinds(10)), SAMPLE);
        let fewer = sample_size(kinds(1000));
        assert!((SMALLEST_SAMPLE..SAMPLE).contains(&fewer));
        assert!(1000 * fewer * 0x400 <= ROOM);
        assert_eq!(sample_size(kinds(100_000)), SMALLEST_SAMPLE);
    }
}
