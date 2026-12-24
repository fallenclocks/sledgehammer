//! When the build matcher may confirm a repair without a person looking.
//!
//! The matcher ([`crate::match_builds`]) pairs most functions of two builds, and a few of its
//! pairs are wrong: a template copy taken for its neighbour, or a function that is gone taken
//! for the one that replaced it. This module asks more of one pair before it counts as proof.
//! Everything the matcher knows around both functions has to agree, a caller among it, and one
//! of these has to hold:
//!
//! * the body is **unlike any other**: no other function of either build comes close to it;
//! * a **caller tells it from its look-alikes**: the caller is itself beyond doubt by the rule
//!   above and calls none of them, on either build;
//! * it sits in the **same slot of the same class's method table**, and no other function is
//!   more like it.
//!
//! A caller is asked for because functions without one, such as those reached through a
//! pointer, were the wrong ones when only the functions they call spoke for them. The numbers
//! are in `docs/BENCHMARK.md`.

use std::collections::{BTreeSet, HashMap};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::Mutex;

use iced_x86::{Decoder, DecoderOptions};
use sledgehammer_index::callgraph::CallGraph;
use sledgehammer_index::cfg::FunctionIndex;
use sledgehammer_scan::pe::PeImage;
use sledgehammer_scan::rva::Rva;

use crate::field_moves::{shape_of, Shape};
use crate::witness::{Grounds, Witness};

/// Pieces that a body needs to say anything.
const MIN_PIECES: usize = 8;
/// Matched callers and callees that must agree, one caller among them.
const MIN_NEIGHBOURS: usize = 2;
/// Likeness in percent of the two bodies, when no other function comes within [`ALONE_LEAD`].
const ALONE_LIKENESS: u8 = 50;
/// How much less alike every other function must be.
const ALONE_LEAD: u8 = 20;
/// Likeness of the two bodies when a caller has to tell them from others.
const TWIN_LIKENESS: u8 = 80;
/// Functions that are at most this much less alike count as look-alikes.
const TWIN_LEAD: u8 = 10;
/// Likeness for two functions in the same slot of the same class.
const SLOT_LIKENESS: u8 = 50;
/// Callers that are asked to tell a function from its look-alikes.
const MAX_CALLERS: usize = 64;

/// The bodies of all functions of one build, to be searched for look-alikes.
///
/// A body is the set of its pieces: three instructions in a row without the numbers and
/// registers that an update changes, numbered when the same three occur again.
#[derive(Debug)]
struct Bodies {
    starts: Vec<u32>,
    /// Sorted pieces of each function.
    pieces: Vec<Vec<u32>>,
    /// `(piece, function)`, sorted.
    holders: Vec<(u32, u32)>,
}

impl Bodies {
    fn of(image: &PeImage<'_>, index: &FunctionIndex) -> Self {
        let starts: BTreeSet<u32> = (0..image.runtime_function_count())
            .filter_map(|i| image.runtime_function(i))
            .filter_map(|f| image.primary_function_start(f))
            .map(|f| f.0)
            .collect();
        let pieces: Vec<Vec<u32>> = starts.iter().map(|f| pieces(image, index, *f)).collect();
        let mut holders: Vec<(u32, u32)> = (0..)
            .zip(&pieces)
            .flat_map(|(n, body)| body.iter().map(move |p| (*p, n)))
            .collect();
        holders.sort_unstable();
        Self {
            starts: starts.into_iter().collect(),
            pieces,
            holders,
        }
    }

    fn get(&self, start: u32) -> &[u32] {
        match self.starts.binary_search(&start) {
            Ok(n) => &self.pieces[n],
            Err(_) => &[],
        }
    }

    fn holders_of(&self, piece: u32) -> &[(u32, u32)] {
        let from = self.holders.partition_point(|h| h.0 < piece);
        let len = self.holders[from..].partition_point(|h| h.0 == piece);
        &self.holders[from..from + len]
    }

    /// Every function but `not` that is more than `limit` percent like `body`.
    fn like(&self, body: &[u32], not: u32, limit: u8) -> BTreeSet<u32> {
        // Two sets that share more than this part of all their pieces share at least
        // `least` of the first one's. So one that holds none of the others is not among them,
        // and the rarest pieces are the cheapest to look up.
        let least = (body.len() * (usize::from(limit) + 1)).div_ceil(100);
        let mut held: Vec<&[(u32, u32)]> = body.iter().map(|p| self.holders_of(*p)).collect();
        held.sort_unstable_by_key(|h| h.len());
        held.truncate((body.len() + 1).saturating_sub(least));
        let maybe: BTreeSet<u32> = held.into_iter().flatten().map(|h| h.1).collect();
        maybe
            .into_iter()
            .map(|n| n as usize)
            .filter(|n| self.starts[*n] != not && alike(body, &self.pieces[*n]) > limit)
            .map(|n| self.starts[n])
            .collect()
    }
}

/// The part of all pieces of two bodies that both have, in percent, rounded down.
fn alike(a: &[u32], b: &[u32]) -> u8 {
    let (mut i, mut j, mut both) = (0, 0, 0);
    while let (Some(x), Some(y)) = (a.get(i), b.get(j)) {
        both += usize::from(x == y);
        i += usize::from(x <= y);
        j += usize::from(y <= x);
    }
    let all = a.len() + b.len() - both;
    u8::try_from((100 * both).checked_div(all).unwrap_or(0)).unwrap_or(100)
}

fn pieces(image: &PeImage<'_>, index: &FunctionIndex, start: u32) -> Vec<u32> {
    let mut shapes: Vec<Shape> = Vec::new();
    for part in index.ranges(Rva(start)) {
        let len = part.end.saturating_sub(part.begin) as usize;
        if let Some(code) = image.read(Rva(part.begin), len) {
            let at = u64::from(part.begin);
            let decoder = Decoder::with_ip(64, code, at, DecoderOptions::NONE);
            shapes.extend(decoder.into_iter().map(|insn| shape_of(&insn)));
        }
    }
    pieces_of(&shapes)
}

#[allow(clippy::cast_possible_truncation)]
fn pieces_of(shapes: &[Shape]) -> Vec<u32> {
    let mut seen: HashMap<&[Shape], u32> = HashMap::new();
    let mut out: Vec<u32> = shapes
        .chunks(shapes.len().max(1))
        .flat_map(|all| all.windows(all.len().min(3)))
        .map(|piece| {
            let times = seen.entry(piece).or_default();
            *times += 1;
            let mut hasher = DefaultHasher::new();
            (piece, *times).hash(&mut hasher);
            hasher.finish() as u32
        })
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// What makes a pair of the matcher more than its word.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Proof {
    /// No other function of either build comes close.
    Alone,
    /// A caller that is itself beyond doubt calls it and none of its look-alikes.
    ToldApart,
    /// The same slot of the same class.
    Slot,
}

impl Proof {
    pub(crate) const fn in_words(self) -> &'static str {
        match self {
            Self::Alone => "its callers and callees agree and no other function is like it",
            Self::ToldApart => {
                "its callers and callees agree and a caller tells it from the functions like it"
            }
            Self::Slot => "it is in the same slot of the same class",
        }
    }
}

/// Everything about both builds that a proof is made from.
#[derive(Debug)]
pub(crate) struct Prover {
    old: Bodies,
    new: Bodies,
    /// Old functions that were asked about by [`Self::is_alone`].
    alone: Mutex<HashMap<u32, bool>>,
}

/// One build's side of a question.
struct Side<'a> {
    bodies: &'a Bodies,
    calls: &'a CallGraph,
    function: u32,
}

impl Side<'_> {
    fn neighbours(&self, callers: bool) -> BTreeSet<u32> {
        let found = if callers {
            self.calls.callers(Rva(self.function))
        } else {
            self.calls.callees(Rva(self.function))
        };
        found.into_iter().map(|f| f.0).collect()
    }
}

/// Reads the call graphs and the matcher's pairs next to a [`Prover`].
#[derive(Debug, Clone, Copy)]
pub(crate) struct Case<'a> {
    pub(crate) prover: &'a Prover,
    pub(crate) old_calls: &'a CallGraph,
    pub(crate) new_calls: &'a CallGraph,
    pub(crate) witness: &'a Witness,
}

impl Prover {
    /// Reads every function of both builds.
    pub(crate) fn new(
        old: (&PeImage<'_>, &FunctionIndex),
        new: (&PeImage<'_>, &FunctionIndex),
    ) -> Self {
        let (old, new) = std::thread::scope(|scope| {
            let old = scope.spawn(|| Bodies::of(old.0, old.1));
            let new = Bodies::of(new.0, new.1);
            match old.join() {
                Ok(old) => (old, new),
                Err(panic) => std::panic::resume_unwind(panic),
            }
        });
        Self {
            old,
            new,
            alone: Mutex::default(),
        }
    }
}

impl<'a> Case<'a> {
    /// Where the function at `old` is now, when the matcher's pair for it needs no review.
    pub(crate) fn prove(&self, old: u32) -> Option<(u32, Proof)> {
        let pair = self.witness.pair(old)?;
        let sides = self.sides(old, pair.new);
        let [a, b] = [&sides[0], &sides[1]].map(|s| s.bodies.get(s.function));
        if pair.grounds == Grounds::Weak || a.len().min(b.len()) < MIN_PIECES {
            return None;
        }
        let agreeing = self.agreeing_neighbours(&sides)?;
        let likeness = alike(a, b);
        let proof = if self.is_alone(old) {
            Proof::Alone
        } else if pair.grounds == Grounds::Slot
            && likeness >= SLOT_LIKENESS
            && look_alikes(&sides, likeness).iter().all(BTreeSet::is_empty)
        {
            Proof::Slot
        } else if enough(agreeing)
            && likeness >= TWIN_LIKENESS
            && self.is_told_apart(&sides, &look_alikes(&sides, likeness - TWIN_LEAD))
        {
            Proof::ToldApart
        } else {
            return None;
        };
        Some((pair.new, proof))
    }

    const fn sides(&self, old: u32, new: u32) -> [Side<'a>; 2] {
        [
            Side {
                bodies: &self.prover.old,
                calls: self.old_calls,
                function: old,
            },
            Side {
                bodies: &self.prover.new,
                calls: self.new_calls,
                function: new,
            },
        ]
    }

    /// How many matched callers and callees the two functions share. `None` when the matcher
    /// puts a caller or callee of the one where the other has none.
    fn agreeing_neighbours(&self, [old, new]: &[Side<'_>; 2]) -> Option<[usize; 2]> {
        let mut agreeing = [0; 2];
        for (count, callers) in agreeing.iter_mut().zip([true, false]) {
            let (before, after) = (old.neighbours(callers), new.neighbours(callers));
            for at in before.iter().filter_map(|f| self.witness.pair(*f)) {
                if !after.contains(&at.new) {
                    return None;
                }
                *count += 1;
            }
            let mut was = after.iter().filter_map(|f| self.witness.old_of(*f));
            if was.any(|f| !before.contains(&f)) {
                return None;
            }
        }
        Some(agreeing)
    }

    /// No other function of either build comes close to the body of this one.
    fn is_alone(&self, old: u32) -> bool {
        let known = |all: &HashMap<u32, bool>| all.get(&old).copied();
        if let Some(known) = self.prover.alone.lock().ok().and_then(|all| known(&all)) {
            return known;
        }
        let found = self.find_alone(old).is_some();
        if let Ok(mut all) = self.prover.alone.lock() {
            all.insert(old, found);
        }
        found
    }

    fn find_alone(&self, old: u32) -> Option<()> {
        let pair = self.witness.pair(old)?;
        let sides = self.sides(old, pair.new);
        let [a, b] = [&sides[0], &sides[1]].map(|s| s.bodies.get(s.function));
        let likeness = alike(a, b);
        (pair.grounds != Grounds::Weak
            && a.len().min(b.len()) >= MIN_PIECES
            && likeness >= ALONE_LIKENESS
            && enough(self.agreeing_neighbours(&sides)?)
            && look_alikes(&sides, likeness - ALONE_LEAD)
                .iter()
                .all(BTreeSet::is_empty))
        .then_some(())
    }

    /// A caller that is itself beyond doubt calls this function and none of its look-alikes.
    fn is_told_apart(&self, [old, new]: &[Side<'_>; 2], like: &[BTreeSet<u32>; 2]) -> bool {
        let after = new.neighbours(true);
        old.neighbours(true)
            .into_iter()
            .take(MAX_CALLERS)
            .filter_map(|caller| Some((caller, self.witness.pair(caller)?.new)))
            .filter(|(_, now)| after.contains(now))
            .any(|(caller, now)| {
                let calls = self.sides(caller, now).map(|s| s.neighbours(false));
                calls.iter().zip(like).all(|(c, like)| c.is_disjoint(like)) && self.is_alone(caller)
            })
    }
}

/// Enough agreeing callers and callees, `[callers, callees]`.
const fn enough([callers, callees]: [usize; 2]) -> bool {
    callers > 0 && callers + callees >= MIN_NEIGHBOURS
}

/// The other functions of each build that are more than `limit` percent like either body.
fn look_alikes(sides: &[Side<'_>; 2], limit: u8) -> [BTreeSet<u32>; 2] {
    [0, 1].map(|build| {
        let Side {
            bodies, function, ..
        } = sides[build];
        let mut like = BTreeSet::new();
        for side in sides {
            like.extend(bodies.like(side.bodies.get(side.function), function, limit));
        }
        like
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::use_pairs::tests::{code, game, Function, Op};
    use std::collections::BTreeMap;

    /// 24 instructions in an order that belongs to `seed`, with `number` in each.
    pub(crate) fn body(seed: u32, number: u32) -> Vec<Op> {
        let order = seed.wrapping_mul(0x9E37_79B1);
        let op = |i| match (order >> i) & 1 {
            0 => Op::Imm(number + i),
            _ => Op::Field(number + 8 * i),
        };
        (0..24).map(op).collect()
    }

    /// `size` and `kind` are copies but for a number. `draw` and `save` call one of them each,
    /// `main` calls those two and `load`.
    pub(crate) fn getters(number: u32, size_seed: u32) -> Vec<Function> {
        let calls = |seed, text, callees: &[&'static str]| {
            let callees = callees.iter().map(|c| Op::Call(c)).collect();
            code(&[body(seed, 0x40), vec![Op::Text(text)], callees])
        };
        vec![
            (
                "main",
                calls(1, "the game starts", &["draw", "save", "load"]),
            ),
            ("draw", calls(2, "nothing to draw", &["size", "load"])),
            ("save", calls(3, "disk is full", &["kind", "load"])),
            ("load", calls(4, "file is missing", &["size"])),
            ("size", body(size_seed, number)),
            ("kind", body(5, number + 8)),
        ]
    }

    /// What is proven for the pairs `(name on the old build, name on the new build)`.
    fn proofs(old: &[Function], new: &[Function], pairs: &[Pair]) -> BTreeMap<&'static str, Proof> {
        let (old, at) = game(old, &[], 0);
        let (new, to) = game(new, &[], 0x100);
        let old = PeImage::from_file_bytes(&old).unwrap();
        let new = PeImage::from_file_bytes(&new).unwrap();
        let index = [&old, &new].map(FunctionIndex::from_image);
        let calls = [&old, &new].map(CallGraph::build);
        let witness = pairs.iter().map(|(o, n, grounds)| (at[o], to[n], *grounds));
        let case = Case {
            prover: &Prover::new((&old, &index[0]), (&new, &index[1])),
            old_calls: &calls[0],
            new_calls: &calls[1],
            witness: &Witness::from_pairs(witness),
        };
        pairs
            .iter()
            .filter_map(|(o, n, _)| {
                let (new, proof) = case.prove(at[o])?;
                assert_eq!(new, to[n]);
                Some((*o, proof))
            })
            .collect()
    }

    type Pair = (&'static str, &'static str, Grounds);

    fn same(names: &[&'static str], grounds: Grounds) -> Vec<Pair> {
        names.iter().map(|n| (*n, *n, grounds)).collect()
    }

    const ALL: [&str; 6] = ["main", "draw", "save", "load", "size", "kind"];

    #[test]
    fn a_body_like_no_other_is_proof_with_its_neighbours() {
        let (old, new) = (getters(0x100, 6), getters(0x108, 6));
        let found = proofs(&old, &new, &same(&ALL, Grounds::Fair));
        assert_eq!(found["size"], Proof::Alone, "{found:?}");
        assert_eq!(found["load"], Proof::Alone);
        // Nothing calls `main`, and one caller is all that speaks for `kind`.
        assert!(!found.contains_key("main"), "{found:?}");
        assert!(!found.contains_key("kind"), "{found:?}");
        // The matcher's guesses are no proof however well they fit.
        assert!(proofs(&old, &new, &same(&ALL, Grounds::Weak)).is_empty());
    }

    #[test]
    fn a_caller_tells_a_function_from_its_copy() {
        let (old, new) = (getters(0x100, 5), getters(0x108, 5));
        let found = proofs(&old, &new, &same(&ALL, Grounds::Fair));
        assert_eq!(found["size"], Proof::ToldApart, "{found:?}");
        // Without a caller that is beyond doubt itself nothing does.
        let mut pairs = same(&ALL, Grounds::Fair);
        for pair in &mut pairs {
            if ["draw", "load"].contains(&pair.0) {
                pair.2 = Grounds::Weak;
            }
        }
        let found = proofs(&old, &new, &pairs);
        assert!(!found.contains_key("size"), "{found:?}");
    }

    #[test]
    fn a_caller_of_both_copies_tells_nothing() {
        let both = |number| {
            let mut all = getters(number, 5);
            for (name, ops) in &mut all {
                match *name {
                    "draw" | "load" => ops.push(Op::Call("kind")),
                    "save" => ops.push(Op::Call("size")),
                    _ => {}
                }
            }
            all
        };
        let found = proofs(&both(0x100), &both(0x108), &same(&ALL, Grounds::Fair));
        assert!(!found.contains_key("size"), "{found:?}");
        assert!(!found.contains_key("kind"), "{found:?}");
    }

    #[test]
    fn a_neighbour_that_went_elsewhere_speaks_against_a_pair() {
        let (old, new) = (getters(0x100, 5), getters(0x108, 5));
        let mut pairs = same(&ALL[..4], Grounds::Fair);
        pairs.extend([
            ("size", "kind", Grounds::Fair),
            ("kind", "size", Grounds::Fair),
        ]);
        let found = proofs(&old, &new, &pairs);
        assert!(!found.contains_key("size"), "{found:?}");
        assert!(!found.contains_key("kind"), "{found:?}");
    }

    #[test]
    fn a_slot_needs_no_caller_but_no_better_body_either() {
        let (old, new) = (getters(0x100, 6), getters(0x108, 6));
        let found = proofs(&old, &new, &same(&["size", "kind"], Grounds::Slot));
        assert_eq!(found.len(), 2, "{found:?}");
        assert!(found.values().all(|p| *p == Proof::Slot));
        // `size` was rewritten.
        let found = proofs(&old, &getters(0x108, 9), &same(&["size"], Grounds::Slot));
        assert!(found.is_empty(), "{found:?}");
    }

    #[test]
    fn look_alikes_are_all_found() {
        let (file, at) = game(&getters(0x100, 5), &[], 0);
        let image = PeImage::from_file_bytes(&file).unwrap();
        let bodies = Bodies::of(&image, &FunctionIndex::from_image(&image));
        for (name, start) in &at {
            for limit in [0, 10, 50, 80, 99, 100] {
                let mine = bodies.get(*start);
                let slow: BTreeSet<u32> = at
                    .values()
                    .copied()
                    .filter(|f| f != start && alike(mine, bodies.get(*f)) > limit)
                    .collect();
                assert_eq!(bodies.like(mine, *start, limit), slow, "{name} {limit}");
            }
        }
        assert_eq!(
            bodies.like(bodies.get(at["size"]), at["size"], 99),
            BTreeSet::from([at["kind"]])
        );
    }
}
