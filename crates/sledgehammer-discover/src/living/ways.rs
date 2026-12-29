//! Ways from the program's own globals to its things.
//!
//! A value of the player is of use to a mod only when the mod can find the player. The game
//! itself starts from a place in its program that never moves: a global that points to the
//! player, or to a manager that has a list of everyone. This looks for such places backwards:
//! from the thing to whatever points at it, and from there on, until a global is reached.
//!
//! Much points at a player. A way must not lead through one of many things, such as a
//! passer-by who looks at the player, as it would be gone with them. Every way is then walked
//! forwards at each moment that the game was seen. One that also holds after a restart of the
//! game is sure; [`in_both`] compares two maps for that.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use super::kinds::{Kinds, LARGEST};
use super::map::Map;
use super::memory::{Moment, Place};
use super::pools::Pool;
use super::watch::Looks;

/// Pointers that are followed from the global, at most, besides the first.
const DEEPEST: usize = 3;
/// Places that are gone on from, for each goal and step.
const WIDEST: usize = 60;
/// Places that can be the start of the object that a pointer is in.
const STARTS: usize = 4;
/// Ways that are told of one kind.
const TOLD: usize = 5;
/// Members of a kind that a way may lead through.
const FEW: usize = 5;
/// Part of a kind that a list has to hold.
const MOST_OF_IT: f64 = 0.5;
/// Entries at the start of a list that something can point at as its first.
const STRAYS: usize = 8;
/// Shortest list.
const SHORTEST: usize = 6;

/// What is looked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Goal {
    /// The only member of this kind.
    One(usize),
    /// A list with the members of this kind.
    All(usize),
}

impl Goal {
    pub(super) const fn kind(self) -> usize {
        match self {
            Self::One(k) | Self::All(k) => k,
        }
    }
}

/// How a list tells where it ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Length {
    /// The address behind the last entry stands behind the address of the first.
    End,
    /// The number of entries stands there, in 4 bytes.
    Count,
    /// The room stands there, and then the number, each in 4 bytes.
    RoomCount,
    /// It is a pool: there is room for a fixed number of things, and [`Slots`] tells which of
    /// the places are free.
    Slots,
}

/// Where the description of a pool has the rest, in bytes behind the address of its first place.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Slots {
    /// The address of a row of bytes, one for each place.
    pub flags: u32,
    /// The number of places, in 4 bytes.
    pub count: u32,
    /// The bit that the byte of a free place has.
    pub free: u8,
}

/// A list at the end of a way.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entries {
    /// Where the address of the first entry stands in the object that the way leads to. None
    /// when it stands in the global itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at: Option<u32>,
    /// How it tells its length.
    pub length: Length,
    /// Bytes from one entry to the next.
    pub step: u32,
    /// The entries are the things themselves and not their addresses.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub in_place: bool,
    /// The rest of the description of a pool.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slots: Option<Slots>,
}

/// One pointer that is followed.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Step {
    /// Class of the object that holds it, when the program tells it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub of: Option<String>,
    /// Table of that object, from the start of the program.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub table: Option<u64>,
    /// Where in it the pointer stands. For the last step to a list, where the list stands.
    pub offset: u32,
}

/// How to get from a global to a thing, or to the list of them. The global holds an address.
/// Each step adds its offset and reads the next one.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Way {
    /// The global, from the start of the program.
    pub global: u64,
    /// The objects on the way. For a list, the last one holds it and is not followed further.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub steps: Vec<Step>,
    /// The list at its end. Without one it leads to the thing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub list: Option<Entries>,
}

impl Way {
    /// A line about it.
    #[must_use]
    pub fn line(&self) -> String {
        let mut out = format!("global {:#x}", self.global);
        for step in &self.steps {
            let _ = write!(out, " > +{:#x}", step.offset);
            if let Some(of) = &step.of {
                let _ = write!(out, " of {of}");
            }
        }
        if let Some(list) = &self.list {
            let _ = write!(
                out,
                ", a list with {}, {} bytes each",
                match (list.in_place, list.length) {
                    (_, Length::End) => "its end behind it",
                    (_, Length::Count) => "its number behind it",
                    (_, Length::RoomCount) => "its room and its number behind it",
                    (_, Length::Slots) => "places that can be free, a pool",
                },
                list.step
            );
            if list.in_place {
                out.push_str(", the things themselves");
            }
        }
        out
    }

    /// Whether another way takes the same steps, whatever the classes are called.
    #[must_use]
    pub fn is_same(&self, other: &Self) -> bool {
        self.bare() == other.bare()
    }

    /// The same without what the classes are called, to compare.
    fn bare(&self) -> (u64, Vec<u32>, Option<Entries>) {
        let steps = self.steps.iter().map(|s| s.offset).collect();
        (self.global, steps, self.list)
    }
}

/// Which ways of kind `k` in `map` are also ways of kind `other` in `later`, a map of the same
/// program after it was started again.
#[must_use]
pub fn in_both<'m>(map: &'m Map, k: usize, later: &Map, other: usize) -> Vec<&'m Way> {
    let (Some(one), Some(two)) = (map.kinds.get(k), later.kinds.get(other)) else {
        return Vec::new();
    };
    if map.build != later.build {
        return Vec::new();
    }
    let known: HashSet<_> = two.ways.iter().map(Way::bare).collect();
    one.ways
        .iter()
        .filter(|w| known.contains(&w.bare()))
        .collect()
}

/// A place that something has to point at.
#[derive(Clone)]
struct Wanted {
    /// The address. A pointer may lead up to `slack` bytes in front of it, to the start of
    /// the object that it is in.
    address: u64,
    slack: u64,
    goal: usize,
    list: Option<Entries>,
    /// What follows, the nearest to the global first.
    after: Vec<u32>,
}

/// The ways to each of the `goals`. `name` gives the class of the objects with a table.
#[must_use]
pub fn ways(
    looks: &Looks<'_, '_>,
    kinds: &Kinds,
    base: u64,
    goals: &[Goal],
    pools: &[(usize, Pool)],
    name: &dyn Fn(u64) -> Option<String>,
) -> Vec<Vec<Way>> {
    let mut out: Vec<Vec<Way>> = vec![Vec::new(); goals.len()];
    let Some(moment) = looks.last() else {
        return out;
    };
    let Some(end) = moment.end_of(base).filter(|_| !goals.is_empty()) else {
        return out;
    };
    let mut wanted = lists(moment, kinds, goals);
    for (goal, what) in goals.iter().enumerate() {
        if let Goal::One(k) = *what {
            wanted.extend(kinds.kinds[k].members.iter().map(|&address| Wanted {
                address,
                slack: 0,
                goal,
                list: None,
                after: Vec::new(),
            }));
        }
    }
    for (kind, pool) in pools {
        let goal = goals.iter().position(|g| *g == Goal::All(*kind));
        wanted.extend(goal.map(|goal| Wanted {
            address: pool.first,
            slack: 0,
            goal,
            list: Some(Entries {
                at: None,
                length: Length::Slots,
                step: pool.step,
                in_place: true,
                slots: Some(pool.slots),
            }),
            after: Vec::new(),
        }));
    }
    let mut finder = Finder {
        moment,
        kinds,
        program: (base, end),
        seen: HashSet::new(),
    };
    for depth in 0..=DEEPEST {
        if wanted.is_empty() {
            break;
        }
        let mut found: Vec<Vec<Way>> = vec![Vec::new(); goals.len()];
        let next = finder.back(&wanted, depth < DEEPEST, &mut found);
        for (goal, mut ways) in found.into_iter().enumerate() {
            ways.retain_mut(|w| holds(looks, kinds, base, goals[goal], w));
            ways.sort_by_key(|w| (w.steps.iter().map(|s| s.offset).sum::<u32>(), w.global));
            ways.dedup();
            out[goal].extend(ways);
        }
        wanted = next;
        wanted.retain(|w| out[w.goal].is_empty());
    }
    for ways in &mut out {
        ways.truncate(TOLD);
        for way in ways {
            say_classes(moment, base, way, name);
        }
    }
    out
}

struct Finder<'a, 's> {
    moment: &'a Moment<'s>,
    kinds: &'a Kinds,
    program: (u64, u64),
    /// Places that were gone on from, for each goal.
    seen: HashSet<(usize, Option<Entries>, u64)>,
}

impl Finder<'_, '_> {
    /// Finds what points at `wanted`: globals, which end a way, and other things, which are
    /// what is wanted next.
    fn back(&mut self, wanted: &[Wanted], go_on: bool, found: &mut [Vec<Way>]) -> Vec<Wanted> {
        let mut next: Vec<Wanted> = Vec::new();
        let mut on: HashMap<_, usize> = HashMap::new();
        let mut hits = pointing(self.moment, wanted);
        // Objects start near to what they hold, more often than far in front of it.
        hits.sort_by_key(|h| (h.wanted, wanted[h.wanted].address - h.to, h.at));
        for hits in hits.chunk_by(|a, b| a.wanted == b.wanted) {
            let what = &wanted[hits[0].wanted];
            for start in hits.chunk_by(|a, b| a.to == b.to).take(STARTS) {
                let to = start[0].to;
                let mut after = what.after.clone();
                if what.slack > 0 {
                    after.insert(0, (what.address - to) as u32);
                }
                for hit in start {
                    if (self.program.0..self.program.1).contains(&hit.at) {
                        let steps = after.iter().map(|&offset| Step {
                            of: None,
                            table: None,
                            offset,
                        });
                        found[what.goal].push(Way {
                            global: hit.at - self.program.0,
                            steps: steps.collect(),
                            list: what.list,
                        });
                    } else if go_on
                        && self.moment.place(hit.at) == Place::Heap
                        && !(self.is_one_of_many(hit.at) && !is_pool(what))
                        && *on.entry((what.goal, what.list)).or_default() < WIDEST
                        && self.seen.insert((what.goal, what.list, hit.at))
                    {
                        *on.entry((what.goal, what.list)).or_default() += 1;
                        next.push(Wanted {
                            address: hit.at,
                            slack: LARGEST as u64,
                            after: after.clone(),
                            ..what.clone()
                        });
                    }
                }
            }
        }
        next
    }

    /// Whether `address` is in a thing that there are many of.
    fn is_one_of_many(&self, address: u64) -> bool {
        self.kinds
            .around(address)
            .is_some_and(|(_, k)| self.kinds.kinds[k].members.len() > FEW)
    }
}

/// Whether this is the description of a pool. A game has many pools, and each is one of a kind.
fn is_pool(what: &Wanted) -> bool {
    what.slack == 0 && what.list.is_some_and(|l| l.slots.is_some())
}

/// A pointer `to` something wanted, and where it stands.
struct Hit {
    at: u64,
    to: u64,
    wanted: usize,
}

/// Looks through all memory of the game once.
fn pointing(moment: &Moment<'_>, wanted: &[Wanted]) -> Vec<Hit> {
    let mut order: Vec<(u64, u64, usize)> = (wanted.iter().enumerate())
        .map(|(i, w)| (w.address, w.slack, i))
        .collect();
    order.sort_unstable();
    // Most words are far from everything, which the pages tell fast.
    let pages: HashSet<u64> = order
        .iter()
        .flat_map(|&(address, slack, _)| (address.saturating_sub(slack) >> 12)..=(address >> 12))
        .collect();
    let widest = order.iter().map(|o| o.1).max().unwrap_or(0);
    let found = moment.scan(moment.live(), |start, words| {
        let mut hits = Vec::new();
        for (i, &to) in words.iter().enumerate() {
            if !moment.is_object(to) || !pages.contains(&(to >> 12)) {
                continue;
            }
            let from = order.partition_point(|o| o.0 < to);
            for &(address, slack, wanted) in &order[from..] {
                if address - to > widest {
                    break;
                }
                if address - to <= slack {
                    let at = start + i as u64 * 8;
                    hits.push(Hit { at, to, wanted });
                }
            }
        }
        hits
    });
    found.into_iter().flatten().collect()
}

/// The first entries of lists with most members of the kinds that are asked for.
fn lists(moment: &Moment<'_>, kinds: &Kinds, goals: &[Goal]) -> Vec<Wanted> {
    let mut asked: HashMap<usize, usize> = HashMap::new();
    let mut wanted = Vec::new();
    for (goal, what) in goals.iter().enumerate() {
        let Goal::All(k) = *what else { continue };
        asked.insert(k, goal);
        let kind = &kinds.kinds[k];
        if let Some(&address) = kind.members.first().filter(|_| kind.side_by_side) {
            for length in [Length::End, Length::Count, Length::RoomCount] {
                wanted.push(Wanted {
                    address,
                    slack: 0,
                    goal,
                    list: Some(Entries {
                        at: None,
                        length,
                        step: kind.size as u32,
                        in_place: true,
                        slots: None,
                    }),
                    after: Vec::new(),
                });
            }
        }
    }
    if asked.is_empty() {
        return wanted;
    }
    let found = moment.scan(moment.live(), |start, words| {
        let of = |w: u64| -> Option<usize> {
            moment.is_object(w).then_some(())?;
            asked.get(&kinds.of(w)?).copied()
        };
        let hits = words.iter().enumerate();
        hits.filter_map(|(i, &w)| Some((of(w)?, start + i as u64 * 8)))
            .collect::<Vec<_>>()
    });
    let mut places: Vec<(usize, u64)> = found.into_iter().flatten().collect();
    places.sort_unstable();
    for of_one in places.chunk_by(|a, b| a.0 == b.0) {
        let goal = of_one[0].0;
        let members = kinds.kinds[goals[goal].kind()].members.len();
        // Addresses alone, or with something beside each, such as who counts its users.
        for step in [8, 16, 24] {
            // A few entries can be something else.
            let goes_on = |gap: u64| gap.is_multiple_of(step) && gap <= 4 * step;
            for run in of_one.chunk_by(|a, b| goes_on(b.1 - a.1)) {
                if run.len() < SHORTEST || (run.len() as f64) < members as f64 * MOST_OF_IT {
                    continue;
                }
                // What stands in front of a list can look like a part of it.
                for (_, address) in run.iter().take(STRAYS) {
                    for length in [Length::End, Length::Count, Length::RoomCount] {
                        wanted.push(Wanted {
                            address: *address,
                            slack: 0,
                            goal,
                            list: Some(Entries {
                                at: None,
                                length,
                                step: step as u32,
                                in_place: false,
                                slots: None,
                            }),
                            after: Vec::new(),
                        });
                    }
                }
            }
        }
    }
    wanted
}

/// Walks a way, and tells whether it leads where it should at every moment. A list also gets
/// its place in the object that holds it.
pub(super) fn holds(
    looks: &Looks<'_, '_>,
    kinds: &Kinds,
    base: u64,
    goal: Goal,
    way: &mut Way,
) -> bool {
    let kind = &kinds.kinds[goal.kind()];
    if let Some(list) = &mut way.list {
        list.at = way.steps.last().map(|s| s.offset);
    }
    let arrives = |moment: &Moment<'_>| -> Option<bool> {
        let read = |at: u64| -> Option<u64> {
            let mut word = [0; 8];
            moment.read(at, &mut word).then(|| u64::from_le_bytes(word))
        };
        let Some(list) = way.list else {
            let at = walk(moment, base, way)?;
            return Some(kind.members.contains(&at));
        };
        let mut place = base + way.global;
        for step in &way.steps {
            place = read(place)?.checked_add(step.offset.into())?;
        }
        let (first, second) = (read(place)?, read(place + 8)?);
        if let Some(slots) = list.slots {
            let count = read(place + u64::from(slots.count))? & 0xFFFF_FFFF;
            let flags = read(place + u64::from(slots.flags))?;
            (flags == first + count * u64::from(list.step) && count <= 1 << 20).then_some(())?;
            let mut bytes = vec![0; count as usize];
            moment.read(flags, &mut bytes).then_some(())?;
            let taken = (0..count).filter(|&i| bytes[i as usize] & slots.free == 0);
            let things: Vec<_> = taken.map(|i| first + i * u64::from(list.step)).collect();
            let right = things.iter().filter(|&&t| kinds.of(t) == Some(goal.kind()));
            return Some(!things.is_empty() && right.count() * 10 >= things.len() * 9);
        }
        let count = match list.length {
            Length::End => {
                let bytes = second.checked_sub(first)?;
                bytes.is_multiple_of(list.step.into()).then_some(())?;
                bytes / u64::from(list.step)
            }
            Length::Count => second & 0xFFFF_FFFF,
            Length::RoomCount => second >> 32,
            Length::Slots => return None,
        };
        // A list has no use for more, and a wrong one can tell any number.
        let all = kind.members.len() as u64;
        (count >= SHORTEST as u64 && count <= all * 2).then_some(())?;
        (count as f64 >= all as f64 * MOST_OF_IT).then_some(())?;
        let step = u64::from(list.step);
        let entries: Vec<u64> = (0..count).map(|i| first + i * step).collect();
        let things = if list.in_place {
            entries
        } else {
            moment.words_at(&entries)
        };
        let right = things.iter().filter(|&&t| kinds.of(t) == Some(goal.kind()));
        Some(right.count() * 10 >= things.len() * 9)
    };
    match looks {
        Looks::Copies(moments) => moments.iter().all(|m| arrives(m) == Some(true)),
        Looks::Running { game, .. } => arrives(game) == Some(true),
    }
}

/// Where a way without a list leads right now.
pub(super) fn walk(moment: &Moment<'_>, base: u64, way: &Way) -> Option<u64> {
    let read = |at: u64| -> Option<u64> {
        let mut word = [0; 8];
        moment.read(at, &mut word).then(|| u64::from_le_bytes(word))
    };
    let mut at = read(base + way.global)?;
    for step in &way.steps {
        at = read(at.checked_add(step.offset.into())?)?;
    }
    Some(at)
}

/// Tells the class of each object on the way.
pub(super) fn say_classes(
    moment: &Moment<'_>,
    base: u64,
    way: &mut Way,
    name: &dyn Fn(u64) -> Option<String>,
) {
    let read = |at: u64| moment.words_at(&[at])[0];
    let mut at = read(base + way.global);
    for step in &mut way.steps {
        let table = read(at);
        let end = moment.end_of(base).unwrap_or(base);
        if (base..end).contains(&table) && moment.place(table) == Place::Fixed {
            step.table = Some(table - base);
            step.of = name(table);
        }
        at = read(at.wrapping_add(step.offset.into()));
    }
}
