//! What is followed by its address while one start of the game lasts: numbers that the screen
//! shows, and things that somebody moves.
//!
//! [`numbers`](super::numbers) looks only where the map leads. The player of a large game can be
//! one of many people, and the map leads to no single one of those. So the whole memory is
//! searched as well. That leaves addresses, which are of no use in the next start, and the ways
//! from the program to them, which are.

use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Serialize};

use super::ids::number;
use super::numbers::{Found, Numbers, Shown, Spot};
use crate::living::memory::Moment;
use crate::living::names::ValueType;
use crate::living::pools::{pools, Pool};
use crate::living::trace::{apart, length, paths, places, spots, Does, Eyes, Path, Walker};

/// Places that a first number may leave.
const MOST: usize = 2_000_000;
/// Places that ways are looked for.
const FEW: usize = 40;
/// Places at one spot that ways are looked for, as so many copies of a position tell the same.
const SPOT: usize = 1000;
/// Pointers besides the global on the way to a number, and to a thing.
const DEEP: [usize; 2] = [3, 2];
/// Spots that ways are looked for, as more than the thing can move when it does.
const SPOTS: usize = 3;
/// Places of a spot that a thing in a pool has, or it is only there by chance.
const COPIES: usize = 2;
/// Seconds that something may lag behind and still count as the thing itself.
const LAG: f32 = 0.3;
/// Ways to each spot that are kept.
const WAYS: usize = 60;

/// Bytes of an object, by its table from the start of the program.
pub type Sizes = HashMap<u64, u32>;

/// What is followed in one start of the game.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Traces {
    /// Always [`Traces::SCHEMA`], so that nobody shares this file by accident.
    #[serde(default)]
    pub schema: String,
    /// The start of the game that the addresses belong to, by its time.
    pub start: u64,
    /// Numbers, by the ID that they are shown for.
    #[serde(default)]
    pub numbers: BTreeMap<String, Trace>,
    /// Places that did what a thing did, by its name.
    #[serde(default)]
    pub walkers: BTreeMap<String, Vec<Walker>>,
}

/// The addresses that had every number so far.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Trace {
    /// The numbers, one after the other.
    pub shown: Vec<String>,
    /// Where they were.
    pub places: Vec<Here>,
}

/// A number at an address.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Here {
    /// The address.
    pub at: u64,
    /// How it is kept there.
    #[serde(rename = "type")]
    pub value: ValueType,
    /// How much the game has for one on the screen.
    pub divide: u32,
    /// It changed together with the screen.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub moved: bool,
}

impl Here {
    fn fits(&self, bytes: [u8; 8], shown: Shown) -> bool {
        shown.fits(number(bytes, self.value), self.divide, false)
    }
}

impl Trace {
    /// Looks for a number: the first one in all of the game's memory, and each further one where
    /// all before it were.
    ///
    /// # Errors
    /// Says why this number does not help.
    pub fn look(&mut self, moment: &Moment<'_>, text: &str) -> Result<Found, String> {
        let shown = Shown::parse(text).ok_or("this is no number")?;
        if self.shown.is_empty() {
            let found = places(moment, &|at, bytes| {
                let forms = shown.forms().iter();
                let here = forms.map(|&(value, divide, _)| Here {
                    at,
                    value,
                    divide,
                    moved: false,
                });
                here.filter(|h| at.is_multiple_of(h.value.size().into()) && h.fits(bytes, shown))
                    .collect()
            });
            if found.is_empty() {
                return Ok(Found::Nowhere(0));
            }
            if found.len() > MOST {
                return Err(format!(
                    "{} places in memory have this number. Take a rarer one",
                    found.len()
                ));
            }
            self.places = found.into_iter().map(|(_, here)| here).collect();
            self.shown.push(text.into());
            return Ok(Found::Left(self.places.len()));
        }
        let before: Vec<Shown> = self.shown.iter().filter_map(|s| Shown::parse(s)).collect();
        let at: Vec<u64> = self.places.iter().map(|p| p.at).collect();
        let rows = moment.gather(&at, 8);
        let mut left = Vec::new();
        for (i, here) in self
            .places
            .iter()
            .enumerate()
            .filter(|(i, _)| rows.read[*i])
        {
            let bytes = rows.word(i, 0).to_le_bytes();
            if here.fits(bytes, shown) {
                let moved = here.moved || before.iter().any(|b| !here.fits(bytes, *b));
                left.push(Here { moved, ..*here });
            }
        }
        if left.is_empty() {
            return Ok(Found::Nowhere(self.places.len()));
        }
        self.places = left;
        if self.shown.iter().any(|s| s == text) {
            return Ok(Found::Same(self.places.len()));
        }
        self.shown.push(text.into());
        Ok(Found::Left(self.places.len()))
    }

    /// Whether so few places are left that it is worth to look for ways to them.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.places.len() <= FEW && self.places.iter().any(|p| p.moved)
    }

    /// The ways to the places that are left. Those that leave an object on the way come last.
    #[must_use]
    pub fn spots(&self, moment: &Moment<'_>, base: u64, sizes: &Sizes) -> Vec<Spot> {
        let left: Vec<&Here> = self.places.iter().filter(|p| p.moved).collect();
        let spot = |here: &Here, global: u64| Spot {
            kind: None,
            global: Some(global),
            steps: None,
            from: Vec::new(),
            offset: 0,
            value: here.value,
            divide: here.divide,
            minutes_behind: false,
            moved: true,
            saved: false,
        };
        let own = |here: &Here| moment.is_in(base, here.at).then(|| here.at - base);
        let mut out: Vec<Spot> = (left.iter())
            .filter_map(|h| Some(spot(h, own(h)?)))
            .collect();
        let far: Vec<&Here> = left.into_iter().filter(|h| own(h).is_none()).collect();
        let at: Vec<u64> = far.iter().map(|h| h.at).collect();
        let word = |at: u64| Some(moment.words_at(&[at])[0]);
        let mut led: Vec<(bool, Spot)> = (far.iter().zip(paths(moment, base, &at, DEEP[0])))
            .flat_map(|(h, paths)| {
                paths.into_iter().map(move |p| {
                    let leaves = p.leaves(base, &word, sizes);
                    let spot = Spot {
                        offset: p.offset,
                        ..spot(h, p.global)
                    };
                    let steps = Some(p.steps);
                    (leaves, Spot { steps, ..spot })
                })
            })
            .collect();
        led.sort_by_key(|(leaves, s)| {
            let steps = s.steps.as_deref().unwrap_or_default();
            let far = steps.iter().sum::<u32>() + s.offset;
            (*leaves, steps.len(), far, s.global)
        });
        out.extend(led.into_iter().map(|l| l.1));
        out
    }
}

impl Traces {
    /// What this file is.
    pub const SCHEMA: &str = "sledgehammer.library-traces/1";

    /// Forgets the addresses of another start of the game. Says whether there were any.
    pub fn begin(&mut self, start: u64) -> bool {
        self.schema = Self::SCHEMA.into();
        let other = self.start != start;
        if other {
            self.numbers.clear();
            self.walkers.clear();
        }
        std::mem::replace(&mut self.start, start) != 0 && other
    }
}

/// How the program gets to a thing that somebody moved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WayTo {
    /// The way. Its offset is where the position stands in the thing.
    pub path: Path,
    /// Which of the spots it leads to. The first is where most of what moved is.
    #[serde(default)]
    pub spot: usize,
    /// Copies of the position that the same object has.
    pub copies: usize,
    /// Its table of virtual functions, from the start of the program.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub table: Option<u64>,
}

impl WayTo {
    /// What to write into `answers.json` for it.
    #[must_use]
    pub fn answer(&self) -> String {
        format!(
            "\"global\": \"{:#x}\", \"steps\": {:?}",
            self.path.global, self.path.steps
        )
    }
}

/// A thing that somebody lets walk and stand, such as the player.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Walk {
    /// The start of the game that the addresses belong to, by its time.
    pub start: u64,
    /// What it did in this start of the game.
    pub did: Vec<Does>,
    /// Places that did the same. They are kept in [`Traces`], as they are many.
    #[serde(skip)]
    pub places: Vec<Walker>,
    /// The ways to it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ways: Vec<WayTo>,
    /// Table of what it is one of many of in a pool, from the start of the program.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub table: Option<u64>,
    /// The ways were right after the game was started again.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub restarted: bool,
}

/// What came of a walk or of standing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Moved {
    /// So many places did the same every time, and so many of them are at one spot.
    Places(usize, usize),
    /// The same, and so many ways lead to the thing.
    Ways(usize),
    /// So many ways from an earlier start of the game are right in this one.
    Held(usize),
    /// Nothing did this. Everything is as it was before.
    Nothing,
}

impl Walk {
    /// Looks at the game while the thing does this.
    ///
    /// # Errors
    /// When the walk has to come first.
    pub fn look(
        &mut self,
        eyes: &Eyes<'_, '_>,
        base: u64,
        start: u64,
        does: Does,
        sizes: &Sizes,
    ) -> Result<Moved, String> {
        if self.start != start {
            self.start = start;
            self.did.clear();
            self.places.clear();
            self.restarted = false;
        }
        // Ways from another start only have to be tried.
        if self.places.is_empty() && !self.ways.is_empty() {
            let word = |at: u64| Some(eyes.now().words_at(&[at])[0]);
            let there: Vec<Option<u64>> = (self.ways.iter())
                .map(|w| w.path.place(base, &word).filter(|a| eyes.now().is_live(*a)))
                .collect();
            let mut at: Vec<u64> = there.iter().flatten().copied().collect();
            at.sort_unstable();
            at.dedup();
            let all: Vec<Walker> = (at.into_iter())
                .map(|address| Walker {
                    address,
                    at: [0.0; 3],
                    speed: 0.0,
                    by: [0.0; 3],
                })
                .collect();
            let good = eyes.watch(Some(&all), does);
            let good = |a: &Option<u64>| good.iter().any(|w| Some(w.address) == *a);
            let mut held = there.iter().map(good);
            let mut ways = self.ways.clone();
            ways.retain(|_| held.next() == Some(true));
            if !ways.is_empty() {
                self.ways = ways;
                self.did.push(does);
                self.restarted = [Does::Walks, Does::Stands]
                    .iter()
                    .all(|d| self.did.contains(d));
                return Ok(Moved::Held(self.ways.len()));
            }
            if does == Does::Stands {
                return Ok(Moved::Nothing);
            }
            // None is right any more, so the search begins again.
        }
        if self.places.is_empty() && does == Does::Stands {
            return Err("begin with the walk: everything that stands still looks alike".into());
        }
        let known = (!self.places.is_empty()).then_some(self.places.as_slice());
        let left = eyes.watch(known, does);
        if left.is_empty() {
            return Ok(Moved::Nothing);
        }
        self.ways.clear();
        self.places = left;
        self.did.push(does);
        let spots = spots(&self.places, SPOTS);
        let count = Moved::Places(self.places.len(), spots.first().map_or(0, Vec::len));
        if !self.did.contains(&Does::Stands) || self.did.len() < 3 {
            return Ok(count);
        }
        self.table = None;
        let pools = pools(eyes.now());
        for (n, spot) in spots.iter().enumerate() {
            let one = one_of(eyes.now(), &pools, spot);
            // The other spots can be something else that went along.
            if let Some(one) = one.filter(|one| n == 0 && eyes.now().is_in(base, one.table)) {
                self.table = Some(one.table - base);
            }
            let at = one.map(|one| one.at);
            let ways = ways_to(eyes.now(), base, spot, at, sizes).into_iter();
            self.ways.extend(ways.map(|w| WayTo { spot: n, ..w }));
        }
        Ok(match self.ways.len() {
            0 => count,
            n => Moved::Ways(n),
        })
    }

    /// The way to take, once it was right after a restart.
    #[must_use]
    pub fn best(&self) -> Option<&WayTo> {
        self.ways.first().filter(|_| self.restarted)
    }
}

/// The thing in a pool that a spot is about.
#[derive(Debug, Clone, Copy)]
pub(super) struct One {
    pub(super) table: u64,
    /// Where it is.
    at: [f32; 3],
}

/// Where the places of a spot in each thing say that it is.
type Places = BTreeMap<u64, Vec<[f32; 3]>>;

/// The thing in a pool that has the most places of a spot. The player is often one of the people
/// there. A game can keep the parts of a person in more pools, all at the same number, so a number
/// that has places in more of them counts more.
pub(super) fn one_of(moment: &Moment<'_>, pools: &[Pool], spot: &[Walker]) -> Option<One> {
    let mut has: BTreeMap<(u32, u32), Places> = BTreeMap::new();
    for walker in spot {
        for pool in pools {
            let Some(thing) = pool.thing(walker.address) else {
                continue;
            };
            let same = has.entry((pool.room, pool.number(thing))).or_default();
            same.entry(thing).or_default().push(walker.at);
        }
    }
    let places = |all: &Places| all.values().map(Vec::len).sum::<usize>();
    let (_, parts) =
        (has.into_iter()).max_by_key(|(n, all)| (all.len(), places(all), Reverse(*n)))?;
    let (thing, all) = (parts.into_iter()).max_by_key(|(t, all)| (all.len(), Reverse(*t)))?;
    // The place that the others are nearest to.
    let far = |at: &[f32; 3]| all.iter().map(|to| length(apart(*at, *to))).sum::<f32>();
    let at = (all.iter()).min_by(|a, b| far(a).total_cmp(&far(b)))?;
    (all.len() >= COPIES).then(|| One {
        table: moment.words_at(&[thing])[0],
        at: *at,
    })
}

/// The ways to the object that has a position, the short ones first. Of those, the ones to an
/// object with a table and with more copies of the position are better. Those that leave an object
/// on the way come last. What is nearest to `at` comes first: something that only follows the thing
/// is behind it while it walks.
fn ways_to(
    moment: &Moment<'_>,
    base: u64,
    spot: &[Walker],
    at: Option<[f32; 3]>,
    sizes: &Sizes,
) -> Vec<WayTo> {
    // What lags less than that is about as near. A part of what it goes in a second.
    let lag = spot.first().map_or(1.0, |w| w.speed.max(0.1) * LAG);
    let there: BTreeMap<u64, [f32; 3]> = spot.iter().map(|w| (w.address, w.at)).collect();
    let goals: Vec<u64> = spot.iter().take(SPOT).map(|w| w.address).collect();
    let mut objects: BTreeMap<(u64, Vec<u32>), Vec<u32>> = BTreeMap::new();
    for path in paths(moment, base, &goals, DEEP[1]).into_iter().flatten() {
        let offsets = objects.entry((path.global, path.steps)).or_default();
        offsets.push(path.offset);
    }
    let word = |at: u64| Some(moment.words_at(&[at])[0]);
    let mut out: Vec<(bool, u32, WayTo)> = (objects.into_iter())
        .map(|((global, steps), mut offsets)| {
            offsets.sort_unstable();
            offsets.dedup();
            let path = Path {
                global,
                steps,
                offset: offsets[0],
            };
            let table = path.object(base, &word).and_then(word);
            let way = WayTo {
                spot: 0,
                table: table.filter(|&t| moment.is_in(base, t)).map(|t| t - base),
                copies: offsets.len(),
                path,
            };
            let object = way.path.object(base, &word);
            let here = object.and_then(|o| {
                let of = |offset: &u32| there.get(&(o + u64::from(*offset)));
                offsets.iter().find_map(of)
            });
            let far = at.zip(here).map_or(0.0, |(a, b)| length(apart(a, *b)));
            (way.path.leaves(base, &word, sizes), (far / lag) as u32, way)
        })
        .collect();
    out.sort_by_key(|(leaves, far, w)| {
        let steps = w.path.steps.len();
        let copies = Reverse(w.copies);
        (
            *leaves,
            *far,
            w.table.is_none(),
            steps,
            copies,
            w.path.offset,
            w.path.global,
        )
    });
    out.truncate(WAYS);
    out.into_iter().map(|w| w.2).collect()
}

/// Joins what the search of all memory found with what the map led to.
pub fn join(
    numbers: &mut Numbers,
    trace: &Trace,
    moment: &Moment<'_>,
    base: u64,
    sizes: &Sizes,
) -> usize {
    if !trace.is_ready() || numbers.places.iter().any(|p| p.steps.is_some()) {
        return 0;
    }
    let spots = trace.spots(moment, base, sizes);
    let count = spots.len();
    if count > 0 {
        numbers.take_in(&trace.shown, spots);
    }
    count
}
