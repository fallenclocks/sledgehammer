//! Finds a value that has no name by what the game's screen shows.
//!
//! This looks in the things that the program itself leads to, such as the player, in what those
//! always lead to, and in the program's own data, where many games keep the clock. A few numbers
//! one after the other leave one place there, where a search of the whole memory leaves many.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use serde::{Deserialize, Serialize};

use super::ids::number;
use super::join::Known;
use crate::living::names::ValueType;
use crate::living::trace::Path;

/// Places that are kept. With more, the number was too common, such as 0 or 1.
const KEPT: usize = 20_000;
/// Things that are told for a place.
const FROM: usize = 4;
/// Bytes of a thing that are looked at.
const LARGEST: usize = 0x4000;
/// Minutes that a game's clock may have gone on since somebody read it.
const LATE: u32 = 10;
/// Minutes of a day.
const DAY: f64 = 1440.0;
/// A minute, and what a decimal can be off.
const MINUTE: f64 = 1.01;
/// How often a clock is looked at, and twice as often when nothing runs.
const LOOKS: usize = 8;
/// Minutes that a clock runs on meanwhile.
const FAR: f64 = 2.0;
/// How much faster than real time a decimal has to run when it did not come that far.
const FASTER: f64 = 1.5;
/// Minutes between two times on the screen that tell clocks apart. Another pace is too far off by
/// then.
const APART: u32 = 30;
/// More places than this are no copies of one value.
const COPIES: usize = 20;
/// Minutes in half a day.
const NOON: u32 = 12 * 60;

/// What a screen shows: a number, an amount with cents, or a time of day.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Shown {
    /// A number.
    Number(f64),
    /// A number with two places behind the point. Games keep money as a whole number of cents.
    Cents(f64),
    /// Minutes since midnight. A screen that shows 12 hours can mean two times.
    Time(u32),
}

/// Takes out the commas of `138,451`. A comma at another place can be a point, so that is no
/// number.
fn without_thousands(text: &str) -> Option<String> {
    let whole = text.split_once('.').map_or(text, |(whole, _)| whole);
    let mut groups = whole.trim_start_matches('-').split(',');
    let first = groups.next()?.len();
    let mut rest = groups.peekable();
    let good = rest.peek().is_none() || (1..=3).contains(&first) && rest.all(|g| g.len() == 3);
    (good && !text[whole.len()..].contains(',')).then(|| text.replace(',', ""))
}

impl Shown {
    /// Reads `417`, `1,417`, `41.25` or `12:16`.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        if let Some((hours, minutes)) = text.split_once(':') {
            let (h, m): (u32, u32) = (hours.parse().ok()?, minutes.parse().ok()?);
            return (h < 24 && m < 60).then_some(Self::Time(h * 60 + m));
        }
        let text = &without_thousands(text)?;
        let number: f64 = text.parse().ok().filter(|n: &f64| n.is_finite())?;
        let cents = text.split_once('.').is_some_and(|(_, c)| c.len() == 2);
        Some(if cents {
            Self::Cents(number)
        } else {
            Self::Number(number)
        })
    }

    /// Whether `has` is what the screen shows. The game has `divide` for each one on the screen,
    /// such as 60 for hours that are kept in minutes. A `whole` number of hours has no minutes.
    ///
    /// A screen rounds, and some games round up so that nobody has 0 health and lives.
    #[must_use]
    pub fn fits(self, has: f64, divide: u32, whole: bool) -> bool {
        let shown = has / f64::from(divide.max(1));
        match self {
            Self::Number(n) => [shown, shown.round(), shown.floor(), shown.ceil()].contains(&n),
            Self::Cents(n) if divide == 100 => (n * 100.0).round() == has.round(),
            Self::Cents(n) => (shown * 100.0).round() == (n * 100.0).round(),
            Self::Time(from) => {
                let other = (from < NOON + 60).then_some((from + NOON) % (2 * NOON));
                [Some(from), other].into_iter().flatten().any(|from| {
                    if whole && divide <= 1 {
                        return (from..=from + LATE).any(|t| f64::from(t / 60) == has);
                    }
                    let minutes = shown * 60.0;
                    // A decimal can be a little below what it stands for.
                    minutes > f64::from(from) - 0.01 && minutes < f64::from(from + LATE + 1)
                })
            }
        }
    }

    /// How a value can stand for this: its type, by what it is divided, and whether it is a whole
    /// number of hours with the minutes behind it.
    pub(super) fn forms(self) -> &'static [(ValueType, u32, bool)] {
        use ValueType::{F32, F64, I32};
        match self {
            Self::Number(_) => &[(F32, 1, false), (I32, 1, false), (F64, 1, false)],
            Self::Cents(_) => &[(F32, 1, false), (I32, 100, false), (F64, 1, false)],
            Self::Time(_) => &[
                (I32, 1, true),
                (F32, 1, false),
                (F64, 1, false),
                (I32, 60, false),
                (F32, 60, false),
                (I32, 3600, false),
                (F32, 3600, false),
                (F64, 3600, false),
            ],
        }
    }
}

/// Two observations must differ in value, not just in formatting. Reject a
/// malformed or mixed clock / scalar series rather than silently dropping a row.
#[must_use]
pub fn changed(readings: &[String]) -> bool {
    let mut first = None;
    let mut different = false;
    for text in readings {
        let item = match Shown::parse(text) {
            Some(Shown::Number(n) | Shown::Cents(n)) => (false, n),
            Some(Shown::Time(t)) => (true, f64::from(t)),
            None => return false,
        };
        let reference = first.get_or_insert(item);
        if reference.0 != item.0 {
            return false;
        }
        different |= reference.1 != item.1;
    }
    different
}

/// Places that had each number that the screen showed.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Numbers {
    /// The numbers, one after the other.
    pub shown: Vec<String>,
    /// The places that had them all.
    pub places: Vec<Spot>,
    /// Multiple routes resolved to the same field and representation at the
    /// last successful comparison. Never persist the process address itself.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub same_field: bool,
    /// A comparison did not fit, or a session had only approximate matches.
    /// Retain candidates for inspection until a fresh search.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub uncertain: bool,
    /// They were found in one start of the game and were right in another.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub restarted: bool,
    /// They were watched for a while, and ran on together like a clock.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ran: bool,
}

/// A place in what a thing leads to, or in the program's own data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Spot {
    /// The kind of the map that has it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<usize>,
    /// Or where it is from the start of the program.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub global: Option<u64>,
    /// With these, the global holds an address: what to add before each further address is
    /// read. The value is `offset` behind the last.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub steps: Option<Vec<u32>>,
    /// Single things that lead to it, by their place in the map, the nearest first, and the
    /// pointers to follow from each.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub from: Vec<(usize, Vec<u32>)>,
    /// Bytes from the start of the object.
    #[serde(default)]
    pub offset: u32,
    /// How the number is kept there.
    #[serde(rename = "type")]
    pub value: ValueType,
    /// How much the game has for one on the screen, such as 100 for an amount kept in cents.
    #[serde(default = "one", skip_serializing_if = "is_one")]
    pub divide: u32,
    /// It is the hour, and the minutes stand behind it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub minutes_behind: bool,
    /// It changed together with the screen.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub moved: bool,
    /// The function that saves the game takes the number from here.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub saved: bool,
}

pub(super) const fn one() -> u32 {
    1
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde asks for it
pub(super) const fn is_one(n: &u32) -> bool {
    *n == 1
}

impl Spot {
    /// Whether it is what the screen shows, given the 8 bytes there.
    fn fits(&self, bytes: [u8; 8], shown: Shown) -> bool {
        if self.minutes_behind {
            let [hours, minutes] = halves(bytes);
            let time = (0..24).contains(&hours) && (0..60).contains(&minutes);
            return time && shown.fits(f64::from(hours * 60 + minutes), 60, true);
        }
        shown.fits(number(bytes, self.value), self.divide, false)
    }

    /// What the screen shows when these bytes are there.
    #[must_use]
    pub fn shows(&self, bytes: [u8; 8]) -> f64 {
        number(bytes, self.value) / f64::from(self.divide.max(1))
    }

    /// Whether it changes only when a minute is over.
    fn whole_minutes(&self) -> bool {
        self.minutes_behind || (self.value == ValueType::I32 && self.divide == 60)
    }

    /// Minutes from midnight, when what is there can be a time.
    fn minutes(&self, bytes: [u8; 8]) -> Option<f64> {
        let minutes = if self.minutes_behind {
            let [hours, minutes] = halves(bytes);
            let time = (0..24).contains(&hours) && (0..60).contains(&minutes);
            f64::from(time.then_some(hours * 60 + minutes)?)
        } else {
            number(bytes, self.value) / f64::from(self.divide.max(1)) * 60.0
        };
        (0.0..=DAY).contains(&minutes).then_some(minutes)
    }

    /// What to write into `answers.json` for it.
    #[must_use]
    pub fn answer(&self) -> String {
        let place = match (self.global, self.kind) {
            (Some(global), _) => match &self.steps {
                None => format!("\"global\": \"{global:#x}\""),
                Some(steps) => format!(
                    "\"global\": \"{global:#x}\", \"steps\": {steps:?}, \"offset\": {}",
                    self.offset
                ),
            },
            (_, kind) => format!(
                "\"kind\": {}, \"offset\": {}",
                kind.unwrap_or_default(),
                self.offset
            ),
        };
        let value = format!("{:?}", self.value).to_lowercase();
        let divide = match self.divide {
            1 => String::new(),
            n => format!(", \"divide\": {n}"),
        };
        let minutes = match self.minutes_behind {
            true => ", \"minutes_behind\": true",
            false => "",
        };
        format!("{place}, \"type\": \"{value}\"{divide}{minutes}")
    }

    /// What speaks for it more than for others.
    #[must_use]
    pub const fn hint(&self) -> &'static str {
        if self.saved {
            " (the save is written from here)"
        } else if self.minutes_behind {
            " (the hour, and the minute stands behind it)"
        } else {
            ""
        }
    }
}

fn halves(b: [u8; 8]) -> [i32; 2] {
    [
        i32::from_le_bytes([b[0], b[1], b[2], b[3]]),
        i32::from_le_bytes([b[4], b[5], b[6], b[7]]),
    ]
}

/// What came of a number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Found {
    /// This many places have had every number so far.
    Left(usize),
    /// The same, and the screen showed nothing new, so it could not tell them apart.
    Same(usize),
    /// No place that was left has it. Everything is as it was before.
    Nowhere(usize),
}

/// Where to look.
pub struct Where<'a> {
    /// Things with a way to them: each with its global and the pointers from there.
    pub roots: &'a [(usize, u64, Vec<u32>)],
    /// The program's own data that it can change: where each part is from its start, and what is
    /// in it now. Only the first number needs it.
    pub program: &'a [(u64, Vec<u8>)],
    /// Where the program is.
    pub base: u64,
    /// Reads 8 bytes at an address.
    pub word: &'a dyn Fn(u64) -> Option<[u8; 8]>,
    /// Lets the game run on, and says for how many seconds. None when it cannot.
    pub wait: Option<&'a dyn Fn() -> Option<f64>>,
}

impl Where<'_> {
    /// The object behind a thing.
    fn object(&self, thing: usize, path: &[u32]) -> Option<u64> {
        let (_, global, steps) = self.roots.iter().find(|r| r.0 == thing)?;
        let mut at = u64::from_le_bytes((self.word)(self.base + global)?);
        for &step in steps.iter().chain(path) {
            at = u64::from_le_bytes((self.word)(at.checked_add(step.into())?)?);
        }
        Some(at)
    }

    fn location(&self, spot: &Spot) -> Option<u64> {
        if let Some(global) = spot.global {
            let Some(steps) = &spot.steps else {
                return self.base.checked_add(global);
            };
            let path = Path {
                global,
                steps: steps.clone(),
                offset: spot.offset,
            };
            let word = |at: u64| Some(u64::from_le_bytes((self.word)(at)?));
            return path.place(self.base, &word);
        }
        let to = |(thing, path): &(usize, Vec<u32>)| self.object(*thing, path);
        let at = spot.from.iter().find_map(to)?;
        at.checked_add(spot.offset.into())
    }

    fn bytes(&self, spot: &Spot) -> Option<[u8; 8]> {
        (self.word)(self.location(spot)?)
    }
}

impl Numbers {
    /// The places that can be it. Where the save is written from beats what only shows the same,
    /// such as a copy for the screen.
    pub fn counted(&self) -> impl Iterator<Item = &Spot> {
        let some = self.places.iter().any(|p| p.saved);
        self.places.iter().filter(move |p| p.saved || !some)
    }

    /// More than one candidate, without evidence that all read one field.
    #[must_use]
    pub fn ambiguous(&self) -> bool {
        self.counted().count() > 1 && !self.same_field
    }

    /// Where the candidates are right now, when knowing which of them is saved would help: to
    /// tell them apart, or to tell two bytes from four.
    #[must_use]
    pub fn open(&self, at: &Where) -> Vec<u64> {
        const MANY: usize = 24;
        let open = !self.ran && self.places.iter().all(|p| !p.saved);
        let good = |p: &Spot| p.moved && self.holds(p);
        if !open || !changed(&self.shown) || !self.places.iter().all(good) {
            return Vec::new();
        }
        let all: Option<BTreeSet<u64>> = self.places.iter().map(|p| at.location(p)).collect();
        let all = all.filter(|all| all.len() <= MANY).unwrap_or_default();
        all.into_iter().collect()
    }

    /// The one to take first. Of several ways to one place, that is the one whose last object
    /// starts nearest to it: a way that only holds by chance mostly comes from an object in front,
    /// over its end.
    fn sort(&mut self) {
        let same = self.same_field;
        self.places.sort_by_key(|p| {
            let way = (p.steps.is_some(), p.offset, p.steps.as_ref().map(Vec::len));
            (!p.saved, same.then_some(way))
        });
    }

    /// Takes in that the save is written from these places: address and type. Returns how many
    /// of the candidates that are.
    pub fn saved_from(&mut self, at: &Where, cells: &[(u64, ValueType)]) -> usize {
        let mut locations = BTreeSet::new();
        for spot in &mut self.places {
            let Some(place) = at.location(spot) else {
                continue;
            };
            for &(cell, value) in cells.iter().filter(|c| c.0 == place) {
                // Two bytes with nothing behind them look like four.
                let short = spot.value == ValueType::I32 && value == ValueType::I16;
                if spot.value == value || short {
                    spot.value = value;
                    spot.saved = true;
                    locations.insert(cell);
                }
            }
        }
        if !locations.is_empty() {
            self.same_field = locations.len() == 1;
            self.sort();
            // What did not fit before was read in the wrong size, or was a copy.
            self.uncertain = false;
        }
        locations.len()
    }

    /// One matching field after it changed with the screen. Keep all paths
    /// for later comparisons in case they diverge on another load.
    #[must_use]
    pub fn sure(&self) -> Option<&Spot> {
        let first = self.places.first()?;
        (!self.uncertain
            && !self.ambiguous()
            && changed(&self.shown)
            && self.counted().all(|p| {
                p.moved
                    && self.holds(p)
                    && (p.value, p.divide, p.minutes_behind)
                        == (first.value, first.divide, first.minutes_behind)
            }))
        .then_some(first)
    }

    /// The first candidate to review after enough observations. Several
    /// synchronised fields can still agree. Use `sure` for a unique match.
    #[must_use]
    pub fn best(&self) -> Option<&Spot> {
        let enough = match self.ran {
            true => self.minutes_apart() >= APART,
            // Another start of the game tells as much as another number.
            false => self.shown.len() + usize::from(self.restarted) >= 3,
        };
        let copies = enough && self.places.len() <= COPIES && self.places.iter().all(|p| p.moved);
        self.sure()
            .or_else(|| self.places.first().filter(|s| copies && self.holds(s)))
    }

    /// A way that was found backwards from an address can hold by chance, until the game was
    /// started again.
    const fn holds(&self, spot: &Spot) -> bool {
        spot.steps.is_none() || self.restarted
    }

    /// Takes in places that the search of all memory left, with the ways to them.
    pub fn take_in(&mut self, shown: &[String], spots: Vec<Spot>) {
        // Those that are here already had only the numbers since they were found.
        self.places.retain(|p| p.moved && p.steps.is_none());
        let here: HashSet<u64> = self.places.iter().filter_map(|p| p.global).collect();
        let known = |s: &Spot| s.steps.is_none() && s.global.is_some_and(|g| here.contains(&g));
        let new: Vec<Spot> = spots.into_iter().filter(|s| !known(s)).collect();
        if new.is_empty() {
            return; // What is known of them stays, such as the numbers they had before a restart.
        }
        self.places.extend(new);
        self.same_field = false;
        self.shown = shown.to_vec();
        self.restarted = false;
    }

    /// The most minutes between the first time on the screen and another, on a clock of 12 hours.
    fn minutes_apart(&self) -> u32 {
        let mut times = self.shown.iter().filter_map(|s| match Shown::parse(s) {
            Some(Shown::Time(minutes)) => Some(minutes % NOON),
            _ => None,
        });
        let first = times.next().unwrap_or_default();
        let apart = times.map(|t| t.abs_diff(first).min(NOON - t.abs_diff(first)));
        apart.max().unwrap_or_default()
    }

    /// Things that lead to the places that are left, those that lead to the most of them first,
    /// by their place in the map.
    #[must_use]
    pub fn led_by(&self) -> Vec<usize> {
        let mut led: BTreeMap<usize, usize> = BTreeMap::new();
        for (thing, _) in self.places.iter().flat_map(|p| &p.from) {
            *led.entry(*thing).or_default() += 1;
        }
        let mut led: Vec<(usize, usize)> = led.into_iter().collect();
        led.sort_by_key(|&(thing, places)| (std::cmp::Reverse(places), thing));
        led.into_iter().map(|(thing, _)| thing).collect()
    }

    /// Looks for what the screen shows. The first time everywhere in the things at the end of the
    /// roots, in what they lead to and in the program's data, and after that only at the places
    /// that are left.
    ///
    /// # Errors
    /// Says why this number does not help.
    pub fn look(&mut self, known: &Known, at: &Where, text: &str) -> Result<Found, String> {
        let shown = Shown::parse(text).ok_or("this is no number and no time")?;
        if self.shown.is_empty() {
            let left = hours_first(first(known, at, shown));
            if left.is_empty() {
                return Ok(Found::Nowhere(0));
            }
            let (left, ran) = running(at, left, shown);
            if left.len() > KEPT {
                return Err(format!(
                    "{} places have this number. Take a rarer one",
                    left.len()
                ));
            }
            self.shown.push(text.into());
            self.places = left;
            self.same_field = false;
            self.ran = ran;
            return Ok(Found::Left(self.places.len()));
        }
        let before: Vec<Shown> = self.shown.iter().filter_map(|s| Shown::parse(s)).collect();
        let mut left = Vec::new();
        let mut keys = Vec::new();
        let saved = self.places.iter().any(|p| p.saved);
        for spot in &self.places {
            let Some(location) = at.location(spot) else {
                continue;
            };
            let Some(bytes) = (at.word)(location).filter(|b| spot.fits(*b, shown)) else {
                continue;
            };
            if spot.saved || !saved {
                keys.push((location, spot.value, spot.divide, spot.minutes_behind));
            }
            let mut spot = spot.clone();
            spot.moved |= before.iter().any(|b| !spot.fits(bytes, *b));
            left.push(spot);
        }
        if left.is_empty() || keys.is_empty() {
            // Also when only copies of the saved place have it.
            self.uncertain = true;
            self.same_field = false;
            return Ok(Found::Nowhere(self.places.len()));
        }
        if !self.ran {
            (left, self.ran) = running(at, left, shown);
        }
        let new = !self.shown.iter().any(|s| s == text);
        if new {
            self.shown.push(text.into());
        }
        self.places = left;
        let count = self.places.len();
        self.same_field = count > 1 && keys.iter().all(|k| *k == keys[0]);
        self.sort();
        Ok(if new {
            Found::Left(count)
        } else {
            Found::Same(count)
        })
    }
}

/// A place that is watched, and how it moved.
struct Watched {
    spot: Spot,
    /// Minutes that it ran on in each look.
    steps: Vec<f64>,
    /// The time that it had at first, and the last time.
    start: f64,
    last: f64,
}

impl Watched {
    fn far(&self) -> f64 {
        self.steps.iter().sum()
    }

    /// Whether it ran on, and always as fast. Many programs count real seconds in many places,
    /// and a game's clock runs faster than those.
    fn runs(&self, seconds: &[f64]) -> bool {
        let pace = self.far() / seconds.iter().sum::<f64>();
        let even = |(step, seconds): (&f64, &f64)| {
            let due = pace * seconds;
            (step - due).abs() <= MINUTE + due / 10.0
        };
        let fast = !self.spot.whole_minutes() && pace * 60.0 >= FASTER;
        (fast || self.far() >= FAR) && self.steps.iter().zip(seconds).all(even)
    }
}

/// Watches places that can be a clock for a while, and says whether any runs like one. Keeps all
/// of those. The likely ones come first: an hour with its minute, then what most others agree
/// with. When none runs, time may stand still, and only those that moved like no clock are
/// gone.
fn running(at: &Where, spots: Vec<Spot>, shown: Shown) -> (Vec<Spot>, bool) {
    let (Shown::Time(from), Some(wait)) = (shown, at.wait) else {
        return (spots, false);
    };
    let now = |spot: &Spot| at.bytes(spot).and_then(|b| spot.minutes(b));
    let mut watched: Vec<Watched> = (spots.into_iter())
        .filter_map(|spot| {
            now(&spot).map(|last| Watched {
                spot,
                start: last,
                steps: Vec::new(),
                last,
            })
        })
        .collect();
    let mut seconds = Vec::new();
    let far = |watched: &[Watched], seconds: &[f64]| {
        let mut far = watched.iter().filter(|w| w.far() >= FAR);
        far.any(|w| w.runs(seconds))
    };
    for look in 0..2 * LOOKS {
        // One that runs far too fast must not end this before a slower one had its time.
        if look >= LOOKS && far(&watched, &seconds) {
            break;
        }
        let Some(passed) = wait() else {
            break;
        };
        seconds.push(passed.max(0.001));
        watched.retain_mut(|w| {
            let Some(time) = now(&w.spot) else {
                return false;
            };
            // Backwards is nearly a day forwards, and no clock runs that far meanwhile.
            let step = (time - w.last).rem_euclid(DAY);
            w.last = time;
            w.steps.push(step);
            step <= f64::from(LATE)
        });
    }
    if seconds.is_empty() {
        return (watched.into_iter().map(|w| w.spot).collect(), false);
    }
    let sure = far(&watched, &seconds);
    let (mut run, rest): (Vec<_>, Vec<_>) = watched.into_iter().partition(|w| w.runs(&seconds));
    // Copies of the clock say the same time and run as far. Counted by whole minutes, with those
    // beside them.
    #[allow(clippy::cast_possible_truncation)]
    let cell = |w: &Watched| (w.start.round() as i32, w.far().round() as i32);
    let mut cells: HashMap<(i32, i32), usize> = HashMap::new();
    for w in &run {
        *cells.entry(cell(w)).or_default() += 1;
    }
    let along = |w: &Watched| -> usize {
        let (start, far) = cell(w);
        let beside = (-1..=1).flat_map(|s| (-1..=1).map(move |f| (start + s, far + f)));
        beside.filter_map(|c| cells.get(&c)).sum()
    };
    // Midnight is also written as 12:10, but noon is as likely and looks less like chance.
    let other_half = |w: &Watched| (w.start - f64::from(from)).rem_euclid(DAY) >= DAY / 2.0;
    run.sort_by_key(|w| {
        let pair = w.spot.minutes_behind;
        (!pair, other_half(w), std::cmp::Reverse(along(w)))
    });
    let ran = !run.is_empty();
    let mut kept: Vec<Spot> = (run.into_iter())
        .map(|w| Spot {
            moved: true,
            ..w.spot
        })
        .collect();
    if !sure {
        // One that only counts whole minutes may not have had its turn yet.
        let later = rest.into_iter().filter(|w| !ran || w.spot.whole_minutes());
        let later: Vec<Spot> = later.map(|w| w.spot).collect();
        if !ran || kept.len() + later.len() <= KEPT {
            kept.extend(later);
        }
    }
    (hours_first(kept), ran)
}

/// Puts an hour with its minute behind it before all others, and leaves out that minute: read
/// alone, it looks like the time from midnight to one.
fn hours_first(spots: Vec<Spot>) -> Vec<Spot> {
    let place = |s: &Spot| (s.kind, s.global.unwrap_or_default() + u64::from(s.offset));
    let (mut hours, others): (Vec<_>, Vec<_>) = spots.into_iter().partition(|s| s.minutes_behind);
    let minutes: HashSet<_> = hours.iter().map(|s| (s.kind, place(s).1 + 4)).collect();
    let alone = |s: &Spot| !(s.divide == 60 && minutes.contains(&place(s)));
    hours.extend(others.into_iter().filter(alone));
    hours
}

fn first(known: &Known, at: &Where, shown: Shown) -> Vec<Spot> {
    let kinds = known.map.as_ref().map_or(&[][..], |m| &m.kinds);
    // Several things can lead to the same object. It counts once.
    let mut objects: BTreeMap<u64, Spot> = BTreeMap::new();
    let blank = |kind, global| Spot {
        kind,
        global,
        steps: None,
        from: Vec::new(),
        offset: 0,
        value: ValueType::I32,
        divide: 1,
        minutes_behind: false,
        moved: false,
        saved: false,
    };
    for (thing, _, _) in at.roots {
        for (kind, path) in known.reach(*thing) {
            if let Some(start) = at.object(*thing, &path) {
                let object = objects
                    .entry(start)
                    .or_insert_with(|| blank(Some(kind), None));
                object.from.push((*thing, path));
            }
        }
    }
    let mut out = Vec::new();
    let mut try_all = |spot: &Spot, place: u64, bytes: [u8; 8]| {
        for &(value, divide, minutes_behind) in shown.forms() {
            if value.size() == 8 && !place.is_multiple_of(8) {
                continue;
            }
            let one = Spot {
                value,
                divide,
                minutes_behind,
                from: Vec::new(),
                steps: None,
                ..*spot
            };
            if one.fits(bytes, shown) {
                out.push(Spot {
                    from: spot.from.clone(),
                    ..one
                });
            }
        }
    };
    for (start, mut spot) in objects {
        spot.from.sort_by_key(|(thing, path)| (path.len(), *thing));
        spot.from.truncate(FROM);
        #[allow(clippy::cast_possible_truncation)]
        let size = kinds[spot.kind.unwrap_or_default()].size.min(LARGEST) as u32;
        for offset in (0..size / 4).map(|i| i * 4) {
            let place = start.saturating_add(offset.into());
            if let Some(bytes) = (at.word)(place) {
                spot.offset = offset;
                try_all(&spot, place, bytes);
            }
        }
    }
    for (from, bytes) in at.program {
        for i in 0..bytes.len() / 4 {
            let mut eight = [0; 8];
            let rest = &bytes[i * 4..];
            let n = rest.len().min(8);
            eight[..n].copy_from_slice(&rest[..n]);
            let global = from + i as u64 * 4;
            try_all(&blank(None, Some(global)), global, eight);
        }
    }
    out
}
