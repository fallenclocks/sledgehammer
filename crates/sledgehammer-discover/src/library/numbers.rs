//! Finds a value that has no name by what the game's screen shows.
//!
//! This looks in the things that the program itself leads to, such as the player, in what those
//! always lead to, and in the program's own data, where many games keep the clock. A few numbers
//! one after the other leave one place there, where a search of the whole memory leaves many.

use std::collections::{BTreeMap, HashSet};

use serde::{Deserialize, Serialize};

use super::ids::number;
use super::join::Known;
use crate::living::names::ValueType;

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
/// How often a clock is looked at.
const LOOKS: usize = 8;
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

impl Shown {
    /// Reads `417`, `41.25` or `12:16`.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        if let Some((hours, minutes)) = text.split_once(':') {
            let (h, m): (u32, u32) = (hours.parse().ok()?, minutes.parse().ok()?);
            return (h < 24 && m < 60).then_some(Self::Time(h * 60 + m));
        }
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
    fn forms(self) -> &'static [(ValueType, u32, bool)] {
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

/// Places that had each number that the screen showed.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Numbers {
    /// The numbers, one after the other.
    pub shown: Vec<String>,
    /// The places that had them all.
    pub places: Vec<Spot>,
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
            (Some(global), _) => format!("\"global\": \"{global:#x}\""),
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
        if self.minutes_behind {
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
    /// Lets the game run on for some seconds. False when it does not run.
    pub wait: Option<&'a dyn Fn() -> bool>,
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

    fn bytes(&self, spot: &Spot) -> Option<[u8; 8]> {
        if let Some(global) = spot.global {
            return (self.word)(self.base + global);
        }
        let to = |(thing, path): &(usize, Vec<u32>)| self.object(*thing, path);
        let at = spot.from.iter().find_map(to)?;
        (self.word)(at.checked_add(spot.offset.into())?)
    }
}

impl Numbers {
    /// The only place that is left, after it changed with the screen.
    #[must_use]
    pub fn sure(&self) -> Option<&Spot> {
        match self.places.as_slice() {
            [one] if one.moved => Some(one),
            _ => None,
        }
    }

    /// The place to take: the only one that is left, or the first of a few that stayed together
    /// so often that they must be copies of one value.
    #[must_use]
    pub fn best(&self) -> Option<&Spot> {
        let enough = if self.ran { 2 } else { 3 };
        let copies = self.shown.len() >= enough
            && self.places.len() <= COPIES
            && self.places.iter().all(|p| p.moved);
        self.sure()
            .or_else(|| self.places.first().filter(|_| copies))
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
            self.ran = ran;
            return Ok(Found::Left(self.places.len()));
        }
        let before: Vec<Shown> = self.shown.iter().filter_map(|s| Shown::parse(s)).collect();
        let mut left = Vec::new();
        for spot in &self.places {
            let Some(bytes) = at.bytes(spot).filter(|b| spot.fits(*b, shown)) else {
                continue;
            };
            let mut spot = spot.clone();
            spot.moved |= before.iter().any(|b| !spot.fits(bytes, *b));
            left.push(spot);
        }
        if left.is_empty() {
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
        Ok(if new {
            Found::Left(count)
        } else {
            Found::Same(count)
        })
    }
}

/// Watches places that can be a clock for a while. Keeps those that run on together, and says
/// whether any did. When none did, time may stand still, and only those that moved like no clock
/// are gone.
fn running(at: &Where, spots: Vec<Spot>, shown: Shown) -> (Vec<Spot>, bool) {
    let (Shown::Time(_), Some(wait)) = (shown, at.wait) else {
        return (spots, false);
    };
    let now = |spot: &Spot| at.bytes(spot).and_then(|b| spot.minutes(b));
    // Each with its last time, and how far it ran.
    let mut watched: Vec<(Spot, f64, f64)> = (spots.into_iter())
        .filter_map(|spot| now(&spot).map(|time| (spot, time, 0.0)))
        .collect();
    let mut pace = 0.0;
    for _ in 0..LOOKS {
        if !wait() {
            break;
        }
        watched.retain_mut(|(spot, last, ran)| {
            let Some(time) = now(spot) else {
                return false;
            };
            // Backwards is nearly a day forwards, and no clock runs that far meanwhile.
            let step = (time - *last).rem_euclid(DAY);
            *last = time;
            *ran += step;
            step <= f64::from(LATE)
        });
        pace = together(&watched);
        if pace >= 2.0 * MINUTE {
            break;
        }
    }
    let ran = pace > 0.0;
    // One that only counts whole minutes may not have had its turn yet.
    let slow = pace <= MINUTE;
    let whole = |s: &Spot| s.minutes_behind || (s.value == ValueType::I32 && s.divide == 60);
    let (mut kept, mut later) = (Vec::new(), Vec::new());
    for (mut spot, _, far) in watched {
        if far > 0.0 && (far - pace).abs() <= MINUTE {
            spot.moved = true;
            kept.push(spot);
        } else if !ran || (slow && far == 0.0 && whole(&spot)) {
            later.push(spot);
        }
    }
    if kept.len() + later.len() <= KEPT || !ran {
        kept.append(&mut later);
    }
    (hours_first(kept), ran)
}

/// How far most of those that moved came, in minutes.
fn together(watched: &[(Spot, f64, f64)]) -> f64 {
    let mut far: Vec<f64> = watched.iter().map(|w| w.2).filter(|f| *f > 0.0).collect();
    far.sort_by(f64::total_cmp);
    let near = |pace: f64| {
        let from = far.partition_point(|f| *f < pace - MINUTE);
        far.partition_point(|f| *f <= pace + MINUTE) - from
    };
    (far.iter().copied())
        .max_by_key(|&pace| near(pace))
        .unwrap_or_default()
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
        from: Vec::new(),
        offset: 0,
        value: ValueType::I32,
        divide: 1,
        minutes_behind: false,
        moved: false,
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
