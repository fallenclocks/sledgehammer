//! Marked saves: numbers put into a save file so that the game's memory gives them away.
//!
//! Most numbers in a game are ordinary, so a search for 100 finds thousands of places. A
//! save edited to hold 1,217,663 coins and 9,829 rounds loads into memory that holds those
//! numbers almost nowhere else, and the kind of object that holds several of them is the one
//! the game keeps such things in.
//!
//! These are the messages between the recorder in the game, which searches, and the
//! developer's tool, which asks and then watches (`goals watch marked`).

use serde::{Deserialize, Serialize};

use crate::watch_promote::WatchValueType;

/// Most marks in one search.
pub const MAX_MARKS: usize = 16;
/// Most places listed for one mark.
pub const MAX_PLACES: usize = 64;

/// One number that the save was edited to hold.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mark {
    /// What the developer calls it, such as `money`.
    pub name: String,
    /// The number in decimal. It travels as text because the search looks through all of the
    /// game's memory, and would find a copy that the request itself had left there.
    pub value: String,
    /// How the game stores it. Without one, a whole number is looked for as a 32-bit integer
    /// (the low half of a 64-bit one looks the same) and as a decimal number of either size.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ty: Option<WatchValueType>,
}

impl Mark {
    /// Reads `name=value` or `name=value:type`. The value may have thousands separators.
    ///
    /// # Errors
    /// Says what is missing, or why no search can find the number.
    pub fn parse(text: &str) -> Result<Self, String> {
        let bad = || format!("'{text}' is not name=value, such as money=1217663");
        let (name, rest) = text.split_once('=').ok_or_else(bad)?;
        let (value, ty) = match rest.split_once(':') {
            Some((value, ty)) => (value, Some(WatchValueType::parse(ty)?)),
            None => (rest, None),
        };
        let mark = Self {
            name: name.trim().to_owned(),
            value: value.chars().filter(|c| !matches!(c, ',' | ' ')).collect(),
            ty,
        };
        mark.patterns().map(drop)?;
        Ok(mark)
    }

    /// The number.
    ///
    /// # Errors
    /// The value is not a number, or is zero, which stands everywhere.
    pub fn number(&self) -> Result<f64, String> {
        self.value
            .parse::<f64>()
            .ok()
            .filter(|v| v.is_finite() && *v != 0.0)
            .ok_or_else(|| {
                format!(
                    "'{}' needs a number other than 0, not '{}'",
                    self.name, self.value
                )
            })
    }

    /// The bytes to look for, one entry for each way the game may store the number.
    ///
    /// They never touch the heap: a freed list of them would be found by the next search.
    ///
    /// # Errors
    /// The name is empty or too long, the value is not a number, or the type cannot hold it.
    pub fn patterns(&self) -> Result<impl Iterator<Item = (WatchValueType, u64)> + Clone, String> {
        let plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.');
        if self.name.is_empty() || self.name.len() > 48 || !self.name.chars().all(plain) {
            return Err(format!(
                "'{}' is not a usable name: 1 to 48 letters, digits, '.', '_' or '-'",
                self.name
            ));
        }
        let number = self.number()?;
        let stored = |ty| bits(ty, number).map(|b| (ty, b));
        let forms = if let Some(ty) = self.ty {
            let only = stored(ty)
                .ok_or_else(|| format!("{} does not fit the type {}", self.value, ty.as_str()))?;
            [Some(only), None, None]
        } else {
            [
                // A small 64-bit integer is found by its low half.
                stored(WatchValueType::I32).or_else(|| stored(WatchValueType::I64)),
                stored(WatchValueType::F32),
                stored(WatchValueType::F64),
            ]
        };
        Ok(forms.into_iter().flatten())
    }
}

/// `number` as `ty` stores it, or `None` when it cannot.
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn bits(ty: WatchValueType, number: f64) -> Option<u64> {
    let whole = |low: f64, high: f64| {
        (number.fract() == 0.0 && (low..=high).contains(&number)).then_some(number)
    };
    match ty {
        WatchValueType::U8 => whole(0.0, 255.0).map(|n| u64::from(n as u8)),
        WatchValueType::I16 => {
            whole(-32_768.0, 32_767.0).map(|n| u64::from((n as i16).cast_unsigned()))
        }
        WatchValueType::I32 => whole(f64::from(i32::MIN), f64::from(i32::MAX))
            .map(|n| u64::from((n as i32).cast_unsigned())),
        // Whole numbers above 2^53 do not survive the way through a decimal number.
        WatchValueType::I64 => whole(-9_007_199_254_740_992.0, 9_007_199_254_740_992.0)
            .map(|n| (n as i64).cast_unsigned()),
        WatchValueType::F32 => Some(number as f32)
            .filter(|n| n.is_finite() && *n != 0.0)
            .map(|n| u64::from(n.to_bits())),
        WatchValueType::F64 => Some(number.to_bits()),
    }
}

/// What several marks have in common.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Shape {
    /// Each is the same field of its own object, and the objects are of one class: a list of
    /// items, each with its count.
    SameField,
    /// They are different fields of one object: a player with health, money and experience.
    SameObject,
    /// They only stand close together. The text or bytes of the save file look like this too.
    Together,
}

/// Places that hold different marks and have something in common, best first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Group {
    /// What they have in common.
    pub shape: Shape,
    /// The marks found there.
    pub marks: Vec<String>,
    /// The class of the object, when the game module has a name for it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub class: Option<String>,
    /// The virtual table of that class.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vtable_rva: Option<u32>,
    /// For [`Shape::SameField`]: where in the object the number is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<u32>,
}

/// One place that holds a mark.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Place {
    /// Address in the game process.
    pub addr: u64,
    /// How the number is stored there.
    pub ty: WatchValueType,
    /// The entry of [`MarkedReport::groups`] it belongs to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<usize>,
}

/// Where one mark is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MarkPlaces {
    /// The mark's name.
    pub name: String,
    /// How many places hold it.
    pub total: usize,
    /// It stands in too many places to say anything.
    pub too_common: bool,
    /// The likeliest places first, at most [`MAX_PLACES`].
    pub places: Vec<Place>,
}

/// What a search for marks found.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MarkedReport {
    /// Bytes looked through.
    pub bytes_read: u64,
    /// One entry for each mark, in the order asked.
    pub marks: Vec<MarkPlaces>,
    /// What they have in common.
    pub groups: Vec<Group>,
}

/// Whether a game may have turned the number `was` into `now` in one step: spending, a hit,
/// a reward. Memory that was given back and used again holds anything, most often zero, or a
/// decimal number next to it.
#[must_use]
pub fn plausible_change(was: f64, now: f64) -> bool {
    let size = was.abs();
    now != was
        && now.is_sign_negative() == was.is_sign_negative()
        && (size / 1000.0..=size * 2.0).contains(&now.abs())
}

/// A place that held a mark and holds another number now.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Moved {
    /// Address in the game process.
    pub addr: u64,
    /// How the number is stored there.
    pub ty: WatchValueType,
    /// The number now.
    pub now: f64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_mark_is_read_as_people_write_numbers() {
        let money = Mark::parse("money=1,217,663").unwrap();
        assert_eq!(
            (money.name.as_str(), money.value.as_str()),
            ("money", "1217663")
        );
        assert_eq!(
            money.patterns().unwrap().collect::<Vec<_>>(),
            [
                (WatchValueType::I32, 1_217_663),
                (WatchValueType::F32, u64::from(1_217_663f32.to_bits())),
                (WatchValueType::F64, 1_217_663f64.to_bits()),
            ]
        );
        let health = Mark::parse("health=83.7").unwrap();
        assert_eq!(
            health.patterns().unwrap().collect::<Vec<_>>(),
            [
                (WatchValueType::F32, u64::from(83.7f32.to_bits())),
                (WatchValueType::F64, 83.7f64.to_bits()),
            ]
        );
        for bad in [
            "money",
            "=5",
            "money=",
            "money=0",
            "money=lots",
            "money=NaN",
            "a b=5",
            "money=5:i128",
            "money=300:u8",
            "money=1.5:i32",
            "money=70000:i16",
        ] {
            assert!(Mark::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_step_a_game_takes_is_told_from_memory_used_again() {
        for (was, now) in [(1_217_663.0, 1_217_662.0), (83.5, 1.0), (9_829.0, 10_829.0)] {
            assert!(plausible_change(was, now), "{was} {now}");
        }
        for (was, now) in [
            (83.5, 83.5),
            (83.5, 0.0),
            (83.5, 1.0e-40),
            (9_829.0, -572_662_307.0),
            (9_829.0, 31_000.0),
            (83.5, f64::NAN),
        ] {
            assert!(!plausible_change(was, now), "{was} {now}");
        }
    }

    #[test]
    fn a_type_narrows_the_search_and_a_large_number_is_64_bits_wide() {
        let level = Mark::parse("level=47:i16").unwrap();
        assert!(level.patterns().unwrap().eq([(WatchValueType::I16, 47)]));
        let debt = Mark::parse("debt=-5:i16").unwrap();
        assert!(debt.patterns().unwrap().eq([(WatchValueType::I16, 0xFFFB)]));
        let types: Vec<_> = Mark::parse("money=5000000000")
            .unwrap()
            .patterns()
            .unwrap()
            .map(|(ty, _)| ty)
            .collect();
        assert_eq!(
            types,
            [
                WatchValueType::I64,
                WatchValueType::F32,
                WatchValueType::F64
            ]
        );
    }
}
