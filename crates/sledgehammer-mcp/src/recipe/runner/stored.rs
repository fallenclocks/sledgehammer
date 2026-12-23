//! The ways a game may store a number it shows.
//!
//! A hunt first looks for the number itself, as a whole number and as a float. When that
//! leaves nothing it looks for the number in the forms here: other types, a fixed scale, a
//! share of the highest number shown, and what is missing from it. Cyberpunk 2077 keeps
//! the health as a percentage (2026-12-22): 57.9 while the screen says 111 of 192.

use serde_json::{json, Value};
use sledgehammer_autopilot::recipe::ScanType;

/// How the stored number follows from the one on screen.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Scale {
    /// It is the number.
    Shown,
    /// The number times this.
    Times(f64),
    /// The number's share of the highest one shown, times this.
    OfTop(f64),
    /// What is missing from the highest number shown.
    Missing,
}

/// One way to store a number.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) struct Stored {
    pub(super) ty: ScanType,
    scale: Scale,
}

impl Stored {
    /// The number itself.
    pub(super) const fn shown(ty: ScanType) -> Self {
        Self {
            ty,
            scale: Scale::Shown,
        }
    }

    /// The forms to try when the number itself, as each of `tried`, was not found. `now` is
    /// the number on screen and `top` the highest one seen: shares need the two to differ.
    pub(super) fn others(tried: &[ScanType], now: f64, top: f64) -> Vec<Self> {
        use Scale::{Missing, OfTop, Shown, Times};
        use ScanType::{F32, F64, I16, I32, U8};
        [
            (I32, Shown),
            (F32, Shown),
            (F64, Shown),
            (I16, Shown),
            (U8, Shown),
            (I32, Times(10.0)),
            (I32, Times(100.0)),
            (F32, OfTop(100.0)),
            (F32, OfTop(1.0)),
            (F32, Missing),
            (I32, Missing),
            (F64, OfTop(100.0)),
            (F64, OfTop(1.0)),
        ]
        .into_iter()
        .filter(|(ty, scale)| match scale {
            Shown => !tried.contains(ty),
            Times(_) => true,
            OfTop(_) | Missing => now < top,
        })
        .map(|(ty, scale)| Self { ty, scale })
        .filter(|s| s.fits(s.range(now, top)))
        .collect()
    }

    /// Whether the type can hold a number in `range`.
    fn fits(self, (lo, hi): (f64, f64)) -> bool {
        let (min, max) = match self.ty {
            ScanType::U8 => (0.0, 255.0),
            ScanType::I16 => (f64::from(i16::MIN), f64::from(i16::MAX)),
            ScanType::I32 => (f64::from(i32::MIN), f64::from(i32::MAX)),
            ScanType::I64 | ScanType::F32 | ScanType::F64 => return true,
        };
        lo <= max && hi >= min
    }

    /// What memory may hold while the screen shows `now`: the screen may have dropped or
    /// rounded a fraction of either number.
    pub(super) fn range(self, now: f64, top: f64) -> (f64, f64) {
        let whole = if self.ty.is_float() { 1.0 } else { 0.0 };
        let (at, off) = match self.scale {
            Scale::Shown => (now, whole),
            Scale::Times(by) => (now * by, by),
            Scale::OfTop(by) => (now * by / top, by / top * (1.0 + now / top)),
            Scale::Missing => (top - now, whole),
        };
        (at - off, at + off)
    }

    /// The scan that keeps what [`Stored::range`] allows.
    pub(super) fn scan(self, now: f64, top: f64) -> Value {
        let (min, max) = self.range(now, top);
        json!({ "op": "range", "min": min, "max": max })
    }

    /// The form in words, for the journal and the answer.
    pub(super) fn text(self) -> String {
        let ty = self.ty.as_str();
        match self.scale {
            Scale::Shown => ty.to_owned(),
            Scale::Times(by) => format!("{ty}, the number times {by}"),
            Scale::OfTop(100.0) => format!("{ty}, a percentage of the highest number shown"),
            Scale::OfTop(_) => format!("{ty}, a share of the highest number shown"),
            Scale::Missing => format!("{ty}, what is missing from the highest number shown"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn holds(s: Stored, v: f64, now: f64, top: f64) -> bool {
        let (lo, hi) = s.range(now, top);
        lo <= v && v <= hi
    }

    #[test]
    fn a_share_allows_for_what_the_screen_rounds_and_no_more() {
        let percent = Stored {
            ty: ScanType::F32,
            scale: Scale::OfTop(100.0),
        };
        // The health of 2026-12-22.
        assert!(holds(percent, 57.9, 111.0, 192.0));
        assert!(!holds(percent, 59.0, 111.0, 192.0));
        assert!(!holds(percent, 100.0, 111.0, 192.0));
        // Both numbers cut to whole ones: 111.99 of 192.99, and 111.0 of 192.0.
        assert!(holds(percent, 100.0 * 111.99 / 192.99, 111.0, 192.0));
    }

    #[test]
    fn only_forms_that_can_hold_the_number_are_tried() {
        let tried = [ScanType::I32, ScanType::F32];
        let forms = |now, top| -> Vec<String> {
            Stored::others(&tried, now, top)
                .into_iter()
                .map(Stored::text)
                .collect()
        };
        assert_eq!(forms(111.0, 192.0).len(), 11);
        // Nothing is known to be missing, so no share says anything.
        assert_eq!(
            forms(192.0, 192.0),
            [
                "f64",
                "i16",
                "u8",
                "i32, the number times 10",
                "i32, the number times 100"
            ]
        );
        assert!(!forms(300.0, 400.0).contains(&"u8".to_owned()));
        assert!(!forms(1e9, 2e9).contains(&"i32, the number times 10".to_owned()));
    }
}
