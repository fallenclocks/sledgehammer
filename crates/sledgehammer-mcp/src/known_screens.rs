//! Screens the double reads of a live session agreed on, kept as `96x60` brightness grids
//! so that the same screen is recognised again without asking a model.
//!
//! What a grid may say is narrow. It is kept only when two reads by the screens helper
//! agreed on its state and saw no hazard, and only for that game process. A later picture
//! is that screen only when it is practically the same picture ([`KnownScreens::recognise`]):
//! a dialog, a prompt or a banner over the screen changes far more cells than are allowed,
//! and the picture goes to the helper as before. A screen that never looks the same twice,
//! such as the moving game world, is therefore read by the helper every time.
//!
//! The limits come from pictures of one recorded session (1280 x 720). Between visits the
//! still menus differed in at most 4 of 5760 cells, two different screens in at least 740,
//! and one menu with an animated figure in up to 169.
//!
//! [`KnownScreens::looks_like`] and [`KnownScreens::has_left`] are looser. They only help
//! to decide when to look, never what a screen is.

use std::collections::{BTreeMap, VecDeque};

use sledgehammer_recorder::frame::Thumbnail;

/// A cell differs when its brightness does by more than this (of 255).
const CELL_TOLERANCE: u8 = 16;
/// Most cells that may differ between two pictures of one unchanged screen.
const SAME_CELLS: usize = 6;
/// Largest mean brightness difference between them, so a faint change over the whole
/// screen (a dimmed screen behind a dialog that is fading in) is a change too.
const SAME_MEAN: f64 = 0.5;
/// Cells that differ when the screen is roughly the same or clearly another.
const ROUGH_CELLS: usize = 300;
/// Grids kept per state, the newest ones.
const PER_STATE: usize = 8;

struct Seen {
    grid: Thumbnail,
    confidence: f64,
}

/// See the module notes.
#[derive(Default)]
pub(crate) struct KnownScreens {
    pid: Option<u64>,
    states: BTreeMap<String, VecDeque<Seen>>,
}

fn same(a: &Thumbnail, b: &Thumbnail) -> bool {
    a.cells_over(b, CELL_TOLERANCE) <= SAME_CELLS && a.diff_score(b) <= SAME_MEAN
}

impl KnownScreens {
    /// Keeps the grid of a picture whose double read agreed on `state` and saw no hazard,
    /// in the game process `pid`. Another process starts from nothing.
    pub(crate) fn learn(&mut self, pid: u64, state: &str, grid: Thumbnail, confidence: f64) {
        if self.pid != Some(pid) {
            self.states.clear();
            self.pid = Some(pid);
        }
        if grid.is_flat() {
            return;
        }
        let kept = self.states.entry(state.to_owned()).or_default();
        kept.push_back(Seen { grid, confidence });
        if kept.len() > PER_STATE {
            kept.pop_front();
        }
    }

    /// The state whose kept picture `grid` repeats, with the confidence of that read.
    /// `None` when it repeats none, or pictures of two states.
    pub(crate) fn recognise(&self, pid: u64, grid: &Thumbnail) -> Option<(String, f64)> {
        if self.pid != Some(pid) || grid.is_flat() {
            return None;
        }
        let mut found = self.states.iter().filter_map(|(state, kept)| {
            let seen = kept.iter().find(|s| same(&s.grid, grid))?;
            Some((state.clone(), seen.confidence))
        });
        let one = found.next()?;
        found.next().is_none().then_some(one)
    }

    /// `grid` is roughly the screen `state`.
    pub(crate) fn looks_like(&self, state: &str, grid: &Thumbnail) -> bool {
        self.states.get(state).is_some_and(|kept| {
            kept.iter()
                .any(|s| s.grid.cells_over(grid, CELL_TOLERANCE) <= ROUGH_CELLS)
        })
    }

    /// `grid` is clearly not the screen `state`, which is known.
    pub(crate) fn has_left(&self, state: &str, grid: &Thumbnail) -> bool {
        self.states.contains_key(state) && !self.looks_like(state, grid)
    }
}

#[cfg(test)]
mod tests {
    use sledgehammer_recorder::frame::Frame;

    use super::*;

    const W: u32 = 960;
    const H: u32 = 600;

    /// A menu: a dark screen with bright rows, and rectangles `(x, y, w, h, level)` on it.
    fn menu(rows: u32, boxes: &[(u32, u32, u32, u32, u8)]) -> Thumbnail {
        let mut rgb = Vec::new();
        for y in 0..H {
            for x in 0..W {
                let row = y > 100 && y < 100 + rows * 60 && y % 60 < 20 && x > 200 && x < 700;
                let level = boxes
                    .iter()
                    .rev()
                    .find(|b| x >= b.0 && x < b.0 + b.2 && y >= b.1 && y < b.1 + b.3)
                    .map_or(if row { 200 } else { 20 }, |b| b.4);
                rgb.extend_from_slice(&[level; 3]);
            }
        }
        Frame::new(W, H, rgb).unwrap().thumbnail()
    }

    fn known() -> KnownScreens {
        let mut k = KnownScreens::default();
        k.learn(7, "map", menu(3, &[]), 0.9);
        k.learn(7, "journal", menu(7, &[]), 0.8);
        k
    }

    #[test]
    fn the_same_screen_is_recognised_and_a_blinking_cursor_does_not_matter() {
        let k = known();
        assert_eq!(k.recognise(7, &menu(3, &[])), Some(("map".into(), 0.9)));
        let cursor = menu(3, &[(800, 500, 20, 20, 250)]);
        assert_eq!(k.recognise(7, &cursor), Some(("map".into(), 0.9)));
        assert_eq!(k.recognise(7, &menu(7, &[])), Some(("journal".into(), 0.8)));
        assert_eq!(k.recognise(7, &menu(5, &[])), None, "a screen nobody read");
    }

    #[test]
    fn anything_drawn_over_a_known_screen_goes_to_the_model() {
        let k = known();
        for over in [
            // A dialog in the middle, a small notice in a corner, a thin banner at the top.
            (300, 200, 360, 200, 60),
            (760, 540, 160, 30, 90),
            (0, 0, 960, 10, 90),
            // The whole screen a little brighter, as behind a dialog fading in.
            (0, 0, 960, 600, 28),
        ] {
            assert_eq!(k.recognise(7, &menu(3, &[over])), None, "{over:?}");
        }
        // Dimmed by a few levels only, everywhere.
        let dimmed = {
            let rgb = [21u8; (W * H * 3) as usize].to_vec();
            Frame::new(W, H, rgb).unwrap().thumbnail()
        };
        assert_eq!(k.recognise(7, &dimmed), None);
    }

    #[test]
    fn a_new_process_a_flat_picture_and_a_tie_are_never_known() {
        let mut k = known();
        assert_eq!(k.recognise(8, &menu(3, &[])), None);
        let black = Frame::new(W, H, vec![0; (W * H * 3) as usize])
            .unwrap()
            .thumbnail();
        k.learn(7, "loading", black.clone(), 0.9);
        assert_eq!(k.recognise(7, &black), None);
        // Two states with one picture: the reads contradict each other.
        k.learn(7, "journal", menu(3, &[]), 0.9);
        assert_eq!(k.recognise(7, &menu(3, &[])), None);
        // The new process forgets the old one's screens.
        k.learn(8, "world", menu(9, &[]), 0.9);
        assert_eq!(k.recognise(7, &menu(7, &[])), None);
        assert!(!k.looks_like("journal", &menu(7, &[])));
    }

    #[test]
    fn arriving_and_leaving_are_judged_roughly_and_only_for_known_screens() {
        let k = known();
        // An animated figure in the menu.
        let moving = menu(3, &[(720, 200, 100, 200, 120)]);
        assert_eq!(k.recognise(7, &moving), None);
        assert!(k.looks_like("map", &moving));
        assert!(!k.has_left("map", &moving));
        let other = menu(3, &[(0, 0, 960, 200, 200)]);
        assert!(k.has_left("map", &other));
        assert!(!k.has_left("world", &other), "never seen");
    }
}
