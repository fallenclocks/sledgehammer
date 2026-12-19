//! The optional user-input guard: the decision part, platform-neutral.
//!
//! Autopilot's own keyboard and mouse input carries [`INPUT_TAG`] in its `dwExtraInfo`.
//! While the guard is on, a low-level hook (Windows only, `guard_hook`) hands every
//! keyboard and mouse event to [`InputGuard::observe`] with whether it carried the tag.
//! The first event that did not is foreign: a person (or another program) touched the
//! controls, and the guard latches for good. The latch is the guard's own, not the
//! developer's Pause toggle: the Pause key is itself foreign input, so the two must not
//! cancel each other out. A session sends input only while neither is set.
//!
//! The guard keeps a count, the kind of the first foreign event (keyboard or mouse) and
//! when it came. It never sees which key or where the pointer was. A gamepad is not
//! covered: the hook sees the keyboard and the mouse only.

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::time::Instant;

use serde_json::{json, Value};

/// What every `INPUT` Autopilot sends carries in `dwExtraInfo`, so the guard can tell
/// its own input from anyone else's.
pub const INPUT_TAG: usize = 0x5348_4D52;

/// Which device a foreign event came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputKind {
    /// A key.
    Keyboard,
    /// A mouse move, button or wheel.
    Mouse,
}

impl InputKind {
    /// The word `status` reports.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Keyboard => "keyboard",
            Self::Mouse => "mouse",
        }
    }

    const fn code(self) -> u8 {
        match self {
            Self::Keyboard => KIND_KEYBOARD,
            Self::Mouse => KIND_MOUSE,
        }
    }
}

const KIND_NONE: u8 = 0;
const KIND_KEYBOARD: u8 = 1;
const KIND_MOUSE: u8 = 2;
/// `first_ms` before any foreign event.
const NO_TIME: u64 = u64::MAX;

/// What the guard reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GuardState {
    /// The guard is watching.
    pub on: bool,
    /// A foreign event has come, since the guard was made.
    pub latched: bool,
    /// Foreign events seen while it was on.
    pub foreign_events: u64,
    /// When the first one came, in milliseconds after the guard was made.
    pub first_ms: Option<u64>,
    /// Which device it was from.
    pub kind: Option<InputKind>,
}

impl GuardState {
    /// The `input_guard` object of the live link's `status` and of the `input_guard`
    /// command's answer. Holds no key and no position.
    #[must_use]
    pub fn to_json(&self) -> Value {
        json!({
            "on": self.on,
            "latched": self.latched,
            "foreign_events": self.foreign_events,
            "first_ms": self.first_ms,
            "kind": self.kind.map(InputKind::as_str),
        })
    }
}

/// The decision: tagged input passes, the first untagged input latches.
#[derive(Debug)]
pub struct InputGuard {
    epoch: Instant,
    on: AtomicBool,
    latched: AtomicBool,
    foreign: AtomicU64,
    first_ms: AtomicU64,
    kind: AtomicU8,
}

impl Default for InputGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl InputGuard {
    /// A clean, switched-off guard: a new session starts with one.
    #[must_use]
    pub fn new() -> Self {
        Self {
            epoch: Instant::now(),
            on: AtomicBool::new(false),
            latched: AtomicBool::new(false),
            foreign: AtomicU64::new(0),
            first_ms: AtomicU64::new(NO_TIME),
            kind: AtomicU8::new(KIND_NONE),
        }
    }

    /// Switches watching on or off. Switching off never clears a latch.
    pub fn set_on(&self, on: bool) {
        self.on.store(on, Ordering::Release);
    }

    /// Whether the guard is watching.
    #[must_use]
    pub fn is_on(&self) -> bool {
        self.on.load(Ordering::Acquire)
    }

    /// Whether a foreign event has latched the guard.
    #[must_use]
    pub fn latched(&self) -> bool {
        self.latched.load(Ordering::Acquire)
    }

    /// One keyboard or mouse event, `tagged` when it carried [`INPUT_TAG`]. Returns
    /// `true` when this event latched the guard (the first foreign one). Does nothing
    /// while the guard is off.
    pub fn observe(&self, kind: InputKind, tagged: bool) -> bool {
        let at = u64::try_from(self.epoch.elapsed().as_millis()).unwrap_or(u64::MAX - 1);
        self.observe_at(kind, tagged, at)
    }

    /// [`Self::observe`] with the time given (milliseconds after the guard was made).
    pub fn observe_at(&self, kind: InputKind, tagged: bool, at_ms: u64) -> bool {
        if tagged || !self.is_on() {
            return false;
        }
        self.foreign.fetch_add(1, Ordering::AcqRel);
        if self
            .latched
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            self.first_ms
                .store(at_ms.min(NO_TIME - 1), Ordering::Release);
            self.kind.store(kind.code(), Ordering::Release);
            true
        } else {
            false
        }
    }

    /// Whether input may be sent as far as the guard is concerned: not latched.
    #[must_use]
    pub fn allows_input(&self) -> bool {
        !self.latched()
    }

    /// What the guard reports now.
    #[must_use]
    pub fn state(&self) -> GuardState {
        let latched = self.latched();
        let first = self.first_ms.load(Ordering::Acquire);
        GuardState {
            on: self.is_on(),
            latched,
            foreign_events: self.foreign.load(Ordering::Acquire),
            first_ms: (latched && first != NO_TIME).then_some(first),
            kind: match self.kind.load(Ordering::Acquire) {
                KIND_KEYBOARD if latched => Some(InputKind::Keyboard),
                KIND_MOUSE if latched => Some(InputKind::Mouse),
                _ => None,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tagged_input_passes_and_the_first_untagged_event_latches() {
        let g = InputGuard::new();
        g.set_on(true);
        assert!(!g.observe_at(InputKind::Keyboard, true, 5));
        assert!(!g.observe_at(InputKind::Mouse, true, 6));
        assert!(g.allows_input());
        assert_eq!(g.state().foreign_events, 0);
        assert!(g.observe_at(InputKind::Mouse, false, 40));
        assert!(!g.allows_input());
        // Later events count but do not change the first.
        assert!(!g.observe_at(InputKind::Keyboard, false, 90));
        let s = g.state();
        assert_eq!(
            (s.on, s.latched, s.foreign_events, s.first_ms, s.kind),
            (true, true, 2, Some(40), Some(InputKind::Mouse))
        );
        assert_eq!(
            s.to_json(),
            json!({"on": true, "latched": true, "foreign_events": 2, "first_ms": 40, "kind": "mouse"})
        );
    }

    #[test]
    fn a_guard_that_is_off_sees_nothing_and_a_latch_never_clears() {
        let g = InputGuard::new();
        assert!(!g.observe_at(InputKind::Keyboard, false, 1));
        assert!(!g.latched());
        assert_eq!(
            g.state().to_json(),
            json!({"on": false, "latched": false, "foreign_events": 0, "first_ms": null, "kind": null})
        );
        g.set_on(true);
        assert!(g.observe_at(InputKind::Keyboard, false, 2));
        g.set_on(false);
        assert!(g.latched(), "switching off does not clear the latch");
        g.set_on(true);
        assert!(g.latched());
        assert_eq!(g.state().kind, Some(InputKind::Keyboard));
    }

    #[test]
    fn a_new_session_starts_clean() {
        let old = InputGuard::new();
        old.set_on(true);
        assert!(old.observe(InputKind::Keyboard, false));
        let fresh = InputGuard::new();
        assert!(!fresh.latched() && !fresh.is_on());
        assert_eq!(fresh.state().foreign_events, 0);
    }

    #[test]
    fn the_pause_toggle_and_the_latch_are_independent() {
        // The Pause key is foreign input: it latches the guard, and releasing the
        // developer's hold (a second press) does not unlatch it.
        let g = InputGuard::new();
        g.set_on(true);
        let held = AtomicBool::new(false);
        // First Pause press: the hook sees it (foreign), the watcher toggles `held`.
        g.observe_at(InputKind::Keyboard, false, 3);
        held.store(true, Ordering::Release);
        // Second press releases the hold.
        g.observe_at(InputKind::Keyboard, false, 900);
        held.store(false, Ordering::Release);
        assert!(!held.load(Ordering::Acquire));
        assert!(!g.allows_input(), "released hold, still latched");
    }
}
