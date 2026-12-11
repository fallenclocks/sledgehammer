// Ported from fable-ext: crates/forzatech-bridge/src/frame.rs @ fb986d3
//! Frame and process-exit callbacks driven by the game's own `Present` and `ExitProcess`.
//!
//! The Win32 detours call [`on_present`] once per presented frame (outside nested Present
//! calls) and [`on_process_exit`] once before the process exits. The framework registers
//! what should happen through [`set_frame_callback`], [`frame_hooks`] and
//! [`set_exit_callback`]. Everything here is plain Rust so it is unit-tested on any OS;
//! tests drive it by calling [`on_present`].
//!
//! Changes from fable-ext: the previous-frame time and the callbacks are held in atomics
//! and `ArcSwap` instead of a `Mutex` and `RwLock`, so the render thread never takes a
//! lock, and [`frame_hooks`] adds a priority-ordered chain of per-frame callbacks that runs
//! after the primary one.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

use arc_swap::ArcSwapOption;

use crate::multiplexer::HookMultiplexer;

/// Called once per presented frame with the seconds since the previous frame.
pub type FrameCallback = Arc<dyn Fn(f32) + Send + Sync>;
/// Called once before the process exits.
pub type ExitCallback = Arc<dyn Fn() + Send + Sync>;

/// Upper bound for one frame's delta, so a long stall (loading screen, debugger, alt-tab) does
/// not hand scripts a huge time step.
pub const MAX_FRAME_DT_SECONDS: f32 = 0.25;

/// Marks "no frame presented yet" in [`LAST_PRESENT_NANOS`].
const NO_PRESENT: u64 = u64::MAX;

static FRAME_CALLBACK: ArcSwapOption<FrameCallback> = ArcSwapOption::const_empty();
static EXIT_CALLBACK: ArcSwapOption<ExitCallback> = ArcSwapOption::const_empty();
static FRAME_HOOKS: OnceLock<HookMultiplexer<FrameCallback>> = OnceLock::new();
static CLOCK_EPOCH: OnceLock<Instant> = OnceLock::new();
static LAST_PRESENT_NANOS: AtomicU64 = AtomicU64::new(NO_PRESENT);
static FRAMES_PRESENTED: AtomicU64 = AtomicU64::new(0);
static IN_FRAME_CALLBACK: AtomicBool = AtomicBool::new(false);
static EXIT_FIRED: AtomicBool = AtomicBool::new(false);

/// Installs (or with `None`, removes) the primary per-frame callback. It runs before the
/// [`frame_hooks`] chain.
pub fn set_frame_callback(cb: Option<FrameCallback>) {
    FRAME_CALLBACK.store(cb.map(Arc::new));
}

/// Priority-ordered per-frame callbacks, run after the primary callback on every outer
/// `Present`. Use this for work that is not the framework's main tick, such as retrying a
/// late hook.
pub fn frame_hooks() -> &'static HookMultiplexer<FrameCallback> {
    FRAME_HOOKS.get_or_init(HookMultiplexer::new)
}

/// Installs (or with `None`, removes) the process-exit callback.
pub fn set_exit_callback(cb: Option<ExitCallback>) {
    EXIT_CALLBACK.store(cb.map(Arc::new));
    EXIT_FIRED.store(false, Ordering::Release);
}

/// Number of frames presented since the process started (counts frames with no callback too).
#[must_use]
pub fn frames_presented() -> u64 {
    FRAMES_PRESENTED.load(Ordering::Acquire)
}

fn now_nanos() -> u64 {
    let epoch = *CLOCK_EPOCH.get_or_init(Instant::now);
    u64::try_from(epoch.elapsed().as_nanos()).unwrap_or(NO_PRESENT - 1)
}

/// Called by the Present detours. Computes the frame delta and runs the frame callbacks.
///
/// Re-entrant calls (a callback that somehow presents) and panics are swallowed, since this
/// runs on the game's render thread and must never unwind into it.
pub fn on_present() {
    let now = now_nanos();
    let prev = LAST_PRESENT_NANOS.swap(now, Ordering::AcqRel);
    let dt = if prev == NO_PRESENT {
        0.0
    } else {
        (now.saturating_sub(prev) as f64 / 1e9) as f32
    }
    .clamp(0.0, MAX_FRAME_DT_SECONDS);
    FRAMES_PRESENTED.fetch_add(1, Ordering::AcqRel);

    if IN_FRAME_CALLBACK.swap(true, Ordering::AcqRel) {
        return;
    }
    if let Some(cb) = FRAME_CALLBACK.load().as_ref() {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| cb(dt)));
    }
    if let Some(hooks) = FRAME_HOOKS.get() {
        hooks.for_each(|cb| {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| cb(dt)));
        });
    }
    IN_FRAME_CALLBACK.store(false, Ordering::Release);
}

/// Exit code the game passed to `ExitProcess`, once the detour has seen it.
static EXIT_CODE: AtomicU64 = AtomicU64::new(u64::MAX);

/// Records the code the game passed to `ExitProcess` (called by the detour).
pub fn record_exit_code(code: u32) {
    EXIT_CODE.store(u64::from(code), Ordering::Release);
}

/// The code the game passed to `ExitProcess`, if it went through the hook.
#[must_use]
pub fn exit_code() -> Option<u32> {
    u32::try_from(EXIT_CODE.load(Ordering::Acquire)).ok()
}

/// Called by the `ExitProcess` detour (and safe to call from anywhere). Runs the exit callback
/// at most once per registration.
pub fn on_process_exit() {
    if EXIT_FIRED.swap(true, Ordering::AcqRel) {
        return;
    }
    if let Some(cb) = EXIT_CALLBACK.load_full() {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| cb()));
    }
}

/// Serializes tests (here and in other crates) that touch the process-wide frame state.
#[doc(hidden)]
pub static TEST_LOCK: Mutex<()> = Mutex::new(());

/// Forgets the previous frame time, so the next [`on_present`] reports a zero delta.
#[doc(hidden)]
pub fn reset_frame_clock_for_tests() {
    LAST_PRESENT_NANOS.store(NO_PRESENT, Ordering::Release);
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use super::*;

    #[test]
    fn frame_callback_gets_clamped_deltas_and_survives_panics() {
        let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen2 = Arc::clone(&seen);
        set_frame_callback(Some(Arc::new(move |dt| {
            seen2.lock().unwrap().push(dt);
            if seen2.lock().unwrap().len() == 2 {
                panic!("callback panic must not escape on_present");
            }
        })));
        reset_frame_clock_for_tests();
        let before = frames_presented();
        on_present();
        std::thread::sleep(std::time::Duration::from_millis(5));
        on_present();
        on_present();
        assert_eq!(frames_presented() - before, 3);
        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 3);
        assert_eq!(seen[0], 0.0);
        assert!(seen[1] > 0.0 && seen[1] <= MAX_FRAME_DT_SECONDS);
        set_frame_callback(None);
        on_present();
    }

    #[test]
    fn frame_hooks_run_in_priority_order_after_the_primary_callback() {
        let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let log = Arc::new(Mutex::new(Vec::new()));
        let l = Arc::clone(&log);
        set_frame_callback(Some(Arc::new(move |_| l.lock().unwrap().push("primary"))));
        let l = Arc::clone(&log);
        let late = frame_hooks().register(5, Arc::new(move |_| l.lock().unwrap().push("late")));
        let l = Arc::clone(&log);
        let early = frame_hooks().register(
            -5,
            Arc::new(move |_| {
                l.lock().unwrap().push("early");
                panic!("a panicking hook must not stop the chain");
            }),
        );
        on_present();
        assert_eq!(*log.lock().unwrap(), ["primary", "early", "late"]);
        assert!(frame_hooks().unregister(late));
        assert!(frame_hooks().unregister(early));
        set_frame_callback(None);
    }

    #[test]
    fn exit_callback_runs_once_per_registration() {
        let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let count = Arc::new(AtomicUsize::new(0));
        let c = Arc::clone(&count);
        set_exit_callback(Some(Arc::new(move || {
            c.fetch_add(1, Ordering::SeqCst);
        })));
        on_process_exit();
        on_process_exit();
        assert_eq!(count.load(Ordering::SeqCst), 1);
        set_exit_callback(None);
    }

    #[test]
    fn exit_code_is_recorded() {
        record_exit_code(7);
        assert_eq!(exit_code(), Some(7));
    }
}
