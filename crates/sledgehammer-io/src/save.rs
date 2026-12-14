//! Engine-independent save-boundary callback bus.
//!
//! Mods that attach transient IDs or components to live engine structures can
//! corrupt a vanilla save if the mod is later removed. A framework's detour on
//! the game's native save function calls [`enter_native_save`] just before the
//! game serializes, runs the original save function while holding the returned
//! [`SaveBoundaryGuard`], and finishes the guard with the native save's outcome.
//!
//! Callbacks run through lock-free [`HookMultiplexer`] chains in ascending
//! `(priority, seq)` order. Every callback invocation is wrapped in
//! [`std::panic::catch_unwind`] so a misbehaving subscriber never unwinds into
//! the game's save thread or prevents subsequent subscribers from stripping or
//! restoring state. Dropping [`SaveBoundaryGuard`] without calling
//! [`SaveBoundaryGuard::finish`] or [`SaveBoundaryGuard::mark_succeeded`]
//! automatically dispatches [`after_native_save_hooks`] with `succeeded = false`.

use std::cell::Cell;
use std::fmt;
use std::marker::PhantomData;
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use crate::multiplexer::{CallbackHandle, HookMultiplexer};

/// Classification of the native save operation entering a save boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum SaveKind {
    /// Player-initiated manual save.
    Manual,
    /// Game-initiated automatic save (checkpoint, transition, timer).
    Auto,
    /// Quick-save hotkey or command.
    Quick,
    /// Save kind could not be determined by the framework hook.
    #[default]
    Unknown,
}

/// Context passed to [`before_native_save_hooks`] callbacks.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct SaveBoundaryContext {
    /// Monotonic save-boundary identifier assigned by the bus.
    pub sequence: u64,
    /// Kind of native save entering the boundary.
    pub kind: SaveKind,
    /// Optional opaque save slot name supplied by the framework hook.
    ///
    /// `sledgehammer-io` never parses or interprets this value as a path.
    pub slot: Option<String>,
}

/// Context passed to [`after_native_save_hooks`] callbacks.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct AfterSaveContext {
    /// Context captured when entering this save boundary.
    pub before: SaveBoundaryContext,
    /// Whether the game's native save succeeded.
    pub succeeded: bool,
}

/// Called just before the game's native save serializes state.
pub type BeforeSaveCallback = Arc<dyn Fn(&SaveBoundaryContext) + Send + Sync>;

/// Called just after the game's native save finishes (or unwinds).
pub type AfterSaveCallback = Arc<dyn Fn(&AfterSaveContext) + Send + Sync>;

static BEFORE_NATIVE_SAVE_HOOKS: OnceLock<HookMultiplexer<BeforeSaveCallback>> = OnceLock::new();
static AFTER_NATIVE_SAVE_HOOKS: OnceLock<HookMultiplexer<AfterSaveCallback>> = OnceLock::new();
static NEXT_SEQUENCE: AtomicU64 = AtomicU64::new(1);
static SAVE_BOUNDARIES_COMPLETED: AtomicU64 = AtomicU64::new(0);

thread_local! {
    /// Set on the thread currently executing an outer save boundary.
    static IN_SAVE_BOUNDARY: Cell<bool> = const { Cell::new(false) };
}

/// Priority-ordered callbacks run just before a native save begins.
#[must_use]
pub fn before_native_save_hooks() -> &'static HookMultiplexer<BeforeSaveCallback> {
    BEFORE_NATIVE_SAVE_HOOKS.get_or_init(HookMultiplexer::new)
}

/// Priority-ordered callbacks run just after a native save completes or aborts.
#[must_use]
pub fn after_native_save_hooks() -> &'static HookMultiplexer<AfterSaveCallback> {
    AFTER_NATIVE_SAVE_HOOKS.get_or_init(HookMultiplexer::new)
}

/// Registers a callback in [`before_native_save_hooks`] at `priority`.
///
/// Lower priorities run first; equal priorities run in registration order.
pub fn on_before_native_save(priority: i32, cb: BeforeSaveCallback) -> CallbackHandle {
    before_native_save_hooks().register(priority, cb)
}

/// Registers a callback in [`after_native_save_hooks`] at `priority`.
///
/// Lower priorities run first; equal priorities run in registration order.
pub fn on_after_native_save(priority: i32, cb: AfterSaveCallback) -> CallbackHandle {
    after_native_save_hooks().register(priority, cb)
}

/// Unregisters a previously registered before-save callback handle.
pub fn unregister_before_native_save(handle: CallbackHandle) -> bool {
    BEFORE_NATIVE_SAVE_HOOKS
        .get()
        .is_some_and(|hooks| hooks.unregister(handle))
}

/// Unregisters a previously registered after-save callback handle.
pub fn unregister_after_native_save(handle: CallbackHandle) -> bool {
    AFTER_NATIVE_SAVE_HOOKS
        .get()
        .is_some_and(|hooks| hooks.unregister(handle))
}

/// Number of outer save boundaries that have completed their after-save phase.
#[must_use]
pub fn save_boundaries_completed() -> u64 {
    SAVE_BOUNDARIES_COMPLETED.load(Ordering::Acquire)
}

/// Returns `true` if the current thread is already inside an active save boundary.
#[must_use]
pub fn in_native_save() -> bool {
    IN_SAVE_BOUNDARY.try_with(Cell::get).unwrap_or(true)
}

/// Enters a save boundary on the current thread and fires [`before_native_save_hooks`].
///
/// Returns `None` if this thread is already inside a save boundary (including nested
/// native save calls or re-entrant calls from inside a before/after callback) so
/// mod state is never double-stripped or double-restored.
///
/// The caller must hold the returned [`SaveBoundaryGuard`] across the native save
/// call and either call [`SaveBoundaryGuard::finish`] or drop it.
#[must_use = "SaveBoundaryGuard runs after-save callbacks on Drop; hold it across the native save call"]
pub fn enter_native_save(kind: SaveKind, slot: Option<&str>) -> Option<SaveBoundaryGuard> {
    let entered = IN_SAVE_BOUNDARY
        .try_with(|active| {
            if active.get() {
                false
            } else {
                active.set(true);
                true
            }
        })
        // During TLS teardown, suppress entry rather than risking an unbalanced guard.
        .unwrap_or(false);

    if !entered {
        return None;
    }

    let sequence = NEXT_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let context = SaveBoundaryContext {
        sequence,
        kind,
        slot: slot.map(str::to_owned),
    };

    if let Some(hooks) = BEFORE_NATIVE_SAVE_HOOKS.get() {
        hooks.for_each(|cb| {
            if std::panic::catch_unwind(AssertUnwindSafe(|| cb(&context))).is_err() {
                tracing::error!(
                    sequence = context.sequence,
                    "before_native_save callback panicked"
                );
            }
        });
    }

    Some(SaveBoundaryGuard {
        context,
        succeeded: false,
        finished: false,
        // Keep the guard on the originating thread so the thread-local flag
        // is always cleared on the same thread that entered the boundary.
        _not_send: PhantomData,
    })
}

/// RAII scope covering a single outer native save call.
///
/// Dropping this guard without calling [`finish`](Self::finish) or
/// [`mark_succeeded`](Self::mark_succeeded) fails safe by dispatching
/// [`after_native_save_hooks`] with `succeeded = false`.
#[must_use = "SaveBoundaryGuard runs after-save callbacks on Drop; hold it across the native save call"]
pub struct SaveBoundaryGuard {
    context: SaveBoundaryContext,
    succeeded: bool,
    finished: bool,
    _not_send: PhantomData<*const ()>,
}

impl fmt::Debug for SaveBoundaryGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SaveBoundaryGuard")
            .field("context", &self.context)
            .field("succeeded", &self.succeeded)
            .field("finished", &self.finished)
            .finish()
    }
}

impl SaveBoundaryGuard {
    /// Returns the context captured when entering this save boundary.
    #[must_use]
    pub fn context(&self) -> &SaveBoundaryContext {
        &self.context
    }

    /// Marks the native save as succeeded for when this guard finishes or drops.
    pub fn mark_succeeded(&mut self) {
        self.succeeded = true;
    }

    /// Completes the save boundary with `succeeded` and fires [`after_native_save_hooks`].
    pub fn finish(mut self, succeeded: bool) {
        self.succeeded = succeeded;
        self.complete();
    }

    fn complete(&mut self) {
        if self.finished {
            return;
        }
        self.finished = true;

        struct ClearActiveOnDrop;
        impl Drop for ClearActiveOnDrop {
            fn drop(&mut self) {
                let _ = IN_SAVE_BOUNDARY.try_with(|active| active.set(false));
            }
        }
        let _clear = ClearActiveOnDrop;

        let after = AfterSaveContext {
            before: self.context.clone(),
            succeeded: self.succeeded,
        };

        if let Some(hooks) = AFTER_NATIVE_SAVE_HOOKS.get() {
            hooks.for_each(|cb| {
                if std::panic::catch_unwind(AssertUnwindSafe(|| cb(&after))).is_err() {
                    tracing::error!(
                        sequence = after.before.sequence,
                        "after_native_save callback panicked"
                    );
                }
            });
        }

        SAVE_BOUNDARIES_COMPLETED.fetch_add(1, Ordering::AcqRel);
    }
}

impl Drop for SaveBoundaryGuard {
    fn drop(&mut self) {
        self.complete();
    }
}

/// Serializes tests that mutate the process-wide save-boundary callback chains.
#[doc(hidden)]
pub static TEST_LOCK: Mutex<()> = Mutex::new(());
