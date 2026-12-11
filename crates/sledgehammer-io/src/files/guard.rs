// Ported from fable-ext: crates/forzatech-bridge/src/vfs.rs @ fb986d3
//! Per-thread re-entrancy guard for the file-open detours.
//!
//! A redirect policy, a logger or a virtual filesystem layered below us (MO2's
//! USVFS) can open files from inside a detour. Without the guard that nested open
//! would re-enter the detour and recurse or deadlock. With it, a nested open on
//! the same thread goes straight to the original function.

use std::cell::Cell;

thread_local! {
    /// Set while the current thread is inside a file-open detour.
    static IN_FILE_HOOK: Cell<bool> = const { Cell::new(false) };
}

/// RAII scope for a file-open detour; clears the per-thread flag when dropped.
#[derive(Debug)]
pub struct InHookGuard {
    _private: (),
}

impl InHookGuard {
    /// Enters the detour scope on the current thread.
    ///
    /// Returns `None` if this thread is already inside a detour (a re-entrant
    /// call), in which case the caller must pass the call straight through.
    #[must_use]
    pub fn try_enter() -> Option<Self> {
        let entered = IN_FILE_HOOK
            .try_with(|flag| {
                if flag.get() {
                    false
                } else {
                    flag.set(true);
                    true
                }
            })
            // Thread-local storage is being torn down (a file opened from a TLS
            // destructor): treat it as re-entrant and pass the call through.
            .unwrap_or(false);
        entered.then_some(Self { _private: () })
    }
}

impl Drop for InHookGuard {
    fn drop(&mut self) {
        let _ = IN_FILE_HOOK.try_with(|flag| flag.set(false));
    }
}

/// Returns `true` while the current thread is inside a file-open detour.
#[must_use]
pub fn in_file_hook() -> bool {
    IN_FILE_HOOK.try_with(Cell::get).unwrap_or(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guard_is_exclusive_per_thread_and_released_on_drop() {
        assert!(!in_file_hook());
        let outer = InHookGuard::try_enter().expect("first entry");
        assert!(in_file_hook());
        assert!(
            InHookGuard::try_enter().is_none(),
            "nested entry is refused"
        );
        std::thread::spawn(|| {
            assert!(!in_file_hook());
            assert!(InHookGuard::try_enter().is_some(), "other threads are free");
        })
        .join()
        .unwrap();
        drop(outer);
        assert!(!in_file_hook());
        assert!(InHookGuard::try_enter().is_some());
    }
}
