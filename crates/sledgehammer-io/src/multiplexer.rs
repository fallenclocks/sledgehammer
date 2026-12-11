// Ported from fable-ext: crates/forzatech-bridge/src/multiplexer.rs @ fb986d3
//! Lock-free `ArcSwap`-backed priority-ordered callback multiplexer for engine hooks.
//!
//! Readers (the hook detours on the game's threads) never lock or allocate: they load
//! the current ordered chain. Writers (registration and removal) copy the chain under a
//! mutex and publish the new one. Ordering is ascending `(priority, seq)`, the same as
//! fable-ext's, so a framework that moves onto this keeps its callback order.

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use arc_swap::ArcSwap;

/// Registration handle returned by [`HookMultiplexer::register`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CallbackHandle(pub u64);

/// Entry stored inside [`HookMultiplexer`], ordered by ascending `(priority, seq)`.
#[derive(Clone)]
pub struct MultiplexedEntry<T> {
    /// Unique registration handle returned to the caller.
    pub handle: CallbackHandle,
    /// Load-order priority (lower runs first, higher runs later / last-writer-wins).
    pub priority: i32,
    /// Monotonic registration sequence used for FIFO tie-breaking.
    pub seq: u64,
    /// Cloned callback payload.
    pub callback: T,
}

impl<T> fmt::Debug for MultiplexedEntry<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MultiplexedEntry")
            .field("handle", &self.handle)
            .field("priority", &self.priority)
            .field("seq", &self.seq)
            .finish_non_exhaustive()
    }
}

/// Lock-free read-side hook chain using `arc_swap::ArcSwap` for hot-path dispatch.
pub struct HookMultiplexer<T: Clone + Send + Sync> {
    entries: ArcSwap<Vec<MultiplexedEntry<T>>>,
    next_id: AtomicU64,
    write_lock: Mutex<()>,
}

impl<T: Clone + Send + Sync> fmt::Debug for HookMultiplexer<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HookMultiplexer")
            .field("len", &self.len())
            .finish()
    }
}

impl<T: Clone + Send + Sync> Default for HookMultiplexer<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: Clone + Send + Sync> HookMultiplexer<T> {
    /// Creates an empty lock-free hook multiplexer.
    #[must_use]
    pub fn new() -> Self {
        Self {
            entries: ArcSwap::from_pointee(Vec::new()),
            next_id: AtomicU64::new(1),
            write_lock: Mutex::new(()),
        }
    }

    /// Registers `callback` at `priority`, maintaining ascending `(priority, seq)` order.
    pub fn register(&self, priority: i32, callback: T) -> CallbackHandle {
        let seq = self.next_id.fetch_add(1, Ordering::Relaxed);
        let handle = CallbackHandle(seq);
        self.register_with_handle(handle, priority, callback);
        handle
    }

    /// Registers `callback` with an externally allocated [`CallbackHandle`].
    pub fn register_with_handle(&self, handle: CallbackHandle, priority: i32, callback: T) {
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let seq = self.next_id.fetch_add(1, Ordering::Relaxed);
        let current = self.entries.load();
        let mut next = (**current).clone();
        next.push(MultiplexedEntry {
            handle,
            priority,
            seq,
            callback,
        });
        next.sort_by_key(|entry| (entry.priority, entry.seq));
        self.entries.store(Arc::new(next));
    }

    /// Unregisters a previously registered callback handle, returning `true` if removed.
    pub fn unregister(&self, handle: CallbackHandle) -> bool {
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let current = self.entries.load();
        if !current.iter().any(|e| e.handle == handle) {
            return false;
        }
        let next: Vec<MultiplexedEntry<T>> = current
            .iter()
            .filter(|e| e.handle != handle)
            .cloned()
            .collect();
        self.entries.store(Arc::new(next));
        true
    }

    /// Returns a lock-free snapshot of the ordered callback chain.
    #[must_use]
    pub fn snapshot(&self) -> Arc<Vec<MultiplexedEntry<T>>> {
        self.entries.load_full()
    }

    /// Calls `f` on every callback in order, without locking or allocating.
    ///
    /// Callbacks registered or removed while this runs take effect on the next call.
    pub fn for_each(&self, mut f: impl FnMut(&T)) {
        let chain = self.entries.load();
        for entry in chain.iter() {
            f(&entry.callback);
        }
    }

    /// Returns the number of registered callbacks.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.load().len()
    }

    /// Returns `true` when zero callbacks are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.load().is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn order(m: &HookMultiplexer<&'static str>) -> Vec<&'static str> {
        let mut out = Vec::new();
        m.for_each(|s| out.push(*s));
        out
    }

    #[test]
    fn runs_in_ascending_priority_then_registration_order() {
        let m = HookMultiplexer::new();
        m.register(10, "late");
        m.register(-5, "first");
        m.register(0, "a");
        m.register(0, "b");
        assert_eq!(order(&m), ["first", "a", "b", "late"]);
        assert_eq!(m.len(), 4);
        assert_eq!(m.snapshot().len(), 4);
    }

    #[test]
    fn unregister_removes_only_that_entry() {
        let m = HookMultiplexer::new();
        let a = m.register(0, "a");
        m.register(0, "b");
        assert!(m.unregister(a));
        assert!(!m.unregister(a));
        assert_eq!(order(&m), ["b"]);
    }

    #[test]
    fn external_handles_are_kept() {
        let m = HookMultiplexer::new();
        m.register_with_handle(CallbackHandle(77), 1, "x");
        assert!(!m.is_empty());
        assert_eq!(m.snapshot()[0].handle, CallbackHandle(77));
        assert!(m.unregister(CallbackHandle(77)));
        assert!(m.is_empty());
    }

    #[test]
    fn a_snapshot_is_unaffected_by_later_changes() {
        let m = HookMultiplexer::new();
        let a = m.register(0, "a");
        let snap = m.snapshot();
        m.unregister(a);
        m.register(0, "b");
        assert_eq!(snap.len(), 1);
        assert_eq!(snap[0].callback, "a");
    }
}
