//! Integration tests for the engine-independent save-boundary callback bus.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use sledgehammer_io::save::{
    after_native_save_hooks, before_native_save_hooks, enter_native_save, in_native_save,
    on_after_native_save, on_before_native_save, save_boundaries_completed,
    unregister_after_native_save, unregister_before_native_save, AfterSaveContext,
    SaveBoundaryContext, SaveKind, TEST_LOCK,
};
use sledgehammer_io::CallbackHandle;

struct HookCleanup {
    before: Vec<CallbackHandle>,
    after: Vec<CallbackHandle>,
}

impl HookCleanup {
    fn new() -> Self {
        Self {
            before: Vec::new(),
            after: Vec::new(),
        }
    }

    fn before(&mut self, handle: CallbackHandle) -> CallbackHandle {
        self.before.push(handle);
        handle
    }

    fn after(&mut self, handle: CallbackHandle) -> CallbackHandle {
        self.after.push(handle);
        handle
    }
}

impl Drop for HookCleanup {
    fn drop(&mut self) {
        for handle in self.before.drain(..) {
            let _ = unregister_before_native_save(handle);
        }
        for handle in self.after.drain(..) {
            let _ = unregister_after_native_save(handle);
        }
    }
}

#[test]
fn before_and_after_run_in_ascending_priority_and_fifo_order() {
    let _lock = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut cleanup = HookCleanup::new();
    let log = Arc::new(Mutex::new(Vec::<(&'static str, u64)>::new()));

    let l = Arc::clone(&log);
    cleanup.before(on_before_native_save(
        10,
        Arc::new(move |ctx| l.lock().unwrap().push(("before:late", ctx.sequence))),
    ));
    let l = Arc::clone(&log);
    cleanup.before(on_before_native_save(
        0,
        Arc::new(move |ctx| l.lock().unwrap().push(("before:mid_a", ctx.sequence))),
    ));
    let l = Arc::clone(&log);
    cleanup.before(on_before_native_save(
        0,
        Arc::new(move |ctx| l.lock().unwrap().push(("before:mid_b", ctx.sequence))),
    ));
    let l = Arc::clone(&log);
    cleanup.before(on_before_native_save(
        -5,
        Arc::new(move |ctx| l.lock().unwrap().push(("before:early", ctx.sequence))),
    ));

    let l = Arc::clone(&log);
    cleanup.after(on_after_native_save(
        20,
        Arc::new(move |ctx| l.lock().unwrap().push(("after:late", ctx.before.sequence))),
    ));
    let l = Arc::clone(&log);
    cleanup.after(on_after_native_save(
        0,
        Arc::new(move |ctx| l.lock().unwrap().push(("after:mid_a", ctx.before.sequence))),
    ));
    let l = Arc::clone(&log);
    cleanup.after(on_after_native_save(
        0,
        Arc::new(move |ctx| l.lock().unwrap().push(("after:mid_b", ctx.before.sequence))),
    ));
    let l = Arc::clone(&log);
    cleanup.after(on_after_native_save(
        -1,
        Arc::new(move |ctx| l.lock().unwrap().push(("after:early", ctx.before.sequence))),
    ));

    let before_completed = save_boundaries_completed();
    let guard =
        enter_native_save(SaveKind::Manual, Some("../opaque\\slot 01")).expect("outer save");
    let seq = guard.context().sequence;
    assert_eq!(guard.context().kind, SaveKind::Manual);
    assert_eq!(guard.context().slot.as_deref(), Some("../opaque\\slot 01"));
    assert!(in_native_save());
    guard.finish(true);

    assert!(!in_native_save());
    assert_eq!(save_boundaries_completed() - before_completed, 1);

    assert_eq!(
        *log.lock().unwrap(),
        vec![
            ("before:early", seq),
            ("before:mid_a", seq),
            ("before:mid_b", seq),
            ("before:late", seq),
            ("after:early", seq),
            ("after:mid_a", seq),
            ("after:mid_b", seq),
            ("after:late", seq),
        ]
    );
}

#[test]
fn panics_in_before_or_after_callbacks_are_isolated() {
    let _lock = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut cleanup = HookCleanup::new();
    let log = Arc::new(Mutex::new(Vec::<&'static str>::new()));

    let l = Arc::clone(&log);
    cleanup.before(on_before_native_save(
        -10,
        Arc::new(move |_| {
            l.lock().unwrap().push("before:1");
            panic!("boom in before callback");
        }),
    ));
    let l = Arc::clone(&log);
    cleanup.before(on_before_native_save(
        10,
        Arc::new(move |_| {
            l.lock().unwrap().push("before:2");
        }),
    ));

    let l = Arc::clone(&log);
    cleanup.after(on_after_native_save(
        -10,
        Arc::new(move |_| {
            l.lock().unwrap().push("after:1");
            panic!("boom in after callback");
        }),
    ));
    let l = Arc::clone(&log);
    cleanup.after(on_after_native_save(
        10,
        Arc::new(move |_| {
            l.lock().unwrap().push("after:2");
        }),
    ));

    let completed_before = save_boundaries_completed();
    let guard = enter_native_save(SaveKind::Quick, None).expect("save enters despite panic");
    guard.finish(true);

    assert!(!in_native_save());
    assert_eq!(save_boundaries_completed() - completed_before, 1);
    assert_eq!(
        *log.lock().unwrap(),
        vec!["before:1", "before:2", "after:1", "after:2"]
    );
}

#[test]
fn dropping_guard_without_finish_fails_safe_with_succeeded_false() {
    let _lock = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut cleanup = HookCleanup::new();
    let seen = Arc::new(Mutex::new(Vec::<AfterSaveContext>::new()));

    let s = Arc::clone(&seen);
    cleanup.after(on_after_native_save(
        0,
        Arc::new(move |ctx| s.lock().unwrap().push(ctx.clone())),
    ));

    let completed_before = save_boundaries_completed();

    // Case 1: drop directly without finish() or mark_succeeded() -> succeeded == false.
    {
        let _guard = enter_native_save(SaveKind::Auto, Some("autosave_0")).expect("enter");
    }
    assert!(!in_native_save());

    // Case 2: mark_succeeded() then drop -> succeeded == true.
    {
        let mut guard = enter_native_save(SaveKind::Manual, Some("manual_1")).expect("enter");
        guard.mark_succeeded();
    }
    assert!(!in_native_save());

    // Case 3: explicit finish(false) -> succeeded == false and does not double-fire on drop.
    {
        let guard = enter_native_save(SaveKind::Unknown, None).expect("enter");
        guard.finish(false);
    }

    assert_eq!(save_boundaries_completed() - completed_before, 3);
    let results = seen.lock().unwrap();
    assert_eq!(results.len(), 3);
    assert!(!results[0].succeeded);
    assert_eq!(results[0].before.kind, SaveKind::Auto);
    assert!(results[1].succeeded);
    assert_eq!(results[1].before.kind, SaveKind::Manual);
    assert!(!results[2].succeeded);
    assert_eq!(results[2].before.kind, SaveKind::Unknown);
    assert!(results[0].before.sequence < results[1].before.sequence);
    assert!(results[1].before.sequence < results[2].before.sequence);
}

#[test]
fn nested_reentrancy_is_suppressed_across_guard_and_callbacks() {
    let _lock = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut cleanup = HookCleanup::new();
    let before_count = Arc::new(AtomicUsize::new(0));
    let after_count = Arc::new(AtomicUsize::new(0));
    let nested_before_was_none = Arc::new(Mutex::new(None));
    let nested_after_was_none = Arc::new(Mutex::new(None));

    let bc = Arc::clone(&before_count);
    let nb = Arc::clone(&nested_before_was_none);
    cleanup.before(on_before_native_save(
        0,
        Arc::new(move |_| {
            bc.fetch_add(1, Ordering::SeqCst);
            let inner = enter_native_save(SaveKind::Auto, Some("nested_from_before"));
            *nb.lock().unwrap() = Some(inner.is_none());
        }),
    ));

    let ac = Arc::clone(&after_count);
    let na = Arc::clone(&nested_after_was_none);
    cleanup.after(on_after_native_save(
        0,
        Arc::new(move |_| {
            ac.fetch_add(1, Ordering::SeqCst);
            let inner = enter_native_save(SaveKind::Auto, Some("nested_from_after"));
            *na.lock().unwrap() = Some(inner.is_none());
        }),
    ));

    let completed_before = save_boundaries_completed();
    let outer = enter_native_save(SaveKind::Manual, Some("outer")).expect("outer enters");
    // Nested native save call on the same thread while outer guard is active:
    assert!(enter_native_save(SaveKind::Quick, Some("nested_direct")).is_none());
    assert_eq!(before_count.load(Ordering::SeqCst), 1);
    assert_eq!(after_count.load(Ordering::SeqCst), 0);

    // Another thread is independent and can still run its own save boundary if needed:
    let other_thread_entered = std::thread::spawn(|| {
        assert!(!in_native_save());
        // Cannot test full callbacks without affecting counters, so just check re-entrancy flag.
        !in_native_save()
    })
    .join()
    .unwrap();
    assert!(other_thread_entered);

    outer.finish(true);

    assert_eq!(*nested_before_was_none.lock().unwrap(), Some(true));
    assert_eq!(*nested_after_was_none.lock().unwrap(), Some(true));
    assert_eq!(before_count.load(Ordering::SeqCst), 1);
    assert_eq!(after_count.load(Ordering::SeqCst), 1);
    assert_eq!(save_boundaries_completed() - completed_before, 1);
    assert!(!in_native_save());

    // Subsequent save after outer guard finishes works normally.
    let next = enter_native_save(SaveKind::Manual, Some("next")).expect("next save enters");
    let prev_seq = next.context().sequence;
    next.finish(true);
    assert_eq!(before_count.load(Ordering::SeqCst), 2);
    assert_eq!(after_count.load(Ordering::SeqCst), 2);
    assert_eq!(save_boundaries_completed() - completed_before, 2);
    assert!(prev_seq > 0);
}

#[test]
fn cosave_roundtrip_strips_during_native_save_and_restores_on_success_and_failure() {
    let _lock = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut cleanup = HookCleanup::new();

    #[derive(Default)]
    struct MockEngineWorld {
        vanilla_items: Vec<&'static str>,
        mod_attachments: Vec<&'static str>,
    }

    let world = Arc::new(Mutex::new(MockEngineWorld {
        vanilla_items: vec!["iron_sword"],
        mod_attachments: vec!["mod:custom_enchant", "mod:custom_tag"],
    }));
    let cosave_stash = Arc::new(Mutex::new(Vec::<&'static str>::new()));

    let w = Arc::clone(&world);
    let stash = Arc::clone(&cosave_stash);
    cleanup.before(before_native_save_hooks().register(
        0,
        Arc::new(move |_ctx: &SaveBoundaryContext| {
            let mut world = w.lock().unwrap();
            let mut stash = stash.lock().unwrap();
            stash.clear();
            stash.append(&mut world.mod_attachments);
        }),
    ));

    let w = Arc::clone(&world);
    let stash = Arc::clone(&cosave_stash);
    cleanup.after(after_native_save_hooks().register(
        0,
        Arc::new(move |_ctx: &AfterSaveContext| {
            let mut world = w.lock().unwrap();
            let mut stash = stash.lock().unwrap();
            world.mod_attachments.append(&mut *stash);
        }),
    ));

    // Round-trip 1: native save succeeds.
    {
        let guard = enter_native_save(SaveKind::Manual, Some("slot_a")).expect("enter");
        {
            let world = world.lock().unwrap();
            assert_eq!(world.vanilla_items, vec!["iron_sword"]);
            assert!(
                world.mod_attachments.is_empty(),
                "native save must serialize clean vanilla state"
            );
        }
        guard.finish(true);
    }
    assert_eq!(
        world.lock().unwrap().mod_attachments,
        vec!["mod:custom_enchant", "mod:custom_tag"]
    );

    // Round-trip 2: native save fails (early drop without mark_succeeded).
    {
        let _guard = enter_native_save(SaveKind::Quick, None).expect("enter");
        assert!(world.lock().unwrap().mod_attachments.is_empty());
    }
    assert_eq!(
        world.lock().unwrap().mod_attachments,
        vec!["mod:custom_enchant", "mod:custom_tag"]
    );
}

#[test]
fn unregister_removes_only_target_handle() {
    let _lock = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut cleanup = HookCleanup::new();
    let seen = Arc::new(Mutex::new(Vec::<&'static str>::new()));

    let s = Arc::clone(&seen);
    let b1 = cleanup.before(on_before_native_save(
        0,
        Arc::new(move |_| s.lock().unwrap().push("b1")),
    ));
    let s = Arc::clone(&seen);
    let _b2 = cleanup.before(on_before_native_save(
        0,
        Arc::new(move |_| s.lock().unwrap().push("b2")),
    ));

    let s = Arc::clone(&seen);
    let a1 = cleanup.after(on_after_native_save(
        0,
        Arc::new(move |_| s.lock().unwrap().push("a1")),
    ));
    let s = Arc::clone(&seen);
    let _a2 = cleanup.after(on_after_native_save(
        0,
        Arc::new(move |_| s.lock().unwrap().push("a2")),
    ));

    assert!(unregister_before_native_save(b1));
    assert!(!unregister_before_native_save(b1));
    assert!(unregister_after_native_save(a1));
    assert!(!unregister_after_native_save(a1));

    let guard = enter_native_save(SaveKind::Manual, None).expect("enter");
    guard.finish(true);

    assert_eq!(*seen.lock().unwrap(), vec!["b2", "a2"]);
}
