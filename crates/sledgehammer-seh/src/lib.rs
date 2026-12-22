// Ported from fable-ext: crates/fablex-stage/src/crash_protocol.rs @ fb986d3
// Also from crates/fablex-stage/src/native_loader.rs (the guarded-call wrappers).
// Only the generic SEH parts: fault hooks replace fable-ext's crash protocol and
// FX codes, which stay in fable-ext.

//! SEH crash isolation for native callbacks.
//!
//! Frameworks call third-party native code (mod entry points, per-frame ticks) through
//! the guarded wrappers here. On `*-windows-msvc` targets each call runs inside a small
//! C shim (`seh_guard.c`) whose `__except` filter reports the fault to the
//! [`FaultHooks`] the framework installed, then lets the exception continue. The guard
//! **never recovers** from a fault: the game's own handlers, or the process's
//! unhandled-exception filter, decide what happens next. That is deliberate. A caught
//! access violation can leave game state half-changed, so continuing would be worse
//! than crashing with a clear attribution. The one exception is [`try_virtual_unwind`],
//! which runs no callback and changes nothing but its caller's own context copy.
//!
//! # The dump-in-filter path
//!
//! Some games replace the unhandled-exception filter and wrap their main loop in
//! `__try` (Cyberpunk 2077 does both), so a mod fault never reaches a top-level filter.
//! The guard's filter runs during the first-pass search, while the faulting context is
//! still intact, so [`FaultHooks::on_fault`] is where a crash dump must be taken when
//! [`FaultRecord::is_fatal`] is `true`. [`crashwatch`] does that.
//!
//! # Attribution lifetime
//!
//! When guards nest, the innermost guard claims the fault and outer guards on the same
//! thread skip it, so the owner reported is the most specific one. When a guarded call
//! returns, or an outer handler unwinds through it after catching the fault, the fault
//! did not end the process, and [`FaultHooks::on_guard_exit`] tells the framework to
//! drop the attribution so it is never blamed for a later, unrelated crash.
//!
//! # Crash-path rules
//!
//! Both hooks run inside an exception filter or a `__finally` block. They must not
//! allocate, take locks, or panic: the heap may be corrupt and another thread may hold
//! the allocator lock. A panic in a hook aborts the process.
//!
//! # Panics at FFI boundaries
//!
//! [`ffi_boundary`] catches a Rust panic before it crosses an `extern "C"` boundary and
//! returns a fallback value instead. [`guarded`] combines that with the SEH guard for a
//! Rust closure.
//!
//! On targets without MSVC SEH the wrappers call the callback directly. That keeps the
//! crate buildable and testable everywhere; real crash isolation is Windows-only.

use std::ffi::{c_void, CStr};
use std::panic::{catch_unwind, AssertUnwindSafe};

pub mod crashwatch;

/// A native callback taking one pointer, such as a plugin's `on_init(ctx)`.
pub type Ptr1Fn = unsafe extern "C" fn(*mut c_void) -> i32;
/// A native callback taking two pointers, such as a plugin entry point.
pub type Ptr2Fn = unsafe extern "C" fn(*mut c_void, *mut c_void) -> i32;
/// A native per-frame callback taking a context pointer and the frame time in seconds.
pub type TickFn = unsafe extern "C" fn(*mut c_void, f32) -> i32;

/// A structured exception seen by a guard, passed to [`FaultHooks::on_fault`].
#[derive(Debug, Clone, Copy)]
pub struct FaultRecord<'a> {
    /// Who owns the faulting callback, as the framework named it (for example a mod id).
    pub owner: &'a CStr,
    /// Which callback faulted, as the framework named it (for example `"on_tick"`).
    pub site: &'a CStr,
    /// The raw Windows exception code, such as `0xC0000005` for an access violation.
    pub exception_code: u32,
    /// The faulting instruction address.
    pub exception_address: usize,
    /// The OS thread that faulted.
    pub thread_id: u32,
    /// The `EXCEPTION_POINTERS` for the fault, valid only for the duration of the hook.
    /// Pass it to a minidump writer from inside the hook.
    pub exception_pointers: *mut c_void,
}

impl FaultRecord<'_> {
    /// `true` when this exception ends the process unless something recovers from it.
    #[must_use]
    pub fn is_fatal(&self) -> bool {
        is_fatal_code(self.exception_code)
    }
}

/// `true` for exception codes that end the process unless someone recovers: NTSTATUS
/// errors and C++ exceptions. Informational codes (debug strings, thread names) are not
/// crashes.
#[must_use]
pub const fn is_fatal_code(code: u32) -> bool {
    const MSVC_CPP_EXCEPTION: u32 = 0xE06D_7363;
    code >= 0xC000_0000 || code == MSVC_CPP_EXCEPTION
}

/// Called once per fault, from the innermost guard's exception filter. See the
/// crate-level crash-path rules.
pub type FaultHook = fn(&FaultRecord<'_>);

/// Called with the thread id when a guard that claimed a fault returns or is unwound.
/// The framework drops that thread's attribution. See the crate-level crash-path rules.
pub type GuardExitHook = fn(u32);

/// The callbacks a framework (or crashwatch) installs to receive faults.
#[derive(Debug, Clone, Copy)]
pub struct FaultHooks {
    /// Records attribution and, for a fatal fault, takes the crash dump.
    pub on_fault: FaultHook,
    /// Drops the attribution recorded for a thread.
    pub on_guard_exit: GuardExitHook,
}

/// Installs the hooks that receive faults, replacing any installed before.
pub fn install_hooks(hooks: FaultHooks) {
    hooks::install(hooks);
}

/// Removes the installed hooks. Faults are still claimed and propagated, but not reported.
pub fn clear_hooks() {
    hooks::clear();
}

/// Calls a one-pointer native callback inside the SEH guard and returns its status.
///
/// # Safety
///
/// `f` must be safe to call with `ctx`, under whatever contract its owner documents.
#[allow(unsafe_code)] // Thin wrapper over the FFI shim.
pub unsafe fn call_ptr1(owner: &CStr, site: &CStr, f: Ptr1Fn, ctx: *mut c_void) -> i32 {
    // SAFETY: The caller upholds `f`'s contract; the owner and site strings outlive the call.
    unsafe { ffi::call_ptr1(owner, site, f, ctx) }
}

/// Calls a two-pointer native callback inside the SEH guard and returns its status.
///
/// # Safety
///
/// `f` must be safe to call with `arg0` and `arg1`, under whatever contract its owner
/// documents.
#[allow(unsafe_code)] // Thin wrapper over the FFI shim.
pub unsafe fn call_ptr2(
    owner: &CStr,
    site: &CStr,
    f: Ptr2Fn,
    arg0: *mut c_void,
    arg1: *mut c_void,
) -> i32 {
    // SAFETY: The caller upholds `f`'s contract; the owner and site strings outlive the call.
    unsafe { ffi::call_ptr2(owner, site, f, arg0, arg1) }
}

/// Calls a per-frame native callback inside the SEH guard and returns its status.
///
/// # Safety
///
/// `f` must be safe to call with `ctx`, under whatever contract its owner documents.
#[allow(unsafe_code)] // Thin wrapper over the FFI shim.
pub unsafe fn call_tick(
    owner: &CStr,
    site: &CStr,
    f: TickFn,
    ctx: *mut c_void,
    dt_seconds: f32,
) -> i32 {
    // SAFETY: The caller upholds `f`'s contract; the owner and site strings outlive the call.
    unsafe { ffi::call_tick(owner, site, f, ctx, dt_seconds) }
}

/// Runs a Rust closure inside the SEH guard, attributing faults to `owner` and `site`.
///
/// A panic in `f` is caught before it reaches the C shim and `on_panic` is returned.
pub fn guarded<F: FnOnce() -> i32>(owner: &CStr, site: &CStr, on_panic: i32, f: F) -> i32 {
    ffi::guarded(owner, site, on_panic, f)
}

/// Unwinds one frame with `RtlVirtualUnwind`, returning `false` when it faults.
///
/// Unlike [`guarded`], this recovers. A context taken from a running thread can hold a
/// frame register that is not an address, and the unwinder follows it. After `false` the
/// context may be partly updated: end the walk there. Always `false` on targets other
/// than x86-64 MSVC.
///
/// # Safety
///
/// `function_entry` must be what `RtlLookupFunctionEntry` returned for `pc`, with
/// `image_base` from the same call, and `context` a valid, aligned, writable `CONTEXT`.
#[allow(unsafe_code)] // Thin wrapper over the FFI shim.
#[must_use]
pub unsafe fn try_virtual_unwind(
    image_base: u64,
    pc: u64,
    function_entry: *mut c_void,
    context: *mut c_void,
) -> bool {
    // SAFETY: The caller upholds the contract above.
    unsafe { ffi::try_virtual_unwind(image_base, pc, function_entry, context) }
}

/// Runs `f`, returning `on_panic` instead if it panics. Use it at every `extern "C"`
/// entry point so a Rust panic never unwinds into foreign code.
pub fn ffi_boundary<R>(on_panic: R, f: impl FnOnce() -> R) -> R {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or(on_panic)
}

/// Hook storage and the platform-independent dispatch logic behind the C shim.
mod hooks {
    use std::cell::Cell;
    use std::ffi::{c_char, c_void, CStr};
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::{FaultHook, FaultHooks, FaultRecord, GuardExitHook};

    static ON_FAULT: AtomicUsize = AtomicUsize::new(0);
    static ON_GUARD_EXIT: AtomicUsize = AtomicUsize::new(0);

    thread_local! {
        /// The fault this thread's innermost guard claimed: `(exception_code, address)`.
        /// Const-initialised with no destructor, so access never allocates.
        static CLAIMED: Cell<Option<(u32, usize)>> = const { Cell::new(None) };
    }

    pub(super) fn install(hooks: FaultHooks) {
        ON_FAULT.store(hooks.on_fault as usize, Ordering::Release);
        ON_GUARD_EXIT.store(hooks.on_guard_exit as usize, Ordering::Release);
    }

    pub(super) fn clear() {
        ON_FAULT.store(0, Ordering::Release);
        ON_GUARD_EXIT.store(0, Ordering::Release);
    }

    #[allow(unsafe_code)]
    fn on_fault_hook() -> Option<FaultHook> {
        let raw = ON_FAULT.load(Ordering::Acquire);
        if raw == 0 {
            return None;
        }
        // SAFETY: Non-zero values are only ever stored by `install` from a `FaultHook`,
        // and function pointers round-trip through `usize` on every supported target.
        Some(unsafe { std::mem::transmute::<usize, FaultHook>(raw) })
    }

    #[allow(unsafe_code)]
    fn on_guard_exit_hook() -> Option<GuardExitHook> {
        let raw = ON_GUARD_EXIT.load(Ordering::Acquire);
        if raw == 0 {
            return None;
        }
        // SAFETY: As in `on_fault_hook`, written only by `install` from a `GuardExitHook`.
        Some(unsafe { std::mem::transmute::<usize, GuardExitHook>(raw) })
    }

    /// Converts a possibly-null C string from the shim. Null becomes `"unknown"`.
    ///
    /// # Safety
    ///
    /// `ptr`, when non-null, must point to a NUL-terminated string that outlives `'a`.
    #[cfg_attr(not(all(windows, target_env = "msvc")), allow(dead_code))]
    #[allow(unsafe_code)]
    pub(super) unsafe fn c_str_or_unknown<'a>(ptr: *const c_char) -> &'a CStr {
        if ptr.is_null() {
            c"unknown"
        } else {
            // SAFETY: Guaranteed by the caller.
            unsafe { CStr::from_ptr(ptr) }
        }
    }

    /// Called from the guard's exception filter. The innermost guard claims the fault;
    /// outer guards on the same thread see the claim and skip it. Allocation-free.
    #[cfg_attr(not(all(windows, target_env = "msvc")), allow(dead_code))]
    pub(super) fn dispatch_fault(
        owner: &CStr,
        site: &CStr,
        exception_code: u32,
        exception_address: usize,
        thread_id: u32,
        exception_pointers: *mut c_void,
    ) {
        let fresh = CLAIMED
            .try_with(|claimed| {
                if claimed.get() == Some((exception_code, exception_address)) {
                    false
                } else {
                    claimed.set(Some((exception_code, exception_address)));
                    true
                }
            })
            .unwrap_or(true);
        if !fresh {
            return;
        }
        if let Some(hook) = on_fault_hook() {
            hook(&FaultRecord {
                owner,
                site,
                exception_code,
                exception_address,
                thread_id,
                exception_pointers,
            });
        }
    }

    /// Called from the guard's `__finally`. Reports the exit only when this thread has
    /// a claimed fault, so the common no-fault return costs one TLS read.
    #[cfg_attr(not(all(windows, target_env = "msvc")), allow(dead_code))]
    pub(super) fn dispatch_guard_exit(thread_id: u32) {
        let had_claim = CLAIMED
            .try_with(|claimed| claimed.take().is_some())
            .unwrap_or(false);
        if had_claim {
            if let Some(hook) = on_guard_exit_hook() {
                hook(thread_id);
            }
        }
    }
}

/// The MSVC SEH shim: declarations of the C wrappers and the Rust callbacks they call.
#[cfg(all(windows, target_env = "msvc"))]
#[allow(unsafe_code)]
mod ffi {
    use std::ffi::{c_char, c_void, CStr};

    use super::{ffi_boundary, hooks, Ptr1Fn, Ptr2Fn, TickFn};

    // `C-unwind`: when a game's own `__except` catches a fault and unwinds, the unwind
    // passes back out through these frames, so the declarations must allow it.
    extern "C-unwind" {
        fn sh_seh_call_ptr1(
            owner: *const c_char,
            site: *const c_char,
            f: Option<Ptr1Fn>,
            ctx: *mut c_void,
        ) -> i32;
        fn sh_seh_call_ptr2(
            owner: *const c_char,
            site: *const c_char,
            f: Option<Ptr2Fn>,
            arg0: *mut c_void,
            arg1: *mut c_void,
        ) -> i32;
        fn sh_seh_call_tick(
            owner: *const c_char,
            site: *const c_char,
            f: Option<TickFn>,
            ctx: *mut c_void,
            dt_seconds: f32,
        ) -> i32;
        fn sh_seh_try_virtual_unwind(
            image_base: u64,
            pc: u64,
            function_entry: *mut c_void,
            context: *mut c_void,
        ) -> i32;
    }

    /// Called from the shim's exception filter. Allocation-free and lock-free.
    ///
    /// # Safety
    ///
    /// `owner` and `site`, when non-null, must be NUL-terminated strings that outlive
    /// the call. The shim passes through the pointers its caller supplied.
    #[no_mangle]
    unsafe extern "C" fn sh_seh_on_fault(
        owner: *const c_char,
        site: *const c_char,
        exception_code: u32,
        exception_address: usize,
        thread_id: u32,
        exception_pointers: *mut c_void,
    ) {
        // SAFETY: Guaranteed by the caller (see above).
        let (owner, site) = unsafe {
            (
                hooks::c_str_or_unknown(owner),
                hooks::c_str_or_unknown(site),
            )
        };
        hooks::dispatch_fault(
            owner,
            site,
            exception_code,
            exception_address,
            thread_id,
            exception_pointers,
        );
    }

    /// Called from the shim's `__finally` on every guarded return or unwind.
    #[no_mangle]
    extern "C" fn sh_seh_on_guard_exit(thread_id: u32) {
        hooks::dispatch_guard_exit(thread_id);
    }

    pub(super) unsafe fn call_ptr1(owner: &CStr, site: &CStr, f: Ptr1Fn, ctx: *mut c_void) -> i32 {
        // SAFETY: The strings are valid for the call; the caller upholds `f`'s contract.
        unsafe { sh_seh_call_ptr1(owner.as_ptr(), site.as_ptr(), Some(f), ctx) }
    }

    pub(super) unsafe fn call_ptr2(
        owner: &CStr,
        site: &CStr,
        f: Ptr2Fn,
        arg0: *mut c_void,
        arg1: *mut c_void,
    ) -> i32 {
        // SAFETY: The strings are valid for the call; the caller upholds `f`'s contract.
        unsafe { sh_seh_call_ptr2(owner.as_ptr(), site.as_ptr(), Some(f), arg0, arg1) }
    }

    pub(super) unsafe fn call_tick(
        owner: &CStr,
        site: &CStr,
        f: TickFn,
        ctx: *mut c_void,
        dt_seconds: f32,
    ) -> i32 {
        // SAFETY: The strings are valid for the call; the caller upholds `f`'s contract.
        unsafe { sh_seh_call_tick(owner.as_ptr(), site.as_ptr(), Some(f), ctx, dt_seconds) }
    }

    pub(super) unsafe fn try_virtual_unwind(
        image_base: u64,
        pc: u64,
        function_entry: *mut c_void,
        context: *mut c_void,
    ) -> bool {
        // SAFETY: The caller upholds the unwinder's contract; the shim catches its faults.
        unsafe { sh_seh_try_virtual_unwind(image_base, pc, function_entry, context) != 0 }
    }

    struct ClosureCtx<F> {
        f: Option<F>,
        on_panic: i32,
    }

    unsafe extern "C" fn trampoline<F: FnOnce() -> i32>(ctx: *mut c_void) -> i32 {
        // SAFETY: `ctx` is the `ClosureCtx<F>` that `guarded` keeps alive on its stack
        // for the whole guarded call, and nothing else touches it meanwhile.
        let ctx = unsafe { &mut *ctx.cast::<ClosureCtx<F>>() };
        let on_panic = ctx.on_panic;
        match ctx.f.take() {
            Some(f) => ffi_boundary(on_panic, f),
            None => on_panic,
        }
    }

    pub(super) fn guarded<F: FnOnce() -> i32>(
        owner: &CStr,
        site: &CStr,
        on_panic: i32,
        f: F,
    ) -> i32 {
        let mut ctx = ClosureCtx {
            f: Some(f),
            on_panic,
        };
        // SAFETY: `trampoline::<F>` matches `ctx`'s type, `ctx` outlives the call, and
        // the trampoline catches panics so none crosses the C shim.
        unsafe {
            call_ptr1(
                owner,
                site,
                trampoline::<F>,
                (&raw mut ctx).cast::<c_void>(),
            )
        }
    }
}

/// Fallback for targets without MSVC SEH: calls the callback directly. Keeps the crate
/// buildable and its logic testable off Windows; it gives no crash isolation.
#[cfg(not(all(windows, target_env = "msvc")))]
#[allow(unsafe_code)]
mod ffi {
    use std::ffi::{c_void, CStr};

    use super::{ffi_boundary, Ptr1Fn, Ptr2Fn, TickFn};

    pub(super) unsafe fn call_ptr1(
        _owner: &CStr,
        _site: &CStr,
        f: Ptr1Fn,
        ctx: *mut c_void,
    ) -> i32 {
        // SAFETY: The caller upholds `f`'s contract.
        unsafe { f(ctx) }
    }

    pub(super) unsafe fn call_ptr2(
        _owner: &CStr,
        _site: &CStr,
        f: Ptr2Fn,
        arg0: *mut c_void,
        arg1: *mut c_void,
    ) -> i32 {
        // SAFETY: The caller upholds `f`'s contract.
        unsafe { f(arg0, arg1) }
    }

    pub(super) unsafe fn call_tick(
        _owner: &CStr,
        _site: &CStr,
        f: TickFn,
        ctx: *mut c_void,
        dt_seconds: f32,
    ) -> i32 {
        // SAFETY: The caller upholds `f`'s contract.
        unsafe { f(ctx, dt_seconds) }
    }

    pub(super) unsafe fn try_virtual_unwind(
        _image_base: u64,
        _pc: u64,
        _function_entry: *mut c_void,
        _context: *mut c_void,
    ) -> bool {
        false
    }

    pub(super) fn guarded<F: FnOnce() -> i32>(
        _owner: &CStr,
        _site: &CStr,
        on_panic: i32,
        f: F,
    ) -> i32 {
        ffi_boundary(on_panic, f)
    }
}

#[cfg(test)]
#[allow(unsafe_code)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
    use std::sync::Mutex;

    /// Hooks are process-global, so tests that install them run one at a time.
    static SERIAL: Mutex<()> = Mutex::new(());

    static FAULTS: AtomicUsize = AtomicUsize::new(0);
    static LAST_CODE: AtomicU32 = AtomicU32::new(0);
    static EXITS: AtomicUsize = AtomicUsize::new(0);
    static LAST_OWNER: Mutex<String> = Mutex::new(String::new());

    // Test hooks may allocate and lock; the crash-path rules are for real frameworks.
    fn record_fault(record: &FaultRecord<'_>) {
        FAULTS.fetch_add(1, Ordering::SeqCst);
        LAST_CODE.store(record.exception_code, Ordering::SeqCst);
        *LAST_OWNER.lock().unwrap() = format!(
            "{}/{}",
            record.owner.to_string_lossy(),
            record.site.to_string_lossy()
        );
    }

    fn record_exit(_thread_id: u32) {
        EXITS.fetch_add(1, Ordering::SeqCst);
    }

    fn reset_and_install() -> std::sync::MutexGuard<'static, ()> {
        let guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        FAULTS.store(0, Ordering::SeqCst);
        LAST_CODE.store(0, Ordering::SeqCst);
        EXITS.store(0, Ordering::SeqCst);
        LAST_OWNER.lock().unwrap().clear();
        install_hooks(FaultHooks {
            on_fault: record_fault,
            on_guard_exit: record_exit,
        });
        guard
    }

    unsafe extern "C" fn add_one(ctx: *mut c_void) -> i32 {
        // SAFETY: Tests pass a valid `*mut i32`.
        unsafe { *ctx.cast::<i32>() += 1 };
        7
    }

    unsafe extern "C" fn sum(a: *mut c_void, b: *mut c_void) -> i32 {
        (a as usize + b as usize) as i32
    }

    unsafe extern "C" fn scaled(_ctx: *mut c_void, dt: f32) -> i32 {
        (dt * 1000.0) as i32
    }

    #[test]
    fn fatal_codes() {
        assert!(is_fatal_code(0xC000_0005));
        assert!(is_fatal_code(0xE06D_7363));
        assert!(!is_fatal_code(0x4001_0006)); // DBG_PRINTEXCEPTION_C
        assert!(!is_fatal_code(0x406D_1388)); // SetThreadName
        assert!(!is_fatal_code(0x8000_0003)); // breakpoint
    }

    #[test]
    fn guarded_calls_pass_arguments_and_status_through() {
        let _g = reset_and_install();
        let mut n = 1_i32;
        // SAFETY: `add_one` takes a `*mut i32`.
        let rc = unsafe { call_ptr1(c"mod", c"on_init", add_one, (&raw mut n).cast::<c_void>()) };
        assert_eq!((rc, n), (7, 2));
        // SAFETY: `sum` only reads its arguments as integers.
        let rc = unsafe { call_ptr2(c"mod", c"entry", sum, 2 as *mut c_void, 3 as *mut c_void) };
        assert_eq!(rc, 5);
        // SAFETY: `scaled` ignores its context.
        let rc = unsafe { call_tick(c"mod", c"on_tick", scaled, std::ptr::null_mut(), 0.016) };
        assert_eq!(rc, 16);
        assert_eq!(FAULTS.load(Ordering::SeqCst), 0);
        assert_eq!(
            EXITS.load(Ordering::SeqCst),
            0,
            "no fault, so nothing to clear"
        );
    }

    #[test]
    fn panics_are_caught_at_the_boundary() {
        let _g = reset_and_install();
        assert_eq!(ffi_boundary(-1, || panic!("boom")), -1);
        assert_eq!(ffi_boundary(-1, || 3), 3);
        assert_eq!(guarded(c"mod", c"site", -9, || panic!("boom")), -9);
        assert_eq!(guarded(c"mod", c"site", -9, || 4), 4);
        assert_eq!(FAULTS.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn innermost_claim_wins_and_exit_clears_it() {
        let _g = reset_and_install();
        let ptrs = std::ptr::null_mut();
        // Inner guard's filter, then the outer guard's filter for the same fault.
        hooks::dispatch_fault(c"inner", c"on_tick", 0xC000_0005, 0x1234, 1, ptrs);
        hooks::dispatch_fault(c"outer", c"on_frame", 0xC000_0005, 0x1234, 1, ptrs);
        assert_eq!(FAULTS.load(Ordering::SeqCst), 1);
        assert_eq!(*LAST_OWNER.lock().unwrap(), "inner/on_tick");
        // Unwind: inner __finally clears and reports, outer __finally has nothing left.
        hooks::dispatch_guard_exit(1);
        hooks::dispatch_guard_exit(1);
        assert_eq!(EXITS.load(Ordering::SeqCst), 1);
        // A later, different fault is reported again.
        hooks::dispatch_fault(c"other", c"on_tick", 0xC000_0005, 0x5678, 1, ptrs);
        assert_eq!(FAULTS.load(Ordering::SeqCst), 2);
        hooks::dispatch_guard_exit(1);
    }

    #[test]
    fn no_hooks_installed_is_silent() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        clear_hooks();
        hooks::dispatch_fault(c"m", c"s", 0xC000_0005, 1, 1, std::ptr::null_mut());
        hooks::dispatch_guard_exit(1);
    }

    /// Real faults through the C shim, with a stand-in for a game that catches them.
    #[cfg(all(windows, target_env = "msvc"))]
    mod msvc {
        use super::*;
        use std::ffi::c_char;

        extern "C" {
            fn sh_test_faulting_callback(ctx: *mut c_void) -> i32;
        }

        extern "C-unwind" {
            fn sh_test_outer_catch(
                owner: *const c_char,
                site: *const c_char,
                f: Option<Ptr1Fn>,
                ctx: *mut c_void,
                status_out: *mut i32,
            ) -> i32;
            fn sh_test_nested_outer_catch(
                outer_owner: *const c_char,
                outer_site: *const c_char,
                inner_owner: *const c_char,
                inner_site: *const c_char,
            ) -> i32;
        }

        #[test]
        fn fault_is_attributed_then_cleared_when_the_game_recovers() {
            let _g = reset_and_install();
            let mut status = 0;
            // SAFETY: The callback writes through NULL on purpose; the outer handler in
            // the test support file catches the access violation.
            let caught = unsafe {
                sh_test_outer_catch(
                    c"faulty_mod".as_ptr(),
                    c"on_tick".as_ptr(),
                    Some(sh_test_faulting_callback),
                    std::ptr::null_mut(),
                    &raw mut status,
                )
            };
            assert_eq!(caught, 1, "the guard must not swallow the fault");
            assert_eq!(FAULTS.load(Ordering::SeqCst), 1);
            assert_eq!(LAST_CODE.load(Ordering::SeqCst), 0xC000_0005);
            assert_eq!(*LAST_OWNER.lock().unwrap(), "faulty_mod/on_tick");
            assert_eq!(
                EXITS.load(Ordering::SeqCst),
                1,
                "unwind must clear the claim"
            );
        }

        #[test]
        fn nested_guards_keep_the_innermost_owner() {
            let _g = reset_and_install();
            // SAFETY: As above; the fault happens inside two guards.
            let caught = unsafe {
                sh_test_nested_outer_catch(
                    c"framework".as_ptr(),
                    c"dispatch".as_ptr(),
                    c"faulty_mod".as_ptr(),
                    c"on_tick".as_ptr(),
                )
            };
            assert_eq!(caught, 1);
            assert_eq!(FAULTS.load(Ordering::SeqCst), 1);
            assert_eq!(*LAST_OWNER.lock().unwrap(), "faulty_mod/on_tick");
            assert_eq!(EXITS.load(Ordering::SeqCst), 1);
        }

        #[test]
        fn null_callback_returns_minus_one() {
            let _g = reset_and_install();
            let mut status = 0;
            // SAFETY: Passing NULL as the callback is the case under test.
            let caught = unsafe {
                sh_test_outer_catch(
                    c"m".as_ptr(),
                    c"s".as_ptr(),
                    None,
                    std::ptr::null_mut(),
                    &raw mut status,
                )
            };
            assert_eq!((caught, status), (0, -1));
        }
    }
}
