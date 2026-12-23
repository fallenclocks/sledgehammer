//! Temporary checks (canaries and probes) that meet on one function, that cannot be
//! taken off, or that share a function with another mod's hook.
#![cfg(windows)]
#![allow(unsafe_code)]

use std::hint::black_box;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use sledgehammer_hook::{
    CanaryBank, HookBackend, HookError, HookErrorKind, MinHookBackend, ProbeBank,
};
use windows_sys::Win32::System::Memory::{VirtualProtect, PAGE_EXECUTE_READWRITE};

/// One test at a time: [`write_jump`] and MinHook both change the protection of a page
/// that the tests' functions share.
fn one_at_a_time() -> MutexGuard<'static, ()> {
    static SERIAL: Mutex<()> = Mutex::new(());
    SERIAL.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Declares a function of its own for a test, long enough to be hooked. MinHook keeps a
/// hook for the life of the process, so no two tests may use the same one.
macro_rules! game_function {
    ($name:ident, $add:literal) => {
        #[inline(never)]
        extern "C" fn $name(x: u64) -> u64 {
            black_box(black_box(x).wrapping_mul(3).wrapping_add($add))
        }
    };
}

fn va(f: extern "C" fn(u64) -> u64) -> usize {
    f as *const () as usize
}

fn call(f: extern "C" fn(u64) -> u64, x: u64) -> u64 {
    black_box(f)(x)
}

/// MinHook, except that the first `failures` tries to take a hook off fail, as they do
/// when the page's protection cannot be changed.
struct StuckDisable {
    failures: Arc<AtomicU32>,
}

impl HookBackend for StuckDisable {
    fn create(&self, target: usize, detour: usize) -> Result<usize, HookError> {
        MinHookBackend.create(target, detour)
    }
    fn enable(&self, target: usize) -> Result<(), HookError> {
        MinHookBackend.enable(target)
    }
    fn disable(&self, target: usize) -> Result<(), HookError> {
        let left = self.failures.load(Ordering::SeqCst);
        if left > 0 {
            self.failures.store(left - 1, Ordering::SeqCst);
            return Err(HookError::new(HookErrorKind::MemoryProtect, "stuck"));
        }
        MinHookBackend.disable(target)
    }
}

fn stuck(failures: u32) -> (Arc<AtomicU32>, Box<dyn HookBackend>) {
    let failures = Arc::new(AtomicU32::new(failures));
    let backend = Box::new(StuckDisable {
        failures: Arc::clone(&failures),
    });
    (failures, backend)
}

/// Hooks the function at `target` the way another mod does: `jmp rel32` to `detour`.
fn write_jump(target: usize, detour: usize) {
    let rel = detour as i64 - (target as i64 + 5);
    let mut jump = [0xE9u8; 5];
    jump[1..].copy_from_slice(&i32::try_from(rel).unwrap().to_le_bytes());
    // SAFETY: A function of the calling test, which no other thread runs or patches while
    // the test holds `one_at_a_time`. Its page stays executable throughout.
    unsafe {
        let mut old = 0u32;
        assert_ne!(
            VirtualProtect(target as _, 5, PAGE_EXECUTE_READWRITE, &mut old),
            0
        );
        core::ptr::copy_nonoverlapping(jump.as_ptr(), target as *mut u8, 5);
    }
}

#[test]
fn a_probe_arms_on_a_function_that_had_a_canary() {
    let _serial = one_at_a_time();
    game_function!(target, 11);
    let mut canary = CanaryBank::new();
    canary.arm(&[va(target)]).unwrap();
    assert_eq!(call(target, 2), 17);
    assert_eq!(canary.read(false), vec![(va(target), 1)]);
    canary.disarm_all().unwrap();

    let mut probe = ProbeBank::new();
    probe
        .arm_capture_rcx(va(target))
        .expect("the probe arms where the canary was");
    assert_eq!(call(target, 0x1234), 0x1234 * 3 + 11);
    let seen = probe.read().unwrap();
    assert_eq!((seen.hits, seen.value), (1, 0x1234));
    // The canary's own count stands still.
    probe.disarm().unwrap();

    // And back again.
    canary.arm(&[va(target)]).unwrap();
    assert_eq!(call(target, 2), 17);
    assert_eq!(canary.read(false), vec![(va(target), 1)]);
    canary.disarm_all().unwrap();
    assert_eq!(call(target, 2), 17);
}

#[test]
fn a_new_bank_arms_on_a_function_an_earlier_bank_used() {
    let _serial = one_at_a_time();
    game_function!(target, 12);
    let mut boot = CanaryBank::new();
    boot.arm(&[va(target)]).unwrap();
    drop(boot);

    let mut live = CanaryBank::new();
    live.arm(&[va(target)])
        .expect("the live check arms where the boot check was");
    assert_eq!(call(target, 1), 15);
    assert_eq!(live.read(false), vec![(va(target), 1)]);
}

#[test]
fn a_return_override_that_cannot_be_taken_off_is_not_forgotten() {
    let _serial = one_at_a_time();
    game_function!(target, 13);
    let (failures, backend) = stuck(2);
    let mut probe = ProbeBank::with_backend(backend);
    probe.arm_return_u64(va(target), 9_999).unwrap();
    assert_eq!(call(target, 1), 9_999);

    // Two tries fail. Each says so, and the bank still knows about the probe.
    for _ in 0..2 {
        assert!(probe.disarm().is_err());
        assert!(probe.is_armed(), "the jump is still in the function");
        assert_eq!(
            call(target, 1),
            16,
            "the game gets its own answer back even while the jump stays"
        );
    }
    assert_eq!(failures.load(Ordering::SeqCst), 0);
    assert!(probe.disarm().unwrap(), "the third try takes it off");
    assert!(!probe.is_armed());
    assert_eq!(call(target, 1), 16);
}

#[test]
fn canaries_that_cannot_be_taken_off_stay_on_the_list() {
    let _serial = one_at_a_time();
    game_function!(first, 14);
    game_function!(second, 15);
    let (_, backend) = stuck(1);
    let mut canary = CanaryBank::with_backend(backend);
    canary.arm(&[va(first), va(second)]).unwrap();
    assert!(canary.disarm_all().is_err());
    assert_eq!(
        canary.armed_count(),
        1,
        "the canary that could not be taken off is still armed"
    );
    canary.disarm_all().unwrap();
    assert_eq!(canary.armed_count(), 0);
}

#[test]
fn taking_a_check_off_leaves_a_hook_that_came_after_it() {
    let _serial = one_at_a_time();
    game_function!(target, 16);
    #[inline(never)]
    extern "C" fn other_mods_detour(_: u64) -> u64 {
        black_box(77)
    }
    let target_va = va(target);
    let mut canary = CanaryBank::new();
    canary.arm(&[target_va]).unwrap();
    assert_eq!(call(target, 1), 19);

    // Another mod hooks the same function while the check is armed.
    write_jump(target_va, va(other_mods_detour));
    assert_eq!(call(target, 1), 77);

    canary.disarm_all().unwrap();
    assert_eq!(canary.armed_count(), 0);
    assert_eq!(call(target, 1), 77, "the other mod's hook is still there");
}

#[test]
fn a_check_does_not_arm_over_a_hook_that_came_after_the_last_one() {
    let _serial = one_at_a_time();
    game_function!(target, 17);
    #[inline(never)]
    extern "C" fn other_mods_detour(_: u64) -> u64 {
        black_box(78)
    }
    let mut canary = CanaryBank::new();
    canary.arm(&[va(target)]).unwrap();
    canary.disarm_all().unwrap();
    write_jump(va(target), va(other_mods_detour));

    // MinHook would write its jump over the other one, and the original bytes after.
    let refused = canary.arm(&[va(target)]).unwrap_err();
    assert!(refused.to_string().contains("something else hooked"));
    assert_eq!(canary.armed_count(), 0);
    assert_eq!(call(target, 1), 78);
}

#[test]
fn two_checks_at_once_on_one_function_are_refused() {
    let _serial = one_at_a_time();
    game_function!(target, 18);
    let mut canary = CanaryBank::new();
    canary.arm(&[va(target)]).unwrap();
    let mut probe = ProbeBank::new();
    let refused = probe.arm_return_u64(va(target), 5).unwrap_err();
    assert_eq!(refused.kind(), HookErrorKind::AlreadyCreated);
    assert!(!probe.is_armed());
    // The canary is not disturbed.
    assert_eq!(call(target, 1), 21);
    assert_eq!(canary.read(false), vec![(va(target), 1)]);
}
