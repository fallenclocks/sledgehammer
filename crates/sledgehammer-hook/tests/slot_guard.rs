//! `RdataVtableSlotGuard` installs and restores by compare-and-exchange, and the
//! page-protection helper counts the users of each page.

#![allow(unsafe_code)]

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use sledgehammer_hook::{HookError, HookErrorKind, RdataVtableSlotGuard};

const ORIGINAL: usize = 0x1111_0000;
const DETOUR: usize = 0x2222_0000;
const OTHER: usize = 0x3333_0000;

struct Table(UnsafeCell<[usize; 2]>);

impl Table {
    fn new() -> Self {
        Self(UnsafeCell::new([0xAAAA, ORIGINAL]))
    }
    fn slot(&self) -> *mut usize {
        // SAFETY: Offset 1 of a two-element array.
        unsafe { self.0.get().cast::<usize>().add(1) }
    }
    fn read(&self) -> usize {
        // SAFETY: The slot is valid and only accessed atomically.
        unsafe { AtomicUsize::from_ptr(self.slot()) }.load(Ordering::Acquire)
    }
    fn write(&self, v: usize) {
        // SAFETY: As above.
        unsafe { AtomicUsize::from_ptr(self.slot()) }.store(v, Ordering::Release);
    }
}

#[test]
fn slot_guard_install_refuses_a_slot_that_holds_something_else() {
    let t = Table::new();
    // SAFETY: The slot is valid, aligned and writable.
    let err =
        unsafe { RdataVtableSlotGuard::install_checked(t.slot(), 1, Some(OTHER), DETOUR, None) }
            .unwrap_err();
    assert_eq!(err.kind(), HookErrorKind::PatchConflict);
    assert_eq!(t.read(), ORIGINAL, "nothing may be written");

    // SAFETY: As above.
    let mut g =
        unsafe { RdataVtableSlotGuard::install_checked(t.slot(), 1, Some(ORIGINAL), DETOUR, None) }
            .unwrap();
    assert_eq!(t.read(), DETOUR);
    // SAFETY: As above.
    unsafe { g.restore() }.unwrap();
    assert_eq!(t.read(), ORIGINAL);
}

#[test]
fn slot_guard_restore_leaves_a_slot_another_hook_took_over() {
    let t = Table::new();
    // SAFETY: The slot is valid, aligned and writable.
    let mut g = unsafe { RdataVtableSlotGuard::install(t.slot(), 1, DETOUR) }.unwrap();
    t.write(OTHER); // another tool hooked the same slot on top
                    // SAFETY: As above.
    let err = unsafe { g.restore() }.unwrap_err();
    assert_eq!(err.kind(), HookErrorKind::PatchConflict);
    assert_eq!(t.read(), OTHER, "the other hook must be left in place");
    assert!(g.is_active(), "a guard that could not restore stays active");

    // Once the other hook is gone, the guard can come off.
    t.write(DETOUR);
    // SAFETY: As above.
    unsafe { g.restore() }.unwrap();
    assert_eq!(t.read(), ORIGINAL);
    assert!(!g.is_active());
}

static REFUSE: AtomicBool = AtomicBool::new(false);
static USERS: AtomicUsize = AtomicUsize::new(0);

unsafe fn flaky_protect(_addr: usize, _len: usize, make_writable: bool) -> Result<(), HookError> {
    if make_writable {
        if REFUSE.load(Ordering::Acquire) {
            return Err(HookError::new(HookErrorKind::MemoryProtect, "refused"));
        }
        USERS.fetch_add(1, Ordering::AcqRel);
    } else {
        USERS.fetch_sub(1, Ordering::AcqRel);
    }
    Ok(())
}

#[test]
fn slot_guard_that_cannot_unprotect_stays_active() {
    let t = Table::new();
    // SAFETY: The slot is valid; the callback only counts.
    let mut g = unsafe {
        RdataVtableSlotGuard::install_with_protect(t.slot(), 1, DETOUR, Some(flaky_protect))
    }
    .unwrap();
    assert_eq!(
        USERS.load(Ordering::Acquire),
        0,
        "install releases what it took"
    );

    REFUSE.store(true, Ordering::Release);
    // SAFETY: As above.
    let err = unsafe { g.restore() }.unwrap_err();
    assert_eq!(err.kind(), HookErrorKind::MemoryProtect);
    assert!(g.is_active());
    assert_eq!(
        t.read(),
        DETOUR,
        "the hook is still installed, and the guard knows it"
    );

    REFUSE.store(false, Ordering::Release);
    // SAFETY: As above.
    unsafe { g.restore() }.unwrap();
    assert_eq!(t.read(), ORIGINAL);
    assert_eq!(USERS.load(Ordering::Acquire), 0);
}

#[cfg(windows)]
mod windows {
    use core::ffi::c_void;

    use sledgehammer_hook::windows_page_protect;
    use windows_sys::Win32::System::Memory::{
        VirtualAlloc, VirtualFree, VirtualProtect, VirtualQuery, MEMORY_BASIC_INFORMATION,
        MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_EXECUTE_READ, PAGE_READONLY, PAGE_READWRITE,
    };

    fn protection(p: *const c_void) -> u32 {
        let mut mbi = MEMORY_BASIC_INFORMATION::default();
        // SAFETY: `mbi` is a valid out-buffer.
        let n = unsafe { VirtualQuery(p, &mut mbi, core::mem::size_of_val(&mbi)) };
        assert_ne!(n, 0);
        mbi.Protect
    }

    fn page(prot: u32) -> *mut c_void {
        // SAFETY: Allocating one fresh page.
        let p = unsafe {
            VirtualAlloc(
                core::ptr::null(),
                4096,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE,
            )
        };
        assert!(!p.is_null());
        let mut old = 0;
        // SAFETY: `p` is the page just allocated.
        assert_ne!(unsafe { VirtualProtect(p, 4096, prot, &mut old) }, 0);
        p
    }

    #[test]
    fn two_users_of_one_page_keep_it_writable_until_the_last_release() {
        let p = page(PAGE_READONLY);
        let a = p as usize + 0x10;
        let b = p as usize + 0x800;
        // SAFETY: Both ranges lie in the committed page.
        unsafe {
            windows_page_protect(a, 8, true).unwrap();
            windows_page_protect(b, 8, true).unwrap();
            assert_eq!(protection(p), PAGE_READWRITE);
            windows_page_protect(a, 8, false).unwrap();
            assert_eq!(protection(p), PAGE_READWRITE, "b still writes");
            (b as *mut usize).write_volatile(42);
            windows_page_protect(b, 8, false).unwrap();
        }
        assert_eq!(protection(p), PAGE_READONLY);
        // SAFETY: Releasing the test page.
        unsafe { VirtualFree(p, 0, MEM_RELEASE) };
    }

    #[test]
    fn a_data_page_goes_back_to_read_only_not_to_execute_read() {
        let data = page(PAGE_READONLY);
        let code = page(PAGE_EXECUTE_READ);
        // SAFETY: Both addresses lie in committed pages.
        unsafe {
            windows_page_protect(data as usize, 8, true).unwrap();
            windows_page_protect(code as usize, 8, true).unwrap();
            assert_eq!(
                protection(data),
                PAGE_READWRITE,
                "a data page must not become executable"
            );
            windows_page_protect(data as usize, 8, false).unwrap();
            windows_page_protect(code as usize, 8, false).unwrap();
        }
        assert_eq!(protection(data), PAGE_READONLY);
        assert_eq!(protection(code), PAGE_EXECUTE_READ);
        // A release for a page nobody took changes nothing.
        // SAFETY: `data` is committed.
        unsafe { windows_page_protect(data as usize, 8, false) }.unwrap();
        assert_eq!(protection(data), PAGE_READONLY);
        // SAFETY: Releasing the test pages.
        unsafe {
            VirtualFree(data, 0, MEM_RELEASE);
            VirtualFree(code, 0, MEM_RELEASE);
        }
    }
}
