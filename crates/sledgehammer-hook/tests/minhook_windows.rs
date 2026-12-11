//! MinHook backend and existing-detour checks against real code in this process.
#![cfg(windows)]
#![allow(unsafe_code)]

use std::hint::black_box;

use sledgehammer_hook::{inspect_target, platform_backend, HookBackend, HookErrorKind, JumpKind};
use windows_sys::Win32::System::Memory::{
    VirtualAlloc, VirtualFree, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_EXECUTE_READWRITE,
};

type BinFn = extern "C" fn(u64, u64) -> u64;

#[inline(never)]
extern "C" fn add(a: u64, b: u64) -> u64 {
    black_box(a).wrapping_add(black_box(b))
}

#[inline(never)]
extern "C" fn mul(a: u64, b: u64) -> u64 {
    black_box(a).wrapping_mul(black_box(b))
}

#[inline(never)]
extern "C" fn sub(a: u64, b: u64) -> u64 {
    black_box(a).wrapping_sub(black_box(b))
}

#[inline(never)]
extern "C" fn xor_detour(a: u64, b: u64) -> u64 {
    black_box(a) ^ black_box(b) ^ 0x5A5A
}

fn as_fn(addr: usize) -> BinFn {
    // SAFETY: Every address passed here is a `BinFn`, a trampoline for one, or a stub
    // that jumps to one.
    unsafe { core::mem::transmute::<usize, BinFn>(addr) }
}

/// Calls through an opaque pointer so the compiler can't inline the target.
fn call(f: BinFn, a: u64, b: u64) -> u64 {
    black_box(f)(a, b)
}

/// One page of executable memory for hand-written jump stubs.
struct StubPage(*mut u8);

impl StubPage {
    /// Allocates a page within `jmp rel32` reach of `near`, trying 64 KiB
    /// allocation-granularity slots below it.
    fn near(near: usize) -> Self {
        let base = near & !0xFFFF;
        for step in 1..16_384usize {
            let Some(hint) = base.checked_sub(step * 0x1_0000) else {
                break;
            };
            // SAFETY: Allocation at a free address hint; failure returns null.
            let page = unsafe {
                VirtualAlloc(
                    hint as *const core::ffi::c_void,
                    4096,
                    MEM_COMMIT | MEM_RESERVE,
                    PAGE_EXECUTE_READWRITE,
                )
            };
            if !page.is_null() {
                return Self(page.cast());
            }
        }
        panic!("no free page within 1 GiB below {near:#x}");
    }

    fn addr(&self, offset: usize) -> usize {
        self.0 as usize + offset
    }

    fn write(&self, offset: usize, bytes: &[u8]) {
        assert!(offset + bytes.len() <= 4096);
        // SAFETY: In bounds of the page this struct owns, which is writable.
        unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), self.0.add(offset), bytes.len()) }
    }

    /// Writes `jmp rel32` at `offset` to `dest`.
    fn jmp_rel32(&self, offset: usize, dest: usize) {
        let rel = dest as i64 - (self.addr(offset) as i64 + 5);
        let rel = i32::try_from(rel).expect("stub page within 2 GiB of the test binary");
        let mut bytes = vec![0xE9];
        bytes.extend_from_slice(&rel.to_le_bytes());
        self.write(offset, &bytes);
    }
}

fn free(page: StubPage) {
    // SAFETY: The page was allocated by `StubPage::near` and nothing points into it.
    unsafe { VirtualFree(page.0.cast(), 0, MEM_RELEASE) };
}

#[test]
fn hook_enable_disable_and_trampoline() {
    let backend = platform_backend();
    let target = add as BinFn as usize;
    let trampoline = backend
        .create(target, xor_detour as BinFn as usize)
        .unwrap();

    // Created hooks start disabled.
    assert_eq!(call(add, 2, 3), 5);

    backend.enable(target).unwrap();
    assert_eq!(call(add, 2, 3), 2 ^ 3 ^ 0x5A5A);
    assert_eq!(call(as_fn(trampoline), 2, 3), 5);
    // Enabling again is a no-op.
    backend.enable(target).unwrap();

    backend.disable(target).unwrap();
    assert_eq!(call(add, 2, 3), 5);
    // Disabling again is a no-op.
    backend.disable(target).unwrap();

    // Re-enabling the same detour works; creating a second one is refused.
    backend.enable(target).unwrap();
    assert_eq!(call(add, 2, 3), 2 ^ 3 ^ 0x5A5A);
    let err = backend.create(target, mul as BinFn as usize).unwrap_err();
    assert_eq!(err.kind(), HookErrorKind::AlreadyCreated);
    backend.disable(target).unwrap();
}

#[test]
fn enable_without_create_is_refused() {
    let err = platform_backend()
        .enable(sub as BinFn as usize)
        .unwrap_err();
    assert_eq!(err.kind(), HookErrorKind::NotCreated);
    assert!(err.to_string().starts_with("MH_EnableHook failed"), "{err}");
}

#[test]
fn non_executable_target_is_refused() {
    static DATA: [u8; 64] = [0x90; 64];
    let err = platform_backend()
        .create(DATA.as_ptr() as usize, xor_detour as BinFn as usize)
        .unwrap_err();
    assert_eq!(err.kind(), HookErrorKind::NotExecutable);
}

#[test]
fn inspect_finds_existing_detours() {
    let dest = mul as BinFn as usize;
    let page = StubPage::near(dest);

    // Ordinary code: `mov [rsp+8], rbx; ...`.
    page.write(
        0x000,
        &[0x48, 0x89, 0x5C, 0x24, 0x08, 0x57, 0x48, 0x83, 0xEC, 0x20],
    );
    assert_eq!(inspect_target(page.addr(0x000)), None);

    // `jmp rel32` straight to the detour.
    page.jmp_rel32(0x100, dest);
    let found = inspect_target(page.addr(0x100)).unwrap();
    assert_eq!(found.kind, JumpKind::Rel32);
    assert_eq!(found.destination, Some(dest));
    let module = found.module.expect("destination is in the test binary");
    assert!(module.to_ascii_lowercase().ends_with(".exe"), "{module}");
    assert!(!module.contains('\\'), "only the file name: {module}");

    // Hot-patch form: `jmp $-5` back onto a long jump in the padding.
    page.jmp_rel32(0x200, dest);
    page.write(0x205, &[0xEB, 0xF9]);
    let found = inspect_target(page.addr(0x205)).unwrap();
    assert_eq!(found.kind, JumpKind::Rel8);
    assert_eq!(found.destination, Some(dest));

    // `jmp [rip+0]` with the pointer right after the instruction.
    let mut bytes = vec![0xFF, 0x25, 0, 0, 0, 0];
    bytes.extend_from_slice(&(dest as u64).to_le_bytes());
    page.write(0x300, &bytes);
    let found = inspect_target(page.addr(0x300)).unwrap();
    assert_eq!(found.kind, JumpKind::RipIndirect);
    assert_eq!(found.destination, Some(dest));

    // A jump into memory outside any module names no module.
    page.jmp_rel32(0x400, page.addr(0x000));
    let found = inspect_target(page.addr(0x400)).unwrap();
    assert_eq!(found.destination, Some(page.addr(0x000)));
    assert_eq!(found.module, None);

    // Unreadable addresses are not detours.
    assert_eq!(inspect_target(0x10), None);

    free(page);
}

#[test]
fn hook_chains_onto_an_existing_detour() {
    let page = StubPage::near(sub as BinFn as usize);
    // Someone else's detour: the "function" at the stub jumps to `sub`.
    page.jmp_rel32(0, sub as BinFn as usize);
    let target = page.addr(0);
    assert_eq!(call(as_fn(target), 9, 4), 5);

    let backend = platform_backend();
    let trampoline = backend
        .create(target, xor_detour as BinFn as usize)
        .unwrap();
    backend.enable(target).unwrap();
    assert_eq!(call(as_fn(target), 9, 4), 9 ^ 4 ^ 0x5A5A);
    // The trampoline still reaches the earlier detour.
    assert_eq!(call(as_fn(trampoline), 9, 4), 5);
    backend.disable(target).unwrap();
    assert_eq!(call(as_fn(target), 9, 4), 5);
    // `page` is never freed: MinHook's trampoline for it stays allocated.
}
