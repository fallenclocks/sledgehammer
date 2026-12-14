//! Integration tests for `IntraFuncCallSiteHook`, `find_nth_e8_call`, and `compute_rel32`.

use std::cell::UnsafeCell;
use std::sync::atomic::{AtomicUsize, Ordering};

use sledgehammer_hook::{
    compute_rel32, find_nth_e8_call, patch_ledger, HookError, HookErrorKind, HookMechanism,
    IntraFuncCallSiteHook, PatchState,
};

/// Code bytes that start on a cache line, so no test depends on where the stack puts them:
/// a call whose operand crosses a cache line is refused.
#[repr(align(64))]
struct Code<const N: usize>(UnsafeCell<[u8; N]>);

impl<const N: usize> Code<N> {
    const fn new(bytes: [u8; N]) -> Self {
        Self(UnsafeCell::new(bytes))
    }

    const fn get(&self) -> *mut [u8; N] {
        self.0.get()
    }

    #[allow(unsafe_code)]
    fn bytes(&self) -> [u8; N] {
        // SAFETY: The cell holds `N` initialised bytes and no reference to them is live.
        unsafe { *self.0.get() }
    }
}

#[test]
fn find_nth_e8_call_skips_immediates_and_displacements() {
    // Construct a synthetic function containing 0xE8 inside:
    // - mov eax, 0x1122E844          (B8 44 E8 22 11)               @ 0x00 (5 bytes)
    // - call +0x100                  (E8 00 01 00 00)               @ 0x05 (5 bytes) -> call #0
    // - mov eax, [rcx + 0xE8]        (8B 81 E8 00 00 00)            @ 0x0A (6 bytes)
    // - mov rcx, 0xFFE800E8_1122E833 (48 B9 33 E8 22 11 E8 00 E8 FF)@ 0x10 (10 bytes)
    // - call -0x40                   (E8 C0 FF FF FF)               @ 0x1A (5 bytes) -> call #1
    // - ret                          (C3)                           @ 0x1F (1 byte)
    #[rustfmt::skip]
    let code: [u8; 32] = [
        0xB8, 0x44, 0xE8, 0x22, 0x11,
        0xE8, 0x00, 0x01, 0x00, 0x00,
        0x8B, 0x81, 0xE8, 0x00, 0x00, 0x00,
        0x48, 0xB9, 0x33, 0xE8, 0x22, 0x11, 0xE8, 0x00, 0xE8, 0xFF,
        0xE8, 0xC0, 0xFF, 0xFF, 0xFF,
        0xC3,
    ];
    let func_va = 0x1_4000_1000usize;

    let call0 = find_nth_e8_call(&code, func_va, 0).expect("call #0");
    assert_eq!(call0.call_site_offset, 0x05);
    assert_eq!(call0.call_site_va, func_va + 0x05);
    assert_eq!(call0.original_rel32, 0x100);
    assert_eq!(call0.original_target_va, func_va + 0x0A + 0x100);

    let call1 = find_nth_e8_call(&code, func_va, 1).expect("call #1");
    assert_eq!(call1.call_site_offset, 0x1A);
    assert_eq!(call1.call_site_va, func_va + 0x1A);
    assert_eq!(call1.original_rel32, -0x40);
    assert_eq!(call1.original_target_va, func_va + 0x1F - 0x40);

    let missing = find_nth_e8_call(&code, func_va, 2).unwrap_err();
    assert_eq!(missing.kind(), HookErrorKind::CallSiteNotFound);
}

#[test]
fn find_nth_e8_call_stops_cleanly_on_invalid_decode() {
    // Call #0 precedes an invalid 64-bit opcode (0x06), which precedes a fake 0xE8 byte.
    let code: [u8; 12] = [
        0xE8, 0x10, 0x00, 0x00, 0x00, // call #0
        0x06, // invalid in 64-bit mode -> decode_insn == None
        0xE8, 0x20, 0x00, 0x00, 0x00, 0xC3,
    ];
    let func_va = 0x1_4000_2000usize;

    let call0 = find_nth_e8_call(&code, func_va, 0).expect("call before invalid insn");
    assert_eq!(call0.call_site_offset, 0);

    let err = find_nth_e8_call(&code, func_va, 1).unwrap_err();
    assert_eq!(err.kind(), HookErrorKind::CallSiteNotFound);
}

#[test]
fn compute_rel32_checks_signed_2gib_bounds() {
    let call_site = 0x1_4000_0000usize;
    let next_rip = call_site + 5;

    assert_eq!(
        compute_rel32(call_site, next_rip + i32::MAX as usize),
        Ok(i32::MAX)
    );
    assert_eq!(
        compute_rel32(call_site, next_rip - 0x8000_0000),
        Ok(i32::MIN)
    );
    assert_eq!(compute_rel32(call_site, next_rip), Ok(0));

    let too_high = compute_rel32(call_site, next_rip + 0x8000_0000).unwrap_err();
    assert_eq!(too_high.kind(), HookErrorKind::DisplacementOutOfRange);

    let too_low = compute_rel32(call_site, next_rip - 0x8000_0001).unwrap_err();
    assert_eq!(too_low.kind(), HookErrorKind::DisplacementOutOfRange);

    let wrap_err = compute_rel32(usize::MAX - 2, 0).unwrap_err();
    assert_eq!(wrap_err.kind(), HookErrorKind::DisplacementOutOfRange);
}

#[allow(unsafe_code)]
#[test]
fn callsite_hook_validates_expected_callee_range_patches_and_restores_on_drop() {
    static PROTECT_CALLS: AtomicUsize = AtomicUsize::new(0);

    unsafe fn counting_protect(_addr: usize, len: usize, _writable: bool) -> Result<(), HookError> {
        assert_eq!(len, 4);
        PROTECT_CALLS.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }

    // Place a 2-call function inside `UnsafeCell` so raw pointer reads/writes stay sound.
    // Call #0 is at unaligned offset +5 (`call_site_va + 1` at +6, unaligned mod 4),
    // Call #1 is at offset +10.
    #[rustfmt::skip]
    let initial_bytes: [u8; 16] = [
        0xB8, 0x11, 0xE8, 0x22, 0x33, // mov eax, 0x3322E811
        0xE8, 0x20, 0x00, 0x00, 0x00, // call #0 -> next_rip + 0x20
        0xE8, 0x40, 0x00, 0x00, 0x00, // call #1 -> next_rip + 0x40
        0xC3,                         // ret
    ];
    let code_cell = Code::new(initial_bytes);
    let func_va = code_cell.get() as usize;

    let call0_va = func_va + 5;
    let call0_orig_target = (call0_va + 5).wrapping_add(0x20);
    let detour_va = func_va + 0x1000;

    // 1. Mismatched `expected_callee_va` fails closed BEFORE touching protect_fn or bytes.
    // SAFETY: `code_cell` covers `initial_bytes.len()` readable bytes.
    let mismatch_err = unsafe {
        IntraFuncCallSiteHook::install(
            func_va,
            initial_bytes.len(),
            0,
            Some(call0_orig_target + 4),
            detour_va,
            Some(counting_protect),
        )
    }
    .unwrap_err();
    assert_eq!(mismatch_err.kind(), HookErrorKind::CallSiteNotFound);
    assert_eq!(PROTECT_CALLS.load(Ordering::Acquire), 0);
    // SAFETY: No mutation occurred; reading snapshot to confirm bytes untouched.
    assert_eq!(unsafe { *code_cell.get() }, initial_bytes);

    // 2. Out-of-range detour fails closed BEFORE touching protect_fn or bytes. On Windows
    //    such a detour goes through a relay stub instead (see
    //    `windows_callsite_hook_reaches_a_far_detour_through_a_relay`).
    #[cfg(not(windows))]
    {
        let oob_detour = func_va.wrapping_add(0x1_0000_0000);
        // SAFETY: `code_cell` covers `initial_bytes.len()` readable bytes.
        let range_err = unsafe {
            IntraFuncCallSiteHook::install(
                func_va,
                initial_bytes.len(),
                0,
                Some(call0_orig_target),
                oob_detour,
                Some(counting_protect),
            )
        }
        .unwrap_err();
        assert_eq!(range_err.kind(), HookErrorKind::DisplacementOutOfRange);
        assert_eq!(PROTECT_CALLS.load(Ordering::Acquire), 0);
        // SAFETY: No mutation occurred.
        assert_eq!(unsafe { *code_cell.get() }, initial_bytes);
    }

    // 3. Valid install patches 4 bytes, records in patch_ledger, and Drop restores exact bytes.
    {
        // SAFETY: `code_cell` is valid writable memory for `initial_bytes.len()` bytes.
        let hook = unsafe {
            IntraFuncCallSiteHook::install(
                func_va,
                initial_bytes.len(),
                0,
                Some(call0_orig_target),
                detour_va,
                Some(counting_protect),
            )
        }
        .expect("callsite hook install");

        assert!(hook.is_active());
        assert_eq!(hook.call_site_va(), call0_va);
        assert_eq!(hook.original_target(), call0_orig_target);
        assert_eq!(hook.original_rel32(), 0x20);
        assert_eq!(hook.detour_va(), detour_va);
        assert_eq!(hook.nth_call(), 0);
        assert_eq!(PROTECT_CALLS.load(Ordering::Acquire), 2);

        let expected_new_rel = compute_rel32(call0_va, detour_va).unwrap();
        // SAFETY: Reading bytes inside `code_cell` via raw pointer.
        let patched_slice =
            unsafe { core::slice::from_raw_parts(code_cell.get().cast::<u8>(), 16) };
        assert_eq!(patched_slice[5], 0xE8);
        assert_eq!(
            &patched_slice[6..10],
            &expected_new_rel.to_le_bytes(),
            "rel32 must be patched at call_site_va + 1"
        );
        // Neighboring instructions remain completely untouched.
        assert_eq!(&patched_slice[..5], &initial_bytes[..5]);
        assert_eq!(&patched_slice[10..], &initial_bytes[10..]);

        let rec = patch_ledger()
            .snapshot()
            .into_iter()
            .find(|r| {
                r.target_va == call0_va
                    && matches!(r.mechanism, HookMechanism::IntraFuncCallSite { .. })
            })
            .expect("callsite hook recorded in ledger");
        assert_eq!(rec.state, PatchState::Enabled);
        assert_eq!(rec.patch_len, 4);
        assert!(rec.mechanism.modifies_text());
    }

    assert_eq!(PROTECT_CALLS.load(Ordering::Acquire), 4);
    // SAFETY: `hook` dropped and restored original bytes.
    assert_eq!(unsafe { *code_cell.get() }, initial_bytes);

    let disabled_rec = patch_ledger()
        .snapshot()
        .into_iter()
        .find(|r| {
            r.target_va == call0_va
                && matches!(r.mechanism, HookMechanism::IntraFuncCallSite { .. })
        })
        .expect("callsite disable recorded in ledger");
    assert_eq!(disabled_rec.state, PatchState::Disabled);
}

#[allow(unsafe_code)]
#[test]
fn callsite_hook_unhook_is_idempotent() {
    let code = Code::new([
        0xE8, 0x10, 0x00, 0x00, 0x00, // call #0
        0xC3,
    ]);
    let func_va = code.get() as usize;
    let detour_va = func_va + 0x200;

    // SAFETY: `code` is valid writable memory.
    let mut hook = unsafe { IntraFuncCallSiteHook::install(func_va, 6, 0, None, detour_va, None) }
        .expect("install");
    assert!(hook.is_active());

    // SAFETY: `code` is still live.
    unsafe {
        hook.unhook().expect("first unhook");
        hook.unhook().expect("idempotent second unhook");
    }
    assert!(!hook.is_active());
    assert_eq!(code.bytes(), [0xE8, 0x10, 0x00, 0x00, 0x00, 0xC3]);
}

/// A buffer of NOPs with one `call` (to the byte after itself) at `call_at`, then `ret`.
fn nops_with_call(call_at: usize) -> Code<192> {
    let mut bytes = [0x90u8; 192];
    bytes[call_at] = 0xE8;
    bytes[call_at + 1..call_at + 5].copy_from_slice(&0i32.to_le_bytes());
    bytes[191] = 0xC3;
    Code::new(bytes)
}

#[allow(unsafe_code)]
#[test]
fn callsite_hook_refuses_an_operand_that_crosses_a_cache_line() {
    // The operand starts one byte after the call: it crosses the line when the call
    // starts 60, 61 or 62 bytes into it.
    for call_at in [60usize, 61, 62, 124, 125, 126] {
        let code = nops_with_call(call_at);
        let before = code.bytes();
        let func_va = code.get() as usize;
        // SAFETY: `code` is 192 readable, writable bytes.
        let err =
            unsafe { IntraFuncCallSiteHook::install(func_va, 192, 0, None, func_va + 0x400, None) }
                .unwrap_err();
        assert_eq!(
            err.kind(),
            HookErrorKind::CallSiteStraddlesCacheLine,
            "call at +{call_at}"
        );
        assert_eq!(code.bytes(), before, "call at +{call_at} was touched");
    }
}

#[allow(unsafe_code)]
#[test]
fn callsite_hook_patches_every_operand_that_stays_inside_a_cache_line() {
    for call_at in (0usize..64).filter(|at| !(60..=62).contains(at)) {
        let code = nops_with_call(call_at);
        let before = code.bytes();
        let func_va = code.get() as usize;
        let detour_va = func_va + 0x1234;
        // SAFETY: `code` is 192 readable, writable bytes.
        let mut hook =
            unsafe { IntraFuncCallSiteHook::install(func_va, 192, 0, None, detour_va, None) }
                .unwrap_or_else(|e| panic!("call at +{call_at}: {e}"));
        let patched = code.bytes();
        let rel = compute_rel32(func_va + call_at, detour_va).unwrap();
        assert_eq!(patched[call_at + 1..call_at + 5], rel.to_le_bytes());
        // Nothing next to the operand moved.
        assert_eq!(patched[..=call_at], before[..=call_at]);
        assert_eq!(patched[call_at + 5..], before[call_at + 5..]);
        // SAFETY: `code` is still live.
        unsafe { hook.unhook() }.unwrap();
        assert_eq!(code.bytes(), before);
    }
}

#[allow(unsafe_code)]
#[test]
fn callsite_unhook_leaves_a_site_that_something_else_patched_again() {
    let code = nops_with_call(8);
    let func_va = code.get() as usize;
    // SAFETY: `code` is 192 readable, writable bytes.
    let mut hook =
        unsafe { IntraFuncCallSiteHook::install(func_va, 192, 0, None, func_va + 0x800, None) }
            .unwrap();

    // Another tool redirects the same call after us.
    let theirs = 0x0BAD_F00Di32.to_le_bytes();
    // SAFETY: Bytes 9..13 of `code` are the operand of the call; nothing else refers to them.
    unsafe {
        code.get()
            .cast::<u8>()
            .add(9)
            .copy_from_nonoverlapping(theirs.as_ptr(), 4);
    }

    // SAFETY: `code` is still live.
    let err = unsafe { hook.unhook() }.unwrap_err();
    assert_eq!(err.kind(), HookErrorKind::PatchConflict);
    assert_eq!(code.bytes()[9..13], theirs, "their patch was removed");
    // Still ours to take out later: the detour has to stay loaded until then.
    assert!(hook.is_active());

    // The other tool takes its patch out, which puts ours back. Now it comes off.
    let ours = compute_rel32(func_va + 8, func_va + 0x800)
        .unwrap()
        .to_le_bytes();
    // SAFETY: As above.
    unsafe {
        code.get()
            .cast::<u8>()
            .add(9)
            .copy_from_nonoverlapping(ours.as_ptr(), 4);
    }
    // SAFETY: `code` is still live.
    unsafe { hook.unhook() }.unwrap();
    assert!(!hook.is_active());
    assert_eq!(code.bytes()[9..13], 0i32.to_le_bytes());
}

#[allow(unsafe_code)]
#[test]
fn callsite_drop_leaves_a_site_it_no_longer_owns() {
    let code = nops_with_call(8);
    let func_va = code.get() as usize;
    // SAFETY: `code` is 192 readable, writable bytes.
    let hook =
        unsafe { IntraFuncCallSiteHook::install(func_va, 192, 0, None, func_va + 0x800, None) }
            .unwrap();
    let theirs = 0x0BAD_F00Di32.to_le_bytes();
    // SAFETY: Bytes 9..13 of `code` are the operand of the call; nothing else refers to them.
    unsafe {
        code.get()
            .cast::<u8>()
            .add(9)
            .copy_from_nonoverlapping(theirs.as_ptr(), 4);
    }
    drop(hook);
    assert_eq!(code.bytes()[9..13], theirs);
}

#[allow(unsafe_code)]
#[test]
fn callsite_hook_never_shows_a_reader_a_mixed_displacement() {
    use std::sync::atomic::AtomicBool;

    // Call at +5: the operand at +6 is not 4-byte aligned.
    let code = nops_with_call(5);
    let func_va = code.get() as usize;
    let detour_va = func_va + 0x0055_AA33;
    let ours = compute_rel32(func_va + 5, detour_va).unwrap();
    let stop = AtomicBool::new(false);

    std::thread::scope(|scope| {
        scope.spawn(|| {
            let operand = (func_va + 6) as *const i32;
            while !stop.load(Ordering::Relaxed) {
                // SAFETY: Four readable bytes inside `code`; an unaligned load inside one
                // cache line is one access, like the fetch of the instruction.
                let seen = unsafe { operand.read_unaligned() };
                assert!(seen == 0 || seen == ours, "mixed displacement {seen:#x}");
            }
        });
        for _ in 0..20_000 {
            // SAFETY: `code` is 192 readable, writable bytes for the whole scope.
            let mut hook =
                unsafe { IntraFuncCallSiteHook::install(func_va, 192, 0, None, detour_va, None) }
                    .unwrap();
            // SAFETY: `code` is still live.
            unsafe { hook.unhook() }.unwrap();
        }
        stop.store(true, Ordering::Relaxed);
    });
}

#[cfg(windows)]
#[allow(unsafe_code)]
#[test]
fn windows_virtual_protect_callsite_hook_redirects_live_rx_code() {
    use core::ffi::c_void;
    use sledgehammer_hook::windows_code_protect;
    use std::hint::black_box;
    use windows_sys::Win32::System::Memory::{
        VirtualAlloc, VirtualFree, VirtualProtect, VirtualQuery, MEMORY_BASIC_INFORMATION,
        MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE,
    };

    #[inline(never)]
    extern "C" fn callee_a(x: u64) -> u64 {
        black_box(x).wrapping_add(10)
    }

    #[inline(never)]
    extern "C" fn callee_b(x: u64) -> u64 {
        black_box(x).wrapping_add(20)
    }

    #[inline(never)]
    extern "C" fn detour_b(x: u64) -> u64 {
        black_box(x).wrapping_mul(100)
    }

    type StubFn = extern "C" fn(u64) -> u64;

    let callee_a_va = callee_a as StubFn as usize;
    let callee_b_va = callee_b as StubFn as usize;
    let detour_b_va = detour_b as StubFn as usize;

    // Allocate one executable page within ±1 GiB of the test binary's functions.
    let base = detour_b_va & !0xFFFF;
    let mut page = core::ptr::null_mut::<c_void>();
    for step in 1..16_384usize {
        let Some(hint) = base.checked_sub(step * 0x1_0000) else {
            break;
        };
        // SAFETY: Probing a free address slot for one committed 4 KiB code page.
        let allocated = unsafe {
            VirtualAlloc(
                hint as *const c_void,
                4096,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_EXECUTE_READWRITE,
            )
        };
        if !allocated.is_null() {
            page = allocated;
            break;
        }
    }
    assert!(!page.is_null(), "failed to allocate near executable page");

    // Emit x64 stub:
    //   0x00: 48 83 EC 28              sub rsp, 0x28
    //   0x04: E8 rel32(callee_a)       call callee_a    ; rcx=x -> rax=x+10  (call #0)
    //   0x09: B9 44 E8 22 11           mov ecx, 0x1122E844 (contains false 0xE8 byte)
    //   0x0E: 48 89 C1                 mov rcx, rax
    //   0x11: E8 rel32(callee_b)       call callee_b    ; rcx=x+10 -> rax=(x+10)+20 (call #1)
    //   0x16: 48 83 C4 28              add rsp, 0x28
    //   0x1A: C3                       ret
    let stub_va = page as usize;
    let rel_a = compute_rel32(stub_va + 0x04, callee_a_va).expect("callee_a in range");
    let rel_b = compute_rel32(stub_va + 0x11, callee_b_va).expect("callee_b in range");

    let mut stub = Vec::new();
    stub.extend_from_slice(&[0x48, 0x83, 0xEC, 0x28]);
    stub.push(0xE8);
    stub.extend_from_slice(&rel_a.to_le_bytes());
    stub.extend_from_slice(&[0xB9, 0x44, 0xE8, 0x22, 0x11]);
    stub.extend_from_slice(&[0x48, 0x89, 0xC1]);
    stub.push(0xE8);
    stub.extend_from_slice(&rel_b.to_le_bytes());
    stub.extend_from_slice(&[0x48, 0x83, 0xC4, 0x28, 0xC3]);

    // SAFETY: `page` is committed RWX memory of 4096 bytes.
    unsafe { core::ptr::copy_nonoverlapping(stub.as_ptr(), page.cast::<u8>(), stub.len()) };

    // Lock the stub page to PAGE_EXECUTE_READ (non-writable RX, like real `.text`).
    let mut old_prot = 0u32;
    // SAFETY: `page` is a valid committed 4096-byte page.
    let lock_ok = unsafe { VirtualProtect(page, 4096, PAGE_EXECUTE_READ, &mut old_prot) };
    assert_ne!(lock_ok, 0);

    // SAFETY: `stub_va` points to a valid x64 function matching `StubFn`.
    let call_stub: StubFn = unsafe { core::mem::transmute::<usize, StubFn>(stub_va) };
    assert_eq!(black_box(call_stub)(5), 35); // (5 + 10) + 20

    let call1_va = stub_va + 0x11;
    {
        // SAFETY: `stub_va` contains valid x64 machine code on an RX page; `windows_code_protect`
        // temporarily toggles `PAGE_EXECUTE_READWRITE` and restores `PAGE_EXECUTE_READ`.
        let hook = unsafe {
            IntraFuncCallSiteHook::install(
                stub_va,
                stub.len(),
                1,
                Some(callee_b_va),
                detour_b_va,
                Some(windows_code_protect),
            )
        }
        .expect("install live callsite hook on RX page");

        assert_eq!(hook.call_site_va(), call1_va);
        assert_eq!(hook.original_target(), callee_b_va);

        let mut mbi = MEMORY_BASIC_INFORMATION::default();
        // SAFETY: `page` is a valid allocation.
        let queried = unsafe { VirtualQuery(page, &mut mbi, core::mem::size_of_val(&mbi)) };
        assert_ne!(queried, 0);
        assert_eq!(
            mbi.Protect, PAGE_EXECUTE_READ,
            "page protection must return to PAGE_EXECUTE_READ after install"
        );

        // Call #0 still adds 10 -> 15; Call #1 now calls `detour_b` -> 15 * 100 = 1500!
        assert_eq!(black_box(call_stub)(5), 1500);
        assert!(patch_ledger()
            .active_text_patches()
            .iter()
            .any(|r| r.target_va == call1_va));
    }

    // After Drop: restored to original callee and protection remains PAGE_EXECUTE_READ.
    assert_eq!(black_box(call_stub)(5), 35);
    let mut mbi = MEMORY_BASIC_INFORMATION::default();
    // SAFETY: `page` is still allocated until `VirtualFree`.
    let queried = unsafe { VirtualQuery(page, &mut mbi, core::mem::size_of_val(&mbi)) };
    assert_ne!(queried, 0);
    assert_eq!(mbi.Protect, PAGE_EXECUTE_READ);
    assert!(!patch_ledger()
        .active_text_patches()
        .iter()
        .any(|r| r.target_va == call1_va));

    // SAFETY: All hooks dropped; releasing executable stub page.
    unsafe { VirtualFree(page, 0, MEM_RELEASE) };
}

#[cfg(windows)]
#[allow(unsafe_code)]
#[test]
fn windows_same_page_hooks_and_cross_page_straddling_protect_cleanly() {
    use core::ffi::c_void;
    use sledgehammer_hook::windows_code_protect;
    use std::hint::black_box;
    use std::sync::{Arc, Barrier};
    use std::thread;
    use windows_sys::Win32::System::Memory::{
        VirtualAlloc, VirtualFree, VirtualProtect, VirtualQuery, MEMORY_BASIC_INFORMATION,
        MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE,
    };

    #[inline(never)]
    extern "C" fn callee_a(x: u64) -> u64 {
        black_box(x).wrapping_add(11)
    }

    #[inline(never)]
    extern "C" fn callee_b(x: u64) -> u64 {
        black_box(x).wrapping_add(22)
    }

    #[inline(never)]
    extern "C" fn detour_a(x: u64) -> u64 {
        black_box(x).wrapping_add(1111)
    }

    #[inline(never)]
    extern "C" fn detour_b(x: u64) -> u64 {
        black_box(x).wrapping_add(2222)
    }

    type StubFn = extern "C" fn(u64) -> u64;

    let callee_a_va = callee_a as StubFn as usize;
    let callee_b_va = callee_b as StubFn as usize;
    let detour_a_va = detour_a as StubFn as usize;
    let detour_b_va = detour_b as StubFn as usize;

    let base_hint = detour_b_va & !0xFFFF;
    let mut region = core::ptr::null_mut::<c_void>();
    for step in 1..16_384usize {
        let Some(hint) = base_hint.checked_sub(step * 0x1_0000) else {
            break;
        };
        // SAFETY: Allocating 2 contiguous 4 KiB pages (8192 bytes) within ±1 GiB of test fns.
        let allocated = unsafe {
            VirtualAlloc(
                hint as *const c_void,
                8192,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_EXECUTE_READWRITE,
            )
        };
        if !allocated.is_null() {
            region = allocated;
            break;
        }
    }
    assert!(!region.is_null(), "failed to allocate near 2-page region");

    let page0_va = region as usize;
    let page1_va = page0_va + 0x1000;

    let emit_stub = |offset: usize, target_va: usize| {
        let stub_va = page0_va + offset;
        let rel = compute_rel32(stub_va + 4, target_va).expect("target within 2 GiB");
        let mut bytes = vec![0x48, 0x83, 0xEC, 0x28, 0xE8];
        bytes.extend_from_slice(&rel.to_le_bytes());
        bytes.extend_from_slice(&[0x48, 0x83, 0xC4, 0x28, 0xC3]);
        // SAFETY: `[stub_va, stub_va + bytes.len())` is in bounds of the 8192-byte RWX region.
        unsafe {
            core::ptr::copy_nonoverlapping(
                bytes.as_ptr(),
                (region as *mut u8).add(offset),
                bytes.len(),
            );
        }
        bytes.len()
    };

    // Stub A at +0x000, Stub B at +0x100 (both on page 0), Stub C at +0xFF8 (straddles page 0/1!).
    let stub_a_len = emit_stub(0x000, callee_a_va);
    let stub_b_len = emit_stub(0x100, callee_b_va);
    // For Stub C at +0xFF8: `E8` is at +0xFFC, `rel32` is at +0xFFD..+0x1001 (straddling boundary!).
    let stub_c_len = emit_stub(0xFF8, callee_b_va);

    let mut old_prot = 0u32;
    // SAFETY: Locking both pages to `PAGE_EXECUTE_READ` (RX).
    let lock_ok = unsafe { VirtualProtect(region, 8192, PAGE_EXECUTE_READ, &mut old_prot) };
    assert_ne!(lock_ok, 0);

    let query_prot = |addr: usize| -> u32 {
        let mut mbi = MEMORY_BASIC_INFORMATION::default();
        // SAFETY: `addr` points inside the committed 8192-byte region.
        let queried = unsafe {
            VirtualQuery(
                addr as *const c_void,
                &mut mbi,
                core::mem::size_of_val(&mbi),
            )
        };
        assert_ne!(queried, 0);
        mbi.Protect
    };

    // Verify per-page refcounting keeps `PAGE_EXECUTE_READWRITE` until all writers release.
    // SAFETY: Addresses lie within committed 2-page region.
    unsafe {
        assert!(windows_code_protect(0, 4, true).is_err());
        assert!(windows_code_protect(page0_va, 0, true).is_err());
        assert!(windows_code_protect(usize::MAX - 1, 4, true).is_err());

        windows_code_protect(page0_va + 0x05, 4, true).expect("writer 1 acquire");
        assert_eq!(query_prot(page0_va), PAGE_EXECUTE_READWRITE);
        windows_code_protect(page0_va + 0x105, 4, true).expect("writer 2 acquire");
        assert_eq!(query_prot(page0_va), PAGE_EXECUTE_READWRITE);

        windows_code_protect(page0_va + 0x05, 4, false).expect("writer 1 release");
        assert_eq!(
            query_prot(page0_va),
            PAGE_EXECUTE_READWRITE,
            "page 0 must stay RWX while writer 2 is active"
        );
        windows_code_protect(page0_va + 0x105, 4, false).expect("writer 2 release");
        assert_eq!(
            query_prot(page0_va),
            PAGE_EXECUTE_READ,
            "page 0 must return to RX once active_writers drops to 0"
        );
    }

    // Concurrent installs/unhooks on the same RX page.
    let barrier = Arc::new(Barrier::new(2));
    let b1 = Arc::clone(&barrier);
    let t1 = thread::spawn(move || {
        b1.wait();
        // SAFETY: Stub A lies on committed RX page 0.
        let mut hook = unsafe {
            IntraFuncCallSiteHook::install(
                page0_va,
                stub_a_len,
                0,
                Some(callee_a_va),
                detour_a_va,
                Some(windows_code_protect),
            )
        }
        .expect("thread 1 install");
        // SAFETY: Hook stays live until `unhook`.
        unsafe { hook.unhook() }.expect("thread 1 unhook");
    });
    let b2 = Arc::clone(&barrier);
    let t2 = thread::spawn(move || {
        b2.wait();
        // SAFETY: Stub B lies on committed RX page 0.
        let mut hook = unsafe {
            IntraFuncCallSiteHook::install(
                page0_va + 0x100,
                stub_b_len,
                0,
                Some(callee_b_va),
                detour_b_va,
                Some(windows_code_protect),
            )
        }
        .expect("thread 2 install");
        // SAFETY: Hook stays live until `unhook`.
        unsafe { hook.unhook() }.expect("thread 2 unhook");
    });
    t1.join().unwrap();
    t2.join().unwrap();
    assert_eq!(query_prot(page0_va), PAGE_EXECUTE_READ);

    // Install and execute Stub A + Stub B simultaneously on page 0.
    // SAFETY: Both stubs match `StubFn`.
    let call_a: StubFn = unsafe { core::mem::transmute::<usize, StubFn>(page0_va) };
    // SAFETY: As above.
    let call_b: StubFn = unsafe { core::mem::transmute::<usize, StubFn>(page0_va + 0x100) };
    // SAFETY: As above.
    let call_c: StubFn = unsafe { core::mem::transmute::<usize, StubFn>(page0_va + 0xFF8) };

    assert_eq!(black_box(call_a)(10), 21);
    assert_eq!(black_box(call_b)(10), 32);
    assert_eq!(black_box(call_c)(10), 32);

    {
        // SAFETY: Stub A and Stub B are valid RX functions on page 0.
        let _hook_a = unsafe {
            IntraFuncCallSiteHook::install(
                page0_va,
                stub_a_len,
                0,
                Some(callee_a_va),
                detour_a_va,
                Some(windows_code_protect),
            )
        }
        .expect("hook A");
        // SAFETY: As above.
        let _hook_b = unsafe {
            IntraFuncCallSiteHook::install(
                page0_va + 0x100,
                stub_b_len,
                0,
                Some(callee_b_va),
                detour_b_va,
                Some(windows_code_protect),
            )
        }
        .expect("hook B");
        assert_eq!(query_prot(page0_va), PAGE_EXECUTE_READ);
        assert_eq!(black_box(call_a)(10), 1121);
        assert_eq!(black_box(call_b)(10), 2232);
    }
    assert_eq!(black_box(call_a)(10), 21);
    assert_eq!(black_box(call_b)(10), 32);
    assert_eq!(query_prot(page0_va), PAGE_EXECUTE_READ);

    // The call at +0xFFC has its operand at +0xFFD..+0x1001: across a page, so across a
    // cache line too. It is refused and nothing is touched.
    {
        // SAFETY: Stub C spans page 0 and page 1, both committed `PAGE_EXECUTE_READ`.
        let err = unsafe {
            IntraFuncCallSiteHook::install(
                page0_va + 0xFF8,
                stub_c_len,
                0,
                Some(callee_b_va),
                detour_b_va,
                Some(windows_code_protect),
            )
        }
        .unwrap_err();
        assert_eq!(err.kind(), HookErrorKind::CallSiteStraddlesCacheLine);
        assert_eq!(black_box(call_c)(10), 32);
        assert_eq!(query_prot(page0_va), PAGE_EXECUTE_READ);
        assert_eq!(query_prot(page1_va), PAGE_EXECUTE_READ);
    }

    // The protection helper itself still handles a range that spans two pages.
    // SAFETY: The range lies within the committed 2-page region.
    unsafe {
        windows_code_protect(page0_va + 0xFFD, 4, true).expect("two-page acquire");
        assert_eq!(query_prot(page0_va), PAGE_EXECUTE_READWRITE);
        assert_eq!(query_prot(page1_va), PAGE_EXECUTE_READWRITE);
        windows_code_protect(page0_va + 0xFFD, 4, false).expect("two-page release");
    }
    assert_eq!(query_prot(page0_va), PAGE_EXECUTE_READ);
    assert_eq!(query_prot(page1_va), PAGE_EXECUTE_READ);

    // SAFETY: All hooks dropped; releasing the 2-page region.
    unsafe { VirtualFree(region, 0, MEM_RELEASE) };
}

#[cfg(windows)]
#[allow(unsafe_code)]
#[test]
fn windows_callsite_hook_reaches_a_far_detour_through_a_relay() {
    use core::ffi::c_void;
    use std::hint::black_box;
    use windows_sys::Win32::System::Memory::{
        VirtualAlloc, MEM_COMMIT, MEM_RESERVE, PAGE_EXECUTE_READWRITE,
    };

    #[inline(never)]
    extern "C" fn far_detour(x: u64) -> u64 {
        black_box(x).wrapping_mul(100)
    }

    type StubFn = extern "C" fn(u64) -> u64;
    let detour_va = far_detour as StubFn as usize;

    // One executable page at least 4 GiB away from the detour, so a rel32 cannot reach it.
    const GIB: usize = 0x4000_0000;
    let mut page = core::ptr::null_mut::<c_void>();
    'search: for distance in (4..64).map(|n| n * GIB) {
        for hint in [
            detour_va.checked_add(distance),
            detour_va.checked_sub(distance),
        ] {
            let Some(hint) = hint else { continue };
            // SAFETY: Probing a free address for one committed 4 KiB code page.
            let allocated = unsafe {
                VirtualAlloc(
                    (hint & !0xFFFF) as *const c_void,
                    4096,
                    MEM_COMMIT | MEM_RESERVE,
                    PAGE_EXECUTE_READWRITE,
                )
            };
            if !allocated.is_null() {
                page = allocated;
                break 'search;
            }
        }
    }
    assert!(!page.is_null(), "no free page far from the detour");
    let func_va = page as usize;
    assert_eq!(
        compute_rel32(func_va + 4, detour_va).unwrap_err().kind(),
        HookErrorKind::DisplacementOutOfRange
    );

    //   0x00: 48 83 EC 28     sub rsp, 0x28
    //   0x04: E8 rel32        call 0x40          ; the near callee
    //   0x09: 48 83 C4 28     add rsp, 0x28
    //   0x0D: C3              ret
    //   0x40: 48 8D 41 01     lea rax, [rcx + 1]
    //   0x44: C3              ret
    let mut code = [0xCCu8; 0x48];
    code[..4].copy_from_slice(&[0x48, 0x83, 0xEC, 0x28]);
    code[4] = 0xE8;
    code[5..9].copy_from_slice(&(0x40i32 - 9).to_le_bytes());
    code[9..14].copy_from_slice(&[0x48, 0x83, 0xC4, 0x28, 0xC3]);
    code[0x40..0x45].copy_from_slice(&[0x48, 0x8D, 0x41, 0x01, 0xC3]);
    // SAFETY: `page` is committed read-write-execute memory of 4096 bytes.
    unsafe { core::ptr::copy_nonoverlapping(code.as_ptr(), page.cast::<u8>(), code.len()) };

    // SAFETY: `func_va` holds the function above.
    let call: StubFn = unsafe { core::mem::transmute::<usize, StubFn>(func_va) };
    assert_eq!(black_box(call)(5), 6);

    {
        // SAFETY: The page is writable and holds valid code; nothing else runs it.
        let hook = unsafe {
            IntraFuncCallSiteHook::install(func_va, 0x0E, 0, Some(func_va + 0x40), detour_va, None)
        }
        .expect("a far detour is reached through a relay stub");
        let stub = hook
            .relay_stub_va()
            .expect("the hook goes through a relay stub");
        assert!(compute_rel32(func_va + 4, stub).is_ok());
        assert_eq!(hook.detour_va(), detour_va);
        assert_eq!(black_box(call)(5), 500);
    }
    // Dropping the hook restores the near call.
    assert_eq!(black_box(call)(5), 6);
}
