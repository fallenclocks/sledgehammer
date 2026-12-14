//! Hardening tests for Check E: ICF guardrails, lock-free patched-RVA ledger,
//! and non-`.text` vtable hook primitives.

use std::cell::UnsafeCell;
use std::hint::black_box;
use std::sync::atomic::{AtomicPtr, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;

use sledgehammer_hook::{
    guarded_create, patch_ledger, HookBackend, HookError, HookErrorKind, HookGuardPolicy,
    HookMechanism, InstanceShadowVtable, PatchLedger, PatchState, RdataVtableSlotGuard,
    MAX_LEDGER_ENTRIES, MAX_SHADOW_VTABLE_SLOTS,
};

struct RecordingBackend {
    create_calls: AtomicUsize,
}

impl RecordingBackend {
    fn new() -> Self {
        Self {
            create_calls: AtomicUsize::new(0),
        }
    }
}

impl HookBackend for RecordingBackend {
    fn create(&self, target: usize, detour: usize) -> Result<usize, HookError> {
        self.create_calls.fetch_add(1, Ordering::AcqRel);
        Ok(target ^ detour)
    }

    fn enable(&self, _target: usize) -> Result<(), HookError> {
        Ok(())
    }

    fn disable(&self, _target: usize) -> Result<(), HookError> {
        Ok(())
    }
}

#[test]
fn icf_shared_target_blocks_inline_prologue_hook() {
    let backend = RecordingBackend::new();

    let default_policy = HookGuardPolicy::default();
    assert!(!default_policy.icf_shared);
    assert!(!default_policy.allow_inline_on_icf);

    let blocked = guarded_create(
        &backend,
        0x1400_1000,
        0x7FFA_2000,
        HookGuardPolicy {
            icf_shared: true,
            allow_inline_on_icf: false,
        },
    )
    .unwrap_err();
    assert_eq!(blocked.kind(), HookErrorKind::IcfSharedTarget);
    assert_eq!(
        backend.create_calls.load(Ordering::Acquire),
        0,
        "guarded_create must fail closed before invoking backend"
    );
    let msg = blocked.to_string();
    assert!(
        msg.contains("vtable-slot") && msg.contains("call-site"),
        "error message should explain alternative mechanisms: {msg}"
    );

    let allowed = guarded_create(&backend, 0x1400_1000, 0x7FFA_2000, default_policy).unwrap();
    assert_eq!(allowed, 0x1400_1000 ^ 0x7FFA_2000);
    assert_eq!(backend.create_calls.load(Ordering::Acquire), 1);

    let overridden = guarded_create(
        &backend,
        0x1400_2000,
        0x7FFA_3000,
        HookGuardPolicy {
            icf_shared: true,
            allow_inline_on_icf: true,
        },
    )
    .unwrap();
    assert_eq!(overridden, 0x1400_2000 ^ 0x7FFA_3000);
    assert_eq!(backend.create_calls.load(Ordering::Acquire), 2);

    assert!(HookMechanism::InlinePrologue.modifies_text());
    assert!(HookMechanism::IntraFuncCallSite { call_rva: 0x1234 }.modifies_text());
    assert!(!HookMechanism::RdataVtableSlot { slot: 3 }.modifies_text());
    assert!(!HookMechanism::InstanceShadowVtable { slot: 8 }.modifies_text());
}

#[test]
fn patch_ledger_tracks_lifecycle_rvas_ring_wrap_and_crashwatch_json() {
    let ledger = PatchLedger::new();
    assert_eq!(ledger.module_base(), 0);
    assert!(ledger.snapshot().is_empty());

    // Without a module base, RVAs are None.
    ledger.record(
        0x1_4000_1000,
        HookMechanism::InlinePrologue,
        5,
        PatchState::Created,
    );
    assert_eq!(ledger.snapshot()[0].target_rva, None);

    // Register module base and check lifecycle transitions update in place.
    let base = 0x1_4000_0000usize;
    ledger.set_module_base(base);
    assert_eq!(ledger.module_base(), base);

    let snap = ledger.snapshot();
    assert_eq!(snap.len(), 1);
    assert_eq!(snap[0].target_rva, Some(0x1000));
    assert_eq!(snap[0].state, PatchState::Created);
    assert!(ledger.active_text_patches().is_empty());

    ledger.record(
        0x1_4000_1000,
        HookMechanism::InlinePrologue,
        5,
        PatchState::Enabled,
    );
    assert_eq!(ledger.snapshot().len(), 1);
    assert_eq!(ledger.snapshot()[0].state, PatchState::Enabled);
    assert_eq!(ledger.active_text_patches().len(), 1);

    ledger.record(
        0x1_4000_1000,
        HookMechanism::InlinePrologue,
        5,
        PatchState::Disabled,
    );
    assert_eq!(ledger.snapshot().len(), 1);
    assert_eq!(ledger.snapshot()[0].state, PatchState::Disabled);
    assert!(ledger.active_text_patches().is_empty());

    // Add an enabled intra-function call site, an instance shadow vtable, an rdata slot,
    // plus out-of-module VAs (below base and > 4 GiB above base).
    ledger.record(
        0x1_4000_4560,
        HookMechanism::IntraFuncCallSite { call_rva: 0x4560 },
        5,
        PatchState::Enabled,
    );
    ledger.record(
        0x2000_0800,
        HookMechanism::InstanceShadowVtable { slot: 8 },
        0,
        PatchState::Enabled,
    );
    ledger.record(
        0x1_4005_0040,
        HookMechanism::RdataVtableSlot { slot: 3 },
        0,
        PatchState::Enabled,
    );
    ledger.record(
        0x3_4000_0000,
        HookMechanism::InlinePrologue,
        5,
        PatchState::Created,
    );

    let active_text = ledger.active_text_patches();
    assert_eq!(active_text.len(), 1);
    assert_eq!(
        active_text[0].mechanism,
        HookMechanism::IntraFuncCallSite { call_rva: 0x4560 }
    );

    let full = ledger.snapshot();
    assert_eq!(full.len(), 5);
    assert!(full.windows(2).all(|w| w[0].seq < w[1].seq));
    assert_eq!(full[2].target_rva, None); // 0x2000_0800 < base
    assert_eq!(full[3].target_rva, Some(0x5_0040));
    assert_eq!(full[4].target_rva, None); // > u32::MAX above base

    let json = ledger.to_crashwatch_json();
    assert!(json.starts_with("{\"schema\":\"sledgehammer.patch-ledger/1\","));
    assert!(json.contains("\"module_base\":\"0x140000000\""));
    assert!(json.contains("\"active_text_patches\":1"));
    assert!(json.contains(
        "\"target_va\":\"0x140001000\",\"target_rva\":\"0x1000\",\"mechanism\":\"inline_prologue\",\"modifies_text\":true,\"patch_len\":5,\"state\":\"disabled\""
    ));
    assert!(json.contains("\"mechanism\":\"intra_func_call_site\",\"call_rva\":\"0x4560\""));
    assert!(json.contains(
        "\"target_va\":\"0x20000800\",\"target_rva\":null,\"mechanism\":\"instance_shadow_vtable\",\"slot\":8,\"modifies_text\":false,\"patch_len\":0,\"state\":\"enabled\""
    ));
    assert!(json.contains(
        "\"target_va\":\"0x140050040\",\"target_rva\":\"0x50040\",\"mechanism\":\"rdata_vtable_slot\",\"slot\":3,\"modifies_text\":false,\"patch_len\":0,\"state\":\"enabled\""
    ));
    assert_valid_json_structure(&json);

    // Past MAX_LEDGER_ENTRIES enabled records, the oldest are overwritten and counted.
    let wrap_ledger = PatchLedger::new();
    wrap_ledger.set_module_base(0x1000_0000);
    let extra = 44usize;
    for i in 0..MAX_LEDGER_ENTRIES + extra {
        wrap_ledger.record(
            0x1000_0000 + i * 0x10,
            HookMechanism::InlinePrologue,
            5,
            PatchState::Enabled,
        );
    }
    let wrapped = wrap_ledger.snapshot();
    let last = MAX_LEDGER_ENTRIES - 1;
    assert_eq!(wrapped.len(), MAX_LEDGER_ENTRIES);
    assert_eq!(wrapped[0].target_va, 0x1000_0000 + extra * 0x10);
    assert_eq!(
        wrapped[last].target_va,
        0x1000_0000 + (MAX_LEDGER_ENTRIES + extra - 1) * 0x10
    );
    assert!(wrapped.windows(2).all(|w| w[0].seq < w[1].seq));
    assert_eq!(wrap_ledger.lost_enabled_records(), extra as u64);
    assert!(wrap_ledger
        .to_crashwatch_json()
        .contains(&format!("\"lost_enabled_records\":{extra}")));

    // Updating a retained entry keeps the count and bumps its seq to the end.
    wrap_ledger.record(
        0x1000_0000 + 200 * 0x10,
        HookMechanism::InlinePrologue,
        5,
        PatchState::Disabled,
    );
    let updated = wrap_ledger.snapshot();
    assert_eq!(updated.len(), MAX_LEDGER_ENTRIES);
    assert_eq!(updated[last].target_va, 0x1000_0000 + 200 * 0x10);
    assert_eq!(updated[last].state, PatchState::Disabled);
    assert_eq!(wrap_ledger.lost_enabled_records(), extra as u64);
}

#[test]
fn a_full_ledger_keeps_enabled_records_and_counts_what_it_lost() {
    let ledger = PatchLedger::new();
    // Fill it: every tenth patch has been taken out again.
    for i in 0..MAX_LEDGER_ENTRIES {
        let state = if i % 10 == 0 {
            PatchState::Disabled
        } else {
            PatchState::Enabled
        };
        ledger.record(
            0x5000_0000 + i * 0x10,
            HookMechanism::InlinePrologue,
            5,
            state,
        );
    }
    let disabled = MAX_LEDGER_ENTRIES.div_ceil(10);
    // New patches take the slots of disabled ones first, oldest first.
    for j in 0..disabled {
        ledger.record(
            0x6000_0000 + j * 0x10,
            HookMechanism::InlinePrologue,
            5,
            PatchState::Enabled,
        );
    }
    assert_eq!(ledger.lost_enabled_records(), 0);
    let snap = ledger.snapshot();
    assert_eq!(snap.len(), MAX_LEDGER_ENTRIES);
    assert!(snap.iter().all(|r| r.state == PatchState::Enabled));
    for i in (0..MAX_LEDGER_ENTRIES).filter(|i| i % 10 != 0) {
        assert!(snap.iter().any(|r| r.target_va == 0x5000_0000 + i * 0x10));
    }
    // Now every record is enabled: the next one costs the oldest, and is counted.
    ledger.record(
        0x7000_0000,
        HookMechanism::InlinePrologue,
        5,
        PatchState::Enabled,
    );
    assert_eq!(ledger.lost_enabled_records(), 1);
    let snap = ledger.snapshot();
    assert!(!snap.iter().any(|r| r.target_va == 0x5000_0000 + 0x10));
    assert!(snap.iter().any(|r| r.target_va == 0x7000_0000));
}

#[allow(unsafe_code)]
#[test]
fn instance_shadow_vtable_redirects_single_instance_without_modifying_shared_vtable_or_text() {
    type ComputeFn = extern "C" fn(*mut MockObject, u64) -> u64;
    type SecondaryFn = extern "C" fn(*mut MockObject) -> u64;

    #[repr(C)]
    struct MockVtable {
        compute: ComputeFn,
        secondary: SecondaryFn,
    }

    #[repr(C)]
    struct MockObject {
        vptr: *const usize,
        bias: u64,
    }

    impl MockObject {
        unsafe fn read_vptr(obj: *mut Self) -> *const usize {
            // SAFETY: `obj` points to a live `MockObject` inside `UnsafeCell`.
            let vptr_slot = unsafe { &raw mut (*obj).vptr };
            // SAFETY: `vptr_slot` is aligned and accessed atomically across install/restore/reads.
            unsafe { AtomicPtr::from_ptr(vptr_slot.cast::<*mut usize>()) }
                .load(Ordering::Acquire)
                .cast_const()
        }

        unsafe fn call_compute(obj: *mut Self, x: u64) -> u64 {
            // SAFETY: `obj` points to a live `MockObject` whose vptr targets a 2-slot `MockVtable`.
            let vptr = unsafe { Self::read_vptr(obj) };
            // SAFETY: `vptr` points to a valid `MockVtable` with slot 0 initialized.
            let vt = unsafe { &*vptr.cast::<MockVtable>() };
            black_box(vt.compute)(obj, x)
        }

        unsafe fn call_secondary(obj: *mut Self) -> u64 {
            // SAFETY: `obj` points to a live `MockObject` whose vptr targets a 2-slot `MockVtable`.
            let vptr = unsafe { Self::read_vptr(obj) };
            // SAFETY: `vptr` points to a valid `MockVtable` with slot 1 initialized.
            let vt = unsafe { &*vptr.cast::<MockVtable>() };
            black_box(vt.secondary)(obj)
        }
    }

    extern "C" fn orig_compute(this: *mut MockObject, x: u64) -> u64 {
        // SAFETY: `this` is a valid `MockObject` inside `UnsafeCell` passed by virtual dispatch.
        unsafe { core::ptr::read(&raw const (*this).bias) }.wrapping_add(x)
    }

    extern "C" fn orig_secondary(this: *mut MockObject) -> u64 {
        // SAFETY: `this` is a valid `MockObject` inside `UnsafeCell` passed by virtual dispatch.
        unsafe { core::ptr::read(&raw const (*this).bias) }.wrapping_mul(10)
    }

    static ORIG_FN: AtomicUsize = AtomicUsize::new(0);

    extern "C" fn detour_compute(this: *mut MockObject, x: u64) -> u64 {
        let raw = ORIG_FN.load(Ordering::Acquire);
        assert_ne!(raw, 0);
        // SAFETY: `raw` is the original slot-0 `ComputeFn` captured by `InstanceShadowVtable`.
        let orig: ComputeFn = unsafe { core::mem::transmute::<usize, ComputeFn>(raw) };
        orig(this, x).wrapping_add(1000)
    }

    /// A vtable as the compiler lays it out: the RTTI locator word, then the slots.
    #[repr(C)]
    struct MockVtableBlock {
        locator: usize,
        table: MockVtable,
    }

    static SHARED_BLOCK: MockVtableBlock = MockVtableBlock {
        locator: 0x5157_7711,
        table: MockVtable {
            compute: orig_compute,
            secondary: orig_secondary,
        },
    };
    static SHARED_VTABLE: &MockVtable = &SHARED_BLOCK.table;

    let shared_ptr = (&raw const SHARED_BLOCK.table).cast::<usize>();
    // Keep mock instances inside `UnsafeCell` and interact strictly via raw pointers
    // derived from `.get()` so Stacked/Tree Borrows provenance stays valid across
    // `InstanceShadowVtable::install`, virtual calls, and `Drop`.
    let inst_a_cell = UnsafeCell::new(MockObject {
        vptr: shared_ptr,
        bias: 7,
    });
    let inst_b_cell = UnsafeCell::new(MockObject {
        vptr: shared_ptr,
        bias: 20,
    });
    let inst_a_ptr = inst_a_cell.get();
    let inst_b_ptr = inst_b_cell.get();
    // SAFETY: `inst_a_ptr` points to a live `MockObject` inside `UnsafeCell`.
    let inst_a_vptr_slot = unsafe { &raw mut (*inst_a_ptr).vptr };

    // SAFETY: `inst_a_ptr`, `inst_b_ptr`, and `SHARED_VTABLE` are valid for the test's lifetime.
    assert_eq!(unsafe { MockObject::call_compute(inst_a_ptr, 5) }, 12);
    // SAFETY: As above.
    assert_eq!(unsafe { MockObject::call_compute(inst_b_ptr, 5) }, 25);

    let inst_a_vptr_addr = inst_a_vptr_slot as usize;
    let detour_addr = detour_compute as ComputeFn as usize;

    // Validate argument guards first.
    let null_vptr_cell = UnsafeCell::new(core::ptr::null::<usize>());
    // SAFETY: Deliberate invalid inputs; rejected before dereferencing pointers.
    unsafe {
        assert!(InstanceShadowVtable::install(core::ptr::null_mut(), 2, 0, detour_addr).is_err());
        assert!(InstanceShadowVtable::install(inst_a_vptr_slot, 0, 0, detour_addr).is_err());
        assert!(InstanceShadowVtable::install(
            inst_a_vptr_slot,
            MAX_SHADOW_VTABLE_SLOTS + 1,
            0,
            detour_addr
        )
        .is_err());
        assert!(InstanceShadowVtable::install(inst_a_vptr_slot, 2, 2, detour_addr).is_err());
        assert!(InstanceShadowVtable::install(inst_a_vptr_slot, 2, 0, 0).is_err());
        assert!(InstanceShadowVtable::install(null_vptr_cell.get(), 2, 0, detour_addr).is_err());
    }

    {
        // SAFETY: `inst_a_vptr_slot` points to `SHARED_VTABLE` (2 usize slots), outlives `guard`.
        let guard = unsafe { InstanceShadowVtable::install(inst_a_vptr_slot, 2, 0, detour_addr) }
            .expect("shadow vtable install");
        ORIG_FN.store(guard.original_fn(), Ordering::Release);
        assert_eq!(guard.original_fn(), orig_compute as ComputeFn as usize);
        // SAFETY: `inst_a_ptr` points to live `MockObject` inside `UnsafeCell`.
        let inst_a_vptr = unsafe { MockObject::read_vptr(inst_a_ptr) };
        assert_eq!(inst_a_vptr, guard.shadow_vtable_ptr());
        assert_ne!(inst_a_vptr, shared_ptr);

        // Instance A goes through the detour (and chains to original_fn); instance B is untouched.
        // SAFETY: Both instances point to valid 2-slot vtables.
        unsafe {
            assert_eq!(MockObject::call_compute(inst_a_ptr, 5), 1012);
            assert_eq!(MockObject::call_secondary(inst_a_ptr), 70);
            assert_eq!(MockObject::call_compute(inst_b_ptr, 5), 25);
            assert_eq!(MockObject::call_secondary(inst_b_ptr), 200);
            assert_eq!(MockObject::read_vptr(inst_b_ptr), shared_ptr);
        }
        assert_eq!(
            SHARED_VTABLE.compute as usize,
            orig_compute as ComputeFn as usize
        );

        let entries = patch_ledger().snapshot();
        let entry = entries
            .iter()
            .find(|r| {
                r.target_va == inst_a_vptr_addr
                    && r.mechanism == HookMechanism::InstanceShadowVtable { slot: 0 }
            })
            .expect("instance shadow hook recorded in global ledger");
        assert_eq!(entry.patch_len, 0);
        assert!(!entry.mechanism.modifies_text());
        assert_eq!(entry.state, PatchState::Enabled);
        assert!(
            !patch_ledger()
                .active_text_patches()
                .iter()
                .any(|r| r.target_va == inst_a_vptr_addr),
            "shadow vtable hooks must never appear in active_text_patches"
        );
    }

    // Dropping `guard` restored instance A cleanly.
    // SAFETY: `inst_a_ptr` now points back to `SHARED_VTABLE`.
    unsafe {
        assert_eq!(MockObject::read_vptr(inst_a_ptr), shared_ptr);
        assert_eq!(MockObject::call_compute(inst_a_ptr, 5), 12);
    }

    let entries = patch_ledger().snapshot();
    let entry = entries
        .iter()
        .find(|r| {
            r.target_va == inst_a_vptr_addr
                && r.mechanism == HookMechanism::InstanceShadowVtable { slot: 0 }
        })
        .expect("restored shadow vtable entry remains in ledger");
    assert_eq!(entry.state, PatchState::Disabled);
}

#[allow(unsafe_code)]
#[test]
fn rdata_vtable_slot_guard_swaps_and_restores_atomically() {
    type Fn0 = extern "C" fn(u64) -> u64;

    extern "C" fn orig_slot(x: u64) -> u64 {
        x.wrapping_add(1)
    }

    static ORIG_SLOT_FN: AtomicUsize = AtomicUsize::new(0);

    extern "C" fn detour_slot(x: u64) -> u64 {
        let raw = ORIG_SLOT_FN.load(Ordering::Acquire);
        assert_ne!(raw, 0);
        // SAFETY: `raw` is `orig_slot` saved by `RdataVtableSlotGuard`.
        let orig: Fn0 = unsafe { core::mem::transmute::<usize, Fn0>(raw) };
        orig(x).wrapping_mul(3)
    }

    // Store the mock vtable in `UnsafeCell` and read/write slot 1 exclusively via
    // `slot_ptr` derived from `.get()` so `guard` never collides with direct array borrows.
    let table_cell = UnsafeCell::new([0x1111, orig_slot as Fn0 as usize, 0x3333]);
    // SAFETY: `table_cell.get()` points to a 3-element `[usize; 3]`; offset 1 is in bounds.
    let slot_ptr = unsafe { table_cell.get().cast::<usize>().add(1) };
    let slot_addr = slot_ptr as usize;
    let detour_addr = detour_slot as Fn0 as usize;

    static PROTECT_CALLS: AtomicUsize = AtomicUsize::new(0);

    static WRITABLE_USERS: AtomicUsize = AtomicUsize::new(0);

    unsafe fn mock_protect(
        _addr: usize,
        byte_len: usize,
        make_writable: bool,
    ) -> Result<(), HookError> {
        assert_eq!(byte_len, core::mem::size_of::<usize>());
        PROTECT_CALLS.fetch_add(1, Ordering::AcqRel);
        if make_writable {
            WRITABLE_USERS.fetch_add(1, Ordering::AcqRel);
        } else {
            assert!(
                WRITABLE_USERS.fetch_sub(1, Ordering::AcqRel) > 0,
                "release without take"
            );
        }
        Ok(())
    }

    // SAFETY: `slot_ptr` points to live writable slot 1 in `table_cell`.
    let mut guard = unsafe {
        RdataVtableSlotGuard::install_with_protect(slot_ptr, 1, detour_addr, Some(mock_protect))
    }
    .expect("rdata slot guard install");

    ORIG_SLOT_FN.store(guard.original_fn(), Ordering::Release);
    assert_eq!(guard.original_fn(), orig_slot as Fn0 as usize);
    assert_eq!(guard.slot(), 1);
    assert_eq!(guard.slot_ptr(), slot_ptr);
    // SAFETY: `slot_ptr` is valid, aligned, and only accessed atomically.
    let active_slot_fn = unsafe { AtomicUsize::from_ptr(slot_ptr) }.load(Ordering::Acquire);
    assert_eq!(active_slot_fn, detour_addr);
    assert_eq!(PROTECT_CALLS.load(Ordering::Acquire), 2);

    // SAFETY: `active_slot_fn` holds `detour_slot`.
    let dispatched = unsafe { core::mem::transmute::<usize, Fn0>(active_slot_fn) }(10);
    assert_eq!(dispatched, 33);

    let entry = patch_ledger()
        .snapshot()
        .into_iter()
        .find(|r| {
            r.target_va == slot_addr && r.mechanism == HookMechanism::RdataVtableSlot { slot: 1 }
        })
        .expect("rdata slot recorded in global ledger");
    assert_eq!(entry.patch_len, 0);
    assert!(!entry.mechanism.modifies_text());
    assert_eq!(entry.state, PatchState::Enabled);

    // Explicit restore + idempotency.
    // SAFETY: `table_cell` is still live.
    unsafe {
        guard.restore().unwrap();
        guard.restore().unwrap();
    }
    assert!(!guard.is_active());
    assert_eq!(WRITABLE_USERS.load(Ordering::Acquire), 0);
    // SAFETY: `slot_ptr` is valid, aligned, and only accessed atomically.
    let restored_after_explicit =
        unsafe { AtomicUsize::from_ptr(slot_ptr) }.load(Ordering::Acquire);
    assert_eq!(restored_after_explicit, orig_slot as Fn0 as usize);
    assert_eq!(PROTECT_CALLS.load(Ordering::Acquire), 4);

    drop(guard);
    // SAFETY: `slot_ptr` remains valid through the end of the test.
    let restored_after_drop = unsafe { AtomicUsize::from_ptr(slot_ptr) }.load(Ordering::Acquire);
    assert_eq!(restored_after_drop, orig_slot as Fn0 as usize);
    assert_eq!(PROTECT_CALLS.load(Ordering::Acquire), 4);

    let restored = patch_ledger()
        .snapshot()
        .into_iter()
        .find(|r| {
            r.target_va == slot_addr && r.mechanism == HookMechanism::RdataVtableSlot { slot: 1 }
        })
        .expect("restored rdata slot entry");
    assert_eq!(restored.state, PatchState::Disabled);
}

#[cfg(windows)]
#[allow(unsafe_code)]
#[test]
fn rdata_vtable_slot_guard_toggles_readonly_page_on_windows() {
    use windows_sys::Win32::System::Memory::{
        VirtualAlloc, VirtualFree, VirtualProtect, VirtualQuery, MEMORY_BASIC_INFORMATION,
        MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READONLY, PAGE_READWRITE,
    };

    type Fn0 = extern "C" fn(u64) -> u64;

    extern "C" fn orig(x: u64) -> u64 {
        x + 10
    }
    extern "C" fn detour(x: u64) -> u64 {
        x + 99
    }

    // SAFETY: Allocating one read/write page for a mock read-only vtable.
    let page = unsafe {
        VirtualAlloc(
            core::ptr::null(),
            4096,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        )
    };
    assert!(!page.is_null());

    let table = page.cast::<usize>();
    // SAFETY: `page` is valid for at least two `usize` values.
    unsafe {
        table.write(orig as Fn0 as usize);
        table.add(1).write(0xCAFE_BABE);
    }

    let mut old_prot = 0u32;
    // SAFETY: Locking the mock vtable page to `PAGE_READONLY` like real `.rdata`.
    let lock_ok = unsafe { VirtualProtect(page, 4096, PAGE_READONLY, &mut old_prot) };
    assert_ne!(lock_ok, 0);

    {
        // SAFETY: `table` is in a committed page; `win_protect` toggles `PAGE_READWRITE` and restores `PAGE_READONLY`.
        let guard = unsafe {
            RdataVtableSlotGuard::install_with_protect(
                table,
                0,
                detour as Fn0 as usize,
                Some(sledgehammer_hook::windows_page_protect),
            )
        }
        .expect("Windows VirtualProtect slot swap");

        // Verify page returned to PAGE_READONLY immediately after swap.
        let mut mbi = MEMORY_BASIC_INFORMATION::default();
        // SAFETY: `page` is a valid allocation and `mbi` is appropriately sized.
        let queried = unsafe { VirtualQuery(page, &mut mbi, core::mem::size_of_val(&mbi)) };
        assert_ne!(queried, 0);
        assert_eq!(mbi.Protect, PAGE_READONLY);
        // SAFETY: `table` points to a valid `Fn0` pointer.
        assert_eq!(unsafe { table.read() }, detour as Fn0 as usize);
        assert_eq!(guard.original_fn(), orig as Fn0 as usize);
    }

    // Drop restored original slot AND returned protection to PAGE_READONLY.
    let mut mbi = MEMORY_BASIC_INFORMATION::default();
    // SAFETY: `page` is still allocated until `VirtualFree` below.
    let restored_val = unsafe { table.read() };
    assert_eq!(restored_val, orig as Fn0 as usize);
    // SAFETY: `page` is still allocated until `VirtualFree` below.
    let queried = unsafe { VirtualQuery(page, &mut mbi, core::mem::size_of_val(&mbi)) };
    assert_ne!(queried, 0);
    assert_eq!(mbi.Protect, PAGE_READONLY);

    // SAFETY: All guards dropped; releasing the test page.
    unsafe {
        VirtualFree(page, 0, MEM_RELEASE);
    }
}

#[cfg(windows)]
#[test]
fn minhook_backend_records_lifecycle_in_patch_ledger() {
    use sledgehammer_hook::{platform_backend, MinHookBackend};

    type Fn1 = extern "C" fn(u64) -> u64;

    #[inline(never)]
    extern "C" fn target_fn(x: u64) -> u64 {
        black_box(x).wrapping_add(41)
    }

    #[inline(never)]
    extern "C" fn detour_fn(x: u64) -> u64 {
        black_box(x).wrapping_add(99)
    }

    let backend = MinHookBackend;
    let target = target_fn as Fn1 as usize;
    let detour = detour_fn as Fn1 as usize;

    let _trampoline = backend.create(target, detour).expect("create hook");
    let created = patch_ledger()
        .snapshot()
        .into_iter()
        .find(|r| r.target_va == target && r.mechanism == HookMechanism::InlinePrologue)
        .expect("MinHook create recorded");
    assert_eq!(created.patch_len, 5);
    assert_eq!(created.state, PatchState::Created);

    backend.enable(target).expect("enable hook");
    let enabled = patch_ledger()
        .active_text_patches()
        .into_iter()
        .find(|r| r.target_va == target && r.mechanism == HookMechanism::InlinePrologue)
        .expect("MinHook enable recorded in active_text_patches");
    assert_eq!(enabled.state, PatchState::Enabled);

    platform_backend().disable(target).expect("disable hook");
    let disabled = patch_ledger()
        .snapshot()
        .into_iter()
        .find(|r| r.target_va == target && r.mechanism == HookMechanism::InlinePrologue)
        .expect("MinHook disable recorded");
    assert_eq!(disabled.state, PatchState::Disabled);
}

#[test]
fn patch_ledger_concurrent_records_and_snapshots_do_not_tear() {
    let ledger = Arc::new(PatchLedger::new());
    ledger.set_module_base(0x1400_0000);

    let mut handles = Vec::new();
    for tid in 0..4usize {
        let l = Arc::clone(&ledger);
        handles.push(thread::spawn(move || {
            for step in 0..100usize {
                let va = 0x1400_0000 + (tid * 100 + step) * 16;
                l.record(va, HookMechanism::InlinePrologue, 5, PatchState::Created);
                l.record(va, HookMechanism::InlinePrologue, 5, PatchState::Enabled);
            }
        }));
    }
    for _ in 0..2 {
        let l = Arc::clone(&ledger);
        handles.push(thread::spawn(move || {
            for _ in 0..50 {
                let snap = l.snapshot();
                assert!(snap.len() <= MAX_LEDGER_ENTRIES);
                assert!(snap.windows(2).all(|w| w[0].seq < w[1].seq));
                let json = l.to_crashwatch_json();
                assert_valid_json_structure(&json);
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
}

#[test]
fn patch_ledger_same_key_concurrency_deduplicates_and_reflects_final_disable() {
    let ledger = Arc::new(PatchLedger::new());
    let va = 0x1_4000_BEEFusize;
    ledger.set_module_base(0x1_4000_0000);

    let mut handles = Vec::new();
    for _ in 0..8 {
        let l = Arc::clone(&ledger);
        handles.push(thread::spawn(move || {
            for _ in 0..200 {
                l.record(va, HookMechanism::InlinePrologue, 5, PatchState::Created);
                l.record(va, HookMechanism::InlinePrologue, 5, PatchState::Enabled);
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    let during = ledger.snapshot();
    assert_eq!(
        during.len(),
        1,
        "snapshot must deduplicate concurrent same-key inserts"
    );
    assert_eq!(during[0].target_va, va);
    assert_eq!(during[0].mechanism, HookMechanism::InlinePrologue);

    ledger.record(va, HookMechanism::InlinePrologue, 5, PatchState::Disabled);
    let final_snap = ledger.snapshot();
    assert_eq!(final_snap.len(), 1);
    assert_eq!(final_snap[0].state, PatchState::Disabled);
    assert!(ledger.active_text_patches().is_empty());
}

/// Minimal dependency-free JSON syntax check for `to_crashwatch_json` outputs.
fn assert_valid_json_structure(json: &str) {
    let bytes = json.as_bytes();
    let mut pos = 0usize;
    parse_value(bytes, &mut pos).expect("valid JSON value");
    skip_ws(bytes, &mut pos);
    assert_eq!(pos, bytes.len(), "trailing bytes in JSON: {}", &json[pos..]);
}

fn skip_ws(b: &[u8], pos: &mut usize) {
    while *pos < b.len() && b[*pos].is_ascii_whitespace() {
        *pos += 1;
    }
}

fn parse_value(b: &[u8], pos: &mut usize) -> Result<(), String> {
    skip_ws(b, pos);
    let &ch = b.get(*pos).ok_or("unexpected EOF")?;
    match ch {
        b'{' => parse_object(b, pos),
        b'[' => parse_array(b, pos),
        b'"' => parse_string(b, pos),
        b't' => expect_bytes(b, pos, b"true"),
        b'f' => expect_bytes(b, pos, b"false"),
        b'n' => expect_bytes(b, pos, b"null"),
        b'0'..=b'9' => parse_number(b, pos),
        other => Err(format!("unexpected byte {other:?} at {pos}")),
    }
}

fn parse_object(b: &[u8], pos: &mut usize) -> Result<(), String> {
    *pos += 1; // '{'
    skip_ws(b, pos);
    if b.get(*pos) == Some(&b'}') {
        *pos += 1;
        return Ok(());
    }
    loop {
        skip_ws(b, pos);
        parse_string(b, pos)?;
        skip_ws(b, pos);
        expect_bytes(b, pos, b":")?;
        parse_value(b, pos)?;
        skip_ws(b, pos);
        match b.get(*pos) {
            Some(b',') => *pos += 1,
            Some(b'}') => {
                *pos += 1;
                return Ok(());
            }
            _ => return Err(format!("expected ',' or '}}' at {pos}")),
        }
    }
}

fn parse_array(b: &[u8], pos: &mut usize) -> Result<(), String> {
    *pos += 1; // '['
    skip_ws(b, pos);
    if b.get(*pos) == Some(&b']') {
        *pos += 1;
        return Ok(());
    }
    loop {
        parse_value(b, pos)?;
        skip_ws(b, pos);
        match b.get(*pos) {
            Some(b',') => *pos += 1,
            Some(b']') => {
                *pos += 1;
                return Ok(());
            }
            _ => return Err(format!("expected ',' or ']' at {pos}")),
        }
    }
}

fn parse_string(b: &[u8], pos: &mut usize) -> Result<(), String> {
    expect_bytes(b, pos, b"\"")?;
    while *pos < b.len() {
        let ch = b[*pos];
        *pos += 1;
        if ch == b'\\' {
            *pos += 1;
        } else if ch == b'"' {
            return Ok(());
        }
    }
    Err("unterminated string".to_owned())
}

fn parse_number(b: &[u8], pos: &mut usize) -> Result<(), String> {
    let start = *pos;
    while *pos < b.len() && b[*pos].is_ascii_digit() {
        *pos += 1;
    }
    if *pos == start {
        Err(format!("expected number at {pos}"))
    } else {
        Ok(())
    }
}

fn expect_bytes(b: &[u8], pos: &mut usize, lit: &[u8]) -> Result<(), String> {
    if b.get(*pos..*pos + lit.len()) == Some(lit) {
        *pos += lit.len();
        Ok(())
    } else {
        Err(format!("expected {:?} at {pos}", core::str::from_utf8(lit)))
    }
}
