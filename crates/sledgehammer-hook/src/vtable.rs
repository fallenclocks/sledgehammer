//! Non-`.text` vtable hook primitives.
//!
//! Provides two hook guards that redirect virtual dispatch without patching any
//! executable `.text` bytes:
//! - [`InstanceShadowVtable`]: clones an object's vtable to the heap and swaps
//!   only that instance's vtable pointer (`0` `.text` bytes modified, `0` `.rdata`
//!   bytes modified).
//! - [`RdataVtableSlotGuard`]: atomically swaps a single slot inside an existing
//!   vtable (with an optional page-protection callback for read-only `.rdata`
//!   tables; `0` `.text` bytes modified).

use core::mem::size_of;
use core::sync::atomic::{AtomicPtr, AtomicUsize, Ordering};

use crate::ledger::{patch_ledger, PatchState};
use crate::{HookError, HookErrorKind, HookMechanism};

/// Maximum number of virtual method slots supported by [`InstanceShadowVtable`].
pub const MAX_SHADOW_VTABLE_SLOTS: usize = 4096;

/// Callback used by [`RdataVtableSlotGuard::install_with_protect`] to toggle write
/// access around a vtable slot before and after an atomic pointer swap.
///
/// Arguments are `(slot_ptr, byte_len, make_writable, previous_protection)`:
/// - When `make_writable` is `true`, `[slot_ptr, slot_ptr + byte_len)` must be
///   made writable and the returned `u32` is an opaque prior-protection token
///   (for example Win32 `flOldProtect` from `VirtualProtect`).
/// - When `make_writable` is `false`, `previous_protection` should be restored.
pub type SlotProtectFn = unsafe fn(
    slot_ptr: *mut usize,
    byte_len: usize,
    make_writable: bool,
    previous_protection: u32,
) -> Result<u32, HookError>;

/// Per-instance vtable hook that redirects one virtual slot on a single object
/// without modifying `.text` or shared `.rdata` vtables.
#[must_use = "dropping InstanceShadowVtable restores the original vtable pointer"]
#[derive(Debug)]
pub struct InstanceShadowVtable {
    instance_vptr_slot: *mut *const usize,
    orig_vtable: *const usize,
    shadow_raw: *mut [usize],
    hook_slot: usize,
    original_fn: usize,
    active: bool,
}

// SAFETY: `InstanceShadowVtable` owns the heap-allocated `shadow_raw` slice and
// only touches `instance_vptr_slot` through atomic pointer stores during `restore`.
#[allow(unsafe_code)]
unsafe impl Send for InstanceShadowVtable {}

// SAFETY: Shared references only read immutable metadata (`original_fn`,
// `shadow_vtable_ptr`); mutation (`restore` / `Drop`) requires `&mut self`.
#[allow(unsafe_code)]
unsafe impl Sync for InstanceShadowVtable {}

impl InstanceShadowVtable {
    /// Installs a shadow vtable on a single object instance's vptr slot.
    ///
    /// Copies `slot_count` entries from the object's original vtable into a heap
    /// shadow buffer, replaces `hook_slot` with `detour`, atomically stores the
    /// shadow vtable pointer into `instance_vptr_slot`, and records the hook in
    /// [`patch_ledger()`].
    ///
    /// # Safety
    ///
    /// - `instance_vptr_slot` must point to a valid, aligned `*const usize` vtable
    ///   pointer field inside an object that outlives this guard (or until
    ///   [`Self::restore`] is called).
    /// - The original vtable stored at `*instance_vptr_slot` must contain at least
    ///   `slot_count` readable `usize` entries and remain valid until restore.
    /// - Concurrent accesses to `instance_vptr_slot` must tolerate an atomic
    ///   pointer swap (`Release`/`Acquire`).
    /// - `detour` must be a valid function pointer with the exact ABI and signature
    ///   of vtable slot `hook_slot`.
    #[allow(unsafe_code)]
    pub unsafe fn install(
        instance_vptr_slot: *mut *const usize,
        slot_count: usize,
        hook_slot: usize,
        detour: usize,
    ) -> Result<Self, HookError> {
        if instance_vptr_slot.is_null() {
            return Err(HookError::new(
                HookErrorKind::Other,
                "instance_vptr_slot must not be null",
            ));
        }
        if !instance_vptr_slot.is_aligned() {
            return Err(HookError::new(
                HookErrorKind::Other,
                "instance_vptr_slot is not pointer-aligned",
            ));
        }
        if slot_count == 0 || slot_count > MAX_SHADOW_VTABLE_SLOTS {
            return Err(HookError::new(
                HookErrorKind::Other,
                format!("slot_count {slot_count} must be in 1..={MAX_SHADOW_VTABLE_SLOTS}"),
            ));
        }
        if hook_slot >= slot_count {
            return Err(HookError::new(
                HookErrorKind::Other,
                format!("hook_slot {hook_slot} out of bounds for slot_count {slot_count}"),
            ));
        }
        if detour == 0 {
            return Err(HookError::new(
                HookErrorKind::Other,
                "detour address must not be zero",
            ));
        }

        // SAFETY: Caller guarantees `instance_vptr_slot` is valid, aligned, and
        // holds a pointer-sized vtable pointer.
        let vptr_atomic = unsafe { AtomicPtr::from_ptr(instance_vptr_slot.cast::<*mut usize>()) };
        let orig_vtable = vptr_atomic.load(Ordering::Acquire).cast_const();
        if orig_vtable.is_null() {
            return Err(HookError::new(
                HookErrorKind::Other,
                "original vtable pointer is null",
            ));
        }
        if !orig_vtable.is_aligned() {
            return Err(HookError::new(
                HookErrorKind::Other,
                "original vtable pointer is misaligned",
            ));
        }

        // SAFETY: Caller guarantees `orig_vtable` points to at least `slot_count`
        // readable `usize` entries.
        let orig_slice = unsafe { core::slice::from_raw_parts(orig_vtable, slot_count) };
        let mut shadow_box = orig_slice.to_vec().into_boxed_slice();
        let original_fn = shadow_box[hook_slot];
        shadow_box[hook_slot] = detour;

        let shadow_raw: *mut [usize] = Box::into_raw(shadow_box);
        let shadow_ptr = shadow_raw as *mut usize;
        vptr_atomic.store(shadow_ptr, Ordering::Release);

        patch_ledger().record(
            instance_vptr_slot as usize,
            HookMechanism::InstanceShadowVtable { slot: hook_slot },
            0,
            PatchState::Enabled,
        );

        Ok(Self {
            instance_vptr_slot,
            orig_vtable,
            shadow_raw,
            hook_slot,
            original_fn,
            active: true,
        })
    }

    /// Returns the original function pointer saved from `hook_slot` so the detour
    /// can chain to the original virtual method.
    #[must_use]
    pub fn original_fn(&self) -> usize {
        self.original_fn
    }

    /// Returns the address of the heap-allocated shadow vtable.
    #[must_use]
    pub fn shadow_vtable_ptr(&self) -> *const usize {
        self.shadow_raw as *const usize
    }

    /// Restores the instance's original vtable pointer and marks the ledger entry
    /// as disabled. Idempotent.
    ///
    /// # Safety
    ///
    /// `instance_vptr_slot` must still point to a live, writable vptr field when
    /// this guard is active.
    #[allow(unsafe_code)]
    pub unsafe fn restore(&mut self) {
        if !self.active {
            return;
        }
        // SAFETY: Caller guarantees `instance_vptr_slot` remains valid until restore/Drop.
        let vptr_atomic =
            unsafe { AtomicPtr::from_ptr(self.instance_vptr_slot.cast::<*mut usize>()) };
        vptr_atomic.store(self.orig_vtable.cast_mut(), Ordering::Release);
        patch_ledger().record(
            self.instance_vptr_slot as usize,
            HookMechanism::InstanceShadowVtable {
                slot: self.hook_slot,
            },
            0,
            PatchState::Disabled,
        );
        self.active = false;
    }
}

impl Drop for InstanceShadowVtable {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        // SAFETY: Guard contract guarantees the instance outlives `Drop` unless
        // already explicitly restored.
        unsafe {
            self.restore();
            drop(Box::from_raw(self.shadow_raw));
        }
    }
}

/// Atomic single-slot vtable guard for writable or `.rdata`-protected vtables.
///
/// Modifies zero `.text` bytes and restores the original slot pointer on
/// [`Self::restore`] or [`Drop`].
#[must_use = "dropping RdataVtableSlotGuard restores the original vtable slot"]
#[derive(Debug)]
pub struct RdataVtableSlotGuard {
    slot_ptr: *mut usize,
    slot: usize,
    original_fn: usize,
    protect_fn: Option<SlotProtectFn>,
    active: bool,
}

// SAFETY: `RdataVtableSlotGuard` only accesses `slot_ptr` via atomic swaps (plus the
// caller-supplied `SlotProtectFn` when configured).
#[allow(unsafe_code)]
unsafe impl Send for RdataVtableSlotGuard {}

// SAFETY: Shared references only read immutable fields (`original_fn`, `slot_ptr`, `slot`).
#[allow(unsafe_code)]
unsafe impl Sync for RdataVtableSlotGuard {}

impl RdataVtableSlotGuard {
    /// Atomically swaps a single writable vtable slot at `slot_ptr` to `detour`.
    ///
    /// Use [`Self::install_with_protect`] when the vtable resides in read-only
    /// `.rdata` memory that must be toggled writable before swapping.
    ///
    /// # Safety
    ///
    /// - `slot_ptr` must be non-null, pointer-aligned, writable, and valid until
    ///   [`Self::restore`] or [`Drop`].
    /// - `slot` must be the zero-based vtable index corresponding to `slot_ptr`.
    /// - `detour` must be a valid function pointer compatible with slot `slot`.
    #[allow(unsafe_code)]
    pub unsafe fn install(
        slot_ptr: *mut usize,
        slot: usize,
        detour: usize,
    ) -> Result<Self, HookError> {
        // SAFETY: Forwarded from caller contract with no page-protection callback.
        unsafe { Self::install_with_protect(slot_ptr, slot, detour, None) }
    }

    /// Atomically swaps a single vtable slot at `slot_ptr` to `detour`, using
    /// `protect_fn` (when `Some`) to toggle page write access before and after
    /// the swap on both install and restore.
    ///
    /// # Safety
    ///
    /// - `slot_ptr` must be non-null, pointer-aligned, and valid until
    ///   [`Self::restore`] or [`Drop`].
    /// - If `protect_fn` is `None`, `slot_ptr` must already reside in writable
    ///   memory; otherwise `protect_fn` must make `[slot_ptr, slot_ptr + size_of::<usize>())`
    ///   writable when invoked with `make_writable = true`.
    /// - `detour` must be a valid function pointer compatible with slot `slot`.
    #[allow(unsafe_code)]
    pub unsafe fn install_with_protect(
        slot_ptr: *mut usize,
        slot: usize,
        detour: usize,
        protect_fn: Option<SlotProtectFn>,
    ) -> Result<Self, HookError> {
        if slot_ptr.is_null() {
            return Err(HookError::new(
                HookErrorKind::Other,
                "vtable slot_ptr must not be null",
            ));
        }
        if !slot_ptr.is_aligned() {
            return Err(HookError::new(
                HookErrorKind::Other,
                "vtable slot_ptr is not pointer-aligned",
            ));
        }
        if detour == 0 {
            return Err(HookError::new(
                HookErrorKind::Other,
                "detour address must not be zero",
            ));
        }

        let prev_prot = if let Some(protect) = protect_fn {
            // SAFETY: Caller contract guarantees `protect` handles `slot_ptr`.
            Some((protect, unsafe {
                protect(slot_ptr, size_of::<usize>(), true, 0)
            }?))
        } else {
            None
        };

        // SAFETY: `slot_ptr` is non-null, aligned, and now writable.
        let atomic_slot = unsafe { AtomicUsize::from_ptr(slot_ptr) };
        let original_fn = atomic_slot.swap(detour, Ordering::AcqRel);

        if let Some((protect, old_prot)) = prev_prot {
            // SAFETY: Restoring prior page protection on `slot_ptr`.
            if let Err(err) = unsafe { protect(slot_ptr, size_of::<usize>(), false, old_prot) } {
                atomic_slot.swap(original_fn, Ordering::AcqRel);
                return Err(err);
            }
        }

        patch_ledger().record(
            slot_ptr as usize,
            HookMechanism::RdataVtableSlot { slot },
            0,
            PatchState::Enabled,
        );

        Ok(Self {
            slot_ptr,
            slot,
            original_fn,
            protect_fn,
            active: true,
        })
    }

    /// Returns the original function pointer read from the vtable slot.
    #[must_use]
    pub fn original_fn(&self) -> usize {
        self.original_fn
    }

    /// Returns the address of the patched vtable slot.
    #[must_use]
    pub fn slot_ptr(&self) -> *mut usize {
        self.slot_ptr
    }

    /// Returns the zero-based vtable slot index.
    #[must_use]
    pub fn slot(&self) -> usize {
        self.slot
    }

    /// Atomically restores the original slot pointer and records `Disabled` in
    /// [`patch_ledger()`]. Idempotent.
    ///
    /// # Safety
    ///
    /// `slot_ptr` must still point to valid vtable memory (and be writable or
    /// handled by `protect_fn`).
    #[allow(unsafe_code)]
    pub unsafe fn restore(&mut self) {
        if !self.active {
            return;
        }

        let prev_prot = if let Some(protect) = self.protect_fn {
            // SAFETY: Caller guarantees `protect` can toggle write access on `slot_ptr`.
            match unsafe { protect(self.slot_ptr, size_of::<usize>(), true, 0) } {
                Ok(old_prot) => Some((protect, old_prot)),
                Err(err) => {
                    tracing::warn!(
                        slot = self.slot,
                        slot_ptr = format_args!("{:#x}", self.slot_ptr as usize),
                        error = %err,
                        "failed to make vtable slot writable while restoring"
                    );
                    return;
                }
            }
        } else {
            None
        };

        // SAFETY: `slot_ptr` is valid, aligned, and writable.
        let atomic_slot = unsafe { AtomicUsize::from_ptr(self.slot_ptr) };
        atomic_slot.swap(self.original_fn, Ordering::AcqRel);

        if let Some((protect, old_prot)) = prev_prot {
            // SAFETY: Restoring prior page protection on `slot_ptr`.
            if let Err(err) = unsafe { protect(self.slot_ptr, size_of::<usize>(), false, old_prot) }
            {
                tracing::warn!(
                    slot = self.slot,
                    slot_ptr = format_args!("{:#x}", self.slot_ptr as usize),
                    error = %err,
                    "failed to restore vtable slot protection after restore"
                );
            }
        }

        patch_ledger().record(
            self.slot_ptr as usize,
            HookMechanism::RdataVtableSlot { slot: self.slot },
            0,
            PatchState::Disabled,
        );
        self.active = false;
    }
}

impl Drop for RdataVtableSlotGuard {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        // SAFETY: Guard contract guarantees `slot_ptr` outlives `Drop` unless
        // already explicitly restored.
        unsafe {
            self.restore();
        }
    }
}
