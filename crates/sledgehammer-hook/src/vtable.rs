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
use std::collections::BTreeMap;
use std::sync::Mutex;

use crate::ledger::{patch_ledger, PatchState};
use crate::{HookError, HookErrorKind, HookMechanism};

/// Maximum number of virtual method slots supported by [`InstanceShadowVtable`].
pub const MAX_SHADOW_VTABLE_SLOTS: usize = 4096;

/// Words in front of slot 0 that belong to a vtable. MSVC x64 keeps the pointer to the
/// RTTI Complete Object Locator at `vftable[-1]`; `typeid` and `dynamic_cast` reach it
/// through the object's vtable pointer, so a copy without it breaks them.
pub const VTABLE_META_SLOTS: usize = 1;

/// Shadow copies made so far, by `(original vtable, slot count, hooked slot, detour)`.
/// Every instance hooked the same way shares one copy, as long as the original vtable
/// holds the same words.
type ShadowKey = (usize, usize, usize, usize);

/// Returns the shared shadow copy of the vtable at `orig_vtable` as it is now (the
/// address of the copy's slot 0), making it on first use.
///
/// The original can change after a copy was made: another mod hooks a slot of it in
/// place ([`RdataVtableSlotGuard`]) or takes such a hook out and unloads. A copy from
/// before would skip the new hook, or still call the one that is gone, so a copy only
/// serves again while it matches.
///
/// A copy is never freed: a thread that read an object's vtable pointer just before a
/// restore may still be about to call through it. Sharing keeps the total small.
///
/// # Safety
///
/// `orig_vtable` must have [`VTABLE_META_SLOTS`] readable words in front of it and
/// `slot_count` readable words from it.
#[allow(unsafe_code)]
unsafe fn shared_shadow(
    orig_vtable: *const usize,
    slot_count: usize,
    hook_slot: usize,
    detour: usize,
) -> *const usize {
    static SHADOWS: Mutex<BTreeMap<ShadowKey, Vec<&'static [usize]>>> = Mutex::new(BTreeMap::new());
    // SAFETY: The caller guarantees the words in front of and from `orig_vtable`.
    let whole = unsafe {
        core::slice::from_raw_parts(
            orig_vtable.sub(VTABLE_META_SLOTS),
            VTABLE_META_SLOTS + slot_count,
        )
    };
    let mut wanted = whole.to_vec();
    wanted[VTABLE_META_SLOTS + hook_slot] = detour;
    let key = (orig_vtable as usize, slot_count, hook_slot, detour);
    let mut shadows = SHADOWS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let copies = shadows.entry(key).or_default();
    let copy = match copies.iter().find(|copy| ***copy == *wanted) {
        Some(copy) => copy,
        None => {
            let copy: &'static [usize] = Box::leak(wanted.into_boxed_slice());
            copies.push(copy);
            copy
        }
    };
    copy[VTABLE_META_SLOTS..].as_ptr()
}

/// Callback used by [`RdataVtableSlotGuard`] to make the slot's page writable and
/// release it again. The same shape as every other protection callback: calls come in
/// pairs, `(addr, len, true)` then `(addr, len, false)`, and the callback keeps track of
/// what to restore (see [`crate::windows_page_protect`]).
pub type SlotProtectFn = crate::page_protect::PageProtectFn;

/// Per-instance vtable hook that redirects one virtual slot on a single object
/// without modifying `.text` or shared `.rdata` vtables.
#[must_use = "dropping InstanceShadowVtable restores the original vtable pointer"]
#[derive(Debug)]
pub struct InstanceShadowVtable {
    instance_vptr_slot: *mut *const usize,
    orig_vtable: *const usize,
    shadow_vtable: *const usize,
    hook_slot: usize,
    original_fn: usize,
    active: bool,
}

// SAFETY: `InstanceShadowVtable` points at a shadow copy that is never freed and only
// touches `instance_vptr_slot` through atomic compare-exchanges.
#[allow(unsafe_code)]
unsafe impl Send for InstanceShadowVtable {}

// SAFETY: Shared references only read immutable metadata (`original_fn`,
// `shadow_vtable_ptr`); mutation (`restore` / `Drop`) requires `&mut self`.
#[allow(unsafe_code)]
unsafe impl Sync for InstanceShadowVtable {}

impl InstanceShadowVtable {
    /// Installs a shadow vtable on a single object instance's vptr slot.
    ///
    /// Copies the object's original vtable (the [`VTABLE_META_SLOTS`] words in front
    /// of it and `slot_count` entries) into a shadow shared by every instance hooked
    /// the same way while the original does not change, replaces `hook_slot` with `detour`, swaps the shadow into
    /// `instance_vptr_slot` if it still holds the vtable that was copied, and records
    /// the hook in [`patch_ledger()`].
    ///
    /// # Safety
    ///
    /// - `instance_vptr_slot` must point to a valid, aligned `*const usize` vtable
    ///   pointer field inside an object that outlives this guard (or until
    ///   [`Self::restore`] is called).
    /// - The original vtable stored at `*instance_vptr_slot` must have
    ///   [`VTABLE_META_SLOTS`] readable words in front of it, contain at least
    ///   `slot_count` readable `usize` entries, and remain valid for the process.
    /// - `slot_count` must cover every slot the game can call through this object.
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
        let original_fn = unsafe { orig_vtable.add(hook_slot).read() };
        // SAFETY: Caller guarantees the meta words in front and `slot_count` entries.
        let shadow_vtable = unsafe { shared_shadow(orig_vtable, slot_count, hook_slot, detour) };

        // Only if the object still has the vtable that was copied. A constructor or a
        // destructor running on another thread rewrites this pointer.
        if let Err(found) = vptr_atomic.compare_exchange(
            orig_vtable.cast_mut(),
            shadow_vtable.cast_mut(),
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            return Err(HookError::new(
                HookErrorKind::PatchConflict,
                format!(
                    "the object's vtable pointer changed during install (found {found:p}, expected {orig_vtable:p})"
                ),
            ));
        }

        patch_ledger().record(
            instance_vptr_slot as usize,
            HookMechanism::InstanceShadowVtable { slot: hook_slot },
            0,
            PatchState::Enabled,
        );

        Ok(Self {
            instance_vptr_slot,
            orig_vtable,
            shadow_vtable,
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

    /// Returns the address of slot 0 of the shadow vtable (shared, never freed).
    #[must_use]
    pub fn shadow_vtable_ptr(&self) -> *const usize {
        self.shadow_vtable
    }

    /// Puts the instance's original vtable pointer back if the instance still holds
    /// this hook's shadow, and marks the ledger entry as disabled. Does nothing once it
    /// has succeeded; after an error it can be called again.
    ///
    /// # Errors
    ///
    /// [`HookErrorKind::PatchConflict`] when the pointer is no longer the shadow: the
    /// object was destroyed (destructors rewrite the pointer, and the memory may hold
    /// another object by now) or another hook sits on top. Nothing is written then.
    ///
    /// # Safety
    ///
    /// `instance_vptr_slot` must still be mapped, writable memory.
    #[allow(unsafe_code)]
    pub unsafe fn restore(&mut self) -> Result<(), HookError> {
        if !self.active {
            return Ok(());
        }
        // SAFETY: Caller guarantees `instance_vptr_slot` remains valid until restore/Drop.
        let vptr_atomic =
            unsafe { AtomicPtr::from_ptr(self.instance_vptr_slot.cast::<*mut usize>()) };
        if let Err(found) = vptr_atomic.compare_exchange(
            self.shadow_vtable.cast_mut(),
            self.orig_vtable.cast_mut(),
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            // Still active: a hook stacked on top can come off first, then this one.
            return Err(HookError::new(
                HookErrorKind::PatchConflict,
                format!(
                    "the object's vtable pointer is no longer this hook's shadow (found {found:p}); it was left as found"
                ),
            ));
        }
        self.active = false;
        patch_ledger().record(
            self.instance_vptr_slot as usize,
            HookMechanism::InstanceShadowVtable {
                slot: self.hook_slot,
            },
            0,
            PatchState::Disabled,
        );
        Ok(())
    }
}

impl Drop for InstanceShadowVtable {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        // SAFETY: Guard contract guarantees the instance memory outlives `Drop` unless
        // already explicitly restored. The shadow itself is never freed.
        if let Err(err) = unsafe { self.restore() } {
            tracing::warn!(
                instance_vptr_slot = format_args!("{:p}", self.instance_vptr_slot),
                error = %err,
                "instance vtable hook was not taken out on drop"
            );
        }
    }
}

/// Atomic single-slot vtable guard for writable or `.rdata`-protected vtables.
///
/// Modifies zero `.text` bytes. Install and restore are compare-and-exchange on the
/// slot: install fails with [`HookErrorKind::PatchConflict`] if the slot does not hold
/// what was expected, and restore leaves a slot that no longer holds this guard's detour
/// alone, stays active and reports the conflict, so a hook stacked on top can come off
/// first. A restore that cannot make the page writable also stays active and reports
/// the error: the guard never forgets a hook that is still installed.
#[must_use = "dropping RdataVtableSlotGuard restores the original vtable slot"]
#[derive(Debug)]
pub struct RdataVtableSlotGuard {
    slot_ptr: *mut usize,
    slot: usize,
    original_fn: usize,
    detour: usize,
    protect_fn: Option<SlotProtectFn>,
    active: bool,
}

// SAFETY: `RdataVtableSlotGuard` only accesses `slot_ptr` with atomic operations (plus
// the caller-supplied `SlotProtectFn` when configured).
#[allow(unsafe_code)]
unsafe impl Send for RdataVtableSlotGuard {}

// SAFETY: Shared references only read immutable fields (`original_fn`, `slot_ptr`, `slot`).
#[allow(unsafe_code)]
unsafe impl Sync for RdataVtableSlotGuard {}

impl RdataVtableSlotGuard {
    /// Swaps a single writable vtable slot at `slot_ptr` to `detour`.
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
        unsafe { Self::install_checked(slot_ptr, slot, None, detour, None) }
    }

    /// Swaps a single vtable slot at `slot_ptr` to `detour`, using `protect_fn` (when
    /// `Some`) to make the page writable around the swap on install and restore.
    ///
    /// # Safety
    ///
    /// Same as [`Self::install_checked`].
    #[allow(unsafe_code)]
    pub unsafe fn install_with_protect(
        slot_ptr: *mut usize,
        slot: usize,
        detour: usize,
        protect_fn: Option<SlotProtectFn>,
    ) -> Result<Self, HookError> {
        // SAFETY: Forwarded from caller contract.
        unsafe { Self::install_checked(slot_ptr, slot, None, detour, protect_fn) }
    }

    /// Swaps the slot at `slot_ptr` from `expected` (or whatever it holds, when `None`)
    /// to `detour` with one compare-and-exchange.
    ///
    /// # Errors
    ///
    /// [`HookErrorKind::PatchConflict`] when the slot holds something other than
    /// `expected`, or changed between the read and the swap; nothing is written then.
    /// A protection error from `protect_fn` before the swap; nothing is written then
    /// either.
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
    pub unsafe fn install_checked(
        slot_ptr: *mut usize,
        slot: usize,
        expected: Option<usize>,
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

        // SAFETY: `slot_ptr` is non-null and aligned; reading it atomically is valid.
        let atomic_slot = unsafe { AtomicUsize::from_ptr(slot_ptr) };
        let current = atomic_slot.load(Ordering::Acquire);
        let original_fn = expected.unwrap_or(current);
        if current != original_fn {
            return Err(HookError::new(
                HookErrorKind::PatchConflict,
                format!(
                    "vtable slot {slot} holds {current:#x}, expected {original_fn:#x}; nothing was written"
                ),
            ));
        }

        if let Some(protect) = protect_fn {
            // SAFETY: Caller contract guarantees `protect` handles `slot_ptr`.
            unsafe { protect(slot_ptr as usize, size_of::<usize>(), true) }?;
        }
        let swapped =
            atomic_slot.compare_exchange(original_fn, detour, Ordering::AcqRel, Ordering::Acquire);
        if let Some(protect) = protect_fn {
            // SAFETY: Releasing the write access taken above.
            if let Err(err) = unsafe { protect(slot_ptr as usize, size_of::<usize>(), false) } {
                tracing::warn!(
                    slot,
                    slot_ptr = format_args!("{:#x}", slot_ptr as usize),
                    error = %err,
                    "vtable slot swapped, but its page protection could not be restored"
                );
            }
        }
        if let Err(found) = swapped {
            return Err(HookError::new(
                HookErrorKind::PatchConflict,
                format!(
                    "vtable slot {slot} changed while it was being hooked (found {found:#x}, expected {original_fn:#x})"
                ),
            ));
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
            detour,
            protect_fn,
            active: true,
        })
    }

    /// Returns the original function pointer saved from the slot so the detour can
    /// chain to the original virtual method.
    #[must_use]
    pub fn original_fn(&self) -> usize {
        self.original_fn
    }

    /// Returns the slot address this guard patches.
    #[must_use]
    pub fn slot_ptr(&self) -> *mut usize {
        self.slot_ptr
    }

    /// Returns the zero-based vtable index this guard patches.
    #[must_use]
    pub fn slot(&self) -> usize {
        self.slot
    }

    /// `true` until a restore has succeeded.
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.active
    }

    /// Puts the original pointer back if the slot still holds this guard's detour, and
    /// marks the ledger entry as disabled. Does nothing once it has succeeded; after an
    /// error the guard stays active and the call can be repeated.
    ///
    /// # Errors
    ///
    /// [`HookErrorKind::PatchConflict`] when the slot no longer holds this guard's
    /// detour (another hook took it over); nothing is written. A protection error when
    /// the page cannot be made writable; nothing is written.
    ///
    /// # Safety
    ///
    /// `slot_ptr` must still be valid, and `protect_fn` (if any) must still be able to
    /// make it writable.
    #[allow(unsafe_code)]
    pub unsafe fn restore(&mut self) -> Result<(), HookError> {
        if !self.active {
            return Ok(());
        }
        if let Some(protect) = self.protect_fn {
            // SAFETY: Caller guarantees `protect` can toggle write access on `slot_ptr`.
            unsafe { protect(self.slot_ptr as usize, size_of::<usize>(), true) }?;
        }
        // SAFETY: `slot_ptr` is valid, aligned, and writable now.
        let atomic_slot = unsafe { AtomicUsize::from_ptr(self.slot_ptr) };
        let swapped = atomic_slot.compare_exchange(
            self.detour,
            self.original_fn,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
        if let Some(protect) = self.protect_fn {
            // SAFETY: Releasing the write access taken above.
            if let Err(err) = unsafe { protect(self.slot_ptr as usize, size_of::<usize>(), false) }
            {
                tracing::warn!(
                    slot = self.slot,
                    slot_ptr = format_args!("{:#x}", self.slot_ptr as usize),
                    error = %err,
                    "vtable slot page protection could not be restored"
                );
            }
        }
        if let Err(found) = swapped {
            return Err(HookError::new(
                HookErrorKind::PatchConflict,
                format!(
                    "vtable slot {} no longer holds this hook's detour (found {found:#x}); it was left as found",
                    self.slot
                ),
            ));
        }
        self.active = false;
        patch_ledger().record(
            self.slot_ptr as usize,
            HookMechanism::RdataVtableSlot { slot: self.slot },
            0,
            PatchState::Disabled,
        );
        Ok(())
    }
}

impl Drop for RdataVtableSlotGuard {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        // SAFETY: Guard contract guarantees `slot_ptr` outlives `Drop` unless already
        // restored.
        if let Err(err) = unsafe { self.restore() } {
            tracing::warn!(
                slot = self.slot,
                slot_ptr = format_args!("{:#x}", self.slot_ptr as usize),
                error = %err,
                "vtable slot hook was not taken out on drop"
            );
        }
    }
}
