//! Ephemeral reversible x64 behavioral hook probes (`CaptureRcx` and `ReturnU64`).
//!
//! Each probe slot uses a 64-byte position-independent x64 stub placed in a sealed
//! `PAGE_EXECUTE_READ` code page paired with an adjacent `PAGE_READWRITE` data page
//! (`stub_va + 0x1000`):
//!
//! * Data layout at `stub_va + 0x1000`:
//!   - `+0x00`: `value_slot: AtomicU64` — captured `RCX` (`this` / first integer arg) in
//!     `CaptureRcx` mode, or the bounded return value in `ReturnU64` mode.
//!   - `+0x08`: `counter: AtomicU64` — atomic execution hit counter.
//!   - `+0x10`: `trampoline: AtomicUsize` — MinHook trampoline pointer to original code.
//!   - `+0x18`: `mode: AtomicU64` — `0` = `CaptureRcx`, `1` = `ReturnU64`.
//!
//! * Stub instructions (64 bytes, 64-byte aligned):
//!   ```text
//!   +00: cmp      qword ptr [rip + 0x1010], 0   ; mode == 0? (only touches volatile RFLAGS)
//!   +08: jne      +0x15                         ; -> +31 (ReturnU64)
//!   +10: mov      qword ptr [rip + 0x0FEF], rcx ; capture RCX (zero register/flag clobber)
//!   +17: lock inc qword ptr [rip + 0x0FEF]      ; counter += 1
//!   +25: jmp      qword ptr [rip + 0x0FF1]      ; tail-jump to trampoline
//!   +31: mov      rax, qword ptr [rip + 0x0FDA] ; load bounded return value
//!   +38: lock inc qword ptr [rip + 0x0FDA]      ; counter += 1
//!   +46: ret                                    ; return cleanly to caller
//!   +47..+64: int3 padding
//!   ```
//!
//! Pages are never freed while the process runs so an in-flight thread can never jump into
//! unmapped memory; disarming disables the detour via [`crate::HookBackend::disable`],
//! restoring the target function's original prologue bytes.

/// Size of one behavioral probe stub in bytes (64-byte aligned).
pub const PROBE_STUB_LEN: usize = 64;

/// Page size separating the sealed RX code page from the RW data page.
pub const PROBE_PAGE: usize = 0x1000;

/// Number of probe slots per two-page block (`4096 / 64 = 64`).
pub const PROBE_SLOTS_PER_BLOCK: usize = PROBE_PAGE / PROBE_STUB_LEN;

/// Mode flag stored in data slot `+0x18` for non-destructive `RCX` argument capture.
pub const PROBE_MODE_CAPTURE_RCX: u64 = 0;

/// Mode flag stored in data slot `+0x18` for bounded constant `u64` return override.
pub const PROBE_MODE_RETURN_U64: u64 = 1;

/// RIP-relative displacement at `+0` (`cmp qword ptr [rip+disp], 0`, len 8) to `mode` (`+0x1018`).
pub const MODE_CMP_DISP: i32 = (PROBE_PAGE + 0x18 - 8) as i32;
/// RIP-relative displacement at `+10` (`mov [rip+disp], rcx`, len 7) to `value_slot` (`+0x1000`).
pub const CAPTURE_VAL_DISP: i32 = (PROBE_PAGE - 17) as i32;
/// RIP-relative displacement at `+17` (`lock inc [rip+disp]`, len 8) to `counter` (`+0x1008`).
pub const CAPTURE_CNT_DISP: i32 = (PROBE_PAGE + 8 - 25) as i32;
/// RIP-relative displacement at `+25` (`jmp [rip+disp]`, len 6) to `trampoline` (`+0x1010`).
pub const CAPTURE_TRAMP_DISP: i32 = (PROBE_PAGE + 0x10 - 31) as i32;
/// RIP-relative displacement at `+31` (`mov rax, [rip+disp]`, len 7) to `value_slot` (`+0x1000`).
pub const RETURN_VAL_DISP: i32 = (PROBE_PAGE - 38) as i32;
/// RIP-relative displacement at `+38` (`lock inc [rip+disp]`, len 8) to `counter` (`+0x1008`).
pub const RETURN_CNT_DISP: i32 = (PROBE_PAGE + 8 - 46) as i32;

/// Encodes the canonical 64-byte universal x64 behavioral probe stub.
#[must_use]
pub const fn encode_probe_stub() -> [u8; PROBE_STUB_LEN] {
    let m = MODE_CMP_DISP.to_le_bytes();
    let cv = CAPTURE_VAL_DISP.to_le_bytes();
    let cc = CAPTURE_CNT_DISP.to_le_bytes();
    let ct = CAPTURE_TRAMP_DISP.to_le_bytes();
    let rv = RETURN_VAL_DISP.to_le_bytes();
    let rc = RETURN_CNT_DISP.to_le_bytes();
    let mut out = [0xCCu8; PROBE_STUB_LEN];

    // +0..+8: cmp qword ptr [rip + MODE_CMP_DISP], 0
    out[0] = 0x48;
    out[1] = 0x83;
    out[2] = 0x3D;
    out[3] = m[0];
    out[4] = m[1];
    out[5] = m[2];
    out[6] = m[3];
    out[7] = 0x00;
    // +8..+10: jne +21 (-> +31)
    out[8] = 0x75;
    out[9] = 0x15;
    // +10..+17: mov qword ptr [rip + CAPTURE_VAL_DISP], rcx
    out[10] = 0x48;
    out[11] = 0x89;
    out[12] = 0x0D;
    out[13] = cv[0];
    out[14] = cv[1];
    out[15] = cv[2];
    out[16] = cv[3];
    // +17..+25: lock inc qword ptr [rip + CAPTURE_CNT_DISP]
    out[17] = 0xF0;
    out[18] = 0x48;
    out[19] = 0xFF;
    out[20] = 0x05;
    out[21] = cc[0];
    out[22] = cc[1];
    out[23] = cc[2];
    out[24] = cc[3];
    // +25..+31: jmp qword ptr [rip + CAPTURE_TRAMP_DISP]
    out[25] = 0xFF;
    out[26] = 0x25;
    out[27] = ct[0];
    out[28] = ct[1];
    out[29] = ct[2];
    out[30] = ct[3];
    // +31..+38: mov rax, qword ptr [rip + RETURN_VAL_DISP]
    out[31] = 0x48;
    out[32] = 0x8B;
    out[33] = 0x05;
    out[34] = rv[0];
    out[35] = rv[1];
    out[36] = rv[2];
    out[37] = rv[3];
    // +38..+46: lock inc qword ptr [rip + RETURN_CNT_DISP]
    out[38] = 0xF0;
    out[39] = 0x48;
    out[40] = 0xFF;
    out[41] = 0x05;
    out[42] = rc[0];
    out[43] = rc[1];
    out[44] = rc[2];
    out[45] = rc[3];
    // +46: ret
    out[46] = 0xC3;
    out
}

/// Canonical 64-byte stub bytes written into every slot of a probe block.
pub const PROBE_STUB: [u8; PROBE_STUB_LEN] = encode_probe_stub();

/// Byte address of `value_slot` (`AtomicU64`) for a probe stub at `stub_va`.
#[must_use]
pub const fn value_slot_addr(stub_va: usize) -> usize {
    stub_va + PROBE_PAGE
}

/// Byte address of `counter` (`AtomicU64`) for a probe stub at `stub_va`.
#[must_use]
pub const fn probe_counter_addr(stub_va: usize) -> usize {
    stub_va + PROBE_PAGE + 8
}

/// Byte address of `trampoline` (`AtomicUsize`) for a probe stub at `stub_va`.
#[must_use]
pub const fn probe_trampoline_addr(stub_va: usize) -> usize {
    stub_va + PROBE_PAGE + 0x10
}

/// Byte address of `mode` (`AtomicU64`) for a probe stub at `stub_va`.
#[must_use]
pub const fn probe_mode_addr(stub_va: usize) -> usize {
    stub_va + PROBE_PAGE + 0x18
}

/// Active mode of an armed behavioral probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeKind {
    /// Non-destructive `RCX` (`this` pointer / first integer argument) capture.
    CaptureRcx,
    /// Bounded constant `u64` return-value override.
    ReturnU64(u64),
}

/// Snapshot read back from the currently armed behavioral probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProbeSnapshot {
    /// Target function virtual address.
    pub target: usize,
    /// Active probe mode.
    pub kind: ProbeKind,
    /// Number of times the target function was entered while armed.
    pub hits: u64,
    /// Latest value in `value_slot` (captured `RCX` in `CaptureRcx` mode, or override constant).
    pub value: u64,
}

#[cfg(windows)]
pub use windows_impl::ProbeBank;

#[cfg(windows)]
mod windows_impl {
    use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::collections::BTreeMap;

    use windows_sys::Win32::System::Diagnostics::Debug::FlushInstructionCache;
    use windows_sys::Win32::System::Memory::{
        VirtualAlloc, VirtualProtect, MEM_COMMIT, MEM_RESERVE, PAGE_EXECUTE_READ, PAGE_READWRITE,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    use super::{
        probe_counter_addr, probe_mode_addr, probe_trampoline_addr, value_slot_addr, ProbeKind,
        ProbeSnapshot, PROBE_MODE_CAPTURE_RCX, PROBE_MODE_RETURN_U64, PROBE_PAGE,
        PROBE_SLOTS_PER_BLOCK, PROBE_STUB, PROBE_STUB_LEN,
    };
    use crate::{entry, HookBackend, HookError, HookErrorKind, MinHookBackend};

    #[derive(Clone, Copy)]
    struct Slot {
        stub: usize,
        value: *const AtomicU64,
        counter: *const AtomicU64,
        trampoline: *const AtomicUsize,
        mode: *const AtomicU64,
    }

    // SAFETY: Each slot points into a permanently allocated VirtualAlloc RW data page
    // containing exclusively atomic fields.
    #[allow(unsafe_code)]
    unsafe impl Send for Slot {}
    // SAFETY: All pointers reference permanently allocated atomic fields.
    #[allow(unsafe_code)]
    unsafe impl Sync for Slot {}

    struct ProbeBlock {
        code_va: usize,
        next: usize,
    }

    impl ProbeBlock {
        #[allow(unsafe_code)]
        fn alloc() -> Result<Self, HookError> {
            let block_len = 2 * PROBE_PAGE;
            // SAFETY: Allocates two private RW pages; never freed while the process runs.
            let base = unsafe {
                VirtualAlloc(
                    core::ptr::null(),
                    block_len,
                    MEM_COMMIT | MEM_RESERVE,
                    PAGE_READWRITE,
                )
            };
            if base.is_null() {
                return Err(HookError::new(
                    HookErrorKind::MemoryAlloc,
                    "VirtualAlloc failed for behavioral probe block",
                ));
            }
            let code_va = base as usize;
            // SAFETY: `code_va..code_va + PROBE_PAGE` is freshly allocated writable memory.
            unsafe {
                let page = core::slice::from_raw_parts_mut(base.cast::<u8>(), PROBE_PAGE);
                for chunk in page.as_chunks_mut::<PROBE_STUB_LEN>().0 {
                    chunk.copy_from_slice(&PROBE_STUB);
                }
                let mut old = 0u32;
                if VirtualProtect(base, PROBE_PAGE, PAGE_EXECUTE_READ, &mut old) == 0 {
                    return Err(HookError::new(
                        HookErrorKind::MemoryProtect,
                        "VirtualProtect failed sealing behavioral probe code page as RX",
                    ));
                }
                FlushInstructionCache(GetCurrentProcess(), base, PROBE_PAGE);
            }
            Ok(Self { code_va, next: 0 })
        }

        fn take_slot(&mut self) -> Option<Slot> {
            if self.next >= PROBE_SLOTS_PER_BLOCK {
                return None;
            }
            let stub_va = self.code_va + self.next * PROBE_STUB_LEN;
            self.next += 1;
            Some(Slot {
                stub: stub_va,
                value: value_slot_addr(stub_va) as *const AtomicU64,
                counter: probe_counter_addr(stub_va) as *const AtomicU64,
                trampoline: probe_trampoline_addr(stub_va) as *const AtomicUsize,
                mode: probe_mode_addr(stub_va) as *const AtomicU64,
            })
        }
    }

    /// Manages one ephemeral reversible behavioral hook probe at a time in the current
    /// Windows x64 process.
    ///
    /// Automatically disarms on [`Self::disarm`] and on [`Drop`], restoring original
    /// prologue bytes while keeping stub and trampoline pages valid for in-flight threads.
    pub struct ProbeBank {
        backend: Box<dyn HookBackend>,
        blocks: Vec<ProbeBlock>,
        slots: BTreeMap<usize, Slot>,
        active: Option<(usize, ProbeKind)>,
    }

    impl Default for ProbeBank {
        fn default() -> Self {
            Self::new()
        }
    }

    impl ProbeBank {
        /// Creates a new empty behavioral probe bank backed by [`MinHookBackend`].
        #[must_use]
        pub fn new() -> Self {
            Self::with_backend(Box::new(MinHookBackend))
        }

        /// Creates an empty bank on `backend`, which must end in [`MinHookBackend`]: the
        /// jump at a function's entry belongs to the process, not to one bank. For tests
        /// that make a step fail.
        #[must_use]
        pub fn with_backend(backend: Box<dyn HookBackend>) -> Self {
            Self {
                backend,
                blocks: Vec::new(),
                slots: BTreeMap::new(),
                active: None,
            }
        }

        /// Returns `true` when a behavioral probe is currently armed.
        #[must_use]
        pub const fn is_armed(&self) -> bool {
            self.active.is_some()
        }

        fn alloc_slot(&mut self) -> Result<Slot, HookError> {
            if let Some(slot) = self.blocks.last_mut().and_then(ProbeBlock::take_slot) {
                return Ok(slot);
            }
            let mut block = ProbeBlock::alloc()?;
            let slot = block
                .take_slot()
                .ok_or_else(|| HookError::new(HookErrorKind::MemoryAlloc, "empty probe block"))?;
            self.blocks.push(block);
            Ok(slot)
        }

        #[allow(unsafe_code)]
        fn arm_inner(&mut self, target: usize, kind: ProbeKind) -> Result<(), HookError> {
            self.disarm()?;
            if target == 0 {
                return Err(HookError::new(
                    HookErrorKind::Other,
                    "behavioral probe target cannot be null",
                ));
            }
            let slot = if let Some(&existing) = self.slots.get(&target) {
                existing
            } else {
                let slot = self.alloc_slot()?;
                self.slots.insert(target, slot);
                slot
            };

            let (mode_val, init_val) = match kind {
                ProbeKind::CaptureRcx => (PROBE_MODE_CAPTURE_RCX, 0),
                ProbeKind::ReturnU64(v) => (PROBE_MODE_RETURN_U64, v),
            };
            // SAFETY: All atomic pointers point to permanently allocated RW slots and are
            // configured before the detour is enabled.
            unsafe {
                (*slot.value).store(init_val, Ordering::Release);
                (*slot.counter).store(0, Ordering::Release);
                (*slot.mode).store(mode_val, Ordering::Release);
            }
            entry::arm(&*self.backend, target, slot.stub, |trampoline| {
                // SAFETY: `slot.trampoline` points to a permanently allocated RW atomic.
                unsafe { (*slot.trampoline).store(trampoline, Ordering::Release) };
            })?;
            self.active = Some((target, kind));
            Ok(())
        }

        /// Arms a non-destructive `RCX` (`this` pointer / first integer argument) capture
        /// probe on `target`.
        ///
        /// # Errors
        /// Returns [`HookError`] if `target` is null or MinHook fails to create/enable the detour.
        pub fn arm_capture_rcx(&mut self, target: usize) -> Result<(), HookError> {
            self.arm_inner(target, ProbeKind::CaptureRcx)
        }

        /// Arms a reversible constant `u64` return-value override probe on `target`.
        ///
        /// # Errors
        /// Returns [`HookError`] if `target` is null or MinHook fails to create/enable the detour.
        pub fn arm_return_u64(&mut self, target: usize, value: u64) -> Result<(), HookError> {
            self.arm_inner(target, ProbeKind::ReturnU64(value))
        }

        /// Reads the hit count and captured/override value of the currently armed probe.
        #[must_use]
        #[allow(unsafe_code)]
        pub fn read(&self) -> Option<ProbeSnapshot> {
            let (target, kind) = self.active?;
            let slot = self.slots.get(&target)?;
            // SAFETY: Pointers reference permanently allocated RW atomics.
            let (hits, value) = unsafe {
                (
                    (*slot.counter).load(Ordering::Acquire),
                    (*slot.value).load(Ordering::Acquire),
                )
            };
            Some(ProbeSnapshot {
                target,
                kind,
                hits,
                value,
            })
        }

        /// Disarms the active behavioral probe, restoring original target prologue bytes.
        /// Returns `Ok(true)` if an active probe was disarmed, `Ok(false)` if none was armed.
        ///
        /// # Errors
        /// Returns [`HookError`] if the jump could not be taken out. The probe then stays
        /// armed, for [`Self::is_armed`] and another try, but the function already runs
        /// its original code, without a return override.
        pub fn disarm(&mut self) -> Result<bool, HookError> {
            let Some((target, _)) = self.active else {
                return Ok(false);
            };
            entry::disarm(&*self.backend, target)?;
            self.active = None;
            Ok(true)
        }
    }

    impl Drop for ProbeBank {
        fn drop(&mut self) {
            let _ = self.disarm();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_stub_displacements_resolve_to_data_page_fields() {
        let base = 0x1000_0000usize;
        assert_eq!(base + 8 + MODE_CMP_DISP as usize, probe_mode_addr(base));
        assert_eq!(base + 17 + CAPTURE_VAL_DISP as usize, value_slot_addr(base));
        assert_eq!(
            base + 25 + CAPTURE_CNT_DISP as usize,
            probe_counter_addr(base)
        );
        assert_eq!(
            base + 31 + CAPTURE_TRAMP_DISP as usize,
            probe_trampoline_addr(base)
        );
        assert_eq!(base + 38 + RETURN_VAL_DISP as usize, value_slot_addr(base));
        assert_eq!(
            base + 46 + RETURN_CNT_DISP as usize,
            probe_counter_addr(base)
        );
        assert_eq!(PROBE_STUB[46], 0xC3);
    }

    #[cfg(windows)]
    #[test]
    fn probe_bank_captures_rcx_and_reversibly_overrides_return_value() {
        #[inline(never)]
        extern "C" fn target_fn(this_ptr: usize, add: u64) -> u64 {
            // Large enough prologue for MinHook 5-byte rel32 jump relocation.
            let mixed = core::hint::black_box(this_ptr as u64)
                .wrapping_mul(3)
                .wrapping_add(add)
                .wrapping_add(17);
            core::hint::black_box(mixed)
        }

        let target = target_fn as *const () as usize;
        let sentinel_this = 0x0000_1234_5678_9ABCu64 as usize;
        let expected_orig = target_fn(sentinel_this, 5);

        let mut bank = ProbeBank::new();

        // 1. CaptureRcx: observes exact `this_ptr` without modifying return value.
        bank.arm_capture_rcx(target).unwrap();
        assert!(bank.is_armed());
        assert_eq!(target_fn(sentinel_this, 5), expected_orig);
        assert_eq!(
            target_fn(sentinel_this + 0x10, 5),
            target_fn(sentinel_this + 0x10, 5)
        );
        let snap = bank.read().unwrap();
        assert_eq!(snap.kind, ProbeKind::CaptureRcx);
        assert_eq!(snap.hits, 3);
        assert_eq!(snap.value, (sentinel_this + 0x10) as u64);
        assert!(bank.disarm().unwrap());
        assert!(!bank.is_armed());

        // 2. ReturnU64 on the SAME target: overrides return value, then restores on disarm.
        bank.arm_return_u64(target, 9999).unwrap();
        assert_eq!(target_fn(sentinel_this, 5), 9999);
        assert_eq!(target_fn(0, 0), 9999);
        let snap = bank.read().unwrap();
        assert_eq!(snap.kind, ProbeKind::ReturnU64(9999));
        assert_eq!(snap.hits, 2);
        assert_eq!(snap.value, 9999);

        assert!(bank.disarm().unwrap());
        assert!(!bank.is_armed());
        assert_eq!(target_fn(sentinel_this, 5), expected_orig);
    }
}
