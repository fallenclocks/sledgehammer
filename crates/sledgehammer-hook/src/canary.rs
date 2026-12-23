//! Passive execution canary probes on x64 functions.
//!
//! A canary probe verifies in a live game that a candidate function actually runs when
//! expected—without modifying any game data, knowing the function's calling convention, or
//! touching any parameter registers.
//!
//! Each canary slot uses a 16-byte position-independent x64 stub placed in a sealed
//! `PAGE_EXECUTE_READ` code page paired with an adjacent `PAGE_READWRITE` data page:
//!
//! ```text
//! lock inc qword ptr [rip + 0x0FF8]  ; atomically increments 64-bit counter in data page
//! jmp      qword ptr [rip + 0x0FFA]  ; tail-jumps to MinHook trampoline (zero stack move)
//! int3; int3                         ; 2 bytes padding (16-byte aligned)
//! ```
//!
//! Because `lock inc` only modifies `RFLAGS` (caller-saved / volatile on x64 function
//! entry) and `jmp [rip+disp]` never moves `RSP`, all integer/vector argument registers
//! (`RCX`, `RDX`, `R8`, `R9`, `XMM0`–`XMM5`), `RAX`, and stack arguments are preserved
//! untouched across arbitrary ABIs.
//!
//! Pages are never freed while the process runs so an in-flight thread can never jump into
//! unmapped memory; disarming disables the detour via [`crate::HookBackend::disable`],
//! restoring the target function's original prologue bytes.

/// Maximum number of canaries that may be armed simultaneously.
pub const MAX_CANARIES: usize = 4;

/// Size of one passive canary stub in bytes.
pub const CANARY_STUB_LEN: usize = 16;

/// Page size separating the sealed code page from the counter/trampoline data page.
pub const CANARY_PAGE: usize = 0x1000;

/// Number of canary slots per two-page block (`4096 / 16 = 256`).
pub const CANARY_SLOTS_PER_BLOCK: usize = CANARY_PAGE / CANARY_STUB_LEN;

/// RIP-relative displacement from end of `lock inc qword ptr [rip+disp]` (offset +8)
/// to the slot's 8-byte hit counter at `stub + CANARY_PAGE`.
pub const COUNTER_DISP: i32 = (CANARY_PAGE - 8) as i32;

/// RIP-relative displacement from end of `jmp qword ptr [rip+disp]` (offset +14)
/// to the slot's 8-byte trampoline pointer at `stub + CANARY_PAGE + 8`.
pub const TRAMPOLINE_DISP: i32 = (CANARY_PAGE + 8 - 14) as i32;

/// Encodes one 16-byte x64 passive canary stub:
/// `lock inc qword ptr [rip + counter_disp]; jmp qword ptr [rip + tramp_disp]; int3; int3`.
#[must_use]
pub const fn encode_canary_stub(counter_disp: i32, tramp_disp: i32) -> [u8; CANARY_STUB_LEN] {
    let c = counter_disp.to_le_bytes();
    let t = tramp_disp.to_le_bytes();
    [
        0xF0, 0x48, 0xFF, 0x05, c[0], c[1], c[2],
        c[3], // lock inc qword ptr [rip + counter_disp]
        0xFF, 0x25, t[0], t[1], t[2], t[3], // jmp qword ptr [rip + tramp_disp]
        0xCC, 0xCC, // int3; int3 padding
    ]
}

/// Canonical stub bytes for every slot in a two-page canary block.
pub const CANARY_STUB: [u8; CANARY_STUB_LEN] = encode_canary_stub(COUNTER_DISP, TRAMPOLINE_DISP);

/// Byte address of the 64-bit hit counter referenced by a stub at `stub_va`.
#[must_use]
pub const fn counter_addr(stub_va: usize) -> usize {
    stub_va + 8 + COUNTER_DISP as usize
}

/// Byte address of the 64-bit trampoline pointer referenced by a stub at `stub_va`.
#[must_use]
pub const fn trampoline_addr(stub_va: usize) -> usize {
    stub_va + 14 + TRAMPOLINE_DISP as usize
}

#[cfg(windows)]
pub use windows_impl::CanaryBank;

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
        counter_addr, trampoline_addr, CANARY_PAGE, CANARY_SLOTS_PER_BLOCK, CANARY_STUB,
        CANARY_STUB_LEN, MAX_CANARIES,
    };
    use crate::{entry, HookBackend, HookError, HookErrorKind, MinHookBackend};

    #[derive(Clone, Copy)]
    struct Slot {
        stub: usize,
        counter: *const AtomicU64,
        trampoline: *const AtomicUsize,
    }

    // SAFETY: Each slot points into a permanently allocated VirtualAlloc data page
    // holding atomic 64-bit counter and trampoline pointer fields.
    #[allow(unsafe_code)]
    unsafe impl Send for Slot {}
    // SAFETY: Counter and trampoline pointers refer to permanently allocated atomics.
    #[allow(unsafe_code)]
    unsafe impl Sync for Slot {}

    struct CanaryBlock {
        code_va: usize,
        next: usize,
    }

    impl CanaryBlock {
        #[allow(unsafe_code)]
        fn alloc() -> Result<Self, HookError> {
            let block_len = 2 * CANARY_PAGE;
            // SAFETY: Allocates two fresh private RW pages; never freed while the process runs.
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
                    "VirtualAlloc failed for canary stub block",
                ));
            }
            let code_va = base as usize;
            // SAFETY: `code_va..code_va + CANARY_PAGE` is freshly allocated writable memory.
            unsafe {
                let page = core::slice::from_raw_parts_mut(base.cast::<u8>(), CANARY_PAGE);
                for chunk in page.as_chunks_mut::<CANARY_STUB_LEN>().0 {
                    chunk.copy_from_slice(&CANARY_STUB);
                }
                let mut old = 0u32;
                if VirtualProtect(base, CANARY_PAGE, PAGE_EXECUTE_READ, &mut old) == 0 {
                    return Err(HookError::new(
                        HookErrorKind::MemoryProtect,
                        "VirtualProtect failed sealing canary code page as RX",
                    ));
                }
                FlushInstructionCache(GetCurrentProcess(), base, CANARY_PAGE);
            }
            Ok(Self { code_va, next: 0 })
        }

        fn take_slot(&mut self) -> Option<Slot> {
            if self.next >= CANARY_SLOTS_PER_BLOCK {
                return None;
            }
            let stub_va = self.code_va + self.next * CANARY_STUB_LEN;
            self.next += 1;
            Some(Slot {
                stub: stub_va,
                counter: counter_addr(stub_va) as *const AtomicU64,
                trampoline: trampoline_addr(stub_va) as *const AtomicUsize,
            })
        }
    }

    /// Manages passive execution canaries in the current Windows x64 process.
    ///
    /// At most [`MAX_CANARIES`] targets may be armed at once. Every armed canary is
    /// automatically disabled on [`Self::disarm_all`] and on [`Drop`], restoring original
    /// prologue bytes while keeping stub and trampoline memory valid for in-flight threads.
    pub struct CanaryBank {
        backend: Box<dyn HookBackend>,
        blocks: Vec<CanaryBlock>,
        slots: BTreeMap<usize, Slot>,
        armed: Vec<usize>,
    }

    impl Default for CanaryBank {
        fn default() -> Self {
            Self::new()
        }
    }

    impl CanaryBank {
        /// Creates a new empty canary bank backed by [`MinHookBackend`].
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
                armed: Vec::new(),
            }
        }

        /// Number of currently armed targets.
        #[must_use]
        pub fn armed_count(&self) -> usize {
            self.armed.len()
        }

        fn alloc_slot(&mut self) -> Result<Slot, HookError> {
            if let Some(slot) = self.blocks.last_mut().and_then(CanaryBlock::take_slot) {
                return Ok(slot);
            }
            let mut block = CanaryBlock::alloc()?;
            let slot = block
                .take_slot()
                .ok_or_else(|| HookError::new(HookErrorKind::MemoryAlloc, "empty canary block"))?;
            self.blocks.push(block);
            Ok(slot)
        }

        #[allow(unsafe_code)]
        fn arm_one(&mut self, target: usize) -> Result<(), HookError> {
            let slot = match self.slots.get(&target) {
                Some(&existing) => existing,
                None => {
                    let slot = self.alloc_slot()?;
                    self.slots.insert(target, slot);
                    slot
                }
            };
            // SAFETY: `slot.counter` points into our permanently allocated data page.
            unsafe { (*slot.counter).store(0, Ordering::SeqCst) };
            entry::arm(&*self.backend, target, slot.stub, |trampoline| {
                // SAFETY: `slot.trampoline` points into our permanently allocated data page.
                unsafe { (*slot.trampoline).store(trampoline, Ordering::Release) };
            })?;
            self.armed.push(target);
            Ok(())
        }

        /// Disarms any previously armed targets and arms passive execution canaries on
        /// `targets` (1..=[`MAX_CANARIES`] unique executable function addresses), resetting
        /// all hit counters to zero.
        ///
        /// If any target fails to arm, every newly armed target is rolled back immediately.
        /// A target that a check armed before, from this bank or another, can be armed
        /// again once that check is off.
        ///
        /// # Errors
        /// Returns [`HookError`] if `targets` is empty, exceeds [`MAX_CANARIES`], contains
        /// duplicates, or fails MinHook creation/enabling, and if an earlier canary could
        /// not be taken off.
        pub fn arm(&mut self, targets: &[usize]) -> Result<(), HookError> {
            self.disarm_all()?;
            if targets.is_empty() || targets.len() > MAX_CANARIES {
                return Err(HookError::new(
                    HookErrorKind::Other,
                    format!(
                        "canary arm expects 1 to {MAX_CANARIES} targets, got {}",
                        targets.len()
                    ),
                ));
            }
            for (i, &t) in targets.iter().enumerate() {
                if t == 0 || targets[..i].contains(&t) {
                    return Err(HookError::new(
                        HookErrorKind::Other,
                        format!("invalid or duplicate canary target {t:#x}"),
                    ));
                }
            }
            for &target in targets {
                if let Err(err) = self.arm_one(target) {
                    // A canary that cannot be taken off stays in `armed`.
                    let _ = self.disarm_all();
                    return Err(err);
                }
            }
            Ok(())
        }

        /// Reads current hit counts for every armed target in arm order.
        /// When `reset` is `true`, each counter is atomically swapped back to zero.
        #[must_use]
        #[allow(unsafe_code)]
        pub fn read(&self, reset: bool) -> Vec<(usize, u64)> {
            self.armed
                .iter()
                .filter_map(|&target| {
                    let slot = self.slots.get(&target)?;
                    // SAFETY: `slot.counter` is permanently allocated and 8-byte aligned.
                    let hits = unsafe {
                        if reset {
                            (*slot.counter).swap(0, Ordering::SeqCst)
                        } else {
                            (*slot.counter).load(Ordering::SeqCst)
                        }
                    };
                    Some((target, hits))
                })
                .collect()
        }

        /// Disables all armed canaries (restoring original prologue bytes) and returns
        /// their final hit counts in arm order.
        ///
        /// # Errors
        /// Returns the first [`HookError`] of the canaries whose jump could not be taken
        /// out. Those stay armed, for [`Self::armed_count`], [`Self::read`] and another
        /// try, but their functions already run without the canary.
        pub fn disarm_all(&mut self) -> Result<Vec<(usize, u64)>, HookError> {
            let mut failed = None;
            let mut stuck = Vec::new();
            for &target in &self.armed {
                if let Err(e) = entry::disarm(&*self.backend, target) {
                    failed.get_or_insert(e);
                    stuck.push(target);
                }
            }
            let counts = self.read(false);
            self.armed = stuck;
            failed.map_or(Ok(counts), Err)
        }
    }

    impl Drop for CanaryBank {
        fn drop(&mut self) {
            let _ = self.disarm_all();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canary_stub_encodes_exact_rip_displacements_to_data_page() {
        assert_eq!(CANARY_STUB.len(), 16);
        assert_eq!(COUNTER_DISP, 0x0FF8);
        assert_eq!(TRAMPOLINE_DISP, 0x0FFA);
        let stub_va = 0x7FF7_1000_0030usize;
        assert_eq!(counter_addr(stub_va), stub_va + CANARY_PAGE);
        assert_eq!(trampoline_addr(stub_va), stub_va + CANARY_PAGE + 8);
        assert_eq!(counter_addr(stub_va) % 8, 0);
        assert_eq!(trampoline_addr(stub_va) % 8, 0);
        // lock inc qword ptr [rip + 0x0FF8]
        assert_eq!(&CANARY_STUB[0..4], &[0xF0, 0x48, 0xFF, 0x05]);
        assert_eq!(
            i32::from_le_bytes(CANARY_STUB[4..8].try_into().unwrap()),
            0x0FF8
        );
        // jmp qword ptr [rip + 0x0FFA]
        assert_eq!(&CANARY_STUB[8..10], &[0xFF, 0x25]);
        assert_eq!(
            i32::from_le_bytes(CANARY_STUB[10..14].try_into().unwrap()),
            0x0FFA
        );
        assert_eq!(&CANARY_STUB[14..16], &[0xCC, 0xCC]);
    }

    #[cfg(windows)]
    #[test]
    #[allow(unsafe_code)]
    fn canary_bank_counts_hits_preserves_abi_and_restores_on_disarm() {
        #[inline(never)]
        extern "C" fn target_a(x: i64, y: i64, z: i64, w: i64) -> i64 {
            core::hint::black_box(
                x.wrapping_mul(3)
                    .wrapping_add(y)
                    .wrapping_add(z)
                    .wrapping_add(w),
            )
        }

        #[inline(never)]
        extern "C" fn target_b(x: i64) -> i64 {
            core::hint::black_box(x.wrapping_add(42))
        }

        let va_a = target_a as *const () as usize;
        let va_b = target_b as *const () as usize;
        let mut bank = CanaryBank::new();
        bank.arm(&[va_a, va_b]).expect("arm canaries");
        assert_eq!(bank.armed_count(), 2);

        for i in 0..5 {
            assert_eq!(target_a(i, 10, 20, 30), i * 3 + 60);
        }
        let counts = bank.read(true);
        assert_eq!(counts, vec![(va_a, 5), (va_b, 0)]);

        // After reset, calling target_b once increments only target_b.
        assert_eq!(target_b(7), 49);
        assert_eq!(bank.read(false), vec![(va_a, 0), (va_b, 1)]);

        // Disarming restores original behavior and stops counting.
        let final_counts = bank.disarm_all().unwrap();
        assert_eq!(final_counts, vec![(va_a, 0), (va_b, 1)]);
        assert_eq!(bank.armed_count(), 0);
        assert_eq!(target_a(4, 1, 2, 3), 18);
        assert_eq!(target_b(1), 43);

        // Re-arming reuses the created slot cleanly and resets counter to 0.
        bank.arm(&[va_a]).expect("re-arm target_a");
        assert_eq!(bank.read(false), vec![(va_a, 0)]);
        assert_eq!(target_a(2, 1, 1, 1), 9);
        assert_eq!(bank.disarm_all().unwrap(), vec![(va_a, 1)]);
    }
}
