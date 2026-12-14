//! Intra-function `E8 rel32` call-site hook primitive.
//!
//! Redirects a single direct near `CALL rel32` (`0xE8 cd`) instruction inside a
//! caller function instead of overwriting a shared or `/OPT:ICF`-folded callee's
//! prologue. Instruction boundaries are walked with [`sledgehammer_scan::x64::decode_insn`]
//! so `0xE8` bytes inside immediates or displacements never produce false matches.

use sledgehammer_scan::x64::decode_insn;

use crate::ledger::{patch_ledger, PatchState};
use crate::{HookError, HookErrorKind, HookMechanism};

/// Callback used by [`IntraFuncCallSiteHook::install`] to toggle write access on
/// executable code bytes before and after patching the 4-byte `rel32` operand.
///
/// Arguments are `(addr, len, writable)`:
/// - When `writable` is `true`, `[addr, addr + len)` must be made writable.
/// - When `writable` is `false`, the original page protection should be restored.
pub type CodeProtectFn =
    unsafe fn(addr: usize, len: usize, writable: bool) -> Result<(), HookError>;

/// Win32 page-protection callback for executable code bytes using `VirtualProtect`.
///
/// Tracks per-4 KiB-page active writer refcounts so concurrent hooks on the same page
/// and `rel32` operands straddling a 4 KiB page boundary cannot prematurely drop write
/// permissions or restore the wrong protection.
///
/// When `writable` is `true`, flips every 4 KiB page intersecting `[addr, addr + len)`
/// with `active_writers == 0` to `PAGE_EXECUTE_READWRITE` and records its prior
/// protection (rolling back any flipped pages if a subsequent page fails). When
/// `writable` is `false`, decrements each page's `active_writers` and restores its
/// saved protection only when `active_writers` reaches `0` (falling back to
/// `PAGE_EXECUTE_READ` if no prior record exists).
///
/// # Safety
///
/// `[addr, addr + len)` must lie within committed virtual memory in the current process.
#[cfg(windows)]
#[allow(unsafe_code)]
pub unsafe fn windows_code_protect(
    addr: usize,
    len: usize,
    writable: bool,
) -> Result<(), HookError> {
    use core::ffi::c_void;
    use std::collections::BTreeMap;
    use std::sync::{Mutex, OnceLock};
    use windows_sys::Win32::System::Memory::{
        VirtualProtect, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE,
    };

    const PAGE_SIZE: usize = 0x1000;

    #[derive(Clone, Copy)]
    struct PageProtState {
        active_writers: usize,
        original_prot: u32,
    }

    type ProtectionMap = BTreeMap<usize, PageProtState>;
    static SAVED_PROTECTIONS: OnceLock<Mutex<ProtectionMap>> = OnceLock::new();

    if addr == 0 || len == 0 {
        return Err(HookError::new(
            HookErrorKind::MemoryProtect,
            format!("invalid VirtualProtect range addr={addr:#x} len={len}"),
        ));
    }
    let Some(end_inclusive) = addr.checked_add(len - 1) else {
        return Err(HookError::new(
            HookErrorKind::MemoryProtect,
            format!("VirtualProtect range overflows address space addr={addr:#x} len={len}"),
        ));
    };

    let first_page = addr & !(PAGE_SIZE - 1);
    let last_page = end_inclusive & !(PAGE_SIZE - 1);

    let store = SAVED_PROTECTIONS.get_or_init(|| Mutex::new(BTreeMap::new()));
    let mut guard = store.lock().unwrap_or_else(|e| e.into_inner());

    if writable {
        let mut flipped_pages: Vec<(usize, u32)> = Vec::new();
        let mut touched_pages: Vec<usize> = Vec::new();
        let mut page = first_page;

        loop {
            if let Some(state) = guard.get_mut(&page) {
                state.active_writers += 1;
                touched_pages.push(page);
            } else {
                let mut old_prot = 0u32;
                // SAFETY: Caller guarantees `[addr, addr + len)` lies in committed process memory,
                // so every intersecting 4 KiB page is committed.
                let ok = unsafe {
                    VirtualProtect(
                        page as *const c_void,
                        PAGE_SIZE,
                        PAGE_EXECUTE_READWRITE,
                        &mut old_prot,
                    )
                };
                if ok == 0 {
                    let err = std::io::Error::last_os_error();
                    for prev_page in touched_pages {
                        if let Some(st) = guard.get_mut(&prev_page) {
                            st.active_writers -= 1;
                            if st.active_writers == 0 {
                                guard.remove(&prev_page);
                            }
                        }
                    }
                    for (flipped_page, orig_prot) in flipped_pages {
                        let mut unused = 0u32;
                        // SAFETY: Reverting page protection flipped earlier in this failed call.
                        unsafe {
                            VirtualProtect(
                                flipped_page as *const c_void,
                                PAGE_SIZE,
                                orig_prot,
                                &mut unused,
                            );
                        }
                    }
                    return Err(HookError::new(
                        HookErrorKind::MemoryProtect,
                        format!(
                            "VirtualProtect(PAGE_EXECUTE_READWRITE) failed at page {page:#x} (range {addr:#x} len={len}): {err}"
                        ),
                    ));
                }
                guard.insert(
                    page,
                    PageProtState {
                        active_writers: 1,
                        original_prot: old_prot,
                    },
                );
                flipped_pages.push((page, old_prot));
                touched_pages.push(page);
            }

            if page == last_page {
                break;
            }
            page += PAGE_SIZE;
        }
        Ok(())
    } else {
        let mut first_err: Option<HookError> = None;
        let mut page = first_page;

        loop {
            let restore_prot = match guard.get_mut(&page) {
                Some(state) => {
                    state.active_writers = state.active_writers.saturating_sub(1);
                    if state.active_writers == 0 {
                        let orig = state.original_prot;
                        guard.remove(&page);
                        Some(orig)
                    } else {
                        None
                    }
                }
                None => Some(PAGE_EXECUTE_READ),
            };

            if let Some(orig_prot) = restore_prot {
                let mut unused = 0u32;
                // SAFETY: Caller guarantees `[addr, addr + len)` lies in committed process memory.
                let ok = unsafe {
                    VirtualProtect(page as *const c_void, PAGE_SIZE, orig_prot, &mut unused)
                };
                if ok == 0 && first_err.is_none() {
                    first_err = Some(HookError::new(
                        HookErrorKind::MemoryProtect,
                        format!(
                            "VirtualProtect(restore {orig_prot:#x}) failed at page {page:#x} (range {addr:#x} len={len}): {}",
                            std::io::Error::last_os_error()
                        ),
                    ));
                }
            }

            if page == last_page {
                break;
            }
            page += PAGE_SIZE;
        }

        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }
}

/// Decoded metadata for a direct near `CALL rel32` (`0xE8 cd`) instruction.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct CallSiteInfo {
    /// Byte offset of the `0xE8` instruction from the start of the scanned function.
    pub call_site_offset: usize,
    /// Virtual address of the `0xE8` instruction (`func_va + call_site_offset`).
    pub call_site_va: usize,
    /// Original signed 32-bit relative displacement encoded at `call_site_va + 1`.
    pub original_rel32: i32,
    /// Resolved target virtual address: `(call_site_va + 5).wrapping_add_signed(original_rel32 as isize)`.
    pub original_target_va: usize,
}

/// Decodes `func_bytes` instruction-by-instruction and locates the zero-based `nth_call`-th
/// direct near `CALL rel32` (`0xE8 cd`) instruction.
///
/// Stops cleanly if `decode_insn` returns `None` or the slice ends before `nth_call`
/// is reached, returning [`HookErrorKind::CallSiteNotFound`].
pub fn find_nth_e8_call(
    func_bytes: &[u8],
    func_va: usize,
    nth_call: u16,
) -> Result<CallSiteInfo, HookError> {
    let target_index = usize::from(nth_call);
    let mut offset = 0usize;
    let mut call_index = 0usize;

    while offset < func_bytes.len() {
        let remaining = &func_bytes[offset..];
        let Some(insn) = decode_insn(remaining) else {
            return Err(HookError::new(
                HookErrorKind::CallSiteNotFound,
                format!(
                    "instruction decode stopped at offset {offset:#x} in function {func_va:#x} before E8 call #{nth_call} (found {call_index})"
                ),
            ));
        };
        let len = usize::from(insn.len);
        if len == 0 || offset + len > func_bytes.len() {
            return Err(HookError::new(
                HookErrorKind::CallSiteNotFound,
                format!(
                    "invalid decoded instruction length {len} at offset {offset:#x} in function {func_va:#x}"
                ),
            ));
        }
        let slice = &remaining[..len];
        if len == 5 && slice[0] == 0xE8 {
            let original_rel32 = i32::from_le_bytes([slice[1], slice[2], slice[3], slice[4]]);
            if call_index == target_index {
                let call_site_va = func_va.checked_add(offset).ok_or_else(|| {
                    HookError::new(
                        HookErrorKind::CallSiteNotFound,
                        format!("call site VA overflow at {func_va:#x} + {offset:#x}"),
                    )
                })?;
                let next_rip = call_site_va.checked_add(5).ok_or_else(|| {
                    HookError::new(
                        HookErrorKind::CallSiteNotFound,
                        format!("next RIP overflow at call site {call_site_va:#x}"),
                    )
                })?;
                let original_target_va = next_rip.wrapping_add_signed(original_rel32 as isize);
                return Ok(CallSiteInfo {
                    call_site_offset: offset,
                    call_site_va,
                    original_rel32,
                    original_target_va,
                });
            }
            call_index += 1;
        }
        offset += len;
    }

    Err(HookError::new(
        HookErrorKind::CallSiteNotFound,
        format!(
            "function at {func_va:#x} has only {call_index} E8 call(s); call #{nth_call} not found"
        ),
    ))
}

/// Computes the signed 32-bit `E8 rel32` displacement from `call_site_va` to `detour_va`.
///
/// Verifies in `i128` that `detour_va - (call_site_va + 5)` fits within `i32::MIN..=i32::MAX`
/// (`±2 GiB`), returning [`HookErrorKind::DisplacementOutOfRange`] otherwise.
pub fn compute_rel32(call_site_va: usize, detour_va: usize) -> Result<i32, HookError> {
    let next_rip = call_site_va.checked_add(5).ok_or_else(|| {
        HookError::new(
            HookErrorKind::DisplacementOutOfRange,
            format!("call site VA {call_site_va:#x} overflows +5 next RIP"),
        )
    })?;
    let delta = (detour_va as i128) - (next_rip as i128);
    i32::try_from(delta).map_err(|_| {
        HookError::new(
            HookErrorKind::DisplacementOutOfRange,
            format!(
                "rel32 displacement from {call_site_va:#x} (next_rip={next_rip:#x}) to {detour_va:#x} ({delta} bytes) exceeds ±2 GiB"
            ),
        )
    })
}

/// Patched intra-function `E8 rel32` call site guard.
///
/// Restores the original 4-byte displacement when [`Self::unhook`] or [`Drop`] runs,
/// and records enable/disable transitions in [`patch_ledger()`].
#[must_use = "dropping IntraFuncCallSiteHook restores the original call site"]
#[derive(Debug)]
pub struct IntraFuncCallSiteHook {
    call_site_va: usize,
    nth_call: u16,
    original_rel32: i32,
    original_target_va: usize,
    detour_va: usize,
    call_rva: u32,
    protect_fn: Option<CodeProtectFn>,
    active: bool,
}

impl IntraFuncCallSiteHook {
    /// Locates the `nth_call`-th `E8 rel32` call instruction in `[func_va, func_va + max_func_bytes)`,
    /// validates `expected_callee_va` and ±2 GiB displacement reach, patches the 4-byte `rel32`
    /// operand to call `detour_va`, and records the patch in [`patch_ledger()`].
    ///
    /// Fails closed before changing code protection or patching bytes if `nth_call` is not found,
    /// `expected_callee_va` does not match, or `detour_va` is out of `rel32` range.
    ///
    /// # Safety
    ///
    /// - `[func_va, func_va + max_func_bytes)` must be valid, readable memory containing
    ///   x86-64 code starting at an instruction boundary, and remain mapped until
    ///   [`Self::unhook`] or [`Drop`].
    /// - If `protect_fn` is `None`, the 4-byte `rel32` operand at `call_site_va + 1` must
    ///   already be writable; otherwise `protect_fn` must toggle write access for those 4 bytes.
    /// - `detour_va` must point to executable code with the exact calling convention and
    ///   signature expected at the patched call site.
    /// - No other thread may concurrently execute or patch the 4-byte operand while non-atomic
    ///   unaligned patching or page-protection transitions occur.
    #[allow(unsafe_code)]
    pub unsafe fn install(
        func_va: usize,
        max_func_bytes: usize,
        nth_call: u16,
        expected_callee_va: Option<usize>,
        detour_va: usize,
        protect_fn: Option<CodeProtectFn>,
    ) -> Result<Self, HookError> {
        if func_va == 0 || max_func_bytes == 0 || max_func_bytes > isize::MAX as usize {
            return Err(HookError::new(
                HookErrorKind::CallSiteNotFound,
                format!("invalid function scan range func_va={func_va:#x} len={max_func_bytes}"),
            ));
        }
        if func_va.checked_add(max_func_bytes).is_none() {
            return Err(HookError::new(
                HookErrorKind::CallSiteNotFound,
                format!("function scan range overflows address space at {func_va:#x}"),
            ));
        }
        if detour_va == 0 {
            return Err(HookError::new(
                HookErrorKind::Other,
                "detour address must not be zero",
            ));
        }

        // SAFETY: Caller guarantees `[func_va, func_va + max_func_bytes)` is valid readable memory.
        let func_bytes =
            unsafe { core::slice::from_raw_parts(func_va as *const u8, max_func_bytes) };
        let info = find_nth_e8_call(func_bytes, func_va, nth_call)?;

        if let Some(expected) = expected_callee_va {
            if info.original_target_va != expected {
                return Err(HookError::new(
                    HookErrorKind::CallSiteNotFound,
                    format!(
                        "E8 call #{nth_call} at {:#x} calls {:#x}, expected {expected:#x}",
                        info.call_site_va, info.original_target_va
                    ),
                ));
            }
        }

        let new_rel32 = compute_rel32(info.call_site_va, detour_va)?;
        let rel_addr = info.call_site_va + 1;
        let call_rva = compute_call_rva(info.call_site_va);
        if straddles_cache_line(rel_addr) {
            return Err(HookError::new(
                HookErrorKind::CallSiteStraddlesCacheLine,
                format!(
                    "the rel32 of the call at {:#x} crosses a cache line and cannot be replaced atomically",
                    info.call_site_va
                ),
            ));
        }

        if let Some(protect) = protect_fn {
            // SAFETY: Caller guarantees `protect` handles `[rel_addr, rel_addr + 4)`.
            unsafe { protect(rel_addr, 4, true)? };
        }

        // SAFETY: `[rel_addr, rel_addr + 4)` is writable, valid and inside one cache line.
        let swapped = unsafe { patch_rel32(rel_addr, info.original_rel32, new_rel32) };

        let reprotected = match protect_fn {
            // SAFETY: Restoring protection on `[rel_addr, rel_addr + 4)`.
            Some(protect) => unsafe { protect(rel_addr, 4, false) },
            None => Ok(()),
        };
        if let Err(found) = swapped {
            return Err(HookError::new(
                HookErrorKind::PatchConflict,
                format!(
                    "the call at {:#x} changed while it was being hooked (rel32 {found:#x}, expected {:#x})",
                    info.call_site_va, info.original_rel32
                ),
            ));
        }
        // The hook is in place and works. A page that could not be put back to its old
        // protection is reported, but taking the hook out again would need the same
        // protection change that just failed.
        if let Err(err) = reprotected {
            tracing::warn!(
                call_site_va = format_args!("{:#x}", info.call_site_va),
                error = %err,
                "call site hooked, but its page protection could not be restored"
            );
        }

        patch_ledger().record(
            info.call_site_va,
            HookMechanism::IntraFuncCallSite { call_rva },
            4,
            PatchState::Enabled,
        );

        Ok(Self {
            call_site_va: info.call_site_va,
            nth_call,
            original_rel32: info.original_rel32,
            original_target_va: info.original_target_va,
            detour_va,
            call_rva,
            protect_fn,
            active: true,
        })
    }

    /// Returns the original target virtual address decoded before patching, so the detour
    /// can chain to the original callee.
    #[must_use]
    pub fn original_target(&self) -> usize {
        self.original_target_va
    }

    /// Returns the virtual address of the patched `0xE8` instruction.
    #[must_use]
    pub fn call_site_va(&self) -> usize {
        self.call_site_va
    }

    /// Returns `true` while the call-site patch is active.
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.active
    }

    /// Returns the zero-based `E8` call index selected within the caller function.
    #[must_use]
    pub fn nth_call(&self) -> u16 {
        self.nth_call
    }

    /// Returns the original 4-byte `rel32` displacement saved prior to patching.
    #[must_use]
    pub fn original_rel32(&self) -> i32 {
        self.original_rel32
    }

    /// Returns the detour virtual address currently targeted while active.
    #[must_use]
    pub fn detour_va(&self) -> usize {
        self.detour_va
    }

    /// Returns the recorded call-site RVA relative to [`patch_ledger()`]'s module base
    /// at installation time (`0` if unset or outside module range).
    #[must_use]
    pub fn call_rva(&self) -> u32 {
        self.call_rva
    }

    /// Restores the original 4-byte `rel32` displacement, flushes the instruction cache
    /// on Windows, and records [`PatchState::Disabled`] in [`patch_ledger()`]. Idempotent.
    ///
    /// # Safety
    ///
    /// `[self.call_site_va + 1, self.call_site_va + 5)` must remain valid mapped memory
    /// (writable directly or via `protect_fn`).
    #[allow(unsafe_code)]
    pub unsafe fn unhook(&mut self) -> Result<(), HookError> {
        if !self.active {
            return Ok(());
        }

        let rel_addr = self.call_site_va + 1;
        // Only take out what this hook put in. If the bytes are no longer ours, another
        // patch sits on top: restoring the old displacement would silently remove it.
        let ours = compute_rel32(self.call_site_va, self.detour_va)?;
        if let Some(protect) = self.protect_fn {
            // SAFETY: Caller guarantees `protect` can make `[rel_addr, rel_addr + 4)` writable.
            unsafe { protect(rel_addr, 4, true)? };
        }

        // SAFETY: `[rel_addr, rel_addr + 4)` is writable, valid and inside one cache line
        // (checked at install).
        let swapped = unsafe { patch_rel32(rel_addr, ours, self.original_rel32) };

        let reprotected = match self.protect_fn {
            // SAFETY: Restoring prior page protection on `[rel_addr, rel_addr + 4)`.
            Some(protect) => unsafe { protect(rel_addr, 4, false) },
            None => Ok(()),
        };
        if let Err(found) = swapped {
            // Still active, and the ledger keeps saying Enabled: the site does not call
            // the original yet. The caller may try again once the other patch is gone.
            return Err(HookError::new(
                HookErrorKind::PatchConflict,
                format!(
                    "the call at {:#x} no longer holds this hook (rel32 {found:#x}); it was left as found, keep the detour loaded",
                    self.call_site_va
                ),
            ));
        }
        self.active = false;
        patch_ledger().record(
            self.call_site_va,
            HookMechanism::IntraFuncCallSite {
                call_rva: self.call_rva,
            },
            4,
            PatchState::Disabled,
        );
        reprotected
    }
}

impl Drop for IntraFuncCallSiteHook {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        if self.active {
            // SAFETY: Guard contract guarantees `call_site_va` outlives `Drop` unless
            // already explicitly unhooked.
            if let Err(err) = unsafe { self.unhook() } {
                tracing::warn!(
                    call_site_va = format_args!("{:#x}", self.call_site_va),
                    error = %err,
                    "failed to restore intra-function call site on drop"
                );
            }
        }
    }
}

fn compute_call_rva(call_site_va: usize) -> u32 {
    let base = patch_ledger().module_base();
    if base != 0 && call_site_va >= base {
        if let Ok(rva) = u32::try_from(call_site_va - base) {
            return rva;
        }
    }
    0
}

/// Bytes per cache line on every x86-64 processor this runs on.
const CACHE_LINE: usize = 64;

/// `true` when the four bytes at `addr` cross a cache-line boundary. Three of every 64
/// start positions do.
const fn straddles_cache_line(addr: usize) -> bool {
    addr % CACHE_LINE > CACHE_LINE - 4
}

/// Replaces the `rel32` at `rel_addr` with `new` in one atomic step if it still holds
/// `expected`, then flushes the instruction cache. Returns the value found when it was
/// not `expected`; nothing is written then.
///
/// Another thread running the call sees the old displacement or the new one, never a
/// mix, because the caller has ruled out operands that cross a cache line: a store
/// inside one line reaches instruction fetch on other cores whole. That is the rule
/// HotSpot and DynamoRIO patch live calls by; it is practice, not a promise in the
/// processor manuals, which say that instruction fetch can pass locked instructions.
/// The lock prefix is here for the compare: nothing is written unless the operand
/// still holds `expected`.
///
/// # Safety
///
/// `[rel_addr, rel_addr + 4)` must be valid, writable process memory inside one cache line.
#[allow(unsafe_code)]
unsafe fn patch_rel32(rel_addr: usize, expected: i32, new: i32) -> Result<(), i32> {
    // SAFETY: Forwarded from the caller's contract.
    let bits = |v: i32| u32::from_ne_bytes(v.to_ne_bytes());
    // SAFETY: Forwarded from the caller's contract.
    unsafe { cas_u32_unaligned(rel_addr, bits(expected), bits(new)) }
        .map_err(|found| i32::from_ne_bytes(found.to_ne_bytes()))?;

    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Diagnostics::Debug::FlushInstructionCache;
        use windows_sys::Win32::System::Threading::GetCurrentProcess;

        // SAFETY: `[rel_addr, rel_addr + 4)` is a valid memory range in the current process.
        unsafe {
            FlushInstructionCache(GetCurrentProcess(), rel_addr as *const core::ffi::c_void, 4);
        }
    }
    Ok(())
}

/// Atomic compare-exchange of four bytes at any alignment.
///
/// # Safety
///
/// `[addr, addr + 4)` must be valid, writable memory.
#[cfg(target_arch = "x86_64")]
#[allow(unsafe_code)]
unsafe fn cas_u32_unaligned(addr: usize, expected: u32, new: u32) -> Result<(), u32> {
    let mut found = expected;
    // SAFETY: The caller guarantees the four bytes are writable. `lock cmpxchg` compares
    // them with EAX and stores `new` only when they are equal; EAX ends up holding what
    // was there. It touches no stack and no other memory.
    unsafe {
        core::arch::asm!(
            "lock cmpxchg dword ptr [{p}], {new:e}",
            p = in(reg) addr,
            new = in(reg) new,
            inout("eax") found,
            options(nostack),
        );
    }
    if found == expected {
        Ok(())
    } else {
        Err(found)
    }
}

/// Call-site hooks exist for x86-64 only.
#[cfg(not(target_arch = "x86_64"))]
#[allow(unsafe_code)]
unsafe fn cas_u32_unaligned(_addr: usize, expected: u32, _new: u32) -> Result<(), u32> {
    Err(!expected)
}
