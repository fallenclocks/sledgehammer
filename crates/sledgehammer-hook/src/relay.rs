//! Relay stubs within 2 GiB of a call site.
//!
//! A call-site hook ([`crate::IntraFuncCallSiteHook`]) rewrites a 4-byte relative
//! displacement, so the new destination must lie within 2 GiB of the call. A mod's DLL
//! is usually loaded much further than that from the game's EXE, so the call is pointed
//! at a small stub near the game instead, and the stub jumps on to the real detour.
//!
//! A relay block is two pages of new private memory:
//!
//! - The code page holds [`STUBS_PER_BLOCK`] identical 8-byte stubs, [`STUB`]: an
//!   indirect `jmp` through the 8-byte slot exactly one page after the stub. It is
//!   written once and then sealed read-and-execute for good.
//! - The data page holds the slots. Pointing a stub at a detour is one aligned 8-byte
//!   store, which is atomic, needs no instruction-cache flush and never makes code
//!   writable again. Unused slots point at a function that reports and aborts.
//!
//! Blocks are never freed and slots are never reused, because a thread may be between
//! the patched `call` and the stub's `jmp` at any moment.
//!
//! Why this shape works with the platform's protections: the game reaches a stub by a
//! direct `call rel32`, which Control Flow Guard does not check, and executable pages
//! that a process allocates are valid CFG call targets by default. The stub jumps and
//! never pushes a return address, so shadow stacks see the game's own `call` and the
//! detour's `ret`. The stub does not move the stack pointer, so a stack walk that lands
//! in it treats it as a leaf, which is correct. Nothing is written into the game's own
//! image apart from the call site itself.

/// Bytes per stub.
pub const STUB_LEN: usize = 8;

/// One relay stub: `jmp qword ptr [rip + 0xFFA]`, then two `int3` of padding. The
/// `jmp` is 6 bytes long, so the slot it reads is `stub + 6 + 0xFFA`, exactly one page
/// after the stub.
pub const STUB: [u8; STUB_LEN] = [0xFF, 0x25, 0xFA, 0x0F, 0x00, 0x00, 0xCC, 0xCC];

/// Bytes per page.
pub const PAGE: usize = 0x1000;

/// Stubs (and slots) per relay block.
pub const STUBS_PER_BLOCK: usize = PAGE / STUB_LEN;

/// Bytes per relay block: one code page and one data page.
pub const BLOCK_LEN: usize = 2 * PAGE;

/// How far from a call site a block may start: the reach of a `rel32` (2 GiB) less one
/// MiB of margin for the call's own length and for the block.
pub const REACH: usize = 0x7FF0_0000;

/// The slot that the stub at `stub_va` jumps through.
#[must_use]
pub const fn stub_slot(stub_va: usize) -> usize {
    // The `jmp` is 6 bytes; its RIP-relative displacement is the little-endian u32 in
    // bytes 2..6 of the stub.
    let disp = u32::from_le_bytes([STUB[2], STUB[3], STUB[4], STUB[5]]) as usize;
    stub_va + 6 + disp
}

/// The `[low, high)` window of addresses at which a whole relay block can start and
/// still be reached by a `call rel32` at `call_site_va`, aligned to `granularity` (the
/// allocation granularity, a power of two) and clamped to `[min_app, max_app]`, the
/// lowest and highest application addresses (both inclusive). `None` when nothing is
/// left.
#[must_use]
pub fn reach_window(
    call_site_va: usize,
    granularity: usize,
    min_app: usize,
    max_app: usize,
) -> Option<(usize, usize)> {
    debug_assert!(granularity.is_power_of_two());
    let low = call_site_va
        .saturating_sub(REACH)
        .max(min_app)
        .checked_next_multiple_of(granularity)?;
    let high = call_site_va
        .saturating_add(REACH)
        .min(max_app.saturating_add(1))
        & !(granularity - 1);
    (high > low && high - low >= BLOCK_LEN).then_some((low, high))
}

/// `true` when a `call rel32` at `call_site_va` can reach every stub of the block that
/// starts at `block_va`.
#[must_use]
pub fn block_reachable_from(call_site_va: usize, block_va: usize) -> bool {
    let reaches = |target: usize| crate::compute_rel32(call_site_va, target).is_ok();
    reaches(block_va) && reaches(block_va + PAGE - STUB_LEN)
}

#[cfg(windows)]
pub(crate) use windows_impl::point_relay;
#[cfg(windows)]
pub use windows_impl::{relay_to, RelayBlock};

#[cfg(windows)]
mod windows_impl {
    use core::ffi::c_void;
    use core::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;

    use windows_sys::Win32::System::Diagnostics::Debug::FlushInstructionCache;
    use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
    use windows_sys::Win32::System::Memory::{
        VirtualAlloc, VirtualProtect, VirtualQuery, MEMORY_BASIC_INFORMATION, MEM_COMMIT, MEM_FREE,
        MEM_RESERVE, PAGE_EXECUTE_READ, PAGE_READWRITE,
    };
    use windows_sys::Win32::System::SystemInformation::{GetSystemInfo, SYSTEM_INFO};
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    use super::{block_reachable_from, reach_window, stub_slot, BLOCK_LEN, PAGE, STUB};
    use super::{STUBS_PER_BLOCK, STUB_LEN};
    use crate::{HookError, HookErrorKind};

    /// `MEM_ADDRESS_REQUIREMENTS`.
    #[repr(C)]
    struct MemAddressRequirements {
        lowest_starting_address: *mut c_void,
        highest_ending_address: *mut c_void,
        alignment: usize,
    }

    /// `MEM_EXTENDED_PARAMETER`: a 64-bit word whose low 8 bits are the type, then a
    /// pointer-sized union.
    #[repr(C)]
    struct MemExtendedParameter {
        kind: u64,
        pointer: *mut c_void,
    }

    /// `MemExtendedParameterAddressRequirements`.
    const MEM_EXTENDED_PARAMETER_ADDRESS_REQUIREMENTS: u64 = 1;

    type VirtualAlloc2Fn = unsafe extern "system" fn(
        process: *mut c_void,
        base: *const c_void,
        size: usize,
        allocation_type: u32,
        protect: u32,
        parameters: *mut MemExtendedParameter,
        parameter_count: u32,
    ) -> *mut c_void;

    /// A block of [`STUBS_PER_BLOCK`] relay stubs. Never freed.
    #[derive(Debug)]
    pub struct RelayBlock {
        code: usize,
        next: AtomicUsize,
    }

    #[allow(unsafe_code)]
    impl RelayBlock {
        /// Allocates a block that a `call rel32` at `call_site_va` can reach.
        pub fn near(call_site_va: usize) -> Result<&'static Self, HookError> {
            Self::near_with(call_site_va, true)
        }

        fn near_with(
            call_site_va: usize,
            use_virtual_alloc2: bool,
        ) -> Result<&'static Self, HookError> {
            let system = system_info();
            let (low, high) = reach_window(
                call_site_va,
                system.granularity,
                system.min_app,
                system.max_app,
            )
            .ok_or_else(|| {
                HookError::new(
                    HookErrorKind::MemoryAlloc,
                    format!("no address range within 2 GiB of {call_site_va:#x}"),
                )
            })?;
            let block = alloc_between(low, high, use_virtual_alloc2)?;
            debug_assert!(block_reachable_from(call_site_va, block));
            // SAFETY: `[block, block + BLOCK_LEN)` is fresh, committed read-write memory
            // that nothing else knows about yet. Slots are 8-byte aligned (the block is
            // aligned to the allocation granularity).
            unsafe {
                for i in 0..STUBS_PER_BLOCK {
                    ((block + PAGE + STUB_LEN * i) as *mut usize)
                        .write(relay_trap as *const () as usize);
                    ((block + STUB_LEN * i) as *mut [u8; STUB_LEN]).write(STUB);
                }
            }
            let mut old = 0u32;
            // SAFETY: The code page was just allocated by this function.
            let sealed = unsafe {
                VirtualProtect(block as *const c_void, PAGE, PAGE_EXECUTE_READ, &mut old)
            };
            if sealed == 0 {
                return Err(HookError::new(
                    HookErrorKind::MemoryProtect,
                    format!("could not seal the relay code page at {block:#x}"),
                ));
            }
            // SAFETY: Flushing a range of this process that was just written.
            unsafe { FlushInstructionCache(GetCurrentProcess(), block as *const c_void, PAGE) };
            Ok(Box::leak(Box::new(Self {
                code: block,
                next: AtomicUsize::new(0),
            })))
        }

        /// Address of the block's first stub.
        #[must_use]
        pub fn base(&self) -> usize {
            self.code
        }

        /// Reserves the next stub, points it at `target` and returns the stub's address,
        /// or `None` when the block is full.
        pub fn relay(&self, target: usize) -> Option<usize> {
            let mut i = self.next.load(Ordering::Relaxed);
            loop {
                if i >= STUBS_PER_BLOCK {
                    return None;
                }
                match self
                    .next
                    .compare_exchange_weak(i, i + 1, Ordering::AcqRel, Ordering::Relaxed)
                {
                    Ok(_) => break,
                    Err(seen) => i = seen,
                }
            }
            let stub = self.code + STUB_LEN * i;
            self.retarget(stub, target);
            Some(stub)
        }

        /// Points the stub at `stub` (from [`Self::relay`]) at `target`. One aligned
        /// 8-byte store into the data page: a thread jumping through the stub sees the
        /// old target or the new one, never a mix.
        pub fn retarget(&self, stub: usize, target: usize) {
            assert!(
                stub >= self.code
                    && stub < self.code + PAGE
                    && (stub - self.code).is_multiple_of(STUB_LEN),
                "{stub:#x} is not a stub of the relay block at {:#x}",
                self.code
            );
            // SAFETY: The slot lies in this block's data page, which stays committed and
            // read-write for the life of the process, and is 8-byte aligned. All access
            // to it after setup is atomic.
            let slot = unsafe { AtomicUsize::from_ptr(stub_slot(stub) as *mut usize) };
            slot.store(target, Ordering::Release);
        }
    }

    /// Blocks handed out so far, so that stubs are shared by call sites that reach them.
    static BLOCKS: Mutex<Vec<&'static RelayBlock>> = Mutex::new(Vec::new());

    /// Returns the address of a stub that a `call rel32` at `call_site_va` can reach and
    /// that jumps to `target`, allocating a new block near the call site when no
    /// existing one reaches it or all are full.
    pub fn relay_to(call_site_va: usize, target: usize) -> Result<usize, HookError> {
        let mut blocks = BLOCKS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for block in blocks.iter() {
            if block_reachable_from(call_site_va, block.base()) {
                if let Some(stub) = block.relay(target) {
                    return Ok(stub);
                }
            }
        }
        let block = RelayBlock::near(call_site_va)?;
        blocks.push(block);
        block.relay(target).ok_or_else(|| {
            HookError::new(
                HookErrorKind::MemoryAlloc,
                "a new relay block is already full",
            )
        })
    }

    /// Points a stub handed out by [`relay_to`] at `target` ([`RelayBlock::retarget`]).
    pub(crate) fn point_relay(stub: usize, target: usize) {
        let blocks = BLOCKS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let block = blocks
            .iter()
            .find(|b| (b.base()..b.base() + PAGE).contains(&stub));
        debug_assert!(block.is_some(), "{stub:#x} did not come from `relay_to`");
        if let Some(block) = block {
            block.retarget(stub, target);
        }
    }

    /// Where a stub that was never pointed anywhere lands.
    extern "system" fn relay_trap() -> ! {
        eprintln!("sledgehammer-hook: a relay stub that was never assigned was called");
        std::process::abort()
    }

    struct SystemFacts {
        granularity: usize,
        min_app: usize,
        max_app: usize,
    }

    #[allow(unsafe_code)]
    fn system_info() -> SystemFacts {
        let mut info = SYSTEM_INFO::default();
        // SAFETY: `info` is a valid out-pointer.
        unsafe { GetSystemInfo(&mut info) };
        SystemFacts {
            granularity: (info.dwAllocationGranularity as usize).max(PAGE),
            min_app: info.lpMinimumApplicationAddress as usize,
            max_app: info.lpMaximumApplicationAddress as usize,
        }
    }

    /// `VirtualAlloc2`, looked up at run time so the DLL still loads where it is missing
    /// (before Windows 10 version 1803).
    #[allow(unsafe_code)]
    fn virtual_alloc2() -> Option<VirtualAlloc2Fn> {
        const KERNELBASE: [u16; 15] = [
            b'k' as u16,
            b'e' as u16,
            b'r' as u16,
            b'n' as u16,
            b'e' as u16,
            b'l' as u16,
            b'b' as u16,
            b'a' as u16,
            b's' as u16,
            b'e' as u16,
            b'.' as u16,
            b'd' as u16,
            b'l' as u16,
            b'l' as u16,
            0,
        ];
        // SAFETY: A NUL-terminated wide string; kernelbase.dll is always loaded.
        let module = unsafe { GetModuleHandleW(KERNELBASE.as_ptr()) };
        if module.is_null() {
            return None;
        }
        // SAFETY: A NUL-terminated name and a valid module handle.
        let proc = unsafe { GetProcAddress(module, c"VirtualAlloc2".as_ptr().cast()) }?;
        // SAFETY: VirtualAlloc2 has exactly this signature (memoryapi.h).
        Some(unsafe {
            core::mem::transmute::<unsafe extern "system" fn() -> isize, VirtualAlloc2Fn>(proc)
        })
    }

    /// Reserves and commits [`BLOCK_LEN`] read-write bytes starting somewhere in
    /// `[low, high)`; `low` and `high` are multiples of the allocation granularity.
    #[allow(unsafe_code)]
    fn alloc_between(
        low: usize,
        high: usize,
        use_virtual_alloc2: bool,
    ) -> Result<usize, HookError> {
        if use_virtual_alloc2 {
            if let Some(alloc2) = virtual_alloc2() {
                let mut wanted = MemAddressRequirements {
                    lowest_starting_address: low as *mut c_void,
                    // Inclusive, one less than a multiple of the granularity.
                    highest_ending_address: (high - 1) as *mut c_void,
                    alignment: 0,
                };
                let mut parameter = MemExtendedParameter {
                    kind: MEM_EXTENDED_PARAMETER_ADDRESS_REQUIREMENTS,
                    pointer: (&raw mut wanted).cast(),
                };
                // SAFETY: Valid parameters for the current process; `wanted` and
                // `parameter` outlive the call.
                let got = unsafe {
                    alloc2(
                        GetCurrentProcess(),
                        core::ptr::null(),
                        BLOCK_LEN,
                        MEM_RESERVE | MEM_COMMIT,
                        PAGE_READWRITE,
                        &mut parameter,
                        1,
                    )
                };
                if !got.is_null() {
                    return Ok(got as usize);
                }
            }
        }
        // Fallback: the first free region in the window that takes the block. Another
        // thread can take a region between the query and the allocation, so keep going
        // when an allocation fails.
        let mut at = low;
        while at < high {
            let mut region = MEMORY_BASIC_INFORMATION::default();
            // SAFETY: `region` is a valid out-pointer of the size passed.
            let got = unsafe {
                VirtualQuery(
                    at as *const c_void,
                    &mut region,
                    size_of::<MEMORY_BASIC_INFORMATION>(),
                )
            };
            if got == 0 {
                break;
            }
            let base = region.BaseAddress as usize;
            let end = base.saturating_add(region.RegionSize);
            if region.State == MEM_FREE {
                let granularity = system_info().granularity;
                if let Some(start) = base.max(low).checked_next_multiple_of(granularity) {
                    if start + BLOCK_LEN <= end && start + BLOCK_LEN <= high {
                        // SAFETY: A free region; failure is handled.
                        let got = unsafe {
                            VirtualAlloc(
                                start as *const c_void,
                                BLOCK_LEN,
                                MEM_RESERVE | MEM_COMMIT,
                                PAGE_READWRITE,
                            )
                        };
                        if !got.is_null() {
                            return Ok(got as usize);
                        }
                    }
                }
            }
            if end <= at {
                break;
            }
            at = end;
        }
        Err(HookError::new(
            HookErrorKind::MemoryAlloc,
            format!("no free memory for a relay block in [{low:#x}, {high:#x})"),
        ))
    }

    #[allow(unsafe_code)]
    #[cfg(test)]
    mod tests {
        use super::*;
        use std::sync::atomic::AtomicBool;
        use std::sync::Arc;

        extern "C" fn one() -> u32 {
            1
        }

        extern "C" fn two() -> u32 {
            2
        }

        fn call_stub(stub: usize) -> u32 {
            // SAFETY: `stub` is a relay stub that jumps to `one` or `two`, both
            // `extern "C" fn() -> u32`.
            let f: extern "C" fn() -> u32 = unsafe { core::mem::transmute(stub) };
            f()
        }

        #[test]
        fn a_relay_reaches_its_target() {
            let near = one as *const () as usize;
            let block = RelayBlock::near(near).expect("block");
            assert!(block_reachable_from(near, block.base()));
            let stub = block.relay(two as *const () as usize).expect("stub");
            assert_eq!(call_stub(stub), 2);
        }

        #[test]
        fn the_code_page_is_not_writable_after_setup() {
            let block = RelayBlock::near(one as *const () as usize).expect("block");
            let mut region = MEMORY_BASIC_INFORMATION::default();
            // SAFETY: Valid out-pointer.
            let got = unsafe {
                VirtualQuery(
                    block.base() as *const c_void,
                    &mut region,
                    size_of::<MEMORY_BASIC_INFORMATION>(),
                )
            };
            assert_ne!(got, 0);
            assert_eq!(region.Protect, PAGE_EXECUTE_READ);
        }

        #[test]
        fn the_fallback_walk_finds_a_block_when_virtual_alloc2_is_hidden() {
            let near = two as *const () as usize;
            let block = RelayBlock::near_with(near, false).expect("block");
            assert!(block_reachable_from(near, block.base()));
            let stub = block.relay(one as *const () as usize).expect("stub");
            assert_eq!(call_stub(stub), 1);
        }

        #[test]
        fn relay_to_shares_blocks_between_nearby_call_sites() {
            let a = relay_to(one as *const () as usize, one as *const () as usize).expect("a");
            let b = relay_to(one as *const () as usize + 64, two as *const () as usize).expect("b");
            assert_ne!(a, b);
            assert_eq!(a & !(PAGE - 1), b & !(PAGE - 1), "both stubs in one block");
            assert_eq!(call_stub(a), 1);
            assert_eq!(call_stub(b), 2);
        }

        #[test]
        fn retargeting_under_load_never_faults() {
            let block = RelayBlock::near(one as *const () as usize).expect("block");
            let stub = block.relay(one as *const () as usize).expect("stub");
            let stop = Arc::new(AtomicBool::new(false));
            // Require a validated call between the first and second retargets,
            // even when the writer would otherwise finish before the caller starts.
            let (start, started) = std::sync::mpsc::channel();
            let (ready, called) = std::sync::mpsc::channel();
            let caller = {
                let stop = Arc::clone(&stop);
                std::thread::spawn(move || {
                    started.recv().expect("first retarget");
                    assert_eq!(call_stub(stub), 2);
                    ready.send(()).expect("writer waiting");
                    let mut calls = 1u64;
                    while !stop.load(Ordering::Relaxed) {
                        let got = call_stub(stub);
                        assert!(got == 1 || got == 2, "stub returned {got}");
                        calls += 1;
                    }
                    calls
                })
            };
            for i in 0..200_000 {
                block.retarget(
                    stub,
                    if i % 2 == 0 {
                        two as *const () as usize
                    } else {
                        one as *const () as usize
                    },
                );
                if i == 0 {
                    start.send(()).expect("caller waiting");
                    called.recv().expect("first call");
                }
            }
            stop.store(true, Ordering::Relaxed);
            assert!(caller.join().expect("caller thread") > 0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_stub_displacement_reaches_its_own_slot() {
        for i in 0..STUBS_PER_BLOCK {
            let stub = 0x7ff6_0000_0000 + i * STUB_LEN;
            assert_eq!(stub_slot(stub), stub + PAGE);
        }
        assert_eq!(STUBS_PER_BLOCK, 512);
    }

    #[test]
    fn the_window_is_aligned_reachable_and_clamped() {
        let granularity = 0x1_0000;
        let site = 0x7ff6_1234_5678;
        let (low, high) = reach_window(site, granularity, 0x1_0000, 0x7fff_fffe_ffff).unwrap();
        assert_eq!(low % granularity, 0);
        assert_eq!(high % granularity, 0);
        assert!(block_reachable_from(site, low));
        assert!(block_reachable_from(site, high - BLOCK_LEN));
        assert!(!block_reachable_from(site, low - 2 * REACH));

        // Near the bottom of the address space the window starts at the lowest address.
        let (low, _) = reach_window(0x10_0000, granularity, 0x1_0000, 0x7fff_fffe_ffff).unwrap();
        assert_eq!(low, 0x1_0000);
        // Near the top it ends at the highest application address.
        let top = 0x7fff_fffe_ffff;
        let (_, high) = reach_window(top - 0x1000, granularity, 0x1_0000, top).unwrap();
        assert_eq!(high, top + 1);
    }

    #[test]
    fn far_targets_are_out_of_reach() {
        let site = 0x7ff6_0000_0000;
        assert!(block_reachable_from(site, site + 0x1000_0000));
        assert!(!block_reachable_from(site, site + 0x9000_0000));
        assert!(!block_reachable_from(site, site - 0x9000_0000));
    }
}
