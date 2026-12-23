//! Stand-ins for the few library functions that a frozen copy cannot run for real:
//! memory from the system, locks another thread may hold, time, and giving up.
//!
//! Every other library function runs as it is, as far as it gets without the system.

use crate::cpu::{Cpu, R8, R9, RAX, RCX, RDX};

use super::space::Space;

/// What stands in for a library function.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Library {
    /// `malloc(size)`.
    Allocate,
    /// `calloc(count, size)`.
    AllocateMany,
    /// `realloc(old, size)`.
    Reallocate,
    /// `HeapAlloc(heap, flags, size)`.
    HeapAllocate,
    /// `HeapReAlloc(heap, flags, old, size)`.
    HeapReallocate,
    /// `VirtualAlloc(address, size, ..)`: answered only when the system picks the address.
    MapPages,
    /// Copies `(to, from, bytes)`.
    Copy,
    /// Fills `(to, byte, bytes)`.
    Fill,
    /// Succeeds without doing anything and returns this.
    Answer(u64),
    /// Writes a time to where its first argument points.
    Time,
    /// Ends the run: the game has given up or thrown an exception.
    GiveUp,
}

/// Most bytes one call copies or fills.
const MAX_BLOCK: u64 = 1 << 24;
/// Bytes copied or filled that count as one instruction, so that a loop of large copies ends
/// like any other.
const BLOCK_PER_STEP: u64 = 32;
/// What a clock says in the copy.
const NOW: u64 = 1 << 40;

pub(crate) fn by_name(name: &str) -> Option<Library> {
    Some(match name {
        "malloc" | "_malloc_base" | "_aligned_malloc" => Library::Allocate,
        "calloc" | "_calloc_base" => Library::AllocateMany,
        "realloc" | "_realloc_base" | "_aligned_realloc" => Library::Reallocate,
        "HeapAlloc" | "RtlAllocateHeap" => Library::HeapAllocate,
        "HeapReAlloc" | "RtlReAllocateHeap" => Library::HeapReallocate,
        "VirtualAlloc" => Library::MapPages,
        "memcpy" | "memmove" => Library::Copy,
        "memset" => Library::Fill,
        "HeapFree" | "RtlFreeHeap" | "VirtualFree" => Library::Answer(1),
        "TryEnterCriticalSection"
        | "RtlTryEnterCriticalSection"
        | "TryAcquireSRWLockExclusive"
        | "RtlTryAcquireSRWLockExclusive"
        | "TryAcquireSRWLockShared"
        | "RtlTryAcquireSRWLockShared"
        | "SleepConditionVariableCS"
        | "SleepConditionVariableSRW"
        | "SetEvent"
        | "ResetEvent"
        | "ReleaseMutex"
        | "ReleaseSemaphore" => Library::Answer(1),
        "free"
        | "_free_base"
        | "_aligned_free"
        | "EnterCriticalSection"
        | "RtlEnterCriticalSection"
        | "LeaveCriticalSection"
        | "RtlLeaveCriticalSection"
        | "AcquireSRWLockExclusive"
        | "RtlAcquireSRWLockExclusive"
        | "AcquireSRWLockShared"
        | "RtlAcquireSRWLockShared"
        | "ReleaseSRWLockExclusive"
        | "RtlReleaseSRWLockExclusive"
        | "ReleaseSRWLockShared"
        | "RtlReleaseSRWLockShared"
        | "WakeConditionVariable"
        | "RtlWakeConditionVariable"
        | "WakeAllConditionVariable"
        | "RtlWakeAllConditionVariable"
        | "WaitForSingleObject"
        | "WaitForSingleObjectEx"
        | "Sleep"
        | "SleepEx"
        | "SwitchToThread"
        | "OutputDebugStringA"
        | "OutputDebugStringW" => Library::Answer(0),
        "QueryPerformanceCounter" | "RtlQueryPerformanceCounter" => Library::Time,
        "abort"
        | "exit"
        | "_exit"
        | "quick_exit"
        | "terminate"
        | "_assert"
        | "_wassert"
        | "_invoke_watson"
        | "_CxxThrowException"
        | "RaiseException"
        | "RtlRaiseException"
        | "RaiseFailFastException"
        | "RtlFailFast2"
        | "RtlUnwindEx"
        | "RtlRestoreContext"
        | "longjmp"
        | "ExitProcess"
        | "TerminateProcess"
        | "RtlExitUserProcess" => Library::GiveUp,
        _ => return None,
    })
}

/// Answers a call from the registers and leaves the result there. Returns what that costs,
/// in instructions, or `None` when the run ends here.
pub(crate) fn answer(library: Library, cpu: &mut Cpu, space: &mut Space<'_>) -> Option<u64> {
    let (a, b, c, d) = (cpu.gpr[RCX], cpu.gpr[RDX], cpu.gpr[R8], cpu.gpr[R9]);
    let mut cost = 1;
    let result = match library {
        Library::Allocate => space.allocate(a),
        Library::AllocateMany => space.allocate(a.saturating_mul(b)),
        Library::Reallocate => space.reallocate(a, b),
        Library::HeapAllocate => space.allocate(c),
        Library::HeapReallocate => space.reallocate(c, d),
        Library::MapPages if a == 0 => space.allocate(b),
        Library::MapPages => a,
        Library::Copy => {
            if c > MAX_BLOCK || !space.copy(a, b, c) {
                return None;
            }
            cost += c / BLOCK_PER_STEP;
            a
        }
        Library::Fill => {
            if c > MAX_BLOCK || !space.fill(a, b as u8, c) {
                return None;
            }
            cost += c / BLOCK_PER_STEP;
            a
        }
        Library::Answer(value) => value,
        Library::Time => {
            if !space.write(a, &NOW.to_le_bytes()) {
                return None;
            }
            1
        }
        Library::GiveUp => return None,
    };
    cpu.gpr[RAX] = result;
    Some(cost)
}
