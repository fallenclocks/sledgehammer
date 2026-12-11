//! Fault attribution for the host's plugin calls, through `sledgehammer-seh`.
//!
//! Every call into a plugin runs inside `sledgehammer_seh::guarded`, named after the
//! plugin and the callback. The guard never recovers: it reports the fault to
//! [`on_fault`] and lets the exception continue. With no game handler in the way, it
//! then reaches [`unhandled_filter`], which prints the attribution and exits with
//! [`EXIT_ATTRIBUTED`]. A fault that reaches the filter with no attribution keeps
//! the default behaviour, so the process dies with the raw exception code and CI
//! can tell the two apart.
//!
//! Both callbacks run on the crash path, so they don't allocate or lock: the
//! attribution is kept in atomics and printed with `WriteFile` from stack buffers.

#![allow(unsafe_code)]

use std::ffi::{c_char, CStr};
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

use windows::Win32::Storage::FileSystem::WriteFile;
use windows::Win32::System::Console::{GetStdHandle, STD_ERROR_HANDLE};
use windows::Win32::System::Diagnostics::Debug::{
    SetUnhandledExceptionFilter, EXCEPTION_CONTINUE_SEARCH, EXCEPTION_POINTERS,
};
use windows::Win32::System::Threading::ExitProcess;

/// Exit code when a fault was attributed to a plugin callback.
pub const EXIT_ATTRIBUTED: u32 = 3;

static OWNER: AtomicUsize = AtomicUsize::new(0);
static SITE: AtomicUsize = AtomicUsize::new(0);
static CODE: AtomicU32 = AtomicU32::new(0);
static THREAD: AtomicU32 = AtomicU32::new(0);

fn on_fault(record: &sledgehammer_seh::FaultRecord<'_>) {
    // The owner and site strings live in the host's `Plugin` and in statics, which
    // outlive the process's last moments.
    OWNER.store(record.owner.as_ptr() as usize, Ordering::Release);
    SITE.store(record.site.as_ptr() as usize, Ordering::Release);
    CODE.store(record.exception_code, Ordering::Release);
    THREAD.store(record.thread_id, Ordering::Release);
}

fn on_guard_exit(thread_id: u32) {
    // The fault was handled somewhere and did not end the process: drop the claim.
    if THREAD.load(Ordering::Acquire) == thread_id {
        OWNER.store(0, Ordering::Release);
    }
}

fn write_stderr(bytes: &[u8]) {
    // SAFETY: Writes a valid byte slice to this process's stderr handle.
    unsafe {
        if let Ok(handle) = GetStdHandle(STD_ERROR_HANDLE) {
            let _ = WriteFile(handle, Some(bytes), None, None);
        }
    }
}

fn hex_u32(value: u32) -> [u8; 10] {
    let mut out = *b"0x00000000";
    for i in 0..8 {
        let nibble = ((value >> ((7 - i) * 4)) & 0xF) as u8;
        out[2 + i] = if nibble < 10 {
            b'0' + nibble
        } else {
            b'A' + nibble - 10
        };
    }
    out
}

unsafe extern "system" fn unhandled_filter(_info: *const EXCEPTION_POINTERS) -> i32 {
    let owner = OWNER.load(Ordering::Acquire);
    if owner == 0 {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    let site = SITE.load(Ordering::Acquire);
    // SAFETY: Both pointers came from live `CStr`s in `on_fault` (see there).
    let (owner, site) = unsafe {
        (
            CStr::from_ptr(owner as *const c_char),
            CStr::from_ptr(site as *const c_char),
        )
    };
    write_stderr(b"dummy-dx12-host: fault ");
    write_stderr(&hex_u32(CODE.load(Ordering::Acquire)));
    write_stderr(b" attributed to ");
    write_stderr(owner.to_bytes());
    write_stderr(b" in ");
    write_stderr(site.to_bytes());
    write_stderr(b"\n");
    // SAFETY: Ends the process; nothing runs after this.
    unsafe { ExitProcess(EXIT_ATTRIBUTED) }
}

/// Installs the fault hooks and the unhandled-exception filter.
pub fn install() {
    sledgehammer_seh::install_hooks(sledgehammer_seh::FaultHooks {
        on_fault,
        on_guard_exit,
    });
    // SAFETY: Installs a filter function that lives for the whole process.
    unsafe { SetUnhandledExceptionFilter(Some(unhandled_filter)) };
}

#[cfg(test)]
mod tests {
    use super::hex_u32;

    #[test]
    fn formats_exception_codes() {
        assert_eq!(&hex_u32(0xC000_0005), b"0xC0000005");
        assert_eq!(&hex_u32(0), b"0x00000000");
    }
}
