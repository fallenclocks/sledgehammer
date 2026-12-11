// Ported from fable-ext: tests/dummy-dx12-host/faulty-plugin/src/lib.rs @ fb986d3
// Rewritten against the dummy host's own test ABI instead of fablex-abi.

//! Fixture plugin that raises a genuine hardware `STATUS_ACCESS_VIOLATION`
//! (`0xC0000005`) from `on_present` once the host has presented [`FAULT_AT_FRAME`]
//! frames. It tests crash isolation and attribution: today CI checks the host dies
//! with that exception code; once `sledgehammer-seh` lands, the guarded call path
//! must catch it and name this plugin instead.

#![allow(unsafe_code)]

use dummy_host_api::{status, DummyHostApi, DummyPluginVTable, DUMMY_HOST_API_VERSION};

/// The first frame on which `on_present` faults.
pub const FAULT_AT_FRAME: u64 = 2;

/// Writes through an address in the never-mapped bottom 64 KiB, so the CPU raises
/// the access violation itself. Inline asm keeps Rust's own null-pointer checks
/// from aborting first.
#[inline(never)]
fn fault_now() {
    #[cfg(all(windows, target_arch = "x86_64"))]
    // SAFETY: Deliberately faults. The host (or a future SEH guard) handles the
    // exception; no Rust state is left half-updated because nothing follows the write.
    unsafe {
        core::arch::asm!(
            "mov byte ptr [rax], 0xAA",
            in("rax") 0x10usize,
            options(nostack, preserves_flags),
        );
    }
}

unsafe extern "C" fn on_present(frame: u64) -> u32 {
    if frame >= FAULT_AT_FRAME {
        fault_now();
    }
    status::OK
}

unsafe extern "C" fn on_unload() -> u32 {
    status::OK
}

/// Fixture entry point.
///
/// # Safety
///
/// `out` must be null or valid writable storage for a [`DummyPluginVTable`].
#[no_mangle]
pub unsafe extern "C" fn sh_dummy_plugin_entry(
    host: *const DummyHostApi,
    out: *mut DummyPluginVTable,
) -> u32 {
    if out.is_null() {
        return status::INVALID_ARGUMENT;
    }
    if !host.is_null() {
        // SAFETY: The host passes a valid `DummyHostApi` for the duration of this call.
        let api = unsafe { &*host };
        if api.version != DUMMY_HOST_API_VERSION {
            return status::VERSION_MISMATCH;
        }
        if let Some(log) = api.log {
            let msg = b"dummy_faulty_plugin loaded";
            // SAFETY: `msg` is valid for `msg.len()` bytes; `ctx` comes from the host.
            unsafe { log(api.ctx, msg.as_ptr(), msg.len()) };
        }
    }
    // SAFETY: Checked non-null above; the caller guarantees it is writable.
    unsafe {
        *out = DummyPluginVTable {
            on_present: Some(on_present),
            on_unload: Some(on_unload),
            ..DummyPluginVTable::empty()
        };
    }
    status::OK
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entry_fills_vtable_without_a_host() {
        let mut vt = DummyPluginVTable::empty();
        // SAFETY: `vt` is valid writable storage; a null host is allowed.
        let rc = unsafe { sh_dummy_plugin_entry(core::ptr::null(), &mut vt) };
        assert_eq!(rc, status::OK);
        assert!(vt.on_present.is_some());
        assert!(vt.on_unload.is_some());
    }

    #[test]
    fn does_not_fault_before_its_frame() {
        // SAFETY: Frames below FAULT_AT_FRAME return without touching memory.
        assert_eq!(unsafe { on_present(FAULT_AT_FRAME - 1) }, status::OK);
    }
}
