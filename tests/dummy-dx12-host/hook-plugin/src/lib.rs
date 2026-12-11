//! Fixture plugin that detours the dummy host's `get_health` (+900) and
//! `apply_damage` (halves the damage) and restores both on unload.
//!
//! The patch here is a deliberately tiny, test-only one that only understands the
//! host's marked targets (a 7-byte marker NOP then `jmp rel32` to the body). It
//! proves the host, the plugin load path and CI work end to end. Once
//! `sledgehammer-hook` lands, this plugin switches to its `HookBackend` and the
//! host's harder targets (short, pre-detoured, RIP-relative) become its tests.

#![allow(unsafe_code)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use dummy_host_api::{status, DummyHostApi, DummyPluginVTable, DUMMY_HOST_API_VERSION};

/// First six bytes of every marked target; the seventh is the target's index.
pub const MARKER_PREFIX: [u8; 6] = [0x0F, 0x1F, 0x80, 0x58, 0x4C, 0x42];

/// Bytes the detour overwrites: the 7-byte marker plus the 5-byte `jmp rel32`.
pub const PATCH_LEN: usize = 12;

type TargetFn = unsafe extern "C" fn(u64, u64, u64, u64) -> u64;

static ORIGINAL_HEALTH: AtomicUsize = AtomicUsize::new(0);
static ORIGINAL_DAMAGE: AtomicUsize = AtomicUsize::new(0);

/// Patched targets and their saved bytes, restored by `on_unload`.
static PATCHED: Mutex<Vec<(usize, [u8; PATCH_LEN])>> = Mutex::new(Vec::new());

unsafe extern "C" fn health_detour(a: u64, b: u64, c: u64, d: u64) -> u64 {
    let original = ORIGINAL_HEALTH.load(Ordering::Acquire);
    // SAFETY: Set to the target's body (same signature) before the patch went live.
    let original: TargetFn = unsafe { core::mem::transmute::<usize, TargetFn>(original) };
    // SAFETY: Calls the host's own function with the caller's arguments.
    let base = unsafe { original(a, b, c, d) };
    base + 900
}

unsafe extern "C" fn damage_detour(target: u64, amount: u64, c: u64, d: u64) -> u64 {
    let original = ORIGINAL_DAMAGE.load(Ordering::Acquire);
    // SAFETY: Set to the target's body (same signature) before the patch went live.
    let original: TargetFn = unsafe { core::mem::transmute::<usize, TargetFn>(original) };
    // SAFETY: Calls the host's own function with halved damage.
    unsafe { original(target, amount / 2, c, d) }
}

/// Reads a marked target's prologue and returns the absolute address of its body.
pub fn body_from_prologue(addr: usize, prologue: &[u8; PATCH_LEN]) -> Option<usize> {
    if prologue[..6] != MARKER_PREFIX || prologue[7] != 0xE9 {
        return None;
    }
    let rel = i32::from_le_bytes([prologue[8], prologue[9], prologue[10], prologue[11]]);
    Some(
        addr.wrapping_add(PATCH_LEN)
            .wrapping_add_signed(rel as isize),
    )
}

/// `mov rax, imm64; jmp rax`. RAX is volatile and carries no argument on entry.
pub fn abs_jump(dest: usize) -> [u8; PATCH_LEN] {
    let mut out = [0u8; PATCH_LEN];
    out[0] = 0x48;
    out[1] = 0xB8;
    out[2..10].copy_from_slice(&(dest as u64).to_le_bytes());
    out[10] = 0xFF;
    out[11] = 0xE0;
    out
}

#[cfg(windows)]
mod mem {
    use core::ffi::c_void;

    const PAGE_EXECUTE_READWRITE: u32 = 0x40;

    #[link(name = "kernel32")]
    extern "system" {
        fn VirtualProtect(addr: *const c_void, size: usize, new: u32, old: *mut u32) -> i32;
        fn FlushInstructionCache(process: *mut c_void, addr: *const c_void, size: usize) -> i32;
        fn GetCurrentProcess() -> *mut c_void;
    }

    /// Overwrites code bytes in this process.
    ///
    /// # Safety
    ///
    /// `addr` must point to `bytes.len()` bytes of code that no thread is executing.
    pub unsafe fn write_code(addr: usize, bytes: &[u8]) -> Result<(), String> {
        let mut old = 0u32;
        // SAFETY: `addr` is a code address in this image, per the caller.
        let ok = unsafe {
            VirtualProtect(
                addr as *const c_void,
                bytes.len(),
                PAGE_EXECUTE_READWRITE,
                &mut old,
            )
        };
        if ok == 0 {
            return Err(format!("VirtualProtect({addr:#x}) failed"));
        }
        // SAFETY: The range is now writable and the caller guarantees no thread runs it.
        unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), addr as *mut u8, bytes.len()) };
        let mut ignored = 0u32;
        // SAFETY: Restores the original protection on the same range, then flushes it.
        unsafe {
            VirtualProtect(addr as *const c_void, bytes.len(), old, &mut ignored);
            FlushInstructionCache(GetCurrentProcess(), addr as *const c_void, bytes.len());
        }
        Ok(())
    }
}

#[cfg(not(windows))]
mod mem {
    /// Code patching is Windows-only; other targets build the crate for tests only.
    ///
    /// # Safety
    ///
    /// Never patches anything.
    pub unsafe fn write_code(_addr: usize, _bytes: &[u8]) -> Result<(), String> {
        Err("code patching needs Windows".into())
    }
}

struct Host<'a>(&'a DummyHostApi);

impl Host<'_> {
    fn log(&self, msg: &str) {
        if let Some(log) = self.0.log {
            // SAFETY: `msg` is valid for its length; `ctx` comes from the host.
            unsafe { log(self.0.ctx, msg.as_ptr(), msg.len()) };
        }
    }

    fn find(&self, name: &str) -> Option<usize> {
        let find = self.0.find_target?;
        // SAFETY: `name` is valid for its length; `ctx` comes from the host.
        let addr = unsafe { find(self.0.ctx, name.as_ptr(), name.len()) };
        (addr != 0).then_some(addr)
    }
}

fn hook(host: &Host<'_>, name: &str, detour: usize, original: &AtomicUsize) -> Result<(), String> {
    let addr = host
        .find(name)
        .ok_or_else(|| format!("no target named {name}"))?;
    let mut saved = [0u8; PATCH_LEN];
    // SAFETY: The host returned a live code address with at least PATCH_LEN bytes.
    unsafe { core::ptr::copy_nonoverlapping(addr as *const u8, saved.as_mut_ptr(), PATCH_LEN) };
    let body = body_from_prologue(addr, &saved)
        .ok_or_else(|| format!("{name} at {addr:#x} has no marked prologue: {saved:02X?}"))?;
    original.store(body, Ordering::Release);
    // SAFETY: The host calls the entry point on its only running thread.
    unsafe { mem::write_code(addr, &abs_jump(detour))? };
    PATCHED
        .lock()
        .map_err(|_| "patch list poisoned".to_string())?
        .push((addr, saved));
    host.log(&format!(
        "dummy_hook_plugin hooked {name} at {addr:#x} (body {body:#x})"
    ));
    Ok(())
}

unsafe extern "C" fn on_unload() -> u32 {
    let Ok(mut patched) = PATCHED.lock() else {
        return status::FAILED;
    };
    let mut rc = status::OK;
    for (addr, saved) in patched.drain(..).rev() {
        // SAFETY: Restores the exact bytes saved from this address; the host
        // unloads plugins from its only running thread.
        if unsafe { mem::write_code(addr, &saved) }.is_err() {
            rc = status::FAILED;
        }
    }
    rc
}

/// Fixture entry point.
///
/// # Safety
///
/// `host` must be a valid [`DummyHostApi`] and `out` valid writable storage for a
/// [`DummyPluginVTable`]. The host must call this from its only running thread.
#[no_mangle]
pub unsafe extern "C" fn sh_dummy_plugin_entry(
    host: *const DummyHostApi,
    out: *mut DummyPluginVTable,
) -> u32 {
    if host.is_null() || out.is_null() {
        return status::INVALID_ARGUMENT;
    }
    // SAFETY: Checked non-null; the host keeps it valid for this call.
    let api = unsafe { &*host };
    if api.version != DUMMY_HOST_API_VERSION
        || (api.struct_size as usize) < core::mem::size_of::<DummyHostApi>()
    {
        return status::VERSION_MISMATCH;
    }
    let host = Host(api);
    let installed = hook(
        &host,
        "get_health",
        health_detour as TargetFn as usize,
        &ORIGINAL_HEALTH,
    )
    .and_then(|()| {
        hook(
            &host,
            "apply_damage",
            damage_detour as TargetFn as usize,
            &ORIGINAL_DAMAGE,
        )
    });
    if let Err(why) = installed {
        host.log(&format!("dummy_hook_plugin: {why}"));
        // SAFETY: Undoes whatever was patched before the failure.
        unsafe { on_unload() };
        return status::NOT_FOUND;
    }
    // SAFETY: Checked non-null above; the caller guarantees it is writable.
    unsafe {
        *out = DummyPluginVTable {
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
    fn decodes_marked_prologue() {
        // Marker for target 1, then `jmp +0x20`.
        let p = [
            0x0F, 0x1F, 0x80, 0x58, 0x4C, 0x42, 0x01, 0xE9, 0x20, 0, 0, 0,
        ];
        assert_eq!(body_from_prologue(0x1000, &p), Some(0x1000 + 12 + 0x20));
        let back = [
            0x0F, 0x1F, 0x80, 0x58, 0x4C, 0x42, 0x02, 0xE9, 0xF0, 0xFF, 0xFF, 0xFF,
        ];
        assert_eq!(body_from_prologue(0x1000, &back), Some(0x1000 + 12 - 0x10));
    }

    #[test]
    fn rejects_unmarked_prologue() {
        let p = [
            0x48, 0x89, 0x5C, 0x24, 0x08, 0x57, 0x48, 0x83, 0xEC, 0x20, 0x90, 0x90,
        ];
        assert_eq!(body_from_prologue(0x1000, &p), None);
    }

    #[test]
    fn encodes_absolute_jump() {
        let j = abs_jump(0x1122_3344_5566_7788);
        assert_eq!(
            j,
            [0x48, 0xB8, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0xFF, 0xE0]
        );
    }

    #[test]
    fn entry_rejects_null_host() {
        let mut vt = DummyPluginVTable::empty();
        // SAFETY: A null host is rejected before anything is dereferenced.
        let rc = unsafe { sh_dummy_plugin_entry(core::ptr::null(), &mut vt) };
        assert_eq!(rc, status::INVALID_ARGUMENT);
    }
}
