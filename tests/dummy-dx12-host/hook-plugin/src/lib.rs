//! Fixture plugin that hooks the dummy host through `sledgehammer-hook`'s
//! platform backend (MinHook on Windows) and disables every hook on unload:
//!
//! - `get_health`: +900 (marked prologue, the easy case).
//! - `apply_damage`: halves the damage.
//! - `pre_detoured`: +1000. The target already jumps into another detour, so the
//!   backend must chain onto it (the result includes that detour's +1) and the
//!   plugin logs what `inspect_target` found there.
//! - `rip_relative`: +100. The trampoline must relocate a RIP-relative load.
//! - `short_ret`: a 3-byte function directly followed by another. The backend
//!   must refuse it; a hook there would corrupt `short_neighbor`.
//!
//! The host checks every result while the plugin is loaded and after it unloads.

#![allow(unsafe_code)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use dummy_host_api::{status, DummyHostApi, DummyPluginVTable, DUMMY_HOST_API_VERSION};
use sledgehammer_hook::{platform_backend, HookBackend};

type TargetFn = unsafe extern "C" fn(u64, u64, u64, u64) -> u64;

static ORIGINAL_HEALTH: AtomicUsize = AtomicUsize::new(0);
static ORIGINAL_DAMAGE: AtomicUsize = AtomicUsize::new(0);
static ORIGINAL_PRE_DETOURED: AtomicUsize = AtomicUsize::new(0);
static ORIGINAL_RIP_RELATIVE: AtomicUsize = AtomicUsize::new(0);

/// Enabled hook targets, disabled again by `on_unload`.
static HOOKED: Mutex<Vec<usize>> = Mutex::new(Vec::new());

/// Calls the trampoline stored in `slot`.
///
/// # Safety
///
/// `slot` must hold a trampoline for a function of [`TargetFn`]'s signature.
unsafe fn call_original(slot: &AtomicUsize, a: u64, b: u64, c: u64, d: u64) -> u64 {
    let original = slot.load(Ordering::Acquire);
    // SAFETY: Set from `HookBackend::create` for a target of this signature, per the caller.
    let original: TargetFn = unsafe { core::mem::transmute::<usize, TargetFn>(original) };
    // SAFETY: Runs the host's original code with the caller's arguments.
    unsafe { original(a, b, c, d) }
}

unsafe extern "C" fn health_detour(a: u64, b: u64, c: u64, d: u64) -> u64 {
    // SAFETY: The slot holds `get_health`'s trampoline.
    unsafe { call_original(&ORIGINAL_HEALTH, a, b, c, d) + 900 }
}

unsafe extern "C" fn damage_detour(target: u64, amount: u64, c: u64, d: u64) -> u64 {
    // SAFETY: The slot holds `apply_damage`'s trampoline.
    unsafe { call_original(&ORIGINAL_DAMAGE, target, amount / 2, c, d) }
}

unsafe extern "C" fn pre_detoured_detour(a: u64, b: u64, c: u64, d: u64) -> u64 {
    // SAFETY: The slot holds `pre_detoured`'s trampoline.
    unsafe { call_original(&ORIGINAL_PRE_DETOURED, a, b, c, d) + 1000 }
}

unsafe extern "C" fn rip_relative_detour(a: u64, b: u64, c: u64, d: u64) -> u64 {
    // SAFETY: The slot holds `rip_relative`'s trampoline.
    unsafe { call_original(&ORIGINAL_RIP_RELATIVE, a, b, c, d) + 100 }
}

/// No-op detour for the target the backend must refuse.
unsafe extern "C" fn refused_detour(_a: u64, _b: u64, _c: u64, _d: u64) -> u64 {
    0xBAD
}

struct Host<'a>(&'a DummyHostApi);

impl Host<'_> {
    fn log(&self, msg: &str) {
        if let Some(log) = self.0.log {
            // SAFETY: `msg` is valid for its length; `ctx` comes from the host.
            unsafe { log(self.0.ctx, msg.as_ptr(), msg.len()) };
        }
    }

    fn find(&self, name: &str) -> Result<usize, String> {
        let find = self.0.find_target.ok_or("host has no find_target")?;
        // SAFETY: `name` is valid for its length; `ctx` comes from the host.
        let addr = unsafe { find(self.0.ctx, name.as_ptr(), name.len()) };
        if addr == 0 {
            Err(format!("no target named {name}"))
        } else {
            Ok(addr)
        }
    }
}

fn hook(
    host: &Host<'_>,
    backend: &dyn HookBackend,
    name: &str,
    detour: TargetFn,
    original: &AtomicUsize,
) -> Result<(), String> {
    let target = host.find(name)?;
    #[cfg(windows)]
    if let Some(existing) = sledgehammer_hook::inspect_target(target) {
        host.log(&format!(
            "dummy_hook_plugin: {name} already detoured: {existing}"
        ));
    }
    let trampoline = backend
        .create(target, detour as usize)
        .map_err(|e| format!("create {name}: {e}"))?;
    original.store(trampoline, Ordering::Release);
    backend
        .enable(target)
        .map_err(|e| format!("enable {name}: {e}"))?;
    HOOKED
        .lock()
        .map_err(|_| "hook list poisoned".to_string())?
        .push(target);
    host.log(&format!("dummy_hook_plugin hooked {name} at {target:#x}"));
    Ok(())
}

fn install(host: &Host<'_>) -> Result<(), String> {
    let backend = platform_backend();
    let backend = backend.as_ref();
    hook(host, backend, "get_health", health_detour, &ORIGINAL_HEALTH)?;
    hook(
        host,
        backend,
        "apply_damage",
        damage_detour,
        &ORIGINAL_DAMAGE,
    )?;
    hook(
        host,
        backend,
        "pre_detoured",
        pre_detoured_detour,
        &ORIGINAL_PRE_DETOURED,
    )?;
    hook(
        host,
        backend,
        "rip_relative",
        rip_relative_detour,
        &ORIGINAL_RIP_RELATIVE,
    )?;

    let short = host.find("short_ret")?;
    match backend.create(short, refused_detour as TargetFn as usize) {
        Err(e) => {
            host.log(&format!(
                "dummy_hook_plugin: short_ret refused as expected: {e}"
            ));
            Ok(())
        }
        Ok(_) => Err("the backend accepted the 3-byte short_ret".into()),
    }
}

unsafe extern "C" fn on_unload() -> u32 {
    let Ok(mut hooked) = HOOKED.lock() else {
        return status::FAILED;
    };
    let backend = platform_backend();
    let mut rc = status::OK;
    for target in hooked.drain(..).rev() {
        if backend.disable(target).is_err() {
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
/// [`DummyPluginVTable`].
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
    if let Err(why) = install(&host) {
        host.log(&format!("dummy_hook_plugin: {why}"));
        // SAFETY: Disables whatever was enabled before the failure.
        unsafe { on_unload() };
        return status::FAILED;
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
    fn entry_rejects_null_host() {
        let mut vt = DummyPluginVTable::empty();
        // SAFETY: A null host is rejected before anything is dereferenced.
        let rc = unsafe { sh_dummy_plugin_entry(core::ptr::null(), &mut vt) };
        assert_eq!(rc, status::INVALID_ARGUMENT);
    }

    #[test]
    fn unload_with_no_hooks_succeeds() {
        // SAFETY: Nothing is hooked, so this only drains an empty list.
        assert_eq!(unsafe { on_unload() }, status::OK);
    }
}
