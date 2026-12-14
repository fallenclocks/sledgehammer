//! The fixtures the self-test's `primitives` scenario uses to prove the hook primitives
//! inside a running process, handed to the test core through one data export,
//! `sh_dummy_primitives` (see `dummy_host_api::DummyPrimitives`). `build.rs` exports it.
//!
//! The assembly functions are in [`crate::targets`]; the RTTI helpers are in
//! `cpp/rtti_classes.cpp` and only exist in an MSVC build.

#![allow(unsafe_code)]

use dummy_host_api::{DummyPrimitives, DUMMY_PRIMITIVES_VERSION};

#[cfg(sh_rtti_fixture)]
extern "C" {
    fn sh_dummy_rtti_make(which: i32) -> *mut core::ffi::c_void;
    fn sh_dummy_rtti_destroy(entity: *mut core::ffi::c_void);
    fn sh_dummy_rtti_call_kind(entity: *const core::ffi::c_void) -> i32;
    fn sh_dummy_rtti_typeid_is(entity: *const core::ffi::c_void, which: i32) -> i32;
    fn sh_dummy_rtti_cast_ok(entity: *const core::ffi::c_void, which: i32) -> i32;
    fn sh_dummy_rtti_object(which: i32) -> *const core::ffi::c_void;
    fn sh_dummy_rtti_kind(which: i32) -> i32;
}

#[cfg(all(windows, target_arch = "x86_64"))]
use crate::targets::{
    sh_dummy_apply_damage, sh_dummy_caller, sh_dummy_detour, sh_dummy_get_health, sh_dummy_straddle,
};

macro_rules! rtti {
    ($f:ident) => {{
        #[cfg(sh_rtti_fixture)]
        let f = Some($f as _);
        #[cfg(not(sh_rtti_fixture))]
        let f = None;
        f
    }};
}

/// The table the test core finds with `GetProcAddress` on the host EXE.
// Exported by name (build.rs); the test core reads it, nothing writes it.
#[no_mangle]
#[allow(non_upper_case_globals)]
#[cfg(all(windows, target_arch = "x86_64"))]
pub static sh_dummy_primitives: DummyPrimitives = DummyPrimitives {
    struct_size: core::mem::size_of::<DummyPrimitives>() as u32,
    version: DUMMY_PRIMITIVES_VERSION,
    get_health: Some(sh_dummy_get_health),
    apply_damage: Some(sh_dummy_apply_damage),
    caller: Some(sh_dummy_caller),
    straddle: Some(sh_dummy_straddle),
    detour: Some(sh_dummy_detour),
    rtti_make: rtti!(sh_dummy_rtti_make),
    rtti_destroy: rtti!(sh_dummy_rtti_destroy),
    rtti_call_kind: rtti!(sh_dummy_rtti_call_kind),
    rtti_typeid_is: rtti!(sh_dummy_rtti_typeid_is),
    rtti_cast_ok: rtti!(sh_dummy_rtti_cast_ok),
    rtti_object: rtti!(sh_dummy_rtti_object),
    rtti_kind: rtti!(sh_dummy_rtti_kind),
};

/// Checks the fixtures' layout the scenario relies on, so a toolchain that lays them
/// out differently fails here, in the host's own self-check, rather than in the test
/// core.
#[cfg(all(windows, target_arch = "x86_64"))]
pub fn check_layout() -> Result<(), String> {
    use dummy_host_api::PRIMITIVES_DETOUR_RESULT;

    let caller = sh_dummy_caller as dummy_host_api::PrimitiveTargetFn as usize;
    let straddle = sh_dummy_straddle as dummy_host_api::PrimitiveTargetFn as usize;
    // SAFETY: Both functions are at least this long (see targets.rs).
    let (c, s) = unsafe {
        (
            *((caller + 4) as *const u8),
            *((straddle + 60) as *const u8),
        )
    };
    if c != 0xE8 || s != 0xE8 {
        return Err(format!(
            "primitives fixtures: expected E8 at caller+4 and straddle+60, found {c:#04x} and {s:#04x}"
        ));
    }
    if (caller + 5) % 64 > 60 {
        return Err(format!(
            "primitives fixtures: caller's operand at {:#x} crosses a cache line",
            caller + 5
        ));
    }
    if (straddle + 61) % 64 <= 60 {
        return Err(format!(
            "primitives fixtures: straddle's operand at {:#x} does not cross a cache line",
            straddle + 61
        ));
    }
    let f = core::hint::black_box(sh_dummy_caller as dummy_host_api::PrimitiveTargetFn);
    // SAFETY: Win64 functions of this signature, defined in targets.rs.
    let (via_caller, detour) = unsafe { (f(1, 50, 0, 0), sh_dummy_detour(0, 0, 0, 0)) };
    if via_caller != 50 || detour != PRIMITIVES_DETOUR_RESULT {
        return Err(format!(
            "primitives fixtures: caller returned {via_caller} (want 50), detour {detour} (want {PRIMITIVES_DETOUR_RESULT})"
        ));
    }
    println!("dummy-dx12-host: primitives fixtures ok");
    Ok(())
}
