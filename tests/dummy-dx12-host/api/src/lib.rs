//! Test-only C ABI between `dummy-dx12-host` and its fixture plugins.
//!
//! This is not Sledgehammer's ABI and not any framework's mod ABI. It exists so the
//! host's fixture plugins can be loaded, driven from the frame loop and unloaded
//! before the proxy and runtime crates exist. Frameworks never see it.

#![no_std]
#![forbid(unsafe_code)]

use core::ffi::c_void;

/// Layout version of [`DummyHostApi`] and [`DummyPluginVTable`].
pub const DUMMY_HOST_API_VERSION: u32 = 1;

/// Name of the entry point every fixture plugin exports, NUL-terminated.
pub const DUMMY_PLUGIN_ENTRY: &[u8] = b"sh_dummy_plugin_entry\0";

/// Status codes returned across this ABI.
pub mod status {
    /// Success.
    pub const OK: u32 = 0;
    /// A null or malformed argument.
    pub const INVALID_ARGUMENT: u32 = 1;
    /// The host API version or size is not supported.
    pub const VERSION_MISMATCH: u32 = 2;
    /// A named hook target does not exist.
    pub const NOT_FOUND: u32 = 3;
    /// The plugin failed for its own reasons (details in the log).
    pub const FAILED: u32 = 4;
}

/// Writes one UTF-8 log line. `msg` is not NUL-terminated.
pub type LogFn = unsafe extern "C" fn(ctx: *mut c_void, msg: *const u8, len: usize);

/// Returns the address of a named hook target in the host, or 0.
pub type FindTargetFn =
    unsafe extern "C" fn(ctx: *mut c_void, name: *const u8, len: usize) -> usize;

/// Functions the host gives a plugin. Valid until the plugin's `on_unload` returns.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct DummyHostApi {
    /// `size_of::<DummyHostApi>()` as the host built it.
    pub struct_size: u32,
    /// [`DUMMY_HOST_API_VERSION`] as the host built it.
    pub version: u32,
    /// Opaque host context passed back to every callback.
    pub ctx: *mut c_void,
    /// Logging callback.
    pub log: Option<LogFn>,
    /// Hook-target lookup by name (see `dummy-dx12-host`'s target table).
    pub find_target: Option<FindTargetFn>,
}

/// Called by the host after each `Present`, with the number of frames presented so far.
pub type OnPresentFn = unsafe extern "C" fn(frame: u64) -> u32;

/// Called once before the host frees the plugin.
pub type OnUnloadFn = unsafe extern "C" fn() -> u32;

/// Callbacks a plugin fills in from its entry point.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct DummyPluginVTable {
    /// `size_of::<DummyPluginVTable>()` as the plugin built it.
    pub struct_size: u32,
    /// [`DUMMY_HOST_API_VERSION`] as the plugin built it.
    pub version: u32,
    /// Per-frame callback, if any.
    pub on_present: Option<OnPresentFn>,
    /// Unload callback, if any.
    pub on_unload: Option<OnUnloadFn>,
}

impl DummyPluginVTable {
    /// A vtable with no callbacks, for the host to pass to the entry point.
    pub const fn empty() -> Self {
        Self {
            struct_size: core::mem::size_of::<Self>() as u32,
            version: DUMMY_HOST_API_VERSION,
            on_present: None,
            on_unload: None,
        }
    }
}

/// Signature of [`DUMMY_PLUGIN_ENTRY`].
pub type PluginEntryFn =
    unsafe extern "C" fn(host: *const DummyHostApi, out: *mut DummyPluginVTable) -> u32;

/// Name of the data export through which the host hands its hook-primitive fixtures to
/// a test core loaded into it, NUL-terminated. A process that lacks it (a real game) has
/// no such fixtures.
pub const DUMMY_PRIMITIVES_EXPORT: &[u8] = b"sh_dummy_primitives\0";

/// Layout version of [`DummyPrimitives`].
pub const DUMMY_PRIMITIVES_VERSION: u32 = 1;

/// Signature shared by the host's assembly hook targets (Win64, four integer arguments).
pub type PrimitiveTargetFn = unsafe extern "C" fn(u64, u64, u64, u64) -> u64;

/// Constructs a `DummyPlayer` (0) or a `DummyVehicle` (1) in the host's one-object buffer
/// and returns it as a `DummyEntity*`.
pub type RttiMakeFn = unsafe extern "C" fn(which: i32) -> *mut c_void;

/// Destroys the entity in the buffer through its virtual destructor.
pub type RttiDestroyFn = unsafe extern "C" fn(entity: *mut c_void);

/// A virtual call of `kind()` on an entity that the compiler cannot resolve statically.
pub type RttiCallKindFn = unsafe extern "C" fn(entity: *const c_void) -> i32;

/// `typeid(*entity)` or `dynamic_cast` checked against the class `which` names
/// (0 player, 1 vehicle): 1 when it matches, 0 when not.
pub type RttiQueryFn = unsafe extern "C" fn(entity: *const c_void, which: i32) -> i32;

/// The host's static RTTI objects: 0 player, 1 vehicle, 2 car, 3 the car's
/// `DummyDriveable` subobject.
pub type RttiObjectFn = unsafe extern "C" fn(which: i32) -> *const c_void;

/// `kind()` of a static object (`which` as in [`RttiObjectFn`], 0..=2).
pub type RttiKindFn = unsafe extern "C" fn(which: i32) -> i32;

/// What [`DummyPrimitives::detour`] returns.
pub const PRIMITIVES_DETOUR_RESULT: u64 = 777;

/// Length in bytes of [`DummyPrimitives::caller`].
pub const PRIMITIVES_CALLER_LEN: usize = 14;

/// Length in bytes of [`DummyPrimitives::straddle`].
pub const PRIMITIVES_STRADDLE_LEN: usize = 70;

/// The host's fixtures for proving the hook primitives in a running process. Exported
/// as [`DUMMY_PRIMITIVES_EXPORT`]. A `None` entry is a fixture this build of the host
/// does not have (the RTTI ones need an MSVC build).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct DummyPrimitives {
    /// `size_of::<DummyPrimitives>()` as the host built it.
    pub struct_size: u32,
    /// [`DUMMY_PRIMITIVES_VERSION`] as the host built it.
    pub version: u32,
    /// Returns 100; a 12-byte marked prologue.
    pub get_health: Option<PrimitiveTargetFn>,
    /// Returns its second argument; a 12-byte marked prologue.
    pub apply_damage: Option<PrimitiveTargetFn>,
    /// Calls `apply_damage` with its own arguments. Its one `E8` is at +4, so the
    /// operand sits inside one cache line. [`PRIMITIVES_CALLER_LEN`] bytes, with unwind
    /// information.
    pub caller: Option<PrimitiveTargetFn>,
    /// Calls `get_health`. Its one `E8` is at +60 of a 64-byte-aligned start, so the
    /// operand crosses a cache line. [`PRIMITIVES_STRADDLE_LEN`] bytes, with unwind
    /// information.
    pub straddle: Option<PrimitiveTargetFn>,
    /// Returns [`PRIMITIVES_DETOUR_RESULT`]. In the host's own image, so a `rel32` call
    /// in the host reaches it.
    pub detour: Option<PrimitiveTargetFn>,
    /// See [`RttiMakeFn`].
    pub rtti_make: Option<RttiMakeFn>,
    /// See [`RttiDestroyFn`].
    pub rtti_destroy: Option<RttiDestroyFn>,
    /// See [`RttiCallKindFn`].
    pub rtti_call_kind: Option<RttiCallKindFn>,
    /// `typeid` check, see [`RttiQueryFn`].
    pub rtti_typeid_is: Option<RttiQueryFn>,
    /// `dynamic_cast` check, see [`RttiQueryFn`].
    pub rtti_cast_ok: Option<RttiQueryFn>,
    /// See [`RttiObjectFn`].
    pub rtti_object: Option<RttiObjectFn>,
    /// See [`RttiKindFn`].
    pub rtti_kind: Option<RttiKindFn>,
}

/// Name of the data export through which the host hands its save fixtures to a test
/// core loaded into it, NUL-terminated (see [`DummyLifecycle`]).
pub const DUMMY_LIFECYCLE_EXPORT: &[u8] = b"sh_dummy_lifecycle\0";

/// Layout version of [`DummyLifecycle`].
pub const DUMMY_LIFECYCLE_VERSION: u32 = 1;

/// Signature of the host's save fixtures: one integer in, one out.
pub type LifecycleFn = extern "C" fn(u64) -> u64;

/// The functions the host saves, loads and logs through when it runs with
/// `--save-every` and `--log-every`. A test core compares them with what the
/// operating-system labels found: `save_game` and `write_save_file` must be found for
/// saves, `write_log` (a decoy that writes and reads other files through the same
/// helpers) must not.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct DummyLifecycle {
    /// `size_of::<DummyLifecycle>()` as the host built it.
    pub struct_size: u32,
    /// [`DUMMY_LIFECYCLE_VERSION`] as the host built it.
    pub version: u32,
    /// Writes one save: calls `write_save_file`, from one of two callers.
    pub save_game: Option<LifecycleFn>,
    /// Writes `saves\slot<n>.sav` next to the host EXE.
    pub write_save_file: Option<LifecycleFn>,
    /// Reads a save back: calls `read_save_file`.
    pub load_game: Option<LifecycleFn>,
    /// Reads `saves\slot<n>.sav`.
    pub read_save_file: Option<LifecycleFn>,
    /// The decoy: writes and reads `logs\host.log` next to the host EXE.
    pub write_log: Option<LifecycleFn>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entry_name_is_nul_terminated() {
        assert_eq!(DUMMY_PLUGIN_ENTRY.last(), Some(&0));
        assert!(!DUMMY_PLUGIN_ENTRY[..DUMMY_PLUGIN_ENTRY.len() - 1].contains(&0));
    }

    #[test]
    fn primitives_export_name_is_nul_terminated() {
        assert_eq!(DUMMY_PRIMITIVES_EXPORT.last(), Some(&0));
        assert!(!DUMMY_PRIMITIVES_EXPORT[..DUMMY_PRIMITIVES_EXPORT.len() - 1].contains(&0));
    }

    #[test]
    fn empty_vtable_reports_its_own_size() {
        let vt = DummyPluginVTable::empty();
        assert_eq!(
            vt.struct_size as usize,
            core::mem::size_of::<DummyPluginVTable>()
        );
        assert_eq!(vt.version, DUMMY_HOST_API_VERSION);
    }
}
