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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entry_name_is_nul_terminated() {
        assert_eq!(DUMMY_PLUGIN_ENTRY.last(), Some(&0));
        assert!(!DUMMY_PLUGIN_ENTRY[..DUMMY_PLUGIN_ENTRY.len() - 1].contains(&0));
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
