//! Loads one fixture plugin through the test-only ABI in `dummy-host-api`, drives
//! its `on_present` from the frame loop and unloads it. Every call into the plugin
//! runs inside `sledgehammer-seh`'s guard, named after the plugin and the callback.

#![allow(unsafe_code)]

use core::ffi::c_void;
use std::ffi::{CStr, CString};
use std::path::Path;

use dummy_host_api::{
    status, DummyHostApi, DummyPluginVTable, PluginEntryFn, DUMMY_HOST_API_VERSION,
    DUMMY_PLUGIN_ENTRY,
};
use windows::core::{PCSTR, PCWSTR};
use windows::Win32::Foundation::{FreeLibrary, HMODULE};
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

unsafe extern "C" fn host_log(_ctx: *mut c_void, msg: *const u8, len: usize) {
    if msg.is_null() {
        return;
    }
    // SAFETY: The plugin passes `len` readable bytes at `msg`.
    let bytes = unsafe { core::slice::from_raw_parts(msg, len) };
    println!(
        "dummy-dx12-host: [plugin] {}",
        String::from_utf8_lossy(bytes)
    );
}

unsafe extern "C" fn host_find_target(_ctx: *mut c_void, name: *const u8, len: usize) -> usize {
    if name.is_null() {
        return 0;
    }
    // SAFETY: The plugin passes `len` readable bytes at `name`.
    let bytes = unsafe { core::slice::from_raw_parts(name, len) };
    core::str::from_utf8(bytes)
        .ok()
        .and_then(crate::targets::find)
        .map_or(0, |t| t.addr())
}

/// The host API handed to every plugin; it lives for the whole process.
struct StaticApi(DummyHostApi);

// SAFETY: The API is immutable and its `ctx` is null; the callbacks are thread-safe.
unsafe impl Sync for StaticApi {}

static HOST_API: StaticApi = StaticApi(DummyHostApi {
    struct_size: core::mem::size_of::<DummyHostApi>() as u32,
    version: DUMMY_HOST_API_VERSION,
    ctx: core::ptr::null_mut(),
    log: Some(host_log),
    find_target: Some(host_find_target),
});

/// A loaded fixture plugin.
pub struct Plugin {
    module: HMODULE,
    vtable: DummyPluginVTable,
    name: String,
    /// Owner name for fault attribution; must outlive every guarded call.
    owner: CString,
}

/// Status a guarded call returns when the callback panics instead of returning.
const PANICKED: i32 = -2;

fn guarded(owner: &CStr, site: &CStr, f: impl FnOnce() -> u32) -> u32 {
    sledgehammer_seh::guarded(owner, site, PANICKED, || f() as i32) as u32
}

impl Plugin {
    /// Loads the DLL and calls its entry point.
    pub fn load(path: &Path) -> Result<Self, String> {
        let name = path.file_name().map_or_else(
            || path.display().to_string(),
            |n| n.to_string_lossy().into_owned(),
        );
        let wide: Vec<u16> = path.as_os_str().encode_wide_nul();
        // SAFETY: `wide` is a NUL-terminated UTF-16 path.
        let module = unsafe { LoadLibraryW(PCWSTR(wide.as_ptr())) }
            .map_err(|e| format!("LoadLibraryW({}) failed: {e}", path.display()))?;
        // SAFETY: `DUMMY_PLUGIN_ENTRY` is NUL-terminated.
        let Some(entry) = (unsafe { GetProcAddress(module, PCSTR(DUMMY_PLUGIN_ENTRY.as_ptr())) })
        else {
            // SAFETY: Unloads the module this function just loaded.
            let _ = unsafe { FreeLibrary(module) };
            return Err(format!("{name} does not export sh_dummy_plugin_entry"));
        };
        // SAFETY: Fixture plugins export the entry with this exact signature.
        let entry = unsafe {
            core::mem::transmute::<unsafe extern "system" fn() -> isize, PluginEntryFn>(entry)
        };
        let owner = CString::new(name.clone()).unwrap_or_else(|_| c"plugin".to_owned());
        let mut vtable = DummyPluginVTable::empty();
        // SAFETY: `HOST_API` is static and `vtable` is writable storage.
        let rc = guarded(&owner, c"entry", || unsafe {
            entry(&HOST_API.0, &mut vtable)
        });
        if rc != status::OK {
            // SAFETY: As above.
            let _ = unsafe { FreeLibrary(module) };
            return Err(format!("{name} entry returned status {rc}"));
        }
        if vtable.version != DUMMY_HOST_API_VERSION {
            // SAFETY: As above.
            let _ = unsafe { FreeLibrary(module) };
            return Err(format!("{name} reported API version {}", vtable.version));
        }
        println!("dummy-dx12-host: loaded plugin {name}");
        Ok(Self {
            module,
            vtable,
            name,
            owner,
        })
    }

    /// Calls the plugin's `on_present`, if it has one.
    pub fn on_present(&self, frame: u64) -> Result<(), String> {
        if let Some(f) = self.vtable.on_present {
            // SAFETY: The plugin is loaded and filled in this callback itself.
            let rc = guarded(&self.owner, c"on_present", || unsafe { f(frame) });
            if rc != status::OK {
                return Err(format!("{} on_present({frame}) returned {rc}", self.name));
            }
        }
        Ok(())
    }

    /// Calls `on_unload` and frees the DLL.
    pub fn unload(self) -> Result<(), String> {
        let rc = match self.vtable.on_unload {
            // SAFETY: The plugin is still loaded.
            Some(f) => guarded(&self.owner, c"on_unload", || unsafe { f() }),
            None => status::OK,
        };
        // SAFETY: `module` came from `LoadLibraryW` and nothing calls into it after this.
        unsafe { FreeLibrary(self.module) }
            .map_err(|e| format!("FreeLibrary({}) failed: {e}", self.name))?;
        println!("dummy-dx12-host: unloaded plugin {}", self.name);
        if rc == status::OK {
            Ok(())
        } else {
            Err(format!("{} on_unload returned {rc}", self.name))
        }
    }
}

trait EncodeWideNul {
    fn encode_wide_nul(&self) -> Vec<u16>;
}

impl EncodeWideNul for std::ffi::OsStr {
    fn encode_wide_nul(&self) -> Vec<u16> {
        use std::os::windows::ffi::OsStrExt;
        self.encode_wide().chain(Some(0)).collect()
    }
}
