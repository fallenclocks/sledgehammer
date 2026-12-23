// Ported from fable-ext: crates/forzatech-bridge/src/win32/hooks.rs @ fb986d3
//! The `CreateFileW` and `IDStorageFactory::OpenFile` detours (Windows only).
//!
//! Ported from fable-ext's MinHook detours, minus its recon logging (developer
//! tooling, which frameworks can do in their policy) and with the redirect
//! decision moved behind [`RedirectPolicy`]. Hooks go through the framework's
//! [`HookBackend`] instead of calling MinHook directly.
#![allow(unsafe_code)]

use std::cell::Cell;
use std::ffi::c_void;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use sledgehammer_hook::{HookBackend, HookError, HookErrorKind};
use windows_sys::core::{GUID, HRESULT};
use windows_sys::Win32::Foundation::{
    GetLastError, SetLastError, E_FAIL, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};

use super::{
    FileHookOptions, FileHookStatus, HookState, InHookGuard, OpenAccess, OpenApi, OpenRequest,
    RedirectPolicy,
};

/// `{6924ea0c-c3cd-4826-b10a-f64f4ed927c1}` (`IID_IDStorageFactory`).
const IID_IDSTORAGE_FACTORY: GUID = GUID {
    data1: 0x6924_ea0c,
    data2: 0xc3cd,
    data3: 0x4826,
    data4: [0xb1, 0x0a, 0xf6, 0x4f, 0x4e, 0xd9, 0x27, 0xc1],
};

/// `IDStorageFactory` vtable: 0 QueryInterface, 1 AddRef, 2 Release, 3 CreateQueue, 4 OpenFile.
const VTBL_RELEASE: usize = 2;
const VTBL_OPEN_FILE: usize = 4;

/// Calls to [`poll_late_directstorage`] between `dstorage.dll` probes.
const DSTORAGE_PROBE_INTERVAL: usize = 120;

/// Longest path scanned for its NUL (the Windows extended-length limit).
const MAX_WIDE_PATH: usize = 32_768;

type CreateFileWFn =
    unsafe extern "system" fn(*const u16, u32, u32, *const c_void, u32, u32, HANDLE) -> HANDLE;
type DStorageGetFactoryFn = unsafe extern "system" fn(*const GUID, *mut *mut c_void) -> HRESULT;
type DStorageOpenFileFn =
    unsafe extern "system" fn(*mut c_void, *const u16, *const GUID, *mut *mut c_void) -> HRESULT;
type ComReleaseFn = unsafe extern "system" fn(*mut c_void) -> u32;

struct Installed {
    backend: Arc<dyn HookBackend>,
    policy: Arc<dyn RedirectPolicy>,
}

static INSTALLED: OnceLock<Installed> = OnceLock::new();
static ORIG_CREATE_FILE_W: AtomicUsize = AtomicUsize::new(0);
static ORIG_DSTORAGE_OPEN_FILE: AtomicUsize = AtomicUsize::new(0);
static CREATE_FILE_W_STATE: AtomicU8 = AtomicU8::new(STATE_OFF);
static DSTORAGE_STATE: AtomicU8 = AtomicU8::new(STATE_OFF);
static DSTORAGE_POLLS: AtomicUsize = AtomicUsize::new(0);
/// Serializes DirectStorage install attempts (boot and the per-frame poll).
static DSTORAGE_INSTALL: Mutex<()> = Mutex::new(());

const STATE_OFF: u8 = 0;
const STATE_PENDING: u8 = 1;
const STATE_INSTALLED: u8 = 2;
const STATE_FAILED: u8 = 3;

fn load_state(state: &AtomicU8) -> HookState {
    match state.load(Ordering::Acquire) {
        STATE_PENDING => HookState::Pending,
        STATE_INSTALLED => HookState::Installed,
        STATE_FAILED => HookState::Failed,
        _ => HookState::Off,
    }
}

pub(super) fn status() -> FileHookStatus {
    FileHookStatus {
        create_file_w: load_state(&CREATE_FILE_W_STATE),
        direct_storage: load_state(&DSTORAGE_STATE),
    }
}

pub(super) fn install(
    backend: Arc<dyn HookBackend>,
    policy: Arc<dyn RedirectPolicy>,
    options: FileHookOptions,
) -> Result<FileHookStatus, HookError> {
    if INSTALLED.set(Installed { backend, policy }).is_err() {
        return Err(HookError::new(
            HookErrorKind::AlreadyCreated,
            "file hooks are already installed in this process",
        ));
    }
    let installed = INSTALLED.get().expect("set above");

    if options.create_file_w {
        if let Err(err) = install_create_file_w(installed.backend.as_ref()) {
            CREATE_FILE_W_STATE.store(STATE_FAILED, Ordering::Release);
            tracing::error!(error = %err, "CreateFileW hook failed");
            return Err(err);
        }
        CREATE_FILE_W_STATE.store(STATE_INSTALLED, Ordering::Release);
        tracing::info!("CreateFileW hook installed");
    }

    if options.direct_storage {
        DSTORAGE_STATE.store(STATE_PENDING, Ordering::Release);
        let _lock = DSTORAGE_INSTALL.lock().unwrap_or_else(|e| e.into_inner());
        try_install_directstorage(installed.backend.as_ref());
        if load_state(&DSTORAGE_STATE) == HookState::Pending {
            tracing::info!("dstorage.dll not loaded yet; DirectStorage hook pending");
        }
    }

    Ok(status())
}

pub(super) fn poll_late_directstorage() -> bool {
    if DSTORAGE_STATE.load(Ordering::Acquire) != STATE_PENDING {
        return false;
    }
    let n = DSTORAGE_POLLS.fetch_add(1, Ordering::AcqRel);
    if !n.is_multiple_of(DSTORAGE_PROBE_INTERVAL) {
        return false;
    }
    let Some(installed) = INSTALLED.get() else {
        return false;
    };
    // Never block a render thread: if boot is mid-install, try again later.
    let Ok(_lock) = DSTORAGE_INSTALL.try_lock() else {
        return false;
    };
    try_install_directstorage(installed.backend.as_ref());
    let done = load_state(&DSTORAGE_STATE) == HookState::Installed;
    if done {
        tracing::info!("IDStorageFactory::OpenFile hooked after a late dstorage.dll load");
    }
    done
}

/// Resolves an export of an already-loaded module, without loading anything.
fn loaded_export(module: &str, export: &core::ffi::CStr) -> Option<usize> {
    let module_w: Vec<u16> = module.encode_utf16().chain([0]).collect();
    // SAFETY: `module_w` is NUL-terminated; GetModuleHandleW only looks up
    // modules already loaded and takes no reference.
    let hmod = unsafe { GetModuleHandleW(module_w.as_ptr()) };
    if hmod.is_null() {
        return None;
    }
    // SAFETY: `hmod` is a loaded module and `export` is NUL-terminated.
    unsafe { GetProcAddress(hmod, export.as_ptr().cast()) }.map(|f| f as usize)
}

fn hook(
    backend: &dyn HookBackend,
    target: usize,
    detour: usize,
    orig: &AtomicUsize,
) -> Result<(), HookError> {
    let trampoline = backend.create(target, detour)?;
    // The trampoline must be visible before the detour can run.
    orig.store(trampoline, Ordering::Release);
    backend.enable(target)
}

fn install_create_file_w(backend: &dyn HookBackend) -> Result<(), HookError> {
    let target = loaded_export("kernelbase.dll", c"CreateFileW")
        .or_else(|| loaded_export("kernel32.dll", c"CreateFileW"))
        .ok_or_else(|| HookError::new(HookErrorKind::Other, "CreateFileW export not found"))?;
    hook(
        backend,
        target,
        create_file_w_detour as CreateFileWFn as usize,
        &ORIG_CREATE_FILE_W,
    )
}

/// Hooks `IDStorageFactory::OpenFile` if `dstorage.dll` is loaded; leaves the
/// state pending if it isn't. The caller holds `DSTORAGE_INSTALL`.
fn try_install_directstorage(backend: &dyn HookBackend) {
    if DSTORAGE_STATE.load(Ordering::Acquire) != STATE_PENDING {
        return;
    }
    let Some(get_factory) = loaded_export("dstorage.dll", c"DStorageGetFactory") else {
        return;
    };
    // SAFETY: `DStorageGetFactory` is `HRESULT (REFIID, void**)`.
    let get_factory = unsafe { core::mem::transmute::<usize, DStorageGetFactoryFn>(get_factory) };
    let mut factory: *mut c_void = core::ptr::null_mut();
    // SAFETY: Valid IID and out pointer; on success we own one reference.
    let hr = unsafe { get_factory(&IID_IDSTORAGE_FACTORY, &mut factory) };
    if hr < 0 || factory.is_null() {
        tracing::warn!(
            hr,
            "DStorageGetFactory failed; DirectStorage hook stays pending"
        );
        return;
    }
    // SAFETY: The first word of a COM interface pointer is its vtable pointer.
    let vtbl = unsafe { *factory.cast::<*const usize>() };
    if vtbl.is_null() {
        return;
    }
    // SAFETY: `IDStorageFactory` has at least five vtable slots.
    let (open_file, release) = unsafe { (*vtbl.add(VTBL_OPEN_FILE), *vtbl.add(VTBL_RELEASE)) };

    let result = if open_file == 0 {
        Err(HookError::new(
            HookErrorKind::Other,
            "OpenFile slot is null",
        ))
    } else {
        hook(
            backend,
            open_file,
            dstorage_open_file_detour as DStorageOpenFileFn as usize,
            &ORIG_DSTORAGE_OPEN_FILE,
        )
    };
    match result {
        Ok(()) => DSTORAGE_STATE.store(STATE_INSTALLED, Ordering::Release),
        Err(err) => {
            tracing::error!(error = %err, "IDStorageFactory::OpenFile hook failed");
            DSTORAGE_STATE.store(STATE_FAILED, Ordering::Release);
        }
    }

    if release != 0 {
        // SAFETY: Slot 2 is `IUnknown::Release`; drops the reference taken above.
        let release = unsafe { core::mem::transmute::<usize, ComReleaseFn>(release) };
        // SAFETY: `factory` is the live interface pointer we hold a reference on.
        let _ = unsafe { release(factory) };
    }
}

/// Offers one open to the policy. Returns the redirected open's result, if the
/// policy redirected. A panic in the policy counts as no redirect.
fn offer<R>(
    api: OpenApi,
    raw_path: *const u16,
    access: OpenAccess,
    mut open_original: impl FnMut(*const u16) -> R,
) -> Option<R> {
    let policy = &INSTALLED.get()?.policy;
    // SAFETY: The game passed `raw_path` as a NUL-terminated wide string (or null).
    let path = unsafe { wide_as_slice(raw_path) }?;
    let request = OpenRequest::new(api, path).with_access(access);
    let mut result = None;
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        policy.redirect(&request, &mut |replacement| {
            if result.is_none() {
                result = Some(open_original(replacement.as_ptr()));
            }
        });
    }));
    if outcome.is_err() {
        tracing::error!(
            ?api,
            "file redirect policy panicked; opening the original path"
        );
    }
    result
}

unsafe extern "system" fn create_file_w_detour(
    file_name: *const u16,
    desired_access: u32,
    share_mode: u32,
    security_attributes: *const c_void,
    creation_disposition: u32,
    flags_and_attributes: u32,
    template_file: HANDLE,
) -> HANDLE {
    let orig = ORIG_CREATE_FILE_W.load(Ordering::Acquire);
    if orig == 0 {
        return INVALID_HANDLE_VALUE;
    }
    // SAFETY: `orig` is the trampoline for `CreateFileW`, stored before enabling.
    let func = unsafe { core::mem::transmute::<usize, CreateFileWFn>(orig) };
    // Why the open failed, or whether the file was there before: part of the answer.
    let last_error = Cell::new(0);
    let call = |name: *const u16| {
        // SAFETY: The game's own arguments, with `name` either the game's path or
        // a NUL-terminated replacement that outlives the call.
        let handle = unsafe {
            func(
                name,
                desired_access,
                share_mode,
                security_attributes,
                creation_disposition,
                flags_and_attributes,
                template_file,
            )
        };
        // SAFETY: Reads the calling thread's last-error code.
        last_error.set(unsafe { GetLastError() });
        handle
    };

    let Some(guard) = InHookGuard::try_enter() else {
        return call(file_name);
    };
    let access = OpenAccess {
        desired_access,
        creation_disposition,
    };
    let handle =
        offer(OpenApi::CreateFileW, file_name, access, call).unwrap_or_else(|| call(file_name));
    drop(guard);
    // The policy may have used Windows after the open, which left its own code behind.
    // SAFETY: Sets the calling thread's last-error code.
    unsafe { SetLastError(last_error.get()) };
    handle
}

unsafe extern "system" fn dstorage_open_file_detour(
    this: *mut c_void,
    path: *const u16,
    riid: *const GUID,
    ppv: *mut *mut c_void,
) -> HRESULT {
    let orig = ORIG_DSTORAGE_OPEN_FILE.load(Ordering::Acquire);
    if orig == 0 {
        return E_FAIL;
    }
    // SAFETY: `orig` is the trampoline for `IDStorageFactory::OpenFile`.
    let func = unsafe { core::mem::transmute::<usize, DStorageOpenFileFn>(orig) };
    // SAFETY: The game's own arguments, with `name` either the game's path or a
    // NUL-terminated replacement that outlives the call.
    let call = |name: *const u16| unsafe { func(this, name, riid, ppv) };

    let Some(_guard) = InHookGuard::try_enter() else {
        return call(path);
    };
    offer(
        OpenApi::DirectStorageOpenFile,
        path,
        OpenAccess::READ_ONLY,
        call,
    )
    .unwrap_or_else(|| call(path))
}

/// Borrows a NUL-terminated wide string without copying (bounded at 32,768 units).
///
/// # Safety
///
/// `ptr` is null or points to readable UTF-16 that has a NUL within the bound.
unsafe fn wide_as_slice<'a>(ptr: *const u16) -> Option<&'a [u16]> {
    if ptr.is_null() {
        return None;
    }
    let mut len = 0usize;
    // SAFETY: Scanning up to the NUL, which the caller guarantees is in bounds.
    while len < MAX_WIDE_PATH && unsafe { *ptr.add(len) } != 0 {
        len += 1;
    }
    // SAFETY: `len` units before the NUL (or the bound) are readable.
    Some(unsafe { core::slice::from_raw_parts(ptr, len) })
}
