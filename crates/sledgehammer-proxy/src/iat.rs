// Ported from fable-ext: crates/fablex-proxy/src/iat.rs @ fb986d3
//! Deferred post-loader-lock EXE PE64 IAT bootstrap.
//!
//! Ported from fable-ext's `fablex-proxy/src/iat.rs`. The core DLL path, bootstrap
//! export, environment variable names, marker file and proxied DLL now come from the
//! framework's [`ProxyConfig`], registered by [`dll_main`].

#![allow(unsafe_code)]

use std::ffi::{c_void, CStr, OsString};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, AtomicUsize, Ordering};
use std::sync::Once;

use windows::core::{PCSTR, PCWSTR};
use windows::Win32::Foundation::{GetLastError, HMODULE, MAX_PATH};
use windows::Win32::System::Environment::{GetEnvironmentVariableW, SetEnvironmentVariableW};
use windows::Win32::System::LibraryLoader::{
    DisableThreadLibraryCalls, GetModuleFileNameW, GetModuleHandleExW, GetModuleHandleW,
    GetProcAddress, LoadLibraryW, GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
    GET_MODULE_HANDLE_EX_FLAG_PIN,
};
use windows::Win32::System::Memory::{VirtualProtect, PAGE_PROTECTION_FLAGS, PAGE_READWRITE};
use windows::Win32::System::SystemInformation::GetSystemDirectoryW;
use windows::Win32::System::Threading::{CreateThread, GetCurrentThreadId, THREAD_CREATION_FLAGS};

use crate::breadcrumb::{BootstrapOutcome, ProxyBreadcrumb};
use crate::chain::{
    classify_host_exe, join_config_path, plan_bootstrap, proxy_chain_candidates, BootPath,
    BootstrapPlan, HostVerdict,
};
use crate::companions::{companions_for, COMPANION_CORES_ENV};
use crate::config::ProxyConfig;

const IMAGE_DOS_SIGNATURE: u16 = 0x5A4D;
const IMAGE_NT_SIGNATURE: u32 = 0x0000_4550;
const IMAGE_NT_OPTIONAL_HDR64_MAGIC: u16 = 0x020B;
const IMAGE_ORDINAL_FLAG64: u64 = 1u64 << 63;

/// The framework's configuration, registered once in `DllMain` and never freed.
static CONFIG: AtomicPtr<ProxyConfig> = AtomicPtr::new(core::ptr::null_mut());
static PROXY_HMODULE: AtomicUsize = AtomicUsize::new(0);
static CORE_HMODULE: AtomicUsize = AtomicUsize::new(0);
static BOOTSTRAP_DONE: AtomicBool = AtomicBool::new(false);
static BOOTSTRAP_TID: AtomicU32 = AtomicU32::new(0);
static BOOTSTRAP_ONCE: Once = Once::new();
/// Set in `DllMain` for helper processes: forward exports only, never load the runtime.
static PASSTHROUGH: AtomicBool = AtomicBool::new(false);

struct HookSlot {
    target_name: &'static str,
    replacement: fn() -> usize,
    iat_addr: AtomicUsize,
    original: AtomicUsize,
}

impl HookSlot {
    const fn new(target_name: &'static str, replacement: fn() -> usize) -> Self {
        Self {
            target_name,
            replacement,
            iat_addr: AtomicUsize::new(0),
            original: AtomicUsize::new(0),
        }
    }
}

fn addr_startup_w() -> usize {
    hook_get_startup_info_w as *const () as usize
}
fn addr_startup_a() -> usize {
    hook_get_startup_info_a as *const () as usize
}
fn addr_cmdline_w() -> usize {
    hook_get_command_line_w as *const () as usize
}
fn addr_cmdline_a() -> usize {
    hook_get_command_line_a as *const () as usize
}
fn addr_systime() -> usize {
    hook_get_system_time_as_file_time as *const () as usize
}
fn addr_ver_size_w() -> usize {
    hook_get_file_version_info_size_w as *const () as usize
}
fn addr_ver_size_a() -> usize {
    hook_get_file_version_info_size_a as *const () as usize
}

const SLOT_STARTUP_W: usize = 0;
const SLOT_STARTUP_A: usize = 1;
const SLOT_CMDLINE_W: usize = 2;
const SLOT_CMDLINE_A: usize = 3;
const SLOT_SYSTIME: usize = 4;
const SLOT_VER_SIZE_W: usize = 5;
const SLOT_VER_SIZE_A: usize = 6;

static HOOK_SLOTS: [HookSlot; 7] = [
    HookSlot::new("GetStartupInfoW", addr_startup_w),
    HookSlot::new("GetStartupInfoA", addr_startup_a),
    HookSlot::new("GetCommandLineW", addr_cmdline_w),
    HookSlot::new("GetCommandLineA", addr_cmdline_a),
    HookSlot::new("GetSystemTimeAsFileTime", addr_systime),
    HookSlot::new("GetFileVersionInfoSizeW", addr_ver_size_w),
    HookSlot::new("GetFileVersionInfoSizeA", addr_ver_size_a),
];

/// The registered configuration, once `DllMain` has run.
pub(crate) fn config() -> Option<&'static ProxyConfig> {
    let ptr = CONFIG.load(Ordering::Acquire);
    // SAFETY: Only ever set from a `&'static ProxyConfig` in `dll_main`.
    unsafe { ptr.as_ref() }
}

/// `DllMain` body for a proxy DLL. Called by the `DllMain` that
/// [`proxy_dll!`](crate::proxy_dll) defines; returns a Win32 `BOOL`.
///
/// Only performs Loader-Lock-safe work: `DisableThreadLibraryCalls`, a host EXE name
/// check, lightweight in-memory PE64 IAT patching on the host executable image, and
/// `CreateThread` for the fallback bootstrap, which only starts running once the loader
/// lock is released. Never loads DLLs here. A configuration that fails
/// [`ProxyConfig::validate`] makes the proxy a pure pass-through.
///
/// # Safety
///
/// Must only be called from the proxy DLL's `DllMain`, with the arguments the Windows
/// loader passed to it.
pub unsafe fn dll_main(config: &'static ProxyConfig, hinst: *mut c_void, reason: u32) -> i32 {
    const DLL_PROCESS_ATTACH: u32 = 1;
    if reason != DLL_PROCESS_ATTACH {
        return 1;
    }
    // A panic must not unwind into the Windows loader.
    let attached = std::panic::catch_unwind(|| {
        // SAFETY: Forwarded from `dll_main`'s own contract.
        unsafe { process_attach(config, HMODULE(hinst)) }
    });
    if attached.is_err() {
        PASSTHROUGH.store(true, Ordering::Release);
    }
    1
}

unsafe fn process_attach(config: &'static ProxyConfig, hinst: HMODULE) {
    CONFIG.store(core::ptr::from_ref(config).cast_mut(), Ordering::Release);
    PROXY_HMODULE.store(hinst.0 as usize, Ordering::Release);
    // SAFETY: `hinst` is a valid HMODULE supplied by the Windows loader.
    let _ = unsafe { DisableThreadLibraryCalls(hinst) };

    if config.validate().is_err() {
        PASSTHROUGH.store(true, Ordering::Release);
        return;
    }
    if let HostVerdict::Passthrough(_) =
        classify_host_exe(&host_exe_path_lossy(), config.extra_denied_host_exes)
    {
        PASSTHROUGH.store(true, Ordering::Release);
        return;
    }

    // The marker check is one file-attribute lookup (kernel32), safe under the loader lock.
    let force_fallback = env_flag_set(config.force_fallback_env)
        || exe_module_dir()
            .is_some_and(|d| join_config_path(&d, config.force_fallback_marker).is_file());
    let patched = if force_fallback {
        0
    } else {
        // SAFETY: Pure in-memory PE64 header + IAT scan of the already-mapped host EXE.
        unsafe { install_exe_iat_hooks() }
    };
    // Always start the fallback thread (the bootstrap is a `Once`). With IAT hooks in
    // place it waits first so the hooked call normally wins on the game's own thread;
    // it only boots if no hooked import was ever reached outside the loader lock.
    let delay_ms = match plan_bootstrap(patched, force_fallback) {
        BootstrapPlan::FallbackThread => 0,
        BootstrapPlan::IatHooks => IAT_SAFETY_NET_DELAY_MS,
    };
    spawn_fallback_bootstrap_thread(delay_ms);
}

/// Host EXE path (kernel32 only, safe under the loader lock).
fn host_exe_path_lossy() -> String {
    let mut buf = vec![0u16; 32_768];
    // SAFETY: `buf` is writable; NULL module = host EXE.
    let len = unsafe { GetModuleFileNameW(None, &mut buf) } as usize;
    String::from_utf16_lossy(&buf[..len.min(buf.len())])
}

fn env_flag_set(name: &str) -> bool {
    let wide: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
    let mut buf = [0u16; 8];
    // SAFETY: `wide` is NUL-terminated; `buf` is writable.
    let len = unsafe { GetEnvironmentVariableW(PCWSTR::from_raw(wide.as_ptr()), Some(&mut buf)) };
    len == 1 && buf[0] == u16::from(b'1')
}

fn get_env_string(name: &str) -> Option<String> {
    let wide: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
    // SAFETY: Querying required length with `None` buffer is defined by `GetEnvironmentVariableW`.
    let needed = unsafe { GetEnvironmentVariableW(PCWSTR::from_raw(wide.as_ptr()), None) };
    if needed == 0 {
        return None;
    }
    let mut buf = vec![0u16; needed as usize];
    // SAFETY: `wide` is NUL-terminated and `buf` has capacity for the variable + NUL.
    let len = unsafe { GetEnvironmentVariableW(PCWSTR::from_raw(wide.as_ptr()), Some(&mut buf)) };
    if len == 0 || len as usize > buf.len() {
        return None;
    }
    Some(String::from_utf16_lossy(&buf[..len as usize]))
}

fn set_env(name: &str, value: &str) {
    let n: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
    let v: Vec<u16> = value.encode_utf16().chain(Some(0)).collect();
    // SAFETY: Both strings are NUL-terminated UTF-16.
    let _ = unsafe {
        SetEnvironmentVariableW(PCWSTR::from_raw(n.as_ptr()), PCWSTR::from_raw(v.as_ptr()))
    };
}

/// How long the safety-net thread waits when IAT hooks are installed.
const IAT_SAFETY_NET_DELAY_MS: u32 = 5_000;

unsafe extern "system" fn fallback_bootstrap_thread(param: *mut c_void) -> u32 {
    let delay_ms = param as usize as u32;
    if delay_ms > 0 {
        // SAFETY: No preconditions.
        unsafe { windows::Win32::System::Threading::Sleep(delay_ms) };
    }
    ensure_core_bootstrapped(BootPath::FallbackThread);
    0
}

/// Pins this proxy DLL so it can never be unmapped (idempotent). Called before any
/// thread that runs our code is started: if a launcher or tool `LoadLibrary`s the proxy
/// and frees it while the fallback thread sleeps, the thread would return into unmapped code.
fn pin_self() -> bool {
    let mut pinned = HMODULE::default();
    // SAFETY: Pinning by a function address within this module; allowed under the loader lock.
    unsafe {
        GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
            PCWSTR::from_raw(pin_self as *const () as *const u16),
            &mut pinned,
        )
    }
    .is_ok()
}

fn spawn_fallback_bootstrap_thread(delay_ms: u32) {
    if !pin_self() {
        // Without a pin the thread could outlive the module; skip it and rely on the
        // IAT and export-stub paths.
        return;
    }
    // SAFETY: `CreateThread` is permitted under the loader lock; the new thread cannot run
    // its start routine until process initialization releases the lock.
    if let Ok(handle) = unsafe {
        CreateThread(
            None,
            0,
            Some(fallback_bootstrap_thread),
            Some(delay_ms as usize as *const c_void),
            THREAD_CREATION_FLAGS(0),
            None,
        )
    } {
        // SAFETY: We never join the thread; closing our handle does not stop it.
        let _ = unsafe { windows::Win32::Foundation::CloseHandle(handle) };
    }
}

/// `true` when the calling thread owns the process loader lock (e.g. we were reached from
/// another DLL's `DllMain` or a TLS callback). Loading the core DLL there could
/// deadlock, so the bootstrap is deferred to the next trigger instead.
///
/// Reads `PEB->LoaderLock->OwningThread` (x64 offsets `0x110` and `0x10`). Undocumented
/// but unchanged since Windows XP x64.
fn loader_lock_held_by_current_thread() -> bool {
    let peb: usize;
    // SAFETY: `gs:[0x60]` is the PEB pointer in the x64 TEB.
    unsafe {
        core::arch::asm!("mov {}, gs:[0x60]", out(reg) peb, options(nostack, readonly, preserves_flags));
    }
    if peb == 0 {
        return false;
    }
    // SAFETY: `PEB.LoaderLock` is a pointer-sized field at offset 0x110 on x64.
    let lock = unsafe { core::ptr::read_volatile((peb + 0x110) as *const usize) };
    if lock == 0 {
        return false;
    }
    // SAFETY: `RTL_CRITICAL_SECTION.OwningThread` is at offset 0x10 on x64.
    let owner = unsafe { core::ptr::read_volatile((lock + 0x10) as *const usize) };
    // SAFETY: No preconditions.
    owner != 0 && owner == unsafe { GetCurrentThreadId() } as usize
}

/// Ensures the configured core DLL is loaded and its bootstrap export executed exactly
/// once outside of the Windows Loader Lock.
///
/// Work here runs on the host's own call (often the CRT's very first import call), so it
/// stays minimal: restore the IAT, pin, load the core DLL and call its bootstrap export,
/// which is expected to do only Stage 0 work and return quickly.
pub(crate) fn ensure_core_bootstrapped(path: BootPath) {
    if BOOTSTRAP_DONE.load(Ordering::Acquire) || PASSTHROUGH.load(Ordering::Acquire) {
        return;
    }
    let Some(config) = config() else {
        return;
    };
    if loader_lock_held_by_current_thread() {
        return;
    }
    // SAFETY: GetCurrentThreadId has no preconditions and never acquires the loader lock.
    let current_tid = unsafe { GetCurrentThreadId() };
    if BOOTSTRAP_TID.load(Ordering::Acquire) == current_tid {
        return;
    }

    BOOTSTRAP_ONCE.call_once(|| {
        BOOTSTRAP_TID.store(current_tid, Ordering::Release);
        // SAFETY: Restore all patched host IAT slots before loading downstream modules.
        unsafe { restore_exe_iat_hooks() };

        // Pin this proxy DLL in memory so Windows never unloads it early.
        let _ = pin_self();

        set_env(config.boot_path_env, path.id());

        // Load `<exe_dir>\<core_dll>` (or proxy dir fallback), followed by any configured
        // companion cores (S-11) if this proxy allows them. Panics are caught per module so
        // the host's call still reaches the real import and a failing companion cannot
        // block another core.
        let _ = std::panic::catch_unwind(|| load_and_bootstrap_core(config, path));
        load_and_bootstrap_companions(config);

        BOOTSTRAP_TID.store(0, Ordering::Release);
        BOOTSTRAP_DONE.store(true, Ordering::Release);
    });
}

fn unix_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn write_proxy_breadcrumb(config: &ProxyConfig, breadcrumb: &ProxyBreadcrumb) {
    let Some(rel) = config.breadcrumb_file else {
        return;
    };
    let Some(base_dir) = exe_module_dir().or_else(proxy_module_dir) else {
        return;
    };
    let path = join_config_path(&base_dir, rel);
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(&path, breadcrumb.format_line().as_bytes());
}

fn load_and_bootstrap_core(config: &ProxyConfig, boot_path: BootPath) {
    if CORE_HMODULE.load(Ordering::Acquire) != 0 {
        return;
    }
    match load_library_from_search_dirs(config.core_dll) {
        Ok((core_mod, loaded_path)) => {
            CORE_HMODULE.store(core_mod.0 as usize, Ordering::Release);
            let core_path = loaded_path.to_string_lossy().into_owned();
            let Ok(symbol) = std::ffi::CString::new(config.bootstrap_symbol) else {
                write_proxy_breadcrumb(
                    config,
                    &ProxyBreadcrumb {
                        ts_unix: unix_now_secs(),
                        boot_path: boot_path.id().to_owned(),
                        load_err: 0,
                        bootstrap_found: false,
                        bootstrap_rc: BootstrapOutcome::NotCalled,
                        core_path,
                    },
                );
                return;
            };
            // SAFETY: `core_mod` is a valid loaded module and `symbol` is NUL-terminated.
            let proc = unsafe { GetProcAddress(core_mod, PCSTR::from_raw(symbol.as_ptr().cast())) };
            let Some(proc_addr) = proc else {
                write_proxy_breadcrumb(
                    config,
                    &ProxyBreadcrumb {
                        ts_unix: unix_now_secs(),
                        boot_path: boot_path.id().to_owned(),
                        load_err: 0,
                        bootstrap_found: false,
                        bootstrap_rc: BootstrapOutcome::NotCalled,
                        core_path,
                    },
                );
                return;
            };
            write_proxy_breadcrumb(
                config,
                &ProxyBreadcrumb {
                    ts_unix: unix_now_secs(),
                    boot_path: boot_path.id().to_owned(),
                    load_err: 0,
                    bootstrap_found: true,
                    bootstrap_rc: BootstrapOutcome::Running,
                    core_path: core_path.clone(),
                },
            );
            // SAFETY: The bootstrap export uses the C ABI `extern "C" fn() -> i32`
            // (ProxyConfig::bootstrap_symbol's documented contract).
            let bootstrap_fn = unsafe {
                core::mem::transmute::<usize, unsafe extern "C" fn() -> i32>(proc_addr as usize)
            };
            // SAFETY: See above; the loaded core DLL is never freed, so the export stays mapped.
            let rc = unsafe { bootstrap_fn() };
            write_proxy_breadcrumb(
                config,
                &ProxyBreadcrumb {
                    ts_unix: unix_now_secs(),
                    boot_path: boot_path.id().to_owned(),
                    load_err: 0,
                    bootstrap_found: true,
                    bootstrap_rc: BootstrapOutcome::Returned(rc),
                    core_path,
                },
            );
        }
        Err((tried_path, load_err)) => {
            write_proxy_breadcrumb(
                config,
                &ProxyBreadcrumb {
                    ts_unix: unix_now_secs(),
                    boot_path: boot_path.id().to_owned(),
                    load_err,
                    bootstrap_found: false,
                    bootstrap_rc: BootstrapOutcome::NotCalled,
                    core_path: tried_path.to_string_lossy().into_owned(),
                },
            );
        }
    }
}

fn load_and_bootstrap_companions(config: &ProxyConfig) {
    if !config.companion_cores {
        return;
    }
    let exe_dir = exe_module_dir();
    let proxy_dir = proxy_module_dir();
    let env_val = get_env_string(COMPANION_CORES_ENV);
    let specs = companions_for(
        config,
        exe_dir.as_deref(),
        proxy_dir.as_deref(),
        env_val.as_deref(),
    );
    let primary_raw = CORE_HMODULE.load(Ordering::Acquire);
    let proxy_raw = PROXY_HMODULE.load(Ordering::Acquire);
    for spec in specs {
        let _ = std::panic::catch_unwind(|| {
            let Ok((hmod, _)) = load_library_from_search_dirs(&spec.dll_path) else {
                return;
            };
            let raw = hmod.0 as usize;
            if raw == 0 || raw == primary_raw || raw == proxy_raw {
                return;
            }
            if let Some(sym) = spec.bootstrap_symbol.as_deref() {
                call_bootstrap_symbol(hmod, sym);
            }
        });
    }
}

fn call_bootstrap_symbol(module: HMODULE, symbol_name: &str) {
    let Ok(symbol) = std::ffi::CString::new(symbol_name) else {
        return;
    };
    // SAFETY: `module` is a valid loaded module and `symbol` is NUL-terminated.
    let proc = unsafe { GetProcAddress(module, PCSTR::from_raw(symbol.as_ptr().cast())) };
    if let Some(proc_addr) = proc {
        // SAFETY: The bootstrap export uses the C ABI `extern "C" fn() -> i32`
        // (ProxyConfig::bootstrap_symbol's documented contract).
        let bootstrap_fn = unsafe {
            core::mem::transmute::<usize, unsafe extern "C" fn() -> i32>(proc_addr as usize)
        };
        // SAFETY: See above; the loaded core DLL is never freed, so the export stays mapped.
        let _ = unsafe { bootstrap_fn() };
    }
}

/// Returns the loaded `HMODULE` of the upstream real/chained DLL for the configured variant.
pub(crate) fn load_upstream_chain_module() -> Option<HMODULE> {
    static CHAIN_HMODULE: AtomicUsize = AtomicUsize::new(0);
    let cached = CHAIN_HMODULE.load(Ordering::Acquire);
    if cached != 0 {
        return Some(HMODULE(cached as *mut c_void));
    }

    let variant = config()?.variant;
    let proxy_dir = proxy_module_dir();
    let sys_dir = system_directory()?;
    let candidates = proxy_chain_candidates(proxy_dir.as_deref(), &sys_dir, variant);

    for candidate in candidates {
        let wide = to_wide_null(&candidate);
        // SAFETY: `wide` is NUL-terminated UTF-16.
        if let Ok(hmod) = unsafe { LoadLibraryW(PCWSTR::from_raw(wide.as_ptr())) } {
            let raw = hmod.0 as usize;
            // Avoid accidentally self-chaining if placed alongside another proxy name.
            if raw != 0 && raw != PROXY_HMODULE.load(Ordering::Acquire) {
                let _ = CHAIN_HMODULE.compare_exchange(0, raw, Ordering::AcqRel, Ordering::Acquire);
                return Some(HMODULE(CHAIN_HMODULE.load(Ordering::Acquire) as *mut c_void));
            }
        }
    }
    None
}

/// Resolves a named export on the upstream real/chained DLL.
pub(crate) fn resolve_upstream_export(name: &str) -> usize {
    let Some(hmod) = load_upstream_chain_module() else {
        return 0;
    };
    let Ok(cname) = std::ffi::CString::new(name) else {
        return 0;
    };
    // SAFETY: `hmod` is a loaded module handle and `cname` is a valid NUL-terminated C string.
    let proc_opt = unsafe { GetProcAddress(hmod, PCSTR::from_raw(cname.as_ptr().cast())) };
    proc_opt.map(|f| f as usize).unwrap_or(0)
}

fn load_library_from_search_dirs(dll_path: &str) -> Result<(HMODULE, PathBuf), (PathBuf, u32)> {
    if Path::new(dll_path).is_absolute() {
        let path = PathBuf::from(dll_path);
        let wide = to_wide_null(&path);
        // SAFETY: `wide` is NUL-terminated UTF-16 pointing to the configured DLL.
        match unsafe { LoadLibraryW(PCWSTR::from_raw(wide.as_ptr())) } {
            Ok(hmod) if !hmod.is_invalid() => return Ok((hmod, path)),
            _ => {
                // SAFETY: `GetLastError` reads the calling thread's last-error slot.
                let err = unsafe { GetLastError().0 };
                return Err((path, err));
            }
        }
    }
    let mut dirs = Vec::with_capacity(2);
    if let Some(exe_dir) = exe_module_dir() {
        dirs.push(exe_dir);
    }
    if let Some(proxy_dir) = proxy_module_dir() {
        if !dirs.iter().any(|d| d == &proxy_dir) {
            dirs.push(proxy_dir);
        }
    }
    let mut first_failure: Option<(PathBuf, u32)> = None;
    for base in dirs {
        let candidate = join_config_path(&base, dll_path);
        let wide = to_wide_null(&candidate);
        // SAFETY: `wide` is NUL-terminated UTF-16 pointing to the configured DLL.
        match unsafe { LoadLibraryW(PCWSTR::from_raw(wide.as_ptr())) } {
            Ok(hmod) if !hmod.is_invalid() => return Ok((hmod, candidate)),
            _ => {
                // SAFETY: `GetLastError` reads the calling thread's last-error slot.
                let err = unsafe { GetLastError().0 };
                if first_failure.is_none() {
                    first_failure = Some((candidate, err));
                }
            }
        }
    }
    Err(first_failure.unwrap_or_else(|| (PathBuf::from(dll_path), 126)))
}

fn module_dir(hmod: Option<HMODULE>) -> Option<PathBuf> {
    let mut buf = vec![0u16; 32_768];
    // SAFETY: `buf` is a writable UTF-16 slice with capacity 32768.
    let len = unsafe { GetModuleFileNameW(hmod, &mut buf) };
    if len == 0 {
        return None;
    }
    let path = PathBuf::from(OsString::from_wide(&buf[..len as usize]));
    path.parent().map(Path::to_path_buf)
}

fn exe_module_dir() -> Option<PathBuf> {
    module_dir(None)
}

fn proxy_module_dir() -> Option<PathBuf> {
    let raw = PROXY_HMODULE.load(Ordering::Acquire);
    if raw == 0 {
        return None;
    }
    module_dir(Some(HMODULE(raw as *mut c_void)))
}

fn system_directory() -> Option<PathBuf> {
    let mut buf = vec![0u16; MAX_PATH as usize + 64];
    // SAFETY: `buf` is valid writable storage for the Windows system directory path.
    let len = unsafe { GetSystemDirectoryW(Some(&mut buf)) };
    if len == 0 || len as usize > buf.len() {
        return None;
    }
    Some(PathBuf::from(OsString::from_wide(&buf[..len as usize])))
}

fn to_wide_null(path: &Path) -> Vec<u16> {
    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    wide.push(0);
    wide
}

#[repr(C)]
#[derive(Clone, Copy)]
struct ImageImportDescriptor {
    original_first_thunk: u32,
    time_date_stamp: u32,
    forwarder_chain: u32,
    name: u32,
    first_thunk: u32,
}

/// Patches the host EXE's IAT; returns how many hook slots were installed.
unsafe fn install_exe_iat_hooks() -> usize {
    // SAFETY: Passing NULL queries the main host executable module handle without loading.
    let Ok(exe_mod) = (unsafe { GetModuleHandleW(PCWSTR::null()) }) else {
        return 0;
    };
    let base = exe_mod.0 as usize;
    if base == 0 {
        return 0;
    }

    // SAFETY: Validating PE32+ DOS & NT headers within the mapped host executable.
    let Some((import_rva, import_size, image_size)) = (unsafe { locate_pe64_import_dir(base) })
    else {
        return 0;
    };
    if import_rva == 0 || import_size < core::mem::size_of::<ImageImportDescriptor>() as u32 {
        return 0;
    }

    let mut desc_rva = import_rva as usize;
    while desc_rva + core::mem::size_of::<ImageImportDescriptor>() <= image_size {
        // SAFETY: `desc_rva` is within `[0, image_size)` of the host executable image.
        let desc =
            unsafe { core::ptr::read_unaligned((base + desc_rva) as *const ImageImportDescriptor) };
        if desc.name == 0 && desc.first_thunk == 0 {
            break;
        }
        if desc.first_thunk != 0 && desc.name != 0 && (desc.name as usize) < image_size {
            let ilt_rva = if desc.original_first_thunk != 0 {
                desc.original_first_thunk as usize
            } else {
                desc.first_thunk as usize
            };
            let iat_rva = desc.first_thunk as usize;
            let mut idx = 0usize;
            while ilt_rva + idx * 8 + 8 <= image_size && iat_rva + idx * 8 + 8 <= image_size {
                // SAFETY: Reading aligned/unaligned 64-bit thunk entries within image bounds.
                let thunk =
                    unsafe { core::ptr::read_unaligned((base + ilt_rva + idx * 8) as *const u64) };
                if thunk == 0 {
                    break;
                }
                if (thunk & IMAGE_ORDINAL_FLAG64) == 0 {
                    let hint_rva = (thunk & 0xFFFF_FFFF) as usize;
                    if hint_rva + 3 < image_size {
                        // SAFETY: `hint_rva + 2` points at a NUL-terminated ASCII symbol name in PE import table.
                        if let Ok(sym) = unsafe {
                            CStr::from_ptr((base + hint_rva + 2) as *const core::ffi::c_char)
                        }
                        .to_str()
                        {
                            for slot in &HOOK_SLOTS {
                                if slot.target_name == sym
                                    && slot.iat_addr.load(Ordering::Acquire) == 0
                                {
                                    let iat_ptr = (base + iat_rva + idx * 8) as *mut usize;
                                    // SAFETY: `iat_ptr` lies inside the executable's `.idata` IAT.
                                    unsafe { patch_iat_slot(slot, iat_ptr) };
                                }
                            }
                        }
                    }
                }
                idx += 1;
            }
        }
        desc_rva += core::mem::size_of::<ImageImportDescriptor>();
    }
    HOOK_SLOTS
        .iter()
        .filter(|slot| slot.iat_addr.load(Ordering::Acquire) != 0)
        .count()
}

unsafe fn locate_pe64_import_dir(base: usize) -> Option<(u32, u32, usize)> {
    // SAFETY: Caller passes a valid mapped PE image base address.
    let e_magic = unsafe { core::ptr::read_unaligned(base as *const u16) };
    if e_magic != IMAGE_DOS_SIGNATURE {
        return None;
    }
    // SAFETY: DOS header offset 0x3C contains `e_lfanew`.
    let e_lfanew = unsafe { core::ptr::read_unaligned((base + 0x3C) as *const i32) };
    if e_lfanew <= 0 || e_lfanew > 0x0010_0000 {
        return None;
    }
    let nt = base + e_lfanew as usize;
    // SAFETY: Reading PE signature, OptionalHeader.Magic, SizeOfImage, NumberOfRvaAndSizes, DataDirectory[1].
    let sig = unsafe { core::ptr::read_unaligned(nt as *const u32) };
    if sig != IMAGE_NT_SIGNATURE {
        return None;
    }
    let opt = nt + 24;
    // SAFETY: Reading OptionalHeader64 fields at documented PE32+ offsets.
    let magic = unsafe { core::ptr::read_unaligned(opt as *const u16) };
    if magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC {
        return None;
    }
    // SAFETY: PE32+ SizeOfImage is at OptionalHeader + 56; NumberOfRvaAndSizes at +108; DataDirectory[1] at +120.
    let size_of_image = unsafe { core::ptr::read_unaligned((opt + 56) as *const u32) } as usize;
    // SAFETY: NumberOfRvaAndSizes lies inside the PE32+ optional header validated above.
    let num_dirs = unsafe { core::ptr::read_unaligned((opt + 108) as *const u32) };
    if num_dirs < 2 || size_of_image < 0x100 {
        return None;
    }
    // SAFETY: DataDirectory[1].VirtualAddress, inside the validated optional header.
    let import_rva = unsafe { core::ptr::read_unaligned((opt + 112 + 8) as *const u32) };
    // SAFETY: DataDirectory[1].Size, inside the validated optional header.
    let import_size = unsafe { core::ptr::read_unaligned((opt + 112 + 12) as *const u32) };
    Some((import_rva, import_size, size_of_image))
}

unsafe fn patch_iat_slot(slot: &HookSlot, iat_ptr: *mut usize) {
    let mut old_prot = PAGE_PROTECTION_FLAGS(0);
    // SAFETY: Temporarily make the 8-byte IAT entry writable so we can install the hook pointer.
    if unsafe {
        VirtualProtect(
            iat_ptr.cast(),
            core::mem::size_of::<usize>(),
            PAGE_READWRITE,
            &mut old_prot,
        )
    }
    .is_err()
    {
        return;
    }

    // SAFETY: `iat_ptr` is now writable and valid inside the host image IAT.
    let orig = unsafe { core::ptr::read_volatile(iat_ptr) };
    let replacement_addr = (slot.replacement)();
    if orig != 0 && orig != replacement_addr {
        slot.original.store(orig, Ordering::Release);
        slot.iat_addr.store(iat_ptr as usize, Ordering::Release);
        // SAFETY: Writing our detour pointer into the IAT slot.
        unsafe { core::ptr::write_volatile(iat_ptr, replacement_addr) };
    }

    let mut unused = PAGE_PROTECTION_FLAGS(0);
    // SAFETY: Restore previous page protection flags on the IAT page.
    let _ = unsafe {
        VirtualProtect(
            iat_ptr.cast(),
            core::mem::size_of::<usize>(),
            old_prot,
            &mut unused,
        )
    };
}

unsafe fn restore_exe_iat_hooks() {
    for slot in &HOOK_SLOTS {
        // SAFETY: Forwarded from the caller; the slots were recorded by `patch_iat_slot`.
        unsafe { restore_iat_slot(slot) };
    }
}

/// Puts one IAT slot back, if it still holds this proxy's replacement.
///
/// # Safety
///
/// A non-zero `slot.iat_addr` must be a readable IAT entry recorded by [`patch_iat_slot`].
unsafe fn restore_iat_slot(slot: &HookSlot) {
    let addr = slot.iat_addr.load(Ordering::Acquire);
    let orig = slot.original.load(Ordering::Acquire);
    if addr == 0 || orig == 0 {
        return;
    }
    let iat_ptr = addr as *mut usize;
    // Take out only what this proxy put in. Another tool (an overlay, a recorder) may
    // have patched the slot since; it calls on through our replacement, which stays
    // loaded, so writing the old address back would silently remove its hook.
    // SAFETY: `iat_ptr` is the readable slot recorded by `patch_iat_slot`.
    if unsafe { core::ptr::read_volatile(iat_ptr) } != (slot.replacement)() {
        return;
    }
    let mut old_prot = PAGE_PROTECTION_FLAGS(0);
    // SAFETY: Restore the original IAT slot outside Loader Lock before loading the core DLL.
    if unsafe {
        VirtualProtect(
            iat_ptr.cast(),
            core::mem::size_of::<usize>(),
            PAGE_READWRITE,
            &mut old_prot,
        )
    }
    .is_ok()
    {
        // SAFETY: Restoring original import address into host IAT.
        unsafe { core::ptr::write_volatile(iat_ptr, orig) };
        let mut unused = PAGE_PROTECTION_FLAGS(0);
        // SAFETY: Restoring IAT page protection.
        let _ = unsafe {
            VirtualProtect(
                iat_ptr.cast(),
                core::mem::size_of::<usize>(),
                old_prot,
                &mut unused,
            )
        };
    }
}

unsafe extern "system" fn hook_get_startup_info_w(startup_info: *mut c_void) {
    ensure_core_bootstrapped(BootPath::Iat);
    let orig = HOOK_SLOTS[SLOT_STARTUP_W].original.load(Ordering::Acquire);
    if orig != 0 {
        // SAFETY: Calling the saved original `GetStartupInfoW` pointer with identical ABI.
        let func =
            unsafe { core::mem::transmute::<usize, unsafe extern "system" fn(*mut c_void)>(orig) };
        // SAFETY: `func` is the original import with this exact signature.
        unsafe { func(startup_info) };
    }
}

unsafe extern "system" fn hook_get_startup_info_a(startup_info: *mut c_void) {
    ensure_core_bootstrapped(BootPath::Iat);
    let orig = HOOK_SLOTS[SLOT_STARTUP_A].original.load(Ordering::Acquire);
    if orig != 0 {
        // SAFETY: Calling the saved original `GetStartupInfoA` pointer with identical ABI.
        let func =
            unsafe { core::mem::transmute::<usize, unsafe extern "system" fn(*mut c_void)>(orig) };
        // SAFETY: `func` is the original import with this exact signature.
        unsafe { func(startup_info) };
    }
}

unsafe extern "system" fn hook_get_command_line_w() -> *mut c_void {
    ensure_core_bootstrapped(BootPath::Iat);
    let orig = HOOK_SLOTS[SLOT_CMDLINE_W].original.load(Ordering::Acquire);
    if orig != 0 {
        // SAFETY: Calling the saved original `GetCommandLineW` pointer with identical ABI.
        let func = unsafe {
            core::mem::transmute::<usize, unsafe extern "system" fn() -> *mut c_void>(orig)
        };
        // SAFETY: `func` is the original import with this exact signature.
        return unsafe { func() };
    }
    core::ptr::null_mut()
}

unsafe extern "system" fn hook_get_command_line_a() -> *mut c_void {
    ensure_core_bootstrapped(BootPath::Iat);
    let orig = HOOK_SLOTS[SLOT_CMDLINE_A].original.load(Ordering::Acquire);
    if orig != 0 {
        // SAFETY: Calling the saved original `GetCommandLineA` pointer with identical ABI.
        let func = unsafe {
            core::mem::transmute::<usize, unsafe extern "system" fn() -> *mut c_void>(orig)
        };
        // SAFETY: `func` is the original import with this exact signature.
        return unsafe { func() };
    }
    core::ptr::null_mut()
}

unsafe extern "system" fn hook_get_system_time_as_file_time(file_time: *mut c_void) {
    ensure_core_bootstrapped(BootPath::Iat);
    let orig = HOOK_SLOTS[SLOT_SYSTIME].original.load(Ordering::Acquire);
    if orig != 0 {
        // SAFETY: Calling the saved original `GetSystemTimeAsFileTime` pointer with identical ABI.
        let func =
            unsafe { core::mem::transmute::<usize, unsafe extern "system" fn(*mut c_void)>(orig) };
        // SAFETY: `func` is the original import with this exact signature.
        unsafe { func(file_time) };
    }
}

unsafe extern "system" fn hook_get_file_version_info_size_w(
    filename: *const c_void,
    handle: *mut u32,
) -> u32 {
    ensure_core_bootstrapped(BootPath::Iat);
    let orig = HOOK_SLOTS[SLOT_VER_SIZE_W].original.load(Ordering::Acquire);
    if orig != 0 {
        // SAFETY: Calling the saved original `GetFileVersionInfoSizeW` pointer with identical ABI.
        let func = unsafe {
            core::mem::transmute::<usize, unsafe extern "system" fn(*const c_void, *mut u32) -> u32>(
                orig,
            )
        };
        // SAFETY: `func` is the original import with this exact signature; arguments are the caller's.
        return unsafe { func(filename, handle) };
    }
    0
}

unsafe extern "system" fn hook_get_file_version_info_size_a(
    filename: *const c_void,
    handle: *mut u32,
) -> u32 {
    ensure_core_bootstrapped(BootPath::Iat);
    let orig = HOOK_SLOTS[SLOT_VER_SIZE_A].original.load(Ordering::Acquire);
    if orig != 0 {
        // SAFETY: Calling the saved original `GetFileVersionInfoSizeA` pointer with identical ABI.
        let func = unsafe {
            core::mem::transmute::<usize, unsafe extern "system" fn(*const c_void, *mut u32) -> u32>(
                orig,
            )
        };
        // SAFETY: `func` is the original import with this exact signature; arguments are the caller's.
        return unsafe { func(filename, handle) };
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn replacement() -> usize {
        0x1111_2222
    }

    /// Stands in for one IAT entry: heap memory, so `VirtualProtect` works on it.
    fn patched(original: usize) -> (HookSlot, Box<usize>) {
        let slot = HookSlot::new("Test", replacement);
        let mut entry = Box::new(original);
        // SAFETY: `entry` is a live, aligned, readable word.
        unsafe { patch_iat_slot(&slot, std::ptr::from_mut(&mut *entry)) };
        (slot, entry)
    }

    fn read(entry: &usize) -> usize {
        // SAFETY: A plain read of a live word that was written through a raw pointer.
        unsafe { std::ptr::read_volatile(entry) }
    }

    #[test]
    fn a_slot_that_is_still_ours_goes_back_to_the_original() {
        let (slot, entry) = patched(0xAAAA_BBBB);
        assert_eq!(read(&entry), replacement());
        // SAFETY: `entry` outlives the call.
        unsafe { restore_iat_slot(&slot) };
        assert_eq!(read(&entry), 0xAAAA_BBBB);
    }

    #[test]
    fn a_hook_another_tool_put_on_top_stays() {
        let (slot, mut entry) = patched(0xAAAA_BBBB);
        // SAFETY: Another tool writes its own hook over ours.
        unsafe { std::ptr::write_volatile(std::ptr::from_mut(&mut *entry), 0xCCCC_DDDD) };
        // SAFETY: `entry` outlives the call.
        unsafe { restore_iat_slot(&slot) };
        assert_eq!(read(&entry), 0xCCCC_DDDD);
    }
}
