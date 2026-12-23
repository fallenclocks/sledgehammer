// Ported from fable-ext: crates/forzatech-bridge/src/win32/hooks.rs @ fb986d3
//! The Windows side of [`super`]: DXGI vtable hooks through a `HookBackend`.

#![allow(unsafe_code)]

use std::cell::Cell;
use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};

use sledgehammer_hook::HookBackend;
use windows::core::{s, w, IUnknown, Interface, BOOL, HRESULT, PCWSTR};
use windows::Win32::Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, WPARAM};
use windows::Win32::Graphics::Direct3D::D3D_FEATURE_LEVEL_11_0;
use windows::Win32::Graphics::Direct3D12::{
    D3D12CreateDevice, ID3D12CommandQueue, ID3D12Device, D3D12_COMMAND_LIST_TYPE_DIRECT,
    D3D12_COMMAND_QUEUE_DESC, D3D12_COMMAND_QUEUE_FLAG_NONE,
};
use windows::Win32::Graphics::Dxgi::Common::{
    DXGI_ALPHA_MODE_IGNORE, DXGI_COLOR_SPACE_TYPE, DXGI_FORMAT, DXGI_FORMAT_R8G8B8A8_UNORM,
    DXGI_SAMPLE_DESC,
};
use windows::Win32::Graphics::Dxgi::{
    CreateDXGIFactory1, IDXGIAdapter, IDXGIFactory2, IDXGIFactory2_Vtbl, IDXGIFactory4,
    IDXGIOutput, IDXGISwapChain, IDXGISwapChain1, IDXGISwapChain3, IDXGISwapChain3_Vtbl,
    IDXGISwapChain_Vtbl, DXGI_PRESENT, DXGI_PRESENT_PARAMETERS, DXGI_SCALING_STRETCH,
    DXGI_SWAP_CHAIN_DESC, DXGI_SWAP_CHAIN_DESC1, DXGI_SWAP_EFFECT_FLIP_DISCARD,
    DXGI_USAGE_RENDER_TARGET_OUTPUT,
};
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows::Win32::System::Threading::GetCurrentProcessId;
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, EnumWindows, GetWindowThreadProcessId,
    IsWindowVisible, RegisterClassExW, UnregisterClassW, WINDOW_EX_STYLE, WNDCLASSEXW,
    WS_OVERLAPPEDWINDOW,
};

use super::{
    current_format, dispatch, Dx12Hooks, HookPoint, InstallReport, SwapchainErrorKind,
    SwapchainEvent, SwapchainHookConfig, SwapchainHookError,
};
use crate::classify::dxgi_formats;

static BACKEND: OnceLock<Arc<dyn HookBackend>> = OnceLock::new();
static INSTALLED: AtomicBool = AtomicBool::new(false);
/// `true` for [`Dx12Hooks::Full`]: hook resize and color space from the game swapchain too.
static FULL_DX12_HOOKS: AtomicBool = AtomicBool::new(false);

static ORIG_CREATE_SWAPCHAIN_FOR_HWND: AtomicUsize = AtomicUsize::new(0);
static ORIG_CREATE_SWAPCHAIN: AtomicUsize = AtomicUsize::new(0);
static ORIG_PRESENT: AtomicUsize = AtomicUsize::new(0);
static ORIG_PRESENT1: AtomicUsize = AtomicUsize::new(0);
static ORIG_RESIZE_BUFFERS: AtomicUsize = AtomicUsize::new(0);
static ORIG_RESIZE_BUFFERS1: AtomicUsize = AtomicUsize::new(0);
static ORIG_SET_COLOR_SPACE1: AtomicUsize = AtomicUsize::new(0);
static ORIG_EXIT_PROCESS: AtomicUsize = AtomicUsize::new(0);

/// Every created hook. Shared by the one-time install and the lazy swapchain-vtable
/// install, so no target is hooked twice.
static HOOKS: Mutex<Hooks> = Mutex::new(Hooks {
    created: Vec::new(),
    stopped: false,
});

struct Hooks {
    created: Vec<CreatedHook>,
    /// Set by [`disable_all`]: the module that holds the detours may be unloaded soon.
    stopped: bool,
}

struct CreatedHook {
    target: usize,
    point: HookPoint,
    enabled: bool,
}

fn hooks() -> MutexGuard<'static, Hooks> {
    HOOKS.lock().unwrap_or_else(|e| e.into_inner())
}

thread_local! {
    static IN_DXGI_PRESENT: Cell<bool> = const { Cell::new(false) };
    /// Set while the probe creates its own swapchain, so the creation detours don't
    /// treat it as the game's.
    static IN_LATE_PROBE: Cell<bool> = const { Cell::new(false) };
}

type CreateSwapChainForHwndFn = unsafe extern "system" fn(
    *mut c_void,
    *mut c_void,
    HWND,
    *const DXGI_SWAP_CHAIN_DESC1,
    *const c_void,
    *mut c_void,
    *mut *mut c_void,
) -> HRESULT;
type CreateSwapChainFn = unsafe extern "system" fn(
    *mut c_void,
    *mut c_void,
    *const DXGI_SWAP_CHAIN_DESC,
    *mut *mut c_void,
) -> HRESULT;
type PresentFn = unsafe extern "system" fn(*mut c_void, u32, DXGI_PRESENT) -> HRESULT;
type Present1Fn = unsafe extern "system" fn(
    *mut c_void,
    u32,
    DXGI_PRESENT,
    *const DXGI_PRESENT_PARAMETERS,
) -> HRESULT;
type ResizeBuffersFn =
    unsafe extern "system" fn(*mut c_void, u32, u32, u32, DXGI_FORMAT, u32) -> HRESULT;
type ResizeBuffers1Fn = unsafe extern "system" fn(
    *mut c_void,
    u32,
    u32,
    u32,
    DXGI_FORMAT,
    u32,
    *const u32,
    *const *mut c_void,
) -> HRESULT;
type SetColorSpace1Fn = unsafe extern "system" fn(*mut c_void, DXGI_COLOR_SPACE_TYPE) -> HRESULT;
type ExitProcessFn = unsafe extern "system" fn(u32);

fn slot(point: HookPoint) -> &'static AtomicUsize {
    match point {
        HookPoint::CreateSwapChain => &ORIG_CREATE_SWAPCHAIN,
        HookPoint::CreateSwapChainForHwnd => &ORIG_CREATE_SWAPCHAIN_FOR_HWND,
        HookPoint::Present => &ORIG_PRESENT,
        HookPoint::Present1 => &ORIG_PRESENT1,
        HookPoint::ResizeBuffers => &ORIG_RESIZE_BUFFERS,
        HookPoint::ResizeBuffers1 => &ORIG_RESIZE_BUFFERS1,
        HookPoint::SetColorSpace1 => &ORIG_SET_COLOR_SPACE1,
        HookPoint::ExitProcess => &ORIG_EXIT_PROCESS,
    }
}

fn detour(point: HookPoint) -> usize {
    match point {
        HookPoint::CreateSwapChain => create_swap_chain_detour as *const () as usize,
        HookPoint::CreateSwapChainForHwnd => {
            create_swap_chain_for_hwnd_detour as *const () as usize
        }
        HookPoint::Present => present_detour as *const () as usize,
        HookPoint::Present1 => present1_detour as *const () as usize,
        HookPoint::ResizeBuffers => resize_buffers_detour as *const () as usize,
        HookPoint::ResizeBuffers1 => resize_buffers1_detour as *const () as usize,
        HookPoint::SetColorSpace1 => set_color_space1_detour as *const () as usize,
        HookPoint::ExitProcess => exit_process_detour as *const () as usize,
    }
}

/// Creates and enables a hook on `target` for `point`.
///
/// Returns `Ok(false)` when nothing was done: the target is null, already hooked (for
/// this or another point), or `point` already has a trampoline. One trampoline slot per
/// method: a second, different implementation (a wrapper swapchain created after the
/// native one, or the other way round) would overwrite the slot and make the first
/// implementation's detour call the wrong original, so only the first hook is kept.
///
/// A hook that was created but could not be enabled is enabled by the next call for the
/// same target and point.
fn hook(point: HookPoint, target: usize) -> Result<bool, SwapchainHookError> {
    let Some(backend) = BACKEND.get() else {
        return Err(not_installed("swapchain::install has not run"));
    };
    if target == 0 {
        return Ok(false);
    }
    // Held to the end, so two threads cannot both find the slot free.
    let mut hooks = hooks();
    if hooks.stopped {
        return Err(not_installed("swapchain::disable_all has run"));
    }
    let at = match hooks.created.iter().position(|h| h.target == target) {
        Some(at) if hooks.created[at].enabled || hooks.created[at].point != point => {
            return Ok(false);
        }
        Some(at) => at,
        None => {
            let orig = slot(point);
            if orig.load(Ordering::Acquire) != 0 {
                return Ok(false);
            }
            let trampoline = backend
                .create(target, detour(point))
                .map_err(|e| SwapchainHookError::hook(point, &e))?;
            orig.store(trampoline, Ordering::Release);
            hooks.created.push(CreatedHook {
                target,
                point,
                enabled: false,
            });
            hooks.created.len() - 1
        }
    };
    backend
        .enable(target)
        .map_err(|e| SwapchainHookError::hook(point, &e))?;
    hooks.created[at].enabled = true;
    drop(hooks);
    tracing::debug!(hook = %point, target = format_args!("{target:#x}"), "swapchain hook enabled");
    Ok(true)
}

fn not_installed(message: &str) -> SwapchainHookError {
    SwapchainHookError::new(SwapchainErrorKind::NotInstalled, message)
}

fn is_enabled(point: HookPoint) -> bool {
    hooks()
        .created
        .iter()
        .any(|h| h.enabled && h.point == point)
}

pub(super) fn install(
    backend: Arc<dyn HookBackend>,
    config: &SwapchainHookConfig,
) -> Result<InstallReport, SwapchainHookError> {
    if INSTALLED.swap(true, Ordering::AcqRel) || BACKEND.set(backend).is_err() {
        return Err(SwapchainHookError::new(
            SwapchainErrorKind::AlreadyInstalled,
            "swapchain hooks are already installed in this process",
        ));
    }
    FULL_DX12_HOOKS.store(config.hooks == Dx12Hooks::Full, Ordering::Release);
    let mut report = InstallReport::default();
    let mut record = |point: HookPoint, result: Result<bool, SwapchainHookError>| match result {
        Ok(true) => report.hooked.push(point),
        Ok(false) => {}
        Err(e) => {
            tracing::warn!(hook = %point, error = %e, "swapchain hook failed");
            report.failed.push((point, e));
        }
    };

    // Only the factory's creation methods are hooked here. No device, queue, window or
    // swapchain is created: the swapchain methods are hooked from the vtable of the
    // swapchain the game itself creates.
    // SAFETY: Creating a DXGI factory has no side effects beyond the object itself.
    match unsafe { CreateDXGIFactory1::<IDXGIFactory2>() } {
        Ok(factory) => {
            let f_vt: &IDXGIFactory2_Vtbl = Interface::vtable(&factory);
            record(
                HookPoint::CreateSwapChainForHwnd,
                hook(
                    HookPoint::CreateSwapChainForHwnd,
                    f_vt.CreateSwapChainForHwnd as usize,
                ),
            );
            record(
                HookPoint::CreateSwapChain,
                hook(
                    HookPoint::CreateSwapChain,
                    f_vt.base__.base__.CreateSwapChain as usize,
                ),
            );
        }
        Err(e) => {
            let err = SwapchainHookError::new(
                SwapchainErrorKind::Graphics,
                format!("CreateDXGIFactory1 failed: {e}"),
            );
            record(HookPoint::CreateSwapChainForHwnd, Err(err.clone()));
            record(HookPoint::CreateSwapChain, Err(err));
        }
    }

    if config.exit_process {
        // SAFETY: Resolving an export of the already-loaded kernel32.dll.
        let target = unsafe {
            GetModuleHandleW(w!("kernel32.dll"))
                .ok()
                .and_then(|h| GetProcAddress(h, s!("ExitProcess")))
        };
        record(
            HookPoint::ExitProcess,
            hook(HookPoint::ExitProcess, target.map_or(0, |f| f as usize)),
        );
    }

    if config.late_boot_watch {
        spawn_late_swapchain_watch();
    }
    Ok(report)
}

pub(super) fn hooked_points() -> Vec<HookPoint> {
    let mut points: Vec<HookPoint> = hooks()
        .created
        .iter()
        .filter(|h| h.enabled)
        .map(|h| h.point)
        .collect();
    points.sort_unstable();
    points
}

pub(super) fn disable_all() -> Result<(), SwapchainHookError> {
    let Some(backend) = BACKEND.get() else {
        return Ok(());
    };
    let mut hooks = hooks();
    hooks.stopped = true;
    let mut first_err = None;
    for hook in hooks.created.iter_mut().filter(|h| h.enabled) {
        match backend.disable(hook.target) {
            Ok(()) => hook.enabled = false,
            Err(e) => {
                first_err.get_or_insert(SwapchainHookError::hook(hook.point, &e));
            }
        }
    }
    first_err.map_or(Ok(()), Err)
}

/// Hooks the swapchain methods from the vtable of `raw_swapchain`. Idempotent per target.
fn hook_swapchain_vtable(
    raw_swapchain: *mut c_void,
    source: &str,
) -> Result<Vec<HookPoint>, SwapchainHookError> {
    if raw_swapchain.is_null() {
        return Ok(Vec::new());
    }
    // SAFETY: Borrow the swapchain without changing its refcount; the caller holds it.
    let Some(sc) = (unsafe { IDXGISwapChain::from_raw_borrowed(&raw_swapchain) }) else {
        return Ok(Vec::new());
    };
    let full = FULL_DX12_HOOKS.load(Ordering::Acquire);
    let vt0: &IDXGISwapChain_Vtbl = Interface::vtable(sc);
    let mut wanted = vec![(HookPoint::Present, vt0.Present as usize)];
    if full {
        wanted.push((HookPoint::ResizeBuffers, vt0.ResizeBuffers as usize));
    }
    if let Ok(sc3) = sc.cast::<IDXGISwapChain3>() {
        let vt3: &IDXGISwapChain3_Vtbl = Interface::vtable(&sc3);
        wanted.push((HookPoint::Present1, vt3.base__.base__.Present1 as usize));
        if full {
            wanted.push((HookPoint::ResizeBuffers1, vt3.ResizeBuffers1 as usize));
            wanted.push((HookPoint::SetColorSpace1, vt3.SetColorSpace1 as usize));
        }
    }

    let mut hooked = Vec::new();
    let mut first_err = None;
    for (point, target) in wanted {
        match hook(point, target) {
            Ok(true) => hooked.push(point),
            Ok(false) => {}
            Err(e) => {
                tracing::warn!(hook = %point, error = %e, "swapchain hook failed");
                first_err.get_or_insert(e);
            }
        }
    }
    tracing::info!(
        source,
        swapchain = format_args!("{:#x}", raw_swapchain as usize),
        vtable = format_args!("{:#x}", vt0 as *const IDXGISwapChain_Vtbl as usize),
        hooked = ?hooked,
        "swapchain vtable hooked"
    );
    match first_err {
        Some(e) if !is_enabled(HookPoint::Present) => Err(e),
        _ => Ok(hooked),
    }
}

pub(super) unsafe fn hook_from_existing(
    swapchain: usize,
) -> Result<Vec<HookPoint>, SwapchainHookError> {
    if BACKEND.get().is_none() {
        return Err(not_installed("swapchain::install has not run"));
    }
    hook_swapchain_vtable(swapchain as *mut c_void, "framework swapchain")
}

/// Late boot: how long one of our process's windows must be visible, with no swapchain
/// creation observed, before we assume the game created its swapchain before our hooks.
const LATE_SWAPCHAIN_GRACE_MS: u32 = 5_000;
const LATE_SWAPCHAIN_POLL_MS: u32 = 250;
/// Stop watching after this long (a process that never shows a window never presents).
const LATE_SWAPCHAIN_GIVE_UP_MS: u32 = 180_000;

/// Starts a watcher for the late-boot case: if the game already created its swapchain
/// before the creation detours were installed, Present is never hooked from it. When a
/// window of ours stays visible for [`LATE_SWAPCHAIN_GRACE_MS`] without a creation call,
/// Present is hooked from a throwaway probe swapchain instead.
fn spawn_late_swapchain_watch() {
    let _ = std::thread::Builder::new()
        .name("sledgehammer-late-swapchain".into())
        .spawn(|| {
            let mut visible_ms = 0u32;
            let mut total_ms = 0u32;
            while total_ms < LATE_SWAPCHAIN_GIVE_UP_MS {
                std::thread::sleep(std::time::Duration::from_millis(u64::from(
                    LATE_SWAPCHAIN_POLL_MS,
                )));
                total_ms += LATE_SWAPCHAIN_POLL_MS;
                if is_enabled(HookPoint::Present) || hooks().stopped {
                    return; // A game swapchain creation was observed and hooked, or all is off.
                }
                if process_has_visible_window() {
                    visible_ms += LATE_SWAPCHAIN_POLL_MS;
                } else {
                    visible_ms = 0;
                }
                if visible_ms >= LATE_SWAPCHAIN_GRACE_MS {
                    match hook_from_probe_swapchain() {
                        Ok(true) => tracing::warn!(
                            "late boot: no swapchain creation observed; Present hooked from a \
                             probe swapchain (no Created event for the pre-existing swapchain)"
                        ),
                        Ok(false) => tracing::warn!(
                            "late boot: no swapchain creation observed and the probe did not \
                             hook Present"
                        ),
                        Err(e) => tracing::warn!(
                            error = %e,
                            "late boot: no swapchain creation observed and the probe failed"
                        ),
                    }
                    return;
                }
            }
        });
}

unsafe extern "system" fn find_visible_window(hwnd: HWND, lparam: LPARAM) -> BOOL {
    let mut pid = 0u32;
    // SAFETY: `hwnd` comes from EnumWindows; `pid` is writable.
    unsafe { GetWindowThreadProcessId(hwnd, Some(&mut pid)) };
    // SAFETY: `lparam` carries a pointer to the caller's `(u32, bool)` for this call only.
    let state = unsafe { &mut *(lparam.0 as *mut (u32, bool)) };
    // SAFETY: Plain query on a window handle.
    if pid == state.0 && unsafe { IsWindowVisible(hwnd) }.as_bool() {
        state.1 = true;
        return BOOL(0); // Stop enumerating.
    }
    BOOL(1)
}

fn process_has_visible_window() -> bool {
    // SAFETY: No preconditions.
    let mut state = (unsafe { GetCurrentProcessId() }, false);
    // SAFETY: The callback only touches `state` during this call.
    let _ = unsafe {
        EnumWindows(
            Some(find_visible_window),
            LPARAM(&mut state as *mut (u32, bool) as isize),
        )
    };
    state.1
}

unsafe extern "system" fn probe_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    // SAFETY: Default handling for the hidden probe window.
    unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
}

pub(super) fn hook_from_probe_swapchain() -> Result<bool, SwapchainHookError> {
    if BACKEND.get().is_none() {
        return Err(not_installed("swapchain::install has not run"));
    }
    if is_enabled(HookPoint::Present) {
        return Ok(true);
    }
    let class_name = w!("SledgehammerSwapchainProbe");
    // SAFETY: NULL module = host EXE handle.
    let hinstance = unsafe { GetModuleHandleW(PCWSTR::null()) }
        .map(|h| HINSTANCE(h.0))
        .unwrap_or_default();
    let wc = WNDCLASSEXW {
        cbSize: core::mem::size_of::<WNDCLASSEXW>() as u32,
        lpfnWndProc: Some(probe_wnd_proc),
        hInstance: hinstance,
        lpszClassName: class_name,
        ..Default::default()
    };
    // SAFETY: Registering a private window class with a valid descriptor.
    let atom = unsafe { RegisterClassExW(&wc) };
    // SAFETY: Creating a hidden (never shown) 64x64 window.
    let hwnd = unsafe {
        CreateWindowExW(
            WINDOW_EX_STYLE(0),
            class_name,
            w!("SledgehammerProbe"),
            WS_OVERLAPPEDWINDOW,
            0,
            0,
            64,
            64,
            None,
            None,
            Some(hinstance),
            None,
        )
    };
    let result = match hwnd {
        Ok(hwnd) => {
            let r = probe_swapchain_on(hwnd);
            // SAFETY: Destroying the window we created above.
            let _ = unsafe { DestroyWindow(hwnd) };
            r
        }
        Err(e) => Err(SwapchainHookError::new(
            SwapchainErrorKind::Graphics,
            format!("probe window: {e}"),
        )),
    };
    if atom != 0 {
        // SAFETY: Unregistering the class we registered above.
        let _ = unsafe { UnregisterClassW(class_name, Some(hinstance)) };
    }
    result.map(|_| is_enabled(HookPoint::Present))
}

fn graphics(what: &str, e: windows::core::Error) -> SwapchainHookError {
    SwapchainHookError::new(SwapchainErrorKind::Graphics, format!("probe {what}: {e}"))
}

fn probe_swapchain_on(hwnd: HWND) -> Result<Vec<HookPoint>, SwapchainHookError> {
    // SAFETY: Creating a DXGI factory has no side effects beyond the object itself.
    let factory4 =
        unsafe { CreateDXGIFactory1::<IDXGIFactory4>() }.map_err(|e| graphics("factory", e))?;
    let mut device_opt: Option<ID3D12Device> = None;
    // SAFETY: Creating a device on the default adapter; WARP if that fails.
    if unsafe { D3D12CreateDevice(None::<&IUnknown>, D3D_FEATURE_LEVEL_11_0, &mut device_opt) }
        .is_err()
    {
        // SAFETY: Enumerating the software adapter.
        let warp = unsafe { factory4.EnumWarpAdapter::<IDXGIAdapter>() }
            .map_err(|e| graphics("WARP adapter", e))?;
        // SAFETY: Creating a device on the WARP adapter.
        unsafe { D3D12CreateDevice(&warp, D3D_FEATURE_LEVEL_11_0, &mut device_opt) }
            .map_err(|e| graphics("device", e))?;
    }
    let device = device_opt.ok_or_else(|| {
        SwapchainHookError::new(SwapchainErrorKind::Graphics, "probe device: none returned")
    })?;
    let q_desc = D3D12_COMMAND_QUEUE_DESC {
        Type: D3D12_COMMAND_LIST_TYPE_DIRECT,
        Priority: 0,
        Flags: D3D12_COMMAND_QUEUE_FLAG_NONE,
        NodeMask: 0,
    };
    // SAFETY: Valid queue descriptor.
    let queue = unsafe { device.CreateCommandQueue::<ID3D12CommandQueue>(&q_desc) }
        .map_err(|e| graphics("queue", e))?;
    let factory2 = factory4
        .cast::<IDXGIFactory2>()
        .map_err(|e| graphics("factory2", e))?;
    let sc_desc = DXGI_SWAP_CHAIN_DESC1 {
        Width: 64,
        Height: 64,
        Format: DXGI_FORMAT_R8G8B8A8_UNORM,
        Stereo: false.into(),
        SampleDesc: DXGI_SAMPLE_DESC {
            Count: 1,
            Quality: 0,
        },
        BufferUsage: DXGI_USAGE_RENDER_TARGET_OUTPUT,
        BufferCount: 2,
        Scaling: DXGI_SCALING_STRETCH,
        SwapEffect: DXGI_SWAP_EFFECT_FLIP_DISCARD,
        AlphaMode: DXGI_ALPHA_MODE_IGNORE,
        Flags: 0,
    };
    IN_LATE_PROBE.with(|f| f.set(true));
    // SAFETY: Valid queue, window and descriptor; goes through our creation detour, which
    // skips it because `IN_LATE_PROBE` is set.
    let sc = unsafe {
        factory2.CreateSwapChainForHwnd(&queue, hwnd, &sc_desc, None, None::<&IDXGIOutput>)
    };
    IN_LATE_PROBE.with(|f| f.set(false));
    let sc1 = sc.map_err(|e| graphics("swapchain", e))?;
    hook_swapchain_vtable(sc1.as_raw(), "probe swapchain")
}

/// Hooks a swapchain the game just created and tells the framework about it.
fn on_game_swapchain_created(queue: *mut c_void, swapchain: *mut c_void, format: u32) {
    if IN_LATE_PROBE.with(Cell::get) || swapchain.is_null() {
        return;
    }
    let _ = hook_swapchain_vtable(swapchain, "game swapchain");
    dispatch(&SwapchainEvent::Created {
        queue: queue as usize,
        swapchain: swapchain as usize,
        format,
    });
}

unsafe extern "system" fn create_swap_chain_for_hwnd_detour(
    this: *mut c_void,
    p_device: *mut c_void,
    hwnd: HWND,
    p_desc: *const DXGI_SWAP_CHAIN_DESC1,
    p_fullscreen_desc: *const c_void,
    p_restrict_to_output: *mut c_void,
    pp_swapchain: *mut *mut c_void,
) -> HRESULT {
    let orig = ORIG_CREATE_SWAPCHAIN_FOR_HWND.load(Ordering::Acquire);
    // SAFETY: `orig` is the backend's trampoline for this method.
    let func = unsafe { core::mem::transmute::<usize, CreateSwapChainForHwndFn>(orig) };
    // SAFETY: Forwarding the caller's arguments unchanged.
    let hr = unsafe {
        func(
            this,
            p_device,
            hwnd,
            p_desc,
            p_fullscreen_desc,
            p_restrict_to_output,
            pp_swapchain,
        )
    };
    if hr.is_ok() && !pp_swapchain.is_null() {
        // SAFETY: On success DXGI wrote the new swapchain; `p_desc` is the caller's
        // descriptor, valid for this call.
        let (sc, format) = unsafe {
            (
                *pp_swapchain,
                p_desc.as_ref().map_or(0, |d| d.Format.0 as u32),
            )
        };
        on_game_swapchain_created(p_device, sc, format);
    }
    hr
}

unsafe extern "system" fn create_swap_chain_detour(
    this: *mut c_void,
    p_device: *mut c_void,
    p_desc: *const DXGI_SWAP_CHAIN_DESC,
    pp_swapchain: *mut *mut c_void,
) -> HRESULT {
    let orig = ORIG_CREATE_SWAPCHAIN.load(Ordering::Acquire);
    // SAFETY: `orig` is the backend's trampoline for this method.
    let func = unsafe { core::mem::transmute::<usize, CreateSwapChainFn>(orig) };
    // SAFETY: Forwarding the caller's arguments unchanged.
    let hr = unsafe { func(this, p_device, p_desc, pp_swapchain) };
    if hr.is_ok() && !pp_swapchain.is_null() {
        // SAFETY: As above.
        let (sc, format) = unsafe {
            (
                *pp_swapchain,
                p_desc.as_ref().map_or(0, |d| d.BufferDesc.Format.0 as u32),
            )
        };
        on_game_swapchain_created(p_device, sc, format);
    }
    hr
}

unsafe extern "system" fn exit_process_detour(exit_code: u32) {
    // Other threads are still alive here, so the framework can flush and unload cleanly.
    crate::frame::record_exit_code(exit_code);
    crate::frame::on_process_exit();
    let orig = ORIG_EXIT_PROCESS.load(Ordering::Acquire);
    // SAFETY: `orig` is the backend's trampoline for `kernel32!ExitProcess`.
    let func = unsafe { core::mem::transmute::<usize, ExitProcessFn>(orig) };
    // SAFETY: Forwarding the exit code.
    unsafe { func(exit_code) };
}

/// Learns the backbuffer format of a swapchain that was created before the hooks (the
/// probe case), once.
fn learn_format_once(this: *mut c_void) {
    if current_format().is_some() {
        return;
    }
    // SAFETY: `this` is the swapchain being presented, alive for this call.
    let Some(sc) = (unsafe { IDXGISwapChain::from_raw_borrowed(&this) }) else {
        return;
    };
    if let Ok(sc1) = sc.cast::<IDXGISwapChain1>() {
        // SAFETY: Plain query on a live swapchain.
        if let Ok(desc) = unsafe { sc1.GetDesc1() } {
            if desc.Format.0 as u32 != dxgi_formats::UNKNOWN {
                super::note_format(desc.Format.0 as u32);
            }
        }
    }
}

/// Runs the frame callbacks and the Present event for an outer Present. Returns `true` if
/// this call is the outer one (and must clear the flag afterwards).
fn enter_present(this: *mut c_void) -> bool {
    let was_in = IN_DXGI_PRESENT.with(|f| f.replace(true));
    if !was_in {
        learn_format_once(this);
        crate::frame::on_present();
        dispatch(&SwapchainEvent::Present {
            swapchain: this as usize,
        });
    }
    !was_in
}

unsafe extern "system" fn present_detour(
    this: *mut c_void,
    sync_interval: u32,
    flags: DXGI_PRESENT,
) -> HRESULT {
    let outer = enter_present(this);
    let orig = ORIG_PRESENT.load(Ordering::Acquire);
    // SAFETY: `orig` is the backend's trampoline for Present.
    let func = unsafe { core::mem::transmute::<usize, PresentFn>(orig) };
    // SAFETY: Forwarding the caller's arguments unchanged.
    let hr = unsafe { func(this, sync_interval, flags) };
    if outer {
        IN_DXGI_PRESENT.with(|f| f.set(false));
    }
    hr
}

unsafe extern "system" fn present1_detour(
    this: *mut c_void,
    sync_interval: u32,
    present_flags: DXGI_PRESENT,
    p_present_parameters: *const DXGI_PRESENT_PARAMETERS,
) -> HRESULT {
    let outer = enter_present(this);
    let orig = ORIG_PRESENT1.load(Ordering::Acquire);
    // SAFETY: `orig` is the backend's trampoline for Present1.
    let func = unsafe { core::mem::transmute::<usize, Present1Fn>(orig) };
    // SAFETY: Forwarding the caller's arguments unchanged.
    let hr = unsafe { func(this, sync_interval, present_flags, p_present_parameters) };
    if outer {
        IN_DXGI_PRESENT.with(|f| f.set(false));
    }
    hr
}

/// The format a successful resize leaves in place: the requested one, or the previous
/// one when `DXGI_FORMAT_UNKNOWN` (keep) was passed.
fn format_after_resize(requested: DXGI_FORMAT) -> u32 {
    match requested.0 as u32 {
        dxgi_formats::UNKNOWN => current_format().unwrap_or(dxgi_formats::UNKNOWN),
        f => f,
    }
}

unsafe extern "system" fn resize_buffers_detour(
    this: *mut c_void,
    buffer_count: u32,
    width: u32,
    height: u32,
    new_format: DXGI_FORMAT,
    swapchain_flags: u32,
) -> HRESULT {
    dispatch(&SwapchainEvent::BeforeResize {
        swapchain: this as usize,
        format: new_format.0 as u32,
    });
    let orig = ORIG_RESIZE_BUFFERS.load(Ordering::Acquire);
    // SAFETY: `orig` is the backend's trampoline for ResizeBuffers.
    let func = unsafe { core::mem::transmute::<usize, ResizeBuffersFn>(orig) };
    // SAFETY: Forwarding the caller's arguments unchanged.
    let hr = unsafe {
        func(
            this,
            buffer_count,
            width,
            height,
            new_format,
            swapchain_flags,
        )
    };
    if hr.is_ok() {
        dispatch(&SwapchainEvent::AfterResize {
            swapchain: this as usize,
            format: format_after_resize(new_format),
        });
    }
    hr
}

#[allow(clippy::too_many_arguments)]
unsafe extern "system" fn resize_buffers1_detour(
    this: *mut c_void,
    buffer_count: u32,
    width: u32,
    height: u32,
    format: DXGI_FORMAT,
    swapchain_flags: u32,
    p_creation_node_mask: *const u32,
    pp_present_queue: *const *mut c_void,
) -> HRESULT {
    dispatch(&SwapchainEvent::BeforeResize {
        swapchain: this as usize,
        format: format.0 as u32,
    });
    let orig = ORIG_RESIZE_BUFFERS1.load(Ordering::Acquire);
    // SAFETY: `orig` is the backend's trampoline for ResizeBuffers1.
    let func = unsafe { core::mem::transmute::<usize, ResizeBuffers1Fn>(orig) };
    // SAFETY: Forwarding the caller's arguments unchanged.
    let hr = unsafe {
        func(
            this,
            buffer_count,
            width,
            height,
            format,
            swapchain_flags,
            p_creation_node_mask,
            pp_present_queue,
        )
    };
    if hr.is_ok() {
        dispatch(&SwapchainEvent::AfterResize {
            swapchain: this as usize,
            format: format_after_resize(format),
        });
    }
    hr
}

unsafe extern "system" fn set_color_space1_detour(
    this: *mut c_void,
    color_space: DXGI_COLOR_SPACE_TYPE,
) -> HRESULT {
    dispatch(&SwapchainEvent::ColorSpace {
        swapchain: this as usize,
        color_space: color_space.0,
    });
    let orig = ORIG_SET_COLOR_SPACE1.load(Ordering::Acquire);
    // SAFETY: `orig` is the backend's trampoline for SetColorSpace1.
    let func = unsafe { core::mem::transmute::<usize, SetColorSpace1Fn>(orig) };
    // SAFETY: Forwarding the caller's arguments unchanged.
    unsafe { func(this, color_space) }
}
