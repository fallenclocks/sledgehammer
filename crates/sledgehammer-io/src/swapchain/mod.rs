// Ported from fable-ext: crates/forzatech-bridge/src/win32/hooks.rs @ fb986d3
//! DXGI and Direct3D 12 swapchain hooks.
//!
//! [`install`] hooks the DXGI factory's swapchain-creation methods. When the game creates
//! its swapchain, `Present` and `Present1` (and in [`Dx12Hooks::Full`] mode
//! `ResizeBuffers`, `ResizeBuffers1` and `SetColorSpace1`) are hooked from that
//! swapchain's own vtable, so a wrapper swapchain (frame generation, Streamline) or a
//! different adapter's implementation is what gets hooked. If the game created its
//! swapchain before the hooks went in, [`hook_from_probe_swapchain`] (run automatically by
//! the late-boot watch, or directly by the framework) reads the vtable from a throwaway
//! swapchain instead.
//!
//! Every hook is created through a [`HookBackend`]. The
//! detours call [`crate::frame::on_present`] once per outer `Present` and then hand a
//! [`SwapchainEvent`] to every callback in [`swapchain_events`], in priority order. The
//! framework owns what happens on those events (an overlay, a Stage 1 boot); this module
//! only provides the mechanism.
//!
//! Changes from fable-ext: the overlay, input and VFS calls are replaced by
//! [`SwapchainEvent`] callbacks; the CreateFileW and DirectStorage hooks live in the
//! files module; recon logging goes through `tracing`; and failures are reported as
//! [`SwapchainHookError`] values instead of being dropped.

use std::fmt;
use std::sync::atomic::{AtomicI32, AtomicU32, Ordering};
use std::sync::{Arc, OnceLock};

#[cfg(windows)]
use sledgehammer_hook::HookError;
use sledgehammer_hook::{HookBackend, HookErrorKind};

use crate::classify::{classify_swapchain, dxgi_colorspaces, dxgi_formats, HdrColorMode};
use crate::multiplexer::HookMultiplexer;

#[cfg(windows)]
mod dxgi;

/// Which swapchain detours to install.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Dx12Hooks {
    /// `Present` and `Present1` only: enough to drive boot and ticks (safe mode).
    PresentOnly,
    /// `Present` plus `ResizeBuffers`, `ResizeBuffers1` and `SetColorSpace1`, for an
    /// overlay or anything else that tracks the backbuffers.
    Full,
}

/// Options for [`install`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwapchainHookConfig {
    /// Which swapchain detours to install.
    pub hooks: Dx12Hooks,
    /// Also hook `kernel32!ExitProcess` so [`crate::frame::on_process_exit`] runs while
    /// the game's other threads are still alive.
    pub exit_process: bool,
    /// Start a background watch for the late-boot case: if no swapchain creation is
    /// seen and one of the process's windows stays visible for five seconds, hook
    /// `Present` from a probe swapchain.
    pub late_boot_watch: bool,
}

impl Default for SwapchainHookConfig {
    fn default() -> Self {
        Self {
            hooks: Dx12Hooks::Full,
            exit_process: true,
            late_boot_watch: true,
        }
    }
}

/// A function this module hooks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum HookPoint {
    /// `IDXGIFactory::CreateSwapChain`.
    CreateSwapChain,
    /// `IDXGIFactory2::CreateSwapChainForHwnd`.
    CreateSwapChainForHwnd,
    /// `IDXGISwapChain::Present`.
    Present,
    /// `IDXGISwapChain1::Present1`.
    Present1,
    /// `IDXGISwapChain::ResizeBuffers`.
    ResizeBuffers,
    /// `IDXGISwapChain3::ResizeBuffers1`.
    ResizeBuffers1,
    /// `IDXGISwapChain3::SetColorSpace1`.
    SetColorSpace1,
    /// `kernel32!ExitProcess`.
    ExitProcess,
}

impl HookPoint {
    /// Every hook point, in a stable order.
    pub const ALL: [Self; 8] = [
        Self::CreateSwapChain,
        Self::CreateSwapChainForHwnd,
        Self::Present,
        Self::Present1,
        Self::ResizeBuffers,
        Self::ResizeBuffers1,
        Self::SetColorSpace1,
        Self::ExitProcess,
    ];

    /// The function's name, for logs.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::CreateSwapChain => "IDXGIFactory::CreateSwapChain",
            Self::CreateSwapChainForHwnd => "IDXGIFactory2::CreateSwapChainForHwnd",
            Self::Present => "IDXGISwapChain::Present",
            Self::Present1 => "IDXGISwapChain1::Present1",
            Self::ResizeBuffers => "IDXGISwapChain::ResizeBuffers",
            Self::ResizeBuffers1 => "IDXGISwapChain3::ResizeBuffers1",
            Self::SetColorSpace1 => "IDXGISwapChain3::SetColorSpace1",
            Self::ExitProcess => "kernel32!ExitProcess",
        }
    }
}

impl fmt::Display for HookPoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Something that happened on a hooked swapchain. Pointers are raw COM interface
/// addresses, valid only for the duration of the callback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwapchainEvent {
    /// The game created a swapchain (never sent for the probe swapchain).
    Created {
        /// For Direct3D 12, the command queue the swapchain presents on; for
        /// Direct3D 11, the device.
        queue: usize,
        /// The new swapchain.
        swapchain: usize,
        /// Its backbuffer `DXGI_FORMAT`.
        format: u32,
    },
    /// An outer `Present` or `Present1`, before the original runs. An overlay records
    /// its commands here.
    Present {
        /// The swapchain being presented.
        swapchain: usize,
    },
    /// `ResizeBuffers` or `ResizeBuffers1` is about to run: release references to the
    /// backbuffers now.
    BeforeResize {
        /// The swapchain being resized.
        swapchain: usize,
        /// The requested `DXGI_FORMAT` (`0` keeps the current one).
        format: u32,
    },
    /// `ResizeBuffers` or `ResizeBuffers1` succeeded.
    AfterResize {
        /// The resized swapchain.
        swapchain: usize,
        /// The backbuffer `DXGI_FORMAT` now in use.
        format: u32,
    },
    /// `SetColorSpace1` is about to run.
    ColorSpace {
        /// The swapchain.
        swapchain: usize,
        /// The requested `DXGI_COLOR_SPACE_TYPE`.
        color_space: i32,
    },
}

/// A swapchain event callback.
pub type SwapchainCallback = Arc<dyn Fn(&SwapchainEvent) + Send + Sync>;

static EVENTS: OnceLock<HookMultiplexer<SwapchainCallback>> = OnceLock::new();
static CURRENT_FORMAT: AtomicU32 = AtomicU32::new(dxgi_formats::UNKNOWN);
/// `i32::MIN` until a swapchain is seen being created or given a color space.
static CURRENT_COLOR_SPACE: AtomicI32 = AtomicI32::new(i32::MIN);

/// Callbacks for [`SwapchainEvent`]s, run in ascending priority on the thread that called
/// the hooked function. A panicking callback is caught and does not stop the chain.
pub fn swapchain_events() -> &'static HookMultiplexer<SwapchainCallback> {
    EVENTS.get_or_init(HookMultiplexer::new)
}

/// Sends `event` to every registered callback. Called by the detours; frameworks and
/// tests may call it too.
pub fn dispatch(event: &SwapchainEvent) {
    match *event {
        SwapchainEvent::Created { format, .. } => {
            note_format(format);
            // Every swapchain starts in this one.
            CURRENT_COLOR_SPACE.store(dxgi_colorspaces::RGB_FULL_G22_NONE_P709, Ordering::Release);
        }
        SwapchainEvent::AfterResize { format, .. } => note_format(format),
        SwapchainEvent::ColorSpace { color_space, .. } => {
            CURRENT_COLOR_SPACE.store(color_space, Ordering::Release);
        }
        SwapchainEvent::Present { .. } | SwapchainEvent::BeforeResize { .. } => {}
    }
    if let Some(events) = EVENTS.get() {
        events.for_each(|cb| {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| cb(event)));
        });
    }
}

fn note_format(format: u32) {
    if format != dxgi_formats::UNKNOWN {
        CURRENT_FORMAT.store(format, Ordering::Release);
    }
}

/// The game swapchain's backbuffer `DXGI_FORMAT`, once it is known.
#[must_use]
pub fn current_format() -> Option<u32> {
    match CURRENT_FORMAT.load(Ordering::Acquire) {
        dxgi_formats::UNKNOWN => None,
        f => Some(f),
    }
}

/// The `DXGI_COLOR_SPACE_TYPE` the game last asked for, or DXGI's default since its
/// swapchain was created. `None` when the swapchain is older than the hooks and has not
/// been given one since: DXGI cannot be asked.
#[must_use]
pub fn current_color_space() -> Option<i32> {
    match CURRENT_COLOR_SPACE.load(Ordering::Acquire) {
        i32::MIN => None,
        cs => Some(cs),
    }
}

/// SDR, HDR10 or scRGB, from [`current_format`] and [`current_color_space`]. `None` for a
/// 10-bit backbuffer whose color space is not known: it can be SDR or HDR10.
#[must_use]
pub fn current_color_mode() -> Option<HdrColorMode> {
    color_mode(current_format()?, current_color_space())
}

fn color_mode(format: u32, color_space: Option<i32>) -> Option<HdrColorMode> {
    match color_space {
        None if format == dxgi_formats::R10G10B10A2_UNORM => None,
        cs => Some(classify_swapchain(
            format,
            cs.unwrap_or(dxgi_colorspaces::RGB_FULL_G22_NONE_P709),
        )),
    }
}

/// Why a swapchain operation failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SwapchainErrorKind {
    /// This platform has no DXGI.
    Unsupported,
    /// [`install`] already ran in this process.
    AlreadyInstalled,
    /// [`install`] has not run, so there is no hook backend.
    NotInstalled,
    /// DXGI or D3D12 refused to create an object the hooks need.
    Graphics,
    /// The hook backend refused a hook.
    Hook(HookErrorKind),
}

/// A failed swapchain operation: a [`SwapchainErrorKind`] plus a message for logs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwapchainHookError {
    kind: SwapchainErrorKind,
    message: String,
}

impl SwapchainHookError {
    /// Creates an error of `kind` with a log message.
    pub fn new(kind: SwapchainErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    #[cfg(windows)]
    pub(crate) fn hook(point: HookPoint, err: &HookError) -> Self {
        Self::new(
            SwapchainErrorKind::Hook(err.kind()),
            format!("{point}: {}", err.message()),
        )
    }

    /// What went wrong.
    #[must_use]
    pub fn kind(&self) -> SwapchainErrorKind {
        self.kind
    }

    /// The log message.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for SwapchainHookError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for SwapchainHookError {}

/// What [`install`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InstallReport {
    /// Hooks created and enabled.
    pub hooked: Vec<HookPoint>,
    /// Hooks that could not be installed; the others still work.
    pub failed: Vec<(HookPoint, SwapchainHookError)>,
}

/// Installs the swapchain-creation hooks (and, if asked, the `ExitProcess` hook and the
/// late-boot watch) once per process, through `backend`.
///
/// `Present` and the other swapchain methods are hooked later, from the first swapchain
/// the game creates. Fails with [`SwapchainErrorKind::AlreadyInstalled`] on a second
/// call, and with [`SwapchainErrorKind::Unsupported`] off Windows.
pub fn install(
    backend: Arc<dyn HookBackend>,
    config: &SwapchainHookConfig,
) -> Result<InstallReport, SwapchainHookError> {
    #[cfg(windows)]
    {
        dxgi::install(backend, config)
    }
    #[cfg(not(windows))]
    {
        let _ = (backend, config);
        Err(unsupported())
    }
}

/// Hooks `Present` (and the other swapchain methods the configured mode wants) from a
/// throwaway probe swapchain, for a game that created its swapchain before [`install`].
///
/// Creates a hidden window, a device (WARP if the default adapter fails), a queue and a
/// tiny swapchain, reads its vtable, then destroys them. Returns `Ok(true)` when
/// `Present` is hooked afterwards (including when it already was).
pub fn hook_from_probe_swapchain() -> Result<bool, SwapchainHookError> {
    #[cfg(windows)]
    {
        dxgi::hook_from_probe_swapchain()
    }
    #[cfg(not(windows))]
    {
        Err(unsupported())
    }
}

/// Hooks the swapchain methods from an existing swapchain the framework already holds
/// (a raw `IDXGISwapChain` pointer). Idempotent; returns the hook points newly hooked.
///
/// # Safety
///
/// `swapchain` must be a live `IDXGISwapChain` (or derived) COM interface pointer.
#[allow(unsafe_code)]
pub unsafe fn hook_from_swapchain(swapchain: usize) -> Result<Vec<HookPoint>, SwapchainHookError> {
    #[cfg(windows)]
    {
        // SAFETY: Forwarded from the caller's contract.
        unsafe { dxgi::hook_from_existing(swapchain) }
    }
    #[cfg(not(windows))]
    {
        let _ = swapchain;
        Err(unsupported())
    }
}

/// Hook points currently installed and enabled.
#[must_use]
pub fn hooked_points() -> Vec<HookPoint> {
    #[cfg(windows)]
    {
        dxgi::hooked_points()
    }
    #[cfg(not(windows))]
    {
        Vec::new()
    }
}

/// `true` once `Present` is hooked.
#[must_use]
pub fn present_hooked() -> bool {
    hooked_points().contains(&HookPoint::Present)
}

/// Disables every hook this module created, restoring the original functions. Use it
/// before unloading the module that holds the detours. The hooks are not freed, so a
/// thread still inside a detour keeps running valid code; [`install`] cannot run again.
pub fn disable_all() -> Result<(), SwapchainHookError> {
    #[cfg(windows)]
    {
        dxgi::disable_all()
    }
    #[cfg(not(windows))]
    {
        Ok(())
    }
}

#[cfg(not(windows))]
fn unsupported() -> SwapchainHookError {
    SwapchainHookError::new(
        SwapchainErrorKind::Unsupported,
        "swapchain hooks are only available on Windows x64",
    )
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    #[test]
    fn dispatch_runs_callbacks_in_order_and_tracks_the_format() {
        let _g = crate::frame::TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let log = Arc::new(Mutex::new(Vec::new()));
        let l = Arc::clone(&log);
        let second = swapchain_events().register(
            10,
            Arc::new(move |e: &SwapchainEvent| l.lock().unwrap().push(("second", *e))),
        );
        let l = Arc::clone(&log);
        let first = swapchain_events().register(
            -10,
            Arc::new(move |e: &SwapchainEvent| {
                l.lock().unwrap().push(("first", *e));
                panic!("must not stop the chain");
            }),
        );
        let created = SwapchainEvent::Created {
            queue: 1,
            swapchain: 2,
            format: dxgi_formats::R8G8B8A8_UNORM,
        };
        dispatch(&created);
        assert_eq!(current_color_mode(), Some(HdrColorMode::Sdr8));
        dispatch(&SwapchainEvent::AfterResize {
            swapchain: 2,
            format: dxgi_formats::R10G10B10A2_UNORM,
        });
        assert_eq!(
            current_color_mode(),
            Some(HdrColorMode::Sdr8),
            "10-bit alone is not HDR"
        );
        dispatch(&SwapchainEvent::ColorSpace {
            swapchain: 2,
            color_space: dxgi_colorspaces::RGB_FULL_G2084_NONE_P2020,
        });
        assert_eq!(current_color_mode(), Some(HdrColorMode::Hdr10));
        dispatch(&SwapchainEvent::AfterResize {
            swapchain: 2,
            format: dxgi_formats::UNKNOWN,
        });
        assert_eq!(current_format(), Some(dxgi_formats::R10G10B10A2_UNORM));
        let log = log.lock().unwrap().clone();
        assert_eq!(log.len(), 8);
        assert_eq!(log[0], ("first", created));
        assert_eq!(log[1], ("second", created));
        assert!(swapchain_events().unregister(first));
        assert!(swapchain_events().unregister(second));

        // A new swapchain starts over.
        dispatch(&created);
        assert_eq!(
            current_color_space(),
            Some(dxgi_colorspaces::RGB_FULL_G22_NONE_P709)
        );
    }

    #[test]
    fn a_10_bit_swapchain_older_than_the_hooks_has_no_known_mode() {
        assert_eq!(color_mode(dxgi_formats::R10G10B10A2_UNORM, None), None);
        assert_eq!(
            color_mode(dxgi_formats::R8G8B8A8_UNORM, None),
            Some(HdrColorMode::Sdr8)
        );
        assert_eq!(
            color_mode(dxgi_formats::R16G16B16A16_FLOAT, None),
            Some(HdrColorMode::ScRgb16)
        );
    }

    #[test]
    fn hook_point_names_are_unique() {
        let mut names: Vec<_> = HookPoint::ALL.iter().map(|p| p.name()).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), HookPoint::ALL.len());
    }

    #[cfg(not(windows))]
    #[test]
    fn install_is_refused_off_windows() {
        let err = install(
            Arc::new(sledgehammer_hook::UnsupportedBackend),
            &SwapchainHookConfig::default(),
        )
        .unwrap_err();
        assert_eq!(err.kind(), SwapchainErrorKind::Unsupported);
        assert!(!present_hooked());
        assert!(disable_all().is_ok());
    }
}
