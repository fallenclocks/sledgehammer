//! Engine-independent I/O hooks shared by Sledgehammer frameworks.
//!
//! - [`swapchain`]: DXGI and Direct3D 12 swapchain hooks (`Present`, `Present1`,
//!   `ResizeBuffers`, `ResizeBuffers1`, `SetColorSpace1`) and the `ExitProcess` hook,
//!   created through a [`sledgehammer_hook::HookBackend`].
//! - [`frame`]: the frame clock and the per-frame and exit callbacks the detours drive.
//!   Register [`files::poll_late_directstorage`] in [`frame::frame_hooks`] to pick up a
//!   `dstorage.dll` that loads after the hooks.
//! - [`multiplexer`]: the lock-free priority callback chain every engine-facing callback
//!   goes through.
//! - [`classify`]: SDR, HDR10 and scRGB classification of swapchain formats.
//! - [`files`]: `CreateFileW` and DirectStorage `IDStorageFactory::OpenFile` hooks
//!   with a per-thread re-entrancy guard. The framework decides what to redirect
//!   through a [`files::RedirectPolicy`].
//! - [`save`]: engine-independent save-boundary callback bus (`before` and `after`
//!   native save hooks) with an RAII fail-safe guard and re-entrancy suppression.
//!
//! The pure-Rust parts build and test on any host; the hooks themselves are Windows x64
//! only and refuse to install elsewhere.

pub mod classify;
pub mod files;
pub mod frame;
pub mod multiplexer;
pub mod save;
pub mod swapchain;

pub use multiplexer::{CallbackHandle, HookMultiplexer};
