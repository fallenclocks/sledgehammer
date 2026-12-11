//! File-open hooks with a redirect policy the framework supplies.
//!
//! Sledgehammer detours two file-open entry points:
//!
//! - `CreateFileW` (the `kernelbase.dll` export, or `kernel32.dll`'s where
//!   kernelbase has none), which covers ordinary Win32 file opens.
//! - `IDStorageFactory::OpenFile` (vtable slot 4 of the factory `dstorage.dll`
//!   returns), which covers DirectStorage. Games often load `dstorage.dll` after
//!   the framework boots, so this hook can stay pending: call
//!   [`poll_late_directstorage`] once per frame until it is installed.
//!
//! Lower-level `ntdll` file syscalls are deliberately left alone so MO2's USVFS,
//! which virtualizes at that level, keeps working underneath us.
//!
//! Every open is offered to the framework's [`RedirectPolicy`]. The policy either
//! does nothing (the game's path is opened) or calls `open` with a replacement
//! path. A per-thread [`InHookGuard`] passes nested opens from inside the policy
//! straight to the original function, and a panic in the policy is caught at the
//! detour boundary and treated as "no redirect".
//!
//! [`SwappableRedirects`] is a ready-made policy that replaces files by path
//! suffix without allocating on the hook path. Frameworks with their own mount
//! model implement [`RedirectPolicy`] directly.
//!
//! ```no_run
//! use std::sync::Arc;
//! use sledgehammer_hook::platform_backend;
//! use sledgehammer_io::files::{self, FileHookOptions, SuffixRedirects, SwappableRedirects};
//!
//! let redirects = Arc::new(SwappableRedirects::new());
//! redirects.publish(SuffixRedirects::build([("media/hero.bin", r"C:\mods\hero.bin")], None));
//! let status = files::install(platform_backend().into(), redirects, FileHookOptions::default());
//! # let _ = status;
//! ```

mod guard;
#[cfg(windows)]
mod hooks;
mod suffix;

use std::fmt;
use std::sync::Arc;

use sledgehammer_hook::{HookBackend, HookError};

pub use guard::{in_file_hook, InHookGuard};
pub use suffix::{normalize_key, RedirectTarget, SuffixRedirects, SwappableRedirects};

/// Which hooked function an open came through.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum OpenApi {
    /// `CreateFileW`.
    CreateFileW,
    /// `IDStorageFactory::OpenFile`.
    DirectStorageOpenFile,
}

/// One file open, as the game asked for it.
#[derive(Copy, Clone, Debug)]
pub struct OpenRequest<'a> {
    api: OpenApi,
    path: &'a [u16],
}

impl<'a> OpenRequest<'a> {
    /// A request for `path` (UTF-16, without the NUL) through `api`.
    #[must_use]
    pub fn new(api: OpenApi, path: &'a [u16]) -> Self {
        Self { api, path }
    }

    /// Which hooked function the open came through.
    #[must_use]
    pub fn api(&self) -> OpenApi {
        self.api
    }

    /// The path the game passed, UTF-16 without the terminating NUL, exactly as
    /// given (relative, `\\?\`-prefixed or with `/` separators).
    #[must_use]
    pub fn path(&self) -> &'a [u16] {
        self.path
    }
}

/// A borrowed, NUL-terminated UTF-16 path, ready to pass to a Win32 function.
#[derive(Copy, Clone, PartialEq, Eq)]
pub struct WidePath<'a>(&'a [u16]);

impl<'a> WidePath<'a> {
    /// Wraps `units` if its last unit is a NUL.
    #[must_use]
    pub fn from_nul_terminated(units: &'a [u16]) -> Option<Self> {
        (units.last() == Some(&0)).then_some(Self(units))
    }

    /// The path without the NUL.
    #[must_use]
    pub fn units(&self) -> &'a [u16] {
        &self.0[..self.0.len() - 1]
    }

    /// The path including the NUL.
    #[must_use]
    pub fn with_nul(&self) -> &'a [u16] {
        self.0
    }

    /// Pointer to the first unit, for `PCWSTR` arguments.
    #[must_use]
    pub fn as_ptr(&self) -> *const u16 {
        self.0.as_ptr()
    }
}

impl fmt::Debug for WidePath<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", String::from_utf16_lossy(self.units()))
    }
}

/// Decides, per file open, whether the game gets a different file.
///
/// Called on the game's threads, on every hooked open, so keep it fast and avoid
/// allocating or blocking on the common "no redirect" path. Files the policy opens
/// itself on the same thread are not offered to it again.
pub trait RedirectPolicy: Send + Sync + 'static {
    /// To redirect, call `open` once with the replacement path; it opens that
    /// file with the game's original arguments and the result goes back to the
    /// game. Return without calling it to open the game's own path. Calls after
    /// the first are ignored.
    fn redirect(&self, request: &OpenRequest<'_>, open: &mut dyn FnMut(WidePath<'_>));
}

impl<T: RedirectPolicy + ?Sized> RedirectPolicy for Arc<T> {
    fn redirect(&self, request: &OpenRequest<'_>, open: &mut dyn FnMut(WidePath<'_>)) {
        (**self).redirect(request, open);
    }
}

/// Which file-open hooks to install.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FileHookOptions {
    /// Hook `CreateFileW`.
    pub create_file_w: bool,
    /// Hook `IDStorageFactory::OpenFile` now, or later through
    /// [`poll_late_directstorage`] if `dstorage.dll` isn't loaded yet.
    pub direct_storage: bool,
}

impl Default for FileHookOptions {
    fn default() -> Self {
        Self {
            create_file_w: true,
            direct_storage: true,
        }
    }
}

/// State of one file-open hook.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HookState {
    /// Not requested.
    Off,
    /// Requested but not installed yet (DirectStorage before `dstorage.dll` loads).
    Pending,
    /// Installed and enabled.
    Installed,
    /// Installing failed; see the log.
    Failed,
}

/// State of the file-open hooks.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FileHookStatus {
    /// The `CreateFileW` hook.
    pub create_file_w: HookState,
    /// The `IDStorageFactory::OpenFile` hook.
    pub direct_storage: HookState,
}

/// Installs the file-open hooks once per process.
///
/// `backend` creates and enables the detours and is kept for a late DirectStorage
/// hook. The policy is fixed for the life of the process; use a policy whose
/// contents can change (such as [`SwappableRedirects`]) to change redirects later.
///
/// # Errors
///
/// Fails if the hooks were already installed in this process, if the platform has
/// no hook engine, or if the `CreateFileW` hook can't be created or enabled. A
/// DirectStorage hook that can't be installed is reported in the returned status,
/// not as an error, since most games don't use DirectStorage.
pub fn install(
    backend: Arc<dyn HookBackend>,
    policy: Arc<dyn RedirectPolicy>,
    options: FileHookOptions,
) -> Result<FileHookStatus, HookError> {
    #[cfg(windows)]
    {
        hooks::install(backend, policy, options)
    }
    #[cfg(not(windows))]
    {
        let _ = (backend, policy, options);
        Err(HookError::new(
            sledgehammer_hook::HookErrorKind::Unsupported,
            "file hooks are only available on Windows x64",
        ))
    }
}

/// Retries a pending DirectStorage hook; call it once per frame (from `Present`).
///
/// Costs one atomic load once the hook is installed or wasn't requested. While it
/// is pending, every 120th call checks whether `dstorage.dll` has been loaded and
/// hooks it if so. Returns `true` on the call that installs the hook.
pub fn poll_late_directstorage() -> bool {
    #[cfg(windows)]
    {
        hooks::poll_late_directstorage()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Current state of the file-open hooks.
#[must_use]
pub fn status() -> FileHookStatus {
    #[cfg(windows)]
    {
        hooks::status()
    }
    #[cfg(not(windows))]
    {
        FileHookStatus {
            create_file_w: HookState::Off,
            direct_storage: HookState::Off,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wide_path_requires_a_nul() {
        assert!(WidePath::from_nul_terminated(&[0x61, 0x62]).is_none());
        assert!(WidePath::from_nul_terminated(&[]).is_none());
        let p = WidePath::from_nul_terminated(&[0x61, 0x62, 0]).unwrap();
        assert_eq!(p.units(), &[0x61, 0x62]);
        assert_eq!(p.with_nul().len(), 3);
        assert_eq!(format!("{p:?}"), "\"ab\"");
    }

    #[cfg(not(windows))]
    #[test]
    fn install_is_refused_off_windows() {
        let err = install(
            Arc::new(sledgehammer_hook::UnsupportedBackend),
            Arc::new(SwappableRedirects::new()),
            FileHookOptions::default(),
        )
        .unwrap_err();
        assert_eq!(err.kind(), sledgehammer_hook::HookErrorKind::Unsupported);
        assert!(!poll_late_directstorage());
        assert_eq!(status().create_file_w, HookState::Off);
    }
}
