// Ported from fable-ext: crates/fablex-proxy/src/lib.rs @ fb986d3
//! Windows x64 system-DLL proxy (`version.dll`, `winhttp.dll`, `dinput8.dll`) with a
//! deferred, loader-lock-safe IAT bootstrap.
//!
//! The proxy forwards every export of the system DLL it replaces, then loads the
//! framework's core DLL once the Windows loader lock is released: on the host's first
//! call to a hooked import (`GetSystemTimeAsFileTime`, `GetCommandLineW`, ...), on the
//! first call to one of its own exports, or from a fallback thread.
//!
//! A framework builds its proxy as a thin `cdylib` crate:
//!
//! ```ignore
//! // src/lib.rs
//! sledgehammer_proxy::proxy_dll!(sledgehammer_proxy::ProxyConfig::FABLEX);
//! // build.rs (sledgehammer-proxy as a build-dependency)
//! sledgehammer_proxy::build_support::link_def(sledgehammer_proxy::ProxyVariant::Version);
//! ```
//!
//! `sledgehammer-proxy-dll` in this workspace is that crate for Sledgehammer's own layout.

pub mod breadcrumb;
pub mod build_support;
pub mod chain;
pub mod companions;
pub mod config;
mod macros;

#[cfg(all(windows, target_arch = "x86_64"))]
mod iat;
#[cfg(all(windows, target_arch = "x86_64"))]
mod stubs;

pub use breadcrumb::{explain_win32_load_error, BootstrapOutcome, ProxyBreadcrumb};
pub use chain::{BootPath, HostVerdict, ProxyVariant};
pub use companions::{
    companions_for, discover_companions, parse_companion_entry, parse_companion_env,
    parse_companion_list, CompanionSpec, COMPANION_CORES_ENV, COMPANION_CORES_FILE,
    DEFAULT_COMPANION_SYMBOL, MAX_COMPANION_CORES,
};
pub use config::{ConfigError, ProxyConfig};
#[cfg(all(windows, target_arch = "x86_64"))]
pub use iat::dll_main;

/// Items the [`proxy_dll!`] expansion refers to. Not a stable API.
#[cfg(all(windows, target_arch = "x86_64"))]
#[doc(hidden)]
pub mod __private {
    pub use crate::stubs::{resolve_stub_target, PROXY_TARGETS};
}

/// Crate name constant used by workspace topology tests.
pub const CRATE_NAME: &str = "sledgehammer-proxy";
