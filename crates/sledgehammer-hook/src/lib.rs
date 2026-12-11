// Ported from fable-ext: crates/fablex-stage/src/addressing.rs @ fb986d3
//! Function hooks by resolved address.
//!
//! Frameworks resolve the address of a game or system function themselves (an ID
//! table, a signature scan, an export) and hand it to a [`HookBackend`], which
//! patches the function to jump to a detour and returns a trampoline that runs the
//! original code. On Windows x64 the backend is [`MinHookBackend`]; elsewhere
//! [`platform_backend`] returns [`UnsupportedBackend`], which refuses every hook so
//! the rest of a framework still builds and tests on any host.
//!
//! Before patching, the MinHook backend checks whether the target already starts
//! with a jump (an overlay, ReShade, frame generation or another mod loader got
//! there first) and logs where that jump leads. MinHook chains onto such a detour,
//! so both keep working; the log line is what makes a conflict diagnosable.
//! [`inspect_target`] gives frameworks the same check directly.
//!
//! The trait matches fable-ext's `HookBackend` (create, enable, disable), so a
//! framework that already has one implements it by delegating.

mod prologue;

#[cfg(windows)]
mod minhook_backend;
#[cfg(windows)]
mod target_inspect;

use std::fmt;

pub use prologue::{decode_jump, JumpKind, PrologueJump};

#[cfg(windows)]
pub use minhook_backend::MinHookBackend;
#[cfg(windows)]
pub use target_inspect::inspect_target;

/// Hook engine: creates, enables and disables detours on resolved addresses.
///
/// Detours are never freed while the process runs: removing a hook only disables
/// it, so a thread still inside a detour (or its trampoline) when a mod unloads
/// keeps running valid code. [`Self::enable`] on an enabled hook and
/// [`Self::disable`] on a disabled one succeed without doing anything.
pub trait HookBackend: Send + Sync {
    /// Creates a disabled detour from `target` to `detour` and returns the
    /// trampoline that runs the original code.
    fn create(&self, target: usize, detour: usize) -> Result<usize, HookError>;
    /// Enables a detour created with [`Self::create`].
    fn enable(&self, target: usize) -> Result<(), HookError>;
    /// Disables the detour on `target`, restoring the original bytes.
    fn disable(&self, target: usize) -> Result<(), HookError>;
}

impl<T: HookBackend + ?Sized> HookBackend for Box<T> {
    fn create(&self, target: usize, detour: usize) -> Result<usize, HookError> {
        (**self).create(target, detour)
    }
    fn enable(&self, target: usize) -> Result<(), HookError> {
        (**self).enable(target)
    }
    fn disable(&self, target: usize) -> Result<(), HookError> {
        (**self).disable(target)
    }
}

/// Why a hook operation failed, for frameworks to map to their own codes.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HookErrorKind {
    /// This platform has no hook engine.
    Unsupported,
    /// The target is not mapped executable memory.
    NotExecutable,
    /// The target's first instructions can't be relocated into a trampoline,
    /// for example because the function is too short.
    UnsupportedFunction,
    /// A detour on this target was already created.
    AlreadyCreated,
    /// No detour was created on this target.
    NotCreated,
    /// The engine could not allocate trampoline memory near the target.
    MemoryAlloc,
    /// The engine could not change the target's page protection.
    MemoryProtect,
    /// Any other engine error; the message has the details.
    Other,
}

/// A failed hook operation: a [`HookErrorKind`] plus a message for logs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HookError {
    kind: HookErrorKind,
    message: String,
}

impl HookError {
    /// Creates an error of `kind` with a log message.
    pub fn new(kind: HookErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    /// What went wrong.
    #[must_use]
    pub fn kind(&self) -> HookErrorKind {
        self.kind
    }

    /// The log message.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for HookError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for HookError {}

/// Backend for platforms without a hook engine: every install is refused.
#[derive(Debug, Default, Clone, Copy)]
pub struct UnsupportedBackend;

const UNSUPPORTED: &str = "function hooks are only available on Windows x64";

impl HookBackend for UnsupportedBackend {
    fn create(&self, _target: usize, _detour: usize) -> Result<usize, HookError> {
        Err(HookError::new(HookErrorKind::Unsupported, UNSUPPORTED))
    }
    fn enable(&self, _target: usize) -> Result<(), HookError> {
        Err(HookError::new(HookErrorKind::Unsupported, UNSUPPORTED))
    }
    fn disable(&self, _target: usize) -> Result<(), HookError> {
        Ok(())
    }
}

/// Returns the hook backend for this platform.
#[must_use]
pub fn platform_backend() -> Box<dyn HookBackend> {
    #[cfg(windows)]
    {
        Box::new(MinHookBackend)
    }
    #[cfg(not(windows))]
    {
        Box::new(UnsupportedBackend)
    }
}

/// An existing detour found at the start of a hook target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExistingDetour {
    /// How the target jumps away.
    pub kind: JumpKind,
    /// Where the jump leads, once short jumps and pointer slots are followed.
    /// `None` when the pointer slot of an indirect jump can't be read.
    pub destination: Option<usize>,
    /// File name (no directory) of the module that holds `destination`, or
    /// `None` for memory outside any module, such as another hook engine's relay.
    pub module: Option<String>,
}

impl fmt::Display for ExistingDetour {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.kind)?;
        match self.destination {
            Some(dest) => write!(f, " to {dest:#x}")?,
            None => f.write_str(" to an unreadable address")?,
        }
        match &self.module {
            Some(module) => write!(f, " in {module}"),
            None => f.write_str(" outside any module"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsupported_backend_refuses_installs_and_allows_disable() {
        let backend = UnsupportedBackend;
        let err = backend.create(0x1000, 0x2000).unwrap_err();
        assert_eq!(err.kind(), HookErrorKind::Unsupported);
        assert_eq!(err.to_string(), UNSUPPORTED);
        assert_eq!(
            backend.enable(0x1000).unwrap_err().kind(),
            HookErrorKind::Unsupported
        );
        assert!(backend.disable(0x1000).is_ok());
    }

    #[test]
    fn boxed_backend_delegates() {
        let backend: Box<dyn HookBackend> = Box::new(UnsupportedBackend);
        assert!(backend.create(1, 2).is_err());
        assert!(backend.disable(1).is_ok());
    }

    #[cfg(not(windows))]
    #[test]
    fn platform_backend_is_unsupported_off_windows() {
        let err = platform_backend().create(1, 2).unwrap_err();
        assert_eq!(err.kind(), HookErrorKind::Unsupported);
    }

    #[test]
    fn existing_detour_displays_destination_and_module() {
        let found = ExistingDetour {
            kind: JumpKind::Rel32,
            destination: Some(0x7ff6_1234),
            module: Some("overlay64.dll".to_owned()),
        };
        assert_eq!(
            found.to_string(),
            "jmp rel32 to 0x7ff61234 in overlay64.dll"
        );
        let relay = ExistingDetour {
            kind: JumpKind::RipIndirect,
            destination: None,
            module: None,
        };
        assert_eq!(
            relay.to_string(),
            "jmp [rip+disp32] to an unreadable address outside any module"
        );
    }
}
