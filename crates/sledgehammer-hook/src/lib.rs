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

#![deny(missing_docs)]

pub mod callsite;
pub mod canary;
pub mod ledger;
pub mod probe;
pub mod relay;
pub mod vtable;

#[cfg(windows)]
mod entry;
#[cfg(windows)]
mod minhook_backend;
mod page_protect;
#[cfg(windows)]
mod target_inspect;

use std::fmt;

#[cfg(windows)]
pub use callsite::windows_code_protect;
pub use callsite::{
    compute_rel32, find_nth_e8_call, CallSiteInfo, CodeProtectFn, IntraFuncCallSiteHook,
};
#[cfg(windows)]
pub use canary::CanaryBank;
pub use canary::{
    counter_addr, encode_canary_stub, trampoline_addr, CANARY_PAGE, CANARY_SLOTS_PER_BLOCK,
    CANARY_STUB, CANARY_STUB_LEN, COUNTER_DISP, MAX_CANARIES, TRAMPOLINE_DISP,
};
pub use ledger::{patch_ledger, PatchLedger, PatchRecord, PatchState, MAX_LEDGER_ENTRIES};
#[cfg(windows)]
pub use page_protect::windows_page_protect;
pub use page_protect::{PageProtectFn, PAGE_SIZE};
#[cfg(windows)]
pub use probe::ProbeBank;
pub use probe::{
    encode_probe_stub, probe_counter_addr, probe_mode_addr, probe_trampoline_addr, value_slot_addr,
    ProbeKind, ProbeSnapshot, PROBE_MODE_CAPTURE_RCX, PROBE_MODE_RETURN_U64, PROBE_PAGE,
    PROBE_SLOTS_PER_BLOCK, PROBE_STUB, PROBE_STUB_LEN,
};
pub use sledgehammer_scan::detour::{decode_jump, JumpKind, PrologueJump};
pub use vtable::{
    InstanceShadowVtable, RdataVtableSlotGuard, SlotProtectFn, MAX_SHADOW_VTABLE_SLOTS,
    VTABLE_META_SLOTS,
};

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
    /// The target is folded by ICF with one or more unrelated functions, so an
    /// inline prologue hook was refused; use a vtable-slot or call-site hook.
    IcfSharedTarget,
    /// No matching `E8 rel32` call site was found at the requested call index,
    /// or its decoded target did not match the expected callee.
    CallSiteNotFound,
    /// Target or detour address lies beyond ±2 GiB of the `E8 rel32` call site.
    DisplacementOutOfRange,
    /// The four operand bytes of the call cross a cache line, so they cannot be
    /// replaced in one atomic step while other threads may run the call. Hook another
    /// call site or use another mechanism.
    CallSiteStraddlesCacheLine,
    /// The bytes or the pointer to replace no longer hold what this hook expects:
    /// something else patched the same place. Nothing was written.
    PatchConflict,
    /// Any other engine error; the message has the details.
    Other,
}

/// Declarative description of how a hook redirects execution.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum HookMechanism {
    /// Overwrites the target function's prologue bytes in `.text`.
    InlinePrologue,
    /// Rewrites a single `E8 rel32` call site inside a caller at `call_rva` in `.text`.
    IntraFuncCallSite {
        /// RVA of the patched `E8 rel32` call instruction.
        call_rva: u32,
    },
    /// Swaps a single slot pointer in a `.rdata` vtable (zero `.text` bytes modified).
    RdataVtableSlot {
        /// Zero-based slot index within the vtable.
        slot: usize,
    },
    /// Swaps one object instance's vtable pointer to a shadow vtable copy
    /// (zero `.text` bytes modified, zero `.rdata` bytes modified).
    InstanceShadowVtable {
        /// Zero-based hooked slot index within the shadow vtable.
        slot: usize,
    },
}

impl HookMechanism {
    /// Returns `true` when installing this mechanism modifies executable `.text` bytes.
    #[must_use]
    pub const fn modifies_text(self) -> bool {
        match self {
            Self::InlinePrologue | Self::IntraFuncCallSite { .. } => true,
            Self::RdataVtableSlot { .. } | Self::InstanceShadowVtable { .. } => false,
        }
    }
}

/// Guardrail policy evaluated before creating an inline prologue hook.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct HookGuardPolicy {
    /// Whether the target address is shared by multiple ICF-folded functions.
    pub icf_shared: bool,
    /// Explicit override permitting an inline prologue hook on an ICF-shared target.
    pub allow_inline_on_icf: bool,
}

/// Creates a hook through `backend`, failing closed with
/// [`HookErrorKind::IcfSharedTarget`] when `policy.icf_shared` is set and
/// `policy.allow_inline_on_icf` is `false`.
///
/// Refused targets never invoke `backend` and never modify target bytes; callers
/// should switch to a [`HookMechanism::RdataVtableSlot`],
/// [`HookMechanism::InstanceShadowVtable`], or [`HookMechanism::IntraFuncCallSite`]
/// hook instead.
pub fn guarded_create(
    backend: &dyn HookBackend,
    target: usize,
    detour: usize,
    policy: HookGuardPolicy,
) -> Result<usize, HookError> {
    if policy.icf_shared && !policy.allow_inline_on_icf {
        return Err(HookError::new(
            HookErrorKind::IcfSharedTarget,
            format!(
                "refusing inline prologue hook at {target:#x}: target is ICF-shared with other functions; use a vtable-slot or intra-function call-site hook instead"
            ),
        ));
    }
    backend.create(target, detour)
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
