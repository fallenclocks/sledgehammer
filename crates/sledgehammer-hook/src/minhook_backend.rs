// Ported from fable-ext: crates/fablex-stage/src/addressing.rs @ fb986d3
//! [`HookBackend`] on MinHook.

use core::ffi::c_void;

use minhook::{MinHook, MH_STATUS};

use crate::{
    inspect_target, patch_ledger, HookBackend, HookError, HookErrorKind, HookMechanism, PatchState,
};

/// MinHook-based backend used in the game process.
///
/// MinHook writes a 5-byte `E9` jump to a relay within ±2 GiB of the target, so
/// functions of five bytes or more can be hooked. Its state is process-wide: every
/// `MinHookBackend` (and any other user of the same `minhook` crate) shares it.
#[derive(Debug, Default, Clone, Copy)]
pub struct MinHookBackend;

fn engine_error(call: &str, status: MH_STATUS) -> HookError {
    let kind = match status {
        MH_STATUS::MH_ERROR_NOT_EXECUTABLE => HookErrorKind::NotExecutable,
        MH_STATUS::MH_ERROR_UNSUPPORTED_FUNCTION => HookErrorKind::UnsupportedFunction,
        MH_STATUS::MH_ERROR_ALREADY_CREATED => HookErrorKind::AlreadyCreated,
        MH_STATUS::MH_ERROR_NOT_CREATED => HookErrorKind::NotCreated,
        MH_STATUS::MH_ERROR_MEMORY_ALLOC => HookErrorKind::MemoryAlloc,
        MH_STATUS::MH_ERROR_MEMORY_PROTECT => HookErrorKind::MemoryProtect,
        _ => HookErrorKind::Other,
    };
    HookError::new(kind, format!("{call} failed: {status:?}"))
}

impl HookBackend for MinHookBackend {
    #[allow(unsafe_code)]
    fn create(&self, target: usize, detour: usize) -> Result<usize, HookError> {
        if let Some(existing) = inspect_target(target) {
            tracing::warn!(
                target = format_args!("{target:#x}"),
                existing = %existing,
                "hook target already starts with a jump; chaining onto the existing detour"
            );
        }
        // SAFETY: MinHook validates that `target` is executable memory and refuses
        // otherwise; the caller supplies `detour` as a function with the target's ABI.
        let trampoline =
            unsafe { MinHook::create_hook(target as *mut c_void, detour as *mut c_void) }
                .map_err(|status| engine_error("MH_CreateHook", status))?;
        patch_ledger().record(
            target,
            HookMechanism::InlinePrologue,
            5,
            PatchState::Created,
        );
        Ok(trampoline as usize)
    }

    #[allow(unsafe_code)]
    fn enable(&self, target: usize) -> Result<(), HookError> {
        // SAFETY: Enabling a hook created by `create`; MinHook suspends the other
        // threads and moves any whose instruction pointer is in the patched bytes.
        match unsafe { MinHook::enable_hook(target as *mut c_void) } {
            Ok(()) | Err(MH_STATUS::MH_ERROR_ENABLED) => {
                patch_ledger().record(
                    target,
                    HookMechanism::InlinePrologue,
                    5,
                    PatchState::Enabled,
                );
                Ok(())
            }
            Err(status) => Err(engine_error("MH_EnableHook", status)),
        }
    }

    #[allow(unsafe_code)]
    fn disable(&self, target: usize) -> Result<(), HookError> {
        // SAFETY: Disabling a hook this backend created restores the original bytes;
        // the trampoline stays allocated for threads still running in it.
        match unsafe { MinHook::disable_hook(target as *mut c_void) } {
            Ok(()) | Err(MH_STATUS::MH_ERROR_DISABLED) => {
                patch_ledger().record(
                    target,
                    HookMechanism::InlinePrologue,
                    5,
                    PatchState::Disabled,
                );
                Ok(())
            }
            Err(status) => Err(engine_error("MH_DisableHook", status)),
        }
    }
}
