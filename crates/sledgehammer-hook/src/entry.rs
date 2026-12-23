//! The one jump at a function's entry that every temporary check shares.
//!
//! Canaries ([`crate::CanaryBank`]) and probes ([`crate::ProbeBank`]) come and go on the
//! same candidate functions: a boot canary before the first frame, a canary around an
//! action, then a probe that captures the function's object. MinHook keeps one hook per
//! function for the life of the process, because a thread may still be inside its
//! trampoline, and refuses a second one. So the hook belongs to the process, here, and
//! not to the check that happened to come first.
//!
//! The hook jumps to a relay stub ([`crate::relay`]), and the stub to wherever this table
//! points it: a check's own stub while the check is armed, the original code at all other
//! times. Pointing the relay back is one atomic store that cannot fail, so a check stops
//! acting on the game at that store, even when the jump itself cannot be taken out.
//!
//! The table also keeps out of the way of other mods. A jump that something else patched
//! over after the check was armed stays in, pointing at the original code, because the
//! other hook may run through it and MinHook would write the original bytes over both.
//! And a function that something else hooked between two checks is not hooked again,
//! because MinHook only knows the bytes from before the first check.

use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};

use crate::relay::{point_relay, relay_to};
use crate::{HookBackend, HookError, HookErrorKind};

/// Bytes at the entry that tell whether the jump is still ours: MinHook's `jmp rel32`,
/// or its two-byte `jmp` to one written in front of a short function.
const JUMP_LEN: usize = 5;

struct Entry {
    /// The relay stub that MinHook's jump lands in.
    relay: usize,
    /// Runs the original code.
    trampoline: usize,
    /// The function's first bytes without our jump.
    plain: [u8; JUMP_LEN],
    /// The same bytes with our jump, while it is in.
    jump: Option<[u8; JUMP_LEN]>,
    /// A check is armed here.
    taken: bool,
}

/// Every function a check was ever armed on, by address.
static ENTRIES: Mutex<BTreeMap<usize, Entry>> = Mutex::new(BTreeMap::new());

/// The first bytes of the function at `target`.
#[allow(unsafe_code)]
fn entry_bytes(target: usize) -> [u8; JUMP_LEN] {
    let mut bytes = [0u8; JUMP_LEN];
    for (i, b) in bytes.iter_mut().enumerate() {
        // SAFETY: `create` succeeded on `target`, so it is the start of mapped executable
        // memory whose first instructions MinHook decoded, five bytes or more of them.
        *b = unsafe { core::ptr::read_volatile((target + i) as *const u8) };
    }
    bytes
}

/// Sends calls of the function at `target` to `stub`. `set_trampoline` stores the address
/// that runs the original code where the stub reads it, before the first call arrives.
pub(crate) fn arm(
    backend: &dyn HookBackend,
    target: usize,
    stub: usize,
    set_trampoline: impl FnOnce(usize),
) -> Result<(), HookError> {
    let mut entries = ENTRIES.lock().unwrap_or_else(PoisonError::into_inner);
    let entry = match entries.entry(target) {
        std::collections::btree_map::Entry::Occupied(known) => {
            let entry = known.into_mut();
            if entry.taken {
                return Err(HookError::new(
                    HookErrorKind::AlreadyCreated,
                    format!("another check is still armed on {target:#x}"),
                ));
            }
            if entry.jump.is_none() && entry_bytes(target) != entry.plain {
                return Err(HookError::new(
                    HookErrorKind::Other,
                    format!(
                        "something else hooked {target:#x} after an earlier check; arming \
                         again would take that hook out"
                    ),
                ));
            }
            entry
        }
        std::collections::btree_map::Entry::Vacant(new) => {
            // Nothing reaches the relay before the hook is enabled below, and by then it
            // points at the stub.
            let relay = relay_to(target, stub)?;
            let trampoline = backend.create(target, relay)?;
            new.insert(Entry {
                relay,
                trampoline,
                plain: entry_bytes(target),
                jump: None,
                taken: false,
            })
        }
    };
    set_trampoline(entry.trampoline);
    point_relay(entry.relay, stub);
    if let Err(e) = backend.enable(target) {
        point_relay(entry.relay, entry.trampoline);
        return Err(e);
    }
    entry.jump.get_or_insert_with(|| entry_bytes(target));
    entry.taken = true;
    Ok(())
}

/// Ends the check on the function at `target`: calls run the original code again from
/// here on, whatever this returns.
///
/// # Errors
/// The jump could not be taken out. The check still counts as armed, so that a later call
/// tries again.
pub(crate) fn disarm(backend: &dyn HookBackend, target: usize) -> Result<(), HookError> {
    let mut entries = ENTRIES.lock().unwrap_or_else(PoisonError::into_inner);
    let Some(entry) = entries.get_mut(&target).filter(|e| e.taken) else {
        return Ok(());
    };
    point_relay(entry.relay, entry.trampoline);
    if entry.jump == Some(entry_bytes(target)) {
        backend.disable(target)?;
        entry.jump = None;
    } else {
        tracing::warn!(
            target = format_args!("{target:#x}"),
            "something else hooked this function while a check was armed; the check's jump \
             stays in and runs the original code"
        );
    }
    entry.taken = false;
    Ok(())
}
