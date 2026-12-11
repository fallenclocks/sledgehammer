// Ported from fable-ext: crates/fablex-proxy/src/stubs.rs @ fb986d3
//! Rust half of the x64 tail-call forwarding stubs for the proxied system DLL's exports.
//!
//! Ported from fable-ext's `fablex-proxy/src/stubs.rs`. The assembly moved into the
//! [`proxy_dll!`](crate::proxy_dll) macro so it is emitted in the framework's own
//! `cdylib` crate, where the linker always keeps it; this module keeps the Rust half
//! (the resolver and the target cache) that the assembly calls.

#![allow(unsafe_code)]

use std::sync::atomic::{AtomicUsize, Ordering};

use crate::chain::{BootPath, MAX_PROXY_EXPORTS};
use crate::iat::{config, ensure_core_bootstrapped, resolve_upstream_export};

/// Resolved upstream export addresses, indexed by stub number. Read by the stub
/// dispatcher's fast path.
#[doc(hidden)]
pub static PROXY_TARGETS: [AtomicUsize; MAX_PROXY_EXPORTS] =
    [const { AtomicUsize::new(0) }; MAX_PROXY_EXPORTS];

/// Slow path of the stub dispatcher: boots the runtime if needed, then resolves and
/// caches the upstream export for stub `index`. Returns 0 if it can't be resolved.
#[doc(hidden)]
pub extern "C" fn resolve_stub_target(index: usize) -> usize {
    // A panic must not unwind into the game's call.
    std::panic::catch_unwind(|| resolve_stub_target_inner(index)).unwrap_or(0)
}

fn resolve_stub_target_inner(index: usize) -> usize {
    ensure_core_bootstrapped(BootPath::ExportStub);
    let Some(config) = config() else {
        return 0;
    };
    let Some(&name) = config.variant.export_names().get(index) else {
        return 0;
    };
    let cached = PROXY_TARGETS[index].load(Ordering::Acquire);
    if cached != 0 {
        return cached;
    }
    let resolved = resolve_upstream_export(name);
    if resolved != 0 {
        let _ =
            PROXY_TARGETS[index].compare_exchange(0, resolved, Ordering::AcqRel, Ordering::Acquire);
    }
    resolved
}
