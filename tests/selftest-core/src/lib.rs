//! Sledgehammer's test core DLL (`sledgehammer_core.dll`).
//!
//! The standalone self-test puts `sledgehammer-proxy-dll` next to a game as
//! `version.dll` and this DLL in `Sledgehammer\_bin\`. The proxy loads it once the loader
//! lock is released and calls [`sledgehammer_bootstrap`], which runs the staged boot
//! from `sledgehammer-rt` with a test framework that checks each piece of the runtime
//! in the real game and writes the results (see [`results`]):
//!
//! | Stage | Cases |
//! | --- | --- |
//! | Stage 0 | the plan, the proxy's boot path, the safety gate, the EXE's build identity, crashwatch, the swapchain hooks, the `CreateFileW` hook |
//! | Stage 1 (first `Present`) | the trigger and gate re-check, the crash watcher, a file redirect, guarded calls |
//! | Ticks | `Present` frames, the game's own file opens; in the crash scenario a deliberate fault in a guarded call |
//!
//! The harness (`scripts/selftest/selftest.ps1`) writes the plan
//! (`Sledgehammer\_selftest\plan.json`, see [`plan`]), launches the game, reads the
//! results and the crash report, closes the game and removes everything it installed.
//! The `gate-refusal` scenario adds a module that is always loaded to the gate's
//! anti-cheat list and checks that the gate refuses at Stage 0 and nothing is hooked.
//! The `record` scenario (not part of the default run) boots the same way, starts the
//! background recorder from `sledgehammer-recorder` at Stage 1 and keeps it running
//! while someone plays, writing `Sledgehammer\_runtime\traces\<nonce>.shtrace`.
//! The `primitives` scenario boots the same way and then proves the hook primitives
//! (runtime session, call-site hook, per-instance vtable copy, `.rdata` slot guards) on
//! fixtures that only the dummy host exports; the crash scenario also puts in one patch
//! of each mechanism before its fault, so the harness can find them in the report's
//! `patched_rvas.json`.
//!
//! This DLL is a developer tool. It never ships inside a framework.

pub mod checks;
pub mod plan;
pub mod policy;
pub mod results;

#[cfg(windows)]
mod fault;
#[cfg(windows)]
mod framework;
#[cfg(windows)]
mod primitives;

/// The Sledgehammer root folder for this process: `Sledgehammer` next to the game EXE,
/// matching the proxy's default core path `Sledgehammer/_bin/sledgehammer_core.dll`.
#[must_use]
pub fn root_dir(exe: &std::path::Path) -> std::path::PathBuf {
    exe.parent()
        .unwrap_or_else(|| std::path::Path::new("."))
        .join("Sledgehammer")
}

/// The proxy's `bootstrap_symbol`: runs Stage 0 and returns quickly.
///
/// Returns 0 when Stage 0 armed, 1 when it refused (the gate, or not the game's EXE),
/// 2 on any other failure. A panic is caught and returns -1.
#[cfg(windows)]
#[allow(unsafe_code)] // `no_mangle` export called by the proxy.
#[no_mangle]
pub extern "C" fn sledgehammer_bootstrap() -> i32 {
    sledgehammer_seh::ffi_boundary(-1, boot::bootstrap)
}

/// Explicit normal-thread shutdown for the synthetic S-11 host only.
#[cfg(windows)]
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn cohost_record_finish() -> i32 {
    sledgehammer_seh::ffi_boundary(-1, boot::finish_cohost)
}

#[cfg(windows)]
mod boot {
    use std::sync::{Arc, OnceLock};
    use std::time::Duration;

    use sledgehammer_gate::GatePolicy;
    use sledgehammer_rt::{BootError, BootOptions, ExeFilter, GateProfile, StagedBoot};

    use crate::framework::TestCore;
    use crate::plan::Plan;

    static BOOT: OnceLock<Arc<StagedBoot<TestCore>>> = OnceLock::new();

    fn new_boot() -> Arc<StagedBoot<TestCore>> {
        let exe = std::env::current_exe().unwrap_or_default();
        let root = crate::root_dir(&exe);
        let (plan, plan_error) = match Plan::load(&root) {
            Ok(plan) => (plan, None),
            Err(e) => (Plan::default(), Some(e.to_string())),
        };
        let opts = BootOptions {
            gate: GateProfile {
                kill_switch_files: vec![root.join("_config/DISABLE")],
                policy: GatePolicy {
                    extra_anti_cheat_modules: plan
                        .simulate_anti_cheat_module
                        .iter()
                        .cloned()
                        .collect(),
                    ..GatePolicy::default()
                },
                ..GateProfile::default()
            },
            exe_filter: ExeFilter {
                allowed: plan.exe.clone().map(|e| vec![e]),
                extra_denied: vec![sledgehammer_seh::crashwatch::DEFAULT_WATCHER_EXE.into()],
            },
            stage1_fallback: Some(Duration::from_secs(plan.stage1_fallback_seconds)),
            build_cache_dir: Some(root.join("_runtime/build-cache")),
            boot_path_env: Some("SLEDGEHAMMER_PROXY_BOOT".into()),
            ..BootOptions::default()
        };
        StagedBoot::new(opts, TestCore::new(root, plan, plan_error))
    }

    pub(super) fn finish_cohost() -> i32 {
        let Some(boot) = BOOT.get() else { return 1 };
        let result = boot.with_framework(TestCore::finish_cohost);
        boot.shutdown();
        if let Err(e) = result {
            eprintln!("S-11 recorder: {e}");
            return 2;
        }
        0
    }

    pub(super) fn bootstrap() -> i32 {
        let boot = BOOT.get_or_init(new_boot);
        match boot.stage0() {
            Ok(()) => 0,
            Err(e) => {
                boot.with_framework(|core| core.after_refusal(&e));
                match e {
                    BootError::NotThisExe(_) | BootError::GateRefused(_) => 1,
                    _ => 2,
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_is_next_to_the_exe() {
        assert_eq!(
            root_dir(std::path::Path::new("/games/x/bin/game.exe")),
            std::path::Path::new("/games/x/bin/Sledgehammer")
        );
    }
}
