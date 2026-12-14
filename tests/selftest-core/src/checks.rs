//! Case IDs and the pure judgements behind them, so they are unit-tested on any OS.

use sledgehammer_gate::{GateReason, Verdict};
use sledgehammer_rt::Stage1Trigger;

use crate::plan::Scenario;
use crate::results::Status;

/// The plan file was read.
pub const PLAN_READ: &str = "plan.read";
/// The proxy loaded the core through the expected boot path.
pub const BOOT_PROXY: &str = "boot.proxy";
/// The safety gate's Stage 0 verdict (armed, or refused in the gate-refusal scenario).
pub const GATE_STAGE0: &str = "gate.stage0";
/// Gate-refusal scenario: after the refusal, no swapchain or file hook exists.
pub const GATE_NOTHING_HOOKED: &str = "gate.nothing_hooked";
/// The game EXE's build identity (SHA-256, file version, Steam build).
pub const BUILD_IDENTITY: &str = "build.identity";
/// The crashwatch session started.
pub const CRASHWATCH_START: &str = "crashwatch.start";
/// The swapchain hooks went in.
pub const HOOKS_SWAPCHAIN: &str = "hooks.swapchain";
/// The `CreateFileW` hook went in.
pub const HOOKS_FILES: &str = "hooks.files";
/// Stage 1 ran from the first `Present`, after the gate re-check.
pub const BOOT_STAGE1: &str = "boot.stage1";
/// The crash watcher process is running.
pub const CRASHWATCH_WATCHER: &str = "crashwatch.watcher";
/// A file the core opens is redirected by the file hook.
pub const FILES_REDIRECT: &str = "files.redirect";
/// A guarded call returns its value, and a panic inside one is caught.
pub const SEH_GUARDED_CALL: &str = "seh.guarded_call";
/// Frames ticked through the `Present` hook.
pub const PRESENT_FRAMES: &str = "present.frames";
/// The file hook saw the game open its own files.
pub const FILES_GAME_OPENS: &str = "files.game_opens";
/// Crash scenario: the deliberate fault. The core only writes `started`; the harness
/// judges it from the crash report.
pub const CRASH_GUARDED_FAULT: &str = "crash.guarded_fault";
/// Record scenario: the background recorder started.
pub const RECORD_STARTED: &str = "record.started";
/// Record scenario: the recorder is sampling game functions and writing windows.
pub const RECORD_SAMPLING: &str = "record.sampling";
/// Record scenario: the play script ran to the end (skipped without one).
pub const RECORD_SCRIPT: &str = "record.script";
/// Record scenario: the in-process harvest of the running game module finished. Not in
/// the case list: it can finish after the checks, or not at all if the player quits
/// first; the harness judges the harvest file.
pub const RECORD_HARVEST: &str = "record.harvest";
/// Record scenario: the live link (the pipe the MCP `live_*` tools use) is open. Not in
/// the case list, like [`RECORD_HARVEST`].
pub const RECORD_LIVE: &str = "record.live";
/// Record scenario: synchronized microphone narration audio capture. Not in the case
/// list, like [`RECORD_HARVEST`]; skipped cleanly when no input device is available.
pub const RECORD_AUDIO: &str = "record.audio";
/// Crash scenario: with one patch of each mechanism in place, the crash report's
/// `patched_rvas.json` lists them. The core writes `started` with what it installed
/// (see [`ledger_expectation`]); the harness judges it from the crash report.
pub const CRASH_PATCH_LEDGER: &str = "crash.patch_ledger";
/// Primitives scenario: a runtime session over the live image, a foreign detour that
/// leaves its domain usable, and a hook placed through the session.
pub const PRIMITIVES_SESSION: &str = "primitives.session";
/// Primitives scenario: a call-site hook installed and removed while another thread
/// runs the call, and the refusal of a call whose operand crosses a cache line.
pub const PRIMITIVES_CALL_SITE: &str = "primitives.call_site";
/// Primitives scenario: a per-instance vtable copy keeps `typeid` and `dynamic_cast`
/// working, and refuses to restore over a new object in the same memory.
pub const PRIMITIVES_VTABLE_COPY: &str = "primitives.vtable_copy";
/// Primitives scenario: two slot guards on one read-only vtable, from two threads.
pub const PRIMITIVES_SLOT_GUARDS: &str = "primitives.slot_guards";

/// Owner the deliberate fault is attributed to.
pub const FAULT_OWNER: &str = "sledgehammer_selftest";
/// Site the deliberate fault is attributed to.
pub const FAULT_SITE: &str = "deliberate_fault";

/// The cases a scenario reports, in the order they run.
#[must_use]
pub fn cases(scenario: Scenario) -> &'static [&'static str] {
    match scenario {
        Scenario::Full | Scenario::LateBoot => &[
            PLAN_READ,
            BOOT_PROXY,
            GATE_STAGE0,
            BUILD_IDENTITY,
            CRASHWATCH_START,
            HOOKS_SWAPCHAIN,
            HOOKS_FILES,
            BOOT_STAGE1,
            CRASHWATCH_WATCHER,
            FILES_REDIRECT,
            SEH_GUARDED_CALL,
            PRESENT_FRAMES,
            FILES_GAME_OPENS,
        ],
        Scenario::Crash => &[
            PLAN_READ,
            BOOT_PROXY,
            GATE_STAGE0,
            BUILD_IDENTITY,
            CRASHWATCH_START,
            HOOKS_SWAPCHAIN,
            HOOKS_FILES,
            BOOT_STAGE1,
            CRASHWATCH_WATCHER,
            CRASH_PATCH_LEDGER,
            CRASH_GUARDED_FAULT,
        ],
        Scenario::GateRefusal => &[PLAN_READ, BOOT_PROXY, GATE_STAGE0, GATE_NOTHING_HOOKED],
        Scenario::Record => &[
            PLAN_READ,
            BOOT_PROXY,
            GATE_STAGE0,
            BUILD_IDENTITY,
            CRASHWATCH_START,
            HOOKS_SWAPCHAIN,
            HOOKS_FILES,
            BOOT_STAGE1,
            CRASHWATCH_WATCHER,
            RECORD_STARTED,
            PRESENT_FRAMES,
            RECORD_SAMPLING,
            RECORD_SCRIPT,
        ],
        Scenario::Primitives => &[
            PLAN_READ,
            BOOT_PROXY,
            GATE_STAGE0,
            BUILD_IDENTITY,
            CRASHWATCH_START,
            HOOKS_SWAPCHAIN,
            HOOKS_FILES,
            BOOT_STAGE1,
            CRASHWATCH_WATCHER,
            PRIMITIVES_SESSION,
            PRIMITIVES_CALL_SITE,
            PRIMITIVES_VTABLE_COPY,
            PRIMITIVES_SLOT_GUARDS,
            PRESENT_FRAMES,
        ],
    }
}

/// `primitives.call_site`: what the calling thread saw while the hook went in and out.
/// Every call must return the original or the detoured result, and both must have been
/// seen, or the check proved nothing.
#[must_use]
pub fn call_site_under_load(
    cycles: u32,
    original: u64,
    detoured: u64,
    other: u64,
    last_other: u64,
) -> (Status, String) {
    let mut detail = format!(
        "{cycles} install/remove cycles while another thread called through the site: {original} original, {detoured} detoured"
    );
    if other > 0 {
        detail.push_str(&format!(
            ", {other} other (last {last_other}): the call saw a torn or wrong target"
        ));
        return (Status::Fail, detail);
    }
    if original == 0 || detoured == 0 {
        detail.push_str(": the other thread must see both results");
        return (Status::Fail, detail);
    }
    (Status::Pass, detail)
}

/// The `started` detail of [`CRASH_PATCH_LEDGER`]: `mechanism@0xRVA` for each patch the
/// core put in, which the harness looks up in the report's `patched_rvas.json`.
#[must_use]
pub fn ledger_expectation(patches: &[(&str, u32)]) -> String {
    let list: Vec<String> = patches
        .iter()
        .map(|(mechanism, rva)| format!("{mechanism}@{rva:#x}"))
        .collect();
    format!("expect {}", list.join(" "))
}

/// `boot.proxy`: which proxy path loaded the core (the proxy's `boot_path_env`).
#[must_use]
pub fn boot_path(scenario: Scenario, path: Option<&str>) -> (Status, String) {
    let Some(path) = path else {
        return (
            Status::Fail,
            "SLEDGEHAMMER_PROXY_BOOT is not set: the core was not loaded by the proxy".into(),
        );
    };
    // With the force_fallback marker the proxy skips its IAT hooks; the fallback thread
    // or a call to one of the proxy's own exports (whichever comes first) boots it.
    let ok = match scenario {
        Scenario::LateBoot => matches!(path, "fallback-thread" | "export-stub"),
        _ => matches!(path, "iat" | "export-stub"),
    };
    let detail = if ok {
        path.to_string()
    } else if scenario == Scenario::LateBoot {
        format!(
            "{path} (want fallback-thread or export-stub: is the force_fallback marker in place?)"
        )
    } else {
        format!("{path} (want iat or export-stub)")
    };
    (Status::from_ok(ok), detail)
}

/// `boot.stage1`: Stage 1 must start from a `Present`, not the fallback timer.
#[must_use]
pub fn stage1_trigger(trigger: Stage1Trigger) -> (Status, String) {
    match trigger {
        Stage1Trigger::Present => (Status::Pass, "first Present; gate re-check armed".into()),
        Stage1Trigger::FallbackTimer => (
            Status::Fail,
            "no Present reached the hook before the fallback timer".into(),
        ),
        other => (Status::Fail, format!("unexpected trigger {}", other.id())),
    }
}

/// `gate.stage0` in the gate-refusal scenario: the gate must refuse, naming the module
/// the plan added to its anti-cheat list.
#[must_use]
pub fn gate_refusal(verdict: &Verdict, simulated: &str) -> (Status, String) {
    let named = verdict.blocking().any(|f| match &f.reason {
        GateReason::AntiCheatModule { modules } => {
            modules.iter().any(|m| m.eq_ignore_ascii_case(simulated))
        }
        _ => false,
    });
    if verdict.is_armed() {
        (
            Status::Fail,
            format!("the gate armed although {simulated} is on its anti-cheat list"),
        )
    } else if named {
        (Status::Pass, format!("refused as planned: {verdict}"))
    } else {
        (
            Status::Fail,
            format!("refused, but not for {simulated}: {verdict}"),
        )
    }
}

/// `present.frames`: every tick came from a `Present` the hook counted. The tick runs
/// before the current frame's `Present` event is dispatched, so that one isn't counted
/// yet.
#[must_use]
pub fn present_frames(ticks: u64, presents_seen: u64, path: &str) -> (Status, String) {
    let ok = ticks > 0 && presents_seen + 1 >= ticks;
    (
        Status::from_ok(ok),
        format!("{ticks} ticks, {presents_seen} Present events, hooked from the {path}"),
    )
}

/// `files.game_opens`: how many of the game's own file opens the hook saw.
#[must_use]
pub fn game_opens(seen: u64, expected: bool) -> (Status, String) {
    if !expected {
        return (
            Status::Skip,
            format!("{seen} opens seen; the plan doesn't expect any from this host"),
        );
    }
    (
        Status::from_ok(seen > 0),
        format!("{seen} file opens by the game went through the hook"),
    )
}

/// `record.sampling`: the recorder took samples, found game functions on the stacks
/// and wrote windows.
#[must_use]
pub fn record_sampling(samples: u64, game_samples: u64, windows: u64) -> (Status, String) {
    let detail = format!(
        "{samples} thread samples, {game_samples} with game functions on the stack, {windows} windows written"
    );
    (Status::from_ok(game_samples > 0 && windows > 0), detail)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sledgehammer_gate::{evaluate, GateInputs, GatePolicy};

    #[test]
    fn boot_path_depends_on_the_scenario() {
        assert_eq!(boot_path(Scenario::Full, Some("iat")).0, Status::Pass);
        assert_eq!(
            boot_path(Scenario::Crash, Some("export-stub")).0,
            Status::Pass
        );
        assert_eq!(
            boot_path(Scenario::Full, Some("fallback-thread")).0,
            Status::Fail
        );
        assert_eq!(
            boot_path(Scenario::LateBoot, Some("fallback-thread")).0,
            Status::Pass
        );
        assert_eq!(
            boot_path(Scenario::LateBoot, Some("export-stub")).0,
            Status::Pass
        );
        assert_eq!(boot_path(Scenario::LateBoot, Some("iat")).0, Status::Fail);
        assert_eq!(boot_path(Scenario::Full, None).0, Status::Fail);
    }

    #[test]
    fn stage1_must_come_from_present() {
        assert_eq!(stage1_trigger(Stage1Trigger::Present).0, Status::Pass);
        assert_eq!(stage1_trigger(Stage1Trigger::FallbackTimer).0, Status::Fail);
        assert_eq!(stage1_trigger(Stage1Trigger::Explicit).0, Status::Fail);
    }

    fn verdict(extra: &[&str], loaded: &[&str]) -> Verdict {
        evaluate(&GateInputs {
            exe_path: "C:/Games/game.exe".into(),
            loaded_modules: loaded.iter().map(|s| s.to_string()).collect(),
            policy: GatePolicy {
                extra_anti_cheat_modules: extra.iter().map(|s| s.to_string()).collect(),
                ..GatePolicy::default()
            },
            ..GateInputs::default()
        })
    }

    #[test]
    fn gate_refusal_needs_the_simulated_module() {
        let refused = verdict(&["kernel32.dll"], &["kernel32.dll", "ntdll.dll"]);
        let (status, detail) = gate_refusal(&refused, "KERNEL32.dll");
        assert_eq!(status, Status::Pass, "{detail}");
        assert!(detail.contains("kernel32.dll"));

        let armed = verdict(&["kernel32.dll"], &["ntdll.dll"]);
        assert_eq!(gate_refusal(&armed, "kernel32.dll").0, Status::Fail);

        let other = verdict(&["kernel32.dll"], &["easyanticheat_x64.dll"]);
        assert_eq!(gate_refusal(&other, "kernel32.dll").0, Status::Fail);
    }

    #[test]
    fn frame_and_open_counts() {
        assert_eq!(present_frames(600, 640, "creation").0, Status::Pass);
        assert_eq!(present_frames(300, 299, "creation").0, Status::Pass);
        assert_eq!(present_frames(300, 298, "creation").0, Status::Fail);
        assert_eq!(present_frames(600, 10, "probe").0, Status::Fail);
        assert_eq!(present_frames(0, 0, "probe").0, Status::Fail);
        assert_eq!(game_opens(3, true).0, Status::Pass);
        assert_eq!(game_opens(0, true).0, Status::Fail);
        assert_eq!(game_opens(0, false).0, Status::Skip);
    }

    #[test]
    fn every_scenario_reads_the_plan_and_checks_the_proxy_and_gate() {
        for s in [
            Scenario::Full,
            Scenario::LateBoot,
            Scenario::Crash,
            Scenario::GateRefusal,
            Scenario::Record,
            Scenario::Primitives,
        ] {
            let c = cases(s);
            assert_eq!(&c[..3], &[PLAN_READ, BOOT_PROXY, GATE_STAGE0]);
        }
        assert!(cases(Scenario::Crash).contains(&CRASH_GUARDED_FAULT));
        assert!(!cases(Scenario::GateRefusal).contains(&HOOKS_SWAPCHAIN));
        assert!(cases(Scenario::Record).contains(&RECORD_SAMPLING));
        assert!(cases(Scenario::Crash).contains(&CRASH_PATCH_LEDGER));
        for id in [
            PRIMITIVES_SESSION,
            PRIMITIVES_CALL_SITE,
            PRIMITIVES_VTABLE_COPY,
            PRIMITIVES_SLOT_GUARDS,
        ] {
            assert!(cases(Scenario::Primitives).contains(&id), "{id}");
        }
    }

    #[test]
    fn call_site_under_load_needs_both_results_and_nothing_else() {
        assert_eq!(call_site_under_load(10_000, 5, 7, 0, 0).0, Status::Pass);
        assert_eq!(call_site_under_load(10_000, 5, 0, 0, 0).0, Status::Fail);
        assert_eq!(call_site_under_load(10_000, 0, 7, 0, 0).0, Status::Fail);
        let (status, detail) = call_site_under_load(10_000, 5, 7, 1, 0xdead);
        assert_eq!(status, Status::Fail);
        assert!(detail.contains("57005"), "{detail}");
    }

    #[test]
    fn ledger_expectation_lists_mechanisms_and_rvas() {
        assert_eq!(
            ledger_expectation(&[("inline_prologue", 0x1230), ("rdata_vtable_slot", 0x5008)]),
            "expect inline_prologue@0x1230 rdata_vtable_slot@0x5008"
        );
    }

    #[test]
    fn sampling_needs_game_frames_and_windows() {
        assert_eq!(record_sampling(500, 120, 30).0, Status::Pass);
        assert_eq!(record_sampling(500, 0, 30).0, Status::Fail);
        assert_eq!(record_sampling(0, 0, 0).0, Status::Fail);
        assert_eq!(record_sampling(500, 120, 0).0, Status::Fail);
    }
}
