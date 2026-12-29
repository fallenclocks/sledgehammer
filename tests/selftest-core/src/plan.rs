//! The run plan the harness writes to `Sledgehammer/_selftest/plan.json`.
//!
//! The plan is a file, not an environment variable, because a game started through
//! Steam doesn't inherit the harness's environment.

use std::path::Path;

use serde::Deserialize;

/// Plan file, relative to the Sledgehammer root folder.
pub const PLAN_RELATIVE_PATH: &str = "_selftest/plan.json";

/// What one launch tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Scenario {
    /// Boot through the proxy's early path and run every check.
    Full,
    /// Same checks, booted from the proxy's fallback thread (the harness writes the
    /// proxy's `force_fallback` marker).
    LateBoot,
    /// Fault on purpose inside a guarded call after a few frames; the harness checks
    /// the crash report.
    Crash,
    /// The plan names a module that is always loaded as an anti-cheat module; the gate
    /// must refuse at Stage 0 and nothing may be hooked.
    GateRefusal,
    /// Run the full checks without the file redirect, then keep the background
    /// recorder running while someone plays; the harness waits for the game to exit.
    Record,
    /// Boot as in `full`, then prove the hook primitives (runtime session, call-site
    /// hook, per-instance vtable copy, `.rdata` slot guards) on fixtures the host
    /// exports. Only the dummy host has them; elsewhere these cases are skipped.
    Primitives,
}

impl Scenario {
    /// The name used in the plan and the results.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::LateBoot => "late-boot",
            Self::Crash => "crash",
            Self::GateRefusal => "gate-refusal",
            Self::Record => "record",
            Self::Primitives => "primitives",
        }
    }
}

/// A part of the core a test launch can leave out, to find which one upsets a game.
/// The safety gate is not one of them: it always runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Part {
    /// The `CreateFileW` and DirectStorage hooks.
    FileHooks,
    /// The swapchain hooks. The `ExitProcess` hook goes with them. Without them no
    /// `Present` is seen: no heartbeat, and Stage 1 runs from the fallback timer.
    SwapchainHooks,
    /// The `ExitProcess` hook alone.
    ExitHook,
    /// The crash watcher and its exception filter.
    CrashWatcher,
    /// The live link's pipe.
    LiveLink,
}

fn default_nonce() -> String {
    "none".to_string()
}

const fn default_scenario() -> Scenario {
    Scenario::Full
}

const fn default_live_frames() -> u64 {
    600
}

const fn default_fault_after_frames() -> u64 {
    30
}

const fn default_heartbeat_frames() -> u64 {
    60
}

const fn default_stage1_fallback_seconds() -> u64 {
    90
}

const fn default_record_window_ms() -> u32 {
    100
}

const fn default_true() -> bool {
    true
}

const fn default_record_structure_max_functions() -> usize {
    5000
}

const fn default_record_audio_sample_rate() -> u32 {
    16_000
}

/// One launch's plan.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    /// Tags every result line, so lines from an earlier launch are never mistaken for
    /// this one's.
    #[serde(default = "default_nonce")]
    pub nonce: String,
    /// What to test.
    #[serde(default = "default_scenario")]
    pub scenario: Scenario,
    /// The game EXE's file name. When set, the core boots only in that executable, so a
    /// launcher that sits in the same folder and loads the same proxy stays passive and
    /// writes nothing.
    #[serde(default)]
    pub exe: Option<String>,
    /// Frames to tick after Stage 1 before the run is done.
    #[serde(default = "default_live_frames")]
    pub live_frames: u64,
    /// In the crash scenario, the tick on which the deliberate fault happens.
    #[serde(default = "default_fault_after_frames")]
    pub fault_after_frames: u64,
    /// A heartbeat line every this many ticks.
    #[serde(default = "default_heartbeat_frames")]
    pub heartbeat_frames: u64,
    /// Stage 1 runs from the fallback timer if no `Present` arrives this long after
    /// Stage 0. Games that compile shaders on launch need minutes.
    #[serde(default = "default_stage1_fallback_seconds")]
    pub stage1_fallback_seconds: u64,
    /// Require the file hook to see the game open files of its own. Off for hosts that
    /// open nothing after boot.
    #[serde(default = "default_true")]
    pub expect_game_opens: bool,
    /// Gate-refusal scenario: a module name added to the gate's anti-cheat list. Pick
    /// one that is always loaded, such as `kernel32.dll`.
    #[serde(default)]
    pub simulate_anti_cheat_module: Option<String>,
    /// Record scenario: stop recording after this many seconds (0: until the game exits).
    #[serde(default)]
    pub record_seconds: u64,
    /// Record scenario: window length in milliseconds.
    #[serde(default = "default_record_window_ms")]
    pub record_window_ms: u32,
    /// Record scenario: a play script (file name in `_selftest`) to replay into the game
    /// once the checks are done. When it ends, the recorder stops and the harness
    /// closes the game.
    #[serde(default)]
    pub play_script: Option<String>,
    /// Record scenario: start the play script as soon as the checks are done instead of
    /// waiting for the player to press Pause in the game world.
    #[serde(default)]
    pub play_start_now: bool,
    /// Record scenario: harvest the running game module this many seconds after the
    /// first frame, for EXEs whose code is protected on disk (0: no harvest).
    #[serde(default)]
    pub record_harvest_seconds: u64,
    /// Record scenario: after the first harvest, harvest again this often and merge
    /// what each pass adds into the same file (0: once).
    #[serde(default)]
    pub record_harvest_every_seconds: u64,
    /// Record scenario: also emit a metadata-only `sledgehammer.structure/2` batch during
    /// in-process harvest passes.
    #[serde(default)]
    pub record_structure: bool,
    /// Record scenario: maximum functions included in the live structure harvest pass.
    #[serde(default = "default_record_structure_max_functions")]
    pub record_structure_max_functions: usize,
    /// Record scenario: also build the address database from memory during harvest
    /// passes (`<nonce>.address-db.json`, no code bytes, with its
    /// `<nonce>.address-db.report.json`), for builds scrambled on disk.
    #[serde(default)]
    pub record_address_db: bool,
    /// Record scenario: also scan live heap/data descriptor registries during harvest
    /// passes (`<nonce>.live-registries.json`, `sledgehammer.live-registries/1`).
    #[serde(default)]
    pub record_live_registries: bool,
    /// Record scenario: also run the tools for program files on the copy of each harvest
    /// pass (`<nonce>.snapshot.json`, counts without names, and
    /// `<nonce>.snapshot.found.json`, names and addresses without code). The list of types in
    /// the game's data goes to `<nonce>.snapshot.data.json`.
    #[serde(default)]
    pub record_snapshot: bool,
    /// Record scenario: stop harvesting after this many passes. With `harvest_only`, the
    /// run ends then (0: after the first pass; without `harvest_only`: no limit).
    #[serde(default)]
    pub record_harvest_passes: u32,
    /// Record scenario: single-boot dump-first harvest mode. Runs only the in-process
    /// [`Harvester`] without starting the 1 kHz thread-suspending stack sampler or live
    /// pipe server, avoiding VEH collisions in engines such as Unreal Engine 5.
    #[serde(default)]
    pub harvest_only: bool,
    /// Record scenario: lightweight live-watchpoint mode. Opens `\\.\pipe\sledgehammer-live`
    /// (`memscan` + `DR0..=DR3` hardware watchpoints) without starting the 1 kHz
    /// thread-suspending stack sampler, keeping full FPS and avoiding VEH collisions in
    /// engines such as Unreal Engine 5.
    #[serde(default)]
    pub watch_only: bool,
    /// Record scenario: capture synchronized microphone narration audio beside the trace.
    #[serde(default)]
    pub record_audio: bool,
    /// Record scenario: sample rate in Hz for synchronized narration audio capture.
    #[serde(default = "default_record_audio_sample_rate")]
    pub record_audio_sample_rate: u32,
    /// Record scenario: absolute folders whose files are the game's saves. A write
    /// there is a save and a read a load; each is noted with its call path for the
    /// discovery tools (empty: no operating-system labels).
    #[serde(default)]
    pub record_save_dirs: Vec<String>,
    /// Record scenario: an AI runs this session over the live link. It may replay
    /// short play scripts into the game and take pictures of the game window until it
    /// ends the session or the recording's time limit passes; Pause in the game holds
    /// its input. Only the developer's harness writes this (`-AiSession`): nothing a
    /// client of the live link sends can turn it on.
    #[serde(default)]
    pub ai_session: bool,
    /// Record scenario: optional per-launch Autopilot ownership marker written by
    /// `selftest.ps1` from `SLEDGEHAMMER_AUTOPILOT_LAUNCH` so brokered launchers (Steam,
    /// Store) preserve the launch handshake even when environment variables are dropped.
    #[serde(default)]
    pub autopilot_launch: Option<String>,
    /// Record scenario: up to 4 executable function RVAs armed as passive execution
    /// canaries at Stage 0 (before game init completes) and disarmed automatically at
    /// Stage 1 (first Present) so startup registrars can be verified live.
    #[serde(default)]
    pub boot_canaries: Vec<u32>,
    /// An engine-pack hazard refuses discovery probes in this game: no recorder, live
    /// link or harvest may start. A plan that asks for the record scenario as well is
    /// invalid, so the core falls back to the default plan, which probes nothing.
    #[serde(default)]
    pub refuse_discovery_probes: bool,
    /// Record scenario with `watch_only`: parts of the core this launch runs without.
    #[serde(default)]
    pub leave_out: Vec<Part>,
}

/// Longest AI session: the harness's own limit for a recording (240 minutes).
pub const MAX_AI_SESSION_SECONDS: u64 = 240 * 60;

impl Default for Plan {
    fn default() -> Self {
        Self {
            nonce: default_nonce(),
            scenario: default_scenario(),
            exe: None,
            live_frames: default_live_frames(),
            fault_after_frames: default_fault_after_frames(),
            heartbeat_frames: default_heartbeat_frames(),
            stage1_fallback_seconds: default_stage1_fallback_seconds(),
            expect_game_opens: true,
            simulate_anti_cheat_module: None,
            record_seconds: 0,
            record_window_ms: default_record_window_ms(),
            play_script: None,
            play_start_now: false,
            record_harvest_seconds: 0,
            record_harvest_every_seconds: 0,
            record_structure: false,
            record_structure_max_functions: default_record_structure_max_functions(),
            record_address_db: false,
            record_live_registries: false,
            record_snapshot: false,
            record_harvest_passes: 0,
            harvest_only: false,
            watch_only: false,
            record_audio: false,
            record_audio_sample_rate: default_record_audio_sample_rate(),
            record_save_dirs: Vec::new(),
            ai_session: false,
            autopilot_launch: None,
            boot_canaries: Vec::new(),
            refuse_discovery_probes: false,
            leave_out: Vec::new(),
        }
    }
}

/// Why a plan file couldn't be used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanError {
    /// The file isn't valid plan JSON.
    Parse(String),
    /// The values don't make sense together.
    Invalid(&'static str),
}

impl std::fmt::Display for PlanError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Parse(e) => write!(f, "plan.json is not valid: {e}"),
            Self::Invalid(e) => write!(f, "plan.json is not valid: {e}"),
        }
    }
}

impl Plan {
    /// Whether this launch runs without `part`.
    #[must_use]
    pub fn leaves_out(&self, part: Part) -> bool {
        self.leave_out.contains(&part)
    }

    /// Parses and checks a plan.
    ///
    /// # Errors
    ///
    /// [`PlanError`] when the JSON is malformed or the values don't fit together.
    pub fn parse(text: &str) -> Result<Self, PlanError> {
        let plan: Self = serde_json::from_str(text).map_err(|e| PlanError::Parse(e.to_string()))?;
        plan.validate()?;
        Ok(plan)
    }

    /// Reads the plan from `root`. A missing file is the default plan; an unreadable or
    /// invalid one is an error, reported as a failed case.
    ///
    /// # Errors
    ///
    /// [`PlanError`] when the file exists but can't be used.
    pub fn load(root: &Path) -> Result<Self, PlanError> {
        match std::fs::read_to_string(root.join(PLAN_RELATIVE_PATH)) {
            Ok(text) => Self::parse(&text),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(PlanError::Parse(e.to_string())),
        }
    }

    fn validate(&self) -> Result<(), PlanError> {
        if self.nonce.is_empty() || self.nonce.len() > 64 {
            return Err(PlanError::Invalid("nonce must be 1 to 64 characters"));
        }
        if self
            .exe
            .as_deref()
            .is_some_and(|e| e.trim().is_empty() || e.contains(['/', '\\']))
        {
            return Err(PlanError::Invalid("exe must be a file name"));
        }
        if self.live_frames == 0 {
            return Err(PlanError::Invalid("live_frames must be at least 1"));
        }
        if self.heartbeat_frames == 0 {
            return Err(PlanError::Invalid("heartbeat_frames must be at least 1"));
        }
        if self.scenario == Scenario::Crash && self.fault_after_frames == 0 {
            return Err(PlanError::Invalid("fault_after_frames must be at least 1"));
        }
        if !(10..=10_000).contains(&self.record_window_ms) {
            return Err(PlanError::Invalid("record_window_ms must be 10 to 10000"));
        }
        if self.boot_canaries.len() > 4 {
            return Err(PlanError::Invalid("boot_canaries holds at most 4 RVAs"));
        }
        for (i, &rva) in self.boot_canaries.iter().enumerate() {
            if rva == 0 || self.boot_canaries[..i].contains(&rva) {
                return Err(PlanError::Invalid(
                    "boot_canaries RVAs must be non-zero and unique",
                ));
            }
        }
        if self.record_harvest_every_seconds != 0 && self.record_harvest_every_seconds < 60 {
            return Err(PlanError::Invalid(
                "record_harvest_every_seconds must be 0 or at least 60",
            ));
        }
        if self.record_harvest_seconds > 3600 {
            return Err(PlanError::Invalid(
                "record_harvest_seconds must be at most 3600",
            ));
        }
        if self.record_structure && self.record_structure_max_functions == 0 {
            return Err(PlanError::Invalid(
                "record_structure_max_functions must be at least 1",
            ));
        }
        if self.record_audio && !(8_000..=192_000).contains(&self.record_audio_sample_rate) {
            return Err(PlanError::Invalid(
                "record_audio_sample_rate must be 8000 to 192000",
            ));
        }
        if !self.record_save_dirs.is_empty() {
            if self.scenario != Scenario::Record {
                return Err(PlanError::Invalid(
                    "record_save_dirs is only for the record scenario",
                ));
            }
            if self
                .record_save_dirs
                .iter()
                .any(|d| !is_absolute_windows_path(d))
            {
                return Err(PlanError::Invalid(
                    "record_save_dirs must be absolute Windows paths",
                ));
            }
        }
        if self.ai_session {
            if self.scenario != Scenario::Record {
                return Err(PlanError::Invalid(
                    "ai_session is only for the record scenario",
                ));
            }
            if self.play_script.is_some() {
                return Err(PlanError::Invalid(
                    "ai_session and play_script do not go together: the AI sends its own input",
                ));
            }
            if !(1..=MAX_AI_SESSION_SECONDS).contains(&self.record_seconds) {
                return Err(PlanError::Invalid(
                    "an AI session needs a time limit: record_seconds must be 1 to 14400",
                ));
            }
        }
        if self.record_harvest_passes > 1 && self.record_harvest_every_seconds == 0 {
            return Err(PlanError::Invalid(
                "several harvest passes need record_harvest_every_seconds",
            ));
        }
        if self.watch_only {
            if self.scenario != Scenario::Record {
                return Err(PlanError::Invalid(
                    "watch_only is only for the record scenario",
                ));
            }
            if self.harvest_only {
                return Err(PlanError::Invalid(
                    "watch_only and harvest_only do not go together",
                ));
            }
            if self.play_script.is_some() {
                return Err(PlanError::Invalid(
                    "watch_only and play_script do not go together",
                ));
            }
        }
        if !self.leave_out.is_empty() && (!self.watch_only || self.ai_session) {
            return Err(PlanError::Invalid(
                "leave_out needs the record scenario with watch_only and no AI session",
            ));
        }
        if self.refuse_discovery_probes && self.scenario == Scenario::Record {
            return Err(PlanError::Invalid(
                "an engine-pack hazard refuses discovery probes in this game, so it has no record scenario",
            ));
        }
        if let Some(p) = &self.play_script {
            if self.scenario != Scenario::Record {
                return Err(PlanError::Invalid(
                    "play_script is only for the record scenario",
                ));
            }
            if p.trim().is_empty() || p.contains(['/', '\\']) || p.contains("..") {
                return Err(PlanError::Invalid("play_script must be a file name"));
            }
        }
        let simulated = self
            .simulate_anti_cheat_module
            .as_deref()
            .is_some_and(|m| !m.trim().is_empty());
        match (self.scenario, simulated) {
            (Scenario::GateRefusal, false) => Err(PlanError::Invalid(
                "the gate-refusal scenario needs simulate_anti_cheat_module",
            )),
            (Scenario::GateRefusal, true) | (_, false) => Ok(()),
            (_, true) => Err(PlanError::Invalid(
                "simulate_anti_cheat_module is only for the gate-refusal scenario",
            )),
        }
    }
}

/// `C:\...` or `\\server\...`: the only forms the save-folder tap can match.
fn is_absolute_windows_path(p: &str) -> bool {
    let b = p.as_bytes();
    (b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && matches!(b[2], b'\\' | b'/'))
        || p.starts_with("\\\\")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn save_dirs_are_absolute_and_for_recording_only() {
        let ok = Plan::parse(
            r#"{"scenario":"record","record_save_dirs":["C:\\Games\\x\\saves","\\\\nas\\saves"]}"#,
        )
        .unwrap();
        assert_eq!(ok.record_save_dirs.len(), 2);
        for bad in [
            r#"{"scenario":"record","record_save_dirs":["saves"]}"#,
            r#"{"scenario":"full","record_save_dirs":["C:\\saves"]}"#,
        ] {
            assert!(Plan::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn minimal_plan_takes_defaults() {
        let plan = Plan::parse(r#"{"nonce":"abc"}"#).unwrap();
        assert_eq!(plan.nonce, "abc");
        assert_eq!(plan.scenario, Scenario::Full);
        assert_eq!(plan.live_frames, 600);
        assert!(plan.expect_game_opens);
        assert!(!plan.record_structure);
        assert!(!plan.record_address_db);
        assert!(!plan.record_live_registries);
        assert_eq!(plan.record_structure_max_functions, 5000);
        assert!(!plan.record_audio);
        assert_eq!(plan.record_audio_sample_rate, 16_000);
        assert_eq!(Plan::parse("{}").unwrap(), Plan::default());
    }

    #[test]
    fn harness_plan_parses() {
        let plan = Plan::parse(
            r#"{"nonce":"0f3c","scenario":"gate-refusal","exe":"Game.exe","live_frames":120,
                "fault_after_frames":10,"heartbeat_frames":30,"stage1_fallback_seconds":20,
                "expect_game_opens":false,"simulate_anti_cheat_module":"kernel32.dll"}"#,
        )
        .unwrap();
        assert_eq!(plan.scenario, Scenario::GateRefusal);
        assert_eq!(plan.scenario.id(), "gate-refusal");
        assert_eq!(plan.exe.as_deref(), Some("Game.exe"));
        assert_eq!(
            plan.simulate_anti_cheat_module.as_deref(),
            Some("kernel32.dll")
        );
        assert!(!plan.expect_game_opens);
    }

    #[test]
    fn bad_plans_are_refused() {
        for bad in [
            r#"{"scenario":"bogus"}"#,
            r#"{"live_frames":0}"#,
            r#"{"heartbeat_frames":0}"#,
            r#"{"nonce":""}"#,
            r#"{"exe":"bin/x64/Game.exe"}"#,
            r#"{"scenario":"crash","fault_after_frames":0}"#,
            r#"{"scenario":"gate-refusal"}"#,
            r#"{"scenario":"full","simulate_anti_cheat_module":"kernel32.dll"}"#,
            r#"{"typo_field":1}"#,
            r#"{"scenario":"record","record_window_ms":1}"#,
            r#"{"scenario":"full","play_script":"play.json"}"#,
            r#"{"scenario":"record","play_script":"../x.json"}"#,
            r#"{"scenario":"record","record_harvest_seconds":4000}"#,
            r#"{"scenario":"record","record_harvest_every_seconds":5}"#,
            r#"{"scenario":"record","record_structure":true,"record_structure_max_functions":0}"#,
            r#"{"scenario":"record","record_audio":true,"record_audio_sample_rate":0}"#,
            r#"{"scenario":"record","refuse_discovery_probes":true}"#,
            r#"{"scenario":"full","ai_session":true,"record_seconds":600}"#,
            r#"{"scenario":"record","ai_session":true}"#,
            r#"{"scenario":"record","ai_session":true,"record_seconds":20000}"#,
            r#"{"scenario":"record","ai_session":true,"record_seconds":600,"play_script":"play.json"}"#,
            r#"{"scenario":"record","ai_session":true,"record_seconds":600,"refuse_discovery_probes":true}"#,
            r#"{"scenario":"full","watch_only":true}"#,
            r#"{"scenario":"record","watch_only":true,"harvest_only":true}"#,
            r#"{"scenario":"record","watch_only":true,"ai_session":true}"#,
            r#"{"scenario":"record","watch_only":true,"play_script":"play.json"}"#,
            r#"{"scenario":"record","leave_out":["file-hooks"]}"#,
            r#"{"scenario":"record","watch_only":true,"leave_out":["gate"]}"#,
            r#"{"scenario":"record","watch_only":true,"ai_session":true,"record_seconds":60,"leave_out":["live-link"]}"#,
            "not json",
        ] {
            assert!(Plan::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn parts_can_be_left_out_of_a_watch_only_launch() {
        let plan = Plan::parse(
            r#"{"scenario":"record","watch_only":true,"leave_out":["file-hooks","swapchain-hooks","exit-hook","crash-watcher","live-link"]}"#,
        )
        .unwrap();
        assert_eq!(plan.leave_out.len(), 5);
        assert!(plan.leaves_out(Part::FileHooks));
        assert!(!Plan::default().leaves_out(Part::FileHooks));
    }

    #[test]
    fn a_hazard_leaves_the_gate_scenarios_alone() {
        let plan = Plan::parse(r#"{"scenario":"full","refuse_discovery_probes":true}"#).unwrap();
        assert!(plan.refuse_discovery_probes);
        assert!(!Plan::default().refuse_discovery_probes);
    }

    #[test]
    fn record_plan_parses() {
        let plan =
            Plan::parse(r#"{"scenario":"record","record_seconds":1200,"record_window_ms":50}"#)
                .unwrap();
        assert_eq!(plan.scenario, Scenario::Record);
        assert_eq!(plan.record_seconds, 1200);
        assert_eq!(plan.record_window_ms, 50);
        let plan = Plan::parse(r#"{"scenario":"record","play_script":"play.json"}"#).unwrap();
        assert_eq!(plan.play_script.as_deref(), Some("play.json"));
        assert_eq!(plan.record_harvest_seconds, 0);
        let plan = Plan::parse(r#"{"scenario":"record","record_harvest_seconds":120}"#).unwrap();
        assert_eq!(plan.record_harvest_seconds, 120);
        let plan = Plan::parse(
            r#"{"scenario":"record","record_structure":true,"record_structure_max_functions":2500,"record_audio":true,"record_audio_sample_rate":48000}"#,
        )
        .unwrap();
        assert!(plan.record_structure);
        assert!(
            Plan::parse(r#"{"scenario":"record","record_address_db":true}"#)
                .unwrap()
                .record_address_db
        );
        assert!(
            Plan::parse(r#"{"scenario":"record","record_live_registries":true}"#)
                .unwrap()
                .record_live_registries
        );
        assert!(
            Plan::parse(r#"{"scenario":"record","harvest_only":true}"#)
                .unwrap()
                .harvest_only
        );
        assert!(!Plan::default().harvest_only);
        let passes = r#"{"scenario":"record","record_harvest_passes":2}"#;
        assert!(Plan::parse(passes).is_err());
        let passes =
            r#"{"scenario":"record","record_harvest_passes":2,"record_harvest_every_seconds":60}"#;
        assert_eq!(Plan::parse(passes).unwrap().record_harvest_passes, 2);
        assert!(
            Plan::parse(r#"{"scenario":"record","watch_only":true}"#)
                .unwrap()
                .watch_only
        );
        let watch_ai = Plan::parse(
            r#"{"scenario":"record","watch_only":true,"ai_session":true,"record_seconds":600}"#,
        )
        .unwrap();
        assert!(watch_ai.watch_only && watch_ai.ai_session);
        assert!(!Plan::default().watch_only);
        assert_eq!(plan.record_structure_max_functions, 2500);
        assert!(plan.record_audio);
        assert_eq!(plan.record_audio_sample_rate, 48_000);
    }

    #[test]
    fn an_ai_session_is_a_recording_with_a_time_limit() {
        let plan = Plan::parse(
            r#"{"scenario":"record","ai_session":true,"record_seconds":1200,"autopilot_launch":"launch-marker-123","boot_canaries":[4096,8192]}"#,
        )
        .unwrap();
        assert!(plan.ai_session);
        assert_eq!(plan.autopilot_launch.as_deref(), Some("launch-marker-123"));
        assert_eq!(plan.boot_canaries, vec![4096, 8192]);
        assert!(!Plan::default().ai_session);
        assert_eq!(Plan::default().autopilot_launch, None);
        assert!(Plan::default().boot_canaries.is_empty());
        assert!(Plan::parse(r#"{"scenario":"record","boot_canaries":[0]}"#).is_err());
        assert!(Plan::parse(r#"{"scenario":"record","boot_canaries":[4096,4096]}"#).is_err());
        assert!(Plan::parse(r#"{"scenario":"record","boot_canaries":[1,2,3,4,5]}"#).is_err());
        assert!(!Plan::parse(r#"{"scenario":"record"}"#).unwrap().ai_session);
    }

    #[test]
    fn primitives_plan_parses() {
        let plan = Plan::parse(r#"{"scenario":"primitives","live_frames":120}"#).unwrap();
        assert_eq!(plan.scenario, Scenario::Primitives);
        assert_eq!(plan.scenario.id(), "primitives");
    }

    #[test]
    fn missing_file_is_the_default_plan() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(Plan::load(dir.path()).unwrap(), Plan::default());
        std::fs::create_dir_all(dir.path().join("_selftest")).unwrap();
        std::fs::write(
            dir.path().join(PLAN_RELATIVE_PATH),
            r#"{"scenario":"crash"}"#,
        )
        .unwrap();
        assert_eq!(Plan::load(dir.path()).unwrap().scenario, Scenario::Crash);
        std::fs::write(dir.path().join(PLAN_RELATIVE_PATH), "{").unwrap();
        assert!(Plan::load(dir.path()).is_err());
    }
}
