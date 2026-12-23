// Ported from fable-ext: crates/fablex-stage/src/safety_gate.rs @ fb986d3
// Also merges backlot's anti-cheat module names and online launch flags from
// crates/backlot-loader/src/lib.rs @ 729b764 (backlot is MIT OR Apache-2.0).

//! Single-player safety gate.
//!
//! The gate decides whether a framework may arm: install hooks, patch memory and load
//! mods. It refuses when an anti-cheat module is loaded, on Microsoft Store / GDK builds,
//! when the game was launched with an online flag or reports an online session, and when
//! the framework's kill switch is set. It never bypasses or tampers with anti-cheat; it
//! only looks and stays out of the way.
//!
//! The decision is pure: [`evaluate`] turns a [`GateInputs`] snapshot into a [`Verdict`].
//! [`probe`] gathers the snapshot from the running process on Windows (and from the file
//! system and command line only on other targets, for tests and tools).
//!
//! Frameworks run the gate twice: in Stage 0 at bootstrap, before any hook is installed,
//! and again in Stage 1 at the first `Present`, because anti-cheat modules and online
//! sessions can appear after the proxy bootstrap. The Stage 1 check goes through
//! [`recheck`], which says whether the framework must disarm and never loosens an earlier
//! refusal. Later online-state changes go through [`recheck`] the same way.
//!
//! The gate reports structured [`GateReason`]s, never player-facing error codes. Each
//! framework maps them to its own codes and messages (fable-ext to its `FX-E50x` codes).
//!
//! In [`SafetyMode::PassiveRecon`] the framework may read and log, but must not install
//! hooks, patch memory, load mods or write game files.

use std::fmt;
use std::path::PathBuf;

pub use sledgehammer_abi::ShStatus;

mod probe;

pub use probe::{
    evaluate_current_process, probe, probe_folder, recheck_current_process, GateProfile,
};

/// Anti-cheat user-mode modules, matched exactly (lowercase base names). Any of these
/// loaded in the game process disables the framework completely, recon included.
pub const ANTI_CHEAT_MODULES: &[&str] = &[
    "easyanticheat.dll",
    "easyanticheat_x64.dll",
    "easyanticheat_wow64.dll",
    "easyanticheat_eos.dll",
    "easyanticheat_eos_x64.dll",
    "beclient.dll",
    "beclient_x64.dll",
    "beclient2_x64.dll",
    "beservice_x64.dll",
    "rockstaranticheat.dll",
    "eaanticheat.gameservice.dll",
    "x3.xem",
    "npggnt64.des",
];

/// Fragments of anti-cheat module names (lowercase). A loaded module whose base name
/// contains any of them is treated as anti-cheat, so renamed or versioned builds of the
/// same anti-cheat still fail closed.
pub const ANTI_CHEAT_MODULE_FRAGMENTS: &[&str] = &[
    "easyanticheat",
    "eac_launcher",
    "beclient",
    "beservice",
    "battleye",
    "rockstaranticheat",
    "vgk",
];

/// Anti-cheat files or folders that can sit next to the game EXE (lowercase). Finding
/// one only warns: many single-player builds ship the files without loading them.
pub const ANTI_CHEAT_FILES: &[&str] = &[
    "easyanticheat",
    "battleye",
    "start_protected_game.exe",
    "eaanticheat.installer.exe",
];

/// Files next to the EXE that mark a Microsoft Store / GDK (MSIXVC) package (lowercase).
pub const STORE_MARKER_FILES: &[&str] = &[
    "microsoftgame.config",
    "appxmanifest.xml",
    "gamelaunchhelper.exe",
];

/// Install-path fragments used by Store / Xbox app installs (lowercase, `\` separators).
pub const STORE_PATH_FRAGMENTS: &[&str] = &["\\windowsapps\\", "\\xboxgames\\"];

/// Launch arguments that start an online session (lowercase, matched exactly).
pub const ONLINE_LAUNCH_FLAGS: &[&str] = &[
    "-online",
    "--online",
    "-multiplayer",
    "--multiplayer",
    "-gtaonline",
    "-rdronline",
    "-sconlineonly",
];

/// What the framework may do.
///
/// Ordered from least to most restrictive, so the strictest of several modes is their
/// maximum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SafetyMode {
    /// Full runtime: hooks, mods, overlay.
    Armed,
    /// Read-only recon and logging; no hooks, patches, mods or game-file writes.
    PassiveRecon,
    /// Do nothing beyond logging the refusal.
    Disabled,
}

impl SafetyMode {
    /// Hooks, memory patches and mod loading are allowed.
    #[must_use]
    pub const fn allows_hooks(self) -> bool {
        matches!(self, Self::Armed)
    }

    /// Passive recon (reading and logging only) is allowed.
    #[must_use]
    pub const fn allows_recon(self) -> bool {
        matches!(self, Self::Armed | Self::PassiveRecon)
    }
}

/// Where the kill switch came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KillSwitchSource {
    /// The framework's own config turned it on.
    Config,
    /// One of the framework's kill-switch files exists.
    File,
    /// The framework's kill-switch environment variable is `1`.
    Env,
}

/// Online-session signal, supplied by the framework from whatever its engine reports.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum OnlineState {
    /// No signal available (always the case in Stage 0).
    #[default]
    Unknown,
    /// Known to be offline / single player.
    Offline,
    /// An online session is active.
    Online,
}

/// One sign that the process is a Microsoft Store / GDK build.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum StoreSignal {
    /// The process has package identity (`GetCurrentPackageFullName` succeeded).
    PackagedProcess,
    /// The install path contains a Store / Xbox app folder, such as `windowsapps`.
    InstallPath(String),
    /// A Store marker file sits next to the game EXE.
    MarkerFile(String),
}

impl fmt::Display for StoreSignal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PackagedProcess => f.write_str("process runs inside an app package"),
            Self::InstallPath(frag) => write!(f, "install path contains '{frag}'"),
            Self::MarkerFile(name) => write!(f, "{name} next to the game EXE"),
        }
    }
}

/// Stable numeric identity of a [`GateReason`], for FFI and for frameworks' code tables.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum GateReasonKind {
    /// The framework's kill switch is on.
    KillSwitch = 1,
    /// An anti-cheat module is loaded in the process.
    AntiCheatModule = 2,
    /// The build is a Microsoft Store / GDK build.
    StoreBuild = 3,
    /// The game reports an active online session.
    OnlineSession = 4,
    /// The game was launched with an online flag.
    OnlineLaunchFlag = 5,
    /// Anti-cheat files ship with the game but no module is loaded (warning only).
    AntiCheatFiles = 6,
    /// The loaded modules couldn't be listed, so anti-cheat can't be ruled out.
    ModulesUnreadable = 7,
}

impl GateReasonKind {
    /// Converts a raw value received across an FFI boundary.
    #[must_use]
    pub const fn from_raw(raw: u32) -> Option<Self> {
        Some(match raw {
            1 => Self::KillSwitch,
            2 => Self::AntiCheatModule,
            3 => Self::StoreBuild,
            4 => Self::OnlineSession,
            5 => Self::OnlineLaunchFlag,
            6 => Self::AntiCheatFiles,
            7 => Self::ModulesUnreadable,
            _ => return None,
        })
    }
}

/// Why the gate restricted (or warned about) arming, with what it detected.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum GateReason {
    /// The framework's kill switch is on.
    KillSwitch(KillSwitchSource),
    /// Anti-cheat modules loaded in the process (lowercase base names).
    AntiCheatModule {
        /// The modules that matched.
        modules: Vec<String>,
    },
    /// The build looks like a Microsoft Store / GDK build.
    StoreBuild {
        /// Every signal that matched.
        signals: Vec<StoreSignal>,
    },
    /// The framework reported an active online session.
    OnlineSession,
    /// The game was launched with online flags.
    OnlineLaunchFlag {
        /// The arguments that matched, as given on the command line.
        flags: Vec<String>,
    },
    /// Anti-cheat files or folders next to the EXE, with no anti-cheat module loaded.
    AntiCheatFiles {
        /// The files or folders found.
        files: Vec<String>,
    },
    /// Windows didn't list the loaded modules, so anti-cheat can't be ruled out.
    ModulesUnreadable,
}

impl GateReason {
    /// The reason's stable numeric identity.
    #[must_use]
    pub const fn kind(&self) -> GateReasonKind {
        match self {
            Self::KillSwitch(_) => GateReasonKind::KillSwitch,
            Self::AntiCheatModule { .. } => GateReasonKind::AntiCheatModule,
            Self::StoreBuild { .. } => GateReasonKind::StoreBuild,
            Self::OnlineSession => GateReasonKind::OnlineSession,
            Self::OnlineLaunchFlag { .. } => GateReasonKind::OnlineLaunchFlag,
            Self::AntiCheatFiles { .. } => GateReasonKind::AntiCheatFiles,
            Self::ModulesUnreadable => GateReasonKind::ModulesUnreadable,
        }
    }
}

/// Neutral one-line description for logs. Frameworks write their own player-facing text.
impl fmt::Display for GateReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::KillSwitch(KillSwitchSource::Config) => f.write_str("kill switch set in config"),
            Self::KillSwitch(KillSwitchSource::File) => f.write_str("kill switch file exists"),
            Self::KillSwitch(KillSwitchSource::Env) => {
                f.write_str("kill switch environment variable is set")
            }
            Self::AntiCheatModule { modules } => {
                write!(f, "anti-cheat module loaded: {}", modules.join(", "))
            }
            Self::StoreBuild { signals } => {
                f.write_str("Microsoft Store / GDK build: ")?;
                for (i, s) in signals.iter().enumerate() {
                    if i > 0 {
                        f.write_str("; ")?;
                    }
                    write!(f, "{s}")?;
                }
                Ok(())
            }
            Self::OnlineSession => f.write_str("the game reports an online session"),
            Self::OnlineLaunchFlag { flags } => {
                write!(f, "online launch flag: {}", flags.join(" "))
            }
            Self::AntiCheatFiles { files } => write!(
                f,
                "anti-cheat files next to the game EXE, no module loaded: {}",
                files.join(", ")
            ),
            Self::ModulesUnreadable => f.write_str(
                "Windows did not list the loaded modules, so anti-cheat can't be ruled out",
            ),
        }
    }
}

/// One reason, with the mode it forces ([`SafetyMode::Armed`] for warnings).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Finding {
    /// What was detected.
    pub reason: GateReason,
    /// The mode this reason forces.
    pub forces: SafetyMode,
}

impl Finding {
    /// `true` when the finding doesn't restrict arming.
    #[must_use]
    pub fn is_warning(&self) -> bool {
        self.forces == SafetyMode::Armed
    }
}

/// Gate result.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Verdict {
    /// Most restrictive mode among all findings.
    pub mode: SafetyMode,
    /// Every finding, strictest first.
    pub findings: Vec<Finding>,
}

impl Verdict {
    /// `true` when nothing restricts arming (warnings allowed).
    #[must_use]
    pub fn is_armed(&self) -> bool {
        self.mode == SafetyMode::Armed
    }

    /// `true` when `self` is stricter than `previous`: the framework must disarm now.
    #[must_use]
    pub fn requires_disarm_from(&self, previous: &Self) -> bool {
        self.mode > previous.mode
    }

    /// [`ShStatus::Ok`] when armed, otherwise [`ShStatus::SinglePlayerGateTripped`].
    #[must_use]
    pub fn status(&self) -> ShStatus {
        if self.is_armed() {
            ShStatus::Ok
        } else {
            ShStatus::SinglePlayerGateTripped
        }
    }

    /// Findings that restrict arming.
    pub fn blocking(&self) -> impl Iterator<Item = &Finding> {
        self.findings.iter().filter(|f| !f.is_warning())
    }

    /// Findings that only warn.
    pub fn warnings(&self) -> impl Iterator<Item = &Finding> {
        self.findings.iter().filter(|f| f.is_warning())
    }
}

/// Neutral multi-line summary for logs.
impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let headline = match self.mode {
            SafetyMode::Armed => "safety gate: armed",
            SafetyMode::PassiveRecon => "safety gate: not armed, passive recon only",
            SafetyMode::Disabled => "safety gate: not armed, disabled",
        };
        f.write_str(headline)?;
        for finding in &self.findings {
            let tag = if finding.is_warning() {
                "warning"
            } else {
                "refused"
            };
            write!(f, "\n  {tag}: {}", finding.reason)?;
        }
        Ok(())
    }
}

/// Framework choices that change the gate's decision.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GatePolicy {
    /// The framework's passive recon mode is on. Refusals other than the kill switch and
    /// loaded anti-cheat then leave [`SafetyMode::PassiveRecon`] instead of disabling.
    pub recon_enabled: bool,
    /// Unsupported: arm on a Microsoft Store / GDK build anyway (testing only).
    pub allow_store_build: bool,
    /// Extra anti-cheat module names for this framework's games, matched exactly and
    /// case-insensitively. Added to [`ANTI_CHEAT_MODULES`], never replacing it.
    pub extra_anti_cheat_modules: Vec<String>,
    /// Extra online launch flags for this framework's games, matched exactly and
    /// case-insensitively. Added to [`ONLINE_LAUNCH_FLAGS`], never replacing it.
    pub extra_online_flags: Vec<String>,
}

/// Snapshot of everything the gate looks at.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GateInputs {
    /// Full path of the host EXE.
    pub exe_path: PathBuf,
    /// The process has package identity (Store / MSIXVC / GDK).
    pub is_packaged_process: bool,
    /// Store marker files found next to the EXE.
    pub store_marker_files: Vec<String>,
    /// Base names of modules loaded in the process.
    pub loaded_modules: Vec<String>,
    /// The module list couldn't be read, so `loaded_modules` says nothing about anti-cheat.
    pub modules_unreadable: bool,
    /// Anti-cheat files or folders found next to the EXE.
    pub anti_cheat_files: Vec<String>,
    /// Command-line arguments, without the program name.
    pub launch_args: Vec<String>,
    /// Kill switch, if engaged.
    pub kill_switch: Option<KillSwitchSource>,
    /// Online-session signal.
    pub online: OnlineState,
    /// Framework policy.
    pub policy: GatePolicy,
}

fn refused_mode(recon_enabled: bool) -> SafetyMode {
    if recon_enabled {
        SafetyMode::PassiveRecon
    } else {
        SafetyMode::Disabled
    }
}

/// `true` when `module` (a base name, any case) is a known anti-cheat module.
#[must_use]
pub fn is_anti_cheat_module(module: &str, extra: &[String]) -> bool {
    let lower = module.to_ascii_lowercase();
    ANTI_CHEAT_MODULES.contains(&lower.as_str())
        || ANTI_CHEAT_MODULE_FRAGMENTS
            .iter()
            .any(|frag| lower.contains(frag))
        || extra.iter().any(|m| m.eq_ignore_ascii_case(&lower))
}

/// `true` when `arg` (any case) is a known online launch flag.
#[must_use]
pub fn is_online_launch_flag(arg: &str, extra: &[String]) -> bool {
    let lower = arg.to_ascii_lowercase();
    ONLINE_LAUNCH_FLAGS.contains(&lower.as_str())
        || extra.iter().any(|f| f.eq_ignore_ascii_case(&lower))
}

/// Pure gate decision.
#[must_use]
pub fn evaluate(inputs: &GateInputs) -> Verdict {
    let policy = &inputs.policy;
    let refused = refused_mode(policy.recon_enabled);
    let mut findings = Vec::new();

    if let Some(source) = inputs.kill_switch {
        findings.push(Finding {
            reason: GateReason::KillSwitch(source),
            forces: SafetyMode::Disabled,
        });
    }

    let mut ac_loaded: Vec<String> = inputs
        .loaded_modules
        .iter()
        .filter(|m| is_anti_cheat_module(m, &policy.extra_anti_cheat_modules))
        .map(|m| m.to_ascii_lowercase())
        .collect();
    ac_loaded.sort();
    ac_loaded.dedup();
    let ac_loaded_any = !ac_loaded.is_empty();
    if ac_loaded_any {
        findings.push(Finding {
            reason: GateReason::AntiCheatModule { modules: ac_loaded },
            forces: SafetyMode::Disabled,
        });
    }
    if inputs.modules_unreadable {
        findings.push(Finding {
            reason: GateReason::ModulesUnreadable,
            forces: SafetyMode::Disabled,
        });
    }

    let path_lower = inputs
        .exe_path
        .to_string_lossy()
        .to_ascii_lowercase()
        .replace('/', "\\");
    let mut signals = Vec::new();
    if inputs.is_packaged_process {
        signals.push(StoreSignal::PackagedProcess);
    }
    for frag in STORE_PATH_FRAGMENTS {
        if path_lower.contains(frag) {
            signals.push(StoreSignal::InstallPath(frag.trim_matches('\\').into()));
        }
    }
    for marker in &inputs.store_marker_files {
        signals.push(StoreSignal::MarkerFile(marker.clone()));
    }
    if !signals.is_empty() && !policy.allow_store_build {
        findings.push(Finding {
            reason: GateReason::StoreBuild { signals },
            forces: refused,
        });
    }

    if inputs.online == OnlineState::Online {
        findings.push(Finding {
            reason: GateReason::OnlineSession,
            forces: refused,
        });
    }

    let flags: Vec<String> = inputs
        .launch_args
        .iter()
        .filter(|a| is_online_launch_flag(a, &policy.extra_online_flags))
        .cloned()
        .collect();
    if !flags.is_empty() {
        findings.push(Finding {
            reason: GateReason::OnlineLaunchFlag { flags },
            forces: refused,
        });
    }

    if !ac_loaded_any && !inputs.anti_cheat_files.is_empty() {
        findings.push(Finding {
            reason: GateReason::AntiCheatFiles {
                files: inputs.anti_cheat_files.clone(),
            },
            forces: SafetyMode::Armed,
        });
    }

    // Stable: equal modes keep the order the checks ran in.
    findings.sort_by_key(|f| std::cmp::Reverse(f.forces));
    let mode = findings
        .iter()
        .map(|f| f.forces)
        .max()
        .unwrap_or(SafetyMode::Armed);
    Verdict { mode, findings }
}

/// Result of a later gate check (Stage 1, or an online-state change).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Recheck {
    /// The verdict now in force. Never less restrictive than the previous one.
    pub verdict: Verdict,
    /// The verdict got stricter: the framework must disarm now (remove hooks, stop mods).
    pub must_disarm: bool,
}

/// Re-runs the gate after an earlier verdict.
///
/// The gate never loosens within a process: if the fresh check is less restrictive than
/// `previous` (for example a kill-switch file was deleted after Stage 0), `previous`
/// stays in force until the game restarts. If the fresh check is stricter, it replaces
/// `previous` and `must_disarm` is set.
#[must_use]
pub fn recheck(previous: &Verdict, inputs: &GateInputs) -> Recheck {
    let fresh = evaluate(inputs);
    if fresh.mode < previous.mode {
        return Recheck {
            verdict: previous.clone(),
            must_disarm: false,
        };
    }
    Recheck {
        must_disarm: fresh.requires_disarm_from(previous),
        verdict: fresh,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn steam_inputs() -> GateInputs {
        GateInputs {
            exe_path: PathBuf::from(r"C:\Program Files (x86)\Steam\steamapps\common\Game\Game.exe"),
            loaded_modules: vec!["kernel32.dll".into(), "d3d12.dll".into()],
            ..GateInputs::default()
        }
    }

    fn kinds(v: &Verdict) -> Vec<GateReasonKind> {
        v.findings.iter().map(|f| f.reason.kind()).collect()
    }

    #[test]
    fn clean_steam_install_arms() {
        let v = evaluate(&steam_inputs());
        assert_eq!(v.mode, SafetyMode::Armed);
        assert!(v.findings.is_empty());
        assert!(v.mode.allows_hooks());
        assert_eq!(v.status(), ShStatus::Ok);
    }

    #[test]
    fn store_build_refuses_and_recon_stays_passive() {
        let mut i = steam_inputs();
        i.exe_path = PathBuf::from(r"C:\XboxGames\Game\Content\Game.exe");
        i.store_marker_files = vec!["MicrosoftGame.Config".into()];
        let v = evaluate(&i);
        assert_eq!(v.mode, SafetyMode::Disabled);
        assert_eq!(v.status(), ShStatus::SinglePlayerGateTripped);
        assert_eq!(
            v.findings[0].reason,
            GateReason::StoreBuild {
                signals: vec![
                    StoreSignal::InstallPath("xboxgames".into()),
                    StoreSignal::MarkerFile("MicrosoftGame.Config".into()),
                ]
            }
        );

        i.policy.recon_enabled = true;
        let v = evaluate(&i);
        assert_eq!(v.mode, SafetyMode::PassiveRecon);
        assert!(!v.mode.allows_hooks());
        assert!(v.mode.allows_recon());

        i.policy.allow_store_build = true;
        assert!(evaluate(&i).is_armed());

        let mut p = steam_inputs();
        p.is_packaged_process = true;
        assert_eq!(kinds(&evaluate(&p)), [GateReasonKind::StoreBuild]);
        let mut w = steam_inputs();
        w.exe_path = PathBuf::from("C:/Program Files/WindowsApps/Game_1.0_x64/Game.exe");
        assert_eq!(kinds(&evaluate(&w)), [GateReasonKind::StoreBuild]);
    }

    #[test]
    fn loaded_anti_cheat_disables_even_with_recon() {
        let mut i = steam_inputs();
        i.policy.recon_enabled = true;
        i.anti_cheat_files = vec!["EasyAntiCheat".into()];
        i.loaded_modules.push("EasyAntiCheat_EOS.dll".into());
        let v = evaluate(&i);
        assert_eq!(v.mode, SafetyMode::Disabled);
        assert!(!v.mode.allows_recon());
        assert_eq!(
            v.findings,
            [Finding {
                reason: GateReason::AntiCheatModule {
                    modules: vec!["easyanticheat_eos.dll".into()]
                },
                forces: SafetyMode::Disabled,
            }]
        );
    }

    #[test]
    fn every_listed_anti_cheat_module_is_detected_in_any_case() {
        let probe_dlls = [
            "BEClient_x64.dll",
            "BEClient2_x64.dll",
            "BEService_x64.dll",
            "EasyAntiCheat_x64.dll",
            "EasyAntiCheat_EOS_x64.dll",
            "EasyAntiCheat_EOS.dll",
            "EasyAntiCheat.dll",
            "EasyAntiCheat_WOW64.dll",
            "RockstarAntiCheat.dll",
        ];
        for m in ANTI_CHEAT_MODULES.iter().copied().chain(probe_dlls) {
            assert!(is_anti_cheat_module(m, &[]), "{m}");
            assert!(is_anti_cheat_module(&m.to_ascii_uppercase(), &[]), "{m}");
        }
        // Fragments catch renamed or versioned builds.
        for m in [
            "BattlEye_Launcher.dll",
            "eac_launcher.dll",
            "vgk.sys",
            "beclient3_x64.dll",
        ] {
            assert!(is_anti_cheat_module(m, &[]), "{m}");
        }
        for m in [
            "kernel32.dll",
            "d3d12.dll",
            "steam_api64.dll",
            "dinput8.dll",
        ] {
            assert!(!is_anti_cheat_module(m, &[]), "{m}");
        }
    }

    #[test]
    fn framework_extra_anti_cheat_modules_are_added() {
        let mut i = steam_inputs();
        i.loaded_modules.push("StudioGuard64.dll".into());
        assert!(evaluate(&i).is_armed());
        i.policy.extra_anti_cheat_modules = vec!["studioguard64.dll".into()];
        let v = evaluate(&i);
        assert_eq!(v.mode, SafetyMode::Disabled);
        assert_eq!(kinds(&v), [GateReasonKind::AntiCheatModule]);
    }

    #[test]
    fn anti_cheat_files_without_module_only_warn() {
        let mut i = steam_inputs();
        i.anti_cheat_files = vec!["EasyAntiCheat".into()];
        let v = evaluate(&i);
        assert_eq!(v.mode, SafetyMode::Armed);
        assert_eq!(kinds(&v), [GateReasonKind::AntiCheatFiles]);
        assert!(v.findings[0].is_warning());
        assert_eq!(v.warnings().count(), 1);
        assert_eq!(v.blocking().count(), 0);
    }

    #[test]
    fn online_launch_flags_refuse() {
        for flag in ONLINE_LAUNCH_FLAGS {
            let mut i = steam_inputs();
            i.launch_args = vec!["-windowed".into(), flag.to_ascii_uppercase()];
            let v = evaluate(&i);
            assert_eq!(v.mode, SafetyMode::Disabled, "{flag}");
            assert_eq!(
                v.findings[0].reason,
                GateReason::OnlineLaunchFlag {
                    flags: vec![flag.to_ascii_uppercase()]
                }
            );
        }

        let mut i = steam_inputs();
        i.launch_args = vec!["-onlineish".into(), "-offline".into()];
        assert!(evaluate(&i).is_armed());

        i.launch_args = vec!["-netplay".into()];
        i.policy.extra_online_flags = vec!["-NetPlay".into()];
        assert_eq!(kinds(&evaluate(&i)), [GateReasonKind::OnlineLaunchFlag]);

        i.policy.recon_enabled = true;
        assert_eq!(evaluate(&i).mode, SafetyMode::PassiveRecon);
    }

    #[test]
    fn going_online_requires_disarm() {
        let armed = evaluate(&steam_inputs());
        let mut i = steam_inputs();
        i.online = OnlineState::Online;
        let online = evaluate(&i);
        assert_eq!(online.mode, SafetyMode::Disabled);
        assert!(online.requires_disarm_from(&armed));
        assert!(!armed.requires_disarm_from(&online));
        i.online = OnlineState::Offline;
        assert!(evaluate(&i).is_armed());
    }

    #[test]
    fn kill_switch_wins_and_findings_are_ordered_strictest_first() {
        let mut i = steam_inputs();
        i.policy.recon_enabled = true;
        i.online = OnlineState::Online;
        i.anti_cheat_files = vec!["BattlEye".into()];
        i.kill_switch = Some(KillSwitchSource::File);
        let v = evaluate(&i);
        assert_eq!(v.mode, SafetyMode::Disabled);
        assert_eq!(
            kinds(&v),
            [
                GateReasonKind::KillSwitch,
                GateReasonKind::OnlineSession,
                GateReasonKind::AntiCheatFiles,
            ]
        );
        assert_eq!(v.findings[1].forces, SafetyMode::PassiveRecon);
    }

    #[test]
    fn stage1_recheck_disarms_on_late_anti_cheat() {
        let stage0 = evaluate(&steam_inputs());
        let mut i = steam_inputs();
        i.loaded_modules.push("BEClient_x64.dll".into());
        let r = recheck(&stage0, &i);
        assert!(r.must_disarm);
        assert_eq!(r.verdict.mode, SafetyMode::Disabled);
        assert_eq!(kinds(&r.verdict), [GateReasonKind::AntiCheatModule]);

        let same = recheck(&stage0, &steam_inputs());
        assert!(!same.must_disarm);
        assert!(same.verdict.is_armed());
    }

    #[test]
    fn recheck_never_loosens_an_earlier_refusal() {
        let mut i = steam_inputs();
        i.kill_switch = Some(KillSwitchSource::Env);
        let stage0 = evaluate(&i);
        assert_eq!(stage0.mode, SafetyMode::Disabled);

        let r = recheck(&stage0, &steam_inputs());
        assert!(!r.must_disarm);
        assert_eq!(r.verdict, stage0);

        // Recon -> Disabled is stricter and must disarm.
        let mut recon = steam_inputs();
        recon.policy.recon_enabled = true;
        recon.online = OnlineState::Online;
        let passive = evaluate(&recon);
        assert_eq!(passive.mode, SafetyMode::PassiveRecon);
        recon.loaded_modules.push("easyanticheat.dll".into());
        let r = recheck(&passive, &recon);
        assert!(r.must_disarm);
        assert_eq!(r.verdict.mode, SafetyMode::Disabled);
    }

    #[test]
    fn an_unreadable_module_list_disables_even_with_recon() {
        let mut i = steam_inputs();
        let armed = evaluate(&i);
        assert!(armed.is_armed());
        i.loaded_modules.clear();
        i.modules_unreadable = true;
        i.policy.recon_enabled = true;
        let v = evaluate(&i);
        assert_eq!(v.mode, SafetyMode::Disabled);
        assert_eq!(v.findings[0].reason, GateReason::ModulesUnreadable);
        assert!(recheck(&armed, &i).must_disarm);
    }

    #[test]
    fn reason_kinds_round_trip() {
        for raw in 1..=7 {
            let kind = GateReasonKind::from_raw(raw).expect("known value");
            assert_eq!(kind as u32, raw);
        }
        assert_eq!(GateReasonKind::from_raw(0), None);
        assert_eq!(GateReasonKind::from_raw(8), None);
    }

    #[test]
    fn display_is_neutral_and_names_what_was_found() {
        let mut i = steam_inputs();
        i.loaded_modules.push("BEClient_x64.dll".into());
        i.launch_args = vec!["-rdronline".into()];
        let text = evaluate(&i).to_string();
        assert!(text.starts_with("safety gate: not armed, disabled"));
        assert!(text.contains("anti-cheat module loaded: beclient_x64.dll"));
        assert!(text.contains("online launch flag: -rdronline"));
        assert!(!text.contains("FX-"));
    }
}
