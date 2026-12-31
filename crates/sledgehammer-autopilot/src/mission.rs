//! The mission file, `autopilot.toml` (`sledgehammer.autopilot-mission/1`): what one run
//! should do. It names the EXE, the project folder, the framework and its profile, where
//! goals come from, the live consent for this game, the model backend and the owner's
//! settings. It is local and never committed.
//!
//! The parser is strict, so a mistyped key cannot quietly turn a setting off: unknown
//! keys and sections are errors, every enum is checked, and a value of the wrong type
//! is refused. Relative paths are resolved against the mission file's own folder.
//!
//! What the mission may ask for is not what the run may do. A `[live]` consent other
//! than `never` parses, and the fence ([`crate::fence`]) decides what it allows.
//!
//! An optional `[policy]` table may make the framework's Autopilot policy stricter, never
//! looser ([`crate::policy`]); it takes the keys of `[profiles.autopilot]`.

use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use sledgehammer_discover::goals::StarterPackId;
use sledgehammer_discover::policy::PolicyOverrides;

/// Schema identifier of a mission file.
pub const MISSION_SCHEMA: &str = "sledgehammer.autopilot-mission/1";
/// Default file name of a mission.
pub const MISSION_FILE: &str = "autopilot.toml";
/// Longest `[model] session_seconds`: one week.
pub const MAX_SESSION_SECONDS: u64 = 7 * 24 * 60 * 60;
/// Most `[model] max_sessions`.
pub const MAX_SESSIONS: u32 = 1000;
/// Largest mission file accepted, in bytes.
pub const MAX_MISSION_BYTES: u64 = 64 * 1024;
/// Most `[live] session_minutes`: the self-test's own limit (`-RecordMinutes`).
pub const MAX_SESSION_MINUTES: u32 = 240;
/// Longest `[live] ask_wait_seconds`: one day.
pub const MAX_ASK_WAIT_SECONDS: u64 = 24 * 60 * 60;
/// Longest `[live] boot_seconds`: one hour.
pub const MAX_BOOT_SECONDS: u64 = 60 * 60;
/// Most `[live] save_dirs`.
pub const MAX_SAVE_DIRS: usize = 16;
/// The self-test's own game profiles (`selftest.ps1 -Game <id>`).
pub const SELFTEST_GAMES: [&str; 3] = ["cyberpunk", "rdr2", "dummy"];
/// The placeholders a `[live] save_dirs` entry may hold, as the self-test expands them
/// (`selftest-lib.ps1`, `Resolve-SaveDirs`).
pub const SAVE_DIR_PLACEHOLDERS: [&str; 4] =
    ["{Documents}", "{LocalAppData}", "{SavedGames}", "{GameDir}"];

/// Folder names that hold a game's EXE below its install root (`bin/x64`,
/// `Binaries/Win64`). The default install root walks up past them.
const EXE_SUBFOLDERS: &[&str] = &["bin", "binaries", "x64", "x86_64", "win64", "wingdk"];

/// Where a run's goals come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GoalSource {
    /// Actions the framework wishes to have named.
    FrameworkWish,
    /// Keys of the framework's ID table.
    FrameworkTableKey,
    /// Values the framework reads off the screen.
    FrameworkScreenValue,
    /// Sledgehammer's built-in starter packs ([`Goals::starter_packs`]).
    StarterPack,
    /// Goals the engine pack lists.
    EnginePack,
}

impl GoalSource {
    /// Whether this source needs `[game] framework`.
    #[must_use]
    pub const fn needs_framework(self) -> bool {
        matches!(
            self,
            Self::FrameworkWish | Self::FrameworkTableKey | Self::FrameworkScreenValue
        )
    }
}

/// The owner's consent for live play in this game.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Consent {
    /// Never launch or play the game (the default).
    Never,
    /// Ask before each launch.
    Ask,
    /// Launch inside quiet hours without asking, once a supervised run has passed.
    Standing,
}

impl Consent {
    /// The word used in the mission file.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Never => "never",
            Self::Ask => "ask",
            Self::Standing => "standing",
        }
    }
}

/// Which model backend leads the run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Backend {
    /// `claude -p` with the Sledgehammer MCP server.
    ClaudeCode,
    /// The API sidecar (not built yet).
    Api,
    /// The local loopback worker (not built yet).
    Local,
    /// No model: the deterministic first pass alone.
    None,
}

impl Backend {
    /// The word used in the mission file.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ClaudeCode => "claude-code",
            Self::Api => "api",
            Self::Local => "local",
            Self::None => "none",
        }
    }

    /// Whether `run` can drive this backend yet. `api` and `local` parse, and `run`
    /// says they are not built.
    #[must_use]
    pub const fn is_built(self) -> bool {
        matches!(self, Self::ClaudeCode | Self::None)
    }

    /// Whether the backend talks to the Sledgehammer MCP server.
    #[must_use]
    pub const fn needs_mcp_server(self) -> bool {
        !matches!(self, Self::None)
    }
}

/// How much thinking the lead session may spend per turn: the values of `claude --effort`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Effort {
    /// `low`.
    Low,
    /// `medium`.
    Medium,
    /// `high`.
    High,
    /// `xhigh`.
    Xhigh,
    /// `max`.
    Max,
}

impl Effort {
    /// The word used in the mission file and on the `claude` command line.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Xhigh => "xhigh",
            Self::Max => "max",
        }
    }
}

/// How far the package step may go.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SyncMode {
    /// No framework sync.
    Off,
    /// `sync-preview` only (the default).
    Preview,
    /// `sync-apply` to a local branch.
    ApplyLocal,
}

/// `[game]`: what the run works on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Game {
    /// The game's main executable.
    pub exe: PathBuf,
    /// A `[[profiles]]` ID in the framework's `sledgehammer.toml`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    /// The framework checkout.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub framework: Option<PathBuf>,
    /// The private Sledgehammer project folder. Runs live under `autopilot/runs/` in it.
    pub project: PathBuf,
    /// The game's install root, when the EXE sits in a subfolder of it. Defaults to the
    /// EXE's folder, walking up past `bin`, `x64`, `Binaries`, `Win64` and the like.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub install: Option<PathBuf>,
    /// The trust ledger that counts this game's clean runs ([`crate::trust`]). Defaults to
    /// `<project>/autopilot/trust.jsonl`; a patch-day project of the same game names the
    /// same file to share the count.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_ledger: Option<PathBuf>,
    /// The project of the previous build. Its approvals carry over by themselves when two
    /// independent roads agree on where each went, unless `carry_on_patch` is `"off"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub carry_from: Option<PathBuf>,
    /// The owner's local road calibration table (`sledgehammer.road-calibration/1`), merged
    /// over the committed one ([`crate::roads`]). Results measured on the owner's own PC
    /// go here and are never committed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub road_calibration: Option<PathBuf>,
}

/// `[goals]`: where goals come from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Goals {
    /// Goal sources, in the order given.
    pub sources: Vec<GoalSource>,
    /// Built-in starter packs (`jackpot`, `core_framework`, `rpg_starter`).
    pub starter_packs: Vec<String>,
    /// Whether to add breadth goals from the index.
    pub breadth: bool,
}

/// `[live]`: consent for live play, and how the session driver
/// ([`crate::live_session`]) launches the game.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Live {
    /// Consent for this game.
    pub consent: Consent,
    /// When `standing` consent may launch the game, `HH:MM-HH:MM` local time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quiet_hours: Option<String>,
    /// The self-test bundle: a folder with `selftest.ps1` and `bin\`. The driver starts
    /// the game through it ([`crate::launch::SelfTestLauncher`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selftest: Option<PathBuf>,
    /// The self-test's game profile: one of [`SELFTEST_GAMES`], or the absolute path of
    /// a `.psd1` profile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub game_profile: Option<String>,
    /// A program that starts the game in place of the self-test
    /// ([`crate::launch::ProgramLauncher`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launcher: Option<PathBuf>,
    /// The run directions the MCP server binds (`--directions`). Left out, the
    /// framework profile's run directions are used when it has them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub directions: Option<PathBuf>,
    /// The game's save folders, backed up before every launch. An entry may start with
    /// one of [`SAVE_DIR_PLACEHOLDERS`] or hold `%VAR%`; those are expanded when the
    /// backup runs. Any other relative entry was resolved against the mission's folder.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub save_dirs: Vec<String>,
    /// Longest live session, in minutes (the self-test's `-RecordMinutes`).
    #[serde(default = "default_session_minutes")]
    pub session_minutes: u32,
    /// How long a consent request waits for the owner's answer, in seconds.
    #[serde(default = "default_ask_wait_seconds")]
    pub ask_wait_seconds: u64,
    /// How long the driver waits for the game's live link after a launch, in seconds.
    #[serde(default = "default_boot_seconds")]
    pub boot_seconds: u64,
    /// Whether preflight stops a run whose directions press other keys than the game's
    /// shipped files give (default yes; turn it off when the player rebound them).
    #[serde(default = "default_check_keys")]
    pub check_keys: bool,
}

const fn default_check_keys() -> bool {
    true
}

impl Live {
    /// Whether this mission may ever launch or attach to the game: consent is not
    /// `never`. The fence decides whether this run may.
    #[must_use]
    pub fn may_launch(&self) -> bool {
        self.consent != Consent::Never
    }
}

/// `[model]`: the backend and its models.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Model {
    /// Which backend leads the run.
    pub backend: Backend,
    /// The lead model.
    pub lead: String,
    /// The lead session's effort (`claude --effort`). Left out, `claude` uses its own
    /// default. Helper calls take no effort setting.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effort: Option<Effort>,
    /// The screen-reader helper model.
    pub screens: String,
    /// The breadth-naming helper model.
    pub breadth: String,
    /// The `claude` program of the `claude-code` backend: a path, or a bare name looked
    /// up on `PATH` (`.exe` and `.cmd` included on Windows). `claude` when left out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claude: Option<String>,
    /// Optional loopback OpenAI-compatible HTTP endpoint (for example
    /// `http://127.0.0.1:11434/v1/chat/completions` for Ollama, LM Studio, or a local
    /// vision relay) used by `read_screen` helper calls regardless of `[model] backend`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub screens_endpoint: Option<String>,
    /// Wall-clock limit of one lead session, in seconds. The session is killed past it
    /// and counts as a crash.
    pub session_seconds: u64,
    /// Most lead sessions one run may start, so a loop cannot run forever.
    pub max_sessions: u32,
}

/// `[settings]`: the owner's settings. The fence does not depend on any of them.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    /// Spending cap per run in US dollars; 0 means no cap. Spend is always reported.
    pub model_usd: f64,
    /// Back up the save folders before live play.
    pub save_backup: bool,
    /// Pause the session when a person touches the controls.
    pub input_pause: bool,
    /// Strip paths and user names before any model call.
    pub redact: bool,
    /// Keep the automatic first pass independent of a locally installed decompiler.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub skip_auto_decompile: bool,
}

/// `[package]`: what the package step may do.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Package {
    /// Framework sync mode.
    pub sync: SyncMode,
    /// Push a branch after the content check.
    pub push_branch: bool,
}

/// A parsed and checked mission, with every path resolved.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mission {
    /// Always [`MISSION_SCHEMA`].
    pub schema: String,
    /// `[game]`.
    pub game: Game,
    /// `[goals]`.
    pub goals: Goals,
    /// `[live]`.
    pub live: Live,
    /// `[model]`.
    pub model: Model,
    /// `[settings]`.
    pub settings: Settings,
    /// `[package]`.
    pub package: Package,
    /// `[policy]`: the owner's tightening of the framework's Autopilot policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<PolicyOverrides>,
}

// The file as written: every section but `[game]` may be left out, and so may any key
// with a default. Defaults follow the design's mission format (Appendix A).

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MissionFile {
    schema: String,
    game: GameFile,
    #[serde(default)]
    goals: GoalsFile,
    #[serde(default)]
    live: LiveFile,
    #[serde(default)]
    model: ModelFile,
    #[serde(default)]
    settings: SettingsFile,
    #[serde(default)]
    package: PackageFile,
    #[serde(default)]
    policy: Option<PolicyOverrides>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GameFile {
    exe: String,
    #[serde(default)]
    profile: Option<String>,
    #[serde(default)]
    framework: Option<String>,
    project: String,
    #[serde(default)]
    install: Option<String>,
    #[serde(default)]
    trust_ledger: Option<String>,
    #[serde(default)]
    carry_from: Option<String>,
    #[serde(default)]
    road_calibration: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct GoalsFile {
    #[serde(default)]
    sources: Option<Vec<GoalSource>>,
    #[serde(default)]
    starter_packs: Option<Vec<String>>,
    #[serde(default)]
    breadth: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LiveFile {
    #[serde(default = "default_consent")]
    consent: Consent,
    #[serde(default)]
    quiet_hours: Option<String>,
    #[serde(default)]
    selftest: Option<String>,
    #[serde(default)]
    game_profile: Option<String>,
    #[serde(default)]
    launcher: Option<String>,
    #[serde(default)]
    directions: Option<String>,
    #[serde(default)]
    save_dirs: Vec<String>,
    #[serde(default = "default_session_minutes")]
    session_minutes: u32,
    #[serde(default = "default_ask_wait_seconds")]
    ask_wait_seconds: u64,
    #[serde(default = "default_boot_seconds")]
    boot_seconds: u64,
    #[serde(default = "default_check_keys")]
    check_keys: bool,
}

impl Default for LiveFile {
    fn default() -> Self {
        Self {
            consent: Consent::Never,
            quiet_hours: None,
            selftest: None,
            game_profile: None,
            launcher: None,
            directions: None,
            save_dirs: Vec::new(),
            session_minutes: default_session_minutes(),
            ask_wait_seconds: default_ask_wait_seconds(),
            boot_seconds: default_boot_seconds(),
            check_keys: default_check_keys(),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ModelFile {
    #[serde(default = "default_backend")]
    backend: Backend,
    #[serde(default = "default_lead")]
    lead: String,
    #[serde(default)]
    effort: Option<Effort>,
    #[serde(default = "default_helper")]
    screens: String,
    #[serde(default = "default_helper")]
    breadth: String,
    #[serde(default)]
    claude: Option<String>,
    #[serde(default)]
    screens_endpoint: Option<String>,
    #[serde(default = "default_session_seconds")]
    session_seconds: u64,
    #[serde(default = "default_max_sessions")]
    max_sessions: u32,
}

impl Default for ModelFile {
    fn default() -> Self {
        Self {
            backend: default_backend(),
            lead: default_lead(),
            effort: None,
            screens: default_helper(),
            breadth: default_helper(),
            claude: None,
            screens_endpoint: None,
            session_seconds: default_session_seconds(),
            max_sessions: default_max_sessions(),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SettingsFile {
    #[serde(default)]
    model_usd: f64,
    #[serde(default = "yes")]
    save_backup: bool,
    #[serde(default)]
    input_pause: bool,
    #[serde(default = "yes")]
    redact: bool,
    #[serde(default)]
    skip_auto_decompile: bool,
}

impl Default for SettingsFile {
    fn default() -> Self {
        Self {
            model_usd: 0.0,
            save_backup: true,
            input_pause: false,
            redact: true,
            skip_auto_decompile: false,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PackageFile {
    #[serde(default = "default_sync")]
    sync: SyncMode,
    #[serde(default)]
    push_branch: bool,
}

impl Default for PackageFile {
    fn default() -> Self {
        Self {
            sync: default_sync(),
            push_branch: false,
        }
    }
}

const fn default_consent() -> Consent {
    Consent::Never
}

/// Twenty minutes: the self-test's own default recording.
const fn default_session_minutes() -> u32 {
    20
}

/// Ten minutes for the owner to answer a consent request.
const fn default_ask_wait_seconds() -> u64 {
    600
}

/// Five minutes from launch to the live link: RDR2's launcher alone takes a minute.
const fn default_boot_seconds() -> u64 {
    300
}

/// No model unless the mission names one: a run without a backend spends nothing.
const fn default_backend() -> Backend {
    Backend::None
}

fn default_lead() -> String {
    "claude-opus-5-5".into()
}

fn default_helper() -> String {
    "claude-haiku-5-5".into()
}

/// Eight hours: long enough for a thorough lead session, short enough that a hung one
/// is noticed.
const fn default_session_seconds() -> u64 {
    8 * 60 * 60
}

/// Lead sessions one run may start: refusals and crashes each cost one.
const fn default_max_sessions() -> u32 {
    40
}

const fn default_sync() -> SyncMode {
    SyncMode::Preview
}

const fn yes() -> bool {
    true
}

impl Mission {
    /// Reads and checks a mission file. Relative paths resolve against its folder.
    ///
    /// # Errors
    /// The file cannot be read, is too large, is not UTF-8 (or starts with a byte-order
    /// mark), or [`Mission::parse`] refuses it.
    pub fn load(path: &Path) -> Result<Self, String> {
        let meta =
            std::fs::metadata(path).map_err(|e| format!("mission {}: {e}", path.display()))?;
        if !meta.is_file() {
            return Err(format!("mission {} is not a file", path.display()));
        }
        if meta.len() > MAX_MISSION_BYTES {
            return Err(format!(
                "mission {} is larger than {} KiB",
                path.display(),
                MAX_MISSION_BYTES / 1024
            ));
        }
        let bytes = std::fs::read(path).map_err(|e| format!("mission {}: {e}", path.display()))?;
        let absolute = if path.is_absolute() {
            path.to_path_buf()
        } else {
            std::env::current_dir()
                .map_err(|e| format!("current folder: {e}"))?
                .join(path)
        };
        let base = absolute
            .parent()
            .map(Path::to_path_buf)
            .ok_or_else(|| format!("mission {} has no folder", path.display()))?;
        Self::parse(&bytes, &base).map_err(|e| format!("mission {}: {e}", path.display()))
    }

    /// Parses and checks mission bytes; relative paths resolve against `base`.
    ///
    /// # Errors
    /// A byte-order mark, invalid TOML, unknown keys or sections, wrong types, unknown
    /// enum words, placeholder or empty paths, a negative or non-finite cap, malformed
    /// quiet hours, `standing` consent without quiet hours, `ask` or `standing` consent
    /// without `[live] selftest` or `launcher` (or with both), `save_backup` without
    /// `[live] save_dirs`, a `[live]` number out of range, framework goal sources or a
    /// profile without a framework, unknown starter packs, or a `[policy]` value out of
    /// range. Whether `[policy]` loosens the framework's policy is checked when a run
    /// starts ([`crate::policy::run_policy`]).
    pub fn parse(bytes: &[u8], base: &Path) -> Result<Self, String> {
        if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
            return Err("starts with a UTF-8 byte-order mark; save it as UTF-8 without one".into());
        }
        let text = std::str::from_utf8(bytes).map_err(|_| "is not valid UTF-8".to_owned())?;
        let file: MissionFile =
            toml::from_str(text).map_err(|e| e.to_string().trim().to_owned())?;
        if file.schema != MISSION_SCHEMA {
            return Err(format!(
                "schema must be {MISSION_SCHEMA:?}, found {:?}",
                file.schema
            ));
        }
        let base = if base.is_absolute() {
            base.to_path_buf()
        } else {
            std::env::current_dir()
                .map_err(|e| format!("current folder: {e}"))?
                .join(base)
        };
        let resolve = |key: &str, raw: &str| -> Result<PathBuf, String> {
            let raw = raw.trim();
            if raw.is_empty() {
                return Err(format!("[game] {key} is empty"));
            }
            if raw.contains('<') || raw.contains('>') {
                return Err(format!(
                    "[game] {key} = {raw:?} still holds a placeholder: replace it with the real path"
                ));
            }
            Ok(normalize(&base.join(raw)))
        };
        let exe = resolve("exe", &file.game.exe)?;
        let project = resolve("project", &file.game.project)?;
        let framework = file
            .game
            .framework
            .as_deref()
            .map(|f| resolve("framework", f))
            .transpose()?;
        let install = file
            .game
            .install
            .as_deref()
            .map(|f| resolve("install", f))
            .transpose()?;
        let trust_ledger = file
            .game
            .trust_ledger
            .as_deref()
            .map(|f| resolve("trust_ledger", f))
            .transpose()?;
        let carry_from = file
            .game
            .carry_from
            .as_deref()
            .map(|f| resolve("carry_from", f))
            .transpose()?;
        let road_calibration = file
            .game
            .road_calibration
            .as_deref()
            .map(|f| resolve("road_calibration", f))
            .transpose()?;
        if let Some(profile) = &file.game.profile {
            if !slug_ok(profile) {
                return Err(format!(
                    "[game] profile {profile:?} must be 1 to 64 of a-z 0-9 - _, starting with a letter or digit"
                ));
            }
            if framework.is_none() {
                return Err("[game] profile needs [game] framework".into());
            }
        }

        let sources = match file.goals.sources {
            Some(list) => list,
            None if framework.is_some() => vec![
                GoalSource::FrameworkWish,
                GoalSource::FrameworkTableKey,
                GoalSource::FrameworkScreenValue,
                GoalSource::StarterPack,
                GoalSource::EnginePack,
            ],
            None => vec![GoalSource::StarterPack, GoalSource::EnginePack],
        };
        if sources.is_empty() {
            return Err("[goals] sources is empty: the run would have nothing to work on".into());
        }
        for (i, s) in sources.iter().enumerate() {
            if sources[..i].contains(s) {
                return Err(format!("[goals] sources lists {s:?} twice"));
            }
            if s.needs_framework() && framework.is_none() {
                return Err(format!(
                    "[goals] source {:?} needs [game] framework",
                    serde_json::to_value(s).unwrap_or_default()
                ));
            }
        }
        let starter_packs = file
            .goals
            .starter_packs
            .unwrap_or_else(|| vec![StarterPackId::CoreFramework.as_str().to_owned()]);
        for (i, p) in starter_packs.iter().enumerate() {
            let canonical = StarterPackId::parse_id(p).is_some_and(|id| id.as_str() == p);
            if !canonical {
                return Err(format!(
                    "[goals] starter pack {p:?} is unknown (jackpot, core_framework, rpg_starter)"
                ));
            }
            if starter_packs[..i].contains(p) {
                return Err(format!("[goals] starter pack {p:?} is listed twice"));
            }
        }

        let live = live_section(file.live, &base, file.settings.save_backup)?;

        for (key, value) in [
            ("lead", &file.model.lead),
            ("screens", &file.model.screens),
            ("breadth", &file.model.breadth),
        ] {
            if value.is_empty()
                || value.len() > 100
                || value.chars().any(|c| c.is_whitespace() || c.is_control())
            {
                return Err(format!(
                    "[model] {key} = {value:?} must be a model ID of 1 to 100 characters without spaces"
                ));
            }
        }

        if let Some(claude) = &file.model.claude {
            if claude.trim().is_empty() || claude.chars().any(char::is_control) {
                return Err("[model] claude must be a program name or path".into());
            }
        }
        if !(1..=MAX_SESSION_SECONDS).contains(&file.model.session_seconds) {
            return Err(format!(
                "[model] session_seconds must be 1 to {MAX_SESSION_SECONDS}, found {}",
                file.model.session_seconds
            ));
        }
        if !(1..=MAX_SESSIONS).contains(&file.model.max_sessions) {
            return Err(format!(
                "[model] max_sessions must be 1 to {MAX_SESSIONS}, found {}",
                file.model.max_sessions
            ));
        }

        let cap = file.settings.model_usd;
        if !cap.is_finite() || cap < 0.0 {
            return Err(format!(
                "[settings] model_usd must be 0 (no cap) or a positive number, found {cap}"
            ));
        }
        let screens_endpoint = match file.model.screens_endpoint {
            Some(raw) => {
                let ep = crate::vision_http::parse_loopback_http_url(&raw)
                    .map_err(|e| format!("[model] {e}"))?;
                Some(ep.url)
            }
            None => None,
        };
        if let Some(policy) = &file.policy {
            policy.check().map_err(|e| format!("[policy] {e}"))?;
        }

        Ok(Self {
            schema: file.schema,
            game: Game {
                exe,
                profile: file.game.profile,
                framework,
                project,
                install,
                trust_ledger,
                carry_from,
                road_calibration,
            },
            goals: Goals {
                sources,
                starter_packs,
                breadth: file.goals.breadth,
            },
            live,
            model: Model {
                backend: file.model.backend,
                lead: file.model.lead,
                effort: file.model.effort,
                screens: file.model.screens,
                breadth: file.model.breadth,
                claude: file.model.claude.map(|c| c.trim().to_owned()),
                screens_endpoint,
                session_seconds: file.model.session_seconds,
                max_sessions: file.model.max_sessions,
            },
            settings: Settings {
                model_usd: cap,
                save_backup: file.settings.save_backup,
                input_pause: file.settings.input_pause,
                redact: file.settings.redact,
                skip_auto_decompile: file.settings.skip_auto_decompile,
            },
            package: Package {
                sync: file.package.sync,
                push_branch: file.package.push_branch,
            },
            policy: file.policy,
        })
    }

    /// The mission as TOML with every path absolute and every default written out: the
    /// copy a run keeps as `mission.toml`, which parses back to the same mission.
    ///
    /// # Errors
    /// A path is not valid UTF-8.
    pub fn to_toml(&self) -> Result<String, String> {
        for p in [&self.game.exe, &self.game.project]
            .into_iter()
            .chain(self.game.framework.iter())
            .chain(self.game.install.iter())
            .chain(self.game.trust_ledger.iter())
            .chain(self.game.carry_from.iter())
            .chain(self.game.road_calibration.iter())
            .chain(self.live.selftest.iter())
            .chain(self.live.launcher.iter())
            .chain(self.live.directions.iter())
        {
            if p.to_str().is_none() {
                return Err(format!("path {} is not valid UTF-8", p.display()));
            }
        }
        toml::to_string(self).map_err(|e| format!("mission: {e}"))
    }

    /// The game's install root: `[game] install`, or the EXE's folder walked up past
    /// `bin`, `x64`, `Binaries`, `Win64` and the like.
    #[must_use]
    pub fn install_root(&self) -> PathBuf {
        if let Some(root) = &self.game.install {
            return root.clone();
        }
        let mut dir = self
            .game
            .exe
            .parent()
            .map_or_else(PathBuf::new, Path::to_path_buf);
        loop {
            let name = dir
                .file_name()
                .and_then(|n| n.to_str())
                .map(str::to_ascii_lowercase);
            match (name, dir.parent()) {
                (Some(n), Some(parent))
                    if EXE_SUBFOLDERS.contains(&n.as_str()) && parent.file_name().is_some() =>
                {
                    dir = parent.to_path_buf();
                }
                _ => return dir,
            }
        }
    }

    /// The EXE's file name.
    #[must_use]
    pub fn exe_name(&self) -> String {
        self.game
            .exe
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_owned()
    }
}

/// A commented mission template, as `sledgehammer-autopilot init` writes it. Values
/// that are not given stay as placeholders, which [`Mission::parse`] refuses until
/// they are replaced.
#[must_use]
pub fn template(
    exe: Option<&str>,
    project: Option<&str>,
    framework: Option<&str>,
    profile: Option<&str>,
) -> String {
    let quote = |s: &str| toml_string(s);
    let exe = exe.map_or_else(|| quote("<game folder>/Game.exe"), quote);
    let project = project.map_or_else(|| quote("<project folder>"), quote);
    let framework_line = framework.map_or_else(
        || "# framework = \"<framework repo>\"       # the framework checkout, for its wishes and ID table".to_owned(),
        |f| format!("framework = {}         # the framework checkout, for its wishes and ID table", quote(f)),
    );
    let profile_line = profile.map_or_else(
        || "# profile = \"<profile id>\"            # a [[profiles]] id in the framework's sledgehammer.toml".to_owned(),
        |p| format!("profile = {}            # a [[profiles]] id in the framework's sledgehammer.toml", quote(p)),
    );
    let sources = if framework.is_some() {
        "[\"framework_wish\", \"framework_table_key\", \"framework_screen_value\", \"starter_pack\", \"engine_pack\"]"
    } else {
        "[\"starter_pack\", \"engine_pack\"]"
    };
    format!(
        "# Autopilot mission. Local to this PC: never commit it.\n\
# Relative paths are read from this file's folder. Unknown keys are errors.\n\
schema = \"{MISSION_SCHEMA}\"\n\
\n\
[game]\n\
exe = {exe}\n\
{profile_line}\n\
{framework_line}\n\
project = {project}            # the private Sledgehammer project; runs go to autopilot/runs/ in it\n\
# install = \"<game folder>\"          # the install root, when the EXE sits in a subfolder\n\
# trust_ledger = \"<shared file>\"     # clean runs of this game; default <project>/autopilot/trust.jsonl\n\
# carry_from = \"<old project>\"      # the project of the previous build; its approvals carry over\n\
# road_calibration = \"<local table>\"  # your own road error rates, merged over the committed ones\n\
\n\
[goals]\n\
sources = {sources}\n\
starter_packs = [\"core_framework\"]  # jackpot | core_framework | rpg_starter\n\
breadth = false\n\
\n\
[live]\n\
consent = \"never\"                 # never | ask | standing; the fence decides what it allows\n\
# quiet_hours = \"01:00-07:00\"      # needed for standing consent\n\
# How the session driver starts the game (ask and standing need one of the two):\n\
# selftest = \"<self-test folder>\"  # the folder with selftest.ps1 and bin\\\n\
# game_profile = \"rdr2\"            # cyberpunk | rdr2 | dummy, or the path of your .psd1 profile\n\
# launcher = \"<program>\"           # instead of selftest; called with --exe --kind --minutes --out\n\
# directions = \"<directions.json>\" # run directions for the MCP server; default: the framework profile's\n\
# The game's save folders, backed up before every launch (needed while save_backup = true).\n\
# {{Documents}}, {{LocalAppData}}, {{SavedGames}}, {{GameDir}} and %VAR% expand. Guesses, not checked\n\
# here: look in the folder before you rely on it.\n\
# Cyberpunk 2077:        save_dirs = [\"{{SavedGames}}\\\\CD Projekt Red\\\\Cyberpunk 2077\"]\n\
# Red Dead Redemption 2: save_dirs = [\"{{Documents}}\\\\Rockstar Games\\\\Red Dead Redemption 2\\\\Profiles\"]\n\
# session_minutes = 20             # longest live session, 1 to 240\n\
# ask_wait_seconds = 600           # how long a consent request waits for your answer\n\
# boot_seconds = 300               # how long to wait for the game's live link after a launch\n\
# check_keys = true                # stop before launch when the directions' keys are not the game's; false if you rebound them\n\
\n\
[model]\n\
backend = \"claude-code\"          # claude-code | none: `none` runs without a model (api and local are not built yet)\n\
lead = \"claude-opus-5-5\"\n\
# effort = \"low\"                   # low | medium | high | xhigh | max: passed to claude --effort\n\
screens = \"claude-haiku-5-5\"\n\
breadth = \"claude-haiku-5-5\"\n\
# claude = \"claude\"                # the claude program: a path, or a name found on PATH\n\
# session_seconds = 28800          # wall-clock limit of one lead session (a crash when it runs out)\n\
# max_sessions = 40                # lead sessions one run may start\n\
\n\
[settings]\n\
model_usd = 0                      # spending cap per run; 0 = no cap, spend is always reported\n\
save_backup = true                 # back up saves before live play\n\
input_pause = false                # pause when a person touches the controls\n\
# skip_auto_decompile = true       # skip automatic Ghidra work in the first pass\n\
redact = true                      # strip paths and user names before any model call\n\
\n\
[package]\n\
sync = \"preview\"                  # off | preview | apply-local\n\
push_branch = false                # a push runs the content check first\n\
\n\
# [policy]                         # optional: tighten the framework's [profiles.autopilot]\n\
# model_may_approve = [\"breadth\"]  # a mission may only make each key stricter\n\
# contract_after_clean_runs = 5\n"
    )
}

/// A TOML basic string: quotes, backslashes and control characters escaped.
fn toml_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04X}", u32::from(c))),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn slug_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
}

/// `[live]` as written, checked: paths resolved against `base`, placeholders refused,
/// numbers in range, and what consent `ask` or `standing` needs (a way to start the
/// game, and save folders when `save_backup` is on). Fails closed: every message says
/// what to write.
fn live_section(file: LiveFile, base: &Path, save_backup: bool) -> Result<Live, String> {
    if let Some(q) = &file.quiet_hours {
        check_quiet_hours(q)?;
    }
    if file.consent == Consent::Standing && file.quiet_hours.is_none() {
        return Err("[live] consent \"standing\" needs quiet_hours (HH:MM-HH:MM)".into());
    }
    let path = |key: &str, raw: &str| -> Result<PathBuf, String> {
        let raw = raw.trim();
        if raw.is_empty() {
            return Err(format!("[live] {key} is empty"));
        }
        if raw.contains('<') || raw.contains('>') {
            return Err(format!(
                "[live] {key} = {raw:?} still holds a placeholder: replace it with the real path"
            ));
        }
        Ok(normalize(&base.join(raw)))
    };
    let selftest = file
        .selftest
        .as_deref()
        .map(|p| path("selftest", p))
        .transpose()?;
    let launcher = file
        .launcher
        .as_deref()
        .map(|p| path("launcher", p))
        .transpose()?;
    let directions = file
        .directions
        .as_deref()
        .map(|p| path("directions", p))
        .transpose()?;
    let game_profile = match file.game_profile.as_deref().map(str::trim) {
        None => None,
        Some(id) if SELFTEST_GAMES.contains(&id) => Some(id.to_owned()),
        Some(p) if p.to_ascii_lowercase().ends_with(".psd1") => {
            let resolved = path("game_profile", p)?;
            Some(
                resolved
                    .to_str()
                    .ok_or_else(|| "[live] game_profile is not valid UTF-8".to_owned())?
                    .to_owned(),
            )
        }
        Some(other) => {
            return Err(format!(
                "[live] game_profile {other:?} must be {} or the path of a .psd1 profile",
                SELFTEST_GAMES.join(", ")
            ))
        }
    };
    if selftest.is_some() && launcher.is_some() {
        return Err(
            "[live] give selftest or launcher, not both: the driver starts the game one way".into(),
        );
    }
    if selftest.is_some() && game_profile.is_none() {
        return Err(format!(
            "[live] selftest needs game_profile: {}, or the path of your .psd1 profile",
            SELFTEST_GAMES.join(", ")
        ));
    }
    if file.save_dirs.len() > MAX_SAVE_DIRS {
        return Err(format!(
            "[live] save_dirs lists more than {MAX_SAVE_DIRS} folders"
        ));
    }
    let mut save_dirs = Vec::with_capacity(file.save_dirs.len());
    for raw in &file.save_dirs {
        let dir = save_dir_entry(raw, base)?;
        if save_dirs.contains(&dir) {
            return Err(format!("[live] save_dirs lists {raw:?} twice"));
        }
        save_dirs.push(dir);
    }
    if !(1..=MAX_SESSION_MINUTES).contains(&file.session_minutes) {
        return Err(format!(
            "[live] session_minutes must be 1 to {MAX_SESSION_MINUTES}, found {}",
            file.session_minutes
        ));
    }
    if !(1..=MAX_ASK_WAIT_SECONDS).contains(&file.ask_wait_seconds) {
        return Err(format!(
            "[live] ask_wait_seconds must be 1 to {MAX_ASK_WAIT_SECONDS}, found {}",
            file.ask_wait_seconds
        ));
    }
    if !(1..=MAX_BOOT_SECONDS).contains(&file.boot_seconds) {
        return Err(format!(
            "[live] boot_seconds must be 1 to {MAX_BOOT_SECONDS}, found {}",
            file.boot_seconds
        ));
    }
    if file.consent != Consent::Never {
        let word = file.consent.as_str();
        if selftest.is_none() && launcher.is_none() {
            return Err(format!(
                "[live] consent \"{word}\" needs a way to start the game: selftest = \"<self-test folder>\" with game_profile, or launcher = \"<program>\""
            ));
        }
        if save_backup && save_dirs.is_empty() {
            return Err(format!(
                "[live] consent \"{word}\" with [settings] save_backup = true needs save_dirs, the game's save folders, for example save_dirs = [\"{{Documents}}\\\\My Games\\\\<game>\\\\Saves\"]; or set save_backup = false"
            ));
        }
    }
    Ok(Live {
        consent: file.consent,
        quiet_hours: file.quiet_hours,
        selftest,
        game_profile,
        launcher,
        directions,
        save_dirs,
        session_minutes: file.session_minutes,
        ask_wait_seconds: file.ask_wait_seconds,
        boot_seconds: file.boot_seconds,
        check_keys: file.check_keys,
    })
}

/// Whether `s` is an absolute path on Windows or here: `C:\`, `\\server`, or rooted.
#[must_use]
pub fn looks_absolute(s: &str) -> bool {
    let b = s.as_bytes();
    (b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && matches!(b[2], b'\\' | b'/'))
        || s.starts_with("\\\\")
        || Path::new(s).is_absolute()
}

/// Windows places literal braced GUIDs in some absolute folder paths. A relative
/// entry becomes absolute when saved with a run, so both readers have to agree.
pub(crate) fn literal_folder_guid<'a>(entry: &str, tail: &'a str) -> Option<&'a str> {
    if !looks_absolute(entry) {
        return None;
    }
    let token = tail.get(..38)?;
    let body = token.strip_prefix('{')?.strip_suffix('}')?;
    body.bytes()
        .enumerate()
        .all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
        .then_some(token)
}

/// One `[live] save_dirs` entry, checked: no placeholder in angle brackets and no `TODO`,
/// only the known `{...}` placeholders, and a plain relative path resolved against
/// `base`. An entry that starts with a placeholder, holds `%VAR%` or is absolute stays as
/// given; [`crate::saves`] expands it when the backup runs.
fn save_dir_entry(raw: &str, base: &Path) -> Result<String, String> {
    let entry = raw.trim();
    if entry.is_empty() {
        return Err("[live] save_dirs holds an empty entry".into());
    }
    if entry.contains('<') || entry.contains('>') || entry.to_ascii_uppercase().starts_with("TODO")
    {
        return Err(format!(
            "[live] save_dirs entry {entry:?} still holds a placeholder: replace it with the game's save folder"
        ));
    }
    if entry.chars().any(char::is_control) {
        return Err(format!(
            "[live] save_dirs entry {entry:?} holds a control character"
        ));
    }
    let mut rest = entry;
    while let Some(open) = rest.find(['{', '}']) {
        let tail = &rest[open..];
        if let Some(guid) = literal_folder_guid(entry, tail) {
            rest = &tail[guid.len()..];
            continue;
        }
        match SAVE_DIR_PLACEHOLDERS.iter().find(|p| tail.starts_with(**p)) {
            Some(p) => rest = &tail[p.len()..],
            None => {
                return Err(format!(
                    "[live] save_dirs entry {entry:?}: the only placeholders are {}",
                    SAVE_DIR_PLACEHOLDERS.join(", ")
                ))
            }
        }
    }
    if entry.starts_with('{') || entry.contains('%') || looks_absolute(entry) {
        return Ok(entry.to_owned());
    }
    if entry.contains('{') {
        return Err(format!(
            "[live] save_dirs entry {entry:?}: a placeholder must start the entry"
        ));
    }
    normalize(&base.join(entry))
        .to_str()
        .map(str::to_owned)
        .ok_or_else(|| format!("[live] save_dirs entry {entry:?} is not valid UTF-8"))
}

/// Checks `HH:MM-HH:MM` (24-hour clock, the two ends different).
fn check_quiet_hours(q: &str) -> Result<(), String> {
    let bad = || format!("[live] quiet_hours {q:?} must look like 01:00-07:00");
    let (from, to) = q.split_once('-').ok_or_else(bad)?;
    let minutes = |t: &str| -> Option<u32> {
        let (h, m) = t.split_once(':')?;
        if h.len() != 2 || m.len() != 2 {
            return None;
        }
        let (h, m): (u32, u32) = (h.parse().ok()?, m.parse().ok()?);
        (h < 24 && m < 60).then_some(h * 60 + m)
    };
    match (minutes(from), minutes(to)) {
        (Some(a), Some(b)) if a != b => Ok(()),
        _ => Err(bad()),
    }
}

/// Resolves `.` and `..` without touching the file system.
#[must_use]
pub fn normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in path.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                let popped = match out.components().next_back() {
                    Some(Component::Normal(_)) => out.pop(),
                    _ => false,
                };
                if !popped && !out.has_root() {
                    out.push("..");
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> PathBuf {
        std::env::temp_dir().join("mission-base")
    }

    const MINIMAL: &str = r#"
schema = "sledgehammer.autopilot-mission/1"
[game]
exe = "game/Game.exe"
project = "project"
"#;

    #[test]
    fn defaults_follow_the_design() {
        let m = Mission::parse(MINIMAL.as_bytes(), &base()).unwrap();
        assert_eq!(m.live.consent, Consent::Never);
        assert_eq!(m.model.backend, Backend::None);
        assert!(m.settings.model_usd.abs() < f64::EPSILON);
        assert!(m.settings.save_backup);
        assert!(!m.settings.input_pause);
        assert!(m.settings.redact);
        assert!(!m.package.push_branch);
        assert_eq!(m.package.sync, SyncMode::Preview);
        assert_eq!(
            m.goals.sources,
            vec![GoalSource::StarterPack, GoalSource::EnginePack]
        );
        assert_eq!(m.goals.starter_packs, vec!["core_framework".to_owned()]);
        assert_eq!(m.game.exe, base().join("game").join("Game.exe"));
        assert_eq!(m.game.project, base().join("project"));
    }

    #[test]
    fn a_policy_table_parses_strictly_and_round_trips() {
        use sledgehammer_discover::policy::{ApprovalTier, ConsentCeiling};
        let text = format!(
            "{MINIMAL}trust_ledger = \"../shared/trust.jsonl\"\n[policy]\nmodel_may_approve = [\"breadth\"]\ncontract_after_clean_runs = 5\nbreadth_wrong_rate_ceiling = 0.005\nconsent_ceiling = \"ask\"\n"
        );
        let m = Mission::parse(text.as_bytes(), &base()).unwrap();
        let p = m.policy.clone().unwrap();
        assert_eq!(p.model_may_approve, Some(vec![ApprovalTier::Breadth]));
        assert_eq!(p.contract_after_clean_runs, Some(5));
        assert_eq!(p.consent_ceiling, Some(ConsentCeiling::Ask));
        assert_eq!(p.carry_on_patch, None);
        assert_eq!(
            m.game.trust_ledger,
            Some(normalize(&base().join("../shared/trust.jsonl")))
        );
        // The run's copy keeps the table.
        let copy = Mission::parse(m.to_toml().unwrap().as_bytes(), &base()).unwrap();
        assert_eq!(copy, m);
        // Without the table there is none.
        assert_eq!(
            Mission::parse(MINIMAL.as_bytes(), &base()).unwrap().policy,
            None
        );

        for (extra, why) in [
            ("[policy]\nmodel_may_approve_all = true\n", "unknown field"),
            (
                "[policy]\nmodel_may_approve = [\"everything\"]\n",
                "unknown variant",
            ),
            (
                "[policy]\ncontract_after_clean_runs = -2\n",
                "invalid value",
            ),
            (
                "[policy]\nbreadth_wrong_rate_ceiling = 2.0\n",
                "breadth_wrong_rate_ceiling",
            ),
            (
                "[policy]\nschema = \"sledgehammer.autopilot-policy/9\"\n",
                "schema",
            ),
            (
                "[policy]\nmodel_may_approve = [\"breadth\", \"breadth\"]\n",
                "twice",
            ),
        ] {
            let err = Mission::parse(format!("{MINIMAL}{extra}").as_bytes(), &base()).unwrap_err();
            assert!(err.contains(why), "{extra}: {err}");
        }
    }

    #[test]
    fn normalize_drops_dots() {
        let p = normalize(Path::new("/a/b/../c/./d"));
        assert_eq!(p, PathBuf::from("/a/c/d"));
        assert_eq!(normalize(Path::new("a/../../b")), PathBuf::from("../b"));
    }

    #[test]
    fn quiet_hours_shape() {
        assert!(check_quiet_hours("01:00-07:00").is_ok());
        assert!(check_quiet_hours("23:30-00:15").is_ok());
        for bad in [
            "1:00-07:00",
            "01:00",
            "25:00-01:00",
            "01:00-01:00",
            "01:60-02:00",
        ] {
            assert!(check_quiet_hours(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn install_root_walks_up_past_exe_subfolders() {
        let mut m = Mission::parse(MINIMAL.as_bytes(), &base()).unwrap();
        m.game.exe = PathBuf::from("/games/Some Game/bin/x64/Game.exe");
        assert_eq!(m.install_root(), PathBuf::from("/games/Some Game"));
        m.game.exe = PathBuf::from("/games/Other/Proj/Binaries/Win64/Proj.exe");
        assert_eq!(m.install_root(), PathBuf::from("/games/Other/Proj"));
        m.game.exe = PathBuf::from("/games/Plain/Plain.exe");
        assert_eq!(m.install_root(), PathBuf::from("/games/Plain"));
        m.game.install = Some(PathBuf::from("/games/Root"));
        assert_eq!(m.install_root(), PathBuf::from("/games/Root"));
    }
}
