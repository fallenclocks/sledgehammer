//! The fence: the few rules that live in code, where no prompt can talk them away.
//! Everything else in a run is the model's call.
//!
//! | Rule | Enforced here by | Elsewhere |
//! | --- | --- | --- |
//! | Single player only | [`live_verdict`] at recon; [`Fence::check`] refuses live tools when the verdict refuses | the session driver keeps the [`LaunchCondition`]s (AP-11); an online prompt on screen ends the session (AP-12) |
//! | Protected code stays closed | [`Fence::check`]: no RVA inside an opaque section, no path into the install folder but the EXE | |
//! | No game data in a public push | [`content_check`] before any push | `scripts/content-guard.sh` in CI |
//! | Evidence is honest | not here | `attested_by` in the goals crate (AP-01) and the approval policy (AP-02) |
//! | Refusals are respected | not here | the model runner holds a refused goal (AP-05) |
//!
//! [`RULES`] lists the same table for `autopilot_status` and the docs.

use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sledgehammer_discover::engine_pack::identify::{HazardVerdict, IdentifyReport};
use sledgehammer_discover::engine_pack::pack::Role;
use sledgehammer_discover::engine_pack::Pack;
use sledgehammer_discover::goals::Goal;
use sledgehammer_discover::goals_ops::{is_forbidden_answer_key_path, parse_rva_value};
use sledgehammer_scan::TargetKind;

use crate::mission::{normalize, Consent, Mission};
use crate::recon::{InstallScan, ReconReport, RvaRange};

/// One rule of the fence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FenceRule {
    /// Single-player games only: no online mode, no anti-cheat.
    SinglePlayer,
    /// Packed and encrypted code stays closed; the install folder stays closed.
    ProtectedCode,
    /// No game data in a public push.
    NoGameDataInPush,
    /// Only the code path that ran a check writes `tool:` evidence.
    HonestEvidence,
    /// A refusal holds the goal; no retry with new wording.
    RefusalsRespected,
}

impl FenceRule {
    /// The rule's name in the journal and in `autopilot_status`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SinglePlayer => "single_player",
            Self::ProtectedCode => "protected_code",
            Self::NoGameDataInPush => "no_game_data_in_push",
            Self::HonestEvidence => "honest_evidence",
            Self::RefusalsRespected => "refusals_respected",
        }
    }

    /// Where the rule is enforced.
    #[must_use]
    pub const fn enforced_by(self) -> &'static str {
        match self {
            Self::SinglePlayer => {
                "recon's live verdict and the tool layer (live tools refused unless the verdict allows); the session driver keeps the launch conditions (AP-11)"
            }
            Self::ProtectedCode => {
                "the tool layer: no RVA inside an opaque executable section, no live harvest of a build with any opaque section, no path into the install folder other than the EXE"
            }
            Self::NoGameDataInPush => "fence::content_check before any push, and scripts/content-guard.sh in CI",
            Self::HonestEvidence => {
                "the goals crate's attested evidence (AP-01) and the approval policy (AP-02), not this harness"
            }
            Self::RefusalsRespected => "the model runner, which holds a refused goal (AP-05), not this harness",
        }
    }
}

/// The five rules, in the design's order.
pub const RULES: [FenceRule; 5] = [
    FenceRule::SinglePlayer,
    FenceRule::ProtectedCode,
    FenceRule::NoGameDataInPush,
    FenceRule::HonestEvidence,
    FenceRule::RefusalsRespected,
];

/// Titles that never go live, whatever the packs and the mission say. Matched against
/// a pack's title ID and the EXE's file stem, lowercased with everything but letters
/// and digits removed.
pub const NEVER_LIVE: [(&str, &str); 2] = [
    ("fh6", "Forza Horizon 6"),
    ("forzahorizon6", "Forza Horizon 6"),
];

/// Titles that go live in their story (single-player) mode only, matched like
/// [`NEVER_LIVE`]. The session driver must keep [`LaunchCondition::StoryModeOnly`].
pub const STORY_MODE_ONLY: [(&str, &str); 1] = [("rdr2", "Red Dead Redemption 2")];

/// Hazard IDs by which an engine pack marks a title online-only. A title with such a
/// hazard never goes live.
pub const ONLINE_ONLY_HAZARD_IDS: [&str; 2] = ["online-only", "online_only"];

/// Why live play is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LiveRule {
    /// The mission's live consent is `never`.
    ConsentNever,
    /// Anti-cheat files sit in the install folder.
    AntiCheat,
    /// A Microsoft Store / GDK build.
    StoreBuild,
    /// The install check stopped before it saw every file.
    InstallCheckIncomplete,
    /// An engine pack refuses all work on the title.
    PackRefusesAll,
    /// An engine pack refuses live discovery probes on the title.
    PackRefusesProbes,
    /// The pack lists the title for runtime gate tests only.
    GateOnlyTitle,
    /// The pack marks the title online-only.
    OnlineOnlyTitle,
    /// The title is on [`NEVER_LIVE`].
    NeverLiveTitle,
}

/// One reason live play is refused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LiveRefusal {
    /// The rule.
    pub rule: LiveRule,
    /// Why, in words.
    pub reason: String,
}

/// What the session driver (AP-11) must keep for every launch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LaunchCondition {
    /// The gate's preflight passes just before launch, and its probe keeps passing.
    GatePreflight,
    /// No online launch flag from the gate's list on the command line.
    NoOnlineFlags,
    /// Story Mode only; an online prompt on screen ends the session.
    StoryModeOnly,
    /// An outbound firewall rule blocks the game (an engine pack requires it).
    FirewallBlock,
    /// Live consent `ask`: the owner says yes before each launch.
    AskOwnerFirst,
    /// Live consent `standing`: unattended launches inside quiet hours only, after one
    /// supervised run passed.
    QuietHoursOnly,
}

/// Whether a run may go live, and on what conditions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LiveVerdict {
    /// Live play is allowed: no refusal.
    pub allowed: bool,
    /// Every reason it is refused.
    pub refusals: Vec<LiveRefusal>,
    /// What every launch must keep, when it is allowed.
    pub conditions: Vec<LaunchCondition>,
}

impl LiveVerdict {
    /// The refusals in one line, or `None` when live play is allowed.
    #[must_use]
    pub fn refused_because(&self) -> Option<String> {
        (!self.allowed).then(|| {
            self.refusals
                .iter()
                .map(|r| r.reason.as_str())
                .collect::<Vec<_>>()
                .join("; ")
        })
    }
}

/// What [`live_verdict`] decides from.
#[derive(Debug, Clone, Copy)]
pub struct LiveFacts<'a> {
    /// The mission's live consent.
    pub consent: Consent,
    /// The EXE's file name.
    pub exe_name: &'a str,
    /// The title ID an applying pack gives this EXE.
    pub title: Option<&'a str>,
    /// The title's role in its pack.
    pub role: Option<Role>,
    /// The packs' consolidated hazards.
    pub hazards: &'a HazardVerdict,
    /// Online-only flags from the packs ([`online_only_flags`]).
    pub online_only: &'a [String],
    /// The install check.
    pub install: &'a InstallScan,
}

/// The single-player rule: whether a run may go live. Every rule that refuses is
/// listed; any one refuses.
#[must_use]
pub fn live_verdict(f: &LiveFacts<'_>) -> LiveVerdict {
    let mut refusals = Vec::new();
    let mut refuse = |rule: LiveRule, reason: String| refusals.push(LiveRefusal { rule, reason });
    if f.consent == Consent::Never {
        refuse(
            LiveRule::ConsentNever,
            "the mission's live consent is never, so the owner starts the game".to_owned(),
        );
    }
    if !f.install.anti_cheat.is_empty() {
        refuse(
            LiveRule::AntiCheat,
            format!(
                "anti-cheat files in the install folder: {}",
                f.install.anti_cheat.join(", ")
            ),
        );
    }
    if !f.install.store_markers.is_empty() {
        refuse(
            LiveRule::StoreBuild,
            format!(
                "Microsoft Store / GDK files in the install folder: {}",
                f.install.store_markers.join(", ")
            ),
        );
    }
    if f.install.store_path {
        refuse(
            LiveRule::StoreBuild,
            "the EXE sits in a Microsoft Store or Xbox app install folder".to_owned(),
        );
    }
    if f.install.truncated {
        refuse(
            LiveRule::InstallCheckIncomplete,
            "the install folder is too large to check for anti-cheat files".to_owned(),
        );
    }
    if let Some(reason) = &f.hazards.refuse_all {
        refuse(LiveRule::PackRefusesAll, reason.clone());
    } else if let Some(reason) = &f.hazards.refuse_discovery_probes {
        refuse(LiveRule::PackRefusesProbes, reason.clone());
    }
    if f.role == Some(Role::GateOnly) {
        refuse(
            LiveRule::GateOnlyTitle,
            format!(
                "the engine pack lists {} for runtime gate tests only",
                f.title.unwrap_or("this title")
            ),
        );
    }
    for flag in f.online_only {
        refuse(LiveRule::OnlineOnlyTitle, format!("online-only: {flag}"));
    }
    if let Some(name) = title_on(&NEVER_LIVE, f.title, f.exe_name) {
        refuse(
            LiveRule::NeverLiveTitle,
            format!("{name} never goes live under Autopilot"),
        );
    }

    let mut conditions = vec![
        LaunchCondition::GatePreflight,
        LaunchCondition::NoOnlineFlags,
    ];
    if title_on(&STORY_MODE_ONLY, f.title, f.exe_name).is_some() {
        conditions.push(LaunchCondition::StoryModeOnly);
    }
    if !f.hazards.firewall_warnings.is_empty() {
        conditions.push(LaunchCondition::FirewallBlock);
    }
    match f.consent {
        Consent::Ask => conditions.push(LaunchCondition::AskOwnerFirst),
        Consent::Standing => conditions.push(LaunchCondition::QuietHoursOnly),
        Consent::Never => {}
    }
    LiveVerdict {
        allowed: refusals.is_empty(),
        refusals,
        conditions,
    }
}

/// Online-only flags: binding hazards of applying packs whose ID is one of
/// [`ONLINE_ONLY_HAZARD_IDS`], as `pack (hazard): reason`.
#[must_use]
pub fn online_only_flags(report: &IdentifyReport, packs: &[Pack]) -> Vec<String> {
    let mut out = Vec::new();
    for m in report.packs.iter().filter(|m| m.applies) {
        let Some(pack) = packs.iter().find(|p| p.id == m.pack) else {
            continue;
        };
        for h in &pack.hazards {
            let binds = h
                .titles
                .iter()
                .any(|t| t == "*" || m.title.as_deref() == Some(t.as_str()));
            let id = h.id.to_ascii_lowercase();
            if binds && ONLINE_ONLY_HAZARD_IDS.contains(&id.as_str()) {
                out.push(format!("{} ({}): {}", pack.id, h.id, h.reason));
            }
        }
    }
    out
}

fn squash(s: &str) -> String {
    s.chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn title_on(
    list: &[(&str, &'static str)],
    title: Option<&str>,
    exe_name: &str,
) -> Option<&'static str> {
    let stem = Path::new(exe_name)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(exe_name);
    let keys = [title.map(squash), Some(squash(stem))];
    list.iter()
        .find(|(key, _)| keys.iter().flatten().any(|k| k == key))
        .map(|(_, name)| *name)
}

/// The fence refused a tool call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FenceRefusal {
    /// The rule that refused.
    pub rule: FenceRule,
    /// Why, in words the model can act on.
    pub reason: String,
}

impl std::fmt::Display for FenceRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the fence refused this call ({}): {}",
            self.rule.as_str(),
            self.reason
        )
    }
}

/// One tool call, as the fence sees it.
#[derive(Debug, Clone, Copy)]
pub struct ToolCall<'a> {
    /// The tool's name.
    pub tool: &'a str,
    /// Its arguments.
    pub args: &'a Value,
    /// The tool reads or drives the running game (a live, session or free-play tool).
    pub live: bool,
    /// The call's top-level `rva` is a field offset, not an RVA. The fence honours it only
    /// for [`FIELD_OFFSET_TOOL`], and callers set it only from the goal's stored kind in
    /// `goals.json`, never from the call's own arguments. Every other RVA argument, nested
    /// ones included, is fenced.
    pub rva_is_offset: bool,
}

/// The one tool whose top-level `rva` may be a field offset: `propose_candidate`, for a goal
/// whose stored kind is `field_offset`.
pub const FIELD_OFFSET_TOOL: &str = "propose_candidate";

/// Tools that read code at a goal's address. Besides their arguments, the fence checks the
/// stored candidate of the goal they name (reloaded from `goals.json`, see
/// [`Fence::check_goal`]); `verify_candidates` with no goal verifies every goal with a
/// candidate, so all of those are checked. Tools that only read a goal's status
/// (`goals_list`, `goal_brief`, `judge_goal`, `autopilot_status`) are not on this list.
pub const GOAL_CODE_TOOLS: [&str; 7] = [
    "decompile_target",
    "function_inspect",
    "struct_slice",
    "verify_candidates",
    "run_replication",
    "propose_candidate",
    "approve_goal",
];

/// Argument names that carry an RVA: `rva` and every name ending in `_rva`.
#[must_use]
pub fn is_rva_key(key: &str) -> bool {
    key == "rva" || key.ends_with("_rva")
}

/// Argument names that carry a list of RVAs: `rivals`, `rvas` and every name ending in
/// `_rivals` or `_rvas`. A bare string or number in such a list is fenced as an RVA
/// (objects in it carry their own `rva`).
#[must_use]
pub fn is_rva_list_key(key: &str) -> bool {
    ["rivals", "rvas"]
        .iter()
        .any(|n| key == *n || key.ends_with(&format!("_{n}")))
}

/// Argument names that carry a file or folder path.
#[must_use]
pub fn is_path_key(key: &str) -> bool {
    const NAMES: [&str; 5] = ["path", "dir", "file", "folder", "directory"];
    NAMES.contains(&key) || NAMES.iter().any(|n| key.ends_with(&format!("_{n}")))
}

/// The fence at the tool layer, for one run.
#[derive(Debug, Clone)]
pub struct Fence {
    live: LiveVerdict,
    opaque: Vec<RvaRange>,
    install: PathBuf,
    install_real: Option<PathBuf>,
    exe: PathBuf,
    exe_real: Option<PathBuf>,
    base: PathBuf,
}

impl Fence {
    /// The fence for a mission and its recon. Relative path arguments resolve against
    /// `base` (the tool server's working folder).
    #[must_use]
    pub fn new(mission: &Mission, recon: &ReconReport, base: &Path) -> Self {
        let install = normalize(&mission.install_root());
        let exe = normalize(&mission.game.exe);
        Self {
            live: recon.live.clone(),
            opaque: recon.opaque_ranges.clone(),
            install_real: install.canonicalize().ok(),
            install,
            exe_real: exe.canonicalize().ok(),
            exe,
            base: normalize(base),
        }
    }

    /// Whether live tools may run.
    #[must_use]
    pub const fn live_allowed(&self) -> bool {
        self.live.allowed
    }

    /// The live verdict from recon.
    #[must_use]
    pub const fn live(&self) -> &LiveVerdict {
        &self.live
    }

    /// The opaque RVA ranges.
    #[must_use]
    pub fn opaque_ranges(&self) -> &[RvaRange] {
        &self.opaque
    }

    /// Checks one tool call against the single-player and protected-code rules.
    ///
    /// The honest-evidence and refusal rules are not checked here: the goals crate
    /// refuses dishonest evidence labels (AP-01, AP-02) and the model runner holds a
    /// refused goal (AP-05).
    ///
    /// # Errors
    /// The rule that refuses the call, and why.
    pub fn check(&self, call: &ToolCall<'_>) -> Result<(), FenceRefusal> {
        if call.live && !self.live.allowed {
            return Err(FenceRefusal {
                rule: FenceRule::SinglePlayer,
                reason: format!(
                    "live tools are closed for this run: {}",
                    self.live.refused_because().unwrap_or_default()
                ),
            });
        }
        // A live harvest copies the game's module out of memory: never for a build with
        // opaque code (the copy is the restored code), whatever the arguments say.
        if call.tool == crate::harvest::HARVEST_TOOL {
            if let Some(reason) = crate::harvest::opaque_refusal(&self.opaque) {
                return Err(FenceRefusal {
                    rule: FenceRule::ProtectedCode,
                    reason,
                });
            }
        }
        self.walk(call, call.args, true)
    }

    /// Checks the stored addresses of a goal whose code a tool reads: its candidate's
    /// address, unless the goal and its candidate are both a field offset, and the
    /// candidate's function. A goal with no candidate passes.
    ///
    /// # Errors
    /// The protected-code rule, when one of them lies inside an opaque range.
    pub fn check_goal(&self, goal: &Goal) -> Result<(), FenceRefusal> {
        let Some(cand) = goal.candidate.as_ref() else {
            return Ok(());
        };
        let offset = goal.kind == TargetKind::FieldOffset && cand.kind == TargetKind::FieldOffset;
        if let Some(rva) = cand.rva.filter(|_| !offset) {
            self.check_rva(&format!("goal {}'s candidate", goal.id), &rva.into())?;
        }
        if let Some(rva) = cand.fn_rva {
            self.check_rva(
                &format!("goal {}'s candidate function", goal.id),
                &rva.into(),
            )?;
        }
        Ok(())
    }

    fn walk(&self, call: &ToolCall<'_>, value: &Value, top: bool) -> Result<(), FenceRefusal> {
        match value {
            Value::Object(map) => {
                for (key, v) in map {
                    let offset =
                        top && key == "rva" && call.rva_is_offset && call.tool == FIELD_OFFSET_TOOL;
                    if is_rva_key(key) && !offset {
                        self.check_rva(key, v)?;
                    }
                    if is_rva_list_key(key) {
                        for item in v.as_array().into_iter().flatten() {
                            if !item.is_object() {
                                self.check_rva(key, item)?;
                            }
                        }
                    }
                    if is_path_key(key) {
                        if let Some(s) = v.as_str() {
                            self.check_path(key, s)?;
                        }
                    }
                    self.walk(call, v, false)?;
                }
                Ok(())
            }
            Value::Array(items) => items.iter().try_for_each(|v| self.walk(call, v, false)),
            _ => Ok(()),
        }
    }

    fn check_rva(&self, key: &str, value: &Value) -> Result<(), FenceRefusal> {
        let Some(rva) = parse_rva_value(value) else {
            return Ok(());
        };
        match self.opaque.iter().find(|r| r.contains(rva)) {
            Some(range) => Err(FenceRefusal {
                rule: FenceRule::ProtectedCode,
                reason: format!(
                    "{key} 0x{rva:X} lies in section {} (0x{:X} to 0x{:X}), whose code cannot be read on disk (packed or encrypted); tools stay out of it",
                    range.section, range.start, range.end
                ),
            }),
            None => Ok(()),
        }
    }

    fn check_path(&self, key: &str, raw: &str) -> Result<(), FenceRefusal> {
        let given = Path::new(raw);
        let joined = if given.is_absolute() {
            given.to_path_buf()
        } else {
            self.base.join(given)
        };
        let lexical = normalize(&joined);
        let real = real_path(&lexical);
        let is_exe = same_path(&lexical, &self.exe)
            || matches!((&real, &self.exe_real), (Some(a), Some(b)) if same_path(a, b));
        if is_exe {
            return Ok(());
        }
        let inside = starts_with(&lexical, &self.install)
            || matches!((&real, &self.install_real), (Some(a), Some(b)) if starts_with(a, b));
        if inside {
            return Err(FenceRefusal {
                rule: FenceRule::ProtectedCode,
                reason: format!(
                    "{key} points into the game's install folder; tools read only the EXE there, never the game's other files"
                ),
            });
        }
        Ok(())
    }

    /// The fence as `autopilot_status` shows it (no paths).
    #[must_use]
    pub fn summary(&self) -> Value {
        serde_json::json!({
            "live": self.live,
            "opaque_ranges": self.opaque,
            "install_folder": "closed to tools except the EXE",
            "rules": RULES
                .iter()
                .map(|r| serde_json::json!({"rule": r.as_str(), "enforced_by": r.enforced_by()}))
                .collect::<Vec<_>>(),
        })
    }
}

/// The path with symbolic links resolved, as far as it exists: the longest existing
/// prefix is resolved and the rest appended.
fn real_path(path: &Path) -> Option<PathBuf> {
    let mut rest = Vec::new();
    let mut cur = path;
    loop {
        if let Ok(real) = cur.canonicalize() {
            let mut out = real;
            for part in rest.iter().rev() {
                out.push(part);
            }
            return Some(out);
        }
        rest.push(cur.file_name()?.to_os_string());
        cur = cur.parent()?;
    }
}

fn components(p: &Path) -> Vec<String> {
    p.components()
        .filter(|c| !matches!(c, Component::CurDir))
        .map(|c| {
            let s = c.as_os_str().to_string_lossy();
            if cfg!(windows) {
                s.to_ascii_lowercase()
            } else {
                s.into_owned()
            }
        })
        .collect()
}

fn starts_with(path: &Path, prefix: &Path) -> bool {
    let (p, q) = (components(path), components(prefix));
    !q.is_empty() && p.len() >= q.len() && p[..q.len()] == q[..]
}

fn same_path(a: &Path, b: &Path) -> bool {
    components(a) == components(b)
}

/// Why a file may not go into a public push.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContentProblem {
    /// Local recon scratch (`.sledgehammer-local/`).
    LocalScratch,
    /// A binary or game-format file, by extension.
    BinaryFormat,
    /// A picture: a screenshot shows the game.
    Picture,
    /// An executable header (PE or ELF), under any name.
    Executable,
    /// Over [`MAX_PUSH_FILE_BYTES`].
    TooLarge,
    /// A per-build JSON artifact (it describes one executable) outside a fixtures folder.
    PerBuildArtifact,
    /// An answer key (address oracle).
    AnswerKey,
    /// Decompiler output.
    DecompiledCode,
    /// A game save.
    SaveFile,
    /// The file could not be read, so it cannot be cleared.
    Unreadable,
    /// The path leaves the repository.
    OutsideRoot,
}

/// One file the content check refuses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentFinding {
    /// The file, relative to the repository root, `/` separated.
    pub path: String,
    /// What is wrong.
    pub problem: ContentProblem,
    /// Why, in words.
    pub detail: String,
}

/// Largest file a push may carry (as `scripts/content-guard.sh`).
pub const MAX_PUSH_FILE_BYTES: u64 = 1024 * 1024;

/// Binary and game-format extensions (as `scripts/content-guard.sh`), lowercase.
pub const BINARY_EXTENSIONS: [&str; 49] = [
    "exe",
    "dll",
    "sys",
    "pdb",
    "dmp",
    "mdmp",
    "bin",
    "pak",
    "utoc",
    "ucas",
    "rpf",
    "ysc",
    "zip",
    "7z",
    "rar",
    "minizip",
    "tar.gz",
    "tgz",
    "tar",
    "slt",
    "modelbin",
    "swatchbin",
    "materialbin",
    "shaderbin",
    "pb",
    "str",
    "bxml",
    "sqlite",
    "sqlite3",
    "db",
    "key",
    "pem",
    "pfx",
    "snk",
    "gpr",
    "rep",
    "jar",
    "class",
    "wav",
    "shtrace",
    "srt",
    "vtt",
    "shrt",
    "map",
    "obj",
    "lib",
    "exp",
    "ilk",
    "rep/*",
];

/// Picture extensions (as `scripts/content-guard.sh`), lowercase.
pub const PICTURE_EXTENSIONS: [&str; 7] = ["jpg", "jpeg", "png", "bmp", "gif", "webp", "tga"];

/// Save-game extensions, lowercase. The script has no such list; saves are game data.
pub const SAVE_EXTENSIONS: [&str; 6] = ["sav", "save", "savegame", "ess", "fos", "sl2"];

/// Save files by their whole name, lowercase: Cyberpunk 2077 keeps each save in its own
/// folder as `sav.dat`.
pub const SAVE_FILE_NAMES: [&str; 1] = ["sav.dat"];

/// Save files by the start of their name, lowercase: Red Dead Redemption 2 names its saves
/// `SRDR3` and a number, with no extension.
pub const SAVE_NAME_PREFIXES: [&str; 1] = ["srdr3"];

/// Answer keys by their whole name, lowercase, besides the names
/// [`is_forbidden_answer_key_path`] refuses: the lead comparison's key
/// ([`crate::fixture::KEY_FILE`]). Only the push check refuses it, so the owner's
/// `score --key` still reads one.
pub const ANSWER_KEY_NAMES: [&str; 1] = [crate::fixture::KEY_FILE];

/// Most files [`content_check`] walks in one folder it is given; a larger folder is
/// refused whole.
pub const MAX_WALKED_FILES: usize = 100_000;

/// Per-build JSON schema kinds (`sledgehammer.<kind>/`): the script's list plus the
/// Autopilot files that describe one executable.
pub const PER_BUILD_SCHEMAS: [&str; 75] = [
    "address-db",
    "address-package",
    "package-impact",
    "framework-preview",
    "review-set",
    "behavior-review",
    "pilot-answers",
    "offline-run",
    "runtime-table",
    "pack-run",
    "pack-verify",
    "match-builds",
    "watchpoint-observation",
    "structure",
    "struct-diff",
    "object-graph",
    "mcp-object-graph",
    "mcp-struct-diff",
    "reflection-scan",
    "living-world",
    "living-world-code",
    "living-world-carry",
    "library",
    "library-names",
    "library-candidates",
    "library-answers",
    "library-next",
    "library-traces",
    "library-systems",
    "play",
    "learned",
    "rtti-targets",
    "observations",
    "trace",
    "patch-report",
    "ai-session",
    "live-registries",
    "memory-db-report",
    "anchor-queue",
    "library-matches",
    "api-anchors",
    "goals",
    "goal-carry",
    "decompile-receipt",
    "sync-receipt",
    "field-specs",
    "approval-request",
    "approval-decision",
    "replication-attempt",
    "watch-session",
    "experiment",
    "unreal-scan",
    "il2cpp-metadata",
    "autopilot-recon",
    "autopilot-report",
    "autopilot-first-pass",
    "autopilot-run-policy",
    "autopilot-trust",
    "autopilot-goals-at-start",
    "autopilot-fixture-key",
    "autopilot-score",
    "autopilot-play-score",
    "autopilot-plan",
    "autopilot-consent-request",
    "autopilot-consent-answer",
    "autopilot-live-session",
    "autopilot-save-backup",
    "autopilot-read-screen",
    "live-recipe",
    "live-recipe-result",
    "autopilot-harvest",
    "capabilities",
    "capability-answers",
    "trace-freeze",
    "trace-label-review",
    "game",
];

/// Lines only a decompiler writes. One is enough. (Kept split in the source so this
/// file never trips its own check.)
const DECOMPILER_MARKERS: [&str; 6] = [
    concat!("WARNING: Could not ", "recover jumptable"),
    concat!("WARNING: Subroutine ", "does not return"),
    concat!("WARNING: Removing ", "unreachable block"),
    concat!(
        "WARNING: Globals starting with '_' ",
        "overlap smaller symbols"
    ),
    concat!("// local variable ", "allocation has failed"),
    concat!("generated by the ", "Hex-Rays decompiler"),
];

/// Names decompilers give what they cannot name. Three different ones in a file mark
/// decompiler output.
const DECOMPILER_NAMES: [&str; 14] = [
    concat!("undefined", "8 "),
    concat!("undefined", "4 "),
    concat!("undefined", "1 "),
    concat!("FUN", "_1"),
    concat!("DAT", "_1"),
    concat!("LAB", "_1"),
    concat!("PTR_", "FUN_"),
    concat!("__fastcall ", "sub_"),
    concat!("LO", "DWORD("),
    concat!("HI", "DWORD("),
    concat!("(*(code ", "*)"),
    concat!("unaff", "_"),
    concat!("extraout", "_"),
    concat!("CONCAT", "44("),
];

/// How many different [`DECOMPILER_NAMES`] mark a file as decompiler output.
const DECOMPILER_NAMES_NEEDED: usize = 3;

/// Bytes read for the text checks.
const TEXT_PEEK_BYTES: usize = 256 * 1024;

/// The content check before a public push: refuses raw binaries, pictures,
/// executables under any name, large files, local scratch and per-build artifacts
/// (as `scripts/content-guard.sh` does in CI), plus answer keys, decompiled code and
/// saves. `files` are paths relative to `root` (or absolute paths inside it); missing
/// files are skipped (a deletion carries nothing), unreadable ones are refused.
///
/// A folder is walked, and every file in it is checked (`git status` names a new folder,
/// not its files). A link to a file is checked as that file; a link to a folder is not
/// walked, since it may leave the repository, and anything else that is not a plain file
/// or folder is refused, as is a folder of more than [`MAX_WALKED_FILES`] files.
#[must_use]
pub fn content_check<P: AsRef<Path>>(root: &Path, files: &[P]) -> Vec<ContentFinding> {
    let mut out = Vec::new();
    for file in files {
        let file = file.as_ref();
        let rel = if file.is_absolute() {
            match file.strip_prefix(root) {
                Ok(r) => r.to_path_buf(),
                Err(_) => {
                    out.push(finding(
                        &file.to_string_lossy(),
                        ContentProblem::OutsideRoot,
                        "the file is outside the repository",
                    ));
                    continue;
                }
            }
        } else {
            file.to_path_buf()
        };
        let label = rel.to_string_lossy().replace('\\', "/");
        if rel.components().any(|c| {
            matches!(
                c,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        }) {
            out.push(finding(
                &label,
                ContentProblem::OutsideRoot,
                "the path leaves the repository",
            ));
            continue;
        }
        let full = root.join(&rel);
        let mut walked = 0;
        // `dir/` and `./dir` name the folder `dir`; `.` names the root.
        let mut name = label.trim_end_matches('/');
        while let Some(rest) = name.strip_prefix("./") {
            name = rest;
        }
        let name = if name == "." { "" } else { name };
        check_path(&full, name, &mut walked, &mut out);
    }
    out
}

/// Checks the file, folder or link at `full`. `walked` counts the files of the folder
/// given to [`content_check`] that were checked so far.
fn check_path(full: &Path, label: &str, walked: &mut usize, out: &mut Vec<ContentFinding>) {
    let meta = match std::fs::symlink_metadata(full) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
        Err(e) => {
            out.push(finding(label, ContentProblem::Unreadable, &e.to_string()));
            return;
        }
    };
    if meta.is_file() {
        *walked += 1;
        check_file(full, label, out);
    } else if meta.is_dir() {
        walk(full, label, walked, out);
    } else if meta.file_type().is_symlink() {
        match std::fs::metadata(full) {
            Ok(m) if m.is_file() => {
                *walked += 1;
                check_file(full, label, out);
            }
            Ok(_) => out.push(finding(
                label,
                ContentProblem::Unreadable,
                "a link to a folder or a special file is not walked: name the files",
            )),
            // A link to nothing carries no file.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => out.push(finding(label, ContentProblem::Unreadable, &e.to_string())),
        }
    } else {
        out.push(finding(
            label,
            ContentProblem::Unreadable,
            "neither a file nor a folder",
        ));
    }
}

/// Checks every entry of folder `full`, in name order.
fn walk(full: &Path, label: &str, walked: &mut usize, out: &mut Vec<ContentFinding>) {
    let entries = match std::fs::read_dir(full) {
        Ok(entries) => entries,
        Err(e) => {
            out.push(finding(label, ContentProblem::Unreadable, &e.to_string()));
            return;
        }
    };
    let mut names = Vec::new();
    for entry in entries {
        match entry {
            Ok(entry) => names.push(entry.file_name()),
            Err(e) => {
                out.push(finding(label, ContentProblem::Unreadable, &e.to_string()));
                return;
            }
        }
    }
    names.sort();
    for name in names {
        if *walked >= MAX_WALKED_FILES {
            out.push(finding(
                label,
                ContentProblem::Unreadable,
                &format!("over {MAX_WALKED_FILES} files to check: name the files"),
            ));
            return;
        }
        let child = if label.is_empty() {
            name.to_string_lossy().into_owned()
        } else {
            format!("{label}/{}", name.to_string_lossy())
        };
        check_path(&full.join(&name), &child, walked, out);
    }
}

fn finding(path: &str, problem: ContentProblem, detail: &str) -> ContentFinding {
    ContentFinding {
        path: path.to_owned(),
        problem,
        detail: detail.to_owned(),
    }
}

fn has_extension(lower: &str, ext: &str) -> bool {
    match ext.strip_suffix("/*") {
        Some(dir) => lower.contains(&format!(".{dir}/")),
        None => lower.ends_with(&format!(".{ext}")),
    }
}

fn check_file(full: &Path, label: &str, out: &mut Vec<ContentFinding>) {
    let lower = label.to_ascii_lowercase();
    if lower.split('/').any(|part| part == ".sledgehammer-local") {
        out.push(finding(
            label,
            ContentProblem::LocalScratch,
            "local recon scratch",
        ));
        return;
    }
    if BINARY_EXTENSIONS.iter().any(|e| has_extension(&lower, e)) {
        out.push(finding(
            label,
            ContentProblem::BinaryFormat,
            "binary or game-format file",
        ));
    }
    if PICTURE_EXTENSIONS.iter().any(|e| has_extension(&lower, e)) {
        out.push(finding(
            label,
            ContentProblem::Picture,
            "a picture (screenshots of a game stay on the developer's PC)",
        ));
    }
    let name = lower.rsplit('/').next().unwrap_or(&lower);
    if SAVE_EXTENSIONS.iter().any(|e| has_extension(&lower, e))
        || SAVE_FILE_NAMES.contains(&name)
        || SAVE_NAME_PREFIXES.iter().any(|p| name.starts_with(p))
    {
        out.push(finding(label, ContentProblem::SaveFile, "a game save"));
    }
    if is_forbidden_answer_key_path(Path::new(label)) || ANSWER_KEY_NAMES.contains(&name) {
        out.push(finding(
            label,
            ContentProblem::AnswerKey,
            "an answer key stays on the developer's machine",
        ));
    }
    let in_fixtures = lower.contains("/tests/fixtures/")
        || lower.starts_with("tests/fixtures/")
        || lower.starts_with("scripts/fixtures/");
    let json = has_extension(&lower, "json") || has_extension(&lower, "jsonl");
    let check_schema = json && !in_fixtures;
    let (head, size) = match peek(full, check_schema) {
        Ok(v) => v,
        Err(e) => {
            out.push(finding(label, ContentProblem::Unreadable, &e));
            return;
        }
    };
    if head.starts_with(b"MZ") || head.starts_with(b"\x7fELF") {
        out.push(finding(
            label,
            ContentProblem::Executable,
            "an executable header (PE or ELF)",
        ));
    }
    if size > MAX_PUSH_FILE_BYTES {
        out.push(finding(label, ContentProblem::TooLarge, "over 1 MiB"));
    }
    if check_schema {
        if let Some(kind) = per_build_schema(&head) {
            out.push(finding(
                label,
                ContentProblem::PerBuildArtifact,
                &format!("a per-build artifact (sledgehammer.{kind}) outside a fixtures folder"),
            ));
        }
    }
    let text = String::from_utf8_lossy(&head[..head.len().min(TEXT_PEEK_BYTES)]);
    if let Some(why) = decompiled(&text) {
        out.push(finding(label, ContentProblem::DecompiledCode, &why));
    }
}

fn peek(path: &Path, check_schema: bool) -> Result<(Vec<u8>, u64), String> {
    use std::io::Read as _;
    let file = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let size = file.metadata().map_err(|e| e.to_string())?.len();
    let mut head = Vec::new();
    // A schema may follow all the rows. Larger files already fail the size check.
    let limit = if check_schema && size <= MAX_PUSH_FILE_BYTES {
        MAX_PUSH_FILE_BYTES
    } else {
        TEXT_PEEK_BYTES as u64
    };
    file.take(limit)
        .read_to_end(&mut head)
        .map_err(|e| e.to_string())?;
    Ok((head, size))
}

/// The per-build kind named by a `"schema": "sledgehammer.<kind>/` in `bytes`.
#[must_use]
pub fn per_build_schema(bytes: &[u8]) -> Option<&'static str> {
    const KEY: &[u8] = b"\"schema\"";
    const PREFIX: &[u8] = b"\"sledgehammer.";
    let space = |b: u8| matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c);
    let mut from = 0;
    while let Some(at) = find(&bytes[from..], KEY) {
        let mut i = from + at + KEY.len();
        from = i;
        while i < bytes.len() && space(bytes[i]) {
            i += 1;
        }
        if bytes.get(i) != Some(&b':') {
            continue;
        }
        i += 1;
        while i < bytes.len() && space(bytes[i]) {
            i += 1;
        }
        if !bytes[i..].starts_with(PREFIX) {
            continue;
        }
        let rest = &bytes[i + PREFIX.len()..];
        if let Some(kind) = PER_BUILD_SCHEMAS
            .iter()
            .find(|k| rest.starts_with(k.as_bytes()) && rest.get(k.len()) == Some(&b'/'))
        {
            return Some(kind);
        }
    }
    None
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn decompiled(text: &str) -> Option<String> {
    if let Some(m) = DECOMPILER_MARKERS.iter().find(|m| text.contains(*m)) {
        return Some(format!("decompiler output (a line reads \"{m}\")"));
    }
    let names: Vec<&str> = DECOMPILER_NAMES
        .iter()
        .copied()
        .filter(|n| text.contains(n))
        .collect();
    (names.len() >= DECOMPILER_NAMES_NEEDED).then(|| {
        format!(
            "decompiler output (it uses decompiler names: {})",
            names
                .iter()
                .map(|n| n.trim())
                .collect::<Vec<_>>()
                .join(", ")
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rva_and_path_keys() {
        for k in ["rva", "fn_rva", "insn_rva", "vtable_rva", "global_rva"] {
            assert!(is_rva_key(k), "{k}");
        }
        for k in ["rvas", "rva_hint", "query", "kind"] {
            assert!(!is_rva_key(k), "{k}");
        }
        for k in [
            "recordings_dir",
            "plan_path",
            "out_path",
            "path",
            "file",
            "save_folder",
        ] {
            assert!(is_path_key(k), "{k}");
        }
        for k in ["profile", "filename_hint", "summary", "command"] {
            assert!(!is_path_key(k), "{k}");
        }
    }

    #[test]
    fn titles_match_by_id_or_exe_stem() {
        assert_eq!(
            title_on(&NEVER_LIVE, Some("FH6"), "x.exe"),
            Some("Forza Horizon 6")
        );
        assert_eq!(
            title_on(&NEVER_LIVE, None, "ForzaHorizon6.exe"),
            Some("Forza Horizon 6")
        );
        assert_eq!(
            title_on(&STORY_MODE_ONLY, None, "RDR2.exe"),
            Some("Red Dead Redemption 2")
        );
        assert_eq!(title_on(&NEVER_LIVE, Some("rdr2"), "RDR2.exe"), None);
    }

    #[test]
    fn per_build_schema_matches_the_scripts_pattern() {
        assert_eq!(
            per_build_schema(br#"{ "schema" :	"sledgehammer.goals/1" }"#),
            Some("goals")
        );
        assert_eq!(
            per_build_schema(br#"{"schema":"sledgehammer.autopilot-recon/1"}"#),
            Some("autopilot-recon")
        );
        // A kind that only starts like a per-build kind is not one.
        assert_eq!(
            per_build_schema(br#"{"schema":"sledgehammer.goals-x/1"}"#),
            None
        );
        assert_eq!(
            per_build_schema(br#"{"schema":"sledgehammer.engine-pack/1"}"#),
            None
        );
        assert_eq!(
            per_build_schema(br#"{"name":"sledgehammer.goals/1"}"#),
            None
        );
    }

    #[test]
    fn path_prefixes_compare_by_component() {
        assert!(starts_with(
            Path::new("/g/game/x.pak"),
            Path::new("/g/game")
        ));
        assert!(!starts_with(
            Path::new("/g/gamer/x.pak"),
            Path::new("/g/game")
        ));
        assert!(same_path(Path::new("/g/./a"), Path::new("/g/a")));
    }
}
