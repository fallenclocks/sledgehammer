//! Live recipes (AP-13): a hunt in the running game written down as steps that the model
//! can read and change, and that the MCP server's `run_recipe` runs through the same
//! fence, gates and journal as the model's own calls.
//!
//! A recipe (`sledgehammer.live-recipe/1`) names its goal, the state of the run
//! directions it works from (`session.screen`) and its steps:
//!
//! * `goto {state}`: reach a state with listed actions only, the fewest of them and never
//!   one that a `never` rule of the directions names; the screen is read after every move
//!   and the step stops when it disagrees;
//! * `read_screen {value, as}`: an agreed double read of a value the directions list,
//!   kept in a variable;
//! * `memscan {filter, value?, type?, min?, max?}`: with `type`, a new scan (`exact`,
//!   `range` with `min` and `max`, `any`); without, a narrowing scan (`exact`, `changed`,
//!   `unchanged`, `increased`, `decreased`, `increased_by`, `decreased_by`). A `_by` scan
//!   without a value takes the change the screen showed since the last scan;
//! * `action {id, repeats?}`: a listed action through the directed session;
//! * `narrow {until_at_most, max_rounds, each_round}`: repeats its steps until the scan
//!   holds at most that many addresses, or fails;
//! * `watch {kind, seconds, during?}`: hardware watchpoints on what the scan holds (at most
//!   [`MAX_WATCHED`]) while `during` runs;
//! * `promote {to: field_insn, insn_rva?}`: the instruction whose writes equal the value
//!   on screen in every round of the watch; exactly one must qualify, or the recipe names
//!   it;
//! * `confirm_in_fresh_session {}`: a new game process, the steps up to the watch again,
//!   and the same instruction writing the value as `[object + offset]` again;
//! * `mutate {addr?, test?, type?}` (AP-16): the mutation check. Reads the value at the
//!   address and on screen, writes a test value, waits for the screen to show it, and
//!   restores the original on every way out. Place it where the screen shows the value.
//!
//! Two steps leave the menus ([`crate::roam`]): `walk {seconds?, until?, tries?}` walks
//! about the way the directions' `roam` entry allows, and `react {until, seconds, then?}`
//! waits for something to happen and answers with a listed key press.
//!
//! The action hunt (AP-14, [`crate::action_hunt`]) adds `trials {wish, repeats?}`,
//! `rank {limit?}`, `freeze {candidate_rva?, rival_rva?}`, `held_out {repeats}` and
//! `confirm {}`: a recipe hunts a value or an action, never both.
//!
//! A value is a number, a variable (`$v0`), or the difference or sum of two variables
//! (`$v0-$v1`, `$v0+$v1`); nothing else. Limits: [`MAX_STEPS`] steps once rounds, repeats
//! and the confirmations' second runs are counted out, [`MAX_ROUNDS`] rounds per `narrow`,
//! [`MAX_WATCH_SECONDS`] per `watch`, [`MAX_CONFIRMS`] confirmations per recipe.
//!
//! [`starter`] builds the value hunt for a value the run directions list, and
//! [`starter_action`] the action hunt for a goal a wish names. Plain logic: no MCP types
//! and no game here; the runner is `sledgehammer-mcp`'s `recipe` module.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sledgehammer_discover::goals_ops::parse_rva_value;
use sledgehammer_discover::run_directions::{
    Action, Directions, Event, ScreenValue, ANY_STATE, UNKNOWN_STATE,
};

pub use crate::action_hunt::{starter_action, ActionStarter, FnRva};
use crate::harvest::MAX_HARVEST_STEPS;

/// Schema of a recipe.
pub const RECIPE_SCHEMA: &str = "sledgehammer.live-recipe/1";
/// Schema of a recipe's result file, `<run>/recipes/<goal>-<n>.json`.
pub const RECIPE_RESULT_SCHEMA: &str = "sledgehammer.live-recipe-result/1";
/// The run folder's subfolder for result files.
pub const RESULTS_DIR: &str = "recipes";
/// The journal step of a whole recipe run (stage `live`).
pub const RECIPE_LINE: &str = "recipe";
/// The journal step of each call a recipe makes (stage `live`).
pub const RECIPE_STEP_LINE: &str = "recipe_step";
/// The journal step of a mutation check (stage `live`): started, then done or failed with
/// an outcome word, never a value or an address.
pub const MUTATION_CHECK_LINE: &str = "mutation_check";
/// The journal step written when a mutation check could not put the original value back
/// (stage `live`).
pub const RESTORE_FAILED_LINE: &str = "restore_failed";
/// The journal step of a passive function canary check (stage `live`): started, then done
/// or failed with an outcome word, never a raw RVA or count.
pub const CANARY_CHECK_LINE: &str = "canary_check";
/// The journal step written when a canary check could not disarm its hooks (stage `live`).
pub const CANARY_DISARM_FAILED_LINE: &str = "canary_disarm_failed";
/// The journal step of a live table/registry structural verification (stage `live`).
pub const TABLE_VERIFY_LINE: &str = "table_verify";
/// The journal step of a live field/pointer-chain invariant probe (stage `live`).
pub const FIELD_PROBE_LINE: &str = "field_probe";
/// The journal step of an automatic UI exploration pass (stage `live`).
pub const EXPLORE_UI_LINE: &str = "explore_ui";
/// The journal step of an ephemeral reversible behavioral hook probe (stage `live`).
pub const VERIFY_HOOK_LINE: &str = "verify_hook";
/// The journal step written when a behavioral hook probe could not disarm (stage `live`).
pub const PROBE_DISARM_FAILED_LINE: &str = "probe_disarm_failed";
/// Most `explore_ui` steps in one recipe.
pub const MAX_EXPLORE_STEPS: usize = 1;
/// Most `verify_hook` steps in one recipe.
pub const MAX_VERIFY_HOOK_STEPS: usize = 4;
/// Largest constant return override value permitted in a `verify_hook` `return_override` probe.
pub const MAX_HOOK_RETURN_OVERRIDE: u64 = 1_000_000;
/// Largest recipe, in bytes of JSON.
pub const MAX_RECIPE_BYTES: usize = 64 * 1024;
/// Most steps once rounds, repeats and the confirmations' second runs are counted out.
pub const MAX_STEPS: usize = 64;
/// Most rounds of one `narrow`.
pub const MAX_ROUNDS: u32 = 12;
/// Most scans one `hunt_values` step starts (a value of an unknown type takes two).
pub const MAX_HUNT_SCANS: usize = 8;
/// Most rounds of one `hunt_values` step, all its values together.
pub const MAX_HUNT_ROUNDS: u32 = 24;
/// Rounds of the watch each value of a `hunt_values` step gets.
pub const HUNT_WATCH_ROUNDS: u32 = 2;
/// Longest wait of one `watch`, in seconds.
pub const MAX_WATCH_SECONDS: u32 = 120;
/// Most `confirm_in_fresh_session` steps in one recipe.
pub const MAX_CONFIRMS: usize = 3;
/// Most `mutate` steps in one recipe.
pub const MAX_MUTATES: usize = 3;
/// Most `canary` steps in one recipe (supports multi-goal batch verification in one launch).
pub const MAX_CANARY_STEPS: usize = 16;
/// Most `verify_table` steps in one recipe.
pub const MAX_TABLE_VERIFY_STEPS: usize = 16;
/// Most `probe_field` steps in one recipe.
pub const MAX_FIELD_PROBE_STEPS: usize = 16;
/// Most entries scanned by one `verify_table` step.
pub const MAX_TABLE_ENTRIES: u32 = 256;
/// Largest byte stride allowed for one `verify_table` step.
pub const MAX_TABLE_STRIDE: u32 = 4096;
/// Most pointer dereference hops in one `probe_field` step.
pub const MAX_PROBE_DEREF_HOPS: usize = 4;
/// Most scalar elements read in one `probe_field` step.
pub const MAX_PROBE_SCALARS: u32 = 16;
/// Most functions armed simultaneously by one `canary` step (1 candidate + up to 3 rivals).
pub const MAX_CANARIES: usize = 4;
/// Shortest observation window for a `canary` step, in milliseconds.
pub const MIN_CANARY_WINDOW_MS: u64 = 50;
/// Longest observation window for a `canary` step, in milliseconds.
pub const MAX_CANARY_WINDOW_MS: u64 = 10_000;
/// Default observation window for a `canary` step, in milliseconds.
pub const DEFAULT_CANARY_WINDOW_MS: u64 = 1_000;
/// Most differential rounds for one `canary` step.
pub const MAX_CANARY_REPEATS: u32 = 5;
/// Default differential rounds for one `canary` step.
pub const DEFAULT_CANARY_REPEATS: u32 = 3;
/// Most competing actions listed in one `canary` step.
pub const MAX_CANARY_COMPETING: usize = 4;
/// Most addresses one `watch` arms (the CPU's debug registers).
pub const MAX_WATCHED: usize = 4;
/// Most addresses of one scan a `hunt_values` step watches, [`MAX_WATCHED`] at a time. A
/// game keeps copies of a number: ten of the ammo in the run of 2026-12-22.
pub const MAX_HUNT_WATCHED: usize = 3 * MAX_WATCHED;
/// The goal of a recipe made of harvest steps: it hunts no goal of the project.
pub const HARVEST_GOAL: &str = "harvest";
/// The type a starter recipe scans for when the directions give none.
pub const DEFAULT_TYPE: ScanType = ScanType::I32;
/// Rounds of a starter recipe's `narrow`.
pub const STARTER_ROUNDS: u32 = 6;
/// Seconds of a starter recipe's `watch`.
pub const STARTER_WATCH_SECONDS: u32 = 20;
const MAX_GOAL_CHARS: usize = 200;
const MAX_NAME_CHARS: usize = 32;

/// What a value is stored as: the live memory scan's types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanType {
    /// Unsigned byte.
    U8,
    /// Signed 16-bit.
    I16,
    /// Signed 32-bit.
    I32,
    /// Signed 64-bit.
    I64,
    /// 32-bit float.
    F32,
    /// 64-bit float.
    F64,
}

impl ScanType {
    /// The type for a word of the run directions (`values[].type`).
    ///
    /// # Errors
    /// Not one of `u8`, `i16`, `i32`, `i64`, `f32`, `f64`.
    pub fn parse(word: &str) -> Result<Self, String> {
        serde_json::from_value(Value::String(word.to_owned()))
            .map_err(|_| format!("type must be u8, i16, i32, i64, f32 or f64, not {word:?}"))
    }

    /// The word, as the scan and the directions write it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::U8 => "u8",
            Self::I16 => "i16",
            Self::I32 => "i32",
            Self::I64 => "i64",
            Self::F32 => "f32",
            Self::F64 => "f64",
        }
    }

    /// `true` for `f32` and `f64`.
    #[must_use]
    pub const fn is_float(self) -> bool {
        matches!(self, Self::F32 | Self::F64)
    }

    /// Bytes one value takes (and the watch covers).
    #[must_use]
    pub const fn size(self) -> u8 {
        match self {
            Self::U8 => 1,
            Self::I16 => 2,
            Self::I32 | Self::F32 => 4,
            Self::I64 | Self::F64 => 8,
        }
    }

    /// How close a written value must be to the number on screen to count as the same:
    /// integers exactly, floats within half a unit (the screen rounds).
    #[must_use]
    pub const fn screen_tolerance(self) -> f64 {
        if self.is_float() {
            0.5
        } else {
            0.0
        }
    }
}

/// How a `memscan` step filters, in the live scan's words.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Filter {
    /// Equal to `value`.
    Exact,
    /// Between `min` and `max` (a new scan only).
    Range,
    /// Anything (a new scan only).
    Any,
    /// Different from the last scan.
    Changed,
    /// The same as at the last scan.
    Unchanged,
    /// Larger than at the last scan.
    Increased,
    /// Smaller than at the last scan.
    Decreased,
    /// Larger by `value`.
    IncreasedBy,
    /// Smaller by `value`.
    DecreasedBy,
}

impl Filter {
    /// The word.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Exact => "exact",
            Self::Range => "range",
            Self::Any => "any",
            Self::Changed => "changed",
            Self::Unchanged => "unchanged",
            Self::Increased => "increased",
            Self::Decreased => "decreased",
            Self::IncreasedBy => "increased_by",
            Self::DecreasedBy => "decreased_by",
        }
    }

    /// The filters a new scan (one with `type`) takes.
    #[must_use]
    pub const fn starts_a_scan(self) -> bool {
        matches!(self, Self::Exact | Self::Range | Self::Any)
    }

    /// The filters a narrowing scan (one without `type`) takes.
    #[must_use]
    pub const fn narrows(self) -> bool {
        !matches!(self, Self::Range | Self::Any)
    }

    /// `increased_by` and `decreased_by`.
    #[must_use]
    pub const fn by_amount(self) -> bool {
        matches!(self, Self::IncreasedBy | Self::DecreasedBy)
    }

    /// The filter of a directions `changes[].op` (`CHANGE_OPS`).
    #[must_use]
    pub fn from_change_op(op: &str) -> Option<Self> {
        Some(match op {
            "changed" => Self::Changed,
            "increased" => Self::Increased,
            "decreased" => Self::Decreased,
            "increased_by" => Self::IncreasedBy,
            "decreased_by" => Self::DecreasedBy,
            _ => return None,
        })
    }
}

/// What a watch catches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WatchKind {
    /// Writes only.
    Write,
    /// Reads and writes.
    Access,
}

impl WatchKind {
    /// The word.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Write => "write",
            Self::Access => "access",
        }
    }
}

/// What `promote` makes of the writer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PromoteTo {
    /// A `FieldInsn` locator: the instruction and its `[object + offset]`.
    FieldInsn,
}

/// How a `canary` step checks whether a candidate function matches its behavioral contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CanaryMode {
    /// Interleaved idle negative, competing actions, and positive action trials: the
    /// candidate must fire on every positive trial (`>= min_hits`) and zero times on every
    /// idle and competing trial, with no rival matching the same clean differential.
    Differential,
    /// Continuous background cadence check (for example a frame tick): wait `window_ms`
    /// while idle and confirm the candidate hits within `min_hits..=max_hits` without tying
    /// a rival.
    Cadence,
    /// Boot-phase canary check for startup registrars: reads Stage-0 -> Stage-1 hit counts
    /// captured during process initialization via `live_session_start(boot_canaries=...)`.
    Boot,
}

impl CanaryMode {
    /// Stable snake_case identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Differential => "differential",
            Self::Cadence => "cadence",
            Self::Boot => "boot",
        }
    }
}

/// A value in a step: a number, a variable, or the difference or sum of two variables.
#[derive(Debug, Clone, PartialEq)]
pub enum Expr {
    /// A number.
    Number(f64),
    /// `$name`.
    Var(String),
    /// `$a-$b`.
    Diff(String, String),
    /// `$a+$b`.
    Sum(String, String),
}

const VALUE_WORDS: &str =
    "a value is a number, $name, $a-$b or $a+$b (names of read_screen variables, no spaces)";

fn name_ok(name: &str) -> bool {
    let mut chars = name.chars();
    chars.next().is_some_and(|c| c.is_ascii_lowercase())
        && name.len() <= MAX_NAME_CHARS
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

fn var_ref(text: &str) -> Option<String> {
    text.strip_prefix('$')
        .filter(|n| name_ok(n))
        .map(str::to_owned)
}

impl Expr {
    /// Reads a value from JSON.
    ///
    /// # Errors
    /// Anything but a finite number or one of the variable forms.
    pub fn parse(v: &Value) -> Result<Self, String> {
        match v {
            Value::Number(n) => n
                .as_f64()
                .filter(|x| x.is_finite())
                .map(Self::Number)
                .ok_or_else(|| format!("{n} is not a finite number")),
            Value::String(s) => {
                if let Some(name) = var_ref(s) {
                    return Ok(Self::Var(name));
                }
                for (op, sum) in [('-', false), ('+', true)] {
                    if let Some((a, b)) = s.split_once(op) {
                        if let (Some(a), Some(b)) = (var_ref(a), var_ref(b)) {
                            return Ok(if sum {
                                Self::Sum(a, b)
                            } else {
                                Self::Diff(a, b)
                            });
                        }
                    }
                }
                Err(format!("{s:?}: {VALUE_WORDS}"))
            }
            other => Err(format!("{other}: {VALUE_WORDS}")),
        }
    }

    /// The variables it reads.
    #[must_use]
    pub fn vars(&self) -> Vec<&str> {
        match self {
            Self::Number(_) => Vec::new(),
            Self::Var(a) => vec![a.as_str()],
            Self::Diff(a, b) | Self::Sum(a, b) => vec![a.as_str(), b.as_str()],
        }
    }

    /// Its number, with `lookup` giving each variable's.
    ///
    /// # Errors
    /// A variable has no number yet.
    pub fn eval(&self, lookup: impl Fn(&str) -> Option<f64>) -> Result<f64, String> {
        let get = |n: &str| {
            lookup(n).ok_or_else(|| {
                format!("${n} has no number yet: a read_screen step with as {n} must run first")
            })
        };
        Ok(match self {
            Self::Number(x) => *x,
            Self::Var(a) => get(a)?,
            Self::Diff(a, b) => get(a)? - get(b)?,
            Self::Sum(a, b) => get(a)? + get(b)?,
        })
    }
}

impl fmt::Display for Expr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Number(x) => write!(f, "{x}"),
            Self::Var(a) => write!(f, "${a}"),
            Self::Diff(a, b) => write!(f, "${a}-${b}"),
            Self::Sum(a, b) => write!(f, "${a}+${b}"),
        }
    }
}

impl TryFrom<Value> for Expr {
    type Error = String;

    fn try_from(v: Value) -> Result<Self, String> {
        Self::parse(&v)
    }
}

impl From<Expr> for Value {
    fn from(e: Expr) -> Self {
        match e {
            // Whole numbers read back as they were written.
            #[allow(clippy::cast_possible_truncation)]
            Expr::Number(x) if x.fract() == 0.0 && x.abs() < 9.0e15 => Self::from(x as i64),
            Expr::Number(x) => serde_json::Number::from_f64(x).map_or(Self::Null, Self::Number),
            other => Self::String(other.to_string()),
        }
    }
}

impl Serialize for Expr {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        Value::from(self.clone()).serialize(s)
    }
}

impl<'de> Deserialize<'de> for Expr {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Self::parse(&Value::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

/// An instruction RVA a recipe names: hex like `0x1A2B30`, or a number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InsnRva(pub u32);

impl Serialize for InsnRva {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        format!("{:#x}", self.0).serialize(s)
    }
}

impl<'de> Deserialize<'de> for InsnRva {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let v = Value::deserialize(d)?;
        parse_rva_value(&v).map(Self).ok_or_else(|| {
            serde::de::Error::custom(format!("insn_rva must be an RVA like 0x1A2B30, not {v}"))
        })
    }
}

/// The state a recipe works from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionSpec {
    /// A state of the run directions. Loading a save is not part of a recipe yet.
    pub screen: String,
}

/// How a `probe_field` step validates the scalars read from live memory.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum FieldCheck {
    /// Checks 9 (3x3), 12 (3x4), or 16 (4x4) floats form an orthonormal 3D rotation/camera basis
    /// (three axes with unit length within 5% and pairwise dot products < 0.05).
    OrthonormalBasis,
    /// Captures finite scalars before and after `action` and confirms at least one changes by
    /// at least `min_delta` (default 1e-4).
    ChangesOnAction {
        /// Minimum absolute change across any element (default `1e-4`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        min_delta: Option<f64>,
    },
    /// Confirms every read scalar is finite, within `[min, max]`, and at least one is non-zero.
    FiniteRange {
        /// Inclusive lower bound.
        min: f64,
        /// Inclusive upper bound.
        max: f64,
    },
}

/// What kind of ephemeral reversible behavioral probe `verify_hook` installs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum HookProbeKind {
    /// Non-destructive `RCX` (`this`-pointer / first integer arg) capture over `window_ms`.
    CaptureRcx {
        /// Observation window in ms (`50..=10000`, default 500).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        window_ms: Option<u64>,
        /// Minimum hits required to pass (default 1).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        min_hits: Option<u64>,
        /// Whether the captured `RCX` must be non-zero (default true).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        require_nonzero_rcx: Option<bool>,
    },
    /// Reversible bounded constant `u64` return-value override. Refused unless the goal is
    /// already `ObservedLive` or `Approved`, and unconditionally disarmed on every exit path.
    ReturnOverride {
        /// Bounded constant value returned in `RAX` while armed (`0..=1_000_000`).
        value: u64,
        /// Observation window in ms (`50..=10000`, default 500).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        window_ms: Option<u64>,
        /// Minimum hits required while armed to confirm the override ran (default 1).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        min_hits: Option<u64>,
    },
}

/// One step of a recipe.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "do", rename_all = "snake_case", deny_unknown_fields)]
pub enum Step {
    /// Reach a state of the directions.
    Goto {
        /// The state.
        state: String,
    },
    /// Read a value on screen, twice, and keep the number.
    ReadScreen {
        /// The directions value's ID.
        value: String,
        /// The variable that keeps the number.
        #[serde(rename = "as")]
        var: String,
    },
    /// A new scan (`type` given) or a narrowing one.
    Memscan {
        /// How to filter.
        filter: Filter,
        /// The number for `exact`, `increased_by`, `decreased_by`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        value: Option<Expr>,
        /// The type, for a new scan.
        #[serde(default, rename = "type", skip_serializing_if = "Option::is_none")]
        ty: Option<ScanType>,
        /// The lower bound of `range`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        min: Option<Expr>,
        /// The upper bound of `range`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max: Option<Expr>,
    },
    /// A listed action of the directions.
    Action {
        /// The action's ID.
        id: String,
        /// How many times in a row (default 1).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        repeats: Option<u32>,
    },
    /// Walk about in the game world as the directions' `roam` entry allows, turning away
    /// from walls, until something happens or the time is up.
    Walk {
        /// Longest single walk (default and most: `roam.max_seconds`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        seconds: Option<u32>,
        /// What ends the walk early. With any, a walk where none happens is a miss.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        until: Vec<Event>,
        /// Walks to try before the step fails, with `until` (default 1).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tries: Option<u32>,
    },
    /// Watch the running game for something to happen, sending nothing, then answer it.
    React {
        /// What to wait for; the first one ends the wait.
        until: Vec<Event>,
        /// Longest wait before the step fails.
        seconds: u32,
        /// A listed action of one key press, sent on the frame it happens.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        then: Option<String>,
    },
    /// Repeats `each_round` until the scan holds at most `until_at_most` addresses.
    Narrow {
        /// Enough addresses left to stop.
        until_at_most: u32,
        /// Most rounds before the step fails.
        max_rounds: u32,
        /// The steps of one round.
        each_round: Vec<Step>,
    },
    /// Several values at once: one pass over memory scans for all of them, every action
    /// narrows them all, and each is then watched and its writer promoted to its goal.
    /// Stands alone in its recipe.
    HuntValues {
        /// The directions values, each a goal of the project.
        values: Vec<String>,
        /// Most narrowing rounds, all values together (default [`default_hunt_rounds`]).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_rounds: Option<u32>,
    },
    /// Hardware watchpoints on the scan's addresses while `during` runs.
    Watch {
        /// Writes or every access.
        kind: WatchKind,
        /// Longest wait for a hit after `during`.
        seconds: u32,
        /// What runs while the watch is armed (an action and a read, for example).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        during: Vec<Step>,
    },
    /// Promotes the instruction that wrote the value on screen.
    Promote {
        /// What it becomes.
        to: PromoteTo,
        /// The instruction, when more than one qualifies.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        insn_rva: Option<InsnRva>,
    },
    /// A new game process, the steps up to the watch again, the same writer.
    ConfirmInFreshSession {},
    /// The action hunt ([`crate::action_hunt`]): the directed plan's trials for one wish.
    Trials {
        /// The wish of the run directions.
        wish: String,
        /// Trials of each role (default: the wish's own repeats).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        repeats: Option<u32>,
        /// The goal these trials hunt, in a recipe of `verify_now` steps (default:
        /// `recipe.goal`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        goal_id: Option<String>,
    },
    /// The action hunt: the training recording, labelled and ranked with `trace_rank`.
    Rank {
        /// How many ranked functions to ask for.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        limit: Option<u32>,
    },
    /// The action hunt: the candidate against the rival, frozen with `trace_freeze`.
    Freeze {
        /// The candidate, when not the ranked one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        candidate_rva: Option<FnRva>,
        /// The rival, when not the ranked one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rival_rva: Option<FnRva>,
    },
    /// The action hunt: new trials after the freeze, in a fresh session of their own.
    HeldOut {
        /// Trials of each role.
        repeats: u32,
    },
    /// The action hunt: `trace_confirm` on the held-out trials.
    Confirm {},
    /// The action hunt in one session: the ranked function becomes the goal's candidate and
    /// is tested at once, with fresh trials, by an execution canary on it and its closest
    /// rivals.
    VerifyNow {
        /// Canary rounds (`1..=MAX_CANARY_REPEATS`, default 3).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        repeats: Option<u32>,
        /// Observation window of each trial in milliseconds (default 1000).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        window_ms: Option<u64>,
    },
    /// A live harvest of the build's registries (`harvest_registries`). Only a recipe made
    /// of harvest steps alone holds them: the harvest has its own game process and no
    /// live link.
    Harvest {},
    /// The mutation check (AP-16): read the value at the address and on screen, write a
    /// test value, see it on screen, and always restore the original.
    Mutate {
        /// The address, hex like `0x2000001130`; without it the only address the scan
        /// holds. It must be one this session's scan or watch found.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        addr: Option<String>,
        /// The test value (default: the value plus a small step within the type's range).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        test: Option<Expr>,
        /// What the address holds (default: the type of the last scan).
        #[serde(default, rename = "type", skip_serializing_if = "Option::is_none")]
        ty: Option<ScanType>,
    },
    /// Passive execution-canary verification (AP-17): arm ABI-agnostic hit counters on a
    /// candidate function and optional rivals, run differential action trials or a cadence
    /// window, always disarm on every exit path, and attach `LiveCanary` evidence on pass.
    Canary {
        /// Optional goal ID override for multi-goal batch canary recipes (default: `recipe.goal`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        goal_id: Option<String>,
        /// Candidate function RVA (default: the goal's current `Function` candidate RVA).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        candidate_rva: Option<FnRva>,
        /// Up to 3 rival function RVAs armed simultaneously to detect ties or shared dispatchers.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        rivals: Vec<FnRva>,
        /// `differential` (action vs. idle + competing) or `cadence` (continuous firing rate).
        mode: CanaryMode,
        /// Positive action ID from the run directions (`differential` only).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        action: Option<String>,
        /// Optional recovery action ID run after `action` (`differential` only).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        after_action: Option<String>,
        /// Competing action IDs that must not trigger the candidate (`differential` only).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        competing: Vec<String>,
        /// Optional expected screen state after `action` (`differential` only).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expect_screen: Option<String>,
        /// Number of differential rounds (`1..=MAX_CANARY_REPEATS`, default 3; `differential` only).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        repeats: Option<u32>,
        /// Observation window in milliseconds (`50..=MAX_CANARY_WINDOW_MS`, default 1000).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        window_ms: Option<u64>,
        /// Minimum hits required per positive trial or cadence window (default 1).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        min_hits: Option<u64>,
        /// Optional maximum hits allowed per positive trial or cadence window.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_hits: Option<u64>,
    },
    /// Read-only live structural verification of a registry table, vtable, or descriptor array.
    /// Produces `EvidenceKind::LiveRegistry` (`RoadClass::SemanticSelfDescribing`) on pass.
    VerifyTable {
        /// Optional goal ID override for batch verification (default: `recipe.goal`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        goal_id: Option<String>,
        /// Target data/vtable/function RVA (default: goal's current candidate RVA).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        candidate_rva: Option<FnRva>,
        /// Byte stride between table entries (`8..=4096`).
        stride: u32,
        /// Maximum entries to scan (default 64, max 256).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_entries: Option<u32>,
        /// Byte offset within each entry of a pointer to validate (default 0).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ptr_offset: Option<u32>,
        /// Optional byte offset within each entry of a `const char*` or inline ASCII name.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name_offset: Option<u32>,
        /// When true, dereference `*(u64*)(module_base + rva)` as the table base pointer.
        #[serde(default)]
        deref_first: bool,
        /// Minimum valid non-null readable pointer entries required to pass (`>= 1`).
        min_valid_entries: u32,
        /// Optional minimum pointers resolving inside the main game module (e.g. vtable slots).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        min_module_ptrs: Option<u32>,
        /// Optional minimum entries with a valid printable ASCII name.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        min_named_entries: Option<u32>,
    },
    /// Read-only live pointer-chain and scalar invariant probe for `Data` / `FieldOffset` goals
    /// (e.g. camera transform orthonormal basis or player coordinates responding to input).
    /// Produces `EvidenceKind::LiveFieldProbe` (`RoadClass::SemanticObserved`) on pass.
    ProbeField {
        /// Optional goal ID override for batch verification (default: `recipe.goal`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        goal_id: Option<String>,
        /// Target global/data RVA (default: goal's current candidate RVA).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        candidate_rva: Option<FnRva>,
        /// Pointer-chain byte offsets (`0..=4` hops).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        deref_offsets: Vec<u32>,
        /// Scalar element type.
        #[serde(rename = "type")]
        ty: ScanType,
        /// Number of contiguous elements to read (`1..=16`).
        count: u32,
        /// Action ID from directions to trigger before the second read (required for `changes_on_action`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        action: Option<String>,
        /// Optional recovery action run after `action`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        after_action: Option<String>,
        /// Wait window in ms after `action` before the second read (`50..=10000`, default 300).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        window_ms: Option<u64>,
        /// Invariant check to evaluate on the probed values.
        check: FieldCheck,
    },
    /// Auto-bootstrapping UI exploration: probes safe menu keys (e.g. `M`, `I`, `J`, `TAB`, `B`),
    /// measures screenshot deltas against the baseline screen, verifies recovery via toggle or
    /// `ESC`, and emits a schema-valid `sledgehammer.run-directions/1` draft file.
    ExploreUi {
        /// Safe probe keys to try (`0..=8`, empty seeds from offline `input_bindings` + [`crate::explore_ui::DEFAULT_PROBE_KEYS`]).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        keys: Vec<String>,
        /// Settle delay after each key press, in ms (`100..=5000`, default 700).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        settle_ms: Option<u64>,
        /// Minimum normalized screenshot delta ratio fallback when `dhash` is unavailable (default 0.02).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        min_delta_ratio: Option<f64>,
        /// Minimum 64-bit `dhash` layout Hamming distance to treat a screen as changed (`1..=64`, default 8).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        min_dhash_bits: Option<u32>,
        /// When `true`, also probe sub-tab keys (`Q`/`E` or `subtab_keys`) inside each opened menu.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        probe_subtabs: bool,
        /// Optional override sub-tab keys (`0..=4`, default `["Q", "E"]`).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        subtab_keys: Vec<String>,
        /// Optional passive function canary RVAs (`0..=4`) armed during UI probing to map UI opens to functions.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        canary_rvas: Vec<String>,
    },
    /// Ephemeral reversible behavioral hook probe on a `Function` goal (`capture_rcx` or
    /// `return_override`). Unconditionally disarms on every exit path and latches the stop
    /// flag if disarm fails.
    VerifyHook {
        /// Optional goal ID override (default: `recipe.goal`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        goal_id: Option<String>,
        /// Target function RVA (default: goal's current `Function` candidate RVA).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        candidate_rva: Option<FnRva>,
        /// Probe mode and acceptance bounds.
        probe: HookProbeKind,
    },
}

/// The address a `mutate` step names: hex with a `0x` prefix.
#[must_use]
pub fn parse_addr(text: &str) -> Option<u64> {
    let t = text.trim();
    let h = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X"))?;
    u64::from_str_radix(h, 16).ok().filter(|a| *a != 0)
}

impl Step {
    /// The step's `do` word.
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Goto { .. } => "goto",
            Self::ReadScreen { .. } => "read_screen",
            Self::Memscan { .. } => "memscan",
            Self::Action { .. } => "action",
            Self::Walk { .. } => "walk",
            Self::React { .. } => "react",
            Self::Narrow { .. } => "narrow",
            Self::HuntValues { .. } => "hunt_values",
            Self::Watch { .. } => "watch",
            Self::Promote { .. } => "promote",
            Self::ConfirmInFreshSession {} => "confirm_in_fresh_session",
            Self::Trials { .. } => "trials",
            Self::Rank { .. } => "rank",
            Self::Freeze { .. } => "freeze",
            Self::HeldOut { .. } => "held_out",
            Self::Confirm {} => "confirm",
            Self::VerifyNow { .. } => "verify_now",
            Self::Harvest {} => "harvest",
            Self::Mutate { .. } => "mutate",
            Self::Canary { .. } => "canary",
            Self::VerifyTable { .. } => "verify_table",
            Self::ProbeField { .. } => "probe_field",
            Self::ExploreUi { .. } => "explore_ui",
            Self::VerifyHook { .. } => "verify_hook",
        }
    }

    /// Steps it stands for once rounds and repeats are counted out.
    #[must_use]
    pub fn weight(&self) -> usize {
        match self {
            Self::Action { repeats, .. } => {
                usize::try_from(repeats.unwrap_or(1)).unwrap_or(usize::MAX)
            }
            Self::Walk { tries, .. } => usize::try_from(tries.unwrap_or(1)).unwrap_or(usize::MAX),
            Self::Narrow {
                max_rounds,
                each_round,
                ..
            } => usize::try_from(*max_rounds)
                .unwrap_or(usize::MAX)
                .saturating_mul(weight_of(each_round))
                .saturating_add(1),
            Self::Watch { during, .. } => weight_of(during).saturating_add(1),
            Self::HuntValues { values, max_rounds } => {
                let rounds = max_rounds.unwrap_or_else(|| default_hunt_rounds(values.len()));
                usize::try_from(rounds)
                    .unwrap_or(usize::MAX)
                    .saturating_add(values.len().saturating_mul(HUNT_WATCH_ROUNDS as usize))
                    .saturating_add(1)
            }
            // Each repeat is a round of the plan; a trials step without repeats takes the
            // wish's, counted here at the most it may be.
            Self::Trials { repeats, .. } => {
                usize::try_from(repeats.unwrap_or(crate::action_hunt::MAX_TRIALS))
                    .unwrap_or(usize::MAX)
            }
            Self::HeldOut { repeats } => usize::try_from(*repeats).unwrap_or(usize::MAX),
            Self::Canary {
                mode: CanaryMode::Differential,
                repeats,
                ..
            } => usize::try_from(repeats.unwrap_or(DEFAULT_CANARY_REPEATS)).unwrap_or(usize::MAX),
            _ => 1,
        }
    }
}

/// The rounds a `hunt_values` step of `values` values gets when it names none.
#[must_use]
pub fn default_hunt_rounds(values: usize) -> u32 {
    u32::try_from(values.saturating_mul(3))
        .unwrap_or(u32::MAX)
        .clamp(12, MAX_HUNT_ROUNDS)
}

fn weight_of(steps: &[Step]) -> usize {
    steps
        .iter()
        .fold(0usize, |n, s| n.saturating_add(s.weight()))
}

/// A live recipe.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Recipe {
    /// Always [`RECIPE_SCHEMA`].
    pub schema: String,
    /// The goal it hunts.
    pub goal: String,
    /// Where it works.
    pub session: SessionSpec,
    /// What it does, in order.
    pub steps: Vec<Step>,
}

/// Why a recipe may not run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Problem {
    /// It breaks the format, or names something the directions do not list.
    Invalid(String),
    /// It asks for what a rule forbids: an action a `never` rule of the directions names.
    Refused(String),
}

impl Problem {
    /// The words.
    #[must_use]
    pub fn text(&self) -> &str {
        match self {
            Self::Invalid(t) | Self::Refused(t) => t,
        }
    }
}

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.text())
    }
}

/// Where a step sits, for messages: `step 3 (narrow)`, `step 3.2 (action)`.
fn at(path: &str, s: &Step) -> String {
    format!("step {path} ({})", s.kind())
}

/// The order checks of [`Recipe::check`], carried through the steps.
#[derive(Default)]
struct Flow {
    scan: bool,
    watch: bool,
    promote: bool,
    confirms: usize,
    mutates: usize,
    canaries: usize,
    table_verifies: usize,
    field_probes: usize,
    explores: usize,
    verify_hooks: usize,
    vars: BTreeSet<String>,
    hunt: crate::action_hunt::Flow,
}

impl Flow {
    fn uses(&self, path: &str, s: &Step, e: Option<&Expr>) -> Result<(), String> {
        for v in e.map(Expr::vars).unwrap_or_default() {
            if !self.vars.contains(v) {
                return Err(format!(
                    "{}: ${v} is not read before it: a read_screen step with as {v} comes first",
                    at(path, s)
                ));
            }
        }
        Ok(())
    }
}

impl Recipe {
    /// Reads a recipe from JSON and checks it ([`Recipe::check`]).
    ///
    /// # Errors
    /// Too large, malformed, an unknown field or step kind, or a broken rule.
    pub fn from_value(v: &Value) -> Result<Self, String> {
        let size = serde_json::to_vec(v).map(|b| b.len()).unwrap_or(usize::MAX);
        if size > MAX_RECIPE_BYTES {
            return Err(format!(
                "the recipe is larger than {} KiB",
                MAX_RECIPE_BYTES / 1024
            ));
        }
        let r: Self =
            serde_json::from_value(v.clone()).map_err(|e| format!("not a live recipe: {e}"))?;
        r.check()?;
        Ok(r)
    }

    /// Checks what can be checked without the directions: the schema, each step's fields,
    /// the order of the steps, the variables and the limits.
    ///
    /// # Errors
    /// Names the first step that breaks a rule.
    pub fn check(&self) -> Result<(), String> {
        if self.schema != RECIPE_SCHEMA {
            return Err(format!("schema must be {RECIPE_SCHEMA}"));
        }
        if self.steps.iter().any(|s| matches!(s, Step::Harvest {})) {
            return self.check_harvest();
        }
        let goal = self.goal.trim();
        if goal.is_empty()
            || goal != self.goal
            || self.goal.chars().count() > MAX_GOAL_CHARS
            || self.goal.chars().any(char::is_control)
        {
            return Err(format!(
                "goal must be a goal ID of at most {MAX_GOAL_CHARS} characters"
            ));
        }
        if self.session.screen.trim().is_empty() {
            return Err("session.screen must name a state of the run directions".into());
        }
        if self.steps.is_empty() {
            return Err("a recipe has at least one step".into());
        }
        if self.hunts_values() && self.steps.len() != 1 {
            return Err("a hunt_values step stands alone in its recipe".into());
        }
        crate::action_hunt::check_kinds(&self.steps)?;
        let mut flow = Flow::default();
        for (i, s) in self.steps.iter().enumerate() {
            let path = (i + 1).to_string();
            Self::check_step(&path, s, &mut flow, Place::Top)?;
        }
        let n = self.expanded_len();
        if n > MAX_STEPS {
            return Err(format!(
                "the recipe stands for {n} steps once rounds, repeats and the confirmations' second runs are counted out; at most {MAX_STEPS}"
            ));
        }
        Ok(())
    }

    /// Whether this is a recipe made of harvest steps alone (see [`Step::Harvest`]).
    #[must_use]
    pub fn is_harvest(&self) -> bool {
        !self.steps.is_empty() && self.steps.iter().all(|s| matches!(s, Step::Harvest {}))
    }

    /// Whether this recipe hunts several values at once ([`Step::HuntValues`]).
    #[must_use]
    pub fn hunts_values(&self) -> bool {
        self.steps
            .iter()
            .any(|s| matches!(s, Step::HuntValues { .. }))
    }

    /// Whether this recipe contains any passive function `canary` step.
    #[must_use]
    pub fn has_canary(&self) -> bool {
        self.steps.iter().any(|s| matches!(s, Step::Canary { .. }))
    }

    /// Whether every step in this recipe is a passive non-input step (`cadence` or `boot`
    /// canary, `verify_table`, or `probe_field` without an input action) that needs no
    /// screen navigation or vision screen read.
    #[must_use]
    pub fn is_cadence_only(&self) -> bool {
        !self.steps.is_empty()
            && self.steps.iter().all(|s| {
                matches!(
                    s,
                    Step::Canary {
                        mode: CanaryMode::Cadence | CanaryMode::Boot,
                        ..
                    } | Step::VerifyTable { .. }
                        | Step::ProbeField { action: None, .. }
                        | Step::ExploreUi { .. }
                        | Step::VerifyHook { .. }
                )
            })
    }

    /// The rules of a recipe that holds a harvest step: it holds nothing else, its goal is
    /// [`HARVEST_GOAL`], and it has at most [`MAX_HARVEST_STEPS`] steps.
    fn check_harvest(&self) -> Result<(), String> {
        if !self.is_harvest() {
            let other = self
                .all_steps()
                .into_iter()
                .find(|(_, s)| !matches!(s, Step::Harvest {}));
            return Err(match other {
                Some((path, s)) => format!(
                    "{}: a harvest step stands alone in its recipe, with other harvest steps at most: the harvest has a game process of its own and no live link, so no step after it could run",
                    at(&path, s)
                ),
                None => "a harvest step stands alone in its recipe".to_owned(),
            });
        }
        if self.goal != HARVEST_GOAL {
            return Err(format!(
                "a recipe of harvest steps has goal {HARVEST_GOAL:?}: it hunts no goal of the project"
            ));
        }
        if self.session.screen.trim().is_empty() {
            return Err("session.screen must name a state of the run directions".into());
        }
        if self.steps.len() > MAX_HARVEST_STEPS {
            return Err(format!(
                "at most {MAX_HARVEST_STEPS} harvest steps in one recipe"
            ));
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn check_step(path: &str, s: &Step, flow: &mut Flow, place: Place) -> Result<(), String> {
        let here = || at(path, s);
        let allowed = match place {
            Place::Top => true,
            Place::Round => matches!(
                s,
                Step::Goto { .. }
                    | Step::ReadScreen { .. }
                    | Step::Memscan { .. }
                    | Step::Action { .. }
                    | Step::Walk { .. }
                    | Step::React { .. }
            ),
            Place::During => matches!(
                s,
                Step::Goto { .. }
                    | Step::ReadScreen { .. }
                    | Step::Action { .. }
                    | Step::Walk { .. }
                    | Step::React { .. }
            ),
        };
        if !allowed {
            return Err(format!(
                "{}: {} holds only {}",
                here(),
                place.word(),
                place.allows()
            ));
        }
        match s {
            Step::Goto { state } => {
                if state.trim().is_empty() {
                    return Err(format!("{}: state is empty", here()));
                }
            }
            Step::ReadScreen { value, var } => {
                if value.trim().is_empty() {
                    return Err(format!(
                        "{}: value names no value of the directions",
                        here()
                    ));
                }
                if !name_ok(var) {
                    return Err(format!(
                        "{}: as must be a name like v0 (a lowercase letter, then letters, digits or _; at most {MAX_NAME_CHARS})",
                        here()
                    ));
                }
                flow.vars.insert(var.clone());
            }
            Step::Memscan {
                filter,
                value,
                ty,
                min,
                max,
            } => {
                let f = filter.as_str();
                if ty.is_some() {
                    if place == Place::Round {
                        return Err(format!(
                            "{}: a new scan (with type) in a round starts the scan again every round; narrow without type",
                            here()
                        ));
                    }
                    if !filter.starts_a_scan() {
                        return Err(format!(
                            "{}: a new scan (with type) filters exact, range or any, not {f}",
                            here()
                        ));
                    }
                } else {
                    if !flow.scan {
                        return Err(format!(
                            "{}: there is no scan to narrow yet: the first memscan has a type",
                            here()
                        ));
                    }
                    if !filter.narrows() {
                        return Err(format!("{}: {f} starts a scan: give it a type", here()));
                    }
                }
                let needs_value = matches!(filter, Filter::Exact);
                let may_value = needs_value || filter.by_amount();
                if needs_value && value.is_none() {
                    return Err(format!("{}: exact needs a value", here()));
                }
                if !may_value && value.is_some() {
                    return Err(format!("{}: {f} takes no value", here()));
                }
                let range = matches!(filter, Filter::Range);
                if range && (min.is_none() || max.is_none()) {
                    return Err(format!("{}: range needs min and max", here()));
                }
                if !range && (min.is_some() || max.is_some()) {
                    return Err(format!("{}: only range takes min and max", here()));
                }
                if let (Some(Expr::Number(lo)), Some(Expr::Number(hi))) = (min, max) {
                    if lo > hi {
                        return Err(format!("{}: min is above max", here()));
                    }
                }
                for e in [value, min, max].into_iter().flatten() {
                    flow.uses(path, s, Some(e))?;
                }
                if ty.is_some() {
                    flow.scan = true;
                }
            }
            Step::Action { id, repeats } => {
                if id.trim().is_empty() {
                    return Err(format!("{}: id names no action", here()));
                }
                if *repeats == Some(0) {
                    return Err(format!("{}: repeats is at least 1", here()));
                }
            }
            Step::Walk { .. } | Step::React { .. } => crate::roam::check_step(&here(), s)?,
            Step::Narrow {
                until_at_most,
                max_rounds,
                each_round,
            } => {
                if !flow.scan {
                    return Err(format!(
                        "{}: there is no scan to narrow yet: a memscan with a type comes first",
                        here()
                    ));
                }
                if *until_at_most == 0 {
                    return Err(format!("{}: until_at_most is at least 1", here()));
                }
                if *max_rounds == 0 || *max_rounds > MAX_ROUNDS {
                    return Err(format!("{}: max_rounds is 1 to {MAX_ROUNDS}", here()));
                }
                if !each_round.iter().any(|r| matches!(r, Step::Memscan { .. })) {
                    return Err(format!(
                        "{}: each_round needs a memscan, or nothing narrows",
                        here()
                    ));
                }
                for (j, r) in each_round.iter().enumerate() {
                    Self::check_step(&format!("{path}.{}", j + 1), r, flow, Place::Round)?;
                }
            }
            Step::HuntValues { values, max_rounds } => {
                let unique: BTreeSet<&String> = values.iter().collect();
                if values.is_empty()
                    || values.len() > MAX_HUNT_SCANS
                    || unique.len() != values.len()
                    || values.iter().any(|v| v.trim().is_empty())
                {
                    return Err(format!(
                        "{}: values names 1 to {MAX_HUNT_SCANS} different values of the directions",
                        here()
                    ));
                }
                if max_rounds.is_some_and(|n| n == 0 || n > MAX_HUNT_ROUNDS) {
                    return Err(format!("{}: max_rounds is 1 to {MAX_HUNT_ROUNDS}", here()));
                }
            }
            Step::Watch {
                seconds, during, ..
            } => {
                if !flow.scan {
                    return Err(format!(
                        "{}: there is nothing to watch: a memscan comes first",
                        here()
                    ));
                }
                if flow.watch {
                    return Err(format!("{}: a recipe has one watch", here()));
                }
                if *seconds == 0 || *seconds > MAX_WATCH_SECONDS {
                    return Err(format!("{}: seconds is 1 to {MAX_WATCH_SECONDS}", here()));
                }
                let read: BTreeSet<&str> = during
                    .iter()
                    .filter_map(|d| match d {
                        Step::ReadScreen { value, .. } => Some(value.as_str()),
                        _ => None,
                    })
                    .collect();
                if read.len() > 1 {
                    return Err(format!(
                        "{}: during reads one value, the one the watch is for",
                        here()
                    ));
                }
                for (j, d) in during.iter().enumerate() {
                    Self::check_step(&format!("{path}.{}", j + 1), d, flow, Place::During)?;
                }
                flow.watch = true;
            }
            Step::Promote { .. } => {
                if !flow.watch || flow.promote {
                    return Err(format!("{}: one promote, after the watch", here()));
                }
                flow.promote = true;
            }
            Step::Harvest {} => {
                return Err(format!(
                    "{}: a harvest step stands alone in its recipe",
                    here()
                ));
            }
            Step::Mutate { addr, test, .. } => {
                if let Some(a) = addr {
                    if parse_addr(a).is_none() {
                        return Err(format!(
                            "{}: addr must be a hex address like 0x2000001130, not {a:?}",
                            here()
                        ));
                    }
                } else if !flow.scan {
                    return Err(format!(
                        "{}: there is no scan to take the address from: a memscan with a type comes first, or name addr",
                        here()
                    ));
                }
                if flow.vars.is_empty() {
                    return Err(format!(
                        "{}: no value is read yet: a read_screen step comes first, so the screen can be compared",
                        here()
                    ));
                }
                flow.uses(path, s, test.as_ref())?;
                if let Some(Expr::Number(n)) = test {
                    if !n.is_finite() {
                        return Err(format!("{}: test is not a finite number", here()));
                    }
                }
                flow.mutates += 1;
                if flow.mutates > MAX_MUTATES {
                    return Err(format!("{}: at most {MAX_MUTATES} mutate steps", here()));
                }
            }
            Step::Canary {
                goal_id,
                candidate_rva,
                rivals,
                mode,
                action,
                after_action,
                competing,
                expect_screen,
                repeats,
                window_ms,
                min_hits,
                max_hits,
            } => {
                if let Some(g) = goal_id {
                    let trimmed = g.trim();
                    if trimmed.is_empty()
                        || trimmed != g
                        || g.chars().count() > MAX_GOAL_CHARS
                        || g.chars().any(char::is_control)
                    {
                        return Err(format!(
                            "{}: goal_id must be a goal ID of at most {MAX_GOAL_CHARS} characters",
                            here()
                        ));
                    }
                }
                if candidate_rva.is_some_and(|r| r.0 == 0) {
                    return Err(format!("{}: candidate_rva 0 is no function", here()));
                }
                if rivals.len() > MAX_CANARIES - 1 {
                    return Err(format!(
                        "{}: at most {} rivals (candidate plus rivals is at most {MAX_CANARIES})",
                        here(),
                        MAX_CANARIES - 1
                    ));
                }
                let mut seen_rvas = BTreeSet::new();
                if let Some(c) = candidate_rva {
                    seen_rvas.insert(c.0);
                }
                for r in rivals {
                    if r.0 == 0 {
                        return Err(format!("{}: rival RVA 0 is no function", here()));
                    }
                    if !seen_rvas.insert(r.0) {
                        return Err(format!(
                            "{}: duplicate or candidate-matching rival RVA {:#x}",
                            here(),
                            r.0
                        ));
                    }
                }
                if let Some(w) = window_ms {
                    if !(*w >= MIN_CANARY_WINDOW_MS && *w <= MAX_CANARY_WINDOW_MS) {
                        return Err(format!(
                            "{}: window_ms is {MIN_CANARY_WINDOW_MS} to {MAX_CANARY_WINDOW_MS}",
                            here()
                        ));
                    }
                }
                let lo = min_hits.unwrap_or(1);
                if lo == 0 {
                    return Err(format!("{}: min_hits is at least 1", here()));
                }
                if let Some(hi) = max_hits {
                    if *hi < lo {
                        return Err(format!("{}: max_hits is below min_hits", here()));
                    }
                }
                match mode {
                    CanaryMode::Differential => {
                        let Some(act) = action.as_deref() else {
                            return Err(format!(
                                "{}: differential canary requires an action",
                                here()
                            ));
                        };
                        if act.trim().is_empty() || act.trim() != act {
                            return Err(format!("{}: action is empty", here()));
                        }
                        if let Some(after) = after_action.as_deref() {
                            if after.trim().is_empty() || after.trim() != after {
                                return Err(format!("{}: after_action is empty", here()));
                            }
                        }
                        if competing.len() > MAX_CANARY_COMPETING {
                            return Err(format!(
                                "{}: at most {MAX_CANARY_COMPETING} competing actions",
                                here()
                            ));
                        }
                        let mut seen_comp = BTreeSet::new();
                        for c in competing {
                            if c.trim().is_empty() || c.trim() != c {
                                return Err(format!("{}: competing action is empty", here()));
                            }
                            if c == act {
                                return Err(format!(
                                    "{}: competing action {c:?} cannot equal action",
                                    here()
                                ));
                            }
                            if !seen_comp.insert(c.as_str()) {
                                return Err(format!(
                                    "{}: competing action {c:?} is listed twice",
                                    here()
                                ));
                            }
                        }
                        if let Some(screen) = expect_screen.as_deref() {
                            if screen.trim().is_empty() || screen.trim() != screen {
                                return Err(format!("{}: expect_screen is empty", here()));
                            }
                        }
                        if let Some(r) = repeats {
                            if *r == 0 || *r > MAX_CANARY_REPEATS {
                                return Err(format!(
                                    "{}: repeats is 1 to {MAX_CANARY_REPEATS}",
                                    here()
                                ));
                            }
                        }
                    }
                    CanaryMode::Cadence => {
                        if action.is_some()
                            || after_action.is_some()
                            || !competing.is_empty()
                            || expect_screen.is_some()
                            || repeats.is_some()
                        {
                            return Err(format!(
                                "{}: cadence canary takes no action, after_action, competing, expect_screen, or repeats",
                                here()
                            ));
                        }
                    }
                    CanaryMode::Boot => {
                        if action.is_some()
                            || after_action.is_some()
                            || !competing.is_empty()
                            || expect_screen.is_some()
                            || repeats.is_some()
                            || window_ms.is_some()
                        {
                            return Err(format!(
                                "{}: boot canary takes no action, after_action, competing, expect_screen, repeats, or window_ms",
                                here()
                            ));
                        }
                    }
                }
                flow.canaries += 1;
                if flow.canaries > MAX_CANARY_STEPS {
                    return Err(format!(
                        "{}: at most {MAX_CANARY_STEPS} canary steps",
                        here()
                    ));
                }
            }
            Step::VerifyTable {
                goal_id,
                candidate_rva,
                stride,
                max_entries,
                ptr_offset,
                name_offset,
                min_valid_entries,
                min_module_ptrs,
                min_named_entries,
                ..
            } => {
                if let Some(g) = goal_id {
                    let trimmed = g.trim();
                    if trimmed.is_empty()
                        || trimmed != g
                        || g.chars().count() > MAX_GOAL_CHARS
                        || g.chars().any(char::is_control)
                    {
                        return Err(format!(
                            "{}: goal_id must be a goal ID of at most {MAX_GOAL_CHARS} characters",
                            here()
                        ));
                    }
                }
                if candidate_rva.is_some_and(|r| r.0 == 0) {
                    return Err(format!("{}: candidate_rva 0 is invalid", here()));
                }
                if !(8..=MAX_TABLE_STRIDE).contains(stride) {
                    return Err(format!(
                        "{}: stride must be 8 to {MAX_TABLE_STRIDE}",
                        here()
                    ));
                }
                let max_n = max_entries.unwrap_or(64);
                if max_n == 0 || max_n > MAX_TABLE_ENTRIES {
                    return Err(format!(
                        "{}: max_entries must be 1 to {MAX_TABLE_ENTRIES}",
                        here()
                    ));
                }
                if ptr_offset.unwrap_or(0).saturating_add(8) > *stride {
                    return Err(format!(
                        "{}: ptr_offset + 8 exceeds stride {stride}",
                        here()
                    ));
                }
                if let Some(off) = name_offset {
                    if off.saturating_add(8) > *stride {
                        return Err(format!(
                            "{}: name_offset + 8 exceeds stride {stride}",
                            here()
                        ));
                    }
                }
                if *min_valid_entries == 0 || *min_valid_entries > max_n {
                    return Err(format!(
                        "{}: min_valid_entries must be 1 to max_entries ({max_n})",
                        here()
                    ));
                }
                if let Some(mp) = min_module_ptrs {
                    if *mp > max_n {
                        return Err(format!(
                            "{}: min_module_ptrs exceeds max_entries ({max_n})",
                            here()
                        ));
                    }
                }
                if let Some(mn) = min_named_entries {
                    if *mn > 0 && name_offset.is_none() {
                        return Err(format!(
                            "{}: min_named_entries requires name_offset",
                            here()
                        ));
                    }
                    if *mn > max_n {
                        return Err(format!(
                            "{}: min_named_entries exceeds max_entries ({max_n})",
                            here()
                        ));
                    }
                }
                flow.table_verifies += 1;
                if flow.table_verifies > MAX_TABLE_VERIFY_STEPS {
                    return Err(format!(
                        "{}: at most {MAX_TABLE_VERIFY_STEPS} verify_table steps",
                        here()
                    ));
                }
            }
            Step::ProbeField {
                goal_id,
                candidate_rva,
                deref_offsets,
                ty,
                count,
                action,
                after_action,
                window_ms,
                check,
            } => {
                if let Some(g) = goal_id {
                    let trimmed = g.trim();
                    if trimmed.is_empty()
                        || trimmed != g
                        || g.chars().count() > MAX_GOAL_CHARS
                        || g.chars().any(char::is_control)
                    {
                        return Err(format!(
                            "{}: goal_id must be a goal ID of at most {MAX_GOAL_CHARS} characters",
                            here()
                        ));
                    }
                }
                if candidate_rva.is_some_and(|r| r.0 == 0) {
                    return Err(format!("{}: candidate_rva 0 is invalid", here()));
                }
                if deref_offsets.len() > MAX_PROBE_DEREF_HOPS {
                    return Err(format!(
                        "{}: at most {MAX_PROBE_DEREF_HOPS} deref_offsets hops",
                        here()
                    ));
                }
                if *count == 0 || *count > MAX_PROBE_SCALARS {
                    return Err(format!(
                        "{}: count must be 1 to {MAX_PROBE_SCALARS}",
                        here()
                    ));
                }
                if let Some(w) = window_ms {
                    if !(*w >= MIN_CANARY_WINDOW_MS && *w <= MAX_CANARY_WINDOW_MS) {
                        return Err(format!(
                            "{}: window_ms is {MIN_CANARY_WINDOW_MS} to {MAX_CANARY_WINDOW_MS}",
                            here()
                        ));
                    }
                }
                match check {
                    FieldCheck::OrthonormalBasis => {
                        if !matches!(ty, ScanType::F32 | ScanType::F64) {
                            return Err(format!(
                                "{}: orthonormal_basis requires type f32 or f64",
                                here()
                            ));
                        }
                        if !matches!(*count, 9 | 12 | 16) {
                            return Err(format!(
                                "{}: orthonormal_basis requires count 9, 12, or 16",
                                here()
                            ));
                        }
                    }
                    FieldCheck::ChangesOnAction { min_delta } => {
                        if action.as_deref().map(str::trim).unwrap_or("").is_empty() {
                            return Err(format!(
                                "{}: changes_on_action requires an action",
                                here()
                            ));
                        }
                        if let Some(d) = min_delta {
                            if !d.is_finite() || *d <= 0.0 {
                                return Err(format!(
                                    "{}: min_delta must be a positive finite number",
                                    here()
                                ));
                            }
                        }
                    }
                    FieldCheck::FiniteRange { min, max } => {
                        if !min.is_finite() || !max.is_finite() || min > max {
                            return Err(format!(
                                "{}: finite_range requires finite min <= max",
                                here()
                            ));
                        }
                    }
                }
                if let Some(after) = after_action {
                    if action.is_none() {
                        return Err(format!("{}: after_action requires action", here()));
                    }
                    if after.trim().is_empty() || after.trim() != after {
                        return Err(format!("{}: after_action is empty", here()));
                    }
                }
                flow.field_probes += 1;
                if flow.field_probes > MAX_FIELD_PROBE_STEPS {
                    return Err(format!(
                        "{}: at most {MAX_FIELD_PROBE_STEPS} probe_field steps",
                        here()
                    ));
                }
            }
            Step::ExploreUi {
                keys,
                settle_ms,
                min_delta_ratio,
                min_dhash_bits,
                probe_subtabs: _,
                subtab_keys,
                canary_rvas,
            } => {
                if keys.len() > crate::explore_ui::MAX_EXPLORE_KEYS {
                    return Err(format!(
                        "{}: at most {} explore_ui keys",
                        here(),
                        crate::explore_ui::MAX_EXPLORE_KEYS
                    ));
                }
                let mut seen = BTreeSet::new();
                for k in keys {
                    let norm = crate::explore_ui::validate_probe_key(k)
                        .map_err(|e| format!("{}: {e}", here()))?;
                    if !seen.insert(norm) {
                        return Err(format!("{}: duplicate probe key {k:?}", here()));
                    }
                }
                if let Some(ms) = settle_ms {
                    if !(*ms >= crate::explore_ui::MIN_EXPLORE_SETTLE_MS
                        && *ms <= crate::explore_ui::MAX_EXPLORE_SETTLE_MS)
                    {
                        return Err(format!(
                            "{}: settle_ms is {} to {}",
                            here(),
                            crate::explore_ui::MIN_EXPLORE_SETTLE_MS,
                            crate::explore_ui::MAX_EXPLORE_SETTLE_MS
                        ));
                    }
                }
                if let Some(r) = min_delta_ratio {
                    if !r.is_finite() || *r < 0.001 || *r > 0.9 {
                        return Err(format!("{}: min_delta_ratio must be 0.001 to 0.9", here()));
                    }
                }
                if let Some(bits) = min_dhash_bits {
                    if *bits == 0 || *bits > 64 {
                        return Err(format!("{}: min_dhash_bits must be 1 to 64", here()));
                    }
                }
                if subtab_keys.len() > crate::explore_ui::MAX_SUBTAB_KEYS {
                    return Err(format!(
                        "{}: at most {} subtab_keys",
                        here(),
                        crate::explore_ui::MAX_SUBTAB_KEYS
                    ));
                }
                let mut seen_sub = BTreeSet::new();
                for k in subtab_keys {
                    let norm = crate::explore_ui::validate_subtab_key(k)
                        .map_err(|e| format!("{}: {e}", here()))?;
                    if !seen_sub.insert(norm) {
                        return Err(format!("{}: duplicate subtab key {k:?}", here()));
                    }
                }
                if canary_rvas.len() > MAX_CANARIES {
                    return Err(format!(
                        "{}: at most {MAX_CANARIES} explore_ui canary_rvas",
                        here()
                    ));
                }
                let mut seen_rvas = BTreeSet::new();
                for raw in canary_rvas {
                    let rva = parse_rva_value(&Value::String(raw.clone()))
                        .filter(|&r| r > 0)
                        .ok_or_else(|| format!("{}: invalid canary_rva {raw:?}", here()))?;
                    if !seen_rvas.insert(rva) {
                        return Err(format!("{}: duplicate canary_rva {raw:?}", here()));
                    }
                }
                flow.explores += 1;
                if flow.explores > MAX_EXPLORE_STEPS {
                    return Err(format!(
                        "{}: at most {MAX_EXPLORE_STEPS} explore_ui step",
                        here()
                    ));
                }
            }
            Step::VerifyHook {
                goal_id,
                candidate_rva,
                probe,
            } => {
                if let Some(g) = goal_id {
                    let trimmed = g.trim();
                    if trimmed.is_empty()
                        || trimmed != g
                        || g.chars().count() > MAX_GOAL_CHARS
                        || g.chars().any(char::is_control)
                    {
                        return Err(format!(
                            "{}: goal_id must be a goal ID of at most {MAX_GOAL_CHARS} characters",
                            here()
                        ));
                    }
                }
                if candidate_rva.is_some_and(|r| r.0 == 0) {
                    return Err(format!("{}: candidate_rva 0 is no function", here()));
                }
                let (window_ms, min_hits) = match probe {
                    HookProbeKind::CaptureRcx {
                        window_ms,
                        min_hits,
                        ..
                    } => (*window_ms, *min_hits),
                    HookProbeKind::ReturnOverride {
                        value,
                        window_ms,
                        min_hits,
                    } => {
                        if *value > MAX_HOOK_RETURN_OVERRIDE {
                            return Err(format!(
                                "{}: return_override value exceeds limit ({MAX_HOOK_RETURN_OVERRIDE})",
                                here()
                            ));
                        }
                        (*window_ms, *min_hits)
                    }
                };
                if let Some(w) = window_ms {
                    if !(MIN_CANARY_WINDOW_MS..=MAX_CANARY_WINDOW_MS).contains(&w) {
                        return Err(format!(
                            "{}: window_ms is {MIN_CANARY_WINDOW_MS} to {MAX_CANARY_WINDOW_MS}",
                            here()
                        ));
                    }
                }
                if min_hits == Some(0) {
                    return Err(format!("{}: min_hits is at least 1", here()));
                }
                flow.verify_hooks += 1;
                if flow.verify_hooks > MAX_VERIFY_HOOK_STEPS {
                    return Err(format!(
                        "{}: at most {MAX_VERIFY_HOOK_STEPS} verify_hook steps",
                        here()
                    ));
                }
            }
            Step::ConfirmInFreshSession {} => {
                if !flow.promote {
                    return Err(format!(
                        "{}: there is nothing to confirm: promote comes first",
                        here()
                    ));
                }
                flow.confirms += 1;
                if flow.confirms > MAX_CONFIRMS {
                    return Err(format!(
                        "{}: at most {MAX_CONFIRMS} confirm_in_fresh_session steps",
                        here()
                    ));
                }
            }
            Step::Trials { .. }
            | Step::Rank { .. }
            | Step::Freeze { .. }
            | Step::HeldOut { .. }
            | Step::Confirm {}
            | Step::VerifyNow { .. } => {
                crate::action_hunt::check_step(&here(), s, &mut flow.hunt)?;
            }
        }
        Ok(())
    }

    /// The top-level steps a `confirm_in_fresh_session` runs again: from the first one
    /// through the watch.
    #[must_use]
    pub fn rerun(&self) -> &[Step] {
        let end = self
            .steps
            .iter()
            .position(|s| matches!(s, Step::Watch { .. }))
            .map_or(0, |i| i + 1);
        &self.steps[..end]
    }

    /// The steps it stands for once rounds, repeats and the confirmations' second runs are
    /// counted out (each confirmation counts itself and the steps it runs again).
    #[must_use]
    pub fn expanded_len(&self) -> usize {
        let rerun = weight_of(self.rerun());
        self.steps.iter().fold(0usize, |n, s| {
            n.saturating_add(match s {
                Step::ConfirmInFreshSession {} => rerun.saturating_add(1),
                other => other.weight(),
            })
        })
    }

    /// Every step, nested ones included, with its place (`3`, `3.2`).
    #[must_use]
    pub fn all_steps(&self) -> Vec<(String, &Step)> {
        fn walk<'a>(prefix: &str, steps: &'a [Step], out: &mut Vec<(String, &'a Step)>) {
            for (i, s) in steps.iter().enumerate() {
                let path = if prefix.is_empty() {
                    (i + 1).to_string()
                } else {
                    format!("{prefix}.{}", i + 1)
                };
                out.push((path.clone(), s));
                match s {
                    Step::Narrow { each_round, .. } => walk(&path, each_round, out),
                    Step::Watch { during, .. } => walk(&path, during, out),
                    _ => {}
                }
            }
        }
        let mut out = Vec::new();
        walk("", &self.steps, &mut out);
        out
    }

    /// Checks the recipe against the run directions: its states, values and actions are
    /// listed, and no action is one a `never` rule names.
    ///
    /// # Errors
    /// [`Problem::Refused`] for an action a `never` rule names, [`Problem::Invalid`] for
    /// anything the directions do not list.
    pub fn check_with(&self, d: &Directions) -> Result<(), Problem> {
        let states = || {
            d.states
                .iter()
                .map(|s| s.id.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        };
        if d.state(&self.session.screen).is_none() {
            return Err(Problem::Invalid(format!(
                "session.screen {:?} is not a state of the directions: one of {}",
                self.session.screen,
                states()
            )));
        }
        let never = never_actions(d);
        for (path, s) in self.all_steps() {
            match s {
                Step::Goto { state } if d.state(state).is_none() => {
                    return Err(Problem::Invalid(format!(
                        "{}: {state:?} is not a state of the directions: one of {}",
                        at(&path, s),
                        states()
                    )));
                }
                Step::ReadScreen { value, .. } if !d.values.iter().any(|v| &v.id == value) => {
                    return Err(Problem::Invalid(format!(
                        "{}: {value:?} is not a value of the directions{}",
                        at(&path, s),
                        if d.values.is_empty() {
                            ": they list none".to_owned()
                        } else {
                            format!(
                                ": one of {}",
                                d.values
                                    .iter()
                                    .map(|v| v.id.as_str())
                                    .collect::<Vec<_>>()
                                    .join(", ")
                            )
                        }
                    )));
                }
                Step::Action { id, .. } => {
                    if d.action(id).is_none() {
                        return Err(Problem::Invalid(format!(
                            "{}: {id:?} is not an action of the directions",
                            at(&path, s)
                        )));
                    }
                    if never.contains(id) {
                        return Err(Problem::Refused(format!(
                            "{}: a never rule of the directions names {id}, so a recipe never sends it",
                            at(&path, s)
                        )));
                    }
                }
                Step::Walk { .. } | Step::React { .. } => {
                    crate::roam::check_with(&at(&path, s), s, d, &never)?;
                }
                Step::HuntValues { values, .. } => {
                    let invalid =
                        |why: String| Problem::Invalid(format!("{}: {why}", at(&path, s)));
                    let mut scans = 0;
                    for id in values {
                        let v = d.values.iter().find(|v| &v.id == id).ok_or_else(|| {
                            invalid(format!("{id:?} is not a value of the directions"))
                        })?;
                        value_change(v, d, &never).map_err(invalid)?;
                        scans += value_slots(v).map_err(invalid)?.len();
                    }
                    if scans > MAX_HUNT_SCANS {
                        return Err(invalid(format!(
                            "these values take {scans} scans, and one pass holds {MAX_HUNT_SCANS} (a value without a type takes two): hunt fewer, or give their types"
                        )));
                    }
                }
                Step::Trials { wish, repeats, .. } => {
                    crate::action_hunt::check_trials_with(
                        &at(&path, s),
                        wish,
                        *repeats,
                        d,
                        &never,
                    )?;
                    if self.verifies_now() {
                        crate::action_hunt::live_check(wish, d, &never)
                            .map_err(|why| Problem::Invalid(format!("{}: {why}", at(&path, s))))?;
                    }
                }
                Step::Canary {
                    action,
                    after_action,
                    competing,
                    expect_screen,
                    ..
                } => {
                    for id in action
                        .iter()
                        .chain(after_action.iter())
                        .chain(competing.iter())
                    {
                        if d.action(id).is_none() {
                            return Err(Problem::Invalid(format!(
                                "{}: {id:?} is not an action of the directions",
                                at(&path, s)
                            )));
                        }
                        if never.contains(id) {
                            return Err(Problem::Refused(format!(
                                "{}: a never rule of the directions names {id}, so a recipe never sends it",
                                at(&path, s)
                            )));
                        }
                    }
                    if let Some(state) = expect_screen {
                        if d.state(state).is_none() {
                            return Err(Problem::Invalid(format!(
                                "{}: {state:?} is not a state of the directions: one of {}",
                                at(&path, s),
                                states()
                            )));
                        }
                    }
                }
                Step::ProbeField {
                    action,
                    after_action,
                    ..
                } => {
                    for id in action.iter().chain(after_action.iter()) {
                        if d.action(id).is_none() {
                            return Err(Problem::Invalid(format!(
                                "{}: {id:?} is not an action of the directions",
                                at(&path, s)
                            )));
                        }
                        if never.contains(id) {
                            return Err(Problem::Refused(format!(
                                "{}: a never rule of the directions names {id}, so a recipe never sends it",
                                at(&path, s)
                            )));
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }
}

/// Where a step stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Place {
    Top,
    Round,
    During,
}

impl Place {
    const fn word(self) -> &'static str {
        match self {
            Self::Top => "a recipe",
            Self::Round => "each_round",
            Self::During => "during",
        }
    }

    const fn allows(self) -> &'static str {
        match self {
            Self::Top => "any step",
            Self::Round => "goto, read_screen, memscan, action, walk and react",
            Self::During => "goto, read_screen, action, walk and react",
        }
    }
}

fn words(sentence: &str) -> impl Iterator<Item = String> + '_ {
    sentence
        .split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')))
        .map(|w| {
            w.trim_matches(|c| matches!(c, '.' | '_' | '-'))
                .to_ascii_lowercase()
        })
        .filter(|w| !w.is_empty())
}

/// The actions a `never` rule of the directions names: an action whose ID stands in one
/// of the sentences as a word of its own (`Never use spend_all.` names `spend_all`). A
/// recipe never sends them and `goto` never routes through them.
#[must_use]
pub fn never_actions(d: &Directions) -> BTreeSet<String> {
    let said: BTreeSet<String> = d.never.iter().flat_map(|s| words(s)).collect();
    d.actions
        .iter()
        .filter(|a| said.contains(&a.id.to_ascii_lowercase()))
        .map(|a| a.id.clone())
        .collect()
}

/// The fewest listed actions from `from` (`None`: a screen nobody recognised, where only
/// actions from `*` may be taken) to `to`, never one of `never` and never one that ends
/// in `?`. Empty when already there; `None` when there is no way.
#[must_use]
pub fn route<'a>(
    d: &'a Directions,
    from: Option<&str>,
    to: &str,
    never: &BTreeSet<String>,
) -> Option<Vec<&'a Action>> {
    if from == Some(to) {
        return Some(Vec::new());
    }
    let mut came: BTreeMap<&str, (Option<&str>, &Action)> = BTreeMap::new();
    let mut queue: VecDeque<Option<&str>> = VecDeque::from([from]);
    while let Some(at) = queue.pop_front() {
        let legal = d.actions.iter().filter(|a| {
            (a.from == ANY_STATE || Some(a.from.as_str()) == at) && !never.contains(&a.id)
        });
        for a in legal {
            let next = a.to.as_str();
            if next == UNKNOWN_STATE || Some(next) == from || came.contains_key(next) {
                continue;
            }
            came.insert(next, (at, a));
            if next == to {
                let mut path = Vec::new();
                let mut cur = Some(to);
                while let Some(c) = cur {
                    let Some((prev, action)) = came.get(c) else {
                        break;
                    };
                    path.push(*action);
                    cur = *prev;
                }
                path.reverse();
                return Some(path);
            }
            queue.push_back(Some(next));
        }
    }
    None
}

/// The starter recipe of a live harvest: one `harvest` step, for a build whose code is
/// readable on disk but whose names and registries are built when the game starts (Unreal
/// Engine's reflection, registration tables filled at start-up), so the offline catalog is
/// thin. `session.screen` is the directions' start state; the harvest sends no input.
#[must_use]
pub fn harvest_starter(d: &Directions) -> Recipe {
    Recipe {
        schema: RECIPE_SCHEMA.to_owned(),
        goal: HARVEST_GOAL.to_owned(),
        session: SessionSpec {
            screen: d.start.clone(),
        },
        steps: vec![Step::Harvest {}],
    }
}

/// When to take the harvest starter, for the model.
pub const HARVEST_WHEN: &str = "Use it when recon's thin_catalog share is low (the names and registries are built when the game starts, not stored in the file) and recon found no opaque code range. A live harvest launches the game for a short session with the owner's consent and merges what the running game built into the offline catalog. Autopilot never takes one of a build with any opaque (packed or encrypted) code section: the tool refuses it with the protected-code rule.";

/// How the directions say a value can be changed.
#[derive(Debug, Clone, Copy)]
pub struct ValueChange<'a> {
    /// The action that changes it.
    pub action: &'a Action,
    /// How the change filters a scan.
    pub filter: Filter,
    /// By how much, when the directions say.
    pub by: Option<f64>,
}

/// The first change of `value` a recipe may use: its action is listed, no `never` rule
/// names it, and a scan can filter by what it does.
///
/// # Errors
/// Why there is none.
pub fn value_change<'a>(
    value: &'a ScreenValue,
    d: &'a Directions,
    never: &BTreeSet<String>,
) -> Result<ValueChange<'a>, String> {
    let mut skipped = Vec::new();
    let mut chosen = None;
    for change in &value.changes {
        let Some(action) = d.action(&change.action) else {
            skipped.push(format!("{} is not a listed action", change.action));
            continue;
        };
        if never.contains(&action.id) {
            skipped.push(format!("a never rule names {}", action.id));
            continue;
        }
        let Some(filter) = Filter::from_change_op(&change.op) else {
            skipped.push(format!(
                "{} changes it by {:?}, which no scan filters",
                action.id, change.op
            ));
            continue;
        };
        chosen = Some((action, filter, change.by));
        break;
    }
    let Some((action, filter, by)) = chosen else {
        return Err(format!(
            "value {} lists no action that changes it{}, so there is no starter recipe: the directions need a changes entry, or write your own recipe",
            value.id,
            if skipped.is_empty() {
                String::new()
            } else {
                format!(" that a recipe may send ({})", skipped.join("; "))
            }
        ));
    };
    Ok(ValueChange { action, filter, by })
}

/// The types a `hunt_values` step scans for `value`: its own, or a whole number and a float
/// when the directions give none.
///
/// # Errors
/// The directions give a type no scan knows.
pub fn value_slots(value: &ScreenValue) -> Result<Vec<ScanType>, String> {
    match &value.ty {
        Some(t) => Ok(vec![ScanType::parse(t)?]),
        None => Ok(vec![ScanType::I32, ScanType::F32]),
    }
}

/// The recipe that hunts several values at once, for the directions values `ids`. They must
/// change from one screen, so the first usable value's screen decides. Comes with the values
/// left out and why.
///
/// # Errors
/// No value can be hunted.
pub fn starter_values(
    ids: &[String],
    d: &Directions,
) -> Result<(Recipe, Vec<(String, String)>), String> {
    let never = never_actions(d);
    let mut left_out = Vec::new();
    let mut values = Vec::new();
    let mut screen: Option<String> = None;
    let mut scans = 0;
    for id in ids {
        let taken = d
            .values
            .iter()
            .find(|v| &v.id == id)
            .ok_or_else(|| "the run directions list no such value".to_owned())
            .and_then(|v| {
                let change = value_change(v, d, &never)?;
                let from = if change.action.from == ANY_STATE {
                    d.start.clone()
                } else {
                    change.action.from.clone()
                };
                Ok((from, value_slots(v)?.len()))
            });
        match taken {
            Err(why) => left_out.push((id.clone(), why)),
            Ok((from, _)) if screen.as_ref().is_some_and(|s| *s != from) => left_out.push((
                id.clone(),
                format!("it changes from {from}: hunt it in a recipe of its own"),
            )),
            Ok((_, n)) if scans + n > MAX_HUNT_SCANS => left_out.push((
                id.clone(),
                format!("one pass holds {MAX_HUNT_SCANS} scans: hunt it in the next recipe"),
            )),
            Ok((from, n)) => {
                screen.get_or_insert(from);
                scans += n;
                values.push(id.clone());
            }
        }
    }
    let (Some(screen), Some(goal)) = (screen, values.first().cloned()) else {
        return Err(if left_out.is_empty() {
            "there is no open goal that is a value of the run directions".to_owned()
        } else {
            format!(
                "no value can be hunted: {}",
                left_out
                    .iter()
                    .map(|(id, why)| format!("{id}: {why}"))
                    .collect::<Vec<_>>()
                    .join("; ")
            )
        });
    };
    let recipe = Recipe {
        schema: RECIPE_SCHEMA.to_owned(),
        goal,
        session: SessionSpec { screen },
        steps: vec![Step::HuntValues {
            values,
            max_rounds: None,
        }],
    };
    recipe.check()?;
    recipe.check_with(d).map_err(|p| p.text().to_owned())?;
    Ok((recipe, left_out))
}

/// The starter value hunt for `goal`, a value the run directions list (`values[].id`):
/// read it, scan for it, change it with the first listed action that changes it (from the
/// state that action is taken in), narrow by the change the directions give, watch the
/// writes, promote the writer and confirm it in a fresh session.
///
/// # Errors
/// Why there is no starter: the directions list no such value, no action that changes it,
/// or only actions a `never` rule names. The model then writes its own recipe.
pub fn starter(goal: &str, d: &Directions) -> Result<Recipe, String> {
    let value = d.values.iter().find(|v| v.id == goal).ok_or_else(|| {
        format!(
            "the run directions list no value with ID {goal} ({}), so there is no starter recipe: write your own, with read_screen steps for a value the directions list",
            if d.values.is_empty() {
                "they list none".to_owned()
            } else {
                format!(
                    "they list {}",
                    d.values
                        .iter()
                        .map(|v| v.id.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            }
        )
    })?;
    let never = never_actions(d);
    let ValueChange { action, filter, by } = value_change(value, d, &never)?;
    let from = if action.from == ANY_STATE {
        d.start.clone()
    } else {
        action.from.clone()
    };
    let ty = match &value.ty {
        Some(t) => ScanType::parse(t)?,
        None => DEFAULT_TYPE,
    };
    let back = (action.to != from).then(|| Step::Goto {
        state: from.clone(),
    });
    let act = Step::Action {
        id: action.id.clone(),
        repeats: None,
    };
    let read = |var: &str| Step::ReadScreen {
        value: goal.to_owned(),
        var: var.to_owned(),
    };
    let mut each_round: Vec<Step> = back.iter().cloned().collect();
    each_round.extend([
        act.clone(),
        read("v1"),
        Step::Memscan {
            filter,
            value: by.filter(|_| filter.by_amount()).map(Expr::Number),
            ty: None,
            min: None,
            max: None,
        },
    ]);
    let mut during: Vec<Step> = back.into_iter().collect();
    during.extend([act, read("v2")]);
    let recipe = Recipe {
        schema: RECIPE_SCHEMA.to_owned(),
        goal: goal.to_owned(),
        session: SessionSpec { screen: from },
        steps: vec![
            read("v0"),
            Step::Memscan {
                filter: Filter::Exact,
                value: Some(Expr::Var("v0".into())),
                ty: Some(ty),
                min: None,
                max: None,
            },
            Step::Narrow {
                until_at_most: u32::try_from(MAX_WATCHED).unwrap_or(4),
                max_rounds: STARTER_ROUNDS,
                each_round,
            },
            Step::Watch {
                kind: WatchKind::Write,
                seconds: STARTER_WATCH_SECONDS,
                during,
            },
            Step::Promote {
                to: PromoteTo::FieldInsn,
                insn_rva: None,
            },
            Step::ConfirmInFreshSession {},
        ],
    };
    recipe.check()?;
    recipe.check_with(d).map_err(|p| p.text().to_owned())?;
    Ok(recipe)
}

/// Builds a starter passive execution-canary recipe for a `Function` `Lead` goal with an
/// active candidate RVA:
/// * `differential` when a usable wish in `d` matches the goal (by ID or domain),
/// * `boot` when the goal is a startup registrar (`RegistryMine` or `registry`/`registrar`/`init`),
/// * `cadence` otherwise (continuous tick/render/update functions).
///
/// Up to 3 distinct non-zero rival RVAs (excluding the candidate) are armed simultaneously.
///
/// # Errors
/// When the goal is not a `Function` goal or has no active candidate RVA yet.
pub fn starter_canary(
    goal: &sledgehammer_discover::goals::Goal,
    d: &Directions,
    rivals: &[u32],
) -> Result<Recipe, String> {
    if goal.kind != sledgehammer_scan::TargetKind::Function {
        return Err(format!(
            "goal {} is a {} goal; canary starters apply to Function goals only",
            goal.id,
            goal.kind.as_str()
        ));
    }
    let Some(cand_rva) = goal.candidate.as_ref().and_then(|c| c.rva) else {
        return Err(format!(
            "goal {} has no candidate RVA yet: propose_candidate before building a canary starter",
            goal.id
        ));
    };
    let mut rival_rvas = Vec::new();
    for &r in rivals {
        if r != 0 && r != cand_rva && !rival_rvas.contains(&FnRva(r)) {
            rival_rvas.push(FnRva(r));
            if rival_rvas.len() == MAX_CANARIES - 1 {
                break;
            }
        }
    }
    let never = never_actions(d);

    // 1. Differential canary when a usable wish in the run directions matches this goal.
    if let Ok(Some((wish, _))) = crate::action_hunt::matching_wish(goal, d) {
        if let Some(act_id) = wish.action.as_deref() {
            if let Some(act) = d.action(act_id) {
                if !never.contains(act_id) {
                    let screen = if act.from == ANY_STATE {
                        d.start.clone()
                    } else {
                        act.from.clone()
                    };
                    let competing: Vec<String> = wish
                        .competing
                        .iter()
                        .filter(|c| *c != act_id && d.action(c).is_some() && !never.contains(*c))
                        .take(MAX_CANARY_COMPETING)
                        .cloned()
                        .collect();
                    let expect_screen =
                        (act.to != UNKNOWN_STATE && act.to != screen).then(|| act.to.clone());
                    let after_action = expect_screen.as_deref().and_then(|to_state| {
                        d.actions
                            .iter()
                            .find(|a| {
                                a.from == to_state && a.to == screen && !never.contains(&a.id)
                            })
                            .map(|a| a.id.clone())
                    });
                    let recipe = Recipe {
                        schema: RECIPE_SCHEMA.to_owned(),
                        goal: goal.id.clone(),
                        session: SessionSpec { screen },
                        steps: vec![Step::Canary {
                            goal_id: None,
                            candidate_rva: Some(FnRva(cand_rva)),
                            rivals: rival_rvas,
                            mode: CanaryMode::Differential,
                            action: Some(act_id.to_owned()),
                            after_action,
                            competing,
                            expect_screen,
                            repeats: Some(DEFAULT_CANARY_REPEATS),
                            window_ms: Some(DEFAULT_CANARY_WINDOW_MS),
                            min_hits: Some(1),
                            max_hits: None,
                        }],
                    };
                    recipe.check()?;
                    recipe.check_with(d).map_err(|p| p.text().to_owned())?;
                    return Ok(recipe);
                }
            }
        }
    }

    // 2. Boot canary for startup registrars (RegistryMine or registry/registrar/init IDs).
    let id_lower = goal.id.to_ascii_lowercase();
    let is_startup = goal.playbook == sledgehammer_discover::goals::Playbook::RegistryMine
        || id_lower.contains("registrar")
        || id_lower.contains("registry")
        || id_lower.contains("startup")
        || id_lower.ends_with(".init");
    let step = if is_startup {
        Step::Canary {
            goal_id: None,
            candidate_rva: Some(FnRva(cand_rva)),
            rivals: rival_rvas,
            mode: CanaryMode::Boot,
            action: None,
            after_action: None,
            competing: Vec::new(),
            expect_screen: None,
            repeats: None,
            window_ms: None,
            min_hits: Some(1),
            max_hits: None,
        }
    } else {
        // 3. Cadence canary for continuous engine / tick / render functions.
        Step::Canary {
            goal_id: None,
            candidate_rva: Some(FnRva(cand_rva)),
            rivals: rival_rvas,
            mode: CanaryMode::Cadence,
            action: None,
            after_action: None,
            competing: Vec::new(),
            expect_screen: None,
            repeats: None,
            window_ms: Some(1_500),
            min_hits: Some(10),
            max_hits: None,
        }
    };
    let recipe = Recipe {
        schema: RECIPE_SCHEMA.to_owned(),
        goal: goal.id.clone(),
        session: SessionSpec {
            screen: d.start.clone(),
        },
        steps: vec![step],
    };
    recipe.check()?;
    recipe.check_with(d).map_err(|p| p.text().to_owned())?;
    Ok(recipe)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn directions(values: &Value, never: &Value) -> Directions {
        Directions::parse(
            json!({
                "schema": "sledgehammer.run-directions/1",
                "id": "shop-test",
                "version": 1,
                "maintained_in": "the recipe tests",
                "game": { "title": "test-shop", "exe": "Shop.exe" },
                "mode": "Single player.",
                "never": never,
                "states": [
                    { "id": "title", "looks_like": "The title menu." },
                    { "id": "hud", "looks_like": "The game with the wallet shown." },
                    { "id": "shop", "looks_like": "The shop." }
                ],
                "start": "hud",
                "boot": "title",
                "actions": [
                    { "id": "continue", "from": "title", "to": "hud", "steps": [{ "press": "ENTER" }], "settle_ms": 500 },
                    { "id": "shop.open", "from": "hud", "to": "shop", "steps": [{ "press": "B" }], "settle_ms": 500 },
                    { "id": "shop.close", "from": "shop", "to": "hud", "steps": [{ "press": "B" }], "settle_ms": 500 },
                    { "id": "spend", "from": "hud", "to": "hud", "steps": [{ "press": "P" }], "settle_ms": 500 },
                    { "id": "buy", "from": "shop", "to": "hud", "steps": [{ "press": "ENTER" }], "settle_ms": 500 },
                    { "id": "spend_all", "from": "hud", "to": "hud", "steps": [{ "press": "O" }], "settle_ms": 500 },
                    { "id": "back", "from": "*", "to": "?", "steps": [{ "press": "ESC" }], "settle_ms": 500 }
                ],
                "wishes": [],
                "values": values
            })
            .to_string()
            .as_bytes(),
        )
        .unwrap()
    }

    fn money(changes: &Value) -> Value {
        json!([{ "id": "player.money", "shown": "Top right of the HUD.", "type": "i32", "changes": changes }])
    }

    fn never() -> Value {
        json!(["Never use spend_all: it empties the wallet."])
    }

    fn recipe(steps: &Value) -> Value {
        json!({
            "schema": RECIPE_SCHEMA,
            "goal": "player.money",
            "session": { "screen": "hud" },
            "steps": steps,
        })
    }

    fn scan() -> Value {
        json!([
            { "do": "read_screen", "value": "player.money", "as": "v0" },
            { "do": "memscan", "filter": "exact", "value": "$v0", "type": "i32" }
        ])
    }

    fn with(extra: &Value) -> Value {
        let mut steps = scan().as_array().unwrap().clone();
        steps.extend(extra.as_array().unwrap().iter().cloned());
        recipe(&Value::Array(steps))
    }

    fn err(v: &Value) -> String {
        Recipe::from_value(v).unwrap_err()
    }

    #[test]
    fn starter_hunts_the_value_from_the_state_its_action_starts_in() {
        let d = directions(
            &money(&json!([{ "action": "spend", "op": "decreased_by", "by": 20 }])),
            &never(),
        );
        let r = starter("player.money", &d).unwrap();
        assert_eq!(r.session.screen, "hud");
        let v = serde_json::to_value(&r).unwrap();
        assert_eq!(
            v["steps"],
            json!([
                { "do": "read_screen", "value": "player.money", "as": "v0" },
                { "do": "memscan", "filter": "exact", "value": "$v0", "type": "i32" },
                { "do": "narrow", "until_at_most": 4, "max_rounds": 6, "each_round": [
                    { "do": "action", "id": "spend" },
                    { "do": "read_screen", "value": "player.money", "as": "v1" },
                    { "do": "memscan", "filter": "decreased_by", "value": 20 }
                ]},
                { "do": "watch", "kind": "write", "seconds": 20, "during": [
                    { "do": "action", "id": "spend" },
                    { "do": "read_screen", "value": "player.money", "as": "v2" }
                ]},
                { "do": "promote", "to": "field_insn" },
                { "do": "confirm_in_fresh_session" }
            ])
        );
        // What it writes reads back as the same recipe.
        assert_eq!(Recipe::from_value(&v).unwrap(), r);
        r.check_with(&d).unwrap();
    }

    #[test]
    fn starter_goes_back_between_rounds_and_skips_never_actions() {
        let d = directions(
            &money(&json!([
                { "action": "spend_all", "op": "decreased" },
                { "action": "buy", "op": "decreased" }
            ])),
            &never(),
        );
        let r = starter("player.money", &d).unwrap();
        // spend_all is named by a never rule; buy starts in the shop and ends in the HUD.
        assert_eq!(r.session.screen, "shop");
        let v = serde_json::to_value(&r).unwrap();
        assert_eq!(
            v["steps"][2]["each_round"][0],
            json!({ "do": "goto", "state": "shop" })
        );
        assert_eq!(
            v["steps"][2]["each_round"][3],
            json!({ "do": "memscan", "filter": "decreased" })
        );
        assert_eq!(
            v["steps"][3]["during"][0],
            json!({ "do": "goto", "state": "shop" })
        );
        assert!(r.expanded_len() <= MAX_STEPS, "{}", r.expanded_len());

        // A value with no type is scanned as i32.
        let d = directions(
            &json!([{ "id": "player.ammo", "shown": "HUD", "changes": [{ "action": "spend", "op": "decreased_by", "by": 1 }] }]),
            &json!([]),
        );
        let v = serde_json::to_value(starter("player.ammo", &d).unwrap()).unwrap();
        assert_eq!(v["steps"][1]["type"], "i32");
    }

    #[test]
    fn starter_says_why_there_is_none() {
        let d = directions(&money(&json!([])), &never());
        let e = starter("player.health", &d).unwrap_err();
        assert!(e.contains("no value with ID player.health"), "{e}");
        assert!(e.contains("player.money"), "{e}");
        let e = starter("player.money", &d).unwrap_err();
        assert!(e.contains("lists no action that changes it"), "{e}");
        let d = directions(
            &money(&json!([{ "action": "spend_all", "op": "decreased" }])),
            &never(),
        );
        let e = starter("player.money", &d).unwrap_err();
        assert!(e.contains("a never rule names spend_all"), "{e}");
        let d = directions(&json!([]), &never());
        assert!(starter("player.money", &d)
            .unwrap_err()
            .contains("they list none"));
    }

    #[test]
    fn unknown_fields_and_step_kinds_are_refused() {
        let mut v = with(&json!([]));
        v["save"] = json!("rehearsal-01");
        assert!(err(&v).contains("unknown field"), "{}", err(&v));
        let mut v = with(&json!([]));
        v["session"]["save"] = json!("rehearsal-01");
        assert!(err(&v).contains("unknown field `save`"), "{}", err(&v));
        let v = with(&json!([{ "do": "action", "id": "spend", "wait_s": 3 }]));
        assert!(err(&v).contains("unknown field `wait_s`"), "{}", err(&v));
        let v = with(&json!([{ "do": "watch", "writes": true, "seconds": 20 }]));
        assert!(err(&v).contains("writes"), "{}", err(&v));
        let v = with(&json!([{ "do": "teleport", "to": "shop" }]));
        assert!(
            err(&v).contains("unknown variant `teleport`"),
            "{}",
            err(&v)
        );
        let v = with(&json!([{ "do": "confirm_in_fresh_session", "now": true }]));
        assert!(err(&v).contains("unknown field `now`"), "{}", err(&v));
        let mut v = with(&json!([]));
        v["schema"] = json!("sledgehammer.live-recipe/2");
        assert!(err(&v).contains("schema must be"), "{}", err(&v));
    }

    #[test]
    fn values_are_numbers_variables_or_one_sum_or_difference() {
        for ok in [
            json!(1234),
            json!(-5.5),
            json!("$v0"),
            json!("$v0-$v1"),
            json!("$v0+$v1"),
        ] {
            Expr::parse(&ok).unwrap();
        }
        for bad in [
            json!("$v0 - $v1"),
            json!("$v0-20"),
            json!("$v0*2"),
            json!("($v0)"),
            json!("v0"),
            json!("$V0"),
            json!("$v0-$v1-$v2"),
            json!("1234"),
            json!(true),
            json!([1, 2]),
        ] {
            assert!(Expr::parse(&bad).is_err(), "{bad} parsed");
        }
        let e = Expr::parse(&json!("$v0-$v1")).unwrap();
        let vars = |n: &str| match n {
            "v0" => Some(1234.0),
            "v1" => Some(1214.0),
            _ => None,
        };
        assert!((e.eval(vars).unwrap() - 20.0).abs() < f64::EPSILON);
        assert!(Expr::parse(&json!("$v2"))
            .unwrap()
            .eval(vars)
            .unwrap_err()
            .contains("$v2 has no number yet"));

        // A variable is read before it is used.
        let v = with(&json!([
            { "do": "narrow", "until_at_most": 1, "max_rounds": 3, "each_round": [
                { "do": "action", "id": "spend" },
                { "do": "memscan", "filter": "decreased_by", "value": "$v0-$v1" },
                { "do": "read_screen", "value": "player.money", "as": "v1" }
            ]}
        ]));
        assert!(err(&v).contains("$v1 is not read before it"), "{}", err(&v));
        let v = with(&json!([{ "do": "memscan", "filter": "exact", "value": "$v0 - 1" }]));
        assert!(err(&v).contains("a value is a number"), "{}", err(&v));
    }

    #[test]
    fn scans_take_the_fields_their_filter_needs() {
        let first = |f: &Value| recipe(&json!([f]));
        assert!(
            err(&first(&json!({ "do": "memscan", "filter": "decreased" })))
                .contains("no scan to narrow yet")
        );
        assert!(err(&first(
            &json!({ "do": "memscan", "filter": "decreased", "type": "i32" })
        ))
        .contains("filters exact, range or any, not decreased"));
        assert!(err(&first(
            &json!({ "do": "memscan", "filter": "exact", "type": "i32" })
        ))
        .contains("exact needs a value"));
        assert!(err(&first(
            &json!({ "do": "memscan", "filter": "range", "type": "i32", "min": 1 })
        ))
        .contains("range needs min and max"));
        assert!(err(&first(
            &json!({ "do": "memscan", "filter": "range", "type": "i32", "min": 9, "max": 1 })
        ))
        .contains("min is above max"));
        assert!(err(&first(
            &json!({ "do": "memscan", "filter": "any", "type": "i32", "value": 3 })
        ))
        .contains("any takes no value"));
        assert!(err(&first(
            &json!({ "do": "memscan", "filter": "exact", "type": "i128", "value": 3 })
        ))
        .contains("unknown variant `i128`"));
        Recipe::from_value(&first(
            &json!({ "do": "memscan", "filter": "range", "type": "f32", "min": 0, "max": 100 }),
        ))
        .unwrap();
        let v = with(&json!([{ "do": "memscan", "filter": "range" }]));
        assert!(err(&v).contains("range starts a scan"), "{}", err(&v));
        let v = with(&json!([{ "do": "memscan", "filter": "changed", "value": 3 }]));
        assert!(err(&v).contains("changed takes no value"), "{}", err(&v));
        // A _by scan may leave its value out: the runner takes the screen's change.
        Recipe::from_value(&with(
            &json!([{ "do": "memscan", "filter": "decreased_by" }]),
        ))
        .unwrap();
    }

    #[test]
    fn limits_and_order_hold() {
        let round = json!([
            { "do": "action", "id": "spend" },
            { "do": "read_screen", "value": "player.money", "as": "v1" },
            { "do": "memscan", "filter": "decreased_by", "value": "$v0-$v1" }
        ]);
        let narrow = |rounds: u32| json!({ "do": "narrow", "until_at_most": 1, "max_rounds": rounds, "each_round": round });
        assert!(err(&with(&json!([narrow(13)]))).contains("max_rounds is 1 to 12"));
        Recipe::from_value(&with(&json!([narrow(12)]))).unwrap();
        let watch = |s: u32| json!({ "do": "watch", "kind": "write", "seconds": s });
        assert!(err(&with(&json!([watch(121)]))).contains("seconds is 1 to 120"));
        assert!(err(&with(&json!([watch(0)]))).contains("seconds is 1 to 120"));
        assert!(err(&with(
            &json!([{ "do": "watch", "kind": "read", "seconds": 5 }])
        ))
        .contains("unknown variant `read`"));
        let promote = json!({ "do": "promote", "to": "field_insn" });
        let confirm = json!({ "do": "confirm_in_fresh_session" });
        assert!(err(&with(&json!([promote]))).contains("one promote, after the watch"));
        assert!(err(&with(&json!([watch(5), confirm]))).contains("promote comes first"));
        let ok = with(&json!([watch(5), promote, confirm, confirm, confirm]));
        Recipe::from_value(&ok).unwrap();
        let four = with(&json!([
            watch(5),
            promote,
            confirm,
            confirm,
            confirm,
            confirm
        ]));
        assert!(err(&four).contains("at most 3 confirm_in_fresh_session"));
        assert!(err(&with(&json!([watch(5), watch(5)]))).contains("one watch"));

        // 64 steps once counted out: 2 + (1 + 12 * 3) + ... grows past it.
        let big = with(&json!([narrow(12), watch(5), promote, confirm]));
        let e = err(&big);
        assert!(e.contains("counted out; at most 64"), "{e}");
        let v = with(&json!([{ "do": "action", "id": "spend", "repeats": 63 }]));
        assert!(err(&v).contains("at most 64"));
        let v = with(&json!([{ "do": "action", "id": "spend", "repeats": 0 }]));
        assert!(err(&v).contains("repeats is at least 1"));

        // Where steps may stand.
        let v = with(
            &json!([{ "do": "narrow", "until_at_most": 1, "max_rounds": 2, "each_round": [
                { "do": "memscan", "filter": "decreased" }, watch(5)
            ]}]),
        );
        assert!(err(&v).contains("each_round holds only"), "{}", err(&v));
        let v = with(
            &json!([{ "do": "watch", "kind": "write", "seconds": 5, "during": [
                { "do": "memscan", "filter": "decreased" }
            ]}]),
        );
        assert!(err(&v).contains("during holds only"), "{}", err(&v));
        let v = with(
            &json!([{ "do": "narrow", "until_at_most": 1, "max_rounds": 2, "each_round": [
                { "do": "action", "id": "spend" }
            ]}]),
        );
        assert!(
            err(&v).contains("each_round needs a memscan"),
            "{}",
            err(&v)
        );
        let v = with(
            &json!([{ "do": "narrow", "until_at_most": 1, "max_rounds": 2, "each_round": [
                { "do": "memscan", "filter": "exact", "value": 3, "type": "i32" }
            ]}]),
        );
        assert!(
            err(&v).contains("starts the scan again every round"),
            "{}",
            err(&v)
        );
    }

    #[test]
    fn the_directions_decide_states_values_actions_and_never() {
        let d = directions(
            &money(&json!([{ "action": "spend", "op": "decreased_by", "by": 20 }])),
            &never(),
        );
        let check = |v: &Value| Recipe::from_value(v).unwrap().check_with(&d);
        assert_eq!(
            check(&with(&json!([{ "do": "action", "id": "spend" }]))),
            Ok(())
        );
        match check(&with(&json!([{ "do": "action", "id": "spend_all" }]))) {
            Err(Problem::Refused(t)) => {
                assert!(t.starts_with("step 3 (action)"), "{t}");
                assert!(t.contains("never rule"), "{t}");
            }
            other => panic!("{other:?}"),
        }
        match check(&with(&json!([{ "do": "action", "id": "fly" }]))) {
            Err(Problem::Invalid(t)) => assert!(t.contains("not an action"), "{t}"),
            other => panic!("{other:?}"),
        }
        match check(&with(&json!([{ "do": "goto", "state": "garage" }]))) {
            Err(Problem::Invalid(t)) => assert!(t.contains("not a state"), "{t}"),
            other => panic!("{other:?}"),
        }
        let mut v = with(&json!([]));
        v["steps"][0]["value"] = json!("player.ammo");
        match check(&v) {
            Err(Problem::Invalid(t)) => assert!(t.contains("not a value"), "{t}"),
            other => panic!("{other:?}"),
        }
        let mut v = with(&json!([]));
        v["session"]["screen"] = json!("garage");
        assert!(matches!(check(&v), Err(Problem::Invalid(_))));
    }

    #[test]
    fn never_rules_name_actions_as_whole_words_and_routes_avoid_them() {
        let mut d = directions(
            &money(&json!([])),
            &json!([
                "Never use spend_all.",
                "Never buy anything in the premium shop (`shop.premium`)."
            ]),
        );
        let never = never_actions(&d);
        assert_eq!(
            never.iter().map(String::as_str).collect::<Vec<_>>(),
            vec!["buy", "spend_all"]
        );
        // `spend` is not named by `spend_all`.
        assert!(!never.contains("spend"));
        let r = route(&d, Some("shop"), "hud", &never).unwrap();
        assert_eq!(
            r.iter().map(|a| a.id.as_str()).collect::<Vec<_>>(),
            vec!["shop.close"]
        );
        // Without shop.close the only way out of the shop is buy, which a rule names.
        d.actions.retain(|a| a.id != "shop.close");
        assert!(route(&d, Some("shop"), "hud", &never).is_none());
        assert!(route(&d, Some("shop"), "hud", &BTreeSet::new()).is_some());
        // From an unknown screen only actions from `*` that end somewhere known lead on.
        assert!(route(&d, None, "hud", &never).is_none());
        assert!(route(&d, Some("hud"), "hud", &never).unwrap().is_empty());
    }

    #[test]
    fn a_mutate_step_needs_a_value_read_and_an_address_to_work_on() {
        // After a scan: no address needed. Its fields come back as written.
        let r = Recipe::from_value(&with(&json!([
            { "do": "mutate" },
            { "do": "mutate", "addr": "0x2000001130", "test": 99, "type": "i32" },
            { "do": "mutate", "test": "$v0+$v0" }
        ])))
        .unwrap();
        assert_eq!(
            serde_json::to_value(&r).unwrap()["steps"][3]["addr"],
            "0x2000001130"
        );
        assert_eq!(r.steps[2].kind(), "mutate");
        assert_eq!(r.expanded_len(), 5);

        // No scan and no address: nothing to take the address from.
        let steps = json!([
            { "do": "read_screen", "value": "player.money", "as": "v0" },
            { "do": "mutate" }
        ]);
        assert!(err(&recipe(&steps)).contains("no scan to take the address from"));
        // A named address needs no scan, but the screen is read first.
        let steps = json!([{ "do": "mutate", "addr": "0x2000001130" }]);
        assert!(err(&recipe(&steps)).contains("a read_screen step comes first"));
        let steps = json!([
            { "do": "read_screen", "value": "player.money", "as": "v0" },
            { "do": "mutate", "addr": "0x2000001130" }
        ]);
        Recipe::from_value(&recipe(&steps)).unwrap();

        // Bad fields.
        for (step, said) in [
            (
                json!({ "do": "mutate", "addr": "2000001130" }),
                "hex address",
            ),
            (json!({ "do": "mutate", "addr": "0x0" }), "hex address"),
            (json!({ "do": "mutate", "test": "$nope" }), "$nope"),
            (
                json!({ "do": "mutate", "type": "i128" }),
                "not a live recipe",
            ),
            (json!({ "do": "mutate", "value": 3 }), "unknown field"),
        ] {
            assert!(err(&with(&json!([step]))).contains(said), "{said}");
        }
        // At most three, and never inside a round or a watch.
        let four =
            json!([{ "do": "mutate" }, { "do": "mutate" }, { "do": "mutate" }, { "do": "mutate" }]);
        assert!(err(&with(&four)).contains("at most 3 mutate steps"));
        let narrow = json!([{ "do": "narrow", "until_at_most": 1, "max_rounds": 2, "each_round": [
            { "do": "action", "id": "spend" }, { "do": "mutate" },
            { "do": "memscan", "filter": "changed" }
        ] }]);
        assert!(err(&with(&narrow)).contains("each_round holds only"));
        let watch = json!([{ "do": "watch", "kind": "write", "seconds": 5, "during": [{ "do": "mutate" }] }]);
        assert!(err(&with(&watch)).contains("during holds only"));
    }

    #[test]
    fn canary_step_validates_modes_rivals_bounds_and_never_actions() {
        let diff = Recipe::from_value(&recipe(&json!([
            {
                "do": "canary",
                "mode": "differential",
                "candidate_rva": "0x1000",
                "rivals": ["0x2000", "0x3000"],
                "action": "shop.open",
                "after_action": "shop.close",
                "competing": ["spend"],
                "expect_screen": "shop",
                "repeats": 2,
                "window_ms": 200,
                "min_hits": 1,
                "max_hits": 10
            }
        ])))
        .unwrap();
        assert!(diff.has_canary());
        assert!(!diff.is_cadence_only());
        assert_eq!(diff.steps[0].kind(), "canary");
        assert_eq!(diff.expanded_len(), 2);

        let cadence = Recipe::from_value(&recipe(&json!([
            {
                "do": "canary",
                "mode": "cadence",
                "rivals": ["0x2000"],
                "window_ms": 500,
                "min_hits": 10,
                "max_hits": 120
            }
        ])))
        .unwrap();
        assert!(cadence.has_canary());
        assert!(cadence.is_cadence_only());
        assert_eq!(cadence.expanded_len(), 1);

        for (step, said) in [
            (
                json!({ "do": "canary", "mode": "differential" }),
                "differential canary requires an action",
            ),
            (
                json!({ "do": "canary", "mode": "cadence", "action": "shop.open" }),
                "cadence canary takes no action",
            ),
            (
                json!({ "do": "canary", "mode": "cadence", "rivals": ["0x1", "0x2", "0x3", "0x4"] }),
                "at most 3 rivals",
            ),
            (
                json!({ "do": "canary", "mode": "cadence", "candidate_rva": "0x1000", "rivals": ["0x1000"] }),
                "duplicate or candidate-matching rival RVA",
            ),
            (
                json!({ "do": "canary", "mode": "cadence", "window_ms": 10 }),
                "window_ms is",
            ),
            (
                json!({ "do": "canary", "mode": "cadence", "min_hits": 0 }),
                "min_hits is at least 1",
            ),
            (
                json!({ "do": "canary", "mode": "cadence", "min_hits": 5, "max_hits": 4 }),
                "max_hits is below min_hits",
            ),
            (
                json!({ "do": "canary", "mode": "differential", "action": "shop.open", "competing": ["shop.open"] }),
                "cannot equal action",
            ),
        ] {
            let got = err(&recipe(&json!([step])));
            assert!(got.contains(said), "expected {said:?} in {got:?}");
        }

        // `never` rules and directions validation apply to action / after_action / competing / expect_screen.
        let d = directions(&money(&json!([])), &json!(["Never use spend_all."]));
        assert!(diff.check_with(&d).is_ok());
        let forbidden = Recipe::from_value(&recipe(&json!([
            { "do": "canary", "mode": "differential", "action": "spend_all" }
        ])))
        .unwrap();
        assert!(matches!(forbidden.check_with(&d), Err(Problem::Refused(_))));
        let bad_screen = Recipe::from_value(&recipe(&json!([
            { "do": "canary", "mode": "differential", "action": "shop.open", "expect_screen": "nowhere" }
        ])))
        .unwrap();
        assert!(matches!(
            bad_screen.check_with(&d),
            Err(Problem::Invalid(_))
        ));

        // Boot mode: passive, no action/window_ms/repeats/competing allowed.
        let boot = Recipe::from_value(&recipe(&json!([
            {
                "do": "canary",
                "mode": "boot",
                "rivals": ["0x2000"],
                "min_hits": 1
            }
        ])))
        .unwrap();
        assert!(boot.has_canary());
        assert!(boot.is_cadence_only());
        assert!(boot.check_with(&d).is_ok());

        for (step, said) in [
            (
                json!({ "do": "canary", "mode": "boot", "action": "shop.open" }),
                "boot canary takes no",
            ),
            (
                json!({ "do": "canary", "mode": "boot", "window_ms": 200 }),
                "boot canary takes no",
            ),
            (
                json!({ "do": "canary", "mode": "boot", "repeats": 2 }),
                "boot canary takes no",
            ),
        ] {
            let got = err(&recipe(&json!([step])));
            assert!(got.contains(said), "expected {said:?} in {got:?}");
        }

        // Batch multi-goal canary recipe with goal_id override.
        let batch = Recipe::from_value(&recipe(&json!([
            { "do": "canary", "goal_id": "core.frame_tick", "mode": "cadence", "window_ms": 500, "min_hits": 5 },
            { "do": "canary", "goal_id": "core.init", "mode": "boot", "min_hits": 1 }
        ])))
        .unwrap();
        assert!(batch.is_cadence_only());
        assert_eq!(batch.steps.len(), 2);

        // starter_canary picks boot for registrar/init goals and cadence for frame_tick goals.
        let mk_goal = |id: &str, rva: u32| sledgehammer_discover::goals::Goal {
            id: id.into(),
            title: id.into(),
            description: id.into(),
            kind: sledgehammer_scan::TargetKind::Function,
            playbook: sledgehammer_discover::goals::Playbook::StaticApi,
            source: sledgehammer_discover::goals::GoalSource::Custom,
            status: sledgehammer_discover::goals::GoalStatus::Lead,
            depends_on: Vec::new(),
            domain: "core".into(),
            candidate: Some(sledgehammer_discover::goals::GoalCandidate {
                kind: sledgehammer_scan::TargetKind::Function,
                rva: Some(rva),
                fn_rva: None,
                field_spec: None,
                contract: None,
                hook_mechanism: None,
                icf_shared: false,
                signatures: Vec::new(),
                verified_build: None,
                verification_errors: Vec::new(),
                counterevidence: None,
            }),
            evidence: Vec::new(),
            hold_reason: None,
            held_from_build: None,
            held_approval: None,
            approval: None,
        };
        let boot_starter =
            starter_canary(&mk_goal("jackpot.console_registrar", 0x1000), &d, &[]).unwrap();
        assert!(boot_starter.is_cadence_only());
        assert!(matches!(
            boot_starter.steps[0],
            Step::Canary {
                mode: CanaryMode::Boot,
                ..
            }
        ));
        boot_starter.check_with(&d).unwrap();

        let cadence_starter =
            starter_canary(&mk_goal("core.frame_tick", 0x1000), &d, &[0x2000]).unwrap();
        assert!(cadence_starter.is_cadence_only());
        assert!(matches!(
            cadence_starter.steps[0],
            Step::Canary {
                mode: CanaryMode::Cadence,
                ..
            }
        ));
        cadence_starter.check_with(&d).unwrap();
    }

    #[test]
    fn hunt_values_takes_listed_values_and_stands_alone() {
        let spend = json!([{ "action": "spend", "op": "decreased_by", "by": 20 }]);
        let d = directions(
            &json!([
                { "id": "player.money", "shown": "Top right.", "type": "i32", "changes": spend },
                { "id": "player.ammo", "shown": "Bottom right.", "changes": spend },
                { "id": "player.level", "shown": "Top left.", "changes": [] },
                { "id": "shop.stock", "shown": "The shop.", "type": "i32",
                  "changes": [{ "action": "buy", "op": "decreased" }] },
            ]),
            &never(),
        );
        let ids = |list: &[&str]| list.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        let (r, left_out) = starter_values(
            &ids(&["player.money", "player.level", "player.ammo", "shop.stock"]),
            &d,
        )
        .unwrap();
        assert_eq!(r.session.screen, "hud");
        assert_eq!(
            serde_json::to_value(&r.steps).unwrap(),
            json!([{ "do": "hunt_values", "values": ["player.money", "player.ammo"] }])
        );
        let left: Vec<&str> = left_out.iter().map(|(id, _)| id.as_str()).collect();
        assert_eq!(left, ["player.level", "shop.stock"]);
        // Twelve rounds, two watch rounds a value, and the scan.
        assert_eq!(r.expanded_len(), 17);
        assert!(starter_values(&ids(&["player.level"]), &d).is_err());
        assert!(starter_values(&[], &d).is_err());

        let parse = |steps: Value| Recipe::from_value(&recipe(&steps));
        let hunt = json!({ "do": "hunt_values", "values": ["player.money"] });
        assert!(parse(json!([hunt])).is_ok());
        let with_more = json!([hunt, { "do": "action", "id": "spend" }]);
        assert!(parse(with_more).is_err());
        for bad in [
            json!({ "do": "hunt_values", "values": [] }),
            json!({ "do": "hunt_values", "values": ["player.money", "player.money"] }),
            json!({ "do": "hunt_values", "values": ["player.money"], "max_rounds": 0 }),
            json!({ "do": "hunt_values", "values": ["player.money"], "max_rounds": 25 }),
        ] {
            assert!(parse(json!([bad])).is_err(), "{bad}");
        }
        let unknown = json!([{ "do": "hunt_values", "values": ["player.gold"] }]);
        assert!(parse(unknown).unwrap().check_with(&d).is_err());
    }
}

#[cfg(test)]
mod harvest_tests {
    use serde_json::json;

    use super::*;

    fn harvest_recipe(steps: &Value) -> Value {
        json!({
            "schema": RECIPE_SCHEMA,
            "goal": HARVEST_GOAL,
            "session": { "screen": "hud" },
            "steps": steps,
        })
    }

    #[test]
    fn a_recipe_of_harvest_steps_alone_is_fine() {
        let r = Recipe::from_value(&harvest_recipe(&json!([{ "do": "harvest" }]))).unwrap();
        assert!(r.is_harvest());
        assert_eq!(r.steps[0].kind(), "harvest");
        assert_eq!(r.expanded_len(), 1);
        let two = Recipe::from_value(&harvest_recipe(
            &json!([{ "do": "harvest" }, { "do": "harvest" }]),
        ));
        assert!(two.unwrap().is_harvest());
        let many = json!([{ "do": "harvest" }, { "do": "harvest" }, { "do": "harvest" }, { "do": "harvest" }]);
        let e = Recipe::from_value(&harvest_recipe(&many)).unwrap_err();
        assert!(e.contains("at most 3 harvest steps"), "{e}");
    }

    #[test]
    fn a_harvest_step_stands_alone() {
        let mixed = json!([{ "do": "harvest" }, { "do": "goto", "state": "hud" }]);
        let e = Recipe::from_value(&harvest_recipe(&mixed)).unwrap_err();
        assert!(e.contains("stands alone") && e.contains("goto"), "{e}");
        // Nowhere nested either.
        let nested = json!([{ "do": "narrow", "until_at_most": 2, "max_rounds": 2, "each_round": [{ "do": "harvest" }] }]);
        let mut v = harvest_recipe(&nested);
        v["goal"] = json!("player.money");
        assert!(Recipe::from_value(&v).is_err());
    }

    #[test]
    fn a_harvest_recipe_hunts_no_goal() {
        let mut v = harvest_recipe(&json!([{ "do": "harvest" }]));
        v["goal"] = json!("player.money");
        let e = Recipe::from_value(&v).unwrap_err();
        assert!(e.contains("goal \"harvest\""), "{e}");
    }

    #[test]
    fn the_starter_is_one_harvest_step_from_the_directions_start() {
        let d = Directions::parse(
            json!({
                "schema": "sledgehammer.run-directions/1",
                "id": "t", "version": 1, "maintained_in": "the harvest tests",
                "game": { "title": "t", "exe": "T.exe" }, "mode": "Single player.",
                "never": [],
                "states": [{ "id": "hud", "looks_like": "The game." }],
                "start": "hud", "boot": "hud", "actions": [], "wishes": [], "values": []
            })
            .to_string()
            .as_bytes(),
        )
        .unwrap();
        let r = harvest_starter(&d);
        assert_eq!(r.session.screen, "hud");
        assert!(r.is_harvest());
        r.check().unwrap();
        r.check_with(&d).unwrap();
        // It round-trips through the format.
        Recipe::from_value(&serde_json::to_value(&r).unwrap()).unwrap();
        assert!(HARVEST_WHEN.contains("never takes one of a build with any opaque"));
    }
}
