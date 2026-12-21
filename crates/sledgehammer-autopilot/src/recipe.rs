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
use sledgehammer_discover::run_directions::{Action, Directions, ANY_STATE, UNKNOWN_STATE};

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
/// Largest recipe, in bytes of JSON.
pub const MAX_RECIPE_BYTES: usize = 64 * 1024;
/// Most steps once rounds, repeats and the confirmations' second runs are counted out.
pub const MAX_STEPS: usize = 64;
/// Most rounds of one `narrow`.
pub const MAX_ROUNDS: u32 = 12;
/// Longest wait of one `watch`, in seconds.
pub const MAX_WATCH_SECONDS: u32 = 120;
/// Most `confirm_in_fresh_session` steps in one recipe.
pub const MAX_CONFIRMS: usize = 3;
/// Most `mutate` steps in one recipe.
pub const MAX_MUTATES: usize = 3;
/// Most `canary` steps in one recipe.
pub const MAX_CANARY_STEPS: usize = 3;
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
}

impl CanaryMode {
    /// Stable snake_case identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Differential => "differential",
            Self::Cadence => "cadence",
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
    /// Repeats `each_round` until the scan holds at most `until_at_most` addresses.
    Narrow {
        /// Enough addresses left to stop.
        until_at_most: u32,
        /// Most rounds before the step fails.
        max_rounds: u32,
        /// The steps of one round.
        each_round: Vec<Step>,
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
            Self::Narrow { .. } => "narrow",
            Self::Watch { .. } => "watch",
            Self::Promote { .. } => "promote",
            Self::ConfirmInFreshSession {} => "confirm_in_fresh_session",
            Self::Trials { .. } => "trials",
            Self::Rank { .. } => "rank",
            Self::Freeze { .. } => "freeze",
            Self::HeldOut { .. } => "held_out",
            Self::Confirm {} => "confirm",
            Self::Harvest {} => "harvest",
            Self::Mutate { .. } => "mutate",
            Self::Canary { .. } => "canary",
        }
    }

    /// Steps it stands for once rounds and repeats are counted out.
    #[must_use]
    pub fn weight(&self) -> usize {
        match self {
            Self::Action { repeats, .. } => {
                usize::try_from(repeats.unwrap_or(1)).unwrap_or(usize::MAX)
            }
            Self::Narrow {
                max_rounds,
                each_round,
                ..
            } => usize::try_from(*max_rounds)
                .unwrap_or(usize::MAX)
                .saturating_mul(weight_of(each_round))
                .saturating_add(1),
            Self::Watch { during, .. } => weight_of(during).saturating_add(1),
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

    /// Whether this recipe contains any passive function `canary` step.
    #[must_use]
    pub fn has_canary(&self) -> bool {
        self.steps.iter().any(|s| matches!(s, Step::Canary { .. }))
    }

    /// Whether every step in this recipe is an idle `cadence` canary (no screen navigation
    /// or game input is needed, so `begin_pass` does not need a vision screen read).
    #[must_use]
    pub fn is_cadence_only(&self) -> bool {
        !self.steps.is_empty()
            && self.steps.iter().all(|s| {
                matches!(
                    s,
                    Step::Canary {
                        mode: CanaryMode::Cadence,
                        ..
                    }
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
            ),
            Place::During => matches!(
                s,
                Step::Goto { .. } | Step::ReadScreen { .. } | Step::Action { .. }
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
                }
                flow.canaries += 1;
                if flow.canaries > MAX_CANARY_STEPS {
                    return Err(format!(
                        "{}: at most {MAX_CANARY_STEPS} canary steps",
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
            | Step::Confirm {} => crate::action_hunt::check_step(&here(), s, &mut flow.hunt)?,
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
                Step::Trials { wish, repeats } => {
                    crate::action_hunt::check_trials_with(&at(&path, s), wish, *repeats, d, &never)?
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
            Self::Round => "goto, read_screen, memscan and action",
            Self::During => "goto, read_screen and action",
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
            "value {goal} lists no action that changes it{}, so there is no starter recipe: the directions need a changes entry, or write your own recipe",
            if skipped.is_empty() {
                String::new()
            } else {
                format!(" that a recipe may send ({})", skipped.join("; "))
            }
        ));
    };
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
