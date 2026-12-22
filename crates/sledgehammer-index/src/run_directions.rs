//! Run directions (`sledgehammer.run-directions/1`): what an AI model needs to run a
//! play session in one game with nobody at the controls.
//!
//! Sledgehammer knows no game. A framework that wants a game explored writes down, in
//! its own repository and its own words:
//!
//! * the **states** an AI can tell apart on a screenshot (the world, the map, the
//!   inventory), each with a sentence on what it looks like;
//! * the **actions** that move between them: a few key presses, the state each one
//!   starts in and the state it ends in;
//! * the **wishes**: the actions whose code it wants named, each with the controls it
//!   is compared against;
//! * the **values** shown on screen that a memory scan can look for; and
//! * the mode to stay in and what never to do.
//!
//! Actions are a closed vocabulary. In a directed session the AI sends only the input
//! the directions spell out, only from the state they name, and looks at a screenshot
//! after each one. Every action writes its ID into the trace as a `script` event at
//! the moment its first key goes down, so a session leaves exact labels and times
//! and speech is not needed.
//!
//! * [`Directions::parse`] loads and checks a file. [`Directions::check_pack`] checks
//!   it against the engine pack it names: directions for a title whose pack refuses
//!   discovery probes are refused.
//! * [`plan`] turns the wishes into an ordered list of trials: seeded rounds, each
//!   wished action once per round with its controls, joined by the shortest routes.
//! * [`compile`] turns a plan into a play script the recorder replays unattended.
//! * [`Directions::brief`] is the text an AI operator reads before a session.
//!
//! Directions hold no addresses and no game bytes: our own descriptions of screens
//! and the key presses a player would make.

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};

use serde::{Deserialize, Serialize};
use sledgehammer_trace::script::{self, Script, Step};

use crate::engine_pack::{Effect, Pack};

/// Schema identifier of a run-directions file.
pub const DIRECTIONS_SCHEMA: &str = "sledgehammer.run-directions/1";
/// Schema identifier of a session plan.
pub const SESSION_PLAN_SCHEMA: &str = "sledgehammer.session-plan/1";
/// Largest directions file accepted, in bytes.
pub const MAX_DIRECTIONS_BYTES: usize = 1024 * 1024;
/// As an action's `from`: the action may be taken in any state, a state nobody
/// recognised included. For recovery actions such as backing out of a menu.
pub const ANY_STATE: &str = "*";
/// As an action's `to`: where the action ends is not known in advance; the screenshot
/// decides.
pub const UNKNOWN_STATE: &str = "?";
/// What an operator answers when a screenshot shows none of the states. No state may
/// have this ID.
pub const UNKNOWN_ANSWER: &str = "unknown";
/// Longest the input of one action may take.
pub const MAX_ACTION_INPUT_MS: u64 = 60_000;
/// Longest wait after an action before its screenshot (a loading screen).
pub const MAX_SETTLE_MS: u64 = 600_000;
/// Value types a screen value may name: those of the live memory scan.
pub const VALUE_TYPES: &[&str] = &["u8", "i16", "i32", "i64", "f32", "f64"];
/// How a screen value may change: the narrowing filters of the live memory scan.
pub const CHANGE_OPS: &[&str] = &[
    "changed",
    "increased",
    "decreased",
    "increased_by",
    "decreased_by",
];

/// Rules that hold in every game, whatever the directions say.
pub const STANDING_RULES: &[&str] = &[
    "Use only the actions listed here, through the session tools. Each one starts in one state and ends in another.",
    "Look at the screenshot after every action and say which state it shows before you do anything else.",
    "Never choose an online or multiplayer mode, a store, a purchase or an account sign-in, and never delete or overwrite a save.",
    "If the screen shows something these directions do not describe, answer unknown. Try a recovery action if one is listed. If that does not help, stop and tell the developer.",
    "Input reaches the game only while its window is in front. If the developer takes over, wait for them.",
];

/// The game the directions are for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Game {
    /// ID of the engine pack that lists the title. Empty for a game no pack covers.
    #[serde(default)]
    pub pack: String,
    /// The title's ID in that pack.
    pub title: String,
    /// File name of the main executable. A session refuses any other.
    pub exe: String,
}

/// A screen an AI can recognise.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct State {
    /// Stable ID, for example `world` or `map`.
    pub id: String,
    /// What a screenshot of it shows, in a sentence or two.
    pub looks_like: String,
    /// Anything else an operator must know.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
}

/// Input that moves the game from one state to another.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Action {
    /// Stable ID, written into the trace as the marker of every trial.
    pub id: String,
    /// The state it may be taken in, or [`ANY_STATE`].
    pub from: String,
    /// The state it ends in, or [`UNKNOWN_STATE`].
    pub to: String,
    /// The input: `wait_ms`, `press`, `hold`, `mouse_move` and `click` steps of a
    /// play script. Empty for an idle trial, which only waits.
    pub steps: Vec<Step>,
    /// How long after the input the game needs before the screenshot.
    pub settle_ms: u64,
    /// Anything else an operator must know.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
}

const fn default_repeats() -> u32 {
    6
}

/// Something the framework wants the code behind named.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Wish {
    /// Stable ID, for example `ui.map.open`.
    pub id: String,
    /// The action that makes it happen. `None` while nobody knows the input: the wish
    /// is listed and left out of plans.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    /// How many times a plan performs it.
    #[serde(default = "default_repeats")]
    pub repeats: u32,
    /// A matched moment without the outcome, from the same state: an idle trial, or
    /// the same input where it does nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub negative: Option<String>,
    /// Actions from the same state that are easy to confuse with it (another menu
    /// opening).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub competing: Vec<String>,
    /// Capability domain of the names this may lead to, as on an anchor.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub domain: String,
    /// What the framework needs it for.
    pub note: String,
}

/// How an action changes a value on screen.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Change {
    /// The action.
    pub action: String,
    /// One of [`CHANGE_OPS`].
    pub op: String,
    /// The amount, for `increased_by` and `decreased_by`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by: Option<f64>,
}

/// Longest one walk (the recorder's steering limit), in seconds.
pub const MAX_WALK_SECONDS: u32 = 15;
/// Longest value ID a bar may have (the recorder names the screen area after it).
pub const MAX_BAR_ID: usize = 48;

/// Something the recorder itself can see happen in the running game, 30 times a second,
/// with no model asked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Event {
    /// The edges of the screen flash red, as many games show damage.
    DamageFlash {},
    /// The whole picture changes at once: a cutscene, a dialogue, a loading or death screen.
    SceneChange {},
    /// The bar of a value that has one gets shorter.
    BarDrop {
        /// The value's ID.
        value: String,
    },
    /// The bar of a value that has one gets longer.
    BarRise {
        /// The value's ID.
        value: String,
    },
}

impl Event {
    /// The value whose bar it looks at.
    #[must_use]
    pub fn bar(&self) -> Option<&str> {
        match self {
            Self::BarDrop { value } | Self::BarRise { value } => Some(value),
            Self::DamageFlash {} | Self::SceneChange {} => None,
        }
    }

    /// In words, for messages.
    #[must_use]
    pub fn words(&self) -> String {
        match self {
            Self::DamageFlash {} => "a damage flash".to_owned(),
            Self::SceneChange {} => "a scene change".to_owned(),
            Self::BarDrop { value } => format!("a drop of the {value} bar"),
            Self::BarRise { value } => format!("a rise of the {value} bar"),
        }
    }
}

/// Permission to walk about in the game world, and how. Walking is not a listed action:
/// where it ends depends on the world. Without this entry a recipe never walks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Roam {
    /// The state walking starts in and must end in.
    pub state: String,
    /// The key that walks forward.
    #[serde(default = "default_move_key")]
    pub move_key: String,
    /// Longest single walk, 1 to [`MAX_WALK_SECONDS`] seconds.
    #[serde(default = "default_walk_seconds")]
    pub max_seconds: u32,
    /// Where it is safe to walk, and what may happen there.
    pub note: String,
}

fn default_move_key() -> String {
    "W".to_owned()
}
const fn default_walk_seconds() -> u32 {
    10
}

/// How the game world itself changes a value while the player walks about.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WhileWalking {
    /// `changed`, `increased` or `decreased`.
    pub op: String,
    /// What shows that it happened.
    pub until: Event,
}

/// A number the game shows that a memory scan can look for.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScreenValue {
    /// Stable ID, for example `player.ammo`.
    pub id: String,
    /// Where it is on screen and in which states.
    pub shown: String,
    /// How it is probably stored, one of [`VALUE_TYPES`], when known.
    #[serde(default, rename = "type", skip_serializing_if = "Option::is_none")]
    pub ty: Option<String>,
    /// Actions that change it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub changes: Vec<Change>,
    /// The bar that shows it as well, as `[x, y, width, height]` in thousandths of the
    /// game's picture.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bar: Option<[u16; 4]>,
    /// How the world changes it while the player walks about, when no action does. Needs
    /// [`Directions::roam`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub while_walking: Option<WhileWalking>,
}

const fn default_max_minutes() -> u32 {
    30
}
const fn default_max_actions() -> u32 {
    1000
}

/// Hard limits of one session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    /// A session takes no action after this many minutes.
    #[serde(default = "default_max_minutes")]
    pub max_minutes: u32,
    /// A session takes at most this many actions.
    #[serde(default = "default_max_actions")]
    pub max_actions: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_minutes: default_max_minutes(),
            max_actions: default_max_actions(),
        }
    }
}

/// A run-directions file.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Directions {
    /// Always [`DIRECTIONS_SCHEMA`].
    pub schema: String,
    /// Stable ID, for example `rdr2-story`.
    pub id: String,
    /// Rises with every change.
    pub version: u32,
    /// The repository that maintains the file.
    pub maintained_in: String,
    /// The game.
    pub game: Game,
    /// The mode a session stays in, for example `Story Mode, single player`.
    pub mode: String,
    /// What a session must never do in this game, in plain sentences. The
    /// [`STANDING_RULES`] apply as well.
    #[serde(default)]
    pub never: Vec<String>,
    /// Hard limits of one session.
    #[serde(default)]
    pub limits: Limits,
    /// The screens.
    pub states: Vec<State>,
    /// The state trials start from and a session returns to.
    pub start: String,
    /// The state the game shows once it has loaded after launch, when that is not
    /// `start`. There must be a route from it to `start`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot: Option<String>,
    /// Optional bounded sequence (at most 4) of `from: "*"` action IDs to dismiss
    /// unrecognized launch splash / "Press Space to Continue" screens before giving up
    /// during initial screen recognition.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub boot_skip: Vec<String>,
    /// The input.
    pub actions: Vec<Action>,
    /// What to learn.
    pub wishes: Vec<Wish>,
    /// Numbers on screen.
    #[serde(default)]
    pub values: Vec<ScreenValue>,
    /// Whether a recipe may walk about, and how.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub roam: Option<Roam>,
}

fn id_ok(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

fn unique<'a>(what: &str, ids: impl Iterator<Item = &'a str>) -> Result<HashSet<&'a str>, String> {
    let mut seen = HashSet::new();
    for id in ids {
        if !id_ok(id) {
            return Err(format!("{what} ID {id:?} must be 1 to 64 of a-z 0-9 . _ -"));
        }
        if !seen.insert(id) {
            return Err(format!("{what} ID {id:?} is used twice"));
        }
    }
    Ok(seen)
}

fn said(what: &str, text: &str) -> Result<(), String> {
    if text.trim().is_empty() {
        Err(format!("{what} is empty: say it in a sentence"))
    } else if text.chars().count() > 600 {
        Err(format!("{what} is longer than 600 characters"))
    } else {
        Ok(())
    }
}

impl Action {
    /// How long the input takes, without the settle time.
    ///
    /// # Errors
    /// The steps are not a valid play script.
    pub fn input_ms(&self) -> Result<u64, String> {
        Ok(script::expand(&Script {
            name: self.id.clone(),
            steps: self.steps.clone(),
        })?
        .duration_ms)
    }

    /// `true` when a step reaches the game: a key, a button or a mouse move. An action
    /// of waits only is an idle trial.
    #[must_use]
    pub fn sends_input(&self) -> bool {
        self.steps.iter().any(|s| {
            s.press.is_some() || s.hold.is_some() || s.mouse_move.is_some() || s.click.is_some()
        })
    }

    /// The input in words: `press M`, or `nothing (an idle trial)`.
    #[must_use]
    pub fn input_words(&self) -> String {
        if self.steps.is_empty() {
            "nothing (an idle trial)".to_owned()
        } else {
            self.steps
                .iter()
                .map(script::describe)
                .collect::<Vec<_>>()
                .join(", ")
        }
    }
}

impl Directions {
    /// Parses and checks a directions file.
    ///
    /// # Errors
    /// Oversized or malformed JSON, unknown fields, and everything
    /// [`Directions::check`] refuses.
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() > MAX_DIRECTIONS_BYTES {
            return Err("directions file is larger than 1 MiB".into());
        }
        let d: Self = serde_json::from_slice(bytes).map_err(|e| format!("directions: {e}"))?;
        d.check()?;
        Ok(d)
    }

    /// The state with this ID.
    #[must_use]
    pub fn state(&self, id: &str) -> Option<&State> {
        self.states.iter().find(|s| s.id == id)
    }

    /// The action with this ID.
    #[must_use]
    pub fn action(&self, id: &str) -> Option<&Action> {
        self.actions.iter().find(|a| a.id == id)
    }

    /// The wish with this ID.
    #[must_use]
    pub fn wish(&self, id: &str) -> Option<&Wish> {
        self.wishes.iter().find(|w| w.id == id)
    }

    /// The actions that may be taken in `state`, in file order. `None` is a screen
    /// nobody recognised: only actions from [`ANY_STATE`] remain.
    #[must_use]
    pub fn legal(&self, state: Option<&str>) -> Vec<&Action> {
        self.actions
            .iter()
            .filter(|a| a.from == ANY_STATE || Some(a.from.as_str()) == state)
            .collect()
    }

    /// The fewest actions that lead from `from` to `to` (file order breaks ties).
    /// Empty when they are the same state; `None` when there is no way. Actions that
    /// end in [`UNKNOWN_STATE`] are never part of a route.
    #[must_use]
    pub fn route(&self, from: &str, to: &str) -> Option<Vec<&Action>> {
        if from == to {
            return Some(Vec::new());
        }
        let mut came: BTreeMap<&str, (&str, &Action)> = BTreeMap::new();
        let mut queue = VecDeque::from([from]);
        while let Some(at) = queue.pop_front() {
            for a in self.legal(Some(at)) {
                let next = a.to.as_str();
                if next == UNKNOWN_STATE || next == from || came.contains_key(next) {
                    continue;
                }
                came.insert(next, (at, a));
                if next == to {
                    let mut path = Vec::new();
                    let mut cur = to;
                    while let Some((prev, action)) = came.get(cur) {
                        path.push(*action);
                        cur = prev;
                    }
                    path.reverse();
                    return Some(path);
                }
                queue.push_back(next);
            }
        }
        None
    }

    /// The actions a wish is compared against: its negative, then its `competing`
    /// list as written.
    fn rivals<'a>(&'a self, wish: &'a Wish) -> impl Iterator<Item = &'a str> {
        wish.negative
            .as_deref()
            .into_iter()
            .chain(wish.competing.iter().map(String::as_str))
    }

    /// Checks everything that can be checked without a game.
    ///
    /// # Errors
    /// Names the first entry that breaks a rule.
    #[allow(clippy::too_many_lines)]
    pub fn check(&self) -> Result<(), String> {
        if self.schema != DIRECTIONS_SCHEMA {
            return Err(format!("schema must be {DIRECTIONS_SCHEMA}"));
        }
        if !id_ok(&self.id) {
            return Err("directions ID must be 1 to 64 of a-z 0-9 . _ -".into());
        }
        if self.version == 0 {
            return Err("version starts at 1".into());
        }
        said("maintained_in", &self.maintained_in)?;
        if !self.game.pack.is_empty() && !id_ok(&self.game.pack) {
            return Err("game.pack must be an engine pack ID, or empty".into());
        }
        if !id_ok(&self.game.title) {
            return Err("game.title must be 1 to 64 of a-z 0-9 . _ -".into());
        }
        let exe = &self.game.exe;
        if exe.is_empty()
            || exe.contains(['/', '\\', ':'])
            || !exe.to_ascii_lowercase().ends_with(".exe")
        {
            return Err("game.exe must be the file name of the game's EXE, without a path".into());
        }
        said("mode", &self.mode)?;
        for (i, rule) in self.never.iter().enumerate() {
            said(&format!("never[{i}]"), rule)?;
        }
        if !(1..=240).contains(&self.limits.max_minutes) {
            return Err("limits.max_minutes must be 1 to 240".into());
        }
        if !(1..=100_000).contains(&self.limits.max_actions) {
            return Err("limits.max_actions must be 1 to 100000".into());
        }

        let states = unique("state", self.states.iter().map(|s| s.id.as_str()))?;
        if states.is_empty() {
            return Err("there are no states".into());
        }
        for s in &self.states {
            if s.id == UNKNOWN_ANSWER {
                return Err(format!(
                    "state ID {UNKNOWN_ANSWER:?} is taken: it is the answer for a screen no state describes"
                ));
            }
            said(&format!("state {}: looks_like", s.id), &s.looks_like)?;
        }
        if !states.contains(self.start.as_str()) {
            return Err(format!("start {:?} is not a state", self.start));
        }
        if let Some(boot) = &self.boot {
            if !states.contains(boot.as_str()) {
                return Err(format!("boot {boot:?} is not a state"));
            }
        }

        let actions = unique("action", self.actions.iter().map(|a| a.id.as_str()))?;
        for a in &self.actions {
            let fail = |why: String| format!("action {}: {why}", a.id);
            // An action's ID is its marker in the trace.
            if script::PLAYER_EVENTS.contains(&a.id.as_str()) {
                return Err(fail(format!(
                    "the ID is taken: the replay writes {} to the trace itself",
                    script::PLAYER_EVENTS.join(", ")
                )));
            }
            if a.from != ANY_STATE && !states.contains(a.from.as_str()) {
                return Err(fail(format!(
                    "from {:?} is not a state (or {ANY_STATE})",
                    a.from
                )));
            }
            if a.to != UNKNOWN_STATE && !states.contains(a.to.as_str()) {
                return Err(fail(format!(
                    "to {:?} is not a state (or {UNKNOWN_STATE})",
                    a.to
                )));
            }
            if let Some(odd) = a.steps.iter().position(|s| {
                s.marker.is_some()
                    || s.screenshot.is_some()
                    || s.repeat.is_some()
                    || s.steps.is_some()
            }) {
                return Err(fail(format!(
                    "steps[{odd}]: an action's steps are wait_ms, press, hold, mouse_move and click"
                )));
            }
            script::check_ai_input(&a.steps).map_err(&fail)?;
            let input = a.input_ms().map_err(&fail)?;
            if input > MAX_ACTION_INPUT_MS {
                return Err(fail(format!(
                    "the input takes {input} ms: at most {MAX_ACTION_INPUT_MS}"
                )));
            }
            if !(100..=MAX_SETTLE_MS).contains(&a.settle_ms) {
                return Err(fail(format!("settle_ms must be 100 to {MAX_SETTLE_MS}")));
            }
        }
        if self.boot_skip.len() > 4 {
            return Err("boot_skip has at most 4 actions".into());
        }
        for id in &self.boot_skip {
            let Some(a) = self.action(id) else {
                return Err(format!("boot_skip action {id:?} is not in actions"));
            };
            if a.from != ANY_STATE {
                return Err(format!(
                    "boot_skip action {id:?} must have from {ANY_STATE:?} so it can dismiss unrecognized splash screens"
                ));
            }
        }
        if let Some(boot) = &self.boot {
            if self.route(boot, &self.start).is_none() {
                return Err(format!(
                    "no route of actions leads from boot {boot:?} to start {:?}",
                    self.start
                ));
            }
        }

        unique("wish", self.wishes.iter().map(|w| w.id.as_str()))?;
        for w in &self.wishes {
            let fail = |why: String| format!("wish {}: {why}", w.id);
            said(&format!("wish {}: note", w.id), &w.note)?;
            if !w.domain.is_empty() && !id_ok(&w.domain) {
                return Err(fail("domain must be 1 to 64 of a-z 0-9 . _ -".into()));
            }
            if !(1..=100).contains(&w.repeats) {
                return Err(fail("repeats must be 1 to 100".into()));
            }
            let Some(id) = &w.action else {
                if w.negative.is_some() || !w.competing.is_empty() {
                    return Err(fail(
                        "a wish with no action has no negative or competing actions yet".into(),
                    ));
                }
                continue;
            };
            let Some(action) = self.action(id) else {
                return Err(fail(format!("action {id:?} is not an action")));
            };
            if !action.sends_input() {
                return Err(fail(format!("action {id:?} sends no input")));
            }
            let mut seen = BTreeSet::from([id.as_str()]);
            for rival in self.rivals(w) {
                let Some(other) = self.action(rival) else {
                    return Err(fail(format!("{rival:?} is not an action")));
                };
                if !seen.insert(rival) {
                    return Err(fail(format!("{rival:?} is listed twice")));
                }
                if other.from != action.from {
                    return Err(fail(format!(
                        "{rival:?} starts in {:?} but {id:?} starts in {:?}: controls start in the same state",
                        other.from, action.from
                    )));
                }
            }
            // A plan repeats every trial, so each one must be reachable from the
            // start and lead back to it.
            for trial in std::iter::once(id.as_str()).chain(self.rivals(w)) {
                let Some(a) = self.action(trial) else {
                    continue;
                };
                if a.from == ANY_STATE || a.to == UNKNOWN_STATE {
                    return Err(fail(format!(
                        "{trial:?} must start and end in named states to be a trial"
                    )));
                }
                if self.route(&self.start, &a.from).is_none() {
                    return Err(fail(format!(
                        "no route leads from start {:?} to {:?}, where {trial:?} begins",
                        self.start, a.from
                    )));
                }
                if self.route(&a.to, &self.start).is_none() {
                    return Err(fail(format!(
                        "no route leads back to start {:?} from {:?}, where {trial:?} ends",
                        self.start, a.to
                    )));
                }
            }
        }

        unique("value", self.values.iter().map(|v| v.id.as_str()))?;
        for v in &self.values {
            let fail = |why: String| format!("value {}: {why}", v.id);
            said(&format!("value {}: shown", v.id), &v.shown)?;
            if let Some(ty) = &v.ty {
                if !VALUE_TYPES.contains(&ty.as_str()) {
                    return Err(fail(format!("type must be one of {VALUE_TYPES:?}")));
                }
            }
            for c in &v.changes {
                if !actions.contains(c.action.as_str()) {
                    return Err(fail(format!("{:?} is not an action", c.action)));
                }
                if !CHANGE_OPS.contains(&c.op.as_str()) {
                    return Err(fail(format!("op must be one of {CHANGE_OPS:?}")));
                }
                let needs_amount = c.op.ends_with("_by");
                if needs_amount != c.by.is_some() {
                    return Err(fail(
                        "by goes with increased_by and decreased_by, and only with them".into(),
                    ));
                }
            }
            if let Some([x, y, w, h]) = v.bar {
                let past = |at: u16, len: u16| u32::from(at) + u32::from(len) > 1000;
                if w == 0 || h == 0 || past(x, w) || past(y, h) {
                    return Err(fail(
                        "bar is [x, y, width, height] in thousandths of the picture, inside it"
                            .into(),
                    ));
                }
                if v.id.len() > MAX_BAR_ID {
                    return Err(fail(format!(
                        "a value with a bar has an ID of at most {MAX_BAR_ID} characters"
                    )));
                }
            }
            if let Some(w) = &v.while_walking {
                if self.roam.is_none() {
                    return Err(fail(
                        "while_walking needs a roam entry: without one nothing walks".into(),
                    ));
                }
                if !matches!(w.op.as_str(), "changed" | "increased" | "decreased") {
                    return Err(fail(
                        "while_walking.op must be changed, increased or decreased".into(),
                    ));
                }
                self.check_event(&w.until).map_err(&fail)?;
            }
        }
        if let Some(r) = &self.roam {
            if !states.contains(r.state.as_str()) {
                return Err(format!("roam.state {:?} is not a state", r.state));
            }
            if !(1..=MAX_WALK_SECONDS).contains(&r.max_seconds) {
                return Err(format!("roam.max_seconds must be 1 to {MAX_WALK_SECONDS}"));
            }
            said("roam.note", &r.note)?;
            let hold = Step {
                hold: Some(r.move_key.clone()),
                ms: Some(1000),
                ..Step::default()
            };
            script::check_ai_input(std::slice::from_ref(&hold))
                .and_then(|()| {
                    script::expand(&Script {
                        name: "roam".into(),
                        steps: vec![hold],
                    })
                })
                .map_err(|e| format!("roam.move_key: {e}"))?;
        }
        Ok(())
    }

    /// Checks that the recorder can see `event`: a bar event names a value that has a bar.
    ///
    /// # Errors
    /// No such value, or it has no bar.
    pub fn check_event(&self, event: &Event) -> Result<(), String> {
        let Some(id) = event.bar() else {
            return Ok(());
        };
        match self.values.iter().find(|v| v.id == id) {
            None => Err(format!("{id:?} is not a value of the directions")),
            Some(v) if v.bar.is_none() => Err(format!(
                "value {id} has no bar, so nothing can see it move: add bar to it"
            )),
            Some(_) => Ok(()),
        }
    }

    /// Checks the directions against the engine pack they name and returns the
    /// warnings of that pack's hazards for the title.
    ///
    /// # Errors
    /// The pack is another one, does not list the title, names a different EXE for
    /// it, or one of its hazards refuses discovery probes or all work in the title:
    /// no session may run in such a game, so there are no directions for it.
    pub fn check_pack(&self, pack: &Pack) -> Result<Vec<String>, String> {
        if pack.id != self.game.pack {
            return Err(format!(
                "the directions name engine pack {:?}, not {:?}",
                self.game.pack, pack.id
            ));
        }
        let Some(title) = pack.titles.iter().find(|t| t.id == self.game.title) else {
            return Err(format!(
                "engine pack {} does not list title {:?}: a title a pack does not list gets no discovery probes",
                pack.id, self.game.title
            ));
        };
        if !title.exe.is_empty() && !title.exe.eq_ignore_ascii_case(&self.game.exe) {
            return Err(format!(
                "engine pack {} names {} for title {}, the directions name {}",
                pack.id, title.exe, title.id, self.game.exe
            ));
        }
        let mut warnings = Vec::new();
        for hazard in pack
            .hazards
            .iter()
            .filter(|h| h.titles.iter().any(|t| t == "*" || *t == title.id))
        {
            match hazard.effect {
                Effect::RefuseAll | Effect::RefuseDiscoveryProbes => {
                    return Err(format!(
                        "engine pack {} forbids sessions in title {} (hazard {}): {}",
                        pack.id, title.id, hazard.id, hazard.reason
                    ));
                }
                Effect::RequireFirewallBlock => warnings.push(format!(
                    "{}: only behind an outbound firewall rule. {}",
                    hazard.id, hazard.reason
                )),
                Effect::Warn => warnings.push(format!("{}: {}", hazard.id, hazard.reason)),
            }
        }
        Ok(warnings)
    }

    /// The text an AI operator reads before a session: the rules, the states, the
    /// actions, the wishes and the values, in Markdown.
    #[must_use]
    pub fn brief(&self) -> String {
        use std::fmt::Write as _;
        let mut out = String::new();
        let _ = writeln!(
            out,
            "# Run directions {} v{} ({}, {})\n",
            self.id, self.version, self.game.title, self.game.exe
        );
        let _ = writeln!(out, "Mode: {}\n", self.mode);
        let _ = writeln!(out, "## Rules\n");
        for (i, rule) in STANDING_RULES
            .iter()
            .copied()
            .chain(self.never.iter().map(String::as_str))
            .enumerate()
        {
            let _ = writeln!(out, "{}. {rule}", i + 1);
        }
        let _ = writeln!(
            out,
            "\nLimits: {} minutes, {} actions.\n",
            self.limits.max_minutes, self.limits.max_actions
        );
        let _ = writeln!(out, "## States\n");
        for s in &self.states {
            let mut tags = Vec::new();
            if s.id == self.start {
                tags.push("start");
            }
            if self.boot.as_deref() == Some(s.id.as_str()) {
                tags.push("after launch");
            }
            let tags = if tags.is_empty() {
                String::new()
            } else {
                format!(" ({})", tags.join(", "))
            };
            let _ = writeln!(out, "- `{}`{tags}: {}", s.id, s.looks_like);
            if !s.note.is_empty() {
                let _ = writeln!(out, "  Note: {}", s.note);
            }
        }
        let _ = writeln!(out, "\n## Actions\n");
        for a in &self.actions {
            let from = if a.from == ANY_STATE {
                "any state"
            } else {
                a.from.as_str()
            };
            let to = if a.to == UNKNOWN_STATE {
                "look at the screen"
            } else {
                a.to.as_str()
            };
            let _ = writeln!(
                out,
                "- `{}` ({from} -> {to}): {}; then wait {} ms",
                a.id,
                a.input_words(),
                a.settle_ms
            );
            if !a.note.is_empty() {
                let _ = writeln!(out, "  Note: {}", a.note);
            }
        }
        let _ = writeln!(out, "\n## Wishes\n");
        for w in &self.wishes {
            match &w.action {
                Some(action) => {
                    let mut line = format!("- `{}`: action `{action}`, {} times", w.id, w.repeats);
                    if let Some(n) = &w.negative {
                        let _ = write!(line, "; negative `{n}`");
                    }
                    if !w.competing.is_empty() {
                        let list: Vec<String> =
                            w.competing.iter().map(|c| format!("`{c}`")).collect();
                        let _ = write!(line, "; competing {}", list.join(", "));
                    }
                    let _ = writeln!(out, "{line}. {}", w.note);
                }
                None => {
                    let _ = writeln!(
                        out,
                        "- `{}`: no action yet. Nobody has written down the input. {}",
                        w.id, w.note
                    );
                }
            }
        }
        if !self.values.is_empty() {
            let _ = writeln!(out, "\n## Values on screen\n");
            for v in &self.values {
                let ty =
                    v.ty.as_deref()
                        .map_or_else(String::new, |t| format!(" (probably {t})"));
                let changes: Vec<String> = v
                    .changes
                    .iter()
                    .map(|c| match c.by {
                        Some(by) => format!("`{}` {} {by}", c.action, c.op.replace('_', " ")),
                        None => format!("`{}` {}", c.action, c.op),
                    })
                    .collect();
                let changes = if changes.is_empty() {
                    String::new()
                } else {
                    format!(" Changes: {}.", changes.join("; "))
                };
                let walking = v.while_walking.as_ref().map_or_else(String::new, |w| {
                    format!(" While walking: {} on {}.", w.op, w.until.words())
                });
                let _ = writeln!(out, "- `{}`{ty}: {}{changes}{walking}", v.id, v.shown);
            }
        }
        if let Some(r) = &self.roam {
            let _ = writeln!(
                out,
                "\n## Walking\n\nA recipe may walk about in `{}`: hold {}, at most {} seconds at a time. {}",
                r.state, r.move_key, r.max_seconds, r.note
            );
        }
        out
    }
}

/// Why a trial is in a plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Why {
    /// The action of a wish.
    Wish,
    /// A wish's matched negative.
    Negative,
    /// A wish's competing action.
    Competing,
    /// On the way from one trial to the next.
    Route,
}

/// One action of a plan. Every trial of an action counts as an occurrence of it,
/// whatever put it in the plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Trial {
    /// Position in the plan, from 0.
    pub n: usize,
    /// The action.
    pub action: String,
    /// The state it starts in.
    pub from: String,
    /// The state it ends in.
    pub to: String,
    /// Why it is here.
    pub why: Why,
}

/// What [`plan`] is asked for.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PlanOptions {
    /// Wish IDs to plan. Empty plans every wish that has an action.
    pub wishes: Vec<String>,
    /// Trials per wish, in place of each wish's own `repeats`.
    pub repeats: Option<u32>,
    /// Seed of the order inside each round.
    pub seed: u64,
    /// The state the game is in when the plan starts. `None` is the directions'
    /// `start`.
    pub from: Option<String>,
}

/// An ordered list of trials for one session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionPlan {
    /// Always [`SESSION_PLAN_SCHEMA`].
    pub schema: String,
    /// ID of the directions.
    pub directions: String,
    /// Their version.
    pub version: u32,
    /// Lowercase hex SHA-256 of the directions file.
    pub directions_sha256: String,
    /// The seed.
    pub seed: u64,
    /// The wishes planned.
    pub wishes: Vec<String>,
    /// Wishes left out because nobody has written down their input.
    pub unscripted: Vec<String>,
    /// The trials, in order.
    pub trials: Vec<Trial>,
    /// Input and settle time of every trial, without the gaps a script adds.
    pub duration_ms: u64,
}

/// A small deterministic generator (SplitMix64), so a seed reproduces its plan.
struct SplitMix(u64);

impl SplitMix {
    const fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn shuffle<T>(&mut self, v: &mut [T]) {
        for i in (1..v.len()).rev() {
            let j = usize::try_from(self.next() % (i as u64 + 1)).unwrap_or(0);
            v.swap(i, j);
        }
    }
}

/// Plans a session: rounds in which every wished action happens once, with its
/// negative and its competing actions, in an order the seed fixes, joined by the
/// shortest routes, and ending back in the start state.
///
/// # Errors
/// An unknown wish, a wish with no action that was asked for by name, an unknown
/// `from` state, or a plan longer than the directions' limits.
pub fn plan(d: &Directions, sha256: &str, opt: &PlanOptions) -> Result<SessionPlan, String> {
    let mut chosen: Vec<&Wish> = Vec::new();
    if opt.wishes.is_empty() {
        chosen.extend(d.wishes.iter().filter(|w| w.action.is_some()));
    } else {
        for id in &opt.wishes {
            let w = d
                .wish(id)
                .ok_or_else(|| format!("{id:?} is not a wish of these directions"))?;
            if w.action.is_none() {
                return Err(format!(
                    "wish {id} has no action yet: nobody has written down its input"
                ));
            }
            if !chosen.iter().any(|c| c.id == w.id) {
                chosen.push(w);
            }
        }
    }
    if opt.repeats == Some(0) {
        return Err("repeats must be at least 1".into());
    }
    let mut at = opt.from.as_deref().unwrap_or(&d.start);
    if d.state(at).is_none() {
        return Err(format!("{at:?} is not a state of these directions"));
    }
    let repeats = |w: &Wish| opt.repeats.unwrap_or(w.repeats);
    let rounds = chosen.iter().map(|w| repeats(w)).max().unwrap_or(0);
    let mut rng = SplitMix(opt.seed);
    let mut trials: Vec<Trial> = Vec::new();
    let mut duration_ms = 0u64;
    let mut push = |a: &Action, why: Why, trials: &mut Vec<Trial>| -> Result<(), String> {
        duration_ms = duration_ms
            .saturating_add(a.input_ms()?)
            .saturating_add(a.settle_ms);
        trials.push(Trial {
            n: trials.len(),
            action: a.id.clone(),
            from: a.from.clone(),
            to: a.to.clone(),
            why,
        });
        Ok(())
    };
    for round in 0..rounds {
        // Each action at most once per round, under the strongest reason it has.
        let mut targets: Vec<(&Action, Why)> = Vec::new();
        let mut add = |id: &str, why: Why| {
            if let Some(a) = d.action(id) {
                if !targets.iter().any(|(t, _)| t.id == a.id) {
                    targets.push((a, why));
                }
            }
        };
        let live: Vec<&Wish> = chosen
            .iter()
            .copied()
            .filter(|w| repeats(w) > round)
            .collect();
        for w in &live {
            if let Some(a) = &w.action {
                add(a, Why::Wish);
            }
        }
        for w in &live {
            if let Some(n) = &w.negative {
                add(n, Why::Negative);
            }
        }
        for w in &live {
            for c in &w.competing {
                add(c, Why::Competing);
            }
        }
        rng.shuffle(&mut targets);
        for (action, why) in targets {
            let way = d.route(at, &action.from).ok_or_else(|| {
                format!(
                    "no route leads from {at:?} to {:?}, where {} begins",
                    action.from, action.id
                )
            })?;
            for step in way {
                push(step, Why::Route, &mut trials)?;
            }
            push(action, why, &mut trials)?;
            at = &action.to;
        }
    }
    let home = d
        .route(at, &d.start)
        .ok_or_else(|| format!("no route leads from {at:?} back to start {:?}", d.start))?;
    for step in home {
        push(step, Why::Route, &mut trials)?;
    }
    if trials.len() > d.limits.max_actions as usize {
        return Err(format!(
            "the plan has {} actions; the directions allow {} in one session",
            trials.len(),
            d.limits.max_actions
        ));
    }
    if duration_ms > u64::from(d.limits.max_minutes) * 60_000 {
        return Err(format!(
            "the plan takes {} minutes; the directions allow {} in one session",
            duration_ms.div_ceil(60_000),
            d.limits.max_minutes
        ));
    }
    Ok(SessionPlan {
        schema: SESSION_PLAN_SCHEMA.to_owned(),
        directions: d.id.clone(),
        version: d.version,
        directions_sha256: sha256.to_owned(),
        seed: opt.seed,
        wishes: chosen.iter().map(|w| w.id.clone()).collect(),
        unscripted: d
            .wishes
            .iter()
            .filter(|w| w.action.is_none())
            .map(|w| w.id.clone())
            .collect(),
        trials,
        duration_ms,
    })
}

/// How [`compile`] lays a plan out in time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompileOptions {
    /// Quiet time before the first trial.
    pub lead_ms: u64,
    /// Quiet time after each trial's settle time, so trials do not run into each
    /// other.
    pub gap_ms: u64,
}

impl Default for CompileOptions {
    fn default() -> Self {
        Self {
            lead_ms: 3000,
            gap_ms: 1500,
        }
    }
}

/// Turns a plan into a play script: per trial a marker with the action's ID, the
/// action's input, its settle time and a gap. Nobody looks at the screen while such
/// a script runs, so a trial that went wrong shifts every later one: use it where
/// the route is short and safe, and run a directed session otherwise.
///
/// # Errors
/// The plan names an action the directions do not have (it was made from other
/// directions), or the script is longer than a play script may be.
pub fn compile(d: &Directions, plan: &SessionPlan, opt: CompileOptions) -> Result<Script, String> {
    if plan.directions != d.id || plan.version != d.version {
        return Err(format!(
            "the plan was made from directions {} v{}, not {} v{}",
            plan.directions, plan.version, d.id, d.version
        ));
    }
    let wait = |ms: u64| Step {
        wait_ms: Some(ms),
        ..Step::default()
    };
    let mut steps = vec![wait(opt.lead_ms)];
    for t in &plan.trials {
        let a = d
            .action(&t.action)
            .ok_or_else(|| format!("trial {}: {:?} is not an action", t.n, t.action))?;
        steps.push(Step {
            marker: Some(a.id.clone()),
            ..Step::default()
        });
        steps.extend(a.steps.iter().cloned());
        steps.push(wait(a.settle_ms.saturating_add(opt.gap_ms)));
    }
    let script = Script {
        name: format!("{} v{} seed {}", d.id, d.version, plan.seed),
        steps,
    };
    script::expand(&script)?;
    Ok(script)
}

#[cfg(test)]
mod tests {
    use serde_json::{json, Value};

    use super::*;

    /// A small game: the world, a map and an inventory that open and close, a jump,
    /// an idle trial and a way in from the title menu.
    fn base() -> Value {
        json!({
            "schema": DIRECTIONS_SCHEMA,
            "id": "mini",
            "version": 1,
            "maintained_in": "fallenclocks/sledgehammer",
            "game": { "pack": "known-answer", "title": "mini-rpg", "exe": "mini.exe" },
            "mode": "Single player.",
            "never": ["Never open the options menu."],
            "states": [
                { "id": "title", "looks_like": "The title menu." },
                { "id": "world", "looks_like": "The game world with the health bar." },
                { "id": "map", "looks_like": "The full-screen map." },
                { "id": "bag", "looks_like": "The inventory grid." }
            ],
            "start": "world",
            "boot": "title",
            "actions": [
                { "id": "continue", "from": "title", "to": "world", "steps": [{ "press": "ENTER" }], "settle_ms": 5000 },
                { "id": "map.open", "from": "world", "to": "map", "steps": [{ "press": "M" }], "settle_ms": 1000 },
                { "id": "map.close", "from": "map", "to": "world", "steps": [{ "press": "ESC" }], "settle_ms": 1000 },
                { "id": "bag.open", "from": "world", "to": "bag", "steps": [{ "press": "I" }], "settle_ms": 1000 },
                { "id": "bag.close", "from": "bag", "to": "world", "steps": [{ "press": "ESC" }], "settle_ms": 1000 },
                { "id": "jump", "from": "world", "to": "world", "steps": [{ "press": "SPACE" }], "settle_ms": 1500 },
                { "id": "idle", "from": "world", "to": "world", "steps": [], "settle_ms": 1500 },
                { "id": "back", "from": "*", "to": "?", "steps": [{ "press": "ESC" }], "settle_ms": 1000 }
            ],
            "wishes": [
                { "id": "ui.map.open", "action": "map.open", "repeats": 3, "negative": "idle", "competing": ["bag.open"], "domain": "cap.ui", "note": "Mods add map markers." },
                { "id": "player.jump", "action": "jump", "repeats": 2, "negative": "idle", "note": "Mods change the jump height." },
                { "id": "player.swim", "note": "Nobody has found water yet." }
            ],
            "values": [
                { "id": "player.health", "shown": "The number under the health bar, in the world.", "type": "f32",
                  "changes": [{ "action": "jump", "op": "changed" }] }
            ]
        })
    }

    fn parsed(edit: impl FnOnce(&mut Value)) -> Result<Directions, String> {
        let mut v = base();
        edit(&mut v);
        Directions::parse(v.to_string().as_bytes())
    }

    fn pack(edit: impl FnOnce(&mut Value)) -> Pack {
        let mut v: Value =
            serde_json::from_str(include_str!("../../../packs/known-answer.json")).unwrap();
        edit(&mut v);
        Pack::parse(v.to_string().as_bytes()).unwrap()
    }

    /// [`base`] with permission to walk and a health bar the world shortens.
    fn walking(edit: impl FnOnce(&mut Value)) -> Result<Directions, String> {
        parsed(|v| {
            v["roam"] = json!({ "state": "world", "note": "An empty field with one wolf." });
            v["values"][0]["bar"] = json!([40, 30, 180, 22]);
            v["values"][0]["while_walking"] = json!({ "op": "decreased", "until": { "kind": "bar_drop", "value": "player.health" } });
            edit(v);
        })
    }

    #[test]
    fn directions_say_whether_a_recipe_may_walk_and_what_the_world_does_meanwhile() {
        let d = walking(|_| {}).unwrap();
        let roam = d.roam.as_ref().unwrap();
        assert_eq!((roam.move_key.as_str(), roam.max_seconds), ("W", 10));
        let brief = d.brief();
        assert!(brief.contains("While walking: decreased on a drop of the player.health bar."));
        assert!(brief.contains("An empty field with one wolf."), "{brief}");

        for (edit, want) in [
            (
                (|v: &mut Value| drop(v.as_object_mut().unwrap().remove("roam"))) as fn(&mut Value),
                "while_walking needs a roam entry",
            ),
            (|v| v["roam"]["state"] = json!("moon"), "is not a state"),
            (|v| v["roam"]["max_seconds"] = json!(16), "roam.max_seconds"),
            (|v| v["roam"]["move_key"] = json!("LWIN"), "roam.move_key"),
            (|v| v["roam"]["note"] = json!(""), "roam.note is empty"),
            (
                |v| v["values"][0]["bar"] = json!([900, 30, 180, 22]),
                "bar is",
            ),
            (
                |v| v["values"][0]["bar"] = json!([40, 990, 180, 22]),
                "bar is",
            ),
            (|v| v["values"][0]["bar"] = Value::Null, "has no bar"),
            (
                |v| v["values"][0]["while_walking"]["op"] = json!("decreased_by"),
                "while_walking.op",
            ),
            (
                |v| v["values"][0]["while_walking"]["until"]["value"] = json!("player.mana"),
                "is not a value",
            ),
            (
                |v| {
                    v["values"][0]["while_walking"]["until"] =
                        json!({ "kind": "damage_flash", "typo": 1 });
                },
                "directions:",
            ),
        ] {
            let err = walking(edit).unwrap_err();
            assert!(err.contains(want), "{want}: {err}");
        }
    }

    #[test]
    fn the_example_parses_and_writes_back_unchanged() {
        let d = parsed(|_| {}).unwrap();
        assert_eq!(d.limits, Limits::default());
        assert_eq!(d.wish("ui.map.open").unwrap().repeats, 3);
        assert_eq!(d.wish("player.swim").unwrap().repeats, 6);
        let again = Directions::parse(serde_json::to_string(&d).unwrap().as_bytes()).unwrap();
        assert_eq!(again, d);
    }

    #[test]
    fn every_directions_file_in_the_repository_checks() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../run-directions");
        let mut seen = 0;
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_some_and(|e| e == "json") {
                let bytes = std::fs::read(&path).unwrap();
                let d =
                    Directions::parse(&bytes).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
                // The file is named after its ID, and plans from it compile.
                assert_eq!(
                    path.file_stem().and_then(|s| s.to_str()),
                    Some(d.id.as_str())
                );
                let p = plan(&d, "", &PlanOptions::default())
                    .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
                compile(&d, &p, CompileOptions::default())
                    .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
                seen += 1;
            }
        }
        assert!(
            seen >= 1,
            "run-directions/ holds the repository's own directions"
        );
    }

    /// The example in the format guide is a file the checker accepts.
    #[test]
    fn the_example_in_the_guide_checks() {
        let guide = include_str!("../../../run-directions/README.md");
        let start = guide.find("```json\n").expect("the guide has an example") + 8;
        let end = start + guide[start..].find("```").unwrap();
        let d = Directions::parse(&guide.as_bytes()[start..end]).unwrap();
        assert_eq!(d.wishes.iter().filter(|w| w.action.is_none()).count(), 1);
        let p = plan(&d, "", &PlanOptions::default()).unwrap();
        assert_eq!(p.unscripted, ["player.swim"]);
        compile(&d, &p, CompileOptions::default()).unwrap();
    }

    #[test]
    fn unknown_fields_and_bad_references_are_refused() {
        type Edit = Box<dyn FnOnce(&mut Value)>;
        let cases: Vec<(&str, Edit)> = vec![
            ("unknown field", Box::new(|v| v["extra"] = json!(1))),
            (
                "schema must be",
                Box::new(|v| v["schema"] = json!("sledgehammer.run-directions/2")),
            ),
            ("version starts at 1", Box::new(|v| v["version"] = json!(0))),
            (
                "game.exe",
                Box::new(|v| v["game"]["exe"] = json!("C:\\Games\\mini.exe")),
            ),
            ("game.exe", Box::new(|v| v["game"]["exe"] = json!("mini"))),
            ("mode is empty", Box::new(|v| v["mode"] = json!(" "))),
            (
                "state ID \"unknown\" is taken",
                Box::new(|v| v["states"][3]["id"] = json!("unknown")),
            ),
            (
                "start \"sea\" is not a state",
                Box::new(|v| v["start"] = json!("sea")),
            ),
            (
                "boot \"sea\" is not a state",
                Box::new(|v| v["boot"] = json!("sea")),
            ),
            (
                "state ID \"world\" is used twice",
                Box::new(|v| v["states"][0]["id"] = json!("world")),
            ),
            (
                "looks_like is empty",
                Box::new(|v| v["states"][2]["looks_like"] = json!("")),
            ),
            (
                "from \"sea\" is not a state",
                Box::new(|v| v["actions"][1]["from"] = json!("sea")),
            ),
            (
                "to \"*\" is not a state",
                Box::new(|v| v["actions"][1]["to"] = json!("*")),
            ),
            (
                "settle_ms must be",
                Box::new(|v| v["actions"][1]["settle_ms"] = json!(5)),
            ),
            (
                "unknown key",
                Box::new(|v| v["actions"][1]["steps"] = json!([{ "press": "NOPE" }])),
            ),
            (
                "an action's steps are",
                Box::new(|v| v["actions"][1]["steps"] = json!([{ "marker": "x" }])),
            ),
            (
                "an action's steps are",
                Box::new(|v| {
                    v["actions"][1]["steps"] = json!([{ "repeat": 2, "steps": [{ "press": "M" }] }])
                }),
            ),
            (
                "an action's steps are",
                Box::new(|v| v["actions"][1]["steps"] = json!([{ "screenshot": "map" }])),
            ),
            (
                "the ID is taken: the replay writes end, stopped, resumed to the trace itself",
                Box::new(|v| v["actions"][4]["id"] = json!("resumed")),
            ),
            (
                "action \"map.open\" sends no input",
                Box::new(|v| v["actions"][1]["steps"] = json!([{ "wait_ms": 500 }])),
            ),
            (
                "the input takes",
                Box::new(|v| v["actions"][1]["steps"] = json!([{ "hold": "W", "ms": 61_000 }])),
            ),
            (
                "no route of actions leads from boot",
                Box::new(|v| v["actions"][0]["to"] = json!("?")),
            ),
            (
                "\"fly\" is not an action",
                Box::new(|v| v["wishes"][0]["action"] = json!("fly")),
            ),
            (
                "sends no input",
                Box::new(|v| v["wishes"][1]["action"] = json!("idle")),
            ),
            (
                "\"fly\" is not an action",
                Box::new(|v| v["wishes"][0]["competing"] = json!(["fly"])),
            ),
            (
                "controls start in the same state",
                Box::new(|v| v["wishes"][0]["competing"] = json!(["map.close"])),
            ),
            (
                "\"idle\" is listed twice",
                Box::new(|v| v["wishes"][0]["competing"] = json!(["idle"])),
            ),
            (
                "repeats must be",
                Box::new(|v| v["wishes"][0]["repeats"] = json!(0)),
            ),
            (
                "has no negative or competing",
                Box::new(|v| v["wishes"][2]["negative"] = json!("idle")),
            ),
            (
                "must start and end in named states",
                Box::new(|v| {
                    v["wishes"][1]["action"] = json!("back");
                    v["wishes"][1]["negative"] = Value::Null;
                }),
            ),
            (
                "no route leads back to start",
                Box::new(|v| v["actions"][2]["to"] = json!("?")),
            ),
            (
                "no route leads from start",
                Box::new(|v| {
                    v["states"]
                        .as_array_mut()
                        .unwrap()
                        .push(json!({ "id": "cave", "looks_like": "A cave." }));
                    v["actions"].as_array_mut().unwrap().push(json!({ "id": "dig", "from": "cave", "to": "world", "steps": [{ "press": "E" }], "settle_ms": 1000 }));
                    v["wishes"][1]["action"] = json!("dig");
                    v["wishes"][1]["negative"] = Value::Null;
                }),
            ),
            (
                "type must be one of",
                Box::new(|v| v["values"][0]["type"] = json!("string")),
            ),
            (
                "op must be one of",
                Box::new(|v| v["values"][0]["changes"][0]["op"] = json!("exact")),
            ),
            (
                "by goes with",
                Box::new(|v| v["values"][0]["changes"][0]["by"] = json!(1)),
            ),
            (
                "by goes with",
                Box::new(|v| v["values"][0]["changes"][0]["op"] = json!("decreased_by")),
            ),
            (
                "limits.max_minutes",
                Box::new(|v| v["limits"] = json!({ "max_minutes": 0 })),
            ),
        ];
        for (want, edit) in cases {
            let err = parsed(edit).expect_err(want);
            assert!(err.contains(want), "wanted {want:?}, got {err:?}");
        }
    }

    #[test]
    fn keys_that_leave_the_game_are_refused() {
        for combo in [
            "VK_0x5B",
            "PAUSE",
            "ALT+TAB",
            "ALT+F4",
            "CTRL+ESC",
            "VK_0xA4+ESC",
            "VK_0x5F",
        ] {
            let combo = if combo == "PAUSE" { "VK_0x13" } else { combo };
            let err = parsed(|v| v["actions"][5]["steps"] = json!([{ "press": combo }]))
                .expect_err(combo);
            assert!(err.contains("is not allowed"), "{combo}: {err}");
        }
        // Alt and Tab on their own stay inside the game.
        parsed(|v| {
            v["actions"][5]["steps"] = json!([{ "press": "ALT" }, { "hold": "TAB", "ms": 500 }])
        })
        .unwrap();
    }

    #[test]
    fn routes_are_the_fewest_actions_and_skip_unknown_endings() {
        let d = parsed(|_| {}).unwrap();
        let ids = |r: Option<Vec<&Action>>| -> Option<Vec<String>> {
            r.map(|v| v.iter().map(|a| a.id.clone()).collect())
        };
        assert_eq!(ids(d.route("world", "world")), Some(vec![]));
        assert_eq!(
            ids(d.route("title", "map")),
            Some(vec!["continue".into(), "map.open".into()])
        );
        assert_eq!(
            ids(d.route("bag", "map")),
            Some(vec!["bag.close".into(), "map.open".into()])
        );
        // Nothing leads back to the title menu, and `back` ends nowhere known.
        assert_eq!(ids(d.route("world", "title")), None);
        let legal: Vec<&str> = d.legal(None).iter().map(|a| a.id.as_str()).collect();
        assert_eq!(legal, ["back"]);
        let legal: Vec<&str> = d.legal(Some("map")).iter().map(|a| a.id.as_str()).collect();
        assert_eq!(legal, ["map.close", "back"]);
    }

    #[test]
    fn a_plan_repeats_every_wish_with_its_controls_and_comes_home() {
        let d = parsed(|_| {}).unwrap();
        let p = plan(
            &d,
            "abc",
            &PlanOptions {
                seed: 7,
                ..PlanOptions::default()
            },
        )
        .unwrap();
        assert_eq!(p.schema, SESSION_PLAN_SCHEMA);
        assert_eq!(p.wishes, ["ui.map.open", "player.jump"]);
        assert_eq!(p.unscripted, ["player.swim"]);
        let count = |id: &str, why: Why| {
            p.trials
                .iter()
                .filter(|t| t.action == id && t.why == why)
                .count()
        };
        assert_eq!(count("map.open", Why::Wish), 3);
        assert_eq!(count("jump", Why::Wish), 2);
        // The shared negative runs once per round, the competing action while its
        // wish still has rounds.
        assert_eq!(count("idle", Why::Negative), 3);
        assert_eq!(count("bag.open", Why::Competing), 3);
        // Every trial starts where the one before it ended, from the start state, and
        // the plan ends there.
        let mut at = "world";
        for (i, t) in p.trials.iter().enumerate() {
            assert_eq!(t.n, i);
            assert_eq!(t.from, at, "trial {i}");
            at = &t.to;
        }
        assert_eq!(at, "world");
        assert_eq!(count("map.close", Why::Route), 3);
        assert_eq!(count("bag.close", Why::Route), 3);
        // The same seed gives the same plan; another seed another order.
        let again = plan(
            &d,
            "abc",
            &PlanOptions {
                seed: 7,
                ..PlanOptions::default()
            },
        )
        .unwrap();
        assert_eq!(again, p);
        let orders: BTreeSet<Vec<String>> = (0..8)
            .map(|seed| {
                plan(
                    &d,
                    "abc",
                    &PlanOptions {
                        seed,
                        ..PlanOptions::default()
                    },
                )
                .unwrap()
                .trials
                .into_iter()
                .map(|t| t.action)
                .collect()
            })
            .collect();
        assert!(orders.len() > 1);
    }

    #[test]
    fn a_plan_can_start_elsewhere_and_take_some_wishes() {
        let d = parsed(|_| {}).unwrap();
        let p = plan(
            &d,
            "",
            &PlanOptions {
                wishes: vec!["player.jump".into()],
                repeats: Some(1),
                from: Some("title".into()),
                seed: 1,
            },
        )
        .unwrap();
        assert_eq!(p.trials[0].action, "continue");
        assert_eq!(p.trials[0].why, Why::Route);
        assert_eq!(p.trials.len(), 3);
        assert_eq!(p.duration_ms, (80 + 5000) + (80 + 1500) + 1500);

        let err = |o: PlanOptions| plan(&d, "", &o).unwrap_err();
        assert!(err(PlanOptions {
            wishes: vec!["nope".into()],
            ..PlanOptions::default()
        })
        .contains("is not a wish"));
        assert!(err(PlanOptions {
            wishes: vec!["player.swim".into()],
            ..PlanOptions::default()
        })
        .contains("has no action yet"));
        assert!(err(PlanOptions {
            from: Some("sea".into()),
            ..PlanOptions::default()
        })
        .contains("is not a state"));
        assert!(err(PlanOptions {
            repeats: Some(0),
            ..PlanOptions::default()
        })
        .contains("at least 1"));
    }

    #[test]
    fn a_plan_longer_than_the_limits_is_refused() {
        let d = parsed(|v| v["limits"] = json!({ "max_actions": 5 })).unwrap();
        let err = plan(&d, "", &PlanOptions::default()).unwrap_err();
        assert!(err.contains("the directions allow 5"), "{err}");
        let d = parsed(|v| v["limits"] = json!({ "max_minutes": 1 })).unwrap();
        let err = plan(
            &d,
            "",
            &PlanOptions {
                repeats: Some(40),
                ..PlanOptions::default()
            },
        )
        .unwrap_err();
        assert!(err.contains("the directions allow 1"), "{err}");
    }

    #[test]
    fn a_compiled_script_marks_every_trial_at_its_first_key() {
        use sledgehammer_trace::script::ActionKind;
        let d = parsed(|_| {}).unwrap();
        let p = plan(
            &d,
            "",
            &PlanOptions {
                seed: 3,
                ..PlanOptions::default()
            },
        )
        .unwrap();
        let s = compile(&d, &p, CompileOptions::default()).unwrap();
        assert_eq!(s.name, "mini v1 seed 3");
        let t = sledgehammer_trace::script::expand(&s).unwrap();
        assert_eq!(t.markers, p.trials.len());
        let markers: Vec<(u64, &str)> = t
            .actions
            .iter()
            .filter_map(|a| match &a.kind {
                ActionKind::Marker(m) => Some((a.at, m.as_str())),
                _ => None,
            })
            .collect();
        let planned: Vec<&str> = p.trials.iter().map(|t| t.action.as_str()).collect();
        assert_eq!(markers.iter().map(|m| m.1).collect::<Vec<_>>(), planned);
        assert_eq!(markers[0].0, 3000);
        // A trial with input has its first key down at the marker's time.
        for (at, id) in &markers {
            if d.action(id).unwrap().steps.is_empty() {
                continue;
            }
            assert!(
                t.actions
                    .iter()
                    .any(|a| a.at == *at && matches!(a.kind, ActionKind::KeyDown(_))),
                "{id} at {at}"
            );
        }
        // 1500 ms of quiet after each settle time.
        assert_eq!(
            t.duration_ms,
            3000 + p.duration_ms + 1500 * p.trials.len() as u64
        );

        // A plan made from other directions is refused.
        let other = parsed(|v| v["version"] = json!(2)).unwrap();
        assert!(compile(&other, &p, CompileOptions::default())
            .unwrap_err()
            .contains("was made from directions mini v1"));
    }

    #[test]
    fn directions_bind_to_their_engine_pack() {
        let d = parsed(|_| {}).unwrap();
        assert_eq!(d.check_pack(&pack(|_| {})), Ok(vec![]));

        let hazard = |effect: &str| json!([{ "id": "h", "titles": ["mini-rpg"], "effect": effect, "reason": "Because.", "origin": "own" }]);
        let warned = d
            .check_pack(&pack(|v| v["hazards"] = hazard("warn")))
            .unwrap();
        assert_eq!(warned, ["h: Because."]);
        for effect in ["refuse_discovery_probes", "refuse_all"] {
            let err = d
                .check_pack(&pack(|v| v["hazards"] = hazard(effect)))
                .unwrap_err();
            assert!(
                err.contains("forbids sessions in title mini-rpg (hazard h)"),
                "{err}"
            );
        }
        // A hazard on every title binds too.
        let err = d
            .check_pack(&pack(|v| {
                v["hazards"] = hazard("refuse_discovery_probes");
                v["hazards"][0]["titles"] = json!(["*"]);
            }))
            .unwrap_err();
        assert!(err.contains("forbids sessions"), "{err}");

        let err = d
            .check_pack(&pack(|v| v["id"] = json!("other")))
            .unwrap_err();
        assert!(err.contains("name engine pack \"known-answer\""), "{err}");
        let err = d
            .check_pack(&pack(|v| v["titles"][0]["id"] = json!("maxi")))
            .unwrap_err();
        assert!(err.contains("does not list title"), "{err}");
        let err = d
            .check_pack(&pack(|v| v["titles"][0]["exe"] = json!("other.exe")))
            .unwrap_err();
        assert!(err.contains("names other.exe"), "{err}");
        // The pack's EXE name matches whatever the case.
        d.check_pack(&pack(|v| v["titles"][0]["exe"] = json!("MINI.EXE")))
            .unwrap();
    }

    #[test]
    fn the_brief_states_the_rules_and_every_entry() {
        let d = parsed(|_| {}).unwrap();
        let brief = d.brief();
        for want in [
            "# Run directions mini v1 (mini-rpg, mini.exe)",
            "Mode: Single player.",
            "1. Use only the actions listed here",
            "6. Never open the options menu.",
            "Limits: 30 minutes, 1000 actions.",
            "- `world` (start): The game world with the health bar.",
            "- `title` (after launch): The title menu.",
            "- `map.open` (world -> map): press M; then wait 1000 ms",
            "- `idle` (world -> world): nothing (an idle trial); then wait 1500 ms",
            "- `back` (any state -> look at the screen): press ESC; then wait 1000 ms",
            "- `ui.map.open`: action `map.open`, 3 times; negative `idle`; competing `bag.open`. Mods add map markers.",
            "- `player.swim`: no action yet.",
            "- `player.health` (probably f32): The number under the health bar, in the world. Changes: `jump` changed.",
        ] {
            assert!(brief.contains(want), "missing {want:?} in:\n{brief}");
        }
    }

    #[test]
    fn boot_skip_actions_validate_and_round_trip() {
        let ok = parsed(|v| v["boot_skip"] = json!(["back"])).unwrap();
        assert_eq!(ok.boot_skip, vec!["back"]);

        let missing = parsed(|v| v["boot_skip"] = json!(["nope"])).unwrap_err();
        assert!(missing.contains("is not in actions"), "{missing}");

        let wrong_from = parsed(|v| v["boot_skip"] = json!(["continue"])).unwrap_err();
        assert!(wrong_from.contains("from \"*\""), "{wrong_from}");

        let too_many = parsed(|v| {
            v["boot_skip"] = json!(["back", "back", "back", "back", "back"]);
        })
        .unwrap_err();
        assert!(too_many.contains("at most 4"), "{too_many}");
    }
}
