//! A directed session: the model runs one game by its run directions
//! (`sledgehammer_discover::run_directions`), through seven tools that keep it to them.
//!
//! The developer starts the recording as an AI session (`Record-<game>.cmd
//! -AiSession`) and this server with `--directions <file>`. The model then works in
//! a loop:
//!
//! 1. `session_brief`: the rules, the states, the actions and the wishes, and the
//!    plan made from them.
//! 2. `session_look`: a picture of the game, with what each state looks like.
//! 3. `session_confirm`: the model says which state the picture shows, or `unknown`.
//! 4. `session_next`: what the plan wants next: a trial, or a step on the way to one.
//! 5. `session_act`: one listed action. It answers with the picture taken once the
//!    action has settled.
//! 6. `session_score`: the functions that ran after a wish's action and not after
//!    its controls.
//! 7. `session_end`.
//!
//! What the tools keep, whatever the model asks for:
//!
//! * Only an action the directions list is ever sent, and only when it may start in
//!   the state the model last confirmed. The model writes no input of its own here.
//! * After an action nothing more is sent until the model has said what the picture
//!   taken after it shows. Five actions in a row that end somewhere else stop the
//!   session until someone has put the game back.
//! * The directions' limits on actions and minutes hold for the whole session.
//! * Every action is one play of its own: a quiet lead of [`LEAD_MS`], a marker with
//!   the action's ID, the input, the settle time. The marker is the action's time in
//!   the trace. With `early` the quiet time already passed counts toward the lead, and
//!   the settle time ends once the screen has visibly changed and come to rest.
//! * A trial counts as a label only when the model saw the state the directions
//!   expect and the play ran through with no pause and no refused click.
//!
//! Which state a picture shows is the model's judgement, and the journal records it
//! as that. The game keeps its own limits underneath (see the `ai_session` module):
//! input only while its window is in front, the developer's hold, the refused keys.
//!
//! The journal (`sledgehammer.ai-session/1`) is written after every step to
//! `.sledgehammer-local/`: what was sent, when, what the model saw and whether the
//! trial counted. It names picture files and holds no picture, and like everything
//! of one build it stays on the developer's PC.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sledgehammer_discover::engine_pack::Pack;
use sledgehammer_discover::naming::file_sha256;
use sledgehammer_discover::run_directions::{
    plan, Action, Directions, PlanOptions, Why, Wish, ANY_STATE, UNKNOWN_ANSWER, UNKNOWN_STATE,
};
use sledgehammer_recorder::frame::Thumbnail;
use sledgehammer_recorder::protocol::MAX_LIVE_PLAY_MS;
use sledgehammer_trace::occurrence::{score, Instant, Label, Params, Role, Source};
use sledgehammer_trace::script::{Script, Step, MAX_SHOT_LABEL};
use sledgehammer_trace::Trace;

use crate::ai_session::{wait_arg, LIVE_TRACE, MAX_WAIT_S, NOT_A_SESSION};
use crate::{page, str_arg, Session};

/// Schema identifier of a session journal.
pub const JOURNAL_SCHEMA: &str = "sledgehammer.ai-session/1";
/// Quiet time before every action's marker. With it the spans the occurrence scorer
/// reads around two markers (1 s before, 0.5 s after) never overlap, however short
/// the actions are.
pub const LEAD_MS: u64 = 1500;
/// What an `early` action always waits after its input: the span the scorer reads after
/// the marker (0.5 s), and one more trace window.
pub(crate) const EARLY_FLOOR_MS: u64 = 600;
/// How long the screen must stay at rest before an `early` action moves on.
const REST_MS: u64 = 300;
/// The mean brightness change between two looks that still counts as rest.
const REST_DIFF: f64 = 2.5;
/// The pause between two looks at the screen while it settles.
const LOOK_EVERY: Duration = Duration::from_millis(100);
/// Tries a planned trial gets before the session gives it up.
pub const MAX_TRIES: u32 = 3;
/// Actions in a row that may end somewhere else before the session stops sending.
pub const MAX_MISSES: u32 = 5;
/// Longest note the model may attach to what it saw.
const MAX_NOTE: usize = 300;
/// How long past a play's own length a tool call waits for it by default.
const PLAY_MARGIN_MS: u64 = 1500;
/// Most IDs listed as the allowed values of a tool argument.
const MAX_ENUM: usize = 200;
/// Most earlier journals `session_brief` lists.
const MAX_JOURNALS: usize = 50;

const NO_DIRECTIONS: &str =
    "this server has no run directions: the developer starts sledgehammer-mcp with --directions <file>";
const ENDED: &str = "the session has ended";
const VOID_WORDS: &str =
    "foreign input: the owner touched the controls during the trial, so it is void";
const HOW: &str = "Loop: session_look, session_confirm (the state the picture shows, or unknown), session_next, session_act (it answers with the picture after the action), session_confirm, and so on. session_score reads the result of a wish at any time; session_end ends the session. Only listed actions are sent, one at a time, each from the state you last confirmed.";

/// What the model said the picture after an action shows, against the directions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// The state the directions say the action ends in.
    AsExpected,
    /// The action has no fixed end (`?`): the picture decided.
    Observed,
    /// Another state.
    Elsewhere,
    /// A screen no state describes.
    Unknown,
}

/// One action of a session, as sent and as seen.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrialRecord {
    /// Position in the session, from 0.
    pub n: usize,
    /// The action.
    pub action: String,
    /// The state the model had confirmed when it was sent. `None`: an action that
    /// may start anywhere, sent from a screen nobody recognised.
    pub from: Option<String>,
    /// The state the directions say it ends in, or `?`.
    pub expected: String,
    /// When its play started, on the trace's clock. The marker follows the
    /// journal's `lead_ms` later.
    pub t_ms: u64,
    /// The play ran to its end. `None` while it runs.
    pub completed: Option<bool>,
    /// Time its input waited: the game was not in front, or the developer held it.
    pub paused_ms: u64,
    /// Clicks not sent because the pointer was outside the game's window.
    pub refused_clicks: u64,
    /// File name of the picture taken after it, next to the trace.
    pub picture: Option<String>,
    /// The state the model saw in that picture, or `unknown`.
    pub saw: Option<String>,
    /// How that compares with `expected`. `None` until the model has answered.
    pub verdict: Option<Verdict>,
    /// The trial is a label: as expected, run through, never paused, no click lost.
    pub counted: bool,
    /// The model's note on what it saw.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
    /// Foreign input (the user-input guard) voided the trial: it never counts, whatever
    /// the picture shows, and no score or trace experiment uses it.
    #[serde(default, skip_serializing_if = "is_false")]
    pub voided: bool,
    /// Quiet time before this trial's marker, when it was not the journal's `lead_ms`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lead_ms: Option<u64>,
    /// Why the recording cannot be used at this trial. It counted until then, and the plan
    /// asks for it again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub missed: Option<String>,
}

/// The record of one directed session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Journal {
    /// Always [`JOURNAL_SCHEMA`].
    pub schema: String,
    /// ID of the directions.
    pub directions: String,
    /// Their version.
    pub version: u32,
    /// Lowercase hex SHA-256 of the directions file.
    pub directions_sha256: String,
    /// File name of the game's EXE.
    pub exe: String,
    /// Its lowercase hex SHA-256.
    pub exe_sha256: String,
    /// File name of the trace the session wrote.
    pub trace: String,
    /// Quiet time between the start of a trial's play and its marker.
    pub lead_ms: u64,
    /// Seed of the plan in use.
    pub seed: u64,
    /// The wishes planned.
    pub wishes: Vec<String>,
    /// The session was ended.
    pub ended: bool,
    /// A state of the directions has been confirmed in this session. Until then no
    /// recovery action (one that may start anywhere) is offered or sent: the owner brings
    /// the game to a listed state. Kept here so a resumed session keeps it; journals
    /// written before it existed read as `false` and are judged by their trials.
    #[serde(default, skip_serializing_if = "is_false")]
    pub state_known: bool,
    /// Every action sent, in order.
    pub trials: Vec<TrialRecord>,
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_false(b: &bool) -> bool {
    !*b
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TargetState {
    Open,
    Done,
    GivenUp,
    NoRoute,
}

/// One trial the plan wants.
struct Target {
    action: String,
    why: Why,
    tries: u32,
    state: TargetState,
}

/// The state of a directed session.
pub(crate) struct Directed {
    d: Directions,
    warnings: Vec<String>,
    targets: Vec<Target>,
    planned: bool,
    plan_error: Option<String>,
    unscripted: Vec<String>,
    plan_ms: u64,
    /// The state the model last confirmed. `None`: not looked yet, or unknown.
    believed: Option<String>,
    /// The model answered `unknown` and has not recognised a state since.
    lost: bool,
    /// A picture was taken that the model has not judged yet.
    fresh_look: bool,
    /// The trial waiting for its play, its picture or its verdict.
    pending: Option<usize>,
    /// The pending trial's settle time, when its play did not hold all of it.
    early: Option<Settle>,
    /// Trials whose recording was checked.
    checked: BTreeSet<usize>,
    /// Trials in a row that ended somewhere else.
    misses: u32,
    journal: Journal,
    journal_path: Option<PathBuf>,
}

fn step(what: &str, why: impl Into<String>) -> Value {
    json!({ "do": what, "why": why.into() })
}

/// The name of a trial's play, as the game reports it back in the play's status.
fn play_name(d: &Directions, n: usize, action: &str) -> String {
    format!("{} trial {n}: {action}", d.id)
}

/// The settle time of an `early` action, on the game's clock.
#[derive(Debug, Clone, Copy)]
struct Settle {
    /// When the directions' whole settle time is over.
    until: u64,
}

/// The play of one trial: the lead, the marker, the input and the settle time (at most
/// `hold` of it, when given). Also its length, and whether the settle time had to be cut
/// to fit one play.
fn trial_script(
    d: &Directions,
    a: &Action,
    n: usize,
    lead: u64,
    hold: Option<u64>,
) -> Result<(Script, u64, bool), String> {
    let input = a.input_ms()?;
    let wanted = hold.map_or(a.settle_ms, |h| h.min(a.settle_ms));
    let settle = wanted.min(MAX_LIVE_PLAY_MS.saturating_sub(lead + input));
    let wait = |ms: u64| Step {
        wait_ms: Some(ms),
        ..Step::default()
    };
    let mut steps = vec![
        wait(lead),
        Step {
            marker: Some(a.id.clone()),
            ..Step::default()
        },
    ];
    steps.extend(a.steps.iter().cloned());
    steps.push(wait(settle));
    Ok((
        Script {
            name: play_name(d, n, &a.id),
            steps,
        },
        lead + input + settle,
        settle < wanted,
    ))
}

/// When each trial's marker was written, by the trace: the `script` event with the
/// action's ID between the start of the trial's play and the start of the next one.
pub(crate) fn marker_times(trace: &Trace, trials: &[TrialRecord]) -> Vec<Option<u64>> {
    trials
        .iter()
        .enumerate()
        .map(|(i, t)| {
            let until = trials.get(i + 1).map_or(u64::MAX, |next| next.t_ms);
            trace
                .events
                .iter()
                .find(|e| {
                    e.kind == "script" && e.detail == t.action && e.t >= t.t_ms && e.t < until
                })
                .map(|e| e.t)
        })
        .collect()
}

fn plan_options(args: &Value) -> Result<PlanOptions, String> {
    let mut opt = PlanOptions::default();
    match args.get("wishes") {
        None | Some(Value::Null) => {}
        Some(Value::Array(list)) => {
            for w in list {
                opt.wishes.push(
                    w.as_str()
                        .ok_or_else(|| format!("wishes holds wish IDs, not {w}"))?
                        .to_owned(),
                );
            }
        }
        Some(v) => return Err(format!("wishes must be a list of wish IDs, not {v}")),
    }
    match args.get("repeats") {
        None | Some(Value::Null) => {}
        Some(v) => {
            opt.repeats = Some(
                v.as_u64()
                    .and_then(|n| u32::try_from(n).ok())
                    .filter(|n| (1..=100).contains(n))
                    .ok_or("repeats must be 1 to 100")?,
            );
        }
    }
    match args.get("seed") {
        None | Some(Value::Null) => {}
        Some(v) => opt.seed = v.as_u64().ok_or("seed must be a whole number, 0 or more")?,
    }
    Ok(opt)
}

impl Directed {
    fn new(
        d: Directions,
        sha256: String,
        exe: &str,
        exe_sha256: &str,
        warnings: Vec<String>,
    ) -> Self {
        let journal = Journal {
            schema: JOURNAL_SCHEMA.to_owned(),
            directions: d.id.clone(),
            version: d.version,
            directions_sha256: sha256,
            exe: exe.to_owned(),
            exe_sha256: exe_sha256.to_owned(),
            trace: String::new(),
            lead_ms: LEAD_MS,
            seed: 0,
            wishes: Vec::new(),
            ended: false,
            state_known: false,
            trials: Vec::new(),
        };
        Self {
            d,
            warnings,
            targets: Vec::new(),
            planned: false,
            plan_error: None,
            unscripted: Vec::new(),
            plan_ms: 0,
            believed: None,
            lost: false,
            fresh_look: false,
            pending: None,
            early: None,
            checked: BTreeSet::new(),
            misses: 0,
            journal,
            journal_path: None,
        }
    }

    /// Plans the session: the trials wanted are the plan's own trials; the way from
    /// one to the next is worked out as the session goes.
    fn plan(&mut self, opt: &PlanOptions) -> Result<(), String> {
        let p = plan(&self.d, &self.journal.directions_sha256, opt)?;
        self.plan_ms = p
            .duration_ms
            .saturating_add(LEAD_MS.saturating_mul(p.trials.len() as u64));
        self.targets = p
            .trials
            .iter()
            .filter(|t| t.why != Why::Route)
            .map(|t| Target {
                action: t.action.clone(),
                why: t.why,
                tries: 0,
                state: TargetState::Open,
            })
            .collect();
        self.journal.seed = p.seed;
        self.journal.wishes = p.wishes;
        self.unscripted = p.unscripted;
        self.planned = true;
        self.plan_error = None;
        self.credit_all();
        Ok(())
    }

    /// Plans every wish that has an action, unless there is a plan already. A plan
    /// that cannot be made (too long for the directions' limits) is said in
    /// `session_brief` and `session_next`, and leaves no trials.
    fn ensure_plan(&mut self) {
        if !self.planned {
            if let Err(e) = self.plan(&PlanOptions::default()) {
                self.planned = true;
                self.plan_error = Some(format!(
                    "{e}: call session_brief with wishes or repeats to plan less"
                ));
            }
        }
    }

    /// Trials already counted in this session count toward the plan.
    fn credit_all(&mut self) {
        let counted: Vec<String> = self
            .journal
            .trials
            .iter()
            .filter(|t| t.counted)
            .map(|t| t.action.clone())
            .collect();
        for action in counted {
            self.credit(&action);
        }
    }

    fn credit(&mut self, action: &str) {
        if let Some(t) = self
            .targets
            .iter_mut()
            .find(|t| t.state == TargetState::Open && t.action == action)
        {
            t.state = TargetState::Done;
        }
    }

    fn counted(&self, action: &str) -> usize {
        self.journal
            .trials
            .iter()
            .filter(|t| t.counted && t.action == action)
            .count()
    }

    fn wanted(&self, action: &str) -> usize {
        self.targets.iter().filter(|t| t.action == action).count()
    }

    /// Per planned wish: trials counted of trials wanted, for its action and for
    /// each of its controls.
    fn progress(&self) -> Vec<Value> {
        self.journal
            .wishes
            .iter()
            .filter_map(|id| self.d.wish(id))
            .map(|w| {
                let action = w.action.as_deref().unwrap_or_default();
                let controls: serde_json::Map<String, Value> = w
                    .negative
                    .iter()
                    .chain(&w.competing)
                    .map(|c| {
                        (
                            c.clone(),
                            json!({ "counted": self.counted(c), "wanted": self.wanted(c) }),
                        )
                    })
                    .collect();
                let given_up = self
                    .targets
                    .iter()
                    .filter(|t| {
                        t.action == action
                            && matches!(t.state, TargetState::GivenUp | TargetState::NoRoute)
                    })
                    .count();
                json!({
                    "wish": w.id,
                    "action": action,
                    "counted": self.counted(action),
                    "wanted": self.wanted(action),
                    "given_up": given_up,
                    "controls": controls,
                })
            })
            .collect()
    }

    fn plan_summary(&self) -> Value {
        let mut v = json!({
            "wishes": self.journal.wishes,
            "unscripted": self.unscripted,
            "seed": self.journal.seed,
            "trials": self.targets.len(),
            "about_minutes": self.plan_ms.div_ceil(60_000),
            "progress": self.progress(),
        });
        if let Some(e) = &self.plan_error {
            v["error"] = json!(e);
        }
        v
    }

    /// Why no further action may be sent, when a limit of the directions is reached.
    /// `now_ms` is the game's clock, when it is known.
    fn over_budget(&self, now_ms: Option<u64>) -> Option<String> {
        let l = self.d.limits;
        if self.journal.trials.len() >= l.max_actions as usize {
            return Some(format!(
                "the directions allow {} actions in one session, and {} were sent",
                l.max_actions,
                self.journal.trials.len()
            ));
        }
        let first = self.journal.trials.first()?.t_ms;
        let now = now_ms.or_else(|| self.journal.trials.last().map(|t| t.t_ms))?;
        (now.saturating_sub(first) >= u64::from(l.max_minutes) * 60_000).then(|| {
            format!(
                "the directions allow {} minutes in one session, counted from its first action",
                l.max_minutes
            )
        })
    }

    fn legal_words(&self, state: Option<&str>) -> String {
        let ids: Vec<&str> = self.d.legal(state).iter().map(|a| a.id.as_str()).collect();
        if ids.is_empty() {
            "no action may start there".to_owned()
        } else {
            ids.join(", ")
        }
    }

    fn state_ids(&self) -> String {
        self.d
            .states
            .iter()
            .map(|s| s.id.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// What the directions say an action ends in, for the model to compare with.
    fn expected(&self, to: &str) -> Value {
        match self.d.state(to) {
            Some(s) => json!({ "state": s.id, "looks_like": s.looks_like }),
            None => json!({
                "state": UNKNOWN_STATE,
                "looks_like": "not known in advance: say which state the picture shows",
            }),
        }
    }

    /// The pure checks before an action is sent.
    fn may_act(&self, id: &str) -> Result<&Action, String> {
        if self.journal.ended {
            return Err(ENDED.into());
        }
        if let Some(i) = self.pending {
            let t = &self.journal.trials[i];
            let what = if t.completed.is_none() {
                "session_look waits for its play and takes the picture"
            } else if self.fresh_look {
                "session_confirm says which state its picture shows"
            } else {
                "session_look takes its picture"
            };
            return Err(format!(
                "trial {} ({}) has no verdict yet: {what}. Nothing else is sent before that",
                t.n, t.action
            ));
        }
        let a = self.d.action(id).ok_or_else(|| {
            format!("{id:?} is not an action of these directions. Only listed actions are sent: session_next names the next one")
        })?;
        if self.misses >= MAX_MISSES {
            return Err(format!(
                "{MAX_MISSES} actions in a row did not end where the directions say: stop and tell the developer. Once they have put the game back, session_look and session_confirm start it again"
            ));
        }
        if a.from != ANY_STATE {
            match self.believed.as_deref() {
                Some(at) if at == a.from => {}
                Some(at) => {
                    return Err(format!(
                        "{id} starts in state {}, and the last picture you confirmed shows {at}. From {at}: {}",
                        a.from,
                        self.legal_words(Some(at))
                    ))
                }
                None if !self.journal.state_known => {
                    return Err(format!(
                        "{id} starts in state {}, and the state of the game is not known: session_look, then session_confirm",
                        a.from,
                    ))
                }
                None => {
                    return Err(format!(
                        "{id} starts in state {}, and the state of the game is not known: session_look, then session_confirm. From an unknown screen: {}",
                        a.from,
                        self.legal_words(None)
                    ))
                }
            }
        } else if !self.journal.state_known {
            // F7: a recovery key such as Esc is sent only once a state has been known.
            return Err(format!(
                "{id} is a recovery action, and no state of these directions has been confirmed in this session yet, so the state of the game is not known: the owner must bring the game to one of the listed states ({}). Then session_look and session_confirm",
                self.state_ids()
            ));
        }
        if let Some(why) = self.over_budget(None) {
            return Err(format!("{why}: session_score, then session_end"));
        }
        Ok(a)
    }

    /// Records an action as sent. Returns its number.
    fn begin(&mut self, a: &Action, t_ms: u64) -> usize {
        let n = self.journal.trials.len();
        self.journal.trials.push(TrialRecord {
            n,
            action: a.id.clone(),
            from: self.believed.clone(),
            expected: a.to.clone(),
            t_ms,
            completed: None,
            paused_ms: 0,
            refused_clicks: 0,
            picture: None,
            saw: None,
            verdict: None,
            counted: false,
            note: String::new(),
            voided: false,
            lead_ms: None,
            missed: None,
        });
        self.pending = Some(n);
        self.early = None;
        self.fresh_look = false;
        n
    }

    /// The recording cannot be used at trial `n`: it no longer counts, and the plan wants
    /// it again, as often as the plan wanted the action in the first place.
    fn missed(&mut self, n: usize, why: &str) {
        let Some(t) = self.journal.trials.get_mut(n).filter(|t| t.counted) else {
            return;
        };
        t.counted = false;
        t.missed = Some(why.to_owned());
        let action = t.action.clone();
        let missed = self
            .journal
            .trials
            .iter()
            .filter(|t| t.missed.is_some() && t.action == action)
            .count();
        let again = missed <= self.wanted(&action);
        if let Some(target) = self
            .targets
            .iter_mut()
            .rev()
            .find(|t| t.state == TargetState::Done && t.action == action)
        {
            target.state = if again {
                TargetState::Open
            } else {
                TargetState::GivenUp
            };
        }
    }

    /// Voids the trial in progress, if there is one: it never counts. Returns a line about
    /// it for the model.
    fn void_pending(&mut self) -> Option<String> {
        let t = &mut self.journal.trials[self.pending?];
        t.voided = true;
        t.counted = false;
        Some(format!(
            "trial {} ({}) of the directed session is void and will not count in session_score",
            t.n, t.action
        ))
    }

    /// Takes the model's answer for the picture it has not judged yet.
    fn confirm(&mut self, saw: Option<String>, note: String) -> Value {
        self.fresh_look = false;
        let mut out = json!({ "saw": saw.as_deref().unwrap_or(UNKNOWN_ANSWER) });
        if let Some(i) = self.pending.take() {
            let t = &mut self.journal.trials[i];
            let verdict = match saw.as_deref() {
                None => Verdict::Unknown,
                Some(_) if t.expected == UNKNOWN_STATE => Verdict::Observed,
                Some(s) if s == t.expected => Verdict::AsExpected,
                Some(_) => Verdict::Elsewhere,
            };
            let not_counted = if t.voided {
                Some(VOID_WORDS.to_owned())
            } else if verdict == Verdict::Observed {
                Some("the action has no fixed end state, so it is no trial".to_owned())
            } else if verdict != Verdict::AsExpected {
                Some(format!(
                    "the picture shows {}, and the action should end in {}",
                    saw.as_deref().unwrap_or("an unknown screen"),
                    t.expected
                ))
            } else if t.completed != Some(true) {
                Some("its play was stopped before its end".to_owned())
            } else if t.paused_ms > 0 {
                Some(format!(
                    "its input waited {} ms (the game was not in front, or the developer held it), so the marker is not the moment of the input",
                    t.paused_ms
                ))
            } else if t.refused_clicks > 0 {
                Some("a click was not sent: the pointer was outside the game window".to_owned())
            } else {
                None
            };
            t.saw = Some(saw.clone().unwrap_or_else(|| UNKNOWN_ANSWER.to_owned()));
            t.verdict = Some(verdict);
            t.counted = not_counted.is_none();
            t.note = note;
            out["trial"] = json!(t.n);
            out["action"] = json!(t.action);
            out["expected"] = json!(t.expected);
            out["verdict"] = json!(verdict);
            out["counted"] = json!(t.counted);
            if let Some(why) = &not_counted {
                out["not_counted"] = json!(why);
            }
            let (action, counted) = (t.action.clone(), t.counted);
            if matches!(verdict, Verdict::Elsewhere | Verdict::Unknown) {
                self.misses += 1;
            } else {
                self.misses = 0;
            }
            if counted {
                self.credit(&action);
            } else if let Some(target) = self
                .targets
                .iter_mut()
                .find(|t| t.state == TargetState::Open)
                .filter(|t| t.action == action)
            {
                target.tries += 1;
                if target.tries >= MAX_TRIES {
                    target.state = TargetState::GivenUp;
                    out["given_up"] = json!(format!(
                        "{action} did not give a clean trial in {MAX_TRIES} tries: the plan goes on without this one"
                    ));
                }
            }
        } else if saw.is_some() {
            // A look with no action before it: the start, or the developer has put
            // the game back.
            self.misses = 0;
        }
        if saw.is_some() {
            self.journal.state_known = true;
        }
        self.lost = saw.is_none();
        self.believed = saw;
        out["state"] = json!(self.believed);
        out
    }

    /// The wishes of the plan a target belongs to, in words.
    fn reason(&self, t: &Target) -> String {
        let of = |pick: &dyn Fn(&Wish) -> bool| -> String {
            self.journal
                .wishes
                .iter()
                .filter_map(|id| self.d.wish(id))
                .filter(|w| pick(w))
                .map(|w| w.id.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        };
        let a = t.action.as_str();
        let what = match t.why {
            Why::Wish => format!(
                "the action of wish {}",
                of(&|w| w.action.as_deref() == Some(a))
            ),
            Why::Negative => format!(
                "the matched negative of wish {}",
                of(&|w| w.negative.as_deref() == Some(a))
            ),
            Why::Competing => format!(
                "a competing action of wish {}",
                of(&|w| w.competing.iter().any(|c| c == a))
            ),
            Why::Route => "on the way".to_owned(),
        };
        let done = self
            .targets
            .iter()
            .filter(|x| x.action == t.action && x.state == TargetState::Done)
            .count();
        format!("{what}: trial {} of {}", done + 1, self.wanted(a))
    }

    fn act(a: &Action, why: String) -> Value {
        let mut v = json!({
            "do": "session_act",
            "action": a.id,
            "input": a.input_words(),
            "from": a.from,
            "to": a.to,
            "why": why,
        });
        if !a.note.is_empty() {
            v["note"] = json!(a.note);
        }
        v
    }

    /// What to do next. Marks planned trials that cannot be reached any more.
    fn next(&mut self) -> Value {
        if self.journal.ended {
            return step("nothing", ENDED);
        }
        if let Some(i) = self.pending {
            let t = &self.journal.trials[i];
            return if t.completed.is_none() {
                step(
                    "session_look",
                    format!(
                        "trial {} ({}) is still playing: session_look with wait_s waits for it and takes the picture",
                        t.n, t.action
                    ),
                )
            } else if self.fresh_look {
                step(
                    "session_confirm",
                    format!(
                        "say which state the picture after trial {} ({}) shows, or {UNKNOWN_ANSWER}",
                        t.n, t.action
                    ),
                )
            } else {
                step(
                    "session_look",
                    format!("trial {} ({}) has no picture yet", t.n, t.action),
                )
            };
        }
        if self.fresh_look {
            return step(
                "session_confirm",
                format!("say which state the last picture shows, or {UNKNOWN_ANSWER}"),
            );
        }
        if self.misses >= MAX_MISSES {
            return step(
                "stop",
                format!("{MAX_MISSES} actions in a row did not end where the directions say. Tell the developer. Once they have put the game back, session_look and session_confirm start it again"),
            );
        }
        let Some(at) = self.believed.clone() else {
            if !self.lost {
                return step(
                    "session_look",
                    "the state of the game is not known yet: look, then say which state the picture shows",
                );
            }
            if !self.journal.state_known {
                // F7: no recovery key before a state has been known.
                return step(
                    "stop",
                    format!(
                        "the screen is none of the states, and no state has been confirmed in this session, so no recovery action is sent. The owner must bring the game to one of the listed states ({}); then session_look and session_confirm start it",
                        self.state_ids()
                    ),
                );
            }
            return match self.d.legal(None).first() {
                Some(recover) => Self::act(
                    recover,
                    "the screen is none of the states: a recovery action, then look again"
                        .to_owned(),
                ),
                None => step(
                    "stop",
                    "the screen is none of the states and the directions list no recovery action. Tell the developer. Once they have put the game back, session_look and session_confirm start it again",
                ),
            };
        };
        if let Some(why) = self.over_budget(None) {
            return step("session_score", format!("{why}. Then session_end"));
        }
        while let Some(i) = self
            .targets
            .iter()
            .position(|t| t.state == TargetState::Open)
        {
            let Some(a) = self.d.action(&self.targets[i].action) else {
                self.targets[i].state = TargetState::NoRoute;
                continue;
            };
            if a.from == at {
                return Self::act(a, self.reason(&self.targets[i]));
            }
            match self.d.route(&at, &a.from).as_deref() {
                Some([first, ..]) => {
                    return Self::act(
                        first,
                        format!("on the way to {}, where {} starts", a.from, a.id),
                    )
                }
                _ => self.targets[i].state = TargetState::NoRoute,
            }
        }
        if at != self.d.start {
            if let Some([first, ..]) = self.d.route(&at, &self.d.start).as_deref() {
                return Self::act(first, format!("back to the start state {}", self.d.start));
            }
        }
        if let Some(e) = &self.plan_error {
            step("session_brief", e.clone())
        } else if self.targets.is_empty() {
            step(
                "session_end",
                "the plan holds no trial: no wish of these directions has an action yet",
            )
        } else {
            step(
                "session_score",
                "every planned trial is done or given up: read the result of each wish, then session_end",
            )
        }
    }

    /// Where the session stands, in a few facts.
    fn standing(&self) -> Value {
        let pending = self.pending.map(|i| {
            let t = &self.journal.trials[i];
            json!({ "trial": t.n, "action": t.action, "playing": t.completed.is_none() })
        });
        json!({
            "state": self.believed,
            "pending": pending,
            "actions_sent": self.journal.trials.len(),
            "actions_allowed": self.d.limits.max_actions,
            "minutes_allowed": self.d.limits.max_minutes,
            "counted": self.journal.trials.iter().filter(|t| t.counted).count(),
            "ended": self.journal.ended,
            "journal": self.journal_path.as_ref().map(|p| p.display().to_string()),
        })
    }

    /// Goes on from the journal an earlier run of the server left for this recording.
    fn resume(&mut self, old: Journal) {
        // A journal written before `state_known` existed: a trial sent from a confirmed
        // state, or one whose picture showed a listed state, says one was known.
        self.journal.state_known = old.state_known
            || old.trials.iter().any(|t| {
                t.from.is_some()
                    || matches!(
                        t.verdict,
                        Some(Verdict::AsExpected | Verdict::Observed | Verdict::Elsewhere)
                    )
            });
        self.journal.trials = old.trials;
        self.journal.ended = old.ended;
        // Whatever the earlier run believed, this one has not seen the game yet.
        self.pending = None;
        self.believed = None;
        self.credit_all();
    }
}

impl Session {
    /// Binds run directions to this session and lists the `session_*` tools. Returns
    /// the warnings of the engine pack's hazards for the title.
    ///
    /// `exe_name` is the file name of the EXE this session was opened on; `packs` are
    /// the engine packs the developer passed.
    ///
    /// # Errors
    /// The file is not valid run directions, is for another EXE, names an engine pack
    /// that was not passed or that refuses sessions in the title, or an engine-pack
    /// hazard already refuses discovery probes in this game.
    pub fn direct(
        &mut self,
        bytes: &[u8],
        exe_name: &str,
        packs: &[Pack],
    ) -> Result<Vec<String>, String> {
        let d = Directions::parse(bytes)?;
        if !d.game.exe.eq_ignore_ascii_case(exe_name) {
            return Err(format!(
                "the directions are for {}, and this EXE is {exe_name}",
                d.game.exe
            ));
        }
        let warnings = if d.game.pack.is_empty() {
            Vec::new()
        } else {
            let pack = packs.iter().find(|p| p.id == d.game.pack).ok_or_else(|| {
                format!(
                    "the directions name engine pack {}: pass --pack <{}.json> so its hazards are checked",
                    d.game.pack, d.game.pack
                )
            })?;
            d.check_pack(pack)?
        };
        if let Some(why) = &self.probes_refused {
            return Err(format!("{why}, so no session runs in it"));
        }
        self.directed = Some(Directed::new(
            d,
            file_sha256(bytes),
            exe_name,
            &self.exe_sha256,
            warnings.clone(),
        ));
        Ok(warnings)
    }

    /// `true` when run directions are bound ([`Session::direct`]).
    #[must_use]
    pub const fn is_directed(&self) -> bool {
        self.directed.is_some()
    }

    fn dir(&mut self) -> Result<&mut Directed, String> {
        self.directed
            .as_mut()
            .ok_or_else(|| NO_DIRECTIONS.to_owned())
    }

    /// A free play, or anything else that moved the game outside the session tools:
    /// the state the model confirmed no longer holds.
    pub(crate) fn directed_lost_track(&mut self) {
        if let Some(dir) = self.directed.as_mut() {
            dir.believed = None;
            dir.fresh_look = false;
        }
    }

    /// Why a free play may not start now, if a trial is waiting for its verdict.
    pub(crate) fn directed_blocks_play(&self) -> Option<String> {
        let dir = self.directed.as_ref()?;
        let t = &dir.journal.trials[dir.pending?];
        Some(format!(
            "trial {} ({}) of the directed session has no verdict yet: session_look, then session_confirm",
            t.n, t.action
        ))
    }

    /// The run directions bound to this session, if any (`read_screen` reads by them).
    pub(crate) fn directions(&self) -> Option<&Directions> {
        self.directed.as_ref().map(|dir| &dir.d)
    }

    /// Every action of the directed session so far, as its journal holds it (the action
    /// hunt of a live recipe labels its recordings with the counted ones).
    pub(crate) fn directed_trials(&self) -> Option<&[TrialRecord]> {
        self.directed
            .as_ref()
            .map(|dir| dir.journal.trials.as_slice())
    }

    /// Counted trials whose recording nobody has checked yet.
    pub(crate) fn directed_unchecked(&self) -> Vec<usize> {
        self.directed.as_ref().map_or_else(Vec::new, |dir| {
            dir.journal
                .trials
                .iter()
                .filter(|t| t.counted && !dir.checked.contains(&t.n))
                .map(|t| t.n)
                .collect()
        })
    }

    /// The recording at trial `n` was checked: usable, or not and `why`. A trial it cannot
    /// use stops counting, and `session_next` asks for it again.
    ///
    /// # Errors
    /// The session journal cannot be written.
    pub(crate) fn directed_checked(&mut self, n: usize, why: Option<&str>) -> Result<(), String> {
        let dir = self.dir()?;
        dir.checked.insert(n);
        if let Some(why) = why {
            dir.missed(n, why);
            self.write_journal()?;
        }
        Ok(())
    }

    /// Why `read_screen` may not take its pictures now: a trial's play has not ended,
    /// and `session_look` waits for it.
    pub(crate) fn directed_play_running(&self) -> Option<String> {
        let dir = self.directed.as_ref()?;
        let t = &dir.journal.trials[dir.pending?];
        t.completed.is_none().then(|| {
            format!(
                "the play of trial {} ({}) has not ended: session_look waits for it and takes its picture, then read_screen reads the screen",
                t.n, t.action
            )
        })
    }

    /// `read_screen` took the picture the model judges next, as `session_look` would
    /// have (its first contact opens the session journal the same way).
    ///
    /// # Errors
    /// The session has ended, the game is not in an AI session, or the journal cannot
    /// be opened.
    pub(crate) fn directed_looked(&mut self, file: &str) -> Result<(), String> {
        let Some(dir) = self.directed.as_ref() else {
            return Ok(());
        };
        if dir.journal.ended {
            return Err(ENDED.into());
        }
        if dir.journal_path.is_none() {
            let game = self.game_session()?;
            self.open_journal(&game)?;
        }
        let dir = self.dir()?;
        dir.fresh_look = true;
        if let Some(i) = dir.pending {
            dir.journal.trials[i].picture = Some(file.to_owned());
        }
        self.write_journal()
    }

    /// Foreign input (the user-input guard) ended the live session: voids the trial of a
    /// directed session that was in progress and writes its journal. Returns the line
    /// about it, when there was a trial.
    pub(crate) fn directed_void_foreign_input(&mut self) -> Option<String> {
        let line = self.directed.as_mut()?.void_pending();
        // The session is over already: a journal that cannot be written changes
        // nothing about the trial being void in memory.
        let _ = self.write_journal();
        line
    }

    /// The game ended the session (`live_end` or `session_end`).
    pub(crate) fn directed_ended(&mut self) {
        if let Some(dir) = self.directed.as_mut() {
            dir.journal.ended = true;
        }
        // The game is gone or going: a journal that cannot be written now is not
        // worth failing the end for.
        let _ = self.write_journal();
    }

    /// A new game process in the same server (a fresh live session of an Autopilot
    /// run): once the last one ended, the directed session starts over with the same
    /// directions, nothing believed, and a journal of its own for the new recording.
    pub(crate) fn directed_new_game(&mut self) {
        let Some(dir) = self.directed.as_mut() else {
            return;
        };
        if !dir.journal.ended {
            return;
        }
        let (sha256, exe, exe_sha256) = (
            dir.journal.directions_sha256.clone(),
            dir.journal.exe.clone(),
            dir.journal.exe_sha256.clone(),
        );
        *dir = Directed::new(
            dir.d.clone(),
            sha256,
            &exe,
            &exe_sha256,
            dir.warnings.clone(),
        );
    }

    fn write_journal(&mut self) -> Result<(), String> {
        let Some(dir) = self.directed.as_ref() else {
            return Ok(());
        };
        let Some(path) = &dir.journal_path else {
            return Ok(());
        };
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
        }
        let text = serde_json::to_string_pretty(&dir.journal).map_err(|e| e.to_string())?;
        std::fs::write(path, text + "\n").map_err(|e| format!("{}: {e}", path.display()))
    }

    /// Names the journal after the directions and the recording's trace, goes on
    /// from one an earlier run of the server left, and writes it once, so that a
    /// journal that cannot be written stops the session before any input is sent.
    fn open_journal(&mut self, game: &Value) -> Result<(), String> {
        let exe_sha256 = self.exe_sha256.clone();
        let dir = self.dir()?;
        if dir.journal_path.is_some() {
            return Ok(());
        }
        let trace_path = game
            .get("trace")
            .and_then(Value::as_str)
            .filter(|p| p.to_ascii_lowercase().ends_with(".shtrace"))
            .ok_or("the game did not name its trace file")?;
        let file = trace_path.rsplit(['/', '\\']).next().unwrap_or_default();
        let stem: String = file
            .rsplit_once('.')
            .map_or(file, |(stem, _)| stem)
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
            .take(64)
            .collect();
        let stem = if stem.is_empty() {
            "session"
        } else {
            stem.as_str()
        };
        let sha = &dir.journal.directions_sha256;
        let name = format!(
            "ai-session-{}-{stem}-{}.json",
            dir.d.id,
            sha.get(..8).unwrap_or(sha)
        );
        let path = crate::live::resolve_local_observation_path(Some(&json!(name)), &exe_sha256)
            .map_err(|e| format!("the session journal cannot be written: {e}"))?;
        dir.journal.trace = file.to_owned();
        match std::fs::read(&path) {
            Ok(bytes) => {
                let old = serde_json::from_slice::<Journal>(&bytes)
                    .ok()
                    .filter(|old| {
                        old.schema == JOURNAL_SCHEMA
                            && old.directions == dir.journal.directions
                            && old.directions_sha256 == dir.journal.directions_sha256
                            && old.exe_sha256 == dir.journal.exe_sha256
                            && old.trace == dir.journal.trace
                    })
                    .ok_or_else(|| {
                        format!(
                            "{} is not the journal of this recording: move it away so a new one can be written",
                            path.display()
                        )
                    })?;
                dir.resume(old);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("{}: {e}", path.display())),
        }
        dir.journal_path = Some(path);
        if dir.journal.ended {
            return Err(ENDED.into());
        }
        self.write_journal()
            .map_err(|e| format!("the session journal cannot be written: {e}"))
    }

    /// The AI session as the game reports it.
    fn game_session(&mut self) -> Result<Value, String> {
        let status = self.live_status()?;
        status
            .get("session")
            .filter(|s| s.is_object())
            .cloned()
            .ok_or_else(|| NOT_A_SESSION.to_owned())
    }

    pub(crate) fn session_brief(&mut self, args: &Value) -> Result<Value, String> {
        let dir = self.dir()?;
        let asked = ["wishes", "repeats", "seed"]
            .iter()
            .any(|k| args.get(*k).is_some_and(|v| !v.is_null()));
        if asked {
            let opt = plan_options(args)?;
            dir.plan(&opt)
                .map_err(|e| format!("{e}. The plan in use stays"))?;
        }
        dir.ensure_plan();
        let next = dir.next();
        let journals = self.journals();
        let dir = self.dir()?;
        Ok(json!({
            "journals": journals,
            "directions": {
                "id": dir.d.id,
                "version": dir.d.version,
                "sha256": dir.journal.directions_sha256,
                "title": dir.d.game.title,
                "exe": dir.d.game.exe,
                "mode": dir.d.mode,
            },
            "brief": dir.d.brief(),
            "warnings": dir.warnings,
            "how": HOW,
            "plan": dir.plan_summary(),
            "session": dir.standing(),
            "next": next,
        }))
    }

    pub(crate) fn session_next(&mut self) -> Result<Value, String> {
        let dir = self.dir()?;
        dir.ensure_plan();
        let next = dir.next();
        Ok(json!({ "next": next, "session": dir.standing(), "progress": dir.progress() }))
    }

    pub(crate) fn session_confirm(&mut self, args: &Value) -> Result<Value, String> {
        let state = str_arg(args, "state")?.trim().to_owned();
        let note: String = match args.get("note") {
            None | Some(Value::Null) => String::new(),
            Some(Value::String(s)) => s
                .chars()
                .filter(|c| !c.is_control())
                .take(MAX_NOTE)
                .collect(),
            Some(v) => return Err(format!("note must be text, not {v}")),
        };
        let dir = self.dir()?;
        if dir.journal.ended {
            return Err(ENDED.into());
        }
        let saw = if state == UNKNOWN_ANSWER {
            None
        } else {
            Some(dir.d.state(&state).map(|s| s.id.clone()).ok_or_else(|| {
                format!(
                    "{state:?} is not a state of these directions: answer one of {}, or {UNKNOWN_ANSWER}",
                    dir.state_ids()
                )
            })?)
        };
        if !dir.fresh_look {
            return Err(match dir.pending.map(|i| &dir.journal.trials[i]) {
                Some(t) if t.completed.is_none() => format!(
                    "the play of trial {} ({}) has not ended: session_look waits for it and takes the picture to judge",
                    t.n, t.action
                ),
                _ => "there is no new picture to judge: session_look takes one".to_owned(),
            });
        }
        // A model that skipped the brief still gets a plan to follow.
        dir.ensure_plan();
        let mut out = dir.confirm(saw, note);
        out["next"] = dir.next();
        if let Err(e) = self.write_journal() {
            out["journal_error"] = json!(e);
        }
        Ok(out)
    }

    /// Waits for the play of the trial in progress, if there is one, records how it
    /// went, and takes the picture the model judges next.
    fn settle_and_look(
        &mut self,
        wait: Duration,
        stop: bool,
        args: &Value,
    ) -> Result<Value, String> {
        let playing = {
            let dir = self.dir()?;
            dir.pending
                .filter(|&i| dir.journal.trials[i].completed.is_none())
        };
        if let Some(i) = playing {
            let status = if stop {
                self.ask(&json!({ "cmd": "play_stop" }))?
            } else {
                self.play_status_within(wait)?
            };
            let dir = self.dir()?;
            let name = play_name(&dir.d, i, &dir.journal.trials[i].action);
            let t = &mut dir.journal.trials[i];
            if status.get("playing").and_then(Value::as_bool) == Some(true) {
                let waiting = status.get("waiting_for").and_then(Value::as_str);
                let why = waiting.map_or_else(
                    || "still playing: session_look with wait_s waits for it and takes the picture".to_owned(),
                    |w| format!("the play is waiting: {w}. Only the developer can change that: ask them, then session_look with wait_s. stop: true gives this trial up"),
                );
                return Ok(json!({
                    "trial": t.n,
                    "action": t.action,
                    "playing": true,
                    "sent": status.get("sent"),
                    "actions": status.get("actions"),
                    "waiting_for": waiting,
                    "next": step("session_look", why),
                }));
            }
            // Another play's status says nothing about this trial.
            let ours = status.get("name").and_then(Value::as_str) == Some(name.as_str());
            t.completed =
                Some(ours && status.get("completed").and_then(Value::as_bool) == Some(true));
            t.paused_ms = status.get("paused_ms").and_then(Value::as_u64).unwrap_or(0);
            t.refused_clicks = status
                .get("refused_clicks")
                .and_then(Value::as_u64)
                .unwrap_or(0);
        }
        let settled = self.settle_early()?;
        if args.get("picture").and_then(Value::as_bool) == Some(false) {
            let dir = self.dir()?;
            let mut out = json!({ "settled": settled, "next": dir.next() });
            if let Err(e) = self.write_journal() {
                out["journal_error"] = json!(e);
            }
            return Ok(out);
        }
        let label = {
            let dir = self.dir()?;
            dir.pending.map_or_else(
                || "look".to_owned(),
                |i| {
                    let t = &dir.journal.trials[i];
                    let mut label = format!("t{:04}-{}", t.n, t.action);
                    label.truncate(MAX_SHOT_LABEL);
                    label
                },
            )
        };
        let mut shot_args = json!({ "label": label });
        for key in ["max_side", "quality"] {
            if let Some(v) = args.get(key).filter(|v| !v.is_null()) {
                shot_args[key] = v.clone();
            }
        }
        let mut shot = match self.live_screenshot(&shot_args) {
            Ok(shot) => shot,
            Err(e) => {
                // How the play went is known even without its picture: keep it.
                let _ = self.write_journal();
                return Err(format!(
                    "{e}. There is nothing to judge yet: session_look takes the picture"
                ));
            }
        };
        if !settled.is_null() {
            shot["settled"] = settled;
        }
        let dir = self.dir()?;
        dir.fresh_look = true;
        if let Some(i) = dir.pending {
            let t = &mut dir.journal.trials[i];
            t.picture = shot.get("file").and_then(Value::as_str).map(str::to_owned);
            shot["trial"] = json!(t.n);
            shot["action"] = json!(t.action);
            shot["play"] = json!({
                "completed": t.completed,
                "paused_ms": t.paused_ms,
                "refused_clicks": t.refused_clicks,
            });
            let expected = t.expected.clone();
            shot["expected"] = dir.expected(&expected);
        }
        shot["state_before"] = json!(dir.believed);
        shot["next"] = dir.next();
        if let Err(e) = self.write_journal() {
            shot["journal_error"] = json!(e);
        }
        Ok(shot)
    }

    /// Waits until the screen of an `early` action has settled: at rest, and either like the
    /// screen the action leads to or clearly no longer the one it left, as far as the
    /// reads of this session know them. Otherwise the directions' whole settle time
    /// passes. `null` when the pending action is not `early`.
    ///
    /// This only decides when to look. What the screen shows is still for `read_screen`
    /// or the model to say.
    fn settle_early(&mut self) -> Result<Value, String> {
        let dir = self.dir()?;
        let (Some(i), Some(settle)) = (dir.pending, dir.early.take()) else {
            return Ok(Value::Null);
        };
        let t = dir.journal.trials[i].clone();
        let until = settle.until + t.paused_ms;
        let quiet = dir.d.action(&t.action).is_some_and(|a| a.steps.is_empty());
        let stays = t.from.as_ref() == Some(&t.expected);
        let mut before: Option<Thumbnail> = None;
        let mut rest_since: Option<u64> = None;
        loop {
            let look = self.ask(&json!({ "cmd": "thumbnail" }));
            let look = look.as_ref().ok().and_then(|v| {
                let grid = Thumbnail::from_hex(v.get("thumb")?.as_str()?)?;
                Some((v.get("t_ms")?.as_u64()?, grid))
            });
            let Some((now, grid)) = look else {
                // No look at the screen (another window in front, an older recorder): the
                // whole settle time passes, by the game's clock if it still answers.
                let now = self
                    .game_session()?
                    .get("t_ms")
                    .and_then(Value::as_u64)
                    .ok_or("the game did not say what time it is")?;
                std::thread::sleep(Duration::from_millis(until.saturating_sub(now)));
                return Ok(json!({ "early": false, "left_ms": 0 }));
            };
            let left = until.saturating_sub(now);
            // An action with no input that stays where it is has nothing to settle.
            if left == 0 || (quiet && stays) {
                return Ok(json!({ "early": left > 0, "left_ms": left }));
            }
            let rests = before
                .as_ref()
                .is_some_and(|b| b.diff_score(&grid) <= REST_DIFF);
            if rests {
                rest_since.get_or_insert(now);
            } else {
                rest_since = None;
            }
            let screens = &self.live.screens;
            let arrived = !stays
                && !grid.is_flat()
                && (screens.looks_like(&t.expected, &grid)
                    || t.from
                        .as_deref()
                        .is_some_and(|f| screens.has_left(f, &grid)));
            if arrived && rest_since.is_some_and(|since| now.saturating_sub(since) >= REST_MS) {
                return Ok(json!({ "early": true, "left_ms": left }));
            }
            before = Some(grid);
            std::thread::sleep(LOOK_EVERY);
        }
    }

    pub(crate) fn session_look(&mut self, args: &Value) -> Result<Value, String> {
        let stop = args.get("stop").and_then(Value::as_bool) == Some(true);
        let wait = wait_arg(args, 20)?;
        if self.dir()?.journal.ended {
            return Err(ENDED.into());
        }
        if self.dir()?.journal_path.is_none() {
            // The first contact: go on from the journal an earlier run of the server
            // left for this recording, if there is one.
            let game = self.game_session()?;
            self.open_journal(&game)?;
        }
        let mut shot = self.settle_and_look(wait, stop, args)?;
        if shot.get("jpeg_base64").is_some() {
            let dir = self.dir()?;
            shot["states"] = dir
                .d
                .states
                .iter()
                .map(|s| {
                    let mut v = json!({ "id": s.id, "looks_like": s.looks_like });
                    if !s.note.is_empty() {
                        v["note"] = json!(s.note);
                    }
                    v
                })
                .collect();
        }
        Ok(shot)
    }

    pub(crate) fn session_act(&mut self, args: &Value) -> Result<Value, String> {
        let id = str_arg(args, "action")?.to_owned();
        let early = args.get("early").and_then(Value::as_bool) == Some(true);
        let asked_wait = match args.get("wait_s") {
            None | Some(Value::Null) => None,
            Some(_) => Some(wait_arg(args, 0)?),
        };
        // What can be refused without the game.
        self.dir()?.may_act(&id)?;
        // The game: an AI session that may play, inside the directions' time.
        let game = self.game_session()?;
        if game.get("ended").and_then(Value::as_bool) == Some(true) {
            self.directed_ended();
            return Err(ENDED.into());
        }
        if game.get("input").and_then(Value::as_bool) == Some(false) {
            return Err(
                "this session may look but not play: the developer did not allow input".into(),
            );
        }
        let now = game.get("t_ms").and_then(Value::as_u64);
        self.open_journal(&game)?;
        // Once more: a journal an earlier run of the server left for this recording
        // has just been read, and its actions count toward the limits.
        let dir = self.dir()?;
        let action = dir.may_act(&id)?.clone();
        if let Some(why) = dir.over_budget(now) {
            return Err(format!("{why}: session_score, then session_end"));
        }
        let n = dir.journal.trials.len();
        let hold = early.then_some(EARLY_FLOOR_MS);
        // The game has been left alone since its last answer: that time is quiet too.
        let quiet = self
            .live
            .touched
            .filter(|_| early)
            .map_or(0, |at| at.elapsed().as_millis());
        let lead = LEAD_MS.saturating_sub(u64::try_from(quiet).unwrap_or(LEAD_MS));
        let dir = self.dir()?;
        let (script, duration_ms, cut) = trial_script(&dir.d, &action, n, lead, hold)?;
        let started = self.ask(&json!({ "cmd": "play", "script": script }))?;
        // From here on the input is on its way: this call answers with what happened
        // and never with an error, so nobody sends the action a second time.
        let t_ms = started
            .get("t_ms")
            .and_then(Value::as_u64)
            .or(now)
            .unwrap_or(0);
        let dir = self.dir()?;
        let n = dir.begin(&action, t_ms);
        if early {
            dir.journal.trials[n].lead_ms = (lead != LEAD_MS).then_some(lead);
            dir.early = Some(Settle {
                until: t_ms + duration_ms + action.settle_ms.saturating_sub(EARLY_FLOOR_MS),
            });
        }
        let mut out = json!({
            "trial": n,
            "action": action.id,
            "input": action.input_words(),
            "expected": dir.expected(&action.to),
        });
        if cut {
            out["settle_cut"] = json!("the settle time was cut to fit one play: if the picture still shows loading, session_look again before you answer");
        }
        let journal_error = self.write_journal().err();
        let wait = asked_wait.unwrap_or_else(|| {
            Duration::from_millis((duration_ms + PLAY_MARGIN_MS).min(MAX_WAIT_S * 1000))
        });
        let picture = !(early && args.get("picture").and_then(Value::as_bool) == Some(false));
        match self.settle_and_look(wait, false, &json!({ "picture": picture })) {
            Ok(Value::Object(look)) => {
                if let Some(o) = out.as_object_mut() {
                    o.extend(look);
                }
            }
            Ok(_) => {}
            Err(e) => {
                out["picture_error"] = json!(e);
                out["next"] = step(
                    "session_look",
                    "the action was sent and its picture is missing: session_look takes it. Do not send the action again",
                );
            }
        }
        if let Some(e) = journal_error {
            out["journal_error"] = json!(e);
        }
        Ok(out)
    }

    /// A journal an earlier session left under `.sledgehammer-local/`, checked against
    /// the directions bound here and this EXE.
    fn read_journal(&self, name: &Value) -> Result<Journal, String> {
        let dir = self.directed.as_ref().ok_or(NO_DIRECTIONS)?;
        if !name.is_string() {
            return Err(format!(
                "journal must be the file name of a session journal, not {name}"
            ));
        }
        let path = crate::live::resolve_local_observation_path(Some(name), &self.exe_sha256)
            .map_err(|e| e.replace("out_path", "journal"))?;
        let bytes = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let j: Journal = serde_json::from_slice(&bytes)
            .map_err(|e| format!("{}: not a session journal: {e}", path.display()))?;
        if j.schema != JOURNAL_SCHEMA {
            return Err(format!("{}: not a session journal", path.display()));
        }
        if !j.exe_sha256.eq_ignore_ascii_case(&self.exe_sha256) {
            return Err(format!(
                "{}: written on another build of the game",
                path.display()
            ));
        }
        if j.directions != dir.journal.directions
            || j.directions_sha256 != dir.journal.directions_sha256
        {
            return Err(format!(
                "{}: written under directions {} v{}, not the file this server was started with",
                path.display(),
                j.directions,
                j.version
            ));
        }
        Ok(j)
    }

    /// Journals of these directions under `.sledgehammer-local/`, by file name.
    fn journals(&self) -> Vec<String> {
        let Some(dir) = self.directed.as_ref() else {
            return Vec::new();
        };
        let sha = &dir.journal.directions_sha256;
        let (head, tail) = (
            format!("ai-session-{}-", dir.d.id),
            format!("-{}.json", sha.get(..8).unwrap_or(sha)),
        );
        let mut names: Vec<String> = std::fs::read_dir(crate::live::LOCAL_OBS_DIR)
            .into_iter()
            .flatten()
            .filter_map(|e| e.ok()?.file_name().into_string().ok())
            .filter(|n| n.starts_with(&head) && n.ends_with(&tail))
            .collect();
        names.sort();
        names.truncate(MAX_JOURNALS);
        names
    }

    pub(crate) fn session_score(&mut self, args: &Value) -> Result<Value, String> {
        let wanted = match args.get("wish") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) => Some(s.clone()),
            Some(v) => return Err(format!("wish must be a wish ID, not {v}")),
        };
        let mut p = Params::default();
        if let Some(v) = args.get("before_ms").and_then(Value::as_u64) {
            p.before_ms = v;
        }
        if let Some(v) = args.get("after_ms").and_then(Value::as_u64) {
            p.after_ms = v.max(1);
        }
        p.limit = page(args).0;
        self.dir()?;
        // An earlier session, from its journal and its trace as loaded at startup; or
        // this one, from the trace as far as the recorder has written it (once the
        // game is gone, the copy loaded last).
        let earlier = match args.get("journal") {
            None | Some(Value::Null) => None,
            Some(name) => Some(self.read_journal(name)?),
        };
        let mut stale = None;
        let index = if let Some(j) = &earlier {
            let file_of = |label: &str| label.rsplit(['/', '\\']).next().map(str::to_owned);
            match args.get("trace").filter(|v| !v.is_null()) {
                Some(v) => v
                    .as_u64()
                    .and_then(|i| usize::try_from(i).ok())
                    .filter(|i| *i < self.traces.len())
                    .ok_or_else(|| format!("trace {v} is not loaded"))?,
                None => self
                    .traces
                    .iter()
                    .position(|(label, ..)| file_of(label).as_deref() == Some(j.trace.as_str()))
                    .ok_or_else(|| {
                        format!(
                            "the trace of that session ({}) is not loaded: start the server with --recordings <the run folder> or --trace <file>",
                            j.trace
                        )
                    })?,
            }
        } else {
            let fresh = self
                .live_trace_path()
                .and_then(|path| self.load_live_trace(&path));
            let Some(index) = self.traces.iter().position(|(l, ..)| l == LIVE_TRACE) else {
                return Err(match fresh {
                    Err(e) => format!("the session's trace cannot be read: {e}"),
                    Ok(_) => "the session's trace is not loaded".to_owned(),
                });
            };
            stale = fresh.err();
            index
        };
        let dir = self.directed.as_ref().ok_or(NO_DIRECTIONS)?;
        let journal = earlier.as_ref().unwrap_or(&dir.journal);
        let (label, trace, _) = &self.traces[index];
        let times = marker_times(trace, &journal.trials);
        let wishes: Vec<&Wish> = match &wanted {
            Some(id) => vec![dir
                .d
                .wish(id)
                .ok_or_else(|| format!("{id:?} is not a wish of these directions"))?],
            None => journal
                .wishes
                .iter()
                .filter_map(|id| dir.d.wish(id))
                .collect(),
        };
        let mut results = Vec::new();
        for w in wishes {
            let Some(action) = w.action.as_deref() else {
                results.push(json!({
                    "wish": w.id,
                    "status": "no_action",
                    "note": "nobody has written down the input of this wish yet",
                }));
                continue;
            };
            let role = |a: &str| {
                if a == action {
                    Some(Role::Positive)
                } else if w.negative.as_deref() == Some(a) {
                    Some(Role::MatchedNegative)
                } else if w.competing.iter().any(|c| c == a) {
                    Some(Role::Confounder)
                } else {
                    None
                }
            };
            let mut labels = Vec::new();
            let mut not_in_trace = 0usize;
            for (t, at) in journal.trials.iter().zip(&times) {
                let (true, Some(role)) = (t.counted, role(&t.action)) else {
                    continue;
                };
                match at {
                    Some(ms) => labels.push(Label {
                        trace: label.clone(),
                        t_ms: *ms,
                        uncertainty_ms: 0,
                        role,
                        cohort: t.action.clone(),
                        source: Source::Marker,
                        instant: Instant::KeyDown,
                        notes: None,
                    }),
                    None => not_in_trace += 1,
                }
            }
            let scored = score(&[(label.as_str(), trace)], &labels, &p);
            let mut v = serde_json::to_value(&scored).map_err(|e| e.to_string())?;
            if let Some(list) = v.get_mut("functions").and_then(Value::as_array_mut) {
                for f in list {
                    if let Some(rva) = f.get("rva").and_then(Value::as_u64) {
                        let named = self.named(u32::try_from(rva).unwrap_or_default());
                        f["rva"] = named["rva"].clone();
                        f["name"] = named["name"].clone();
                        f["evidence"] = named["evidence"].clone();
                    }
                }
            }
            v["wish"] = json!(w.id);
            v["action"] = json!(action);
            if !w.domain.is_empty() {
                v["domain"] = json!(w.domain);
            }
            v["note"] = json!(w.note);
            v["not_in_trace"] = json!(not_in_trace);
            results.push(v);
        }
        let end_ms = trace
            .windows
            .last()
            .map_or(0, |w| w.t + u64::from(trace.window_ms));
        let mut out = json!({
            "trace": index,
            "end_ms": end_ms,
            "actions_sent": journal.trials.len(),
            "counted": journal.trials.iter().filter(|t| t.counted).count(),
            "wishes": results,
            "legend": "per wish: trials = valid trials by role/cohort; functions = what ran in the 0.5 s after the wish's action (counted once per trial) and not after its controls; score = positive rate minus the highest control rate; not_in_trace = counted trials whose marker the trace does not hold (yet). A high score is a lead: read the function with function_context and record a name with propose_name (ai_proposed). Co-occurrence, never proof of a role",
        });
        if earlier.is_none() {
            out["progress"] = json!(dir.progress());
        }
        if let Some(e) = stale {
            out["stale"] = json!(format!(
                "the game could not be asked ({e}): this is the trace as loaded last"
            ));
        }
        Ok(out)
    }

    pub(crate) fn session_end(&mut self) -> Result<Value, String> {
        {
            let dir = self.dir()?;
            if dir.journal.ended {
                return Err(ENDED.into());
            }
        }
        // `live_end` marks the session ended and writes the journal when it works.
        let ended = self.live_end()?;
        let dir = self.dir()?;
        let mut out = json!({
            "ended": true,
            "actions_sent": dir.journal.trials.len(),
            "counted": dir.journal.trials.iter().filter(|t| t.counted).count(),
            "progress": dir.progress(),
            "journal": dir.journal_path.as_ref().map(|p| p.display().to_string()),
            "next": "the session is over: the developer's harness closes the game and copies the trace and the pictures to its run folder. The journal holds every action with its time and verdict; session_score and the trace_* tools still read what was loaded here",
        });
        out["trace"] = ended.get("trace").cloned().unwrap_or(Value::Null);
        Ok(out)
    }
}

/// The tool definitions of a directed session, with the directions' own IDs as the
/// allowed values.
pub(crate) fn tools(dir: &Directed) -> Vec<Value> {
    let ids = |list: Vec<&str>, what: &str| -> Value {
        let mut v = json!({ "type": "string", "description": what });
        if list.len() <= MAX_ENUM {
            v["enum"] = json!(list);
        }
        v
    };
    let states = ids(
        dir.d
            .states
            .iter()
            .map(|s| s.id.as_str())
            .chain([UNKNOWN_ANSWER])
            .collect(),
        "The state the picture shows, or unknown when it is none of them",
    );
    let actions = ids(
        dir.d.actions.iter().map(|a| a.id.as_str()).collect(),
        "The action's ID",
    );
    let wish_ids: Vec<&str> = dir
        .d
        .wishes
        .iter()
        .filter(|w| w.action.is_some())
        .map(|w| w.id.as_str())
        .collect();
    let wish = ids(wish_ids.clone(), "One wish (default: every planned wish)");
    let wishes = {
        let mut items = json!({ "type": "string" });
        if wish_ids.len() <= MAX_ENUM {
            items["enum"] = json!(wish_ids);
        }
        json!({ "type": "array", "items": items, "description": "Plan only these wishes (default: every wish that has an action)" })
    };
    let wait = |what: &str| json!({ "type": "integer", "minimum": 0, "maximum": MAX_WAIT_S, "description": what });
    let about = format!(
        "Directed session ({} v{}, {})",
        dir.d.id, dir.d.version, dir.d.game.exe
    );
    vec![
        json!({
            "name": "session_brief",
            "description": format!("{about}: read this first. The run directions as text (rules, states, actions, wishes, values), the plan of trials made from the wishes, where the session stands and what to do next. With wishes, repeats or seed it plans again; trials already counted stay counted."),
            "inputSchema": { "type": "object", "properties": {
                "wishes": wishes,
                "repeats": { "type": "integer", "minimum": 1, "maximum": 100, "description": "Trials per wish, in place of each wish's own number" },
                "seed": { "type": "integer", "minimum": 0, "description": "Seed of the order inside each round (default 0)" }
            } }
        }),
        json!({
            "name": "session_look",
            "description": format!("{about}: a picture of the game as it is now, returned as an image, with what each state looks like. If the play of the last action is still running it waits up to wait_s for it first, and answers playing: true with no picture if it has not ended. Judge the picture with session_confirm. Taken only while the game window is in front."),
            "inputSchema": { "type": "object", "properties": {
                "wait_s": wait("Seconds to wait for a play still running (default 20)"),
                "stop": { "type": "boolean", "description": "Stop the play still running and release every key; its trial does not count" },
                "max_side": { "type": "integer", "minimum": 320, "maximum": 3840, "description": "Longest side in pixels (default 1280)" },
                "quality": { "type": "integer", "minimum": 1, "maximum": 100, "description": "JPEG quality (default 85)" }
            } }
        }),
        json!({
            "name": "session_confirm",
            "description": format!("{about}: say which state the picture you were just given shows. After an action this is its verdict: it counts as a trial only if the picture shows the state the directions expect and the play ran through undisturbed. Answer unknown when the screen is none of the states; never guess. Answers with what to do next."),
            "inputSchema": { "type": "object", "properties": {
                "state": states,
                "note": { "type": "string", "description": "A few words on what you saw, for the journal (optional, at most 300 characters)" }
            }, "required": ["state"] }
        }),
        json!({
            "name": "session_next",
            "description": format!("{about}: what the plan wants next, with the reason: the next trial, a step on the way to where it starts, a look, or the end. Also the count of trials per wish. Sends nothing."),
            "inputSchema": { "type": "object", "properties": {} }
        }),
        json!({
            "name": "session_act",
            "description": format!("{about}: send one listed action into the game: a quiet lead of {LEAD_MS} ms, a marker with the action's ID in the trace, the action's input, its settle time. Refused unless the action may start in the state you last confirmed, while an earlier action has no verdict, and past the directions' limits. Answers with the picture taken after the action as an image and the state the directions expect: judge it with session_confirm before anything else. If it answers playing: true, session_look goes on waiting. Never repeat an action because an answer looked odd: look first."),
            "inputSchema": { "type": "object", "properties": {
                "action": actions,
                "wait_s": wait("Seconds to wait for the action to settle (default: its own length)"),
                "early": { "type": "boolean", "description": "Move on as soon as the screen has changed and come to rest, instead of always waiting the settle time, and count the quiet time since the game last answered toward the lead (default false). settled.early in the answer says whether it did; if the picture then looks wrong, wait settled.left_ms and look again before you answer" }
            }, "required": ["action"] }
        }),
        json!({
            "name": "session_score",
            "description": format!("{about}: the result so far, per wish: the functions that ran right after the wish's action in the trials that counted, and not after its matched negative or its competing actions, scored by occurrence from the session's growing trace. Leads to read with function_context and name with propose_name; a score is never proof of a role."),
            "inputSchema": { "type": "object", "properties": {
                "wish": wish,
                "journal": { "type": "string", "description": "Score an earlier session instead: the file name of its journal under .sledgehammer-local (session_brief lists them). Its trace must be loaded (--recordings or --trace)" },
                "trace": { "type": "integer", "minimum": 0, "description": "With journal: which loaded trace is that session's (default: the one with the journal's trace file name)" },
                "before_ms": { "type": "integer", "minimum": 0, "description": "Span before each marker (default 1000)" },
                "after_ms": { "type": "integer", "minimum": 1, "description": "Span after each marker (default 500)" },
                "limit": { "type": "integer", "minimum": 1, "maximum": 200 }
            } }
        }),
        json!({
            "name": "session_end",
            "description": format!("{about}: end the session: a play in progress is stopped, the last of the trace is loaded, the journal is closed, and the developer's harness closes the game. Cannot be undone. Call session_score first if you want the result while the game is still there; it also works afterwards on the trace loaded last."),
            "inputSchema": { "type": "object", "properties": {} }
        }),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn directions() -> Directions {
        Directions::parse(
            json!({
                "schema": "sledgehammer.run-directions/1",
                "id": "mini",
                "version": 1,
                "maintained_in": "fallenclocks/sledgehammer",
                "game": { "title": "mini-rpg", "exe": "mini.exe" },
                "mode": "Single player.",
                "limits": { "max_minutes": 5, "max_actions": 12 },
                "states": [
                    { "id": "world", "looks_like": "The game world." },
                    { "id": "map", "looks_like": "The full-screen map." }
                ],
                "start": "world",
                "actions": [
                    { "id": "map.open", "from": "world", "to": "map", "steps": [{ "press": "M" }], "settle_ms": 1000 },
                    { "id": "map.close", "from": "map", "to": "world", "steps": [{ "press": "M" }], "settle_ms": 800 },
                    { "id": "idle", "from": "world", "to": "world", "steps": [], "settle_ms": 500 },
                    { "id": "load", "from": "world", "to": "world", "steps": [{ "hold": "F9", "ms": 60000 }], "settle_ms": 600000 },
                    { "id": "back", "from": "*", "to": "?", "steps": [{ "press": "ESC" }], "settle_ms": 400 }
                ],
                "wishes": [
                    { "id": "ui.map.open", "action": "map.open", "repeats": 2, "negative": "idle", "note": "Mods add map markers." }
                ]
            })
            .to_string()
            .as_bytes(),
        )
        .unwrap()
    }

    fn session() -> Directed {
        let mut dir = Directed::new(directions(), "ab".repeat(32), "mini.exe", "cd", Vec::new());
        dir.plan(&PlanOptions::default()).unwrap();
        dir
    }

    /// Sends `id` the way `session_act` does once the game has taken it, with a play
    /// that ran through, and a picture.
    fn sent(dir: &mut Directed, id: &str, t_ms: u64) {
        let a = dir.may_act(id).unwrap().clone();
        let n = dir.begin(&a, t_ms);
        dir.journal.trials[n].completed = Some(true);
        dir.fresh_look = true;
    }

    fn look_and_confirm(dir: &mut Directed, state: Option<&str>) -> Value {
        dir.fresh_look = true;
        dir.confirm(state.map(str::to_owned), String::new())
    }

    #[test]
    fn a_trial_is_a_lead_a_marker_the_input_and_the_settle_time() {
        let d = directions();
        let (script, ms, cut) =
            trial_script(&d, d.action("map.open").unwrap(), 7, LEAD_MS, None).unwrap();
        assert_eq!(script.name, "mini trial 7: map.open");
        assert_eq!(
            serde_json::to_value(&script.steps).unwrap(),
            json!([{ "wait_ms": 1500 }, { "marker": "map.open" }, { "press": "M" }, { "wait_ms": 1000 }])
        );
        assert_eq!((ms, cut), (1500 + 80 + 1000, false));
        // An idle trial is the marker and the waits.
        let (idle, ms, _) = trial_script(&d, d.action("idle").unwrap(), 0, LEAD_MS, None).unwrap();
        assert_eq!(idle.steps.len(), 3);
        assert_eq!(ms, 2000);
        // A settle time that does not fit one play is cut, and the play still fits.
        let (long, ms, cut) =
            trial_script(&d, d.action("load").unwrap(), 0, LEAD_MS, None).unwrap();
        assert!(cut);
        assert_eq!(ms, MAX_LIVE_PLAY_MS);
        assert!(
            sledgehammer_trace::script::expand(&long)
                .unwrap()
                .duration_ms
                <= MAX_LIVE_PLAY_MS
        );
    }

    #[test]
    fn nothing_is_sent_from_a_state_nobody_confirmed_or_out_of_turn() {
        let mut dir = session();
        // Before the first look: nothing, not even what may start anywhere (F7).
        assert_eq!(dir.next()["do"], "session_look");
        let why = dir.may_act("map.open").unwrap_err();
        assert!(
            why.contains("the state of the game is not known") && !why.contains("back"),
            "{why}"
        );
        let why = dir.may_act("back").unwrap_err();
        assert!(
            why.contains("recovery action") && why.contains("listed states"),
            "{why}"
        );
        assert!(dir.may_act("fire").unwrap_err().contains("not an action"));
        look_and_confirm(&mut dir, Some("world"));
        assert!(dir.may_act("back").is_ok());
        let why = dir.may_act("map.close").unwrap_err();
        assert!(
            why.contains("starts in state map")
                && why.contains("shows world")
                && why.contains("map.open"),
            "{why}"
        );
        // One action at a time: the next waits for the verdict of this one.
        sent(&mut dir, "map.open", 10_000);
        let why = dir.may_act("back").unwrap_err();
        assert!(
            why.contains("trial 0 (map.open) has no verdict yet"),
            "{why}"
        );
        assert_eq!(dir.next()["do"], "session_confirm");
        dir.confirm(Some("map".into()), String::new());
        assert!(dir.may_act("map.close").is_ok());
        // After the end nothing.
        dir.journal.ended = true;
        assert_eq!(dir.may_act("map.close").unwrap_err(), ENDED);
        assert_eq!(dir.next()["do"], "nothing");
    }

    #[test]
    fn the_plan_is_followed_by_the_shortest_way_and_counts_only_clean_trials() {
        let mut dir = session();
        assert_eq!(dir.targets.len(), 4, "two rounds of map.open and idle");
        look_and_confirm(&mut dir, Some("world"));
        let mut t = 0;
        let mut order = Vec::new();
        for _ in 0..12 {
            let next = dir.next();
            if next["do"] != "session_act" {
                assert_eq!(next["do"], "session_score", "{next}");
                break;
            }
            let id = next["action"].as_str().unwrap().to_owned();
            order.push(id.clone());
            sent(&mut dir, &id, t);
            t += 5000;
            let to = dir.d.action(&id).unwrap().to.clone();
            let out = dir.confirm(Some(to), String::new());
            assert_eq!(out["verdict"], "as_expected", "{out}");
            assert_eq!(out["counted"], true, "{out}");
        }
        // Each wished action and its negative twice, and the way back after each map.
        assert_eq!(
            order.iter().filter(|a| *a == "map.open").count(),
            2,
            "{order:?}"
        );
        assert_eq!(
            order.iter().filter(|a| *a == "idle").count(),
            2,
            "{order:?}"
        );
        assert_eq!(
            order.iter().filter(|a| *a == "map.close").count(),
            2,
            "{order:?}"
        );
        assert_eq!(dir.believed.as_deref(), Some("world"));
        let progress = dir.progress();
        assert_eq!(progress[0]["counted"], 2, "{progress:?}");
        assert_eq!(
            progress[0]["controls"]["idle"]["counted"], 2,
            "{progress:?}"
        );
    }

    #[test]
    fn a_trial_that_was_disturbed_or_ended_elsewhere_does_not_count() {
        let mut dir = session();
        look_and_confirm(&mut dir, Some("world"));
        // The developer held the input: the marker is not the moment of the key.
        sent(&mut dir, "map.open", 0);
        dir.journal.trials[0].paused_ms = 900;
        let out = dir.confirm(Some("map".into()), "the map".into());
        assert_eq!(
            (out["verdict"].as_str(), out["counted"].as_bool()),
            (Some("as_expected"), Some(false))
        );
        assert!(
            out["not_counted"]
                .as_str()
                .unwrap()
                .contains("waited 900 ms"),
            "{out}"
        );
        assert_eq!(dir.journal.trials[0].note, "the map");
        // Stopped before its end.
        sent(&mut dir, "map.close", 5000);
        dir.journal.trials[1].completed = Some(false);
        let out = dir.confirm(Some("world".into()), String::new());
        assert!(
            out["not_counted"].as_str().unwrap().contains("stopped"),
            "{out}"
        );
        // A click that was not sent.
        sent(&mut dir, "map.open", 10_000);
        dir.journal.trials[2].refused_clicks = 1;
        let out = dir.confirm(Some("map".into()), String::new());
        assert!(
            out["not_counted"].as_str().unwrap().contains("click"),
            "{out}"
        );
        // Ended somewhere else: the session believes the picture, not the directions.
        sent(&mut dir, "map.close", 15_000);
        let out = dir.confirm(Some("map".into()), String::new());
        assert_eq!(
            (out["verdict"].as_str(), out["counted"].as_bool()),
            (Some("elsewhere"), Some(false))
        );
        assert_eq!(dir.believed.as_deref(), Some("map"));
        // An action with no fixed end is never a trial, and the picture decides.
        sent(&mut dir, "back", 20_000);
        let out = dir.confirm(Some("world".into()), String::new());
        assert_eq!(
            (out["verdict"].as_str(), out["counted"].as_bool()),
            (Some("observed"), Some(false))
        );
        assert_eq!(dir.believed.as_deref(), Some("world"));
        assert_eq!(dir.counted("map.open"), 0);
    }

    #[test]
    fn a_trial_that_keeps_failing_is_given_up_and_a_lost_session_stops() {
        let mut dir = session();
        look_and_confirm(&mut dir, Some("world"));
        let first = dir.targets[0].action.clone();
        // The first planned trial never ends where it should: three tries, then on.
        for i in 0..MAX_TRIES {
            assert_eq!(dir.next()["action"], first.as_str());
            sent(&mut dir, &first, u64::from(i) * 5000);
            dir.journal.trials.last_mut().unwrap().paused_ms = 10;
            let to = dir.d.action(&first).unwrap().to.clone();
            let out = dir.confirm(Some(to), String::new());
            assert_eq!(out["given_up"].is_string(), i + 1 == MAX_TRIES, "{out}");
            if dir.believed.as_deref() == Some("map") {
                sent(&mut dir, "map.close", 99_000);
                dir.confirm(Some("world".into()), String::new());
            }
        }
        assert_eq!(dir.targets[0].state, TargetState::GivenUp);
        assert_ne!(dir.next()["do"], "stop");

        // An unknown screen before any known state (F7): no recovery key is offered or
        // sent; the session stops until the owner brings the game to a listed state.
        let mut dir = session();
        look_and_confirm(&mut dir, None);
        let next = dir.next();
        assert_eq!(next["do"], "stop", "{next}");
        let why = next["why"].as_str().unwrap();
        assert!(
            why.contains("no state has been confirmed")
                && why.contains("bring the game to one of the listed states")
                && why.contains("(world, map)"),
            "{why}"
        );
        assert!(dir.may_act("back").unwrap_err().contains("recovery action"));
        assert!(dir.journal.trials.is_empty());
        // Unknown again: still nothing.
        look_and_confirm(&mut dir, None);
        assert_eq!(dir.next()["do"], "stop");
        // The owner brings the game to a listed state: a look and a named state start it.
        look_and_confirm(&mut dir, Some("world"));
        assert_eq!(dir.next()["do"], "session_act");
        assert!(dir.journal.state_known);
    }

    #[test]
    fn after_a_known_state_an_unknown_screen_gets_the_recovery_action_until_five_misses() {
        let mut dir = session();
        look_and_confirm(&mut dir, Some("world"));
        // The game wanders off to a screen the directions do not describe.
        look_and_confirm(&mut dir, None);
        let next = dir.next();
        assert_eq!(
            (next["do"].as_str(), next["action"].as_str()),
            (Some("session_act"), Some("back")),
            "{next}"
        );
        assert!(dir.may_act("back").is_ok());
        for i in 0..MAX_MISSES {
            sent(&mut dir, "back", u64::from(i) * 3000);
            let out = dir.confirm(None, String::new());
            assert_eq!(out["verdict"], "unknown");
        }
        assert_eq!(dir.next()["do"], "stop");
        assert!(dir
            .may_act("back")
            .unwrap_err()
            .contains("tell the developer"));
        // The developer puts the game back; a look and a named state start it again.
        look_and_confirm(&mut dir, Some("world"));
        assert_eq!(dir.misses, 0);
        assert_eq!(dir.next()["do"], "session_act");
    }

    #[test]
    fn a_resumed_session_keeps_whether_a_state_was_known() {
        let mut dir = session();
        look_and_confirm(&mut dir, Some("world"));
        let text = serde_json::to_string(&dir.journal).unwrap();
        assert!(text.contains(r#""state_known":true"#), "{text}");
        let mut again = session();
        again.resume(serde_json::from_str(&text).unwrap());
        look_and_confirm(&mut again, None);
        assert_eq!(again.next()["action"], "back");

        // A journal from before the field: its trials say whether a state was known.
        let fresh = session();
        let text = serde_json::to_string(&fresh.journal).unwrap();
        assert!(!text.contains("state_known"), "{text}");
        let mut v: Value = serde_json::from_str(&text).unwrap();
        let mut known = session();
        look_and_confirm(&mut known, Some("world"));
        sent(&mut known, "map.open", 1000);
        known.confirm(Some("map".into()), String::new());
        v["trials"] = serde_json::to_value(&known.journal.trials).unwrap();
        let mut resumed = session();
        resumed.resume(serde_json::from_value(v).unwrap());
        assert!(resumed.journal.state_known);
        let mut blank = session();
        blank.resume(serde_json::from_str(&text).unwrap());
        assert!(!blank.journal.state_known);
        look_and_confirm(&mut blank, None);
        assert_eq!(blank.next()["do"], "stop");
    }

    #[test]
    fn the_directions_limits_hold() {
        let mut dir = session();
        look_and_confirm(&mut dir, Some("world"));
        // Minutes, on the game's clock, from the first action.
        sent(&mut dir, "idle", 1000);
        dir.confirm(Some("world".into()), String::new());
        assert!(dir.over_budget(Some(1000 + 4 * 60_000)).is_none());
        let why = dir.over_budget(Some(1000 + 5 * 60_000)).unwrap();
        assert!(why.contains("5 minutes"), "{why}");
        // Actions.
        for i in 1..12 {
            sent(&mut dir, "idle", 1000 + i * 3000);
            dir.confirm(Some("world".into()), String::new());
        }
        let why = dir.may_act("idle").unwrap_err();
        assert!(
            why.contains("allow 12 actions") && why.contains("session_end"),
            "{why}"
        );
        assert_eq!(dir.next()["do"], "session_score");
    }

    #[test]
    fn a_marker_is_found_between_its_play_and_the_next() {
        let mut w = sledgehammer_trace::TraceWriter::new(Vec::new(), 100, "").unwrap();
        for (t, detail) in [
            (1500, "map.open"),
            (2000, "paused: the game lost focus"),
            (6600, "map.close"),
            (11_500, "map.open"),
        ] {
            w.event(t, "script", detail).unwrap();
        }
        w.event(16_500, "marker", "idle").unwrap();
        let trace = Trace::read(&w.finish().unwrap()).unwrap();
        let mut dir = session();
        look_and_confirm(&mut dir, Some("world"));
        for (id, t, to) in [
            ("map.open", 0, "map"),
            ("map.close", 5000, "world"),
            ("map.open", 10_000, "map"),
            ("map.close", 15_000, "world"),
        ] {
            sent(&mut dir, id, t);
            dir.confirm(Some(to.into()), String::new());
        }
        // The last play's marker is not in the trace (yet): no time, no label.
        assert_eq!(
            marker_times(&trace, &dir.journal.trials),
            [Some(1500), Some(6600), Some(11_500), None]
        );
    }

    #[test]
    fn a_new_plan_keeps_what_was_counted() {
        let mut dir = session();
        look_and_confirm(&mut dir, Some("world"));
        sent(&mut dir, "idle", 0);
        dir.confirm(Some("world".into()), String::new());
        dir.plan(&PlanOptions {
            repeats: Some(1),
            seed: 9,
            ..PlanOptions::default()
        })
        .unwrap();
        assert_eq!(dir.journal.seed, 9);
        assert_eq!(dir.targets.len(), 2);
        let idle = dir.targets.iter().find(|t| t.action == "idle").unwrap();
        assert_eq!(idle.state, TargetState::Done);
        assert_eq!(dir.next()["action"], "map.open");
        // A plan that cannot be made changes nothing.
        assert!(dir
            .plan(&PlanOptions {
                wishes: vec!["nope".into()],
                ..PlanOptions::default()
            })
            .is_err());
        assert_eq!(dir.targets.len(), 2);
    }

    #[test]
    fn the_journal_reads_back_and_holds_no_picture() {
        let mut dir = session();
        look_and_confirm(&mut dir, Some("world"));
        sent(&mut dir, "map.open", 4200);
        dir.journal.trials[0].picture = Some("frames/abc-000002-t0000-map.open.jpg".into());
        dir.confirm(Some("map".into()), "map with the legend".into());
        let text = serde_json::to_string_pretty(&dir.journal).unwrap();
        let back: Journal = serde_json::from_str(&text).unwrap();
        assert_eq!(back, dir.journal);
        assert_eq!(back.schema, JOURNAL_SCHEMA);
        assert_eq!(back.lead_ms, LEAD_MS);
        assert!(!text.contains("/9j/"), "{text}");
        let t = &back.trials[0];
        assert_eq!(
            (
                t.action.as_str(),
                t.from.as_deref(),
                t.expected.as_str(),
                t.t_ms,
                t.counted
            ),
            ("map.open", Some("world"), "map", 4200, true)
        );
        // An unknown field is refused, so a journal of another format is not resumed.
        let mut v: Value = serde_json::from_str(&text).unwrap();
        v["extra"] = json!(1);
        assert!(serde_json::from_value::<Journal>(v).is_err());
    }

    #[test]
    fn the_tools_carry_the_directions_own_ids() {
        let dir = session();
        let list = tools(&dir);
        let names: Vec<&str> = list.iter().map(|t| t["name"].as_str().unwrap()).collect();
        assert_eq!(
            names,
            [
                "session_brief",
                "session_look",
                "session_confirm",
                "session_next",
                "session_act",
                "session_score",
                "session_end"
            ]
        );
        assert_eq!(
            list[2]["inputSchema"]["properties"]["state"]["enum"],
            json!(["world", "map", "unknown"])
        );
        assert_eq!(
            list[4]["inputSchema"]["properties"]["action"]["enum"],
            json!(["map.open", "map.close", "idle", "load", "back"])
        );
        assert_eq!(
            list[5]["inputSchema"]["properties"]["wish"]["enum"],
            json!(["ui.map.open"])
        );
        for t in &list {
            assert!(t["description"]
                .as_str()
                .unwrap()
                .starts_with("Directed session (mini v1, mini.exe)"));
        }
    }
}
