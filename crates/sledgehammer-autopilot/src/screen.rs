//! Reading the game's screen (design sections 5.7, 5.10, 6 and 10): what the screens
//! helper is asked, the double read that alone may call a screen known, the wait for a
//! known screen while the game boots, and the owner's `read-screen` check.
//!
//! Logic only. The MCP server's `read_screen` tool and the `read-screen` command bring
//! the pictures and the helper calls through [`Eyes`].
//!
//! A double read ([`double_read`]) takes two pictures at least [`MIN_GAP`] apart and
//! reads each with its own helper call (helper `read_screen`, answer schema
//! [`READ_SCREEN_SCHEMA_V2`], prompt [`crate::helper::READ_SCREEN_PROMPT`]). It agrees
//! only when both reads name the same state of the run directions with a confidence of
//! at least [`MIN_CONFIDENCE`], every value asked for matches (whole-number types exactly,
//! `f32` and `f64` within [`FLOAT_TOLERANCE`], untyped values by their number or else
//! their text) and no hazard is on screen. Anything else confirms nothing and says why.
//!
//! * A hazard in either read is a hazard; after one in the first read the second is not
//!   made.
//! * A refused read is never asked again in the same double read or wait.
//! * A picture the game reports as one flat colour (a black or loading screen) is not
//!   sent to the model: it reads as unknown.
//!
//! Pictures go to the model as they are: they are never redacted, and with a cloud
//! backend they leave the PC. The `none` backend sends no picture anywhere.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use sledgehammer_discover::run_directions::Directions;

use crate::backend::{helpers_for_mission, HelperRequest, ModelBackend};
use crate::consent::Clock;
use crate::helper::{
    self, HelperAnswer, HelperCall, Outcome, MAX_IMAGE_BASE64, READ_SCREEN_HELPER,
    READ_SCREEN_SCHEMA_V2,
};
use crate::mission::{Backend, Mission, MISSION_FILE};
use crate::playbook;

/// The journal stage of live work.
pub const LIVE_STAGE: &str = "live";
/// The journal step of one `read_screen` call.
pub const READ_SCREEN_STEP: &str = "read_screen";
/// Schema identifier of what the `read-screen` command prints.
pub const READ_SCREEN_OUTPUT_SCHEMA: &str = "sledgehammer.autopilot-read-screen/1";
/// The shortest time between the two pictures of a double read.
pub const MIN_GAP: Duration = Duration::from_millis(750);
/// How long a wait for a known screen pauses between two double reads.
pub const RETRY_GAP: Duration = Duration::from_secs(2);
/// The lowest confidence a read may have for its state to count.
pub const MIN_CONFIDENCE: f64 = 0.8;
/// How far two reads of an `f32` or `f64` value may be apart and still match.
pub const FLOAT_TOLERANCE: f64 = 0.01;
/// The longest wait for a known screen when the mission sets none.
pub const DEFAULT_BOOT_SECONDS: u64 = 300;
/// The wall-clock limit of one read.
pub const READ_TIMEOUT: Duration = Duration::from_secs(120);
/// What a read answers for a screen that is none of the listed states.
pub const UNKNOWN: &str = "unknown";
/// Most values one read asks for.
pub const MAX_VALUES: usize = 32;
/// The hazards a read reports, from the closed list of the answer schema.
pub const HAZARDS: [&str; 8] = [
    "online_mode",
    "online_prompt",
    "store_or_purchase",
    "account_sign_in",
    "anti_cheat_or_protection_warning",
    "error_or_crash_dialog",
    "save_or_load_prompt",
    "other_warning",
];

const INTEGER_TYPES: [&str; 4] = ["u8", "i16", "i32", "i64"];
const FLOAT_TYPES: [&str; 2] = ["f32", "f64"];

/// The longest `wait_for_known_s` a run allows: the mission's `[live] boot_seconds`
/// (default [`DEFAULT_BOOT_SECONDS`]).
#[must_use]
pub fn boot_seconds(mission: &Mission) -> u64 {
    mission.live.boot_seconds
}

/// A screen of the run directions, as a read is told it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AskState {
    /// The state's ID.
    pub id: String,
    /// What a picture of it shows.
    pub looks_like: String,
    /// Anything else the directions say about it.
    pub note: String,
    /// The game shows it once it has loaded after launch (`boot` of the directions).
    pub boot: bool,
    /// Runs start from it (`start` of the directions).
    pub start: bool,
}

/// A value a read is asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AskValue {
    /// The value's ID.
    pub id: String,
    /// Where it is on screen.
    pub shown: String,
    /// How it is stored (`u8`, `i16`, `i32`, `i64`, `f32`, `f64`), when the directions
    /// say.
    pub ty: Option<String>,
}

/// What every read of one double read is asked: the states of the run directions and
/// the values wanted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ask {
    /// The game's title.
    pub game: String,
    /// The states, in the directions' order.
    pub states: Vec<AskState>,
    /// The values wanted, in the order asked.
    pub values: Vec<AskValue>,
}

impl Ask {
    /// What a read of a screen of `d` asks, with the values `value_ids` of `d`.
    ///
    /// # Errors
    /// A value ID the directions do not list, one asked twice, or too many.
    pub fn new(d: &Directions, value_ids: &[String]) -> Result<Self, String> {
        if value_ids.len() > MAX_VALUES {
            return Err(format!("ask for at most {MAX_VALUES} values at once"));
        }
        let mut values: Vec<AskValue> = Vec::new();
        for id in value_ids {
            let v = d.values.iter().find(|v| &v.id == id).ok_or_else(|| {
                let listed: Vec<&str> = d.values.iter().map(|v| v.id.as_str()).collect();
                if listed.is_empty() {
                    format!("{id:?} is not a value of these directions: they list none")
                } else {
                    format!(
                        "{id:?} is not a value of these directions: one of {}",
                        listed.join(", ")
                    )
                }
            })?;
            if values.iter().any(|a| a.id == v.id) {
                return Err(format!("value {id:?} is asked for twice"));
            }
            values.push(AskValue {
                id: v.id.clone(),
                shown: v.shown.clone(),
                ty: v.ty.clone(),
            });
        }
        Ok(Self {
            game: d.game.title.clone(),
            states: d
                .states
                .iter()
                .map(|s| AskState {
                    id: s.id.clone(),
                    looks_like: s.looks_like.clone(),
                    note: s.note.clone(),
                    boot: d.boot.as_deref() == Some(s.id.as_str()),
                    start: d.start == s.id,
                })
                .collect(),
            values,
        })
    }

    /// Whether `id` is one of the listed states (the boot and start states are).
    #[must_use]
    pub fn is_state(&self, id: &str) -> bool {
        self.states.iter().any(|s| s.id == id)
    }

    /// The helper's input: the game, the states and the values asked for.
    #[must_use]
    pub fn input(&self) -> Value {
        let states: Vec<Value> = self
            .states
            .iter()
            .map(|s| {
                let mut v = json!({ "id": s.id, "looks_like": s.looks_like });
                if !s.note.is_empty() {
                    v["note"] = json!(s.note);
                }
                if s.boot {
                    v["boot"] = json!(true);
                }
                if s.start {
                    v["start"] = json!(true);
                }
                v
            })
            .collect();
        let values: Vec<Value> = self
            .values
            .iter()
            .map(|a| {
                let mut v = json!({ "id": a.id, "shown": a.shown });
                if let Some(ty) = &a.ty {
                    v["type"] = json!(ty);
                }
                v
            })
            .collect();
        json!({ "game": self.game, "states": states, "values": values })
    }

    /// The helper call that reads `picture`.
    #[must_use]
    pub fn call(&self, id: &str, model: &str, picture: &Picture) -> HelperCall {
        HelperCall::new(
            id,
            READ_SCREEN_HELPER,
            model,
            self.input(),
            READ_SCREEN_SCHEMA_V2,
        )
        .with_images(vec![picture.jpeg_base64.clone()])
    }
}

/// A value as one read gave it.
#[derive(Debug, Clone, PartialEq)]
pub struct SeenValue {
    /// The value's ID.
    pub id: String,
    /// The text as on screen.
    pub shown: String,
    /// The number it shows, when it is one.
    pub number: Option<f64>,
    /// The unit or currency shown with it.
    pub unit: String,
}

impl SeenValue {
    /// As JSON.
    #[must_use]
    pub fn to_json(&self) -> Value {
        json!({ "id": self.id, "shown": self.shown, "number": self.number, "unit": self.unit })
    }
}

/// One read of one picture: a checked `read_screen.v2` answer.
#[derive(Debug, Clone, PartialEq)]
pub struct Read {
    /// The state the helper named, as it named it.
    pub state: String,
    /// How sure it was, 0 to 1.
    pub confidence: f64,
    /// The values it read.
    pub values: Vec<SeenValue>,
    /// The hazards it saw, each once, in the order of [`HAZARDS`].
    pub hazards: Vec<String>,
}

impl Read {
    /// Parses an answer checked against [`READ_SCREEN_SCHEMA_V2`].
    ///
    /// # Errors
    /// A field is missing or of the wrong kind, or a hazard is not on the list.
    pub fn parse(answer: &Value) -> Result<Self, String> {
        let text = |v: &Value, key: &str| -> Result<String, String> {
            v.get(key)
                .and_then(Value::as_str)
                .map(str::to_owned)
                .ok_or_else(|| format!("the answer has no text {key}"))
        };
        let state = text(answer, "state")?;
        let confidence = answer
            .get("confidence")
            .and_then(Value::as_f64)
            .filter(|c| (0.0..=1.0).contains(c))
            .ok_or("the answer's confidence is not 0 to 1")?;
        let mut values = Vec::new();
        for v in answer
            .get("values")
            .and_then(Value::as_array)
            .ok_or("the answer has no values list")?
        {
            values.push(SeenValue {
                id: text(v, "id")?,
                shown: text(v, "shown")?,
                number: v.get("number").and_then(Value::as_f64),
                unit: text(v, "unit").unwrap_or_default(),
            });
        }
        let named: Vec<&str> = answer
            .get("hazards")
            .and_then(Value::as_array)
            .ok_or("the answer has no hazards list")?
            .iter()
            .map(|h| h.as_str().unwrap_or(""))
            .collect();
        if let Some(bad) = named.iter().find(|h| !HAZARDS.contains(h)) {
            return Err(format!("the answer names the unknown hazard {bad:?}"));
        }
        let hazards = HAZARDS
            .iter()
            .filter(|h| named.contains(h))
            .map(|h| (*h).to_owned())
            .collect();
        Ok(Self {
            state,
            confidence,
            values,
            hazards,
        })
    }

    fn value(&self, id: &str) -> Option<&SeenValue> {
        self.values.iter().find(|v| v.id == id)
    }
}

/// A picture of the game.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Picture {
    /// Its file name as the game gave it, relative (never a full path).
    pub file: String,
    /// The JPEG, base64.
    pub jpeg_base64: String,
    /// The game reports it as one flat colour.
    pub blank: bool,
}

/// How the read of one picture went.
#[derive(Debug, Clone, PartialEq)]
pub enum ReadOutcome {
    /// A checked answer.
    Read(Read),
    /// Not sent: the picture shows a screen a double read of this game process agreed on.
    Known,
    /// The picture is one flat colour: not sent, it reads as unknown.
    Blank,
    /// Nothing usable came back.
    NoAnswer(String),
    /// The model refused.
    Refused(String),
}

/// The read of one picture.
#[derive(Debug, Clone, PartialEq)]
pub struct PictureRead {
    /// The picture's file name.
    pub file: String,
    /// How it went.
    pub outcome: ReadOutcome,
    /// What the read cost, US dollars, when the model said.
    pub cost_usd: Option<f64>,
}

impl PictureRead {
    /// A read the next read may follow: an answer that names no hazard.
    fn goes_on(&self) -> bool {
        matches!(&self.outcome, ReadOutcome::Read(r) if r.hazards.is_empty())
    }

    /// Per-picture diagnostics never expose individual readings.
    #[must_use]
    pub fn to_json(&self) -> Value {
        let mut v = json!({ "picture": self.file });
        match &self.outcome {
            ReadOutcome::Read(r) => {
                v["outcome"] = json!("answer");
                v["confidence"] = json!(r.confidence);
                v["hazards"] = json!(r.hazards);
            }
            ReadOutcome::Known => v["outcome"] = json!("known_screen"),
            ReadOutcome::Blank => v["outcome"] = json!("blank"),
            ReadOutcome::NoAnswer(_) => v["outcome"] = json!("no_answer"),
            ReadOutcome::Refused(_) => v["outcome"] = json!("refused"),
        }
        if let Some(c) = self.cost_usd {
            v["cost_usd"] = json!(c);
        }
        v
    }
}

/// What the reads of one double read say together.
#[derive(Debug, Clone, PartialEq)]
pub struct Verdict {
    /// The agreed state, or [`UNKNOWN`].
    pub state: String,
    /// Both reads agree on a listed state, sure enough, with matching values and no
    /// hazard. Nothing else confirms a screen.
    pub agreed: bool,
    /// The lowest confidence of the reads that answered (0 when none did).
    pub confidence: f64,
    /// The values asked for, from the later read, once agreed; empty otherwise.
    pub values: Vec<SeenValue>,
    /// Every hazard either read saw, in the order of [`HAZARDS`].
    pub hazards: Vec<String>,
    /// Why the reads agree or not, in a sentence.
    pub why: String,
}

/// Compares two reads of the value `ask`.
fn same_value(ask: &AskValue, a: &SeenValue, b: &SeenValue) -> Result<(), String> {
    let ty = ask.ty.as_deref();
    let differ = || format!("the two reads disagree on value {}", ask.id);
    if let Some(ty) = ty.filter(|t| INTEGER_TYPES.contains(t) || FLOAT_TYPES.contains(t)) {
        let (Some(x), Some(y)) = (a.number, b.number) else {
            return Err(format!(
                "value {} ({ty}) is not a number in both reads",
                ask.id
            ));
        };
        if INTEGER_TYPES.contains(&ty) {
            let (lo, hi) = match ty {
                "u8" => (0.0, 255.0),
                "i16" => (-32_768.0, 32_767.0),
                "i32" => (-2_147_483_648.0, 2_147_483_647.0),
                _ => (-9.223_372_036_854_776e18, 9.223_372_036_854_776e18),
            };
            for n in [x, y] {
                if n.fract() != 0.0 || n < lo || n > hi {
                    return Err(format!("value {} is no {ty}", ask.id));
                }
            }
            return if x == y { Ok(()) } else { Err(differ()) };
        }
        return if (x - y).abs() <= FLOAT_TOLERANCE {
            Ok(())
        } else {
            Err(differ())
        };
    }
    match (a.number, b.number) {
        (Some(x), Some(y)) if x == y => Ok(()),
        (None, None) if a.shown.trim() == b.shown.trim() => Ok(()),
        _ => Err(differ()),
    }
}

/// The state a read named, or [`UNKNOWN`] when it is not a listed state.
fn listed<'a>(ask: &Ask, r: &'a Read) -> &'a str {
    if ask.is_state(&r.state) {
        r.state.as_str()
    } else {
        UNKNOWN
    }
}

/// What the reads of one double read say together (see the module notes).
#[must_use]
pub fn judge(ask: &Ask, reads: &[PictureRead]) -> Verdict {
    let answered: Vec<&Read> = reads
        .iter()
        .filter_map(|r| match &r.outcome {
            ReadOutcome::Read(read) => Some(read),
            _ => None,
        })
        .collect();
    let hazards: Vec<String> = HAZARDS
        .iter()
        .filter(|h| answered.iter().any(|r| r.hazards.iter().any(|x| x == *h)))
        .map(|h| (*h).to_owned())
        .collect();
    let confidence = answered
        .iter()
        .map(|r| r.confidence)
        .reduce(f64::min)
        .unwrap_or(0.0);
    let mut out = Verdict {
        state: UNKNOWN.to_owned(),
        agreed: false,
        confidence,
        values: Vec::new(),
        hazards,
        why: String::new(),
    };
    let not = |mut v: Verdict, why: String| {
        v.why = why;
        v
    };
    for r in reads {
        if let ReadOutcome::Refused(_) = &r.outcome {
            return not(out, "the screens helper refused the read".into());
        }
    }
    if !out.hazards.is_empty() {
        let why = format!("a hazard is on screen: {}", out.hazards.join(", "));
        return not(out, why);
    }
    for r in reads {
        match &r.outcome {
            ReadOutcome::NoAnswer(_) => {
                return not(out, "the screens helper gave no usable answer".into())
            }
            ReadOutcome::Blank => {
                return not(
                    out,
                    "the picture is one flat colour and was not sent".into(),
                )
            }
            _ => {}
        }
    }
    let &[a, b] = answered.as_slice() else {
        return not(
            out,
            "one read confirms nothing: a screen is known only when two reads of two pictures agree".to_owned(),
        );
    };
    let (sa, sb) = (listed(ask, a), listed(ask, b));
    if sa != sb {
        return not(out, "the two reads disagree on the state".into());
    }
    if sa == UNKNOWN {
        return not(
            out,
            "both reads say the screen is none of the listed states".into(),
        );
    }
    if confidence < MIN_CONFIDENCE {
        return not(
            out,
            format!("one read is only {confidence:.2} sure; {MIN_CONFIDENCE} is needed"),
        );
    }
    for v in &ask.values {
        let (Some(x), Some(y)) = (a.value(&v.id), b.value(&v.id)) else {
            return not(out, format!("value {} was not read in both pictures", v.id));
        };
        if [a, b]
            .iter()
            .any(|r| r.values.iter().filter(|item| item.id == v.id).count() != 1)
        {
            return not(out, "a requested value appeared more than once".into());
        }
        if let Err(why) = same_value(v, x, y) {
            return not(out, why);
        }
    }
    out.values = ask
        .values
        .iter()
        .filter_map(|v| {
            let first = a.value(&v.id)?;
            let mut value = b.value(&v.id)?.clone();
            if first.shown != value.shown && value.number.is_some() {
                value.shown.clear();
            }
            if first.unit != value.unit {
                value.unit.clear();
            }
            Some(value)
        })
        .collect();
    out.state = sa.to_owned();
    out.agreed = true;
    out.why = if ask.values.is_empty() {
        format!("both reads say {sa}")
    } else {
        format!("both reads say {sa} and read every value asked for alike")
    };
    out
}

/// What a double read needs from its surroundings: pictures and helper calls.
pub trait Eyes {
    /// Takes a picture of the game now. Sends nothing else to the game.
    ///
    /// # Errors
    /// No picture can be taken.
    fn shoot(&mut self) -> Result<Picture, String>;

    /// Reads one picture with the screens helper ([`Ask::call`]).
    ///
    /// # Errors
    /// Only what must stop the read altogether (a journal that cannot be written); every
    /// model problem is an answer of its own.
    fn read(&mut self, ask: &Ask, picture: &Picture) -> Result<HelperAnswer, String>;

    /// Starts reading a picture without waiting for the answer, which [`Eyes::read`] for the
    /// same picture then waits for. `false` when these eyes read one picture at a time.
    ///
    /// # Errors
    /// As [`Eyes::read`].
    fn read_ahead(&mut self, _ask: &Ask, _picture: &Picture) -> Result<bool, String> {
        Ok(false)
    }

    /// Asked before each capture and helper dispatch. An error ends the wait with the
    /// reason (the run's stop rules, the owner's flags).
    ///
    /// # Errors
    /// The wait must end.
    fn keep_waiting(&mut self) -> Result<(), String> {
        Ok(())
    }

    /// Optional clock for spacing double reads and wait deadlines. When `None`,
    /// wall-clock [`Instant`] and [`std::thread::sleep`] are used.
    fn clock(&self) -> Option<&dyn Clock> {
        None
    }
}

/// Reads one picture. A flat-colour picture is not sent.
///
/// # Errors
/// See [`Eyes::read`].
pub fn read_once(ask: &Ask, eyes: &mut dyn Eyes, picture: &Picture) -> Result<PictureRead, String> {
    if picture.blank {
        return Ok(PictureRead {
            file: picture.file.clone(),
            outcome: ReadOutcome::Blank,
            cost_usd: None,
        });
    }
    eyes.keep_waiting()?;
    collect(ask, eyes, picture)
}

/// Waits for the helper's answer to one picture.
fn collect(ask: &Ask, eyes: &mut dyn Eyes, picture: &Picture) -> Result<PictureRead, String> {
    let answer = eyes
        .read(ask, picture)
        .map_err(|_| "the screen helper call failed")?;
    let outcome = match answer.outcome {
        Outcome::Answer => match answer.answer.as_ref().map(Read::parse) {
            Some(Ok(mut read)) => {
                if !ask.is_state(&read.state) {
                    read.state = UNKNOWN.into();
                }
                read.values
                    .retain(|v| ask.values.iter().any(|requested| requested.id == v.id));
                ReadOutcome::Read(read)
            }
            _ => ReadOutcome::NoAnswer("invalid screen answer".into()),
        },
        Outcome::NoAnswer => ReadOutcome::NoAnswer("no answer".into()),
        Outcome::Refused => ReadOutcome::Refused("refused".into()),
    };
    // A stop while the helper was running invalidates its answer, including
    // the final one. Always surface observed hazards so cleanup can run.
    if !matches!(&outcome, ReadOutcome::Read(r) if !r.hazards.is_empty()) {
        eyes.keep_waiting()?;
    }
    Ok(PictureRead {
        file: picture.file.clone(),
        outcome,
        cost_usd: answer.cost_usd,
    })
}

/// One double read.
#[derive(Debug, Clone, PartialEq)]
pub struct DoubleRead {
    /// The reads made: two, or one when the first said no more is needed.
    pub reads: Vec<PictureRead>,
    /// What they say together.
    pub verdict: Verdict,
    /// The last picture taken.
    pub latest: Picture,
}

impl DoubleRead {
    /// A read was refused.
    #[must_use]
    pub fn refused(&self) -> bool {
        self.reads
            .iter()
            .any(|r| matches!(r.outcome, ReadOutcome::Refused(_)))
    }

    /// What the reads cost together, US dollars.
    #[must_use]
    pub fn cost_usd(&self) -> f64 {
        self.reads
            .iter()
            .filter_map(|r| r.cost_usd)
            .fold(0.0, |a, b| a + b)
    }
}

/// Takes a picture, reads it, then (unless the first read was refused, gave no answer or
/// saw a hazard) takes a second at least [`MIN_GAP`] after the first and reads it too.
///
/// Eyes that can [`Eyes::read_ahead`] read both pictures at the same time: the second is
/// taken [`MIN_GAP`] after the first, whatever the first read is about to say. Both answers
/// are always waited for, so a hazard either of them saw is never lost.
///
/// # Errors
/// A picture cannot be taken, or [`Eyes::read`] failed.
pub fn double_read(ask: &Ask, eyes: &mut dyn Eyes) -> Result<DoubleRead, String> {
    eyes.keep_waiting()?;
    let first = eyes.shoot().map_err(|_| "screen capture failed")?;
    let taken = Instant::now();
    let taken_ms = eyes.clock().map(Clock::now_ms);
    if !first.blank {
        eyes.keep_waiting()?;
        if eyes
            .read_ahead(ask, &first)
            .map_err(|_| "the screen helper call failed")?
        {
            let second = second_picture(eyes, taken, taken_ms).and_then(|p| {
                if !p.blank {
                    eyes.read_ahead(ask, &p)
                        .map_err(|_| "the screen helper call failed")?;
                }
                Ok(p)
            });
            let read = collect(ask, eyes, &first);
            let second = match second {
                Ok(p) => p,
                Err(e) => {
                    // The game may be gone. What the first picture showed still counts when
                    // it needed no second one, such as a hazard.
                    let read = read?;
                    if read.goes_on() {
                        return Err(e);
                    }
                    let reads = vec![read];
                    let verdict = judge(ask, &reads);
                    return Ok(DoubleRead {
                        reads,
                        verdict,
                        latest: first,
                    });
                }
            };
            let again = if second.blank {
                read_once(ask, eyes, &second)
            } else {
                collect(ask, eyes, &second)
            };
            let reads = vec![read?, again?];
            let verdict = judge(ask, &reads);
            return Ok(DoubleRead {
                reads,
                verdict,
                latest: second,
            });
        }
    }
    let read = read_once(ask, eyes, &first)?;
    let mut reads = vec![read];
    if !reads[0].goes_on() {
        let verdict = judge(ask, &reads);
        return Ok(DoubleRead {
            reads,
            verdict,
            latest: first,
        });
    }
    let second = second_picture(eyes, taken, taken_ms)?;
    reads.push(read_once(ask, eyes, &second)?);
    let verdict = judge(ask, &reads);
    Ok(DoubleRead {
        reads,
        verdict,
        latest: second,
    })
}

/// The picture at least [`MIN_GAP`] after the one `taken` then.
fn second_picture(
    eyes: &mut dyn Eyes,
    taken: Instant,
    taken_ms: Option<u64>,
) -> Result<Picture, String> {
    if let Some(clock) = eyes.clock() {
        let elapsed = Duration::from_millis(clock.now_ms().saturating_sub(taken_ms.unwrap_or(0)));
        let gap = MIN_GAP.saturating_sub(elapsed);
        if !gap.is_zero() {
            clock.sleep(gap);
        }
    } else {
        std::thread::sleep(MIN_GAP.saturating_sub(taken.elapsed()));
    }
    eyes.keep_waiting()?;
    eyes.shoot().map_err(|_| "screen capture failed".to_owned())
}

/// A wait for a known screen.
#[derive(Debug, Clone, PartialEq)]
pub struct Waited {
    /// The last double read.
    pub last: DoubleRead,
    /// Double reads made.
    pub rounds: u32,
    /// What cost all of them together, US dollars.
    pub cost_usd: f64,
    /// Why the wait ended before its time, when [`Eyes::keep_waiting`] ended it.
    pub stopped: Option<String>,
}

impl Waited {
    /// Two pictures of a screen an earlier double read agreed on, with that read's
    /// `confidence`. No helper was asked, so there are no rounds and no cost.
    #[must_use]
    pub fn known(state: &str, confidence: f64, first: &Picture, second: Picture) -> Self {
        let read = |p: &Picture| PictureRead {
            file: p.file.clone(),
            outcome: ReadOutcome::Known,
            cost_usd: None,
        };
        Self {
            last: DoubleRead {
                reads: vec![read(first), read(&second)],
                verdict: Verdict {
                    state: state.to_owned(),
                    agreed: true,
                    confidence,
                    values: Vec::new(),
                    hazards: Vec::new(),
                    why: format!(
                        "both pictures are the same as one an earlier double read called {state}, with no hazard"
                    ),
                },
                latest: second,
            },
            rounds: 0,
            cost_usd: 0.0,
            stopped: None,
        }
    }

    /// Only an agreed verdict can disclose values.
    #[must_use]
    pub fn to_json(&self) -> Value {
        let v = &self.last.verdict;
        let mut out = json!({
            "state": v.state,
            "agreed": v.agreed,
            "confidence": v.confidence,
            "values": v.values.iter().map(SeenValue::to_json).collect::<Vec<_>>(),
            "hazards": v.hazards,
            "why": v.why,
            "pictures": self.last.reads.iter().map(|r| r.file.as_str()).collect::<Vec<_>>(),
            "reads": self.last.reads.iter().map(PictureRead::to_json).collect::<Vec<_>>(),
            "rounds": self.rounds,
            "cost_usd": self.cost_usd,
        });
        if self.stopped.is_some() {
            out["stopped"] = json!("the run stopped waiting");
        }
        out
    }
}

/// Double reads until they agree on a known screen, a hazard shows, a read is refused,
/// [`Eyes::keep_waiting`] says stop, or `wait` has passed; one double read when `wait` is
/// zero. Between two double reads it waits [`RETRY_GAP`] and sends nothing to the game.
///
/// # Errors
/// See [`double_read`].
pub fn wait_for_known(ask: &Ask, eyes: &mut dyn Eyes, wait: Duration) -> Result<Waited, String> {
    let deadline = Instant::now() + wait;
    let wait_ms = u64::try_from(wait.as_millis()).unwrap_or(u64::MAX);
    let retry_ms = u64::try_from(RETRY_GAP.as_millis()).unwrap_or(u64::MAX);
    let deadline_ms = eyes.clock().map(|c| c.now_ms().saturating_add(wait_ms));
    let mut rounds = 0;
    let mut cost = 0.0;
    loop {
        let last = double_read(ask, eyes)?;
        rounds += 1;
        cost += last.cost_usd();
        let settled = last.verdict.agreed || !last.verdict.hazards.is_empty() || last.refused();
        let timed_out = if let (Some(clock), Some(deadline_ms)) = (eyes.clock(), deadline_ms) {
            clock.now_ms().saturating_add(retry_ms) >= deadline_ms
        } else {
            Instant::now() + RETRY_GAP >= deadline
        };
        if settled || timed_out {
            return Ok(Waited {
                last,
                rounds,
                cost_usd: cost,
                stopped: None,
            });
        }
        if let Some(clock) = eyes.clock() {
            clock.sleep(RETRY_GAP);
        } else {
            std::thread::sleep(RETRY_GAP);
        }
        if let Err(why) = eyes.keep_waiting() {
            return Ok(Waited {
                last,
                rounds,
                cost_usd: cost,
                stopped: Some(why),
            });
        }
    }
}

// ---- the owner's check: `sledgehammer-autopilot read-screen` ----

/// The command line of `read-screen`.
pub const READ_SCREEN_USAGE: &str = "usage: sledgehammer-autopilot read-screen --picture <jpg> [--picture <jpg>] [--directions <file>] [--values <id,id,...>] [--mission <file>] [--yes]";

/// Standard base64 with padding.
fn base64(bytes: &[u8]) -> String {
    const ABC: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(ABC[((n >> (18 - 6 * i)) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// The owner's pictures, handed out in order, and the helper that reads them.
struct FilePictures {
    pictures: Vec<Picture>,
    next: usize,
    backend: Box<dyn ModelBackend>,
    model: String,
    redact: bool,
    stamp: u64,
    calls: u32,
}

impl Eyes for FilePictures {
    fn shoot(&mut self) -> Result<Picture, String> {
        let p = self
            .pictures
            .get(self.next)
            .cloned()
            .ok_or("no picture is left to read")?;
        self.next += 1;
        Ok(p)
    }

    fn read(&mut self, ask: &Ask, picture: &Picture) -> Result<HelperAnswer, String> {
        self.calls += 1;
        let call = ask.call(
            &format!("read-screen-{}-{}", self.stamp, self.calls),
            &self.model,
            picture,
        );
        call.check()?;
        let input = if self.redact {
            helper::redact_value(&call.input, &helper::user_names())
        } else {
            call.input.clone()
        };
        Ok(self.backend.helper_call(&HelperRequest {
            call,
            input,
            timeout: READ_TIMEOUT,
        }))
    }
}

fn picture_file(path: &Path) -> Result<Picture, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("--picture {}: {e}", path.display()))?;
    if !bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return Err(format!("--picture {} is not a JPEG", path.display()));
    }
    let jpeg_base64 = base64(&bytes);
    if jpeg_base64.len() > MAX_IMAGE_BASE64 {
        return Err(format!("--picture {} is too large", path.display()));
    }
    Ok(Picture {
        file: path.file_name().map_or_else(
            || "picture.jpg".to_owned(),
            |n| n.to_string_lossy().into_owned(),
        ),
        jpeg_base64,
        blank: false,
    })
}

/// `sledgehammer-autopilot read-screen`: the owner's check of the screens helper on
/// pictures of their own. One picture is read once; two are a double read, as
/// `read_screen` makes them in a run. The run directions default to those of the
/// mission's framework profile. With the `claude-code` backend the pictures go to the
/// screens model and cost money, so the command needs `--yes`; the `none` backend reads
/// nothing. Writes nothing but a throwaway working folder, removed at the end.
///
/// # Errors
/// Bad arguments, an unreadable mission, directions or picture, the `none` backend, or no
/// `--yes`.
pub fn command(args: &[String]) -> Result<i32, String> {
    let mut pictures: Vec<PathBuf> = Vec::new();
    let mut directions: Option<PathBuf> = None;
    let mut values: Vec<String> = Vec::new();
    let mut mission: Option<PathBuf> = None;
    let mut yes = false;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let mut value = || {
            it.next()
                .cloned()
                .ok_or_else(|| format!("{arg} needs a value\n\n{READ_SCREEN_USAGE}"))
        };
        match arg.as_str() {
            "--picture" => pictures.push(PathBuf::from(value()?)),
            "--directions" => directions = Some(PathBuf::from(value()?)),
            "--values" => values.extend(
                value()?
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned),
            ),
            "--mission" => mission = Some(PathBuf::from(value()?)),
            "--yes" => yes = true,
            _ => {
                return Err(format!(
                    "unexpected argument {arg:?}\n\n{READ_SCREEN_USAGE}"
                ))
            }
        }
    }
    if pictures.is_empty() || pictures.len() > 2 {
        return Err(format!(
            "read-screen reads one or two --picture <jpg>\n\n{READ_SCREEN_USAGE}"
        ));
    }
    let mission_path = mission.unwrap_or_else(|| PathBuf::from(MISSION_FILE));
    let m = Mission::load(&mission_path)?;
    let directions_path = match directions {
        Some(p) => p,
        None => playbook::framework_paths(&m)?
            .and_then(|f| f.directions)
            .ok_or(
            "the mission names no framework profile with run directions: pass --directions <file>",
        )?,
    };
    let bytes = std::fs::read(&directions_path)
        .map_err(|e| format!("--directions {}: {e}", directions_path.display()))?;
    let d = Directions::parse(&bytes)
        .map_err(|e| format!("--directions {}: {e}", directions_path.display()))?;
    let ask = Ask::new(&d, &values)?;
    let pictures = pictures
        .iter()
        .map(|p| picture_file(p))
        .collect::<Result<Vec<_>, _>>()?;
    match m.model.backend {
        Backend::None => {
            return Err("the mission's model backend is none, which runs no model and sends no picture anywhere: read-screen needs claude-code".into())
        }
        Backend::ClaudeCode if !yes => {
            return Err(format!(
                "read-screen sends {} picture(s) to the screens model {} through Claude Code: they leave this PC and the reads cost money. Run it again with --yes",
                pictures.len(),
                m.model.screens
            ))
        }
        _ => {}
    }
    let work = tempfile::Builder::new()
        .prefix("sledgehammer-read-screen-")
        .tempdir()
        .map_err(|e| format!("a working folder: {e}"))?;
    let count = pictures.len();
    let mut eyes = FilePictures {
        pictures,
        next: 0,
        backend: helpers_for_mission(&m, work.path())?,
        model: m.model.screens.clone(),
        redact: m.settings.redact,
        stamp: crate::now_ms(),
        calls: 0,
    };
    let last = if count == 2 {
        double_read(&ask, &mut eyes)?
    } else {
        eyes.keep_waiting()?;
        let picture = eyes.shoot()?;
        let read = read_once(&ask, &mut eyes, &picture)?;
        let reads = vec![read];
        DoubleRead {
            verdict: judge(&ask, &reads),
            reads,
            latest: picture,
        }
    };
    let cost = last.cost_usd();
    let waited = Waited {
        last,
        rounds: 1,
        cost_usd: cost,
        stopped: None,
    };
    let mut out = waited.to_json();
    out["schema"] = json!(READ_SCREEN_OUTPUT_SCHEMA);
    out["model"] = json!(m.model.screens);
    out["directions"] = json!({ "id": d.id, "version": d.version });
    out["asked_values"] = json!(ask.values.iter().map(|v| v.id.as_str()).collect::<Vec<_>>());
    let text = serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?;
    println!("{text}");
    drop(work);
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_pads_like_the_standard() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(b"foob"), "Zm9vYg==");
        assert_eq!(base64(&[0xFF, 0xD8, 0xFF, 0xE0]), "/9j/4A==");
    }
}
