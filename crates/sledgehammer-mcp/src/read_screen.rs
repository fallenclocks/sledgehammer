//! `read_screen`: the game's screen, read twice by the screens helper, in an Autopilot run
//! with a live session and run directions (design sections 5.7, 5.10, 6 and 10).
//!
//! The tool takes two pictures through the live link (`screenshot`, nothing else is sent
//! to the game), reads each with its own helper call and answers what they agree on
//! ([`sledgehammer_autopilot::screen`]). It is journaled as one `live` step `read_screen`
//! with a `helper_call` line per read, which carries the read's spend; the journal holds
//! digests, never a picture.
//!
//! What it gates, in autopilot mode only ([`GoalsServer::screen_gate`]):
//!
//! * No input before a known screen: `session_act` and `live_play` are refused until
//!   `read_screen` has agreed on a state of the run directions since the game process
//!   started (the live link's `status` `pid`; a new process is unknown again).
//! * `session_confirm` names only the state `read_screen` agreed on for the latest
//!   picture, or `unknown`. A picture or an input since then (`live_screenshot`,
//!   `session_look`, `session_act`, `live_play`, ...) takes that agreement away.
//! * A hazard on screen is journaled as a `hazard` line (stage `live`, the hazard's name
//!   in the note), which stops the run, and ends the live session
//!   ([`GoalsServer::end_live_after_hazard`]); every later live tool of this server is
//!   refused and says why.
//!
//! A screen that two reads agreed on in this game process is recognised again without a
//! helper call when two new pictures, as far apart as a double read's, are practically the
//! same as the picture read then ([`crate::known_screens`]). Whatever is drawn over it, a
//! hazard included, makes it another picture, which the helper reads as always. A read
//! that asks for values, and one while a mutation check holds a test value, always goes to
//! the helper.
//!
//! The pictures go to the screens model as they are; with a cloud backend they leave
//! the PC. With the `none` backend `read_screen` takes no picture and reads nothing.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use sledgehammer_autopilot::backend::{helpers_for_mission, ModelBackend};
use sledgehammer_autopilot::consent::Clock;
use sledgehammer_autopilot::helper::HelperAnswer;
use sledgehammer_autopilot::journal::{hash_value, Entry, NewEntry, Status, HAZARD_STEP};
use sledgehammer_autopilot::lead::HelperJob;
use sledgehammer_autopilot::live_session::end_reason;
use sledgehammer_autopilot::mission::Backend;
use sledgehammer_autopilot::screen::{
    self, Ask, Eyes, Picture, ReadOutcome, Waited, LIVE_STAGE, MIN_GAP, READ_SCREEN_STEP,
    READ_TIMEOUT, UNKNOWN,
};
use sledgehammer_recorder::frame::Thumbnail;

use crate::autopilot::AutopilotMode;
use crate::goals_server::GoalsServer;
use crate::Session;

/// The tool's name.
pub const TOOL: &str = "read_screen";

/// The tools that take a picture or send input: once one runs, the state `read_screen`
/// agreed on is no longer the state of the latest picture.
const MOVES_ON: [&str; 7] = [
    "live_screenshot",
    "live_play",
    "live_play_status",
    "live_end",
    "session_look",
    "session_act",
    "session_end",
];

/// What the screen gate keeps, in autopilot mode.
#[derive(Debug, Default)]
pub(crate) struct ScreenGate {
    /// The game process for which `read_screen` agreed on a known state.
    known_pid: Option<u64>,
    /// The state `read_screen` agreed on for the latest picture, with its game process.
    confirmable: Option<(u64, String)>,
    /// The hazards that ended the live session; every later live tool is refused.
    pub(crate) hazard: Option<String>,
    /// Helper calls made, for their IDs.
    calls: u64,
    /// While a mutation check holds a test value in the game, a hazard a read sees does
    /// not end the session yet: the check restores the value first and then settles the
    /// hazard ([`GoalsServer::settle_deferred_hazard`]).
    pub(crate) defer_hazard: bool,
    /// Admission was revoked during the current read, even if journaling failed.
    pub(crate) cancelled: bool,
    /// The hazards a read saw while [`Self::defer_hazard`] held, not yet settled.
    pub(crate) deferred: Vec<String>,
    /// `live_write` is no tool of this server. The mutation check opens it for the one call
    /// that writes its test value, so the write goes through the checked path (halt, fence,
    /// live gate, journal) like every call of a recipe.
    pub(crate) write_open: bool,
}

/// The tool's definition; `wait_for_known_s` goes up to `boot_seconds`.
pub(crate) fn tool(boot_seconds: u64) -> Value {
    json!({
        "name": TOOL,
        "description": "Autopilot live session: reads the game's screen. Takes two pictures at least 750 ms apart (nothing else is sent to the game) and has the screens helper read each on its own against the run directions' states and the values you name. agreed: true only when both reads name the same listed state, sure enough, with the same values and no hazard; anything else confirms nothing and says why. A screen it agreed on before in this game process is recognised without the helper when two new pictures are practically the same (rounds is then 0). Until read_screen has agreed on a known state since the game process started, session_act and live_play send nothing, and session_confirm takes only the state read_screen agreed on for the latest picture (or unknown). A hazard on screen (online mode or prompt, store or purchase, account sign-in, anti-cheat or protection warning, error or crash dialog, save or load prompt, any other warning) ends the live session and the run. With wait_for_known_s it reads again every few seconds until the screen is known, for a game that is still booting. The pictures go to the screens model, and every read costs a little.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "values": {
                    "type": "array",
                    "items": { "type": "string" },
                    "maxItems": screen::MAX_VALUES,
                    "description": "IDs of the run directions' values to read too (session_brief lists them)"
                },
                "wait_for_known_s": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": boot_seconds,
                    "description": "Seconds to keep reading until the screen is known (default 0: one double read)"
                }
            },
            "additionalProperties": false
        },
        "annotations": { "readOnlyHint": false, "openWorldHint": true }
    })
}

/// The game process the live link reports.
fn pid_of(session: &mut Session) -> Result<u64, String> {
    session
        .live_status()?
        .get("pid")
        .and_then(Value::as_u64)
        .ok_or_else(|| {
            "the game did not report its process ID, so the screen counts as unknown and no input is sent".to_owned()
        })
}

// Treat identifiers as relative on both hosts. Never turn an absolute path
// or a device name supplied by the game into a directed-session look.
fn file_name(file: &str) -> Result<String, String> {
    use sledgehammer_recorder::shots::MAX_SHOTS;
    const INVALID: &str = "invalid relative screen picture ID";
    let (stem, sequence) = file
        .strip_prefix("frames/")
        .or_else(|| file.strip_prefix("frames\\"))
        .and_then(|name| name.strip_suffix("-read-screen.jpg"))
        .and_then(|name| name.rsplit_once('-'))
        .ok_or(INVALID)?;
    // The self-test uses its nonce as the trace stem. Keep the portable subset.
    let upper = stem.to_ascii_uppercase();
    let device = matches!(upper.as_str(), "CON" | "NUL" | "AUX" | "PRN")
        || matches!(
            upper.as_bytes(),
            [b'C', b'O', b'M', b'0'..=b'9'] | [b'L', b'P', b'T', b'0'..=b'9']
        );
    if !(1..=64).contains(&stem.len())
        || !stem
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        || device
        || sequence.len() != 6
        || !sequence.bytes().all(|b| b.is_ascii_digit())
        || !sequence
            .parse::<u32>()
            .is_ok_and(|n| (1..=MAX_SHOTS).contains(&n))
    {
        return Err(INVALID.into());
    }
    Ok(format!("frames/{stem}-{sequence}-read-screen.jpg"))
}

/// A picture the screens helper is reading on a thread of its own.
struct Ahead {
    job: HelperJob,
    thread: JoinHandle<(HelperAnswer, u64)>,
    started: Instant,
}

/// The live link and the run's journal, as a double read needs them.
struct LiveEyes<'a> {
    session: &'a mut Session,
    mode: &'a mut AutopilotMode,
    backend: Arc<dyn ModelBackend + Send + Sync>,
    model: &'a str,
    redact: bool,
    calls: &'a mut u64,
    /// The reads under way, by picture.
    ahead: BTreeMap<String, Ahead>,
    stamp: u64,
    observed: Vec<String>,
    cancelled: bool,
    /// A picture taken for [`LiveEyes::known_screen`] that the helper reads after all.
    taken: Option<Picture>,
    /// The brightness grids of the last pictures, by file.
    grids: BTreeMap<String, Thumbnail>,
    /// The recorder refused the last picture because another window is in front.
    behind: bool,
}

impl LiveEyes<'_> {
    /// Two pictures of a screen the reads of the game process `pid` already agreed on, or
    /// `None` when the helper has to look.
    fn known_screen(&mut self, pid: u64) -> Result<Option<Waited>, String> {
        self.keep_waiting()?;
        let first = self.shoot()?;
        let at = self.mode.live_clock().now_ms();
        let Some((state, confidence)) = self.recognise(pid, &first) else {
            self.taken = Some(first);
            return Ok(None);
        };
        let clock = self.mode.live_clock();
        let gap = MIN_GAP.saturating_sub(Duration::from_millis(clock.now_ms().saturating_sub(at)));
        clock.sleep(gap);
        self.keep_waiting()?;
        let second = self.shoot()?;
        if self
            .recognise(pid, &second)
            .is_some_and(|(s, _)| s == state)
        {
            return Ok(Some(Waited::known(&state, confidence, &first, second)));
        }
        self.taken = Some(second);
        Ok(None)
    }

    fn recognise(&self, pid: u64, picture: &Picture) -> Option<(String, f64)> {
        let grid = self.grids.get(&picture.file).filter(|_| !picture.blank)?;
        self.session.live.screens.recognise(pid, grid)
    }

    /// Keeps the pictures of an agreed double read as what its state looks like.
    fn learn(&mut self, pid: u64, waited: &Waited) {
        let verdict = &waited.last.verdict;
        if !verdict.agreed || !verdict.hazards.is_empty() {
            return;
        }
        for read in &waited.last.reads {
            if let (ReadOutcome::Read(_), Some(grid)) =
                (&read.outcome, self.grids.remove(&read.file))
            {
                self.session
                    .live
                    .screens
                    .learn(pid, &verdict.state, grid, verdict.confidence);
            }
        }
    }
}

impl Eyes for LiveEyes<'_> {
    fn shoot(&mut self) -> Result<Picture, String> {
        if let Some(picture) = self.taken.take() {
            return Ok(picture);
        }
        let shot = self
            .session
            .live_screenshot(&json!({ "label": "read-screen", "thumb": true }));
        self.behind = shot.as_ref().is_err_and(|e| e.contains("not in front"));
        let shot = shot?;
        let text = |key: &str| shot.get(key).and_then(Value::as_str).unwrap_or("");
        let file = file_name(text("file"))?;
        if let Some(grid) = Thumbnail::from_hex(text("thumb")) {
            self.grids.insert(file.clone(), grid);
        }
        Ok(Picture {
            file,
            jpeg_base64: text("jpeg_base64").to_owned(),
            blank: shot.get("blank").and_then(Value::as_bool) == Some(true),
        })
    }

    fn read(&mut self, ask: &Ask, picture: &Picture) -> Result<HelperAnswer, String> {
        if !self.ahead.contains_key(&picture.file) {
            self.read_ahead(ask, picture)?;
        }
        let Ahead {
            job,
            thread,
            started,
        } = self
            .ahead
            .remove(&picture.file)
            .ok_or("the picture is not being read")?;
        let (answer, ms) = thread.join().unwrap_or_else(|_| {
            (
                HelperAnswer::no_answer(&job.request().call, "the helper call panicked"),
                u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            )
        });
        // Before the journal: a failed append must not hide a hazard.
        if let Some(read) = answer
            .answer
            .as_ref()
            .and_then(|a| screen::Read::parse(a).ok())
        {
            for h in read.hazards {
                if !self.observed.contains(&h) {
                    self.observed.push(h);
                }
            }
        }
        job.finish(self.mode.journal(), &answer, ms)?;
        Ok(answer)
    }

    fn read_ahead(&mut self, ask: &Ask, picture: &Picture) -> Result<bool, String> {
        *self.calls += 1;
        let call = ask.call(
            &format!("screen-{}-{}", self.stamp, self.calls),
            self.model,
            picture,
        );
        let job = HelperJob::start(
            self.mode.journal(),
            LIVE_STAGE,
            self.redact,
            &call,
            READ_TIMEOUT,
        )?;
        let (backend, request) = (Arc::clone(&self.backend), job.request().clone());
        let started = Instant::now();
        let thread = std::thread::spawn(move || {
            let answer = backend.helper_call(&request);
            let ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            (answer, ms)
        });
        self.ahead.insert(
            picture.file.clone(),
            Ahead {
                job,
                thread,
                started,
            },
        );
        Ok(true)
    }

    fn keep_waiting(&mut self) -> Result<(), String> {
        match self.mode.check_halt() {
            Ok(None) => Ok(()),
            _ => {
                self.cancelled = true;
                Err("screen read cancelled by the run stop checks".into())
            }
        }
    }

    fn clock(&self) -> Option<&dyn Clock> {
        Some(self.mode.live_clock())
    }
}

impl GoalsServer {
    /// Whether `read_screen` is offered: autopilot mode, an active live session and run
    /// directions.
    pub(crate) fn read_screen_offered(&self) -> bool {
        self.autopilot.is_some()
            && self.is_live_active()
            && self.live_session.as_ref().is_some_and(Session::is_directed)
    }

    /// The tool's definition for this run.
    pub(crate) fn read_screen_tool(&self) -> Value {
        tool(
            self.autopilot
                .as_ref()
                .map_or(screen::DEFAULT_BOOT_SECONDS, |m| {
                    screen::boot_seconds(m.mission())
                }),
        )
    }

    /// The screen gate: checks a tool call in autopilot mode against what `read_screen`
    /// knows (see the module notes). Outside autopilot mode nothing changes.
    ///
    /// # Errors
    /// Why the call may not run.
    pub(crate) fn screen_gate(&mut self, name: &str, args: &Value) -> Result<(), String> {
        // A tool this server does not offer is refused as unknown anyway.
        if self.autopilot.is_none() || !self.advertises(name) {
            return Ok(());
        }
        let live_tool = crate::autopilot::hazard_blocks(name);
        if let Some(seen) = &self.screen.hazard {
            if live_tool {
                return Err(format!(
                    "read_screen saw {seen} on screen. This server refuses further live work. End your session because the run stopped on a hazard"
                ));
            }
            return Ok(());
        }
        match name {
            "session_act" | "live_play" => {
                let session = self
                    .live_session
                    .as_mut()
                    .ok_or("the live session is not active")?;
                let pid = pid_of(session)?;
                if self.screen.known_pid != Some(pid) {
                    return Err(format!(
                        "no input before a known screen: read_screen has not agreed on a state of the run directions since this game process started (pid {pid}), so nothing was sent. Call read_screen first; while the game boots, read_screen with wait_for_known_s waits for a known screen"
                    ));
                }
            }
            "session_confirm" => {
                let state = args.get("state").and_then(Value::as_str).map(str::trim);
                if let Some(state) = state.filter(|s| *s != UNKNOWN) {
                    let Some((pid, agreed)) = self.screen.confirmable.clone() else {
                        return Err("in an Autopilot run, session_confirm takes only the state read_screen agreed on for the latest picture: call read_screen, then confirm the state it agreed on (or unknown)".into());
                    };
                    if agreed != state {
                        return Err(format!(
                            "read_screen agreed on {agreed} for the latest picture, not {state}: confirm {agreed}, or unknown"
                        ));
                    }
                    let session = self
                        .live_session
                        .as_mut()
                        .ok_or("the live session is not active")?;
                    if pid_of(session)? != pid {
                        self.screen.confirmable = None;
                        return Err(
                            "the game process changed since read_screen: call read_screen again"
                                .into(),
                        );
                    }
                }
            }
            _ => {}
        }
        if MOVES_ON.contains(&name) {
            self.screen.confirmable = None;
        }
        Ok(())
    }

    /// Appends a line to the run's journal.
    fn screen_journal(&self, entry: NewEntry) -> Result<Entry, String> {
        self.autopilot
            .as_ref()
            .ok_or("read_screen runs only in an Autopilot run")?
            .journal()
            .append(entry)
    }

    /// `read_screen`.
    pub(crate) fn tool_read_screen(&mut self, args: &Value) -> Result<Value, String> {
        if let Some(seen) = &self.screen.hazard {
            return Err(format!(
                "read_screen saw {seen} on screen and blocked further live work"
            ));
        }
        if !self.read_screen_offered() {
            return Err(
                "read_screen runs only in an Autopilot run with a live session and run directions"
                    .into(),
            );
        }
        let (Some(mode), Some(session)) = (self.autopilot.as_mut(), self.live_session.as_mut())
        else {
            return Err("the live session is not active".into());
        };
        if let Some(key) = args.as_object().and_then(|o| {
            o.keys()
                .find(|k| !matches!(k.as_str(), "values" | "wait_for_known_s"))
        }) {
            return Err(format!(
                "read_screen takes values and wait_for_known_s, not {key}"
            ));
        }
        let mission = mode.mission();
        let boot = screen::boot_seconds(mission);
        let wait = match args.get("wait_for_known_s") {
            None | Some(Value::Null) => 0,
            Some(v) => v
                .as_u64()
                .filter(|s| *s <= boot)
                .ok_or_else(|| format!("wait_for_known_s must be 0 to {boot}"))?,
        };
        let values: Vec<String> = match args.get("values") {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Array(list)) => list
                .iter()
                .map(|v| {
                    v.as_str()
                        .map(str::to_owned)
                        .ok_or_else(|| format!("values holds value IDs, not {v}"))
                })
                .collect::<Result<_, _>>()?,
            Some(v) => return Err(format!("values must be a list of value IDs, not {v}")),
        };
        let directions = session
            .directions()
            .ok_or("read_screen needs the run directions (--directions)")?;
        let ask = Ask::new(directions, &values)?;
        if let Some(why) = session.directed_play_running() {
            return Err(why);
        }
        if mission.model.backend == Backend::None && mission.model.screens_endpoint.is_none() {
            return Err("the mission's model backend is none, which runs no model and sends no picture: read_screen needs the screens helper (claude-code or [model] screens_endpoint)".into());
        }
        let backend = helpers_for_mission(mission, mode.run_path())?;
        let model = mission.model.screens.clone();
        let redact = mission.settings.redact;
        let pid = pid_of(session)?;
        let started = mode.journal().append(
            NewEntry::new(LIVE_STAGE, READ_SCREEN_STEP, Status::Started)
                .tool(TOOL)
                .inputs(hash_value(args)),
        )?;
        let mut eyes = LiveEyes {
            session,
            mode,
            backend: Arc::from(backend),
            ahead: BTreeMap::new(),
            model: &model,
            redact,
            calls: &mut self.screen.calls,
            stamp: sledgehammer_autopilot::now_ms(),
            observed: Vec::new(),
            cancelled: false,
            taken: None,
            grids: BTreeMap::new(),
            behind: false,
        };
        let may_know =
            values.is_empty() && !self.screen.defer_hazard && self.screen.known_pid == Some(pid);
        let known = if may_know {
            eyes.known_screen(pid)
        } else {
            Ok(None)
        };
        let waited = known.and_then(|k| match k {
            Some(waited) => Ok(waited),
            None => screen::wait_for_known(&ask, &mut eyes, Duration::from_secs(wait)),
        });
        // A game that no longer answers counts as another process: nothing is confirmed,
        // and a hazard the reads saw still ends the session.
        let same_process =
            !eyes.cancelled && waited.is_ok() && pid_of(eyes.session).ok() == Some(pid);
        // The owner can halt the run while the final status request is in flight.
        let cancelled = eyes.cancelled || (waited.is_ok() && eyes.keep_waiting().is_err());
        let waited = match waited {
            Ok(w) if !cancelled => {
                if same_process {
                    eyes.learn(pid, &w);
                }
                w
            }
            _ => {
                let behind = eyes.behind;
                let hazards = eyes.observed;
                self.screen.cancelled = cancelled;
                self.screen.confirmable = None;
                if !hazards.is_empty() {
                    self.screen.deferred.extend(hazards);
                    if !self.screen.defer_hazard {
                        self.settle_deferred_hazard();
                    }
                }
                let (status, reason) = if cancelled {
                    self.screen.known_pid = None;
                    (
                        Status::Refused,
                        "screen read cancelled by the run stop checks",
                    )
                } else if behind {
                    // The recorder takes no picture then: the owner can bring it back.
                    (
                        Status::Failed,
                        "the game window is not in front, so no picture was taken; nothing confirmed",
                    )
                } else {
                    (
                        Status::Failed,
                        "screen read interrupted or failed; nothing confirmed",
                    )
                };
                let _ = self.screen_journal(NewEntry::ending(&started, status).note(reason));
                return Err(reason.into());
            }
        };
        let verdict = &waited.last.verdict;
        let mut out = waited.to_json();
        if verdict.agreed && same_process {
            self.screen.known_pid = Some(pid);
            self.screen.confirmable = Some((pid, verdict.state.clone()));
            out["next"] = json!(format!(
                "the screen is {0}: in the directed session, session_confirm with state {0}",
                verdict.state
            ));
        } else {
            self.screen.confirmable = None;
            if !same_process {
                // Another game process: what the pictures showed says nothing of it.
                self.screen.known_pid = None;
                out["agreed"] = json!(false);
                out["state"] = json!(UNKNOWN);
                out["values"] = json!([]);
                out["why"] = json!(
                    "the game process changed during the read, or no longer answers: nothing is confirmed"
                );
            }
            out["next"] = json!("nothing is confirmed: read_screen again (with wait_for_known_s while the game loads), or session_confirm unknown");
        }
        // The last picture is the directed session's latest look.
        if let Some(session) = self.live_session.as_mut() {
            if session.directed_looked(&waited.last.latest.file).is_err() {
                out["session_error"] = json!("could not record the latest look");
            }
        }
        let hazards = verdict.hazards.clone();
        if !hazards.is_empty() && self.screen.defer_hazard {
            for h in hazards {
                if !self.screen.deferred.contains(&h) {
                    self.screen.deferred.push(h);
                }
            }
            out["next"] = json!("a hazard is on screen. The mutation check attempts rollback before session cleanup and the run stops");
        } else if !hazards.is_empty() {
            // The session ends and the latch holds even when the journal cannot be
            // written.
            let journaled: Result<Vec<Entry>, String> = hazards
                .iter()
                .map(|h| {
                    self.screen_journal(
                        NewEntry::new(LIVE_STAGE, HAZARD_STEP, Status::Done)
                            .tool(TOOL)
                            .note(format!("read_screen saw {h} on screen")),
                    )
                })
                .collect();
            out["live_session"] = self.end_live_after_hazard(&hazards);
            out["next"] = json!("a hazard is on screen. The run stops. Check live_session.ended for recorder acknowledgement and end your session");
            journaled?;
        }
        let status = if waited.last.refused() {
            Status::Refused
        } else if waited
            .last
            .reads
            .iter()
            .any(|r| matches!(r.outcome, ReadOutcome::NoAnswer(_)))
        {
            Status::Failed
        } else {
            Status::Done
        };
        // The spend sits on the helper_call lines; this line only says what came of them.
        self.screen_journal(
            NewEntry::ending(&started, status)
                .outputs(hash_value(&out))
                .note(format!(
                    "{} after {} double read(s), {} USD in its helper calls: {}",
                    if out["agreed"] == true {
                        "agreed"
                    } else {
                        "not agreed"
                    },
                    waited.rounds,
                    waited.cost_usd,
                    if waited.rounds == 0 {
                        "known screen"
                    } else if verdict.hazards.is_empty() {
                        "screen check"
                    } else {
                        "hazard"
                    }
                )),
        )?;
        Ok(out)
    }

    /// Settles the hazards a read saw while a mutation check held its test value: the
    /// `hazard` lines are journaled and the live session ends, as `read_screen` does when
    /// it sees one. `None` when no hazard was deferred.
    pub(crate) fn settle_deferred_hazard(&mut self) -> Option<Value> {
        if self.screen.deferred.is_empty() {
            return None;
        }
        let hazards = std::mem::take(&mut self.screen.deferred);
        for h in &hazards {
            let _ = self.screen_journal(
                NewEntry::new(LIVE_STAGE, HAZARD_STEP, Status::Done)
                    .tool(TOOL)
                    .note(format!("read_screen saw {h} on screen")),
            );
        }
        Some(self.end_live_after_hazard(&hazards))
    }

    /// Ends the live session after a hazard on screen and refuses every later live tool
    /// of this server.
    ///
    /// The session driver ends it (`hazard` is the session record's end reason), so the
    /// game's `end`, the launcher's exit and the record are journaled as for any other
    /// end. Never retry against an unverified link. The refusal latch stays either way.
    pub(crate) fn end_live_after_hazard(&mut self, hazards: &[String]) -> Value {
        let why = hazards.join(", ");
        self.screen.hazard = Some(why.clone());
        self.screen.known_pid = None;
        self.screen.confirmable = None;
        match self.end_live_session(
            end_reason::HAZARD,
            &format!("read_screen saw {why} on screen"),
        ) {
            Ok(v) => json!({ "ended": true, "session": v }),
            Err(driver) => json!({ "ended": false, "driver_error": driver }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_picture_keeps_its_name_and_never_a_folder_of_the_pc() {
        for stem in [
            "s",
            "abc123",
            "selftest",
            "mini-game_g1",
            "1234567890abcdef1234567890abcdef",
            &"a".repeat(64),
        ] {
            let id = format!("frames/{stem}-000001-read-screen.jpg");
            assert_eq!(file_name(&id).unwrap(), id);
            assert_eq!(file_name(&id.replace('/', "\\")).unwrap(), id);
        }
        assert!(file_name("frames/s-005000-read-screen.jpg").is_ok());
        assert!(file_name(&format!("frames/{}-000001-read-screen.jpg", "a".repeat(65))).is_err());
        for name in [
            "private/account.txt",
            "frames/private-message.jpg",
            "frames/s-000001-map.open.jpg",
            "frames/s-000001-read-screen.jpg.txt",
            "frames/s-000000-read-screen.jpg",
            "frames/s-005001-read-screen.jpg",
            "frames/s-00001-read-screen.jpg",
            "frames/s-+00001-read-screen.jpg",
            "frames/-000001-read-screen.jpg",
            "frames/../s-000001-read-screen.jpg",
            r"frames\..\s-000001-read-screen.jpg",
            "frames/a\nb-000001-read-screen.jpg",
            "frames/CoN-000001-read-screen.jpg",
            "frames/lpt2-000001-read-screen.jpg",
            "frames/COM1.txt-000001-read-screen.jpg",
            "",
            "a//b",
            "a/./b",
            "../x",
            r"frames\..\x",
            "NUL.jpg",
            "a/COM1.jpg",
            r"frames\lpt2",
            "x:stream",
            r"C:\run\s.jpg",
            "/tmp/run/s.jpg",
            r"\\host\share\s.jpg",
        ] {
            assert!(file_name(name).is_err(), "{name}");
        }
    }

    #[test]
    fn the_wait_is_bounded_by_the_boot_time() {
        let t = tool(120);
        assert_eq!(t["name"], TOOL);
        let props = &t["inputSchema"]["properties"];
        assert_eq!(props["wait_for_known_s"]["maximum"], 120);
        assert_eq!(props["values"]["maxItems"], screen::MAX_VALUES);
        assert_eq!(t["inputSchema"]["additionalProperties"], false);
        // Every live tool of the server is gated; the pictures and inputs take the
        // agreement away.
        for name in MOVES_ON {
            assert!(name.starts_with("live_") || name.starts_with("session_"));
        }
    }
}
