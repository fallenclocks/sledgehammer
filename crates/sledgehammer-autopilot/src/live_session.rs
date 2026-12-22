//! The live session driver: the only path from an Autopilot run to a running game.
//!
//! [`LiveDriver::start`] does, in order and each journaled (stage [`LIVE_STAGE`]):
//!
//! 1. the fence's live verdict from `recon.json` (refused stays refused);
//! 2. consent ([`crate::consent`]): `never` refuses, `ask` asks the owner every time,
//!    `standing` launches unasked only inside the quiet hours after a supervised pass;
//! 3. the preflight ([`crate::preflight`]): the install check again, online launch
//!    flags, the launcher's files, one copy at a time, disk space;
//! 4. the save backup ([`crate::saves`]) when `[settings] save_backup` is on;
//! 5. the launch ([`crate::launch`]), or nothing for an attach;
//! 6. the wait, up to `[live] boot_seconds`, for the game's live link to answer `status`
//!    with this EXE's SHA-256 (a harvest-only self-test opens no link).
//!
//! It writes `<run>/live/session-<n>.json` ([`LIVE_SESSION_SCHEMA`]) and holds
//! `live/session.lock` while the session is up, so one session runs at a time.
//! [`LiveDriver::end`] sends the link `end`, waits for the launcher to exit (up to
//! [`END_GRACE`]), ends its process tree, and journals `session_end` and `game_exit`. A
//! game that exits before `end` was sent is a crash: the driver journals `game_crash`,
//! which the stop rules count. A session record with no end whose lock is free belongs to
//! a process that died: [`LiveDriver::recover`] marks it `interrupted`, and the next start
//! is refused while a copy of the game still runs.
//!
//! The MCP server (`sledgehammer-mcp --autopilot`) drives this through its
//! `live_session_start`, `live_session_status` and `live_session_end` tools; the link is
//! its own live link ([`GameLink`]), and tests give a fake one.

use std::path::{Path, PathBuf};
use std::process::Child;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::consent::{self, Answer, Basis, Clock, ConsentRequest, Decision, Situation};
use crate::fence::LaunchCondition;
use crate::journal::{Journal, NewEntry, Status, CRASH_STEP};
use crate::launch::{self, LaunchRequest, Launcher, LauncherKind, SessionKind};
use crate::mission::Mission;
use crate::policy::{read_run_policy, run_policy, run_policy_path};
use crate::preflight::{self, Finding, PreflightInput, ProcessList};
use crate::recon::ReconReport;
use crate::rundir::{read_limited, try_lock_at, write_json_atomic, Flag, RunDir, RunLock};
use crate::saves::{self, BackupError, KnownFolders};
use crate::trust;

/// Schema identifier of a session record.
pub const LIVE_SESSION_SCHEMA: &str = "sledgehammer.autopilot-live-session/1";
/// The journal stage of live work.
pub const LIVE_STAGE: &str = "live";
/// The run folder's live folder: session records, launcher output, archived consent.
pub const LIVE_DIR: &str = "live";
/// Held while a session is up (fs4).
pub const SESSION_LOCK_FILE: &str = "session.lock";
/// How long `end` waits for the launcher to exit before it ends its tree.
pub const END_GRACE: Duration = Duration::from_secs(120);
/// How often the driver asks the link for `status` while the game boots.
pub const LINK_POLL: Duration = Duration::from_secs(1);
/// How often the driver looks at the launcher while it waits for it to exit.
const EXIT_POLL: Duration = Duration::from_millis(250);
/// Largest session record read.
const MAX_RECORD_BYTES: u64 = 1 << 20;
/// Most sessions in one run.
pub const MAX_SESSIONS: u32 = 1000;

/// Journal step: the owner was asked.
pub const CONSENT_REQUESTED_STEP: &str = "consent_requested";
/// Journal step: consent was given or refused.
pub const CONSENT_ANSWERED_STEP: &str = "consent_answered";
/// Journal step: one preflight finding (the live verdict included).
pub const PREFLIGHT_STEP: &str = "preflight";
/// Journal step: the save backup.
pub const SAVE_BACKUP_STEP: &str = "save_backup";
/// Journal step: the launch (or the attach).
pub const LAUNCH_STEP: &str = "launch";
/// Journal step: the live link answered with this EXE's hash.
pub const LINK_UP_STEP: &str = "link_up";
/// Journal step: the boot ended without a link (a timeout, another build) or needs none.
pub const BOOT_STEP: &str = "boot";
/// Journal step: the user-input guard was turned on (`[settings] input_pause`), or could not
/// be.
pub const INPUT_GUARD_STEP: &str = "input_guard";
/// Journal step: input that Autopilot did not send latched the guard.
pub const FOREIGN_INPUT_STEP: &str = "foreign_input";
/// The note of the run's `pause` flag when foreign input paused it.
pub const FOREIGN_INPUT_PAUSE_NOTE: &str = "foreign input: the owner touched the controls";
/// Journal step: the session ended.
pub const SESSION_END_STEP: &str = "session_end";
/// Journal step: the game (the launcher) exited.
pub const GAME_EXIT_STEP: &str = "game_exit";

/// Why a session ended, as its record says.
pub mod end_reason {
    /// Ended through `live_session_end` (or `live_end` / `session_end`).
    pub const ENDED: &str = "ended";
    /// The driver cleaned up but the recorder did not confirm end.
    pub const END_UNCONFIRMED: &str = "end_unconfirmed";
    /// `[live] session_minutes` ran out.
    pub const TIME_LIMIT: &str = "time_limit";
    /// The game exited before `end` was sent.
    pub const CRASH: &str = "crash";
    /// No live link within `[live] boot_seconds`.
    pub const BOOT_TIMEOUT: &str = "boot_timeout";
    /// The live link answered for another build.
    pub const WRONG_BUILD: &str = "wrong_build";
    /// The launcher could not be started.
    pub const LAUNCH_FAILED: &str = "launch_failed";
    /// A harvest-only self-test finished its harvest.
    pub const HARVEST_FINISHED: &str = "harvest_finished";
    /// The process that drove it died; found on a resume.
    pub const INTERRUPTED: &str = "interrupted";
    /// The MCP server closed with the session up.
    pub const SERVER_CLOSED: &str = "server_closed";
    /// `[settings] input_pause` is on and the recorder could not turn the user-input guard
    /// on (an old recorder, a failed hook): no input was sent.
    pub const INPUT_GUARD_UNAVAILABLE: &str = "input_guard_unavailable";
    /// The user-input guard latched: someone other than Autopilot touched the keyboard or
    /// the mouse. The run is paused.
    pub const FOREIGN_INPUT: &str = "foreign_input";
    /// A hazard on screen ended it (for the screen reader's end path, through
    /// `LiveDriver::end`).
    pub const HAZARD: &str = "hazard";
    /// A mutation check could not put the original value back (the run stops).
    pub const RESTORE_FAILED: &str = "restore_failed";
    /// A canary check could not disarm its function-entry stubs (the run stops).
    pub const CANARY_DISARM_FAILED: &str = "canary_disarm_failed";
    /// A behavioral hook probe could not disarm its temporary detour (the run stops).
    pub const PROBE_DISARM_FAILED: &str = "probe_disarm_failed";
}

/// The game's live link, as the driver uses it.
pub trait GameLink {
    /// Sends one request and returns the reply.
    ///
    /// # Errors
    /// No game answers, or the reply is not JSON.
    fn request(&mut self, req: &Value) -> Result<Value, String>;

    /// Ends the verified attachment with `guarded_end`. The recorder writes its last window
    /// and the harness closes the game.
    ///
    /// # Errors
    /// See [`Self::request`].
    fn end(&mut self, verified_status: &Value) -> Result<Value, String> {
        self.request(&guarded_end_request(verified_status))
    }
}

/// A link to no game: every request fails. For a driver with no live session open.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoLink;

impl GameLink for NoLink {
    fn request(&mut self, _req: &Value) -> Result<Value, String> {
        Err("this server has no live link".into())
    }
}

/// What the driver works with: the run's folder, its mission copy and recon report, and
/// its journal.
#[derive(Clone, Copy)]
pub struct RunContext<'a> {
    /// The run folder.
    pub dir: &'a RunDir,
    /// The run's mission copy.
    pub mission: &'a Mission,
    /// The run's recon report.
    pub recon: &'a ReconReport,
    /// The run's journal.
    pub journal: &'a Journal,
}

/// Reads one environment variable.
pub type EnvLookup = Box<dyn Fn(&str) -> Option<String> + Send>;

/// The parts of the world the driver touches; tests replace them.
pub struct LiveWorld {
    /// The clock.
    pub clock: Box<dyn Clock>,
    /// The process list.
    pub processes: Box<dyn ProcessList>,
    /// A launcher in place of the mission's (tests).
    pub launcher: Option<Box<dyn Launcher>>,
    /// The folders save placeholders name.
    pub folders: KnownFolders,
    /// Environment variables, for `%VAR%` in save folders.
    pub env: EnvLookup,
    /// User names masked in records and notes.
    pub names: Vec<String>,
    /// [`END_GRACE`].
    pub end_grace: Duration,
    /// [`LINK_POLL`].
    pub link_poll: Duration,
}

impl LiveWorld {
    /// This PC: the system clock and process list, the mission's launcher.
    #[must_use]
    pub fn system() -> Self {
        Self {
            clock: Box::new(consent::SystemClock),
            processes: Box::new(preflight::SystemProcesses),
            launcher: None,
            folders: KnownFolders::system(),
            env: Box::new(|k: &str| std::env::var(k).ok()),
            names: crate::helper::user_names(),
            end_grace: END_GRACE,
            link_poll: LINK_POLL,
        }
    }
}

impl std::fmt::Debug for LiveWorld {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LiveWorld")
            .field("folders", &self.folders)
            .field("end_grace", &self.end_grace)
            .finish_non_exhaustive()
    }
}

/// How the session's consent was given.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsentRecord {
    /// Why it was asked, or `standing` when it was not.
    pub basis: Basis,
    /// The request, when one was written.
    pub request_id: Option<String>,
    /// The answer, when one came.
    pub answer: Option<Answer>,
    /// Who answered.
    pub by: Option<String>,
}

/// The session's save backup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupRecord {
    /// The backup (`saves/<id>/`), or null.
    pub id: Option<String>,
    /// What it holds, or why there is none.
    pub why: String,
}

/// How the game was started.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LauncherRecord {
    /// `selftest`, `program` or `attach`.
    pub kind: LauncherKind,
    /// The command line, program first, absolute paths masked; empty for an attach.
    pub command: Vec<String>,
}

/// `live/session-<n>.json`. Desktop reads it; fields may be added, never renamed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionRecord {
    /// Always [`LIVE_SESSION_SCHEMA`].
    pub schema: String,
    /// The session's number in the run, from 1.
    pub n: u32,
    /// What it is for.
    pub kind: SessionKind,
    /// How consent was given.
    pub consent: ConsentRecord,
    /// The preflight's findings.
    pub preflight: Vec<Finding>,
    /// The save backup.
    pub backup: BackupRecord,
    /// How the game was started.
    pub launcher: LauncherRecord,
    /// The launcher's output folder, relative to the run folder (null on attach).
    pub selftest_out: Option<String>,
    /// What the launch must keep, from the live verdict.
    pub launch_conditions: Vec<LaunchCondition>,
    /// When the launcher started (or the attach), UTC epoch milliseconds.
    pub started_ms: Option<u64>,
    /// When the live link answered with this EXE's hash.
    pub link_up_ms: Option<u64>,
    /// When the session ended.
    pub ended_ms: Option<u64>,
    /// Why it ended ([`end_reason`]).
    pub end_reason: Option<String>,
    /// The game exited before the session's end was sent.
    pub crashed: bool,
    /// The model's reason to start it, masked.
    #[serde(default)]
    pub reason: String,
    /// Why it was ended, masked, when someone said.
    #[serde(default)]
    pub end_note: Option<String>,
    /// The launcher's exit code, when it exited on its own.
    #[serde(default)]
    pub exit_code: Option<i32>,
    /// The game's process ID: from the live link, or the process list on an attach.
    #[serde(default)]
    pub game_pid: Option<u32>,
}

/// What [`LiveDriver::check_input_guard`] found: foreign input latched the guard, and the
/// session was ended and the run paused.
#[derive(Debug, Clone, PartialEq)]
pub struct ForeignInput {
    /// `keyboard` or `mouse` (never which key or where the pointer was).
    pub kind: String,
    /// When the first foreign event came, in milliseconds after the guard was turned on.
    pub first_ms: Option<u64>,
    /// Foreign events seen.
    pub foreign_events: u64,
    /// A `live_play` script was running when it came.
    pub playing: bool,
    /// What the journal says.
    pub note: String,
    /// The session's end, as [`LiveDriver::end`] reports it.
    pub ended: Value,
}

/// Why a start, a status or an end did not go through.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LiveError {
    /// A rule refused it: the fence, consent, the preflight, the backup cap, one session
    /// at a time. Journaled `refused`.
    Refused(String),
    /// Something broke: a launch, the link, a file. Journaled `failed`.
    Failed(String),
}

impl std::fmt::Display for LiveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused(s) | Self::Failed(s) => f.write_str(s),
        }
    }
}

/// The run's live folder.
#[must_use]
pub fn live_dir(dir: &RunDir) -> PathBuf {
    dir.path().join(LIVE_DIR)
}

/// The record of session `n`.
#[must_use]
pub fn record_path(dir: &RunDir, n: u32) -> PathBuf {
    live_dir(dir).join(format!("session-{n}.json"))
}

/// Every session record of the run, by number.
///
/// # Errors
/// The live folder cannot be listed, or a record cannot be read.
pub fn read_records(dir: &RunDir) -> Result<Vec<SessionRecord>, String> {
    let live = live_dir(dir);
    if !live.is_dir() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for entry in std::fs::read_dir(&live).map_err(|e| format!("{}: {e}", live.display()))? {
        let entry = entry.map_err(|e| e.to_string())?;
        let name = entry.file_name();
        let Some(n) = name
            .to_str()
            .and_then(|s| s.strip_prefix("session-"))
            .and_then(|s| s.strip_suffix(".json"))
            .and_then(|s| s.parse::<u32>().ok())
        else {
            continue;
        };
        if entry.path() != record_path(dir, n) || !crate::saves::checked_path(&entry.path(), false)?
        {
            return Err("unsafe live session record".into());
        }
        let bytes = read_limited(&entry.path(), MAX_RECORD_BYTES)?;
        let record: SessionRecord = serde_json::from_slice(&bytes)
            .map_err(|e| format!("{}: {e}", entry.path().display()))?;
        if record.schema != LIVE_SESSION_SCHEMA || record.n != n {
            return Err(format!(
                "{}: not the record of session {n}",
                entry.path().display()
            ));
        }
        out.push(record);
    }
    out.sort_by_key(|r| r.n);
    Ok(out)
}

fn write_record(dir: &RunDir, record: &SessionRecord) -> Result<(), String> {
    write_json_atomic(&record_path(dir, record.n), record)
}

/// The trust ledger and game key of a run: its `policy.json`, else its mission's policy.
///
/// # Errors
/// Neither can be read.
pub fn trust_target(dir: &RunDir, mission: &Mission) -> Result<(PathBuf, String), String> {
    let policy = if std::fs::symlink_metadata(run_policy_path(dir)).is_ok() {
        read_run_policy(dir)?
    } else {
        run_policy(mission)?
    };
    Ok((policy.trust_ledger, policy.game))
}

/// Whether the run had a live session that an owner's yes started: what
/// `sledgehammer-autopilot supervised` needs.
///
/// # Errors
/// A session record cannot be read.
pub fn has_owner_yes_session(dir: &RunDir) -> Result<bool, String> {
    Ok(read_records(dir)?.iter().any(|r| {
        r.started_ms.is_some()
            && r.ended_ms.is_some()
            && if r.kind.has_link() {
                r.link_up_ms.is_some()
                    && !matches!(
                        r.end_reason.as_deref(),
                        None | Some(
                            end_reason::WRONG_BUILD
                                | end_reason::END_UNCONFIRMED
                                | end_reason::BOOT_TIMEOUT
                                | end_reason::INPUT_GUARD_UNAVAILABLE
                                | end_reason::LAUNCH_FAILED
                                | end_reason::INTERRUPTED
                        )
                    )
            } else {
                r.end_reason.as_deref() == Some(end_reason::HARVEST_FINISHED)
            }
            && r.consent.answer == Some(Answer::Yes)
            && r.consent
                .by
                .as_deref()
                .is_some_and(|b| consent::person(b).is_ok())
    }))
}

/// Encode an end for a status that the driver verified against its pinned identity.
/// The recipient checks this binding again before performing any cleanup.
#[must_use]
pub fn guarded_end_request(status: &Value) -> Value {
    guarded_request(status, "guarded_end")
}

fn guarded_request(status: &Value, cmd: &str) -> Value {
    json!({"cmd":cmd, "pid":status["pid"], "exe_sha256":status["exe_sha256"],
        "launch_id":status["launch_id"], "attachment_id":status["session"]["attachment_id"]})
}

fn end_confirmed(reply: &Value) -> bool {
    reply["ok"] == true && reply["ended"] == true
}

fn attachment(status: &Value) -> Option<&str> {
    status
        .pointer("/session/attachment_id")?
        .as_str()
        .filter(|id| {
            !id.is_empty()
                && id.len() <= 128
                && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && status["session"]["ended"] == false
        })
}

fn launch_marker() -> Result<String, LiveError> {
    // tempfile selects an independent, random name without changing process
    // environment. Only this launcher's children inherit the handoff.
    let marker = tempfile::Builder::new()
        .prefix("")
        .rand_bytes(32)
        .tempfile()
        .map_err(|_| LiveError::Failed("cannot create the private launch marker".into()))?;
    marker
        .path()
        .file_name()
        .and_then(|s| s.to_str())
        .map(str::to_owned)
        .ok_or_else(|| LiveError::Failed("invalid launch marker".into()))
}

fn status_identity(status: &Value, sha: &str, pinned: Option<u32>) -> Option<u32> {
    let pid = u32::try_from(status.get("pid")?.as_u64()?).ok()?;
    (pid != 0
        && pinned.is_none_or(|expected| expected == pid)
        && status["ok"] == true
        && status
            .get("exe_sha256")?
            .as_str()?
            .eq_ignore_ascii_case(sha))
    .then_some(pid)
}

pub(crate) fn output_name(kind: LauncherKind, n: u32) -> String {
    let stem = if kind == LauncherKind::Selftest {
        "selftest"
    } else {
        "out"
    };
    format!("{stem}-{n}")
}

/// The session that is up.
struct Active {
    record: SessionRecord,
    child: Option<Child>,
    _lock: RunLock,
    _harvest_dirs: crate::saves::Directories,
    end_sent: bool,
    // Private to the driver. Neither identifier belongs in a session record.
    launch_pinned: bool,
    launch_id: Option<String>,
    attachment_id: Option<String>,
}

impl Active {
    fn matches(&self, status: &Value, sha: &str) -> bool {
        self.record.game_pid.is_some()
            && status_identity(status, sha, self.record.game_pid).is_some()
            && self.attachment_id.is_some()
            && attachment(status) == self.attachment_id.as_deref()
            && status["launch_id"] == json!(self.launch_id)
    }
}

/// The session driver of one run. Holds the session that is up, if any.
pub struct LiveDriver {
    world: LiveWorld,
    active: Option<Active>,
    pause_unpersisted: bool,
}

impl std::fmt::Debug for LiveDriver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LiveDriver")
            .field("world", &self.world)
            .field("active", &self.active.as_ref().map(|a| a.record.n))
            .finish()
    }
}

fn journal_failed(e: &str) -> LiveError {
    LiveError::Failed(format!(
        "the run journal cannot be written ({e}); end your session so the harness can resume the run"
    ))
}

impl LiveDriver {
    /// A driver with nothing up.
    #[must_use]
    pub fn new(world: LiveWorld) -> Self {
        Self {
            world,
            active: None,
            pause_unpersisted: false,
        }
    }

    /// The world the driver uses.
    #[must_use]
    pub const fn world(&self) -> &LiveWorld {
        &self.world
    }

    /// The number of the session that is up, without looking at the game.
    #[must_use]
    pub fn active_session(&self) -> Option<u32> {
        self.active.as_ref().map(|a| a.record.n)
    }

    /// Check a screen read while a trial value may still need rollback. Unlike
    /// poll and check_input_guard, this cannot end the session. The caller must
    /// roll back and settle any refusal before doing further work.
    ///
    /// # Errors
    /// No matching, unexpired live session or its required guard is not clean.
    pub fn check_rollback_read(
        &mut self,
        ctx: &RunContext<'_>,
        link: &mut dyn GameLink,
        guard_failed: &mut bool,
    ) -> Result<(), LiveError> {
        // Only an observed guard failure merits guard cleanup. Owner flags,
        // expiry and lost session identity must not synthesize foreign input.
        *guard_failed = false;
        let refuse = |why: &str| LiveError::Refused(why.to_owned());
        if self.exited(ctx)?.is_some() {
            return Err(refuse("the session exited during the mutation check"));
        }
        let active = self
            .active
            .as_ref()
            .ok_or_else(|| refuse("no live session"))?;
        let record = &active.record;
        let started = record
            .started_ms
            .ok_or_else(|| refuse("missing start time"))?;
        let limit = u64::from(ctx.mission.live.session_minutes) * 60_000;
        let deadline = started.saturating_add(limit);
        if record.link_up_ms.is_none() || self.world.clock.now_ms() >= deadline {
            return Err(refuse("the live session is unavailable or expired"));
        }
        let st = link
            .request(&json!({"cmd":"status"}))
            .map_err(|_| refuse("cannot verify session status during rollback"))?;
        if !active.matches(&st, &ctx.recon.exe_sha256) {
            return Err(refuse("the original game session cannot be verified"));
        }
        if ctx.mission.settings.input_pause
            && (st.pointer("/session/input_guard/on") != Some(&Value::Bool(true))
                || st.pointer("/session/input_guard/latched") != Some(&Value::Bool(false)))
        {
            *guard_failed = true;
            return Err(refuse("the user-input guard latched or is unavailable"));
        }
        let flags = ctx.dir.flags();
        if flags.stop || flags.pause || self.world.clock.now_ms() >= deadline {
            return Err(refuse(
                "the run was paused or stopped, or the session expired",
            ));
        }
        Ok(())
    }

    fn mask(&self, text: &str) -> String {
        crate::helper::redact_text(text, &self.world.names)
    }

    fn log(
        &self,
        ctx: &RunContext<'_>,
        step: &str,
        status: Status,
        note: &str,
    ) -> Result<(), LiveError> {
        ctx.journal
            .append(NewEntry::new(LIVE_STAGE, step, status).note(self.mask(note)))
            .map(|_| ())
            .map_err(|e| journal_failed(&e))
    }

    /// Marks every session record with no end as `interrupted`, when no process drives
    /// a session of this run (its lock is free) and none is up here. Returns the
    /// sessions marked.
    ///
    /// # Errors
    /// A record cannot be read or written, or the journal cannot be written.
    pub fn recover(&mut self, ctx: &RunContext<'_>) -> Result<Vec<u32>, String> {
        if self.active.is_some() {
            return Ok(Vec::new());
        }
        let live = live_dir(ctx.dir);
        if !live.is_dir() {
            return Ok(Vec::new());
        }
        let Some(_lock) = try_lock_at(&live.join(SESSION_LOCK_FILE))? else {
            return Ok(Vec::new());
        };
        self.mark_interrupted(ctx)
    }

    fn mark_interrupted(&self, ctx: &RunContext<'_>) -> Result<Vec<u32>, String> {
        let mut marked = Vec::new();
        for mut record in read_records(ctx.dir)? {
            if record.ended_ms.is_some() || Some(record.n) == self.active_session() {
                continue;
            }
            record.ended_ms = Some(self.world.clock.now_ms());
            record.end_reason = Some(end_reason::INTERRUPTED.to_owned());
            write_record(ctx.dir, &record)?;
            ctx.journal.append(
                NewEntry::new(LIVE_STAGE, SESSION_END_STEP, Status::Done).note(format!(
                    "session {} was cut: the process that drove it is gone; marked interrupted, and nothing launches while a copy of the game runs",
                    record.n
                )),
            )?;
            marked.push(record.n);
        }
        Ok(marked)
    }

    /// Starts a live session of `kind` for the model's `reason`: the live verdict,
    /// consent, the preflight, the save backup, the launch (or attach), then the wait for
    /// the live link. Returns what the model reads.
    ///
    /// # Errors
    /// [`LiveError::Refused`] when a rule refuses, [`LiveError::Failed`] when something
    /// breaks. Either way nothing is left running that the driver started.
    #[allow(clippy::too_many_lines)]
    pub fn start(
        &mut self,
        ctx: &RunContext<'_>,
        kind: SessionKind,
        reason: &str,
        link: &mut dyn GameLink,
    ) -> Result<Value, LiveError> {
        self.start_with_boot_canaries(ctx, kind, reason, &[], link)
    }

    /// Starts a live session like [`Self::start`], optionally passing up to 4 Stage-0
    /// boot canary RVAs to arm during startup before first `Present`.
    ///
    /// # Errors
    /// Same as [`Self::start`].
    #[allow(clippy::too_many_lines)]
    pub fn start_with_boot_canaries(
        &mut self,
        ctx: &RunContext<'_>,
        kind: SessionKind,
        reason: &str,
        boot_canaries: &[u32],
        link: &mut dyn GameLink,
    ) -> Result<Value, LiveError> {
        let failed = |e: String| LiveError::Failed(e);
        self.poll(ctx, link)?;
        self.check_flags(ctx)?;
        if let Some(a) = &self.active {
            return Err(LiveError::Refused(format!(
                "live session {} is up already: end it with live_session_end before you start another",
                a.record.n
            )));
        }
        let live = live_dir(ctx.dir);
        let mut harvest_dirs = crate::saves::Directories::default();
        if kind == SessionKind::Harvest {
            harvest_dirs.require(ctx.dir.path()).map_err(failed)?;
            harvest_dirs.ensure(&live).map_err(failed)?;
        } else {
            std::fs::create_dir_all(&live)
                .map_err(|e| failed(format!("{}: {e}", live.display())))?;
        }
        let lock = try_lock_at(&live.join(SESSION_LOCK_FILE))
            .map_err(failed)?
            .ok_or_else(|| {
                LiveError::Refused(
                    "another process drives a live session of this run; nothing launches meanwhile"
                        .into(),
                )
            })?;
        self.mark_interrupted(ctx).map_err(failed)?;
        let reason = consent::mask_reason(reason, &self.world.names);
        let mission = ctx.mission;
        let recon = ctx.recon;

        // 1. The fence's live verdict.
        if let Some(why) = recon.live.refused_because() {
            self.log(
                ctx,
                PREFLIGHT_STEP,
                Status::Refused,
                &format!("live_verdict: refused: {why}"),
            )?;
            return Err(LiveError::Refused(format!(
                "the fence's live verdict refuses live play in this run: {why}"
            )));
        }
        let conditions = recon.live.conditions.clone();
        self.log(
            ctx,
            PREFLIGHT_STEP,
            Status::Done,
            &format!(
                "live_verdict: allowed; launch conditions: {}",
                preflight::conditions_text(&conditions)
            ),
        )?;

        let records = read_records(ctx.dir).map_err(failed)?;
        let n = records
            .iter()
            .map(|r| r.n)
            .max()
            .unwrap_or(0)
            .checked_add(1)
            .ok_or_else(|| LiveError::Refused("live session number overflow".into()))?;
        if n > MAX_SESSIONS {
            return Err(LiveError::Refused(format!(
                "this run had {MAX_SESSIONS} live sessions; start a new run"
            )));
        }

        // The launcher and its command line, before anyone is asked.
        let exe = mission.game.exe.clone();
        let exe_name = mission.exe_name();
        let install = mission.install_root();
        let owned;
        let launcher: Option<&dyn Launcher> = if kind == SessionKind::Attach {
            None
        } else if let Some(l) = &self.world.launcher {
            Some(l.as_ref())
        } else {
            owned = launch::for_mission(mission).map_err(LiveError::Refused)?;
            Some(owned.as_ref())
        };
        let name = launcher.map(|l| output_name(l.kind(), n));
        let out_rel = name.as_ref().map(|s| format!("{LIVE_DIR}/{s}"));
        let out_dir = name.as_ref().map(|s| live.join(s));
        // Refuse stale data before asking the owner. Creation below is still exclusive.
        if kind == SessionKind::Harvest {
            if let Some(out) = &out_dir {
                if crate::saves::checked_path(out, true).map_err(failed)? {
                    return Err(LiveError::Refused(
                        "cannot create fresh harvest output: folder already exists".into(),
                    ));
                }
            }
        }
        let command = match (launcher, &out_dir) {
            (Some(l), Some(out)) => Some(
                l.command(&LaunchRequest {
                    kind,
                    exe: &exe,
                    install: &install,
                    out_dir: out,
                    minutes: mission.live.session_minutes,
                })
                .map_err(failed)?,
            ),
            _ => None,
        };
        let command_line: Vec<String> = command
            .as_ref()
            .map(|(program, args)| {
                std::iter::once(program.display().to_string())
                    .chain(args.iter().cloned())
                    .collect()
            })
            .unwrap_or_default();
        let game = recon.title.clone().unwrap_or_else(|| exe_name.clone());

        // 2. Consent.
        let (ledger, game_key) = trust_target(ctx.dir, mission).map_err(failed)?;
        let supervised = trust::supervised_pass(&ledger, &game_key);
        let situation = Situation {
            consent: mission.live.consent,
            attach: kind == SessionKind::Attach,
            quiet_hours: mission.live.quiet_hours.as_deref(),
            supervised_pass: *supervised.as_ref().unwrap_or(&false),
        };
        let verb = if kind == SessionKind::Attach {
            "attach to"
        } else {
            "launch"
        };
        let consent_record = match consent::decide(&situation, self.world.clock.as_ref()) {
            Decision::Refuse(why) => {
                self.log(ctx, CONSENT_ANSWERED_STEP, Status::Refused, &why)?;
                return Err(LiveError::Refused(why));
            }
            Decision::Granted(basis) => {
                self.log(
                    ctx,
                    CONSENT_ANSWERED_STEP,
                    Status::Done,
                    "standing consent: inside the quiet hours, after a supervised pass of this game; not asked",
                )?;
                ConsentRecord {
                    basis,
                    request_id: None,
                    answer: None,
                    by: None,
                }
            }
            Decision::Ask(basis) => {
                let now = self.world.clock.now_ms();
                let request = ConsentRequest {
                    schema: consent::CONSENT_REQUEST_SCHEMA.to_owned(),
                    id: format!("c{n}-{now}"),
                    created_ms: now,
                    expires_ms: now
                        .saturating_add(mission.live.ask_wait_seconds.saturating_mul(1000)),
                    session: n,
                    kind,
                    game: game.clone(),
                    reason: reason.clone(),
                    launch_conditions: conditions.clone(),
                    basis,
                };
                let ledger_note = match &supervised {
                    Err(e) => format!(" (the trust ledger cannot be read: {e})"),
                    Ok(_) => String::new(),
                };
                self.log(
                    ctx,
                    CONSENT_REQUESTED_STEP,
                    Status::Done,
                    &format!(
                        "asked the owner to {verb} {game} for a {} session (basis: {}{ledger_note}); request {}, waits up to {} s",
                        kind.as_str(),
                        basis.as_str(),
                        request.id,
                        mission.live.ask_wait_seconds
                    ),
                )?;
                let asked =
                    consent::ask_and_wait(ctx.dir, request, self.world.clock.as_ref(), &live)
                        .map_err(failed)?;
                if !asked.granted {
                    self.log(ctx, CONSENT_ANSWERED_STEP, Status::Refused, &asked.why)?;
                    return Err(LiveError::Refused(format!(
                        "the owner's consent was not given: {}. Nothing launched; do not ask again in this session unless the owner said so",
                        asked.why
                    )));
                }
                self.log(ctx, CONSENT_ANSWERED_STEP, Status::Done, &asked.why)?;
                ConsentRecord {
                    basis,
                    request_id: Some(asked.request.id.clone()),
                    answer: asked.answer.as_ref().map(|a| a.answer),
                    by: asked.answer.as_ref().map(|a| a.by.clone()),
                }
            }
        };

        // 3. The preflight.
        let save_dirs = mission
            .settings
            .save_backup
            .then(|| saves::save_dirs(mission, &self.world.folders, self.world.env.as_ref()));
        let (backup_bytes, measure_error) = match &save_dirs {
            None => (None, None),
            Some(dirs) => match saves::measure(dirs) {
                Ok(b) => (Some(b), None),
                Err(e) => (None, Some(e)),
            },
        };
        let ready = launcher.map(Launcher::ready).unwrap_or_default();
        let (mut findings, attach_pid) = preflight::run_with_pid(&PreflightInput {
            recon,
            install: &install,
            exe: &exe,
            exe_name: &exe_name,
            kind,
            command: &command_line,
            launcher_ready: &ready,
            processes: self.world.processes.as_ref(),
            backup_bytes,
            free_bytes: fs4::available_space(ctx.dir.path()).ok(),
        });
        if let Some(e) = measure_error {
            findings.retain(|f| f.check != "disk_space");
            findings.push(Finding {
                check: "disk_space".into(),
                ok: false,
                detail: format!("the save folders cannot be measured: {e}"),
            });
        }
        for f in &mut findings {
            f.detail = self.mask(&f.detail);
        }
        for f in &findings {
            self.log(
                ctx,
                PREFLIGHT_STEP,
                if f.ok { Status::Done } else { Status::Refused },
                &format!("{}: {}", f.check, f.detail),
            )?;
        }
        if let Some(why) = preflight::refusals(&findings) {
            return Err(LiveError::Refused(format!(
                "the preflight refused the {}: {why}",
                if kind == SessionKind::Attach {
                    "attach"
                } else {
                    "launch"
                }
            )));
        }

        // 4. The save backup.
        let now = self.world.clock.now_ms();
        let backup = match &save_dirs {
            None => {
                self.log(
                    ctx,
                    SAVE_BACKUP_STEP,
                    Status::Done,
                    "[settings] save_backup is false: no backup",
                )?;
                BackupRecord {
                    id: None,
                    why: "[settings] save_backup is false".into(),
                }
            }
            Some(dirs) => match saves::backup(ctx.dir, dirs, Some(n), now) {
                Ok(m) => {
                    let found = m.folders.iter().filter(|f| f.found).count();
                    let what = format!(
                        "{} files, {} bytes; {found} of {} save folders found",
                        m.total_files,
                        m.total_bytes,
                        m.folders.len()
                    );
                    self.log(
                        ctx,
                        SAVE_BACKUP_STEP,
                        Status::Done,
                        &format!("backup {}: {what}", m.id),
                    )?;
                    BackupRecord {
                        id: Some(m.id),
                        why: what,
                    }
                }
                Err(BackupError::TooLarge(e)) => {
                    self.log(ctx, SAVE_BACKUP_STEP, Status::Refused, &e)?;
                    return Err(LiveError::Refused(e));
                }
                Err(BackupError::Failed(e)) => {
                    self.log(ctx, SAVE_BACKUP_STEP, Status::Failed, &e)?;
                    return Err(LiveError::Failed(format!(
                        "the save backup failed, so nothing launched: {}",
                        self.mask(&e)
                    )));
                }
            },
        };

        // 5. The record, then the launch.
        let mut record = SessionRecord {
            schema: LIVE_SESSION_SCHEMA.to_owned(),
            n,
            kind,
            consent: consent_record,
            preflight: findings,
            backup,
            launcher: LauncherRecord {
                kind: launcher.map_or(LauncherKind::Attach, Launcher::kind),
                command: command_line.iter().map(|a| self.mask(a)).collect(),
            },
            selftest_out: out_rel.clone(),
            launch_conditions: conditions,
            started_ms: None,
            link_up_ms: None,
            ended_ms: None,
            end_reason: None,
            crashed: false,
            reason,
            end_note: None,
            exit_code: None,
            game_pid: attach_pid,
        };
        write_record(ctx.dir, &record).map_err(failed)?;
        let check_permission = || -> Result<(), LiveError> {
            if record.consent.basis == Basis::Standing {
                let current = Situation {
                    supervised_pass: trust::supervised_pass(&ledger, &game_key).unwrap_or(false),
                    ..situation
                };
                if !matches!(
                    consent::decide(&current, self.world.clock.as_ref()),
                    Decision::Granted(_)
                ) {
                    return Err(LiveError::Refused(
                        "standing consent changed during preflight or backup; nothing launched"
                            .into(),
                    ));
                }
            }
            self.check_flags(ctx)
        };
        let launch_id = command.as_ref().map(|_| launch_marker()).transpose()?;
        let child = match (&command, &out_dir) {
            (Some((program, args)), Some(out)) => {
                if kind == SessionKind::Harvest {
                    std::fs::create_dir(out)
                        .map_err(|e| failed(format!("cannot create fresh harvest output: {e}")))?;
                    harvest_dirs.require(out).map_err(failed)?;
                } else {
                    std::fs::create_dir_all(out)
                        .map_err(|e| failed(format!("{}: {e}", out.display())))?;
                }
                if !self
                    .world
                    .processes
                    .find(&exe_name)
                    .map_err(LiveError::Refused)?
                    .is_empty()
                {
                    return Err(LiveError::Refused(
                        "a game appeared after preflight; nothing launched".into(),
                    ));
                }
                check_permission()?;
                let spawned = launch::spawn_with_boot_canaries(
                    program,
                    args,
                    out,
                    &live.join(format!("session-{n}.log")),
                    launch_id
                        .as_deref()
                        .ok_or_else(|| failed("missing launch marker".into()))?,
                    boot_canaries,
                );
                match spawned {
                    Ok(c) => Some(c),
                    Err(e) => {
                        record.ended_ms = Some(self.world.clock.now_ms());
                        record.end_reason = Some(end_reason::LAUNCH_FAILED.to_owned());
                        write_record(ctx.dir, &record).map_err(failed)?;
                        self.log(ctx, LAUNCH_STEP, Status::Failed, &e)?;
                        return Err(LiveError::Failed(format!(
                            "the launcher could not be started: {}",
                            self.mask(&e)
                        )));
                    }
                }
            }
            _ => {
                check_permission()?;
                let pid = attach_pid;
                self.log(
                    ctx,
                    LAUNCH_STEP,
                    Status::Done,
                    &format!(
                        "attach: nothing launched; {exe_name} already runs{}",
                        pid.map(|p| format!(" (pid {p})")).unwrap_or_default()
                    ),
                )?;
                None
            }
        };
        record.started_ms = Some(self.world.clock.now_ms());
        self.active = Some(Active {
            record,
            child,
            _lock: lock,
            _harvest_dirs: harvest_dirs,
            end_sent: false,
            launch_pinned: launch_id.is_some(),
            launch_id,
            attachment_id: None,
        });

        // Install ownership before any fallible post-spawn work. Even failures
        // writing the first journal entry or record must reap our launcher.
        let startup = (|| {
            let a = self
                .active
                .as_ref()
                .ok_or_else(|| failed("missing startup session".into()))?;
            if let Some(c) = &a.child {
                self.log(
                    ctx,
                    LAUNCH_STEP,
                    Status::Done,
                    &format!(
                        "{} launcher started (pid {}) for a {} session of at most {} minutes",
                        word(&a.record.launcher.kind),
                        c.id(),
                        kind.as_str(),
                        mission.live.session_minutes
                    ),
                )?;
            }
            write_record(ctx.dir, &a.record).map_err(failed)?;
            // 6. The live link.
            if !kind.has_link() {
                self.log(
                    ctx,
                    BOOT_STEP,
                    Status::Done,
                    "a harvest-only self-test opens no live link; the session ends when its harvest finishes",
                )?;
            } else {
                self.wait_for_link(ctx, link)?;
            }
            self.check_flags(ctx)
        })();
        if let Err(error) = startup {
            if self.active.is_some() {
                if let Err(cleanup) = self.finish(ctx, end_reason::LAUNCH_FAILED, false, None, None)
                {
                    return Err(LiveError::Failed(format!("{error}; cleanup: {cleanup}")));
                }
            }
            return Err(error);
        }
        let Some(a) = &self.active else {
            return Err(LiveError::Failed(
                "the session ended while it started".into(),
            ));
        };
        Ok(json!({
            "session": a.record.n,
            "kind": kind.as_str(),
            "up": true,
            "launcher": word(&a.record.launcher.kind),
            "consent": a.record.consent,
            "backup": a.record.backup,
            "launch_conditions": a.record.launch_conditions,
            "link_up": a.record.link_up_ms.is_some(),
            "game_pid": a.record.game_pid,
            "session_minutes": mission.live.session_minutes,
            "selftest_out": a.record.selftest_out,
            "next": if kind.has_link() {
                "the game is up and its live link answers: use the live tools, keep the launch conditions (Story Mode only where listed), and end with live_session_end"
            } else {
                "the harvest runs on its own; check live_session_status until it reports the session over"
            },
        }))
    }

    fn check_flags(&self, ctx: &RunContext<'_>) -> Result<(), LiveError> {
        let flags = ctx.dir.flags();
        if flags.stop || flags.pause || self.pause_unpersisted {
            return Err(LiveError::Refused(
                "the owner stopped or paused the run".into(),
            ));
        }
        Ok(())
    }

    /// Waits for the link to answer `status` with this EXE's SHA-256, up to
    /// `[live] boot_seconds` after the launch. On a timeout, another build, or a game
    /// that exits first, the session is ended and recorded.
    fn wait_for_link(
        &mut self,
        ctx: &RunContext<'_>,
        link: &mut dyn GameLink,
    ) -> Result<(), LiveError> {
        let started = self
            .active
            .as_ref()
            .and_then(|a| a.record.started_ms)
            .unwrap_or_else(|| self.world.clock.now_ms());
        let deadline = started.saturating_add(ctx.mission.live.boot_seconds.saturating_mul(1000));
        let want = ctx.recon.exe_sha256.to_ascii_lowercase();
        loop {
            self.check_flags(ctx)?;
            if let Some(code) = self.exited(ctx)? {
                let ended = self.finish(
                    ctx,
                    end_reason::CRASH,
                    true,
                    None,
                    Some(format!(
                        "the game exited before its live link came up ({})",
                        exit_text(code)
                    )),
                )?;
                return Err(LiveError::Failed(format!(
                    "the game exited before its live link came up; journaled as a crash. {}",
                    ended["note"].as_str().unwrap_or_default()
                )));
            }
            let last = match link.request(&json!({ "cmd": "status" })) {
                Ok(st) if st["ok"] == true => {
                    let pinned = self.active.as_ref().and_then(|a| a.record.game_pid);
                    let Some(pid) = status_identity(&st, &want, pinned) else {
                        let why = "the game on the live link is another build than this run's EXE or has a missing or mismatched PID";
                        self.log(ctx, BOOT_STEP, Status::Failed, why)?;
                        self.finish(ctx, end_reason::WRONG_BUILD, false, None, None)?;
                        return Err(LiveError::Failed(format!(
                            "{why}; the launcher was ended and nothing was sent to that game"
                        )));
                    };
                    self.check_flags(ctx)?;
                    let now = self.world.clock.now_ms();
                    let Some(a) = self.active.as_mut() else {
                        return Ok(());
                    };
                    if a.launch_pinned && st["launch_id"] != json!(a.launch_id) {
                        return Err(LiveError::Refused(
                            "the recorder does not belong to this launch".into(),
                        ));
                    }
                    if !st["launch_id"].is_null()
                        && !st["launch_id"].as_str().is_some_and(|s| {
                            s.len() == 32 && s.bytes().all(|b| b.is_ascii_alphanumeric())
                        })
                    {
                        return Err(LiveError::Refused("invalid launch identity".into()));
                    }
                    // Pin absence, too, while an owner-started recorder is attaching.
                    a.launch_id = st["launch_id"].as_str().map(str::to_owned);
                    a.launch_pinned = true;
                    a.record.game_pid = Some(pid);
                    if st.get("session") == Some(&Value::Null) {
                        "the recorder has not attached a session yet".to_owned()
                    } else {
                        let id = attachment(&st).ok_or_else(|| LiveError::Refused(
                            "the recorder did not identify an active attachment; use a matching self-test bundle".into()))?;
                        a.attachment_id = Some(id.to_owned());
                        a.record.link_up_ms = Some(now);
                        write_record(ctx.dir, &a.record).map_err(LiveError::Failed)?;
                        self.log(
                            ctx,
                            LINK_UP_STEP,
                            Status::Done,
                            &format!(
                                "the live link answered with this EXE's hash after {} s{}",
                                now.saturating_sub(started) / 1000,
                                format_args!(" (game pid {pid})")
                            ),
                        )?;
                        self.enable_input_guard(ctx, link, &st)?;
                        if ctx.mission.settings.input_pause
                            && self.check_input_guard(ctx, link)?.is_some()
                        {
                            return Err(LiveError::Refused("foreign input during startup".into()));
                        }
                        return self.check_flags(ctx);
                    }
                }
                Ok(st) => st
                    .get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("the game refused the status request")
                    .to_owned(),
                Err(e) => e,
            };
            if self.world.clock.now_ms() >= deadline {
                let why = format!(
                    "no live link within {} s (last: {})",
                    ctx.mission.live.boot_seconds,
                    self.mask(&last)
                );
                self.log(ctx, BOOT_STEP, Status::Failed, &why)?;
                self.finish(ctx, end_reason::BOOT_TIMEOUT, false, None, None)?;
                return Err(LiveError::Failed(format!(
                    "{why}; the launcher was ended. Check the self-test's output in the run folder before you try again"
                )));
            }
            self.world.clock.sleep(self.world.link_poll);
        }
    }

    /// With `[settings] input_pause` on, asks the recorder for the user-input guard right
    /// after the link is up, before any input is sent. When it cannot (an old recorder,
    /// a hook that failed) the session ends here, `input_guard_unavailable`: fail closed.
    fn enable_input_guard(
        &mut self,
        ctx: &RunContext<'_>,
        link: &mut dyn GameLink,
        status: &Value,
    ) -> Result<(), LiveError> {
        if !ctx.mission.settings.input_pause {
            return Ok(());
        }
        let why = match link.request(&guarded_request(status, "guarded_input_guard")) {
            Ok(r)
                if r.get("ok") == Some(&json!(true))
                    && r.pointer("/input_guard/on") == Some(&json!(true))
                    && r.pointer("/input_guard/latched") == Some(&json!(false)) =>
            {
                return self.log(
                    ctx,
                    INPUT_GUARD_STEP,
                    Status::Done,
                    "the user-input guard is on: input that Autopilot did not send pauses the run",
                );
            }
            Ok(r) => r
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("the recorder did not turn the guard on")
                .to_owned(),
            Err(e) => e,
        };
        let why = format!(
            "[settings] input_pause is on, but the user-input guard is unavailable ({})",
            self.mask(&why)
        );
        self.pause_and_end(
            ctx,
            link,
            INPUT_GUARD_STEP,
            end_reason::INPUT_GUARD_UNAVAILABLE,
            &why,
        )?;
        Err(LiveError::Failed(format!(
            "{why}; the session was ended before any input was sent. Turn input_pause off in the mission, or use a recorder that has the guard"
        )))
    }

    /// With `[settings] input_pause` on, asks the game whether the user-input guard has
    /// latched. When it has, journals `foreign_input`, sets the run's `pause` flag, ends
    /// the session (`foreign_input`) and returns what happened, so the caller can void
    /// the trial in progress. When the guard is no longer on, the session ends
    /// (`input_guard_unavailable`) and the call is refused. `Ok(None)`: nothing to
    /// report (the setting is off, no session is up, or the guard reports clean).
    ///
    /// # Errors
    /// [`LiveError::Refused`] when the guard went away; a record or the journal cannot be
    /// written.
    pub fn check_input_guard(
        &mut self,
        ctx: &RunContext<'_>,
        link: &mut dyn GameLink,
    ) -> Result<Option<ForeignInput>, LiveError> {
        let up = self
            .active
            .as_ref()
            .is_some_and(|a| a.record.kind.has_link() && a.record.link_up_ms.is_some());
        if !ctx.mission.settings.input_pause || !up {
            return Ok(None);
        }
        let st = match link.request(&json!({ "cmd": "status" })) {
            Ok(status) => status,
            Err(_) if !self.poll(ctx, link)? => {
                return Err(LiveError::Refused(
                    "the session ended while checking the input guard".into(),
                ));
            }
            Err(_) => Value::Null,
        };
        let guard = self
            .active
            .as_ref()
            .filter(|a| a.matches(&st, &ctx.recon.exe_sha256))
            .and_then(|_| st.pointer("/session/input_guard"))
            .filter(|g| g["latched"].is_boolean());
        if guard.and_then(|g| g.get("on")) != Some(&json!(true)) {
            let why =
                "the user-input guard is not on any more, and [settings] input_pause asks for it";
            self.pause_and_end(
                ctx,
                link,
                INPUT_GUARD_STEP,
                end_reason::INPUT_GUARD_UNAVAILABLE,
                why,
            )?;
            return Err(LiveError::Refused(format!(
                "{why}; the driver stopped the session"
            )));
        }
        let Some(guard) = guard.filter(|g| g["latched"] == json!(true)) else {
            return Ok(None);
        };
        let kind = match guard["kind"].as_str() {
            Some(k @ ("keyboard" | "mouse")) => k.to_owned(),
            _ => "keyboard or mouse".to_owned(),
        };
        let first_ms = guard["first_ms"].as_u64();
        let events = guard["foreign_events"].as_u64().unwrap_or(0);
        let playing = st.pointer("/session/playing") == Some(&json!(true));
        let note = format!(
            "{kind} input that Autopilot did not send, {} ({events} event{}): the owner touched the controls",
            first_ms.map_or("at an unknown time".to_owned(), |ms| format!(
                "{} ms after the guard was turned on",
                ms
            )),
            if events == 1 { "" } else { "s" }
        );
        let ended = self.pause_and_end(
            ctx,
            link,
            FOREIGN_INPUT_STEP,
            end_reason::FOREIGN_INPUT,
            &note,
        )?;
        Ok(Some(ForeignInput {
            kind,
            first_ms,
            foreign_events: events,
            playing,
            note,
            ended,
        }))
    }

    fn pause_and_end(
        &mut self,
        ctx: &RunContext<'_>,
        link: &mut dyn GameLink,
        step: &str,
        reason: &str,
        note: &str,
    ) -> Result<Value, LiveError> {
        let foreign = reason == end_reason::FOREIGN_INPUT;
        let pause = ctx.dir.set_flag(
            Flag::Pause,
            if foreign {
                FOREIGN_INPUT_PAUSE_NOTE
            } else {
                note
            },
        );
        self.pause_unpersisted = pause.is_err();
        let log = self.log(
            ctx,
            step,
            if foreign {
                Status::Done
            } else {
                Status::Failed
            },
            note,
        );
        let ended = self.send_end_and_finish(ctx, link, reason, Some(note.to_owned()));
        let mut errors = Vec::new();
        if let Err(e) = pause {
            errors.push(format!("pause not saved: {e}"));
        }
        if let Err(e) = log {
            errors.push(e.to_string());
        }
        if let Err(e) = &ended {
            errors.push(e.to_string());
        }
        if let Ok(out) = &ended {
            if !end_confirmed(&out["game_reply"]) {
                errors.push(format!(
                    "game end unconfirmed: {}",
                    out["game_reply"]["error"]
                ));
            }
        }
        if errors.is_empty() {
            ended
        } else {
            Err(LiveError::Failed(format!("{note}; {}", errors.join("; "))))
        }
    }

    /// The launcher's exit code when it has exited (`Some(None)` when it ended without
    /// one), or for an attach, whether the game is gone. `None` while it runs.
    fn exited(&mut self, ctx: &RunContext<'_>) -> Result<Option<Option<i32>>, LiveError> {
        let exe_name = ctx.mission.exe_name();
        let Some(a) = self.active.as_mut() else {
            return Ok(None);
        };
        match a.child.as_mut() {
            Some(child) => match child.try_wait() {
                Ok(Some(status)) => Ok(Some(status.code())),
                Ok(None) => Ok(None),
                Err(e) => Err(LiveError::Failed(format!(
                    "the launcher's state cannot be read: {e}"
                ))),
            },
            None => {
                let pids = self.world.processes.find(&exe_name).unwrap_or_default();
                let gone = match a.record.game_pid {
                    Some(pid) => !pids.contains(&pid),
                    None => pids.is_empty(),
                };
                Ok(gone.then_some(None))
            }
        }
    }

    /// Looks at the session that is up: a launcher that exited before `end` was sent
    /// ends it (a crash; or the harvest finished; or the time ran out), and a session past
    /// `[live] session_minutes` is ended. Returns whether a session is up now.
    ///
    /// # Errors
    /// A record or the journal cannot be written.
    pub fn poll(
        &mut self,
        ctx: &RunContext<'_>,
        link: &mut dyn GameLink,
    ) -> Result<bool, LiveError> {
        let Some(a) = &self.active else {
            return Ok(false);
        };
        let kind = a.record.kind;
        let started = a.record.started_ms.unwrap_or(0);
        let limit_ms = u64::from(ctx.mission.live.session_minutes) * 60_000;
        let over_time = self.world.clock.now_ms() >= started.saturating_add(limit_ms);
        if let Some(code) = self.exited(ctx)? {
            if kind == SessionKind::Harvest && code == Some(0) {
                self.finish(ctx, end_reason::HARVEST_FINISHED, false, None, None)?;
            } else if over_time {
                self.finish(ctx, end_reason::TIME_LIMIT, false, None, None)?;
            } else {
                self.finish(
                    ctx,
                    end_reason::CRASH,
                    true,
                    None,
                    Some(format!(
                        "the game exited before the session's end was sent ({})",
                        exit_text(code)
                    )),
                )?;
            }
            return Ok(false);
        }
        if over_time {
            self.send_end_and_finish(
                ctx,
                link,
                end_reason::TIME_LIMIT,
                Some("[live] session_minutes ran out".into()),
            )?;
            return Ok(false);
        }
        Ok(true)
    }

    /// What `live_session_status` answers.
    ///
    /// # Errors
    /// A record or the journal cannot be written.
    pub fn status(
        &mut self,
        ctx: &RunContext<'_>,
        link: &mut dyn GameLink,
    ) -> Result<Value, LiveError> {
        self.poll(ctx, link)?;
        let now = self.world.clock.now_ms();
        if let Some(a) = &self.active {
            let started = a.record.started_ms.unwrap_or(now);
            let limit_ms = u64::from(ctx.mission.live.session_minutes) * 60_000;
            return Ok(json!({
                "up": true,
                "session": a.record.n,
                "kind": a.record.kind.as_str(),
                "launcher": word(&a.record.launcher.kind),
                "link_up": a.record.link_up_ms.is_some(),
                "game_pid": a.record.game_pid,
                "minutes_up": now.saturating_sub(started) / 60_000,
                "minutes_left": started.saturating_add(limit_ms).saturating_sub(now) / 60_000,
                "consent": a.record.consent,
                "backup": a.record.backup,
                "launch_conditions": a.record.launch_conditions,
                "selftest_out": a.record.selftest_out,
            }));
        }
        let last = read_records(ctx.dir)
            .map_err(LiveError::Failed)?
            .into_iter()
            .last();
        Ok(json!({
            "up": false,
            "last_session": last.map(|r| json!({
                "session": r.n,
                "kind": r.kind.as_str(),
                "end_reason": r.end_reason,
                "crashed": r.crashed,
                "ended_ms": r.ended_ms,
            })),
            "next": "start one with live_session_start when the run needs the game",
        }))
    }

    /// Ends the session that is up: sends the link `end`, waits for the launcher to exit
    /// (up to [`END_GRACE`]), ends its tree, journals `session_end` and `game_exit`.
    /// `why` is the reason given (masked into the record); `reason` the record's
    /// [`end_reason`] word.
    ///
    /// # Errors
    /// [`LiveError::Refused`] when no session is up (or it ended on its own just now:
    /// the message says how); a record or the journal cannot be written.
    pub fn end(
        &mut self,
        ctx: &RunContext<'_>,
        link: &mut dyn GameLink,
        reason: &str,
        why: &str,
    ) -> Result<Value, LiveError> {
        let before = self.active_session();
        if !self.poll(ctx, link)? {
            let last = read_records(ctx.dir)
                .map_err(LiveError::Failed)?
                .into_iter()
                .last();
            return Err(LiveError::Refused(match (before, last) {
                (Some(n), Some(r)) if r.n == n => format!(
                    "live session {n} had already ended: {}{}",
                    r.end_reason.unwrap_or_default(),
                    if r.crashed { " (a crash)" } else { "" }
                ),
                _ => "no live session is up".to_owned(),
            }));
        }
        let note = consent::mask_reason(why, &self.world.names);
        self.send_end_and_finish(ctx, link, reason, Some(note))
    }

    /// Records that the game's session was ended by another path (the model's `live_end`
    /// or `session_end`, which sent `end` themselves), then waits and finishes as
    /// [`Self::end`] does.
    ///
    /// # Errors
    /// A record or the journal cannot be written.
    pub fn ended_elsewhere(
        &mut self,
        ctx: &RunContext<'_>,
        tool: &str,
    ) -> Result<Option<Value>, LiveError> {
        let Some(a) = self.active.as_mut() else {
            return Ok(None);
        };
        a.end_sent = true;
        self.wait_exit(ctx)?;
        self.finish(
            ctx,
            end_reason::ENDED,
            false,
            Some(format!("ended through {tool}")),
            None,
        )
        .map(Some)
    }

    /// Check the session identity before a separate MCP tool sends its own end.
    ///
    /// # Errors
    /// The session is absent or its original PID and build cannot be confirmed.
    pub fn verify_end_target(
        &self,
        ctx: &RunContext<'_>,
        link: &mut dyn GameLink,
    ) -> Result<Value, LiveError> {
        let active = self
            .active
            .as_ref()
            .ok_or_else(|| LiveError::Refused("no linked game".into()))?;
        let st = link
            .request(&json!({"cmd":"status"}))
            .map_err(|e| LiveError::Refused(self.mask(&e)))?;
        active
            .matches(&st, &ctx.recon.exe_sha256)
            .then_some(st)
            .ok_or_else(|| {
                LiveError::Refused(
                    "cannot verify the original session PID and build; end was not sent".into(),
                )
            })
    }

    fn send_end_and_finish(
        &mut self,
        ctx: &RunContext<'_>,
        link: &mut dyn GameLink,
        reason: &str,
        note: Option<String>,
    ) -> Result<Value, LiveError> {
        let Some(a) = self.active.as_ref() else {
            return Err(LiveError::Refused("no live session is up".into()));
        };
        let has_link = a.record.kind.has_link() && a.record.link_up_ms.is_some();
        let reply = if has_link {
            Some(
                self.verify_end_target(ctx, link)
                    .map_err(|e| e.to_string())
                    .and_then(|status| link.end(&status)),
            )
        } else {
            None
        };
        if let Some(a) = self.active.as_mut() {
            a.end_sent = matches!(&reply, Some(Ok(v)) if end_confirmed(v));
        }
        let wait = if self.active.as_ref().is_some_and(|a| a.end_sent)
            && reason != end_reason::INPUT_GUARD_UNAVAILABLE
        {
            self.wait_exit(ctx)
        } else {
            Ok(())
        };
        let unconfirmed = has_link && !self.active.as_ref().is_some_and(|a| a.end_sent);
        let reason = if unconfirmed && reason == end_reason::ENDED {
            end_reason::END_UNCONFIRMED
        } else {
            reason
        };
        let mut out = self.finish(ctx, reason, false, note, None)?;
        if unconfirmed {
            return Err(LiveError::Failed(
                "game end unconfirmed: the verified attachment did not acknowledge guarded end"
                    .into(),
            ));
        }
        wait?;
        if has_link {
            out["game_reply"] = json!({"ok":true,"ended":true});
        }
        Ok(out)
    }

    /// Waits up to the grace for the launcher to exit. An attach waits for nothing: the
    /// owner's game keeps running after its session ends.
    fn wait_exit(&mut self, ctx: &RunContext<'_>) -> Result<(), LiveError> {
        if self.active.as_ref().is_some_and(|a| a.child.is_none()) {
            return Ok(());
        }
        let deadline =
            self.world.clock.now_ms().saturating_add(
                u64::try_from(self.world.end_grace.as_millis()).unwrap_or(u64::MAX),
            );
        while self.exited(ctx)?.is_none() && self.world.clock.now_ms() < deadline {
            self.world.clock.sleep(EXIT_POLL);
        }
        Ok(())
    }

    /// Ends the session that is up: the launcher's tree when it still runs, the record,
    /// and the journal (`game_exit`, `game_crash` when `crashed`, `session_end`).
    fn finish(
        &mut self,
        ctx: &RunContext<'_>,
        reason: &str,
        crashed: bool,
        note: Option<String>,
        crash_note: Option<String>,
    ) -> Result<Value, LiveError> {
        let Some(mut a) = self.active.take() else {
            return Err(LiveError::Refused("no live session is up".into()));
        };
        let mut ended_by_driver = false;
        let mut code = None;
        if let Some(child) = a.child.as_mut() {
            match child.try_wait() {
                Ok(Some(status)) => code = status.code(),
                _ => {
                    launch::end_tree(child);
                    ended_by_driver = true;
                    code = child.wait().ok().and_then(|s| s.code());
                }
            }
        }
        let now = self.world.clock.now_ms();
        a.record.ended_ms = Some(now);
        a.record.end_reason = Some(reason.to_owned());
        a.record.crashed = crashed;
        a.record.end_note = note.clone();
        a.record.exit_code = if ended_by_driver { None } else { code };
        write_record(ctx.dir, &a.record).map_err(LiveError::Failed)?;
        let n = a.record.n;
        let exit = if a.child.is_none() {
            "attach: the owner's game is the owner's to close".to_owned()
        } else if ended_by_driver {
            format!(
                "the launcher was still running and was ended with its process tree{}",
                if a.end_sent {
                    format!(" after {} s", self.world.end_grace.as_secs())
                } else {
                    String::new()
                }
            )
        } else {
            format!("the launcher exited ({})", exit_text(code))
        };
        self.log(
            ctx,
            GAME_EXIT_STEP,
            Status::Done,
            &format!("session {n}: {exit}"),
        )?;
        if crashed {
            self.log(
                ctx,
                CRASH_STEP,
                Status::Done,
                &format!(
                    "session {n}: {}",
                    crash_note
                        .as_deref()
                        .unwrap_or("the game exited before its end")
                ),
            )?;
        }
        self.log(
            ctx,
            SESSION_END_STEP,
            Status::Done,
            &format!("session {n} ended: {reason}"),
        )?;
        let started = a.record.started_ms.unwrap_or(now);
        Ok(json!({
            "session": n,
            "up": false,
            "end_reason": reason,
            "crashed": crashed,
            "minutes": now.saturating_sub(started) / 60_000,
            "exit_code": a.record.exit_code,
            "note": exit,
        }))
        // The session lock is released here, with `a`.
    }

    /// Ends the session that is up because the server is closing (its input ended).
    /// Nothing happens when none is up.
    pub fn shutdown(&mut self, ctx: &RunContext<'_>, link: &mut dyn GameLink) {
        if self.active.is_some() {
            let _ = self.send_end_and_finish(
                ctx,
                link,
                end_reason::SERVER_CLOSED,
                Some("the MCP server closed".into()),
            );
        }
    }

    /// A test seam: forgets the session that is up without ending it, as if this process
    /// had died (its lock is released; the launcher runs on).
    #[doc(hidden)]
    pub fn abandon(&mut self) {
        self.active = None;
    }
}

/// An enum's serde word.
fn word<T: Serialize>(value: &T) -> String {
    match serde_json::to_value(value) {
        Ok(Value::String(s)) => s,
        _ => "unknown".to_owned(),
    }
}

fn exit_text(code: Option<i32>) -> String {
    code.map_or_else(|| "no exit code".to_owned(), |c| format!("exit code {c}"))
}

/// What the harness passes the MCP server for live play (`backend::McpSpec`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpLive {
    /// `--directions`: the mission's run directions, else the framework profile's.
    pub directions: Option<PathBuf>,
    /// `--pack` files the directions need: the pack they name.
    pub packs: Vec<PathBuf>,
    /// Why the directions were left out, when they were.
    pub note: Option<String>,
}

/// The pack ID a directions file names (`game.pack`), if any.
fn directions_pack(path: &Path) -> Result<Option<String>, String> {
    let bytes = read_limited(path, 4 << 20)?;
    let v: Value =
        serde_json::from_slice(&bytes).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(v.pointer("/game/pack")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned))
}

/// The ID of an engine pack file, if it parses.
fn pack_id(path: &Path) -> Option<String> {
    let bytes = read_limited(path, 16 << 20).ok()?;
    let v: Value = serde_json::from_slice(&bytes).ok()?;
    v.get("id").and_then(Value::as_str).map(str::to_owned)
}

/// The run directions a live session of this mission uses: the mission's own, else the
/// framework profile's when it has them.
#[must_use]
pub fn directions_file(mission: &Mission) -> Option<PathBuf> {
    mission.live.directions.clone().or_else(|| {
        crate::playbook::framework_paths(mission)
            .ok()
            .flatten()
            .and_then(|f| f.directions)
            .filter(|p| p.is_file())
    })
}

/// The live arguments of the run's MCP server: `None` unless consent is not `never` and
/// the fence's live verdict allows live play. Directions that name an engine pack go with
/// that pack: a file among `run_packs` or the framework profile's, else a built-in pack
/// written to `<run>/live/pack-<id>.json`. Directions whose pack is found nowhere are left
/// out (the note says why), so the server still starts.
///
/// # Errors
/// The live folder cannot be written.
pub fn mcp_live(
    dir: &RunDir,
    mission: &Mission,
    recon: &ReconReport,
    run_packs: &[PathBuf],
) -> Result<Option<McpLive>, String> {
    if !mission.live.may_launch() || !recon.live.allowed {
        return Ok(None);
    }
    let Some(directions) = directions_file(mission) else {
        return Ok(Some(McpLive {
            directions: None,
            packs: Vec::new(),
            note: None,
        }));
    };
    let pack = match directions_pack(&directions) {
        Ok(p) => p,
        Err(e) => {
            return Ok(Some(McpLive {
                directions: None,
                packs: Vec::new(),
                note: Some(format!("the run directions cannot be read: {e}")),
            }))
        }
    };
    let Some(pack) = pack else {
        return Ok(Some(McpLive {
            directions: Some(directions),
            packs: Vec::new(),
            note: None,
        }));
    };
    let mut candidates: Vec<PathBuf> = run_packs.to_vec();
    if let Some(p) = crate::playbook::framework_paths(mission)
        .ok()
        .flatten()
        .and_then(|f| f.engine_pack)
    {
        candidates.push(p);
    }
    if let Some(found) = candidates
        .into_iter()
        .find(|p| pack_id(p).as_deref() == Some(pack.as_str()))
    {
        return Ok(Some(McpLive {
            directions: Some(directions),
            packs: vec![found],
            note: None,
        }));
    }
    let builtin = crate::recon::BUILTIN_PACKS.iter().find(|text| {
        serde_json::from_str::<Value>(text)
            .ok()
            .and_then(|v| v.get("id").and_then(Value::as_str).map(str::to_owned))
            .as_deref()
            == Some(pack.as_str())
    });
    if let Some(text) = builtin {
        let live = live_dir(dir);
        std::fs::create_dir_all(&live).map_err(|e| format!("{}: {e}", live.display()))?;
        let safe: String = pack
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let path = live.join(format!("pack-{safe}.json"));
        crate::rundir::write_atomic(&path, text.as_bytes())?;
        return Ok(Some(McpLive {
            directions: Some(directions),
            packs: vec![path],
            note: None,
        }));
    }
    Ok(Some(McpLive {
        directions: None,
        packs: Vec::new(),
        note: Some(format!(
            "the run directions name engine pack {pack}, which this run does not have; the server starts without them"
        )),
    }))
}
