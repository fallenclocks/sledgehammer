//! Consent for live play: whether the session driver ([`crate::live_session`]) may
//! launch or attach to the game now, and the owner's answer when it must ask.
//!
//! * `never`: nothing launches and nothing attaches.
//! * `ask`: every launch and attach writes `<run>/consent-request.json`
//!   ([`CONSENT_REQUEST_SCHEMA`]) and waits up to `[live] ask_wait_seconds` for
//!   `<run>/consent-answer.json` ([`CONSENT_ANSWER_SCHEMA`]), which the owner writes with
//!   `sledgehammer-autopilot consent --request <id> --yes|--no` or from Desktop. Yes launches; no, no
//!   answer in time, an answer to another request or an answer that is not a person's
//!   refuses. Both files are archived into `live/` once used.
//! * `standing`: launches without asking only inside `[live] quiet_hours` (local time)
//!   and only after a supervised run of this game passed ([`crate::trust`]); otherwise
//!   it asks and says why. Attaching to a running copy is always asked.
//!
//! The model never answers: the lead session has no file tools, the MCP server writes
//! only the request, and an answer counts only when a person (`person:<label>`) gave it.

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sledgehammer_discover::attest::{parse_untrusted, Attestation, AttestationForm};

use crate::fence::LaunchCondition;
use crate::launch::SessionKind;
use crate::mission::Consent;
use crate::rundir::{read_limited, write_json_atomic, RunDir};

/// Schema identifier of a consent request.
pub const CONSENT_REQUEST_SCHEMA: &str = "sledgehammer.autopilot-consent-request/1";
/// Schema identifier of the owner's answer.
pub const CONSENT_ANSWER_SCHEMA: &str = "sledgehammer.autopilot-consent-answer/1";
/// The open request, in the run folder.
pub const REQUEST_FILE: &str = "consent-request.json";
/// The owner's answer, in the run folder.
pub const ANSWER_FILE: &str = "consent-answer.json";
/// Longest reason a request carries, in characters.
pub const MAX_REASON_CHARS: usize = 300;
/// Largest request or answer file read.
const MAX_FILE_BYTES: u64 = 64 * 1024;
/// How often the driver looks for the answer.
const POLL: Duration = Duration::from_millis(500);

/// The clock the driver reads: UTC milliseconds, the local time of day, and waiting.
/// Tests give a fake one.
pub trait Clock: Send {
    /// UTC epoch milliseconds.
    fn now_ms(&self) -> u64;

    /// Minutes since local midnight, 0 to 1439.
    ///
    /// # Errors
    /// The local time zone cannot be read.
    fn local_minutes(&self) -> Result<u32, String>;

    /// Waits `d`.
    fn sleep(&self, d: Duration);
}

/// The real clock: the system's time and time zone.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        crate::now_ms()
    }

    fn local_minutes(&self) -> Result<u32, String> {
        let tz = jiff::tz::TimeZone::try_system()
            .map_err(|e| format!("the local time zone cannot be read: {e}"))?;
        let now = jiff::Timestamp::now().to_zoned_datetime(tz);
        let hour = u32::try_from(now.hour()).map_err(|_| "a negative hour".to_owned())?;
        let minute = u32::try_from(now.minute()).map_err(|_| "a negative minute".to_owned())?;
        Ok(hour * 60 + minute)
    }

    fn sleep(&self, d: Duration) {
        std::thread::sleep(d);
    }
}

/// Reads `HH:MM-HH:MM` into minutes since midnight.
///
/// # Errors
/// Not that shape, or the two ends are the same.
pub fn parse_quiet_hours(q: &str) -> Result<(u32, u32), String> {
    let bad = || format!("quiet hours {q:?} must look like 01:00-07:00");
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
        (Some(a), Some(b)) if a != b => Ok((a, b)),
        _ => Err(bad()),
    }
}

/// Whether `minutes` (since local midnight) falls inside the quiet hours `q`: from the
/// first end, inclusive, to the second, exclusive. Hours may cross midnight
/// (`23:00-06:00`).
///
/// # Errors
/// See [`parse_quiet_hours`].
pub fn in_quiet_hours(q: &str, minutes: u32) -> Result<bool, String> {
    let (from, to) = parse_quiet_hours(q)?;
    Ok(if from < to {
        (from..to).contains(&minutes)
    } else {
        minutes >= from || minutes < to
    })
}

/// Why a launch is asked, or why it needs no question.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Basis {
    /// Consent `ask`: every launch and attach is asked.
    #[serde(rename = "ask")]
    Ask,
    /// Consent `standing`, but not inside the quiet hours now.
    #[serde(rename = "standing outside quiet hours")]
    StandingOutsideQuietHours,
    /// Consent `standing`, but no supervised run of this game has passed yet.
    #[serde(rename = "standing without a supervised run")]
    StandingWithoutSupervisedRun,
    /// Consent `standing`, and the session attaches to a running copy: always asked.
    #[serde(rename = "standing, but attach is always asked")]
    AttachAlwaysAsked,
    /// Consent `standing` inside the quiet hours after a supervised pass: not asked.
    #[serde(rename = "standing")]
    Standing,
}

impl Basis {
    /// The words written in the request and the session record.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ask => "ask",
            Self::StandingOutsideQuietHours => "standing outside quiet hours",
            Self::StandingWithoutSupervisedRun => "standing without a supervised run",
            Self::AttachAlwaysAsked => "standing, but attach is always asked",
            Self::Standing => "standing",
        }
    }
}

/// What consent allows for one launch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// Nothing launches.
    Refuse(String),
    /// Ask the owner first.
    Ask(Basis),
    /// Launch without asking.
    Granted(Basis),
}

/// What [`decide`] decides from.
#[derive(Debug, Clone, Copy)]
pub struct Situation<'a> {
    /// The mission's consent.
    pub consent: Consent,
    /// The session attaches to a running copy.
    pub attach: bool,
    /// `[live] quiet_hours`.
    pub quiet_hours: Option<&'a str>,
    /// A supervised run of this game passed, and no later one failed.
    pub supervised_pass: bool,
}

/// Whether a launch may go ahead now, must be asked, or is refused. A clock that cannot
/// read the local time zone counts as outside the quiet hours.
#[must_use]
pub fn decide(s: &Situation<'_>, clock: &dyn Clock) -> Decision {
    match s.consent {
        Consent::Never => Decision::Refuse(
            "the mission's live consent is never: nothing launches or attaches".into(),
        ),
        Consent::Ask => Decision::Ask(Basis::Ask),
        Consent::Standing if s.attach => Decision::Ask(Basis::AttachAlwaysAsked),
        Consent::Standing if !s.supervised_pass => {
            Decision::Ask(Basis::StandingWithoutSupervisedRun)
        }
        Consent::Standing => {
            let inside = s.quiet_hours.is_some_and(|q| {
                clock
                    .local_minutes()
                    .and_then(|m| in_quiet_hours(q, m))
                    .unwrap_or(false)
            });
            if inside {
                Decision::Granted(Basis::Standing)
            } else {
                Decision::Ask(Basis::StandingOutsideQuietHours)
            }
        }
    }
}

/// `consent-request.json`: one launch or attach waiting for the owner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsentRequest {
    /// Always [`CONSENT_REQUEST_SCHEMA`].
    pub schema: String,
    /// The request; an answer names it.
    pub id: String,
    /// When it was written, UTC epoch milliseconds.
    pub created_ms: u64,
    /// When it lapses unanswered.
    pub expires_ms: u64,
    /// The session number the launch would get (`live/session-<n>.json`).
    pub session: u32,
    /// What the session is for.
    pub kind: SessionKind,
    /// The game: the title recon found, else the EXE's file name.
    pub game: String,
    /// The model's reason, masked ([`mask_reason`]).
    pub reason: String,
    /// What the launch must keep, from the live verdict.
    pub launch_conditions: Vec<LaunchCondition>,
    /// Why it is asked.
    pub basis: Basis,
}

/// The owner's answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Answer {
    /// Launch.
    Yes,
    /// Do not.
    No,
}

/// `consent-answer.json`: the owner's answer to one request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsentAnswer {
    /// Required [`CONSENT_ANSWER_SCHEMA`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema: Option<String>,
    /// The request answered.
    pub request_id: String,
    /// Yes or no.
    pub answer: Answer,
    /// Who answered: `person:<label>`.
    pub by: String,
    /// When, UTC epoch milliseconds.
    pub at_ms: u64,
}

/// The model's reason as a request carries it: paths and user names masked the way the
/// harness masks free text ([`crate::helper::redact_text`]), control characters dropped,
/// at most [`MAX_REASON_CHARS`] characters.
#[must_use]
pub fn mask_reason(reason: &str, names: &[String]) -> String {
    let flat: String = reason
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let masked = crate::helper::redact_text(flat.trim(), names);
    if masked.chars().count() > MAX_REASON_CHARS {
        let mut cut: String = masked.chars().take(MAX_REASON_CHARS - 1).collect();
        cut.push('…');
        cut
    } else {
        masked
    }
}

/// The open request's path.
#[must_use]
pub fn request_path(dir: &RunDir) -> PathBuf {
    dir.path().join(REQUEST_FILE)
}

/// The answer's path.
#[must_use]
pub fn answer_path(dir: &RunDir) -> PathBuf {
    dir.path().join(ANSWER_FILE)
}

// Inspect the directory entry itself. A junction can be a directory without
// being a symlink, and a dangling link still occupies an archive name.
fn ordinary(meta: &std::fs::Metadata, directory: bool) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 {
            return false;
        }
    }
    if directory {
        meta.is_dir()
    } else {
        meta.is_file()
    }
}

fn present(path: &Path, directory: bool) -> Result<bool, String> {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("{}: {e}", path.display())),
        Ok(m) if ordinary(&m, directory) => Ok(true),
        Ok(_) => Err(format!("unsafe consent path: {}", path.display())),
    }
}

fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<Option<T>, String> {
    if !present(path, false)? {
        return Ok(None);
    }
    let bytes = read_limited(path, MAX_FILE_BYTES)?;
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|e| format!("{}: {e}", path.display()))
}

// Desktop takes the same exclusive lock. Never sleep for an owner while holding it.
fn lock(dir: &RunDir) -> Result<std::fs::File, String> {
    let path = dir.path().join("consent.lock");
    for parent in dir
        .path()
        .ancestors()
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .filter(|p| !p.as_os_str().is_empty())
    {
        if !present(parent, true)? {
            return Err("missing consent directory".into());
        }
    }
    present(&path, false)?;
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(0x0020_0000).share_mode(3); // OPEN_REPARSE_POINT, no DELETE sharing
    }
    let file = options
        .open(&path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if !ordinary(&file.metadata().map_err(|e| e.to_string())?, false) {
        return Err("unsafe consent lock".into());
    }
    for _ in 0..100 {
        match fs4::FileExt::try_lock(&file) {
            Ok(()) => return Ok(file),
            Err(fs4::TryLockError::WouldBlock) => std::thread::sleep(Duration::from_millis(10)),
            Err(e) => return Err(format!("{}: {e}", path.display())),
        }
    }
    Err("consent.lock is busy".into())
}

fn validate_request(r: &ConsentRequest) -> Result<(), String> {
    if r.schema != CONSENT_REQUEST_SCHEMA
        || r.session == 0
        || r.created_ms >= r.expires_ms
        || r.id.is_empty()
        || r.expires_ms - r.created_ms > crate::mission::MAX_ASK_WAIT_SECONDS * 1000
        || r.id.len() > 128
        || !r
            .id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.'))
        || r.game.trim().is_empty()
        || r.basis == Basis::Standing
    {
        return Err(format!("{REQUEST_FILE}: invalid consent request"));
    }
    Ok(())
}

fn request_locked(dir: &RunDir) -> Result<Option<ConsentRequest>, String> {
    let request = read_json(&request_path(dir))?;
    if let Some(r) = &request {
        validate_request(r)?;
    }
    Ok(request)
}

/// Read a consistent snapshot of the open request.
///
/// # Errors
/// The lock or request is inaccessible or the request is invalid.
pub fn read_request(dir: &RunDir) -> Result<Option<ConsentRequest>, String> {
    if !present(&request_path(dir), false)? {
        return Ok(None);
    }
    let _guard = lock(dir)?;
    request_locked(dir)
}

fn answer_locked(dir: &RunDir) -> Result<Option<ConsentAnswer>, String> {
    let answer: Option<ConsentAnswer> = read_json(&answer_path(dir))?;
    if let Some(a) = &answer {
        if a.schema.as_deref() != Some(CONSENT_ANSWER_SCHEMA) {
            return Err(format!(
                "{ANSWER_FILE}: schema must be {CONSENT_ANSWER_SCHEMA}"
            ));
        }
        person(&a.by)?;
    }
    Ok(answer)
}

/// Read an answer under the shared consent protocol.
///
/// # Errors
/// The lock or answer is inaccessible or the answer is invalid.
pub fn read_answer(dir: &RunDir) -> Result<Option<ConsentAnswer>, String> {
    if !present(&answer_path(dir), false)? {
        return Ok(None);
    }
    let _guard = lock(dir)?;
    answer_locked(dir)
}

fn interrupted(dir: &RunDir) -> bool {
    let flags = dir.flags();
    flags.stop || flags.pause
}

/// A request still awaiting an answer, including expired requests for reporting.
///
/// # Errors
/// The lock or either consent file is inaccessible or malformed.
pub fn unanswered(dir: &RunDir) -> Result<Option<ConsentRequest>, String> {
    if !present(&request_path(dir), false)? {
        return Ok(None);
    }
    let _guard = lock(dir)?;
    if interrupted(dir) || answer_locked(dir)?.is_some() {
        return Ok(None);
    }
    request_locked(dir)
}

/// Who answers when the command line names no one.
pub const DEFAULT_BY: &str = "person:owner";

/// Checks who answered, as an answer file says it: `person:<label>`, never a tool, an
/// automation, a model or an agent, and never a bare label.
///
/// # Errors
/// The label does not parse, or is not `person:<label>`.
pub fn person(by: &str) -> Result<Attestation, String> {
    let who = parse_untrusted(by).map_err(|e| format!("the answer's by refused: {e}"))?;
    let prefixed = by
        .trim_start()
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("person:"));
    if who.form() != AttestationForm::Person || !prefixed {
        return Err(format!(
            "only a person answers a consent request (person:<label>), not '{}'",
            by.trim()
        ));
    }
    Ok(who)
}

/// Checks a command line's `--by`: a bare label is a person, as everywhere else on the
/// command line; `tool:`, `auto:`, `model:` and `agent:` are refused.
///
/// # Errors
/// The label does not parse, or is not a person.
pub fn person_from_cli(by: &str) -> Result<Attestation, String> {
    let who = parse_untrusted(by).map_err(|e| format!("--by refused: {e}"))?;
    if who.form() != AttestationForm::Person {
        return Err(format!(
            "--by refused: only a person answers, recorded as person:<label>, not '{who}'"
        ));
    }
    Ok(who)
}

/// The owner answers the open request (`sledgehammer-autopilot consent`): writes
/// `consent-answer.json` atomically.
///
/// # Errors
/// No open request, an expired one, one that already has an answer, `by` is not a
/// person, or the file cannot be written.
pub fn answer_open_request(
    dir: &RunDir,
    expected_id: &str,
    answer: Answer,
    who: &Attestation,
    now: impl Fn() -> u64,
) -> Result<(ConsentRequest, ConsentAnswer), String> {
    if who.form() != AttestationForm::Person {
        return Err(format!(
            "only a person answers a consent request, not '{who}'"
        ));
    }
    let _guard = lock(dir)?;
    let request = request_locked(dir)?.ok_or_else(|| {
        format!(
            "run {} has no open consent request: nothing waits for an answer",
            dir.id()
        )
    })?;
    if expected_id != request.id || interrupted(dir) {
        return Err("the requested consent is no longer open".into());
    }
    let now_ms = now();
    if now_ms < request.created_ms || now_ms >= request.expires_ms {
        return Err(format!(
            "consent request {} expired; the run went on without launching",
            request.id
        ));
    }
    if answer_locked(dir)?.is_some() {
        return Err(format!(
            "consent request {} already has an answer in {ANSWER_FILE}",
            request.id
        ));
    }
    let written = ConsentAnswer {
        schema: Some(CONSENT_ANSWER_SCHEMA.to_owned()),
        request_id: request.id.clone(),
        answer,
        by: who.to_string(),
        at_ms: now_ms,
    };
    let mut staged = tempfile::NamedTempFile::new_in(dir.path()).map_err(|e| e.to_string())?;
    serde_json::to_writer(&mut staged, &written).map_err(|e| e.to_string())?;
    staged.as_file().sync_all().map_err(|e| e.to_string())?;
    let publication = now();
    if publication < now_ms || publication >= request.expires_ms || interrupted(dir) {
        return Err("consent closed before publication".into());
    }
    staged
        .persist_noclobber(answer_path(dir))
        .map_err(|e| e.to_string())?;
    Ok((request, written))
}

/// How a request ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asked {
    /// The request that was written.
    pub request: ConsentRequest,
    /// The answer read, when one came.
    pub answer: Option<ConsentAnswer>,
    /// Yes, from a person, to this request, in time.
    pub granted: bool,
    /// Why, in words.
    pub why: String,
}

/// Writes `request`, waits for the owner's answer until it expires, and archives both
/// files into `archive` (`<run>/live/`). An answer left over from before is removed
/// first; an answer that cannot be read refuses.
///
/// # Errors
/// The request cannot be written. (A refusal is not an error: see [`Asked::granted`].)
pub fn ask_and_wait(
    dir: &RunDir,
    request: ConsentRequest,
    clock: &dyn Clock,
    archive: &Path,
) -> Result<Asked, String> {
    validate_request(&request)?;
    {
        let _guard = lock(dir)?;
        let previous = request_locked(dir)?;
        let now = clock.now_ms();
        if !(request.created_ms..request.expires_ms).contains(&now) {
            return Err("new consent request is outside its time window".into());
        }
        if previous
            .as_ref()
            .is_some_and(|old| old.id.eq_ignore_ascii_case(&request.id) || now < old.expires_ms)
        {
            return Err("another consent request is still open or its ID was reused".into());
        }
        if archive != crate::live_session::live_dir(dir) {
            return Err("unexpected consent archive directory".into());
        }
        if !present(archive, true)? {
            std::fs::create_dir(archive).map_err(|e| e.to_string())?;
        }
        #[cfg(windows)]
        let _archive = hold_archive(archive)?;
        check_archive(archive, &request.id)?;
        if let Some(old) = previous {
            // A crashed driver left an expired question. Preserve the answer as
            // evidence only. It can never grant the new request.
            archive_files(dir, &old.id, archive)?;
        }
        present(&answer_path(dir), false)?;
        match std::fs::remove_file(answer_path(dir)) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.to_string()),
        }
        write_json_atomic(&request_path(dir), &request)?;
    }
    loop {
        let guard = lock(dir)?;
        if request_locked(dir)?.as_ref() != Some(&request) {
            return Err("consent request changed while waiting".into());
        }
        let answer = answer_locked(dir);
        let now = clock.now_ms();
        let (answer, granted, why) = if interrupted(dir) {
            (None, false, "owner paused or stopped the run".into())
        } else if now < request.created_ms || now >= request.expires_ms {
            (
                None,
                false,
                "the request lapsed or the clock moved backwards".into(),
            )
        } else {
            match answer {
                Err(e) => (None, false, format!("the answer cannot be read: {e}")),
                Ok(Some(a)) => {
                    let (granted, why) = judge(&request, &a, now);
                    (Some(a), granted, why)
                }
                Ok(None) => {
                    drop(guard);
                    clock.sleep(POLL.min(Duration::from_millis(request.expires_ms - now)));
                    continue;
                }
            }
        };
        archive_files(dir, &request.id, archive)?;
        return Ok(Asked {
            request,
            answer,
            granted,
            why,
        });
    }
}

/// Whether `a` grants `request`, and why.
fn judge(request: &ConsentRequest, a: &ConsentAnswer, now: u64) -> (bool, String) {
    if a.request_id != request.id {
        return (
            false,
            format!(
                "the answer is for request {}, not {}: refused",
                a.request_id, request.id
            ),
        );
    }
    if let Err(e) = person(&a.by) {
        return (false, e);
    }
    if a.at_ms >= request.expires_ms || now >= request.expires_ms {
        return (
            false,
            format!(
                "the answer to request {} was given after it expired: refused",
                request.id
            ),
        );
    }
    if a.at_ms < request.created_ms || a.at_ms > now {
        return (false, "answer time outside the request window".into());
    }
    match a.answer {
        Answer::Yes => (true, format!("{} said yes", a.by)),
        Answer::No => (false, format!("{} said no", a.by)),
    }
}

// Pin the actual live directory during publication. A path check alone leaves
// a gap where a junction could be substituted before creating an archive name.
#[cfg(windows)]
fn hold_archive(path: &Path) -> Result<std::fs::File, String> {
    use std::os::windows::fs::OpenOptionsExt;
    // Metadata-only handles do not enforce delete sharing on Windows.
    const FILE_LIST_DIRECTORY: u32 = 0x01;
    const FILE_READ_ATTRIBUTES: u32 = 0x80;
    let handle = std::fs::OpenOptions::new()
        .access_mode(FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES)
        .custom_flags(0x0220_0000) // BACKUP_SEMANTICS | OPEN_REPARSE_POINT
        .share_mode(3)
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if !ordinary(&handle.metadata().map_err(|e| e.to_string())?, true) {
        return Err("unsafe consent archive".into());
    }
    Ok(handle)
}

fn check_archive(archive: &Path, id: &str) -> Result<(), String> {
    if !present(archive, true)? {
        return Err("missing consent archive".into());
    }
    for suffix in ["request", "answer"] {
        if present(&archive.join(format!("consent-{id}.{suffix}.json")), false)? {
            return Err("consent request ID already used".into());
        }
    }
    Ok(())
}

// Keep consent.lock through publication. Stage both files before archiving
// either, so an unreadable answer leaves the original question intact.
fn archive_files(dir: &RunDir, id: &str, archive: &Path) -> Result<(), String> {
    #[cfg(windows)]
    let _archive = hold_archive(archive)?;
    check_archive(archive, id)?;
    let request = request_path(dir);
    let answer = answer_path(dir);
    let answered = present(&answer, false)?;
    if !present(&request, false)? {
        return Err("missing consent request".into());
    }
    let stage = |from: &Path| -> Result<tempfile::NamedTempFile, String> {
        use std::io::Write;
        let bytes = read_limited(from, MAX_FILE_BYTES)?;
        let mut staged = tempfile::NamedTempFile::new_in(archive).map_err(|e| e.to_string())?;
        staged.write_all(&bytes).map_err(|e| e.to_string())?;
        staged.as_file().sync_all().map_err(|e| e.to_string())?;
        Ok(staged)
    };
    let question = stage(&request)?;
    let reply = answered.then(|| stage(&answer)).transpose()?;
    let publish = |file: tempfile::NamedTempFile, suffix: &str| {
        let to = archive.join(format!("consent-{id}.{suffix}.json"));
        file.persist_noclobber(&to)
            .map_err(|e| format!("{}: {e}", to.display()))
    };
    publish(question, "request")?;
    if let Some(reply) = reply {
        publish(reply, "answer")?;
        std::fs::remove_file(answer).map_err(|e| e.to_string())?;
    }
    std::fs::remove_file(request).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn directory_guard_blocks_archive_rename_until_release() {
        let tmp = tempfile::tempdir().unwrap();
        let archive = tmp.path().join("archive");
        let moved = tmp.path().join("moved");
        std::fs::create_dir(&archive).unwrap();
        let guard = hold_archive(&archive).unwrap();
        let error = std::fs::rename(&archive, &moved).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(32));
        drop(guard);
        std::fs::rename(archive, moved).unwrap();
    }

    struct At(u32);

    impl Clock for At {
        fn now_ms(&self) -> u64 {
            0
        }
        fn local_minutes(&self) -> Result<u32, String> {
            Ok(self.0)
        }
        fn sleep(&self, _: Duration) {}
    }

    #[test]
    fn quiet_hours_may_cross_midnight() {
        assert!(in_quiet_hours("01:00-07:00", 60).unwrap());
        assert!(!in_quiet_hours("01:00-07:00", 7 * 60).unwrap());
        assert!(in_quiet_hours("23:00-06:00", 23 * 60 + 30).unwrap());
        assert!(in_quiet_hours("23:00-06:00", 0).unwrap());
        assert!(!in_quiet_hours("23:00-06:00", 12 * 60).unwrap());
        assert!(parse_quiet_hours("1-7").is_err());
        assert!(parse_quiet_hours("07:00-07:00").is_err());
    }

    #[test]
    fn standing_needs_quiet_hours_and_a_supervised_pass() {
        let s = |pass: bool, attach: bool| Situation {
            consent: Consent::Standing,
            attach,
            quiet_hours: Some("01:00-07:00"),
            supervised_pass: pass,
        };
        assert_eq!(
            decide(&s(true, false), &At(120)),
            Decision::Granted(Basis::Standing)
        );
        assert_eq!(
            decide(&s(true, false), &At(600)),
            Decision::Ask(Basis::StandingOutsideQuietHours)
        );
        assert_eq!(
            decide(&s(false, false), &At(120)),
            Decision::Ask(Basis::StandingWithoutSupervisedRun)
        );
        assert_eq!(
            decide(&s(true, true), &At(120)),
            Decision::Ask(Basis::AttachAlwaysAsked)
        );
        let never = Situation {
            consent: Consent::Never,
            ..s(true, false)
        };
        assert!(matches!(decide(&never, &At(120)), Decision::Refuse(_)));
    }

    #[test]
    fn reasons_are_masked_and_cut() {
        let names = vec!["someone".to_owned()];
        let r = mask_reason("open C:\\Users\\someone\\x.sav for someone\n", &names);
        assert!(!r.contains("someone") && r.contains("[path]"), "{r}");
        assert_eq!(
            mask_reason(&"a".repeat(400), &[]).chars().count(),
            MAX_REASON_CHARS
        );
    }

    #[test]
    fn only_a_person_answers() {
        assert!(person("person:owner").is_ok());
        for bad in [
            "model:claude-opus-5-5",
            "tool:x",
            "auto:standing",
            "agent:claude",
            "owner",
        ] {
            assert!(person(bad).is_err(), "{bad}");
        }
        assert_eq!(
            person_from_cli("owner").unwrap().to_string(),
            "person:owner"
        );
        assert!(person_from_cli("model:x").is_err());
        assert!(person_from_cli("agent:x").is_err());
    }

    fn question() -> ConsentRequest {
        ConsentRequest {
            schema: CONSENT_REQUEST_SCHEMA.into(),
            id: "c1-10".into(),
            created_ms: 10,
            expires_ms: 20,
            session: 1,
            kind: SessionKind::Trace,
            game: "Fixture".into(),
            reason: "test".into(),
            launch_conditions: vec![],
            basis: Basis::Ask,
        }
    }

    #[test]
    fn only_timely_answers_to_the_displayed_question_count() {
        let r = question();
        let mut a = ConsentAnswer {
            schema: Some(CONSENT_ANSWER_SCHEMA.into()),
            request_id: r.id.clone(),
            answer: Answer::Yes,
            by: DEFAULT_BY.into(),
            at_ms: 10,
        };
        assert!(judge(&r, &a, 10).0);
        for (at, now) in [(9, 10), (11, 10), (20, 20), (19, 20), (19, 21)] {
            a.at_ms = at;
            assert!(!judge(&r, &a, now).0);
        }
        let tmp = tempfile::tempdir().unwrap();
        let dir = RunDir::create(tmp.path(), None).unwrap();
        write_json_atomic(&request_path(&dir), &r).unwrap();
        let owner = person(DEFAULT_BY).unwrap();
        assert!(answer_open_request(&dir, "stale", Answer::Yes, &owner, || 10).is_err());
        let now = std::cell::Cell::new(19);
        assert!(answer_open_request(&dir, &r.id, Answer::Yes, &owner, || now.replace(20)).is_err());
        assert!(!answer_path(&dir).exists());
        a.schema = None;
        write_json_atomic(&answer_path(&dir), &a).unwrap();
        assert!(read_answer(&dir).is_err());
        assert!(answer_open_request(&dir, &r.id, Answer::Yes, &owner, || 10).is_err());
    }

    #[test]
    fn competing_answers_publish_exactly_once() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = RunDir::create(tmp.path(), None).unwrap();
        let r = question();
        write_json_atomic(&request_path(&dir), &r).unwrap();
        let barrier = std::sync::Barrier::new(2);
        let publish = |answer| {
            barrier.wait();
            answer_open_request(&dir, &r.id, answer, &person(DEFAULT_BY).unwrap(), || 10)
        };
        std::thread::scope(|scope| {
            let yes = scope.spawn(|| publish(Answer::Yes));
            let no = publish(Answer::No);
            let yes = yes.join().unwrap();
            assert_ne!(yes.is_ok(), no.is_ok());
            assert_eq!(read_answer(&dir).unwrap().unwrap(), yes.or(no).unwrap().1);
        });
    }

    struct Interrupt {
        dir: RunDir,
        flag: crate::rundir::Flag,
    }
    impl Clock for Interrupt {
        fn now_ms(&self) -> u64 {
            10
        }
        fn local_minutes(&self) -> Result<u32, String> {
            Ok(0)
        }
        fn sleep(&self, _: Duration) {
            assert!(read_request(&self.dir).unwrap().is_some());
            self.dir.set_flag(self.flag, "fixture").unwrap();
        }
    }

    #[test]
    fn owner_interrupt_closes_request_and_prevents_id_reuse() {
        use crate::rundir::Flag;
        for flag in [Flag::Stop, Flag::Pause] {
            let tmp = tempfile::tempdir().unwrap();
            let clock = Interrupt {
                dir: RunDir::create(tmp.path(), None).unwrap(),
                flag,
            };
            let dir = &clock.dir;
            let archive = dir.path().join("live");
            let asked = ask_and_wait(dir, question(), &clock, &archive).unwrap();
            assert!(!asked.granted);
            assert!(read_request(dir).unwrap().is_none());
            assert!(ask_and_wait(dir, question(), &clock, &archive).is_err());
        }
    }

    struct Advancing(std::cell::Cell<u64>);
    impl Clock for Advancing {
        fn now_ms(&self) -> u64 {
            self.0.get()
        }
        fn local_minutes(&self) -> Result<u32, String> {
            Ok(0)
        }
        fn sleep(&self, d: Duration) {
            self.0
                .set(self.now_ms() + u64::try_from(d.as_millis()).unwrap());
        }
    }

    fn previous() -> ConsentRequest {
        ConsentRequest {
            id: "old".into(),
            created_ms: 0,
            expires_ms: 10,
            ..question()
        }
    }

    #[test]
    fn a_crashed_drivers_expired_yes_is_archived_and_never_grants_the_next_request() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = RunDir::create(tmp.path(), None).unwrap();
        let archive = crate::live_session::live_dir(&dir);
        assert!(unanswered(&dir).unwrap().is_none());
        assert!(read_request(&dir).unwrap().is_none());
        assert!(read_answer(&dir).unwrap().is_none());
        assert!(!dir.path().join("consent.lock").exists());
        let old = previous();
        write_json_atomic(&request_path(&dir), &old).unwrap();
        let (_, answer) = answer_open_request(
            &dir,
            &old.id,
            Answer::Yes,
            &person(DEFAULT_BY).unwrap(),
            || 0,
        )
        .unwrap();
        let clock = Advancing(10.into());
        let result = ask_and_wait(&dir, question(), &clock, &archive).unwrap();
        assert!(!result.granted && result.answer.is_none());
        assert_eq!(clock.now_ms(), 20);
        assert_eq!(
            read_json(&archive.join("consent-old.request.json")).unwrap(),
            Some(old)
        );
        assert_eq!(
            read_json(&archive.join("consent-old.answer.json")).unwrap(),
            Some(answer)
        );
        assert!(read_request(&dir).unwrap().is_none());
        assert!(read_answer(&dir).unwrap().is_none());
    }

    #[test]
    fn active_reused_future_and_colliding_requests_do_not_displace_evidence() {
        for case in ["active", "reuse", "future", "expired", "request", "answer"] {
            let tmp = tempfile::tempdir().unwrap();
            let dir = RunDir::create(tmp.path(), None).unwrap();
            let archive = crate::live_session::live_dir(&dir);
            std::fs::create_dir(&archive).unwrap();
            let mut old = previous();
            let mut next = question();
            let collision = archive.join(format!("consent-old.{case}.json"));
            match case {
                "active" => old.expires_ms = 11,
                "reuse" => next.id.clone_from(&old.id),
                "future" => next.created_ms = 11,
                "expired" => {
                    next.created_ms = 0;
                    next.expires_ms = 10;
                }
                _ => std::fs::write(&collision, b"preserve").unwrap(),
            }
            write_json_atomic(&request_path(&dir), &old).unwrap();
            assert!(
                ask_and_wait(&dir, next, &Advancing(10.into()), &archive).is_err(),
                "{case}"
            );
            assert_eq!(read_request(&dir).unwrap(), Some(old));
            if matches!(case, "request" | "answer") {
                assert_eq!(std::fs::read(collision).unwrap(), b"preserve");
                assert_eq!(std::fs::read_dir(archive).unwrap().count(), 1);
            }
        }
    }

    #[test]
    fn unsafe_lock_and_archive_are_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = RunDir::create(tmp.path(), None).unwrap();
        let archive = crate::live_session::live_dir(&dir);
        let lock_path = dir.path().join("consent.lock");
        std::fs::create_dir(&lock_path).unwrap();
        assert!(lock(&dir).is_err());
        std::fs::remove_dir(lock_path).unwrap();
        std::fs::write(&archive, b"keep").unwrap();
        assert!(ask_and_wait(&dir, question(), &Advancing(10.into()), &archive).is_err());
        assert_eq!(std::fs::read(archive).unwrap(), b"keep");
        assert!(!request_path(&dir).exists());
    }
}
