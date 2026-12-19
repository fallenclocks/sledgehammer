//! Consent for live play: whether the session driver ([`crate::live_session`]) may
//! launch or attach to the game now, and the owner's answer when it must ask.
//!
//! * `never`: nothing launches and nothing attaches.
//! * `ask`: every launch and attach writes `<run>/consent-request.json`
//!   ([`CONSENT_REQUEST_SCHEMA`]) and waits up to `[live] ask_wait_seconds` for
//!   `<run>/consent-answer.json` ([`CONSENT_ANSWER_SCHEMA`]), which the owner writes with
//!   `sledgehammer-autopilot consent --yes|--no` or from Desktop. Yes launches; no, no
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
    /// [`CONSENT_ANSWER_SCHEMA`]; an answer written without it is read too.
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

fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<Option<T>, String> {
    if std::fs::symlink_metadata(path).is_err() {
        return Ok(None);
    }
    let bytes = read_limited(path, MAX_FILE_BYTES)?;
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// The open request, if there is one.
///
/// # Errors
/// The file is there but cannot be read, or is not a request.
pub fn read_request(dir: &RunDir) -> Result<Option<ConsentRequest>, String> {
    let request: Option<ConsentRequest> = read_json(&request_path(dir))?;
    if let Some(r) = &request {
        if r.schema != CONSENT_REQUEST_SCHEMA {
            return Err(format!(
                "{REQUEST_FILE}: schema must be {CONSENT_REQUEST_SCHEMA}"
            ));
        }
    }
    Ok(request)
}

/// The answer, if there is one.
///
/// # Errors
/// The file is there but cannot be read, or is not an answer.
pub fn read_answer(dir: &RunDir) -> Result<Option<ConsentAnswer>, String> {
    let answer: Option<ConsentAnswer> = read_json(&answer_path(dir))?;
    if let Some(a) = &answer {
        if a.schema
            .as_deref()
            .is_some_and(|s| s != CONSENT_ANSWER_SCHEMA)
        {
            return Err(format!(
                "{ANSWER_FILE}: schema must be {CONSENT_ANSWER_SCHEMA}"
            ));
        }
    }
    Ok(answer)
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
    answer: Answer,
    who: &Attestation,
    now_ms: u64,
) -> Result<(ConsentRequest, ConsentAnswer), String> {
    if who.form() != AttestationForm::Person {
        return Err(format!(
            "only a person answers a consent request, not '{who}'"
        ));
    }
    let request = read_request(dir)?.ok_or_else(|| {
        format!(
            "run {} has no open consent request: nothing waits for an answer",
            dir.id()
        )
    })?;
    if now_ms >= request.expires_ms {
        return Err(format!(
            "consent request {} expired; the run went on without launching",
            request.id
        ));
    }
    if std::fs::symlink_metadata(answer_path(dir)).is_ok() {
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
    write_json_atomic(&answer_path(dir), &written)?;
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
    let answer_file = answer_path(dir);
    if std::fs::symlink_metadata(&answer_file).is_ok() {
        std::fs::remove_file(&answer_file)
            .map_err(|e| format!("{}: {e}", answer_file.display()))?;
    }
    write_json_atomic(&request_path(dir), &request)?;
    let (answer, granted, why) = loop {
        match read_answer(dir) {
            Err(e) => break (None, false, format!("the answer cannot be read: {e}")),
            Ok(Some(a)) => {
                let (granted, why) = judge(&request, &a);
                break (Some(a), granted, why);
            }
            Ok(None) => {}
        }
        if clock.now_ms() >= request.expires_ms {
            break (
                None,
                false,
                format!(
                    "no answer within {} s: the request lapsed",
                    request.expires_ms.saturating_sub(request.created_ms) / 1000
                ),
            );
        }
        clock.sleep(POLL);
    };
    archive_files(dir, &request.id, archive);
    Ok(Asked {
        request,
        answer,
        granted,
        why,
    })
}

/// Whether `a` grants `request`, and why.
fn judge(request: &ConsentRequest, a: &ConsentAnswer) -> (bool, String) {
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
    if a.at_ms > request.expires_ms {
        return (
            false,
            format!(
                "the answer to request {} was given after it expired: refused",
                request.id
            ),
        );
    }
    match a.answer {
        Answer::Yes => (true, format!("{} said yes", a.by)),
        Answer::No => (false, format!("{} said no", a.by)),
    }
}

/// Moves the request and the answer into `archive` as `consent-<id>.request.json` and
/// `consent-<id>.answer.json`; a file that cannot be moved is removed.
fn archive_files(dir: &RunDir, id: &str, archive: &Path) {
    let _ = std::fs::create_dir_all(archive);
    let safe: String = id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    for (from, suffix) in [(request_path(dir), "request"), (answer_path(dir), "answer")] {
        if std::fs::symlink_metadata(&from).is_err() {
            continue;
        }
        let to = archive.join(format!("consent-{safe}.{suffix}.json"));
        if std::fs::rename(&from, &to).is_err() {
            let _ = std::fs::remove_file(&from);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
