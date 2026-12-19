//! The Autopilot run folder, read and answered for the Desktop panel. No UI here.
//!
//! A run lives in `<project>/autopilot/runs/<run-id>/` (see the Autopilot's `rundir`). The
//! Desktop does not link the Autopilot crate: it reads those files as plain JSON, tolerantly
//! (unknown fields ignored, a missing file is "not yet", a malformed one is an error line,
//! never a panic), with a size bound on every read. It writes three things only: the `pause`
//! and `stop` flags and `consent-answer.json`, each through a temporary file in the same
//! folder renamed into place, as the Autopilot's own CLI does.
use serde_json::Value;
use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::{Component, Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

/// Largest state, session, request, answer, flag or mission file read.
pub const SMALL_MAX: u64 = 64 * 1024;
/// Largest picture decoded.
pub const PICTURE_MAX: u64 = 8 * 1024 * 1024;
/// Largest `report.json` read.
const REPORT_MAX: u64 = 4 * 1024 * 1024;
/// Largest `goals-at-start.json` read.
const GOALS_START_MAX: u64 = 4 * 1024 * 1024;
/// Journal lines shown.
pub const JOURNAL_ROWS: usize = 12;
/// Characters of a journal note shown.
pub const NOTE_CHARS: usize = 200;
/// Characters of the model's own words shown.
pub const WORDS_CHARS: usize = 600;
/// The most pixels of a picture decoded.
const PICTURE_PIXELS: usize = 16_000_000;
/// The widest picture handed to the screen; larger ones are shrunk.
const PICTURE_WIDTH: usize = 960;
/// Journal bytes read in one call, so one poll stays short; the next poll goes on.
const JOURNAL_BUDGET: usize = 4 * 1024 * 1024;
/// A journal line longer than this is skipped.
const LINE_MAX: usize = 64 * 1024;
const RUNS_MAX: usize = 200;
/// Who the Desktop names when it writes a flag or an answer.
pub const OWNER: &str = "person:owner";

/// Epoch milliseconds now.
#[must_use]
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// A file that may be missing, malformed or fine.
#[derive(Clone, Debug, PartialEq)]
pub enum Part<T> {
    /// Not there (yet).
    Missing,
    /// There, and unreadable: the reason.
    Bad(String),
    /// Read.
    Ok(T),
}

impl<T> Part<T> {
    /// The value, when read.
    #[must_use]
    pub fn ok(&self) -> Option<&T> {
        match self {
            Self::Ok(v) => Some(v),
            _ => None,
        }
    }
    /// The error line, when malformed.
    #[cfg(test)]
    #[must_use]
    pub fn bad(&self) -> Option<&str> {
        match self {
            Self::Bad(e) => Some(e),
            _ => None,
        }
    }
}

/// Whether `id` can name a run: the Autopilot's own rule (`rundir::id_ok`).
#[must_use]
pub fn id_ok(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && !id.starts_with('.')
        && id != "latest"
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// `<project>/autopilot/runs`.
#[must_use]
pub fn runs_root(project: &Path) -> PathBuf {
    project.join("autopilot").join("runs")
}

/// Whether the project has a runs folder (a link does not count).
#[must_use]
pub fn has_runs(project: &Path) -> bool {
    fs::symlink_metadata(runs_root(project)).is_ok_and(|m| m.is_dir())
}

/// Run IDs, newest first (IDs sort by time).
#[must_use]
pub fn list_runs(project: &Path) -> Vec<String> {
    let Ok(dir) = fs::read_dir(runs_root(project)) else {
        return Vec::new();
    };
    let mut ids: Vec<String> = dir
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| id_ok(n))
        .collect();
    ids.sort_unstable_by(|a, b| b.cmp(a));
    ids.truncate(RUNS_MAX);
    ids
}

/// The run `latest` names, when it names a run that exists.
#[must_use]
pub fn latest(project: &Path) -> Option<String> {
    let bytes = read_small(&runs_root(project).join("latest"), 256).ok()??;
    let id = String::from_utf8(bytes).ok()?.trim().to_owned();
    (id_ok(&id) && fs::symlink_metadata(runs_root(project).join(&id)).is_ok_and(|m| m.is_dir()))
        .then_some(id)
}

/// A file of at most `limit` bytes: `Ok(None)` when it is not there.
fn read_small(path: &Path, limit: u64) -> Result<Option<Vec<u8>>, String> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.to_string()),
    };
    if !meta.is_file() {
        return Err("not a plain file".into());
    }
    if meta.len() > limit {
        return Err(format!("larger than {limit} bytes"));
    }
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|f| f.take(limit + 1).read_to_end(&mut bytes))
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 > limit {
        return Err(format!("larger than {limit} bytes"));
    }
    Ok(Some(bytes))
}

fn read_json(path: &Path, limit: u64) -> Part<Value> {
    match read_small(path, limit) {
        Ok(None) => Part::Missing,
        Err(e) => Part::Bad(e),
        Ok(Some(bytes)) => match serde_json::from_slice(&bytes) {
            Ok(v) => Part::Ok(v),
            Err(e) => Part::Bad(format!("not valid JSON: {e}")),
        },
    }
}

/// Plain text of a value, control characters turned to spaces, cut to `max` characters.
#[must_use]
pub fn words(v: &Value, max: usize) -> String {
    fn flat(v: &Value, out: &mut String, depth: u8) {
        match v {
            Value::Null => {}
            Value::String(s) => out.push_str(s),
            Value::Array(items) if depth < 3 => {
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push_str("; ");
                    }
                    flat(item, out, depth + 1);
                }
            }
            Value::Object(map) if depth < 3 => {
                for (i, (k, item)) in map.iter().enumerate() {
                    if i > 0 {
                        out.push_str(", ");
                    }
                    out.push_str(k);
                    out.push_str(": ");
                    flat(item, out, depth + 1);
                }
            }
            other => out.push_str(&other.to_string()),
        }
    }
    let mut raw = String::new();
    flat(v, &mut raw, 0);
    clean(&raw, max)
}

/// `s` with control characters turned to spaces, cut to `max` characters.
#[must_use]
pub fn clean(s: &str, max: usize) -> String {
    let mut out: String = s
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(max + 1)
        .collect();
    if out.chars().count() > max {
        out = out.chars().take(max).collect();
        out.push('…');
    }
    out
}

fn text(v: &Value, key: &str, max: usize) -> Option<String> {
    v.get(key).filter(|v| !v.is_null()).map(|v| words(v, max))
}

fn num(v: &Value, key: &str) -> Option<u64> {
    v.get(key).and_then(Value::as_u64)
}

/// `state.json`, in brief.
#[derive(Clone, Debug, PartialEq)]
pub struct StateView {
    /// `running`, `paused`, `stopped`, `finished` (other words are shown as they are).
    pub status: String,
    /// The stage reached.
    pub stage: String,
    /// Why it paused, stopped or finished.
    pub reason: Option<String>,
    /// Created, epoch ms.
    pub created_ms: Option<u64>,
    /// Stopped or finished, epoch ms.
    pub finished_ms: Option<u64>,
}

fn state_view(v: &Value) -> Part<StateView> {
    let Some(status) = text(v, "status", 40) else {
        return Part::Bad("state.json has no status".into());
    };
    Part::Ok(StateView {
        status,
        stage: text(v, "stage", 40).unwrap_or_default(),
        reason: text(v, "reason", WORDS_CHARS),
        created_ms: num(v, "created_ms"),
        finished_ms: num(v, "finished_ms"),
    })
}

/// The run's spending cap.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Cap {
    /// `model_usd` is 0 or not set.
    NoCap,
    /// US dollars.
    Usd(f64),
}

fn cap_of(bytes: &[u8]) -> Part<Cap> {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return Part::Bad("mission.toml is not text".into());
    };
    let doc = match text.parse::<toml_edit::DocumentMut>() {
        Ok(d) => d,
        Err(e) => return Part::Bad(format!("mission.toml: {}", e.message())),
    };
    let Some(item) = doc.get("settings").and_then(|s| s.get("model_usd")) else {
        return Part::Ok(Cap::NoCap);
    };
    #[allow(clippy::cast_precision_loss)]
    let usd = item
        .as_float()
        .or_else(|| item.as_integer().map(|i| i as f64));
    match usd {
        Some(c) if c.is_finite() && c.abs() < f64::EPSILON => Part::Ok(Cap::NoCap),
        Some(c) if c.is_finite() && c > 0. => Part::Ok(Cap::Usd(c)),
        _ => Part::Bad("mission.toml: [settings] model_usd is not 0 or a positive number".into()),
    }
}

/// One journal line.
#[derive(Clone, Debug, PartialEq)]
pub struct Row {
    /// Position in the journal.
    pub seq: u64,
    /// Stage.
    pub stage: String,
    /// Step.
    pub step: String,
    /// Tool.
    pub tool: Option<String>,
    /// Goal.
    pub goal: Option<String>,
    /// `started`, `done`, `failed`, `refused`.
    pub status: String,
    /// The writer's note, cut.
    pub note: Option<String>,
}

fn row_of(v: &Value) -> Option<Row> {
    Some(Row {
        seq: num(v, "seq")?,
        stage: text(v, "stage", 40)?,
        step: text(v, "step", 80)?,
        tool: text(v, "tool", 80),
        goal: text(v, "goal", 80),
        status: text(v, "status", 20)?,
        note: text(v, "note", NOTE_CHARS),
    })
}

/// The journal as the panel shows it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct JournalView {
    /// The newest lines, oldest first.
    pub rows: Vec<Row>,
    /// Model spend so far, US dollars.
    pub spend_usd: f64,
    /// Lines read.
    pub lines: u64,
    /// Lines that were not a journal entry.
    pub bad_lines: u64,
}

/// An incremental reader of one run's `journal.jsonl`: it remembers where it stopped and
/// starts over when the file shrinks.
#[derive(Debug)]
pub struct Tail {
    path: PathBuf,
    pos: u64,
    pending: Vec<u8>,
    rows: VecDeque<Row>,
    micro_usd: u64,
    lines: u64,
    bad: u64,
    last_seq: u64,
}

impl Tail {
    /// A reader of `path`, at its start.
    #[must_use]
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            pos: 0,
            pending: Vec::new(),
            rows: VecDeque::new(),
            micro_usd: 0,
            lines: 0,
            bad: 0,
            last_seq: 0,
        }
    }

    fn reset(&mut self) {
        *self = Self::new(std::mem::take(&mut self.path));
    }

    /// Reads what was appended since the last call (at most a few MiB at a time).
    ///
    /// # Errors
    /// The journal cannot be read.
    pub fn read(&mut self) -> Result<(), String> {
        for _ in 0..2 {
            let len = match fs::symlink_metadata(&self.path) {
                Ok(m) if m.is_file() => m.len(),
                Ok(_) => return Err("journal.jsonl is not a plain file".into()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    self.reset();
                    return Ok(());
                }
                Err(e) => return Err(e.to_string()),
            };
            if len < self.pos {
                self.reset();
            }
            if len == self.pos {
                return Ok(());
            }
            let mut file = File::open(&self.path).map_err(|e| e.to_string())?;
            file.seek(SeekFrom::Start(self.pos))
                .map_err(|e| e.to_string())?;
            let want = usize::try_from(len - self.pos)
                .unwrap_or(usize::MAX)
                .min(JOURNAL_BUDGET);
            let mut chunk = Vec::with_capacity(want);
            file.take(want as u64)
                .read_to_end(&mut chunk)
                .map_err(|e| e.to_string())?;
            self.pos += chunk.len() as u64;
            self.pending.extend_from_slice(&chunk);
            if !self.take_lines() {
                return Ok(());
            }
            // A line numbered lower than one already seen: the file was rewritten.
            self.reset();
        }
        Ok(())
    }

    /// Parses the whole lines in `pending`; `true` when the journal went backwards.
    fn take_lines(&mut self) -> bool {
        let mut start = 0;
        while let Some(at) = self.pending[start..].iter().position(|b| *b == b'\n') {
            let line = &self.pending[start..start + at];
            start += at + 1;
            if line.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            let value: Option<Value> = if line.len() > LINE_MAX {
                None
            } else {
                serde_json::from_slice(line).ok()
            };
            let Some(row) = value.as_ref().and_then(row_of) else {
                self.bad += 1;
                continue;
            };
            if row.seq <= self.last_seq {
                return true;
            }
            self.last_seq = row.seq;
            self.lines += 1;
            if let Some(cost) = value.as_ref().and_then(|v| v.get("cost_usd")?.as_f64()) {
                if cost.is_finite() && cost > 0. {
                    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                    let micro = (cost * 1_000_000.).round().min(1e15) as u64;
                    self.micro_usd = self.micro_usd.saturating_add(micro);
                }
            }
            if self.rows.len() == JOURNAL_ROWS {
                self.rows.pop_front();
            }
            self.rows.push_back(row);
        }
        self.pending.drain(..start);
        if self.pending.len() > LINE_MAX {
            // A line with no end in sight: skip it.
            self.pending.clear();
            self.bad += 1;
        }
        false
    }

    /// What has been read.
    #[must_use]
    pub fn view(&self) -> JournalView {
        #[allow(clippy::cast_precision_loss)]
        let spend = self.micro_usd as f64 / 1_000_000.;
        JournalView {
            rows: self.rows.iter().cloned().collect(),
            spend_usd: spend,
            lines: self.lines,
            bad_lines: self.bad,
        }
    }
}

/// A road of a model approval.
#[derive(Clone, Debug, PartialEq)]
pub struct RoadLine {
    /// The road.
    pub road: String,
    /// Checked by a tool (attested), not merely asserted.
    pub tool_checked: bool,
}

/// One model approval of `report.json`.
#[derive(Clone, Debug, PartialEq)]
pub struct ApprovalLine {
    /// The goal.
    pub goal: String,
    /// The tier.
    pub tier: String,
    /// The flags.
    pub flags: Vec<String>,
    /// What the model believes (its words).
    pub beliefs: Vec<String>,
    /// The rivals it ruled out (its words).
    pub rivals: Vec<String>,
    /// Why (its words).
    pub reason: String,
    /// Waits for the owner's batch.
    pub waits_for_owner: bool,
    /// The roads.
    pub roads: Vec<RoadLine>,
}

/// `report.json`, in brief.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ReportView {
    /// The model's approvals.
    pub approvals: Vec<ApprovalLine>,
    /// `(label, count)` pairs of what the run did.
    pub counts: Vec<(&'static str, u64)>,
}

fn strings(v: &Value, key: &str, max: usize) -> Vec<String> {
    v.get(key)
        .and_then(Value::as_array)
        .map(|a| a.iter().take(16).map(|s| words(s, max)).collect())
        .unwrap_or_default()
}

fn report_view(v: &Value) -> Part<ReportView> {
    let Some(schema) = v.get("schema").and_then(Value::as_str) else {
        return Part::Bad("report.json has no schema".into());
    };
    if !schema.starts_with("sledgehammer.autopilot-report/") {
        return Part::Bad(format!("report.json: unknown schema {}", clean(schema, 60)));
    }
    let approvals = v
        .get("approvals")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .take(200)
                .map(|row| ApprovalLine {
                    goal: text(row, "goal_id", 80).unwrap_or_default(),
                    tier: text(row, "tier", 40).unwrap_or_default(),
                    flags: strings(row, "flags", 80),
                    beliefs: strings(row, "beliefs", WORDS_CHARS),
                    rivals: strings(row, "rivals_ruled_out", WORDS_CHARS),
                    reason: text(row, "reason", WORDS_CHARS).unwrap_or_default(),
                    waits_for_owner: row
                        .get("waits_for_owner")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    roads: row
                        .get("roads")
                        .and_then(Value::as_array)
                        .map(|r| {
                            r.iter()
                                .take(32)
                                .map(|road| RoadLine {
                                    road: text(road, "road", 80).unwrap_or_default(),
                                    tool_checked: road
                                        .get("tool_checked")
                                        .and_then(Value::as_bool)
                                        .unwrap_or(false),
                                })
                                .collect()
                        })
                        .unwrap_or_default(),
                })
                .collect()
        })
        .unwrap_or_default();
    let mut counts = Vec::new();
    if let Some(c) = v.get("counts") {
        for (key, label) in [
            ("tool_calls", "tool calls"),
            ("refused_calls", "refused"),
            ("misses", "misses"),
            ("crashes", "game crashes"),
            ("resumes", "resumes"),
        ] {
            if let Some(n) = num(c, key) {
                counts.push((label, n));
            }
        }
        if let Some(h) = c.get("hazards").and_then(Value::as_array) {
            counts.push(("hazards", h.len() as u64));
        }
    }
    Part::Ok(ReportView { approvals, counts })
}

/// Counts of goals by state at the start of the run.
pub type GoalCounts = BTreeMap<String, usize>;

fn goals_start(v: &Value) -> Part<GoalCounts> {
    let Some(goals) = v.get("goals").and_then(Value::as_array) else {
        return Part::Bad("goals-at-start.json has no goals".into());
    };
    let mut out = GoalCounts::new();
    for g in goals {
        let status = text(g, "status", 30).unwrap_or_else(|| "unknown".into());
        *out.entry(status).or_default() += 1;
    }
    Part::Ok(out)
}

/// `consent-request.json`.
#[derive(Clone, Debug, PartialEq)]
pub struct ConsentRequest {
    /// The request ID an answer must name.
    pub id: String,
    /// When it was written, epoch ms.
    pub created_ms: u64,
    /// When it lapses, epoch ms.
    pub expires_ms: u64,
    /// The live session it is for.
    pub session: String,
    /// What it asks for (`launch`, `attach`, ...).
    pub kind: String,
    /// The game.
    pub game: String,
    /// The model's reason, its own words.
    pub reason: String,
    /// What the launch would do.
    pub launch_conditions: String,
    /// What the request rests on (mission consent, standing consent, ...).
    pub basis: String,
}

/// `consent-answer.json`.
#[derive(Clone, Debug, PartialEq)]
pub struct ConsentAnswer {
    /// The request answered.
    pub request_id: String,
    /// `yes` or `no`.
    pub answer: String,
    /// Who answered.
    pub by: String,
    /// When, epoch ms.
    pub at_ms: u64,
}

/// The consent files of a run.
#[derive(Clone, Debug, Default, PartialEq)]
pub enum Consent {
    /// No request.
    #[default]
    None,
    /// A file cannot be read: no answer is offered.
    Bad(String),
    /// A request, and the answer file when there is one.
    Request(Box<ConsentRequest>, Option<ConsentAnswer>),
}

/// Where a consent request stands.
#[derive(Clone, Debug, PartialEq)]
pub enum Stage {
    /// Nothing asked.
    NoRequest,
    /// Unreadable files.
    Error(String),
    /// Waiting for the owner; milliseconds left.
    Open(u64),
    /// Lapsed without an answer.
    Expired,
    /// Answered.
    Answered(ConsentAnswer),
}

impl Consent {
    /// Where the request stands at `now`.
    #[must_use]
    pub fn stage(&self, now: u64) -> Stage {
        match self {
            Self::None => Stage::NoRequest,
            Self::Bad(e) => Stage::Error(e.clone()),
            Self::Request(req, answer) => match answer {
                Some(a) if a.request_id == req.id => Stage::Answered(a.clone()),
                _ if now >= req.expires_ms => Stage::Expired,
                _ => Stage::Open(req.expires_ms - now),
            },
        }
    }
}

fn consent_request(v: &Value) -> Result<ConsentRequest, String> {
    let id = v
        .get("id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && s.len() <= 128 && !s.chars().any(char::is_control))
        .ok_or("consent-request.json has no usable id")?;
    let expires_ms = num(v, "expires_ms").ok_or("consent-request.json has no expires_ms")?;
    Ok(ConsentRequest {
        id: id.to_owned(),
        created_ms: num(v, "created_ms").unwrap_or(0),
        expires_ms,
        session: text(v, "session", 40).unwrap_or_default(),
        kind: text(v, "kind", 40).unwrap_or_default(),
        game: text(v, "game", 80).unwrap_or_else(|| "the game".into()),
        reason: text(v, "reason", WORDS_CHARS).unwrap_or_default(),
        launch_conditions: text(v, "launch_conditions", WORDS_CHARS).unwrap_or_default(),
        basis: text(v, "basis", WORDS_CHARS).unwrap_or_default(),
    })
}

fn consent_answer(v: &Value) -> Result<ConsentAnswer, String> {
    let request_id = v
        .get("request_id")
        .and_then(Value::as_str)
        .ok_or("consent-answer.json has no request_id")?;
    let answer = v
        .get("answer")
        .and_then(Value::as_str)
        .filter(|a| matches!(*a, "yes" | "no"))
        .ok_or("consent-answer.json: answer is not yes or no")?;
    Ok(ConsentAnswer {
        request_id: request_id.to_owned(),
        answer: answer.to_owned(),
        by: text(v, "by", 80).unwrap_or_default(),
        at_ms: num(v, "at_ms").unwrap_or(0),
    })
}

/// Reads the consent files of run folder `dir`.
#[must_use]
pub fn read_consent(dir: &Path) -> Consent {
    let request = match read_json(&dir.join("consent-request.json"), SMALL_MAX) {
        Part::Missing => return Consent::None,
        Part::Bad(e) => return Consent::Bad(format!("consent-request.json: {e}")),
        Part::Ok(v) => match consent_request(&v) {
            Ok(r) => r,
            Err(e) => return Consent::Bad(e),
        },
    };
    let answer = match read_json(&dir.join("consent-answer.json"), SMALL_MAX) {
        Part::Missing => None,
        Part::Bad(e) => return Consent::Bad(format!("consent-answer.json: {e}")),
        Part::Ok(v) => match consent_answer(&v) {
            Ok(a) => Some(a),
            Err(e) => return Consent::Bad(e),
        },
    };
    Consent::Request(Box::new(request), answer)
}

/// Writes `bytes` to `path` through a temporary file in the same folder, renamed into place.
fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let dir = path.parent().ok_or("no folder")?;
    let name = path.file_name().and_then(|n| n.to_str()).ok_or("no name")?;
    let tmp = dir.join(format!(".{name}.{}.{}.tmp", std::process::id(), now_ms()));
    let result = (|| {
        let mut file = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, path)
    })();
    result.map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("{}: {e}", path.display())
    })
}

/// Answers the open consent request of run folder `dir`: the owner's click.
///
/// The request is read again first. Nothing is written when the request is not the one
/// the owner saw (`request_id`), has lapsed, is answered already, or a file cannot be read.
///
/// # Errors
/// Why nothing was written.
pub fn answer_consent(
    dir: &Path,
    request_id: &str,
    yes: bool,
    now: u64,
) -> Result<ConsentAnswer, String> {
    match read_consent(dir) {
        Consent::None => Err("There is no consent request any more.".into()),
        Consent::Bad(e) => Err(e),
        Consent::Request(req, answer) => {
            if req.id != request_id {
                return Err("The request changed. Look at the new one first.".into());
            }
            if answer.as_ref().is_some_and(|a| a.request_id == req.id) {
                return Err("This request is already answered.".into());
            }
            if now >= req.expires_ms {
                return Err("This request has expired. It was not answered.".into());
            }
            let made = ConsentAnswer {
                request_id: req.id.clone(),
                answer: if yes { "yes" } else { "no" }.into(),
                by: OWNER.into(),
                at_ms: now,
            };
            let json = serde_json::json!({
                "schema": "sledgehammer.autopilot-consent-answer/1",
                "request_id": made.request_id,
                "answer": made.answer,
                "by": made.by,
                "at_ms": made.at_ms,
            });
            let mut bytes = serde_json::to_vec_pretty(&json).map_err(|e| e.to_string())?;
            bytes.push(b'\n');
            write_atomic(&dir.join("consent-answer.json"), &bytes)?;
            Ok(made)
        }
    }
}

/// Which flag.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flag {
    /// `pause`.
    Pause,
    /// `stop`.
    Stop,
}

impl Flag {
    const fn file(self) -> &'static str {
        match self {
            Self::Pause => "pause",
            Self::Stop => "stop",
        }
    }
}

/// Sets a flag the way the Autopilot's CLI does: `"<now_ms> <note>\n"`, atomically.
///
/// # Errors
/// The file cannot be written.
pub fn set_flag(dir: &Path, flag: Flag) -> Result<(), String> {
    let line = format!("{} by {OWNER} from Desktop\n", now_ms());
    write_atomic(&dir.join(flag.file()), line.as_bytes())
}

/// Clears a flag (Resume). A flag that is not set is fine.
///
/// # Errors
/// The file exists and cannot be removed.
pub fn clear_flag(dir: &Path, flag: Flag) -> Result<(), String> {
    match fs::remove_file(dir.join(flag.file())) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.to_string()),
    }
}

/// Whether a flag is set.
#[must_use]
pub fn flag_set(dir: &Path, flag: Flag) -> bool {
    fs::symlink_metadata(dir.join(flag.file())).is_ok()
}

/// `live/session-<n>.json`, in brief.
#[derive(Clone, Debug, PartialEq)]
pub struct SessionView {
    /// The session number.
    pub n: u64,
    /// `launch` or `attach`, or what the file says.
    pub kind: String,
    /// The consent basis.
    pub consent_basis: String,
    /// Who answered.
    pub consent_by: String,
    /// The launcher.
    pub launcher: String,
    /// Where the self-test wrote, relative to the run folder.
    pub selftest_out: Option<String>,
    /// Started, epoch ms.
    pub started_ms: Option<u64>,
    /// The link came up, epoch ms.
    pub link_up_ms: Option<u64>,
    /// Ended, epoch ms.
    pub ended_ms: Option<u64>,
    /// Why it ended.
    pub end_reason: Option<String>,
    /// The game crashed.
    pub crashed: bool,
}

fn session_view(v: &Value, n: u64) -> SessionView {
    let consent = v.get("consent");
    let from = |key: &str| consent.and_then(|c| text(c, key, 160));
    let (basis, by) = match consent {
        Some(Value::Object(_)) => (
            from("basis").or_else(|| from("kind")).unwrap_or_default(),
            from("by")
                .or_else(|| from("answered_by"))
                .unwrap_or_default(),
        ),
        Some(other) => (words(other, 160), String::new()),
        None => (String::new(), String::new()),
    };
    SessionView {
        n,
        kind: text(v, "kind", 40).unwrap_or_default(),
        consent_basis: basis,
        consent_by: by,
        launcher: text(v, "launcher", 160).unwrap_or_default(),
        selftest_out: v
            .get("selftest_out")
            .and_then(Value::as_str)
            .map(str::to_owned),
        started_ms: num(v, "started_ms"),
        link_up_ms: num(v, "link_up_ms"),
        ended_ms: num(v, "ended_ms"),
        end_reason: text(v, "end_reason", WORDS_CHARS),
        crashed: v.get("crashed").and_then(Value::as_bool).unwrap_or(false),
    }
}

fn read_session(dir: &Path) -> Part<SessionView> {
    let live = dir.join("live");
    let Ok(entries) = fs::read_dir(&live) else {
        return Part::Missing;
    };
    let newest = entries
        .flatten()
        .take(2000)
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            let n: u64 = name
                .strip_prefix("session-")?
                .strip_suffix(".json")?
                .parse()
                .ok()?;
            Some(n)
        })
        .max();
    let Some(n) = newest else {
        return Part::Missing;
    };
    match read_json(&live.join(format!("session-{n}.json")), SMALL_MAX) {
        Part::Missing => Part::Missing,
        Part::Bad(e) => Part::Bad(format!("live/session-{n}.json: {e}")),
        Part::Ok(v) => Part::Ok(session_view(&v, n)),
    }
}

/// The newest recipe result, in brief.
#[derive(Clone, Debug, PartialEq)]
pub struct RecipeBrief {
    /// The goal (or the file name).
    pub goal: String,
    /// How it ended, or `unknown`.
    pub status: String,
    /// Steps run, when the file says.
    pub steps: Option<u64>,
}

fn read_recipe(dir: &Path) -> Part<RecipeBrief> {
    let folder = dir.join("recipes");
    let Ok(entries) = fs::read_dir(&folder) else {
        return Part::Missing;
    };
    let newest = entries
        .flatten()
        .take(2000)
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            name.ends_with(".json").then_some(())?;
            let modified = e.metadata().ok()?.modified().ok()?;
            Some((modified, name))
        })
        .max();
    let Some((_, name)) = newest else {
        return Part::Missing;
    };
    match read_json(&folder.join(&name), SMALL_MAX) {
        Part::Missing => Part::Missing,
        Part::Bad(e) => Part::Bad(format!("recipes/{}: {e}", clean(&name, 80))),
        Part::Ok(v) => Part::Ok(RecipeBrief {
            goal: text(&v, "goal", 80).unwrap_or_else(|| clean(name.trim_end_matches(".json"), 80)),
            status: text(&v, "status", 40)
                .or_else(|| text(&v, "outcome", 40))
                .unwrap_or_else(|| "unknown".into()),
            steps: v
                .get("steps")
                .and_then(Value::as_array)
                .map(|a| a.len() as u64)
                .or_else(|| num(&v, "step_count")),
        }),
    }
}

/// A decoded picture, shrunk to fit the screen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Picture {
    /// Width in pixels.
    pub width: usize,
    /// Height in pixels.
    pub height: usize,
    /// RGBA, row by row.
    pub rgba: Vec<u8>,
}

/// Where the newest picture is, or why it is refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PictureSource {
    /// The session has no picture folder, or no picture yet.
    None,
    /// The folder the session names leaves the run folder.
    Refused(String),
    /// The newest picture.
    File(PathBuf),
}

/// A picture folder from the session file: relative, inside the run folder, no links.
fn picture_base(run: &Path, rel: &str) -> Result<PathBuf, String> {
    let rel = Path::new(rel);
    if rel.as_os_str().is_empty()
        || rel
            .components()
            .any(|c| !matches!(c, Component::Normal(_) | Component::CurDir))
    {
        return Err("The picture folder is not inside the run folder. Refused.".into());
    }
    let root = fs::canonicalize(run).map_err(|e| e.to_string())?;
    let Ok(base) = fs::canonicalize(run.join(rel)) else {
        return Ok(root.join("\0missing"));
    };
    if !base.starts_with(&root) {
        return Err("The picture folder is not inside the run folder. Refused.".into());
    }
    Ok(base)
}

fn frame_count(name: &str) -> Option<u64> {
    let stem = name
        .strip_suffix(".jpg")
        .or_else(|| name.strip_suffix(".jpeg"))?;
    let parts: Vec<&str> = stem.split('-').collect();
    parts
        .iter()
        .skip(1)
        .find(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|p| p.parse().ok())
}

/// The newest picture under `<run>/<selftest_out>`: the highest count among
/// `**/frames/*.jpg`, at most three folders down. A link is never followed.
#[must_use]
pub fn newest_picture(run: &Path, selftest_out: Option<&str>) -> PictureSource {
    let Some(rel) = selftest_out else {
        return PictureSource::None;
    };
    let base = match picture_base(run, rel) {
        Ok(b) => b,
        Err(e) => return PictureSource::Refused(e),
    };
    let mut best: Option<(u64, String, PathBuf)> = None;
    let mut stack = vec![(base, 0_u8)];
    while let Some((folder, depth)) = stack.pop() {
        let Ok(entries) = fs::read_dir(&folder) else {
            continue;
        };
        let in_frames = folder.file_name().is_some_and(|n| n == "frames");
        for entry in entries.flatten().take(5000) {
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            let name = entry.file_name().to_string_lossy().into_owned();
            if kind.is_dir() && depth < 3 {
                stack.push((entry.path(), depth + 1));
            } else if kind.is_file() && in_frames {
                if let Some(count) = frame_count(&name) {
                    let better = best
                        .as_ref()
                        .is_none_or(|(c, n, _)| (count, &name) > (*c, n));
                    if better {
                        best = Some((count, name, entry.path()));
                    }
                }
            }
        }
    }
    best.map_or(PictureSource::None, |(_, _, p)| PictureSource::File(p))
}

/// Decodes a JPEG of at most [`PICTURE_MAX`] bytes, shrunk to at most [`PICTURE_WIDTH`] wide.
///
/// # Errors
/// Too large, not a plain file, not a JPEG this decoder reads.
pub fn decode_picture(path: &Path) -> Result<Picture, String> {
    let bytes = match read_small(path, PICTURE_MAX) {
        Ok(Some(b)) => b,
        Ok(None) => return Err("The picture is gone.".into()),
        Err(e) => return Err(format!("The picture cannot be read: {e}")),
    };
    let mut decoder = jpeg_decoder::Decoder::new(std::io::Cursor::new(bytes));
    decoder
        .read_info()
        .map_err(|e| format!("The picture is not a JPEG: {e}"))?;
    let info = decoder.info().ok_or("The picture has no header.")?;
    let (w, h) = (usize::from(info.width), usize::from(info.height));
    if w == 0 || h == 0 || w * h > PICTURE_PIXELS {
        return Err("The picture is too large to show.".into());
    }
    let pixels = decoder
        .decode()
        .map_err(|e| format!("The picture cannot be decoded: {e}"))?;
    let channels = match info.pixel_format {
        jpeg_decoder::PixelFormat::L8 => 1,
        jpeg_decoder::PixelFormat::RGB24 => 3,
        _ => return Err("The picture uses a colour format Desktop does not show.".into()),
    };
    if pixels.len() < w * h * channels {
        return Err("The picture is cut short.".into());
    }
    let step = w.div_ceil(PICTURE_WIDTH).max(1);
    let (ow, oh) = (w / step, h / step);
    if ow == 0 || oh == 0 {
        return Err("The picture is too small to show.".into());
    }
    let mut rgba = Vec::with_capacity(ow * oh * 4);
    for y in 0..oh {
        for x in 0..ow {
            let mut sum = [0_u32; 3];
            for dy in 0..step {
                for dx in 0..step {
                    let at = ((y * step + dy) * w + x * step + dx) * channels;
                    for (c, s) in sum.iter_mut().enumerate() {
                        *s += u32::from(pixels[at + if channels == 3 { c } else { 0 }]);
                    }
                }
            }
            let n = (step * step) as u32;
            rgba.extend(sum.map(|s| u8::try_from(s / n).unwrap_or(255)));
            rgba.push(255);
        }
    }
    Ok(Picture {
        width: ow,
        height: oh,
        rgba,
    })
}

/// A picture, as the panel knows it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum PictureState {
    /// None yet.
    #[default]
    None,
    /// Not shown, and why.
    Refused(String),
    /// Shown, under this key (path, size and time): the screen keeps its texture while the
    /// key stays.
    Shown(String),
}

/// Everything the panel shows about one run.
#[derive(Clone, Debug, PartialEq)]
pub struct RunSnapshot {
    /// The project has a runs folder.
    pub has_runs: bool,
    /// Run IDs, newest first.
    pub runs: Vec<String>,
    /// The run shown.
    pub run_id: Option<String>,
    /// `state.json`.
    pub state: Part<StateView>,
    /// `pause` is set.
    pub paused: bool,
    /// `stop` is set.
    pub stopped: bool,
    /// The cap from `mission.toml`.
    pub cap: Part<Cap>,
    /// The journal.
    pub journal: Part<JournalView>,
    /// Goal counts at the run's start.
    pub goals_start: Part<GoalCounts>,
    /// The report.
    pub report: Part<ReportView>,
    /// Consent.
    pub consent: Consent,
    /// The newest live session.
    pub session: Part<SessionView>,
    /// The newest picture.
    pub picture: PictureState,
    /// The newest recipe result.
    pub recipe: Part<RecipeBrief>,
}

impl RunSnapshot {
    fn empty(has_runs: bool, runs: Vec<String>, run_id: Option<String>) -> Self {
        Self {
            has_runs,
            runs,
            run_id,
            state: Part::Missing,
            paused: false,
            stopped: false,
            cap: Part::Missing,
            journal: Part::Missing,
            goals_start: Part::Missing,
            report: Part::Missing,
            consent: Consent::None,
            session: Part::Missing,
            picture: PictureState::None,
            recipe: Part::Missing,
        }
    }
}

/// One poll's result: the snapshot, and a new picture when the newest one changed.
#[derive(Clone, Debug, PartialEq)]
pub struct Reading {
    /// The snapshot.
    pub snapshot: RunSnapshot,
    /// The key and pixels of a picture the screen does not have yet.
    pub picture: Option<(String, Result<Picture, String>)>,
}

type Stamp = (u64, Option<SystemTime>);

#[derive(Clone)]
enum Cached {
    Cap(Part<Cap>),
    Goals(Part<GoalCounts>),
    Report(Part<ReportView>),
}

/// The poller's memory: the journal position and the large files it has parsed.
#[derive(Default)]
pub struct Reader {
    project: PathBuf,
    run: String,
    tail: Option<Tail>,
    cache: HashMap<&'static str, (Stamp, Cached)>,
    picture_key: Option<String>,
}

fn stamp(path: &Path) -> Option<Stamp> {
    let m = fs::symlink_metadata(path).ok()?;
    Some((m.len(), m.modified().ok()))
}

impl Reader {
    fn cached(
        &mut self,
        dir: &Path,
        name: &'static str,
        make: impl FnOnce(&Path) -> Cached,
    ) -> Option<Cached> {
        let path = dir.join(name);
        let Some(now) = stamp(&path) else {
            self.cache.remove(name);
            return None;
        };
        if let Some((old, value)) = self.cache.get(name) {
            if *old == now {
                return Some(value.clone());
            }
        }
        let value = make(&path);
        self.cache.insert(name, (now, value.clone()));
        Some(value)
    }

    /// Reads the project's run folder. `want` is the run to show (the newest when it is `None`
    /// or gone). `full` is false for the Overview line, which needs only the consent files.
    pub fn read(&mut self, project: &Path, want: Option<&str>, full: bool) -> Reading {
        let has_runs = has_runs(project);
        if !has_runs {
            return Reading {
                snapshot: RunSnapshot::empty(false, Vec::new(), None),
                picture: None,
            };
        }
        let runs = list_runs(project);
        let run = want
            .filter(|w| runs.iter().any(|r| r == w))
            .map(str::to_owned)
            .or_else(|| latest(project).filter(|l| runs.contains(l)))
            .or_else(|| runs.first().cloned());
        let Some(run) = run else {
            return Reading {
                snapshot: RunSnapshot::empty(true, runs, None),
                picture: None,
            };
        };
        let dir = runs_root(project).join(&run);
        let mut snap = RunSnapshot::empty(true, runs, Some(run.clone()));
        snap.consent = read_consent(&dir);
        if !full {
            return Reading {
                snapshot: snap,
                picture: None,
            };
        }
        if self.project != project || self.run != run {
            *self = Self {
                project: project.to_path_buf(),
                run: run.clone(),
                ..Self::default()
            };
        }
        snap.state = match read_json(&dir.join("state.json"), SMALL_MAX) {
            Part::Missing => Part::Missing,
            Part::Bad(e) => Part::Bad(format!("state.json: {e}")),
            Part::Ok(v) => state_view(&v),
        };
        snap.paused = flag_set(&dir, Flag::Pause);
        snap.stopped = flag_set(&dir, Flag::Stop);
        snap.cap = match self.cached(&dir, "mission.toml", |p| {
            Cached::Cap(match read_small(p, SMALL_MAX) {
                Ok(Some(b)) => cap_of(&b),
                Ok(None) => Part::Missing,
                Err(e) => Part::Bad(format!("mission.toml: {e}")),
            })
        }) {
            Some(Cached::Cap(c)) => c,
            _ => Part::Missing,
        };
        snap.goals_start = match self.cached(&dir, "goals-at-start.json", |p| {
            Cached::Goals(match read_json(p, GOALS_START_MAX) {
                Part::Missing => Part::Missing,
                Part::Bad(e) => Part::Bad(format!("goals-at-start.json: {e}")),
                Part::Ok(v) => goals_start(&v),
            })
        }) {
            Some(Cached::Goals(g)) => g,
            _ => Part::Missing,
        };
        snap.report = match self.cached(&dir, "report.json", |p| {
            Cached::Report(match read_json(p, REPORT_MAX) {
                Part::Missing => Part::Missing,
                Part::Bad(e) => Part::Bad(format!("report.json: {e}")),
                Part::Ok(v) => report_view(&v),
            })
        }) {
            Some(Cached::Report(r)) => r,
            _ => Part::Missing,
        };
        let tail = self
            .tail
            .get_or_insert_with(|| Tail::new(dir.join("journal.jsonl")));
        snap.journal = match tail.read() {
            Ok(()) => Part::Ok(tail.view()),
            Err(e) => Part::Bad(format!("journal.jsonl: {e}")),
        };
        snap.session = read_session(&dir);
        snap.recipe = read_recipe(&dir);
        let mut picture = None;
        if let Part::Ok(session) = &snap.session {
            match newest_picture(&dir, session.selftest_out.as_deref()) {
                PictureSource::None => {}
                PictureSource::Refused(why) => snap.picture = PictureState::Refused(why),
                PictureSource::File(path) => {
                    let key = stamp(&path).map_or_else(
                        || path.display().to_string(),
                        |(len, at)| format!("{}|{len}|{at:?}", path.display()),
                    );
                    if self.picture_key.as_deref() != Some(&key) {
                        picture = Some((key.clone(), decode_picture(&path)));
                        self.picture_key = Some(key.clone());
                    }
                    snap.picture = PictureState::Shown(key);
                }
            }
        }
        Reading {
            snapshot: snap,
            picture,
        }
    }
}

/// Counts of goals by state, in the order of the lifecycle.
pub const GOAL_STATES: [(&str, &str); 5] = [
    ("pending", "Pending"),
    ("lead", "Lead"),
    ("observed_live", "Observed live"),
    ("approved", "Approved"),
    ("held", "Held"),
];

/// Local files only: `HH:MM:SS` UTC of `ms`, with the date. (Desktop has no safe local-time
/// source, so the panel says UTC.)
#[must_use]
pub fn utc_text(ms: u64) -> String {
    let secs = ms / 1000;
    let days = i64::try_from(secs / 86_400).unwrap_or(0);
    let rem = secs % 86_400;
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02} UTC",
        rem / 3600,
        (rem / 60) % 60,
        rem % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_are_utc_text() {
        assert_eq!(utc_text(0), "1970-01-01 00:00:00 UTC");
        // 2026-12-19 06:15:30 UTC.
        assert_eq!(utc_text(1_797_660_930_000), "2026-12-19 06:15:30 UTC");
    }

    #[test]
    fn run_ids_follow_the_autopilots_rule() {
        assert!(id_ok("20261219T061530Z-01"));
        for bad in ["", "latest", ".x", "a/b", "a b", "..", &"x".repeat(65)] {
            assert!(!id_ok(bad), "{bad:?}");
        }
    }

    #[test]
    fn the_journal_is_read_in_pieces_and_starts_over_when_it_shrinks() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("journal.jsonl");
        let line = |seq: u64, cost: f64| {
            format!(
                "{{\"seq\":{seq},\"stage\":\"S1\",\"step\":\"s{seq}\",\"status\":\"done\",\"cost_usd\":{cost},\"extra\":1}}\n"
            )
        };
        let mut tail = Tail::new(path.clone());
        tail.read().unwrap();
        assert_eq!(tail.view().lines, 0);
        // A torn last line waits for its end.
        let mut text = line(1, 0.5) + &line(2, 0.25);
        text.push_str("{\"seq\":3,\"stage\":\"S1\"");
        fs::write(&path, &text).unwrap();
        tail.read().unwrap();
        let v = tail.view();
        assert_eq!((v.lines, v.bad_lines), (2, 0));
        assert!((v.spend_usd - 0.75).abs() < 1e-9);
        let mut more = fs::OpenOptions::new().append(true).open(&path).unwrap();
        more.write_all(b",\"step\":\"s3\",\"status\":\"started\"}\nnot json\n")
            .unwrap();
        tail.read().unwrap();
        let v = tail.view();
        assert_eq!((v.lines, v.bad_lines), (3, 1));
        assert_eq!(v.rows.last().unwrap().step, "s3");
        // Only the newest dozen are kept.
        let big: String = (4..=40).map(|n| line(n, 0.)).collect();
        more.write_all(big.as_bytes()).unwrap();
        tail.read().unwrap();
        let v = tail.view();
        assert_eq!(v.rows.len(), JOURNAL_ROWS);
        assert_eq!(v.rows[0].seq, 29);
        // A shorter file: start over.
        fs::write(&path, line(1, 2.)).unwrap();
        tail.read().unwrap();
        let v = tail.view();
        assert_eq!((v.lines, v.rows.len()), (1, 1));
        assert!((v.spend_usd - 2.).abs() < 1e-9);
    }

    #[test]
    fn notes_are_cut_and_controls_removed() {
        let long = Value::String(format!("a\u{1b}[31m{}", "b".repeat(300)));
        let cut = words(&long, NOTE_CHARS);
        assert_eq!(cut.chars().count(), NOTE_CHARS + 1);
        assert!(!cut.contains('\u{1b}'));
    }

    #[test]
    fn the_cap_reads_integers_floats_and_zero() {
        let cap = |t: &str| cap_of(t.as_bytes());
        assert_eq!(cap("[settings]\nmodel_usd = 20"), Part::Ok(Cap::Usd(20.)));
        assert_eq!(cap("[settings]\nmodel_usd = 1.5"), Part::Ok(Cap::Usd(1.5)));
        assert_eq!(cap("[settings]\nmodel_usd = 0"), Part::Ok(Cap::NoCap));
        assert_eq!(cap("[settings]\ninput_pause = true"), Part::Ok(Cap::NoCap));
        assert_eq!(cap("name = 1"), Part::Ok(Cap::NoCap));
        assert!(cap("[settings]\nmodel_usd = -1").bad().is_some());
        assert!(cap("[settings\n").bad().is_some());
    }

    #[test]
    fn only_a_picture_folder_inside_the_run_is_searched() {
        let dir = tempfile::tempdir().unwrap();
        let run = dir.path().join("run");
        fs::create_dir_all(run.join("out/x/frames")).unwrap();
        fs::write(run.join("out/x/frames/ab-000002-b.jpg"), b"x").unwrap();
        fs::write(run.join("out/x/frames/ab-000010-a.jpg"), b"x").unwrap();
        fs::write(run.join("out/x/frames/ab-000003-c.png"), b"x").unwrap();
        let found = newest_picture(&run, Some("out"));
        assert_eq!(
            found,
            PictureSource::File(
                fs::canonicalize(&run)
                    .unwrap()
                    .join("out/x/frames/ab-000010-a.jpg")
            )
        );
        assert_eq!(newest_picture(&run, Some("nope")), PictureSource::None);
        assert_eq!(newest_picture(&run, None), PictureSource::None);
        for bad in ["../elsewhere", "/etc", "out/../../x", ""] {
            assert!(
                matches!(newest_picture(&run, Some(bad)), PictureSource::Refused(_)),
                "{bad:?}"
            );
        }
        // Too deep: a frames folder four levels down is not found.
        fs::create_dir_all(run.join("deep/a/b/c/frames")).unwrap();
        fs::write(run.join("deep/a/b/c/frames/ab-000001-a.jpg"), b"x").unwrap();
        assert_eq!(newest_picture(&run, Some("deep")), PictureSource::None);
    }

    #[cfg(unix)]
    #[test]
    fn a_link_out_of_the_run_folder_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let run = dir.path().join("run");
        let outside = dir.path().join("outside/frames");
        fs::create_dir_all(&run).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("ab-000001-a.jpg"), b"x").unwrap();
        std::os::unix::fs::symlink(dir.path().join("outside"), run.join("out")).unwrap();
        assert!(matches!(
            newest_picture(&run, Some("out")),
            PictureSource::Refused(_)
        ));
        // A link inside the searched folder is not followed either.
        fs::create_dir_all(run.join("real")).unwrap();
        std::os::unix::fs::symlink(dir.path().join("outside"), run.join("real/link")).unwrap();
        assert_eq!(newest_picture(&run, Some("real")), PictureSource::None);
    }
}
