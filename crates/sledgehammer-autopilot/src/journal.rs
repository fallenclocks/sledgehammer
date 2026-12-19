//! The run journal, `journal.jsonl`: one JSON object per line, appended and never
//! rewritten. The harness journals each stage, and the MCP server journals each tool
//! call before it runs (`started`) and after (`done`, `failed` or `refused`).
//!
//! ```json
//! { "seq": 1042, "stage": "S4", "step": "tool_call", "tool": "propose_candidate", "goal": "player.money", "inputs": "sha256:...", "status": "started" }
//! { "seq": 1043, "stage": "S4", "step": "tool_call", "tool": "propose_candidate", "goal": "player.money", "inputs": "sha256:...", "outputs": "sha256:...", "status": "done", "ms": 41 }
//! ```
//!
//! `inputs` and `outputs` are `sha256:` digests of canonical JSON ([`hash_value`]): keys
//! sorted, no spaces. A terminal line repeats its step's `inputs`, so it pairs with its
//! `started` line even when lines of two processes interleave. Optional fields:
//! `goal`, `tool`, `cost_usd` (model spend in US dollars), `note`, `ms` (how long the
//! step took).
//!
//! Two processes append to the same file, so [`Journal::append`] takes an exclusive
//! lock (on `journal.jsonl.lock`, so readers never meet a locked file), assigns `seq`
//! from the last line under the lock, writes one line and syncs it. A crash can leave
//! one torn last line. Readers tolerate it and report it; the next append drops it and
//! records that in a `journal_repair` line.
//!
//! A resume reads the journal back ([`Summary`]): which steps started and never ended,
//! the total spend, misses in a row and game crashes, for the stop rules
//! ([`crate::stop`]). A step that was interrupted is run again, so a step must give
//! the same result when it runs twice; the offline goal tools do.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sledgehammer_discover::naming::file_sha256;

/// The stage of the harness's own bookkeeping lines (start, resume, repair, finish).
pub const RUN_STAGE: &str = "run";
/// The step of a tool call journaled by the MCP server.
pub const TOOL_CALL_STEP: &str = "tool_call";
/// The step of a game crash record. Two of them stop the run.
pub const CRASH_STEP: &str = "game_crash";
/// The step of a hazard record. One stops the run.
pub const HAZARD_STEP: &str = "hazard";
/// The step of a resume record.
pub const RESUME_STEP: &str = "resume";
/// The step of the line that records a dropped torn line.
pub const REPAIR_STEP: &str = "journal_repair";
/// Longest line written or read, in bytes.
pub const MAX_LINE_BYTES: usize = 16 * 1024;
/// Notes longer than this many characters are cut.
pub const MAX_NOTE_CHARS: usize = 600;
/// Largest journal read in one go.
const MAX_JOURNAL_BYTES: u64 = 512 * 1024 * 1024;

/// How a step ended, or that it started.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// The step is about to run.
    Started,
    /// It ran and succeeded.
    Done,
    /// It ran and failed (a miss).
    Failed,
    /// It did not run: the fence, a flag or a stop rule refused it.
    Refused,
}

impl Status {
    /// Whether this ends a step.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        !matches!(self, Self::Started)
    }

    /// The word used in the journal.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Started => "started",
            Self::Done => "done",
            Self::Failed => "failed",
            Self::Refused => "refused",
        }
    }
}

/// One journal line.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    /// Position in the journal, from 1, without gaps.
    pub seq: u64,
    /// Playbook stage (`S0` to `S11`), or [`RUN_STAGE`].
    pub stage: String,
    /// What ran: a stage step such as `recon`, or [`TOOL_CALL_STEP`].
    pub step: String,
    /// The goal the step worked on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub goal: Option<String>,
    /// The tool that ran it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    /// Digest of the step's inputs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inputs: Option<String>,
    /// Digest of the step's result.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outputs: Option<String>,
    /// Started, or how it ended.
    pub status: Status,
    /// Model spend for this step, US dollars.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost_usd: Option<f64>,
    /// A short note: why it failed or was refused, or what it found.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// How long the step took, milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ms: Option<u64>,
}

impl Entry {
    /// The key that pairs a terminal line with its `started` line.
    #[must_use]
    pub fn key(&self) -> StepKey {
        StepKey {
            stage: self.stage.clone(),
            step: self.step.clone(),
            tool: self.tool.clone(),
            goal: self.goal.clone(),
            inputs: self.inputs.clone(),
        }
    }
}

/// What identifies a step: a terminal line ends the latest `started` line with the
/// same key.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct StepKey {
    /// Stage.
    pub stage: String,
    /// Step.
    pub step: String,
    /// Tool.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    /// Goal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub goal: Option<String>,
    /// Inputs digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inputs: Option<String>,
}

/// A line to append; the journal assigns `seq`.
#[derive(Debug, Clone, PartialEq)]
pub struct NewEntry {
    /// Stage.
    pub stage: String,
    /// Step.
    pub step: String,
    /// Goal.
    pub goal: Option<String>,
    /// Tool.
    pub tool: Option<String>,
    /// Inputs digest.
    pub inputs: Option<String>,
    /// Outputs digest.
    pub outputs: Option<String>,
    /// Status.
    pub status: Status,
    /// Model spend, US dollars.
    pub cost_usd: Option<f64>,
    /// Note (cut to [`MAX_NOTE_CHARS`]).
    pub note: Option<String>,
    /// Duration, milliseconds.
    pub ms: Option<u64>,
}

impl NewEntry {
    /// A line for `stage` and `step` with `status` and nothing else.
    #[must_use]
    pub fn new(stage: &str, step: &str, status: Status) -> Self {
        Self {
            stage: stage.to_owned(),
            step: step.to_owned(),
            goal: None,
            tool: None,
            inputs: None,
            outputs: None,
            status,
            cost_usd: None,
            note: None,
            ms: None,
        }
    }

    /// The terminal line for `started` (same stage, step, tool, goal and inputs).
    #[must_use]
    pub fn ending(started: &Entry, status: Status) -> Self {
        Self {
            stage: started.stage.clone(),
            step: started.step.clone(),
            goal: started.goal.clone(),
            tool: started.tool.clone(),
            inputs: started.inputs.clone(),
            outputs: None,
            status,
            cost_usd: None,
            note: None,
            ms: None,
        }
    }

    /// Sets the goal.
    #[must_use]
    pub fn goal(mut self, goal: Option<&str>) -> Self {
        self.goal = goal.map(str::to_owned);
        self
    }

    /// Sets the tool.
    #[must_use]
    pub fn tool(mut self, tool: &str) -> Self {
        self.tool = Some(tool.to_owned());
        self
    }

    /// Sets the inputs digest.
    #[must_use]
    pub fn inputs(mut self, digest: String) -> Self {
        self.inputs = Some(digest);
        self
    }

    /// Sets the outputs digest.
    #[must_use]
    pub fn outputs(mut self, digest: String) -> Self {
        self.outputs = Some(digest);
        self
    }

    /// Sets the note.
    #[must_use]
    pub fn note(mut self, note: impl Into<String>) -> Self {
        self.note = Some(note.into());
        self
    }

    /// Sets the spend.
    #[must_use]
    pub const fn cost_usd(mut self, usd: f64) -> Self {
        self.cost_usd = Some(usd);
        self
    }

    /// Sets the duration.
    #[must_use]
    pub const fn ms(mut self, ms: u64) -> Self {
        self.ms = Some(ms);
        self
    }

    fn into_entry(self, seq: u64) -> Result<Entry, String> {
        let word = |what: &str, v: &str, max: usize| -> Result<(), String> {
            if v.is_empty()
                || v.len() > max
                || !v
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'))
            {
                return Err(format!(
                    "journal {what} {v:?} must be 1 to {max} of A-Z a-z 0-9 _ - . :"
                ));
            }
            Ok(())
        };
        word("stage", &self.stage, 16)?;
        word("step", &self.step, 64)?;
        if let Some(tool) = &self.tool {
            word("tool", tool, 64)?;
        }
        if let Some(goal) = &self.goal {
            if goal.is_empty() || goal.len() > 200 || goal.chars().any(char::is_control) {
                return Err(format!("journal goal {goal:?} is not a goal ID"));
            }
        }
        for digest in self.inputs.iter().chain(self.outputs.iter()) {
            check_digest(digest)?;
        }
        if let Some(c) = self.cost_usd {
            if !c.is_finite() || !(0.0..=1.0e6).contains(&c) {
                return Err(format!("journal cost_usd {c} is not a spend"));
            }
        }
        let note = self.note.map(|n| {
            if n.chars().count() > MAX_NOTE_CHARS {
                let mut cut: String = n.chars().take(MAX_NOTE_CHARS - 1).collect();
                cut.push('…');
                cut
            } else {
                n
            }
        });
        Ok(Entry {
            seq,
            stage: self.stage,
            step: self.step,
            goal: self.goal,
            tool: self.tool,
            inputs: self.inputs,
            outputs: self.outputs,
            status: self.status,
            cost_usd: self.cost_usd,
            note,
            ms: self.ms,
        })
    }
}

fn check_digest(d: &str) -> Result<(), String> {
    let ok = d.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    });
    if ok {
        Ok(())
    } else {
        Err(format!("journal digest {d:?} is not sha256:<64 hex>"))
    }
}

/// Canonical JSON: object keys sorted, no whitespace.
#[must_use]
pub fn canonical_json(value: &Value) -> String {
    let mut out = String::new();
    write_canonical(value, &mut out);
    out
}

fn write_canonical(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&n.to_string()),
        Value::String(s) => out.push_str(&Value::String(s.clone()).to_string()),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push('{');
            for (i, key) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&Value::String(key.clone()).to_string());
                out.push(':');
                write_canonical(&map[key], out);
            }
            out.push('}');
        }
    }
}

/// `sha256:` digest of a value's canonical JSON.
#[must_use]
pub fn hash_value(value: &Value) -> String {
    format!("sha256:{}", file_sha256(canonical_json(value).as_bytes()))
}

/// A test seam: the journal behaves as if its process died while writing line `seq`.
/// Lines before it are written; line `seq` is written half (`torn`) or not at all;
/// that append and every later one fail without touching the file.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CrashAt {
    /// The line that is never completed.
    pub seq: u64,
    /// Whether half of it reaches the file.
    pub torn: bool,
}

/// The error an append returns after a [`CrashAt`] fired.
pub const CRASHED: &str = "journal: the process is gone (simulated crash)";

/// Appends lines to one run's journal.
#[derive(Debug)]
pub struct Journal {
    path: PathBuf,
    crash: Option<CrashAt>,
    crashed: AtomicBool,
}

impl Journal {
    /// A journal at `path` (created on the first append).
    #[must_use]
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            crash: None,
            crashed: AtomicBool::new(false),
        }
    }

    /// The journal file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    #[doc(hidden)]
    pub fn set_crash_at(&mut self, at: Option<CrashAt>) {
        self.crash = at;
    }

    /// Appends one line under the journal lock and syncs it. Drops a torn last line
    /// first and records that in a [`REPAIR_STEP`] line.
    ///
    /// # Errors
    /// An invalid entry, an invalid last line (the journal is corrupt), or an I/O error.
    pub fn append(&self, entry: NewEntry) -> Result<Entry, String> {
        if self.crashed.load(Ordering::SeqCst) {
            return Err(CRASHED.into());
        }
        let io = |e: std::io::Error| format!("{}: {e}", self.path.display());
        let lock_path = lock_path(&self.path);
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|e| format!("{}: {e}", lock_path.display()))?;
        fs4::FileExt::lock(&lock).map_err(|e| format!("{}: {e}", lock_path.display()))?;
        let _unlock = Unlock(&lock);

        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&self.path)
            .map_err(io)?;
        let tail = read_tail(&mut file, &self.path)?;
        let mut next = tail.last_seq + 1;
        let mut lines = Vec::new();
        if let Some(torn) = tail.torn {
            file.set_len(torn.offset).map_err(io)?;
            let repair = NewEntry::new(RUN_STAGE, REPAIR_STEP, Status::Done).note(format!(
                "dropped a torn last line of {} bytes (the process stopped while writing it)",
                torn.bytes
            ));
            lines.push(repair.into_entry(next)?);
            next += 1;
        }
        let written = entry.into_entry(next)?;
        lines.push(written.clone());
        file.seek(SeekFrom::End(0)).map_err(io)?;
        for line in &lines {
            let mut bytes = serde_json::to_vec(line).map_err(|e| e.to_string())?;
            if bytes.len() >= MAX_LINE_BYTES {
                return Err(format!("journal line {} is too long", line.seq));
            }
            bytes.push(b'\n');
            if let Some(crash) = self.crash {
                if line.seq >= crash.seq {
                    if crash.torn && line.seq == crash.seq {
                        let half = (bytes.len() / 2).max(1);
                        file.write_all(&bytes[..half]).map_err(io)?;
                        file.sync_data().map_err(io)?;
                    }
                    self.crashed.store(true, Ordering::SeqCst);
                    return Err(CRASHED.into());
                }
            }
            file.write_all(&bytes).map_err(io)?;
        }
        file.sync_data().map_err(io)?;
        Ok(written)
    }
}

struct Unlock<'a>(&'a File);

impl Drop for Unlock<'_> {
    fn drop(&mut self) {
        let _ = fs4::FileExt::unlock(self.0);
    }
}

fn lock_path(journal: &Path) -> PathBuf {
    let mut name = journal
        .file_name()
        .map(std::ffi::OsStr::to_os_string)
        .unwrap_or_default();
    name.push(".lock");
    journal.with_file_name(name)
}

/// A torn last line: bytes after the last newline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TornLine {
    /// Where it starts.
    pub offset: u64,
    /// How long it is.
    pub bytes: u64,
}

struct Tail {
    last_seq: u64,
    torn: Option<TornLine>,
}

/// Finds the last complete line (for its `seq`) and any torn bytes after it, reading
/// only the end of the file.
fn read_tail(file: &mut File, path: &Path) -> Result<Tail, String> {
    let io = |e: std::io::Error| format!("{}: {e}", path.display());
    let len = file.metadata().map_err(io)?.len();
    if len == 0 {
        return Ok(Tail {
            last_seq: 0,
            torn: None,
        });
    }
    let mut window: u64 = 64 * 1024;
    loop {
        let start = len.saturating_sub(window);
        file.seek(SeekFrom::Start(start)).map_err(io)?;
        let mut buf = vec![0u8; usize::try_from(len - start).map_err(|e| e.to_string())?];
        file.read_exact(&mut buf).map_err(io)?;
        // End of the last complete line (just past its newline).
        let complete_end = match buf.iter().rposition(|&b| b == b'\n') {
            Some(p) => p + 1,
            None if start == 0 => 0,
            None => {
                window = window.saturating_mul(4);
                continue;
            }
        };
        let torn = (complete_end < buf.len()).then(|| TornLine {
            offset: start + complete_end as u64,
            bytes: (buf.len() - complete_end) as u64,
        });
        if complete_end == 0 {
            return Ok(Tail { last_seq: 0, torn });
        }
        let line_end = complete_end - 1;
        let line_start = match buf[..line_end].iter().rposition(|&b| b == b'\n') {
            Some(p) => p + 1,
            None if start == 0 => 0,
            None => {
                window = window.saturating_mul(4);
                continue;
            }
        };
        let entry = parse_line(&buf[line_start..line_end], path, None)?;
        return Ok(Tail {
            last_seq: entry.seq,
            torn,
        });
    }
}

fn parse_line(line: &[u8], path: &Path, expect_seq: Option<u64>) -> Result<Entry, String> {
    if line.len() >= MAX_LINE_BYTES {
        return Err(format!("{}: a line is too long", path.display()));
    }
    let entry: Entry = serde_json::from_slice(line)
        .map_err(|e| format!("{}: a line is not a journal entry: {e}", path.display()))?;
    if let Some(want) = expect_seq {
        if entry.seq != want {
            return Err(format!(
                "{}: line {want} has seq {}; the journal has a gap or was edited",
                path.display(),
                entry.seq
            ));
        }
    }
    if entry.stage.is_empty() || entry.step.is_empty() {
        return Err(format!(
            "{}: line {} has no stage or step",
            path.display(),
            entry.seq
        ));
    }
    for d in entry.inputs.iter().chain(entry.outputs.iter()) {
        check_digest(d).map_err(|e| format!("{}: line {}: {e}", path.display(), entry.seq))?;
    }
    if let Some(c) = entry.cost_usd {
        if !c.is_finite() || c < 0.0 {
            return Err(format!(
                "{}: line {} has an invalid cost_usd",
                path.display(),
                entry.seq
            ));
        }
    }
    Ok(entry)
}

/// A journal as read back.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct JournalRead {
    /// Every complete line, in order.
    pub entries: Vec<Entry>,
    /// A torn last line, if the writer stopped in the middle of one.
    pub torn: Option<TornLine>,
}

/// Reads a whole journal. A missing file reads as empty. One torn last line is
/// tolerated and reported; anything else that is not a valid line in sequence is an
/// error.
///
/// # Errors
/// An unreadable or oversized file, an invalid line, or a gap in `seq`.
pub fn read(path: &Path) -> Result<JournalRead, String> {
    let bytes = match std::fs::metadata(path) {
        Ok(meta) if meta.len() > MAX_JOURNAL_BYTES => {
            return Err(format!("{} is too large to read", path.display()))
        }
        Ok(_) => std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(JournalRead::default()),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    let mut out = JournalRead::default();
    let mut pos = 0usize;
    while pos < bytes.len() {
        match bytes[pos..].iter().position(|&b| b == b'\n') {
            Some(n) => {
                let seq = out.entries.len() as u64 + 1;
                out.entries
                    .push(parse_line(&bytes[pos..pos + n], path, Some(seq))?);
                pos += n + 1;
            }
            None => {
                out.torn = Some(TornLine {
                    offset: pos as u64,
                    bytes: (bytes.len() - pos) as u64,
                });
                break;
            }
        }
    }
    Ok(out)
}

/// One finished step, as a resumed run must reproduce it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Work {
    /// The step.
    #[serde(flatten)]
    pub key: StepKey,
    /// How it ended.
    pub status: Status,
    /// Digest of its result.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outputs: Option<String>,
}

/// What a run did, without the bookkeeping of how often it was interrupted: two runs
/// of the same mission that end alike have equal outcomes, however many times one of
/// them was cut and resumed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Outcome {
    /// Finished steps in the order they finished ([`RUN_STAGE`] lines left out).
    pub work: Vec<Work>,
    /// Steps that started and never ended.
    pub open: Vec<StepKey>,
    /// Total spend, micro US dollars.
    pub cost_micro_usd: u64,
    /// Steps in a row that failed, at the end.
    pub consecutive_misses: u32,
    /// Game crashes.
    pub crashes: u32,
    /// Hazards recorded.
    pub hazards: Vec<String>,
}

/// A journal summed up, line by line.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Summary {
    /// Lines read.
    pub entries: u64,
    /// The last `seq`.
    pub last_seq: u64,
    /// `started` lines.
    pub started: u64,
    /// `done` lines.
    pub done: u64,
    /// `failed` lines.
    pub failed: u64,
    /// `refused` lines.
    pub refused: u64,
    /// Total spend, micro US dollars (each line's `cost_usd` rounded to a micro dollar).
    pub cost_micro_usd: u64,
    /// Steps in a row that failed, at the end. `done` resets it; `refused` lines, a lead
    /// session's `done` line and the harness's own bookkeeping lines leave it alone.
    pub consecutive_misses: u32,
    /// Game crashes ([`CRASH_STEP`] lines).
    pub crashes: u32,
    /// Hazards recorded ([`HAZARD_STEP`] lines), by note.
    pub hazards: Vec<String>,
    /// Resumes ([`RESUME_STEP`] lines).
    pub resumes: u32,
    /// Torn lines dropped ([`REPAIR_STEP`] lines).
    pub repairs: u32,
    /// A torn last line, now.
    pub torn: Option<TornLine>,
    open: BTreeMap<StepKey, Entry>,
    work: Vec<Work>,
}

impl Summary {
    /// Sums up a journal read back with [`read`].
    #[must_use]
    pub fn of(read: &JournalRead) -> Self {
        let mut s = Self::default();
        for e in &read.entries {
            s.push(e);
        }
        s.torn = read.torn;
        s
    }

    /// Adds one line.
    pub fn push(&mut self, e: &Entry) {
        self.entries += 1;
        self.last_seq = e.seq;
        if let Some(c) = e.cost_usd {
            // Rounded to a micro dollar, so the total does not depend on the order of
            // additions.
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let micro = (c * 1_000_000.0).round().max(0.0) as u64;
            self.cost_micro_usd = self.cost_micro_usd.saturating_add(micro);
        }
        let bookkeeping = e.stage == RUN_STAGE;
        match e.status {
            Status::Started => {
                self.started += 1;
                self.open.insert(e.key(), e.clone());
                return;
            }
            Status::Done => self.done += 1,
            Status::Failed => self.failed += 1,
            Status::Refused => self.refused += 1,
        }
        self.open.remove(&e.key());
        if e.step == RESUME_STEP && bookkeeping {
            self.resumes += 1;
        } else if e.step == REPAIR_STEP && bookkeeping {
            self.repairs += 1;
        } else if e.step == CRASH_STEP {
            self.crashes += 1;
        } else if e.step == HAZARD_STEP {
            self.hazards
                .push(e.note.clone().unwrap_or_else(|| "a hazard".to_owned()));
        } else if !bookkeeping {
            match e.status {
                Status::Failed => self.consecutive_misses += 1,
                // A lead session that ended well says nothing of the steps it ran; its tool
                // calls count for themselves, so it leaves their misses standing.
                Status::Done if e.step != crate::harness::LEAD_SESSION_STEP => {
                    self.consecutive_misses = 0;
                }
                Status::Done | Status::Refused | Status::Started => {}
            }
        }
        if !bookkeeping {
            self.work.push(Work {
                key: e.key(),
                status: e.status,
                outputs: e.outputs.clone(),
            });
        }
    }

    /// Total spend in US dollars.
    #[must_use]
    pub fn cost_usd(&self) -> f64 {
        #[allow(clippy::cast_precision_loss)]
        let usd = self.cost_micro_usd as f64 / 1_000_000.0;
        usd
    }

    /// Steps whose latest `started` line has no terminal line after it, in order.
    #[must_use]
    pub fn open_steps(&self) -> Vec<&Entry> {
        let mut v: Vec<&Entry> = self.open.values().collect();
        v.sort_by_key(|e| e.seq);
        v
    }

    /// Finished steps, in order ([`RUN_STAGE`] lines left out).
    #[must_use]
    pub fn work(&self) -> &[Work] {
        &self.work
    }

    /// Whether a terminal line with `status` ends a step keyed like `key`.
    #[must_use]
    pub fn finished(&self, stage: &str, step: &str, status: Status) -> bool {
        self.work
            .iter()
            .any(|w| w.key.stage == stage && w.key.step == step && w.status == status)
    }

    /// What the run did ([`Outcome`]).
    #[must_use]
    pub fn outcome(&self) -> Outcome {
        Outcome {
            work: self.work.clone(),
            open: self.open_steps().into_iter().map(Entry::key).collect(),
            cost_micro_usd: self.cost_micro_usd,
            consecutive_misses: self.consecutive_misses,
            crashes: self.crashes,
            hazards: self.hazards.clone(),
        }
    }

    /// The summary as JSON, for `status` and `report`.
    #[must_use]
    pub fn to_json(&self) -> Value {
        serde_json::json!({
            "lines": self.entries,
            "last_seq": self.last_seq,
            "started": self.started,
            "done": self.done,
            "failed": self.failed,
            "refused": self.refused,
            "spend_usd": self.cost_usd(),
            "consecutive_misses": self.consecutive_misses,
            "crashes": self.crashes,
            "hazards": self.hazards,
            "resumes": self.resumes,
            "torn_lines_dropped": self.repairs,
            "torn_last_line": self.torn,
            "open_steps": self.open_steps().iter().map(|e| e.key()).collect::<Vec<_>>(),
        })
    }
}

/// Follows a journal as it grows: each [`Follower::refresh`] reads only the lines
/// added since the last one. A torn last line is left for later.
#[derive(Debug)]
pub struct Follower {
    path: PathBuf,
    offset: u64,
    summary: Summary,
}

impl Follower {
    /// A follower of the journal at `path`, before its first line.
    #[must_use]
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            offset: 0,
            summary: Summary::default(),
        }
    }

    /// Reads new complete lines and returns the summary so far.
    ///
    /// # Errors
    /// The journal cannot be read, shrank below what was read, or holds an invalid line.
    pub fn refresh(&mut self) -> Result<&Summary, String> {
        let io = |e: std::io::Error| format!("{}: {e}", self.path.display());
        let mut file = match File::open(&self.path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(&self.summary),
            Err(e) => return Err(io(e)),
        };
        let len = file.metadata().map_err(io)?.len();
        if len < self.offset {
            return Err(format!(
                "{} shrank below the lines already read",
                self.path.display()
            ));
        }
        file.seek(SeekFrom::Start(self.offset)).map_err(io)?;
        let mut buf = Vec::new();
        file.take(len - self.offset)
            .read_to_end(&mut buf)
            .map_err(io)?;
        let mut pos = 0usize;
        while let Some(n) = buf[pos..].iter().position(|&b| b == b'\n') {
            let entry = parse_line(
                &buf[pos..pos + n],
                &self.path,
                Some(self.summary.last_seq + 1),
            )?;
            self.summary.push(&entry);
            pos += n + 1;
        }
        self.offset += pos as u64;
        self.summary.torn = (pos < buf.len()).then(|| TornLine {
            offset: self.offset,
            bytes: (buf.len() - pos) as u64,
        });
        Ok(&self.summary)
    }

    /// The summary as of the last refresh.
    #[must_use]
    pub const fn summary(&self) -> &Summary {
        &self.summary
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn canonical_json_sorts_keys_at_every_level() {
        let a = json!({"b": 1, "a": {"y": [1, {"d": 1, "c": 2}], "x": "s"}});
        assert_eq!(
            canonical_json(&a),
            r#"{"a":{"x":"s","y":[1,{"c":2,"d":1}]},"b":1}"#
        );
        let b: Value =
            serde_json::from_str(r#"{"a":{"y":[1,{"c":2,"d":1}],"x":"s"},"b":1}"#).unwrap();
        assert_eq!(hash_value(&a), hash_value(&b));
        assert!(check_digest(&hash_value(&a)).is_ok());
    }

    #[test]
    fn digests_must_be_sha256_hex() {
        assert!(check_digest("sha256:abc").is_err());
        assert!(check_digest(&format!("sha256:{}", "A".repeat(64))).is_err());
        assert!(check_digest(&format!("md5:{}", "a".repeat(64))).is_err());
    }

    #[test]
    fn misses_count_failures_and_reset_on_success() {
        let mut s = Summary::default();
        let line = |seq, status| Entry {
            seq,
            stage: "S4".into(),
            step: TOOL_CALL_STEP.into(),
            goal: None,
            tool: Some("goals_list".into()),
            inputs: None,
            outputs: None,
            status,
            cost_usd: None,
            note: None,
            ms: None,
        };
        s.push(&line(1, Status::Failed));
        s.push(&line(2, Status::Refused));
        s.push(&line(3, Status::Failed));
        assert_eq!(s.consecutive_misses, 2);
        s.push(&line(4, Status::Done));
        assert_eq!(s.consecutive_misses, 0);
    }

    #[test]
    fn a_lead_session_that_ends_well_leaves_its_misses_standing() {
        // Five calls failed, the server refused the sixth under the stop rule, and the
        // model ended its session as told: the run must still see the five misses.
        let mut s = Summary::default();
        let line = |seq, step: &str, status| Entry {
            seq,
            stage: "S4".into(),
            step: step.into(),
            goal: None,
            tool: (step == TOOL_CALL_STEP).then(|| "goal_brief".into()),
            inputs: None,
            outputs: None,
            status,
            cost_usd: None,
            note: None,
            ms: None,
        };
        let session = crate::harness::LEAD_SESSION_STEP;
        s.push(&line(1, session, Status::Started));
        for seq in 2..=6 {
            s.push(&line(seq, TOOL_CALL_STEP, Status::Failed));
        }
        s.push(&line(7, TOOL_CALL_STEP, Status::Refused));
        s.push(&line(8, session, Status::Done));
        assert_eq!(s.consecutive_misses, 5);
        // A call that works in the next session clears them.
        s.push(&line(9, TOOL_CALL_STEP, Status::Done));
        assert_eq!(s.consecutive_misses, 0);
    }
}
