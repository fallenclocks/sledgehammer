//! Optional local context beside a trace: companion files, read after exit.
//!
//! A recording may carry three opt-in companions in its run directory, each a JSON
//! Lines file sharing the trace's monotonic clock and session ID. Traces of versions 1
//! and 2 stay readable without them, and a missing or damaged companion never breaks
//! analysis: it is reported and skipped.
//!
//! * `visual.jsonl`: game-window previews. Each frame names its capture time, the
//!   time it was written, why it was kept and a file relative to the run directory.
//!   References that are absolute, climb out of the directory or pass through a link
//!   are refused. A frame not marked as the game window is refused. Gaps (focus lost,
//!   budget, full queue) are records of their own.
//! * `paths.jsonl`: thread-scoped ordered sampled paths per session, interned once,
//!   then counts per window. An unresolved frame is `null`: [`PathTable::edges`] never bridges it
//!   into a call.
//! * `state.jsonl`: observations of a field from permitted tools, with previous and
//!   current values as observed. Missing values stay missing; nothing is interpolated.
//!
//! Capture runs only on Windows inside the recorder. This module holds the formats,
//! the readers, the bounded queue the capture side uses, and the copy into the
//! completed run. Decoding, OCR and vision run after exit.

use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Companion format version.
pub const VERSION: u32 = 1;

/// Why a frame was kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Keep {
    /// The low-rate rolling preview.
    Rolling,
    /// Around a user marker.
    Marker,
    /// Around a high-change interval.
    HighChange,
    /// Asked for: a `screenshot` step of a play script, or a request over the live
    /// link during an AI-run session.
    Requested,
}

/// Why there are no frames for a while.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GapReason {
    /// The game window lost focus: capture stopped.
    FocusLost,
    /// The storage or rate budget was spent.
    Budget,
    /// The capture queue was full: optional media dropped.
    QueueFull,
}

/// One line of `visual.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "type")]
pub enum VisualRecord {
    /// A preview frame.
    Frame {
        /// Session ID shared with the trace.
        session: String,
        /// When the image was captured, on the trace clock.
        captured_ms: u64,
        /// When it was written (can be later than capture).
        written_ms: u64,
        /// File relative to the run directory.
        file: String,
        /// Why it was kept.
        keep: Keep,
        /// `true` only when the capture side verified the source was the game window.
        game_window: bool,
    },
    /// A span without frames.
    Gap {
        /// Session ID.
        session: String,
        /// Start, trace clock.
        from_ms: u64,
        /// End, trace clock.
        to_ms: u64,
        /// Why.
        reason: GapReason,
    },
}

/// A frame accepted by [`read_visual`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Frame {
    /// Capture time, trace clock.
    pub captured_ms: u64,
    /// Validated path relative to the run directory.
    pub file: String,
    /// Why it was kept.
    pub keep: Keep,
    /// The file exists.
    pub present: bool,
}

/// The visual timeline of one session.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Visual {
    /// Frames in capture-time order.
    pub frames: Vec<Frame>,
    /// Spans without frames.
    pub gaps: Vec<(u64, u64, GapReason)>,
    /// Lines refused, and why.
    pub refused: Vec<String>,
}

/// Checks that `reference` names a regular file inside `dir`, with no absolute part,
/// no `..` and no link on the way. Returns the path to open.
///
/// # Errors
/// Says why the reference is refused.
pub fn resolve(dir: &Path, reference: &str) -> Result<PathBuf, String> {
    let rel = Path::new(reference);
    if reference.is_empty()
        || (reference.contains('\\') && cfg!(not(windows)))
        || rel.components().any(|c| !matches!(c, Component::Normal(_)))
    {
        return Err(format!("{reference}: not a plain relative path"));
    }
    let mut at = dir.to_path_buf();
    for c in rel.components() {
        at.push(c);
        if let Ok(m) = fs::symlink_metadata(&at) {
            if m.file_type().is_symlink() {
                return Err(format!("{reference}: passes through a link"));
            }
        }
    }
    Ok(at)
}

/// Largest companion file read.
pub const MAX_COMPANION_BYTES: u64 = 64 << 20;

fn lines<T: for<'de> Deserialize<'de>>(path: &Path, refused: &mut Vec<String>) -> Vec<T> {
    // Regular files only: no links, nothing oversized.
    match fs::symlink_metadata(path) {
        Ok(m) if m.is_file() && m.len() <= MAX_COMPANION_BYTES => {}
        Ok(m) if m.is_file() => {
            refused.push(format!(
                "{}: larger than {MAX_COMPANION_BYTES} bytes",
                path.display()
            ));
            return Vec::new();
        }
        Ok(_) => {
            refused.push(format!("{}: not a regular file", path.display()));
            return Vec::new();
        }
        Err(_) => return Vec::new(),
    }
    let Ok(text) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (n, line) in text
        .lines()
        .enumerate()
        .filter(|(_, l)| !l.trim().is_empty())
    {
        match serde_json::from_str::<T>(line) {
            Ok(v) => out.push(v),
            Err(e) => refused.push(format!("line {}: {e}", n + 1)),
        }
    }
    out
}

/// Reads `visual.jsonl` of `session` from `dir`. No file means capture was off: an
/// empty timeline, not an error.
#[must_use]
pub fn read_visual(dir: &Path, session: &str) -> Visual {
    let mut v = Visual::default();
    let records: Vec<VisualRecord> = lines(&dir.join("visual.jsonl"), &mut v.refused);
    for r in records {
        match r {
            VisualRecord::Frame {
                session: s,
                captured_ms,
                file,
                keep,
                game_window,
                ..
            } if s == session => {
                if !game_window {
                    v.refused
                        .push(format!("{file}: not verified as the game window"));
                    continue;
                }
                match resolve(dir, &file) {
                    Ok(path) => v.frames.push(Frame {
                        captured_ms,
                        present: fs::symlink_metadata(&path).is_ok_and(|m| m.is_file()),
                        file,
                        keep,
                    }),
                    Err(e) => v.refused.push(e),
                }
            }
            VisualRecord::Gap {
                session: s,
                from_ms,
                to_ms,
                reason,
            } if s == session => v.gaps.push((from_ms, to_ms, reason)),
            _ => {}
        }
    }
    // A frame written late still belongs where it was captured.
    v.frames
        .sort_by(|a, b| a.captured_ms.cmp(&b.captured_ms).then(a.file.cmp(&b.file)));
    v.gaps.sort_unstable_by_key(|g| g.0);
    v
}

/// One line of `paths.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "type")]
pub enum PathRecord {
    /// An interned path, outermost frame first. `None` is an unresolved frame.
    Path {
        /// Session ID shared with the trace.
        session: String,
        /// Path ID.
        id: u32,
        /// Thread the path was sampled on.
        thread: u32,
        /// Frames, outermost first.
        frames: Vec<Option<u32>>,
    },
    /// Samples of a path in one window.
    Count {
        /// Session ID.
        session: String,
        /// Window start, trace clock.
        t_ms: u64,
        /// Path ID.
        id: u32,
        /// Samples.
        count: u32,
    },
    /// Paths not recorded in one window (budget).
    Dropped {
        /// Session ID.
        session: String,
        /// Window start.
        t_ms: u64,
        /// Samples dropped.
        count: u32,
    },
}

/// Interned paths and their counts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathTable {
    /// Paths by ID: thread and frames.
    pub paths: BTreeMap<u32, (u32, Vec<Option<u32>>)>,
    /// `(t_ms, id, count)` in time order.
    pub counts: Vec<(u64, u32, u32)>,
    /// Samples dropped per window.
    pub dropped: BTreeMap<u64, u32>,
    /// Lines refused.
    pub refused: Vec<String>,
}

impl PathTable {
    /// Reads the paths of `session` from `paths.jsonl`; absent means paths were not
    /// captured.
    #[must_use]
    pub fn read(dir: &Path, session: &str) -> Self {
        let mut t = Self::default();
        let records: Vec<PathRecord> = lines(&dir.join("paths.jsonl"), &mut t.refused);
        for r in records {
            match r {
                PathRecord::Path {
                    session: s,
                    id,
                    thread,
                    frames,
                } if s == session => {
                    t.paths.insert(id, (thread, frames));
                }
                PathRecord::Count {
                    session: s,
                    t_ms,
                    id,
                    count,
                } if s == session => {
                    if t.paths.contains_key(&id) {
                        t.counts.push((t_ms, id, count));
                    } else {
                        t.refused.push(format!("count for unknown path {id}"));
                    }
                }
                PathRecord::Dropped {
                    session: s,
                    t_ms,
                    count,
                } if s == session => {
                    *t.dropped.entry(t_ms).or_default() += count;
                }
                _ => {}
            }
        }
        t.counts.sort_unstable();
        t
    }

    /// Caller-to-callee pairs of adjacent resolved frames. An unresolved frame breaks
    /// the chain: the frames on either side are never joined.
    #[must_use]
    pub fn edges(&self) -> BTreeMap<(u32, u32), u32> {
        let mut out = BTreeMap::new();
        let mut weight: BTreeMap<u32, u32> = BTreeMap::new();
        for &(_, id, c) in &self.counts {
            *weight.entry(id).or_default() += c;
        }
        for (id, (_, frames)) in &self.paths {
            let w = weight.get(id).copied().unwrap_or(0);
            for pair in frames.windows(2) {
                if let [Some(a), Some(b)] = pair {
                    *out.entry((*a, *b)).or_default() += w;
                }
            }
        }
        out
    }
}

/// One line of `state.jsonl`: a field observed by a permitted tool.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StateObservation {
    /// Session ID.
    pub session: String,
    /// When it was observed, trace clock.
    pub t_ms: u64,
    /// The subject (an object identity the tool gave).
    pub subject: String,
    /// How sure the tool was of the subject, 0 to 1.
    pub confidence: f32,
    /// Field identity.
    pub field: String,
    /// The value before, as observed; `None` when not observed.
    pub previous: Option<serde_json::Value>,
    /// The value now, as observed; `None` when not observed.
    pub current: Option<serde_json::Value>,
    /// Units, if known.
    #[serde(default)]
    pub units: Option<String>,
    /// Which tool observed it.
    pub source: String,
    /// The sampled path at the time, if any.
    #[serde(default)]
    pub path_id: Option<u32>,
}

/// Reads `state.jsonl` of `session` as a per-event history in time order. Absent
/// means no observations were captured.
#[must_use]
pub fn read_state(dir: &Path, session: &str) -> (Vec<StateObservation>, Vec<String>) {
    let mut refused = Vec::new();
    let mut v: Vec<StateObservation> = lines(&dir.join("state.jsonl"), &mut refused);
    v.retain(|o| o.session == session);
    v.sort_by(|a, b| a.t_ms.cmp(&b.t_ms).then(a.field.cmp(&b.field)));
    (v, refused)
}

/// What happened at a moment, on the trace clock. State and presentation stay apart.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum Entry {
    /// A field changed (or was observed) according to a tool.
    State {
        /// Time.
        t_ms: u64,
        /// Field.
        field: String,
        /// Previous value as observed.
        previous: Option<serde_json::Value>,
        /// Current value as observed.
        current: Option<serde_json::Value>,
    },
    /// A frame was captured: an observation about presentation only.
    Frame {
        /// Time.
        t_ms: u64,
        /// File.
        file: String,
        /// The file exists.
        present: bool,
    },
    /// No frames for a while.
    Gap {
        /// Start.
        t_ms: u64,
        /// End.
        to_ms: u64,
        /// Why.
        reason: GapReason,
    },
}

impl Entry {
    const fn t(&self) -> u64 {
        match self {
            Self::State { t_ms, .. } | Self::Frame { t_ms, .. } | Self::Gap { t_ms, .. } => *t_ms,
        }
    }
}

/// Everything a session's companions hold, on one clock.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Companions {
    /// Visual timeline.
    pub visual: Visual,
    /// Sampled paths.
    pub paths: PathTable,
    /// State history.
    pub state: Vec<StateObservation>,
    /// Lines refused across companions.
    pub refused: Vec<String>,
}

impl Companions {
    /// Loads every companion of `session` in `dir`. Never fails: missing files are
    /// empty, bad lines are refused and listed.
    #[must_use]
    pub fn load(dir: &Path, session: &str) -> Self {
        let visual = read_visual(dir, session);
        let paths = PathTable::read(dir, session);
        let (state, mut refused) = read_state(dir, session);
        refused.extend(visual.refused.iter().cloned());
        refused.extend(paths.refused.iter().cloned());
        Self {
            visual,
            paths,
            state,
            refused,
        }
    }

    /// State changes, frames and gaps merged in time order.
    #[must_use]
    pub fn timeline(&self) -> Vec<Entry> {
        let mut out: Vec<Entry> = self
            .state
            .iter()
            .map(|o| Entry::State {
                t_ms: o.t_ms,
                field: o.field.clone(),
                previous: o.previous.clone(),
                current: o.current.clone(),
            })
            .chain(self.visual.frames.iter().map(|f| Entry::Frame {
                t_ms: f.captured_ms,
                file: f.file.clone(),
                present: f.present,
            }))
            .chain(self.visual.gaps.iter().map(|&(a, b, r)| Entry::Gap {
                t_ms: a,
                to_ms: b,
                reason: r,
            }))
            .collect();
        out.sort_by_key(Entry::t);
        out
    }
}

/// Copies the companions and every validated frame they reference from a scratch
/// directory into the completed run directory, before cleanup. Refused references
/// are not copied. Returns the number of files copied.
///
/// # Errors
/// The destination cannot be written.
pub fn copy_into(scratch: &Path, run: &Path, session: &str) -> Result<usize, String> {
    fs::create_dir_all(run).map_err(|e| e.to_string())?;
    let mut copied = 0;
    for name in ["visual.jsonl", "paths.jsonl", "state.jsonl"] {
        let from = scratch.join(name);
        if fs::symlink_metadata(&from).is_ok_and(|m| m.is_file()) {
            fs::copy(&from, run.join(name)).map_err(|e| e.to_string())?;
            copied += 1;
        }
    }
    for f in read_visual(scratch, session)
        .frames
        .iter()
        .filter(|f| f.present)
    {
        let from = resolve(scratch, &f.file)?;
        let to = run.join(&f.file);
        if let Some(parent) = to.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        fs::copy(from, to).map_err(|e| e.to_string())?;
        copied += 1;
    }
    Ok(copied)
}

/// A bounded capture queue. Optional media is dropped first under pressure, and every
/// drop is recorded so the gap is visible later. Samples are never dropped for media.
#[derive(Debug)]
pub struct Queue<T> {
    capacity: usize,
    items: VecDeque<(bool, T)>,
    /// Optional items dropped.
    pub dropped_optional: u64,
    /// Required items refused because the queue held only required items.
    pub refused_required: u64,
}

impl<T> Queue<T> {
    /// A queue of at most `capacity` items.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            items: VecDeque::with_capacity(capacity.max(1)),
            dropped_optional: 0,
            refused_required: 0,
        }
    }

    /// Adds an item. When full, the oldest optional item makes room; an optional item
    /// arriving at a queue with no optional item to drop is itself dropped. Returns
    /// whether the item was queued.
    pub fn push(&mut self, item: T, optional: bool) -> bool {
        if self.items.len() < self.capacity {
            self.items.push_back((optional, item));
            return true;
        }
        if let Some(i) = self.items.iter().position(|(o, _)| *o) {
            self.items.remove(i);
            self.dropped_optional += 1;
            self.items.push_back((optional, item));
            return true;
        }
        if optional {
            self.dropped_optional += 1;
        } else {
            self.refused_required += 1;
        }
        false
    }

    /// Takes the oldest item.
    pub fn pop(&mut self) -> Option<T> {
        self.items.pop_front().map(|(_, t)| t)
    }

    /// Items queued.
    #[must_use]
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// `true` when empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
}
