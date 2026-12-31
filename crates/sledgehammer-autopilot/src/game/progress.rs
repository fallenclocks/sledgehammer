//! One offline writer and a bounded, path-free summary for all views.
//! Heartbeats update only the summary. Sequence numbers identify actual milestones.
use crate::rundir::{try_lock_at, write_json_atomic, RunLock};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub(super) const FOLDER: &str = "autopilot/discovery";

// Blood's path join uses ordinary Win32 paths. Keep verbatim paths inside
// Rust and convert only when handing a path to an external viewer.
pub(super) fn viewer_path(project: &Path) -> Result<String, String> {
    crate::launch::powershell_path(&project.join(FOLDER))
}
const SCHEMA: &str = "sledgehammer.offline-status/1";

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(super) enum Phase {
    #[default]
    Selecting,
    Checking,
    Indexing,
    Companions,
    Program,
    Data,
    Systems,
    Reporting,
    Ready,
    Paused,
    Stopped,
    Failed,
    Interrupted,
}

impl Phase {
    fn title(self) -> &'static str {
        match self {
            Self::Selecting => "Choosing a game executable",
            Self::Checking => "Checking the build and offline workspace",
            Self::Indexing => "Preparing the offline index and goals",
            Self::Companions => "Checking companion modules",
            Self::Program => "Reading the program's type lists",
            Self::Data => "Checking the data sections for type lists",
            Self::Systems => "Looking for systems in the file reports",
            Self::Reporting => "Writing the private report",
            Self::Ready => "Offline review complete",
            Self::Paused => "Paused by the owner",
            Self::Stopped => "Stopped by the owner",
            Self::Failed => "Offline work could not finish",
            Self::Interrupted => "Previous worker interrupted",
        }
    }

    fn terminal(self) -> bool {
        matches!(
            self,
            Self::Ready | Self::Paused | Self::Stopped | Self::Failed | Self::Interrupted
        )
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct Page {
    run: u64,
    seq: u32,
    phase: Phase,
    progress_at: u64,
    updated: u64,
    cached: u32,
    types: u64,
    fields: u64,
    goals: u64,
    #[serde(default)]
    suggestions: u64,
}

impl Page {
    fn public(&self) -> Value {
        // Reconstruct text from an enum even for a summary read from disk.
        let mut page = json!(self);
        page["schema"] = json!(SCHEMA);
        page["title"] = json!(self.phase.title());
        page["finished"] = json!(self.phase.terminal());
        page["stale"] = json!(!self.phase.terminal() && now().saturating_sub(self.updated) > 6);
        page
    }
}

/// Thread-safe redacted view while a caller waits for a game project.
#[derive(Clone, Default)]
pub struct Feedback {
    current: Arc<Mutex<Page>>,
    terminal: bool,
    viewer: bool,
}

impl Feedback {
    /// Print milestones to stderr. Only an explicit CLI option opens a viewer.
    #[must_use]
    pub fn terminal(viewer: bool) -> Self {
        Self {
            terminal: true,
            viewer,
            ..Self::default()
        }
    }

    /// Poll without waiting for indexing or adding a new journal event.
    #[must_use]
    pub fn snapshot(&self) -> Value {
        self.current
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .public()
    }

    fn print(&self, phase: Phase) {
        if self.terminal {
            let _ = writeln!(std::io::stderr(), "[offline] {}", phase.title());
        }
    }

    pub(super) fn start(&self) {
        let run = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_micros();
        *self
            .current
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Page {
            run: u64::try_from(run).unwrap_or_default(),
            updated: now(),
            progress_at: now(),
            ..Page::default()
        };
        self.print(Phase::Selecting);
    }

    fn open_viewer(&self, path: &Path) {
        if !self.viewer {
            return;
        }
        let Ok(path) = crate::launch::powershell_path(path) else {
            let _ = writeln!(
                std::io::stderr(),
                "[offline] Viewer path unsupported. Continuing in the terminal."
            );
            return;
        };
        let mut diagnostics = Vec::new();
        let started =
            crate::cli::game_program("sledgehammer-watch", &mut diagnostics).and_then(|exe| {
                std::process::Command::new(exe)
                    .arg(path)
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .spawn()
                    .ok()
            });
        if let Some(mut child) = started {
            // Closing the viewer only ends this wait. It never controls the run.
            thread::spawn(move || {
                let _ = child.wait();
            });
        } else {
            let _ = writeln!(
                std::io::stderr(),
                "[offline] Viewer unavailable. Continuing in the terminal."
            );
        }
    }
}

fn saved(path: &Path) -> Option<Page> {
    let bytes =
        sledgehammer_discover::project::read_private(path, Path::new("status.json"), 8192).ok()?;
    decode(&bytes)
}

fn decode(bytes: &[u8]) -> Option<Page> {
    let value: Value = serde_json::from_slice(bytes).ok()?;
    if value["schema"] != SCHEMA {
        return None;
    }
    serde_json::from_value(value).ok()
}

// The journal is flushed before each status replacement. A losing writer may
// leave a partial last line, or a complete event newer than the summary. Only
// repair the former after taking the owner lock. Never discard a complete line.
fn last_milestone(folder: &Path) -> Result<Option<Page>, String> {
    let path = folder.join("events.jsonl");
    let mut journal = match OpenOptions::new().read(true).write(true).open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(saved(folder)),
        Err(error) => return Err(error.to_string()),
    };
    let size = journal.metadata().map_err(|e| e.to_string())?.len();
    let at = size.saturating_sub(16_384);
    let mut tail = Vec::new();
    journal
        .seek(SeekFrom::Start(at))
        .and_then(|_| {
            Read::by_ref(&mut journal)
                .take(16_384)
                .read_to_end(&mut tail)
        })
        .map_err(|e| e.to_string())?;
    let end = tail.iter().rposition(|&b| b == b'\n').map_or(0, |p| p + 1);
    let too_long = "invalid last offline event";
    if tail.len() - end > 8192 {
        return Err(too_long.into());
    }
    let last = if end == 0 {
        saved(folder)
    } else {
        let data = &tail[..end - 1];
        let start = data.iter().rposition(|&b| b == b'\n').map_or(0, |p| p + 1);
        Some(decode(&data[start..]).ok_or(too_long)?)
    };
    if end < tail.len() {
        journal
            .set_len(at + end as u64)
            .and_then(|()| journal.sync_data())
            .map_err(|e| e.to_string())?;
    }
    Ok(last)
}

fn publish(folder: &Path, page: &Page) -> Result<(), String> {
    let output = page.public();
    let mut line = serde_json::to_vec(&output).map_err(|e| e.to_string())?;
    line.push(b'\n');
    // The summary is authoritative on reconnect. Events are only milestones.
    let mut stream = OpenOptions::new()
        .append(true)
        .create(true)
        .open(folder.join("events.jsonl"))
        .map_err(|e| e.to_string())?;
    stream
        .write_all(&line)
        .and_then(|()| stream.sync_data())
        .map_err(|e| e.to_string())?;
    // A Windows reader may hold the previous summary briefly without sharing
    // deletion. Retry only the replacement. The event has already been logged.
    let path = folder.join("status.json");
    #[cfg(windows)]
    for ms in [5, 10, 20, 40, 80] {
        if write_json_atomic(&path, &output).is_ok() {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(ms));
    }
    write_json_atomic(&path, &output)
}

pub(super) struct Owner {
    feedback: Feedback,
    folder: PathBuf,
    _lock: RunLock,
    beat: Option<(mpsc::Sender<()>, thread::JoinHandle<()>)>,
}

impl Owner {
    /// Acquire before creating a harness run. A second caller only observes.
    pub(super) fn acquire(project: &Path, feedback: &Feedback) -> Result<Option<Self>, String> {
        for ancestor in [project.join("autopilot"), project.join(FOLDER)] {
            if let Ok(meta) = ancestor.symlink_metadata() {
                if !meta.is_dir() || sledgehammer_discover::inventory::linked(&meta) {
                    return Err("expected a private discovery directory".into());
                }
            }
        }
        let folder = project.join(FOLDER);
        fs::create_dir_all(&folder).map_err(|e| e.to_string())?;
        super::plain_tree(&folder).map_err(|e| e.to_string())?;
        let lock = try_lock_at(&folder.join("owner.lock"))?;
        let Some(lock) = lock else {
            if let Some(page) = saved(&folder) {
                *feedback.current.lock().map_err(|e| e.to_string())? = page;
            }
            feedback.open_viewer(&folder);
            return Ok(None);
        };
        if let Some(mut old) = last_milestone(&folder)?.filter(|s| !s.phase.terminal()) {
            old.phase = Phase::Interrupted;
            old.seq = old.seq.saturating_add(1);
            old.progress_at = now();
            old.updated = old.progress_at;
            publish(&folder, &old)?;
        }
        let mut owner = Self {
            folder: folder.clone(),
            feedback: feedback.clone(),
            _lock: lock,
            beat: None,
        };
        owner.stage(Phase::Checking)?;
        feedback.open_viewer(&folder);
        let current = Arc::clone(&feedback.current);
        let (tx, rx) = mpsc::channel();
        let worker = thread::spawn(move || {
            while matches!(
                rx.recv_timeout(Duration::from_secs(2)),
                Err(mpsc::RecvTimeoutError::Timeout)
            ) {
                let Ok(mut page) = current.lock() else { return };
                if page.phase.terminal() {
                    return;
                }
                page.updated = now();
                let _ = write_json_atomic(&folder.join("status.json"), &page.public());
            }
        });
        owner.beat = Some((tx, worker));
        Ok(Some(owner))
    }

    pub(super) fn counts(
        &self,
        cached: u32,
        types: u64,
        fields: u64,
        goals: u64,
        suggestions: u64,
    ) -> Result<(), String> {
        let mut page = self.feedback.current.lock().map_err(|e| e.to_string())?;
        page.cached = cached;
        page.types = types;
        page.fields = fields;
        page.goals = goals;
        page.suggestions = suggestions;
        Ok(())
    }

    pub(super) fn stage(&self, phase: Phase) -> Result<(), String> {
        let mut page = self.feedback.current.lock().map_err(|e| e.to_string())?;
        if page.phase.terminal() {
            return Ok(());
        }
        page.seq = page.seq.saturating_add(1);
        page.phase = phase;
        page.progress_at = now();
        page.updated = page.progress_at;
        publish(&self.folder, &page)?;
        self.feedback.print(phase);
        Ok(())
    }

    pub(super) fn finish(&self, summary: &mut Value) -> Result<(), String> {
        self.stage(match summary["status"].as_str() {
            Some("ready") => Phase::Ready,
            Some("paused") => Phase::Paused,
            Some("stopped") if summary["halt_cause"] == "owner_stop" => Phase::Stopped,
            _ => Phase::Failed,
        })?;
        summary["progress"] = self.feedback.snapshot();
        Ok(())
    }
}

impl Drop for Owner {
    fn drop(&mut self) {
        if let Some((sender, handle)) = self.beat.take() {
            let _ = sender.send(());
            let _ = handle.join();
        }
        let _ = self.stage(Phase::Failed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn a_busy_status_reader_cannot_duplicate_the_milestone() {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path();
        let mut page = Page {
            run: 9,
            seq: 1,
            phase: Phase::Data,
            ..Page::default()
        };
        publish(folder, &page).unwrap();
        let reader = OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(folder.join("status.json"))
            .unwrap();
        let release = thread::spawn(move || {
            thread::sleep(Duration::from_millis(30));
            drop(reader);
        });
        page.phase = Phase::Ready;
        page.seq = 2;
        publish(folder, &page).unwrap();
        release.join().unwrap();
        assert_eq!(saved(folder).unwrap().phase, Phase::Ready);
        assert_eq!(
            fs::read_to_string(folder.join("events.jsonl"))
                .unwrap()
                .lines()
                .count(),
            2
        );
    }

    #[test]
    fn recover_between_journal_and_summary_without_duplicate_terminal_events() {
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path();
        let folder = project.join(FOLDER);
        fs::create_dir_all(&folder).unwrap();
        let mut prior = Page {
            run: 11,
            seq: 1,
            phase: Phase::Program,
            ..Page::default()
        };
        publish(&folder, &prior).unwrap();
        assert_eq!(saved(&folder).unwrap().public()["stale"], true);
        prior.seq += 1;
        prior.phase = Phase::Ready;
        let file = folder.join("events.jsonl");
        let mut append = OpenOptions::new().append(true).open(&file).unwrap();
        writeln!(append, "{}", prior.public()).unwrap();
        append.write_all(b"{\"schema\":").unwrap();
        drop(append);
        let feedback = Feedback::default();
        feedback.start();
        let owner = Owner::acquire(project, &feedback).unwrap().unwrap();
        owner.stage(Phase::Ready).unwrap();
        drop(owner);
        let text = fs::read_to_string(&file).unwrap();
        let rows: Vec<_> = text
            .lines()
            .map(|line| decode(line.as_bytes()).unwrap())
            .collect();
        assert_eq!(rows.len(), 4);
        assert_eq!(
            rows.iter()
                .filter(|p| p.run == 11 && p.phase.terminal())
                .count(),
            1
        );
        assert_eq!(rows[2].phase, Phase::Checking);
        assert_eq!(rows[3].phase, Phase::Ready);
    }

    #[test]
    fn a_dropped_writer_gets_one_interruption_without_overwriting_its_last_milestone() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join(FOLDER);
        fs::create_dir_all(&folder).unwrap();
        let prior = Page {
            run: 22,
            seq: 4,
            phase: Phase::Data,
            ..Page::default()
        };
        publish(&folder, &prior).unwrap();
        let feedback = Feedback::default();
        feedback.start();
        drop(Owner::acquire(dir.path(), &feedback).unwrap().unwrap());
        let text = fs::read_to_string(folder.join("events.jsonl")).unwrap();
        let marks: Vec<_> = text
            .lines()
            .map(|line| decode(line.as_bytes()).unwrap())
            .filter(|p| p.run == 22)
            .map(|p| (p.phase, p.seq))
            .collect();
        assert_eq!(marks, [(Phase::Data, 4), (Phase::Interrupted, 5)]);
    }
}
