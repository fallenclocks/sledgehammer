//! One run's folder: `<project>/autopilot/runs/<run-id>/`.
//!
//! | File | What it holds |
//! | --- | --- |
//! | `mission.toml` | The mission as it was at run start, paths absolute ([`crate::mission`]). The MCP server reads this copy. |
//! | `goals-at-start.json` | The goal states when the run was created (`sledgehammer.autopilot-goals-at-start/1`, [`crate::report::write_goals_at_start`]); written once, kept on resume. |
//! | `recon.json` | Stage S1's report (`sledgehammer.autopilot-recon/1`, [`crate::recon`]). |
//! | `state.json` | Status, stage, reason and times (`sledgehammer.autopilot-state/1`). |
//! | `journal.jsonl` | Every step and tool call ([`crate::journal`]). |
//! | `pause`, `stop` | Flags the owner sets; their presence is the signal. |
//! | `run.lock` | Held by the harness process that drives the run. |
//! | `mcp.lock` | Held by the run's MCP server for its whole life; a second server refuses to start. |
//!
//! `autopilot/runs/latest` names the newest run. Run IDs sort by time: a UTC timestamp
//! plus a short counter, `20261219T061530Z-01`. JSON files are written to a temporary
//! file in the same folder and renamed over the old one, so a reader never sees half a
//! file.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Schema identifier of `state.json`.
pub const STATE_SCHEMA: &str = "sledgehammer.autopilot-state/1";
/// The mission copy.
pub const MISSION_COPY: &str = "mission.toml";
/// The recon report.
pub const RECON_FILE: &str = "recon.json";
/// The run state.
pub const STATE_FILE: &str = "state.json";
/// The journal.
pub const JOURNAL_FILE: &str = "journal.jsonl";
/// The pause flag.
pub const PAUSE_FLAG: &str = "pause";
/// The stop flag.
pub const STOP_FLAG: &str = "stop";
/// The lock the driving harness holds.
pub const LOCK_FILE: &str = "run.lock";
/// The lock the run's MCP server holds for its whole life, so that no two servers change
/// the project at once.
pub const MCP_LOCK_FILE: &str = "mcp.lock";
/// The pointer to the newest run, in the runs folder.
pub const LATEST: &str = "latest";
/// Largest `state.json` accepted.
const MAX_STATE_BYTES: u64 = 64 * 1024;
/// Predecessor whose delayed owner requests this game recovery accepts.
pub(crate) const GAME_HANDOFF: &str = "game-handoff";

/// Where a run stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunStatus {
    /// Being driven, or interrupted while it was (a crash leaves this behind).
    Running,
    /// Paused by the owner or a pause rule; `run` resumes it.
    Paused,
    /// Stopped by the owner or a stop rule; it is not resumed.
    Stopped,
    /// Ran to its end.
    Finished,
}

impl RunStatus {
    /// The word used in `state.json`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Paused => "paused",
            Self::Stopped => "stopped",
            Self::Finished => "finished",
        }
    }

    /// Whether `run` picks this run up again.
    #[must_use]
    pub const fn resumable(self) -> bool {
        matches!(self, Self::Running | Self::Paused)
    }
}

/// `state.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunState {
    /// Always [`STATE_SCHEMA`].
    pub schema: String,
    /// The run ID (the folder name).
    pub run_id: String,
    /// Where the run stands.
    pub status: RunStatus,
    /// The stage it reached (`S0` to `S11`, or `run` before S0).
    pub stage: String,
    /// Why it paused, stopped or finished.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// When the run was created, epoch milliseconds.
    pub created_ms: u64,
    /// When this state was written.
    pub updated_ms: u64,
    /// When the run stopped or finished.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_ms: Option<u64>,
}

/// The owner's flags.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Flags {
    /// The `pause` flag is set.
    pub pause: bool,
    /// The `stop` flag is set.
    pub stop: bool,
}

/// Which flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flag {
    /// `pause`.
    Pause,
    /// `stop`.
    Stop,
}

impl Flag {
    const fn file(self) -> &'static str {
        match self {
            Self::Pause => PAUSE_FLAG,
            Self::Stop => STOP_FLAG,
        }
    }
}

/// One run's folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunDir {
    path: PathBuf,
    id: String,
}

/// The runs folder of a project: `<project>/autopilot/runs`.
#[must_use]
pub fn runs_root(project: &Path) -> PathBuf {
    project.join("autopilot").join("runs")
}

/// Whether `id` can name a run: 1 to 64 of `A-Z a-z 0-9 . _ -`, not `latest`, not
/// starting with a dot.
#[must_use]
pub fn id_ok(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && !id.starts_with('.')
        && id != LATEST
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// A run ID for `now_ms` and `counter`: `YYYYMMDDTHHMMSSZ-NN`.
#[must_use]
pub fn run_id(now_ms: u64, counter: u32) -> String {
    let secs = now_ms / 1000;
    let days = i64::try_from(secs / 86_400).unwrap_or(i64::MAX);
    let rem = secs % 86_400;
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}{m:02}{d:02}T{:02}{:02}{:02}Z-{counter:02}",
        rem / 3600,
        (rem / 60) % 60,
        rem % 60
    )
}

/// Days since 1970-01-01 to a proleptic Gregorian date (H. Hinnant's algorithm).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = u32::try_from(doy - (153 * mp + 2) / 5 + 1).unwrap_or(1);
    let m = u32::try_from(if mp < 10 { mp + 3 } else { mp - 9 }).unwrap_or(1);
    (if m <= 2 { y + 1 } else { y }, m, d)
}

impl RunDir {
    /// Creates a new run folder under `project`. With `id`, that ID (it must be new);
    /// without, a fresh time-based ID. Points `latest` at it.
    ///
    /// # Errors
    /// An invalid or taken ID, or the folder cannot be created.
    pub fn create(project: &Path, id: Option<&str>) -> Result<Self, String> {
        let root = runs_root(project);
        fs::create_dir_all(&root).map_err(|e| format!("{}: {e}", root.display()))?;
        let made = match id {
            Some(id) => {
                if !id_ok(id) {
                    return Err(format!(
                        "run ID {id:?} must be 1 to 64 of A-Z a-z 0-9 . _ -"
                    ));
                }
                let path = root.join(id);
                fs::create_dir(&path).map_err(|e| format!("run {id}: {e}"))?;
                Self {
                    path,
                    id: id.to_owned(),
                }
            }
            None => {
                let now = crate::now_ms();
                let mut made = None;
                for counter in 1..=99 {
                    let id = run_id(now, counter);
                    let path = root.join(&id);
                    match fs::create_dir(&path) {
                        Ok(()) => {
                            made = Some(Self { path, id });
                            break;
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                        Err(e) => return Err(format!("{}: {e}", path.display())),
                    }
                }
                made.ok_or("could not find a free run ID")?
            }
        };
        write_atomic(&root.join(LATEST), format!("{}\n", made.id).as_bytes())?;
        Ok(made)
    }

    /// Opens an existing run folder.
    ///
    /// # Errors
    /// The folder does not exist, is not a plain folder, or its name is not a run ID.
    pub fn open(path: &Path) -> Result<Self, String> {
        let meta =
            fs::symlink_metadata(path).map_err(|e| format!("run {}: {e}", path.display()))?;
        if !meta.is_dir() {
            return Err(format!("run {} is not a folder", path.display()));
        }
        let id = path
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|n| id_ok(n))
            .ok_or_else(|| format!("{} is not a run folder", path.display()))?
            .to_owned();
        Ok(Self {
            path: path.to_path_buf(),
            id,
        })
    }

    /// Opens run `id` of `project`.
    ///
    /// # Errors
    /// As [`RunDir::open`], or an invalid ID.
    pub fn open_id(project: &Path, id: &str) -> Result<Self, String> {
        if !id_ok(id) {
            return Err(format!("run ID {id:?} is not valid"));
        }
        Self::open(&runs_root(project).join(id))
    }

    /// The run `latest` points at, if any.
    ///
    /// # Errors
    /// `latest` cannot be read, names an invalid ID or a missing run.
    pub fn latest(project: &Path) -> Result<Option<Self>, String> {
        let pointer = runs_root(project).join(LATEST);
        let text = match fs::read_to_string(&pointer) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("{}: {e}", pointer.display())),
        };
        Self::open_id(project, text.trim()).map(Some)
    }

    /// The newest folder-mode run (`game-<N>`) under `autopilot/runs/`, ignoring
    /// timestamped live Autopilot runs that may coexist in the same project.
    ///
    /// # Errors
    /// The runs directory cannot be read or the highest `game-<N>` run cannot be opened.
    pub fn latest_game(project: &Path) -> Result<Option<Self>, String> {
        let root = runs_root(project);
        let entries = match fs::read_dir(&root) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("{}: {e}", root.display())),
        };
        let mut best: Option<(u64, String)> = None;
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(id) = name.to_str() else { continue };
            let Some(rest) = id.strip_prefix("game-") else {
                continue;
            };
            if let Ok(n) = rest.parse::<u64>() {
                if n > 0 && best.as_ref().is_none_or(|(prev, _)| n > *prev) {
                    best = Some((n, id.to_owned()));
                }
            }
        }
        match best {
            Some((_, id)) => Self::open_id(project, &id).map(Some),
            None => Ok(None),
        }
    }

    /// The folder.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The run ID.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// `mission.toml`.
    #[must_use]
    pub fn mission_path(&self) -> PathBuf {
        self.path.join(MISSION_COPY)
    }

    /// `recon.json`.
    #[must_use]
    pub fn recon_path(&self) -> PathBuf {
        self.path.join(RECON_FILE)
    }

    /// `state.json`.
    #[must_use]
    pub fn state_path(&self) -> PathBuf {
        self.path.join(STATE_FILE)
    }

    /// `journal.jsonl`.
    #[must_use]
    pub fn journal_path(&self) -> PathBuf {
        self.path.join(JOURNAL_FILE)
    }

    /// Reads `state.json`.
    ///
    /// # Errors
    /// Missing, oversized or invalid (unknown fields, wrong schema or run ID).
    pub fn read_state(&self) -> Result<RunState, String> {
        let path = self.state_path();
        let bytes = read_limited(&path, MAX_STATE_BYTES)?;
        let state: RunState =
            serde_json::from_slice(&bytes).map_err(|e| format!("{}: {e}", path.display()))?;
        if state.schema != STATE_SCHEMA {
            return Err(format!("{}: schema must be {STATE_SCHEMA}", path.display()));
        }
        if state.run_id != self.id {
            return Err(format!(
                "{}: names run {:?}, not {:?}",
                path.display(),
                state.run_id,
                self.id
            ));
        }
        Ok(state)
    }

    /// Writes `state.json` atomically.
    ///
    /// # Errors
    /// The file cannot be written.
    pub fn write_state(&self, state: &RunState) -> Result<(), String> {
        write_json_atomic(&self.state_path(), state)
    }

    // Other valid Autopilot IDs, including game-01, are separate runs.
    pub(crate) fn game_number(&self) -> Option<u32> {
        let suffix = self.id.strip_prefix("game-")?;
        let number = suffix.parse::<u32>().ok()?;
        (number > 0 && suffix == number.to_string()).then_some(number)
    }

    /// Which flags are set.
    #[must_use]
    pub fn flags(&self) -> Flags {
        Flags {
            pause: self.path.join(PAUSE_FLAG).exists(),
            stop: self.path.join(STOP_FLAG).exists(),
        }
    }

    /// Sets a flag; `note` says who and why.
    ///
    /// # Errors
    /// The flag file cannot be written.
    pub fn set_flag(&self, flag: Flag, note: &str) -> Result<(), String> {
        let bytes = format!("{} {note}\n", crate::now_ms());
        write_atomic(&self.path.join(flag.file()), bytes.as_bytes())?;
        // A flag command can have resolved the old run just before recovery
        // published its successor. Write first, then check for a handoff:
        // either the successor sees our flag or we signal it here.
        let Some(mut number) = self.game_number() else {
            return Ok(());
        };
        while let Some(next) = number.checked_add(1) {
            let path = self.path.with_file_name(format!("game-{next}"));
            // Only a plain sibling explicitly accepting this predecessor is a
            // destination. Never follow a path read from a workspace file.
            let predecessor = match sledgehammer_discover::project::read_private(
                &path,
                Path::new(GAME_HANDOFF),
                64,
            ) {
                Ok(id) => id,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
                Err(e) => return Err(e.to_string()),
            };
            if predecessor != format!("game-{number}").as_bytes() {
                return Err("invalid game recovery handoff".into());
            }
            write_atomic(&path.join(flag.file()), bytes.as_bytes())?;
            number = next;
        }
        Ok(())
    }

    /// Clears a flag. Clearing a flag that is not set is fine.
    ///
    /// # Errors
    /// The flag file exists and cannot be removed.
    pub fn clear_flag(&self, flag: Flag) -> Result<(), String> {
        let path = self.path.join(flag.file());
        match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("{}: {e}", path.display())),
        }
    }

    /// Takes the run lock without waiting. `Ok(None)` when another process holds it.
    ///
    /// # Errors
    /// The lock file cannot be opened or locked for another reason.
    pub fn try_lock(&self) -> Result<Option<RunLock>, String> {
        self.try_lock_file(LOCK_FILE)
    }

    /// Takes the MCP server's lock ([`MCP_LOCK_FILE`]) without waiting. `Ok(None)` when
    /// another server holds it. The operating system releases it when the process ends,
    /// however it ends.
    ///
    /// # Errors
    /// The lock file cannot be opened or locked for another reason.
    pub fn try_lock_mcp(&self) -> Result<Option<RunLock>, String> {
        self.try_lock_file(MCP_LOCK_FILE)
    }

    fn try_lock_file(&self, name: &str) -> Result<Option<RunLock>, String> {
        try_lock_at(&self.path.join(name))
    }
}

/// Takes the lock file at `path` without waiting, creating it when needed. `Ok(None)`
/// when another process holds it. The operating system releases it when the process
/// ends, however it ends.
///
/// # Errors
/// The lock file cannot be opened or locked for another reason.
pub fn try_lock_at(path: &Path) -> Result<Option<RunLock>, String> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    match fs4::FileExt::try_lock(&file) {
        Ok(()) => Ok(Some(RunLock { file })),
        Err(fs4::TryLockError::WouldBlock) => Ok(None),
        Err(fs4::TryLockError::Error(e)) => Err(format!("{}: {e}", path.display())),
    }
}

/// The run lock; released when dropped.
#[derive(Debug)]
pub struct RunLock {
    file: File,
}

impl Drop for RunLock {
    fn drop(&mut self) {
        let _ = fs4::FileExt::unlock(&self.file);
    }
}

/// Reads a file of at most `limit` bytes.
///
/// # Errors
/// Missing, unreadable or larger than `limit`.
pub fn read_limited(path: &Path, limit: u64) -> Result<Vec<u8>, String> {
    let meta = fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("{} is not a file", path.display()));
    }
    if meta.len() > limit {
        return Err(format!("{} is larger than {limit} bytes", path.display()));
    }
    fs::read(path).map_err(|e| format!("{}: {e}", path.display()))
}

/// Writes `bytes` to `path` through a synced temporary file in the same folder.
///
/// # Errors
/// The folder or the file cannot be written.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut tmp =
        tempfile::NamedTempFile::new_in(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    tmp.write_all(bytes)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    tmp.as_file()
        .sync_all()
        .map_err(|e| format!("{}: {e}", path.display()))?;
    tmp.persist(path)
        .map_err(|e| format!("{}: {}", path.display(), e.error))?;
    Ok(())
}

/// Writes `value` as pretty JSON, atomically.
///
/// # Errors
/// As [`write_atomic`].
pub fn write_json_atomic<T: Serialize>(path: &Path, value: &T) -> Result<(), String> {
    let mut bytes = serde_json::to_vec_pretty(value).map_err(|e| e.to_string())?;
    bytes.push(b'\n');
    write_atomic(path, &bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn run_ids_sort_by_time() {
        assert_eq!(run_id(0, 1), "19700101T000000Z-01");
        // 2026-12-19 06:15:30 UTC.
        assert_eq!(run_id(1_797_660_930_000, 3), "20261219T061530Z-03");
        assert!(run_id(1_797_660_930_000, 1) < run_id(1_797_660_931_000, 1));
        assert!(id_ok(&run_id(1_797_660_930_000, 12)));
    }

    #[test]
    fn leap_days_and_month_ends() {
        // 2024-02-29 and 2024-03-01.
        assert!(run_id(1_709_164_800_000, 1).starts_with("20240229T"));
        assert!(run_id(1_709_251_200_000, 1).starts_with("20240301T"));
    }

    #[test]
    fn only_canonical_game_ids_forward_owner_flags() {
        let tmp = tempfile::tempdir().unwrap();
        let project = tmp.path();
        let create = |id| RunDir::create(project, Some(id)).unwrap();
        let zero = create("game-0");
        let other = create("game-01");
        let first = create("game-1");
        let next = create("game-2");
        write_atomic(&next.path().join(GAME_HANDOFF), b"game-1").unwrap();
        let latest = create("unrelated");
        assert_eq!(zero.game_number(), None);
        assert_eq!(other.game_number(), None);
        other.set_flag(Flag::Stop, "other run").unwrap();
        assert!(other.flags().stop);
        assert!(!first.flags().stop && !next.flags().stop);
        first.set_flag(Flag::Pause, "game owner").unwrap();
        assert!(first.flags().pause && next.flags().pause);
        assert!(!latest.flags().pause && !latest.flags().stop);
        assert_eq!(RunDir::latest(project).unwrap(), Some(latest));
    }

    #[test]
    fn ids_refuse_paths_and_pointer_name() {
        for bad in ["", "..", ".hidden", "a/b", "a\\b", "latest", "x y"] {
            assert!(!id_ok(bad), "{bad:?}");
        }
    }
}
