//! Bounded local snapshots for explicitly enabled, read-only tool activity.
use crate::{inventory::linked, naming::file_sha256, project::read_private};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File},
    io::{self, Write},
    path::{Component, Path, PathBuf},
    sync::{mpsc, Arc, Mutex},
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

// Older helpers still publish in 0..12. Keep those indices in the regular pool.
const REGULAR_SLOTS: usize = 24;
const SLOTS: usize = REGULAR_SLOTS + 2;
const LIMIT: u64 = 4096;
const HISTORY: usize = 8;

/// UTC epoch milliseconds.
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .try_into()
        .unwrap_or(u64::MAX)
}

fn hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}

/// A project and the exact publication the client opened.
#[derive(Clone, Eq, PartialEq)]
pub struct Scope {
    root: PathBuf,
    key: String,
}
impl std::fmt::Debug for Scope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Scope").finish_non_exhaustive()
    }
}
impl Scope {
    /// Bind a verified build, revision and optional report entry digest to this project.
    pub fn new(
        root: &Path,
        build: &str,
        revision: &str,
        entry_sha256: Option<&str>,
    ) -> Option<Self> {
        if !hex(build, 64) || !hex(revision, 64) || entry_sha256.is_some_and(|s| !hex(s, 64)) {
            return None;
        }
        let meta = fs::symlink_metadata(root).ok()?;
        if linked(&meta) || !meta.is_dir() {
            return None;
        }
        let root = root.canonicalize().ok()?;
        let mut bytes = root.as_os_str().as_encoded_bytes().to_vec();
        bytes.push(0);
        bytes.extend_from_slice(build.as_bytes());
        bytes.extend_from_slice(revision.as_bytes());
        bytes.extend_from_slice(entry_sha256.unwrap_or_default().as_bytes());
        Some(Self {
            root,
            key: file_sha256(&bytes),
        })
    }
    /// Check only the small project and report pointers, never the full inventory.
    pub fn is_current(&self) -> bool {
        #[derive(Deserialize)]
        struct Pointer {
            schema: u32,
            reader: String,
            main_sha256: String,
            revision: String,
        }
        let Some(p) = read_private(&self.root, Path::new("project.json"), 4096)
            .ok()
            .and_then(|b| serde_json::from_slice::<Pointer>(&b).ok())
        else {
            return false;
        };
        if p.schema != 1 || p.reader != "disk-v1" {
            return false;
        }
        let entry = match read_private(&self.root, Path::new("report.html"), 1 << 20) {
            Ok(bytes) => Some(file_sha256(&bytes)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(_) => return false,
        };
        Self::new(&self.root, &p.main_sha256, &p.revision, entry.as_deref()).as_ref() == Some(self)
    }
}

/// Client label selected by the launcher.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Client {
    /// Codex.
    Codex,
    /// Claude.
    Claude,
    /// Antigravity.
    Antigravity,
    /// Local diagnostic.
    LocalCheck,
}
/// Only these categories may leave the request handler.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Tool {
    /// Explain evidence.
    ExplainEvidence,
    /// Suggest a next experiment.
    NextExperiment,
    /// Read-only research.
    Research,
}
/// Result category without result text.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Outcome {
    /// Completed successfully.
    Succeeded,
    /// Declined or failed.
    Refused,
}
/// An in-flight request.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Call {
    /// Request category.
    pub tool: Tool,
    /// Start, epoch milliseconds.
    pub started_ms: u64,
}
/// A completed request.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Completion {
    /// Request category.
    pub tool: Tool,
    /// Result category.
    pub outcome: Outcome,
    /// End, epoch milliseconds.
    pub finished_ms: u64,
    /// Duration in milliseconds.
    pub elapsed_ms: u64,
}
/// Latest state for one local process.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Session {
    /// Opaque local session label.
    pub id: String,
    /// Launch profile.
    pub client: Client,
    /// Most recent heartbeat or state change, epoch milliseconds.
    pub updated_ms: u64,
    /// Process finished or heartbeat expired.
    pub closed: bool,
    /// Current request if any.
    pub active: Option<Call>,
    /// Up to eight completions, newest first.
    pub recent: Vec<Completion>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    scope: String,
    session: Session,
}
impl Snapshot {
    fn validated(mut self, now: u64) -> Option<Self> {
        let s = &mut self.session;
        let age = now.checked_sub(s.updated_ms)?;
        if !hex(&self.scope, 64)
            || !hex(&s.id, 16)
            || s.updated_ms == 0
            || age > 60_000
            || s.recent.len() > HISTORY
        {
            return None;
        }
        let mut end = s.updated_ms;
        if let Some(call) = &s.active {
            if s.closed || call.started_ms == 0 || call.started_ms > end {
                return None;
            }
            end = call.started_ms;
        }
        for c in &s.recent {
            if c.finished_ms > end || c.elapsed_ms >= c.finished_ms {
                return None;
            }
            end = c.finished_ms - c.elapsed_ms;
        }
        if age > 15_000 {
            s.closed = true;
            s.active = None;
        }
        Some(self)
    }
}

fn state_root() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        std::env::var_os("LOCALAPPDATA").map(PathBuf::from)
    }
    #[cfg(not(windows))]
    {
        std::env::var_os("XDG_STATE_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .or_else(|| {
                std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/state"))
            })
    }
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid activity storage")
}

fn inside(path: &Path, root: &Path) -> bool {
    #[cfg(windows)]
    {
        path.ancestors()
            .any(|parent| parent.as_os_str().eq_ignore_ascii_case(root.as_os_str()))
    }
    #[cfg(not(windows))]
    {
        path.starts_with(root)
    }
}

// Walk from an absolute volume root. Never follow junctions or create a directory
// until its canonical parent is known to be outside the selected project.
fn directory(scope: &Scope, base: &Path, create: bool) -> io::Result<PathBuf> {
    if !base.is_absolute() {
        return Err(invalid());
    }
    let target = base.join("Sledgehammer").join("Activity");
    let mut path = PathBuf::new();
    for part in target.components() {
        path.push(part);
        match part {
            Component::RootDir | Component::Prefix(_) => continue,
            Component::Normal(_) => {}
            _ => return Err(invalid()),
        }
        match fs::symlink_metadata(&path) {
            Ok(m) if !linked(&m) && m.is_dir() => {}
            Err(e) if create && e.kind() == io::ErrorKind::NotFound => {
                let builder = fs::DirBuilder::new();
                #[cfg(unix)]
                let builder = {
                    use std::os::unix::fs::DirBuilderExt;
                    let mut builder = builder;
                    builder.mode(0o700);
                    builder
                };
                if let Err(e) = builder.create(&path) {
                    if e.kind() != io::ErrorKind::AlreadyExists {
                        return Err(e);
                    }
                }
                let m = fs::symlink_metadata(&path)?;
                if linked(&m) || !m.is_dir() {
                    return Err(invalid());
                }
            }
            Err(e) => return Err(e),
            _ => return Err(invalid()),
        }
        path = path.canonicalize()?;
        if inside(&path, &scope.root) {
            return Err(invalid());
        }
    }
    if inside(&scope.root, &path) {
        return Err(invalid());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if path.metadata()?.permissions().mode() & 0o077 != 0 {
            return Err(invalid());
        }
    }
    Ok(path)
}

fn snapshot(dir: &Path, index: usize, now: u64) -> io::Result<Option<Snapshot>> {
    let bytes = match read_private(dir, Path::new(&format!("{index}.json")), LIMIT) {
        Ok(b) => b,
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::InvalidData
            ) =>
        {
            return Ok(None)
        }
        Err(e) => return Err(e),
    };
    Ok(serde_json::from_slice::<Snapshot>(&bytes)
        .ok()
        .and_then(|s| s.validated(now)))
}

/// Return current local sessions for this exact publication, newest first.
///
/// # Errors
/// Activity storage is unavailable or unsafe.
pub fn read(scope: &Scope) -> io::Result<Vec<Session>> {
    read_at(scope, &state_root().ok_or_else(invalid)?)
}
fn read_at(scope: &Scope, base: &Path) -> io::Result<Vec<Session>> {
    if !scope.is_current() {
        return Ok(vec![]);
    }
    let dir = match directory(scope, base, false) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(vec![]),
        result => result?,
    };
    let mut sessions = vec![];
    let now = now_ms();
    for i in 0..SLOTS {
        // One unreadable slot cannot invalidate independent publishers.
        if let Ok(Some(s)) = snapshot(&dir, i, now) {
            if s.scope == scope.key {
                sessions.push(s.session)
            }
        }
    }
    sessions.sort_by_key(|s| std::cmp::Reverse(s.updated_ms));
    Ok(sessions)
}

struct Slot {
    _lock: File,
    dir: PathBuf,
    index: usize,
    scope: Scope,
    data: Snapshot,
}

fn regular_or_missing(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(m) if !linked(&m) && m.is_file() => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        _ => Err(invalid()),
    }
}
impl Slot {
    fn claim(scope: Scope, client: Client, base: &Path) -> Option<Self> {
        if !scope.is_current() {
            return None;
        }
        let dir = directory(&scope, base, true).ok()?;
        let mut failed = [false; SLOTS];
        while let Some((lock, index)) = Self::candidate(&dir, client, &failed) {
            let now = now_ms();
            let seed = format!(
                "{}-{}-{index}-{:?}",
                scope.key,
                std::process::id(),
                SystemTime::now()
            );
            let session = Session {
                id: file_sha256(seed.as_bytes())[..16].to_owned(),
                client,
                updated_ms: now,
                closed: false,
                active: None,
                recent: vec![],
            };
            let data = Snapshot {
                scope: scope.key.clone(),
                session,
            };
            let mut slot = Self {
                _lock: lock,
                dir: dir.clone(),
                index,
                scope: scope.clone(),
                data,
            };
            if slot.publish().is_ok() {
                return Some(slot);
            }
            failed[index] = true;
        }
        None
    }
    // Retry only after releasing the failed lock. Each slot gets at most one write attempt.
    fn candidate(dir: &Path, client: Client, failed: &[bool; SLOTS]) -> Option<(File, usize)> {
        // Prefer empty slots. Reclaim the oldest disconnected client only if full.
        let mut candidate = None;
        let mut oldest = u64::MAX;
        let pool = match client {
            Client::LocalCheck => REGULAR_SLOTS..SLOTS,
            _ => 0..REGULAR_SLOTS,
        };
        for index in pool {
            if failed[index] {
                continue;
            }
            let path = dir.join(format!("{index}.lock"));
            if regular_or_missing(&path).is_err() {
                continue;
            }
            let Ok(lock) = File::options()
                .create(true)
                .truncate(false)
                .read(true)
                .write(true)
                .open(path)
            else {
                continue;
            };
            if lock.try_lock().is_err() {
                continue;
            }
            let Ok(previous) = snapshot(dir, index, now_ms()) else {
                continue;
            };
            let stamp = previous.map_or(0, |s| s.session.updated_ms);
            if stamp < oldest {
                candidate = Some((lock, index));
                oldest = stamp;
                if stamp == 0 {
                    break;
                }
            }
        }
        candidate
    }
    fn publish(&mut self) -> io::Result<()> {
        let base = self
            .dir
            .parent()
            .and_then(Path::parent)
            .ok_or_else(invalid)?;
        if directory(&self.scope, base, false)? != self.dir {
            return Err(invalid());
        }
        self.data.session.updated_ms = now_ms();
        let bytes = serde_json::to_vec(&self.data)?;
        if bytes.len() as u64 > LIMIT {
            return Err(invalid());
        }
        let path = self.dir.join(format!("{}.json", self.index));
        regular_or_missing(&path)?;
        // The slot lock also owns this fixed scratch name, including after a crash.
        let scratch = self.dir.join(format!("{}.tmp", self.index));
        regular_or_missing(&scratch)?;
        match fs::remove_file(&scratch) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        let mut file = File::create_new(&scratch)?;
        file.write_all(&bytes)?;
        drop(file);
        fs::rename(scratch, path)
    }
}

/// Best-effort activity publisher. Dropping it closes the session and joins its worker.
pub struct Publisher {
    slot: Arc<Mutex<Slot>>,
    stop: mpsc::Sender<()>,
    worker: Option<thread::JoinHandle<()>>,
}
impl Publisher {
    /// Start an idle heartbeat if the local directory and a slot are available.
    pub fn start(scope: Scope, client: Client) -> Option<Self> {
        Self::start_at(scope, client, &state_root()?)
    }
    fn start_at(scope: Scope, client: Client, base: &Path) -> Option<Self> {
        let slot = Arc::new(Mutex::new(Slot::claim(scope, client, base)?));
        let heartbeat = Arc::clone(&slot);
        let (stop, rx) = mpsc::channel();
        let worker = thread::Builder::new()
            .name("local-activity".into())
            .spawn(move || {
                while let Err(mpsc::RecvTimeoutError::Timeout) =
                    rx.recv_timeout(Duration::from_secs(4))
                {
                    let Ok(mut writer) = heartbeat.lock() else {
                        break;
                    };
                    let _ = writer.publish();
                }
            })
            .ok()?;
        Some(Self {
            slot,
            stop,
            worker: Some(worker),
        })
    }
    /// Opaque ID for correlating this local diagnostic with its own published session.
    pub fn local_check_id(&self) -> Option<String> {
        let slot = self.slot.lock().ok()?;
        let session = &slot.data.session;
        (session.client == Client::LocalCheck && hex(&session.id, 16)).then(|| session.id.clone())
    }
    fn update(&self, f: impl FnOnce(&mut Session)) {
        if let Ok(mut slot) = self.slot.lock() {
            f(&mut slot.data.session);
            let _ = slot.publish();
        }
    }
    /// Record a recognized request without its arguments.
    pub fn begin(&self, tool: Tool) {
        self.update(|s| {
            s.active = Some(Call {
                tool,
                started_ms: now_ms(),
            })
        });
    }
    /// Finish the current request without storing its result.
    pub fn finish(&self, outcome: Outcome) {
        self.update(|s| {
            if let Some(call) = s.active.take() {
                let finished_ms = now_ms();
                s.recent.insert(
                    0,
                    Completion {
                        tool: call.tool,
                        outcome,
                        finished_ms,
                        elapsed_ms: finished_ms.saturating_sub(call.started_ms),
                    },
                );
                s.recent.truncate(HISTORY);
            }
        });
    }
}
impl Drop for Publisher {
    fn drop(&mut self) {
        let _ = self.stop.send(());
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
        self.update(|s| {
            s.closed = true;
            s.active = None;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture(root: &Path) -> Scope {
        fs::create_dir_all(root).unwrap();
        let build = "a".repeat(64);
        let revision = "b".repeat(64);
        fs::write(
            root.join("project.json"),
            serde_json::json!({"schema":1,"reader":"disk-v1","main_sha256":build,"revision":revision}).to_string(),
        )
        .unwrap();
        Scope::new(root, &build, &revision, None).unwrap()
    }

    #[test]
    fn diagnostic_capacity_is_independent_of_legacy_and_regular_slots() {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().join("state");
        let scope = fixture(&temp.path().join("project"));
        let claim = |client| Slot::claim(scope.clone(), client, &base);
        let mut held: Vec<_> = (0..12).map(|_| claim(Client::Codex).unwrap()).collect();
        assert_eq!(read_at(&scope, &base).unwrap().len(), 12);
        let check = claim(Client::LocalCheck).unwrap();
        assert_eq!(check.index, REGULAR_SLOTS);
        held.extend((12..REGULAR_SLOTS).map(|_| claim(Client::Antigravity).unwrap()));
        assert!(claim(Client::Claude).is_none());
        let second = claim(Client::LocalCheck).unwrap();
        assert_ne!(second.index, check.index);
        assert!(claim(Client::LocalCheck).is_none());
        assert_eq!(read_at(&scope, &base).unwrap().len(), SLOTS);
        held.pop();
        assert!(claim(Client::Claude).is_some());
    }

    #[test]
    fn blocked_scratch_retries_within_each_pool() {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().join("state");
        let scope = fixture(&temp.path().join("project"));
        let dir = directory(&scope, &base, true).unwrap();
        for (client, first) in [(Client::Codex, 0), (Client::LocalCheck, REGULAR_SLOTS)] {
            let blocked = dir.join(format!("{first}.tmp"));
            fs::create_dir(&blocked).unwrap();
            let slot = Slot::claim(scope.clone(), client, &base).unwrap();
            assert_eq!(slot.index, first + 1);
            assert!(blocked.is_dir());
            assert!(!dir.join(format!("{first}.json")).exists());
            assert!(dir.join(format!("{}.json", first + 1)).is_file());
        }
    }

    #[test]
    fn blocked_slot_does_not_hide_another_session() {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().join("state");
        let scope = fixture(&temp.path().join("project"));
        let dir = directory(&scope, &base, true).unwrap();
        let blocked = dir.join(format!("{REGULAR_SLOTS}.json"));
        fs::create_dir(&blocked).unwrap();
        let publisher = Publisher::start_at(scope.clone(), Client::LocalCheck, &base).unwrap();
        let sessions = read_at(&scope, &base).unwrap();
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0].id, publisher.local_check_id().unwrap());
        assert!(blocked.is_dir());
        assert_eq!(publisher.slot.lock().unwrap().index, REGULAR_SLOTS + 1);
    }

    #[test]
    fn lifecycle_and_isolation() {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().join("state");
        let root = temp.path().join("private-project");
        let scope = fixture(&root);
        assert!(!format!("{scope:?}").contains("private-project"));
        assert!(read_at(&scope, &base).unwrap().is_empty());
        assert!(!base.exists());
        let first = Publisher::start_at(scope.clone(), Client::Claude, &base).unwrap();
        let second = Publisher::start_at(scope.clone(), Client::Codex, &base).unwrap();
        for _ in 0..10 {
            first.begin(Tool::ExplainEvidence);
            first.finish(Outcome::Succeeded);
        }
        first.begin(Tool::Research);
        first.finish(Outcome::Refused);
        first.begin(Tool::NextExperiment);
        let sessions = read_at(&scope, &base).unwrap();
        assert_eq!(sessions.len(), 2);
        assert_ne!(sessions[0].id, sessions[1].id);
        let session = sessions
            .iter()
            .find(|s| s.client == Client::Claude)
            .unwrap();
        assert_eq!(session.active.as_ref().unwrap().tool, Tool::NextExperiment);
        assert_eq!(session.recent.len(), 8);
        assert_eq!(session.recent[0].outcome, Outcome::Refused);
        assert_eq!(session.recent[1].tool, Tool::ExplainEvidence);
        drop(first);
        let sessions = read_at(&scope, &base).unwrap();
        assert!(sessions
            .iter()
            .any(|s| s.closed && s.active.is_none() && s.id == session.id));
        let other = fixture(&temp.path().join("other"));
        assert!(read_at(&other, &base).unwrap().is_empty());
        fs::write(root.join("report.html"), b"entry").unwrap();
        assert!(!scope.is_current());
        assert!(read_at(&scope, &base).unwrap().is_empty());
        let new = Scope::new(
            &root,
            &"a".repeat(64),
            &"b".repeat(64),
            Some(&file_sha256(b"entry")),
        )
        .unwrap();
        assert!(new.is_current());
        assert!(read_at(&new, &base).unwrap().is_empty());
        fs::write(root.join("report.html"), b"changed").unwrap();
        assert!(!new.is_current());
        drop(second);
    }

    #[test]
    fn stale_malformed_and_overlapping() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("project");
        let scope = fixture(&root);
        assert!(
            Publisher::start_at(scope.clone(), Client::LocalCheck, &root.join("state")).is_none()
        );
        assert!(!root.join("state").exists());
        let base = temp.path().join("state");
        let dir = directory(&scope, &base, true).unwrap();
        let path = dir.join("0.json");
        let mut data = serde_json::json!({"scope":scope.key,"session":{
            "id":"0123456789abcdef","client":"Codex","closed":false,"updated_ms":100000,
            "active":{"tool":"Research","started_ms":99000},"recent":[]}});
        fs::write(&path, data.to_string()).unwrap();
        let stale = snapshot(&dir, 0, 116000).unwrap().unwrap().session;
        assert!(stale.closed && stale.active.is_none());
        assert!(snapshot(&dir, 0, 161000).unwrap().is_none());
        assert!(snapshot(&dir, 0, 99999).unwrap().is_none());
        for (key, value) in [
            ("id", "unexpected"),
            ("client", "Other"),
            ("extra", "untrusted"),
        ] {
            let mut bad = data.clone();
            bad["session"][key] = value.into();
            fs::write(&path, bad.to_string()).unwrap();
            assert!(snapshot(&dir, 0, 100000).unwrap().is_none());
        }
        data["session"]["active"]["started_ms"] = 100001.into();
        fs::write(&path, data.to_string()).unwrap();
        assert!(snapshot(&dir, 0, 100000).unwrap().is_none());
        fs::write(&path, vec![0; 4097]).unwrap();
        assert!(snapshot(&dir, 0, 100000).unwrap().is_none());
        let pointer = root.join("project.json");
        let original = fs::read_to_string(&pointer).unwrap();
        fs::write(&pointer, original.replace("disk-v1", "disk-v2")).unwrap();
        assert!(!scope.is_current());
        fs::write(&pointer, original.replace("\"schema\":1", "\"schema\":2")).unwrap();
        assert!(!scope.is_current());
    }
}
