//! Save backups (`sledgehammer.autopilot-save-backup/1`): before every launch or attach
//! with `[settings] save_backup = true`, the session driver copies each of the mission's
//! `[live] save_dirs` into `<run>/saves/<backup-id>/<i>/` and writes
//! `<run>/saves/<backup-id>/manifest.json`: every folder as the mission gives it and as
//! expanded, and every file's relative path, size and SHA-256.
//!
//! * Placeholders expand the way the self-test's `Resolve-SaveDirs` does:
//!   `{Documents}` (the Documents folder, following a move to OneDrive), `{LocalAppData}`,
//!   `{SavedGames}`, `%VAR%`, then `{GameDir}` (the install root).
//! * A save folder that is not there is recorded, not an error: a game that never saved
//!   has none. A folder that does not expand to an absolute path is recorded the same way.
//! * A backup over [`MAX_BACKUP_BYTES`] refuses the launch before anything is copied.
//! * `sledgehammer-autopilot saves list` shows the backups; `saves restore --backup <id>`
//!   copies one back. A restore refuses while the game runs, moves every file it would
//!   overwrite into `<run>/saves/<backup-id>.replaced-<time>/` first, and checks every
//!   SHA-256 of the backup before it starts and of the restored files after.
//!
//! No MCP tool restores saves. Saves never leave the run folder: the content check
//! refuses them in a push ([`crate::fence::content_check`]).

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::mission::{looks_absolute, Mission};
use crate::preflight::ProcessList;
use crate::rundir::{read_limited, run_id, write_json_atomic, RunDir};

/// Schema identifier of a backup's manifest.
pub const SAVE_BACKUP_SCHEMA: &str = "sledgehammer.autopilot-save-backup/1";
/// The backups' folder in a run.
pub const SAVES_DIR: &str = "saves";
/// A backup's manifest, in its folder.
pub const MANIFEST_FILE: &str = "manifest.json";
/// Largest backup: 4 GiB.
pub const MAX_BACKUP_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// Most files in one backup.
pub const MAX_BACKUP_FILES: usize = 100_000;
/// Deepest folder walked below a save folder.
const MAX_DEPTH: usize = 16;
/// Largest manifest read.
const MAX_MANIFEST_BYTES: u64 = 64 * 1024 * 1024;

/// The Windows folders the placeholders name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KnownFolders {
    /// `{Documents}`.
    pub documents: Option<PathBuf>,
    /// `{LocalAppData}`.
    pub local_app_data: Option<PathBuf>,
    /// `{SavedGames}`.
    pub saved_games: Option<PathBuf>,
}

impl KnownFolders {
    /// The folders from the environment: `%LOCALAPPDATA%` (else
    /// `%USERPROFILE%\AppData\Local`), `%USERPROFILE%\Saved Games`, and `documents` when
    /// given (Windows reads it from the registry, [`Self::system`]), else
    /// `%USERPROFILE%\Documents`.
    #[must_use]
    pub fn from_env(env: &dyn Fn(&str) -> Option<String>, documents: Option<PathBuf>) -> Self {
        let get = |k: &str| env(k).filter(|v| !v.trim().is_empty());
        let profile = get("USERPROFILE").map(PathBuf::from);
        Self {
            documents: documents.or_else(|| profile.as_ref().map(|p| join_like(p, &["Documents"]))),
            local_app_data: get("LOCALAPPDATA").map(PathBuf::from).or_else(|| {
                profile
                    .as_ref()
                    .map(|p| join_like(p, &["AppData", "Local"]))
            }),
            saved_games: profile.map(|p| join_like(&p, &["Saved Games"])),
        }
    }

    /// This PC's folders. On Windows `{Documents}` follows the shell's own setting (a
    /// Documents folder moved to OneDrive or another drive), read with `reg.exe`.
    #[must_use]
    pub fn system() -> Self {
        let env = |k: &str| std::env::var(k).ok();
        Self::from_env(&env, documents_from_registry(&env))
    }
}

/// `base` and `parts` joined with the separator `base` uses: a Windows path from the
/// environment keeps its backslashes on any host.
fn join_like(base: &Path, parts: &[&str]) -> PathBuf {
    let Some(text) = base.to_str() else {
        return parts
            .iter()
            .fold(base.to_path_buf(), |p, part| p.join(part));
    };
    let sep = if text.contains('\\') {
        '\\'
    } else {
        std::path::MAIN_SEPARATOR
    };
    let mut out = text.trim_end_matches(['\\', '/']).to_owned();
    for part in parts {
        out.push(sep);
        out.push_str(part);
    }
    PathBuf::from(out)
}

/// The shell's Documents folder: `HKCU\...\User Shell Folders` value `Personal`, through
/// `reg.exe`, with its `%VAR%` expanded. Windows only; elsewhere `None`.
#[cfg(windows)]
fn documents_from_registry(env: &dyn Fn(&str) -> Option<String>) -> Option<PathBuf> {
    use std::process::{Command, Stdio};
    let reg = std::env::var_os("SystemRoot").map_or_else(
        || PathBuf::from("reg.exe"),
        |root| PathBuf::from(root).join("System32").join("reg.exe"),
    );
    let out = Command::new(reg)
        .args([
            "query",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders",
            "/v",
            "Personal",
        ])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let raw = parse_reg_value(&String::from_utf8_lossy(&out.stdout), "Personal")?;
    let expanded = expand_env(&raw, env).ok()?;
    looks_absolute(&expanded).then(|| PathBuf::from(expanded))
}

#[cfg(not(windows))]
fn documents_from_registry(_env: &dyn Fn(&str) -> Option<String>) -> Option<PathBuf> {
    None
}

/// The data of value `name` in `reg query` output (`    Personal    REG_EXPAND_SZ    C:\...`).
#[must_use]
pub fn parse_reg_value(text: &str, name: &str) -> Option<String> {
    text.lines().find_map(|line| {
        let line = line.trim();
        let rest = line.strip_prefix(name)?;
        let rest = rest.trim_start();
        let (kind, data) = rest.split_once(char::is_whitespace)?;
        kind.starts_with("REG_").then(|| data.trim().to_owned())
    })
}

/// Expands every `%VAR%` with `env`; `%%` stays as it is.
///
/// # Errors
/// A variable that is not set, or a `%` without its closing `%`.
pub fn expand_env(text: &str, env: &dyn Fn(&str) -> Option<String>) -> Result<String, String> {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        let end = after
            .find('%')
            .ok_or_else(|| format!("{text:?} holds a % without its closing %"))?;
        let name = &after[..end];
        if name.is_empty() {
            out.push_str("%%");
        } else {
            let value = env(name)
                .filter(|v| !v.is_empty())
                .ok_or_else(|| format!("%{name}% is not set"))?;
            out.push_str(&value);
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

/// One `[live] save_dirs` entry, expanded: placeholders, `%VAR%`, then `{GameDir}`.
///
/// # Errors
/// A placeholder whose folder is unknown, a variable that is not set, or a result that is
/// not an absolute path.
pub fn expand(
    entry: &str,
    folders: &KnownFolders,
    env: &dyn Fn(&str) -> Option<String>,
    game_dir: &Path,
) -> Result<PathBuf, String> {
    let mut text = entry.to_owned();
    for (token, folder) in [
        ("{Documents}", &folders.documents),
        ("{LocalAppData}", &folders.local_app_data),
        ("{SavedGames}", &folders.saved_games),
    ] {
        if text.contains(token) {
            let folder = folder
                .as_ref()
                .and_then(|f| f.to_str())
                .ok_or_else(|| format!("{token} is unknown on this PC"))?;
            text = text.replace(token, folder);
        }
    }
    let mut text = expand_env(&text, env)?;
    if text.contains("{GameDir}") {
        let dir = game_dir
            .to_str()
            .ok_or_else(|| "the install root is not valid UTF-8".to_owned())?;
        text = text.replace("{GameDir}", dir);
    }
    if text.contains(['{', '}']) || !looks_absolute(&text) {
        return Err(format!("{entry:?} does not expand to an absolute path"));
    }
    Ok(PathBuf::from(verbatim_separators(text)))
}

/// Windows passes a verbatim path (`\\?\`, as `canonicalize` gives) to the file
/// system as it is, so a `/` in it is no separator: the parts a mission writes with
/// `/` after such a folder get backslashes. Any other path is left as it is.
fn verbatim_separators(text: String) -> String {
    match text.strip_prefix(r"\\?\") {
        Some(rest) => format!(r"\\?\{}", rest.replace('/', "\\")),
        None => text,
    }
}

/// `base` joined with a manifest's `/`-separated relative path, one part at a time, so
/// the result has the platform's separators (a verbatim Windows base takes no `/`).
fn join_rel(base: &Path, rel: &str) -> PathBuf {
    rel.split('/')
        .fold(base.to_path_buf(), |p, part| p.join(part))
}

/// One save folder of the mission, as found now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SaveDir {
    /// As the mission gives it.
    pub given: String,
    /// As expanded, or why it could not be.
    pub expanded: Result<PathBuf, String>,
}

/// The mission's save folders, expanded.
#[must_use]
pub fn save_dirs(
    mission: &Mission,
    folders: &KnownFolders,
    env: &dyn Fn(&str) -> Option<String>,
) -> Vec<SaveDir> {
    let game_dir = mission.install_root();
    mission
        .live
        .save_dirs
        .iter()
        .map(|given| SaveDir {
            given: given.clone(),
            expanded: expand(given, folders, env, &game_dir),
        })
        .collect()
}

/// One file of a folder walk: its path relative to the folder (`/` between parts) and
/// its size.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Walked {
    rel: String,
    path: PathBuf,
    size: u64,
}

/// Every regular file below `root`, to [`MAX_DEPTH`]; links are never followed.
fn walk(root: &Path, budget: &mut usize) -> Result<Vec<Walked>, String> {
    let mut out = Vec::new();
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        let entries = std::fs::read_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        for entry in entries {
            let entry = entry.map_err(|e| format!("{}: {e}", dir.display()))?;
            let kind = entry
                .file_type()
                .map_err(|e| format!("{}: {e}", entry.path().display()))?;
            let path = entry.path();
            if kind.is_dir() {
                if depth < MAX_DEPTH {
                    stack.push((path, depth + 1));
                }
            } else if kind.is_file() {
                if *budget == 0 {
                    return Err(format!(
                        "the save folders hold more than {MAX_BACKUP_FILES} files"
                    ));
                }
                *budget -= 1;
                let size = entry
                    .metadata()
                    .map_err(|e| format!("{}: {e}", path.display()))?
                    .len();
                let rel = path
                    .strip_prefix(root)
                    .map_err(|e| e.to_string())?
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
                    .join("/");
                out.push(Walked { rel, path, size });
            }
        }
    }
    out.sort_by(|a, b| a.rel.cmp(&b.rel));
    Ok(out)
}

/// Bytes a backup of `dirs` would copy now (missing folders count nothing).
///
/// # Errors
/// A folder that is there cannot be read, or holds too many files.
pub fn measure(dirs: &[SaveDir]) -> Result<u64, String> {
    let mut budget = MAX_BACKUP_FILES;
    let mut total = 0u64;
    for d in dirs {
        if let Ok(path) = &d.expanded {
            if path.is_dir() {
                total = walk(path, &mut budget)?
                    .iter()
                    .fold(total, |t, f| t.saturating_add(f.size));
            }
        }
    }
    Ok(total)
}

/// One backed-up file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackedUpFile {
    /// Relative to its save folder, `/` between parts.
    pub path: String,
    /// Bytes.
    pub size: u64,
    /// SHA-256, lowercase hex.
    pub sha256: String,
}

/// One save folder in a backup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackedUpFolder {
    /// Its folder in the backup: `<backup-id>/<index>/`.
    pub index: usize,
    /// As the mission gives it.
    pub given: String,
    /// As expanded, when it could be.
    pub expanded: Option<String>,
    /// The folder was there.
    pub found: bool,
    /// Why nothing was copied, when nothing was.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Every file copied.
    pub files: Vec<BackedUpFile>,
}

/// A backup's `manifest.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    /// Always [`SAVE_BACKUP_SCHEMA`].
    pub schema: String,
    /// The backup.
    pub id: String,
    /// When it was made, UTC epoch milliseconds.
    pub created_ms: u64,
    /// The live session it was made for, when one asked for it.
    pub session: Option<u32>,
    /// Bytes copied.
    pub total_bytes: u64,
    /// Files copied.
    pub total_files: usize,
    /// Every save folder of the mission, in order.
    pub folders: Vec<BackedUpFolder>,
}

/// The backups' folder of a run.
#[must_use]
pub fn saves_root(dir: &RunDir) -> PathBuf {
    dir.path().join(SAVES_DIR)
}

/// Copies `from` to `to` (a new file) and returns the SHA-256 of what was copied.
fn copy_hashed(from: &Path, to: &Path) -> Result<(u64, String), String> {
    let mut src = File::open(from).map_err(|e| format!("{}: {e}", from.display()))?;
    let mut dst = File::create(to).map_err(|e| format!("{}: {e}", to.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    let mut total = 0u64;
    loop {
        let n = src
            .read(&mut buf)
            .map_err(|e| format!("{}: {e}", from.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        dst.write_all(&buf[..n])
            .map_err(|e| format!("{}: {e}", to.display()))?;
        total += n as u64;
    }
    dst.sync_all()
        .map_err(|e| format!("{}: {e}", to.display()))?;
    Ok((total, hex(&hasher.finalize())))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// SHA-256 of a file, streamed.
///
/// # Errors
/// The file cannot be read.
pub fn sha256_file(path: &Path) -> Result<String, String> {
    let mut f = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex(&hasher.finalize()))
}

/// Why a backup did not happen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackupError {
    /// The saves are over [`MAX_BACKUP_BYTES`] or [`MAX_BACKUP_FILES`]: the launch is
    /// refused.
    TooLarge(String),
    /// A file could not be read or written.
    Failed(String),
}

impl std::fmt::Display for BackupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLarge(s) | Self::Failed(s) => f.write_str(s),
        }
    }
}

/// One save folder of a backup, before the copy: its index, the folder, the files to copy
/// (none when it is not there) and why there are none.
type Planned<'a> = (usize, &'a SaveDir, Option<Vec<Walked>>, Option<String>);

/// Backs up `dirs` into a new folder of `<run>/saves/` and writes its manifest. Nothing
/// is copied when the total is over [`MAX_BACKUP_BYTES`].
///
/// # Errors
/// See [`BackupError`]. A failed backup leaves its partial folder without a manifest,
/// which `saves list` shows as incomplete.
pub fn backup(
    dir: &RunDir,
    dirs: &[SaveDir],
    session: Option<u32>,
    now_ms: u64,
) -> Result<Manifest, BackupError> {
    let failed = BackupError::Failed;
    let mut budget = MAX_BACKUP_FILES;
    let mut plan: Vec<Planned<'_>> = Vec::new();
    let mut total = 0u64;
    for (i, d) in dirs.iter().enumerate() {
        match &d.expanded {
            Err(why) => plan.push((i, d, None, Some(why.clone()))),
            Ok(path) if !path.exists() => plan.push((i, d, None, Some("not there".into()))),
            Ok(path) if !path.is_dir() => {
                plan.push((i, d, None, Some("not a folder".into())));
            }
            Ok(path) => {
                let files = walk(path, &mut budget).map_err(|e| {
                    if budget == 0 {
                        BackupError::TooLarge(e)
                    } else {
                        BackupError::Failed(e)
                    }
                })?;
                total = files.iter().fold(total, |t, f| t.saturating_add(f.size));
                plan.push((i, d, Some(files), None));
            }
        }
    }
    if total > MAX_BACKUP_BYTES {
        return Err(BackupError::TooLarge(format!(
            "the save folders hold {} MiB, over the {} MiB a backup may copy; the launch is refused",
            total >> 20,
            MAX_BACKUP_BYTES >> 20
        )));
    }

    let root = saves_root(dir);
    std::fs::create_dir_all(&root).map_err(|e| failed(format!("{}: {e}", root.display())))?;
    let mut counter = 1u32;
    let (id, folder) = loop {
        let id = run_id(now_ms, counter);
        let folder = root.join(&id);
        match std::fs::create_dir(&folder) {
            Ok(()) => break (id, folder),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && counter < 99 => {
                counter += 1;
            }
            Err(e) => return Err(failed(format!("{}: {e}", folder.display()))),
        }
    };

    let mut folders = Vec::new();
    let mut total_bytes = 0u64;
    let mut total_files = 0usize;
    for (i, d, files, note) in plan {
        let expanded = d
            .expanded
            .as_ref()
            .ok()
            .and_then(|p| p.to_str())
            .map(str::to_owned);
        let Some(files) = files else {
            folders.push(BackedUpFolder {
                index: i,
                given: d.given.clone(),
                expanded,
                found: false,
                note,
                files: Vec::new(),
            });
            continue;
        };
        let target = folder.join(i.to_string());
        std::fs::create_dir_all(&target)
            .map_err(|e| failed(format!("{}: {e}", target.display())))?;
        let mut copied = Vec::with_capacity(files.len());
        for f in files {
            let to = join_rel(&target, &f.rel);
            if let Some(parent) = to.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| failed(format!("{}: {e}", parent.display())))?;
            }
            let (size, sha256) = copy_hashed(&f.path, &to).map_err(failed)?;
            total_bytes += size;
            total_files += 1;
            copied.push(BackedUpFile {
                path: f.rel,
                size,
                sha256,
            });
        }
        folders.push(BackedUpFolder {
            index: i,
            given: d.given.clone(),
            expanded,
            found: true,
            note: None,
            files: copied,
        });
    }
    let manifest = Manifest {
        schema: SAVE_BACKUP_SCHEMA.to_owned(),
        id,
        created_ms: now_ms,
        session,
        total_bytes,
        total_files,
        folders,
    };
    write_json_atomic(&folder.join(MANIFEST_FILE), &manifest).map_err(failed)?;
    Ok(manifest)
}

/// Reads a backup's manifest.
///
/// # Errors
/// The id is not a backup's, or its manifest is missing or invalid.
pub fn read_manifest(dir: &RunDir, id: &str) -> Result<Manifest, String> {
    if !crate::rundir::id_ok(id) {
        return Err(format!("{id:?} is not a backup id"));
    }
    let path = saves_root(dir).join(id).join(MANIFEST_FILE);
    let bytes = read_limited(&path, MAX_MANIFEST_BYTES)
        .map_err(|e| format!("backup {id} has no readable manifest: {e}"))?;
    let m: Manifest =
        serde_json::from_slice(&bytes).map_err(|e| format!("{}: {e}", path.display()))?;
    if m.schema != SAVE_BACKUP_SCHEMA || m.id != id {
        return Err(format!(
            "{}: not the manifest of backup {id}",
            path.display()
        ));
    }
    Ok(m)
}

/// One backup, as `saves list` shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BackupBrief {
    /// The backup.
    pub id: String,
    /// The manifest was written: the backup finished.
    pub complete: bool,
    /// When it was made.
    pub created_ms: Option<u64>,
    /// The live session it was made for.
    pub session: Option<u32>,
    /// Files and bytes.
    pub total_files: Option<usize>,
    /// Bytes.
    pub total_bytes: Option<u64>,
    /// Save folders that were there, of all the mission named.
    pub folders_found: Option<String>,
}

/// Every backup of the run, oldest first.
///
/// # Errors
/// The backups' folder cannot be read.
pub fn list(dir: &RunDir) -> Result<Vec<BackupBrief>, String> {
    let root = saves_root(dir);
    if !root.is_dir() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for entry in std::fs::read_dir(&root).map_err(|e| format!("{}: {e}", root.display()))? {
        let entry = entry.map_err(|e| e.to_string())?;
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if !entry.file_type().is_ok_and(|t| t.is_dir()) || !crate::rundir::id_ok(&name) {
            continue;
        }
        if name.contains(".replaced-") {
            continue;
        }
        out.push(match read_manifest(dir, &name) {
            Ok(m) => BackupBrief {
                id: name,
                complete: true,
                created_ms: Some(m.created_ms),
                session: m.session,
                total_files: Some(m.total_files),
                total_bytes: Some(m.total_bytes),
                folders_found: Some(format!(
                    "{} of {}",
                    m.folders.iter().filter(|f| f.found).count(),
                    m.folders.len()
                )),
            },
            Err(_) => BackupBrief {
                id: name,
                complete: false,
                created_ms: None,
                session: None,
                total_files: None,
                total_bytes: None,
                folders_found: None,
            },
        });
    }
    out.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(out)
}

/// A relative path from a manifest, checked: plain parts only.
fn safe_rel(rel: &str) -> Result<PathBuf, String> {
    let p = Path::new(rel);
    if rel.is_empty()
        || rel.contains('\\')
        || !p.components().all(|c| matches!(c, Component::Normal(_)))
    {
        return Err(format!(
            "the manifest names {rel:?}, which is not a plain relative path"
        ));
    }
    // Rebuilt part by part, with the platform's separators.
    Ok(p.components().map(Component::as_os_str).collect())
}

/// What a restore did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Restored {
    /// The backup restored.
    pub backup: String,
    /// Files copied back.
    pub files: usize,
    /// Bytes copied back.
    pub bytes: u64,
    /// Files moved aside before they were overwritten.
    pub replaced: usize,
    /// Where they went, relative to the run folder, when any were moved.
    pub replaced_dir: Option<String>,
    /// Save folders skipped: not found when the backup was made, or not expandable.
    pub skipped: Vec<String>,
}

/// One save folder of a restore: where it goes, and each file with its copy in the backup.
type RestoreFolder<'a> = (PathBuf, Vec<(&'a BackedUpFile, PathBuf)>);

/// Copies backup `id` back into the save folders it came from.
///
/// # Errors
/// The game runs (or the process list cannot be read), the backup is incomplete or a
/// backed-up file does not match its SHA-256, a file cannot be moved or copied, or a
/// restored file does not match its SHA-256.
pub fn restore(
    dir: &RunDir,
    id: &str,
    exe_name: &str,
    processes: &dyn ProcessList,
    now_ms: u64,
) -> Result<Restored, String> {
    let running = processes.find(exe_name)?;
    if !running.is_empty() {
        return Err(format!(
            "{exe_name} runs (pid {}): close the game before restoring its saves",
            running
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    let m = read_manifest(dir, id)?;
    let backup_dir = saves_root(dir).join(id);
    // Every file of the backup first: a damaged backup restores nothing.
    let mut work: BTreeMap<usize, RestoreFolder<'_>> = BTreeMap::new();
    let mut skipped = Vec::new();
    for folder in &m.folders {
        let Some(target) = folder.expanded.as_deref().filter(|_| folder.found) else {
            skipped.push(folder.given.clone());
            continue;
        };
        if !looks_absolute(target) {
            return Err(format!(
                "the manifest's folder {target:?} is not an absolute path"
            ));
        }
        let mut files = Vec::new();
        for f in &folder.files {
            let rel = safe_rel(&f.path)?;
            let copy = backup_dir.join(folder.index.to_string()).join(&rel);
            let sha = sha256_file(&copy)?;
            if sha != f.sha256 {
                return Err(format!(
                    "backup {id} is damaged: {} does not match its SHA-256; nothing was restored",
                    f.path
                ));
            }
            files.push((f, rel));
        }
        work.insert(folder.index, (PathBuf::from(target), files));
    }

    let stamp = run_id(now_ms, 1);
    let replaced_root = saves_root(dir).join(format!("{id}.replaced-{stamp}"));
    let mut replaced = 0usize;
    let mut restored = 0usize;
    let mut bytes = 0u64;
    let mut mismatched = Vec::new();
    for (index, (target, files)) in &work {
        for (f, rel) in files {
            let dest = target.join(rel);
            if std::fs::symlink_metadata(&dest).is_ok() {
                let aside = replaced_root.join(index.to_string()).join(rel);
                if let Some(parent) = aside.parent() {
                    std::fs::create_dir_all(parent)
                        .map_err(|e| format!("{}: {e}", parent.display()))?;
                }
                move_file(&dest, &aside)?;
                replaced += 1;
            }
            if let Some(parent) = dest.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("{}: {e}", parent.display()))?;
            }
            let from = backup_dir.join(index.to_string()).join(rel);
            let (size, _) = copy_hashed(&from, &dest)?;
            bytes += size;
            restored += 1;
            if sha256_file(&dest)? != f.sha256 {
                mismatched.push(f.path.clone());
            }
        }
    }
    if !mismatched.is_empty() {
        return Err(format!(
            "restored files do not match the backup: {}",
            mismatched.join(", ")
        ));
    }
    Ok(Restored {
        backup: id.to_owned(),
        files: restored,
        bytes,
        replaced,
        replaced_dir: (replaced > 0).then(|| format!("{SAVES_DIR}/{id}.replaced-{stamp}")),
        skipped,
    })
}

/// Moves a file: a rename, or a copy and a removal across drives.
fn move_file(from: &Path, to: &Path) -> Result<(), String> {
    if std::fs::rename(from, to).is_ok() {
        return Ok(());
    }
    std::fs::copy(from, to).map_err(|e| format!("{} -> {}: {e}", from.display(), to.display()))?;
    std::fs::remove_file(from).map_err(|e| format!("{}: {e}", from.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(k: &str) -> Option<String> {
        match k {
            "USERPROFILE" => Some(r"C:\Users\player".into()),
            "APPDATA" => Some(r"C:\Users\player\AppData\Roaming".into()),
            _ => None,
        }
    }

    #[test]
    fn slashes_after_a_verbatim_folder_become_backslashes() {
        // `canonicalize` on Windows gives `\\?\` paths, in which `/` is no separator.
        let folders = KnownFolders {
            documents: Some(PathBuf::from(r"\\?\C:\Users\player\Documents")),
            ..KnownFolders::from_env(&env, None)
        };
        let game = Path::new(r"D:\Games\Game");
        let saves = expand("{Documents}/Game/Saves", &folders, &env, game).unwrap();
        assert_eq!(
            saves,
            PathBuf::from(r"\\?\C:\Users\player\Documents\Game\Saves")
        );
        // Any other path is left as the mission wrote it.
        let plain = expand(r"D:\Games\Game/Saves", &folders, &env, game).unwrap();
        assert_eq!(plain, PathBuf::from(r"D:\Games\Game/Saves"));
        // A manifest's relative path is joined part by part.
        let joined = join_rel(Path::new("base"), "a/b/c.sav");
        assert_eq!(joined, Path::new("base").join("a").join("b").join("c.sav"));
        assert_eq!(
            safe_rel("a/b/c.sav").unwrap(),
            Path::new("a").join("b").join("c.sav")
        );
    }

    #[test]
    fn placeholders_expand_like_the_selftest() {
        let folders = KnownFolders::from_env(&env, None);
        let game = Path::new(r"D:\Games\RDR2");
        let docs = expand(
            r"{Documents}\Rockstar Games\Red Dead Redemption 2\Profiles",
            &folders,
            &env,
            game,
        )
        .unwrap();
        assert_eq!(
            docs,
            PathBuf::from(
                r"C:\Users\player\Documents\Rockstar Games\Red Dead Redemption 2\Profiles"
            )
        );
        let saved = expand(
            r"{SavedGames}\CD Projekt Red\Cyberpunk 2077",
            &folders,
            &env,
            game,
        )
        .unwrap();
        assert!(saved
            .to_str()
            .unwrap()
            .starts_with(r"C:\Users\player\Saved Games"));
        let local = expand(r"{LocalAppData}\Game", &folders, &env, game).unwrap();
        assert!(local.to_str().unwrap().contains(r"AppData\Local\Game"));
        let roaming = expand(r"%APPDATA%\Game\Saves", &folders, &env, game).unwrap();
        assert_eq!(
            roaming,
            PathBuf::from(r"C:\Users\player\AppData\Roaming\Game\Saves")
        );
        let in_game = expand(r"{GameDir}\saves", &folders, &env, game).unwrap();
        assert_eq!(in_game, PathBuf::from(r"D:\Games\RDR2\saves"));
        assert!(expand(r"%NOPE%\x", &folders, &env, game).is_err());
        assert!(expand(r"relative\x", &folders, &env, game).is_err());
        let moved = KnownFolders::from_env(&env, Some(PathBuf::from(r"E:\OneDrive\Documents")));
        assert!(expand(r"{Documents}\x", &moved, &env, game)
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with(r"E:\OneDrive"));
    }

    #[test]
    fn registry_value_lines() {
        let text = "\r\nHKEY_CURRENT_USER\\Software\\...\\User Shell Folders\r\n    Personal    REG_EXPAND_SZ    %USERPROFILE%\\Documents\r\n\r\n";
        assert_eq!(
            parse_reg_value(text, "Personal").as_deref(),
            Some("%USERPROFILE%\\Documents")
        );
        assert_eq!(parse_reg_value("nothing", "Personal"), None);
    }

    #[test]
    fn manifest_paths_must_stay_inside() {
        assert!(safe_rel("a/b.sav").is_ok());
        for bad in ["", "../x", "/abs", "a/../../x", "a\\b"] {
            assert!(safe_rel(bad).is_err(), "{bad}");
        }
    }
}
