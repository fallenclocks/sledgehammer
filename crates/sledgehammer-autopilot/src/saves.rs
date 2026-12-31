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
//!   has none. An unresolved folder refuses the backup.
//! * A backup over [`MAX_BACKUP_BYTES`] refuses the launch before anything is copied.
//! * `sledgehammer-autopilot saves list` shows the backups; `saves restore --backup <id>`
//!   copies one back. A restore refuses while the game runs, copies every file it would
//!   overwrite into `<run>/saves/<backup-id>.replaced-<time>/` first, and checks every
//!   SHA-256 of the backup before it starts and of the restored files after.
//!
//! No MCP tool restores saves. Saves never leave the run folder: the content check
//! refuses them in a push ([`crate::fence::content_check`]).

use std::collections::BTreeSet;
use std::fs;
use std::fs::File;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use tempfile::NamedTempFile;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::mission::{looks_absolute, Mission};
use crate::preflight::ProcessList;
use crate::rundir::{read_limited, run_id, RunDir};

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
    // Only syntax in the mission is interpreted. A substituted directory can
    // itself contain percent signs, braces or text resembling another token.
    let mut text = String::new();
    let mut rest = entry;
    while let Some(start) = rest.find(['{', '}']) {
        text.push_str(&expand_env(&rest[..start], env)?);
        let token = &rest[start..];
        if let Some(guid) = crate::mission::literal_folder_guid(entry, token) {
            text.push_str(guid);
            rest = &token[guid.len()..];
            continue;
        }
        let end = token
            .find('}')
            .ok_or_else(|| format!("unclosed placeholder in {entry:?}"))?;
        let folder = match &token[..=end] {
            "{Documents}" => folders.documents.as_deref(),
            "{LocalAppData}" => folders.local_app_data.as_deref(),
            "{SavedGames}" => folders.saved_games.as_deref(),
            "{GameDir}" => Some(game_dir),
            _ => return Err(format!("unknown placeholder in {entry:?}")),
        }
        .and_then(Path::to_str)
        .ok_or_else(|| format!("{} is unknown on this PC", &token[..=end]))?;
        text.push_str(folder);
        rest = &token[end + 1..];
    }
    text.push_str(&expand_env(rest, env)?);
    if !looks_absolute(&text) {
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

// Hold each directory from the volume root down to the file's parent until
// the operation ends. Windows refuses directory renames/deletions while these
// handles are open. Open the reparse point itself and inspect the handle before
// using a child path. On other platforms we still recheck every path component.
#[derive(Default)]
pub(crate) struct Directories {
    #[cfg(windows)]
    held: std::collections::BTreeMap<PathBuf, File>,
}

#[cfg(windows)]
const OPEN_REPARSE_POINT: u32 = 0x0020_0000;

fn ordinary(meta: &fs::Metadata, directory: bool) -> bool {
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

impl Directories {
    fn protect(&mut self, path: &Path, create: bool) -> Result<bool, String> {
        if !path.is_absolute() || path.components().any(|c| matches!(c, Component::ParentDir)) {
            return Err(format!("unsafe directory: {}", path.display()));
        }
        for part in path.ancestors().collect::<Vec<_>>().into_iter().rev() {
            match fs::symlink_metadata(part) {
                Ok(meta) if ordinary(&meta, true) => {}
                Ok(_) => return Err(format!("unsafe directory: {}", part.display())),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    if !create {
                        return Ok(false);
                    }
                    fs::create_dir(part).map_err(|e| format!("{}: {e}", part.display()))?;
                }
                Err(e) => return Err(format!("{}: {e}", part.display())),
            }
            #[cfg(windows)]
            {
                use std::os::windows::fs::OpenOptionsExt;
                if !self.held.contains_key(part) {
                    let file = fs::OpenOptions::new()
                        .access_mode(0xA0) // FILE_TRAVERSE | FILE_READ_ATTRIBUTES
                        .share_mode(3) // FILE_SHARE_READ | FILE_SHARE_WRITE, never DELETE
                        .custom_flags(0x0200_0000 | OPEN_REPARSE_POINT) // BACKUP_SEMANTICS
                        .open(part)
                        .map_err(|e| format!("{}: {e}", part.display()))?;
                    self.held.insert(part.to_owned(), file);
                }
                let meta = self.held[part].metadata().map_err(|e| e.to_string())?;
                if !ordinary(&meta, true) {
                    return Err(format!("redirected directory: {}", part.display()));
                }
            }
        }
        checked_path(path, true)
    }

    pub(crate) fn ensure(&mut self, path: &Path) -> Result<(), String> {
        if !self.protect(path, true)? {
            return Err(format!("directory vanished: {}", path.display()));
        }
        Ok(())
    }

    pub(crate) fn require(&mut self, path: &Path) -> Result<(), String> {
        if !self.protect(path, false)? {
            return Err(format!("missing directory: {}", path.display()));
        }
        Ok(())
    }
}

fn open_regular(path: &Path) -> Result<File, String> {
    checked_path(path, false)?;
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(OPEN_REPARSE_POINT);
    }
    let file = options
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if !ordinary(&file.metadata().map_err(|e| e.to_string())?, false) {
        return Err(format!("unsafe save file: {}", path.display()));
    }
    Ok(file)
}

// Check every existing component, including ancestors of missing folders.
// On Windows a junction or other reparse point need not be a symlink.
pub(crate) fn checked_path(path: &Path, directory: bool) -> Result<bool, String> {
    if !path.is_absolute() || path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(format!("unsafe path: {}", path.display()));
    }
    let mut exists = true;
    for part in path.ancestors().collect::<Vec<_>>().into_iter().rev() {
        let meta = match fs::symlink_metadata(part) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                exists = false;
                continue;
            }
            Err(e) => return Err(format!("{}: {e}", part.display())),
        };
        if !ordinary(&meta, part != path || directory) {
            return Err(format!("unexpected file type: {}", part.display()));
        }
    }
    Ok(exists)
}

/// Every regular file below `root`, to [`MAX_DEPTH`]; links are never followed.
fn walk(root: &Path, budget: &mut usize, pins: &mut Directories) -> Result<Vec<Walked>, String> {
    let mut out = Vec::new();
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        pins.require(&dir)?;
        let entries = std::fs::read_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        for entry in entries {
            let entry = entry.map_err(|e| format!("{}: {e}", dir.display()))?;
            let kind = entry
                .file_type()
                .map_err(|e| format!("{}: {e}", entry.path().display()))?;
            let path = entry.path();
            safe_rel(entry.file_name().to_str().ok_or("non-UTF-8 save entry")?)?;
            if kind.is_dir() {
                if depth >= MAX_DEPTH {
                    return Err(format!(
                        "save tree exceeds depth {MAX_DEPTH}: {}",
                        path.display()
                    ));
                }
                checked_path(&path, true)?;
                stack.push((path, depth + 1));
            } else if kind.is_file() {
                checked_path(&path, false)?;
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
                safe_rel(&rel)?;
                if join_rel(root, &rel) != path {
                    return Err("save path cannot be represented in the manifest".into());
                }
                out.push(Walked { rel, path, size });
            } else {
                return Err(format!("unsupported save entry: {}", path.display()));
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
        let path = d.expanded.as_ref().map_err(Clone::clone)?;
        if checked_path(path, true)? {
            total = walk(path, &mut budget, &mut Directories::default())?
                .iter()
                .fold(total, |t, f| t.saturating_add(f.size));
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
    let mut src = open_regular(from)?;
    if checked_path(to, false)? {
        return Err(format!("copy target exists: {}", to.display()));
    }
    let mut dst = File::create_new(to).map_err(|e| format!("{}: {e}", to.display()))?;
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
    let mut f = open_regular(path)?;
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
    let mut pins = Directories::default();
    check_roots(dir, dirs, &mut pins).map_err(failed)?;
    let mut destinations = BTreeSet::new();
    let mut budget = MAX_BACKUP_FILES;
    let mut plan: Vec<Planned<'_>> = Vec::new();
    let mut total = 0u64;
    for (i, d) in dirs.iter().enumerate() {
        match &d.expanded {
            Err(why) => return Err(failed(why.clone())),
            Ok(path) if !checked_path(path, true).map_err(failed)? => {
                plan.push((i, d, None, Some("not there".into())))
            }
            Ok(path) => {
                let files = walk(path, &mut budget, &mut pins).map_err(|e| {
                    if budget == 0 {
                        BackupError::TooLarge(e)
                    } else {
                        BackupError::Failed(e)
                    }
                })?;
                for file in &files {
                    reserve_destination(&mut destinations, &file.path).map_err(failed)?;
                }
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
    pins.ensure(&root).map_err(failed)?;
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

    pins.require(&folder).map_err(failed)?;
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
        pins.ensure(&target).map_err(failed)?;
        let mut copied = Vec::with_capacity(files.len());
        for f in files {
            let to = join_rel(&target, &f.rel);
            if let Some(parent) = to.parent() {
                pins.ensure(parent).map_err(failed)?;
            }
            let (size, sha256) = copy_hashed(&f.path, &to).map_err(failed)?;
            if size != f.size || sha256_file(&to).map_err(failed)? != sha256 {
                return Err(failed(format!(
                    "save changed or copy failed: {}",
                    f.path.display()
                )));
            }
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
    let encoded = serde_json::to_vec_pretty(&manifest).map_err(|e| failed(e.to_string()))?;
    if encoded.len() as u64 >= MAX_MANIFEST_BYTES {
        return Err(failed("save manifest exceeds its read limit".into()));
    }
    pins.require(&folder).map_err(failed)?;
    let manifest_path = folder.join(MANIFEST_FILE);
    if checked_path(&manifest_path, false).map_err(failed)? {
        return Err(failed("manifest already exists".into()));
    }
    crate::rundir::write_atomic(&manifest_path, &encoded).map_err(failed)?;
    Ok(manifest)
}

/// Reads a backup's manifest.
///
/// # Errors
/// The id is not a backup's, or its manifest is missing or invalid.
pub fn read_manifest(dir: &RunDir, id: &str) -> Result<Manifest, String> {
    if !crate::rundir::id_ok(id) || id.ends_with('.') {
        return Err(format!("{id:?} is not a backup id"));
    }
    let path = saves_root(dir).join(id).join(MANIFEST_FILE);
    checked_path(&path, false)?;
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
        || rel.contains(['\\', ':', '<', '>', '"', '|', '?', '*'])
        || rel.chars().any(char::is_control)
        || rel.split('/').count() > MAX_DEPTH + 1
        || rel.split('/').any(|part| {
            let stem = part
                .split('.')
                .next()
                .unwrap_or_default()
                .trim_end()
                .to_uppercase();
            part.is_empty()
                || part.ends_with(['.', ' '])
                || matches!(
                    stem.as_str(),
                    "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
                )
                || ["COM", "LPT"].iter().any(|p| {
                    stem.strip_prefix(p).is_some_and(|n| {
                        n.chars().count() == 1 && "0123456789\u{b9}\u{b2}\u{b3}".contains(n)
                    })
                })
        })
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

// Normalize aliases in the existing prefix even if the save itself is missing.
fn destination_key(path: &Path) -> Result<PathBuf, String> {
    for prefix in path.ancestors() {
        match fs::canonicalize(prefix) {
            Ok(base) => {
                let suffix = path.strip_prefix(prefix).map_err(|e| e.to_string())?;
                let full = if suffix.as_os_str().is_empty() {
                    base
                } else {
                    base.join(suffix)
                };
                return Ok(PathBuf::from(
                    full.to_str().ok_or("non-UTF-8 save path")?.to_uppercase(),
                ));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("{}: {e}", prefix.display())),
        }
    }
    Err(format!("no existing ancestor of {}", path.display()))
}

fn reserve_destination(used: &mut BTreeSet<PathBuf>, path: &Path) -> Result<(), String> {
    let key = destination_key(path)?;
    if key.ancestors().any(|p| used.contains(p))
        || used
            .range(key.clone()..)
            .next()
            .is_some_and(|p| p.starts_with(&key))
    {
        return Err(format!("overlapping save destination: {}", path.display()));
    }
    used.insert(key);
    Ok(())
}

// The run and every save tree must be disjoint, even if a tree does not yet exist.
fn check_roots(dir: &RunDir, dirs: &[SaveDir], pins: &mut Directories) -> Result<(), String> {
    let mut used = BTreeSet::new();
    pins.require(dir.path())?;
    reserve_destination(&mut used, dir.path())?;
    for d in dirs {
        let root = d.expanded.as_ref().map_err(Clone::clone)?;
        for c in root.components() {
            if let Component::Normal(part) = c {
                safe_rel(part.to_str().ok_or("non-UTF-8 save folder")?)?;
            }
        }
        pins.protect(root, false)?;
        reserve_destination(&mut used, root)?;
    }
    Ok(())
}

struct Replacement {
    dest: PathBuf,
    source: PathBuf,
    aside: PathBuf,
    hash: String,
    original: Option<String>,
}

fn verify(path: &Path, hash: &str) -> Result<(), String> {
    if !checked_path(path, false)? || sha256_file(path)? != hash {
        return Err(format!("{} does not match its SHA-256", path.display()));
    }
    Ok(())
}

// A sibling temporary file keeps the final rename atomic even across volumes.
fn stage(
    source: &Path,
    dest: &Path,
    hash: &str,
    pins: &mut Directories,
) -> Result<NamedTempFile, String> {
    let parent = dest.parent().ok_or("no save parent")?;
    pins.require(source.parent().ok_or("no source parent")?)?;
    pins.ensure(parent)?;
    let mut temp = NamedTempFile::new_in(parent).map_err(|e| e.to_string())?;
    let mut src = open_regular(source)?;
    std::io::copy(&mut src, &mut temp).map_err(|e| e.to_string())?;
    temp.as_file().sync_all().map_err(|e| e.to_string())?;
    verify(temp.path(), hash)?;
    Ok(temp)
}

impl Replacement {
    fn check_original(&self) -> Result<(), String> {
        match &self.original {
            Some(hash) => verify(&self.dest, hash),
            None if checked_path(&self.dest, false)? => {
                Err(format!("{} appeared during restore", self.dest.display()))
            }
            None => Ok(()),
        }
    }

    fn undo(&self, pins: &mut Directories) -> Result<(), String> {
        verify(&self.dest, &self.hash).map_err(|e| format!("rollback conflict: {e}"))?;
        if let Some(hash) = &self.original {
            verify(&self.aside, hash)?;
            let original = stage(&self.aside, &self.dest, hash, pins)?;
            self.restore_original(original, hash)
        } else {
            fs::remove_file(&self.dest).map_err(|e| e.to_string())
        }
    }

    fn restore_original(&self, original: NamedTempFile, hash: &str) -> Result<(), String> {
        verify(original.path(), hash)?;
        // Staging may take a long time. Never overwrite a newer save on rollback.
        verify(&self.dest, &self.hash).map_err(|e| format!("rollback conflict: {e}"))?;
        original.persist(&self.dest).map_err(|e| e.to_string())?;
        verify(&self.dest, hash)
    }
}

fn commit(
    work: &[Replacement],
    staged: impl IntoIterator<Item = NamedTempFile>,
    recovery: &Path,
    pins: &mut Directories,
) -> Result<(), String> {
    let mut done = 0;
    let result = (|| {
        for (item, temp) in work.iter().zip(staged) {
            pins.require(item.dest.parent().ok_or("no destination parent")?)?;
            verify(temp.path(), &item.hash)?;
            if let Some(hash) = &item.original {
                verify(&item.aside, hash)?;
            }
            item.check_original()?;
            if item.original.is_some() {
                temp.persist(&item.dest)
            } else {
                temp.persist_noclobber(&item.dest)
            }
            .map_err(|e| format!("{}: {e}", item.dest.display()))?;
            done += 1;
            verify(&item.dest, &item.hash)?;
        }
        Ok(())
    })();
    if let Err(error) = result {
        let mut failures = Vec::new();
        for item in work[..done].iter().rev() {
            if let Err(e) = item.undo(pins) {
                failures.push(format!("{}: {e}", item.dest.display()));
            }
        }
        if !failures.is_empty() {
            return Err(format!(
                "{error}; rollback failed: {}; recover originals from {}",
                failures.join(", "),
                recovery.display()
            ));
        }
        return Err(error);
    }
    Ok(())
}

fn require_closed(processes: &dyn ProcessList, exe_name: &str) -> Result<(), String> {
    if !processes.find(exe_name)?.is_empty() {
        return Err(format!(
            "{exe_name} runs: close the game before restoring its saves"
        ));
    }
    Ok(())
}

/// Restore only to folders independently expanded from the owner's mission.
///
/// # Errors
/// Refuses an active session, unsafe paths, incomplete backups or failed copies.
pub fn restore(
    dir: &RunDir,
    id: &str,
    dirs: &[SaveDir],
    exe_name: &str,
    processes: &dyn ProcessList,
    now_ms: u64,
) -> Result<Restored, String> {
    let mut pins = Directories::default();
    check_roots(dir, dirs, &mut pins)?;
    let live = crate::live_session::live_dir(dir);
    let lock = live.join(crate::live_session::SESSION_LOCK_FILE);
    checked_path(&lock, false)?;
    pins.ensure(&live)?;
    let _lock = crate::rundir::try_lock_at(&lock)?.ok_or("a live session or restore is active")?;
    require_closed(processes, exe_name)?;
    if !crate::rundir::id_ok(id) || id.ends_with('.') {
        return Err("invalid backup ID".into());
    }
    pins.require(&saves_root(dir).join(id))?;
    let m = read_manifest(dir, id)?;
    if m.folders.len() != dirs.len()
        || m.total_files > MAX_BACKUP_FILES
        || m.total_bytes > MAX_BACKUP_BYTES
    {
        return Err("unexpected backup folders or totals".into());
    }
    let stamp = run_id(now_ms, 1);
    let root = saves_root(dir);
    let backup = root.join(id);
    let recovery = root.join(format!("{id}.replaced-{stamp}"));
    let mut skipped = Vec::new();
    let mut work = Vec::new();
    let mut destinations = BTreeSet::new();
    let mut bytes = 0u64;
    for (i, (folder, d)) in m.folders.iter().zip(dirs).enumerate() {
        let target = d.expanded.as_ref().map_err(Clone::clone)?;
        if folder.index != i
            || folder.given != d.given
            || folder.expanded.as_deref() != target.to_str()
            || !target.is_absolute()
            || target.to_str().is_none()
            || !folder.found && !folder.files.is_empty()
        {
            return Err("backup folder does not match the mission".into());
        }
        if !folder.found {
            skipped.push(d.given.clone());
            continue;
        }
        let copies = backup.join(i.to_string());
        if !checked_path(&copies, true)? {
            return Err("missing backup folder".into());
        }
        let mut budget = MAX_BACKUP_FILES;
        let listing = walk(&copies, &mut budget, &mut pins)?;
        if listing.len() != folder.files.len() {
            return Err("incomplete backup file list".into());
        }
        for (f, actual) in folder.files.iter().zip(listing) {
            let rel = safe_rel(&f.path)?;
            let dest = target.join(&rel);
            if actual.rel != f.path || actual.size != f.size {
                return Err("backup file list or size changed before SHA-256 verification".into());
            }
            bytes = bytes.saturating_add(f.size);
            if bytes > MAX_BACKUP_BYTES || work.len() >= MAX_BACKUP_FILES {
                return Err("backup exceeds limits".into());
            }
            verify(&actual.path, &f.sha256)?;
            let exists = checked_path(&dest, false)?;
            reserve_destination(&mut destinations, &dest)?;
            let original = exists.then(|| sha256_file(&dest)).transpose()?;
            work.push(Replacement {
                dest,
                source: actual.path,
                aside: recovery.join(i.to_string()).join(rel),
                hash: f.sha256.clone(),
                original,
            });
        }
    }
    if bytes != m.total_bytes || work.len() != m.total_files {
        return Err("backup totals disagree".into());
    }
    let replaced = work.iter().filter(|r| r.original.is_some()).count();
    if replaced > 0 {
        pins.require(&root)?;
        fs::create_dir(&recovery).map_err(|e| format!("{}: {e}", recovery.display()))?;
        pins.require(&recovery)?;
    }
    let mut staged = Vec::new();
    for item in &work {
        staged.push(stage(&item.source, &item.dest, &item.hash, &mut pins)?);
        if let Some(hash) = &item.original {
            let parent = item.aside.parent().ok_or("no recovery parent")?;
            pins.ensure(parent)?;
            copy_hashed(&item.dest, &item.aside)?;
            verify(&item.aside, hash)?;
        }
    }
    require_closed(processes, exe_name)?;
    commit(&work, staged, &recovery, &mut pins)?;
    Ok(Restored {
        backup: id.to_owned(),
        files: work.len(),
        bytes,
        replaced,
        replaced_dir: (replaced > 0).then(|| format!("{SAVES_DIR}/{id}.replaced-{stamp}")),
        skipped,
    })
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
    fn substituted_directories_are_literal() {
        let tmp = tempfile::tempdir().unwrap();
        let parent = tmp.path().join("user-{literal}-%OTHER%-{GameDir}");
        fs::create_dir(&parent).unwrap();
        let folders = KnownFolders {
            documents: Some(parent.clone()),
            ..Default::default()
        };
        for entry in ["{Documents}/Saves", "{GameDir}/Saves", "%BASE%/Saves"] {
            let result = expand(
                entry,
                &folders,
                &|key| (key == "BASE").then(|| parent.display().to_string()),
                &parent,
            )
            .unwrap();
            assert_eq!(result, parent.join("Saves"));
        }
        for bad in [
            "{GameDir}/{Unknown}",
            "{Documents}/oops}",
            "{Documents}/{",
            "{GameDir}/%MISSING%",
        ] {
            assert!(expand(bad, &folders, &|_| None, &parent).is_err());
        }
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
        for bad in [
            "",
            "../x",
            "/abs",
            "a/../../x",
            "a\\b",
            "a//b",
            "a/./b",
            "slot:stream",
            "NUL.sav",
            "x.",
            "x ",
        ] {
            assert!(safe_rel(bad).is_err(), "{bad}");
        }
    }

    struct StartsOnSecondCheck(std::cell::Cell<bool>);
    impl ProcessList for StartsOnSecondCheck {
        fn find(&self, _: &str) -> Result<Vec<u32>, String> {
            Ok(if self.0.replace(true) {
                vec![1]
            } else {
                vec![]
            })
        }
    }

    #[test]
    fn trusted_roots_lock_and_final_process_check_protect_saves() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = RunDir::create(tmp.path(), None).unwrap();
        let root = tmp.path().join("player");
        fs::create_dir(&root).unwrap();
        let save = root.join("one");
        fs::write(&save, "old").unwrap();
        let dirs = [SaveDir {
            given: "player".into(),
            expanded: Ok(root),
        }];
        let mut m = backup(&dir, &dirs, None, 1).unwrap();
        fs::write(&save, "current").unwrap();
        let restore_error = || {
            restore(
                &dir,
                &m.id,
                &dirs,
                "fixture",
                &StartsOnSecondCheck(false.into()),
                2,
            )
            .unwrap_err()
        };
        let live = crate::live_session::live_dir(&dir);
        fs::create_dir_all(&live).unwrap();
        let lock = crate::rundir::try_lock_at(&live.join(crate::live_session::SESSION_LOCK_FILE))
            .unwrap()
            .unwrap();
        assert!(restore_error().contains("active"));
        drop(lock);
        assert!(restore_error().contains("close the game"));
        let manifest = saves_root(&dir).join(&m.id).join(MANIFEST_FILE);
        m.folders[0].expanded = Some(tmp.path().display().to_string());
        crate::rundir::write_json_atomic(&manifest, &m).unwrap();
        assert!(restore_error().contains("mission"));
        assert_eq!(fs::read(save).unwrap(), b"current");
        assert!(!tmp.path().join("one").exists());
    }

    #[test]
    fn refuses_non_directory_and_excessive_depth() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("saves");
        let dirs = [SaveDir {
            given: "saves".into(),
            expanded: Ok(root.clone()),
        }];
        fs::write(&root, "file").unwrap();
        assert!(measure(&dirs).is_err());
        fs::remove_file(&root).unwrap();
        let deep = (0..=MAX_DEPTH).fold(root, |p, _| p.join("a"));
        fs::create_dir_all(deep).unwrap();
        assert!(measure(&dirs).unwrap_err().contains("depth"));
    }

    #[test]
    fn interrupted_commit_rolls_back_or_reports_a_conflict() {
        for conflict in [false, true] {
            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path();
            let first = root.join("one");
            let aside = root.join("original");
            let source = root.join("backup");
            fs::write(&first, "current").unwrap();
            fs::write(&source, "old").unwrap();
            fs::copy(&first, &aside).unwrap();
            let hash = sha256_file(&source).unwrap();
            let second = root.join("two");
            let work = [
                Replacement {
                    dest: first.clone(),
                    aside: aside.clone(),
                    original: Some(sha256_file(&first).unwrap()),
                    source: source.clone(),
                    hash: hash.clone(),
                },
                Replacement {
                    dest: second.clone(),
                    aside,
                    original: None,
                    source: source.clone(),
                    hash: hash.clone(),
                },
            ];
            let mut pins = Directories::default();
            let staged = vec![
                stage(&source, &first, &hash, &mut pins).unwrap(),
                stage(&source, &second, &hash, &mut pins).unwrap(),
            ];
            fs::write(&second, "appeared").unwrap();
            // Simulate an external write between the first and second rename.
            let staged = staged.into_iter().enumerate().map(|(i, temp)| {
                if i == 1 && conflict {
                    fs::write(&first, "newer").unwrap();
                }
                temp
            });
            let err = commit(&work, staged, root, &mut pins).unwrap_err();
            assert_eq!(fs::read(second).unwrap(), b"appeared");
            if conflict {
                assert!(
                    err.contains("rollback failed") && err.contains(&root.display().to_string())
                );
                assert_eq!(fs::read(&first).unwrap(), b"newer");
                assert_eq!(fs::read(&work[0].aside).unwrap(), b"current");
            } else {
                assert_eq!(fs::read(first).unwrap(), b"current");
            }
        }
    }

    #[test]
    fn refuses_overlapping_roots_before_copying() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = RunDir::create(tmp.path(), None).unwrap();
        let root = tmp.path().join("saves");
        fs::create_dir(&root).unwrap();
        let save = |p: PathBuf| SaveDir {
            given: p.display().to_string(),
            expanded: Ok(p),
        };
        for other in [
            root.clone(),
            root.join("missing"),
            tmp.path().join("SAVES"),
            tmp.path().to_owned(),
            dir.path().join("nested"),
        ] {
            let dirs = [save(root.clone()), save(other)];
            assert!(backup(&dir, &dirs, None, 1).is_err());
            assert!(!saves_root(&dir).exists());
        }
    }

    #[test]
    fn rollback_refuses_a_save_changed_while_staging() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let dest = root.join("save");
        let aside = root.join("original");
        fs::write(&dest, "restored").unwrap();
        fs::write(&aside, "original").unwrap();
        let item = Replacement {
            dest: dest.clone(),
            aside: aside.clone(),
            source: root.join("backup"),
            hash: sha256_file(&dest).unwrap(),
            original: Some(sha256_file(&aside).unwrap()),
        };
        let hash = item.original.as_deref().unwrap();
        let mut pins = Directories::default();
        let temp = stage(&aside, &dest, hash, &mut pins).unwrap();
        fs::write(&dest, "newer").unwrap();
        assert!(item
            .restore_original(temp, hash)
            .unwrap_err()
            .contains("conflict"));
        assert_eq!(fs::read(dest).unwrap(), b"newer");
        assert_eq!(fs::read(aside).unwrap(), b"original");
    }

    #[test]
    fn unsafe_parents_are_rejected_before_writing() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let file = root.join("file");
        fs::write(&file, "keep").unwrap();
        let mut pins = Directories::default();
        assert!(pins.ensure(&file.join("child")).is_err());
        assert_eq!(fs::read(&file).unwrap(), b"keep");
        let outside = root.join("outside");
        fs::create_dir(&outside).unwrap();
        let link = root.join("redirected");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        #[cfg(windows)]
        if let Err(e) = std::os::windows::fs::symlink_dir(&outside, &link) {
            if e.raw_os_error() == Some(1314) {
                return;
            }
            panic!("{e}");
        }
        assert!(pins.ensure(&link.join("child")).is_err());
        assert!(!outside.join("child").exists());
    }

    #[cfg(windows)]
    #[test]
    fn staged_parent_cannot_be_moved_before_commit() {
        let tmp = tempfile::tempdir().unwrap();
        let parent = tmp.path().join("player");
        let src = tmp.path().join("backup");
        fs::write(&src, "saved").unwrap();
        let mut pins = Directories::default();
        let temp = stage(
            &src,
            &parent.join("save"),
            &sha256_file(&src).unwrap(),
            &mut pins,
        )
        .unwrap();
        let moved = tmp.path().join("moved");
        assert!(fs::rename(&parent, &moved).is_err());
        drop(temp);
        drop(pins);
        fs::rename(parent, moved).unwrap();
    }
}
