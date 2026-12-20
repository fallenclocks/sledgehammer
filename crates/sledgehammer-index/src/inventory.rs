//! Read-only installation inventory. Only candidate modules need a header read.
//! The caller keeps the installation quiescent during scanning and indexing.
//! All paths in the inventory are private, relative to the selected root.

use std::collections::BTreeSet;
use std::fs::{self, File, Metadata};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

/// File classification before parsing the full contents.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// Candidate main executable.
    Exe,
    /// Candidate library.
    Dll,
    /// Potential input to a metadata reader.
    Metadata,
    /// Container identified by extension. Its members are never unpacked.
    Archive,
    /// Unknown extension, link or special file.
    Unsupported,
    /// Could not inspect this item.
    Inaccessible,
}

impl Kind {
    /// An EXE or DLL. Check [`Entry::reason`] before reading it.
    #[must_use]
    pub const fn is_module(self) -> bool {
        matches!(self, Self::Exe | Self::Dll)
    }
}

/// Why an entry was skipped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    /// No reader for this file type.
    NoReader,
    /// Link or Windows reparse point.
    Link,
    /// Device, socket or other non-regular file.
    SpecialFile,
    /// A path component cannot be represented in JSON.
    InvalidPath,
    /// Could not list a directory, read attributes or read a header.
    ReadError,
    /// Truncated or unrecognized executable header.
    InvalidHeader,
    /// This module is not x64 PE32+.
    UnsupportedArchitecture,
}

impl Reason {
    /// Whether to count this as a failure instead of an intentional skip.
    #[must_use]
    pub const fn is_failure(self) -> bool {
        matches!(
            self,
            Self::InvalidHeader | Self::InvalidPath | Self::ReadError
        )
    }
}

/// One source or a skipped item encountered during traversal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    /// Root-relative path. For unreadable names this identifies the containing directory.
    pub path: PathBuf,
    /// File classification.
    pub kind: Kind,
    /// File length in bytes, or zero if unavailable.
    pub size: u64,
    /// Set when the indexer should skip this entry.
    pub reason: Option<Reason>,
}

impl Entry {
    fn inaccessible(path: PathBuf, reason: Reason) -> Self {
        Self {
            path,
            kind: Kind::Inaccessible,
            size: 0,
            reason: Some(reason),
        }
    }
}

/// Internal cross-crate helper: true when file metadata represents a symlink or reparse point.
#[doc(hidden)]
#[cfg(windows)]
pub fn linked(meta: &Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

/// Internal cross-crate helper: true when file metadata represents a symlink or reparse point.
#[doc(hidden)]
#[cfg(not(windows))]
pub fn linked(meta: &Metadata) -> bool {
    meta.is_symlink()
}

/// Open a previously inventoried regular file read-only, checking each component
/// again in case a directory or file was replaced since traversal.
///
/// # Errors
/// Returns an error for unsafe paths, links, special files and I/O failures.
pub fn open_file(root: &Path, relative: &Path) -> io::Result<File> {
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a regular file under the installation root",
        )
    };
    let mut path = root.to_owned();
    let mut meta = fs::symlink_metadata(root)?;
    if linked(&meta) || !meta.is_dir() {
        return Err(invalid());
    }
    for component in relative.components() {
        let Component::Normal(name) = component else {
            return Err(invalid());
        };
        path.push(name);
        meta = fs::symlink_metadata(&path)?;
        if linked(&meta) {
            return Err(invalid());
        }
    }
    if !meta.is_file() {
        return Err(invalid());
    }
    File::open(path)
}

// Read at most 90 bytes. Seeking to the PE offset avoids allocating a buffer
// based on an untrusted file length. Full section validation belongs to PeImage.
fn header(mut file: File) -> io::Result<Option<Reason>> {
    let mut dos = [0; 64];
    file.read_exact(&mut dos)?;
    if &dos[..2] != b"MZ" {
        return Ok(Some(Reason::InvalidHeader));
    }
    let offset = u32::from_le_bytes([dos[60], dos[61], dos[62], dos[63]]);
    file.seek(SeekFrom::Start(u64::from(offset)))?;
    let mut pe = [0; 26];
    file.read_exact(&mut pe)?;
    if &pe[..4] != b"PE\0\0" {
        return Ok(Some(Reason::InvalidHeader));
    }
    if pe[4..6] != 0x8664u16.to_le_bytes() || pe[24..26] != 0x020bu16.to_le_bytes() {
        return Ok(Some(Reason::UnsupportedArchitecture));
    }
    Ok(None)
}

fn classify(root: &Path, relative: &Path) -> (Kind, Option<Reason>) {
    let ext = relative
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let kind = match ext.as_str() {
        "exe" => Kind::Exe,
        "dll" => Kind::Dll,
        "json" | "jsonl" | "xml" | "ini" | "csv" | "toml" | "yaml" | "yml" => Kind::Metadata,
        "zip" | "pak" | "rar" | "7z" | "rpf" | "arc" | "bundle" => Kind::Archive,
        _ => Kind::Unsupported,
    };
    match kind {
        Kind::Exe | Kind::Dll => match open_file(root, relative).and_then(header) {
            Ok(reason) => (kind, reason),
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                (kind, Some(Reason::InvalidHeader))
            }
            Err(_) => (Kind::Inaccessible, Some(Reason::ReadError)),
        },
        Kind::Metadata => (kind, None),
        _ => (kind, Some(Reason::NoReader)),
    }
}

/// Inventory a directory in path order, omitting the project output subtree.
/// The output directory need not exist. Links and reparse points are recorded
/// but never traversed. Child I/O failures do not discard successful entries.
///
/// # Errors
/// The root is linked, unreadable or not a directory, or the output cannot be
/// distinguished from the installation root.
pub fn scan(root: &Path, output: &Path) -> Result<Vec<Entry>, String> {
    let meta = fs::symlink_metadata(root).map_err(|e| format!("installation root: {e}"))?;
    if linked(&meta) || !meta.is_dir() {
        return Err("expected an installation directory without a link or reparse point".into());
    }
    let root = root
        .canonicalize()
        .map_err(|e| format!("installation root: {e}"))?;
    let output = match output.canonicalize() {
        Ok(path) if path == root => return Err("output cannot be the installation root".into()),
        Ok(path) => Some(path),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(format!("project output: {e}")),
    };
    let mut pending = BTreeSet::from([PathBuf::new()]);
    let mut entries = Vec::new();
    while let Some(path) = pending.pop_first() {
        let full = root.join(&path);
        if output.as_ref() == Some(&full) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&full) else {
            entries.push(Entry::inaccessible(path, Reason::ReadError));
            continue;
        };
        let (kind, reason) = if linked(&meta) {
            (Kind::Unsupported, Some(Reason::Link))
        } else if meta.is_dir() {
            let children = match fs::read_dir(full) {
                Ok(children) => children,
                Err(e) if path.as_os_str().is_empty() => {
                    return Err(format!("installation root: {e}"))
                }
                Err(_) => {
                    entries.push(Entry::inaccessible(path, Reason::ReadError));
                    continue;
                }
            };
            for child in children {
                match child {
                    Ok(child) if child.file_name().to_str().is_some() => {
                        pending.insert(path.join(child.file_name()));
                    }
                    Ok(_) => entries.push(Entry::inaccessible(path.clone(), Reason::InvalidPath)),
                    Err(_) => entries.push(Entry::inaccessible(path.clone(), Reason::ReadError)),
                }
            }
            continue;
        } else if meta.is_file() {
            classify(&root, &path)
        } else {
            (Kind::Unsupported, Some(Reason::SpecialFile))
        };
        entries.push(Entry {
            path,
            kind,
            size: meta.len(),
            reason,
        });
    }
    Ok(entries)
}

fn relative_exe<'a>(root: &Path, exe: &'a Path) -> Result<&'a Path, String> {
    if !exe.is_absolute() {
        return Ok(exe);
    }
    let root = std::path::absolute(root).map_err(|e| format!("installation root: {e}"))?;
    exe.strip_prefix(root)
        .map_err(|_| "--exe must be inside the installation".into())
}

// Reuse traversal's component and PE checks without listing any directories.
pub(crate) fn single_exe(root: &Path, exe: &Path) -> Result<Entry, String> {
    let path = relative_exe(root, exe)?;
    if path.to_str().is_none_or(|s| s.contains(':'))
        || !path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
    {
        return Err("--exe-only requires a regular .exe under the installation".into());
    }
    let file = open_file(root, path).map_err(|e| format!("--exe: {e}"))?;
    let size = file.metadata().map_err(|e| format!("--exe: {e}"))?.len();
    if header(file)
        .map_err(|e| format!("--exe header: {e}"))?
        .is_some()
    {
        return Err("--exe must select a compatible x64 executable".into());
    }
    Ok(Entry {
        path: path.to_owned(),
        kind: Kind::Exe,
        size,
        reason: None,
    })
}

/// Choose a single eligible executable, returning its root-relative path.
/// Explicit choices can be absolute or relative to the installation.
///
/// # Errors
/// The requested path is not an eligible EXE, or a choice is missing when
/// there is no unique candidate.
pub fn select_exe(root: &Path, entries: &[Entry], exe: Option<&Path>) -> Result<PathBuf, String> {
    let choices: Vec<_> = entries
        .iter()
        .filter(|e| e.kind == Kind::Exe && e.reason.is_none())
        .map(|e| e.path.as_path())
        .collect();
    if let Some(exe) = exe {
        let relative = relative_exe(root, exe)?;
        if choices.contains(&relative) {
            return Ok(relative.to_owned());
        }
        return Err("--exe must select an eligible executable from the installation".into());
    }
    match choices.as_slice() {
        [only] => Ok(only.to_path_buf()),
        [] => Err("no eligible x64 EXE found in the installation".into()),
        _ => {
            let names: Vec<_> = choices.iter().map(|p| p.display().to_string()).collect();
            Err(format!(
                "multiple executables, select one with --exe: {}",
                names.join(", ")
            ))
        }
    }
}

mod game;
pub use game::{game_selection, GameCandidate, GameSelection};
