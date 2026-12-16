//! Opt-in developer-only managed Ghidra + Temurin JDK 25 toolchain.
//!
//! Keeps decompiler/JDK installations strictly outside the player build and
//! outside the repository. Downloads are explicitly opt-in (`toolchain install`),
//! HTTPS-only, size- and SHA-256-verified in pure Rust before extraction, safely
//! extracted against Zip-Slip / Tar-Slip / zip-bombs, and atomically published.
//!
//! Resolution honors `SLEDGEHAMMER_GHIDRA_HOME` and `SLEDGEHAMMER_JAVA_HOME`
//! independently over managed installations under `SLEDGEHAMMER_TOOLS_DIR` (or
//! the OS local user data directory).

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File};
use std::io::{BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sledgehammer_scan::is_valid_sha256;
use tempfile::{Builder, NamedTempFile};

/// Schema identifier written to `<tools_dir>/manifest.json`.
pub const TOOLCHAIN_MANIFEST_SCHEMA: &str = "sledgehammer.toolchain/1";

/// Minimum required Java major version for the pinned Ghidra release.
pub const REQUIRED_JAVA_MAJOR: u32 = 25;

/// Environment variable overriding the managed tools root directory.
pub const TOOLS_DIR_ENV: &str = "SLEDGEHAMMER_TOOLS_DIR";

/// Environment variable overriding the resolved Ghidra installation directory.
pub const GHIDRA_HOME_ENV: &str = "SLEDGEHAMMER_GHIDRA_HOME";

/// Environment variable overriding the resolved JDK installation directory.
pub const JAVA_HOME_ENV: &str = "SLEDGEHAMMER_JAVA_HOME";

/// Maximum total uncompressed bytes accepted from one archive (4 GiB).
pub const MAX_ARCHIVE_UNCOMPRESSED_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// Maximum member count accepted from one archive.
pub const MAX_ARCHIVE_ENTRIES: usize = 100_000;

const GHIDRA_VERSION: &str = "12.2";
const GHIDRA_FILENAME: &str = "ghidra_12.2_PUBLIC_20261016.zip";
const GHIDRA_URL: &str =
    "https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.2_build/ghidra_12.2_PUBLIC_20261016.zip";
const GHIDRA_SHA256: &str = "2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67";
const GHIDRA_SIZE_BYTES: u64 = 569_712_708;

const JDK_VERSION: &str = "25.0.5.1+2";
const JDK_WIN_X64_FILENAME: &str = "OpenJDK25U-jdk_x64_windows_hotspot_25.0.5.1_2.zip";
const JDK_WIN_X64_URL: &str =
    "https://github.com/adoptium/temurin25-binaries/releases/download/jdk-25.0.5.1%2B2/OpenJDK25U-jdk_x64_windows_hotspot_25.0.5.1_2.zip";
const JDK_WIN_X64_SHA256: &str = "849d380ab0a64d9098e7d3a2de28beb73841c3b255c8284f019ccd8748c5eb5b";
const JDK_WIN_X64_SIZE_BYTES: u64 = 141_295_462;

const JDK_LINUX_X64_FILENAME: &str = "OpenJDK25U-jdk_x64_linux_hotspot_25.0.5.1_2.tar.gz";
const JDK_LINUX_X64_URL: &str =
    "https://github.com/adoptium/temurin25-binaries/releases/download/jdk-25.0.5.1%2B2/OpenJDK25U-jdk_x64_linux_hotspot_25.0.5.1_2.tar.gz";
const JDK_LINUX_X64_SHA256: &str =
    "760f91b22c3efc9bd1b64ff950598231be82928cc807e30691a0e7a2995a62c0";
const JDK_LINUX_X64_SIZE_BYTES: u64 = 141_362_230;

const SAFE_EXTRACT_PY: &str = r#"import ntpath
import os
import posixpath
import stat
import sys
import tarfile
import zipfile

archive_path, dest_dir, max_bytes_s, max_entries_s = sys.argv[1:5]
max_bytes = int(max_bytes_s)
max_entries = int(max_entries_s)
dest_real = os.path.realpath(dest_dir)
if not os.path.isdir(dest_real):
    raise SystemExit("extraction root is not a directory")


def ensure_within_root(target_path: str, label: str) -> None:
    target_abs = os.path.abspath(target_path)
    if os.path.commonpath([dest_real, target_abs]) != dest_real:
        raise ValueError(f"{label} escapes extraction root")


def ensure_real_within_root(target_path: str, label: str) -> None:
    target_real = os.path.realpath(target_path)
    if os.path.commonpath([dest_real, target_real]) != dest_real:
        raise ValueError(f"{label} resolves outside extraction root")


def ensure_no_symlink_ancestors(rel_parts: list[str], label: str) -> str:
    cur = dest_real
    for seg in rel_parts:
        cur = os.path.join(cur, seg)
        if os.path.islink(cur):
            raise ValueError(f"{label} traverses symlink parent {cur!r}")
    parent_abs = os.path.abspath(cur)
    parent_real = os.path.realpath(cur)
    if parent_real != parent_abs:
        raise ValueError(f"{label} parent {parent_abs!r} does not match realpath {parent_real!r}")
    if os.path.commonpath([dest_real, parent_real]) != dest_real:
        raise ValueError(f"{label} parent resolves outside extraction root")
    return parent_real


def validate_rel_path(raw: str, allow_dot_only: bool = False) -> list[str]:
    if not raw or "\x00" in raw:
        raise ValueError(f"empty or NUL archive path: {raw!r}")
    if raw.startswith(("/", "\\")):
        raise ValueError(f"leading path separator rejected: {raw!r}")
    slash = raw.replace("\\", "/")
    backslash = raw.replace("/", "\\")
    if ntpath.splitdrive(raw)[0] or ntpath.splitdrive(backslash)[0]:
        raise ValueError(f"drive or UNC prefix rejected: {raw!r}")
    if os.path.isabs(raw) or posixpath.isabs(slash) or ntpath.isabs(backslash):
        raise ValueError(f"absolute path rejected: {raw!r}")
    if len(raw) >= 2 and raw[1] == ":":
        raise ValueError(f"drive prefix rejected: {raw!r}")
    stripped = slash[:-1] if slash.endswith("/") else slash
    if not stripped:
        raise ValueError(f"empty archive path: {raw!r}")
    parts = stripped.split("/")
    if allow_dot_only and parts == ["."]:
        return []
    clean: list[str] = []
    for part in parts:
        if part == "..":
            raise ValueError(f"traversal segment '..' rejected: {raw!r}")
        if part == "":
            raise ValueError(f"empty path segment rejected: {raw!r}")
        if ":" in part:
            raise ValueError(f"colon in path segment rejected: {raw!r}")
        if part == ".":
            continue
        clean.append(part)
    if not clean:
        if allow_dot_only:
            return []
        raise ValueError(f"empty relative path rejected: {raw!r}")
    target = os.path.join(dest_real, *clean)
    ensure_within_root(target, raw)
    return clean


def validate_symlink_target(link_parts: list[str], linkname: str) -> None:
    if not linkname or "\x00" in linkname:
        raise ValueError(f"empty or NUL symlink target: {linkname!r}")
    if linkname.startswith(("/", "\\")):
        raise ValueError(f"absolute symlink target rejected: {linkname!r}")
    backslash = linkname.replace("/", "\\")
    slash = linkname.replace("\\", "/")
    if ntpath.splitdrive(linkname)[0] or ntpath.splitdrive(backslash)[0]:
        raise ValueError(f"drive or UNC symlink target rejected: {linkname!r}")
    if os.path.isabs(linkname) or posixpath.isabs(slash) or ntpath.isabs(backslash):
        raise ValueError(f"absolute symlink target rejected: {linkname!r}")
    if len(linkname) >= 2 and linkname[1] == ":":
        raise ValueError(f"drive symlink target rejected: {linkname!r}")
    rel_target_parts = slash.split("/")
    if any(":" in p for p in rel_target_parts):
        raise ValueError(f"colon in symlink target rejected: {linkname!r}")
    link_path = os.path.join(dest_real, *link_parts)
    parent_abs = os.path.abspath(os.path.dirname(link_path))
    resolved = os.path.normpath(os.path.join(parent_abs, *rel_target_parts))
    if os.path.commonpath([dest_real, resolved]) != dest_real:
        raise ValueError(f"symlink target escapes extraction root: {linkname!r}")


def chmod_safe(path: str, mode: int, is_dir: bool) -> None:
    if os.name != "posix" or mode <= 0:
        return
    safe_mode = mode & 0o777
    if is_dir:
        safe_mode |= 0o700
    elif safe_mode == 0:
        return
    os.chmod(path, safe_mode)


lower = archive_path.lower()
if lower.endswith(".zip"):
    with zipfile.ZipFile(archive_path, "r") as zf:
        infos = zf.infolist()
        if len(infos) > max_entries:
            raise ValueError(f"archive entry count {len(infos)} exceeds limit {max_entries}")
        declared_total = 0
        plan = []
        for info in infos:
            unix_mode = info.external_attr >> 16
            fmt = stat.S_IFMT(unix_mode)
            if fmt not in (0, stat.S_IFREG, stat.S_IFDIR):
                raise ValueError(f"unsupported zip entry file type for {info.filename!r}")
            if info.file_size < 0:
                raise ValueError(f"negative zip entry size for {info.filename!r}")
            declared_total += info.file_size
            if declared_total > max_bytes:
                raise ValueError(f"uncompressed size exceeds limit {max_bytes}")
            is_dir = info.is_dir() or fmt == stat.S_IFDIR
            parts = validate_rel_path(info.filename, allow_dot_only=False)
            plan.append((info, parts, is_dir, unix_mode))

        dir_modes = []
        written_total = 0
        for info, parts, is_dir, unix_mode in plan:
            target = os.path.join(dest_real, *parts)
            ensure_within_root(target, info.filename)
            if is_dir:
                ensure_no_symlink_ancestors(parts[:-1], info.filename)
                os.makedirs(target, exist_ok=True)
                ensure_real_within_root(target, info.filename)
                dir_modes.append((len(parts), target, unix_mode))
            else:
                parent = os.path.dirname(target)
                os.makedirs(parent, exist_ok=True)
                ensure_no_symlink_ancestors(parts[:-1], info.filename)
                if os.path.islink(target):
                    raise ValueError(f"refusing to overwrite symlink {info.filename!r}")
                with zf.open(info, "r") as src, open(target, "wb") as dst:
                    while True:
                        chunk = src.read(65536)
                        if not chunk:
                            break
                        written_total += len(chunk)
                        if written_total > max_bytes:
                            raise ValueError(f"actual uncompressed size exceeds limit {max_bytes}")
                        dst.write(chunk)
                chmod_safe(target, unix_mode, is_dir=False)
        for _, dpath, unix_mode in sorted(dir_modes, key=lambda x: -x[0]):
            chmod_safe(dpath, unix_mode, is_dir=True)
elif lower.endswith((".tar.gz", ".tgz")):
    with tarfile.open(archive_path, "r:gz") as tf:
        members = tf.getmembers()
        if len(members) > max_entries:
            raise ValueError(f"archive entry count {len(members)} exceeds limit {max_entries}")
        declared_total = 0
        dirs = []
        files = []
        links = []
        symlink_paths: set[tuple[str, ...]] = set()
        for member in members:
            if not (member.isreg() or member.isdir() or member.issym() or member.islnk()):
                raise ValueError(f"unsupported tar entry type for {member.name!r}")
            if member.size < 0:
                raise ValueError(f"negative tar entry size for {member.name!r}")
            declared_total += member.size
            if declared_total > max_bytes:
                raise ValueError(f"uncompressed size exceeds limit {max_bytes}")
            parts = validate_rel_path(member.name, allow_dot_only=member.isdir())
            if member.isdir():
                dirs.append((member, parts))
            elif member.isreg():
                if not parts:
                    raise ValueError(f"regular file cannot target root: {member.name!r}")
                files.append((member, parts))
            elif member.islnk():
                if not parts:
                    raise ValueError(f"hardlink cannot target root: {member.name!r}")
                link_parts = validate_rel_path(member.linkname, allow_dot_only=False)
                links.append((member, parts, link_parts))
            elif member.issym():
                if not parts:
                    raise ValueError(f"symlink cannot target root: {member.name!r}")
                validate_symlink_target(parts, member.linkname)
                symlink_paths.add(tuple(parts))
                links.append((member, parts, None))

        for member, parts in dirs:
            for k in range(1, len(parts) + 1):
                if tuple(parts[:k]) in symlink_paths:
                    raise ValueError(f"directory {member.name!r} collides with symlink")
        for member, parts in files:
            for k in range(1, len(parts) + 1):
                if tuple(parts[:k]) in symlink_paths:
                    raise ValueError(f"file {member.name!r} traverses or collides with symlink")
        for member, parts, link_parts in links:
            for k in range(1, len(parts)):
                if tuple(parts[:k]) in symlink_paths:
                    raise ValueError(f"link {member.name!r} traverses symlink ancestor")
            if link_parts is not None:
                for k in range(1, len(link_parts) + 1):
                    if tuple(link_parts[:k]) in symlink_paths:
                        raise ValueError(f"hardlink {member.name!r} references symlink {member.linkname!r}")

        dir_modes = []
        for member, parts in dirs:
            if not parts:
                continue
            target = os.path.join(dest_real, *parts)
            ensure_within_root(target, member.name)
            ensure_no_symlink_ancestors(parts[:-1], member.name)
            os.makedirs(target, exist_ok=True)
            ensure_real_within_root(target, member.name)
            dir_modes.append((len(parts), target, member.mode))

        written_total = 0
        for member, parts in files:
            target = os.path.join(dest_real, *parts)
            parent = os.path.dirname(target)
            os.makedirs(parent, exist_ok=True)
            ensure_no_symlink_ancestors(parts[:-1], member.name)
            if os.path.islink(target):
                raise ValueError(f"refusing to overwrite symlink {member.name!r}")
            src = tf.extractfile(member)
            if src is None:
                raise ValueError(f"cannot read tar member {member.name!r}")
            with src, open(target, "wb") as dst:
                while True:
                    chunk = src.read(65536)
                    if not chunk:
                        break
                    written_total += len(chunk)
                    if written_total > max_bytes:
                        raise ValueError(f"actual uncompressed size exceeds limit {max_bytes}")
                    dst.write(chunk)
            chmod_safe(target, member.mode, is_dir=False)

        for member, parts, link_parts in links:
            target = os.path.join(dest_real, *parts)
            parent = os.path.dirname(target)
            os.makedirs(parent, exist_ok=True)
            parent_real = ensure_no_symlink_ancestors(parts[:-1], member.name)
            if os.path.lexists(target):
                raise ValueError(f"duplicate or colliding archive entry at {member.name!r}")
            if member.islnk():
                ensure_no_symlink_ancestors(link_parts[:-1], member.linkname)
                link_target = os.path.join(dest_real, *link_parts)
                if os.path.islink(link_target) or not os.path.isfile(link_target):
                    raise ValueError(f"hardlink target is missing or not a regular file: {member.linkname!r}")
                ensure_real_within_root(link_target, member.linkname)
                os.link(link_target, target)
            else:
                rel_target_parts = member.linkname.replace("\\", "/").split("/")
                joined = os.path.join(parent_real, *rel_target_parts)
                resolved_lex = os.path.normpath(joined)
                resolved_real = os.path.realpath(joined)
                if (
                    os.path.commonpath([dest_real, resolved_lex]) != dest_real
                    or os.path.commonpath([dest_real, resolved_real]) != dest_real
                ):
                    raise ValueError(f"symlink target escapes extraction root: {member.linkname!r}")
                os.symlink(member.linkname, target)

        for _, dpath, mode in sorted(dir_modes, key=lambda x: -x[0]):
            chmod_safe(dpath, mode, is_dir=True)
else:
    raise ValueError(f"unsupported archive extension: {archive_path!r}")
"#;

const HTTPS_DOWNLOAD_PY: &str = r#"import ssl
import sys
import urllib.request

url, dest_path, max_bytes_s = sys.argv[1:4]
max_bytes = int(max_bytes_s)
if not url.startswith("https://"):
    raise ValueError("only https:// URLs are permitted")


class HttpsOnlyRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.lower().startswith("https://"):
            raise ValueError(f"refusing non-HTTPS redirect target: {newurl!r}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


opener = urllib.request.build_opener(
    HttpsOnlyRedirect(),
    urllib.request.HTTPSHandler(context=ssl.create_default_context()),
)
request = urllib.request.Request(url, headers={"User-Agent": "sledgehammer-discover/toolchain"})
total = 0
with opener.open(request, timeout=120) as resp, open(dest_path, "wb") as out:
    while True:
        chunk = resp.read(65536)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise ValueError(f"download exceeded expected maximum size {max_bytes} bytes")
        out.write(chunk)
"#;

/// Where a resolved toolchain component came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolchainSource {
    /// Overridden by `SLEDGEHAMMER_GHIDRA_HOME` or `SLEDGEHAMMER_JAVA_HOME`.
    EnvOverride,
    /// Installed under the managed toolchain root (`manifest.json`).
    Managed,
    /// Not present or incomplete.
    Missing,
}

impl ToolchainSource {
    /// Wire-format label (`"env_override"`, `"managed"`, or `"missing"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EnvOverride => "env_override",
            Self::Managed => "managed",
            Self::Missing => "missing",
        }
    }
}

impl fmt::Display for ToolchainSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Pinned release specification for one upstream archive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveSpec {
    /// Upstream version string (e.g. `"12.2"` or `"25.0.5.1+2"`).
    pub version: String,
    /// Exact archive filename (e.g. `"ghidra_12.2_PUBLIC_20261016.zip"`).
    pub filename: String,
    /// Pinned HTTPS release download URL.
    pub url: String,
    /// Expected lowercase SHA-256 hex digest of the archive bytes.
    pub sha256: String,
    /// Expected exact archive length in bytes.
    pub size_bytes: u64,
}

impl ArchiveSpec {
    fn validate(&self, label: &str) -> Result<(), String> {
        if !is_safe_segment(&self.version) {
            return Err(format!("{label}: invalid version '{}'", self.version));
        }
        if !is_safe_segment(&self.filename) {
            return Err(format!("{label}: invalid filename '{}'", self.filename));
        }
        if !is_supported_archive_name(&self.filename) {
            return Err(format!(
                "{label}: unsupported archive extension in '{}' (expected .zip, .tar.gz, or .tgz)",
                self.filename
            ));
        }
        validate_https_url(&self.url, label)?;
        if !is_valid_sha256(&self.sha256) {
            return Err(format!(
                "{label}: expected 64 lowercase hex digits for sha256, got '{}'",
                self.sha256
            ));
        }
        if self.size_bytes == 0 {
            return Err(format!("{label}: size_bytes must be non-zero"));
        }
        Ok(())
    }
}

/// Pinned Ghidra + Temurin JDK release manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolchainManifest {
    /// Pinned Ghidra distribution archive.
    pub ghidra: ArchiveSpec,
    /// Pinned Temurin JDK archive for the target host.
    pub jdk: ArchiveSpec,
    /// Minimum Java major version required by Ghidra.
    pub required_java_major: u32,
}

impl ToolchainManifest {
    /// Pinned Ghidra 12.2 + Eclipse Temurin JDK 25 manifest for Windows x64.
    #[must_use]
    pub fn pinned_windows_x64() -> Self {
        Self {
            ghidra: pinned_ghidra_spec(),
            jdk: ArchiveSpec {
                version: JDK_VERSION.to_owned(),
                filename: JDK_WIN_X64_FILENAME.to_owned(),
                url: JDK_WIN_X64_URL.to_owned(),
                sha256: JDK_WIN_X64_SHA256.to_owned(),
                size_bytes: JDK_WIN_X64_SIZE_BYTES,
            },
            required_java_major: REQUIRED_JAVA_MAJOR,
        }
    }

    /// Pinned Ghidra 12.2 + Eclipse Temurin JDK 25 manifest for Linux x64.
    #[must_use]
    pub fn pinned_linux_x64() -> Self {
        Self {
            ghidra: pinned_ghidra_spec(),
            jdk: ArchiveSpec {
                version: JDK_VERSION.to_owned(),
                filename: JDK_LINUX_X64_FILENAME.to_owned(),
                url: JDK_LINUX_X64_URL.to_owned(),
                sha256: JDK_LINUX_X64_SHA256.to_owned(),
                size_bytes: JDK_LINUX_X64_SIZE_BYTES,
            },
            required_java_major: REQUIRED_JAVA_MAJOR,
        }
    }

    /// Pinned manifest matching the compiled host platform.
    ///
    /// # Errors
    /// Returns an error if the current OS/architecture does not have a pinned JDK archive.
    pub fn pinned_for_host() -> Result<Self, String> {
        if cfg!(all(target_os = "windows", target_arch = "x86_64")) {
            Ok(Self::pinned_windows_x64())
        } else if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
            Ok(Self::pinned_linux_x64())
        } else {
            Err(format!(
                "no pinned managed JDK archive for {}-{}; set {GHIDRA_HOME_ENV} and {JAVA_HOME_ENV}",
                std::env::consts::OS,
                std::env::consts::ARCH
            ))
        }
    }

    /// Validates all manifest fields before downloading or staging.
    ///
    /// # Errors
    /// Returns an error if any version, filename, URL, SHA-256, or size is invalid.
    pub fn validate(&self) -> Result<(), String> {
        if self.required_java_major == 0 {
            return Err("required_java_major must be at least 1".into());
        }
        self.ghidra.validate("ghidra")?;
        self.jdk.validate("jdk")?;
        Ok(())
    }
}

fn pinned_ghidra_spec() -> ArchiveSpec {
    ArchiveSpec {
        version: GHIDRA_VERSION.to_owned(),
        filename: GHIDRA_FILENAME.to_owned(),
        url: GHIDRA_URL.to_owned(),
        sha256: GHIDRA_SHA256.to_owned(),
        size_bytes: GHIDRA_SIZE_BYTES,
    }
}

/// Recorded provenance of one installed component in `manifest.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledComponent {
    /// Installed upstream version string.
    pub version: String,
    /// Relative directory inside `tools_dir` (for example `ghidra/12.2`).
    pub install_dir: String,
    /// Verified archive filename.
    pub filename: String,
    /// Verified upstream HTTPS download URL.
    pub url: String,
    /// Verified lowercase SHA-256 digest of the source archive.
    pub sha256: String,
    /// Verified exact archive length in bytes.
    pub size_bytes: u64,
    /// Entrypoint path relative to `install_dir`.
    pub entrypoint: String,
}

/// Installed toolchain provenance record persisted at `<tools_dir>/manifest.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledManifest {
    /// Schema identifier, `"sledgehammer.toolchain/1"`.
    pub schema: String,
    /// Host platform identifier (`"<os>-<arch>"`).
    pub platform: String,
    /// Installed Ghidra provenance.
    pub ghidra: InstalledComponent,
    /// Installed JDK provenance.
    pub jdk: InstalledComponent,
}

/// Resolved Ghidra and JDK locations returned by [`resolve`] and [`resolve_with_env`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedToolchain {
    /// Effective managed tools directory.
    pub tools_dir: PathBuf,
    /// Expected path to `<tools_dir>/manifest.json`.
    pub manifest_path: PathBuf,
    /// Resolution source for Ghidra.
    pub ghidra_source: ToolchainSource,
    /// Resolution source for JDK.
    pub java_source: ToolchainSource,
    /// Resolved Ghidra home directory (`GHIDRA_HOME`), when configured or installed.
    pub ghidra_home: Option<PathBuf>,
    /// Resolved `analyzeHeadless` / `analyzeHeadless.bat` path when present on disk.
    pub analyze_headless: Option<PathBuf>,
    /// Resolved Ghidra version when known from `manifest.json` or `application.properties`.
    pub ghidra_version: Option<String>,
    /// Resolved JDK home directory (`JAVA_HOME`), when configured or installed.
    pub java_home: Option<PathBuf>,
    /// Resolved `java` / `java.exe` path when present on disk.
    pub java_bin: Option<PathBuf>,
    /// Resolved JDK version when known from `manifest.json` or `release`.
    pub jdk_version: Option<String>,
    /// Error encountered while reading or parsing `<tools_dir>/manifest.json`, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manifest_error: Option<String>,
}

impl ResolvedToolchain {
    /// `true` when both `analyze_headless` and `java_bin` exist on disk.
    #[must_use]
    pub const fn is_ready(&self) -> bool {
        self.analyze_headless.is_some() && self.java_bin.is_some()
    }
}

/// Read-only status summary returned by `toolchain status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolchainStatus {
    /// Effective managed tools directory.
    pub tools_dir: PathBuf,
    /// `true` when both Ghidra and JDK entrypoints are available (managed or env override).
    pub installed: bool,
    /// `true` when both Ghidra and JDK resolve from the managed `manifest.json`.
    pub managed_installed: bool,
    /// Resolution source for Ghidra.
    pub ghidra_source: ToolchainSource,
    /// Resolution source for JDK.
    pub java_source: ToolchainSource,
    /// Resolved Ghidra home directory, if any.
    pub ghidra_home: Option<PathBuf>,
    /// Resolved `analyzeHeadless` path, if present on disk.
    pub analyze_headless: Option<PathBuf>,
    /// Resolved Ghidra version, if known.
    pub ghidra_version: Option<String>,
    /// Resolved JDK home directory, if any.
    pub java_home: Option<PathBuf>,
    /// Resolved `java` executable path, if present on disk.
    pub java_bin: Option<PathBuf>,
    /// Resolved JDK version, if known.
    pub jdk_version: Option<String>,
    /// Path to `<tools_dir>/manifest.json`.
    pub manifest_path: PathBuf,
    /// `true` when `<tools_dir>/manifest.json` exists and parsed validly.
    pub manifest_present: bool,
    /// Parse or validation error for `<tools_dir>/manifest.json`, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manifest_error: Option<String>,
    /// Pinned target Ghidra version for this host, if supported.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pinned_ghidra_version: Option<String>,
    /// Pinned target JDK version for this host, if supported.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pinned_jdk_version: Option<String>,
}

/// Verification report returned by `toolchain verify`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyReport {
    /// `true` when files, manifest provenance, and `java -version` >= 25 all succeed.
    pub valid: bool,
    /// Resolved toolchain locations and sources.
    pub resolved: ResolvedToolchain,
    /// Parsed major Java version from `java -version`, when runnable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub java_major: Option<u32>,
    /// First non-empty line emitted by `java -version`, when runnable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub java_version_line: Option<String>,
    /// `true` when `manifest.json` provenance checks pass or both tools are env-overridden.
    pub manifest_valid: bool,
    /// Verification issues found; empty when `valid` is `true`.
    pub issues: Vec<String>,
}

/// Options for `toolchain install ghidra`.
#[derive(Debug, Clone, Default)]
pub struct InstallOptions {
    /// Optional explicit tools directory (`--tools-dir`).
    pub tools_dir: Option<PathBuf>,
    /// Optional local directory containing pinned archives (`--source-dir`), skipping network downloads.
    pub source_dir: Option<PathBuf>,
    /// Re-install even when the target version is already installed and verified (`--force`).
    pub force: bool,
}

/// Report returned by `toolchain install ghidra`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallReport {
    /// Destination managed tools root directory.
    pub tools_dir: PathBuf,
    /// `true` when target versions were already installed and verified and `--force` was false.
    pub already_installed: bool,
    /// Path to `<tools_dir>/manifest.json`.
    pub manifest_path: PathBuf,
    /// Installed Ghidra directory (`<tools_dir>/ghidra/<version>`).
    pub ghidra_home: PathBuf,
    /// Installed `analyzeHeadless` / `analyzeHeadless.bat` path.
    pub analyze_headless: PathBuf,
    /// Installed Ghidra version.
    pub ghidra_version: String,
    /// Installed JDK directory (`<tools_dir>/jdk/<version>`).
    pub java_home: PathBuf,
    /// Installed `java` / `java.exe` path.
    pub java_bin: PathBuf,
    /// Installed JDK version.
    pub jdk_version: String,
}

/// Collects only the environment variables used by toolchain resolution.
#[must_use]
pub fn process_env() -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    for key in [
        TOOLS_DIR_ENV,
        GHIDRA_HOME_ENV,
        JAVA_HOME_ENV,
        "LOCALAPPDATA",
        "USERPROFILE",
        "XDG_DATA_HOME",
        "HOME",
    ] {
        if let Ok(value) = std::env::var(key) {
            if !value.trim().is_empty() {
                env.insert(key.to_owned(), value);
            }
        }
    }
    env
}

/// Computes the default tools directory from the supplied environment map.
///
/// Precedence:
/// 1. `SLEDGEHAMMER_TOOLS_DIR`
/// 2. Windows: `%LOCALAPPDATA%\Sledgehammer\tools`, fallback `%USERPROFILE%\AppData\Local\Sledgehammer\tools`
/// 3. Unix: `$XDG_DATA_HOME/sledgehammer/tools`, fallback `$HOME/.local/share/sledgehammer/tools`
///
/// # Errors
/// Returns an error if neither `SLEDGEHAMMER_TOOLS_DIR` nor any OS data-dir variable is set.
pub fn default_tools_dir(env: &BTreeMap<String, String>) -> Result<PathBuf, String> {
    if let Some(dir) = env_non_empty(env, TOOLS_DIR_ENV) {
        return Ok(PathBuf::from(dir));
    }
    if cfg!(windows) {
        if let Some(local) = env_non_empty(env, "LOCALAPPDATA") {
            return Ok(Path::new(local).join("Sledgehammer").join("tools"));
        }
        if let Some(profile) = env_non_empty(env, "USERPROFILE") {
            return Ok(Path::new(profile)
                .join("AppData")
                .join("Local")
                .join("Sledgehammer")
                .join("tools"));
        }
        Err(format!(
            "cannot determine tools directory: set {TOOLS_DIR_ENV}, LOCALAPPDATA, or USERPROFILE"
        ))
    } else {
        if let Some(xdg) = env_non_empty(env, "XDG_DATA_HOME") {
            return Ok(Path::new(xdg).join("sledgehammer").join("tools"));
        }
        if let Some(home) = env_non_empty(env, "HOME") {
            return Ok(Path::new(home)
                .join(".local")
                .join("share")
                .join("sledgehammer")
                .join("tools"));
        }
        Err(format!(
            "cannot determine tools directory: set {TOOLS_DIR_ENV}, XDG_DATA_HOME, or HOME"
        ))
    }
}

/// Resolves Ghidra and JDK locations using the current process environment.
///
/// # Errors
/// Returns an error if `tools_dir` is `None` and no default tools directory variable is set.
pub fn resolve(tools_dir: Option<&Path>) -> Result<ResolvedToolchain, String> {
    resolve_with_env(tools_dir, &process_env())
}

/// Resolves Ghidra and JDK locations using an explicit environment map.
///
/// `SLEDGEHAMMER_GHIDRA_HOME` and `SLEDGEHAMMER_JAVA_HOME` override the managed
/// installation independently. Never performs network calls or disk writes.
///
/// # Errors
/// Returns an error if `tools_dir` is `None` and no default tools directory variable is set.
pub fn resolve_with_env(
    tools_dir: Option<&Path>,
    env: &BTreeMap<String, String>,
) -> Result<ResolvedToolchain, String> {
    let tools_root = effective_tools_dir(tools_dir, env)?;
    let manifest_path = tools_root.join("manifest.json");
    let (installed, manifest_error) = match read_installed_manifest(&manifest_path) {
        Ok(m) => (m, None),
        Err(e) => (None, Some(e)),
    };

    let (ghidra_source, ghidra_home, analyze_headless, ghidra_version) =
        if let Some(override_dir) = env_non_empty(env, GHIDRA_HOME_ENV) {
            let home = PathBuf::from(override_dir);
            let ep = headless_entrypoint(&home);
            let analyze_headless = ep.is_file().then_some(ep);
            let ghidra_version = read_ghidra_version(&home);
            (
                ToolchainSource::EnvOverride,
                Some(home),
                analyze_headless,
                ghidra_version,
            )
        } else if let Some(ref m) = installed {
            let home = tools_root.join("ghidra").join(&m.ghidra.version);
            let ep = headless_entrypoint(&home);
            if home.is_dir() && ep.is_file() {
                (
                    ToolchainSource::Managed,
                    Some(home),
                    Some(ep),
                    Some(m.ghidra.version.clone()),
                )
            } else {
                (ToolchainSource::Missing, None, None, None)
            }
        } else {
            (ToolchainSource::Missing, None, None, None)
        };

    let (java_source, java_home, java_bin, jdk_version) =
        if let Some(override_dir) = env_non_empty(env, JAVA_HOME_ENV) {
            let home = PathBuf::from(override_dir);
            let ep = java_entrypoint(&home);
            let java_bin = ep.is_file().then_some(ep);
            let jdk_version = read_jdk_version(&home);
            (
                ToolchainSource::EnvOverride,
                Some(home),
                java_bin,
                jdk_version,
            )
        } else if let Some(ref m) = installed {
            let home = tools_root.join("jdk").join(&m.jdk.version);
            let ep = java_entrypoint(&home);
            if home.is_dir() && ep.is_file() {
                (
                    ToolchainSource::Managed,
                    Some(home),
                    Some(ep),
                    Some(m.jdk.version.clone()),
                )
            } else {
                (ToolchainSource::Missing, None, None, None)
            }
        } else {
            (ToolchainSource::Missing, None, None, None)
        };

    Ok(ResolvedToolchain {
        tools_dir: tools_root,
        manifest_path,
        ghidra_source,
        java_source,
        ghidra_home,
        analyze_headless,
        ghidra_version,
        java_home,
        java_bin,
        jdk_version,
        manifest_error,
    })
}

/// Inspects toolchain status read-only using the current process environment.
///
/// # Errors
/// Returns an error if `tools_dir` is `None` and no default tools directory variable is set.
pub fn status(tools_dir: Option<&Path>) -> Result<ToolchainStatus, String> {
    status_with_env(tools_dir, &process_env())
}

/// Inspects toolchain status read-only using an explicit environment map.
///
/// Makes zero network calls and writes nothing to disk.
///
/// # Errors
/// Returns an error if `tools_dir` is `None` and no default tools directory variable is set.
pub fn status_with_env(
    tools_dir: Option<&Path>,
    env: &BTreeMap<String, String>,
) -> Result<ToolchainStatus, String> {
    let resolved = resolve_with_env(tools_dir, env)?;
    let manifest_present = resolved.manifest_error.is_none() && resolved.manifest_path.is_file();
    let installed = resolved.is_ready();
    let managed_installed = resolved.ghidra_source == ToolchainSource::Managed
        && resolved.java_source == ToolchainSource::Managed
        && manifest_present;
    let pinned = ToolchainManifest::pinned_for_host().ok();
    Ok(ToolchainStatus {
        tools_dir: resolved.tools_dir,
        installed,
        managed_installed,
        ghidra_source: resolved.ghidra_source,
        java_source: resolved.java_source,
        ghidra_home: resolved.ghidra_home,
        analyze_headless: resolved.analyze_headless,
        ghidra_version: resolved.ghidra_version,
        java_home: resolved.java_home,
        java_bin: resolved.java_bin,
        jdk_version: resolved.jdk_version,
        manifest_path: resolved.manifest_path,
        manifest_present,
        manifest_error: resolved.manifest_error,
        pinned_ghidra_version: pinned.as_ref().map(|p| p.ghidra.version.clone()),
        pinned_jdk_version: pinned.as_ref().map(|p| p.jdk.version.clone()),
    })
}

/// Verifies the installed or overridden toolchain against the host's pinned manifest.
///
/// Checks component entrypoints, `manifest.json` provenance (when any component is
/// managed), and runs `java -version` to confirm Java >= 25.
///
/// # Errors
/// Returns an error only if the tools directory itself cannot be determined.
pub fn verify(tools_dir: Option<&Path>) -> Result<VerifyReport, String> {
    verify_with_env(tools_dir, &process_env())
}

/// Verifies the toolchain using an explicit environment map against the host's pinned manifest.
///
/// # Errors
/// Returns an error only if the tools directory itself cannot be determined.
pub fn verify_with_env(
    tools_dir: Option<&Path>,
    env: &BTreeMap<String, String>,
) -> Result<VerifyReport, String> {
    let pinned = ToolchainManifest::pinned_for_host().ok();
    verify_with_manifest(tools_dir, env, pinned.as_ref())
}

/// Verifies the toolchain against an optional expected [`ToolchainManifest`].
///
/// # Errors
/// Returns an error only if the tools directory itself cannot be determined.
pub fn verify_with_manifest(
    tools_dir: Option<&Path>,
    env: &BTreeMap<String, String>,
    expected_manifest: Option<&ToolchainManifest>,
) -> Result<VerifyReport, String> {
    let resolved = resolve_with_env(tools_dir, env)?;
    let mut issues = Vec::new();
    let required_java = expected_manifest.map_or(REQUIRED_JAVA_MAJOR, |m| m.required_java_major);

    match resolved.ghidra_source {
        ToolchainSource::Missing => {
            issues.push(format!(
                "Ghidra is missing (install via `toolchain install ghidra` or set {GHIDRA_HOME_ENV})"
            ));
        }
        ToolchainSource::EnvOverride | ToolchainSource::Managed => {
            if resolved.analyze_headless.is_none() {
                let expected = resolved
                    .ghidra_home
                    .as_deref()
                    .map(headless_entrypoint)
                    .map_or_else(
                        || headless_rel_path().to_owned(),
                        |p| p.display().to_string(),
                    );
                issues.push(format!("Ghidra entrypoint missing: {expected}"));
            }
        }
    }

    match resolved.java_source {
        ToolchainSource::Missing => {
            issues.push(format!(
                "JDK is missing (install via `toolchain install ghidra` or set {JAVA_HOME_ENV})"
            ));
        }
        ToolchainSource::EnvOverride | ToolchainSource::Managed => {
            if resolved.java_bin.is_none() {
                let expected = resolved
                    .java_home
                    .as_deref()
                    .map(java_entrypoint)
                    .map_or_else(|| java_rel_path().to_owned(), |p| p.display().to_string());
                issues.push(format!("JDK entrypoint missing: {expected}"));
            }
        }
    }

    let needs_manifest = resolved.ghidra_source == ToolchainSource::Managed
        || resolved.java_source == ToolchainSource::Managed;
    let manifest_valid = if let Some(ref err) = resolved.manifest_error {
        if needs_manifest
            || resolved.ghidra_source != ToolchainSource::EnvOverride
            || resolved.java_source != ToolchainSource::EnvOverride
        {
            issues.push(format!("manifest error: {err}"));
            false
        } else {
            true
        }
    } else if needs_manifest {
        match read_installed_manifest(&resolved.manifest_path) {
            Ok(Some(installed)) => validate_installed_provenance(
                &installed,
                resolved.ghidra_source,
                resolved.java_source,
                expected_manifest,
                &mut issues,
            ),
            Ok(None) => {
                issues.push(format!(
                    "manifest missing at {}",
                    resolved.manifest_path.display()
                ));
                false
            }
            Err(e) => {
                issues.push(format!("manifest error: {e}"));
                false
            }
        }
    } else {
        true
    };

    let mut java_major = None;
    let mut java_version_line = None;
    if let Some(ref java_bin) = resolved.java_bin {
        match check_java_version(java_bin) {
            Ok((major, line)) => {
                java_major = Some(major);
                java_version_line = line;
                if major < required_java {
                    issues.push(format!(
                        "Java major version {major} is below required {required_java}"
                    ));
                }
            }
            Err(e) => {
                issues.push(e);
            }
        }
    }

    Ok(VerifyReport {
        valid: issues.is_empty(),
        resolved,
        java_major,
        java_version_line,
        manifest_valid,
        issues,
    })
}

/// Installs the pinned Ghidra 12.2 + Temurin JDK 25 toolchain for the current host.
///
/// # Errors
/// Returns an error on unsupported platform, download failure, size/SHA-256 mismatch,
/// unsafe archive entry, missing entrypoint, or filesystem failure.
pub fn install_ghidra(options: &InstallOptions) -> Result<InstallReport, String> {
    let manifest = ToolchainManifest::pinned_for_host()?;
    install_with_manifest(&manifest, options)
}

/// Installs a custom [`ToolchainManifest`] using the current process environment.
///
/// # Errors
/// Returns an error on invalid manifest, missing source archive, download failure,
/// size/SHA-256 mismatch, unsafe archive entry, missing entrypoint, or filesystem failure.
pub fn install_with_manifest(
    manifest: &ToolchainManifest,
    options: &InstallOptions,
) -> Result<InstallReport, String> {
    install_with_manifest_and_env(manifest, options, &process_env())
}

/// Installs a custom [`ToolchainManifest`] using an explicit environment map.
///
/// # Errors
/// Returns an error on invalid manifest, missing source archive, download failure,
/// size/SHA-256 mismatch, unsafe archive entry, missing entrypoint, or filesystem failure.
pub fn install_with_manifest_and_env(
    manifest: &ToolchainManifest,
    options: &InstallOptions,
    env: &BTreeMap<String, String>,
) -> Result<InstallReport, String> {
    manifest.validate()?;
    let tools_dir = effective_tools_dir(options.tools_dir.as_deref(), env)?;
    if let Some(ref src) = options.source_dir {
        if !src.is_dir() {
            return Err(format!(
                "source directory does not exist: {}",
                src.display()
            ));
        }
    }

    let manifest_path = tools_dir.join("manifest.json");
    let ghidra_dest = tools_dir.join("ghidra").join(&manifest.ghidra.version);
    let jdk_dest = tools_dir.join("jdk").join(&manifest.jdk.version);

    if !options.force {
        if let Some(report) = check_already_installed(
            &tools_dir,
            &manifest_path,
            &ghidra_dest,
            &jdk_dest,
            manifest,
        )? {
            return Ok(report);
        }
    }

    fs::create_dir_all(&tools_dir)
        .map_err(|e| format!("cannot create tools directory {}: {e}", tools_dir.display()))?;
    let _lock = InstallLock::acquire(&tools_dir)?;

    if !options.force {
        if let Some(report) = check_already_installed(
            &tools_dir,
            &manifest_path,
            &ghidra_dest,
            &jdk_dest,
            manifest,
        )? {
            return Ok(report);
        }
    }

    let staging = Builder::new()
        .prefix(".staging-")
        .tempdir_in(&tools_dir)
        .map_err(|e| format!("cannot create staging directory: {e}"))?;

    let python = find_python3()?;

    let ghidra_staged = stage_component(
        "ghidra",
        &manifest.ghidra,
        options.source_dir.as_deref(),
        staging.path(),
        &python,
        headless_rel_path(),
    )?;
    let jdk_staged = stage_component(
        "jdk",
        &manifest.jdk,
        options.source_dir.as_deref(),
        staging.path(),
        &python,
        java_rel_path(),
    )?;

    fs::create_dir_all(tools_dir.join("ghidra"))
        .map_err(|e| format!("cannot create ghidra directory: {e}"))?;
    fs::create_dir_all(tools_dir.join("jdk"))
        .map_err(|e| format!("cannot create jdk directory: {e}"))?;

    let ghidra_backup = staging.path().join("backup-ghidra");
    let jdk_backup = staging.path().join("backup-jdk");

    swap_in_dir(&ghidra_staged, &ghidra_dest, &ghidra_backup)?;
    if let Err(err) = swap_in_dir(&jdk_staged, &jdk_dest, &jdk_backup) {
        rollback_dir(&ghidra_dest, &ghidra_backup, &ghidra_staged);
        return Err(err);
    }

    let installed = InstalledManifest {
        schema: TOOLCHAIN_MANIFEST_SCHEMA.to_owned(),
        platform: format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH),
        ghidra: InstalledComponent {
            version: manifest.ghidra.version.clone(),
            install_dir: format!("ghidra/{}", manifest.ghidra.version),
            filename: manifest.ghidra.filename.clone(),
            url: manifest.ghidra.url.clone(),
            sha256: manifest.ghidra.sha256.clone(),
            size_bytes: manifest.ghidra.size_bytes,
            entrypoint: headless_rel_path().to_owned(),
        },
        jdk: InstalledComponent {
            version: manifest.jdk.version.clone(),
            install_dir: format!("jdk/{}", manifest.jdk.version),
            filename: manifest.jdk.filename.clone(),
            url: manifest.jdk.url.clone(),
            sha256: manifest.jdk.sha256.clone(),
            size_bytes: manifest.jdk.size_bytes,
            entrypoint: java_rel_path().to_owned(),
        },
    };
    let mut json_bytes = serde_json::to_vec_pretty(&installed)
        .map_err(|e| format!("cannot serialize toolchain manifest: {e}"))?;
    json_bytes.push(b'\n');
    if let Err(err) = atomic_write(&manifest_path, &json_bytes) {
        rollback_dir(&jdk_dest, &jdk_backup, &jdk_staged);
        rollback_dir(&ghidra_dest, &ghidra_backup, &ghidra_staged);
        return Err(err);
    }

    let _ = staging.close();

    Ok(InstallReport {
        tools_dir,
        already_installed: false,
        manifest_path,
        analyze_headless: headless_entrypoint(&ghidra_dest),
        ghidra_home: ghidra_dest,
        ghidra_version: manifest.ghidra.version.clone(),
        java_bin: java_entrypoint(&jdk_dest),
        java_home: jdk_dest,
        jdk_version: manifest.jdk.version.clone(),
    })
}

/// Parses the major Java version number from `java -version` output.
#[must_use]
pub fn parse_java_major_version(output: &str) -> Option<u32> {
    for line in output.lines() {
        let lower = line.to_ascii_lowercase();
        if !lower.contains("version") {
            continue;
        }
        if let Some((_, after_quote)) = line.split_once('"') {
            if let Some((quoted, _)) = after_quote.split_once('"') {
                if let Some(major) = parse_version_token(quoted) {
                    return Some(major);
                }
            }
        }
    }
    None
}

fn parse_version_token(token: &str) -> Option<u32> {
    let mut parts = token.split(['.', '-', '_', '+']).filter(|s| !s.is_empty());
    let first: u32 = parts.next()?.parse().ok()?;
    if first == 1 {
        if let Some(second) = parts.next().and_then(|s| s.parse::<u32>().ok()) {
            return Some(second);
        }
    }
    Some(first)
}

fn check_java_version(java_bin: &Path) -> Result<(u32, Option<String>), String> {
    let out = Command::new(java_bin)
        .arg("-version")
        .output()
        .map_err(|e| format!("failed to execute {}: {e}", java_bin.display()))?;
    let mut combined = String::from_utf8_lossy(&out.stderr).into_owned();
    if !out.stdout.is_empty() {
        if !combined.is_empty() && !combined.ends_with('\n') {
            combined.push('\n');
        }
        combined.push_str(&String::from_utf8_lossy(&out.stdout));
    }
    if !out.status.success() {
        let detail = combined.trim();
        return Err(if detail.is_empty() {
            format!("{} -version exited with {}", java_bin.display(), out.status)
        } else {
            format!(
                "{} -version failed ({}): {detail}",
                java_bin.display(),
                out.status
            )
        });
    }
    let first_line = combined
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .map(str::to_owned);
    let major = parse_java_major_version(&combined).ok_or_else(|| {
        format!(
            "cannot parse Java version from {} -version output: {}",
            java_bin.display(),
            combined.trim()
        )
    })?;
    Ok((major, first_line))
}

fn validate_installed_provenance(
    installed: &InstalledManifest,
    ghidra_source: ToolchainSource,
    java_source: ToolchainSource,
    expected_manifest: Option<&ToolchainManifest>,
    issues: &mut Vec<String>,
) -> bool {
    let before = issues.len();
    if installed.schema != TOOLCHAIN_MANIFEST_SCHEMA {
        issues.push(format!(
            "unsupported manifest schema '{}' (expected '{TOOLCHAIN_MANIFEST_SCHEMA}')",
            installed.schema
        ));
    }
    check_installed_component("ghidra", &installed.ghidra, headless_rel_path(), issues);
    check_installed_component("jdk", &installed.jdk, java_rel_path(), issues);
    if let Some(expected) = expected_manifest {
        if ghidra_source == ToolchainSource::Managed {
            check_matches_expected("ghidra", &installed.ghidra, &expected.ghidra, issues);
        }
        if java_source == ToolchainSource::Managed {
            check_matches_expected("jdk", &installed.jdk, &expected.jdk, issues);
        }
    }
    issues.len() == before
}

fn check_installed_component(
    kind: &str,
    comp: &InstalledComponent,
    expected_entrypoint: &str,
    issues: &mut Vec<String>,
) {
    if !is_safe_segment(&comp.version) {
        issues.push(format!(
            "manifest {kind} has invalid version '{}'",
            comp.version
        ));
    }
    if !is_safe_segment(&comp.filename) {
        issues.push(format!(
            "manifest {kind} has invalid filename '{}'",
            comp.filename
        ));
    }
    if let Err(e) = validate_https_url(&comp.url, kind) {
        issues.push(format!("manifest {e}"));
    }
    if !is_valid_sha256(&comp.sha256) {
        issues.push(format!(
            "manifest {kind} has invalid sha256 '{}'",
            comp.sha256
        ));
    }
    if comp.size_bytes == 0 {
        issues.push(format!("manifest {kind} size_bytes is zero"));
    }
    let expected_dir = format!("{kind}/{}", comp.version);
    if comp.install_dir != expected_dir {
        issues.push(format!(
            "manifest {kind} install_dir '{}' does not match '{expected_dir}'",
            comp.install_dir
        ));
    }
    if comp.entrypoint != expected_entrypoint {
        issues.push(format!(
            "manifest {kind} entrypoint '{}' does not match '{expected_entrypoint}'",
            comp.entrypoint
        ));
    }
}

fn check_matches_expected(
    kind: &str,
    comp: &InstalledComponent,
    expected: &ArchiveSpec,
    issues: &mut Vec<String>,
) {
    if comp.version != expected.version {
        issues.push(format!(
            "installed {kind} version '{}' does not match pinned '{}'",
            comp.version, expected.version
        ));
    }
    if comp.filename != expected.filename {
        issues.push(format!(
            "installed {kind} filename '{}' does not match pinned '{}'",
            comp.filename, expected.filename
        ));
    }
    if comp.url != expected.url {
        issues.push(format!(
            "installed {kind} url '{}' does not match pinned '{}'",
            comp.url, expected.url
        ));
    }
    if comp.sha256 != expected.sha256 {
        issues.push(format!(
            "installed {kind} sha256 '{}' does not match pinned '{}'",
            comp.sha256, expected.sha256
        ));
    }
    if comp.size_bytes != expected.size_bytes {
        issues.push(format!(
            "installed {kind} size_bytes {} does not match pinned {}",
            comp.size_bytes, expected.size_bytes
        ));
    }
}

fn check_already_installed(
    tools_dir: &Path,
    manifest_path: &Path,
    ghidra_dest: &Path,
    jdk_dest: &Path,
    expected: &ToolchainManifest,
) -> Result<Option<InstallReport>, String> {
    let Ok(Some(installed)) = read_installed_manifest(manifest_path) else {
        return Ok(None);
    };
    let mut issues = Vec::new();
    let valid = validate_installed_provenance(
        &installed,
        ToolchainSource::Managed,
        ToolchainSource::Managed,
        Some(expected),
        &mut issues,
    );
    if !valid {
        return Ok(None);
    }
    let analyze_headless = headless_entrypoint(ghidra_dest);
    let java_bin = java_entrypoint(jdk_dest);
    if !(ghidra_dest.is_dir()
        && jdk_dest.is_dir()
        && analyze_headless.is_file()
        && java_bin.is_file())
    {
        return Ok(None);
    }
    Ok(Some(InstallReport {
        tools_dir: tools_dir.to_path_buf(),
        already_installed: true,
        manifest_path: manifest_path.to_path_buf(),
        ghidra_home: ghidra_dest.to_path_buf(),
        analyze_headless,
        ghidra_version: expected.ghidra.version.clone(),
        java_home: jdk_dest.to_path_buf(),
        java_bin,
        jdk_version: expected.jdk.version.clone(),
    }))
}

fn stage_component(
    name: &str,
    spec: &ArchiveSpec,
    source_dir: Option<&Path>,
    staging_root: &Path,
    python: &PythonCommand,
    expected_entrypoint_rel: &str,
) -> Result<PathBuf, String> {
    let staged_archive = staging_root.join(&spec.filename);
    if let Some(src_dir) = source_dir {
        let src_archive = src_dir.join(&spec.filename);
        let meta = fs::symlink_metadata(&src_archive).map_err(|e| {
            format!(
                "missing {name} archive in source directory {}: {e}",
                src_archive.display()
            )
        })?;
        if !meta.is_file() || is_reparse_or_symlink(&meta) {
            return Err(format!(
                "{name} source archive must be a regular file: {}",
                src_archive.display()
            ));
        }
        fs::copy(&src_archive, &staged_archive).map_err(|e| {
            format!(
                "cannot stage {name} archive from {}: {e}",
                src_archive.display()
            )
        })?;
    } else {
        download_https_archive(&spec.url, &staged_archive, spec.size_bytes, python)?;
    }

    verify_archive_digest_and_size(name, &staged_archive, spec.size_bytes, &spec.sha256)?;

    let extract_dir = staging_root.join(format!("extract-{name}"));
    fs::create_dir(&extract_dir)
        .map_err(|e| format!("cannot create extraction directory for {name}: {e}"))?;
    safe_extract_archive(python, &staged_archive, &extract_dir)?;

    let top_dir = single_top_level_dir(name, &extract_dir)?;
    let entrypoint = top_dir.join(Path::new(expected_entrypoint_rel));
    let ep_meta = fs::symlink_metadata(&entrypoint).map_err(|e| {
        format!(
            "{name} archive is missing required entrypoint '{expected_entrypoint_rel}' inside {}: {e}",
            top_dir.display()
        )
    })?;
    if !ep_meta.is_file() || is_reparse_or_symlink(&ep_meta) {
        return Err(format!(
            "{name} entrypoint '{expected_entrypoint_rel}' is not a regular file"
        ));
    }

    Ok(top_dir)
}

fn verify_archive_digest_and_size(
    name: &str,
    path: &Path,
    expected_size: u64,
    expected_sha256: &str,
) -> Result<(), String> {
    let file = File::open(path)
        .map_err(|e| format!("cannot open staged {name} archive {}: {e}", path.display()))?;
    let mut reader = BufReader::new(file);
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 65536];
    let mut total: u64 = 0;

    loop {
        let read = reader
            .read(&mut buffer)
            .map_err(|e| format!("failed reading staged {name} archive: {e}"))?;
        if read == 0 {
            break;
        }
        total = total
            .checked_add(read as u64)
            .ok_or_else(|| format!("{name} archive size overflow"))?;
        if total > expected_size {
            return Err(format!(
                "{name} archive size mismatch: expected {expected_size} bytes, got more than {expected_size} bytes"
            ));
        }
        hasher.update(&buffer[..read]);
    }

    if total != expected_size {
        return Err(format!(
            "{name} archive size mismatch: expected {expected_size} bytes, got {total} bytes"
        ));
    }

    let actual_sha256 = hex_lower(&hasher.finalize());
    if actual_sha256 != expected_sha256 {
        return Err(format!(
            "{name} archive SHA-256 mismatch: expected {expected_sha256}, got {actual_sha256}"
        ));
    }

    Ok(())
}

fn download_https_archive(
    url: &str,
    dest: &Path,
    max_bytes: u64,
    python: &PythonCommand,
) -> Result<(), String> {
    validate_https_url(url, "download")?;
    let curl_bin = if cfg!(windows) { "curl.exe" } else { "curl" };
    let max_size_str = max_bytes.to_string();
    match Command::new(curl_bin)
        .args([
            "--fail",
            "--location",
            "--silent",
            "--show-error",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--connect-timeout",
            "30",
            "--max-time",
            "600",
            "--max-filesize",
            &max_size_str,
            "--output",
        ])
        .arg(dest)
        .arg("--")
        .arg(url)
        .output()
    {
        Ok(out) if out.status.success() => return Ok(()),
        Ok(out) => {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
            return Err(format!(
                "HTTPS download failed via {curl_bin} ({}): {stderr}",
                out.status
            ));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("failed to invoke {curl_bin}: {e}")),
    }

    let out = python
        .command()
        .args(["-c", HTTPS_DOWNLOAD_PY, url])
        .arg(dest)
        .arg(max_bytes.to_string())
        .output()
        .map_err(|e| format!("failed to invoke Python HTTPS downloader: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        return Err(format!(
            "HTTPS download failed via Python urllib ({}): {stderr}",
            out.status
        ));
    }
    Ok(())
}

fn safe_extract_archive(
    python: &PythonCommand,
    archive_path: &Path,
    dest_dir: &Path,
) -> Result<(), String> {
    safe_extract_archive_with_limits(
        python,
        archive_path,
        dest_dir,
        MAX_ARCHIVE_UNCOMPRESSED_BYTES,
        MAX_ARCHIVE_ENTRIES,
    )
}

fn safe_extract_archive_with_limits(
    python: &PythonCommand,
    archive_path: &Path,
    dest_dir: &Path,
    max_bytes: u64,
    max_entries: usize,
) -> Result<(), String> {
    let out = python
        .command()
        .args(["-c", SAFE_EXTRACT_PY])
        .arg(archive_path)
        .arg(dest_dir)
        .arg(max_bytes.to_string())
        .arg(max_entries.to_string())
        .output()
        .map_err(|e| format!("failed to execute Python safe extractor: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        return Err(format!(
            "safe archive extraction failed for {}: {stderr}",
            archive_path.display()
        ));
    }
    Ok(())
}

fn single_top_level_dir(name: &str, extract_dir: &Path) -> Result<PathBuf, String> {
    let entries = fs::read_dir(extract_dir)
        .map_err(|e| format!("cannot inspect extracted {name} directory: {e}"))?;
    let mut dirs = Vec::new();
    for item in entries {
        let entry =
            item.map_err(|e| format!("cannot read extracted {name} directory entry: {e}"))?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| format!("cannot stat extracted {name} entry: {e}"))?;
        if is_reparse_or_symlink(&meta) || !meta.is_dir() {
            return Err(format!(
                "{name} archive must contain a single top-level directory, found non-directory entry '{}'",
                entry.file_name().to_string_lossy()
            ));
        }
        dirs.push(path);
    }
    if dirs.len() != 1 {
        return Err(format!(
            "{name} archive must contain exactly one top-level directory, found {}",
            dirs.len()
        ));
    }
    Ok(dirs.remove(0))
}

fn swap_in_dir(staged: &Path, dest: &Path, backup: &Path) -> Result<(), String> {
    let had_dest = fs::symlink_metadata(dest).is_ok();
    if had_dest {
        fs::rename(dest, backup).map_err(|e| {
            format!(
                "cannot move existing installation {} aside: {e}",
                dest.display()
            )
        })?;
    }
    if let Err(e) = fs::rename(staged, dest) {
        if had_dest {
            let _ = fs::rename(backup, dest);
        }
        return Err(format!(
            "cannot publish staged directory into {}: {e}",
            dest.display()
        ));
    }
    Ok(())
}

fn rollback_dir(dest: &Path, backup: &Path, staged: &Path) {
    if fs::symlink_metadata(dest).is_ok() {
        let _ = fs::rename(dest, staged);
    }
    if fs::symlink_metadata(backup).is_ok() {
        let _ = fs::rename(backup, dest);
    }
}

fn atomic_write(path: &Path, data: &[u8]) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("missing parent directory for {}", path.display()))?;
    let mut temp = NamedTempFile::new_in(parent)
        .map_err(|e| format!("cannot create temporary file in {}: {e}", parent.display()))?;
    temp.write_all(data)
        .map_err(|e| format!("cannot write temporary file: {e}"))?;
    temp.as_file()
        .sync_all()
        .map_err(|e| format!("cannot sync temporary file: {e}"))?;
    temp.persist(path)
        .map_err(|e| format!("cannot persist {}: {e}", path.display()))?;
    Ok(())
}

fn read_installed_manifest(path: &Path) -> Result<Option<InstalledManifest>, String> {
    const MAX_MANIFEST_BYTES: u64 = 64 * 1024;
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot stat {}: {e}", path.display())),
    };
    if !meta.is_file() || is_reparse_or_symlink(&meta) {
        return Err(format!("{} is not a regular file", path.display()));
    }
    if meta.len() > MAX_MANIFEST_BYTES {
        return Err(format!("{} exceeds 64 KiB limit", path.display()));
    }
    let bytes = fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let manifest: InstalledManifest = serde_json::from_slice(&bytes)
        .map_err(|e| format!("invalid JSON in {}: {e}", path.display()))?;
    if manifest.schema != TOOLCHAIN_MANIFEST_SCHEMA {
        return Err(format!(
            "unsupported manifest schema '{}' in {}",
            manifest.schema,
            path.display()
        ));
    }
    if !is_safe_segment(&manifest.ghidra.version) || !is_safe_segment(&manifest.jdk.version) {
        return Err(format!("unsafe version path in {}", path.display()));
    }
    Ok(Some(manifest))
}

fn read_ghidra_version(ghidra_home: &Path) -> Option<String> {
    let props = ghidra_home.join("Ghidra").join("application.properties");
    let text = read_small_text(&props)?;
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("application.version=") {
            let val = rest.trim();
            if !val.is_empty() {
                return Some(val.to_owned());
            }
        }
    }
    None
}

fn read_jdk_version(java_home: &Path) -> Option<String> {
    let release = java_home.join("release");
    let text = read_small_text(&release)?;
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("JAVA_VERSION=") {
            let val = rest.trim().trim_matches('"');
            if !val.is_empty() {
                return Some(val.to_owned());
            }
        }
    }
    None
}

fn read_small_text(path: &Path) -> Option<String> {
    let file = File::open(path).ok()?;
    let mut bytes = Vec::new();
    file.take(64 * 1024).read_to_end(&mut bytes).ok()?;
    String::from_utf8(bytes).ok()
}

fn effective_tools_dir(
    tools_dir: Option<&Path>,
    env: &BTreeMap<String, String>,
) -> Result<PathBuf, String> {
    match tools_dir {
        Some(dir) => Ok(dir.to_path_buf()),
        None => default_tools_dir(env),
    }
}

fn env_non_empty<'a>(env: &'a BTreeMap<String, String>, key: &str) -> Option<&'a str> {
    env.get(key)
        .map(String::as_str)
        .filter(|v| !v.trim().is_empty())
}

const fn headless_rel_path() -> &'static str {
    if cfg!(windows) {
        "support/analyzeHeadless.bat"
    } else {
        "support/analyzeHeadless"
    }
}

const fn java_rel_path() -> &'static str {
    if cfg!(windows) {
        "bin/java.exe"
    } else {
        "bin/java"
    }
}

fn headless_entrypoint(ghidra_home: &Path) -> PathBuf {
    ghidra_home.join(Path::new(headless_rel_path()))
}

fn java_entrypoint(java_home: &Path) -> PathBuf {
    java_home.join(Path::new(java_rel_path()))
}

fn validate_https_url(url: &str, label: &str) -> Result<(), String> {
    if !url.starts_with("https://") {
        return Err(format!(
            "{label}: URL must start with https:// (got '{url}')"
        ));
    }
    if url.len() <= "https://".len() || url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(format!("{label}: malformed URL '{url}'"));
    }
    Ok(())
}

fn is_safe_segment(s: &str) -> bool {
    !s.is_empty()
        && s != "."
        && s != ".."
        && !s.starts_with('.')
        && !s.chars().any(|c| {
            matches!(
                c,
                '/' | '\\' | '\0' | ':' | '*' | '?' | '"' | '<' | '>' | '|'
            ) || c.is_control()
                || c.is_whitespace()
        })
}

fn is_supported_archive_name(filename: &str) -> bool {
    let lower = filename.to_ascii_lowercase();
    lower.ends_with(".zip") || lower.ends_with(".tar.gz") || lower.ends_with(".tgz")
}

fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(windows)]
fn is_reparse_or_symlink(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(not(windows))]
fn is_reparse_or_symlink(meta: &fs::Metadata) -> bool {
    meta.is_symlink()
}

struct PythonCommand {
    program: &'static str,
    prefix_args: &'static [&'static str],
}

impl PythonCommand {
    fn command(&self) -> Command {
        let mut cmd = Command::new(self.program);
        cmd.args(self.prefix_args);
        cmd
    }
}

fn find_python3() -> Result<PythonCommand, String> {
    let candidates: &[(&str, &[&str])] = if cfg!(windows) {
        &[("python", &[]), ("py", &["-3"]), ("python3", &[])]
    } else {
        &[("python3", &[]), ("python", &[])]
    };

    for &(program, prefix_args) in candidates {
        let ok = Command::new(program)
            .args(prefix_args)
            .args([
                "-c",
                "import sys, zipfile, tarfile; raise SystemExit(0 if sys.version_info >= (3, 7) else 1)",
            ])
            .output()
            .is_ok_and(|out| out.status.success());
        if ok {
            return Ok(PythonCommand {
                program,
                prefix_args,
            });
        }
    }

    Err("Python 3 (>= 3.7 with stdlib zipfile and tarfile) is required to safely extract toolchain archives".into())
}

struct InstallLock {
    file: File,
}

impl InstallLock {
    fn acquire(tools_dir: &Path) -> Result<Self, String> {
        let path = tools_dir.join(".install.lock");
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .map_err(|e| format!("cannot open toolchain install lock {}: {e}", path.display()))?;
        match fs4::FileExt::try_lock(&file) {
            Ok(()) => Ok(Self { file }),
            Err(fs4::TryLockError::WouldBlock) => Err(format!(
                "toolchain install lock {} is currently held by another installer process",
                path.display()
            )),
            Err(fs4::TryLockError::Error(e)) => Err(format!(
                "cannot acquire toolchain install lock {}: {e}",
                path.display()
            )),
        }
    }
}

impl Drop for InstallLock {
    fn drop(&mut self) {
        let _ = fs4::FileExt::unlock(&self.file);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pinned_manifests_are_valid() {
        let win = ToolchainManifest::pinned_windows_x64();
        let linux = ToolchainManifest::pinned_linux_x64();
        win.validate().expect("windows manifest valid");
        linux.validate().expect("linux manifest valid");
        assert_eq!(win.ghidra.version, "12.2");
        assert_eq!(win.ghidra.size_bytes, 569_712_708);
        assert_eq!(win.jdk.version, "25.0.5.1+2");
        assert_eq!(win.jdk.size_bytes, 141_295_462);
        assert_eq!(linux.jdk.size_bytes, 141_362_230);
    }

    #[test]
    fn non_https_urls_are_rejected() {
        let mut manifest = ToolchainManifest::pinned_windows_x64();
        manifest.ghidra.url = "http://github.com/foo.zip".into();
        assert!(manifest.validate().is_err());
        manifest.ghidra.url = "file:///tmp/foo.zip".into();
        assert!(manifest.validate().is_err());
    }

    #[test]
    fn parses_various_java_version_outputs() {
        assert_eq!(
            parse_java_major_version("openjdk version \"25.0.5.1\" 2026-10-20\nOpenJDK Runtime Environment Temurin-25.0.5.1+2"),
            Some(25)
        );
        assert_eq!(
            parse_java_major_version("openjdk version \"25\" 2025-09-16"),
            Some(25)
        );
        assert_eq!(
            parse_java_major_version("openjdk version \"25-ea\" 2025-06-17"),
            Some(25)
        );
        assert_eq!(
            parse_java_major_version("openjdk version \"21.0.4\" 2024-07-16 LTS"),
            Some(21)
        );
        assert_eq!(
            parse_java_major_version("java version \"1.8.0_402\""),
            Some(8)
        );
        assert_eq!(parse_java_major_version("OpenJDK 64-Bit Server VM"), None);
        assert_eq!(
            parse_java_major_version("OpenJDK 64-Bit Server VM (build 25.0.5.1+2)"),
            None
        );
        assert_eq!(parse_java_major_version("not a version"), None);
    }

    #[test]
    fn advisory_install_lock_recovers_from_preexisting_file_and_blocks_concurrent() {
        let tmp = tempfile::tempdir().unwrap();
        let tools_dir = tmp.path();
        // Pre-existing .install.lock (e.g. from a crashed process) must not block acquire.
        fs::write(tools_dir.join(".install.lock"), b"99999\n").unwrap();

        let guard = InstallLock::acquire(tools_dir).expect("acquire succeeds on stale file");
        let err = InstallLock::acquire(tools_dir)
            .err()
            .expect("second concurrent acquire must fail");
        assert!(err.contains("currently held"), "{err}");
        drop(guard);

        let reacquired = InstallLock::acquire(tools_dir);
        assert!(reacquired.is_ok());
    }

    #[test]
    fn default_tools_dir_precedence() {
        let mut env = BTreeMap::new();
        env.insert("LOCALAPPDATA".into(), r"C:\Users\dev\AppData\Local".into());
        env.insert("XDG_DATA_HOME".into(), "/home/dev/.xdg".into());
        env.insert("HOME".into(), "/home/dev".into());

        let resolved = default_tools_dir(&env).unwrap();
        if cfg!(windows) {
            assert_eq!(
                resolved,
                PathBuf::from(r"C:\Users\dev\AppData\Local")
                    .join("Sledgehammer")
                    .join("tools")
            );
        } else {
            assert_eq!(
                resolved,
                PathBuf::from("/home/dev/.xdg")
                    .join("sledgehammer")
                    .join("tools")
            );
        }

        env.insert(TOOLS_DIR_ENV.into(), "/custom/tools".into());
        assert_eq!(
            default_tools_dir(&env).unwrap(),
            PathBuf::from("/custom/tools")
        );
    }

    #[test]
    fn zip_bomb_limits_fail_closed() {
        let python = find_python3().unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let zip_path = tmp.path().join("bomb.zip");
        let dest = tmp.path().join("out");
        fs::create_dir_all(&dest).unwrap();

        let make_zip = r#"import sys, zipfile
p = sys.argv[1]
with zipfile.ZipFile(p, "w", compression=zipfile.ZIP_DEFLATED) as zf:
    zf.writestr("top/a.txt", b"A" * 2048)
    zf.writestr("top/b.txt", b"B" * 2048)
    zf.writestr("top/c.txt", b"C" * 2048)
"#;
        let status = python
            .command()
            .args(["-c", make_zip])
            .arg(&zip_path)
            .status()
            .unwrap();
        assert!(status.success());

        let byte_err =
            safe_extract_archive_with_limits(&python, &zip_path, &dest, 4096, 100).unwrap_err();
        assert!(byte_err.contains("exceeds limit"), "{byte_err}");
        assert!(fs::read_dir(&dest).unwrap().next().is_none());

        let count_err =
            safe_extract_archive_with_limits(&python, &zip_path, &dest, 1_000_000, 2).unwrap_err();
        assert!(count_err.contains("exceeds limit"), "{count_err}");
        assert!(fs::read_dir(&dest).unwrap().next().is_none());
    }
}
