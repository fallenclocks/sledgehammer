//! Bundled progressive-disclosure Agent Skill (`skills/sledgehammer/`) and atomic installer.
//!
//! Embeds `SKILL.md`, `reference.md`, and `examples.md` directly into the `sledgehammer-discover`
//! developer CLI so users can install the exact matching skill version into Claude Code, Codex,
//! Antigravity, or `.agents/skills/` with one command (`sledgehammer-discover skill install`).

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sledgehammer_index::{naming::file_sha256, project};

/// Stable installed directory name for Sledgehammer's bundled Agent Skill.
pub const SKILL_NAME: &str = "sledgehammer";

/// Embedded `skills/sledgehammer/SKILL.md`.
pub const SKILL_MD: &str = include_str!("../../../skills/sledgehammer/SKILL.md");

/// Embedded `skills/sledgehammer/reference.md`.
pub const REFERENCE_MD: &str = include_str!("../../../skills/sledgehammer/reference.md");

/// Embedded `skills/sledgehammer/examples.md`.
pub const EXAMPLES_MD: &str = include_str!("../../../skills/sledgehammer/examples.md");

/// One file inside the bundled Sledgehammer Agent Skill.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BundledSkillFile {
    /// Filename relative to the installed skill directory.
    pub name: &'static str,
    /// Exact UTF-8 (no-BOM) Markdown contents embedded at compile time.
    pub content: &'static str,
}

const BUNDLED_FILES: &[BundledSkillFile] = &[
    BundledSkillFile {
        name: "SKILL.md",
        content: SKILL_MD,
    },
    BundledSkillFile {
        name: "reference.md",
        content: REFERENCE_MD,
    },
    BundledSkillFile {
        name: "examples.md",
        content: EXAMPLES_MD,
    },
];

/// Returns all files bundled in the Sledgehammer Agent Skill.
#[must_use]
pub const fn bundled_files() -> &'static [BundledSkillFile] {
    BUNDLED_FILES
}

/// Looks up one bundled file by exact filename (`SKILL.md`, `reference.md`, or `examples.md`).
#[must_use]
pub fn bundled_file(name: &str) -> Option<&'static BundledSkillFile> {
    BUNDLED_FILES.iter().find(|f| f.name == name)
}

/// Computes a deterministic lowercase 64-hex SHA-256 digest over all bundled skill files.
#[must_use]
pub fn bundle_sha256() -> String {
    let mut material = Vec::new();
    for file in BUNDLED_FILES {
        material.extend_from_slice(file.name.as_bytes());
        material.push(0);
        material.extend_from_slice(file.content.as_bytes());
        material.push(0);
    }
    file_sha256(&material)
}

/// Supported installation targets for `sledgehammer-discover skill install` / `status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SkillTarget {
    /// Claude Code (`.claude/skills/sledgehammer` or `~/.claude/skills/sledgehammer`).
    Claude,
    /// OpenAI Codex (`.codex/skills/sledgehammer` or `~/.codex/skills/sledgehammer`).
    Codex,
    /// Antigravity (`.agents/skills/sledgehammer` or `~/.gemini/antigravity/skills/sledgehammer`).
    Antigravity,
    /// Cross-agent standard directory (`.agents/skills/sledgehammer` or `~/.agents/skills/sledgehammer`).
    Agents,
    /// Explicit destination directory override (`--dir <path>`).
    Dir(PathBuf),
}

impl SkillTarget {
    /// Parses a target name (`claude`, `codex`, `antigravity`, `agents`).
    ///
    /// # Errors
    /// Returns an error for unrecognized target names.
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "claude" | "claude-code" => Ok(Self::Claude),
            "codex" => Ok(Self::Codex),
            "antigravity" | "agy" => Ok(Self::Antigravity),
            "agents" | "standard" => Ok(Self::Agents),
            other => Err(format!(
                "unknown skill target '{other}' (expected claude, codex, antigravity, or agents)"
            )),
        }
    }

    /// Resolves the destination skill directory relative to `workspace_dir` (when `global == false`)
    /// or `home_dir` (when `global == true`).
    ///
    /// # Errors
    /// Returns an error if `global` is requested without a resolved home directory.
    pub fn resolve_dir(
        &self,
        workspace_dir: &Path,
        home_dir: Option<&Path>,
        global: bool,
    ) -> Result<PathBuf, String> {
        if let Self::Dir(explicit) = self {
            return Ok(explicit.clone());
        }
        if global {
            let home = home_dir.ok_or(
                "cannot resolve user home directory for --global (HOME / USERPROFILE not set)",
            )?;
            let dir = match self {
                Self::Claude => home.join(".claude").join("skills").join(SKILL_NAME),
                Self::Codex => home.join(".codex").join("skills").join(SKILL_NAME),
                Self::Antigravity => home
                    .join(".gemini")
                    .join("antigravity")
                    .join("skills")
                    .join(SKILL_NAME),
                Self::Agents => home.join(".agents").join("skills").join(SKILL_NAME),
                Self::Dir(_) => unreachable!(),
            };
            Ok(dir)
        } else {
            let dir = match self {
                Self::Claude => workspace_dir
                    .join(".claude")
                    .join("skills")
                    .join(SKILL_NAME),
                Self::Codex => workspace_dir.join(".codex").join("skills").join(SKILL_NAME),
                Self::Antigravity | Self::Agents => workspace_dir
                    .join(".agents")
                    .join("skills")
                    .join(SKILL_NAME),
                Self::Dir(_) => unreachable!(),
            };
            Ok(dir)
        }
    }
}

/// Resolves the current user's home directory from standard environment variables (`HOME`, `USERPROFILE`).
#[must_use]
pub fn user_home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

/// Options controlling [`install_skill`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkillInstallOptions {
    /// Destination directory that will hold `SKILL.md`, `reference.md`, and `examples.md`.
    pub target_dir: PathBuf,
    /// When `true`, overwrite existing files whose contents differ from the bundled version.
    pub force: bool,
}

/// Summary returned by [`install_skill`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SkillInstallReport {
    /// Destination directory where the skill files were written or verified.
    pub target_dir: PathBuf,
    /// Skill name (`"sledgehammer"`).
    pub skill_name: String,
    /// SHA-256 digest of the bundled skill content.
    pub bundle_sha256: String,
    /// Filenames newly created or updated during this call.
    pub written: Vec<String>,
    /// Filenames that already matched the bundled bytes identically.
    pub unchanged: Vec<String>,
}

/// Per-file installation status returned inside [`SkillStatusReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SkillFileStatus {
    /// Relative filename (`SKILL.md`, `reference.md`, `examples.md`).
    pub name: String,
    /// One of `"up_to_date"`, `"missing"`, or `"modified"`.
    pub state: String,
    /// Expected SHA-256 of the bundled file.
    pub expected_sha256: String,
    /// Observed SHA-256 on disk when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actual_sha256: Option<String>,
}

/// Summary returned by [`skill_status`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SkillStatusReport {
    /// Destination directory checked.
    pub target_dir: PathBuf,
    /// Skill name (`"sledgehammer"`).
    pub skill_name: String,
    /// SHA-256 digest of the bundled skill content.
    pub bundle_sha256: String,
    /// `true` when all bundled files exist on disk.
    pub installed: bool,
    /// `true` when all bundled files exist and match the bundled SHA-256 digests exactly.
    pub up_to_date: bool,
    /// Individual file statuses.
    pub files: Vec<SkillFileStatus>,
}

fn reject_symlink(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "refusing symlink in skill install path: {}",
                    path.display()
                ));
            }
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                if meta.file_attributes() & 0x400 != 0 {
                    return Err(format!(
                        "refusing reparse point in skill install path: {}",
                        path.display()
                    ));
                }
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("cannot inspect {}: {e}", path.display())),
    }
}

fn validate_target_dir(target_dir: &Path) -> Result<PathBuf, String> {
    let abs = std::path::absolute(target_dir)
        .map_err(|e| format!("invalid skill target path {}: {e}", target_dir.display()))?;
    if let Some(parent) = abs.parent() {
        if parent.file_name().and_then(|n| n.to_str()) == Some("skills") {
            reject_symlink(parent)?;
            if let Some(grandparent) = parent.parent() {
                if matches!(
                    grandparent.file_name().and_then(|n| n.to_str()),
                    Some(".claude" | ".codex" | ".agents" | "antigravity")
                ) {
                    reject_symlink(grandparent)?;
                }
            }
        }
    }
    reject_symlink(&abs)?;
    if let Ok(meta) = fs::symlink_metadata(&abs) {
        if !meta.is_dir() {
            return Err(format!(
                "skill target path exists and is not a directory: {}",
                abs.display()
            ));
        }
    }
    Ok(abs)
}

/// Atomically installs the bundled Sledgehammer Agent Skill (`SKILL.md`, `reference.md`,
/// `examples.md`) as UTF-8 without BOM into `opts.target_dir`.
///
/// * Idempotent: if all files already match the bundled bytes, writes nothing.
/// * Fail-closed: rejects symlinks and refuses to overwrite locally modified files unless
///   `opts.force` is `true` (checking all files before touching disk).
///
/// # Errors
/// Returns an error if `target_dir` or any file is a symlink/non-directory, if any file was
/// modified locally and `!opts.force`, or on filesystem I/O failure.
pub fn install_skill(opts: &SkillInstallOptions) -> Result<SkillInstallReport, String> {
    let abs_dir = validate_target_dir(&opts.target_dir)?;

    let mut to_write: Vec<&BundledSkillFile> = Vec::new();
    let mut unchanged: Vec<String> = Vec::new();
    let mut modified: Vec<String> = Vec::new();

    for file in BUNDLED_FILES {
        let dest = abs_dir.join(file.name);
        reject_symlink(&dest)?;
        match fs::symlink_metadata(&dest) {
            Ok(meta) => {
                if !meta.is_file() {
                    return Err(format!(
                        "skill destination exists and is not a regular file: {}",
                        dest.display()
                    ));
                }
                let existing = fs::read(&dest)
                    .map_err(|e| format!("cannot read existing {}: {e}", dest.display()))?;
                if existing == file.content.as_bytes() {
                    unchanged.push(file.name.to_owned());
                } else if opts.force {
                    to_write.push(file);
                } else {
                    modified.push(file.name.to_owned());
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                to_write.push(file);
            }
            Err(e) => return Err(format!("cannot inspect {}: {e}", dest.display())),
        }
    }

    if !modified.is_empty() {
        return Err(format!(
            "refusing to overwrite modified skill file(s) in {}: {} (pass --force to overwrite)",
            abs_dir.display(),
            modified.join(", ")
        ));
    }

    if !to_write.is_empty() {
        fs::create_dir_all(&abs_dir)
            .map_err(|e| format!("cannot create {}: {e}", abs_dir.display()))?;
    }

    let mut written = Vec::with_capacity(to_write.len());
    for file in to_write {
        let dest = abs_dir.join(file.name);
        project::atomic(&dest, file.content.as_bytes())?;
        written.push(file.name.to_owned());
    }

    Ok(SkillInstallReport {
        target_dir: abs_dir,
        skill_name: SKILL_NAME.to_owned(),
        bundle_sha256: bundle_sha256(),
        written,
        unchanged,
    })
}

/// Checks whether the bundled Sledgehammer Agent Skill is installed and up to date in `target_dir`.
///
/// # Errors
/// Returns an error if `target_dir` or a skill file path is a symlink or unreadable.
pub fn skill_status(target_dir: &Path) -> Result<SkillStatusReport, String> {
    let abs_dir = validate_target_dir(target_dir)?;
    let mut files = Vec::with_capacity(BUNDLED_FILES.len());
    let mut installed = true;
    let mut up_to_date = true;

    for file in BUNDLED_FILES {
        let expected_sha256 = file_sha256(file.content.as_bytes());
        let dest = abs_dir.join(file.name);
        reject_symlink(&dest)?;
        let (state, actual_sha256) = match fs::read(&dest) {
            Ok(bytes) => {
                let actual = file_sha256(&bytes);
                if actual == expected_sha256 {
                    ("up_to_date".to_owned(), Some(actual))
                } else {
                    up_to_date = false;
                    ("modified".to_owned(), Some(actual))
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                installed = false;
                up_to_date = false;
                ("missing".to_owned(), None)
            }
            Err(e) => return Err(format!("cannot read {}: {e}", dest.display())),
        };
        files.push(SkillFileStatus {
            name: file.name.to_owned(),
            state,
            expected_sha256,
            actual_sha256,
        });
    }

    Ok(SkillStatusReport {
        target_dir: abs_dir,
        skill_name: SKILL_NAME.to_owned(),
        bundle_sha256: bundle_sha256(),
        installed,
        up_to_date,
        files,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundled_files_have_frontmatter_and_no_utf8_bom() {
        assert!(SKILL_MD.starts_with("---\nname: sledgehammer\n"));
        for file in bundled_files() {
            assert!(
                !file.content.as_bytes().starts_with(&[0xEF, 0xBB, 0xBF]),
                "{} must not contain a UTF-8 BOM",
                file.name
            );
            assert!(!file.content.is_empty());
        }
        assert_eq!(bundle_sha256().len(), 64);
    }

    #[test]
    fn install_is_idempotent_refuses_overwrite_without_force_and_reports_status() {
        let tmp = tempfile::tempdir().unwrap();
        let target_dir = tmp.path().join(".agents/skills/sledgehammer");

        // Initially missing.
        let before = skill_status(&target_dir).unwrap();
        assert!(!before.installed);
        assert!(!before.up_to_date);

        // Fresh install writes all 3 files.
        let first = install_skill(&SkillInstallOptions {
            target_dir: target_dir.clone(),
            force: false,
        })
        .unwrap();
        assert_eq!(
            first.written,
            vec!["SKILL.md", "reference.md", "examples.md"]
        );
        assert!(first.unchanged.is_empty());

        let after = skill_status(&target_dir).unwrap();
        assert!(after.installed);
        assert!(after.up_to_date);

        // Idempotent re-run writes nothing.
        let second = install_skill(&SkillInstallOptions {
            target_dir: target_dir.clone(),
            force: false,
        })
        .unwrap();
        assert!(second.written.is_empty());
        assert_eq!(
            second.unchanged,
            vec!["SKILL.md", "reference.md", "examples.md"]
        );

        // Locally modifying a file causes status to report modified and install without --force to fail closed.
        fs::write(target_dir.join("reference.md"), "custom edit").unwrap();
        let mod_status = skill_status(&target_dir).unwrap();
        assert!(mod_status.installed);
        assert!(!mod_status.up_to_date);
        assert_eq!(mod_status.files[1].state, "modified");

        let err = install_skill(&SkillInstallOptions {
            target_dir: target_dir.clone(),
            force: false,
        })
        .unwrap_err();
        assert!(
            err.contains("reference.md") && err.contains("--force"),
            "{err}"
        );

        // `--force` overwrites cleanly and restores up_to_date.
        let forced = install_skill(&SkillInstallOptions {
            target_dir: target_dir.clone(),
            force: true,
        })
        .unwrap();
        assert_eq!(forced.written, vec!["reference.md"]);
        assert_eq!(forced.unchanged, vec!["SKILL.md", "examples.md"]);
        assert!(skill_status(&target_dir).unwrap().up_to_date);
    }

    #[test]
    fn target_dir_resolution_covers_workspace_and_global_layouts() {
        let ws = Path::new("/ws");
        let home = Path::new("/home/dev");
        assert_eq!(
            SkillTarget::Claude
                .resolve_dir(ws, Some(home), false)
                .unwrap(),
            PathBuf::from("/ws/.claude/skills/sledgehammer")
        );
        assert_eq!(
            SkillTarget::Codex
                .resolve_dir(ws, Some(home), true)
                .unwrap(),
            PathBuf::from("/home/dev/.codex/skills/sledgehammer")
        );
        assert_eq!(
            SkillTarget::Antigravity
                .resolve_dir(ws, Some(home), false)
                .unwrap(),
            PathBuf::from("/ws/.agents/skills/sledgehammer")
        );
        assert_eq!(
            SkillTarget::Antigravity
                .resolve_dir(ws, Some(home), true)
                .unwrap(),
            PathBuf::from("/home/dev/.gemini/antigravity/skills/sledgehammer")
        );
        assert_eq!(
            SkillTarget::Agents
                .resolve_dir(ws, Some(home), true)
                .unwrap(),
            PathBuf::from("/home/dev/.agents/skills/sledgehammer")
        );
    }

    #[cfg(unix)]
    #[test]
    fn install_rejects_symlinks_in_target_or_files() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let real_dir = tmp.path().join("real");
        fs::create_dir_all(&real_dir).unwrap();

        let link_dir = tmp.path().join("linked-skill");
        symlink(&real_dir, &link_dir).unwrap();
        let err = install_skill(&SkillInstallOptions {
            target_dir: link_dir,
            force: true,
        })
        .unwrap_err();
        assert!(err.contains("symlink"), "{err}");

        let target_dir = tmp.path().join(".agents/skills/sledgehammer");
        fs::create_dir_all(&target_dir).unwrap();
        let outside = tmp.path().join("outside.txt");
        fs::write(&outside, "secret").unwrap();
        symlink(&outside, target_dir.join("SKILL.md")).unwrap();
        let err = install_skill(&SkillInstallOptions {
            target_dir,
            force: true,
        })
        .unwrap_err();
        assert!(err.contains("symlink"), "{err}");
    }
}
