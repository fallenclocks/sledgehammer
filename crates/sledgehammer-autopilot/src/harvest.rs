//! Harvest in Autopilot runs: the rule, the private merged file and the numbers.
//!
//! A harvest (`sledgehammer-recorder`'s `harvest.rs`) copies the game's own module out of
//! its memory a short while after the first frame, and reads the registries the game built
//! when it started: Unreal Engine's reflection data, registration tables filled at
//! start-up. On a build whose code is readable on disk that copy adds names the file does
//! not hold. On a build whose code is scrambled on disk the copy is the restored code, and
//! taking it would get around the protection.
//!
//! **The line.** Autopilot never takes a live harvest of a build with any opaque (packed
//! or encrypted on disk) code section: [`opaque_refusal`] answers the protected-code rule
//! when recon found any opaque range. The fence applies it to the `harvest_registries`
//! tool ([`crate::fence::Fence::check`]), and the tool checks it again. Nothing here
//! changes the recorder's harvest, or what the owner can do with it outside Autopilot.
//!
//! The merged result of a run's harvests of one build is kept in the run folder as
//! `harvests/<exe-sha-prefix>.json` ([`HarvestFile`], `sledgehammer.autopilot-harvest/1`):
//! it holds the game's strings, so it is private like the rest of the run folder and is a
//! per-build kind for the content guard and the push check. [`thinness`] is the number
//! recon reports for how thin the offline catalog is.
//!
//! Plain logic: no MCP types and no game here; the tool is `sledgehammer-mcp`'s
//! `harvest_registries`.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sledgehammer_discover::catalog::Catalog;
use sledgehammer_discover::live::Harvest;
use sledgehammer_discover::project::MAX_HARVEST_BYTES;

use crate::launch::{LauncherKind, SessionKind};
use crate::live_session::{output_name, SessionRecord, LIVE_DIR};
use crate::recon::RvaRange;
use crate::rundir::{read_limited, runs_root, write_json_atomic, RunDir};
use crate::saves::{checked_path, Directories};

/// The tool's name.
pub const HARVEST_TOOL: &str = "harvest_registries";
/// The journal step of a harvest (stage `live`).
pub const HARVEST_LINE: &str = "harvest";
/// Schema of the merged file.
pub const HARVEST_SCHEMA: &str = "sledgehammer.autopilot-harvest/1";
/// The run folder's subfolder for merged harvests.
pub const HARVESTS_DIR: &str = "harvests";
/// Characters of the EXE's SHA-256 in the merged file's name.
pub const PREFIX_CHARS: usize = 16;
/// Most harvest steps in one recipe.
pub const MAX_HARVEST_STEPS: usize = 3;
/// What [`CatalogThinness::share`] is the share of.
pub const THINNESS_DEFINITION: &str = "share of the functions with unwind data (the exception directory's entries) that the file's own catalog gives a name or an anchor: a function that references a string in the image, or that a registry entry names. Imports do not count. A low share means the names and registries are built when the game starts, not stored in the file.";

/// The protected-code refusal of a live harvest: `Some` when recon found any opaque code
/// range, `None` when every executable section can be read on disk.
#[must_use]
pub fn opaque_refusal(opaque: &[RvaRange]) -> Option<String> {
    let first = opaque.first()?;
    let more = if opaque.len() > 1 {
        format!(" (and {} more)", opaque.len() - 1)
    } else {
        String::new()
    };
    Some(format!(
        "{HARVEST_TOOL} is refused by the protected-code rule: section {} (0x{:X} to 0x{:X}){more} cannot be read on disk (packed or encrypted). A live harvest copies the game's own module out of memory, and on a build with opaque code that copy is the restored code, so taking it would get around the protection. Autopilot never takes a live harvest of such a build; protected code stays closed",
        first.section, first.start, first.end
    ))
}

/// How thin the offline catalog is, as a number with its definition.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogThinness {
    /// Functions with unwind data in the image.
    pub functions: usize,
    /// Of those, functions the catalog gives a name or an anchor.
    pub named_or_anchored: usize,
    /// `named_or_anchored / functions`, 0 to 1 (0 when there are no functions).
    pub share: f64,
    /// What the share is the share of ([`THINNESS_DEFINITION`]).
    pub definition: String,
}

/// The thinness of `catalog`.
#[must_use]
pub fn thinness(catalog: &Catalog) -> CatalogThinness {
    let mut set: BTreeSet<u32> = BTreeSet::new();
    for s in &catalog.strings {
        set.extend(s.uses.iter().filter_map(|u| u.function.map(|f| f.0)));
    }
    for r in &catalog.registries {
        set.extend(r.entries.iter().map(|e| e.target.0));
    }
    let functions = catalog.image.runtime_functions;
    let named_or_anchored = set.len();
    #[allow(clippy::cast_precision_loss)]
    let share = if functions == 0 {
        0.0
    } else {
        ((named_or_anchored as f64 / functions as f64).min(1.0) * 10_000.0).round() / 10_000.0
    };
    CatalogThinness {
        functions,
        named_or_anchored,
        share,
        definition: THINNESS_DEFINITION.to_owned(),
    }
}

/// What a harvest holds, as counts only.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarvestCounts {
    /// Strings that code references.
    pub strings: usize,
    /// RTTI classes.
    pub classes: usize,
    /// Registries.
    pub registries: usize,
    /// Call edges.
    pub call_edges: usize,
}

impl HarvestCounts {
    /// The counts of `h`.
    #[must_use]
    pub fn of(h: &Harvest) -> Self {
        let c = h.catalog.counts();
        Self {
            strings: c.referenced_strings,
            classes: c.classes,
            registries: c.registries,
            call_edges: h.graph.calls.len(),
        }
    }

    /// `strings 10 -> 14, classes 2 -> 2, ...`, for a journal note.
    #[must_use]
    pub fn change_text(self, after: Self) -> String {
        format!(
            "strings {} -> {}, classes {} -> {}, registries {} -> {}, call edges {} -> {}",
            self.strings,
            after.strings,
            self.classes,
            after.classes,
            self.registries,
            after.registries,
            self.call_edges,
            after.call_edges
        )
    }
}

/// `harvests/<exe-sha-prefix>.json`: the merged harvests of one build. Its schema comes
/// first: the content guard reads the first 4 KiB of a file.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HarvestFile {
    /// Always [`HARVEST_SCHEMA`].
    pub schema: String,
    /// SHA-256 of the EXE every harvest in it was taken of.
    pub exe_sha256: String,
    /// What was merged into it, oldest first (run IDs, session numbers and counts, no paths).
    pub sources: Vec<String>,
    /// The merged harvest.
    pub harvest: Harvest,
}

/// The file's name for an EXE.
#[must_use]
pub fn file_name(exe_sha256: &str) -> String {
    let prefix: String = exe_sha256.chars().take(PREFIX_CHARS).collect();
    format!("{}.json", prefix.to_ascii_lowercase())
}

/// `<run>/harvests/<prefix>.json`.
#[must_use]
pub fn file_path(run: &Path, exe_sha256: &str) -> PathBuf {
    run.join(HARVESTS_DIR).join(file_name(exe_sha256))
}

// Compare only path components. A sibling's mission may name an arbitrary host;
// never resolve that string on disk. Canonical Windows paths use verbatim prefixes.
fn same_root(actual: &Path, declared: &Path) -> bool {
    #[cfg(windows)]
    {
        use std::path::{Component, Prefix};
        fn prefix<'a>(parts: &mut std::path::Components<'a>) -> Option<Prefix<'a>> {
            let Component::Prefix(p) = parts.next()? else {
                return None;
            };
            Some(match p.kind() {
                Prefix::VerbatimDisk(drive) => Prefix::Disk(drive),
                Prefix::VerbatimUNC(host, share) => Prefix::UNC(host, share),
                other => other,
            })
        }
        let mut a = actual.components();
        let mut b = declared.components();
        // OsStr folds ASCII without lossy conversion or expanding Unicode names.
        let same_volume = match (prefix(&mut a), prefix(&mut b)) {
            (Some(Prefix::Disk(x)), Some(Prefix::Disk(y))) => x.eq_ignore_ascii_case(&y),
            (Some(Prefix::UNC(host, share)), Some(Prefix::UNC(other_host, other_share))) => {
                host.eq_ignore_ascii_case(other_host) && share.eq_ignore_ascii_case(other_share)
            }
            _ => false,
        };
        same_volume
            && a.all(|part| match (part, b.next()) {
                (Component::RootDir, Some(Component::RootDir)) => true,
                (Component::Normal(x), Some(Component::Normal(y))) => x.eq_ignore_ascii_case(y),
                _ => false,
            })
            && b.next().is_none()
    }
    #[cfg(not(windows))]
    {
        actual == declared
    }
}

// Trust only a run whose identity, project and build agree with its location.
fn check_run(run: &Path, sha: &str, pins: &mut Directories) -> Result<(), String> {
    if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid harvest build ID".into());
    }
    pins.require(run)?;
    let dir = RunDir::open(run)?;
    for file in [dir.state_path(), dir.mission_path(), dir.recon_path()] {
        if !checked_path(&file, false)? {
            return Err("incomplete harvest run".into());
        }
    }
    dir.read_state()?;
    let mission = crate::mission::Mission::load(&dir.mission_path())?;
    let root = runs_root(&mission.game.project);
    if !run.parent().is_some_and(|parent| same_root(parent, &root)) {
        return Err("harvest run belongs to another project".into());
    }
    if !crate::recon::read_recon(&dir.recon_path())?
        .exe_sha256
        .eq_ignore_ascii_case(sha)
    {
        return Err("harvest run describes another build".into());
    }
    Ok(())
}

/// Checks the completed record against the driver's original launch reply, then keeps
/// the output directories pinned while the recorder's nested files are scanned.
///
/// # Errors
/// The record no longer names this session's output or its tree contains a redirect.
pub fn with_output<T>(
    run: &Path,
    launched: &serde_json::Value,
    record: &SessionRecord,
    scan: impl FnOnce(&Path) -> T,
) -> Result<T, String> {
    let name = output_name(record.launcher.kind, record.n);
    let relative = format!("{LIVE_DIR}/{name}");
    if record.kind != SessionKind::Harvest
        || record.launcher.kind == LauncherKind::Attach
        || launched["session"] != record.n
        || launched["launcher"] != serde_json::json!(record.launcher.kind)
        || launched["selftest_out"] != relative
        || record.selftest_out.as_deref() != Some(&relative)
    {
        return Err("harvest output does not match the launched session".into());
    }
    let root = run.join(LIVE_DIR).join(name);
    let mut pins = Directories::default();
    let mut pending = vec![root.clone()];
    while let Some(dir) = pending.pop() {
        pins.require(&dir)?;
        for entry in std::fs::read_dir(dir).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            let path = entry.path();
            if entry.file_type().map_err(|e| e.to_string())?.is_dir() {
                pending.push(path);
            } else if !checked_path(&path, false)? {
                return Err("harvest output disappeared".into());
            }
        }
    }
    Ok(scan(&root))
}

impl HarvestFile {
    /// Reads and checks a merged file: its schema, its format, and that it was taken of the
    /// EXE with `exe_sha256`.
    ///
    /// # Errors
    /// Unreadable, too large, not a merged harvest, or of another build.
    pub fn read(path: &Path, exe_sha256: &str) -> Result<Self, String> {
        let bytes = read_limited(path, MAX_HARVEST_BYTES)?;
        let file: Self =
            serde_json::from_slice(&bytes).map_err(|e| format!("not a merged harvest: {e}"))?;
        if file.schema != HARVEST_SCHEMA {
            return Err(format!("schema must be {HARVEST_SCHEMA}"));
        }
        if !file.exe_sha256.eq_ignore_ascii_case(exe_sha256) {
            return Err("it describes another build".to_owned());
        }
        file.harvest.check(exe_sha256)?;
        Ok(file)
    }

    /// Writes the file into `run`'s `harvests` folder, atomically, and returns its name
    /// relative to the run folder.
    ///
    /// # Errors
    /// The folder or the file cannot be written.
    pub fn write(&self, run: &Path) -> Result<String, String> {
        let mut pins = Directories::default();
        check_run(run, &self.exe_sha256, &mut pins)?;
        let dir = run.join(HARVESTS_DIR);
        pins.ensure(&dir)?;
        let name = file_name(&self.exe_sha256);
        let path = dir.join(&name);
        checked_path(&path, false)?;
        write_json_atomic(&path, self)?;
        Ok(format!("{HARVESTS_DIR}/{name}"))
    }
}

/// The project's earlier merged harvests of a build: every run folder next to `run` that
/// holds one (this run's own too), oldest run first, and what could not be used.
#[derive(Debug, Default)]
pub struct Earlier {
    /// The merged files, in run-folder order.
    pub files: Vec<HarvestFile>,
    /// Files left out and why (run folder names, no other paths).
    pub unusable: Vec<String>,
}

impl Earlier {
    /// Preserve first occurrence order, including labels from legacy files.
    #[must_use]
    pub fn sources_with(&self, run_id: &str, session: u32, files: usize) -> Vec<String> {
        let mut seen = BTreeSet::new();
        self.files
            .iter()
            .flat_map(|file| file.sources.iter().cloned())
            .chain(std::iter::once(format!(
                "run {run_id}, session {session}: {files} harvest file(s)"
            )))
            .filter(|label| seen.insert(label.clone()))
            .collect()
    }
}

/// Finds the earlier merged harvests of the build with `exe_sha256` among the runs next to
/// `run` (`<project>/autopilot/runs/*`). A file that cannot be read or checked is listed
/// in [`Earlier::unusable`] and left out: it is never merged.
#[must_use]
pub fn earlier(run: &Path, exe_sha256: &str) -> Earlier {
    let mut out = Earlier::default();
    let mut root_pins = Directories::default();
    if check_run(run, exe_sha256, &mut root_pins).is_err() {
        return out;
    }
    let Some(runs) = run.parent() else {
        return out;
    };
    let Ok(list) = std::fs::read_dir(runs) else {
        return out;
    };
    let mut dirs: Vec<PathBuf> = list.filter_map(Result::ok).map(|e| e.path()).collect();
    dirs.sort();
    for dir in dirs {
        let file = file_path(&dir, exe_sha256);
        let mut pins = Directories::default();
        if !dir
            .file_name()
            .and_then(|id| id.to_str())
            .is_some_and(crate::rundir::id_ok)
            || !matches!(checked_path(&dir, true), Ok(true))
            || matches!(checked_path(&file, false), Ok(false))
            || check_run(&dir, exe_sha256, &mut pins).is_err()
        {
            continue;
        }
        if pins.require(&dir.join(HARVESTS_DIR)).is_err()
            || !matches!(checked_path(&file, false), Ok(true))
        {
            out.unusable.push(format!(
                "{}: unsafe harvest file",
                dir.file_name().unwrap_or_default().to_string_lossy()
            ));
            continue;
        }
        match HarvestFile::read(&file, exe_sha256) {
            Ok(f) => out.files.push(f),
            Err(e) => out.unusable.push(format!(
                "{}: {e}",
                dir.file_name().unwrap_or_default().to_string_lossy()
            )),
        }
    }
    out
}

/// Merges the earlier harvests, then `new`, into one (the merge `sledgehammer-discover
/// merge-harvest` uses). Returns it and the labels of what went in.
///
/// # Errors
/// A harvest does not merge (another build, an inconsistent graph).
pub fn merge_all(earlier: Vec<HarvestFile>, new: Harvest) -> Result<Harvest, String> {
    let mut merged: Option<Harvest> = None;
    let later = earlier.into_iter().map(|f| f.harvest).chain([new]);
    for h in later {
        match &mut merged {
            None => {
                h.check(&h.exe_sha256)?;
                merged = Some(h);
            }
            Some(m) => {
                m.merge(h)?;
            }
        }
    }
    merged.ok_or_else(|| "no harvest to merge".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn verbatim_and_ordinary_paths_name_the_same_run_root() {
        assert!(same_root(
            Path::new(r"\\?\C:\project\autopilot\runs"),
            Path::new("C:/project/autopilot/runs")
        ));
        assert!(same_root(
            Path::new(r"\\host\share\runs"),
            Path::new(r"\\?\UNC\host\share\runs")
        ));
        assert!(!same_root(
            Path::new(r"\\?\C:\project\autopilot\runs"),
            Path::new("D:/project/autopilot/runs")
        ));
    }

    #[cfg(windows)]
    #[test]
    fn windows_root_matching_folds_case_but_preserves_volumes_and_components() {
        let drive = Path::new(r"\\?\C:\Project\Autopilot\Runs");
        assert!(same_root(drive, Path::new("c:/project/AUTOPILOT/runs")));
        let unc = Path::new(r"\\?\UNC\SERVER\Share\Project\Runs");
        assert!(same_root(unc, Path::new(r"\\Server\SHARE\project\runs")));
        for other in [
            r"\\other\share\project\runs",
            r"\\server\other\project\runs",
            r"\\server\share\project\runs-extra",
            r"\\server\share\project\runs\extra",
            r"\\server\share\project",
            r"\\server\share\project\..\runs",
        ] {
            assert!(!same_root(unc, Path::new(other)), "{other}");
        }
    }

    fn range(name: &str) -> RvaRange {
        RvaRange {
            section: name.to_owned(),
            start: 0x1000,
            end: 0x2000,
        }
    }

    #[test]
    fn only_a_build_with_no_opaque_range_may_be_harvested() {
        assert!(opaque_refusal(&[]).is_none());
        let why = opaque_refusal(&[range(".text"), range(".code2")]).unwrap();
        assert!(why.contains("protected-code rule"), "{why}");
        assert!(why.contains(".text") && why.contains("and 1 more"), "{why}");
        assert!(why.contains("never takes a live harvest"), "{why}");
    }

    #[test]
    fn the_file_name_is_a_prefix_of_the_sha() {
        let sha = "AB".repeat(32);
        assert_eq!(file_name(&sha), format!("{}.json", "ab".repeat(8)));
    }
}
