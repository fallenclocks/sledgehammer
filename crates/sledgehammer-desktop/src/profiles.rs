//! Framework metadata is data only. Only the adjacent profiles directory establishes installation.
mod manifest;
#[cfg(test)]
mod tests;

use sledgehammer_discover::inventory;
use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    path::{Path, PathBuf},
};

pub(crate) const MANIFEST: &str = "sledgehammer.toml";

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct SyncConfig {
    pub(crate) protocol: String,
    pub(crate) library: String,
    pub(crate) table_path: String,
    pub(crate) requirements: Option<String>,
    pub(crate) branch_prefix: String,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct Profile {
    pub(crate) framework_id: String,
    pub(crate) framework_name: String,
    pub(crate) slug: String,
    pub(crate) title: String,
    pub(crate) mode: String,
    pub(crate) theme: String,
    pub(crate) exe: String,
    pub(crate) game: String,
    pub(crate) root: PathBuf,
    pub(crate) directions: Option<PathBuf>,
    pub(crate) engine_pack: Option<PathBuf>,
    pub(crate) pins: Option<[String; 2]>,
    pub(crate) provisional: bool,
    pub(crate) check: bool,
    pub(crate) diagnostics: bool,
    pub(crate) sync: Option<SyncConfig>,
    pub(crate) installed: bool,
    pub(crate) required_checks: Vec<String>,
    pub(crate) steam_folder: Option<String>,
    pub(crate) exclude_exes: Vec<String>,
    pub(crate) notice: String,
    pub(crate) licenses: Vec<PathBuf>,
    pub(crate) counts: (usize, usize),
}
impl Profile {
    pub(crate) fn suggested_exe(&self) -> Option<PathBuf> {
        if !cfg!(windows) {
            return None;
        }
        let base = PathBuf::from(env::var_os("ProgramFiles(x86)")?);
        let folder = base
            .join("Steam")
            .join("steamapps")
            .join("common")
            .join(self.steam_folder.as_ref()?);
        let file = folder.join(&self.exe);
        (base.is_absolute() && file.is_file()).then_some(file)
    }

    fn same_checker(&self, other: &Self) -> bool {
        other.installed
            && other.check
            && self.framework_id == other.framework_id
            && self.slug == other.slug
            && self.exe.eq_ignore_ascii_case(&other.exe)
            && self.pins.is_some()
            && self.pins == other.pins
    }

    pub(crate) fn same_sync_checker(&self, other: &Self) -> bool {
        other.installed
            && other.sync.is_some()
            && self.sync == other.sync
            && self.framework_id == other.framework_id
            && self.slug == other.slug
            && self.exe.eq_ignore_ascii_case(&other.exe)
            && self.pins == other.pins
    }

    pub(crate) fn companion_available(&self) -> bool {
        if !self.check {
            return false;
        }
        if !self.installed {
            return installed()
                .into_iter()
                .flatten()
                .any(|entry| self.same_checker(&entry) && entry.companion_available());
        }
        let Ok(exe) = env::current_exe() else {
            return false;
        };
        let relative =
            Path::new("checkers").join(format!("{}{}", self.framework_id, env::consts::EXE_SUFFIX));
        exe.parent()
            .is_some_and(|dir| inventory::open_file(dir, &relative).is_ok())
    }

    pub(crate) fn sync_companion_available(&self) -> bool {
        if self.sync.is_none() {
            return false;
        }
        if !self.installed {
            return installed()
                .into_iter()
                .flatten()
                .any(|entry| self.same_sync_checker(&entry) && entry.sync_companion_available());
        }
        let Ok(exe) = env::current_exe() else {
            return false;
        };
        let relative =
            Path::new("checkers").join(format!("{}{}", self.framework_id, env::consts::EXE_SUFFIX));
        exe.parent()
            .is_some_and(|dir| inventory::open_file(dir, &relative).is_ok())
    }
}

pub(crate) fn load(root: &Path) -> Result<Vec<Profile>, String> {
    manifest::load(root).map_err(|e| format!("{} — {e}", root.join(MANIFEST).display()))
}

type Profiles = Vec<Result<Profile, String>>;
const MAX_ROOTS: usize = 64;
const MAX_ENTRIES: usize = MAX_ROOTS * 2;

fn adjacent() -> Result<Vec<PathBuf>, String> {
    let exe = env::current_exe().map_err(|_| "Cannot locate Desktop.")?;
    let dir = exe
        .parent()
        .ok_or("Cannot locate Desktop.")?
        .join("profiles");
    scan(&dir)
}
fn scan(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let meta = match fs::symlink_metadata(dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        result => result.map_err(|_| "Cannot inspect the installed profiles folder.")?,
    };
    if !plain_dir(&meta) {
        return Err("Installed profiles must use a local directory without links.".into());
    }
    let mut roots = Vec::new();
    for (index, item) in fs::read_dir(dir)
        .map_err(|_| "Cannot read the installed profiles folder.")?
        .enumerate()
    {
        if index >= MAX_ENTRIES {
            return Err("Too many entries in the installed profiles folder.".into());
        }
        let path = item.map_err(|_| "Cannot read a profile folder.")?.path();
        let meta = fs::symlink_metadata(&path).map_err(|_| "Cannot inspect a profile folder.")?;
        if !meta.is_file() {
            roots.push(path);
        }
    }
    if roots.len() > MAX_ROOTS {
        return Err("Too many installed framework folders.".into());
    }
    roots.sort();
    Ok(roots)
}
fn plain_dir(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 {
            return false;
        }
    }
    meta.is_dir()
}

pub(crate) fn installed() -> Profiles {
    collect(false)
}
pub(crate) fn catalog() -> Profiles {
    collect(true)
}

fn collect(include_external: bool) -> Profiles {
    let mut roots = match adjacent() {
        Ok(roots) => roots
            .into_iter()
            .map(|root| (root, true))
            .collect::<Vec<_>>(),
        Err(e) => return vec![Err(e)],
    };
    if include_external {
        if let Some(list) = env::var_os("SLEDGEHAMMER_FRAMEWORKS") {
            for (index, root) in env::split_paths(&list)
                .filter(|p| !p.as_os_str().is_empty())
                .enumerate()
            {
                if index >= MAX_ROOTS {
                    return vec![Err("Too many SLEDGEHAMMER_FRAMEWORKS entries.".into())];
                }
                roots.push((root, false));
            }
        }
    }
    resolve(roots)
}
fn resolve(roots: Vec<(PathBuf, bool)>) -> Profiles {
    let mut entries = Vec::new();
    let mut seen = BTreeSet::new();
    let mut frameworks = BTreeMap::new();
    let mut slugs = BTreeMap::new();
    for (root, installed) in roots {
        if !seen.insert(root.clone()) {
            continue;
        }
        match load(&root) {
            Err(e) => entries.push(Err(e)),
            Ok(profiles) => {
                let id = &profiles[0].framework_id;
                if installed && root.file_name().and_then(|n| n.to_str()) != Some(id.as_str()) {
                    entries.push(Err(format!(
                        "Installed framework {id} needs a matching folder name."
                    )));
                    continue;
                }
                *frameworks.entry(id.clone()).or_insert(0) += 1;
                for mut p in profiles {
                    p.installed = installed;
                    *slugs.entry(p.slug.clone()).or_insert(0) += 1;
                    entries.push(Ok(p));
                }
            }
        }
    }
    entries
        .into_iter()
        .map(|item| {
            let p = item?;
            if frameworks[&p.framework_id] > 1 || slugs[&p.slug] > 1 {
                return Err(format!(
                    "Duplicate framework or profile ID for {} / {}. Choose one framework root.",
                    p.framework_id, p.slug
                ));
            }
            Ok(p)
        })
        .collect()
}
