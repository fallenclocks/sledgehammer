//! Where a game keeps its saves, guessed from its names.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

/// How deep below a folder of the game a save may lie.
const DEPTH: usize = 5;
/// Files and folders looked at before the search gives up.
const ENTRIES: usize = 20_000;
/// Smaller files are settings or marks.
const MIN_SAVE: u64 = 1024;
/// A file this many times smaller than the largest save is none.
const TOO_SMALL: u64 = 10;

/// The folders of a user in which games keep saves, those that exist.
#[must_use]
pub fn user_folders() -> Vec<PathBuf> {
    let var = |name: &str| std::env::var_os(name).map(PathBuf::from);
    let mut out = Vec::new();
    if let Some(home) = var("USERPROFILE") {
        out.push(home.join("Saved Games"));
        out.push(home.join("Documents").join("My Games"));
        out.push(home.join("Documents"));
        out.push(home.join("OneDrive").join("Documents").join("My Games"));
        out.push(home.join("OneDrive").join("Documents"));
        out.push(home.join("AppData").join("LocalLow"));
    }
    out.extend(var("LOCALAPPDATA"));
    out.extend(var("APPDATA"));
    out.retain(|d| d.is_dir());
    out
}

/// Letters and digits only, in lower case, so that `My-Game 2` and `mygame2` are one name.
pub(super) fn plain(name: &str) -> String {
    name.chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// Folders of programs that keep something for many games, but no saves.
const NO_PUBLISHERS: [&str; 7] = [
    "vortex",
    "modorganizer",
    "nexusmods",
    "crashdumps",
    "nvidia",
    "temp",
    "packages",
];

/// The newest save of a game in the folders of a user: in a folder with one of `names`, at the
/// top or inside a folder of the publisher.
pub(super) fn newest_save(folders: &[PathBuf], names: &BTreeSet<String>) -> Option<PathBuf> {
    let ours = |path: &Path| {
        path.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| names.contains(&plain(n)))
    };
    let mut roots = BTreeSet::new();
    for folder in folders {
        for one in inside(folder).filter(|p| p.is_dir()) {
            let name = one.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if ours(&one) {
                roots.insert(one);
            } else if !NO_PUBLISHERS.contains(&plain(name).as_str()) {
                roots.extend(inside(&one).filter(|p| ours(p) && p.is_dir()));
            }
        }
    }
    let mut left = ENTRIES;
    let mut found = Vec::new();
    for root in &roots {
        found.extend(files_below(root, &mut left));
    }
    choose(found)
}

/// The newest save in a folder or below it, whatever the folder is called.
pub(super) fn newest_in(folder: &Path) -> Option<PathBuf> {
    choose(files_below(folder, &mut { ENTRIES }))
}

fn inside(folder: &Path) -> impl Iterator<Item = PathBuf> {
    std::fs::read_dir(folder)
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        // `file_type` does not follow links, so a link is never walked.
        .filter(|e| e.file_type().is_ok_and(|t| !t.is_symlink()))
        .map(|e| e.path())
}

/// How well a file fits a save, worst first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Fit {
    /// Something that games keep beside their saves, such as settings or a list of the saves.
    Beside,
    Unknown,
    /// One of several files whose paths differ only in their numbers.
    Numbered,
    /// Its path says that it is a save.
    Named,
}

struct Found {
    path: PathBuf,
    fit: Fit,
    size: u64,
    time: SystemTime,
}

/// The newest among the files that fit best. A file far smaller than the largest of them is a
/// mark or a list, however new it is.
fn choose(mut found: Vec<Found>) -> Option<PathBuf> {
    let best = found.iter().map(|f| f.fit).max()?;
    found.retain(|f| f.fit == best);
    let largest = found.iter().map(|f| f.size).max()?;
    found.retain(|f| f.size >= largest / TOO_SMALL);
    found.into_iter().max_by_key(|f| f.time).map(|f| f.path)
}

fn files_below(root: &Path, left: &mut usize) -> Vec<Found> {
    let mut out: Vec<Found> = Vec::new();
    let mut alike: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut open = vec![(root.to_path_buf(), 0)];
    while let Some((folder, depth)) = open.pop() {
        for path in inside(&folder) {
            if *left == 0 {
                break;
            }
            *left -= 1;
            if path.is_dir() {
                if depth < DEPTH {
                    open.push((path, depth + 1));
                }
                continue;
            }
            let Ok(meta) = path.metadata() else { continue };
            if meta.len() < MIN_SAVE || never_a_save(&path) {
                continue;
            }
            let below = path.strip_prefix(root).unwrap_or(&path);
            let fit = if beside_saves(&path) {
                Fit::Beside
            } else if says_save(below) {
                Fit::Named
            } else {
                Fit::Unknown
            };
            let pattern = without_numbers(&below.to_string_lossy());
            alike.entry(pattern).or_default().push(out.len());
            out.push(Found {
                fit,
                size: meta.len(),
                time: meta.modified().unwrap_or(SystemTime::UNIX_EPOCH),
                path,
            });
        }
    }
    for group in alike.values().filter(|g| g.len() > 1) {
        for &one in group {
            if out[one].fit == Fit::Unknown {
                out[one].fit = Fit::Numbered;
            }
        }
    }
    out
}

/// The text with each number in it as one mark.
fn without_numbers(text: &str) -> String {
    let mut out = String::new();
    for c in text.chars() {
        if !c.is_ascii_digit() {
            out.push(c);
        } else if !out.ends_with('#') {
            out.push('#');
        }
    }
    out
}

fn says_save(path: &Path) -> bool {
    let text = path.to_string_lossy().to_ascii_lowercase();
    // `saved` alone is where one engine puts everything it writes.
    text.replace("saved", "").contains("sav") || text.contains("slot")
}

/// Whether the name is one that games give to what lies beside their saves.
fn beside_saves(path: &Path) -> bool {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let name = name.to_ascii_lowercase();
    [
        "setting", "config", "option", "cloud", "meta", "header", "index", "backup", "manifest",
        "thumb", "input", "graphics",
    ]
    .iter()
    .any(|word| name.contains(word))
        || [".bak", ".json", ".xml", ".old", ".tmp"]
            .iter()
            .any(|end| name.ends_with(end))
}

fn never_a_save(path: &Path) -> bool {
    let ending = path.extension().and_then(|e| e.to_str()).unwrap_or("");
    [
        "log",
        "txt",
        "ini",
        "cfg",
        "png",
        "jpg",
        "jpeg",
        "bmp",
        "dds",
        "webp",
        "dmp",
        "exe",
        "dll",
        "pdb",
        "cache",
        "ushaderprecache",
        "upipelinecache",
        "mp4",
        "etl",
        "lnk",
        // Scripts and archives of mods, which a mod can name after saves.
        "lua",
        "reds",
        "ws",
        "js",
        "py",
        "zip",
        "7z",
        "rar",
        "md",
    ]
    .iter()
    .any(|e| ending.eq_ignore_ascii_case(e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_save_is_found_below_the_publisher_and_beats_a_newer_file_of_another_kind() {
        let user = tempfile::tempdir().unwrap();
        let game = user.path().join("Publisher").join("My Game-2");
        std::fs::create_dir_all(game.join("Saved").join("SaveGames")).unwrap();
        let save = game.join("Saved").join("SaveGames").join("one.dat");
        std::fs::write(&save, vec![1; 2000]).unwrap();
        std::fs::write(game.join("Saved").join("later.bin"), vec![1; 2000]).unwrap();
        std::fs::write(game.join("slot.png"), vec![1; 2000]).unwrap();
        std::fs::write(game.join("save.small"), b"x").unwrap();
        let names = BTreeSet::from(["mygame2".to_owned()]);
        let folders = [user.path().to_path_buf()];
        assert_eq!(newest_save(&folders, &names), Some(save.clone()));
        assert_eq!(newest_in(&game), Some(save));
        let other = BTreeSet::from(["othergame".to_owned()]);
        assert_eq!(newest_save(&folders, &other), None);
    }

    /// Writes files, the last one newest, and gives back which one is chosen.
    fn chosen(files: &[(&str, usize)]) -> String {
        let user = tempfile::tempdir().unwrap();
        for (age, (path, size)) in files.iter().rev().enumerate() {
            let path = user.path().join("My Game").join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, vec![1; *size]).unwrap();
            let time = SystemTime::now() - std::time::Duration::from_secs(age as u64 * 60);
            let file = std::fs::File::options().write(true).open(&path).unwrap();
            file.set_modified(time).unwrap();
        }
        let names = BTreeSet::from(["mygame".to_owned()]);
        let found = newest_save(&[user.path().to_path_buf()], &names).unwrap();
        let below = found.strip_prefix(user.path().join("My Game")).unwrap();
        below.to_string_lossy().replace('\\', "/")
    }

    #[test]
    fn what_lies_beside_the_saves_is_not_taken_for_one() {
        // Numbered files without an ending, beside settings that say "save".
        let numbered = [
            ("Profiles/a1/GAME30000", 9000),
            ("Profiles/a1/GAME30001", 9000),
            ("Profiles/a1/notes", 9000),
            ("Profiles/a1/cloudsavedata.dat", 9000),
        ];
        assert_eq!(chosen(&numbered), "Profiles/a1/GAME30001");
        // A small list of the saves that says so, and one that does not.
        let lists = [
            ("Saved/SaveGames/one.sav", 90_000),
            ("Saved/SaveGames/two.sav", 80_000),
            ("Saved/SaveGames/saves_meta.sav", 80_000),
            ("Saved/SaveGames/all.sav", 2000),
        ];
        assert_eq!(chosen(&lists), "Saved/SaveGames/two.sav");
    }

    #[test]
    fn the_folder_of_a_mod_manager_is_no_publisher() {
        let user = tempfile::tempdir().unwrap();
        let mods = user.path().join("Vortex").join("mygame").join("saves");
        std::fs::create_dir_all(&mods).unwrap();
        std::fs::write(mods.join("one.sav"), vec![1; 2000]).unwrap();
        let names = BTreeSet::from(["mygame".to_owned()]);
        assert_eq!(newest_save(&[user.path().to_path_buf()], &names), None);
    }
}
