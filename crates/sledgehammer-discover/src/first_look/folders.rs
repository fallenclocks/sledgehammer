//! Where a game keeps its saves, guessed from its names.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

/// How deep below a folder of the game a save may lie.
const DEPTH: usize = 5;
/// Files and folders looked at before the search gives up.
const ENTRIES: usize = 20_000;
/// Smaller files are settings or marks.
const MIN_SAVE: u64 = 1024;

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
            if ours(&one) {
                roots.insert(one);
            } else {
                roots.extend(inside(&one).filter(|p| ours(p) && p.is_dir()));
            }
        }
    }
    let mut left = ENTRIES;
    let newest = roots
        .iter()
        .filter_map(|root| newest_below(root, &mut left))
        .max_by_key(|(sure, time, _)| (*sure, *time));
    newest.map(|(_, _, path)| path)
}

/// The newest save in a folder or below it, whatever the folder is called.
pub(super) fn newest_in(folder: &Path) -> Option<PathBuf> {
    newest_below(folder, &mut { ENTRIES }).map(|(_, _, path)| path)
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

/// Whether the path says that it is a save, its time, and the path.
fn newest_below(root: &Path, left: &mut usize) -> Option<(bool, SystemTime, PathBuf)> {
    let mut best: Option<(bool, SystemTime, PathBuf)> = None;
    let mut open = vec![(root.to_path_buf(), 0)];
    while let Some((folder, depth)) = open.pop() {
        for path in inside(&folder) {
            if *left == 0 {
                return best;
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
            let says = says_save(path.strip_prefix(root).unwrap_or(&path));
            let time = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
            if best.as_ref().is_none_or(|b| (says, time) > (b.0, b.1)) {
                best = Some((says, time, path));
            }
        }
    }
    best
}

fn says_save(path: &Path) -> bool {
    let text = path.to_string_lossy().to_ascii_lowercase();
    // `saved` alone is where one engine puts everything it writes.
    text.replace("saved", "").contains("sav") || text.contains("slot")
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
}
