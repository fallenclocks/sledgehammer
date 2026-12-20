//! Conservative, offline game selection from a single installation inventory.

use super::{select_exe, single_exe, Entry, Kind, Reason};
use serde::Serialize;
use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

/// A compatible executable, including helpers that require explicit selection.
#[derive(Debug, Clone, Serialize)]
pub struct GameCandidate {
    /// Path relative to the installation.
    pub path: PathBuf,
    /// Inventoried length in bytes, for display only.
    pub size: u64,
    /// Evidence for the ranking.
    pub reasons: Vec<String>,
}

/// Selection decision and alternatives in decreasing order of preference.
#[derive(Debug, Clone, Serialize)]
pub struct GameSelection {
    /// Root-relative executable, absent when a choice is needed.
    pub selected: Option<PathBuf>,
    /// Explanation of the decision.
    pub reason: String,
    /// Compatible executables, with ties ordered by relative path.
    pub candidates: Vec<GameCandidate>,
}

#[derive(Ord, PartialOrd, Eq, PartialEq)]
enum Rank {
    Helper,
    Ordinary,
    Layout,
    Game,
}

fn helper(dir: &str, stem: &str) -> bool {
    dir.split('/').any(|part| {
        matches!(
            part,
            "_commonredist"
                | "redist"
                | "redistributables"
                | "prerequisites"
                | "support"
                | "tools"
                | "directx"
                | "dotnet"
                | "runtime"
                | "installers"
                | "easyanticheat"
                | "battleye"
                | "launcher"
                | "thirdparty"
                | "cef"
        )
    }) || [
        "launcher",
        "crashreport",
        "crashhandler",
        "crashpad",
        "crashsender",
        "helper",
        "uninstall",
        "setup",
        "installer",
        "updater",
        "patcher",
        "redist",
        "anticheat",
        "start_protected_game",
        "ue4prereq",
        "ueprereq",
        "dxdiag",
        "benchmark",
        "dedicatedserver",
        "unitybugreporter",
        "webview",
        "shadercompileworker",
    ]
    .iter()
    .any(|needle| stem.contains(needle))
        || stem.starts_with("unins0")
        || matches!(
            stem,
            "update"
                | "install"
                | "dotnet"
                | "java"
                | "javaw"
                | "server"
                | "config"
                | "settings"
                | "editor"
                | "python"
                | "pythonw"
        )
}

fn key(path: &Path) -> String {
    path.to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase()
}

fn rank(root: &Path, path: &Path, unity_data: &BTreeSet<String>) -> (Rank, &'static str) {
    let stem = path
        .file_stem()
        .unwrap_or_default()
        .to_string_lossy()
        .to_ascii_lowercase();
    let dir = path.parent().map(key).unwrap_or_default();
    if helper(&dir, &stem) {
        return (
            Rank::Helper,
            "likely launcher, helper or runtime; explicit choice required",
        );
    }
    if stem.ends_with("-win64-shipping") {
        return (Rank::Game, "Unreal Win64 build name");
    }
    if unity_data.contains(&key(&path.with_file_name(format!("{stem}_data")))) {
        return (Rank::Game, "matching Unity _Data directory");
    }
    if dir == "binaries/win64" || dir.ends_with("/binaries/win64") {
        return (Rank::Layout, "Binaries/Win64 layout");
    }
    if root
        .file_name()
        .is_some_and(|name| name.eq_ignore_ascii_case(stem.as_str()))
    {
        return (Rank::Layout, "name matches installation directory");
    }
    (Rank::Ordinary, "eligible x64 executable")
}

// Compare drive and UNC prefixes lexically. Canonicalizing the requested file
// would erase evidence of links before the inventory membership check.
#[cfg(windows)]
fn windows_relative<'a>(root: &Path, exe: &'a Path) -> Option<&'a Path> {
    use std::path::Prefix::{Disk, VerbatimDisk, VerbatimUNC, UNC};
    let mut base = root.components();
    let mut file = exe.components();
    let (Some(Component::Prefix(a)), Some(Component::Prefix(b))) = (base.next(), file.next())
    else {
        return None;
    };
    match (a.kind(), b.kind()) {
        (Disk(x) | VerbatimDisk(x), Disk(y) | VerbatimDisk(y)) if x == y => {}
        (UNC(s, x) | VerbatimUNC(s, x), UNC(t, y) | VerbatimUNC(t, y)) if s == t && x == y => {}
        _ => return None,
    }
    for component in base {
        if !component
            .as_os_str()
            .eq_ignore_ascii_case(file.next()?.as_os_str())
        {
            return None;
        }
    }
    Some(file.as_path())
}

fn requested(root: &Path, entries: &[Entry], exe: &Path) -> Result<PathBuf, String> {
    if exe.components().any(|part| part == Component::ParentDir) {
        return Err("--exe cannot contain parent traversal".into());
    }
    #[cfg(windows)]
    let exe = windows_relative(&std::path::absolute(root).map_err(|e| e.to_string())?, exe)
        .unwrap_or(exe);
    let relative = select_exe(root, entries, Some(exe))?;
    single_exe(root, &relative).map(|entry| entry.path)
}

/// Rank eligible x64 executables from [super::scan]. A unique game clue or
/// sole non-helper wins. Size never breaks a tie. Keep the root quiescent.
///
/// # Errors
/// An explicit override must be an inventoried regular x64 EXE under the root.
pub fn game_selection(
    root: &Path,
    entries: &[Entry],
    exe: Option<&Path>,
) -> Result<GameSelection, String> {
    let explicit = exe.map(|path| requested(root, entries, path)).transpose()?;
    let unity_data: BTreeSet<_> = entries
        .iter()
        .filter(|e| matches!(e.reason, None | Some(Reason::NoReader)))
        .filter_map(|e| e.path.parent())
        .filter(|dir| {
            dir.file_name().is_some_and(|name| {
                name.to_string_lossy()
                    .to_ascii_lowercase()
                    .ends_with("_data")
            })
        })
        .map(key)
        .collect();
    let mut ranked: Vec<_> = entries
        .iter()
        .filter(|e| e.kind == Kind::Exe && e.reason.is_none())
        .map(|e| {
            let (rank, reason) = rank(root, &e.path, &unity_data);
            (
                rank,
                GameCandidate {
                    path: e.path.clone(),
                    size: e.size,
                    reasons: vec![reason.into()],
                },
            )
        })
        .collect();
    ranked.sort_unstable_by(|(a, x), (b, y)| b.cmp(a).then_with(|| x.path.cmp(&y.path)));
    let (selected, reason) = if let Some(path) = explicit {
        (Some(path), "explicit --exe selection")
    } else {
        match ranked.as_slice() {
            [] => (None, "no eligible x64 EXE found"),
            [(Rank::Helper, _), ..] => (None, "only likely helpers found"),
            [(a, _), (b, _), ..] if a == b => (None, "ambiguous game executables"),
            [(Rank::Game | Rank::Layout, candidate), ..] => {
                (Some(candidate.path.clone()), candidate.reasons[0].as_str())
            }
            [(_, candidate), ..] => (
                Some(candidate.path.clone()),
                "only eligible non-helper executable",
            ),
        }
    };
    Ok(GameSelection {
        selected,
        reason: reason.into(),
        candidates: ranked.into_iter().map(|(_, c)| c).collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inventory::scan;
    use sledgehammer_scan::testing::{PeBuilder, SCN_CODE};
    use std::fs;

    fn fixture(paths: &[&str]) -> (tempfile::TempDir, PathBuf, Vec<Entry>) {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("Example");
        let bytes = PeBuilder::new()
            .section(".text", SCN_CODE, vec![0xc3])
            .build_file();
        for name in paths {
            let path = root.join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, &bytes).unwrap();
        }
        let entries = scan(&root, &root.join("output")).unwrap();
        (temp, root, entries)
    }

    #[test]
    fn shipping_beats_bootstrap_and_helpers() {
        let game = "Example/Binaries/Win64/Example-Win64-Shipping.exe";
        let (_temp, root, entries) = fixture(&[
            "Example.exe",
            game,
            "Engine/Binaries/Win64/CrashReportClient.exe",
            "Example/Binaries/Win64/Utility.exe",
            "Launcher.exe",
        ]);
        let result = game_selection(&root, &entries, None).unwrap();
        assert_eq!(result.selected.as_deref(), Some(Path::new(game)));
        assert!(result.reason.contains("Unreal"));
        assert!(select_exe(&root, &entries, None).is_err());
    }

    #[test]
    fn unity_and_ordinary_choices() {
        let (_temp, root, entries) = fixture(&[
            "Play.exe",
            "Play_Data/globalgamemanagers",
            "Other.exe",
            "UnityCrashHandler64.exe",
        ]);
        let result = game_selection(&root, &entries, None).unwrap();
        assert_eq!(result.selected.as_deref(), Some(Path::new("Play.exe")));
        assert!(result.reason.contains("Unity"));
        let (_temp, root, entries) = fixture(&["bin/x64/Play.exe", "_CommonRedist/Other.exe"]);
        assert_eq!(
            game_selection(&root, &entries, None)
                .unwrap()
                .selected
                .as_deref(),
            Some(Path::new("bin/x64/Play.exe"))
        );
    }

    #[test]
    fn ambiguous_even_with_different_sizes() {
        let (_temp, root, mut entries) = fixture(&["B.exe", "A.exe"]);
        entries.reverse();
        entries[0].size *= 100;
        let result = game_selection(&root, &entries, None).unwrap();
        assert!(result.selected.is_none());
        assert_eq!(result.candidates[0].path, Path::new("A.exe"));
        assert!(result.reason.contains("ambiguous"));
    }

    #[test]
    fn explicit_choice_checks_membership_and_revalidates_header() {
        let (_temp, root, entries) = fixture(&["Launcher.exe", "Support/Other.exe"]);
        assert!(game_selection(&root, &entries, None)
            .unwrap()
            .selected
            .is_none());
        let relative = Path::new("Support/Other.exe");
        let absolute = root.join(relative);
        let canonical = root.canonicalize().unwrap();
        for path in [relative, absolute.as_path()] {
            assert_eq!(
                game_selection(&canonical, &entries, Some(path))
                    .unwrap()
                    .selected
                    .as_deref(),
                Some(relative)
            );
        }
        for path in [
            root.join("../Example/Launcher.exe"),
            root.with_file_name("Other.exe"),
            root.join("missing.exe"),
        ] {
            assert!(game_selection(&root, &entries, Some(&path)).is_err());
        }
        fs::write(absolute, []).unwrap();
        assert!(game_selection(&root, &entries, Some(relative)).is_err());
    }

    #[test]
    fn rejected_headers_are_never_choices() {
        let (_temp, root, mut entries) = fixture(&["Other.exe"]);
        entries[0].reason = Some(Reason::UnsupportedArchitecture);
        let result = game_selection(&root, &entries, None).unwrap();
        assert!(result.selected.is_none() && result.candidates.is_empty());
        assert!(game_selection(&root, &entries, Some(Path::new("Other.exe"))).is_err());
    }
}
