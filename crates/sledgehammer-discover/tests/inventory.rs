//! A generated installation exercises inventory without launching any programs.

use std::fs;
use std::path::Path;

use sledgehammer_discover::inventory::{open_file, scan, select_exe, Kind, Reason};
use sledgehammer_scan::testing::{PeBuilder, SCN_CODE};

fn image() -> Vec<u8> {
    PeBuilder::new()
        .section(".text", SCN_CODE, vec![0xC3])
        .build_file()
}

#[test]
fn scan_is_sorted_relative_and_keeps_good_files_after_errors() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let output = root.join("previous");
    fs::create_dir(&output).unwrap();
    fs::write(output.join("other.exe"), image()).unwrap();
    fs::create_dir(root.join("bin")).unwrap();
    fs::write(root.join("bin/helper.DLL"), image()).unwrap();
    fs::write(root.join("z.ExE"), image()).unwrap();
    fs::write(root.join("config.json"), b"{}").unwrap();
    fs::write(root.join("data.pak"), b"unsupported").unwrap();
    fs::write(root.join("sound.wav"), b"?").unwrap();
    fs::write(root.join("bad.dll"), b"MZ").unwrap();
    let mut bad_offset = image();
    bad_offset[60..64].copy_from_slice(&u32::MAX.to_le_bytes());
    fs::write(root.join("broken.exe"), bad_offset).unwrap();

    let entries = scan(root, &output).unwrap();
    assert_eq!(entries, scan(root, &output).unwrap());
    assert_eq!(entries.len(), 7);
    assert!(entries.windows(2).all(|w| w[0].path < w[1].path));
    assert_eq!(
        select_exe(root, &entries, None).unwrap(),
        Path::new("z.ExE")
    );
    for (name, kind, reason) in [
        ("bad.dll", Kind::Dll, Some(Reason::InvalidHeader)),
        ("bin/helper.DLL", Kind::Dll, None),
        ("broken.exe", Kind::Exe, Some(Reason::InvalidHeader)),
        ("config.json", Kind::Metadata, None),
        ("data.pak", Kind::Archive, Some(Reason::NoReader)),
        ("sound.wav", Kind::Unsupported, Some(Reason::NoReader)),
        ("z.ExE", Kind::Exe, None),
    ] {
        let entry = entries.iter().find(|e| e.path == Path::new(name)).unwrap();
        assert_eq!((entry.kind, entry.reason), (kind, reason));
        assert_eq!(entry.size, fs::metadata(root.join(name)).unwrap().len());
    }
    assert_eq!(
        entries
            .iter()
            .filter(|e| e.reason.is_some_and(Reason::is_failure))
            .count(),
        2
    );
}

#[test]
fn multiple_executables_need_a_choice_from_the_inventory() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let output = root.join("missing");
    fs::create_dir(root.join("bin")).unwrap();
    fs::write(root.join("bin/game.exe"), image()).unwrap();
    fs::write(root.join("launcher.exe"), image()).unwrap();
    fs::write(root.join("other.dll"), image()).unwrap();
    let entries = scan(root, &output).unwrap();
    assert!(!output.exists());
    let error = select_exe(root, &entries, None).unwrap_err();
    assert!(
        error.contains("--exe") && error.contains("game.exe") && error.contains("launcher.exe")
    );
    let selected = Path::new("bin/game.exe");
    for path in [selected.to_owned(), root.join(selected)] {
        assert_eq!(select_exe(root, &entries, Some(&path)).unwrap(), selected);
    }
    assert!(select_exe(root, &[], None).is_err());
    for invalid in ["../launcher.exe", "other.dll", "game.exe"] {
        assert!(select_exe(root, &entries, Some(Path::new(invalid))).is_err());
    }
    assert!(open_file(root, selected).is_ok());
    for invalid in ["bin", "../outside", "bin/../launcher.exe"] {
        assert!(open_file(root, Path::new(invalid)).is_err());
    }
    assert!(open_file(root, &root.join(selected)).is_err());
}

#[cfg(unix)]
#[test]
fn links_are_skipped_even_when_a_directory_changes_after_inventory() {
    use std::os::unix::fs::symlink;

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("game");
    let outside = dir.path().join("other");
    let output = dir.path().join("output");
    fs::create_dir_all(root.join("bin")).unwrap();
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("other.exe"), image()).unwrap();
    fs::write(root.join("bin/other.exe"), image()).unwrap();
    symlink(&outside, root.join("escape")).unwrap();
    symlink(&root, root.join("cycle")).unwrap();
    symlink(outside.join("other.exe"), root.join("different.exe")).unwrap();

    let entries = scan(&root, &output).unwrap();
    assert_eq!(entries.len(), 4);
    assert_eq!(
        entries
            .iter()
            .filter(|e| e.reason == Some(Reason::Link))
            .count(),
        3
    );
    let selected = select_exe(&root, &entries, None).unwrap();
    assert_eq!(selected, Path::new("bin/other.exe"));
    assert!(select_exe(&root, &entries, Some(&outside.join("other.exe"))).is_err());
    assert!(scan(&root.join("escape"), &output).is_err());

    fs::rename(root.join("bin"), root.join("old")).unwrap();
    symlink(&outside, root.join("bin")).unwrap();
    assert!(open_file(&root, &selected).is_err());
}

#[cfg(unix)]
#[test]
fn non_utf8_names_never_break_the_manifest() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let bad_name = OsStr::from_bytes(b"\xff.exe");
    fs::write(root.join(bad_name), image()).unwrap();
    let entries = scan(root, &root.join("out")).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].reason, Some(Reason::InvalidPath));
    assert!(serde_json::to_string(&entries).is_ok());
}

#[test]
fn a_non_x64_image_does_not_make_the_main_selection_ambiguous() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let mut other = image();
    let offset = u32::from_le_bytes(other[60..64].try_into().unwrap()) as usize;
    other[offset + 4..offset + 6].copy_from_slice(&0x014cu16.to_le_bytes());
    fs::write(root.join("launcher.exe"), other).unwrap();
    fs::write(root.join("game.exe"), image()).unwrap();
    let entries = scan(root, &root.join("out")).unwrap();
    assert_eq!(
        select_exe(root, &entries, None).unwrap(),
        Path::new("game.exe")
    );
    assert_eq!(entries[1].reason, Some(Reason::UnsupportedArchitecture));
}
