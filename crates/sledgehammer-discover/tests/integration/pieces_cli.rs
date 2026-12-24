//! `sledgehammer-discover pieces` on generated programs.

use std::process::{Command, Output};

use serde_json::Value;
use sledgehammer_scan::testing::{source_files_game, SourceFiles};

fn pieces(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sledgehammer-discover"))
        .arg("pieces")
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn pieces_are_printed_and_written() {
    let dir = tempfile::tempdir().unwrap();
    let (exe, out) = (
        dir.path().join("a game.exe"),
        dir.path().join("pieces.json"),
    );
    let game = source_files_game(SourceFiles::default());
    std::fs::write(&exe, &game.file).unwrap();
    let exe = exe.to_str().unwrap();

    let found = pieces(&[exe, "--find", "text 1161", "--out", out.to_str().unwrap()]);
    let text = String::from_utf8(found.stdout).unwrap();
    assert_eq!(text.lines().count(), 1, "{text}");
    assert!(text.starts_with("P96 12f "), "{text}");
    // The file has everything, whatever was searched for.
    let report: Value = serde_json::from_slice(&std::fs::read(&out).unwrap()).unwrap();
    assert_eq!(report["schema"], "sledgehammer.pieces/1");
    assert_eq!(report["linked"], "plain");
    assert_eq!(report["functions"].as_array().unwrap().len(), 1200);
    assert_eq!(report["pieces"].as_array().unwrap().len(), 100);
    assert_eq!(report["lines"][96]["texts"][0], "src\\file 96.cpp");

    let at = format!("{:#x}", game.f[1161]);
    let page = pieces(&[exe, "--at", &at, "--json"]);
    let page: Value = serde_json::from_slice(&page.stdout).unwrap();
    assert_eq!(page["line"]["piece"], 96);
    assert_eq!(page["functions"].as_array().unwrap().len(), 12);
}

#[test]
fn joined_source_files_are_said_out_loud() {
    let dir = tempfile::tempdir().unwrap();
    let exe = dir.path().join("game.exe");
    let said = |joined| {
        let layout = SourceFiles {
            joined,
            ..SourceFiles::default()
        };
        std::fs::write(&exe, source_files_game(layout).file).unwrap();
        let listed = pieces(&[exe.to_str().unwrap()]);
        String::from_utf8(listed.stderr).unwrap()
    };
    let warning = "Several source files were joined";
    assert!(said(true).contains(warning) && !said(false).contains(warning));
}

#[test]
fn a_refused_program_gives_nothing_but_the_reason() {
    let dir = tempfile::tempdir().unwrap();
    let (exe, out) = (dir.path().join("game.exe"), dir.path().join("pieces.json"));
    let game = source_files_game(SourceFiles {
        stamp: false,
        ..SourceFiles::default()
    });
    std::fs::write(&exe, &game.file).unwrap();
    let refused = pieces(&[exe.to_str().unwrap(), "--out", out.to_str().unwrap()]);
    assert!(!refused.status.success() && refused.stdout.is_empty());
    let why = String::from_utf8(refused.stderr).unwrap();
    assert!(why.contains("not linked by Microsoft's linker"), "{why}");
    assert!(!out.exists());
}
