//! `sledgehammer-discover first-look` on a made-up installation.

use std::path::Path;
use std::process::{Command, Output};

use serde_json::Value;
use sledgehammer_scan::testing::{source_files_game, PeBuilder, SourceFiles, SCN_CODE, SCN_RDATA};

fn first_look(folder: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sledgehammer-discover"))
        .arg("first-look")
        .arg(folder)
        .args(args)
        .output()
        .unwrap()
}

fn put(root: &Path, path: &str, bytes: &[u8]) {
    let path = root.join(path);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, bytes).unwrap();
}

/// A small program that starts a game, whose code is in a library elsewhere.
fn game_of_libraries() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let starter = PeBuilder::new()
        .section(".text", SCN_CODE, vec![0xC3; 64])
        .section(".rdata", SCN_RDATA, b"$LuaVersion: Lua 5.4".to_vec())
        .build_file();
    let code = source_files_game(SourceFiles::default()).file;
    let root = dir.path();
    put(
        root,
        "Engine/Binaries/Win64/Hidden-Win64-Shipping.exe",
        &starter,
    );
    let mut larger = code.clone();
    larger.resize(code.len() + 4096, 0);
    put(root, "Engine/Binaries/Win64/Engine.dll", &larger);
    put(root, "Hidden/Binaries/Win64/Hidden-Game.dll", &code);
    let mut database = b"SQLite format 3\0".to_vec();
    database.resize(2048, 0);
    put(root, "Hidden/world.bin", &database);
    put(root, "Hidden/scripts/a.lua", b"x = 1");
    put(root, "EasyAntiCheat/one.txt", b"");
    put(root, "EasyAntiCheat/two.txt", b"");
    dir
}

#[test]
fn the_library_with_the_games_code_is_found_and_the_answers_are_right() {
    let dir = game_of_libraries();
    let save = dir.path().join("mine.sav");
    std::fs::write(&save, b"{\"gold\": 7}").unwrap();
    let out = dir.path().join("look.json");
    let args = [
        "--save",
        save.to_str().unwrap(),
        "--out",
        out.to_str().unwrap(),
    ];
    let done = first_look(dir.path(), &args);
    let text = String::from_utf8(done.stdout).unwrap();
    assert!(
        done.status.success(),
        "{}",
        String::from_utf8_lossy(&done.stderr)
    );
    assert!(text.contains("only starts the game"), "{text}");

    let report: Value = serde_json::from_slice(&std::fs::read(&out).unwrap()).unwrap();
    assert_eq!(report["schema"], "sledgehammer.first-look/1");
    let home = report["home"].as_str().unwrap();
    assert!(home.ends_with("Hidden-Game.dll"), "{home}");
    assert_eq!(report["databases"].as_array().unwrap().len(), 1);
    assert_eq!(report["script_files"]["lua"], 1);
    assert_eq!(report["anti_cheat"], serde_json::json!(["EasyAntiCheat"]));
    assert_eq!(report["save"]["state"], "open");
    assert_eq!(report["save"]["guessed"], false);
    let plan = report["plan"].as_array().unwrap();
    assert!(plan[0]["what"].as_str().unwrap().contains("anti-cheat"));
    // What needs the game comes last.
    let running: Vec<bool> = plan.iter().map(|s| s["needs_game"] == true).collect();
    assert!(running.is_sorted() && running.contains(&true), "{plan:?}");
}

#[test]
fn a_report_for_others_has_no_names() {
    let dir = game_of_libraries();
    let done = first_look(dir.path(), &["--no-save", "--counts"]);
    let text = String::from_utf8(done.stdout).unwrap();
    assert!(text.contains("1 open database files"), "{text}");
    for name in ["Hidden", "world.bin", dir.path().to_str().unwrap()] {
        assert!(!text.contains(name), "{name} is in:\n{text}");
    }
}

#[test]
fn an_unclear_question_is_refused_in_a_few_lines() {
    let dir = tempfile::tempdir().unwrap();
    let nothing = first_look(dir.path(), &[]);
    let text = String::from_utf8(nothing.stderr).unwrap();
    assert!(!nothing.status.success());
    assert!(text.contains("no eligible x64 EXE found"), "{text}");
    assert!(text.lines().count() < 8, "{text}");
}

#[test]
fn the_largest_of_several_programs_is_taken_only_when_it_is_far_larger() {
    let program = |size: usize| {
        let mut file = PeBuilder::new()
            .section(".text", SCN_CODE, vec![0xC3; 64])
            .build_file();
        file.resize(size, 0);
        file
    };
    let dir = tempfile::tempdir().unwrap();
    put(dir.path(), "one.exe", &program(100_000));
    put(dir.path(), "two.exe", &program(9000));
    let clear = first_look(dir.path(), &["--no-save", "--json"]);
    let report: Value = serde_json::from_slice(&clear.stdout).unwrap();
    assert_eq!(report["main"], "one.exe");

    put(dir.path(), "two.exe", &program(90_000));
    let unclear = first_look(dir.path(), &["--no-save", "--counts"]);
    assert!(!unclear.status.success());
    let text = String::from_utf8(unclear.stderr).unwrap();
    assert!(
        text.contains("--exe") && !text.contains("one.exe"),
        "{text}"
    );
}

#[test]
fn a_map_of_types_that_the_game_ships_comes_early_and_no_command_breaks_a_shell() {
    let dir = game_of_libraries();
    put(dir.path(), "Hidden/mods/types.usmap", b"x");
    let done = first_look(dir.path(), &["--no-save", "--json"]);
    let report: Value = serde_json::from_slice(&done.stdout).unwrap();
    assert_eq!(report["type_maps"].as_array().unwrap().len(), 1);
    let plan = report["plan"].as_array().unwrap();
    let how = |s: &Value| s["how"].as_str().unwrap().to_owned();
    assert!(plan.iter().any(|s| how(s).ends_with("types.usmap\"")));
    for step in plan {
        // Outside quotes, PowerShell takes `<` for an operator.
        let outside: String = how(step).split('"').step_by(2).collect();
        assert!(!outside.contains('<'), "{step}");
    }
}
