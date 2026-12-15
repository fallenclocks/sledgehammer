use serde_json::Value;
use std::{fs, path::Path, process::Command};

fn smoke(state: &Path, roots: &[&Path]) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_sledgehammer-desktop"));
    for key in [
        "LOCALAPPDATA",
        "XDG_STATE_HOME",
        "HOME",
        "USERPROFILE",
        "ProgramFiles(x86)",
    ] {
        cmd.env(key, state);
    }
    cmd.env(
        "SLEDGEHAMMER_FRAMEWORKS",
        std::env::join_paths(roots).unwrap(),
    )
    .current_dir(state)
    .arg("--smoke");
    cmd
}

fn json(cmd: &mut Command) -> Value {
    let output = cmd.output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn framework_report_requires_a_package_query() {
    for args in [
        &["--smoke", "--framework-report", "summary.json"][..],
        &[
            "--smoke",
            "--project",
            "dir",
            "--jobs",
            "--framework-report",
            "summary.json",
        ],
        &[
            "--smoke",
            "--project",
            "dir",
            "--package",
            "package",
            "--framework-report",
            "summary.json",
        ],
        &[
            "--smoke",
            "--project",
            "dir",
            "--package",
            "package",
            "--requirements",
            "requirements.json",
            "--framework-report",
        ],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_sledgehammer-desktop"))
            .args(args)
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("--framework-report"),
            "{args:?}"
        );
    }
}

#[test]
fn activity_flags_require_their_own_modes() {
    let state = tempfile::tempdir().unwrap();
    for flags in [
        &["--activity", "--jobs"][..],
        &["--activity", "--maintainer"],
        &["--desktop-activity"],
        &["--assistant", "local-check"],
        &["--desktop-activity", "--assistant", "unknown"],
        &["--activity", "--assistant", "codex"],
        &[
            "--desktop-activity",
            "--assistant",
            "claude",
            "--maintainer",
        ],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_sledgehammer-desktop"))
            .env("LOCALAPPDATA", state.path())
            .env("XDG_STATE_HOME", state.path())
            .env("HOME", state.path())
            .args(["--smoke", "--project", "unused"])
            .args(flags)
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("--desktop-activity"),
            "{flags:?}"
        );
        assert!(output.stdout.is_empty());
    }
}

#[test]
fn profile_listing_is_an_exclusive_smoke_query() {
    let tmp = tempfile::tempdir().unwrap();
    for extra in [
        &[][..],
        &["--activity"],
        &["--project", "unused"],
        &["--preset", "sample"],
        &["--framework-check", "unused"],
    ] {
        let output = smoke(tmp.path(), &[])
            .arg("--profiles")
            .args(extra)
            .output()
            .unwrap();
        if extra.is_empty() {
            assert!(output.status.success());
            assert!(serde_json::from_slice::<serde_json::Value>(&output.stdout)
                .unwrap()
                .is_array());
        } else {
            assert!(!output.status.success());
            assert!(output.stdout.is_empty());
        }
    }
}

#[test]
fn portable_framework_discovery_and_ambiguous_profiles() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path();
    let mini = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples/mini-ext")
        .canonicalize()
        .unwrap();
    let multi = state.join("two profiles");
    fs::create_dir(&multi).unwrap();
    let manifest="schema=1\nid='studio'\nname='Studio'\n[[profiles]]\nid='first'\ntitle='First'\nexe='Shared.exe'\n[[profiles]]\nid='second'\ntitle='Second'\nexe='Shared.exe'";
    fs::write(multi.join("sledgehammer.toml"), manifest).unwrap();
    let cli = || smoke(state, &[&mini, &multi]);
    for root in [&mini, &multi] {
        let inspect = |path: &Path| json(cli().arg("--inspect").arg(path));
        let report = inspect(root);
        assert_eq!(report, inspect(&root.join("sledgehammer.toml")));
        assert_eq!(report["ready"], false);
        if root == &mini {
            assert_eq!(report["slug"], "mini-rpg");
            assert_eq!(report["framework_id"], "mini-ext");
            assert_eq!(report["installed"], false);
            assert_eq!(report["context"], true);
        } else {
            assert_eq!(report["kind"], "choices");
            let choices = report["profiles"].as_array().unwrap();
            assert_eq!(choices.len(), 2);
            assert!(choices
                .iter()
                .all(|c| c["context"] == false && c["exe"] == "Shared.exe"));
        }
    }
    let cards = json(cli().arg("--profiles"));
    for slug in ["mini-rpg", "first", "second"] {
        let preset = json(cli().args(["--preset", slug]));
        assert_eq!(preset["slug"], slug);
        assert_eq!(preset["ready"], false);
        assert!(cards.as_array().unwrap().contains(&preset));
    }
    fs::write(
        multi.join("sledgehammer.toml"),
        manifest.replace("'first'", "'mini-rpg'"),
    )
    .unwrap();
    let cards = json(cli().arg("--profiles"));
    assert_eq!(
        cards
            .as_array()
            .unwrap()
            .iter()
            .filter(|item| item["error"]
                .as_str()
                .is_some_and(|e| e.contains("Duplicate") && e.contains("mini-rpg")))
            .count(),
        2
    );
    assert!(!cli()
        .args(["--preset", "mini-rpg"])
        .output()
        .unwrap()
        .status
        .success());
    let mut roots = vec![mini.as_path(); 64];
    roots.push(&multi);
    let cards = json(smoke(state, &roots).arg("--profiles"));
    assert_eq!(cards.as_array().unwrap().len(), 1);
    assert!(cards[0]["error"]
        .as_str()
        .unwrap()
        .contains("Too many SLEDGEHAMMER_FRAMEWORKS"));
    assert!(!smoke(state, &roots)
        .args(["--preset", "mini-rpg"])
        .output()
        .unwrap()
        .status
        .success());
}

#[test]
fn retired_game_check_flag_is_rejected_for_a_valid_project() {
    use sledgehammer_discover::project::{self, IndexOptions};
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let source = dir.join("game");
    fs::create_dir(&source).unwrap();
    let file = source.join("Sample.exe");
    fs::write(&file, sledgehammer_scan::testing::call_graph_game().file).unwrap();
    let project = dir.join("saved");
    project::run(
        &source,
        &project,
        &IndexOptions::default(),
        false,
        false,
        false,
    )
    .unwrap();
    let mut cmd = smoke(dir, &[]);
    cmd.arg("--project").arg(&project);
    assert_eq!(json(&mut cmd)["exe"], "Sample.exe");
    let output = cmd.arg("--rage-check").arg(file).output().unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("--framework-check"));
    assert!(output.stdout.is_empty());
}
