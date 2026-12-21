//! Exercise disk coordination through the installed CLI using generated inputs.
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::{json, Value};
use sledgehammer_discover::naming::file_sha256;
use sledgehammer_scan::testing::call_graph_game;

struct Fixture(tempfile::TempDir);

fn read_json(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

impl Fixture {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("private install");
        fs::create_dir(&root).unwrap();
        fs::write(root.join("sample.exe"), call_graph_game().file).unwrap();
        Self(tmp)
    }

    fn input(&self, name: &str) -> PathBuf {
        self.0.path().join("private install").join(name)
    }

    fn project(&self) -> PathBuf {
        self.0.path().join("project")
    }

    fn manifest(&self) -> Value {
        read_json(&self.project().join("project.json"))
    }

    fn revision(&self) -> PathBuf {
        self.project()
            .join("revisions")
            .join(self.manifest()["revision"].as_str().unwrap())
    }

    fn cli(&self, command: &str, flags: &[&str], expected: i32) -> Value {
        let mut cli = Command::new(env!("CARGO_BIN_EXE_sledgehammer-discover"));
        cli.current_dir(self.0.path()).arg(command);
        if command == "search" {
            cli.args(["--project", "project", "--query", "NATIVE_0"]);
        } else {
            cli.args(["private install", "--out", "project"]);
        }
        let output = cli.args(flags).arg("--json").output().unwrap();
        assert_eq!(output.status.code(), Some(expected), "{output:?}");
        if expected == 1 {
            assert!(!output.stderr.is_empty());
            return Value::Null;
        }
        serde_json::from_slice(&output.stdout).unwrap()
    }
}

#[test]
fn resume_reuses_modules_and_distinguishes_metadata_from_build_changes() {
    let f = Fixture::new();
    fs::write(f.input("data.json"), b"{}").unwrap();
    let cold = f.cli("run", &["--workers", "1"], 0);
    assert_eq!(cold["index"]["decoded"], 1);
    assert_eq!(cold["resumed"], false);
    assert_eq!(cold["partial"], false);
    assert!(cold["elapsed_ms"].is_u64());
    assert!(!cold.to_string().contains("private install"));
    let initial = f.manifest();
    let summary = fs::read(f.revision().join("summary.json")).unwrap();
    assert!(f.revision().join("report.md").is_file());
    // Without observations the counts are absent, not zero discoveries.
    let candidates = read_json(&f.revision().join("candidates.json"));
    assert_eq!(candidates["counts"], Value::Null);
    assert!(fs::read_to_string(f.revision().join("report.md"))
        .unwrap()
        .contains("not available without observations"));
    f.cli("run", &[], 1);
    let resume = || f.cli("run", &["--resume"], 0);
    let warm = resume();
    assert_eq!(warm["resumed"], true);
    assert_eq!(warm["index"]["decoded"], 0);
    assert_eq!(warm["index"]["reused"], 1);
    assert_eq!(initial, f.manifest());
    assert_eq!(
        summary,
        fs::read(f.revision().join("summary.json")).unwrap()
    );
    fs::write(f.input("data.json"), b"[]").unwrap();
    assert_eq!(resume()["index"]["decoded"], 0);
    assert_ne!(initial["revision"], f.manifest()["revision"]);
    assert_eq!(initial["main_sha256"], f.manifest()["main_sha256"]);
    let mut image = call_graph_game().file;
    image.push(1);
    fs::write(f.input("sample.exe"), image).unwrap();
    assert_eq!(resume()["index"]["decoded"], 1);
    assert_ne!(initial["main_sha256"], f.manifest()["main_sha256"]);
}

#[test]
fn existing_lock_is_never_stolen_by_either_writer() {
    let f = Fixture::new();
    f.cli("run", &[], 0);
    let initial = f.manifest();
    let lock = f.project().join(".writer.lock");
    fs::write(&lock, b"unknown").unwrap();
    fs::write(f.input("new.csv"), b"new").unwrap();
    f.cli("run", &["--resume"], 1);
    f.cli("index", &[], 1);
    assert_eq!(fs::read(lock).unwrap(), b"unknown");
    assert_eq!(f.manifest(), initial);
}

#[test]
fn unavailable_features_and_bad_secondary_modules_keep_search_usable() {
    let f = Fixture::new();
    let result = f.cli(
        "run",
        &["--recordings", "absent", "--local-model", "missing"],
        2,
    );
    assert_eq!(result["partial"], true);
    assert_eq!(result["deferred"], json!(["local-model"]));
    // A missing recordings folder is reported after the disk revision is active.
    assert!(result["recordings_error"]
        .as_str()
        .unwrap()
        .contains("not a folder"));
    assert_eq!(f.cli("search", &[], 0)[0]["name"], "NATIVE_0");
    fs::write(f.input("broken.dll"), b"MZ").unwrap();
    let partial = f.cli("run", &["--resume"], 2);
    assert_eq!(partial["index"]["failed"], 1);
    assert_eq!(partial["deferred"], json!([]));
    assert_eq!(f.cli("search", &[], 0)[0]["name"], "NATIVE_0");
}

#[test]
fn resume_repairs_only_the_corrupt_object() {
    let f = Fixture::new();
    let mut image = call_graph_game().file;
    image.push(2);
    fs::write(f.input("other.dll"), image).unwrap();
    assert_eq!(f.cli("run", &[], 0)["index"]["decoded"], 2);
    let object = fs::read_dir(f.project().join("objects"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    fs::write(object, b"{}").unwrap();
    f.cli("search", &[], 1);
    let repaired = f.cli("run", &["--resume"], 0);
    assert_eq!(repaired["index"]["decoded"], 1);
    assert_eq!(repaired["index"]["reused"], 1);
    assert_eq!(f.cli("search", &[], 0).as_array().unwrap().len(), 2);
}

#[test]
fn candidates_require_explicit_build_and_current_observations() {
    let f = Fixture::new();
    let mut other = call_graph_game().file;
    let build = file_sha256(&other);
    other.push(3);
    fs::write(f.input("other.exe"), other).unwrap();
    let csv = b"choice.10,action.read_entry,record.entry.7";
    fs::write(f.input("choices.csv"), csv).unwrap();
    let facts = json!({
        "schema": "sledgehammer.observations/1", "fixture": false, "build": build,
        "sources": [
            {"id":"dialogue", "kind":"content", "locator":"choices.csv", "sha256":file_sha256(csv),
             "reader":"example", "version":"1", "domain":"quest"}
        ],
        "records": [
            {"id":"r1", "source":"dialogue", "subject":"choice.10", "predicate":"requests",
             "object":"action.read_entry", "scope":"quest"},
            {"id":"r2", "source":"dialogue", "subject":"action.read_entry", "predicate":"content_only",
             "object":"record.entry.7", "scope":"quest"}
        ]
    });
    fs::write(
        f.0.path().join("facts.json"),
        serde_json::to_vec(&facts).unwrap(),
    )
    .unwrap();
    f.cli("run", &[], 1);
    assert!(!f.project().join("project.json").exists());
    let args = ["--exe", "sample.exe", "--observations", "facts.json"];
    let result = f.cli("run", &args, 0);
    assert_eq!(result["index"]["observations"], 2);
    assert!(!result.to_string().contains("choice.10"));
    let manifest = f.manifest();
    let candidates = read_json(&f.revision().join("candidates.json"));
    assert_eq!(candidates["revision"], manifest["revision"]);
    assert_eq!(candidates["main_sha256"], build);
    assert_eq!(candidates["queries"][0]["outcome"], "content_only");
    assert_eq!(candidates["queries"][0]["exportable"], false);
    assert!(!fs::read_to_string(f.revision().join("summary.json"))
        .unwrap()
        .contains("choice.10"));
    fs::write(f.input("choices.csv"), b"changed").unwrap();
    let mut resume = args.to_vec();
    resume.push("--resume");
    f.cli("run", &resume, 1);
    assert_eq!(manifest, f.manifest());
}

#[test]
fn free_space_reserve_blocks_a_batch_and_keeps_the_active_revision() {
    let f = Fixture::new();
    let impossible = u64::MAX.to_string();
    let reserve = ["--reserve-bytes", impossible.as_str()];
    let output = Command::new(env!("CARGO_BIN_EXE_sledgehammer-discover"))
        .current_dir(f.0.path())
        .args(["run", "private install", "--out", "project"])
        .args(reserve)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("insufficient free space"));
    assert!(!f.project().join("project.json").exists());
    assert!(!f.project().join(".writer.lock").exists());
    f.cli("run", &["--resume"], 0);
    let initial = f.manifest();
    fs::write(f.input("new.csv"), b"new").unwrap();
    let mut image = call_graph_game().file;
    image.push(4);
    fs::write(f.input("other.dll"), image).unwrap();
    let mut flags = vec!["--resume"];
    flags.extend(reserve);
    f.cli("run", &flags, 1);
    assert_eq!(f.manifest(), initial);
}

/// A real SIGINT, not the library callback: exit 3, no activation, lock
/// released, and completed module objects reused by the next resume.
#[cfg(unix)]
#[test]
fn interrupt_signal_exits_3_and_keeps_checkpoints() {
    use std::time::{Duration, Instant};
    let f = Fixture::new();
    for i in 0..1500u32 {
        let mut image = call_graph_game().file;
        image.extend_from_slice(&i.to_le_bytes());
        fs::write(f.input(&format!("m{i:04}.dll")), image).unwrap();
    }
    let child = Command::new(env!("CARGO_BIN_EXE_sledgehammer-discover"))
        .current_dir(f.0.path())
        .args([
            "run",
            "private install",
            "--out",
            "project",
            "--workers",
            "1",
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let lock = f.project().join(".writer.lock");
    let deadline = Instant::now() + Duration::from_secs(60);
    while !lock.exists() {
        assert!(Instant::now() < deadline, "writer never started");
        std::thread::sleep(Duration::from_millis(1));
    }
    let status = Command::new("kill")
        .args(["-INT", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(status.success());
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("interrupted"));
    assert!(!f.project().join("project.json").exists());
    assert!(!lock.exists());
    let saved = fs::read_dir(f.project().join("objects")).unwrap().count();
    assert!(saved > 0 && saved < 1501, "{saved}");
    let resumed = f.cli("run", &["--resume"], 0);
    assert_eq!(resumed["index"]["reused"], saved);
    assert_eq!(resumed["index"]["modules"], 1501);
}

#[test]
fn ledger_records_states_and_requeues_interrupted_jobs() {
    let f = Fixture::new();
    let csv = b"choice.10,action.read_entry";
    fs::write(f.input("choices.csv"), csv).unwrap();
    let build = file_sha256(&call_graph_game().file);
    let facts = json!({
        "schema": "sledgehammer.observations/1", "fixture": false, "build": build,
        "sources": [{"id":"d", "kind":"content", "locator":"choices.csv",
            "sha256":file_sha256(csv), "reader":"example", "version":"1", "domain":"quest"}],
        "records": [{"id":"r", "source":"d", "subject":"choice.10", "predicate":"requests",
            "object":"action.read_entry", "scope":"quest"}]
    });
    fs::write(f.0.path().join("facts.json"), facts.to_string()).unwrap();
    let args = ["--observations", "facts.json", "--recordings", "absent"];
    let cold = f.cli("run", &args, 2);
    assert_eq!(cold["index"]["requeued"], 0);
    let ledger = read_json(&f.project().join("ledger.json"));
    let jobs = ledger["jobs"].as_object().unwrap();
    let state = |id: &str| jobs[id]["state"].clone();
    let decode = format!("decode:{build}");
    let revision = format!("revision:{}", f.manifest()["revision"].as_str().unwrap());
    assert_eq!(state(&decode), "done");
    assert_eq!(state(&revision), "done");
    let observed: Vec<_> = jobs
        .keys()
        .filter(|k| k.starts_with("observations:"))
        .collect();
    assert_eq!(observed.len(), 1);
    assert_eq!(jobs[observed[0]]["upstream"], json!([decode]));
    assert!(jobs[&revision]["upstream"]
        .as_array()
        .unwrap()
        .contains(&json!(observed[0])));
    let stored = fs::read_to_string(f.revision().join("summary.json")).unwrap();
    assert!(stored.contains("examined") && !stored.contains("requeued"));

    // A writer that died mid-decode leaves the job running: requeue it.
    let mut crashed = ledger.clone();
    crashed["jobs"][&decode]["state"] = json!("running");
    fs::write(f.project().join("ledger.json"), crashed.to_string()).unwrap();
    let mut resume = args.to_vec();
    resume.push("--resume");
    let warm = f.cli("run", &resume, 2);
    assert_eq!(warm["index"]["requeued"], 1);
    assert_eq!(warm["index"]["decoded"], 0);
    let after = read_json(&f.project().join("ledger.json"));
    assert_eq!(after["jobs"][&decode]["state"], "done");
    assert_eq!(after["jobs"][&revision]["state"], "done");

    // A damaged ledger stops the writer instead of being silently replaced.
    fs::write(f.project().join("ledger.json"), b"{").unwrap();
    f.cli("run", &resume, 1);
}
