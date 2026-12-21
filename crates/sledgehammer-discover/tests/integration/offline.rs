//! The shared workflow runs only on synthetic installations.
use serde_json::{json, Value};
use sledgehammer_discover::{
    naming::file_sha256,
    offline::{run, Options, Stage},
    project,
};
use sledgehammer_scan::testing::call_graph_game;
use std::{cell::Cell, fs, path::Path, process::Command};

fn fixture() -> (tempfile::TempDir, Options) {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("private installation");
    let out = tmp.path().join("project");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("private.exe"), call_graph_game().file).unwrap();
    (
        tmp,
        Options {
            root,
            out,
            ..Options::default()
        },
    )
}
fn read(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

#[test]
fn scoped_inventory_ignores_siblings_and_resumes() {
    let (tmp, mut o) = fixture();
    let bin = o.root.join("bin");
    fs::create_dir(&bin).unwrap();
    let selected = bin.join("game.EXE");
    fs::copy(o.root.join("private.exe"), &selected).unwrap();
    fs::copy(&selected, bin.join("module.dll")).unwrap();
    fs::write(bin.join("broken.dll"), b"invalid").unwrap();
    o.index.exe = Some("bin/game.EXE".into());
    o.index.exe_only = true;
    let first = run(&o, || false, |_| {}).unwrap();
    assert_eq!(first.run.index.examined, 1);
    assert!(!first.run.partial);
    assert_eq!(
        read(&first.report.manifest)["offline_run"]["policy"]["exe_only"],
        true
    );
    let project = project::Project::open(&o.out).unwrap();
    assert_eq!(project.sources.len(), 1);
    assert_eq!(
        Path::new(&project.sources[0].locator),
        Path::new("bin/game.EXE")
    );
    fs::write(o.root.join("new.exe"), b"invalid").unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_sledgehammer-discover"))
        .arg("run")
        .arg(&o.root)
        .arg("--out")
        .arg(&o.out)
        .args(["--resume", "--exe-only", "--exe"])
        .arg(&selected)
        .arg("--json")
        .output()
        .unwrap();
    assert!(result.status.success(), "{result:?}");
    let value: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(value["index"]["reused"], 1);
    assert_eq!(value["index"]["examined"], 1);
    o.index.exe_only = false;
    o.out = tmp.path().join("full");
    let full = run(&o, || false, |_| {}).unwrap();
    assert_eq!(full.run.index.examined, 5);
    assert!(full.run.partial);
}

#[test]
fn scoped_inputs_fail_before_creating_output() {
    let (tmp, mut o) = fixture();
    o.index.exe_only = true;
    let outside = tmp.path().join("outside.exe");
    fs::copy(o.root.join("private.exe"), &outside).unwrap();
    fs::copy(&outside, o.root.join("other.dll")).unwrap();
    fs::write(o.root.join("bad.exe"), b"short").unwrap();
    fs::create_dir(o.root.join("dir.exe")).unwrap();
    for path in [
        None,
        Some(outside),
        Some("../outside.exe".into()),
        Some("absent.exe".into()),
        Some("dir.exe".into()),
        Some("bad.exe".into()),
        Some("other.dll".into()),
        Some("dir.exe/../private.exe".into()),
    ] {
        o.index.exe = path;
        assert!(run(&o, || false, |_| {}).is_err());
        assert!(!o.out.exists());
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("private.exe", o.root.join("link.exe")).unwrap();
        o.index.exe = Some("link.exe".into());
        assert!(run(&o, || false, |_| {}).is_err());
        assert!(!o.out.exists());
    }
    o.index.exe = Some("private.exe".into());
    o.out = o.root.join("output");
    assert!(run(&o, || false, |_| {}).is_err());
    assert!(!o.out.exists());
}

#[test]
fn cli_and_library_publish_equivalent_snapshots() {
    let (tmp, mut o) = fixture();
    let pack = tmp.path().join("pack.json");
    let directions = tmp.path().join("directions.json");
    let pack_bytes = include_bytes!("../../../../packs/known-answer.json");
    fs::write(&pack, pack_bytes).unwrap();
    let document=json!({"schema":sledgehammer_discover::run_directions::DIRECTIONS_SCHEMA,
        "id":"mini","version":1,"maintained_in":"fallenclocks/sledgehammer",
        "game":{"pack":"known-answer","title":"mini-rpg","exe":"mini.exe"},
        "mode":"Single player.","states":[{"id":"world","looks_like":"Synthetic fixture."}],
        "start":"world","actions":[{"id":"idle","from":"world","to":"world","steps":[],"settle_ms":1500}],
        "wishes":[{"id":"test","note":"Synthetic test."}]}).to_string();
    fs::write(&directions, &document).unwrap();
    o.engine_pack = Some(pack.clone());
    o.directions = Some(directions.clone());
    let mut scoped = o.clone();
    scoped.index.exe_only = true;
    scoped.index.exe = Some("private.exe".into());
    let matching = document.replace("mini.exe", "PRIVATE.EXE");
    for bad in [
        matching.replace("known-answer", "different"),
        document.clone(),
    ] {
        fs::write(&directions, bad).unwrap();
        assert!(run(&scoped, || false, |_| {}).is_err());
        assert!(!scoped.out.exists());
    }
    fs::write(&directions, &matching).unwrap();
    scoped.out = tmp.path().join("scoped");
    scoped.framework = Some(sledgehammer_discover::offline::Framework {
        framework_id: "sample-kit".into(),
        profile_id: "one".into(),
        pins: Some([file_sha256(pack_bytes), file_sha256(matching.as_bytes())]),
    });
    fs::write(&directions, format!("{matching} ")).unwrap();
    assert!(run(&scoped, || false, |_| {}).is_err());
    assert!(!scoped.out.exists());
    fs::write(&directions, &matching).unwrap();
    let guided = run(&scoped, || false, |_| {}).unwrap();
    assert_eq!(
        read(&guided.report.manifest)["offline_run"]["framework"],
        json!({"framework_id":"sample-kit","profile_id":"one"})
    );
    fs::write(&directions, &document).unwrap();
    let mut stages = vec![];
    let api = run(
        &o,
        || false,
        |s| {
            stages.push(s);
            if matches!(
                s,
                Stage::Import | Stage::ComparisonReview | Stage::Publishing
            ) {
                assert!(project::with_writer(&o.out, |_| Ok(()))
                    .unwrap_err()
                    .contains("writer lock"));
            }
        },
    )
    .unwrap();
    assert_eq!(
        stages,
        [
            Stage::Indexing,
            Stage::Import,
            Stage::ComparisonReview,
            Stage::Publishing,
            Stage::Done
        ]
    );
    let cli = Command::new(env!("CARGO_BIN_EXE_sledgehammer-discover"))
        .arg("run")
        .arg(&o.root)
        .arg("--out")
        .arg(tmp.path().join("other"))
        .arg("--engine-pack")
        .arg(&pack)
        .arg("--directions")
        .arg(&directions)
        .arg("--json")
        .output()
        .unwrap();
    assert!(cli.status.success(), "{cli:?}");
    let value: Value = serde_json::from_slice(&cli.stdout).unwrap();
    assert_eq!(value["index"], json!(api.run.index));
    assert_eq!(value["partial"], api.run.partial);
    let doc = read(&api.report.manifest);
    let pins = &doc["offline_run"];
    assert_eq!(pins["schema"], "sledgehammer.offline-run/1");
    assert!(pins.get("framework").is_none());
    assert_eq!(pins["revision"], api.run.revision);
    assert_eq!(
        pins["inputs_sha256"]["engine_pack"],
        file_sha256(pack_bytes)
    );
    assert_eq!(
        pins["inputs_sha256"]["directions"],
        file_sha256(document.as_bytes())
    );
    assert_eq!(pins["build"], doc["build"]);
    assert_eq!(
        *pins,
        read(Path::new(value["report"]["manifest"].as_str().unwrap()))["offline_run"]
    );
    assert!(!pins.to_string().contains("private"));
    assert!(!read(&api.report.counts)
        .to_string()
        .contains(&api.run.revision));
}

#[test]
fn cancelled_checkpoint_resumes_and_publication_preserves_the_last_pointer() {
    let (_tmp, mut o) = fixture();
    let cache = o.out.join("objects");
    let interrupted = run(
        &o,
        || fs::read_dir(&cache).is_ok_and(|mut files| files.next().is_some()),
        |_| {},
    );
    assert!(interrupted.is_err());
    assert!(!o.out.join("project.json").exists());
    assert!(!o.out.join("report.html").exists());
    o.resume = true;
    let complete = run(&o, || false, |_| {}).unwrap();
    assert!(complete.run.resumed);
    assert_eq!(complete.run.index.reused, 1);
    let entry = fs::read(&complete.report.entry).unwrap();
    let cancel = Cell::new(false);
    assert!(run(
        &o,
        || cancel.get(),
        |stage| cancel.set(stage == Stage::Publishing)
    )
    .is_err());
    assert_eq!(fs::read(&complete.report.entry).unwrap(), entry);
    assert!(!o.out.join(".writer.lock").exists());
    let path = o.out.join("project.json");
    let original = fs::read(&path).unwrap();
    assert!(run(
        &o,
        || false,
        |stage| if stage == Stage::Publishing {
            let mut stale = read(&path);
            stale["revision"] = json!("0".repeat(64));
            fs::write(&path, stale.to_string()).unwrap();
        }
    )
    .is_err());
    fs::write(path, original).unwrap();
    assert_eq!(fs::read(&complete.report.entry).unwrap(), entry);
}

#[test]
fn pins_follow_exact_plan_bytes_even_when_the_disk_revision_is_reused() {
    use sledgehammer_trace::TraceWriter;
    let (tmp, mut o) = fixture();
    let fx = call_graph_game();
    let build = file_sha256(&fx.file);
    let rec = tmp.path().join("recordings");
    fs::create_dir(&rec).unwrap();
    let mut ids = Vec::new();
    for i in 0..2 {
        let mut w = TraceWriter::new(Vec::new(), 100, &build).unwrap();
        let mut hits = [(fx.f[i], 1), (fx.f[8], 1), (fx.f[9], 1)];
        w.window_with_leaf(0, 3, &mut hits.clone(), &mut hits)
            .unwrap();
        let bytes = w.finish().unwrap();
        ids.push(file_sha256(&bytes));
        fs::write(rec.join(format!("{i}.shtrace")), bytes).unwrap();
    }
    let plan = tmp.path().join("private-plan.json");
    o.comparison = Some(plan.clone());
    assert!(run(&o, || false, |_| {}).is_err());
    assert!(!o.out.exists());
    o.recordings = Some(rec);
    let mut text =
        json!({"schema":1,"exe_sha256":build,"candidate_rva":fx.f[8],"rival_rva":fx.f[9],
    "criteria":{"before_ms":100,"after_ms":100,"min_per_role":5,"min_score":0.5,"min_margin":0.2},
    "train":[ids[0]],"test":[ids[1]],"labels":[]})
        .to_string();
    let mut snapshots = vec![];
    for _ in 0..2 {
        fs::write(&plan, &text).unwrap();
        let done = run(&o, || false, |_| {}).unwrap();
        let doc = read(&done.report.manifest);
        let pins = &doc["offline_run"];
        assert_eq!(
            pins["inputs_sha256"]["comparison"],
            file_sha256(text.as_bytes())
        );
        assert_eq!(pins["import_sha256"], doc["import"]["import_sha256"]);
        assert!(pins["import_sha256"].is_string());
        snapshots.push(pins.clone());
        o.resume = true;
        text.push(' ');
    }
    assert_eq!(snapshots[0]["revision"], snapshots[1]["revision"]);
    assert_ne!(snapshots[0]["inputs_sha256"], snapshots[1]["inputs_sha256"]);
}

#[test]
fn failed_or_cancelled_import_keeps_the_published_investigation_usable() {
    use sledgehammer_discover::explorer::investigation;
    use sledgehammer_trace::TraceWriter;
    let (tmp, mut o) = fixture();
    let fx = call_graph_game();
    let build = file_sha256(&fx.file);
    let rec = tmp.path().join("recordings");
    fs::create_dir(&rec).unwrap();
    let record = |i: usize| {
        let mut w = TraceWriter::new(Vec::new(), 100, &build).unwrap();
        let mut hits = [(fx.f[i], 1), (fx.f[8], 1)];
        w.window_with_leaf(0, 2, &mut hits.clone(), &mut hits)
            .unwrap();
        fs::write(rec.join("test.shtrace"), w.finish().unwrap()).unwrap();
    };
    record(0);
    o.recordings = Some(rec.clone());
    let initial = run(&o, || false, |_| {}).unwrap();
    let entry = fs::read(&initial.report.entry).unwrap();
    let query = || investigation::query(&o.out, None, None, 1).unwrap();
    let previous = query();
    let saved = || fs::read(o.out.join("recordings/sessions.jsonl")).unwrap();
    let before = saved();
    record(1);
    o.resume = true;
    let cancel = Cell::new(false);
    assert!(run(
        &o,
        || cancel.get(),
        |stage| if stage == Stage::ComparisonReview {
            assert_ne!(saved(), before);
            cancel.set(true);
        }
    )
    .is_err());
    assert_eq!(query(), previous);
    assert_eq!(saved(), before);
    let bad = tmp.path().join("bad.json");
    fs::write(&bad, b"invalid").unwrap();
    o.comparison = Some(bad);
    assert!(run(&o, || false, |_| {}).is_err());
    assert_eq!(query(), previous);
    assert_eq!(fs::read(&initial.report.entry).unwrap(), entry);
    assert_eq!(saved(), before);
    o.comparison = None;
    let refreshed = run(&o, || false, |_| {}).unwrap();
    assert_eq!(initial.run.revision, refreshed.run.revision);
    assert_ne!(query()["import_sha256"], previous["import_sha256"]);
}
