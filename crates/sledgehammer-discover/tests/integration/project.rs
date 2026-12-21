//! Disk-only indexing of generated installations.
use std::fs;
use std::path::Path;

use sledgehammer_discover::project::{index, search, IndexOptions};
use sledgehammer_scan::testing::call_graph_game;

fn install(root: &Path) {
    fs::create_dir(root).unwrap();
    let mut image = call_graph_game().file;
    fs::write(root.join("game.exe"), &image).unwrap();
    image.extend_from_slice(b"second module");
    fs::write(root.join("second.dll"), &image).unwrap();
    fs::write(root.join("copy.dll"), &image).unwrap();
    fs::write(root.join("broken.dll"), b"MZ").unwrap();
    fs::write(root.join("unknown.pak"), b"unsupported").unwrap();
}

fn active(out: &Path) -> serde_json::Value {
    serde_json::from_slice(&fs::read(out.join("project.json")).unwrap()).unwrap()
}

#[test]
fn search_keeps_module_identity_and_deduplicates_content() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("install");
    let out = tmp.path().join("work");
    install(&root);
    let cold = index(&root, &out, &IndexOptions::default()).unwrap();
    assert_eq!((cold.examined, cold.modules, cold.decoded), (5, 2, 2));
    assert_eq!((cold.skipped, cold.failed), (1, 1));
    assert!(cold.functions >= 24);
    assert_eq!(cold.registrations, 16);
    let hits = search(&out, "NATIVE_1").unwrap();
    assert_eq!(hits.len(), 2);
    assert_ne!(hits[0].module_sha256, hits[1].module_sha256);
    assert_eq!(hits[0].rva, hits[1].rva);
    assert!(search(&out, "NATIVE_").unwrap().is_empty());
    let first = active(&out);
    let warm = index(&root, &out, &IndexOptions::default()).unwrap();
    assert_eq!((warm.decoded, warm.reused), (0, 2));
    assert_eq!(active(&out), first);
    let rev = out
        .join("revisions")
        .join(first["revision"].as_str().unwrap());
    let summary = fs::read_to_string(rev.join("summary.json")).unwrap();
    assert!(!summary.contains("game.exe") && !summary.contains("NATIVE"));
    assert_eq!(
        fs::read_to_string(rev.join("sources.jsonl"))
            .unwrap()
            .lines()
            .count(),
        5
    );
    fs::remove_file(root.join("copy.dll")).unwrap();
    fs::remove_file(root.join("second.dll")).unwrap();
    let reduced = index(&root, &out, &IndexOptions::default()).unwrap();
    assert_eq!((reduced.modules, reduced.reused), (1, 1));
    assert_eq!(search(&out, "NATIVE_1").unwrap().len(), 1);
}

#[test]
fn interrupted_run_reuses_completed_work_and_does_not_publish_partial_results() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("install");
    let out = tmp.path().join("work");
    install(&root);
    let mut opt = IndexOptions {
        workers: 1,
        ..Default::default()
    };
    index(&root, &out, &opt).unwrap();
    let before = active(&out);
    let mut third = call_graph_game().file;
    third.extend_from_slice(b"third");
    fs::write(root.join("third.dll"), &third).unwrap();
    let mut new_build = third;
    new_build.extend_from_slice(b" new build");
    fs::write(root.join("game.exe"), new_build).unwrap();
    let mut calls = 0;
    let result = sledgehammer_discover::project::index_until(&root, &out, &opt, || {
        calls += 1;
        calls > 1
    });
    assert!(result.unwrap_err().contains("cancel"));
    assert_eq!(active(&out), before);
    assert_eq!(search(&out, "NATIVE_1").unwrap().len(), 2);
    opt.workers = 2;
    let resumed = index(&root, &out, &opt).unwrap();
    assert_eq!(resumed.modules, 3);
    assert!(resumed.decoded <= 1);
    let clean = tmp.path().join("clean");
    index(&root, &clean, &opt).unwrap();
    assert_eq!(active(&out), active(&clean));
    assert_ne!(active(&out)["main_sha256"], before["main_sha256"]);
}

#[test]
fn bad_main_and_unsafe_destinations_leave_the_last_revision_intact() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("install");
    let out = tmp.path().join("work");
    install(&root);
    let opt = IndexOptions::default();
    index(&root, &out, &opt).unwrap();
    let before = active(&out);
    assert!(index(&root, &root.join("nested/work"), &opt).is_err());
    assert!(!root.join("nested").exists());
    let small = IndexOptions {
        max_bytes: 16,
        ..opt.clone()
    };
    assert!(index(&root, &out, &small).is_err());
    fs::write(root.join("game.exe"), b"MZ").unwrap();
    assert!(index(&root, &out, &opt).is_err());
    assert_eq!(active(&out), before);
    assert_eq!(search(&out, "NATIVE_1").unwrap().len(), 2);
}

#[test]
fn corrupt_artifacts_fail_closed_then_rebuild_only_the_damaged_module() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("install");
    let out = tmp.path().join("work");
    install(&root);
    let opt = IndexOptions::default();
    index(&root, &out, &opt).unwrap();
    let object = fs::read_dir(out.join("objects"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    fs::write(object, b"{}").unwrap();
    assert!(search(&out, "NATIVE_1").is_err());
    let repaired = index(&root, &out, &opt).unwrap();
    assert_eq!((repaired.decoded, repaired.reused), (1, 1));
    assert_eq!(search(&out, "NATIVE_1").unwrap().len(), 2);
}

#[test]
fn changed_metadata_updates_revision_without_redecoding_modules() {
    use sledgehammer_discover::project::{Project, Status};
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("install");
    let out = tmp.path().join("work");
    install(&root);
    let options = IndexOptions::default();
    fs::create_dir(root.join("data")).unwrap();
    let file = root.join("data/labels.json");
    fs::write(&file, b"{}").unwrap();
    index(&root, &out, &options).unwrap();
    let first = Project::open(&out).unwrap();
    let metadata = first
        .sources
        .iter()
        .find(|s| s.locator == "data/labels.json")
        .unwrap();
    assert_eq!(metadata.status, Status::Metadata);
    assert!(metadata.sha256.is_some());
    fs::write(&file, b"[]").unwrap();
    assert_eq!(index(&root, &out, &options).unwrap().decoded, 0);
    let second = Project::open(&out).unwrap();
    assert_ne!(first.revision, second.revision);
    assert_eq!(first.main_sha256, second.main_sha256);
    let report = out
        .join("revisions")
        .join(second.revision)
        .join("sources.jsonl");
    fs::write(report, b"").unwrap();
    assert!(Project::open(&out).is_err());
}

#[test]
fn unknown_nonempty_project_directory_is_left_alone() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("install");
    let out = tmp.path().join("work");
    install(&root);
    fs::create_dir(&out).unwrap();
    fs::write(out.join("project.json"), b"unrelated").unwrap();
    assert!(index(&root, &out, &IndexOptions::default()).is_err());
    assert_eq!(fs::read(out.join("project.json")).unwrap(), b"unrelated");
    assert_eq!(fs::read_dir(&out).unwrap().count(), 1);
}

#[cfg(unix)]
#[test]
fn output_links_cannot_redirect_writes_into_the_installation() {
    use std::os::unix::fs::symlink;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("install");
    let out = tmp.path().join("work");
    install(&root);
    let opt = IndexOptions::default();
    let redirect = tmp.path().join("redirect");
    symlink(&root, &redirect).unwrap();
    assert!(index(&root, &redirect.join("new/sub"), &opt).is_err());
    assert!(!root.join("new").exists());
    index(&root, &out, &opt).unwrap();
    let before = active(&out);
    fs::rename(out.join("objects"), out.join("old")).unwrap();
    symlink(&root, out.join("objects")).unwrap();
    assert!(index(&root, &out, &opt).is_err());
    assert_eq!(active(&out), before);
    assert_eq!(fs::read_dir(&root).unwrap().count(), 5);
}

#[cfg(unix)]
#[test]
fn cannot_publish_through_a_link_or_load_redirected_private_files() {
    use std::os::unix::fs::symlink;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("install");
    let out = tmp.path().join("work");
    let link = tmp.path().join("alias");
    install(&root);
    fs::create_dir(&out).unwrap();
    symlink(&out, &link).unwrap();
    let opt = IndexOptions::default();
    assert!(index(&root, &link, &opt).is_err());
    assert_eq!(fs::read_dir(&out).unwrap().count(), 0);
    index(&root, &out, &opt).unwrap();
    let cache = fs::read_dir(out.join("cache"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let redirect = tmp.path().join("out-of-project");
    fs::rename(&cache, &redirect).unwrap();
    symlink(&redirect, &cache).unwrap();
    let stats = index(&root, &out, &opt).unwrap();
    assert_eq!(stats.decoded, 1);
    assert!(!cache.is_symlink());
    let path = out.join("project.json");
    let outside = tmp.path().join("manifest.json");
    fs::rename(&path, &outside).unwrap();
    symlink(&outside, path).unwrap();
    assert!(search(&out, "NATIVE_1").is_err());
}

#[test]
fn disk_run_rejects_concurrent_writes_and_source_changes() {
    use sledgehammer_discover::project::run_until;
    for (file, content) in [("a.csv", "new"), ("other.csv", "added")] {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("input");
        let out = dir.path().join("out");
        fs::create_dir(&root).unwrap();
        fs::write(root.join("game.exe"), call_graph_game().file).unwrap();
        fs::write(root.join("a.csv"), "old").unwrap();
        let opts = IndexOptions::default();
        index(&root, &out, &opts).unwrap();
        let before = active(&out);
        let mut changed = false;
        let err = run_until(&root, &out, &opts, true, false, false, || {
            if !changed {
                changed = true;
                assert!(index(&root, &out, &opts).unwrap_err().contains("lock"));
                fs::write(root.join(file), content).unwrap();
            }
            false
        })
        .unwrap_err();
        assert!(err.contains("changed"), "{err}");
        assert_eq!(active(&out), before);
        assert!(!out.join(".writer.lock").exists());
    }
}

#[test]
fn cancelled_disk_run_requires_explicit_checkpoint_resume() {
    use sledgehammer_discover::project::{run, run_until};
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("input");
    let out = dir.path().join("out");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("game.exe"), call_graph_game().file).unwrap();
    let opts = IndexOptions::default();
    assert!(run_until(&root, &out, &opts, false, false, false, || true)
        .unwrap_err()
        .contains("cancelled"));
    assert!(!out.join("project.json").exists());
    assert!(run(&root, &out, &opts, false, false, false)
        .unwrap_err()
        .contains("--resume"));
    let result = run(&root, &out, &opts, true, false, false).unwrap();
    assert!(result.resumed);
    assert_eq!((result.index.reused, result.index.decoded), (1, 0));
}

#[test]
fn ledger_invalidates_descendants_only() {
    use sledgehammer_discover::project::{Ledger, State};
    use std::collections::BTreeSet;
    let mut l = Ledger::default();
    let set = |ids: &[&str]| ids.iter().map(|s| (*s).to_owned()).collect::<BTreeSet<_>>();
    l.declare("decode:a", "v1", set(&[]));
    l.declare("decode:b", "v1", set(&[]));
    l.declare("observations:x", "1", set(&["decode:a"]));
    l.declare(
        "revision:r",
        "1",
        set(&["decode:a", "decode:b", "observations:x"]),
    );
    for id in ["decode:a", "decode:b", "observations:x", "revision:r"] {
        l.set(id, State::Done);
    }
    // Same declaration: nothing changes.
    l.declare("decode:b", "v1", set(&[]));
    assert_eq!(l.state("revision:r"), Some(State::Done));
    // New rules for one module reset its dependents, not its sibling.
    l.declare("decode:a", "v2", set(&[]));
    assert_eq!(l.state("decode:a"), Some(State::Pending));
    assert_eq!(l.state("observations:x"), Some(State::Pending));
    assert_eq!(l.state("revision:r"), Some(State::Pending));
    assert_eq!(l.state("decode:b"), Some(State::Done));
    // A done job that fails resets its dependents again.
    l.set("decode:a", State::Done);
    l.set("observations:x", State::Done);
    l.set("decode:a", State::Failed);
    assert_eq!(l.state("observations:x"), Some(State::Pending));
    l.set("decode:b", State::Running);
    assert_eq!(l.requeue(), 1);
    assert_eq!(l.state("decode:b"), Some(State::Pending));
}
