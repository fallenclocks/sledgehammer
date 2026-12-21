//! Card 09: import existing recordings without a game. Generated traces and harvests
//! only.
use std::fs;
use std::path::Path;
use std::process::Command;

use serde_json::Value;
use sledgehammer_discover::live::harvest_image;
use sledgehammer_discover::naming::file_sha256;
use sledgehammer_discover::recordings::{
    analyze, compare, import, read_results, HarvestRole, Identity, Reason,
};
use sledgehammer_scan::testing::{call_graph_game, DEFAULT_IMAGE_BASE};
use sledgehammer_scan::PeImage;
use sledgehammer_trace::TraceWriter;

/// A version 2 trace: `n` windows of 100 ms seeing `f` (stack and leaf).
fn v2(sha: &str, f: u32, n: u64, end: bool) -> Vec<u8> {
    let mut w = TraceWriter::new(Vec::new(), 100, sha).unwrap();
    for i in 0..n {
        w.window_with_leaf(i * 100, 10, &mut [(f, 3), (f + 1, 2)], &mut [(f, 3)])
            .unwrap();
    }
    if end {
        w.event(n * 100, "record_end", "").unwrap();
    }
    w.finish().unwrap()
}

fn varint(buf: &mut Vec<u8>, mut v: u64) {
    loop {
        let b = (v & 0x7F) as u8;
        v >>= 7;
        if v == 0 {
            buf.push(b);
            return;
        }
        buf.push(b | 0x80);
    }
}

/// A version 1 trace (stack counts only), written by hand as old recorders did.
fn v1(sha: &str, f: u32, n: u64) -> Vec<u8> {
    let mut b = b"SHTRACE1".to_vec();
    varint(&mut b, 1);
    varint(&mut b, 100);
    varint(&mut b, sha.len() as u64);
    b.extend_from_slice(sha.as_bytes());
    for i in 0..n {
        b.push(0x01);
        varint(&mut b, if i == 0 { 0 } else { 200 }); // zigzag(+100)
        varint(&mut b, 10);
        varint(&mut b, 1);
        varint(&mut b, u64::from(f));
        varint(&mut b, 4);
    }
    b
}

struct Game {
    file: Vec<u8>,
    sha: String,
    f: Vec<u32>,
    harvest: sledgehammer_discover::live::Harvest,
}

fn game() -> Game {
    let fx = call_graph_game();
    let sha = file_sha256(&fx.file);
    let mapped = PeImage::from_mapped(&fx.mapped, DEFAULT_IMAGE_BASE).unwrap();
    let harvest = harvest_image(&mapped, &sha, "in-process, 120 s after the first frame");
    Game {
        file: fx.file.clone(),
        sha,
        f: fx.f.clone(),
        harvest,
    }
}

fn put(path: &Path, bytes: &[u8]) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, bytes).unwrap();
}

fn results(sha: &str, sampling: &str) -> String {
    format!(
        "{{\"type\":\"run\",\"run\":\"r\",\"exe_sha256\":\"{}\"}}\n{{\"type\":\"check\",\"id\":\"record.sampling\",\"status\":\"{sampling}\"}}\nnot json\n",
        sha.to_ascii_uppercase()
    )
}

#[test]
fn every_case_is_classified_independently() {
    let g = game();
    let other = "ab".repeat(32);
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("selftest");
    let run1 = root.join("20261211-180000-rdr2");
    let run2 = root.join("20261212-090000-rdr2");
    // Run 1: a complete v2 session with its paired harvest and results.
    put(
        &run1.join("results.jsonl"),
        results(&g.sha, "PASS").as_bytes(),
    );
    let good = v2(&g.sha, g.f[8], 30, true);
    put(&run1.join("record/a.shtrace"), &good);
    put(
        &run1.join("record/harvest-a.json"),
        &serde_json::to_vec(&g.harvest).unwrap(),
    );
    // Run 2: the harness collected a.shtrace again (stale), plus every other case.
    put(
        &run2.join("results.jsonl"),
        results(&g.sha, "FAIL").as_bytes(),
    );
    put(&run2.join("record/a.shtrace"), &good);
    put(&run2.join("record/old.shtrace"), &v1(&g.sha, g.f[9], 20));
    let mut damaged = v2(&g.sha, g.f[7], 10, false);
    damaged.extend_from_slice(&[0x01, 0x02, 0x81]);
    put(&run2.join("record/damaged.shtrace"), &damaged);
    put(&run2.join("record/blank.shtrace"), &v2("", g.f[8], 5, true));
    put(
        &run2.join("record/wrong.shtrace"),
        &v2(&other, g.f[8], 5, true),
    );
    put(&run2.join("record/junk.shtrace"), b"not a trace");
    put(&run2.join("record/harvest-bad.json"), b"{ nope");
    let mut foreign = g.harvest.clone();
    foreign.exe_sha256.clone_from(&other);
    put(
        &run2.join("record/harvest-foreign.json"),
        &serde_json::to_vec(&foreign).unwrap(),
    );
    // Same build, no trace of that stem: build context only.
    put(
        &run2.join("record/harvest-menu.json"),
        &serde_json::to_vec(&g.harvest).unwrap(),
    );
    // A copied file elsewhere in the same run is counted once.
    put(&run2.join("copy/old.shtrace"), &v1(&g.sha, g.f[9], 20));

    let found = import(&root, Some(&g.sha));
    let by = |stem: &str| {
        found
            .sessions
            .iter()
            .find(|s| s.stem == stem)
            .unwrap_or_else(|| panic!("{stem}: {:#?}", found.sessions))
    };
    assert_eq!(found.sessions.len(), 4, "{:#?}", found.sessions);

    let a = by("a");
    assert_eq!(a.identity, Identity::Verified);
    assert_eq!(a.run, "20261211-180000-rdr2");
    assert_eq!(a.stale_in, ["20261212-090000-rdr2"]);
    assert_eq!(a.copies, ["20261212-090000-rdr2/record/a.shtrace"]);
    assert_eq!(a.trace_sha256, file_sha256(&good));
    assert_ne!(a.trace_sha256, g.sha, "trace digest is not the build");
    assert!(a.harvest_sha256.is_some());
    assert_eq!(a.coverage.version, 2);
    assert_eq!(a.coverage.duration_ms, 3000);
    assert!(a.coverage.record_end && !a.coverage.truncated && !a.coverage.missing_leaf);
    let r = a.results.as_ref().unwrap();
    assert_eq!(r.sampling.as_deref(), Some("PASS"));
    assert_eq!(r.bad_lines, 1);

    let old = by("old");
    assert_eq!(old.identity, Identity::Verified);
    assert_eq!(old.coverage.version, 1);
    assert!(old.coverage.missing_leaf && !old.coverage.record_end);
    assert_eq!(old.copies, ["20261212-090000-rdr2/record/old.shtrace"]);
    assert!(old.stale_in.is_empty(), "same run: a copy, not stale");
    assert!(old.warnings.iter().any(|w| w.contains("no paired harvest")));
    assert_eq!(
        old.results.as_ref().unwrap().sampling.as_deref(),
        Some("FAIL")
    );

    let d = by("damaged");
    assert!(d.coverage.truncated && !d.coverage.record_end);
    assert_eq!(d.coverage.windows, 10, "complete records survive the tail");

    let blank = by("blank");
    assert_eq!(blank.identity, Identity::Unverified);
    assert!(blank.harvest_sha256.is_none());
    assert_eq!(found.verified().count(), 3, "blank hash is isolated");

    let reasons: Vec<_> = found
        .skipped
        .iter()
        .map(|s| (s.locator.rsplit('/').next().unwrap().to_owned(), s.reason))
        .collect();
    assert_eq!(
        reasons,
        [
            ("junk.shtrace".into(), Reason::DamagedHeader),
            ("wrong.shtrace".into(), Reason::OtherBuild),
            ("harvest-bad.json".into(), Reason::BadJson),
            ("harvest-foreign.json".into(), Reason::OtherBuild),
        ]
    );

    assert_eq!(found.harvests.len(), 1, "identical harvests count once");
    let h = &found.harvests[0];
    assert_eq!(h.role, HarvestRole::Paired);
    assert_eq!(h.copies, ["20261212-090000-rdr2/record/harvest-menu.json"]);
    assert_eq!(h.trace_sha256.as_deref(), Some(a.trace_sha256.as_str()));
    assert!(found.combined.is_some());

    // Re-importing the same folder is identical.
    let again = import(&root, Some(&g.sha));
    assert_eq!(again.sessions, found.sessions);
    assert_eq!(again.skipped, found.skipped);
    assert_eq!(again.harvests, found.harvests);
}

#[test]
fn an_unpaired_harvest_is_context_and_gaps_are_counted() {
    let g = game();
    let dir = tempfile::tempdir().unwrap();
    let rec = dir.path().join("run/record");
    let mut w = TraceWriter::new(Vec::new(), 100, &g.sha).unwrap();
    for t in [0u64, 100, 200, 1200, 1300] {
        w.window_with_leaf(t, 10, &mut [(g.f[8], 1)], &mut [(g.f[8], 1)])
            .unwrap();
    }
    put(&rec.join("s.shtrace"), &w.finish().unwrap());
    put(
        &rec.join("harvest-menu.json"),
        &serde_json::to_vec(&g.harvest).unwrap(),
    );
    // Given the record directory itself.
    // A companion naming a missing frame and a refused path never breaks the import.
    put(
        &rec.join("visual.jsonl"),
        b"{\"type\":\"frame\",\"session\":\"s\",\"captured_ms\":0,\"written_ms\":0,\"file\":\"f.jpg\",\"keep\":\"rolling\",\"game_window\":true}\n{\"type\":\"frame\",\"session\":\"s\",\"captured_ms\":0,\"written_ms\":0,\"file\":\"../x.jpg\",\"keep\":\"rolling\",\"game_window\":true}\n",
    );
    let found = import(&rec, Some(&g.sha));
    let s = &found.sessions[0];
    assert_eq!(
        (
            s.companions.frames,
            s.companions.frames_missing,
            s.companions.refused
        ),
        (1, 1, 1)
    );
    assert_eq!((s.coverage.gaps, s.coverage.gap_ms), (1, 900));
    assert_eq!(found.harvests[0].role, HarvestRole::Context);
    assert!(s.harvest_sha256.is_none());
}

#[test]
fn trace_only_inspection_without_an_exe() {
    let g = game();
    let dir = tempfile::tempdir().unwrap();
    put(
        &dir.path().join("r/record/a.shtrace"),
        &v2(&g.sha, g.f[8], 3, true),
    );
    put(
        &dir.path().join("r/record/harvest-a.json"),
        &serde_json::to_vec(&g.harvest).unwrap(),
    );
    let found = import(dir.path(), None);
    assert_eq!(found.sessions[0].identity, Identity::Unchecked);
    assert_eq!(found.skipped[0].reason, Reason::NoExe);
    assert!(found.combined.is_none());
}

#[test]
fn results_lines_are_read_independently() {
    let r = read_results("\u{feff}{\"type\":\"run\",\"exe_sha256\":\"AB\"}\n[]\n\n{\"type\":\"case\",\"id\":\"record.sampling\",\"status\":\"started\"}\n");
    assert_eq!(r.exe_sha256.as_deref(), Some("ab"));
    assert_eq!(r.sampling.as_deref(), Some("started"));
    assert_eq!(r.bad_lines, 1);
}

#[test]
fn comparison_keeps_disk_harvest_and_samples_apart() {
    let g = game();
    let dir = tempfile::tempdir().unwrap();
    // A sampled function outside every catalog, and a harvest-only function.
    put(
        &dir.path().join("r/record/a.shtrace"),
        &v2(&g.sha, 0x00F0_0000, 3, true),
    );
    put(
        &dir.path().join("r/record/harvest-a.json"),
        &serde_json::to_vec(&g.harvest).unwrap(),
    );
    let found = import(dir.path(), Some(&g.sha));
    let harvest = sledgehammer_discover::recordings::harvest_functions(&g.harvest);
    let mut disk: std::collections::BTreeSet<u32> = harvest.iter().copied().skip(1).collect();
    disk.insert(0x0001_0000);
    let c = compare(&found, Some(&disk));
    let combined = c.combined.unwrap();
    assert_eq!(combined.unique_vs_disk, 1);
    assert_eq!(combined.on_disk, harvest.len() - 1);
    let s = &c.sessions[0];
    assert_eq!((s.count.as_str(), s.sampled, s.stack_only), ("leaf", 1, 1));
    assert_eq!(c.catalog_only, Some(disk.len()));
}

#[test]
fn analyze_stores_once_and_run_imports_after_the_disk_pass() {
    let g = game();
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("install");
    put(&root.join("sample.exe"), &g.file);
    let recs = tmp.path().join("selftest");
    put(
        &recs.join("r1/record/a.shtrace"),
        &v2(&g.sha, g.f[8], 5, true),
    );
    put(
        &recs.join("r1/record/harvest-a.json"),
        &serde_json::to_vec(&g.harvest).unwrap(),
    );
    put(&recs.join("r1/record/z.shtrace"), &v2("", g.f[8], 5, true));
    let cli = |args: &[&str], code: i32| -> Value {
        let out = Command::new(env!("CARGO_BIN_EXE_sledgehammer-discover"))
            .current_dir(tmp.path())
            .args(args)
            .arg("--json")
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(code), "{out:?}");
        serde_json::from_slice(&out.stdout).unwrap()
    };
    let run = cli(
        &[
            "run",
            "install",
            "--out",
            "project",
            "--recordings",
            "selftest",
        ],
        0,
    );
    assert_eq!(run["partial"], false, "{run}");
    assert_eq!(run["recordings"]["sessions"]["verified"], 1);
    assert_eq!(run["recordings"]["sessions"]["unverified"], 1);
    assert_eq!(run["recordings"]["harvests"]["paired"], 1);
    let disk = run["recordings"]["comparison"]["disk_functions"]
        .as_u64()
        .unwrap();
    assert!(disk > 0);

    let stored = tmp.path().join("project/recordings");
    let sessions = fs::read(stored.join("sessions.jsonl")).unwrap();
    let modified = fs::metadata(stored.join("sessions.jsonl"))
        .unwrap()
        .modified()
        .unwrap();
    assert!(stored.join("harvest.json").is_file());

    let again = cli(
        &[
            "analyze",
            "--project",
            "project",
            "--recordings",
            "selftest",
        ],
        0,
    );
    assert_eq!(again["summary"], run["recordings"]);
    assert_eq!(fs::read(stored.join("sessions.jsonl")).unwrap(), sessions);
    assert_eq!(
        fs::metadata(stored.join("sessions.jsonl"))
            .unwrap()
            .modified()
            .unwrap(),
        modified,
        "an unchanged import rewrites nothing"
    );

    // The import is a ledger job that depends on the active revision.
    let ledger: Value =
        serde_json::from_slice(&fs::read(tmp.path().join("project/ledger.json")).unwrap()).unwrap();
    let import_sha = run["recordings"]["import_sha256"].as_str().unwrap();
    let job = &ledger["jobs"][format!("recordings:{import_sha}")];
    assert_eq!(job["state"], "done", "{ledger}");
    let manifest: Value =
        serde_json::from_slice(&fs::read(tmp.path().join("project/project.json")).unwrap())
            .unwrap();
    let revision = format!("revision:{}", manifest["revision"].as_str().unwrap());
    assert_eq!(job["upstream"], serde_json::json!([revision]));

    // Another writer holds the lock: the import refuses and changes nothing.
    let lock = tmp.path().join("project/.writer.lock");
    fs::write(&lock, b"other").unwrap();
    put(
        &recs.join("r2/record/b.shtrace"),
        &v2(&g.sha, g.f[9], 5, true),
    );
    let out = Command::new(env!("CARGO_BIN_EXE_sledgehammer-discover"))
        .current_dir(tmp.path())
        .args([
            "analyze",
            "--project",
            "project",
            "--recordings",
            "selftest",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("writer lock"));
    assert_eq!(fs::read(stored.join("sessions.jsonl")).unwrap(), sessions);
    assert_eq!(fs::read(&lock).unwrap(), b"other");
    fs::remove_file(&lock).unwrap();
    fs::remove_file(recs.join("r2/record/b.shtrace")).unwrap();

    // Trace-only listing stores nothing and checks against --exe when given.
    let listed = cli(
        &[
            "analyze",
            "--recordings",
            "selftest",
            "--exe",
            "install/sample.exe",
        ],
        0,
    );
    assert_eq!(listed["summary"]["sessions"]["verified"], 1);
    assert!(listed["summary"]["revision"].is_null());
    let _ = analyze(None, &recs, None).unwrap();
}

#[test]
fn review_finds_moments_by_stable_digest() {
    let g = game();
    let tmp = tempfile::tempdir().unwrap();
    put(&tmp.path().join("game.exe"), &g.file);
    let mut w = TraceWriter::new(Vec::new(), 100, &g.sha).unwrap();
    let busy: Vec<u32> = g.f.clone();
    for i in 0..300u64 {
        let mut hits: Vec<(u32, u32)> = if i < 150 {
            (0..40u32)
                .map(|j| (0x9000 + j, 1))
                .chain(busy.iter().map(|&f| (f, 1)))
                .collect()
        } else {
            vec![(0x10, 1)]
        };
        let mut leaf = hits.clone();
        w.window_with_leaf(i * 100, 10, &mut hits, &mut leaf)
            .unwrap();
    }
    let bytes = w.finish().unwrap();
    let digest = file_sha256(&bytes);
    put(&tmp.path().join("rec/r/record/a.shtrace"), &bytes);
    put(
        &tmp.path().join("rec/r/record/harvest-a.json"),
        &serde_json::to_vec(&g.harvest).unwrap(),
    );
    let cli = |args: &[&str]| -> Value {
        let out = Command::new(env!("CARGO_BIN_EXE_sledgehammer-discover"))
            .current_dir(tmp.path())
            .arg("review")
            .args(["--exe", "game.exe", "--recordings", "rec"])
            .args(args)
            .arg("--json")
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0), "{out:?}");
        serde_json::from_slice(&out.stdout).unwrap()
    };
    let by_index = cli(&["--trace", "0"]);
    assert_eq!(by_index["trace_sha256"], digest.as_str());
    let m = &by_index["events"]["moments"][0];
    assert_eq!(m["direction"], "drop");
    let r = cli(&[
        "--trace",
        &digest[..12],
        "--at-ms",
        "15000",
        "--span-ms",
        "2000",
    ]);
    let falling = r["falling"].as_array().unwrap();
    assert!(!falling.is_empty());
    let f8 = falling.iter().find(|f| f["rva"] == g.f[8]).unwrap();
    assert!(f8["static_callers"].is_array());
    assert!(r["open_questions"]
        .as_array()
        .unwrap()
        .iter()
        .any(|q| q.as_str().unwrap().contains("no input or marker")));

    // Labels across sessions, by digest: busy moments against quiet controls.
    let labels: Vec<Value> = [
        (3000, "positive"),
        (6000, "positive"),
        (20_000, "matched_negative"),
        (24_000, "matched_negative"),
    ]
    .iter()
    .map(|(t, role)| serde_json::json!({ "trace": digest, "t_ms": t, "role": role, "cohort": "c" }))
    .collect();
    put(
        &tmp.path().join("labels.json"),
        serde_json::to_string(&labels).unwrap().as_bytes(),
    );
    let o = cli(&["--labels", "labels.json"]);
    assert_eq!(o["status"], "scored", "{o}");
    assert_eq!(
        o["can_certify"], false,
        "two positives are below the default minimum"
    );
    assert_eq!(o["functions"][0]["score"], 1.0);
}

#[test]
fn groups_search_every_session_of_the_build() {
    let g = game();
    let dir = tempfile::tempdir().unwrap();
    for (run, at) in [("r1", [25_000u64, 35_000]), ("r2", [28_000, 41_000])] {
        let mut w = TraceWriter::new(Vec::new(), 100, &g.sha).unwrap();
        for i in 0..600u64 {
            let t = i * 100;
            let mut hits: Vec<(u32, u32)> = (0..16).map(|j| (0x200 + j, 1)).collect();
            if at.contains(&t) {
                hits.extend((0..5).map(|j| (0x300 + j, 1)));
            }
            let mut leaf = hits.clone();
            w.window_with_leaf(t, 0, &mut hits, &mut leaf).unwrap();
        }
        put(
            &dir.path().join(run).join("record/s.shtrace"),
            &w.finish().unwrap(),
        );
    }
    let found = import(dir.path(), Some(&g.sha));
    let groups = sledgehammer_discover::recordings::group_moments(&found);
    assert_eq!(groups.sessions, 2);
    let best = &groups.groups[0];
    assert_eq!(best.members.len(), 4, "{:#?}", groups.groups);
    assert_eq!(best.sessions, 2);
    assert!(serde_json::to_string(&groups).is_ok());
}

#[test]
fn builds_are_never_pooled_without_an_exe() {
    let g = game();
    let other = "cd".repeat(32);
    let dir = tempfile::tempdir().unwrap();
    put(
        &dir.path().join("a/record/x.shtrace"),
        &v2(&g.sha, g.f[8], 30, true),
    );
    put(
        &dir.path().join("b/record/y.shtrace"),
        &v2(&g.sha, g.f[8], 31, true),
    );
    put(
        &dir.path().join("c/record/z.shtrace"),
        &v2(&other, g.f[8], 30, true),
    );
    let found = import(dir.path(), None);
    let (kept, left) = sledgehammer_discover::recordings::one_build(&found);
    assert_eq!((kept.len(), left), (2, 1));
    assert!(kept.iter().all(|(s, _)| s.exe_sha256 == g.sha));
    assert_eq!(
        sledgehammer_discover::recordings::group_moments(&found).other_build,
        1
    );
    let digests: Vec<&str> = found
        .sessions
        .iter()
        .map(|s| s.trace_sha256.as_str())
        .collect();
    assert!(
        sledgehammer_discover::recordings::sessions_of(&found, digests)
            .unwrap_err()
            .contains("different builds")
    );
}
