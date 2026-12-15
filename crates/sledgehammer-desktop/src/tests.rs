use crate::data::{load, Request, ResultReport, View, LIMIT};
use crate::fixture::fixture;
use sledgehammer_discover::{
    evidence,
    naming::file_sha256,
    project::{self, Ledger, Project},
};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

fn tree(dir: &Path) -> BTreeMap<PathBuf, String> {
    let mut files = BTreeMap::new();
    for item in fs::read_dir(dir).unwrap() {
        let path = item.unwrap().path();
        if path.is_dir() {
            files.extend(tree(&path));
        } else {
            files.insert(path.clone(), file_sha256(&fs::read(path).unwrap()));
        }
    }
    files
}

#[test]
fn disk_only_pages_match_discovery_without_writes() {
    let dir = tempfile::tempdir().unwrap();
    let (root, _) = fixture(dir.path(), 0);
    let before = tree(&root);
    let mut q = Request::open(root.clone());
    let s = load(&q).unwrap();
    assert_eq!(s.revision, Project::open(&root).unwrap().revision);
    assert!(matches!(s.report, ResultReport::Current { .. }));
    assert_eq!(s.page.rows.len(), LIMIT);
    assert!(s.page.next.is_some());
    q.offset = LIMIT;
    assert_eq!(load(&q).unwrap().page.rows.len(), 3);
    q.offset = 0;
    q.view = View::Jobs;
    assert_eq!(
        load(&q).unwrap().page.total,
        Ledger::load(&root).unwrap().jobs.len()
    );
    q.view = View::Evidence;
    q.input = "deposit".into();
    let packet = evidence::explain(&root, &q.input, &Default::default()).unwrap();
    assert_eq!(load(&q).unwrap().page.note, packet.limitations.join(" · "));
    q.view = View::Search;
    assert_eq!(
        load(&q).unwrap().page.total,
        project::search(&root, &q.input).unwrap().len()
    );
    q.view = View::Investigate;
    assert!(load(&q).unwrap_err().contains("recordings"));
    assert_eq!(tree(&root), before);
}

#[test]
fn stale_build_and_damaged_manifest_are_distinct_from_absence() {
    let dir = tempfile::tempdir().unwrap();
    let (root, report) = fixture(dir.path(), 0);
    let mut q = Request::open(root);
    let bytes = fs::read(&report.manifest).unwrap();
    let mut m: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let entry = fs::read_to_string(&report.entry).unwrap();
    for field in ["build", "revision"] {
        m[field] = "0".repeat(64).into();
        let changed = serde_json::to_vec(&m).unwrap();
        fs::write(&report.manifest, &changed).unwrap();
        fs::write(
            &report.entry,
            entry.replace(&file_sha256(&bytes), &file_sha256(&changed)),
        )
        .unwrap();
        assert!(matches!(load(&q).unwrap().report,ResultReport::Invalid(e) if e.contains("Stale")));
        m = serde_json::from_slice(&bytes).unwrap();
    }
    fs::write(&report.manifest, b"{}").unwrap();
    assert!(matches!(load(&q).unwrap().report,ResultReport::Invalid(e) if e.contains("digest")));
    fs::remove_file(&report.entry).unwrap();
    assert_eq!(load(&q).unwrap().report, ResultReport::Missing);
    q.revision = Some("0".repeat(64));
    assert!(load(&q).unwrap_err().contains("revision changed"));
}

#[test]
fn compare_pins_both_revisions() {
    let dir = tempfile::tempdir().unwrap();
    let (base, _) = fixture(&dir.path().join("a"), 0);
    let (root, _) = fixture(&dir.path().join("b"), 16);
    let before = tree(dir.path());
    let mut q = Request::open(root);
    q.view = View::Compare;
    q.input = base.display().to_string();
    let mut cache = None;
    let initial = crate::data::load_cached(&q, &mut cache).unwrap();
    q.revision = Some(initial.revision);
    let page = initial.page;
    q.baseline_revision = page.baseline_revision.clone();
    q.offset = LIMIT;
    assert!(crate::data::load_cached(&q, &mut cache)
        .unwrap()
        .page
        .rows
        .is_empty());
    q.offset = 0;
    assert_eq!(
        crate::data::load_cached(&q, &mut cache).unwrap().page.rows,
        page.rows
    );
    let mut changed = q.clone();
    changed.input = q.root.display().to_string();
    assert!(crate::data::load_cached(&changed, &mut cache).is_err());
    q.baseline_revision = None;
    assert_eq!(
        crate::data::load_cached(&q, &mut cache).unwrap().page.rows,
        page.rows
    );
    assert_eq!(
        page.baseline_revision,
        Some(Project::open(&base).unwrap().revision)
    );
    q.baseline_revision = Some("0".repeat(64));
    assert!(load(&q).unwrap_err().contains("revision changed"));
    assert_eq!(tree(dir.path()), before);
}

#[test]
fn investigation_pages_are_bound_to_the_verified_manifest() {
    use crate::data::{investigation_cursor, Snapshot};
    let dir = tempfile::tempdir().unwrap();
    let (root, report) = fixture(dir.path(), 0);
    let q = Request::open(root);
    let bytes = fs::read(&report.manifest).unwrap();
    let mut m: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let entry = fs::read_to_string(&report.entry).unwrap();
    m["investigation"] = serde_json::json!({"rvas":[1,2,3,4,5,6,7,8,9]});
    m["import"] = serde_json::json!({"sessions":{"verified":2,"unverified":1}});
    m["offline_run"] = serde_json::json!({"schema":"sledgehammer.offline-run/1","build":m["build"],"revision":m["revision"],"stages":{"index":true,"publish":true},"policy":{"exe_only":true},"inputs_sha256":{"engine_pack":"a".repeat(64),"directions":"b".repeat(64)}});
    let updated = serde_json::to_vec(&m).unwrap();
    let pin = file_sha256(&updated);
    fs::write(&report.manifest, updated).unwrap();
    let stale = load(&q).unwrap();
    assert_eq!(stale.overview.locations, 0);
    assert!(investigation_cursor(&stale, 1).is_err());
    fs::write(&report.entry, entry.replace(&file_sha256(&bytes), &pin)).unwrap();
    let s = load(&q).unwrap();
    assert!(s.overview.has_profile && s.overview.scoped);
    assert_eq!(s.overview.sessions, 2);
    assert_eq!(s.overview.locations, 9);
    assert!(s.overview.functions > 0);
    assert_eq!(investigation_cursor(&s, 1).unwrap(), None);
    assert!(crate::data::investigation_cursor_for(&s, 2, 12).is_err());
    assert!(crate::data::investigation_cursor_for(&s, 1, 0).is_err());
    assert_eq!(
        investigation_cursor(&s, 2).unwrap(),
        Some(format!("{pin}:8"))
    );
    for page in [0, 3, usize::MAX] {
        assert!(investigation_cursor(&s, page).is_err());
    }
    assert!(investigation_cursor(&Snapshot::default(), 1).is_err());
}

#[test]
fn activity_tracks_entry_identity_and_rejects_invalid_reports() {
    let tmp = tempfile::tempdir().unwrap();
    let (root, report) = fixture(tmp.path(), 0);
    let q = Request::open(root);
    let original = load(&q).unwrap();
    let scope = original.activity.unwrap();
    assert!(scope.is_current());
    let entry = fs::read_to_string(&report.entry).unwrap();
    fs::write(&report.entry, format!("<!-- changed -->\n{entry}")).unwrap();
    let changed = load(&q).unwrap();
    assert_eq!(original.report, changed.report);
    assert!(!scope.is_current());
    assert!(crate::data::assistant_scope(Some(&scope))
        .unwrap_err()
        .contains("Reload"));
    let next = changed.activity.unwrap();
    assert_ne!(scope, next);
    assert!(next.is_current());
    assert!(crate::data::assistant_scope(Some(&next)).is_ok());
    fs::write(&report.entry, "invalid").unwrap();
    assert!(load(&q).unwrap().activity.is_none());
    fs::remove_file(&report.entry).unwrap();
    assert!(load(&q).unwrap().activity.unwrap().is_current());
}

#[test]
fn checker_rejects_swapped_rendered_profile_before_launch() {
    let tmp = tempfile::tempdir().unwrap();
    let (root, _) = fixture(tmp.path(), 0);
    let mut q = Request::open(root);
    let mut rendered = load(&q).unwrap();
    rendered.profile = Some(crate::profiles::Profile {
        slug: "rendered".into(),
        check: true,
        installed: true,
        ..Default::default()
    });
    q.check_guard = crate::data::CheckGuard::capture(&rendered);
    q.view = View::Check;
    q.input = "unused".into();
    assert!(load(&q).unwrap_err().contains("displayed profile"));
    rendered.profile.as_mut().unwrap().slug = "swapped".into();
    assert_ne!(q.check_guard, crate::data::CheckGuard::capture(&rendered));
    rendered.profile.as_mut().unwrap().slug = "rendered".into();
    if let ResultReport::Current { digest, .. } = &mut rendered.report {
        *digest = "0".repeat(64);
    }
    assert_ne!(q.check_guard, crate::data::CheckGuard::capture(&rendered));
}

#[test]
fn grid_filters_all_sources_and_pins_checkpoint_content() {
    let dir = tempfile::tempdir().unwrap();
    let (root, _) = fixture(dir.path(), 0);
    let mut q = Request::open(root.clone());
    q.limit = 12;
    let page = load(&q).unwrap().page;
    assert_eq!(page.grid.len(), 11);
    assert!(page.next.is_none());
    q.filter = "SAMPLE.EXE".into();
    let page = load(&q).unwrap().page;
    assert_eq!(page.total, 1);
    assert_eq!(page.grid[0].cells.len(), 3);
    assert_eq!(page.grid[0].key.as_deref(), Some("sample.exe"));
    q.limit = 0;
    assert!(load(&q).is_err());
    q.limit = 16;
    q.view = View::Jobs;
    let mut ledger = Ledger::load(&root).unwrap();
    let id = ledger.jobs.keys().next().unwrap().clone();
    q.filter = id.to_uppercase();
    let page = load(&q).unwrap().page;
    assert!(page.grid.iter().any(|g| g.key.as_ref() == Some(&id)));
    q.version = page.version;
    assert!(q.version.is_some());
    ledger.jobs.get_mut(&id).unwrap().version.push('2');
    ledger.save(&root).unwrap();
    q.offset = 16;
    assert!(load(&q).unwrap_err().contains("Saved jobs changed"));
}

#[test]
fn partial_name_pages_keep_module_identity_and_recheck_cached_objects() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("source");
    let out = dir.path().join("project");
    fs::create_dir(&root).unwrap();
    let mut bytes = sledgehammer_scan::testing::call_graph_game().file;
    fs::write(root.join("sample.exe"), &bytes).unwrap();
    bytes.push(1);
    for file in ["copy.dll", "second.dll"] {
        fs::write(root.join(file), &bytes).unwrap();
    }
    project::index(&root, &out, &Default::default()).unwrap();
    let mut q = Request::open(out.clone());
    q.view = View::Search;
    q.input = "NATIVE_1".into();
    let exact = load(&q).unwrap().page;
    assert_eq!(exact.total, 2);
    assert_ne!(exact.grid[0].key, exact.grid[1].key);
    q.input = "ativE_".into();
    assert_eq!(load(&q).unwrap().page.total, 0);
    q.contains = true;
    let mut cache = None;
    let search = |q: &Request, cache: &mut Option<crate::data::Comparison>| {
        crate::data::load_cached(q, cache)
    };
    let first = search(&q, &mut cache).unwrap().page;
    assert_eq!(first.total, 16);
    assert_eq!(first.grid.len(), 8);
    q.offset = 8;
    let second = search(&q, &mut cache).unwrap().page;
    assert_eq!(second.grid.len(), 8);
    assert_ne!(first.grid[0].key, second.grid[0].key);
    assert!(second.next.is_none());
    let object = fs::read_dir(out.join("objects"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    fs::write(object, b"changed").unwrap();
    assert!(search(&q, &mut cache).unwrap_err().contains("digest"));
}

#[test]
fn evidence_browse_conclusions_and_function_cursors_are_distinct() {
    use crate::data::EvidenceMode;
    use serde_json::json;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("source");
    let out = dir.path().join("project");
    fs::create_dir(&root).unwrap();
    let fx = sledgehammer_scan::testing::call_graph_game();
    let sha = file_sha256(&fx.file);
    let metadata = b"choices";
    fs::write(root.join("main.exe"), &fx.file).unwrap();
    fs::write(root.join("choices.csv"), metadata).unwrap();
    let rva = format!("0x{:X}", fx.f[0]);
    let target = format!("{sha}+{rva}");
    let mut records = vec![];
    for n in 0..17 {
        let selector = format!("0x{:X}", n + 1);
        records.extend([
            json!({"id":format!("req{n}"),"source":"d","subject":format!("choice.{n}"),"predicate":"requests","object":"action.advance","scope":"quest"}),
            json!({"id":format!("use{n}"),"source":"d","subject":"action.advance","predicate":"uses_selector","object":selector,"scope":"quest.u16"}),
            json!({"id":format!("route{n}"),"source":"m","subject":selector,"predicate":"routes_to","object":target,"scope":"quest.u16"})
        ]);
    }
    let doc = json!({"schema":"sledgehammer.observations/1","fixture":false,"build":sha,
        "sources":[{"id":"d","kind":"content","locator":"choices.csv","sha256":file_sha256(metadata),"reader":"sample","version":"1","domain":"quest"},
                   {"id":"m","kind":"registration","locator":"main.exe","sha256":sha,"reader":"sample","version":"1","domain":"quest"}],
        "records":records});
    let path = dir.path().join("input.json");
    fs::write(&path, serde_json::to_vec(&doc).unwrap()).unwrap();
    project::index(
        &root,
        &out,
        &project::IndexOptions {
            observations: Some(path),
            ..Default::default()
        },
    )
    .unwrap();
    let before = tree(&out);
    let mut q = Request::open(out.clone());
    q.view = View::Evidence;
    q.evidence_mode = EvidenceMode::Browse;
    q.limit = 16;
    let page = load(&q).unwrap().page;
    assert_eq!((page.total, page.grid.len()), (18, 16));
    assert!(page.grid.iter().all(|r| r.cells[0].starts_with("choice.")));
    assert_eq!(page.rows[0].1, "1 direct record");
    q.input = "CHOICE.".into();
    q.offset = 16;
    assert_eq!(load(&q).unwrap().page.grid.len(), 1);
    q.input = target.clone();
    q.offset = 0;
    let page = load(&q).unwrap().page;
    assert_eq!(page.headline, "1 evidence key");
    assert_eq!(page.grid[0].cells, [format!("Function {rva}"), "17".into()]);
    assert_eq!(page.grid[0].key.as_ref(), Some(&target));
    assert!(page.grid[0]
        .facts
        .contains(&("Location".into(), target.clone())));
    q.evidence_mode = EvidenceMode::Key;
    q.input = "choice.1".into();
    q.offset = 16;
    assert!(load(&q).is_err());
    q.offset = 0;
    let page = load(&q).unwrap().page;
    assert_eq!(page.summary[0].0, "Outcome");
    assert!(page
        .summary
        .iter()
        .any(|(label, val)| label == "Handlers" && val == &target));
    assert!(page.grid[0]
        .facts
        .iter()
        .any(|(k, v)| k == "Reader" && v == "sample"));
    q.cursor = page.next;
    assert!(q.cursor.is_some());
    let next = load(&q).unwrap().page;
    assert_ne!(page.grid[0].key, next.grid[0].key);
    q.evidence_mode = EvidenceMode::Function;
    q.input = rva;
    assert!(load(&q).is_err());
    q.cursor = None;
    q.limit = 12;
    let page = load(&q).unwrap().page;
    assert_eq!(page.grid.len(), 12);
    assert!(page
        .summary
        .contains(&("Incoming routes".into(), "17".into())));
    q.input = target;
    q.cursor = page.next;
    assert_eq!(load(&q).unwrap().page.grid.len(), 5);
    assert_eq!(tree(&out), before);
}

#[test]
fn whole_queue_uses_verified_pages_and_distinguishes_missing_counts() {
    use crate::data::{load_cached, load_cancellable, QueueFilter, QueueSort};
    use serde_json::{json, Value};
    use sledgehammer_discover::recordings;
    let dir = tempfile::tempdir().unwrap();
    let (root, report) = fixture(dir.path(), 0);
    let old = fs::read(&report.manifest).unwrap();
    let mut m: Value = serde_json::from_slice(&old).unwrap();
    let build = m["build"].as_str().unwrap().to_owned();
    let sessions = root.join("recordings");
    fs::create_dir_all(&sessions).unwrap();
    fs::write(sessions.join("sessions.jsonl"), b"").unwrap();
    let summary = json!({"schema":recordings::SCHEMA,"import_sha256":file_sha256(b""),"revision":m["revision"],"exe_sha256":build,"comparison":recordings::Comparison::default(),"sessions":{},"harvests":{},"skipped":{}});
    fs::write(
        sessions.join("summary.json"),
        serde_json::to_vec(&summary).unwrap(),
    )
    .unwrap();
    m["import"] = summary;
    m["mode"] = json!("Disk + recordings");
    let positions = (1..=18).rev().collect::<Vec<_>>();
    m["investigation"] = json!({"rvas":positions});
    let mut pages = vec![];
    for (page, chunk) in positions.chunks(6).enumerate() {
        let rows=chunk.iter().map(|&r|{
            json!({"kind":"investigation","module":build,"detail":{"id":format!("{build}+0x{r:X}"),
                "sampling":{"leaf_hits":if r==1 || r==12{100}else{r},"windows":if r==4{5}else{1},"sampled_sessions":if r==7{2}else{1},"stack_hits":0},
                "typed_total":if r==9{Some(0)}else{None}}})
        }).collect::<Vec<_>>();
        let file = format!("{}.js", 700 + page);
        let body = format!("window.receive({});", json!(rows));
        fs::write(report.manifest.parent().unwrap().join(&file), &body).unwrap();
        pages.push(json!({"kind":"investigation","file":file,"count":6,"sha256":file_sha256(body.as_bytes())}));
    }
    m["pages"] = json!(pages);
    let new = serde_json::to_vec(&m).unwrap();
    fs::write(&report.manifest, &new).unwrap();
    let entry = fs::read_to_string(&report.entry)
        .unwrap()
        .replace(&file_sha256(&old), &file_sha256(&new));
    fs::write(&report.entry, &entry).unwrap();
    let before = tree(&root);
    let mut q = Request::open(root.clone());
    q.view = View::Investigate;
    q.revision = Some(m["revision"].as_str().unwrap().into());
    q.queue_sort = QueueSort::Leaf;
    let mut cache = None;
    let calls = std::cell::Cell::new(0);
    let cancel = || {
        calls.set(calls.get() + 1);
        calls.get() >= 3
    };
    assert!(load_cancellable(&q, &mut cache, &cancel)
        .unwrap_err()
        .contains("Cancelled"));
    let page = load_cached(&q, &mut cache).unwrap().page;
    assert_eq!(page.total, 18);
    assert_eq!(page.grid[0].cells[0], "0xC");
    assert_eq!(page.grid[1].cells[0], "0x1");
    assert!(page.next.is_some());
    q.offset = 16;
    assert_eq!(load_cached(&q, &mut cache).unwrap().page.grid.len(), 2);
    q.offset = 24;
    assert!(load_cached(&q, &mut cache).is_err());
    q.offset = 0;
    q.queue_sort = QueueSort::Address;
    assert_eq!(
        load_cached(&q, &mut cache).unwrap().page.grid[0].cells[0],
        "0x1"
    );
    q.queue_sort = QueueSort::Typed;
    assert_eq!(
        load_cached(&q, &mut cache).unwrap().page.grid[0].cells[0],
        "0x9"
    );
    for (filter, expected) in [
        (QueueFilter::MultipleSessions, "0x7"),
        (QueueFilter::RepeatedWindows, "0x4"),
        (QueueFilter::WithoutObservations, "0x9"),
    ] {
        q.queue_filter = filter;
        let page = load_cached(&q, &mut cache).unwrap().page;
        assert_eq!(page.total, 1);
        assert_eq!(page.grid[0].cells[0], expected);
    }
    q.queue_filter = QueueFilter::WithObservations;
    assert_eq!(load_cached(&q, &mut cache).unwrap().page.total, 0);
    q.input = "0x5".into();
    assert_eq!(
        load_cached(&q, &mut cache).unwrap().page.grid[0].cells[0],
        "0x5"
    );
    q.input.clear();
    q.queue_filter = QueueFilter::All;
    assert_eq!(tree(&root), before);
    let file = report.manifest.parent().unwrap().join("701.js");
    fs::write(&file, b"changed").unwrap();
    assert!(load_cached(&q, &mut cache).unwrap_err().contains("digest"));
    assert!(load(&q).unwrap_err().contains("digest"));
    fs::write(sessions.join("sessions.jsonl"), b"changed").unwrap();
    assert!(load_cached(&q, &mut cache)
        .unwrap_err()
        .contains("recordings"));
}
