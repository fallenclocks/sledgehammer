//! Harvest in Autopilot runs (AP-15): `harvest_registries` and the recipe's `harvest` step
//! through the goals server, against the simulated game of `common/sim_game.rs` and its
//! fake launcher. The fake launcher copies the `harvest-*.json` files a test puts in its
//! control folder into the session's output folder and exits with the code the test sets,
//! as a self-test that took a harvest does. No game runs and no model is called.
//!
//! The line these tests hold: a build with any opaque code section is never harvested, and
//! nothing is launched.

use crate::common;
use std::fs;
use std::path::PathBuf;

use serde_json::{json, Value};
use sledgehammer_autopilot::fence::per_build_schema;
use sledgehammer_autopilot::harvest::{
    earlier, file_path, with_output, HarvestFile, HARVEST_LINE, HARVEST_SCHEMA,
};
use sledgehammer_autopilot::journal::{Entry, Status, TOOL_CALL_STEP};
use sledgehammer_autopilot::live_session;
use sledgehammer_autopilot::recon::read_recon;
use sledgehammer_autopilot::rundir::RunDir;
use sledgehammer_discover::catalog::{CatalogString, StringUse};
use sledgehammer_discover::live::{harvest_image, Harvest};
use sledgehammer_scan::testing::section_rva;
use sledgehammer_scan::{PeImage, Rva};

use common::sim_game::{SimExe, SimOptions, SimWorld};

/// A name the file's own catalog does not hold.
const NAME_A: &str = "RegisteredWidgetClass";
const NAME_B: &str = "RegisteredGadgetClass";

fn readable() -> SimOptions {
    SimOptions {
        readable_code: true,
        plain_names: true,
        ..SimOptions::default()
    }
}

/// The fake launcher's control folder.
fn control(w: &SimWorld) -> PathBuf {
    let dir = w.root.join("game").join("fake-launcher");
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// A harvest of `exe` that holds one string more than the file does, used by the function
/// the money is written from.
fn harvest_with(exe: &SimExe, name: &str, taken: &str) -> Harvest {
    let image = PeImage::from_file_bytes(&exe.bytes).unwrap();
    let mut h = harvest_image(&image, &exe.sha256, taken);
    h.catalog.strings.push(CatalogString {
        rva: Rva(section_rva(1) + 0x900),
        text: name.to_owned(),
        wide: false,
        uses: vec![StringUse {
            insn: Rva(exe.money_writer),
            function: Some(Rva(exe.money_writer)),
        }],
    });
    h
}

/// The launcher leaves `h` in the session's output folder and exits 0 after 300 ms.
fn leave(w: &SimWorld, file: &str, h: &Harvest) {
    let dir = control(w);
    fs::write(dir.join(file), serde_json::to_vec(h).unwrap()).unwrap();
    fs::write(dir.join("exit_ms"), b"300").unwrap();
    fs::write(dir.join("exit_code"), b"0").unwrap();
}

fn lines<'a>(journal: &'a [Entry], step: &str) -> Vec<&'a Entry> {
    journal.iter().filter(|e| e.step == step).collect()
}

fn harvest_lines(journal: &[Entry]) -> Vec<&Entry> {
    journal
        .iter()
        .filter(|e| e.stage == "live" && e.step == HARVEST_LINE)
        .collect()
}

fn merged_file(w: &SimWorld) -> PathBuf {
    let dir = w.run_dir().join("harvests");
    let files: Vec<PathBuf> = fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(files.len(), 1, "{files:?}");
    files[0].clone()
}

/// How many strings the money writer's `function_inspect` shows (redacted runs show a
/// count; plain runs the list).
fn strings_of_money_writer(w: &mut SimWorld) -> Vec<String> {
    let rva = format!("{:#x}", w.exe.money_writer);
    let r = w.ok("function_inspect", &json!({ "rva": rva }));
    r["strings"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

fn names_found(w: &mut SimWorld, query: &str) -> usize {
    let r = w.ok("anchor_search", &json!({ "query": query }));
    r["results"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|x| x["kind"] == "string" && x["text"] == query)
        .count()
}

#[test]
fn a_harvest_is_merged_loaded_and_kept_private() {
    let mut w = SimWorld::new("hv-ok", readable());
    // The build reads on disk: nothing is opaque, and the catalog's thinness is a number.
    let recon = read_recon(&RunDir::open(w.run_dir()).unwrap().recon_path()).unwrap();
    assert!(recon.opaque_ranges.is_empty(), "{:?}", recon.opaque_ranges);
    let thin = recon.thin_catalog.unwrap();
    assert!(
        thin.functions >= 4 && thin.share >= 0.0 && thin.share <= 1.0,
        "{thin:?}"
    );
    assert!(thin.definition.contains("unwind"));
    let status = w.ok("autopilot_status", &json!({}));
    assert_eq!(
        status["thin_catalog"]["functions"], thin.functions,
        "{status}"
    );

    // The tool is offered, and the file's catalog does not hold the name.
    let names: Vec<String> = w
        .tools()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_owned())
        .collect();
    assert!(names.iter().any(|n| n == "harvest_registries"), "{names:?}");
    assert_eq!(names_found(&mut w, NAME_A), 0);

    leave(
        &w,
        "harvest-a.json",
        &harvest_with(&w.exe, NAME_A, "in-process, 30 s"),
    );
    let r = w.ok(
        "harvest_registries",
        &json!({ "reason": "the names are built at start-up" }),
    );
    assert_eq!(r["harvest_files_merged"], 1, "{r}");
    assert_eq!(r["harvest_files_skipped"], 0, "{r}");
    assert_eq!(r["earlier_harvests_merged"], 0, "{r}");
    assert_eq!(
        r["after"]["strings"].as_u64().unwrap(),
        r["before"]["strings"].as_u64().unwrap() + 1,
        "{r}"
    );
    assert!(
        r["thin_catalog_after"]["share"].as_f64().unwrap()
            >= r["thin_catalog_before"]["share"].as_f64().unwrap()
    );
    // Counts only: the name is nowhere in the answer.
    assert!(!r.to_string().contains(NAME_A), "{r}");

    // The session: kind harvest, launched with --kind harvest, finished by itself.
    let dir = RunDir::open(w.run_dir()).unwrap();
    let records = live_session::read_records(&dir).unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].kind.as_str(), "harvest");
    assert_eq!(records[0].end_reason.as_deref(), Some("harvest_finished"));
    assert!(!records[0].crashed);
    let args = fs::read_to_string(control(&w).join("launch-1.args")).unwrap();
    assert!(args.lines().any(|l| l == "harvest"), "{args}");
    assert_eq!(w.yeses.load(std::sync::atomic::Ordering::SeqCst), 1);

    // The offline tools see the name now.
    assert_eq!(names_found(&mut w, NAME_A), 1);
    assert!(strings_of_money_writer(&mut w).contains(&NAME_A.to_owned()));

    // The merged file is private: in the run folder, a per-build kind the content guard knows.
    let file = merged_file(&w);
    assert_eq!(
        r["file"],
        format!("harvests/{}", file.file_name().unwrap().to_str().unwrap())
    );
    assert!(file.starts_with(w.run_dir()));
    let bytes = fs::read(&file).unwrap();
    assert_eq!(per_build_schema(&bytes), Some("autopilot-harvest"));
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["schema"], HARVEST_SCHEMA);
    assert_eq!(v["exe_sha256"], w.exe.sha256);
    assert_eq!(v["sources"].as_array().unwrap().len(), 1);

    // The journal: a started line and a done line with the counts, and the generic call.
    let journal = w.journal();
    let h = harvest_lines(&journal);
    assert_eq!(h.len(), 2, "{h:?}");
    assert_eq!(h[0].status, Status::Started);
    assert_eq!(h[1].status, Status::Done);
    let note = h[1].note.as_deref().unwrap();
    assert!(note.contains("strings") && note.contains("->"), "{note}");
    assert!(!note.contains(NAME_A), "{note}");
    assert!(lines(&journal, TOOL_CALL_STEP)
        .iter()
        .any(|e| e.tool.as_deref() == Some("harvest_registries") && e.status == Status::Done));
}

#[test]
fn a_second_harvest_merges_with_the_first() {
    let mut w = SimWorld::new("hv-two", readable());
    let dir = control(&w);
    leave(&w, "harvest-a.json", &harvest_with(&w.exe, NAME_A, "first"));
    w.ok("harvest_registries", &json!({ "reason": "first pass" }));
    assert_eq!(names_found(&mut w, NAME_B), 0);

    // The next harvest holds another name (code decoded later shows up in later passes).
    fs::remove_file(dir.join("harvest-a.json")).unwrap();
    leave(
        &w,
        "harvest-b.json",
        &harvest_with(&w.exe, NAME_B, "second"),
    );
    let r = w.ok("harvest_registries", &json!({ "reason": "second pass" }));
    assert_eq!(r["earlier_harvests_merged"], 1, "{r}");
    assert_eq!(r["harvest_files_merged"], 1, "{r}");
    // Both names are found: the second harvest did not drop the first one's.
    assert_eq!(names_found(&mut w, NAME_A), 1);
    assert_eq!(names_found(&mut w, NAME_B), 1);
    let v: Value = serde_json::from_slice(&fs::read(merged_file(&w)).unwrap()).unwrap();
    assert_eq!(
        v["sources"],
        json!([
            "run r1, session 1: 1 harvest file(s)",
            "run r1, session 2: 1 harvest file(s)"
        ])
    );
    let records = live_session::read_records(&RunDir::open(w.run_dir()).unwrap()).unwrap();
    assert_eq!(records.len(), 2);
}

#[test]
fn a_build_with_opaque_code_is_never_harvested() {
    // The default simulated EXE has a packed section: recon marks it opaque.
    let mut w = SimWorld::new("hv-packed", SimOptions::default());
    let recon = read_recon(&RunDir::open(w.run_dir()).unwrap().recon_path()).unwrap();
    assert!(!recon.opaque_ranges.is_empty());
    // A harvest file is ready to be copied: it must never be.
    leave(&w, "harvest-a.json", &harvest_with(&w.exe, NAME_A, "taken"));

    let why = w.refused("harvest_registries", &json!({ "reason": "names are thin" }));
    assert!(why.contains("protected_code"), "{why}");
    assert!(why.contains("protected-code rule"), "{why}");
    assert!(why.contains("never takes a live harvest"), "{why}");
    assert!(why.contains(".code2"), "{why}");

    // Nothing was launched, started or merged.
    let dir = control(&w);
    assert!(!dir.join("launch-1.pid").exists());
    assert!(!w.run_dir().join("harvests").exists());
    assert!(!w.run_dir().join("live").join("session-1.json").exists());
    assert_eq!(w.game.generation(), 0);
    let journal = w.journal();
    assert!(lines(&journal, TOOL_CALL_STEP).iter().any(|e| {
        e.tool.as_deref() == Some("harvest_registries") && e.status == Status::Refused
    }));
    assert!(!journal.iter().any(|e| e.step == "launch"));

    // The same through a recipe's harvest step: refused at the step, nothing launched.
    let starter = w.ok("recipe_starter", &json!({ "kind": "harvest" }));
    let r = w.call("run_recipe", &json!({ "recipe": starter["recipe"] }));
    assert_eq!(r["isError"], true, "{r}");
    let text = r["content"][0]["text"].as_str().unwrap();
    assert!(
        text.contains("refused") && text.contains("protected_code"),
        "{text}"
    );
    assert!(!dir.join("launch-1.pid").exists());

    // The report says so, in a line.
    let report =
        sledgehammer_autopilot::report::build(&RunDir::open(w.run_dir()).unwrap(), &[]).unwrap();
    let live = report.live.unwrap();
    assert!(
        live.harvests.iter().all(|h| h.outcome == "refused"),
        "{live:?}"
    );
    assert!(!live.harvests.is_empty());
}

#[test]
fn a_run_that_may_not_go_live_may_not_harvest() {
    let mut w = SimWorld::new(
        "hv-nolive",
        SimOptions {
            readable_code: true,
            anti_cheat: true,
            ..SimOptions::default()
        },
    );
    let names: Vec<String> = w
        .tools()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_owned())
        .collect();
    assert!(
        !names.iter().any(|n| n == "harvest_registries"),
        "{names:?}"
    );
    leave(&w, "harvest-a.json", &harvest_with(&w.exe, NAME_A, "taken"));
    let why = w.refused("harvest_registries", &json!({ "reason": "names are thin" }));
    assert!(why.contains("live tools are closed"), "{why}");
    assert!(!control(&w).join("launch-1.pid").exists());
    assert!(!w.run_dir().join("harvests").exists());
}

#[test]
fn a_harvest_of_another_build_is_refused_and_merges_nothing() {
    let mut w = SimWorld::new("hv-other", readable());
    let image = PeImage::from_file_bytes(&w.exe.bytes).unwrap();
    let other = harvest_image(&image, &"ab".repeat(32), "another build");
    leave(&w, "harvest-x.json", &other);
    let why = w.refused("harvest_registries", &json!({ "reason": "names are thin" }));
    assert!(why.contains("another build"), "{why}");
    assert!(!w.run_dir().join("harvests").exists());
    assert_eq!(names_found(&mut w, NAME_A), 0);
    let journal = w.journal();
    let h = harvest_lines(&journal);
    assert_eq!(h.last().unwrap().status, Status::Refused, "{h:?}");
    // The session itself ended normally: the harvest ran, its file was the wrong one.
    let records = live_session::read_records(&RunDir::open(w.run_dir()).unwrap()).unwrap();
    assert_eq!(records[0].end_reason.as_deref(), Some("harvest_finished"));
}

#[test]
fn a_launcher_that_crashes_is_a_failure_and_merges_nothing() {
    let mut w = SimWorld::new("hv-crash", readable());
    leave(&w, "harvest-a.json", &harvest_with(&w.exe, NAME_A, "taken"));
    fs::write(control(&w).join("exit_code"), b"3").unwrap();
    let why = w.refused("harvest_registries", &json!({ "reason": "names are thin" }));
    assert!(why.contains("exited before the harvest finished"), "{why}");
    assert!(
        why.contains("exit code 3") && why.contains("nothing was merged"),
        "{why}"
    );
    assert!(!w.run_dir().join("harvests").exists());
    assert_eq!(names_found(&mut w, NAME_A), 0);
    let records = live_session::read_records(&RunDir::open(w.run_dir()).unwrap()).unwrap();
    assert_eq!(records[0].end_reason.as_deref(), Some("crash"));
    assert!(records[0].crashed);
    let journal = w.journal();
    assert_eq!(
        harvest_lines(&journal).last().unwrap().status,
        Status::Failed
    );
    assert!(journal.iter().any(|e| e.step == "game_crash"));
}

#[test]
fn a_harvest_that_never_finishes_is_ended_at_the_time_limit() {
    let mut w = SimWorld::new(
        "hv-slow",
        SimOptions {
            readable_code: true,
            session_minutes: Some(1),
            ..SimOptions::default()
        },
    );
    // The launcher leaves its file but never exits by itself.
    fs::write(
        control(&w).join("harvest-a.json"),
        serde_json::to_vec(&harvest_with(&w.exe, NAME_A, "taken")).unwrap(),
    )
    .unwrap();
    let why = w.refused("harvest_registries", &json!({ "reason": "names are thin" }));
    assert!(why.contains("session_minutes (1)"), "{why}");
    assert!(why.contains("nothing was merged"), "{why}");
    assert!(!w.run_dir().join("harvests").exists());
    let records = live_session::read_records(&RunDir::open(w.run_dir()).unwrap()).unwrap();
    assert_eq!(records[0].end_reason.as_deref(), Some("time_limit"));
}

#[test]
fn a_live_session_that_is_up_is_not_replaced() {
    let mut w = SimWorld::start("hv-up", readable());
    let why = w.refused("harvest_registries", &json!({ "reason": "names are thin" }));
    assert!(
        why.contains("up already") && why.contains("live_session_end"),
        "{why}"
    );
    assert!(!w.run_dir().join("harvests").exists());
    // The session that was up is still up.
    let s = w.ok("live_session_status", &json!({}));
    assert_eq!(s["up"], true, "{s}");
}

#[test]
fn the_recipe_step_and_its_starter_run_the_harvest() {
    let mut w = SimWorld::new("hv-recipe", readable());
    let s = w.ok("recipe_starter", &json!({ "kind": "harvest" }));
    assert_eq!(s["recipe"]["goal"], "harvest", "{s}");
    assert_eq!(s["recipe"]["steps"], json!([{ "do": "harvest" }]), "{s}");
    assert!(s["when"].as_str().unwrap().contains("thin_catalog"), "{s}");
    assert!(s["thin_catalog"]["share"].is_number(), "{s}");
    // The starter takes no goal, and a goal's starter is the value hunt as before.
    let why = w.refused(
        "recipe_starter",
        &json!({ "kind": "harvest", "goal": "player.money" }),
    );
    assert!(why.contains("takes no goal"), "{why}");
    let hunt = w.ok("recipe_starter", &json!({ "goal": "player.money" }));
    assert!(hunt["recipe"]["steps"].as_array().unwrap().len() > 1);

    // A harvest step beside another step is no recipe, and it does not get the harvest's way
    // past the live gate: it needs a session like any other recipe.
    let mut mixed = s["recipe"].clone();
    mixed["steps"] = json!([{ "do": "harvest" }, { "do": "goto", "state": "hud" }]);
    let why = w.refused("run_recipe", &json!({ "recipe": mixed }));
    assert!(why.contains("needs a live session"), "{why}");
    assert!(!control(&w).join("launch-1.pid").exists());

    // It runs with no live session up, and the harvest is merged and loaded.
    leave(&w, "harvest-a.json", &harvest_with(&w.exe, NAME_A, "taken"));
    let r = w.ok("run_recipe", &json!({ "recipe": s["recipe"] }));
    assert_eq!(r["outcome"], "done", "{r}");
    assert_eq!(r["steps"][0]["do"], "harvest", "{r}");
    assert_eq!(r["steps"][0]["found"]["harvest_files_merged"], 1, "{r}");
    assert!(
        r["result_file"]
            .as_str()
            .unwrap()
            .starts_with("recipes/harvest-"),
        "{r}"
    );
    assert!(
        r["next"].as_str().unwrap().contains("merged harvest"),
        "{r}"
    );
    assert_eq!(names_found(&mut w, NAME_A), 1);
    let journal = w.journal();
    assert!(lines(&journal, "recipe_step")
        .iter()
        .any(|e| e.tool.as_deref() == Some("harvest_registries") && e.status == Status::Done));

    // The report keeps a line per harvest.
    let report =
        sledgehammer_autopilot::report::build(&RunDir::open(w.run_dir()).unwrap(), &[]).unwrap();
    let live = report.live.unwrap();
    assert!(
        live.harvests
            .iter()
            .any(|h| h.outcome == "done" && h.note.contains("strings")),
        "{live:?}"
    );
    assert!(report
        .what_happened
        .iter()
        .any(|l| l.contains("Live harvest done")));
}

#[test]
fn only_the_reason_is_an_argument() {
    let mut w = SimWorld::new("hv-args", readable());
    let why = w.refused(
        "harvest_registries",
        &json!({ "reason": "x", "path": "C:\\game" }),
    );
    assert!(why.contains("path") || why.contains("fence"), "{why}");
    let why = w.refused("harvest_registries", &json!({}));
    assert!(why.contains("reason"), "{why}");
    assert!(!control(&w).join("launch-1.pid").exists());
}

fn static_file(w: &SimWorld) -> HarvestFile {
    HarvestFile {
        schema: HARVEST_SCHEMA.into(),
        exe_sha256: w.exe.sha256.clone(),
        sources: vec!["session 1: 1 harvest file(s)".into()],
        harvest: harvest_with(&w.exe, NAME_A, "static"),
    }
}

#[test]
fn cumulative_sources_are_unique_across_real_run_roots_and_resume() {
    let w = SimWorld::new("hv-roots", readable());
    let first = RunDir::open(w.run_dir()).unwrap();
    let mut file = static_file(&w);
    let sha = &w.exe.sha256;
    file.write(first.path()).unwrap();
    let unrelated = first.path().parent().unwrap().join("unrelated");
    fs::create_dir_all(unrelated.join("harvests")).unwrap();
    fs::copy(file_path(first.path(), sha), file_path(&unrelated, sha)).unwrap();
    assert!(file.write(&unrelated).is_err());
    let mut state = first.read_state().unwrap();
    for i in 2..=5 {
        let run = RunDir::create(&w.project(), Some(&format!("r{i}"))).unwrap();
        fs::copy(first.mission_path(), run.mission_path()).unwrap();
        fs::copy(first.recon_path(), run.recon_path()).unwrap();
        state.run_id = run.id().into();
        run.write_state(&state).unwrap();
        let prior = earlier(run.path(), sha);
        assert_eq!(prior.files.len(), i - 1);
        file.sources = prior.sources_with(run.id(), 1, 1);
        assert_eq!(file.sources.len(), i);
        assert_eq!(
            file.sources[i - 1],
            format!("run r{i}, session 1: 1 harvest file(s)")
        );
        file.write(run.path()).unwrap();
        let resumed = earlier(run.path(), sha);
        assert_eq!(resumed.sources_with(run.id(), 1, 1), file.sources);
    }
    assert_eq!(file.sources[0], "session 1: 1 harvest file(s)");
    file.exe_sha256 = "../outside".into();
    assert!(file.write(first.path()).is_err());
}

#[test]
fn stale_output_is_never_reused() {
    let mut w = SimWorld::new("hv-stale", readable());
    let out = w.run_dir().join("live").join("out-1");
    fs::create_dir_all(&out).unwrap();
    fs::write(
        out.join("harvest-old.json"),
        serde_json::to_vec(&static_file(&w).harvest).unwrap(),
    )
    .unwrap();
    let error = w.refused("harvest_registries", &json!({"reason": "stale output"}));
    assert!(error.contains("fresh harvest output"), "{error}");
    assert!(
        live_session::read_records(&RunDir::open(w.run_dir()).unwrap())
            .unwrap()
            .is_empty()
    );
    assert!(!w.run_dir().join("harvests").exists());
}

#[test]
fn output_is_bound_to_the_launch_and_nested_selftest_is_allowed() {
    let mut w = SimWorld::new("hv-nested", readable());
    leave(&w, "harvest-a.json", &static_file(&w).harvest);
    w.ok("harvest_registries", &json!({"reason":"synthetic launch"}));
    let run = RunDir::open(w.run_dir()).unwrap();
    let mut record = live_session::read_records(&run).unwrap().remove(0);
    let up = json!({"session":1, "launcher":"selftest", "selftest_out":"live/selftest-1"});
    record.launcher.kind = sledgehammer_autopilot::launch::LauncherKind::Selftest;
    let out = run.path().join("live").join("selftest-1");
    fs::create_dir_all(out.join("record")).unwrap();
    fs::write(
        out.join("record").join("harvest-a.json"),
        serde_json::to_vec(&static_file(&w).harvest).unwrap(),
    )
    .unwrap();
    for wrong in ["live/out-1", "live/selftest-2", "live/../harvests"] {
        record.selftest_out = Some(wrong.into());
        assert!(with_output(run.path(), &up, &record, |_| panic!("unexpected scan")).is_err());
    }
    record.selftest_out = Some("live/selftest-1".into());
    let count = with_output(run.path(), &up, &record, |dir| {
        #[cfg(windows)]
        assert!(fs::rename(dir.join("record"), dir.join("redirected")).is_err());
        sledgehammer_mcp::scan_recordings(dir, &w.exe.sha256).harvest_files
    })
    .unwrap();
    assert_eq!(count, 1);
    if link_directory(&w.project(), &out.join("record").join("redirect")) {
        assert!(with_output(run.path(), &up, &record, |_| panic!("redirect scanned")).is_err());
    }
}

fn link_directory(target: &std::path::Path, link: &std::path::Path) -> bool {
    #[cfg(windows)]
    if let Err(error) = std::os::windows::fs::symlink_dir(target, link) {
        if error.raw_os_error() == Some(1314) {
            return false;
        }
        panic!("{error}");
    }
    #[cfg(unix)]
    std::os::unix::fs::symlink(target, link).unwrap();
    true
}

#[test]
fn redirected_private_folder_is_neither_written_nor_merged() {
    let w = SimWorld::new("hv-link", readable());
    let file = static_file(&w);
    let outside = w.root.join("outside");
    fs::create_dir(&outside).unwrap();
    let dir = w.run_dir().join("harvests");
    if !link_directory(&outside, &dir) {
        return;
    }
    assert!(file.write(w.run_dir()).is_err());
    assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
    fs::write(
        file_path(w.run_dir(), &w.exe.sha256),
        serde_json::to_vec(&file).unwrap(),
    )
    .unwrap();
    assert!(earlier(w.run_dir(), &w.exe.sha256).files.is_empty());
}

#[test]
fn private_destination_must_be_a_regular_file_in_a_real_directory() {
    let w = SimWorld::new("hv-invalid", readable());
    let file = static_file(&w);
    let dir = w.run_dir().join("harvests");
    fs::write(&dir, b"keep").unwrap();
    assert!(file.write(w.run_dir()).is_err());
    assert_eq!(fs::read(&dir).unwrap(), b"keep");
    fs::remove_file(&dir).unwrap();
    let dest = file_path(w.run_dir(), &w.exe.sha256);
    fs::create_dir_all(&dest).unwrap();
    assert!(file.write(w.run_dir()).is_err());
    assert_eq!(earlier(w.run_dir(), &w.exe.sha256).unusable.len(), 1);
    fs::remove_dir(&dest).unwrap();
    let target = w.root.join("private.json");
    let bytes = serde_json::to_vec(&file).unwrap();
    fs::write(&target, &bytes).unwrap();
    #[cfg(windows)]
    if let Err(error) = std::os::windows::fs::symlink_file(&target, &dest) {
        if error.raw_os_error() == Some(1314) {
            return;
        }
        panic!("{error}");
    }
    #[cfg(unix)]
    std::os::unix::fs::symlink(&target, &dest).unwrap();
    assert!(file.write(w.run_dir()).is_err());
    assert!(earlier(w.run_dir(), &w.exe.sha256).files.is_empty());
    assert_eq!(fs::read(target).unwrap(), bytes);
}
