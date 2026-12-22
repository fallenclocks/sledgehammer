//! Approvals that carry over by themselves after a game update, in folder mode and in a
//! mission that names the previous project.

use std::fs;
use std::path::Path;

use crate::common::{self, World};
use serde_json::Value;
use sledgehammer_autopilot::game::{prepare, ReadyGame};
use sledgehammer_autopilot::harness::{Run, RunEnd, RunOptions};
use sledgehammer_autopilot::journal::Status;
use sledgehammer_autopilot::playbook::{CARRY_STEP, FIRST_PASS_FILE};
use sledgehammer_autopilot::report;
use sledgehammer_discover::attest::Attestation;
use sledgehammer_discover::goal_carry::{Report, REPORT_FILE};
use sledgehammer_discover::goals::{
    load_from_project, save_to_project, EvidenceItem, EvidenceKind, EvidenceStance, Goal,
    GoalCandidate, GoalStatus,
};
use sledgehammer_discover::naming::file_sha256;
use sledgehammer_scan::{BytePattern, PeImage, Signature, TargetKind};

const SCRIPT: &str = "jackpot.script_registry";
const ASSET: &str = "core.asset_loader";

/// The generated game after update `n`: one function has another constant.
fn update(n: u8) -> Vec<u8> {
    let mut bytes = common::rich_exe().bytes;
    let console = [0xB8, 0x77, 0x66, 0x55, 0x44];
    let at = bytes.windows(5).position(|w| w == console).unwrap();
    bytes[at + 4] = 0x44 + n;
    bytes
}

/// Approves a goal of the project as its owner would, with a byte pattern and a string.
fn approve(project: &Path, exe: &[u8], id: &str, rva: u32, pattern: &str, string: (&str, i32)) {
    let mut cat = load_from_project(project).unwrap().unwrap();
    let candidate = GoalCandidate {
        kind: TargetKind::Function,
        rva: Some(rva),
        fn_rva: None,
        signatures: vec![
            Signature::Pattern {
                pattern: BytePattern::parse(pattern).unwrap(),
                offset: 0,
                rip: None,
            },
            Signature::StringRef {
                string: string.0.into(),
                offset: string.1,
                rip: None,
            },
        ],
        contract: None,
        field_spec: None,
        icf_shared: false,
        hook_mechanism: None,
        verified_build: None,
        verification_errors: vec![],
        counterevidence: Some("A second match would rule it out.".into()),
    };
    let evidence = EvidenceItem {
        id: "review".into(),
        kind: EvidenceKind::StaticAnchor,
        stance: EvidenceStance::Supporting,
        summary: "Synthetic".into(),
        source_ref: "fixture".into(),
        build: cat.build.clone(),
        project_revision: None,
        target_value: Some(rva),
        stale: false,
        attested_by: Some(Attestation::person("fixture").unwrap()),
    };
    cat.propose_lead(id, candidate, vec![evidence]).unwrap();
    let image = PeImage::from_file_bytes(exe).unwrap();
    cat.approve_goal(id, "Seen on the fixture", false, &image, &file_sha256(exe))
        .unwrap();
    save_to_project(project, &cat).unwrap();
}

fn approve_both(project: &Path, exe: &[u8]) {
    let rich = common::rich_exe();
    let script = "48 83 EC 28 B8 40 30 20 10";
    let names = ("BindScriptFunc_Unique", -10);
    approve(project, exe, SCRIPT, rich.fn_script, script, names);
    let names = ("LoadGameArchive_Unique", -4);
    approve(
        project,
        exe,
        ASSET,
        rich.fn_asset,
        "48 83 EC 40 48 8D 15",
        names,
    );
}

fn goal(project: &Path, id: &str) -> Goal {
    let cat = load_from_project(project).unwrap().unwrap();
    cat.get(id).unwrap().clone()
}

fn carry_report(project: &Path) -> Report {
    serde_json::from_slice(&fs::read(project.join(REPORT_FILE)).unwrap()).unwrap()
}

#[test]
fn a_game_folder_keeps_its_approvals_through_updates() {
    let tmp = tempfile::tempdir().unwrap();
    let (root, base) = (tmp.path().join("game"), tmp.path().join("projects"));
    fs::create_dir(&root).unwrap();
    let start = |bytes: &[u8]| -> ReadyGame {
        fs::write(root.join("Game.exe"), bytes).unwrap();
        prepare(&root, None, Some(&base)).unwrap().ready.unwrap()
    };
    let one = start(&update(0));
    let first = one.mission.game.project.clone();
    approve_both(&first, &update(0));
    let before = fs::read(first.join("goals.json")).unwrap();

    let two = start(&update(1));
    let second = two.mission.game.project.clone();
    assert_ne!(first, second);
    for id in [SCRIPT, ASSET] {
        let g = goal(&second, id);
        assert_eq!(g.status, GoalStatus::Approved, "{id}");
        let approval = g.approval.unwrap();
        assert_eq!(approval.build, file_sha256(&update(1)));
        let carried = approval.carried.unwrap();
        assert_eq!(carried.approved_build, file_sha256(&update(0)));
    }
    assert_eq!(carry_report(&second).carried.len(), 2);
    assert_eq!(fs::read(first.join("goals.json")).unwrap(), before);
    let inventory = two.inventory().unwrap();
    assert_eq!(inventory.summary()["carried"], 2);
    // They are capabilities now, no longer guesses from the old build.
    assert_eq!(inventory.summary()["patch_hypotheses"], 0);

    // The owner holds one. The next update carries the other, and does not go back to the
    // first project for the one that is held.
    let mut cat = load_from_project(&second).unwrap().unwrap();
    cat.hold_goal(SCRIPT, "Crashes").unwrap();
    save_to_project(&second, &cat).unwrap();
    let three = start(&update(2)).mission.game.project;
    assert_eq!(goal(&three, SCRIPT).status, GoalStatus::Pending);
    let approval = goal(&three, ASSET).approval.unwrap().carried.unwrap();
    assert_eq!(approval.from_build, file_sha256(&update(1)));
    assert_eq!(approval.approved_build, file_sha256(&update(0)));
}

fn finish(w: &World, id: &str) -> Run {
    let mut o = RunOptions::new(w.root.clone());
    o.min_free_bytes = 0;
    o.run_id = Some(id.to_owned());
    let run = Run::create(&w.mission(), &o).unwrap();
    assert_eq!(run.drive().unwrap(), RunEnd::Finished);
    run
}

fn carry_steps(run: &Run) -> Vec<Status> {
    let summary = run.summary().unwrap();
    let work = summary.work();
    work.iter()
        .filter(|w| w.key.step == CARRY_STEP)
        .map(|w| w.status)
        .collect()
}

#[test]
fn a_mission_carries_from_the_project_it_names_unless_the_policy_says_no() {
    let mut w = World::new("Game.exe");
    fs::write(&w.exe, update(0)).unwrap();
    assert!(carry_steps(&finish(&w, "old")).is_empty());
    approve_both(&w.project, &update(0));
    fs::write(&w.exe, update(1)).unwrap();
    let old = w.project.clone();

    let from = format!("carry_from = {old:?}");
    w.project = w.root.join("off");
    w.write_mission(&format!("{from}\n[policy]\ncarry_on_patch = \"off\""));
    assert!(carry_steps(&finish(&w, "off")).is_empty());
    assert_eq!(goal(&w.project, SCRIPT).status, GoalStatus::Pending);

    w.project = w.root.join("on");
    w.write_mission(&from);
    let run = finish(&w, "on");
    assert_eq!(carry_steps(&run), [Status::Done]);
    assert_eq!(goal(&w.project, SCRIPT).status, GoalStatus::Approved);
    let pass: Value =
        serde_json::from_slice(&fs::read(run.dir().path().join(FIRST_PASS_FILE)).unwrap()).unwrap();
    let row = pass["goals"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["id"] == SCRIPT)
        .unwrap();
    assert_eq!(row["carried_from"], file_sha256(&update(0)));
    assert_eq!(row["steps"], serde_json::json!([]));
    let summary = report::build(run.dir(), &[]).unwrap();
    let change = summary.goals.changed.iter().find(|c| c.goal == SCRIPT);
    assert_eq!(change.unwrap().by, "carried approval");

    // A source that cannot be read costs the carry, not the run.
    w.project = w.root.join("gone");
    w.write_mission(&format!("carry_from = {:?}", w.root.join("nowhere")));
    assert_eq!(carry_steps(&finish(&w, "gone")), [Status::Failed]);
}
