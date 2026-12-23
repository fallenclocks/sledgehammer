//! Integration tests for PR 4: Goal Catalog (`sledgehammer.goals/1`), framework wish &
//! table-key import, built-in Starter Goal Packs, custom goal classification, strict
//! 5-state lifecycle invariants, build/revision reconciliation, and CLI persistence.

use std::fs;
use std::path::Path;
use std::process::Command;

use serde_json::{json, Value};
use sledgehammer_discover::approvals::{
    read_replications, record_replication_attempt, NewReplicationAttempt, ReplicationOutcome,
    ReplicationStrategy,
};
use sledgehammer_discover::attest::Attestation;
use sledgehammer_discover::goals::{
    classify_custom_goal, load_from_project, open_or_init_project, save_to_project, EvidenceItem,
    EvidenceKind, EvidenceStance, GoalCandidate, GoalCatalog, GoalSource, GoalStatus, Playbook,
    StarterPackId, GOALS_SCHEMA,
};
use sledgehammer_discover::naming::file_sha256;
use sledgehammer_discover::offline::{run, Options};
use sledgehammer_discover::run_directions::Directions;
use sledgehammer_scan::sig::Signature;
use sledgehammer_scan::testing::{section_rva, Blob, PeBuilder, SCN_CODE, SCN_DATA, SCN_RDATA};
use sledgehammer_scan::{BytePattern, HookPreference, PeImage, TargetKind};

struct TestPe {
    bytes: Vec<u8>,
    build: String,
    fn_open_map: u32,
    fn_open_inv: u32,
    fn_health_write: u32,
    fn_ambig_1: u32,
}

fn build_test_pe() -> TestPe {
    let text_rva = section_rva(0);
    let rdata_rva = section_rva(1);
    let data_rva = section_rva(2);
    let pdata_rva = section_rva(3);

    let mut rdata = Blob::data(rdata_rva, 0x1000);
    let unwind_rva = rdata.put(0x100, &[0x01, 0x04, 0x00, 0x00]);
    let mut text = Blob::code(text_rva, 0x2000);
    let data = Blob::data(data_rva, 0x1000);

    // Unique function 1: open_map (12 bytes)
    let fn_open_map = text_rva + 0x100;
    let body_map = [
        0x48, 0x83, 0xEC, 0x28, 0xB8, 0x11, 0x22, 0x33, 0x44, 0x48, 0x83, 0xC4, 0x28, 0xC3,
    ];
    text.put(0x100, &body_map);

    // Unique function 2: open_inv (14 bytes)
    let fn_open_inv = text_rva + 0x140;
    let body_inv = [
        0x48, 0x83, 0xEC, 0x28, 0xB8, 0x55, 0x66, 0x77, 0x88, 0x48, 0x83, 0xC4, 0x28, 0xC3,
    ];
    text.put(0x140, &body_inv);

    // Unique function 3: health write `sub rsp, 0x28; mov [rcx + 0x48], edx; add rsp, 0x28; ret`
    let fn_health_write = text_rva + 0x180;
    let body_health = [
        0x48, 0x83, 0xEC, 0x28, 0x89, 0x51, 0x48, 0x48, 0x83, 0xC4, 0x28, 0xC3,
    ];
    text.put(0x180, &body_health);

    // Two identical bodies for ambiguity testing
    let fn_ambig_1 = text_rva + 0x200;
    let fn_ambig_2 = text_rva + 0x240;
    let body_dup = [
        0x48, 0x83, 0xEC, 0x38, 0xB8, 0x99, 0x00, 0x00, 0x00, 0x48, 0x83, 0xC4, 0x38, 0xC3,
    ];
    text.put(0x200, &body_dup);
    text.put(0x240, &body_dup);

    let entries = [
        (fn_open_map, fn_open_map + body_map.len() as u32),
        (fn_open_inv, fn_open_inv + body_inv.len() as u32),
        (fn_health_write, fn_health_write + body_health.len() as u32),
        (fn_ambig_1, fn_ambig_1 + body_dup.len() as u32),
        (fn_ambig_2, fn_ambig_2 + body_dup.len() as u32),
    ];
    let mut pdata = Blob::data(pdata_rva, 0x1000);
    for (i, &(b, e)) in entries.iter().enumerate() {
        pdata.put_u32(i * 12, b);
        pdata.put_u32(i * 12 + 4, e);
        pdata.put_u32(i * 12 + 8, unwind_rva);
    }

    let bytes = PeBuilder::new()
        .section(".text", SCN_CODE, text.bytes)
        .section(".rdata", SCN_RDATA, rdata.bytes)
        .section(".data", SCN_DATA, data.bytes)
        .section(".pdata", SCN_RDATA, pdata.bytes)
        .data_directory(3, pdata_rva, (entries.len() * 12) as u32)
        .build_file();
    let build = file_sha256(&bytes);
    TestPe {
        bytes,
        build,
        fn_open_map,
        fn_open_inv,
        fn_health_write,
        fn_ambig_1,
    }
}

fn pattern_sig(hex: &str) -> Signature {
    Signature::Pattern {
        pattern: BytePattern::parse(hex).unwrap(),
        offset: 0,
        rip: None,
    }
}

fn ev(
    id: &str,
    kind: EvidenceKind,
    stance: EvidenceStance,
    summary: &str,
    source_ref: &str,
    build: &str,
) -> EvidenceItem {
    EvidenceItem {
        id: id.to_owned(),
        kind,
        stance,
        summary: summary.to_owned(),
        source_ref: source_ref.to_owned(),
        build: build.to_owned(),
        project_revision: None,
        target_value: None,
        stale: false,
        // Live evidence is only ever written by the tool code that observed it.
        attested_by: Some(if kind.is_live() {
            Attestation::tool("fixture-live-check", "1.0.0").unwrap()
        } else {
            Attestation::agent("test-agent").unwrap()
        }),
    }
}

#[test]
fn framework_wishes_and_table_keys_import_first_preserving_controls_and_idempotency() {
    let build = "aa".repeat(32);
    let mut catalog = GoalCatalog::new_with_defaults(&build, Some("rev-1".to_owned())).unwrap();
    assert_eq!(catalog.schema, GOALS_SCHEMA);
    assert_eq!(catalog.enabled_packs, vec![StarterPackId::Jackpot]);
    assert_eq!(catalog.goals.len(), 3);

    // Import the repository's real run-directions/cyberpunk2077.json (4 wishes).
    let dirs_path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../run-directions/cyberpunk2077.json");
    let dirs = Directions::parse(&fs::read(dirs_path).unwrap()).unwrap();
    let wish_report = catalog.import_run_directions(&dirs);
    assert_eq!(wish_report.added, 4);
    assert_eq!(wish_report.updated, 0);

    // Import fablex-ids.json-style tracked table keys + requirements.json keys.
    let fable_table = serde_json::to_vec(&json!({
        "format": 1,
        "game": "fable",
        "table_version": 1,
        "ids": {
            "fable.player.money": {
                "kind": "field_offset",
                "domain": "cap.economy",
                "description": "Player gold balance offset"
            },
            "ui.map.open": {
                "kind": "function",
                "domain": "cap.ui",
                "description": "Should not overwrite richer run-directions wish"
            }
        },
        "builds": {}
    }))
    .unwrap();
    let tbl_report = catalog.import_framework_table_bytes(&fable_table).unwrap();
    assert_eq!(tbl_report.added, 1);
    assert_eq!(tbl_report.skipped_existing, 1);

    let reqs = serde_json::to_vec(&json!({
        "library": "fablex.core",
        "features": [
            {
                "name": "camera",
                "dependencies": [
                    {
                        "key": "fable.camera.fov",
                        "kind": "field_offset",
                        "domain": "cap.camera",
                        "contract_revision": 1
                    }
                ]
            }
        ]
    }))
    .unwrap();
    let req_report = catalog.import_framework_table_bytes(&reqs).unwrap();
    assert_eq!(req_report.added, 1);

    // Add Core Framework & RPG Starter packs plus plain-English custom goals.
    assert_eq!(
        catalog.add_starter_pack(StarterPackId::CoreFramework).added,
        6
    );
    assert_eq!(catalog.add_starter_pack(StarterPackId::RpgStarter).added, 6);
    // Re-adding is idempotent.
    let repeat_pack = catalog.add_starter_pack(StarterPackId::RpgStarter);
    assert_eq!(repeat_pack.added, 0);
    assert_eq!(repeat_pack.skipped_existing, 6);

    let custom_money = catalog
        .add_custom_goal(
            None,
            "Add 5000 gold",
            "Increase player gold balance",
            None,
            None,
        )
        .unwrap()
        .clone();
    assert_eq!(custom_money.id, "custom.add_5000_gold");
    assert_eq!(custom_money.playbook, Playbook::ValueWatchpoint);
    assert_eq!(custom_money.kind, TargetKind::FieldOffset);

    assert_eq!(
        classify_custom_goal("Spawn legendary item", "via native command", None),
        (Playbook::RegistryMine, TargetKind::Function)
    );
    assert_eq!(
        classify_custom_goal("DXGI SwapChain Present frame tick", "", None),
        (Playbook::StaticApi, TargetKind::Function)
    );
    assert_eq!(
        classify_custom_goal("Open photo mode menu", "toggles UI", None),
        (Playbook::ActionTrace, TargetKind::Function)
    );

    // Ordering invariant: Framework wishes FIRST, then table keys, then starter packs, then custom.
    let ranks: Vec<u8> = catalog.goals.iter().map(|g| g.source.sort_rank()).collect();
    assert!(
        ranks.windows(2).all(|w| w[0] <= w[1]),
        "unsorted ranks: {ranks:?}"
    );
    assert_eq!(catalog.goals[0].id, "ui.map.open");
    assert_eq!(catalog.goals[3].id, "player.jump");
    assert_eq!(catalog.goals.last().unwrap().id, "custom.add_5000_gold");

    // Exact framework wording, domain, negative, and competing actions preserved!
    let map_goal = catalog.get("ui.map.open").unwrap();
    assert_eq!(map_goal.domain, "cap.ui");
    assert_eq!(
        map_goal.source,
        GoalSource::FrameworkWish {
            directions_id: "cyberpunk2077".to_owned(),
            action: Some("map.open".to_owned()),
            negative: Some("idle".to_owned()),
            competing: vec![
                "inventory.open".to_owned(),
                "journal.open".to_owned(),
                "hub.open".to_owned(),
            ],
            repeats: 6,
        }
    );
    let assessment = catalog.assess(map_goal);
    assert!(assessment.next_check.contains("map.open"));
    assert!(assessment.next_check.contains("inventory.open"));

    // Re-importing directions updates wording without dropping evidence or status.
    catalog
        .hold_goal("ui.map.open", "waiting on menu trace")
        .unwrap();
    let reimport = catalog.import_run_directions(&dirs);
    assert_eq!(reimport.added, 0);
    assert_eq!(reimport.updated, 4);
    assert_eq!(catalog.get("ui.map.open").unwrap().status, GoalStatus::Held);
    assert_eq!(
        catalog.get("ui.map.open").unwrap().hold_reason.as_deref(),
        Some("waiting on menu trace")
    );
    catalog.validate().unwrap();
}

#[test]
fn five_state_lifecycle_enforces_hard_invariants_and_approval_gates() {
    let pe = build_test_pe();
    let img = PeImage::from_file_bytes(&pe.bytes).unwrap();
    let mut catalog = GoalCatalog::new_empty(&pe.build, Some("rev-1".to_owned())).unwrap();
    catalog.add_starter_pack(StarterPackId::CoreFramework);
    catalog.add_starter_pack(StarterPackId::RpgStarter);

    // 1. Pending goal CANNOT be approved (Approve never supplies missing technical evidence).
    let err = catalog
        .approve_goal("core.frame_tick", "looks good", false, &img, &pe.build)
        .unwrap_err();
    assert!(err.contains("no candidate locator"), "err: {err}");

    // 2. Propose lead rejects empty evidence.
    let map_sig = pattern_sig("48 83 EC 28 B8 11 22 33 44 48 83 C4 28 C3");
    let map_cand = GoalCandidate {
        kind: TargetKind::Function,
        rva: Some(pe.fn_open_map),
        fn_rva: None,
        signatures: vec![map_sig.clone()],
        contract: Some("fn() -> u32".to_owned()),
        field_spec: None,
        icf_shared: false,
        hook_mechanism: Some(HookPreference::InlinePrologue),
        verified_build: None,
        verification_errors: vec![],
        counterevidence: None,
    };
    assert!(catalog
        .propose_lead("core.frame_tick", map_cand.clone(), vec![])
        .unwrap_err()
        .contains("without cited evidence"));

    // 3. Ambiguous signature fails deterministic verification and blocks approval.
    let ambig_cand = GoalCandidate {
        kind: TargetKind::Function,
        rva: Some(pe.fn_ambig_1),
        fn_rva: None,
        signatures: vec![pattern_sig("48 83 EC 38 B8 99 00 00 00 48 83 C4 38 C3")],
        contract: None,
        field_spec: None,
        icf_shared: false,
        hook_mechanism: None,
        verified_build: None,
        verification_errors: vec![],
        counterevidence: None,
    };
    catalog
        .propose_lead(
            "core.frame_tick",
            ambig_cand,
            vec![ev(
                "ev-ambig",
                EvidenceKind::AiProposal,
                EvidenceStance::Supporting,
                "Candidate proposed from static scan",
                "fn:0x00001200",
                &pe.build,
            )],
        )
        .unwrap();
    assert_eq!(
        catalog.get("core.frame_tick").unwrap().status,
        GoalStatus::Lead
    );
    let v_ambig = catalog
        .verify_goal("core.frame_tick", &img, &pe.build)
        .unwrap();
    assert!(!v_ambig.ok);
    assert!(catalog
        .approve_goal("core.frame_tick", "approve anyway", false, &img, &pe.build)
        .is_err());

    // 4. ICF-shared function with inline_prologue is rejected at proposal/validation time.
    let bad_icf = GoalCandidate {
        icf_shared: true,
        hook_mechanism: Some(HookPreference::InlinePrologue),
        ..map_cand.clone()
    };
    assert!(catalog
        .propose_lead(
            "core.asset_loader",
            bad_icf,
            vec![ev(
                "ev-icf",
                EvidenceKind::StaticAnchor,
                EvidenceStance::Supporting,
                "ICF function",
                "fn:0x00001100",
                &pe.build,
            )],
        )
        .unwrap_err()
        .contains("icf_shared"));

    // 5. Clean unique candidate: Lead -> verify -> Approved -> Hold -> refuse silent reopen -> ack reopen!
    catalog
        .propose_lead(
            "core.frame_tick",
            map_cand.clone(),
            vec![ev(
                "ev-static-1",
                EvidenceKind::StaticAnchor,
                EvidenceStance::Supporting,
                "Unique caller above DXGI present boundary",
                "fn:0x00001100",
                &pe.build,
            )],
        )
        .unwrap();
    let v_ok = catalog
        .verify_goal("core.frame_tick", &img, &pe.build)
        .unwrap();
    assert!(v_ok.ok);
    assert_eq!(v_ok.resolved_value, Some(pe.fn_open_map));

    catalog
        .approve_goal(
            "core.frame_tick",
            "Verified unique pattern and call graph",
            false,
            &img,
            &pe.build,
        )
        .unwrap();
    assert_eq!(
        catalog.get("core.frame_tick").unwrap().status,
        GoalStatus::Approved
    );

    // User can hold any goal at any time.
    catalog
        .hold_goal("core.frame_tick", "double-checking DX11 fallback path")
        .unwrap();
    assert_eq!(
        catalog.get("core.frame_tick").unwrap().status,
        GoalStatus::Held
    );

    // Silent reopen (acknowledge_hold = false) MUST fail closed quoting the hold reason.
    let reopen_err = catalog
        .approve_goal("core.frame_tick", "looks fine", false, &img, &pe.build)
        .unwrap_err();
    assert!(reopen_err.contains("double-checking DX11 fallback path"));
    assert_eq!(
        catalog.get("core.frame_tick").unwrap().status,
        GoalStatus::Held
    );

    // Proposing another lead on a Held goal never silently reopens it.
    catalog
        .propose_lead(
            "core.frame_tick",
            map_cand,
            vec![ev(
                "ev-static-2",
                EvidenceKind::StaticAnchor,
                EvidenceStance::Supporting,
                "Re-checked callers",
                "fn:0x00001100",
                &pe.build,
            )],
        )
        .unwrap();
    assert_eq!(
        catalog.get("core.frame_tick").unwrap().status,
        GoalStatus::Held
    );

    // Explicit acknowledge_hold = true reopens & approves after re-verifying on the image.
    catalog
        .approve_goal(
            "core.frame_tick",
            "DX11 path confirmed separate; safe to approve",
            true,
            &img,
            &pe.build,
        )
        .unwrap();
    let approved = catalog.get("core.frame_tick").unwrap();
    assert_eq!(approved.status, GoalStatus::Approved);
    assert!(approved.approval.as_ref().unwrap().prior_hold_acknowledged);

    // 6. Competing proposal on an Approved goal records contradiction AND auto-holds!
    let conflicting_cand = GoalCandidate {
        kind: TargetKind::Function,
        rva: Some(pe.fn_open_inv),
        fn_rva: None,
        signatures: vec![pattern_sig("48 83 EC 28 B8 55 66 77 88 48 83 C4 28 C3")],
        contract: None,
        field_spec: None,
        icf_shared: false,
        hook_mechanism: None,
        verified_build: None,
        verification_errors: vec![],
        counterevidence: None,
    };
    catalog
        .propose_lead(
            "core.frame_tick",
            conflicting_cand,
            vec![ev(
                "ev-rival",
                EvidenceKind::AiProposal,
                EvidenceStance::Supporting,
                "Alternative candidate",
                "fn:0x00001140",
                &pe.build,
            )],
        )
        .unwrap();
    let conflicted = catalog.get("core.frame_tick").unwrap();
    assert_eq!(conflicted.status, GoalStatus::Held);
    assert!(conflicted
        .evidence
        .iter()
        .any(|e| e.stance == EvidenceStance::Contradictory));
    // Active contradiction against the candidate blocks approval even with acknowledge_hold = true!
    assert!(catalog
        .approve_goal("core.frame_tick", "ignore conflict", true, &img, &pe.build)
        .unwrap_err()
        .contains("unresolved contradictory evidence"));

    // 7. Live watchpoint observation on a FieldOffset goal (`rpg.health_damage`):
    //    Pending -> ObservedLive -> verify FieldInsn -> Approved!
    let health_cand = GoalCandidate {
        kind: TargetKind::FieldOffset,
        rva: Some(0x48),
        fn_rva: Some(pe.fn_health_write),
        signatures: vec![Signature::FieldInsn {
            pattern: Some(BytePattern::parse("48 83 EC 28 89 51 48 48 83 C4 28 C3").unwrap()),
            string: None,
            type_name: None,
            slot: None,
            offset: 0,
            insn_index: 1,
            base_reg: Some(1),
        }],
        contract: Some("i32 health field".to_owned()),
        field_spec: None,
        icf_shared: false,
        hook_mechanism: None,
        verified_build: None,
        verification_errors: vec![],
        counterevidence: None,
    };
    catalog
        .record_live_observation(
            "rpg.health_damage",
            Some(health_cand),
            ev(
                "wp-1",
                EvidenceKind::LiveWatchpoint,
                EvidenceStance::Supporting,
                "Hardware watchpoint hit 5x writing [rcx+0x48] on damage",
                "watchpoint:0",
                &pe.build,
            ),
        )
        .unwrap();
    assert_eq!(
        catalog.get("rpg.health_damage").unwrap().status,
        GoalStatus::ObservedLive
    );
    catalog
        .approve_goal(
            "rpg.health_damage",
            "Confirmed live watchpoint + unique FieldInsn",
            false,
            &img,
            &pe.build,
        )
        .unwrap();
    assert_eq!(
        catalog.get("rpg.health_damage").unwrap().status,
        GoalStatus::Approved
    );
    catalog.validate().unwrap();
}

#[test]
fn build_and_revision_reconciliation_marks_stale_and_auto_holds_approved_goals() {
    let pe = build_test_pe();
    let img = PeImage::from_file_bytes(&pe.bytes).unwrap();
    let mut catalog = GoalCatalog::new_empty(&pe.build, Some("rev-1".to_owned())).unwrap();
    catalog.add_starter_pack(StarterPackId::CoreFramework);

    let map_cand = GoalCandidate {
        kind: TargetKind::Function,
        rva: Some(pe.fn_open_map),
        fn_rva: None,
        signatures: vec![pattern_sig("48 83 EC 28 B8 11 22 33 44 48 83 C4 28 C3")],
        contract: None,
        field_spec: None,
        icf_shared: false,
        hook_mechanism: None,
        verified_build: None,
        verification_errors: vec![],
        counterevidence: None,
    };
    catalog
        .propose_lead(
            "core.frame_tick",
            map_cand,
            vec![ev(
                "ev-1",
                EvidenceKind::StaticAnchor,
                EvidenceStance::Supporting,
                "Verified render tick",
                "fn:0x00001100",
                &pe.build,
            )],
        )
        .unwrap();
    catalog
        .approve_goal(
            "core.frame_tick",
            "verified on rev-1",
            false,
            &img,
            &pe.build,
        )
        .unwrap();

    // Revision change on same build marks older evidence stale visibly without hiding it.
    let rev_rec = catalog.reconcile_project(&pe.build, Some("rev-2"));
    assert!(!rev_rec.build_changed);
    assert!(rev_rec.revision_changed);
    assert_eq!(rev_rec.stale_evidence_marked, 1);
    assert!(
        catalog
            .assess(catalog.get("core.frame_tick").unwrap())
            .has_stale_evidence
    );

    // Build change auto-holds the previously Approved goal and clears verified_build.
    let build_b = "bb".repeat(32);
    let build_rec = catalog.reconcile_project(&build_b, Some("rev-3"));
    assert!(build_rec.build_changed);
    assert_eq!(build_rec.auto_held_goals, vec!["core.frame_tick"]);
    let held = catalog.get("core.frame_tick").unwrap();
    assert_eq!(held.status, GoalStatus::Held);
    assert_eq!(held.held_from_build.as_deref(), Some(pe.build.as_str()));
    assert!(held.candidate.as_ref().unwrap().verified_build.is_none());
    assert!(held
        .hold_reason
        .as_deref()
        .unwrap()
        .contains("Executable build changed"));
    // Previous evidence remains visible on the card!
    assert_eq!(held.evidence.len(), 1);
    assert!(held.evidence[0].stale);
    catalog.validate().unwrap();
}

#[test]
fn project_persistence_and_cli_goals_commands_stay_clean_room() {
    let pe = build_test_pe();
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("game");
    let project = tmp.path().join("project");
    let exe_path = root.join("demo.exe");
    fs::create_dir_all(&root).unwrap();
    fs::write(&exe_path, &pe.bytes).unwrap();

    let mut opts = Options {
        root: root.clone(),
        out: project.clone(),
        ..Options::default()
    };
    opts.index.exe_only = true;
    opts.index.exe = Some(exe_path.clone());
    run(&opts, || false, |_| {}).unwrap();

    // Initially no goals.json; open_or_init_project seeds Jackpot default.
    assert!(load_from_project(&project).unwrap().is_none());
    let (mut catalog, _) = open_or_init_project(&project).unwrap();
    assert_eq!(catalog.goals.len(), 3);
    save_to_project(&project, &catalog).unwrap();
    assert!(project.join("goals.json").exists());

    // CLI `goals init` with run-directions + starter packs + custom goal.
    let bin = env!("CARGO_BIN_EXE_sledgehammer-discover");
    let dirs_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../run-directions/cyberpunk2077.json")
        .canonicalize()
        .unwrap();
    let init = Command::new(bin)
        .args(["goals", "init", "--project"])
        .arg(&project)
        .arg("--directions")
        .arg(&dirs_path)
        .args([
            "--pack",
            "core_framework",
            "--pack",
            "rpg_starter",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(init.status.success(), "{init:?}");
    let init_stdout = String::from_utf8_lossy(&init.stdout);
    // Clean-room stdout: counts only, zero game/wish names or build hashes!
    assert!(!init_stdout.contains("ui.map.open"));
    assert!(!init_stdout.contains(&pe.build));
    let init_counts: Value = serde_json::from_str(&init_stdout).unwrap();
    assert_eq!(init_counts["total"], 19); // 4 wishes + 3 jackpot + 6 core + 6 rpg

    let add_custom = Command::new(bin)
        .args(["goals", "add-custom", "--project"])
        .arg(&project)
        .args([
            "--title",
            "Infinite Stamina",
            "--description",
            "Keep player stamina full",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(add_custom.status.success(), "{add_custom:?}");
    let custom_counts: Value = serde_json::from_slice(&add_custom.stdout).unwrap();
    assert_eq!(custom_counts["total"], 20);

    // Attach a verified candidate via library API, then exercise CLI `verify`, `hold`, and `approve`.
    catalog = load_from_project(&project).unwrap().unwrap();
    catalog
        .propose_lead(
            "ui.map.open",
            GoalCandidate {
                kind: TargetKind::Function,
                rva: Some(pe.fn_open_map),
                fn_rva: None,
                signatures: vec![pattern_sig("48 83 EC 28 B8 11 22 33 44 48 83 C4 28 C3")],
                contract: None,
                field_spec: None,
                icf_shared: false,
                hook_mechanism: None,
                verified_build: None,
                verification_errors: vec![],
                counterevidence: None,
            },
            vec![ev(
                "ev-cli",
                EvidenceKind::StaticAnchor,
                EvidenceStance::Supporting,
                "Verified map handler",
                "fn:0x00001100",
                &pe.build,
            )],
        )
        .unwrap();
    save_to_project(&project, &catalog).unwrap();

    // A flag in a value position must never silently turn off redaction.
    let read = |args: &[&str]| {
        let out = Command::new(bin)
            .arg("goals")
            .args(args)
            .arg("--project")
            .arg(&project)
            .arg("--json")
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        serde_json::from_slice::<Value>(&out.stdout).unwrap()
    };
    let private = read(&["brief", "--goal", "ui.map.open"]);
    let brief = read(&["brief", "--goal", "ui.map.open", "--redact"]);
    let list = read(&["list", "--title", "--redact"]);
    assert_eq!(brief["redacted"], true);
    assert_eq!(list["redacted"], true);
    assert!(!list.to_string().contains("Infinite Stamina"));
    for marker in ["Verified map handler", "48 83 EC 28 B8 11 22 33 44"] {
        assert!(private.to_string().contains(marker));
        assert!(!brief.to_string().contains(marker));
        assert!(!list.to_string().contains(marker));
    }

    let verify = Command::new(bin)
        .args(["goals", "verify", "--project"])
        .arg(&project)
        .arg("--exe")
        .arg(&exe_path)
        .args(["--goal", "ui.map.open", "--json"])
        .output()
        .unwrap();
    assert!(verify.status.success(), "{verify:?}");

    let hold = Command::new(bin)
        .args(["goals", "hold", "--project"])
        .arg(&project)
        .args([
            "--goal",
            "ui.map.open",
            "--reason",
            "waiting for competing menu check",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(hold.status.success(), "{hold:?}");

    // Approve without --acknowledge-hold must fail closed!
    let bad_approve = Command::new(bin)
        .args(["goals", "approve", "--project"])
        .arg(&project)
        .arg("--exe")
        .arg(&exe_path)
        .args(["--goal", "ui.map.open", "--reason", "approved"])
        .output()
        .unwrap();
    assert!(!bad_approve.status.success());

    // Approve with --acknowledge-hold succeeds!
    let ok_approve = Command::new(bin)
        .args(["goals", "approve", "--project"])
        .arg(&project)
        .arg("--exe")
        .arg(&exe_path)
        .args([
            "--goal",
            "ui.map.open",
            "--reason",
            "confirmed against competing menus",
            "--acknowledge-hold",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(ok_approve.status.success(), "{ok_approve:?}");
    let final_counts: Value = serde_json::from_slice(&ok_approve.stdout).unwrap();
    assert_eq!(final_counts["exportable_approved"], 1);
    assert_eq!(final_counts["exportable_held"], 0);
}

#[test]
fn cli_offline_agent_workflow_covers_brief_search_inspect_slice_propose_plan_and_prompt() {
    let pe = build_test_pe();
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("game");
    let project = tmp.path().join("project");
    let exe_path = root.join("demo.exe");
    fs::create_dir_all(&root).unwrap();
    fs::write(&exe_path, &pe.bytes).unwrap();

    let mut opts = Options {
        root: root.clone(),
        out: project.clone(),
        ..Options::default()
    };
    opts.index.exe_only = true;
    opts.index.exe = Some(exe_path.clone());
    run(&opts, || false, |_| {}).unwrap();

    let (mut catalog, _) = open_or_init_project(&project).unwrap();
    catalog.add_starter_pack(StarterPackId::CoreFramework);
    catalog.add_starter_pack(StarterPackId::RpgStarter);
    save_to_project(&project, &catalog).unwrap();

    let bin = env!("CARGO_BIN_EXE_sledgehammer-discover");
    let run_cli = |args: &[&str]| -> Value {
        let out = Command::new(bin).args(args).output().unwrap();
        assert!(
            out.status.success(),
            "cmd {:?} failed:\nstdout={}\nstderr={}",
            args,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    };

    let proj_s = project.to_str().unwrap();
    let exe_s = exe_path.to_str().unwrap();

    // 1. goals brief
    let brief = run_cli(&[
        "goals",
        "brief",
        "--project",
        proj_s,
        "--goal",
        "core.frame_tick",
        "--json",
    ]);
    assert_eq!(brief["goal"]["id"], "core.frame_tick");
    assert_eq!(brief["goal"]["status"], "pending");

    // 2. goals search (normal & --redact)
    let search = run_cli(&[
        "goals",
        "search",
        "--project",
        proj_s,
        "--limit",
        "10",
        "--json",
    ]);
    assert_eq!(search["build"], pe.build);
    let search_redacted = run_cli(&["goals", "search", "--project", proj_s, "--redact", "--json"]);
    assert_eq!(search_redacted["redacted"], true);

    // 3. goals inspect
    let rva_map = format!("0x{:X}", pe.fn_open_map);
    let inspect = run_cli(&[
        "goals",
        "inspect",
        "--project",
        proj_s,
        "--exe",
        exe_s,
        "--rva",
        &rva_map,
        "--json",
    ]);
    assert_eq!(inspect["rva"], rva_map);
    assert!(inspect.get("disasm").is_none());

    // 4. goals struct-slice on fn_health_write (`mov [rcx + 0x48], edx`)
    let rva_health = format!("0x{:X}", pe.fn_health_write);
    let slice = run_cli(&[
        "goals",
        "struct-slice",
        "--project",
        proj_s,
        "--exe",
        exe_s,
        "--rva",
        &rva_health,
        "--base-reg",
        "1",
        "--json",
    ]);
    assert_eq!(slice["field_count"], 1, "{slice}");
    assert_eq!(slice["fields"][0]["offset"], 0x48, "{slice}");

    // --owner blocked in --redact mode
    let bad_owner = Command::new(bin)
        .args([
            "goals",
            "struct-slice",
            "--project",
            proj_s,
            "--owner",
            "Player",
            "--redact",
        ])
        .output()
        .unwrap();
    assert!(!bad_owner.status.success());

    // 5. goals propose (ergonomic flat flags) -> requires non-trivial --counterevidence, moves to Lead only, then verify -> passes!
    let missing_ce = Command::new(bin)
        .args([
            "goals",
            "propose",
            "--project",
            proj_s,
            "--goal",
            "core.frame_tick",
            "--kind",
            "function",
            "--rva",
            &rva_map,
            "--evidence-kind",
            "static_anchor",
            "--source-ref",
            &format!("fn:0x{:08X}", pe.fn_open_map),
            "--summary",
            "Unique function prologue matched in test PE",
        ])
        .output()
        .unwrap();
    assert!(!missing_ce.status.success());

    let trivial_ce = Command::new(bin)
        .args([
            "goals",
            "propose",
            "--project",
            proj_s,
            "--goal",
            "core.frame_tick",
            "--kind",
            "function",
            "--rva",
            &rva_map,
            "--evidence-kind",
            "static_anchor",
            "--source-ref",
            &format!("fn:0x{:08X}", pe.fn_open_map),
            "--summary",
            "Unique function prologue matched in test PE",
            "--counterevidence",
            "none found nothing checked ok",
        ])
        .output()
        .unwrap();
    assert!(!trivial_ce.status.success());

    let prop = run_cli(&[
        "goals",
        "propose",
        "--project",
        proj_s,
        "--goal",
        "core.frame_tick",
        "--kind",
        "function",
        "--rva",
        &rva_map,
        "--sig",
        r#"{"kind":"pattern","pattern":"48 83 EC 28 B8 11 22 33 44 48 83 C4 28 C3"}"#,
        "--evidence-kind",
        "static_anchor",
        "--source-ref",
        &format!("fn:0x{:08X}", pe.fn_open_map),
        "--summary",
        "Unique function prologue matched in test PE",
        "--counterevidence",
        "Checked rival function fn_open_inv at 0x1140; it returns a different constant and has distinct bytes.",
        "--json",
    ]);
    assert_eq!(prop["status"], "lead", "{prop}");

    // Forged live evidence kind rejected by CLI too!
    let forged = Command::new(bin)
        .args([
            "goals",
            "propose",
            "--project",
            proj_s,
            "--goal",
            "core.asset_loader",
            "--rva",
            &rva_map,
            "--evidence-kind",
            "live_watchpoint",
            "--source-ref",
            "watchpoint:fake",
            "--summary",
            "forged",
            "--counterevidence",
            "Checked rival function 0x1140; different prologue bytes and return value.",
        ])
        .output()
        .unwrap();
    assert!(!forged.status.success());

    // Verify & approve via CLI, then check export-preview!
    let _ = run_cli(&[
        "goals",
        "verify",
        "--project",
        proj_s,
        "--exe",
        exe_s,
        "--goal",
        "core.frame_tick",
        "--json",
    ]);
    let preview_before = run_cli(&["goals", "export-preview", "--project", proj_s, "--json"]);
    assert!(preview_before["approved_bindings"]
        .as_array()
        .unwrap()
        .is_empty());

    let _ = run_cli(&[
        "goals",
        "approve",
        "--project",
        proj_s,
        "--exe",
        exe_s,
        "--goal",
        "core.frame_tick",
        "--reason",
        "maintainer verified",
        "--json",
    ]);
    let preview_after = run_cli(&["goals", "export-preview", "--project", proj_s, "--json"]);
    assert_eq!(
        preview_after["approved_bindings"].as_array().unwrap().len(),
        1
    );
    assert_eq!(
        preview_after["approved_bindings"][0]["id"],
        "core.frame_tick"
    );

    // 6. goals plan
    let plan = run_cli(&[
        "goals",
        "plan",
        "--project",
        proj_s,
        "--goal",
        "rpg.health_damage",
        "--json",
    ]);
    assert_eq!(plan["live_allowed"], true);
    assert_eq!(plan["plan"]["kind"], "watchpoint_recipe");

    // 7. goals agent-prompt (zero-config prompt for coding agents)
    let prompt_json = run_cli(&[
        "goals",
        "agent-prompt",
        "--project",
        proj_s,
        "--exe",
        exe_s,
        "--redact",
        "--json",
    ]);
    let prompt_text = prompt_json["prompt"].as_str().unwrap();
    assert!(prompt_text.contains("goals list"));
    assert!(prompt_text.contains("goals brief"));
    assert!(prompt_text.contains("goals propose"));
    assert!(prompt_text.contains("--auto-sig"));
    assert!(prompt_text.contains("--counterevidence"));
    assert!(prompt_text.contains("--redact"));
}

struct RichTestPe {
    bytes: Vec<u8>,
    build: String,
    fn_script: u32,
    fn_console: u32,
    fn_init_rtti: u32,
    fn_asset: u32,
    global_rtti: u32,
}

fn build_rich_autosig_pe() -> RichTestPe {
    let text_rva = section_rva(0);
    let rdata_rva = section_rva(1);
    let data_rva = section_rva(2);
    let pdata_rva = section_rva(3);

    let mut rdata = Blob::data(rdata_rva, 0x1000);
    let unwind_rva = rdata.put(0x100, &[0x01, 0x04, 0x00, 0x00]);
    let str_script_rva = rdata.put(0x200, b"BindScriptFunc_Unique\0");
    let str_asset_rva = rdata.put(0x260, b"LoadGameArchive_Unique\0");

    let mut data = Blob::data(data_rva, 0x1000);
    let global_rtti = data.put(0x100, &[0u8; 16]);

    let mut text = Blob::code(text_rva, 0x2000);

    // 1. fn_script: mid-function `lea rcx, [rip + disp32]` at +10 into the function!
    //    sub rsp, 0x28; mov eax, 0x10203040; nop; lea rcx, [rip+disp32]; xor eax, eax; add rsp, 0x28; ret
    let fn_script = text_rva + 0x100;
    let lea_script_rva = fn_script + 10;
    let disp_script = (i64::from(str_script_rva) - i64::from(lea_script_rva + 7)) as i32;
    let mut body_script = vec![
        0x48, 0x83, 0xEC, 0x28, // sub rsp, 0x28 (4)
        0xB8, 0x40, 0x30, 0x20, 0x10, // mov eax, 0x10203040 (5)
        0x90, // nop (1) -> offset 10
        0x48, 0x8D, 0x0D, // lea rcx, [rip + disp32] (7)
    ];
    body_script.extend_from_slice(&disp_script.to_le_bytes());
    body_script.extend_from_slice(&[0x31, 0xC0, 0x48, 0x83, 0xC4, 0x28, 0xC3]);
    text.put(0x100, &body_script);

    // 2. fn_console: stringless function with unique bytes.
    let fn_console = text_rva + 0x180;
    let body_console = [
        0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x83, 0xEC, 0x20, 0xB8, 0x77, 0x66, 0x55, 0x44, 0x48,
        0x83, 0xC4, 0x20, 0xC3,
    ];
    text.put(0x180, &body_console);

    // 3. fn_init_rtti: writes global_rtti via RIP-relative `mov [rip+disp32], rcx` and loads via `lea rax, [rip+disp32]`.
    let fn_init_rtti = text_rva + 0x200;
    let mov_rtti_rva = fn_init_rtti + 9;
    let disp_rtti = (i64::from(global_rtti) - i64::from(mov_rtti_rva + 7)) as i32;
    let mut body_rtti = vec![
        0x48, 0x83, 0xEC, 0x30, // sub rsp, 0x30 (4)
        0xB8, 0xAA, 0xBB, 0xCC, 0xDD, // mov eax, 0xDDCCBBAA (5) -> offset 9
        0x48, 0x89, 0x0D, // mov [rip + disp32], rcx (7)
    ];
    body_rtti.extend_from_slice(&disp_rtti.to_le_bytes());
    body_rtti.extend_from_slice(&[0x48, 0x83, 0xC4, 0x30, 0xC3]);
    text.put(0x200, &body_rtti);

    // 4. fn_asset: references LoadGameArchive_Unique mid-function at +4.
    let fn_asset = text_rva + 0x280;
    let lea_asset_rva = fn_asset + 4;
    let disp_asset = (i64::from(str_asset_rva) - i64::from(lea_asset_rva + 7)) as i32;
    let mut body_asset = vec![
        0x48, 0x83, 0xEC, 0x40, // sub rsp, 0x40 (4)
        0x48, 0x8D, 0x15, // lea rdx, [rip + disp32] (7)
    ];
    body_asset.extend_from_slice(&disp_asset.to_le_bytes());
    body_asset.extend_from_slice(&[0xB8, 0x01, 0x00, 0x00, 0x00, 0x48, 0x83, 0xC4, 0x40, 0xC3]);
    text.put(0x280, &body_asset);

    let entries = [
        (fn_script, fn_script + body_script.len() as u32),
        (fn_console, fn_console + body_console.len() as u32),
        (fn_init_rtti, fn_init_rtti + body_rtti.len() as u32),
        (fn_asset, fn_asset + body_asset.len() as u32),
    ];
    let mut pdata = Blob::data(pdata_rva, 0x1000);
    for (i, &(b, e)) in entries.iter().enumerate() {
        pdata.put_u32(i * 12, b);
        pdata.put_u32(i * 12 + 4, e);
        pdata.put_u32(i * 12 + 8, unwind_rva);
    }

    let bytes = PeBuilder::new()
        .section(".text", SCN_CODE, text.bytes)
        .section(".rdata", SCN_RDATA, rdata.bytes)
        .section(".data", SCN_DATA, data.bytes)
        .section(".pdata", SCN_RDATA, pdata.bytes)
        .data_directory(3, pdata_rva, (entries.len() * 12) as u32)
        .build_file();
    let build = file_sha256(&bytes);
    RichTestPe {
        bytes,
        build,
        fn_script,
        fn_console,
        fn_init_rtti,
        fn_asset,
        global_rtti,
    }
}

#[test]
fn cli_auto_sig_repairs_string_refs_synthesizes_patterns_and_rip_data_and_ps_flags() {
    let pe = build_rich_autosig_pe();
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("game");
    let project = tmp.path().join("project");
    let exe_path = root.join("rich.exe");
    fs::create_dir_all(&root).unwrap();
    fs::write(&exe_path, &pe.bytes).unwrap();

    let mut opts = Options {
        root: root.clone(),
        out: project.clone(),
        ..Options::default()
    };
    opts.index.exe_only = true;
    opts.index.exe = Some(exe_path.clone());
    run(&opts, || false, |_| {}).unwrap();

    let (mut catalog, _) = open_or_init_project(&project).unwrap();
    catalog.add_starter_pack(StarterPackId::CoreFramework);
    save_to_project(&project, &catalog).unwrap();

    let bin = env!("CARGO_BIN_EXE_sledgehammer-discover");
    let proj_s = project.to_str().unwrap();
    let exe_s = exe_path.to_str().unwrap();

    // 1. `--help` works on `goals` and every subcommand (regression fix for PowerShell agents).
    for help_args in [
        &["goals", "--help"][..],
        &["goals", "propose", "--help"][..],
        &["goals", "auto-sig", "--help"][..],
        &["goals", "export", "--help"][..],
    ] {
        let out = Command::new(bin).args(help_args).output().unwrap();
        assert!(out.status.success(), "{help_args:?} failed: {out:?}");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("Usage:"), "{help_args:?}: {stdout}");
    }

    let run_cli = |args: &[&str]| -> Value {
        let out = Command::new(bin).args(args).output().unwrap();
        assert!(
            out.status.success(),
            "cmd {:?} failed:\nstdout={}\nstderr={}",
            args,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    };

    // 2. PowerShell-safe `--sig-string` WITHOUT `--exe` records offset=0 (like an offline agent),
    //    which fails naive verify because `lea` is at +10 into `fn_script`.
    let prop_script = run_cli(&[
        "goals",
        "propose",
        "--project",
        proj_s,
        "--goal",
        "jackpot.script_registry",
        "--kind",
        "function",
        "--rva",
        &format!("0x{:X}", pe.fn_script),
        "--sig-string",
        "BindScriptFunc_Unique",
        "--evidence-kind",
        "static_anchor",
        "--source-ref",
        &format!("fn:0x{:08X}", pe.fn_script),
        "--summary",
        "Sole-owner script binding string",
        "--counterevidence",
        "Checked sibling fn_asset; it loads LoadGameArchive_Unique instead of BindScriptFunc_Unique.",
        "--json",
    ]);
    assert_eq!(prop_script["status"], "lead");
    let naive_verify = Command::new(bin)
        .args([
            "goals",
            "verify",
            "--project",
            proj_s,
            "--exe",
            exe_s,
            "--goal",
            "jackpot.script_registry",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        !naive_verify.status.success(),
        "offset=0 mid-function StringRef must fail before auto-sig repair"
    );

    // 3. Propose stringless function `jackpot.console_registrar` and `data` singleton `jackpot.reflection_table`
    //    with 0 signatures (matching real offline agent output on Cyberpunk 2077!).
    let _ = run_cli(&[
        "goals",
        "propose",
        "--project",
        proj_s,
        "--goal",
        "jackpot.console_registrar",
        "--kind",
        "function",
        "--rva",
        &format!("0x{:X}", pe.fn_console),
        "--evidence-kind",
        "static_anchor",
        "--source-ref",
        &format!("fn:0x{:08X}", pe.fn_console),
        "--summary",
        "Stringless console registrar",
        "--counterevidence",
        "Checked rival functions fn_script and fn_asset; both carry unrelated string anchors.",
        "--json",
    ]);
    let _ = run_cli(&[
        "goals",
        "propose",
        "--project",
        proj_s,
        "--goal",
        "jackpot.reflection_table",
        "--kind",
        "data",
        "--rva",
        &format!("0x{:X}", pe.global_rtti),
        "--evidence-kind",
        "static_anchor",
        "--source-ref",
        &format!("fn:0x{:08X}", pe.fn_init_rtti),
        "--summary",
        &format!(
            "Global reflection singleton written by fn:0x{:08X}",
            pe.fn_init_rtti
        ),
        "--counterevidence",
        "Checked remaining globals in .data; no other function writes this singleton slot.",
        "--json",
    ]);

    // 4. ONE command `goals auto-sig --all-leads --exe ...` repairs the StringRef offset (+ adds Pattern),
    //    synthesizes a Pattern for the stringless function, AND synthesizes a RIP-relative Pattern for the data singleton!
    let auto = run_cli(&[
        "goals",
        "auto-sig",
        "--project",
        proj_s,
        "--exe",
        exe_s,
        "--all-leads",
        "--json",
    ]);
    assert_eq!(auto["processed"], 3, "{auto}");
    assert_eq!(auto["verified"], 3, "{auto}");
    assert_eq!(auto["failed"], 0, "{auto}");

    // 5. One-shot `goals propose --exe ... --auto-sig` immediately attaches dual-witness signatures on `core.asset_loader`.
    let one_shot = run_cli(&[
        "goals",
        "propose",
        "--project",
        proj_s,
        "--goal",
        "core.asset_loader",
        "--kind",
        "function",
        "--rva",
        &format!("0x{:X}", pe.fn_asset),
        "--exe",
        exe_s,
        "--auto-sig",
        "--evidence-kind",
        "static_anchor",
        "--source-ref",
        &format!("fn:0x{:08X}", pe.fn_asset),
        "--summary",
        "Core archive loader referencing LoadGameArchive_Unique",
        "--counterevidence",
        "Checked rival function fn_script; it references BindScriptFunc_Unique rather than archive loading.",
        "--json",
    ]);
    assert_eq!(one_shot["auto_synthesized"], true, "{one_shot}");
    assert!(
        one_shot["signatures_attached"].as_u64().unwrap() >= 2,
        "expected StringRef + Pattern dual-witness: {one_shot}"
    );

    // 6. PowerShell-safe `--sig-file` also loads a JSON signature cleanly from disk.
    let sig_file = tmp.path().join("sig.json");
    fs::write(
        &sig_file,
        serde_json::to_vec(&json!({
            "kind": "string_ref",
            "string": "LoadGameArchive_Unique",
            "offset": -4
        }))
        .unwrap(),
    )
    .unwrap();
    let via_file = run_cli(&[
        "goals",
        "propose",
        "--project",
        proj_s,
        "--goal",
        "core.save_load",
        "--kind",
        "function",
        "--rva",
        &format!("0x{:X}", pe.fn_asset),
        "--sig-file",
        sig_file.to_str().unwrap(),
        "--evidence-kind",
        "static_anchor",
        "--source-ref",
        &format!("fn:0x{:08X}", pe.fn_asset),
        "--summary",
        "Loaded signature via --sig-file",
        "--counterevidence",
        "Checked rival function fn_console; it has no archive string references at all.",
        "--json",
    ]);
    assert_eq!(via_file["signatures_attached"], 1, "{via_file}");
}

#[test]
fn cli_goals_export_emits_verified_portable_bundle_signed_and_clean_separation() {
    use ed25519_dalek::SigningKey;
    use sledgehammer_scan::package::{Package, PublisherPolicy, Status};
    use sledgehammer_scan::AnchorTable;

    let pe = build_rich_autosig_pe();
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("game");
    let project = tmp.path().join("project");
    let exe_path = root.join("rich.exe");
    fs::create_dir_all(&root).unwrap();
    fs::write(&exe_path, &pe.bytes).unwrap();

    let mut opts = Options {
        root: root.clone(),
        out: project.clone(),
        ..Options::default()
    };
    opts.index.exe_only = true;
    opts.index.exe = Some(exe_path.clone());
    run(&opts, || false, |_| {}).unwrap();

    let (mut catalog, _) = open_or_init_project(&project).unwrap();
    catalog.add_starter_pack(StarterPackId::CoreFramework);
    save_to_project(&project, &catalog).unwrap();

    let bin = env!("CARGO_BIN_EXE_sledgehammer-discover");
    let proj_s = project.to_str().unwrap();
    let exe_s = exe_path.to_str().unwrap();
    let run_cli = |args: &[&str]| -> Value {
        let out = Command::new(bin).args(args).output().unwrap();
        assert!(
            out.status.success(),
            "cmd {:?} failed:\nstdout={}\nstderr={}",
            args,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    };

    // Exporting with 0 Approved and 0 Held goals must fail closed.
    let empty_export = Command::new(bin)
        .args([
            "goals",
            "export",
            "--project",
            proj_s,
            "--out",
            tmp.path().join("empty-out").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!empty_export.status.success());

    // Propose with `--auto-sig`, approve 3 goals (1 data + 2 functions), hold 1 goal with private reason,
    // and leave 1 goal as unapproved `Lead` with a private summary.
    for (goal_id, kind, rva, src_ref) in [
        (
            "jackpot.reflection_table",
            "data",
            pe.global_rtti,
            pe.fn_init_rtti,
        ),
        (
            "jackpot.script_registry",
            "function",
            pe.fn_script,
            pe.fn_script,
        ),
        ("core.asset_loader", "function", pe.fn_asset, pe.fn_asset),
    ] {
        let _ = run_cli(&[
            "goals",
            "propose",
            "--project",
            proj_s,
            "--goal",
            goal_id,
            "--kind",
            kind,
            "--rva",
            &format!("0x{rva:X}"),
            "--exe",
            exe_s,
            "--auto-sig",
            "--evidence-kind",
            "static_anchor",
            "--source-ref",
            &format!("fn:0x{src_ref:08X}"),
            "--summary",
            "PRIVATE_EVIDENCE_SUMMARY_DO_NOT_LEAK",
            "--counterevidence",
            "Checked sibling fixture functions; excluded because none share this anchor or data write.",
            "--json",
        ]);
        let _ = run_cli(&[
            "goals",
            "approve",
            "--project",
            proj_s,
            "--exe",
            exe_s,
            "--goal",
            goal_id,
            "--reason",
            "PRIVATE_APPROVAL_REASON_DO_NOT_LEAK",
            "--json",
        ]);
    }

    let _ = run_cli(&[
        "goals",
        "hold",
        "--project",
        proj_s,
        "--goal",
        "core.save_load",
        "--reason",
        "PRIVATE_HOLD_REASON_DO_NOT_LEAK",
        "--json",
    ]);

    let _ = run_cli(&[
        "goals",
        "propose",
        "--project",
        proj_s,
        "--goal",
        "core.frame_tick",
        "--kind",
        "function",
        "--rva",
        &format!("0x{:X}", pe.fn_console),
        "--exe",
        exe_s,
        "--auto-sig",
        "--evidence-kind",
        "static_anchor",
        "--source-ref",
        &format!("fn:0x{:08X}", pe.fn_console),
        "--summary",
        "PRIVATE_LEAD_NOTE_DO_NOT_LEAK",
        "--counterevidence",
        "Checked sibling fixture functions; excluded because their prologues and string refs differ.",
        "--json",
    ]);

    // Write a deterministic 64-hex Ed25519 seed file for signed export.
    let seed = [0x42u8; 32];
    let seed_hex: String = seed.iter().map(|b| format!("{b:02x}")).collect();
    let key_path = tmp.path().join("publisher.key");
    fs::write(&key_path, &seed_hex).unwrap();
    let expected_pub = SigningKey::from_bytes(&seed).verifying_key().to_bytes();

    let out_r1 = tmp.path().join("export-r1");
    let rep1 = run_cli(&[
        "goals",
        "export",
        "--project",
        proj_s,
        "--out",
        out_r1.to_str().unwrap(),
        "--exe",
        exe_s,
        "--library",
        "demo.rich",
        "--sdk-rs",
        "--sdk-h",
        "--sign-key",
        key_path.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(rep1["library"], "demo.rich");
    assert_eq!(rep1["release"], 1);
    assert_eq!(rep1["signed"], true);
    assert_eq!(rep1["verified_on_exe"], true);
    assert_eq!(rep1["approved_count"], 3);
    assert_eq!(rep1["held_count"], 1);
    assert!(rep1["excluded_in_progress"].as_u64().unwrap() >= 1);

    // 1. Strict separation: `dist/package/` contains ONLY manifest.json, table.shrt, manifest.sig.
    let dist_dir = out_r1.join("dist/package");
    let mut dist_entries: Vec<String> = fs::read_dir(&dist_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    dist_entries.sort();
    assert_eq!(
        dist_entries,
        vec!["manifest.json", "manifest.sig", "table.shrt"]
    );

    // 2. Stripped package verifies via `Package::open` AND `Package::open_verified`.
    let manifest_bytes = fs::read(dist_dir.join("manifest.json")).unwrap();
    let table_bytes = fs::read(dist_dir.join("table.shrt")).unwrap();
    let sig_bytes = fs::read(dist_dir.join("manifest.sig")).unwrap();
    let policy = PublisherPolicy {
        public_key: expected_pub,
        minimum_release: Some(1),
        expected_parent: None,
    };
    let pkg = Package::open_verified(
        &manifest_bytes,
        &table_bytes,
        "demo.rich",
        &pe.build,
        &policy,
        &sig_bytes,
    )
    .expect("dist/package must pass Package::open_verified");
    assert_eq!(pkg.manifest().symbols.len(), 4);
    assert!(pkg
        .manifest()
        .symbols
        .iter()
        .any(|s| s.key == "jackpot.reflection_table" && s.status == Status::Available));
    assert!(pkg
        .manifest()
        .symbols
        .iter()
        .any(|s| s.key == "core.save_load" && s.status == Status::Held));
    assert!(
        !pkg.manifest()
            .symbols
            .iter()
            .any(|s| s.key == "core.frame_tick"),
        "Lead goal must never leak into dist/package"
    );

    // 3. Zero private strings, reasons, notes, or local paths in `dist/package/`.
    let manifest_text = String::from_utf8(manifest_bytes).unwrap();
    for forbidden in [
        "PRIVATE_EVIDENCE_SUMMARY_DO_NOT_LEAK",
        "PRIVATE_APPROVAL_REASON_DO_NOT_LEAK",
        "PRIVATE_HOLD_REASON_DO_NOT_LEAK",
        "PRIVATE_LEAD_NOTE_DO_NOT_LEAK",
        "BindScriptFunc_Unique",
        "LoadGameArchive_Unique",
        proj_s,
    ] {
        assert!(
            !manifest_text.contains(forbidden),
            "manifest.json leaked private token '{forbidden}'"
        );
        assert!(
            !table_bytes
                .windows(forbidden.len())
                .any(|w| w == forbidden.as_bytes()),
            "table.shrt leaked private token '{forbidden}'"
        );
    }

    // 4. `dev/anchors.json` validates as a clean `AnchorTable` ready for next-patch migration.
    let dev_dir = out_r1.join("dev");
    let anchors: AnchorTable =
        serde_json::from_slice(&fs::read(dev_dir.join("anchors.json")).unwrap()).unwrap();
    anchors.validate().expect("dev/anchors.json must validate");
    assert_eq!(anchors.anchors.len(), 3);
    assert_eq!(
        anchors.builds[&pe.build].offsets["jackpot.reflection_table"].0,
        pe.global_rtti
    );
    assert_eq!(
        anchors.builds[&pe.build].offsets["jackpot.script_registry"].0,
        pe.fn_script
    );

    // 5. `dev/summary.md`, `dev/sdk.rs`, `dev/sdk.h` contain expected constants and exclude Lead goals.
    let summary = fs::read_to_string(dev_dir.join("summary.md")).unwrap();
    assert!(summary.contains(&pe.build));
    assert!(summary.contains("jackpot.reflection_table"));
    assert!(summary.contains("core.save_load"));

    let sdk_rs = fs::read_to_string(dev_dir.join("sdk.rs")).unwrap();
    assert!(sdk_rs.contains("pub const LIBRARY: &str = \"demo.rich\";"));
    assert!(sdk_rs.contains("pub const JACKPOT_REFLECTION_TABLE: u32 ="));
    assert!(!sdk_rs.contains("CORE_FRAME_TICK"));

    let sdk_h = fs::read_to_string(dev_dir.join("sdk.h")).unwrap();
    assert!(sdk_h.contains("#define SH_LIBRARY \"demo.rich\""));
    assert!(sdk_h.contains("#define SH_ID_JACKPOT_SCRIPT_REGISTRY"));
    assert!(sdk_h.contains("#define SH_RVA_CORE_ASSET_LOADER"));
    assert!(!sdk_h.contains("CORE_FRAME_TICK"));

    // 6. Release 2 chaining with `--parent` passes `Package::open_parent`.
    let out_r2 = tmp.path().join("export-r2");
    let rep2 = run_cli(&[
        "goals",
        "export",
        "--project",
        proj_s,
        "--out",
        out_r2.to_str().unwrap(),
        "--exe",
        exe_s,
        "--library",
        "demo.rich",
        "--release",
        "2",
        "--parent",
        dist_dir.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(rep2["release"], 2);
    assert_eq!(rep2["parent_sha256"], rep1["manifest_sha256"]);
}

#[test]
fn cli_goals_depend_and_ready_only_enforce_dag() {
    let pe = build_rich_autosig_pe();
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("game");
    let project = tmp.path().join("project");
    let exe_path = root.join("rich.exe");
    fs::create_dir_all(&root).unwrap();
    fs::write(&exe_path, &pe.bytes).unwrap();

    let mut opts = Options {
        root: root.clone(),
        out: project.clone(),
        ..Options::default()
    };
    opts.index.exe_only = true;
    opts.index.exe = Some(exe_path.clone());
    run(&opts, || false, |_| {}).unwrap();

    let bin = env!("CARGO_BIN_EXE_sledgehammer-discover");
    let proj_s = project.to_str().unwrap();
    let exe_s = exe_path.to_str().unwrap();

    // Add a custom goal depending on `jackpot.reflection_table`.
    let add = Command::new(bin)
        .args([
            "goals",
            "add-custom",
            "--project",
            proj_s,
            "--goal",
            "custom.player_health",
            "--title",
            "Player health offset",
            "--kind",
            "field_offset",
            "--depends-on",
            "jackpot.reflection_table",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(add.status.success(), "{add:?}");
    let counts: Value = serde_json::from_slice(&add.stdout).unwrap();
    assert_eq!(counts["blocked"], 1, "{counts}");

    // Creating a cycle via `goals depend` must fail closed.
    let cycle = Command::new(bin)
        .args([
            "goals",
            "depend",
            "--project",
            proj_s,
            "--goal",
            "jackpot.reflection_table",
            "--depends-on",
            "custom.player_health",
        ])
        .output()
        .unwrap();
    assert!(!cycle.status.success());

    // Plain-text `goals list` reports `blocked=1` and `[blocked: jackpot.reflection_table]`,
    // while `--ready-only` hides the blocked goal.
    let list_all = Command::new(bin)
        .args(["goals", "list", "--project", proj_s])
        .output()
        .unwrap();
    assert!(list_all.status.success());
    let list_all_out = String::from_utf8_lossy(&list_all.stdout);
    assert!(list_all_out.contains("blocked=1"), "{list_all_out}");
    assert!(
        list_all_out.contains("[blocked: jackpot.reflection_table]"),
        "{list_all_out}"
    );

    let list_ready = Command::new(bin)
        .args(["goals", "list", "--project", proj_s, "--ready-only"])
        .output()
        .unwrap();
    assert!(list_ready.status.success());
    let list_ready_out = String::from_utf8_lossy(&list_ready.stdout);
    assert!(
        !list_ready_out.contains("custom.player_health"),
        "blocked goal must be omitted with --ready-only: {list_ready_out}"
    );

    // Proposing a verified lead on `jackpot.reflection_table` unblocks `custom.player_health`
    // and populates `prerequisites[0].candidate_rva` in `goals brief`.
    let prop = Command::new(bin)
        .args([
            "goals",
            "propose",
            "--project",
            proj_s,
            "--goal",
            "jackpot.reflection_table",
            "--kind",
            "data",
            "--rva",
            &format!("0x{:X}", pe.global_rtti),
            "--exe",
            exe_s,
            "--auto-sig",
            "--evidence-kind",
            "static_anchor",
            "--source-ref",
            &format!("fn:0x{:08X}", pe.fn_init_rtti),
            "--summary",
            "Singleton global written by fn_init_rtti",
            "--counterevidence",
            "Checked remaining data section globals; no other function writes this singleton address.",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(prop.status.success(), "{prop:?}");

    let brief = Command::new(bin)
        .args([
            "goals",
            "brief",
            "--project",
            proj_s,
            "--goal",
            "custom.player_health",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(brief.status.success(), "{brief:?}");
    let brief_json: Value = serde_json::from_slice(&brief.stdout).unwrap();
    assert_eq!(brief_json["blocked_by"], json!([]), "{brief_json}");
    assert_eq!(
        brief_json["prerequisites"][0]["id"],
        "jackpot.reflection_table"
    );
    assert_eq!(
        brief_json["prerequisites"][0]["candidate_rva"],
        format!("0x{:X}", pe.global_rtti)
    );

    // Clearing dependencies via `goals depend --clear` succeeds.
    let cleared = Command::new(bin)
        .args([
            "goals",
            "depend",
            "--project",
            proj_s,
            "--goal",
            "custom.player_health",
            "--clear",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(cleared.status.success(), "{cleared:?}");
    let cat = load_from_project(&project).unwrap().unwrap();
    assert!(cat
        .get("custom.player_health")
        .unwrap()
        .depends_on
        .is_empty());
}

#[test]
fn goals_decompile_caches_receipts_redacts_and_attaches_static_evidence() {
    use sledgehammer_discover::{
        ghidra::{embedded_exporter_sha256, ToolchainIdentity, DEFAULT_PROVIDER},
        goals_ops::{GoalWorkspace, GoalWorkspaceConfig, DECOMPILE_RECEIPT_SCHEMA},
        structure_v2::{
            AccessKind, BatchSettings, CallHypothesis, FunctionHypothesis,
            FunctionSignatureHypothesis, FunctionStatus, OwnerHypothesis, OwnerKind,
            ParamSignature, SiteHypothesis, StructureBatch, ValueKind, STRUCTURE_V2_SCHEMA,
        },
    };

    let pe = build_rich_autosig_pe();
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("game");
    let project = tmp.path().join("project");
    let exe_path = root.join("rich.exe");
    fs::create_dir_all(&root).unwrap();
    fs::write(&exe_path, &pe.bytes).unwrap();

    let mut opts = Options {
        root: root.clone(),
        out: project.clone(),
        ..Options::default()
    };
    opts.index.exe_only = true;
    opts.index.exe = Some(exe_path.clone());
    run(&opts, || false, |_| {}).unwrap();

    // 1. Workspace without --exe fails closed.
    let mut ws_no_exe = GoalWorkspace::open(GoalWorkspaceConfig::offline(project.clone())).unwrap();
    let no_exe_err = ws_no_exe
        .decompile_target(&json!({ "rva": format!("0x{:X}", pe.fn_script) }))
        .unwrap_err();
    assert!(no_exe_err.contains("--exe"), "{no_exe_err}");

    let identity = ToolchainIdentity {
        provider: DEFAULT_PROVIDER.to_owned(),
        tool_version: "12.2-test".to_owned(),
        jdk_version: "25.0-test".to_owned(),
        exporter_sha256: embedded_exporter_sha256(),
    };
    let build_hex = pe.build.clone();
    let fn_rva = pe.fn_script;
    let callee_rva = pe.fn_asset;
    let make_batch = move |targets: &[sledgehammer_discover::ghidra::TargetRequest],
                           decompile_opts: &sledgehammer_discover::ghidra::DecompileOptions,
                           id: &ToolchainIdentity|
          -> Result<StructureBatch, String> {
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].rva, fn_rva);
        assert_eq!(decompile_opts.analysis_mode, "targeted");
        Ok(StructureBatch {
            schema: STRUCTURE_V2_SCHEMA.to_owned(),
            build: build_hex.clone(),
            image_base: 0x1_4000_0000,
            provider: id.provider.clone(),
            tool_version: id.tool_version.clone(),
            jdk_version: id.jdk_version.clone(),
            exporter_sha256: id.exporter_sha256.clone(),
            settings: BatchSettings {
                decompile_timeout_secs: decompile_opts.decompile_timeout_secs,
                max_functions: decompile_opts.max_functions,
                analysis_mode: decompile_opts.analysis_mode.clone(),
                simplify_style: "decompile".to_owned(),
                c_output: false,
            },
            functions: vec![FunctionHypothesis {
                entry_rva: fn_rva,
                status: FunctionStatus::Ok,
                reason: None,
                decompile_ms: Some(42),
                sites: vec![SiteHypothesis {
                    site_rva: fn_rva + 4,
                    access: AccessKind::Write,
                    width: 4,
                    value_kind: ValueKind::Int,
                    owner: OwnerHypothesis {
                        kind: OwnerKind::RttiThis,
                        index: Some(0),
                        global_rva: None,
                        type_name: Some("SyntheticSecretScriptHost".to_owned()),
                        evidence: "rtti_this".to_owned(),
                    },
                    deref_path: Vec::new(),
                    offset: 0x28,
                    indexed: false,
                    alternatives: Vec::new(),
                    limitations: Vec::new(),
                }],
                calls: vec![CallHypothesis {
                    site_rva: fn_rva + 10,
                    callee_rva: Some(callee_rva),
                    indirect: false,
                    arg_flows: Vec::new(),
                }],
                signature: Some(FunctionSignatureHypothesis {
                    calling_convention: "__fastcall".to_owned(),
                    param_count: 2,
                    params: vec![
                        ParamSignature {
                            index: 0,
                            storage: "RCX".to_owned(),
                            size: 8,
                            kind: "pointer".to_owned(),
                        },
                        ParamSignature {
                            index: 1,
                            storage: "RDX".to_owned(),
                            size: 4,
                            kind: "int".to_owned(),
                        },
                    ],
                    return_storage: "RAX".to_owned(),
                    return_size: 4,
                    return_kind: "int".to_owned(),
                    mutates_memory: true,
                }),
                limitations: Vec::new(),
            }],
        })
    };

    let mut cfg = GoalWorkspaceConfig::offline(project.clone());
    cfg.exe_path = Some(exe_path.clone());
    let mut ws = GoalWorkspace::open(cfg).unwrap();

    // A receipt attaches only to the candidate it checked, so the goal gets one first.
    let function_candidate = |rva: u32| GoalCandidate {
        kind: TargetKind::Function,
        rva: Some(rva),
        fn_rva: None,
        signatures: Vec::new(),
        contract: None,
        field_spec: None,
        icf_shared: false,
        hook_mechanism: None,
        verified_build: None,
        verification_errors: Vec::new(),
        counterevidence: None,
    };
    let propose = |goal: &str, rva: u32| {
        let (mut cat, _) = open_or_init_project(&project).unwrap();
        cat.propose_lead(
            goal,
            function_candidate(rva),
            vec![ev(
                &format!("ev-{goal}"),
                EvidenceKind::StaticAnchor,
                EvidenceStance::Supporting,
                "Proposed from the registration calls",
                &format!("fn:0x{rva:08X}"),
                &pe.build,
            )],
        )
        .unwrap();
        save_to_project(&project, &cat).unwrap();
    };
    propose("jackpot.script_registry", fn_rva);

    // 2. Cold run executes once, caches under project-relative `structure/v2/...`, and attaches
    //    static `ghidra_pcode` evidence to `jackpot.script_registry` without promoting the Lead.
    let mut exec_count = 0usize;
    let cold = ws
        .decompile_target_with_executor(
            &json!({
                "rva": format!("0x{fn_rva:X}"),
                "goal_id": "jackpot.script_registry"
            }),
            &identity,
            |targets, opts, id| {
                exec_count += 1;
                make_batch(targets, opts, id)
            },
        )
        .unwrap();
    assert_eq!(exec_count, 1);
    assert_eq!(cold["schema"], DECOMPILE_RECEIPT_SCHEMA);
    assert_eq!(cold["c_output"], false);
    assert_eq!(cold["cache_hit"], false);
    assert_eq!(cold["executed"], true);
    let cache_path = cold["cache_path"].as_str().unwrap();
    assert!(
        cache_path.starts_with("structure/v2/") && cache_path.ends_with(".json"),
        "cache_path must be project-relative: {cache_path}"
    );
    let sha1 = cold["receipt_sha256"].as_str().unwrap().to_owned();
    assert_eq!(sha1.len(), 64);
    assert_eq!(cold["goal_attachment"]["attached"], true);
    assert_eq!(cold["goal_attachment"]["evidence_kind"], "ghidra_pcode");
    assert_eq!(
        cold["goal_attachment"]["source_ref"],
        format!("structure_v2:0x{fn_rva:08X}")
    );
    assert_eq!(
        cold["function_summary"]["field_accesses"][0]["owner"]["type_name"],
        "SyntheticSecretScriptHost"
    );

    let cat = load_from_project(&project).unwrap().unwrap();
    let goal = cat.get("jackpot.script_registry").unwrap();
    assert_eq!(goal.status, GoalStatus::Lead);
    assert!(goal
        .evidence
        .iter()
        .any(|e| e.kind == EvidenceKind::GhidraPcode
            && e.source_ref == format!("structure_v2:0x{fn_rva:08X}")));

    // 3. Warm cache hit does NOT re-invoke the executor and yields identical receipt_sha256.
    let warm = ws
        .decompile_target_with_executor(
            &json!({ "rva": format!("0x{fn_rva:X}") }),
            &identity,
            |_, _, _| panic!("warm cache hit must not invoke Ghidra executor"),
        )
        .unwrap();
    assert_eq!(warm["cache_hit"], true);
    assert_eq!(warm["executed"], false);
    assert_eq!(warm["receipt_sha256"], sha1);

    // 3b. The same receipt attaches nothing to a goal with no candidate, or to one whose
    //     candidate is another function: no evidence, and no P-Code attempt is logged.
    let other = "jackpot.console_registrar";
    let mut decompile_for_other = || {
        ws.decompile_target_with_executor(
            &json!({ "rva": format!("0x{fn_rva:X}"), "goal_id": other }),
            &identity,
            |_, _, _| panic!("warm cache hit must not invoke Ghidra executor"),
        )
        .unwrap()
    };
    let no_candidate = decompile_for_other();
    assert_eq!(no_candidate["goal_attachment"]["attached"], false);
    assert!(no_candidate["goal_attachment"]["reason"]
        .as_str()
        .unwrap()
        .contains("no candidate"));
    propose(other, callee_rva);
    let elsewhere = decompile_for_other();
    assert_eq!(elsewhere["goal_attachment"]["attached"], false);
    assert!(elsewhere["goal_attachment"]["reason"]
        .as_str()
        .unwrap()
        .contains(&format!("0x{fn_rva:X} is not goal '{other}''s candidate")));
    let cat = load_from_project(&project).unwrap().unwrap();
    assert!(cat
        .get(other)
        .unwrap()
        .evidence
        .iter()
        .all(|e| e.kind != EvidenceKind::GhidraPcode));
    let pcode: Vec<_> = read_replications(&project)
        .unwrap()
        .into_iter()
        .filter(|r| r.strategy == ReplicationStrategy::GhidraPcode)
        .collect();
    assert_eq!(pcode.len(), 1, "{pcode:?}");
    assert_eq!(pcode[0].goal_id, "jackpot.script_registry");
    assert_eq!(pcode[0].candidate_rva, Some(fn_rva));
    assert_eq!(pcode[0].checked_rva, Some(fn_rva));

    // 4. Redacted workspace serves warm cache hit while masking owner type_name.
    let mut redact_cfg = GoalWorkspaceConfig::offline(project.clone());
    redact_cfg.exe_path = Some(exe_path.clone());
    redact_cfg.redact = true;
    let mut ws_redacted = GoalWorkspace::open(redact_cfg).unwrap();
    let redacted = ws_redacted
        .decompile_target_with_executor(
            &json!({ "rva": format!("0x{fn_rva:X}") }),
            &identity,
            |_, _, _| panic!("redacted warm hit must not invoke Ghidra executor"),
        )
        .unwrap();
    assert_eq!(redacted["redacted"], true);
    assert_eq!(redacted["cache_hit"], true);
    assert_eq!(redacted["receipt_sha256"], sha1);
    assert!(
        !redacted.to_string().contains("SyntheticSecretScriptHost"),
        "redacted receipt leaked owner type_name: {redacted}"
    );
    assert_eq!(
        redacted["function_summary"]["field_accesses"][0]["offset"],
        0x28
    );

    // 5. CLI `--help`, missing `--exe`, and empty `--tools-dir` fail closed with clear messages.
    let bin = env!("CARGO_BIN_EXE_sledgehammer-discover");
    let help = Command::new(bin)
        .args(["goals", "decompile", "--help"])
        .output()
        .unwrap();
    assert!(help.status.success());
    assert!(String::from_utf8_lossy(&help.stdout).contains("sledgehammer.decompile-receipt/1"));

    let empty_tools = tmp.path().join("empty-tools");
    fs::create_dir_all(&empty_tools).unwrap();
    let missing_tc = Command::new(bin)
        .args([
            "goals",
            "decompile",
            "--project",
            project.to_str().unwrap(),
            "--exe",
            exe_path.to_str().unwrap(),
            "--rva",
            &format!("0x{fn_rva:X}"),
            "--tools-dir",
            empty_tools.to_str().unwrap(),
            "--json",
        ])
        .env_remove("SLEDGEHAMMER_GHIDRA_HOME")
        .env_remove("SLEDGEHAMMER_JAVA_HOME")
        .env_remove("GHIDRA_INSTALL_DIR")
        .env_remove("JAVA_HOME")
        .output()
        .unwrap();
    assert!(!missing_tc.status.success());
    let stderr = String::from_utf8_lossy(&missing_tc.stderr);
    assert!(
        stderr.contains("Ghidra") || stderr.contains("toolchain"),
        "expected actionable toolchain message, got: {stderr}"
    );
}

#[test]
fn cli_goals_sync_preview_and_apply_commit_branch_only_and_fail_closed() {
    #[cfg(unix)]
    fn write_stub_checker(dir: &Path, script_body: &str) -> std::path::PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join("mini-checker");
        fs::write(&path, format!("#!/usr/bin/env python3\n{script_body}")).unwrap();
        let mut perms = fs::metadata(&path).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&path, perms).unwrap();
        path
    }

    #[cfg(windows)]
    fn write_stub_checker(dir: &Path, script_body: &str) -> std::path::PathBuf {
        let py = dir.join("mini_checker.py");
        fs::write(&py, script_body).unwrap();
        let bat = dir.join("mini-checker.cmd");
        fs::write(&bat, format!("@python \"{}\" %*\r\n", py.display())).unwrap();
        bat
    }

    fn git(cwd: &Path, args: &[&str]) -> String {
        let out = Command::new("git")
            .current_dir(cwd)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    }

    const STUB_CHECKER: &str = r#"
import hashlib, json, os, sys

args = sys.argv[1:]
assert args[0] == "sync-preview" and args[1] == "--json", args
opts = {}
i = 2
while i < len(args):
    opts[args[i]] = args[i + 1]
    i += 2

baseline_bytes = open(opts["--baseline"], "rb").read()
baseline_sha = hashlib.sha256(baseline_bytes).hexdigest()
manifest_bytes = open(os.path.join(opts["--package"], "manifest.json"), "rb").read()
payload_bytes = open(os.path.join(opts["--package"], "table.shrt"), "rb").read()
manifest = json.loads(manifest_bytes)
manifest_sha = hashlib.sha256(manifest_bytes).hexdigest()
payload_sha = hashlib.sha256(payload_bytes).hexdigest()
assert manifest_sha == opts["--manifest-sha256"]
assert "--field-specs" not in opts and "--field-specs-sha256" not in opts

table = json.loads(baseline_bytes)
table["table_version"] = table.get("table_version", 1) + 1
table["builds"][manifest["build"]] = {
    "offsets": {s["key"]: s["id"] for s in manifest["symbols"] if s["status"] == "available"},
    "held": [s["key"] for s in manifest["symbols"] if s["status"] != "available"],
}
candidate_bytes = (json.dumps(table, indent=2, sort_keys=True) + "\n").encode("utf-8")
with open(opts["--out-candidate"], "wb") as f:
    f.write(candidate_bytes)
candidate_sha = hashlib.sha256(candidate_bytes).hexdigest()

summary = {
    "schema": "sledgehammer.sync-preview/1",
    "protocol": "package-sync-v1",
    "framework": "mini-ext",
    "library": manifest["library"],
    "build": manifest["build"],
    "release": manifest["release"],
    "manifest_sha256": manifest_sha,
    "payload_sha256": payload_sha,
    "baseline_sha256": baseline_sha,
    "candidate_sha256": candidate_sha,
    "table_revision": table["table_version"],
    "min_reader": 1,
    "diff": {
        "added": [s["key"] for s in manifest["symbols"] if s["status"] == "available"],
        "moved": [],
        "restored": [],
        "held": [s["key"] for s in manifest["symbols"] if s["status"] != "available"],
        "unchanged": [],
    },
    "warnings": [],
}
print(json.dumps(summary))
"#;

    let pe = build_rich_autosig_pe();
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("game");
    let project = tmp.path().join("project");
    let exe_path = root.join("MiniRpg.exe");
    fs::create_dir_all(&root).unwrap();
    fs::write(&exe_path, &pe.bytes).unwrap();

    let mut opts = Options {
        root: root.clone(),
        out: project.clone(),
        ..Options::default()
    };
    opts.index.exe_only = true;
    opts.index.exe = Some(exe_path.clone());
    run(&opts, || false, |_| {}).unwrap();

    let bin = env!("CARGO_BIN_EXE_sledgehammer-discover");
    let proj_s = project.to_str().unwrap();
    let exe_s = exe_path.to_str().unwrap();

    // Verify help output works for both subcommands.
    for sub in ["sync-preview", "sync-apply"] {
        let help = Command::new(bin)
            .args(["goals", sub, "--help"])
            .output()
            .unwrap();
        assert!(help.status.success());
        assert!(String::from_utf8_lossy(&help.stdout).contains("Usage:"));
    }

    // Propose with --auto-sig and approve one verified goal.
    let prop = Command::new(bin)
        .args([
            "goals",
            "propose",
            "--project",
            proj_s,
            "--goal",
            "jackpot.script_registry",
            "--kind",
            "function",
            "--rva",
            &format!("0x{:X}", pe.fn_script),
            "--exe",
            exe_s,
            "--auto-sig",
            "--evidence-kind",
            "static_anchor",
            "--source-ref",
            &format!("fn:0x{:08X}", pe.fn_script),
            "--summary",
            "Verified script registry function on MiniRpg",
            "--counterevidence",
            "Checked sibling fn_asset; it loads archive strings instead of BindScriptFunc_Unique.",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(prop.status.success(), "{prop:?}");
    let app = Command::new(bin)
        .args([
            "goals",
            "approve",
            "--project",
            proj_s,
            "--exe",
            exe_s,
            "--goal",
            "jackpot.script_registry",
            "--reason",
            "Verified on synthetic MiniRpg build",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(app.status.success(), "{app:?}");

    // Create a clean synthetic framework git repo with sledgehammer.toml + baseline table.
    let fw_repo = tmp.path().join("mini-ext-repo");
    fs::create_dir_all(fw_repo.join("data/addrlib")).unwrap();
    fs::write(
        fw_repo.join("sledgehammer.toml"),
        r#"schema = 1
id = "mini-ext"
name = "Mini EXT"

[[profiles]]
id = "mini-rpg"
title = "Mini RPG"
exe = "MiniRpg.exe"

[profiles.sync]
protocol = "package-sync-v1"
library = "minirpg.core"
table_path = "data/addrlib/minirpg-ids.json"
branch_prefix = "sledgehammer"
"#,
    )
    .unwrap();
    let baseline =
        json!({"format": 1, "game": "minirpg", "table_version": 1, "ids": {}, "builds": {}})
            .to_string();
    fs::write(fw_repo.join("data/addrlib/minirpg-ids.json"), &baseline).unwrap();
    git(&fw_repo, &["init", "-b", "main"]);
    git(&fw_repo, &["config", "user.name", "Sledgehammer CLI Test"]);
    git(&fw_repo, &["config", "user.email", "test@example.invalid"]);
    git(&fw_repo, &["add", "."]);
    git(&fw_repo, &["commit", "-m", "initial baseline"]);
    let main_before = git(&fw_repo, &["rev-parse", "refs/heads/main"])
        .trim()
        .to_owned();

    let checker_dir = tmp.path().join("bin");
    fs::create_dir_all(&checker_dir).unwrap();
    let checker = write_stub_checker(&checker_dir, STUB_CHECKER);

    // 1. UTF-8 BOM baseline fails closed with an actionable PowerShell hint.
    fs::write(
        fw_repo.join("data/addrlib/minirpg-ids.json"),
        format!("\u{FEFF}{baseline}"),
    )
    .unwrap();
    let bom_out = Command::new(bin)
        .args([
            "goals",
            "sync-preview",
            "--project",
            proj_s,
            "--exe",
            exe_s,
            "--framework",
            fw_repo.to_str().unwrap(),
            "--checker",
            checker.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(!bom_out.status.success());
    assert!(
        String::from_utf8_lossy(&bom_out.stderr).contains("UTF-8 BOM"),
        "{bom_out:?}"
    );
    git(
        &fw_repo,
        &["checkout", "--", "data/addrlib/minirpg-ids.json"],
    );

    // 2. Clean Stage 1 preview writes receipt inside <project>/sync-stage/ and keeps checkout clean.
    let preview_out = Command::new(bin)
        .args([
            "goals",
            "sync-preview",
            "--project",
            proj_s,
            "--exe",
            exe_s,
            "--framework",
            fw_repo.to_str().unwrap(),
            "--checker",
            checker.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        preview_out.status.success(),
        "sync-preview failed: {}",
        String::from_utf8_lossy(&preview_out.stderr)
    );
    let preview_json: Value = serde_json::from_slice(&preview_out.stdout).unwrap();
    assert_eq!(preview_json["schema"], "sledgehammer.sync-receipt/1");
    assert_eq!(preview_json["protocol"], "package-sync-v1");
    assert_eq!(
        preview_json["preview"]["diff"]["added"],
        json!(["jackpot.script_registry"])
    );
    let preview_path = preview_json["preview_path"].as_str().unwrap().to_owned();
    assert!(Path::new(&preview_path).is_file());
    assert_eq!(
        git(
            &fw_repo,
            &["status", "--porcelain", "--untracked-files=all"]
        )
        .trim(),
        ""
    );

    // 3. Receipt copied outside `<project>/sync-stage/` is rejected by `sync-apply`.
    let external_receipt = tmp.path().join("forged-preview.json");
    fs::copy(&preview_path, &external_receipt).unwrap();
    let bad_receipt = Command::new(bin)
        .args([
            "goals",
            "sync-apply",
            "--project",
            proj_s,
            "--preview",
            external_receipt.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(!bad_receipt.status.success());

    // 4. Clean Stage 2 apply commits ONLY `data/addrlib/minirpg-ids.json` on a new branch,
    //    leaving `main` untouched and the working tree clean.
    let apply_out = Command::new(bin)
        .args([
            "goals",
            "sync-apply",
            "--project",
            proj_s,
            "--preview",
            &preview_path,
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        apply_out.status.success(),
        "sync-apply failed: {}",
        String::from_utf8_lossy(&apply_out.stderr)
    );
    let applied: Value = serde_json::from_slice(&apply_out.stdout).unwrap();
    let branch = applied["branch"].as_str().unwrap();
    assert!(branch.starts_with("sledgehammer/r1-"), "{applied}");
    assert_eq!(
        git(&fw_repo, &["symbolic-ref", "--short", "HEAD"]).trim(),
        branch
    );
    assert_eq!(
        git(&fw_repo, &["rev-parse", "refs/heads/main"]).trim(),
        main_before
    );
    assert_eq!(
        git(
            &fw_repo,
            &["diff-tree", "--no-commit-id", "--name-only", "-r", "HEAD"]
        )
        .trim(),
        "data/addrlib/minirpg-ids.json"
    );
    assert_eq!(
        git(
            &fw_repo,
            &["status", "--porcelain", "--untracked-files=all"]
        )
        .trim(),
        ""
    );

    // 5. Re-applying the same receipt fails closed.
    let second_apply = Command::new(bin)
        .args([
            "goals",
            "sync-apply",
            "--project",
            proj_s,
            "--preview",
            &preview_path,
        ])
        .output()
        .unwrap();
    assert!(!second_apply.status.success());
}

#[test]
fn cli_skill_install_status_and_print_work_atomically_without_bom() {
    let bin = env!("CARGO_BIN_EXE_sledgehammer-discover");
    let tmp = tempfile::tempdir().unwrap();
    let dest = tmp.path().join("custom-skill");
    let dest_s = dest.to_str().unwrap();

    // 1. `skill --help` exits 0 and prints subcommands.
    let help = Command::new(bin)
        .args(["skill", "--help"])
        .output()
        .unwrap();
    assert!(help.status.success(), "{help:?}");
    let help_text = String::from_utf8(help.stdout).unwrap();
    assert!(help_text.contains("skill install"), "{help_text}");
    assert!(help_text.contains("skill status"), "{help_text}");
    assert!(help_text.contains("skill print"), "{help_text}");

    // 2. `skill status` before install reports missing.
    let status_before_out = Command::new(bin)
        .args(["skill", "status", "--dir", dest_s, "--json"])
        .output()
        .unwrap();
    assert!(status_before_out.status.success(), "{status_before_out:?}");
    let status_before: Value = serde_json::from_slice(&status_before_out.stdout).unwrap();
    assert_eq!(status_before["installed"], false);
    assert_eq!(status_before["up_to_date"], false);

    // 3. Fresh install writes all 3 files without UTF-8 BOM.
    let install_out = Command::new(bin)
        .args(["skill", "install", "--dir", dest_s, "--json"])
        .output()
        .unwrap();
    assert!(
        install_out.status.success(),
        "skill install failed: {}",
        String::from_utf8_lossy(&install_out.stderr)
    );
    let install_json: Value = serde_json::from_slice(&install_out.stdout).unwrap();
    assert_eq!(
        install_json["written"],
        json!(["SKILL.md", "reference.md", "examples.md"])
    );
    assert_eq!(install_json["unchanged"], json!([]));
    for name in ["SKILL.md", "reference.md", "examples.md"] {
        let bytes = fs::read(dest.join(name)).unwrap();
        assert!(!bytes.starts_with(&[0xEF, 0xBB, 0xBF]), "{name} had BOM");
        assert!(!bytes.is_empty(), "{name} empty");
    }

    // 4. Idempotent re-run writes nothing, and `skill status` reports up_to_date.
    let rerun_out = Command::new(bin)
        .args(["skill", "install", "--dir", dest_s, "--json"])
        .output()
        .unwrap();
    assert!(rerun_out.status.success(), "{rerun_out:?}");
    let rerun_json: Value = serde_json::from_slice(&rerun_out.stdout).unwrap();
    assert_eq!(rerun_json["written"], json!([]));
    assert_eq!(
        rerun_json["unchanged"],
        json!(["SKILL.md", "reference.md", "examples.md"])
    );

    let status_after_out = Command::new(bin)
        .args(["skill", "status", "--dir", dest_s, "--json"])
        .output()
        .unwrap();
    assert!(status_after_out.status.success(), "{status_after_out:?}");
    let status_after: Value = serde_json::from_slice(&status_after_out.stdout).unwrap();
    assert_eq!(status_after["installed"], true);
    assert_eq!(status_after["up_to_date"], true);

    // 5. Modifying one file causes install without --force to fail closed, and --force restores it.
    fs::write(dest.join("examples.md"), "local custom notes\n").unwrap();
    let refused = Command::new(bin)
        .args(["skill", "install", "--dir", dest_s])
        .output()
        .unwrap();
    assert!(!refused.status.success());
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("--force"),
        "{refused:?}"
    );

    let forced_out = Command::new(bin)
        .args(["skill", "install", "--dir", dest_s, "--force", "--json"])
        .output()
        .unwrap();
    assert!(forced_out.status.success(), "{forced_out:?}");
    let forced_json: Value = serde_json::from_slice(&forced_out.stdout).unwrap();
    assert_eq!(forced_json["written"], json!(["examples.md"]));

    // 6. Combining --dir with --target or --global fails closed.
    let conflict = Command::new(bin)
        .args(["skill", "install", "--dir", dest_s, "--target", "claude"])
        .output()
        .unwrap();
    assert!(!conflict.status.success());

    // 7. `skill print` outputs SKILL.md by default and supports `--file` + `--json`.
    let print_default = Command::new(bin).args(["skill", "print"]).output().unwrap();
    assert!(print_default.status.success(), "{print_default:?}");
    let skill_md = String::from_utf8(print_default.stdout).unwrap();
    assert!(skill_md.starts_with("---\nname: sledgehammer\n"));

    let print_examples = Command::new(bin)
        .args(["skill", "print", "--file", "examples.md", "--json"])
        .output()
        .unwrap();
    assert!(print_examples.status.success(), "{print_examples:?}");
    let examples_json: Value = serde_json::from_slice(&print_examples.stdout).unwrap();
    assert_eq!(examples_json["name"], "examples.md");
    assert!(examples_json["content"]
        .as_str()
        .unwrap()
        .contains("MiniRpg.exe"));
}

#[test]
fn cli_goals_hitl_judge_self_replication_wait_and_individual_approval() {
    use std::thread;
    use std::time::Duration;

    let pe = build_rich_autosig_pe();
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("game");
    let project = tmp.path().join("project");
    let exe_path = root.join("rich.exe");
    fs::create_dir_all(&root).unwrap();
    fs::write(&exe_path, &pe.bytes).unwrap();

    let mut opts = Options {
        root: root.clone(),
        out: project.clone(),
        ..Options::default()
    };
    opts.index.exe_only = true;
    opts.index.exe = Some(exe_path.clone());
    run(&opts, || false, |_| {}).unwrap();

    let (mut catalog, _) = open_or_init_project(&project).unwrap();
    catalog.add_starter_pack(StarterPackId::CoreFramework);
    save_to_project(&project, &catalog).unwrap();

    let bin = env!("CARGO_BIN_EXE_sledgehammer-discover");
    let proj_s = project.to_str().unwrap();
    let exe_s = exe_path.to_str().unwrap();
    let run_cli = |args: &[&str]| -> Value {
        let out = Command::new(bin).args(args).output().unwrap();
        assert!(
            out.status.success(),
            "cmd {:?} failed:\nstdout={}\nstderr={}",
            args,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    };

    // Propose a single-signature verified Lead on `core.frame_tick` (only 1 road -> NeedsSelfReplication!).
    let img = sledgehammer_scan::PeImage::from_file_bytes(&pe.bytes).unwrap();
    let sig_bytes = img.read(sledgehammer_scan::Rva(pe.fn_console), 16).unwrap();
    let pat_str = sig_bytes
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(" ");
    let sig_json = json!({ "kind": "pattern", "pattern": pat_str, "offset": 0 }).to_string();
    let _ = run_cli(&[
        "goals",
        "propose",
        "--project",
        proj_s,
        "--goal",
        "core.frame_tick",
        "--kind",
        "function",
        "--rva",
        &format!("0x{:X}", pe.fn_console),
        "--sig",
        &sig_json,
        "--evidence-kind",
        "static_anchor",
        "--source-ref",
        &format!("fn:0x{:08X}", pe.fn_console),
        "--summary",
        "Single pattern lead before self-replication",
        "--counterevidence",
        "Checked fn_script and fn_asset; neither matches the console tick pattern.",
        "--json",
    ]);
    let _ = run_cli(&[
        "goals",
        "verify",
        "--project",
        proj_s,
        "--exe",
        exe_s,
        "--goal",
        "core.frame_tick",
        "--json",
    ]);

    // 1. `goals judge` identifies `needs_self_replication`.
    let judged = run_cli(&[
        "goals",
        "judge",
        "--project",
        proj_s,
        "--goal",
        "core.frame_tick",
        "--json",
    ]);
    assert_eq!(
        judged["judgements"][0]["tier"], "needs_self_replication",
        "{judged}"
    );

    // 2. `goals approval-request` bounces with exit code 2 (does NOT pollute inbox!).
    let bounced = Command::new(bin)
        .args([
            "goals",
            "approval-request",
            "--project",
            proj_s,
            "--goal",
            "core.frame_tick",
            "--summary",
            "Trying to interrupt user before self-replication",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(bounced.status.code(), Some(2), "{bounced:?}");
    let bounced_json: Value = serde_json::from_slice(&bounced.stdout).unwrap();
    assert_eq!(bounced_json["outcome"], "bounced");
    assert_eq!(bounced_json["judgement"]["tier"], "needs_self_replication");

    // 3. A confirming self-replication logged through the CLI is the caller's claim: the judge
    //    lists it as an asserted road and never counts it, so the goal does not graduate.
    let evidence_ref = format!("fn:0x{:08X}", pe.fn_console);
    let replication_log = |by: Option<&str>| -> Vec<String> {
        let mut args = vec![
            "goals",
            "replication-log",
            "--project",
            proj_s,
            "--goal",
            "core.frame_tick",
            "--strategy",
            "rival_elimination",
            "--hypothesis",
            "Rival helpers should not reference the frame command anchor.",
            "--command",
            "goals inspect --rva 0x1000",
            "--outcome",
            "confirmed",
            "--summary",
            "Confirmed sole caller chain and excluded rival helper functions.",
            "--evidence-ref",
            &evidence_ref,
            "--json",
        ];
        if let Some(by) = by {
            args.extend(["--by", by]);
        }
        args.into_iter().map(str::to_owned).collect()
    };
    let rep_log = run_cli(
        &replication_log(None)
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>(),
    );
    assert_eq!(rep_log["attempt"]["attested_by"], "person:cli", "{rep_log}");
    assert_eq!(rep_log["attempt"]["recorded_by"], "person:cli", "{rep_log}");
    assert_eq!(
        rep_log["judgement"]["tier"], "needs_human_judgement",
        "{rep_log}"
    );
    assert_eq!(rep_log["judgement"]["corroboration_roads"], json!([]));
    assert_eq!(
        rep_log["judgement"]["asserted_roads"],
        json!(["evidence:static_anchor", "replication:rival_elimination"])
    );
    let agent_log = run_cli(
        &replication_log(Some("agent:claude-code"))
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>(),
    );
    assert_eq!(agent_log["attempt"]["attested_by"], "agent:claude-code");
    assert_eq!(
        agent_log["judgement"]["tier"], "needs_human_judgement",
        "{agent_log}"
    );

    // No CLI flag can claim a tool check or a model approval; nothing is written.
    let replications_path = project.join("approvals").join("replications.jsonl");
    let logged_before = fs::read_to_string(&replications_path).unwrap();
    for forged in [
        "tool:goals-verify@0.0.0",
        "auto:decompile",
        "model:claude-opus-5-5",
        "  Tool : goals-decompile@legacy ",
    ] {
        let out = Command::new(bin)
            .args(replication_log(Some(forged)))
            .output()
            .unwrap();
        assert!(!out.status.success(), "--by {forged:?} must be refused");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("--by refused"), "{forged:?}: {stderr}");
        assert!(
            stderr.contains("claims a tool check") || stderr.contains("claims a model approval"),
            "{forged:?}: {stderr}"
        );
    }
    let propose_forged = Command::new(bin)
        .args([
            "goals",
            "propose",
            "--project",
            proj_s,
            "--goal",
            "core.frame_tick",
            "--kind",
            "function",
            "--rva",
            &format!("0x{:X}", pe.fn_console),
            "--sig",
            &sig_json,
            "--source-ref",
            &evidence_ref,
            "--summary",
            "Forged tool attestation must be refused",
            "--counterevidence",
            "Checked fn_script and fn_asset; neither matches the console tick pattern.",
            "--by",
            "tool:goals-decompile@0.0.0",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(!propose_forged.status.success());
    assert!(String::from_utf8_lossy(&propose_forged.stderr).contains("claims a tool check"));
    assert_eq!(
        fs::read_to_string(&replications_path).unwrap(),
        logged_before
    );

    // The same kinds of check run by tool code count: two attested roads graduate the goal
    // to `needs_human_judgement`. (This simulates tool code; the CLI cannot write these.)
    for (strategy, tool) in [
        (ReplicationStrategy::RivalElimination, "fixture-rival-check"),
        (ReplicationStrategy::StructSlice, "fixture-struct-slice"),
    ] {
        record_replication_attempt(
            &project,
            NewReplicationAttempt {
                goal_id: "core.frame_tick".into(),
                strategy,
                hypothesis: "Rival helpers should not reference the frame command anchor.".into(),
                command: "fixture tool check".into(),
                outcome: ReplicationOutcome::Confirmed,
                summary: "Tool check confirmed the sole caller chain.".into(),
                evidence_refs: vec![evidence_ref.clone()],
                suggested_human_test: None,
                attested_by: Attestation::tool(tool, "1.0.0").unwrap(),
            },
        )
        .unwrap();
    }
    let judged = run_cli(&[
        "goals",
        "judge",
        "--project",
        proj_s,
        "--goal",
        "core.frame_tick",
        "--json",
    ]);
    let judgement = &judged["judgements"][0];
    assert_eq!(judgement["tier"], "needs_human_judgement", "{judged}");
    assert_eq!(
        judgement["corroboration_roads"],
        json!(["replication:struct_slice", "replication:rival_elimination"])
    );
    assert_eq!(
        judgement["asserted_roads"],
        json!(["evidence:static_anchor"])
    );
    assert_eq!(judgement["semantic_road_checked"], false);

    // No caller files a request as a model: model: labels are the Autopilot harness's alone.
    let requests_path = project.join("approvals").join("requests.jsonl");
    let requests_before = fs::read_to_string(&requests_path).ok();
    for forged in ["model:claude-opus-5-5", " MODEL : claude"] {
        let out = Command::new(bin)
            .args([
                "goals",
                "approval-request",
                "--project",
                proj_s,
                "--goal",
                "core.frame_tick",
                "--summary",
                "Frame tick corroborated by two tool-checked roads",
                "--by",
                forged,
                "--json",
            ])
            .output()
            .unwrap();
        assert!(!out.status.success(), "--by {forged:?} must be refused");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("claims a model approval"),
            "{forged:?}: {stderr}"
        );
    }
    assert_eq!(fs::read_to_string(&requests_path).ok(), requests_before);

    let queued = run_cli(&[
        "goals",
        "approval-request",
        "--project",
        proj_s,
        "--goal",
        "core.frame_tick",
        "--summary",
        "Frame tick corroborated by static anchor and rival elimination",
        "--testing-suggestion",
        "Compare active ticks with paused frames.",
        "--json",
    ]);
    assert_eq!(queued["outcome"], "queued");
    assert_eq!(queued["request"]["tier"], "needs_human_judgement");
    assert_eq!(queued["request"]["semantic_road_checked"], false);
    assert_eq!(
        queued["request"]["asserted_roads"],
        json!(["evidence:static_anchor"])
    );
    let req_id = queued["request"]["id"].as_str().unwrap().to_owned();

    // 4. `goals approvals --wait` blocks until another thread runs `goals approval-decide for this request`!
    let bin_bg = bin.to_owned();
    let proj_bg = proj_s.to_owned();
    let exe_bg = exe_s.to_owned();
    let id_bg = req_id.clone();
    let decider = thread::spawn(move || {
        thread::sleep(Duration::from_millis(250));
        let out = Command::new(&bin_bg)
            .args([
                "goals",
                "approval-decide",
                "--project",
                &proj_bg,
                "--request-id",
                &id_bg,
                "--decision",
                "approve",
                "--exe",
                &exe_bg,
                "--reason",
                "Reviewed frame tick on fixture build",
                "--json",
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "individual decision failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    });

    let waited = run_cli(&[
        "goals",
        "approvals",
        "--project",
        proj_s,
        "--request-id",
        &req_id,
        "--wait",
        "--timeout-secs",
        "10",
        "--json",
    ]);
    decider.join().unwrap();
    assert_eq!(waited["timed_out"], false, "{waited}");
    assert_eq!(
        waited["queue"]["decided"][0]["decision"]["decision"],
        "approved"
    );

    // Verify `goals.json` now shows Approved and `approvals/requests.jsonl` & `decisions.jsonl` have no UTF-8 BOM.
    let (final_cat, _) = open_or_init_project(&project).unwrap();
    assert_eq!(
        final_cat.get("core.frame_tick").unwrap().status,
        sledgehammer_discover::goals::GoalStatus::Approved
    );
    for file in ["replications.jsonl", "requests.jsonl", "decisions.jsonl"] {
        let raw = fs::read(project.join("approvals").join(file)).unwrap();
        assert!(!raw.starts_with(&[0xEF, 0xBB, 0xBF]), "{file} had BOM");
    }
}

#[test]
fn cli_goals_trace_readiness_rank_freeze_confirm_supported_and_rejected() {
    use sledgehammer_discover::naming::file_sha256;
    use sledgehammer_trace::TraceWriter;

    let pe = build_rich_autosig_pe();
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("game");
    let project = tmp.path().join("project");
    let recs = tmp.path().join("recordings");
    let exe_path = root.join("rich.exe");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&recs).unwrap();
    fs::write(&exe_path, &pe.bytes).unwrap();
    let build = file_sha256(&pe.bytes);

    let mut opts = Options {
        root: root.clone(),
        out: project.clone(),
        ..Options::default()
    };
    opts.index.exe_only = true;
    opts.index.exe = Some(exe_path.clone());
    run(&opts, || false, |_| {}).unwrap();

    let (mut catalog, _) = open_or_init_project(&project).unwrap();
    catalog.add_starter_pack(StarterPackId::CoreFramework);
    save_to_project(&project, &catalog).unwrap();

    // Helper that writes one synthetic leaf `.shtrace` with 15 trials (5 positive, 5 matched_negative, 5 confounder).
    // `cand_mode`: 0 = absent at leaf (`insufficient_evidence`), 1 = positive only (`supported`), 2 = positive + confounder (`rejected` vs rival).
    let write_trace = |name: &str, salt: u32, cand_mode: u8, rival_wins: bool| -> (String, Value) {
        let mut writer = TraceWriter::new(Vec::new(), 100, &build).unwrap();
        for n in 0..45u32 {
            let mut hits = vec![(pe.fn_console + salt, 1u32)];
            if n % 3 != 0 {
                if n < 15 {
                    if cand_mode >= 1 {
                        hits.push((pe.fn_script, 2));
                    }
                    if rival_wins {
                        hits.push((pe.fn_asset, 2));
                    }
                }
                if cand_mode == 2 && n >= 30 {
                    hits.push((pe.fn_script, 2));
                }
                // Rival fires on both positive and confounder windows during training/supported;
                // during rejected test, rival fires only on positive windows so rival outperforms candidate.
                if !rival_wins && !(15..30).contains(&n) {
                    hits.push((pe.fn_asset, 1));
                }
            }
            let mut leaf = hits.clone();
            writer
                .window_with_leaf(u64::from(n) * 100, 1000, &mut hits, &mut leaf)
                .unwrap();
        }
        let bytes = writer.finish().unwrap();
        let sha = file_sha256(&bytes);
        fs::write(recs.join(name), &bytes).unwrap();
        let labels: Vec<Value> = (0..15)
            .map(|n| {
                let role = ["positive", "matched_negative", "confounder"][n / 5];
                json!({
                    "trace": sha,
                    "t_ms": n * 300 + 100,
                    "role": role,
                    "cohort": "a",
                    "source": "manual"
                })
            })
            .collect();
        (sha, Value::Array(labels))
    };

    let (train_sha, train_labels) = write_trace("train.shtrace", 0, 1, false);
    let bin = env!("CARGO_BIN_EXE_sledgehammer-discover");
    let proj_s = project.to_str().unwrap();
    let recs_s = recs.to_str().unwrap();
    let exe_s = exe_path.to_str().unwrap();

    let run_cli = |args: &[&str]| -> Value {
        let out = Command::new(bin).args(args).output().unwrap();
        assert!(
            out.status.success(),
            "cmd {:?} failed:\nstdout={}\nstderr={}",
            args,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    };

    // 1. Readiness sees 1 eligible leaf session and returns goal control guidance.
    let ready = run_cli(&[
        "goals",
        "trace",
        "readiness",
        "--project",
        proj_s,
        "--recordings",
        recs_s,
        "--goal",
        "jackpot.script_registry",
        "--json",
    ]);
    assert_eq!(ready["readiness"]["eligible_sessions"], 1, "{ready}");
    assert_eq!(ready["goal"]["goal_id"], "jackpot.script_registry");

    // 2. Rank on training trials with `--attach-lead` -> attaches Lead ONLY (never ObservedLive).
    let train_plan = json!({
        "schema": 1,
        "exe_sha256": build,
        "train": [train_sha],
        "labels": train_labels,
        "criteria": {
            "before_ms": 100,
            "after_ms": 200,
            "min_per_role": 5,
            "min_score": 0.5,
            "min_margin": 0.2
        }
    });
    let train_plan_path = tmp.path().join("train-plan.json");
    fs::write(
        &train_plan_path,
        serde_json::to_vec_pretty(&train_plan).unwrap(),
    )
    .unwrap();

    // Omitting --counterevidence with --attach-lead must fail closed.
    let bad_rank = Command::new(bin)
        .args([
            "goals",
            "trace",
            "rank",
            "--project",
            proj_s,
            "--recordings",
            recs_s,
            "--goal",
            "jackpot.script_registry",
            "--plan",
            train_plan_path.to_str().unwrap(),
            "--attach-lead",
        ])
        .output()
        .unwrap();
    assert!(!bad_rank.status.success());

    let ranked = run_cli(&[
        "goals",
        "trace",
        "rank",
        "--project",
        proj_s,
        "--recordings",
        recs_s,
        "--goal",
        "jackpot.script_registry",
        "--plan",
        train_plan_path.to_str().unwrap(),
        "--attach-lead",
        "--counterevidence",
        "Checked rival fn_asset; it fires on confounder trials as well, unlike fn_script.",
        "--json",
    ]);
    assert_eq!(ranked["differential"]["verdict"], "ranked", "{ranked}");
    assert_eq!(ranked["lead_attachment"]["status"], "lead", "{ranked}");
    assert_eq!(
        ranked["lead_attachment"]["attached_rva"],
        format!("0x{:X}", pe.fn_script)
    );

    // 3. Freeze pre-registered prediction BEFORE fresh held-out recordings exist.
    let proposal = json!({
        "training": train_plan,
        "hypothesis": "fn_script handles script registry dispatch on positive action trials",
        "alternative": "fn_asset handles generic action traffic across confounders too",
        "falsifier": "fn_script fails to outperform fn_asset by at least 0.20 on fresh test trials",
        "candidate_rva": pe.fn_script,
        "rival_rva": pe.fn_asset
    });
    let proposal_path = tmp.path().join("proposal.json");
    let frozen_path = tmp.path().join("frozen.json");
    fs::write(
        &proposal_path,
        serde_json::to_vec_pretty(&proposal).unwrap(),
    )
    .unwrap();

    // This recording exists before registration but sits outside the imported folder.
    let (early_sha, early_labels) = write_trace("early.shtrace", 7, 1, false);
    let early = tmp.path().join("early.shtrace");
    fs::rename(recs.join("early.shtrace"), &early).unwrap();

    let freeze = |folder: &Path, dest: &Path| {
        Command::new(bin)
            .args([
                "goals",
                "trace",
                "freeze",
                "--project",
                proj_s,
                "--recordings",
                folder.to_str().unwrap(),
                "--goal",
                "jackpot.script_registry",
                "--proposal",
                proposal_path.to_str().unwrap(),
                "--out",
                dest.to_str().unwrap(),
                "--json",
            ])
            .output()
            .unwrap()
    };
    let registrations = project.join("trace-freezes");
    fs::write(&registrations, b"occupied").unwrap();
    assert!(!freeze(&recs, &frozen_path).status.success());
    assert!(!frozen_path.exists());
    assert_eq!(fs::read(&registrations).unwrap(), b"occupied");
    fs::remove_file(&registrations).unwrap();

    let register = |folder: &Path, dest: &Path| -> Value {
        let out = freeze(folder, dest);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    };
    let frozen_out = register(&recs, &frozen_path);
    let first = fs::read_dir(&registrations)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let original = fs::read(&first).unwrap();
    let repeated = register(&recs, &tmp.path().join("repeated.json"));
    assert_eq!(repeated["frozen"], frozen_out["frozen"]);
    assert_eq!(fs::read_dir(&registrations).unwrap().count(), 1);
    assert_eq!(fs::read(&first).unwrap(), original);

    let parallel = tmp.path().join("parallel-recordings");
    fs::create_dir(&parallel).unwrap();
    fs::copy(recs.join("train.shtrace"), parallel.join("train.shtrace")).unwrap();
    let other = register(&parallel, &tmp.path().join("parallel.json"));
    assert_eq!(other["commitment"], frozen_out["commitment"]);
    assert_eq!(fs::read_dir(&registrations).unwrap().count(), 2);
    assert_eq!(fs::read(&first).unwrap(), original);
    assert!(!freeze(&parallel, &frozen_path).status.success());
    assert!(frozen_path.is_file());
    let mut frozen_doc = frozen_out["frozen"].clone();

    // A standalone experiment remains usable outside goals, but a caller cannot
    // choose a role for it after seeing the result.
    let mut standalone = sledgehammer_discover::experiment::freeze(
        &sledgehammer_discover::recordings::import(&recs, Some(&build)),
        &serde_json::to_vec(&proposal).unwrap(),
    )
    .unwrap();
    assert!(standalone["frozen"].get("goal_id").is_none());

    // 4. Write fresh held-out `test_ok.shtrace` and confirm -> `supported` upgrades to ObservedLive!
    let (test_ok_sha, test_ok_labels) = write_trace("test_ok.shtrace", 1, 1, false);
    frozen_doc["test"] = json!([test_ok_sha]);
    frozen_doc["labels"] = test_ok_labels;
    let test_ok_plan = tmp.path().join("test-ok.json");
    fs::write(
        &test_ok_plan,
        serde_json::to_vec_pretty(&frozen_doc).unwrap(),
    )
    .unwrap();

    assert_eq!(frozen_doc["frozen"]["goal_id"], "jackpot.script_registry");
    let goals_before = fs::read(project.join("goals.json")).unwrap();
    let log = project.join("approvals/replications.jsonl");
    let log_before = fs::read(&log).ok();
    standalone["test"] = frozen_doc["test"].clone();
    standalone["labels"] = frozen_doc["labels"].clone();
    let bytes = serde_json::to_vec(&standalone).unwrap();
    let result = sledgehammer_discover::experiment::evaluate(
        &sledgehammer_discover::recordings::import(&recs, Some(&build)),
        &bytes,
    )
    .unwrap();
    assert_eq!(result["verdict"], "supported");
    let standalone_path = tmp.path().join("standalone.json");
    fs::write(&standalone_path, bytes).unwrap();
    for (goal, plan) in [
        ("core.frame_tick", &test_ok_plan),
        ("jackpot.script_registry", &standalone_path),
    ] {
        let replay = Command::new(bin)
            .args([
                "goals",
                "trace",
                "confirm",
                "--project",
                proj_s,
                "--recordings",
                recs_s,
                "--goal",
                goal,
                "--plan",
                plan.to_str().unwrap(),
                "--json",
            ])
            .output()
            .unwrap();
        assert!(!replay.status.success());
        let error = String::from_utf8_lossy(&replay.stderr);
        assert!(error.contains("not frozen for goal"), "{error}");
    }
    assert_eq!(fs::read(project.join("goals.json")).unwrap(), goals_before);
    assert_eq!(fs::read(&log).ok(), log_before);

    let refuse = |project: &Path, recordings: &Path, plan: &Path, expected: &str| {
        let result = Command::new(bin)
            .args([
                "goals",
                "trace",
                "confirm",
                "--project",
                project.to_str().unwrap(),
                "--recordings",
                recordings.to_str().unwrap(),
                "--goal",
                "jackpot.script_registry",
                "--plan",
                plan.to_str().unwrap(),
                "--json",
            ])
            .output()
            .unwrap();
        let error = String::from_utf8_lossy(&result.stderr);
        assert!(
            !result.status.success() && error.contains(expected),
            "{expected}: {error}"
        );
    };
    let second = tmp.path().join("second-project");
    opts.out = second.clone();
    run(&opts, || false, |_| {}).unwrap();
    fs::write(second.join("goals.json"), &goals_before).unwrap();
    refuse(&second, &recs, &test_ok_plan, "project freeze record");
    assert_eq!(fs::read(second.join("goals.json")).unwrap(), goals_before);
    let elsewhere = tmp.path().join("other-recordings");
    fs::create_dir(&elsewhere).unwrap();
    for name in ["train.shtrace", "test_ok.shtrace"] {
        fs::copy(recs.join(name), elsewhere.join(name)).unwrap();
    }
    refuse(&project, &elsewhere, &test_ok_plan, "recordings directory");

    fs::rename(&early, recs.join("early.shtrace")).unwrap();
    let mut old = frozen_doc.clone();
    old["test"] = json!([early_sha]);
    old["labels"] = early_labels;
    let old_plan = tmp.path().join("early.json");
    fs::write(&old_plan, serde_json::to_vec(&old).unwrap()).unwrap();
    refuse(&project, &recs, &old_plan, "predates the freeze");
    // Also check every copy of a verified session, not only the first locator.
    let duplicate = recs.join("z-copy.shtrace");
    fs::copy(recs.join("test_ok.shtrace"), &duplicate).unwrap();
    fs::File::options()
        .write(true)
        .open(&duplicate)
        .unwrap()
        .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_600_000_000))
        .unwrap();
    refuse(&project, &recs, &test_ok_plan, "predates the freeze");
    fs::remove_file(duplicate).unwrap();
    assert_eq!(fs::read(project.join("goals.json")).unwrap(), goals_before);
    assert_eq!(fs::read(&log).ok(), log_before);

    let compare = |plan: &Path| {
        run_cli(&[
            "goals",
            "trace",
            "confirm",
            "--project",
            proj_s,
            "--recordings",
            recs_s,
            "--goal",
            "jackpot.script_registry",
            "--plan",
            plan.to_str().unwrap(),
            "--json",
        ])
    };
    let attest = |plan: &Path| {
        run_cli(&[
            "goals",
            "trace",
            "attest",
            "--project",
            proj_s,
            "--recordings",
            recs_s,
            "--goal",
            "jackpot.script_registry",
            "--plan",
            plan.to_str().unwrap(),
            "--confirm-fresh-labels",
            "--json",
        ])
    };
    let missing = Command::new(bin)
        .args([
            "goals",
            "trace",
            "attest",
            "--project",
            proj_s,
            "--recordings",
            recs_s,
            "--goal",
            "jackpot.script_registry",
            "--plan",
            test_ok_plan.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!missing.status.success());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("--confirm-fresh-labels"));

    // Rewriting archived bytes gives them fresh file times. Even a supported
    // comparison and self-declared marker source cannot supply owner review.
    fs::rename(recs.join("early.shtrace"), &early).unwrap();
    fs::write(recs.join("rewritten.shtrace"), fs::read(&early).unwrap()).unwrap();
    for label in old["labels"].as_array_mut().unwrap() {
        label["source"] = json!("independent_marker");
    }
    fs::write(&old_plan, serde_json::to_vec(&old).unwrap()).unwrap();
    for path in [&old_plan, &test_ok_plan] {
        let preview = compare(path);
        assert_eq!(preview["verdict"], "supported", "{preview}");
        assert_eq!(preview["owner_confirmed"], false);
        assert_eq!(preview["comparison_only"], true);
        assert!(preview["replication_id"].is_null());
        assert!(preview["next_step"].as_str().unwrap().contains("attest"));
    }
    let review = attest(&test_ok_plan);
    assert_eq!(review["owner_confirmed"], true);
    assert_eq!(attest(&test_ok_plan), review);
    assert_eq!(fs::read(project.join("goals.json")).unwrap(), goals_before);
    assert_eq!(fs::read(&log).ok(), log_before);

    // When the goal names another function by now, the confirmed one takes nothing from it: no
    // contract and no note about what was ruled out for it.
    let image = sledgehammer_scan::PeImage::from_file_bytes(&pe.bytes).unwrap();
    let rival_goal = |approved: bool| {
        let (mut catalog, _) = open_or_init_project(&project).unwrap();
        let mut rival = catalog
            .get("jackpot.script_registry")
            .unwrap()
            .candidate
            .clone()
            .unwrap();
        rival.rva = Some(pe.fn_asset);
        rival.contract = Some("fn(this, asset) -> bool".into());
        rival.counterevidence = Some("The script function never opens an asset file.".into());
        rival.signatures = sledgehammer_discover::goals_ops::synthesize_candidate_signatures(
            &image,
            None,
            TargetKind::Function,
            pe.fn_asset,
            None,
            &[],
            &[],
        )
        .unwrap();
        let cited = EvidenceItem {
            id: "ev-asset".into(),
            kind: EvidenceKind::StaticAnchor,
            stance: EvidenceStance::Supporting,
            summary: "It opens the asset files".into(),
            source_ref: format!("fn:0x{:08X}", pe.fn_asset),
            build: build.clone(),
            project_revision: None,
            target_value: Some(pe.fn_asset),
            stale: false,
            attested_by: Some(Attestation::agent("test-agent").unwrap()),
        };
        catalog
            .propose_lead("jackpot.script_registry", rival, vec![cited])
            .unwrap();
        if approved {
            catalog
                .approve_goal("jackpot.script_registry", "Checked", false, &image, &build)
                .unwrap();
        }
        save_to_project(&project, &catalog).unwrap();
        let moved = compare(&test_ok_plan);
        let (catalog, _) = open_or_init_project(&project).unwrap();
        let goal = catalog.get("jackpot.script_registry").unwrap().clone();
        let logged = fs::read(&log).ok();
        fs::write(project.join("goals.json"), &goals_before).unwrap();
        match &log_before {
            Some(bytes) => fs::write(&log, bytes).unwrap(),
            None => drop(fs::remove_file(&log)),
        }
        (moved, goal, logged)
    };
    let (moved, goal, _) = rival_goal(false);
    assert_eq!(moved["verdict"], "supported", "{moved}");
    assert!(moved["replication_id"].is_string(), "{moved}");
    let candidate = goal.candidate.unwrap();
    assert_eq!(candidate.rva, Some(pe.fn_script));
    assert_eq!(candidate.contract, None);
    let note = candidate.counterevidence.unwrap();
    assert!(note.starts_with("Held-out differential"), "{note}");

    // An approved goal keeps its function and is held. The confirmation of the other function
    // is not logged as a check of the approved one.
    let (moved, goal, logged) = rival_goal(true);
    assert_eq!(moved["status"], "held", "{moved}");
    assert!(moved["replication_id"].is_null(), "{moved}");
    assert_eq!(goal.candidate.unwrap().rva, Some(pe.fn_asset));
    assert_eq!(logged, log_before);

    let confirmed = run_cli(&[
        "goals",
        "trace",
        "confirm",
        "--project",
        proj_s,
        "--recordings",
        recs_s,
        "--goal",
        "jackpot.script_registry",
        "--plan",
        test_ok_plan.to_str().unwrap(),
        "--exe",
        exe_s,
        "--auto-sig",
        "--json",
    ]);
    assert_eq!(confirmed["owner_confirmed"], true);
    assert_eq!(confirmed["comparison_only"], false);
    assert_eq!(confirmed["verdict"], "supported", "{confirmed}");
    assert_eq!(confirmed["status"], "observed_live", "{confirmed}");
    assert_eq!(confirmed["verified"]["ok"], true, "{confirmed}");
    assert!(confirmed["replication_id"].as_str().is_some());

    // After held-out live confirmation + verified signatures, `goals judge` promotes to `high_confidence_ready`!
    let judged = run_cli(&[
        "goals",
        "judge",
        "--project",
        proj_s,
        "--goal",
        "jackpot.script_registry",
        "--json",
    ]);
    assert_eq!(
        judged["judgements"][0]["tier"], "high_confidence_ready",
        "{judged}"
    );

    // The confirmed role now authorizes the batch, with an actual owner decision.
    let queued = run_cli(&[
        "goals",
        "approval-request",
        "--project",
        proj_s,
        "--goal",
        "jackpot.script_registry",
        "--summary",
        "Confirmed dispatch on held-out action trials",
        "--json",
    ]);
    assert_eq!(queued["request"]["semantic_road_checked"], true);
    let batch = run_cli(&[
        "goals",
        "approval-decide",
        "--project",
        proj_s,
        "--all-clear",
        "--reason",
        "Reviewed held-out dispatch results",
        "--exe",
        exe_s,
        "--json",
    ]);
    assert_eq!(
        batch["batch"]["approved"].as_array().unwrap().len(),
        1,
        "{batch}"
    );
    let queue = sledgehammer_discover::approvals::load_approval_queue(&project).unwrap();
    assert_eq!(queue.decided.len(), 1);
    assert_eq!(
        queue.decided[0].request.id,
        queued["request"]["id"].as_str().unwrap()
    );
    assert_eq!(
        queue.decided[0].decision.decision,
        sledgehammer_discover::approvals::ApprovalDecision::Approved
    );
    assert_eq!(
        open_or_init_project(&project)
            .unwrap()
            .0
            .get("jackpot.script_registry")
            .unwrap()
            .status,
        sledgehammer_discover::goals::GoalStatus::Approved
    );

    let approved = fs::read(project.join("goals.json")).unwrap();
    let reviewed_log = fs::read(&log).unwrap();
    for (field, value) in [
        ("role", json!("confounder")),
        ("source", json!("independent_marker")),
        ("uncertainty_ms", json!(1)),
        ("cohort", json!("other")),
        ("t_ms", json!(101)),
    ] {
        let mut altered = frozen_doc.clone();
        altered["labels"][0][field] = value;
        let edited = tmp.path().join("edited.json");
        fs::write(&edited, serde_json::to_vec(&altered).unwrap()).unwrap();
        let preview = compare(&edited);
        assert_eq!(preview["owner_confirmed"], false, "{field}");
        assert_eq!(preview["status"], "approved", "{field}");
        assert_eq!(fs::read(project.join("goals.json")).unwrap(), approved);
        assert_eq!(fs::read(&log).unwrap(), reviewed_log);
    }

    // 5. Fresh held-out `test_missing.shtrace` where candidate wasn't sampled at leaf -> `insufficient_evidence` (Inconclusive replication, does not hold!).
    let (test_miss_sha, test_miss_labels) = write_trace("test_missing.shtrace", 2, 0, true);
    let mut miss_doc = frozen_out["frozen"].clone();
    miss_doc["test"] = json!([test_miss_sha]);
    miss_doc["labels"] = test_miss_labels;
    let test_miss_plan = tmp.path().join("test-missing.json");
    fs::write(
        &test_miss_plan,
        serde_json::to_vec_pretty(&miss_doc).unwrap(),
    )
    .unwrap();
    attest(&test_miss_plan);
    let inconclusive = run_cli(&[
        "goals",
        "trace",
        "confirm",
        "--project",
        proj_s,
        "--recordings",
        recs_s,
        "--goal",
        "jackpot.script_registry",
        "--plan",
        test_miss_plan.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(
        inconclusive["verdict"], "insufficient_evidence",
        "{inconclusive}"
    );
    assert_eq!(inconclusive["status"], "approved", "{inconclusive}");

    // 6. Fresh held-out `test_fail.shtrace` where candidate fires on confounder too (score 0.0) while rival wins (score 1.0) -> `rejected` auto-holds fail-closed!
    let (test_fail_sha, test_fail_labels) = write_trace("test_fail.shtrace", 3, 2, true);
    let mut rejected_doc = frozen_out["frozen"].clone();
    rejected_doc["test"] = json!([test_fail_sha]);
    rejected_doc["labels"] = test_fail_labels;
    let test_fail_plan = tmp.path().join("test-fail.json");
    fs::write(
        &test_fail_plan,
        serde_json::to_vec_pretty(&rejected_doc).unwrap(),
    )
    .unwrap();

    let preview = compare(&test_fail_plan);
    assert_eq!(preview["verdict"], "rejected");
    assert_eq!(preview["owner_confirmed"], false);
    assert_eq!(fs::read(project.join("goals.json")).unwrap(), approved);
    attest(&test_fail_plan);
    let rejected = run_cli(&[
        "goals",
        "trace",
        "confirm",
        "--project",
        proj_s,
        "--recordings",
        recs_s,
        "--goal",
        "jackpot.script_registry",
        "--plan",
        test_fail_plan.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(rejected["verdict"], "rejected", "{rejected}");
    assert_eq!(rejected["status"], "held", "{rejected}");

    let (final_cat, _) = open_or_init_project(&project).unwrap();
    let g = final_cat.get("jackpot.script_registry").unwrap();
    assert_eq!(g.status, sledgehammer_discover::goals::GoalStatus::Held);
    assert!(g.evidence.iter().any(|e| {
        e.kind == sledgehammer_discover::goals::EvidenceKind::LiveDifferential
            && e.stance == sledgehammer_discover::goals::EvidenceStance::Contradictory
    }));
}

#[test]
fn cli_day1_field_offset_export_and_package_sync_v1_end_to_end() {
    use sledgehammer_discover::naming::file_sha256;

    const FIELD_SYNC_CHECKER: &str = r#"
import hashlib, json, os, sys

args = sys.argv[1:]
assert args[0] == "sync-preview" and args[1] == "--json", args
opts = {}
i = 2
while i < len(args):
    opts[args[i]] = args[i + 1]
    i += 2

baseline_bytes = open(opts["--baseline"], "rb").read()
baseline_sha = hashlib.sha256(baseline_bytes).hexdigest()
manifest_bytes = open(os.path.join(opts["--package"], "manifest.json"), "rb").read()
payload_bytes = open(os.path.join(opts["--package"], "table.shrt"), "rb").read()
manifest = json.loads(manifest_bytes)
manifest_sha = hashlib.sha256(manifest_bytes).hexdigest()
payload_sha = hashlib.sha256(payload_bytes).hexdigest()
assert manifest_sha == opts["--manifest-sha256"]

# Verify optional Day-1 field_offset sidecar was passed and matches SHA-256 pin.
assert "--field-specs" in opts and "--field-specs-sha256" in opts, opts
specs_bytes = open(opts["--field-specs"], "rb").read()
assert hashlib.sha256(specs_bytes).hexdigest() == opts["--field-specs-sha256"]
specs = json.loads(specs_bytes)
assert specs["schema"] == "sledgehammer.field-specs/1"
assert specs["library"] == manifest["library"]
assert specs["build"] == manifest["build"]

table = json.loads(baseline_bytes)
table["table_version"] = table.get("table_version", 1) + 1
for s in manifest["symbols"]:
    if s["kind"] == "field_offset" and s["status"] == "available":
        fs = specs["fields"][s["key"]]
        assert fs["width"] == s["width"]
        assert len(fs["signatures"]) >= 1
        table["ids"][s["key"]] = {
            "kind": "field_offset",
            "field": {"owner": fs["owner"], "type": fs["type"]},
            "signatures": fs["signatures"],
        }
table["builds"][manifest["build"]] = {
    "offsets": {
        s["key"]: specs["fields"][s["key"]]["offset"]
        for s in manifest["symbols"]
        if s["status"] == "available" and s["kind"] == "field_offset"
    },
    "held": [],
}
candidate_bytes = (json.dumps(table, indent=2, sort_keys=True) + "\n").encode("utf-8")
with open(opts["--out-candidate"], "wb") as f:
    f.write(candidate_bytes)
candidate_sha = hashlib.sha256(candidate_bytes).hexdigest()

summary = {
    "schema": "sledgehammer.sync-preview/1",
    "protocol": "package-sync-v1",
    "framework": "mini-ext",
    "library": manifest["library"],
    "build": manifest["build"],
    "release": manifest["release"],
    "manifest_sha256": manifest_sha,
    "payload_sha256": payload_sha,
    "baseline_sha256": baseline_sha,
    "candidate_sha256": candidate_sha,
    "table_revision": table["table_version"],
    "min_reader": 1,
    "diff": {
        "added": [s["key"] for s in manifest["symbols"] if s["status"] == "available"],
        "moved": [],
        "restored": [],
        "held": [],
        "unchanged": [],
    },
    "warnings": [],
}
print(json.dumps(summary))
"#;

    let pe = build_test_pe();
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("game");
    let project = tmp.path().join("project");
    let exe_path = root.join("MiniRpg.exe");
    fs::create_dir_all(&root).unwrap();
    fs::write(&exe_path, &pe.bytes).unwrap();

    let mut opts = Options {
        root: root.clone(),
        out: project.clone(),
        ..Options::default()
    };
    opts.index.exe_only = true;
    opts.index.exe = Some(exe_path.clone());
    run(&opts, || false, |_| {}).unwrap();

    let (mut catalog, _) = open_or_init_project(&project).unwrap();
    catalog
        .add_custom_goal(
            Some("player.health"),
            "Player Health Field",
            "Current player health scalar field",
            Some("cap.player"),
            Some(TargetKind::FieldOffset),
        )
        .unwrap();
    save_to_project(&project, &catalog).unwrap();

    let bin = env!("CARGO_BIN_EXE_sledgehammer-discover");
    let proj_s = project.to_str().unwrap();
    let exe_s = exe_path.to_str().unwrap();

    // 1. Passing --field-owner/--field-type on a non-field_offset goal must fail closed.
    let bad_field_prop = Command::new(bin)
        .args([
            "goals",
            "propose",
            "--project",
            proj_s,
            "--goal",
            "jackpot.script_registry",
            "--kind",
            "function",
            "--rva",
            &format!("0x{:X}", pe.fn_open_map),
            "--field-owner",
            "PlayerCharacter",
            "--field-type",
            "f32",
            "--evidence-kind",
            "static_anchor",
            "--source-ref",
            &format!("fn:0x{:08X}", pe.fn_open_map),
            "--summary",
            "Should reject field spec on function",
            "--counterevidence",
            "Checked sibling functions; none share this pattern or caller chain.",
        ])
        .output()
        .unwrap();
    assert!(!bad_field_prop.status.success());

    // 2. Propose Day-1 `player.health` with --field-owner PlayerCharacter --field-type f32 + --auto-sig!
    let prop = Command::new(bin)
        .args([
            "goals",
            "propose",
            "--project",
            proj_s,
            "--goal",
            "player.health",
            "--kind",
            "field_offset",
            "--rva",
            "0x48",
            "--fn-rva",
            &format!("0x{:X}", pe.fn_health_write),
            "--field-owner",
            "PlayerCharacter",
            "--field-type",
            "f32",
            "--exe",
            exe_s,
            "--auto-sig",
            "--evidence-kind",
            "static_anchor",
            "--source-ref",
            &format!("fn:0x{:08X}", pe.fn_health_write),
            "--summary",
            "Verified [rcx+0x48] write in health writer function",
            "--counterevidence",
            "Checked fn_open_map and fn_open_inv; neither accesses struct offsets on RCX.",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        prop.status.success(),
        "propose failed: stdout={} stderr={}",
        String::from_utf8_lossy(&prop.stdout),
        String::from_utf8_lossy(&prop.stderr)
    );

    let approve = Command::new(bin)
        .args([
            "goals",
            "approve",
            "--project",
            proj_s,
            "--exe",
            exe_s,
            "--goal",
            "player.health",
            "--reason",
            "Verified FieldInsn and PlayerCharacter f32 field spec",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        approve.status.success(),
        "approve failed: {}",
        String::from_utf8_lossy(&approve.stderr)
    );

    // 3. Export bundle: dist/package/ remains 100% stripped (manifest.json + table.shrt ONLY),
    //    while dev/field-specs.json carries the verified Day-1 field metadata!
    let export_dir = tmp.path().join("exported");
    let exp_out = Command::new(bin)
        .args([
            "goals",
            "export",
            "--project",
            proj_s,
            "--out",
            export_dir.to_str().unwrap(),
            "--exe",
            exe_s,
            "--library",
            "minirpg.core",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        exp_out.status.success(),
        "export failed: {}",
        String::from_utf8_lossy(&exp_out.stderr)
    );
    let exp_json: Value = serde_json::from_slice(&exp_out.stdout).unwrap();
    let mut dist_files: Vec<String> = fs::read_dir(export_dir.join("dist/package"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    dist_files.sort();
    assert_eq!(dist_files, vec!["manifest.json", "table.shrt"]);

    let manifest_val: Value =
        serde_json::from_slice(&fs::read(export_dir.join("dist/package/manifest.json")).unwrap())
            .unwrap();
    assert_eq!(manifest_val["symbols"][0]["owner"], "PlayerCharacter");
    assert_eq!(manifest_val["symbols"][0]["width"], 4);

    let specs_bytes = fs::read(export_dir.join("dev/field-specs.json")).unwrap();
    assert_eq!(
        exp_json["field_specs_sha256"].as_str().unwrap(),
        file_sha256(&specs_bytes)
    );
    let specs_val: Value = serde_json::from_slice(&specs_bytes).unwrap();
    assert_eq!(specs_val["schema"], "sledgehammer.field-specs/1");
    assert_eq!(
        specs_val["fields"]["player.health"]["owner"],
        "PlayerCharacter"
    );
    assert_eq!(specs_val["fields"]["player.health"]["type"], "f32");
    assert_eq!(specs_val["fields"]["player.health"]["width"], 4);
    assert_eq!(specs_val["fields"]["player.health"]["offset"], 0x48);
    assert!(!specs_val["fields"]["player.health"]["signatures"]
        .as_array()
        .unwrap()
        .is_empty());

    // 4. Stage 1 sync-preview + Stage 2 sync-apply commits Day-1 field_offset on a new branch!
    let fw_repo = tmp.path().join("mini-ext-field-repo");
    fs::create_dir_all(fw_repo.join("data/addrlib")).unwrap();
    fs::write(
        fw_repo.join("sledgehammer.toml"),
        r#"schema = 1
id = "mini-ext"
name = "Mini EXT"

[[profiles]]
id = "mini-rpg"
title = "Mini RPG"
exe = "MiniRpg.exe"

[profiles.sync]
protocol = "package-sync-v1"
library = "minirpg.core"
table_path = "data/addrlib/minirpg-ids.json"
"#,
    )
    .unwrap();
    fs::write(
        fw_repo.join("data/addrlib/minirpg-ids.json"),
        "{\n  \"format\": 1,\n  \"game\": \"minirpg\",\n  \"table_version\": 1,\n  \"ids\": {},\n  \"builds\": {}\n}\n",
    )
    .unwrap();

    let git = |dir: &Path, args: &[&str]| -> String {
        let out = Command::new("git")
            .current_dir(dir)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    };
    git(&fw_repo, &["init", "-b", "main"]);
    git(
        &fw_repo,
        &["config", "user.name", "Sledgehammer Field Test"],
    );
    git(
        &fw_repo,
        &["config", "user.email", "field-test@example.invalid"],
    );
    git(&fw_repo, &["add", "."]);
    git(&fw_repo, &["commit", "-m", "initial baseline"]);

    let checker_dir = tmp.path().join("bin");
    fs::create_dir_all(&checker_dir).unwrap();
    #[cfg(unix)]
    let checker = {
        use std::os::unix::fs::PermissionsExt;
        let path = checker_dir.join("mini-field-checker");
        fs::write(
            &path,
            format!("#!/usr/bin/env python3\n{FIELD_SYNC_CHECKER}"),
        )
        .unwrap();
        let mut perms = fs::metadata(&path).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&path, perms).unwrap();
        path
    };
    #[cfg(windows)]
    let checker = {
        let py = checker_dir.join("mini_field_checker.py");
        fs::write(&py, FIELD_SYNC_CHECKER).unwrap();
        let bat = checker_dir.join("mini-field-checker.cmd");
        fs::write(&bat, format!("@python \"{}\" %*\r\n", py.display())).unwrap();
        bat
    };

    let prev_out = Command::new(bin)
        .args([
            "goals",
            "sync-preview",
            "--project",
            proj_s,
            "--exe",
            exe_s,
            "--framework",
            fw_repo.to_str().unwrap(),
            "--checker",
            checker.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        prev_out.status.success(),
        "sync-preview failed: {}",
        String::from_utf8_lossy(&prev_out.stderr)
    );
    let prev_json: Value = serde_json::from_slice(&prev_out.stdout).unwrap();
    let preview_path = prev_json["preview_path"].as_str().unwrap().to_owned();
    assert_eq!(
        prev_json["preview"]["diff"]["added"],
        json!(["player.health"])
    );

    let apply_out = Command::new(bin)
        .args([
            "goals",
            "sync-apply",
            "--project",
            proj_s,
            "--preview",
            &preview_path,
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        apply_out.status.success(),
        "sync-apply failed: {}",
        String::from_utf8_lossy(&apply_out.stderr)
    );
    let committed: Value =
        serde_json::from_slice(&fs::read(fw_repo.join("data/addrlib/minirpg-ids.json")).unwrap())
            .unwrap();
    assert_eq!(committed["ids"]["player.health"]["kind"], "field_offset");
    assert_eq!(
        committed["ids"]["player.health"]["field"]["owner"],
        "PlayerCharacter"
    );
    assert_eq!(committed["ids"]["player.health"]["field"]["type"], "f32");
    assert_eq!(
        committed["builds"][&pe.build]["offsets"]["player.health"],
        0x48
    );
}

/// `goals hold` on a goal the Autopilot's model approved takes the approval back with the
/// owner's dated `held` decision, as Desktop's goal view does, so the queue shows it and the
/// game's clean runs reset at its time.
#[test]
fn goals_hold_takes_back_a_model_approval_with_a_dated_decision() {
    use sledgehammer_discover::approvals::{ApprovalDecision, DECISIONS_FILE};
    use sledgehammer_discover::attest::tool_names;
    use sledgehammer_discover::goals_ops::synthesize_candidate_signatures;
    use sledgehammer_discover::model_approval::{
        model_approval_states, record_model_approval, ModelApprovalInput, ModelApprovalStanding,
    };
    use sledgehammer_discover::policy::{AutopilotPolicy, RoadErrorRates};
    use sledgehammer_discover::project::{self, IndexOptions};

    const GOAL: &str = "core.frame_tick";
    let tmp = tempfile::tempdir().unwrap();
    let game = sledgehammer_scan::testing::sample_game(0, false, false);
    let exe = game.builder.build_file();
    let game_root = tmp.path().join("game");
    fs::create_dir_all(&game_root).unwrap();
    let exe_path = game_root.join("Game.exe");
    fs::write(&exe_path, &exe).unwrap();
    let project_dir = tmp.path().join("project");
    project::index(
        &game_root,
        &project_dir,
        &IndexOptions {
            exe: Some(exe_path),
            exe_only: true,
            ..IndexOptions::default()
        },
    )
    .unwrap();
    let build = file_sha256(&exe);
    let fn_rva = game.expected[0].1;
    let img = PeImage::from_file_bytes(&exe).unwrap();
    let (mut catalog, _) = open_or_init_project(&project_dir).unwrap();
    catalog.add_starter_pack(StarterPackId::CoreFramework);
    let signatures =
        synthesize_candidate_signatures(&img, None, TargetKind::Function, fn_rva, None, &[], &[])
            .unwrap();
    catalog
        .propose_lead(
            GOAL,
            GoalCandidate {
                kind: TargetKind::Function,
                rva: Some(fn_rva),
                fn_rva: None,
                signatures,
                contract: None,
                field_spec: None,
                icf_shared: false,
                hook_mechanism: None,
                verified_build: None,
                verification_errors: Vec::new(),
                counterevidence: Some(
                    "Checked the neighbouring helper, which only clears buffers.".into(),
                ),
            },
            vec![EvidenceItem {
                id: format!("trace-heldout:{GOAL}:0x{fn_rva:X}"),
                kind: EvidenceKind::LiveDifferential,
                stance: EvidenceStance::Supporting,
                summary: "A held-out trace saw it".into(),
                source_ref: format!("fn:0x{fn_rva:08X}"),
                build: build.clone(),
                project_revision: None,
                target_value: Some(fn_rva),
                stale: false,
                attested_by: Some(
                    Attestation::tool(tool_names::TRACE_CONFIRM_BOUND, "1.0.0").unwrap(),
                ),
            }],
        )
        .unwrap();
    assert!(catalog.verify_goal(GOAL, &img, &build).unwrap().ok);
    save_to_project(&project_dir, &catalog).unwrap();

    let model = Attestation::model("claude-opus-5-5").unwrap();
    let beliefs = vec!["It runs once per frame near the present boundary.".to_owned()];
    let rivals = vec!["The helper next to it only clears buffers.".to_owned()];
    let (approval, _) = record_model_approval(
        &project_dir,
        &ModelApprovalInput {
            goal_id: GOAL,
            tier: None,
            beliefs: &beliefs,
            rivals_ruled_out: &rivals,
            reason: "A held-out trace and the signatures agree.",
            model: &model,
            run_id: "run-1",
            game: "profile:mini-rpg",
            policy: &AutopilotPolicy::default(),
            clean_runs: 3,
            breadth_wrong_rate: None,
            road_error_rates: &RoadErrorRates::new(),
        },
        Some((&img, build.as_str())),
        &mut |_| Ok(()),
    )
    .unwrap();
    assert!(approval.decision.is_some(), "the approval ships");

    let hold = Command::new(env!("CARGO_BIN_EXE_sledgehammer-discover"))
        .args(["goals", "hold", "--project"])
        .arg(&project_dir)
        .args(["--goal", GOAL, "--reason", "It is the menu tick.", "--json"])
        .output()
        .unwrap();
    assert!(hold.status.success(), "{hold:?}");
    let stderr = String::from_utf8_lossy(&hold.stderr);
    assert!(
        stderr.contains("took back the model's approval"),
        "{stderr}"
    );

    let (catalog, _) = open_or_init_project(&project_dir).unwrap();
    assert_eq!(catalog.get(GOAL).unwrap().status, GoalStatus::Held);
    let states = model_approval_states(&project_dir).unwrap();
    assert_eq!(states[0].standing, ModelApprovalStanding::Overturned);
    let held = states[0].decisions.last().unwrap();
    assert_eq!(held.request_id, approval.request.id);
    assert_eq!(held.decision, ApprovalDecision::Held);
    assert_eq!(held.decided_by, "cli");
    let lines = fs::read_to_string(project_dir.join("approvals").join(DECISIONS_FILE)).unwrap();
    assert_eq!(lines.lines().count(), 2);
}
