use super::*;
use sledgehammer_index::{
    catalog::{CatalogImport, CatalogString, ImportUse, StringUse},
    project::{self, IndexOptions},
};

fn workspace() -> (tempfile::TempDir, GoalWorkspace, Vec<u32>) {
    let tmp = tempfile::tempdir().unwrap();
    let game = tmp.path().join("game");
    std::fs::create_dir(&game).unwrap();
    let exe = game.join("sample.exe");
    let fixture = sledgehammer_scan::testing::call_graph_game();
    std::fs::write(&exe, fixture.file).unwrap();
    let dir = tmp.path().join("project");
    project::index(
        &game,
        &dir,
        &IndexOptions {
            exe: Some(exe),
            exe_only: true,
            ..Default::default()
        },
    )
    .unwrap();
    let mut ws = GoalWorkspace::open(GoalWorkspaceConfig::offline(dir)).unwrap();
    ws.index.harvest.catalog.strings.clear();
    ws.index.harvest.catalog.registries.clear();
    ws.index.harvest.catalog.imports.clear();
    ws.callers_by_rva.clear();
    ws.callees_by_rva.clear();
    ws.globals_written_by_rva.clear();
    ws.globals_read_by_rva.clear();
    assert!(fixture
        .f
        .iter()
        .all(|&rva| ws.index.functions.contains_key(&Rva(rva))));
    (tmp, ws, fixture.f)
}

// Inject generated index records so the tests exercise ranking without building import tables.
fn reference(ws: &mut GoalWorkspace, rva: u32, text: &str) {
    ws.index.harvest.catalog.strings.push(CatalogString {
        rva: Rva(rva + 32),
        text: text.into(),
        wide: false,
        uses: vec![StringUse {
            insn: Rva(rva + 1),
            function: Some(Rva(rva)),
        }],
    });
}

#[test]
fn distinguishes_file_roles_and_ignores_incidental_writes() {
    let (_tmp, mut ws, f) = workspace();
    for (rva, text) in [
        (f[2], "save/preferences.ini"),
        (f[3], "private/saves/slot.sav"),
        (f[4], "private/assets/data.pak"),
        (f[5], "save_slot"),
        (f[6], "screenshot.sav"),
        (f[7], "private/read.sav"),
    ] {
        reference(&mut ws, rva, text);
    }
    for (symbol, owners) in [
        ("WriteFile", vec![f[2], f[3], f[6]]),
        ("ReadFile", vec![f[4], f[7]]),
    ] {
        ws.index.harvest.catalog.imports.push(CatalogImport {
            iat_rva: Rva(0x9000),
            dll: "kernel32.dll".into(),
            symbol: symbol.into(),
            uses: owners
                .into_iter()
                .map(|rva| ImportUse {
                    insn: Rva(rva + 2),
                    function: Some(Rva(rva)),
                    kind: ImportUseKind::DirectCall,
                })
                .collect(),
        });
    }
    for (question, id, rva) in [
        (
            "How does this game write saves?",
            "core.save_load",
            format!("0x{:X}", f[3]),
        ),
        (
            "Where are assets read?",
            "core.asset_loader",
            format!("0x{:X}", f[4]),
        ),
    ] {
        let report = ws.focus_goal(question).unwrap();
        assert_eq!(report["goal_id"], id);
        assert_eq!(report["clues"][0]["rva"], rva);
        assert!(!report.to_string().contains("private"));
        assert_eq!(
            ws.goal_brief(&json!({"goal_id":id})).unwrap()["suggested_anchors"][0],
            report["clues"][0]
        );
    }
    let save = ws.focus_goal("core.save_load").unwrap();
    assert_eq!(save["rivals"].as_array().unwrap().len(), 1);
    assert_eq!(save["rivals"][0]["rva"], format!("0x{:X}", f[5]));
}

#[test]
fn distinguishes_rpg_and_camera_without_promoting_field_matches() {
    let (_tmp, mut ws, f) = workspace();
    assert_eq!(
        ws.focus_goal("How is player health calculated?").unwrap()["outcome"],
        "abstain"
    );
    for (rva, label) in [
        (f[3], "PlayerHealth"),
        (f[4], "CameraTransform"),
        (f[5], "Inventory"),
        (f[6], "Currency"),
    ] {
        reference(&mut ws, rva, label);
    }
    for (question, id, rva) in [
        (
            "How is player health calculated?",
            "rpg.health_damage",
            format!("0x{:X}", f[3]),
        ),
        ("camera", "core.camera_transform", format!("0x{:X}", f[4])),
        ("inventory", "rpg.inventory_give", format!("0x{:X}", f[5])),
        ("currency", "rpg.currency", format!("0x{:X}", f[6])),
    ] {
        let report = ws.focus_goal(question).unwrap();
        assert_eq!(report["goal_id"], id);
        assert_eq!(report["clues"][0]["rva"], rva);
        assert!(ws.catalog.get(id).unwrap().candidate.is_none());
    }
    ws.catalog
        .hold_goal("rpg.currency", "private hold")
        .unwrap();
    ws.save_goals().unwrap();
    let report = ws.focus_goal("rpg.currency").unwrap();
    assert_eq!(report["status"], "held");
    assert_eq!(report["outcome"], "abstain");
    assert_eq!(report["clues"], json!([]));
    assert!(!report.to_string().contains("private hold"));
}

#[test]
fn private_custom_is_idempotent_and_never_a_text_oracle() {
    let (_tmp, mut ws, f) = workspace();
    reference(&mut ws, f[3], "PrivateDragon");
    let report = ws.focus_goal("Where is PrivateDragon?").unwrap();
    assert_eq!(report["created"], true);
    assert_eq!(report["outcome"], "abstain");
    assert!(!report.to_string().to_lowercase().contains("privatedragon"));
    let repeated = ws.focus_goal("  where IS  PrivateDragon?").unwrap();
    assert_eq!(report["goal_id"], repeated["goal_id"]);
    assert_eq!(repeated["created"], false);
    assert_eq!(
        ws.focus_goal(report["goal_id"].as_str().unwrap()).unwrap(),
        repeated
    );
    for q in [" ", "\nprivate", "core.unknown", &"x".repeat(513)] {
        assert!(ws.focus_goal(q).is_err());
    }
}

#[test]
fn identifier_boundaries_and_short_aliases() {
    assert_eq!(question_role("Can I request more options?"), None);
    assert_eq!(
        question_role("How is HP stored?"),
        Some("rpg.health_damage")
    );
    assert_eq!(
        question_role("How do I change local player?"),
        Some("core.local_player")
    );
    assert!(matches_terms("GetCameraTransform", &["camera"]));
}

#[test]
fn known_labels_and_identifier_boundaries_use_public_vocabulary_only() {
    for (id, _, _) in ROLES {
        assert!(StarterPackId::all()
            .iter()
            .flat_map(|pack| starter_pack_goals(*pack))
            .any(|g| g.id == *id));
    }
    for noise in [
        "HttpRequest",
        "ticket",
        "Save settings",
        "write save logs",
        "report on assets",
    ] {
        assert_eq!(question_role(noise), None);
    }
    assert_eq!(
        question_role("field of view"),
        Some("core.camera_transform")
    );
    assert_eq!(question_role("PlayerHealth"), Some("rpg.health_damage"));
    assert_eq!(question_role("SaveGame"), Some("core.save_load"));
}

#[test]
fn private_titles_are_never_looked_up_and_structural_search_is_bounded() {
    let (_tmp, mut ws, _) = workspace();
    ws.redact = true;
    ws.catalog
        .add_custom_goal(Some("private.existing"), "Dragon music", "", None, None)
        .unwrap();
    ws.save_goals().unwrap();
    let report = ws.focus_goal("Dragon music").unwrap();
    assert_eq!(report["created"], true);
    assert!(!report.to_string().contains("private.existing"));
    assert!(!report.to_string().contains("Dragon"));
    assert_eq!(
        report["structural_search"],
        json!({"tool":"anchor_search","args":{"limit":6,"api_category":"audio"}})
    );
    assert_eq!(ws.focus_goal("private.existing").unwrap()["created"], false);
}

#[test]
fn ties_are_rivals_without_an_arbitrary_winner() {
    let (_tmp, mut ws, f) = workspace();
    reference(&mut ws, f[5], "GetCamera");
    reference(&mut ws, f[6], "SetCamera");
    let report = ws.focus_goal("field of view").unwrap();
    assert_eq!(report["outcome"], "abstain");
    assert_eq!(report["tied"], true);
    assert_eq!(report["clues"], json!([]));
    assert_eq!(report["rivals"].as_array().unwrap().len(), 2);
}

#[test]
fn denied_focus_leaves_no_new_goal() {
    let (_tmp, mut ws, _) = workspace();
    ws.reload_goals().unwrap();
    let before = ws.catalog.clone();
    let disk = crate::goals::load_from_project(ws.project_dir()).unwrap();
    assert!(ws
        .focus_goal_guarded("Private gemstone workshop", |_, goal| {
            assert!(goal.id.starts_with("custom.focus."));
            Err("Protected question.".into())
        })
        .is_err());
    assert_eq!(before, ws.catalog);
    assert_eq!(
        disk,
        crate::goals::load_from_project(ws.project_dir()).unwrap()
    );
}

#[test]
fn concurrent_hold_survives_focus() {
    let (_tmp, mut ws, _) = workspace();
    ws.focus_goal("core.save_load").unwrap();
    let project = ws.project_dir().to_owned();
    let before = ws.catalog.clone();
    let mut held = before.clone();
    held.hold_goal("core.save_load", "owner review").unwrap();
    assert!(ws
        .focus_goal_guarded("Private gemstone workshop", |_, _| {
            save_to_project(&project, &held)
        })
        .is_err());
    assert_eq!(ws.catalog, before);
    assert_eq!(
        crate::goals::load_from_project(&project).unwrap(),
        Some(held)
    );
}

#[test]
fn inspection_shows_shared_access_without_inferring_flow() {
    let (_tmp, mut ws, f) = workspace();
    reference(&mut ws, f[4], "private/settings.ini");
    let graph = &mut ws.index.harvest.graph;
    graph.globals = vec![(f[4], 0x8000), (f[5], 0x8000), (f[6], 0x9000)];
    graph.global_writes = vec![(f[5], 0x8000)];
    ws.globals_read_by_rva.insert(f[4], vec![0x8000]);
    ws.globals_written_by_rva.insert(f[5], vec![0x8000]);
    ws.redact = true;
    let inspection = ws.function_inspect(&json!({"rva":f[4]})).unwrap();
    let ctx = &inspection["structural_context"];
    assert_eq!(ctx["file_categories"], json!(["preferences"]));
    assert_eq!(
        ctx["shared_globals"],
        json!([{"global_rva":0x8000,"access":"read_or_address","other_rva":f[5],"other_access":"write"}])
    );
    assert!(!ctx.to_string().contains("private"));
    reference(&mut ws, f[5], "PlayerHealth");
    reference(&mut ws, f[4], "PlayerHealth");
    ws.index.harvest.graph.calls = vec![(f[4], f[5])];
    ws.callers_by_rva.insert(f[5], vec![f[4]]);
    ws.callees_by_rva.insert(f[4], vec![f[5]]);
    ws.inspection.take();
    let report = ws.focus_goal("health").unwrap();
    assert_eq!(report["clues"][0]["rva"], format!("0x{:X}", f[5]));
    assert!(report["clues"][0]["reasons"]
        .to_string()
        .contains("related_function"));
}

#[test]
fn negative_control_after_question_does_not_change_the_role() {
    assert_eq!(
        question_role(
            "How does this game save progress? Check whether settings writes explain it."
        ),
        Some("core.save_load")
    );
    assert_eq!(question_role("How do I save settings?"), None);
    assert_eq!(question_role("Where are logs saved?"), None);
}

#[test]
fn registry_target_must_be_an_indexed_function() {
    use sledgehammer_index::catalog::{Registry, RegistryEntry, RegistryShape};
    let (_tmp, mut ws, f) = workspace();
    let non_function = Rva(f[2] + 1);
    assert!(!ws.index.functions.contains_key(&non_function));
    ws.index.harvest.catalog.registries.push(Registry {
        shape: RegistryShape::PointerTable {
            start: Rva(0x9900),
            stride: 16,
            name_offset: 0,
            target_offset: 8,
        },
        entries: vec![RegistryEntry {
            name: EntryName::Text("PlayerHealth".into()),
            target: non_function,
        }],
    });
    let result = ws.focus_goal("health").unwrap();
    assert_eq!(result["outcome"], "abstain");
    assert_eq!(result["clues"], json!([]));
    ws.index.harvest.catalog.registries[0].entries[0].target = Rva(f[2]);
    assert_eq!(
        ws.focus_goal("health").unwrap()["clues"][0]["source_ref"],
        format!("fn:0x{:08X}", f[2])
    );
}

#[test]
fn camera_preference_questions_stay_custom() {
    for q in [
        "Where are field of view settings saved?",
        "Where are FOV settings saved?",
    ] {
        assert_eq!(question_role(q), None);
    }
}
