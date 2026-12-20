use super::*;
use sledgehammer_index::{
    catalog::{CatalogImport, CatalogString, ImportUse, StringUse},
    project::{self, IndexOptions},
};

fn workspace() -> (tempfile::TempDir, GoalWorkspace) {
    let tmp = tempfile::tempdir().unwrap();
    let game = tmp.path().join("game");
    std::fs::create_dir(&game).unwrap();
    let exe = game.join("sample.exe");
    std::fs::write(
        &exe,
        sledgehammer_scan::testing::sample_game(0, false, false)
            .builder
            .build_file(),
    )
    .unwrap();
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
    (tmp, ws)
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
    let (_tmp, mut ws) = workspace();
    for (rva, text) in [
        (0x2000, "save/preferences.ini"),
        (0x3000, "private/saves/slot.sav"),
        (0x4000, "private/assets/data.pak"),
        (0x5000, "save_slot"),
        (0x6000, "screenshot.sav"),
    ] {
        reference(&mut ws, rva, text);
    }
    for (symbol, owners) in [
        ("WriteFile", vec![0x2000, 0x3000, 0x6000]),
        ("ReadFile", vec![0x4000]),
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
            "0x3000",
        ),
        ("Where are assets read?", "core.asset_loader", "0x4000"),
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
    assert_eq!(save["rivals"][0]["rva"], "0x5000");
}

#[test]
fn distinguishes_rpg_and_camera_without_promoting_field_matches() {
    let (_tmp, mut ws) = workspace();
    assert_eq!(
        ws.focus_goal("How is player health calculated?").unwrap()["outcome"],
        "abstain"
    );
    for (rva, label) in [
        (0x3000, "PlayerHealth"),
        (0x4000, "CameraTransform"),
        (0x5000, "Inventory"),
        (0x6000, "Currency"),
    ] {
        reference(&mut ws, rva, label);
    }
    for (question, id, rva) in [
        (
            "How is player health calculated?",
            "rpg.health_damage",
            "0x3000",
        ),
        ("camera", "core.camera_transform", "0x4000"),
        ("inventory", "rpg.inventory_give", "0x5000"),
        ("currency", "rpg.currency", "0x6000"),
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
    assert!(!report.to_string().contains("private hold"));
}

#[test]
fn private_custom_is_idempotent_and_never_a_text_oracle() {
    let (_tmp, mut ws) = workspace();
    reference(&mut ws, 0x3000, "PrivateDragon");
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
    let (_tmp, mut ws) = workspace();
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
    let (_tmp, mut ws) = workspace();
    reference(&mut ws, 0x5000, "GetCamera");
    reference(&mut ws, 0x6000, "SetCamera");
    let report = ws.focus_goal("field of view").unwrap();
    assert_eq!(report["outcome"], "abstain");
    assert_eq!(report["tied"], true);
    assert_eq!(report["clues"], json!([]));
    assert_eq!(report["rivals"].as_array().unwrap().len(), 2);
}

#[test]
fn denied_focus_leaves_no_new_goal() {
    let (_tmp, mut ws) = workspace();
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
    let (_tmp, mut ws) = workspace();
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
