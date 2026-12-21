//! The fence holds: one test per refusal, on generated fixtures only.

use crate::common;
use std::fs;
use std::path::{Path, PathBuf};

use common::{hazard, marker_pack, title, World, FN_RVA, PACKED_LEN, PACKED_RVA};
use serde_json::json;
use sledgehammer_autopilot::fence::{
    content_check, per_build_schema, ContentProblem, Fence, FenceRule, LaunchCondition, LiveRule,
    ToolCall, BINARY_EXTENSIONS, PER_BUILD_SCHEMAS, PICTURE_EXTENSIONS,
};
use sledgehammer_autopilot::mission::Mission;
use sledgehammer_autopilot::recon::{self, LoadedPack, ReconReport};
use sledgehammer_discover::engine_pack::Pack;

fn packs_with(mission: &Mission, extra: &[(&str, String)]) -> Vec<LoadedPack> {
    let mut packs = recon::load_packs(mission, &[]).unwrap();
    for (name, text) in extra {
        packs.push(LoadedPack {
            source: format!("extra:{name}"),
            pack: Pack::parse(text.as_bytes()).unwrap(),
        });
    }
    packs
}

fn recon_of(w: &World, extra: &[(&str, String)]) -> ReconReport {
    let m = w.mission();
    recon::recon(&m, &packs_with(&m, extra)).unwrap()
}

fn rules(r: &ReconReport) -> Vec<LiveRule> {
    r.live.refusals.iter().map(|x| x.rule).collect()
}

/// Consent ask, with a way to start the game and a save folder, as a mission needs them.
fn ask() -> &'static str {
    "[live]\nconsent = \"ask\"\nlauncher = \"launch.exe\"\nsave_dirs = [\"{Documents}/Saves\"]\n"
}

#[test]
fn a_clean_single_player_install_with_consent_may_go_live() {
    let w = World::new("Game.exe");
    w.write_mission(ask());
    let r = recon_of(&w, &[]);
    assert!(r.live.allowed, "{:?}", r.live);
    assert_eq!(
        r.live.conditions,
        vec![
            LaunchCondition::GatePreflight,
            LaunchCondition::NoOnlineFlags,
            LaunchCondition::AskOwnerFirst
        ]
    );
    assert!(r.warnings.iter().any(|w| w.contains("no engine pack")));
}

#[test]
fn live_is_refused_when_consent_is_never() {
    let w = World::new("Game.exe");
    let r = recon_of(&w, &[]);
    assert!(!r.live.allowed);
    assert_eq!(rules(&r), vec![LiveRule::ConsentNever]);
}

#[test]
fn live_is_refused_on_anti_cheat_files_in_the_install_folder() {
    for file in [
        "EasyAntiCheat/settings.json",
        "start_protected_game.exe",
        "sub/BattlEye/x.txt",
    ] {
        let w = World::new("Game.exe");
        w.write_mission(ask());
        w.install_file(file);
        let r = recon_of(&w, &[]);
        assert_eq!(rules(&r), vec![LiveRule::AntiCheat], "{file}");
        assert!(!r.install.anti_cheat.is_empty(), "{file}");
        // The report names files relative to the install folder, never a full path.
        let text = serde_json::to_string(&r).unwrap();
        assert!(!text.contains(w.root.to_str().unwrap()), "{text}");
    }
}

#[test]
fn live_is_refused_on_a_store_build() {
    let w = World::new("Game.exe");
    w.write_mission(ask());
    w.install_file("MicrosoftGame.Config");
    let r = recon_of(&w, &[]);
    assert_eq!(rules(&r), vec![LiveRule::StoreBuild]);

    // A Store install path refuses too (the gate's path fragments).
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap().join("WindowsApps");
    fs::create_dir_all(&root).unwrap();
    let w = World::at(tmp, &root, "Game.exe");
    w.write_mission(ask());
    let r = recon_of(&w, &[]);
    assert!(r.install.store_path);
    assert_eq!(rules(&r), vec![LiveRule::StoreBuild]);
}

#[test]
fn live_is_refused_when_a_pack_refuses() {
    let w = World::new("Game.exe");
    w.write_mission(ask());
    w.install_file("engine.marker");

    // refuse_all: live refused, and the run's stop rules see the hazard.
    let pack = marker_pack(
        "fixture",
        &title("fixture-game", "Game.exe", "target"),
        &hazard("everything", r#""*""#, "refuse_all"),
    );
    let r = recon_of(&w, &[("refuse-all.json", pack)]);
    assert_eq!(rules(&r), vec![LiveRule::PackRefusesAll]);
    assert!(r.refuses_all().is_some());

    // An unlisted title of a recognising pack: probes refused.
    let r = recon_of(&w, &[("unlisted.json", marker_pack("fixture", "", ""))]);
    assert_eq!(rules(&r), vec![LiveRule::PackRefusesProbes]);
    assert!(r.refuses_all().is_none());

    // A gate-only title.
    let pack = marker_pack("fixture", &title("gate-game", "Game.exe", "gate_only"), "");
    let r = recon_of(&w, &[("gate.json", pack)]);
    assert_eq!(rules(&r), vec![LiveRule::GateOnlyTitle]);
    assert_eq!(r.title.as_deref(), Some("gate-game"));

    // A title the pack marks online-only.
    let pack = marker_pack(
        "fixture",
        &title("fixture-game", "Game.exe", "target"),
        &hazard("online-only", r#""fixture-game""#, "warn"),
    );
    let r = recon_of(&w, &[("online.json", pack)]);
    assert_eq!(rules(&r), vec![LiveRule::OnlineOnlyTitle]);

    // A firewall requirement does not refuse; it becomes a launch condition.
    let pack = marker_pack(
        "fixture",
        &title("fixture-game", "Game.exe", "target"),
        &hazard("phones-home", r#""*""#, "require_firewall_block"),
    );
    let r = recon_of(&w, &[("firewall.json", pack)]);
    assert!(r.live.allowed, "{:?}", r.live);
    assert!(r.live.conditions.contains(&LaunchCondition::FirewallBlock));
}

#[test]
fn the_deny_list_and_story_mode_rule() {
    let w = World::new("ForzaHorizon6.exe");
    w.write_mission(ask());
    let r = recon_of(&w, &[]);
    assert_eq!(rules(&r), vec![LiveRule::NeverLiveTitle]);

    let w = World::new("RDR2.exe");
    w.write_mission(ask());
    let r = recon_of(&w, &[]);
    assert!(r.live.allowed);
    assert!(r.live.conditions.contains(&LaunchCondition::StoryModeOnly));
}

#[test]
fn recon_marks_the_packed_section_opaque() {
    let w = World::new("Game.exe");
    let r = recon_of(&w, &[]);
    assert_eq!(r.opaque_ranges.len(), 1, "{:?}", r.opaque_ranges);
    let range = &r.opaque_ranges[0];
    assert_eq!(range.section, ".packed");
    assert_eq!(
        (range.start, range.end),
        (PACKED_RVA, PACKED_RVA + PACKED_LEN)
    );
    // .text stays readable.
    assert!(r
        .identify
        .code
        .sections
        .iter()
        .any(|s| s.name == ".text" && !s.opaque));
    // The report round-trips through recon.json.
    let path = w.root.join("recon.json");
    fs::write(&path, serde_json::to_vec(&r).unwrap()).unwrap();
    assert_eq!(recon::read_recon(&path).unwrap(), r);
}

fn fence_for(w: &World, base: &Path) -> Fence {
    let m = w.mission();
    let r = recon_of(w, &[]);
    Fence::new(&m, &r, base)
}

fn call<'a>(tool: &'a str, args: &'a serde_json::Value) -> ToolCall<'a> {
    ToolCall {
        tool,
        args,
        live: false,
        rva_is_offset: false,
    }
}

#[test]
fn tools_are_refused_inside_opaque_code() {
    let w = World::new("Game.exe");
    let fence = fence_for(&w, &w.root);
    let inside = format!("0x{:X}", PACKED_RVA + 0x40);

    for (tool, args) in [
        ("function_inspect", json!({ "rva": inside })),
        (
            "decompile_target",
            json!({ "rva": PACKED_RVA + 0x40, "goal_id": "x" }),
        ),
        ("struct_slice", json!({ "function_rva": inside })),
        (
            "propose_candidate",
            json!({ "goal_id": "x", "kind": "function", "rva": inside }),
        ),
        (
            "request_approval",
            json!({ "goal_id": "x", "rival_options": [{ "rva": inside, "label": "r" }] }),
        ),
    ] {
        let err = fence.check(&call(tool, &args)).unwrap_err();
        assert_eq!(err.rule, FenceRule::ProtectedCode, "{tool}");
        assert!(err.reason.contains(".packed"), "{}", err.reason);
    }

    // Readable code is open.
    let ok = json!({ "rva": format!("0x{FN_RVA:X}") });
    fence.check(&call("function_inspect", &ok)).unwrap();
    // The end of the range is outside it.
    let edge = json!({ "rva": PACKED_RVA + PACKED_LEN });
    fence.check(&call("function_inspect", &edge)).unwrap();
    // A field offset is not an RVA.
    let offset = json!({ "goal_id": "x", "kind": "field_offset", "rva": PACKED_RVA + 8 });
    let field = ToolCall {
        rva_is_offset: true,
        ..call("propose_candidate", &offset)
    };
    fence.check(&field).unwrap();
    // But its containing function is.
    let offset = json!({ "goal_id": "x", "kind": "field_offset", "rva": 8, "fn_rva": inside });
    let field = ToolCall {
        rva_is_offset: true,
        ..call("propose_candidate", &offset)
    };
    assert!(fence.check(&field).is_err());
}

/// The line of Autopilot's harvest: a live harvest copies the game's module out of memory,
/// which on a build with opaque code is the restored code. The fence refuses the tool for a
/// build with any opaque range, whatever the arguments say, and not for a readable one.
#[test]
fn a_live_harvest_is_refused_for_a_build_with_any_opaque_code() {
    let w = World::new("Game.exe");
    w.write_mission(ask());
    let m = w.mission();
    let mut r = recon_of(&w, &[]);
    assert!(r.live.allowed && !r.opaque_ranges.is_empty());
    let args = json!({ "reason": "the catalog is thin" });
    let live_call = ToolCall {
        live: true,
        ..call("harvest_registries", &args)
    };
    let fence = Fence::new(&m, &r, &w.root);
    let err = fence.check(&live_call).unwrap_err();
    assert_eq!(err.rule, FenceRule::ProtectedCode);
    assert!(err.reason.contains(".packed"), "{}", err.reason);
    assert!(
        err.reason.contains("never takes a live harvest"),
        "{}",
        err.reason
    );
    // Other live tools do not care about the harvest's rule.
    fence
        .check(&ToolCall {
            live: true,
            ..call("live_status", &json!({}))
        })
        .unwrap();

    // The same build with its opaque ranges gone (readable code) may be harvested.
    r.opaque_ranges.clear();
    let fence = Fence::new(&m, &r, &w.root);
    fence.check(&live_call).unwrap();
}

#[test]
fn only_a_proposals_own_rva_can_be_a_field_offset() {
    let w = World::new("Game.exe");
    let fence = fence_for(&w, &w.root);
    let inside = format!("0x{:X}", PACKED_RVA + 0x40);
    let refused = |tool: &str, args: serde_json::Value| {
        let c = ToolCall {
            rva_is_offset: true,
            ..call(tool, &args)
        };
        let err = fence.check(&c).unwrap_err();
        assert_eq!(err.rule, FenceRule::ProtectedCode, "{tool} {args}");
    };
    // Another tool's `rva` is an RVA, whatever the caller says.
    refused(
        "function_inspect",
        json!({ "rva": inside, "kind": "field" }),
    );
    refused("decompile_target", json!({ "rva": inside, "goal_id": "x" }));
    // A proposal's nested `rva` (a rival, an evidence item) is an RVA too.
    refused(
        "propose_candidate",
        json!({ "goal_id": "x", "rva": 8, "evidence": [{ "rva": inside }] }),
    );
    // Rivals named without an object are addresses all the same.
    for rivals in [
        json!([inside]),
        json!([PACKED_RVA + 0x40]),
        json!([{ "rva": inside }]),
    ] {
        let args = json!({ "goal_id": "x", "strategy": "rival_elimination", "rivals": rivals });
        let err = fence.check(&call("run_replication", &args)).unwrap_err();
        assert_eq!(err.rule, FenceRule::ProtectedCode, "{args}");
    }
    let err = fence
        .check(&call(
            "run_replication",
            &json!({ "approval_request_rivals": [PACKED_RVA + 0x40] }),
        ))
        .unwrap_err();
    assert!(err.reason.contains("approval_request_rivals"), "{err}");
    // Sentences about rivals are not addresses.
    fence
        .check(&call(
            "approve_goal",
            &json!({ "rivals_ruled_out": ["The twin at 0x1280 shares no anchor."] }),
        ))
        .unwrap();
}

#[test]
fn a_goals_stored_addresses_are_fenced() {
    use sledgehammer_discover::goals::{GoalCandidate, GoalCatalog};
    use sledgehammer_scan::TargetKind;

    let w = World::new("Game.exe");
    let fence = fence_for(&w, &w.root);
    let mut catalog = GoalCatalog::new_empty(&"0".repeat(64), None).unwrap();
    catalog
        .add_custom_goal(
            Some("f.fn"),
            "A function",
            "",
            None,
            Some(TargetKind::Function),
        )
        .unwrap();
    catalog
        .add_custom_goal(
            Some("f.field"),
            "A field",
            "",
            None,
            Some(TargetKind::FieldOffset),
        )
        .unwrap();
    let with = |id: &str, kind: TargetKind, rva: u32, fn_rva: Option<u32>| {
        let mut goal = catalog.get(id).unwrap().clone();
        goal.candidate = Some(GoalCandidate {
            kind,
            rva: Some(rva),
            fn_rva,
            signatures: Vec::new(),
            contract: None,
            field_spec: None,
            icf_shared: false,
            hook_mechanism: None,
            verified_build: None,
            verification_errors: Vec::new(),
            counterevidence: None,
        });
        goal
    };
    let inside = PACKED_RVA + 0x40;
    // No candidate, or a candidate in readable code: open.
    fence.check_goal(catalog.get("f.fn").unwrap()).unwrap();
    fence
        .check_goal(&with("f.fn", TargetKind::Function, FN_RVA, None))
        .unwrap();
    // A function inside the packed section.
    let err = fence
        .check_goal(&with("f.fn", TargetKind::Function, inside, None))
        .unwrap_err();
    assert_eq!(err.rule, FenceRule::ProtectedCode);
    assert!(err.reason.contains("goal f.fn's candidate"), "{err}");
    // A field's offset is not an RVA; its writer function is.
    fence
        .check_goal(&with(
            "f.field",
            TargetKind::FieldOffset,
            inside,
            Some(FN_RVA),
        ))
        .unwrap();
    let err = fence
        .check_goal(&with("f.field", TargetKind::FieldOffset, 8, Some(inside)))
        .unwrap_err();
    assert!(err.reason.contains("candidate function"), "{err}");
    // A function candidate on a field goal (or the other way round) is read as an RVA.
    assert!(fence
        .check_goal(&with("f.field", TargetKind::Function, inside, None))
        .is_err());
    assert!(fence
        .check_goal(&with("f.fn", TargetKind::FieldOffset, inside, None))
        .is_err());
}

#[test]
fn tools_are_refused_paths_into_the_install_folder() {
    let w = World::new("Game.exe");
    w.install_file("data/level.pak");
    let elsewhere = w.root.join("recordings");
    fs::create_dir_all(&elsewhere).unwrap();
    let fence = fence_for(&w, &w.root);

    let refused = |args: serde_json::Value| {
        let err = fence.check(&call("trace_readiness", &args)).unwrap_err();
        assert_eq!(err.rule, FenceRule::ProtectedCode, "{args}");
        assert!(err.reason.contains("install folder"), "{}", err.reason);
    };
    refused(json!({ "recordings_dir": w.game.to_str().unwrap() }));
    refused(json!({ "recordings_dir": w.game.join("data").to_str().unwrap() }));
    refused(json!({ "plan_path": w.game.join("data/level.pak").to_str().unwrap() }));
    // Relative paths resolve against the server's folder; `..` cannot hide one.
    refused(json!({ "recordings_dir": "game/data" }));
    refused(json!({ "recordings_dir": "recordings/../game" }));
    // A path that does not exist yet is still inside.
    refused(json!({ "out_path": w.game.join("new/out.json").to_str().unwrap() }));

    // The EXE itself and paths elsewhere are open.
    fence
        .check(&call("x", &json!({ "path": w.exe.to_str().unwrap() })))
        .unwrap();
    fence
        .check(&call(
            "trace_readiness",
            &json!({ "recordings_dir": "recordings" }),
        ))
        .unwrap();
    fence
        .check(&call(
            "trace_readiness",
            &json!({ "recordings_dir": elsewhere.to_str().unwrap() }),
        ))
        .unwrap();
}

#[cfg(unix)]
#[test]
fn a_link_into_the_install_folder_is_refused() {
    let w = World::new("Game.exe");
    let link = w.root.join("innocent");
    std::os::unix::fs::symlink(&w.game, &link).unwrap();
    let fence = fence_for(&w, &w.root);
    let args = json!({ "recordings_dir": link.join("data").to_str().unwrap() });
    assert!(fence.check(&call("trace_readiness", &args)).is_err());
}

#[test]
fn live_tools_follow_the_live_verdict() {
    let w = World::new("Game.exe");
    let fence = fence_for(&w, &w.root);
    let args = json!({});
    let live = ToolCall {
        live: true,
        ..call("live_status", &args)
    };
    let err = fence.check(&live).unwrap_err();
    assert_eq!(err.rule, FenceRule::SinglePlayer);
    assert!(err.reason.contains("consent is never"), "{}", err.reason);

    w.write_mission(ask());
    let fence = fence_for(&w, &w.root);
    fence.check(&live).unwrap();
    let summary = fence.summary();
    assert_eq!(summary["live"]["allowed"], true);
    assert_eq!(summary["rules"].as_array().unwrap().len(), 5);
}

fn repo_with(files: &[(&str, Vec<u8>)]) -> (tempfile::TempDir, Vec<PathBuf>) {
    let tmp = tempfile::tempdir().unwrap();
    let mut list = Vec::new();
    for (rel, bytes) in files {
        let path = tmp.path().join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, bytes).unwrap();
        list.push(PathBuf::from(rel));
    }
    (tmp, list)
}

fn problems_of(root: &Path, file: &str) -> Vec<ContentProblem> {
    let mut v: Vec<ContentProblem> = content_check(root, &[PathBuf::from(file)])
        .into_iter()
        .map(|f| f.problem)
        .collect();
    v.sort();
    v.dedup();
    v
}

#[test]
fn the_content_check_finds_schemas_after_large_rows() {
    let row = "x".repeat(300 * 1024);
    for kind in [
        "capabilities",
        "capability-answers",
        "trace-freeze",
        "trace-label-review",
    ] {
        let json = format!("{{\"rows\":[\"{row}\"],\n\"schema\"\n:\n\"sledgehammer.{kind}/1\"}}");
        let jsonl = format!("{{\"row\":\"{row}\"}}\n{{\"schema\":\"sledgehammer.{kind}/1\"}}\n");
        let (repo, _) = repo_with(&[
            ("out/data.json", json.as_bytes().to_vec()),
            ("out/data.jsonl", jsonl.as_bytes().to_vec()),
            ("crate/tests/fixtures/data.json", json.into_bytes()),
            ("scripts/fixtures/data.jsonl", jsonl.into_bytes()),
        ]);
        for path in ["out/data.json", "out/data.jsonl"] {
            assert_eq!(
                problems_of(repo.path(), path),
                vec![ContentProblem::PerBuildArtifact],
                "{kind} in {path}"
            );
        }
        for path in [
            "crate/tests/fixtures/data.json",
            "scripts/fixtures/data.jsonl",
        ] {
            assert!(
                problems_of(repo.path(), path).is_empty(),
                "{kind} in {path}"
            );
        }
    }
}

#[test]
fn the_content_check_refuses_each_kind_of_game_data() {
    // Decompiler output, built from parts so this file never trips the check itself.
    let strong = format!(
        "void f(void)\n{{\n  /* {}{} */\n}}\n",
        "WARNING: Could not recover ", "jumptable"
    );
    let weak = format!(
        "{}{} f(long p)\n{{\n  {}{}x = {}{}0x1234);\n  return DAT_{}40;\n}}\n",
        "undefined", "8", "undefined", "4 ", "LO", "DWORD(", "1"
    );
    let per_build = br#"{ "schema": "sledgehammer.goals/1", "goals": [] }"#.to_vec();
    let recon_json = br#"{"schema":"sledgehammer.autopilot-recon/1"}"#.to_vec();
    let mut pe = b"MZ".to_vec();
    pe.extend_from_slice(&[0x90; 62]);
    let (tmp, files) = repo_with(&[
        (".sledgehammer-local/run.json", b"{}".to_vec()),
        ("crate/.sledgehammer-local/ai-session.json", b"{}".to_vec()),
        ("assets/level.pak", b"x".to_vec()),
        ("docs/shot.PNG", b"x".to_vec()),
        ("notes/readme.txt", pe),
        ("notes/elf.txt", b"\x7fELF\x02\x01".to_vec()),
        ("big/blob.txt", vec![b'a'; 1024 * 1024 + 1]),
        ("out/goals.json", per_build.clone()),
        ("out/recon.json", recon_json),
        ("keys/oracle.json", b"{}".to_vec()),
        ("keys/game_addresses.json", b"{}".to_vec()),
        ("src/decomp.c", strong.into_bytes()),
        ("src/weak.c", weak.into_bytes()),
        ("saves/slot1.sav", b"x".to_vec()),
        ("crate/tests/fixtures/goals.json", per_build.clone()),
        ("tests/fixtures/goals.json", per_build),
        ("src/clean.rs", b"fn main() {}\n".to_vec()),
    ]);
    let root = tmp.path();
    use ContentProblem as P;
    for (file, want) in [
        (".sledgehammer-local/run.json", vec![P::LocalScratch]),
        (
            "crate/.sledgehammer-local/ai-session.json",
            vec![P::LocalScratch],
        ),
        ("assets/level.pak", vec![P::BinaryFormat]),
        ("docs/shot.PNG", vec![P::Picture]),
        ("notes/readme.txt", vec![P::Executable]),
        ("notes/elf.txt", vec![P::Executable]),
        ("big/blob.txt", vec![P::TooLarge]),
        ("out/goals.json", vec![P::PerBuildArtifact]),
        ("out/recon.json", vec![P::PerBuildArtifact]),
        ("keys/oracle.json", vec![P::AnswerKey]),
        ("keys/game_addresses.json", vec![P::AnswerKey]),
        ("src/decomp.c", vec![P::DecompiledCode]),
        ("src/weak.c", vec![P::DecompiledCode]),
        ("saves/slot1.sav", vec![P::SaveFile]),
        ("crate/tests/fixtures/goals.json", vec![]),
        ("tests/fixtures/goals.json", vec![]),
        ("src/clean.rs", vec![]),
    ] {
        assert_eq!(problems_of(root, file), want, "{file}");
    }

    // One call over every file finds them all; a deleted file carries nothing.
    let mut all = files.clone();
    all.push(PathBuf::from("gone/deleted.exe"));
    let findings = content_check(root, &all);
    assert_eq!(findings.len(), 14, "{findings:#?}");

    // Paths that leave the repository are refused.
    for bad in ["../outside.txt", "/etc/hostname"] {
        assert_eq!(problems_of(root, bad), vec![P::OutsideRoot], "{bad}");
    }
}

#[test]
fn the_content_check_keeps_the_scripts_lists() {
    let script = fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/content-guard.sh"),
    )
    .unwrap();
    // The extension case lines: `*.exe|*.dll|...)`.
    let exts_of = |marker: &str| -> Vec<String> {
        let line = script
            .lines()
            .find(|l| l.trim_start().starts_with(marker))
            .unwrap_or_else(|| panic!("no case line starting {marker}"));
        line.trim()
            .trim_end_matches(')')
            .split('|')
            .map(|p| p.trim_start_matches("*.").to_owned())
            .collect()
    };
    let mut binary = exts_of("*.exe|");
    let mut ours: Vec<String> = BINARY_EXTENSIONS.iter().map(|s| (*s).to_owned()).collect();
    binary.sort();
    ours.sort();
    assert_eq!(binary, ours);
    let mut pictures = exts_of("*.jpg|");
    let mut ours: Vec<String> = PICTURE_EXTENSIONS.iter().map(|s| (*s).to_owned()).collect();
    pictures.sort();
    ours.sort();
    assert_eq!(pictures, ours);

    let kinds = script
        .split("sledgehammer\\.(")
        .nth(1)
        .and_then(|rest| rest.split(")/").next())
        .unwrap();
    for kind in kinds.split('|') {
        assert!(
            PER_BUILD_SCHEMAS.contains(&kind),
            "content_check misses the script's per-build kind {kind}"
        );
    }
    for kind in PER_BUILD_SCHEMAS {
        assert!(
            kinds.split('|').any(|k| k == kind),
            "scripts/content-guard.sh misses the per-build kind {kind}"
        );
    }
}

/// Every Autopilot file that describes one build or holds answers is a per-build kind,
/// in the fence and in CI's script; only the mission and the run state are not.
#[test]
fn every_autopilot_file_of_a_build_is_a_per_build_kind() {
    use sledgehammer_autopilot::{
        cli, consent, fixture, harvest, live_session, playbook, policy, recipe, recon, report,
        saves, score, trust,
    };
    for schema in [
        consent::CONSENT_REQUEST_SCHEMA,
        consent::CONSENT_ANSWER_SCHEMA,
        live_session::LIVE_SESSION_SCHEMA,
        saves::SAVE_BACKUP_SCHEMA,
        recon::RECON_SCHEMA,
        report::REPORT_SCHEMA,
        report::GOALS_AT_START_SCHEMA,
        playbook::FIRST_PASS_SCHEMA,
        policy::RUN_POLICY_SCHEMA,
        trust::TRUST_SCHEMA,
        fixture::FIXTURE_KEY_SCHEMA,
        score::SCORE_SCHEMA,
        cli::PLAN_SCHEMA,
        recipe::RECIPE_SCHEMA,
        recipe::RECIPE_RESULT_SCHEMA,
        harvest::HARVEST_SCHEMA,
        sledgehammer_autopilot::game::GAME_SCHEMA,
    ] {
        let kind = schema
            .strip_prefix("sledgehammer.")
            .and_then(|rest| rest.split('/').next())
            .unwrap();
        assert!(PER_BUILD_SCHEMAS.contains(&kind), "{kind}");
        let file = format!("{{\n  \"schema\": \"{schema}\",\n  \"goals\": []\n}}\n");
        assert_eq!(per_build_schema(file.as_bytes()), Some(kind), "{file}");
    }
}

/// The lead comparison's answer key, by its name; saves of games that give them no
/// extension; and the comparison's own files, by their schema.
#[test]
fn the_content_check_refuses_the_answer_key_saves_by_name_and_scores() {
    use sledgehammer_autopilot::{cli, fixture, score};
    use sledgehammer_discover::goals_ops::is_forbidden_answer_key_path;
    let schema = |s: &str| format!("{{\"schema\": \"{s}\", \"goals\": []}}").into_bytes();
    let (tmp, _) = repo_with(&[
        ("fixture/answer-key.json", b"{}".to_vec()),
        ("other/Answer-Key.JSON", b"{}".to_vec()),
        ("saves/ManualSave-1/sav.dat", b"x".to_vec()),
        ("saves/profile/SRDR30000", b"x".to_vec()),
        ("out/key.json", schema(fixture::FIXTURE_KEY_SCHEMA)),
        ("out/score.json", schema(score::SCORE_SCHEMA)),
        ("out/plan.json", schema(cli::PLAN_SCHEMA)),
        ("tests/fixtures/score.json", schema(score::SCORE_SCHEMA)),
        ("notes/answer-key.md", b"How the key is read.\n".to_vec()),
        ("notes/sav.data", b"x".to_vec()),
        ("notes/rdr3-notes.md", b"x".to_vec()),
    ]);
    let root = tmp.path();
    use ContentProblem as P;
    for (file, want) in [
        ("fixture/answer-key.json", vec![P::AnswerKey]),
        ("other/Answer-Key.JSON", vec![P::AnswerKey]),
        ("saves/ManualSave-1/sav.dat", vec![P::SaveFile]),
        ("saves/profile/SRDR30000", vec![P::SaveFile]),
        ("out/key.json", vec![P::PerBuildArtifact]),
        ("out/score.json", vec![P::PerBuildArtifact]),
        ("out/plan.json", vec![P::PerBuildArtifact]),
        ("tests/fixtures/score.json", vec![]),
        ("notes/answer-key.md", vec![]),
        ("notes/sav.data", vec![]),
        ("notes/rdr3-notes.md", vec![]),
    ] {
        assert_eq!(problems_of(root, file), want, "{file}");
    }
    // Only the push check refuses the key by its name: the goal tools' answer-key rule,
    // which the owner's `score --key` passes, does not.
    assert!(!is_forbidden_answer_key_path(Path::new(fixture::KEY_FILE)));
}

/// A folder is walked, as `git status` names a new folder and not its files; what cannot
/// be walked is refused, not skipped.
#[test]
fn the_content_check_walks_folders_and_refuses_what_it_cannot_walk() {
    let mut pe = b"MZ".to_vec();
    pe.extend_from_slice(&[0x90; 62]);
    let (tmp, _) = repo_with(&[
        ("new/clean.rs", b"fn main() {}\n".to_vec()),
        ("new/deep/level.pak", b"x".to_vec()),
        ("new/deep/slot1.sav", b"x".to_vec()),
        ("new/deep/notes.txt", b"plain\n".to_vec()),
        (".sledgehammer-local/run.json", b"{}".to_vec()),
        ("src/clean.rs", b"fn main() {}\n".to_vec()),
        ("bin/tool.txt", pe),
    ]);
    let root = tmp.path();
    use ContentProblem as P;
    let found = |paths: &[&str]| -> Vec<(String, ContentProblem)> {
        let paths: Vec<PathBuf> = paths.iter().map(PathBuf::from).collect();
        content_check(root, &paths)
            .into_iter()
            .map(|f| (f.path, f.problem))
            .collect()
    };
    let want = vec![
        ("new/deep/level.pak".to_owned(), P::BinaryFormat),
        ("new/deep/slot1.sav".to_owned(), P::SaveFile),
    ];
    for given in ["new", "new/", "./new"] {
        assert_eq!(found(&[given]), want, "{given}");
    }
    assert_eq!(
        found(&[root.join("new").to_str().unwrap()]),
        want,
        "an absolute path"
    );
    // The root itself: every file, local scratch included, under its own path.
    let all = found(&["."]);
    assert!(all.contains(&(".sledgehammer-local/run.json".to_owned(), P::LocalScratch)));
    assert!(all.contains(&("new/deep/level.pak".to_owned(), P::BinaryFormat)));
    assert!(all.contains(&("bin/tool.txt".to_owned(), P::Executable)));
    assert_eq!(all.len(), 4, "{all:?}");

    #[cfg(unix)]
    {
        // A link to a folder may leave the repository: it is refused, not walked. A link
        // to a file is checked as the file.
        std::os::unix::fs::symlink(root.join("new/deep"), root.join("linked")).unwrap();
        std::os::unix::fs::symlink(root.join("bin/tool.txt"), root.join("tool-link")).unwrap();
        assert_eq!(
            found(&["linked"]),
            vec![("linked".to_owned(), P::Unreadable)]
        );
        assert_eq!(
            found(&["tool-link"]),
            vec![("tool-link".to_owned(), P::Executable)]
        );
        // Walking a folder does not follow a link in it either.
        std::os::unix::fs::symlink(root.join("new"), root.join("new/deep/back")).unwrap();
        assert_eq!(
            found(&["new"]),
            vec![
                ("new/deep/back".to_owned(), P::Unreadable),
                ("new/deep/level.pak".to_owned(), P::BinaryFormat),
                ("new/deep/slot1.sav".to_owned(), P::SaveFile),
            ]
        );
    }
}
