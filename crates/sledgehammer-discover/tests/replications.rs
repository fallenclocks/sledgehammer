//! Tool-run replications (`GoalWorkspace::run_replication`): each offline strategy runs its
//! check on a generated EXE with known answers, and records the attempt attested `tool:`.
//! Every strategy has a fixture where it confirms and one where it fails or is honestly
//! inconclusive. Nothing here comes from a real game.

use std::fs;
use std::path::PathBuf;

use serde_json::{json, Value};
use sledgehammer_discover::approvals::{
    judge_catalog, read_replications, ReplicationOutcome, ReplicationStrategy,
};
use sledgehammer_discover::attest::{tool_names, Attestation};
use sledgehammer_discover::goals::{open_or_init_project, save_to_project};
use sledgehammer_discover::goals_ops::{GoalWorkspace, GoalWorkspaceConfig};
use sledgehammer_discover::naming::file_sha256;
use sledgehammer_discover::offline::{run, Options};
use sledgehammer_scan::testing::{section_rva, Blob, PeBuilder, SCN_CODE, SCN_DATA, SCN_RDATA};
use sledgehammer_scan::TargetKind;

struct Fixture {
    _tmp: tempfile::TempDir,
    project: PathBuf,
    exe: PathBuf,
    fn_a: u32,
    fn_b: u32,
    dup_a: u32,
    dup_b: u32,
    writer: u32,
    caller: u32,
    writer_overlap: u32,
    writer_byte: u32,
    lonely: u32,
}

/// `sub rsp, 0x28; lea rcx, [rip + string]; mov eax, marker; add rsp, 0x28; ret`.
fn string_fn(at: u32, string_rva: u32, marker: u32) -> Vec<u8> {
    let disp = (i64::from(string_rva) - i64::from(at + 11)) as i32;
    let mut b = vec![0x48, 0x83, 0xEC, 0x28, 0x48, 0x8D, 0x0D];
    b.extend_from_slice(&disp.to_le_bytes());
    b.push(0xB8);
    b.extend_from_slice(&marker.to_le_bytes());
    b.extend_from_slice(&[0x48, 0x83, 0xC4, 0x28, 0xC3]);
    b
}

fn call_to(at: u32, target: u32) -> Vec<u8> {
    let mut b = vec![0xE8];
    b.extend_from_slice(&((i64::from(target) - i64::from(at + 5)) as i32).to_le_bytes());
    b
}

fn fixture() -> Fixture {
    let text_rva = section_rva(0);
    let rdata_rva = section_rva(1);
    let data_rva = section_rva(2);
    let pdata_rva = section_rva(3);

    let mut rdata = Blob::data(rdata_rva, 0x1000);
    let unwind = rdata.put(0x100, &[0x01, 0x04, 0x00, 0x00]);
    let str_a = rdata.put(0x200, b"StrA_Unique\0");
    let str_b = rdata.put(0x240, b"StrB_Unique\0");
    let str_shared = rdata.put(0x280, b"Shared_Name\0");
    let data = Blob::data(data_rva, 0x1000);
    let mut text = Blob::code(text_rva, 0x2000);
    let mut entries: Vec<(u32, u32)> = Vec::new();
    let mut put = |text: &mut Blob, off: u32, body: Vec<u8>| -> u32 {
        let at = text_rva + off;
        text.put(off as usize, &body);
        entries.push((at, at + body.len() as u32));
        at
    };

    let fn_a = text_rva + 0x100;
    put(&mut text, 0x100, string_fn(fn_a, str_a, 0x1111_1111));
    let fn_b = text_rva + 0x180;
    put(&mut text, 0x180, string_fn(fn_b, str_b, 0x2222_2222));
    let dup_a = text_rva + 0x200;
    put(&mut text, 0x200, string_fn(dup_a, str_shared, 0x3333_3333));
    let dup_b = text_rva + 0x280;
    put(&mut text, 0x280, string_fn(dup_b, str_shared, 0x4444_4444));

    // A caller of all four, so they are each other's neighbours.
    let caller = text_rva + 0x300;
    let mut body = vec![0x48, 0x83, 0xEC, 0x28];
    for (i, t) in [fn_a, fn_b, dup_a, dup_b].into_iter().enumerate() {
        body.extend(call_to(caller + 4 + 5 * i as u32, t));
    }
    body.extend_from_slice(&[0x48, 0x83, 0xC4, 0x28, 0xC3]);
    put(&mut text, 0x300, body);

    // writer: mov [rcx+0x48], edx. (A function with a call the slicer does not enter gets
    // no field sites at all, so the writers here make none.)
    let writer = text_rva + 0x400;
    put(
        &mut text,
        0x400,
        vec![
            0x48, 0x83, 0xEC, 0x28, 0x89, 0x51, 0x48, 0x48, 0x83, 0xC4, 0x28, 0xC3,
        ],
    );
    // Two fields that overlap: a dword at +0x48 and a word at +0x4A.
    let writer_overlap = text_rva + 0x500;
    put(
        &mut text,
        0x500,
        vec![0x89, 0x51, 0x48, 0x66, 0x89, 0x51, 0x4A, 0xC3],
    );
    // A byte store at +0x48.
    let writer_byte = text_rva + 0x580;
    put(&mut text, 0x580, vec![0x88, 0x51, 0x48, 0xC3]);
    // Nothing calls it, and it has no string or global.
    let lonely = text_rva + 0x600;
    put(
        &mut text,
        0x600,
        vec![
            0x48, 0x83, 0xEC, 0x28, 0xB8, 0x01, 0x5A, 0x5A, 0x5A, 0x48, 0x83, 0xC4, 0x28, 0xC3,
        ],
    );

    let mut pdata = Blob::data(pdata_rva, 0x1000);
    entries.sort_unstable();
    for (i, &(b, e)) in entries.iter().enumerate() {
        pdata.put_u32(i * 12, b);
        pdata.put_u32(i * 12 + 4, e);
        pdata.put_u32(i * 12 + 8, unwind);
    }
    let bytes = PeBuilder::new()
        .section(".text", SCN_CODE, text.bytes)
        .section(".rdata", SCN_RDATA, rdata.bytes)
        .section(".data", SCN_DATA, data.bytes)
        .section(".pdata", SCN_RDATA, pdata.bytes)
        .data_directory(3, pdata_rva, (entries.len() * 12) as u32)
        .build_file();
    let _ = file_sha256(&bytes);

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("game");
    let project = tmp.path().join("project");
    fs::create_dir_all(&root).unwrap();
    let exe = root.join("Demo.exe");
    fs::write(&exe, &bytes).unwrap();
    let mut opts = Options {
        root,
        out: project.clone(),
        ..Options::default()
    };
    opts.index.exe_only = true;
    opts.index.exe = Some(exe.clone());
    run(&opts, || false, |_| {}).unwrap();

    let (mut catalog, _) = open_or_init_project(&project).unwrap();
    for (id, kind) in [
        ("t.field.ok", TargetKind::FieldOffset),
        ("t.field.overlap", TargetKind::FieldOffset),
        ("t.field.width", TargetKind::FieldOffset),
        ("t.field.none", TargetKind::FieldOffset),
        ("t.sig.ok", TargetKind::Function),
        ("t.sig.elsewhere", TargetKind::Function),
        ("t.sig.single", TargetKind::Function),
        ("t.rival.ok", TargetKind::Function),
        ("t.rival.tie", TargetKind::Function),
        ("t.rival.none", TargetKind::Function),
    ] {
        catalog
            .add_custom_goal(
                Some(id),
                id,
                "fixture goal for tool-run replications",
                Some("cap.test"),
                Some(kind),
            )
            .unwrap();
    }
    save_to_project(&project, &catalog).unwrap();
    Fixture {
        _tmp: tmp,
        project,
        exe,
        fn_a,
        fn_b,
        dup_a,
        dup_b,
        writer,
        caller,
        writer_overlap,
        writer_byte,
        lonely,
    }
}

impl Fixture {
    /// A workspace with the EXE, as the tools need it.
    fn ws(&self) -> GoalWorkspace {
        GoalWorkspace::open(GoalWorkspaceConfig {
            exe_path: Some(self.exe.clone()),
            ..GoalWorkspaceConfig::offline(self.project.clone())
        })
        .unwrap()
    }

    /// What an agent does: attach a candidate, as its own claim. No EXE, so the signatures
    /// stay as given.
    fn lead(&self, goal: &str, kind: &str, rva: u32, extra: Value) {
        let mut ws =
            GoalWorkspace::open(GoalWorkspaceConfig::offline(self.project.clone())).unwrap();
        let mut args = json!({
            "goal_id": goal,
            "kind": kind,
            "rva": format!("0x{rva:X}"),
            "counterevidence": "Checked the neighbouring functions of the fixture; none shares this answer.",
            "evidence": [{
                "kind": "static_anchor",
                "summary": "fixture lead",
                "source_ref": format!("fn:0x{rva:08X}"),
            }],
        });
        for (k, v) in extra.as_object().unwrap() {
            args[k] = v.clone();
        }
        ws.propose_candidate(&args, &Attestation::agent("test-agent").unwrap())
            .unwrap();
    }

    fn field(&self, goal: &str, offset: u32, writer: u32, ty: &str) {
        self.lead(
            goal,
            "field_offset",
            offset,
            json!({
                "fn_rva": format!("0x{writer:X}"),
                "field_owner": "Player",
                "field_type": ty,
                "signatures": [],
            }),
        );
    }

    fn string_lead(&self, goal: &str, rva: u32, string: &str) {
        self.lead(
            goal,
            "function",
            rva,
            json!({ "signatures": [{ "kind": "string_ref", "string": string }] }),
        );
    }
}

fn tool_attested(report: &sledgehammer_discover::goals_ops::ReplicationReport, tool: &str) {
    assert!(report.recorded, "{report:?}");
    let by = report.attested_by.as_deref().unwrap();
    assert!(
        by.starts_with(&format!("tool:{tool}@")),
        "attested {by}, wanted tool {tool}"
    );
}

/// The attempts of one goal as written to disk.
fn attempts(fx: &Fixture, goal: &str) -> Vec<sledgehammer_discover::approvals::ReplicationAttempt> {
    read_replications(&fx.project)
        .unwrap()
        .into_iter()
        .filter(|a| a.goal_id == goal)
        .collect()
}

#[test]
fn struct_slice_confirms_a_field_the_slice_agrees_with() {
    let fx = fixture();
    fx.field("t.field.ok", 0x48, fx.writer, "u32");
    let report = fx
        .ws()
        .run_replication("t.field.ok", ReplicationStrategy::StructSlice, &[])
        .unwrap();
    tool_attested(&report, tool_names::REPLICATE_STRUCT_SLICE);
    assert_eq!(
        report.outcome,
        Some(ReplicationOutcome::Confirmed),
        "{report:?}"
    );
    assert!(report.summary.contains("width 4"), "{}", report.summary);
    assert!(report.summary.contains("write"), "{}", report.summary);
    assert!(report.evidence_refs.contains(&"field:0x48".to_owned()));
    assert!(report
        .evidence_refs
        .iter()
        .any(|r| r.starts_with(&format!("fn:0x{:08X}", fx.writer))));
    let on_disk = attempts(&fx, "t.field.ok");
    assert_eq!(on_disk.len(), 1);
    assert_eq!(on_disk[0].strategy, ReplicationStrategy::StructSlice);
    assert_eq!(on_disk[0].outcome, ReplicationOutcome::Confirmed);
    assert!(on_disk[0].attested_by.as_ref().unwrap().is_tool());
}

#[test]
fn struct_slice_fails_on_another_width_an_overlapping_field_or_no_access() {
    let fx = fixture();
    fx.field("t.field.width", 0x48, fx.writer_byte, "u32");
    fx.field("t.field.overlap", 0x48, fx.writer_overlap, "u32");
    fx.field("t.field.none", 0x60, fx.writer, "u32");
    let mut ws = fx.ws();
    for (goal, needle) in [
        ("t.field.width", "not the expected 4"),
        ("t.field.overlap", "overlapping"),
        ("t.field.none", "no access at field 0x60"),
    ] {
        let report = ws
            .run_replication(goal, ReplicationStrategy::StructSlice, &[])
            .unwrap();
        tool_attested(&report, tool_names::REPLICATE_STRUCT_SLICE);
        assert_eq!(
            report.outcome,
            Some(ReplicationOutcome::Failed),
            "{goal}: {report:?}"
        );
        assert!(
            report.summary.contains(needle),
            "{goal}: {}",
            report.summary
        );
        let on_disk = attempts(&fx, goal);
        assert_eq!(on_disk[0].outcome, ReplicationOutcome::Failed);
        assert!(on_disk[0].suggested_human_test.is_some());
    }
}

#[test]
fn struct_slice_is_inconclusive_where_the_slicer_could_not_follow_a_call() {
    let fx = fixture();
    // The caller's own calls are not entered, so its slice is empty for a reason that
    // says nothing about the field.
    fx.field("t.field.none", 0x48, fx.caller, "u32");
    let report = fx
        .ws()
        .run_replication("t.field.none", ReplicationStrategy::StructSlice, &[])
        .unwrap();
    tool_attested(&report, tool_names::REPLICATE_STRUCT_SLICE);
    assert_eq!(
        report.outcome,
        Some(ReplicationOutcome::Inconclusive),
        "{report:?}"
    );
    assert!(report.summary.contains("incomplete"), "{}", report.summary);
}

#[test]
fn orthogonal_signature_confirms_two_families_and_fails_or_waits_otherwise() {
    let fx = fixture();
    fx.string_lead("t.sig.ok", fx.fn_a, "StrA_Unique");
    fx.lead(
        "t.sig.single",
        "function",
        fx.lonely,
        json!({ "signatures": [] }),
    );
    fx.string_lead("t.sig.elsewhere", fx.lonely, "StrB_Unique");
    let mut ws = fx.ws();
    // Two families: the string the agent gave and the pattern the tool synthesizes.
    ws.auto_sig_goal("t.sig.ok").unwrap();
    let ok = ws
        .run_replication("t.sig.ok", ReplicationStrategy::OrthogonalSignature, &[])
        .unwrap();
    tool_attested(&ok, tool_names::REPLICATE_SIGNATURES);
    assert_eq!(ok.outcome, Some(ReplicationOutcome::Confirmed), "{ok:?}");

    // A string signature that lands on another function fails.
    let elsewhere = ws
        .run_replication(
            "t.sig.elsewhere",
            ReplicationStrategy::OrthogonalSignature,
            &[],
        )
        .unwrap();
    tool_attested(&elsewhere, tool_names::REPLICATE_SIGNATURES);
    assert_eq!(
        elsewhere.outcome,
        Some(ReplicationOutcome::Failed),
        "{elsewhere:?}"
    );
    assert!(
        elsewhere.summary.contains("lands on"),
        "{}",
        elsewhere.summary
    );

    // One family only: every signature agrees, but nothing is orthogonal yet.
    ws.auto_sig_goal("t.sig.single").unwrap();
    let single = ws
        .run_replication(
            "t.sig.single",
            ReplicationStrategy::OrthogonalSignature,
            &[],
        )
        .unwrap();
    assert_eq!(
        single.outcome,
        Some(ReplicationOutcome::Inconclusive),
        "{single:?}"
    );

    // No signature at all: nothing to check, nothing recorded.
    let before = read_replications(&fx.project).unwrap().len();
    fx.lead(
        "t.rival.none",
        "function",
        fx.lonely,
        json!({ "signatures": [] }),
    );
    let none = fx
        .ws()
        .run_replication(
            "t.rival.none",
            ReplicationStrategy::OrthogonalSignature,
            &[],
        )
        .unwrap();
    assert!(!none.recorded && none.outcome.is_none(), "{none:?}");
    assert_eq!(read_replications(&fx.project).unwrap().len(), before);
}

#[test]
fn rival_elimination_rules_out_rivals_by_a_checked_difference_or_fails_on_a_tie() {
    let fx = fixture();
    fx.string_lead("t.rival.ok", fx.fn_a, "StrA_Unique");
    fx.string_lead("t.rival.tie", fx.dup_a, "Shared_Name");
    let mut ws = fx.ws();

    // The functions that share the caller are found and each lacks the string.
    let ok = ws
        .run_replication("t.rival.ok", ReplicationStrategy::RivalElimination, &[])
        .unwrap();
    tool_attested(&ok, tool_names::REPLICATE_RIVALS);
    assert_eq!(ok.outcome, Some(ReplicationOutcome::Confirmed), "{ok:?}");
    assert!(ok.summary.contains("StrA_Unique"), "{}", ok.summary);
    for rival in [fx.fn_b, fx.dup_a, fx.dup_b] {
        assert!(
            ok.evidence_refs.contains(&format!("fn:0x{rival:08X}")),
            "{ok:?}"
        );
    }

    // A rival the caller names is checked too.
    let named = ws
        .run_replication(
            "t.rival.ok",
            ReplicationStrategy::RivalElimination,
            &[fx.fn_b],
        )
        .unwrap();
    assert_eq!(named.outcome, Some(ReplicationOutcome::Confirmed));

    // The twin that references the same string matches as well as the candidate.
    let tie = ws
        .run_replication("t.rival.tie", ReplicationStrategy::RivalElimination, &[])
        .unwrap();
    tool_attested(&tie, tool_names::REPLICATE_RIVALS);
    assert_eq!(tie.outcome, Some(ReplicationOutcome::Failed), "{tie:?}");
    assert!(
        tie.summary.contains(&format!("0x{:X}", fx.dup_b)),
        "{}",
        tie.summary
    );

    // With nothing around it to compare, the honest answer is inconclusive.
    fx.lead(
        "t.rival.none",
        "function",
        fx.lonely,
        json!({ "signatures": [] }),
    );
    let none = fx
        .ws()
        .run_replication("t.rival.none", ReplicationStrategy::RivalElimination, &[])
        .unwrap();
    assert_eq!(
        none.outcome,
        Some(ReplicationOutcome::Inconclusive),
        "{none:?}"
    );
}

#[test]
fn a_strategy_that_cannot_run_records_nothing_and_a_live_one_is_refused() {
    let fx = fixture();
    fx.string_lead("t.rival.ok", fx.fn_a, "StrA_Unique");
    let empty_tools = tempfile::tempdir().unwrap();
    let mut ws = GoalWorkspace::open(GoalWorkspaceConfig {
        exe_path: Some(fx.exe.clone()),
        tools_dir: Some(empty_tools.path().to_path_buf()),
        ..GoalWorkspaceConfig::offline(fx.project.clone())
    })
    .unwrap();
    // A struct slice of a function goal, and P-Code with no toolchain.
    for strategy in [
        ReplicationStrategy::StructSlice,
        ReplicationStrategy::GhidraPcode,
    ] {
        let r = ws.run_replication("t.rival.ok", strategy, &[]).unwrap();
        assert!(!r.recorded && r.outcome.is_none(), "{r:?}");
        assert!(r.summary.starts_with("not available"), "{}", r.summary);
    }
    assert!(attempts(&fx, "t.rival.ok").is_empty());
    for strategy in [
        ReplicationStrategy::LiveWatchpoint,
        ReplicationStrategy::LiveActionTrace,
        ReplicationStrategy::LiveRegistryPack,
        ReplicationStrategy::LiveMutation,
        ReplicationStrategy::CustomProbe,
    ] {
        assert!(ws.run_replication("t.rival.ok", strategy, &[]).is_err());
    }
    // Without the EXE nothing runs.
    let mut offline =
        GoalWorkspace::open(GoalWorkspaceConfig::offline(fx.project.clone())).unwrap();
    let err = offline
        .run_replication("t.rival.ok", ReplicationStrategy::RivalElimination, &[])
        .unwrap_err();
    assert!(err.contains("--exe"), "{err}");
    assert!(ws
        .run_replication("no.such.goal", ReplicationStrategy::RivalElimination, &[])
        .is_err());
}

#[test]
fn the_judge_counts_what_the_tools_recorded_as_tool_checked_roads() {
    let fx = fixture();
    fx.field("t.field.ok", 0x48, fx.writer, "u32");
    let mut ws = fx.ws();
    ws.run_replication("t.field.ok", ReplicationStrategy::StructSlice, &[])
        .unwrap();
    let judged = judge_catalog(
        &sledgehammer_discover::goals::load_from_project(&fx.project)
            .unwrap()
            .unwrap(),
        &read_replications(&fx.project).unwrap(),
        Some("t.field.ok"),
    )
    .unwrap();
    let j = &judged[0];
    assert!(
        j.corroboration_roads
            .contains(&"replication:struct_slice".to_owned()),
        "{:?}",
        j.corroboration_roads
    );
    let road = j
        .roads
        .iter()
        .find(|r| r.road == "replication:struct_slice")
        .unwrap();
    assert_eq!(road.class.as_str(), "structural");
    assert!(road.attested_by.as_ref().unwrap().is_tool());
    // A structural road is never semantic by itself.
    assert!(!j.semantic_road_checked);
}

#[test]
fn data_goal_with_fn_rva_runs_rival_elimination_and_pcode_dispatch() {
    let fx = fixture();
    let (mut catalog, _) = open_or_init_project(&fx.project).unwrap();
    catalog
        .add_custom_goal(
            Some("t.data.singleton"),
            "Singleton data global",
            "Singleton data accessed by fn_a",
            Some("cap.engine"),
            Some(TargetKind::Data),
        )
        .unwrap();
    save_to_project(&fx.project, &catalog).unwrap();

    // Propose a Data goal whose accessor function is fx.fn_a.
    let data_rva = section_rva(2) + 0x10;
    fx.lead(
        "t.data.singleton",
        "data",
        data_rva,
        json!({
            "fn_rva": format!("0x{:X}", fx.fn_a),
            "signatures": []
        }),
    );

    let mut ws = fx.ws();
    let rep = ws
        .run_replication(
            "t.data.singleton",
            ReplicationStrategy::RivalElimination,
            &[fx.fn_b],
        )
        .unwrap();
    tool_attested(&rep, tool_names::REPLICATE_RIVALS);
    assert_eq!(rep.outcome, Some(ReplicationOutcome::Confirmed), "{rep:?}");
    assert!(
        rep.summary.contains(&format!("0x{:X}", fx.fn_b)),
        "{}",
        rep.summary
    );

    // P-Code should recognize fn_rva on a Data goal and only report missing toolchain,
    // rather than rejecting the goal kind.
    let empty_tools = tempfile::tempdir().unwrap();
    let mut no_ghidra = GoalWorkspace::open(GoalWorkspaceConfig {
        exe_path: Some(fx.exe.clone()),
        tools_dir: Some(empty_tools.path().to_path_buf()),
        ..GoalWorkspaceConfig::offline(fx.project.clone())
    })
    .unwrap();
    let pcode = no_ghidra
        .run_replication("t.data.singleton", ReplicationStrategy::GhidraPcode, &[])
        .unwrap();
    assert!(!pcode.recorded && pcode.outcome.is_none());
    assert!(
        pcode.summary.contains("no cached Ghidra toolchain"),
        "expected toolchain check rather than kind refusal, got: {}",
        pcode.summary
    );
}

#[test]
fn rival_elimination_keeps_callees_ahead_of_many_callers_and_skips_crt_hubs() {
    // Build a synthetic PE with:
    // - `registrar` (0 strings, 1 distinctive callee `helper`, 70 callers > MAX_ANCHORS=64)
    // - `crt_hub` (0 strings, 0 callees, 280 callers including all 70 registrar callers)
    // - `peer_rival` (0 strings, 0 callees, 1 shared caller with registrar)
    let text_rva = section_rva(0);
    let rdata_rva = section_rva(1);
    let pdata_rva = section_rva(2);

    let mut rdata = Blob::data(rdata_rva, 0x1000);
    let unwind = rdata.put(0x100, &[0x01, 0x04, 0x00, 0x00]);
    let mut text = Blob::code(text_rva, 0x8000);
    let mut entries: Vec<(u32, u32)> = Vec::new();
    let mut put = |text: &mut Blob, off: u32, body: Vec<u8>| -> u32 {
        let at = text_rva + off;
        text.put(off as usize, &body);
        entries.push((at, at + body.len() as u32));
        at
    };

    let helper = put(&mut text, 0x100, vec![0xB8, 0x42, 0x00, 0x00, 0x00, 0xC3]);
    let crt_hub = put(&mut text, 0x120, vec![0xB8, 0x99, 0x00, 0x00, 0x00, 0xC3]);
    let peer_rival = put(&mut text, 0x140, vec![0xB8, 0x77, 0x00, 0x00, 0x00, 0xC3]);

    // registrar calls helper.
    let reg_at = text_rva + 0x160;
    let mut reg_body = vec![0x48, 0x83, 0xEC, 0x28];
    reg_body.extend(call_to(reg_at + 4, helper));
    reg_body.extend_from_slice(&[0x48, 0x83, 0xC4, 0x28, 0xC3]);
    let registrar = put(&mut text, 0x160, reg_body);

    // 70 static-init style callers calling registrar + crt_hub (first also calls peer_rival).
    let mut cursor = 0x200u32;
    for i in 0..70u32 {
        let at = text_rva + cursor;
        let mut body = vec![0x48, 0x83, 0xEC, 0x28];
        body.extend(call_to(at + 4, registrar));
        body.extend(call_to(at + 9, crt_hub));
        if i == 0 {
            body.extend(call_to(at + 14, peer_rival));
        }
        body.extend_from_slice(&[0x48, 0x83, 0xC4, 0x28, 0xC3]);
        let len = body.len() as u32;
        put(&mut text, cursor, body);
        cursor += (len + 0x1F) & !0x0F;
    }

    // 210 additional unrelated callers of crt_hub so crt_hub has 280 callers (>= 256 and >= 2x registrar).
    for _ in 0..210u32 {
        let at = text_rva + cursor;
        let mut body = vec![0x48, 0x83, 0xEC, 0x28];
        body.extend(call_to(at + 4, crt_hub));
        body.extend_from_slice(&[0x48, 0x83, 0xC4, 0x28, 0xC3]);
        let len = body.len() as u32;
        put(&mut text, cursor, body);
        cursor += (len + 0x1F) & !0x0F;
    }

    let mut pdata = Blob::data(pdata_rva, (entries.len() * 12).max(0x1000));
    entries.sort_unstable();
    for (i, &(b, e)) in entries.iter().enumerate() {
        pdata.put_u32(i * 12, b);
        pdata.put_u32(i * 12 + 4, e);
        pdata.put_u32(i * 12 + 8, unwind);
    }
    let bytes = PeBuilder::new()
        .section(".text", SCN_CODE, text.bytes)
        .section(".rdata", SCN_RDATA, rdata.bytes)
        .section(".pdata", SCN_RDATA, pdata.bytes)
        .data_directory(3, pdata_rva, (entries.len() * 12) as u32)
        .build_file();

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("game");
    let project = tmp.path().join("project");
    fs::create_dir_all(&root).unwrap();
    let exe = root.join("HubDemo.exe");
    fs::write(&exe, &bytes).unwrap();
    let mut opts = Options {
        root,
        out: project.clone(),
        ..Options::default()
    };
    opts.index.exe_only = true;
    opts.index.exe = Some(exe.clone());
    run(&opts, || false, |_| {}).unwrap();

    let (mut catalog, _) = open_or_init_project(&project).unwrap();
    catalog
        .add_custom_goal(
            Some("t.reg"),
            "Registrar with many callers",
            "Registrar called by 70 static initializers",
            Some("cap.console"),
            Some(TargetKind::Function),
        )
        .unwrap();
    save_to_project(&project, &catalog).unwrap();

    let mut ws = GoalWorkspace::open(GoalWorkspaceConfig {
        exe_path: Some(exe),
        ..GoalWorkspaceConfig::offline(project)
    })
    .unwrap();
    ws.propose_candidate(
        &json!({
            "goal_id": "t.reg",
            "kind": "function",
            "rva": format!("0x{registrar:X}"),
            "signatures": [],
            "evidence": [{
                "id": "e1",
                "kind": "static_anchor",
                "source_ref": format!("fn:0x{registrar:08X}"),
                "summary": "registrar candidate"
            }],
            "counterevidence": "Checked peer_rival and ruled it out because it does not call helper."
        }),
        &Attestation::agent("test").unwrap(),
    )
    .unwrap();

    // Auto-rival discovery should skip crt_hub (280 callers, 0 strings) and rule out peer_rival
    // using registrar's callee `helper` (which must not be truncated by the 70 callers).
    let rep = ws
        .run_replication(
            "t.reg",
            ReplicationStrategy::RivalElimination,
            &[peer_rival],
        )
        .unwrap();
    tool_attested(&rep, tool_names::REPLICATE_RIVALS);
    assert_eq!(rep.outcome, Some(ReplicationOutcome::Confirmed), "{rep:?}");
    assert!(
        !rep.evidence_refs.contains(&format!("fn:0x{crt_hub:08X}")),
        "ubiquitous stringless CRT hub should be filtered from auto-rivals: {:?}",
        rep.evidence_refs
    );
}
