//! Phase P2.5 tests: two-build structural correspondence, five-bucket epistemic
//! classification, offline explorer Build Diff publication, and CLI `struct-diff` / `run --baseline`.

use std::collections::BTreeMap;
use std::fs;
use std::process::Command;

use serde_json::{json, Value};
use sledgehammer_discover::explorer::{publish_with_diff, Inputs};
use sledgehammer_discover::ghidra::embedded_exporter_sha256;
use sledgehammer_discover::naming::file_sha256;
use sledgehammer_discover::project::{self, IndexOptions, Project};
use sledgehammer_discover::struct_diff::{
    diff_builds, match_functions, BuildInputs, CorrespondenceMethod, DiffBucket, DiffOptions,
    StructDiffReport, STRUCT_DIFF_SCHEMA,
};
use sledgehammer_discover::structure_v2::{
    AccessKind, AlternativeHypothesis, BatchSettings, FunctionHypothesis,
    FunctionSignatureHypothesis, FunctionStatus, OwnerHypothesis, OwnerKind, ParamSignature,
    SiteHypothesis, StructureBatch, ValueKind, STRUCTURE_V2_SCHEMA,
};
use sledgehammer_scan::testing::{
    section_rva, Blob, PeBuilder, DEFAULT_IMAGE_BASE, SCN_CODE, SCN_DATA, SCN_RDATA,
};

struct BuiltExe {
    bytes: Vec<u8>,
    build: String,
    fn_rv_list: Vec<u32>,
}

fn build_synthetic_exe(funcs: &[&[u8]], pad_prefix: usize) -> BuiltExe {
    let text_rva = section_rva(0);
    let rdata_rva = section_rva(1);
    let data_rva = section_rva(2);
    let pdata_rva = section_rva(3);

    let mut text = Blob::code(text_rva, 0x400);
    let mut cursor = pad_prefix;
    let mut fn_entries = Vec::new();
    for body in funcs {
        let rva = text.put(cursor, body);
        fn_entries.push((rva, body.len() as u32));
        cursor = (cursor + body.len() + 15) & !15;
    }

    let mut rdata = Blob::data(rdata_rva, 0x400);
    let unwind_rva = rdata.put(0x20, &[0x01, 0x00, 0x00, 0x00]);
    rdata.put_cstr(0x80, "synthetic_struct_diff");

    let mut data = Blob::data(data_rva, 0x100);
    data.put(0x10, &[1, 2, 3, 4]);

    let mut pdata = Blob::data(pdata_rva, fn_entries.len().max(1) * 12);
    for (idx, (begin, len)) in fn_entries.iter().enumerate() {
        pdata.put_u32(idx * 12, *begin);
        pdata.put_u32(idx * 12 + 4, begin + len);
        pdata.put_u32(idx * 12 + 8, unwind_rva);
    }

    let bytes = PeBuilder::new()
        .section(".text", SCN_CODE, text.bytes)
        .section(".rdata", SCN_RDATA, rdata.bytes)
        .section(".data", SCN_DATA, data.bytes)
        .section(".pdata", SCN_RDATA, pdata.bytes)
        .data_directory(3, pdata_rva, (fn_entries.len() * 12) as u32)
        .build_file();
    let build = file_sha256(&bytes);

    BuiltExe {
        bytes,
        build,
        fn_rv_list: fn_entries.into_iter().map(|(r, _)| r).collect(),
    }
}

fn empty_batch(build: &str, functions: Vec<FunctionHypothesis>) -> StructureBatch {
    StructureBatch {
        schema: STRUCTURE_V2_SCHEMA.to_owned(),
        build: build.to_owned(),
        image_base: DEFAULT_IMAGE_BASE,
        provider: "ghidra.pcode".to_owned(),
        tool_version: "12.2".to_owned(),
        jdk_version: "25.0.5.1+2".to_owned(),
        exporter_sha256: embedded_exporter_sha256(),
        settings: BatchSettings {
            decompile_timeout_secs: 30,
            max_functions: 256,
            analysis_mode: "targeted".to_owned(),
            simplify_style: "decompile".to_owned(),
            c_output: false,
        },
        functions,
    }
}

fn param_owner(index: u32, type_name: Option<&str>) -> OwnerHypothesis {
    OwnerHypothesis {
        kind: OwnerKind::Param,
        index: Some(index),
        global_rva: None,
        type_name: type_name.map(str::to_owned),
        evidence: "decompiler_param".to_owned(),
    }
}

fn ok_fn(
    entry_rva: u32,
    sites: Vec<SiteHypothesis>,
    param_count: u32,
    return_kind: &str,
) -> FunctionHypothesis {
    let mutates_memory = sites
        .iter()
        .any(|s| matches!(s.access, AccessKind::Write | AccessKind::ReadWrite));
    FunctionHypothesis {
        entry_rva,
        status: FunctionStatus::Ok,
        reason: None,
        decompile_ms: Some(15),
        sites,
        calls: Vec::new(),
        signature: Some(FunctionSignatureHypothesis {
            calling_convention: "__fastcall".to_owned(),
            param_count,
            params: (0..param_count)
                .map(|i| ParamSignature {
                    index: i,
                    storage: if i == 0 { "RCX" } else { "RDX" }.to_owned(),
                    size: 8,
                    kind: "pointer".to_owned(),
                })
                .collect(),
            return_storage: if return_kind == "void" { "void" } else { "RAX" }.to_owned(),
            return_size: if return_kind == "void" { 0 } else { 4 },
            return_kind: return_kind.to_owned(),
            mutates_memory,
        }),
        limitations: Vec::new(),
    }
}

fn site(
    site_rva: u32,
    access: AccessKind,
    width: u32,
    value_kind: ValueKind,
    owner: OwnerHypothesis,
    offset: i64,
) -> SiteHypothesis {
    SiteHypothesis {
        site_rva,
        access,
        width,
        value_kind,
        owner,
        deref_path: Vec::new(),
        offset,
        indexed: false,
        alternatives: Vec::new(),
        limitations: Vec::new(),
    }
}

fn synthetic_review_bundle(build: &str, candidates: Vec<Value>, approved: Vec<Value>) -> Value {
    json!({
        "schema": "sledgehammer.review-candidates/1",
        "build": build,
        "revision": "rev-synthetic",
        "selection_sha256": "1".repeat(64),
        "review_sha256": "2".repeat(64),
        "candidates": candidates,
        "approved": approved,
        "rejected": [],
        "diff": {},
        "attempted": 1,
        "review_only": true
    })
}

#[test]
fn shifted_field_disp8_to_disp32_crossing_and_unchanged_static_match() {
    // f0 (shifted 0x74 -> 0x90): mov eax, [rcx+0x74]; ret -> mov eax, [rcx+0x90]; ret
    // f1 (unchanged 0x10): mov edx, [rcx+0x10]; mov eax, edx; ret
    let base_f0 = [
        0x48, 0x83, 0xEC, 0x28, 0x8B, 0x41, 0x74, 0x48, 0x83, 0xC4, 0x28, 0xC3,
    ];
    let base_f1 = [
        0x48, 0x83, 0xEC, 0x20, 0x8B, 0x51, 0x10, 0x89, 0xD0, 0x48, 0x83, 0xC4, 0x20, 0xC3,
    ];
    let cur_f0 = [
        0x48, 0x83, 0xEC, 0x28, 0x8B, 0x81, 0x90, 0x00, 0x00, 0x00, 0x48, 0x83, 0xC4, 0x28, 0xC3,
    ];
    let cur_f1 = base_f1;

    let base_exe = build_synthetic_exe(&[&base_f0, &base_f1], 0x00);
    // Shift cur_f0 and cur_f1 to different RVAs to ensure correspondence is non-trivial.
    let cur_exe = build_synthetic_exe(&[&cur_f0, &cur_f1], 0x40);

    let b_batch = empty_batch(
        &base_exe.build,
        vec![
            ok_fn(
                base_exe.fn_rv_list[0],
                vec![site(
                    base_exe.fn_rv_list[0] + 4,
                    AccessKind::Read,
                    4,
                    ValueKind::Int,
                    param_owner(0, Some("Player")),
                    0x74,
                )],
                1,
                "int",
            ),
            ok_fn(
                base_exe.fn_rv_list[1],
                vec![site(
                    base_exe.fn_rv_list[1] + 4,
                    AccessKind::Read,
                    4,
                    ValueKind::Int,
                    param_owner(0, Some("Player")),
                    0x10,
                )],
                1,
                "int",
            ),
        ],
    );

    let c_batch = empty_batch(
        &cur_exe.build,
        vec![
            ok_fn(
                cur_exe.fn_rv_list[0],
                vec![site(
                    cur_exe.fn_rv_list[0] + 4,
                    AccessKind::Read,
                    4,
                    ValueKind::Int,
                    param_owner(0, Some("Player")),
                    0x90,
                )],
                1,
                "int",
            ),
            ok_fn(
                cur_exe.fn_rv_list[1],
                vec![site(
                    cur_exe.fn_rv_list[1] + 4,
                    AccessKind::Read,
                    4,
                    ValueKind::Int,
                    param_owner(0, Some("Player")),
                    0x10,
                )],
                1,
                "int",
            ),
        ],
    );

    let base_in = BuildInputs {
        build: &base_exe.build,
        structure: Some(&b_batch),
        exe: Some(&base_exe.bytes),
        module_index: None,
        reviewed: None,
    };
    let cur_in = BuildInputs {
        build: &cur_exe.build,
        structure: Some(&c_batch),
        exe: Some(&cur_exe.bytes),
        module_index: None,
        reviewed: None,
    };

    let report = diff_builds(&base_in, &cur_in, &DiffOptions::default()).unwrap();
    assert_eq!(report.schema, STRUCT_DIFF_SCHEMA);
    assert_eq!(report.counts.matched_functions, 2);
    assert_eq!(report.counts.shifted_fields, 1);
    assert_eq!(report.counts.disp8_to_disp32_crossings, 1);

    let shifted = report
        .fields
        .iter()
        .find(|f| f.old_offset == Some(0x74))
        .expect("shifted field 0x74 -> 0x90");
    assert_eq!(shifted.bucket, DiffBucket::Changed);
    assert!(!shifted.verified);
    assert!(!shifted.approval_carried_forward);
    assert_eq!(shifted.new_offset, Some(0x90));
    assert_eq!(shifted.delta, Some(28));
    assert!(shifted.disp8_to_disp32_crossing);

    let unchanged_field = report
        .fields
        .iter()
        .find(|f| f.old_offset == Some(0x10))
        .expect("unchanged field +0x10");
    assert_eq!(
        unchanged_field.bucket,
        DiffBucket::CorroboratedStaticUnverified
    );
    assert!(!unchanged_field.verified);
    assert!(unchanged_field.native_corroborated);
    assert_eq!(unchanged_field.delta, Some(0));
    assert!(!unchanged_field.disp8_to_disp32_crossing);

    let unchanged_fn = report
        .functions
        .iter()
        .find(|f| f.baseline_rva == Some(base_exe.fn_rv_list[1]))
        .unwrap();
    assert_eq!(
        unchanged_fn.bucket,
        DiffBucket::CorroboratedStaticUnverified
    );
    assert!(!unchanged_fn.verified);
}

#[test]
fn prior_baseline_review_is_never_carried_forward_while_current_review_is_verified() {
    let f0_code = [
        0x48, 0x83, 0xEC, 0x20, 0x8B, 0x41, 0x10, 0x48, 0x83, 0xC4, 0x20, 0xC3,
    ];
    let f1_code = [
        0x48, 0x83, 0xEC, 0x28, 0x8B, 0x51, 0x24, 0x89, 0xD0, 0x48, 0x83, 0xC4, 0x28, 0xC3,
    ];

    let base_exe = build_synthetic_exe(&[&f0_code, &f1_code], 0x00);
    let cur_exe = build_synthetic_exe(&[&f0_code, &f1_code], 0x30);

    let b_batch = empty_batch(
        &base_exe.build,
        vec![
            ok_fn(
                base_exe.fn_rv_list[0],
                vec![site(
                    base_exe.fn_rv_list[0] + 4,
                    AccessKind::Read,
                    4,
                    ValueKind::Int,
                    param_owner(0, Some("Player")),
                    0x10,
                )],
                1,
                "int",
            ),
            ok_fn(
                base_exe.fn_rv_list[1],
                vec![site(
                    base_exe.fn_rv_list[1] + 4,
                    AccessKind::Read,
                    4,
                    ValueKind::Int,
                    param_owner(0, Some("Player")),
                    0x24,
                )],
                1,
                "int",
            ),
        ],
    );
    let c_batch = empty_batch(
        &cur_exe.build,
        vec![
            ok_fn(
                cur_exe.fn_rv_list[0],
                vec![site(
                    cur_exe.fn_rv_list[0] + 4,
                    AccessKind::Read,
                    4,
                    ValueKind::Int,
                    param_owner(0, Some("Player")),
                    0x10,
                )],
                1,
                "int",
            ),
            ok_fn(
                cur_exe.fn_rv_list[1],
                vec![site(
                    cur_exe.fn_rv_list[1] + 4,
                    AccessKind::Read,
                    4,
                    ValueKind::Int,
                    param_owner(0, Some("Player")),
                    0x24,
                )],
                1,
                "int",
            ),
        ],
    );

    // Baseline approved BOTH f0 and f1.
    let base_review = synthetic_review_bundle(
        &base_exe.build,
        vec![
            json!({
                "id": "player.get_level",
                "kind": "function",
                "expected": base_exe.fn_rv_list[0],
                "signatures": [],
                "proposal": {
                    "subject": format!("{}+0x{:X}", base_exe.build, base_exe.fn_rv_list[0]),
                    "status": "inferred_role",
                    "fields": ["Player+0x10:u32"]
                }
            }),
            json!({
                "id": "player.get_stamina",
                "kind": "function",
                "expected": base_exe.fn_rv_list[1],
                "signatures": [],
                "proposal": {
                    "subject": format!("{}+0x{:X}", base_exe.build, base_exe.fn_rv_list[1]),
                    "status": "inferred_role",
                    "fields": ["Player+0x24:u32"]
                }
            }),
        ],
        vec![
            json!({
                "id": "player.get_level",
                "reviewer": "maintainer",
                "contract_revision": 1,
                "decision": "approve",
                "basis": "independent_fixture",
                "rationale": "verified in fixture",
                "alternatives": "none"
            }),
            json!({
                "id": "player.get_stamina",
                "reviewer": "maintainer",
                "contract_revision": 1,
                "decision": "approve",
                "basis": "independent_review",
                "rationale": "verified in review",
                "alternatives": "none"
            }),
        ],
    );

    // Current build ONLY independently reviewed f1 (f0 has NO current review!).
    let cur_review = synthetic_review_bundle(
        &cur_exe.build,
        vec![json!({
            "id": "player.get_stamina",
            "kind": "function",
            "expected": cur_exe.fn_rv_list[1],
            "signatures": [],
            "proposal": {
                "subject": format!("{}+0x{:X}", cur_exe.build, cur_exe.fn_rv_list[1]),
                "status": "inferred_role",
                "fields": ["Player+0x24:u32"]
            }
        })],
        vec![json!({
            "id": "player.get_stamina",
            "reviewer": "maintainer",
            "contract_revision": 2,
            "decision": "approve",
            "basis": "independent_fixture",
            "rationale": "re-verified on current build",
            "alternatives": "none"
        })],
    );

    let report = diff_builds(
        &BuildInputs {
            build: &base_exe.build,
            structure: Some(&b_batch),
            exe: Some(&base_exe.bytes),
            module_index: None,
            reviewed: Some(&base_review),
        },
        &BuildInputs {
            build: &cur_exe.build,
            structure: Some(&c_batch),
            exe: Some(&cur_exe.bytes),
            module_index: None,
            reviewed: Some(&cur_review),
        },
        &DiffOptions::default(),
    )
    .unwrap();

    // f0: ONLY in baseline_reviewed -> NOT IndependentlyReviewed!
    let f0_diff = report
        .functions
        .iter()
        .find(|f| f.baseline_rva == Some(base_exe.fn_rv_list[0]))
        .unwrap();
    assert_eq!(f0_diff.bucket, DiffBucket::CorroboratedStaticUnverified);
    assert!(!f0_diff.verified);
    assert!(!f0_diff.approval_carried_forward);
    assert!(f0_diff.prior_review_note.is_some());
    assert!(f0_diff
        .prior_review_note
        .as_deref()
        .unwrap()
        .contains("player.get_level"));

    let f0_field = report
        .fields
        .iter()
        .find(|f| f.old_offset == Some(0x10))
        .unwrap();
    assert_eq!(f0_field.bucket, DiffBucket::CorroboratedStaticUnverified);
    assert!(!f0_field.approval_carried_forward);
    assert!(f0_field.prior_review_note.is_some());

    // f1: independently reviewed on current build -> IndependentlyReviewed!
    let f1_diff = report
        .functions
        .iter()
        .find(|f| f.current_rva == Some(cur_exe.fn_rv_list[1]))
        .unwrap();
    assert_eq!(f1_diff.bucket, DiffBucket::IndependentlyReviewed);
    assert!(f1_diff.verified);
    assert_eq!(
        f1_diff.current_review_id.as_deref(),
        Some("player.get_stamina")
    );

    let f1_field = report
        .fields
        .iter()
        .find(|f| f.new_offset == Some(0x24))
        .unwrap();
    assert_eq!(f1_field.bucket, DiffBucket::IndependentlyReviewed);
    assert!(f1_field.verified);

    assert_eq!(report.counts.prior_reviews_not_carried_forward, 1);
    assert_eq!(report.counts.functions.independently_reviewed, 1);

    // Passing baseline's review bundle as current_reviewed must fail closed on build mismatch!
    assert!(diff_builds(
        &BuildInputs {
            build: &base_exe.build,
            structure: Some(&b_batch),
            exe: None,
            module_index: None,
            reviewed: None,
        },
        &BuildInputs {
            build: &cur_exe.build,
            structure: Some(&c_batch),
            exe: None,
            module_index: None,
            reviewed: Some(&base_review),
        },
        &DiffOptions::default(),
    )
    .is_err());
}

#[test]
fn ambiguous_competing_candidates_phi_alternatives_decoy_collision_and_unavailable() {
    // Build baseline with:
    //   0: competing function (cloned twice in current)
    //   1: function with phi alternatives + decoy collision
    //   2: function that times out in current
    let dup_body = [
        0x48, 0x83, 0xEC, 0x20, 0x8B, 0x41, 0x30, 0x48, 0x83, 0xC4, 0x20, 0xC3,
    ];
    let base_phi_body = [
        0x48, 0x83, 0xEC, 0x28, 0x8B, 0x41, 0x40, 0x8B, 0x41, 0x50, 0x48, 0x83, 0xC4, 0x28, 0xC3,
    ];
    let cur_phi_body = [
        0x48, 0x83, 0xEC, 0x28, 0x8B, 0x41, 0x60, 0x8B, 0x52, 0x50, 0x48, 0x83, 0xC4, 0x28, 0xC3,
    ];
    let to_body = [0xB8, 0x07, 0x00, 0x00, 0x00, 0xC3];

    let base_exe = build_synthetic_exe(&[&dup_body, &base_phi_body, &to_body], 0x00);
    // Current has TWO identical copies of dup_body (at index 0 and 1)!
    let cur_exe = build_synthetic_exe(&[&dup_body, &dup_body, &cur_phi_body, &to_body], 0x10);

    let b_dup_site = site(
        base_exe.fn_rv_list[0] + 4,
        AccessKind::Read,
        4,
        ValueKind::Int,
        param_owner(0, Some("Shared")),
        0x30,
    );
    let mut b_phi_site = site(
        base_exe.fn_rv_list[1] + 4,
        AccessKind::Read,
        4,
        ValueKind::Int,
        param_owner(0, Some("Player")),
        0x40,
    );
    b_phi_site.alternatives.push(AlternativeHypothesis {
        owner: param_owner(1, Some("Enemy")),
        deref_path: Vec::new(),
        offset: 0x40,
        indexed: false,
    });
    let b_player_site = site(
        base_exe.fn_rv_list[1] + 7,
        AccessKind::Read,
        4,
        ValueKind::Int,
        param_owner(0, Some("Player")),
        0x50,
    );

    let b_batch = empty_batch(
        &base_exe.build,
        vec![
            ok_fn(base_exe.fn_rv_list[0], vec![b_dup_site], 1, "int"),
            ok_fn(
                base_exe.fn_rv_list[1],
                vec![b_phi_site, b_player_site],
                2,
                "int",
            ),
            ok_fn(base_exe.fn_rv_list[2], vec![], 0, "int"),
        ],
    );

    // On current:
    //   0 & 1: identical copies of dup_body -> CompeteConflict -> AmbiguousConflicting!
    //   2: phi_body matched cleanly to b[1] via hint (or body+shape), has:
    //      - Player shifted 0x50 -> 0x60 (Changed)
    //      - Decoy Enemy+0x50 at baseline's old offset 0x50 (same-offset decoy collision -> AmbiguousConflicting!)
    //   3: Timeout -> UnknownUnavailable!
    let c_dup_0 = site(
        cur_exe.fn_rv_list[0] + 4,
        AccessKind::Read,
        4,
        ValueKind::Int,
        param_owner(0, Some("Shared")),
        0x30,
    );
    let c_dup_1 = site(
        cur_exe.fn_rv_list[1] + 4,
        AccessKind::Read,
        4,
        ValueKind::Int,
        param_owner(0, Some("Shared")),
        0x30,
    );
    let c_player_shifted = site(
        cur_exe.fn_rv_list[2] + 4,
        AccessKind::Read,
        4,
        ValueKind::Int,
        param_owner(0, Some("Player")),
        0x60,
    );
    let c_decoy_same_offset = site(
        cur_exe.fn_rv_list[2] + 7,
        AccessKind::Read,
        4,
        ValueKind::Int,
        param_owner(1, Some("EnemyDecoy")),
        0x50,
    );

    let c_batch = empty_batch(
        &cur_exe.build,
        vec![
            ok_fn(cur_exe.fn_rv_list[0], vec![c_dup_0], 1, "int"),
            ok_fn(cur_exe.fn_rv_list[1], vec![c_dup_1], 1, "int"),
            ok_fn(
                cur_exe.fn_rv_list[2],
                vec![c_player_shifted, c_decoy_same_offset],
                2,
                "int",
            ),
            FunctionHypothesis {
                entry_rva: cur_exe.fn_rv_list[3],
                status: FunctionStatus::Timeout,
                reason: Some("per-function timeout elapsed".to_owned()),
                decompile_ms: Some(30_000),
                sites: Vec::new(),
                calls: Vec::new(),
                signature: None,
                limitations: vec!["timeout".to_owned()],
            },
        ],
    );

    // Provide explicit hint for the phi+decoy function and let dup_body & timeout resolve automatically.
    let hints = BTreeMap::from([(base_exe.fn_rv_list[1], cur_exe.fn_rv_list[2])]);

    let base_in = BuildInputs {
        build: &base_exe.build,
        structure: Some(&b_batch),
        exe: Some(&base_exe.bytes),
        module_index: None,
        reviewed: None,
    };
    let cur_in = BuildInputs {
        build: &cur_exe.build,
        structure: Some(&c_batch),
        exe: Some(&cur_exe.bytes),
        module_index: None,
        reviewed: None,
    };

    let corrs = match_functions(&base_in, &cur_in, &hints).unwrap();
    assert!(corrs.iter().any(|c| {
        c.baseline_rva == Some(base_exe.fn_rv_list[0])
            && c.method == CorrespondenceMethod::CompeteConflict
            && c.competing_candidates.len() == 2
    }));

    let report = diff_builds(
        &base_in,
        &cur_in,
        &DiffOptions {
            hints,
            ..DiffOptions::default()
        },
    )
    .unwrap();

    // Competing candidate function failed closed into AmbiguousConflicting.
    let dup_fn_diff = report
        .functions
        .iter()
        .find(|f| f.baseline_rva == Some(base_exe.fn_rv_list[0]))
        .unwrap();
    assert_eq!(dup_fn_diff.bucket, DiffBucket::AmbiguousConflicting);
    assert!(!dup_fn_diff.verified);

    // Phi alternative site in AmbiguousConflicting.
    assert!(report
        .fields
        .iter()
        .any(|f| { f.bucket == DiffBucket::AmbiguousConflicting && f.reason.contains("phi") }));

    // Same-offset decoy collision across distinct owners (EnemyDecoy+0x50 colliding with Player+0x50).
    assert!(report.fields.iter().any(|f| {
        f.bucket == DiffBucket::AmbiguousConflicting
            && f.owner_type.as_deref() == Some("EnemyDecoy")
            && f.reason.contains("decoy collision")
    }));

    // Player+0x50 -> Player+0x60 still shifted cleanly.
    assert!(report.fields.iter().any(|f| {
        f.bucket == DiffBucket::Changed
            && f.owner_type.as_deref() == Some("Player")
            && f.old_offset == Some(0x50)
            && f.new_offset == Some(0x60)
            && f.delta == Some(16)
    }));

    // Timeout function in UnknownUnavailable.
    let to_diff = report
        .functions
        .iter()
        .find(|f| f.current_rva == Some(cur_exe.fn_rv_list[3]))
        .unwrap();
    assert_eq!(to_diff.bucket, DiffBucket::UnknownUnavailable);
    assert!(!to_diff.verified);

    // Missing decompiler batch for current build classifies non-conflicting functions
    // as UnknownUnavailable while preserving body-level CompeteConflict detection.
    let no_cur_batch_report = diff_builds(
        &base_in,
        &BuildInputs {
            build: &cur_exe.build,
            structure: None,
            exe: Some(&cur_exe.bytes),
            module_index: None,
            reviewed: None,
        },
        &DiffOptions::default(),
    )
    .unwrap();
    assert!(no_cur_batch_report
        .functions
        .iter()
        .filter(|f| f.correspondence != CorrespondenceMethod::CompeteConflict)
        .all(|f| f.bucket == DiffBucket::UnknownUnavailable));
    assert!(no_cur_batch_report
        .functions
        .iter()
        .any(|f| f.baseline_rva == Some(base_exe.fn_rv_list[0])
            && f.bucket == DiffBucket::AmbiguousConflicting));
}

#[test]
fn unmapped_reverse_crossing_native_conflict_and_field_offset_review() {
    // Baseline: f0 has 0x90 (disp32), f1 has 0x10
    // Current: f0 has 0x74 (disp8, reverse crossing -28), f1 has native-vs-decompiler conflict,
    //          f2 is Unmapped -> UnknownUnavailable
    let base_f0 = [
        0x48, 0x83, 0xEC, 0x28, 0x8B, 0x81, 0x90, 0x00, 0x00, 0x00, 0x48, 0x83, 0xC4, 0x28, 0xC3,
    ];
    let base_f1 = [
        0x48, 0x83, 0xEC, 0x20, 0x8B, 0x41, 0x10, 0x48, 0x83, 0xC4, 0x20, 0xC3,
    ];
    let cur_f0 = [
        0x48, 0x83, 0xEC, 0x28, 0x8B, 0x41, 0x74, 0x48, 0x83, 0xC4, 0x28, 0xC3,
    ];
    let cur_f1 = base_f1;

    let base_exe = build_synthetic_exe(&[&base_f0, &base_f1], 0x00);
    let cur_exe = build_synthetic_exe(&[&cur_f0, &cur_f1], 0x20);

    let b_batch = empty_batch(
        &base_exe.build,
        vec![
            ok_fn(
                base_exe.fn_rv_list[0],
                vec![site(
                    base_exe.fn_rv_list[0] + 4,
                    AccessKind::Read,
                    4,
                    ValueKind::Int,
                    param_owner(0, Some("Vehicle")),
                    0x90,
                )],
                1,
                "int",
            ),
            ok_fn(
                base_exe.fn_rv_list[1],
                vec![site(
                    base_exe.fn_rv_list[1] + 4,
                    AccessKind::Read,
                    4,
                    ValueKind::Int,
                    param_owner(0, Some("Vehicle")),
                    0x10,
                )],
                1,
                "int",
            ),
        ],
    );

    let c_batch = empty_batch(
        &cur_exe.build,
        vec![
            ok_fn(
                cur_exe.fn_rv_list[0],
                vec![site(
                    cur_exe.fn_rv_list[0] + 4,
                    AccessKind::Read,
                    4,
                    ValueKind::Int,
                    param_owner(0, Some("Vehicle")),
                    0x74,
                )],
                1,
                "int",
            ),
            // Decompiler claims +0x18 at +4, while native x64 instruction at +4 reads [rcx+0x10]!
            ok_fn(
                cur_exe.fn_rv_list[1],
                vec![site(
                    cur_exe.fn_rv_list[1] + 4,
                    AccessKind::Read,
                    4,
                    ValueKind::Int,
                    param_owner(0, Some("Vehicle")),
                    0x18,
                )],
                1,
                "int",
            ),
            FunctionHypothesis {
                entry_rva: 0xDEAD_0000,
                status: FunctionStatus::Unmapped,
                reason: Some("outside executable section".to_owned()),
                decompile_ms: None,
                sites: Vec::new(),
                calls: Vec::new(),
                signature: None,
                limitations: vec!["unmapped".to_owned()],
            },
        ],
    );

    // Current build also independently reviewed a field_offset for Vehicle+0x74:u32.
    let cur_review = synthetic_review_bundle(
        &cur_exe.build,
        vec![json!({
            "id": "vehicle.gear_index",
            "kind": "field_offset",
            "expected": 0x74,
            "owner": "Vehicle",
            "scalar": "u32",
            "signatures": []
        })],
        vec![json!({
            "id": "vehicle.gear_index",
            "reviewer": "maintainer",
            "contract_revision": 1,
            "decision": "approve",
            "basis": "independent_fixture",
            "rationale": "verified gear offset",
            "alternatives": "none"
        })],
    );

    let report = diff_builds(
        &BuildInputs {
            build: &base_exe.build,
            structure: Some(&b_batch),
            exe: Some(&base_exe.bytes),
            module_index: None,
            reviewed: None,
        },
        &BuildInputs {
            build: &cur_exe.build,
            structure: Some(&c_batch),
            exe: Some(&cur_exe.bytes),
            module_index: None,
            reviewed: Some(&cur_review),
        },
        &DiffOptions::default(),
    )
    .unwrap();

    // Reverse disp32 -> disp8 crossing recorded on Vehicle+0x90 -> +0x74, promoted to IndependentlyReviewed via current field_offset review!
    let gear = report
        .fields
        .iter()
        .find(|f| f.old_offset == Some(0x90) && f.new_offset == Some(0x74))
        .expect("reverse crossing field");
    assert_eq!(gear.delta, Some(-28));
    assert!(gear.disp8_to_disp32_crossing);
    assert_eq!(gear.bucket, DiffBucket::IndependentlyReviewed);
    assert!(gear.verified);

    // Native-vs-decompiler conflict caught cleanly in AmbiguousConflicting.
    assert!(report.fields.iter().any(|f| {
        f.bucket == DiffBucket::AmbiguousConflicting
            && f.reason.contains("native CFG/flow vs P-Code conflict")
    }));

    // Unmapped function in UnknownUnavailable.
    assert!(report.functions.iter().any(|f| {
        f.current_rva == Some(0xDEAD_0000) && f.bucket == DiffBucket::UnknownUnavailable
    }));
}

#[test]
fn explorer_report_and_cli_struct_diff_and_run_baseline_work_safely() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();

    let base_f0 = [
        0x48, 0x83, 0xEC, 0x28, 0x8B, 0x41, 0x74, 0x48, 0x83, 0xC4, 0x28, 0xC3,
    ];
    let cur_f0 = [
        0x48, 0x83, 0xEC, 0x28, 0x8B, 0x81, 0x90, 0x00, 0x00, 0x00, 0x48, 0x83, 0xC4, 0x28, 0xC3,
    ];
    let base_exe = build_synthetic_exe(&[&base_f0], 0x00);
    let cur_exe = build_synthetic_exe(&[&cur_f0], 0x20);

    let base_install = root.join("base_install");
    let cur_install = root.join("cur_install");
    let base_proj = root.join("base_proj");
    let cur_proj = root.join("cur_proj");
    fs::create_dir(&base_install).unwrap();
    fs::create_dir(&cur_install).unwrap();
    fs::write(base_install.join("game.exe"), &base_exe.bytes).unwrap();
    fs::write(cur_install.join("game.exe"), &cur_exe.bytes).unwrap();

    let base_run = project::run(
        &base_install,
        &base_proj,
        &IndexOptions::default(),
        false,
        false,
        false,
    )
    .unwrap();
    let cur_run = project::run(
        &cur_install,
        &cur_proj,
        &IndexOptions::default(),
        false,
        false,
        false,
    )
    .unwrap();

    let b_batch = empty_batch(
        &base_exe.build,
        vec![ok_fn(
            base_exe.fn_rv_list[0],
            vec![site(
                base_exe.fn_rv_list[0] + 4,
                AccessKind::Read,
                4,
                ValueKind::Int,
                param_owner(0, Some("Player")),
                0x74,
            )],
            1,
            "int",
        )],
    );
    let c_batch = empty_batch(
        &cur_exe.build,
        vec![ok_fn(
            cur_exe.fn_rv_list[0],
            vec![site(
                cur_exe.fn_rv_list[0] + 4,
                AccessKind::Read,
                4,
                ValueKind::Int,
                param_owner(0, Some("Player")),
                0x90,
            )],
            1,
            "int",
        )],
    );

    let base_review = synthetic_review_bundle(
        &base_exe.build,
        vec![json!({
            "id": "player.health",
            "kind": "function",
            "expected": base_exe.fn_rv_list[0],
            "signatures": [],
            "proposal": {
                "subject": format!("{}+0x{:X}", base_exe.build, base_exe.fn_rv_list[0]),
                "status": "inferred_role",
                "fields": ["Player+0x74:u32"]
            }
        })],
        vec![json!({
            "id": "player.health",
            "reviewer": "lab",
            "contract_revision": 1,
            "decision": "approve",
            "basis": "independent_fixture",
            "rationale": "fixture",
            "alternatives": "none"
        })],
    );

    let b_struct_path = root.join("baseline_v2.json");
    let c_struct_path = root.join("current_v2.json");
    let b_rev_path = root.join("base_review.json");
    let diff_out_path = root.join("diff_report.json");
    let base_exe_path = root.join("base_install/game.exe");
    let cur_exe_path = root.join("cur_install/game.exe");
    fs::write(&b_struct_path, serde_json::to_vec_pretty(&b_batch).unwrap()).unwrap();
    fs::write(&c_struct_path, serde_json::to_vec_pretty(&c_batch).unwrap()).unwrap();
    fs::write(
        &b_rev_path,
        serde_json::to_vec_pretty(&base_review).unwrap(),
    )
    .unwrap();

    // Verify CLI `struct-diff` subcommand.
    let cli_diff = Command::new(env!("CARGO_BIN_EXE_sledgehammer-discover"))
        .args([
            "struct-diff",
            "--baseline",
            b_struct_path.to_str().unwrap(),
            "--current",
            c_struct_path.to_str().unwrap(),
            "--baseline-exe",
            base_exe_path.to_str().unwrap(),
            "--current-exe",
            cur_exe_path.to_str().unwrap(),
            "--baseline-review",
            b_rev_path.to_str().unwrap(),
            "--out",
            diff_out_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        cli_diff.status.code(),
        Some(0),
        "struct-diff stderr: {}",
        String::from_utf8_lossy(&cli_diff.stderr)
    );
    let diff_report: StructDiffReport =
        serde_json::from_slice(&fs::read(&diff_out_path).unwrap()).unwrap();
    assert_eq!(diff_report.schema, STRUCT_DIFF_SCHEMA);
    assert_eq!(diff_report.counts.disp8_to_disp32_crossings, 1);
    assert_eq!(diff_report.counts.prior_reviews_not_carried_forward, 1);

    // Publish via `publish_with_diff` directly and inspect report.html, manifest.json, counts.json, viewer.js.
    let report = publish_with_diff(
        &cur_proj,
        Inputs {
            run: &cur_run,
            recordings: None,
            pilot_results: None,
            differential: None,
            comparison: None,
            investigator: None,
            import_ms: 0,
            reviewed: None,
            reserve: 0,
        },
        Some(&diff_report),
        || false,
    )
    .unwrap();
    assert!(report.entry.is_file());
    let html = fs::read_to_string(&report.entry).unwrap();
    assert!(html.contains(r#"id="diff-tab""#));
    assert!(html.contains(r#"id="diff""#));

    let manifest_bytes = fs::read(&report.manifest).unwrap();
    let manifest: Value = serde_json::from_slice(&manifest_bytes).unwrap();
    assert_eq!(manifest["struct_diff"]["schema"], STRUCT_DIFF_SCHEMA);
    assert_eq!(manifest["struct_diff"]["counts"]["shifted_fields"], 1);
    assert_eq!(
        manifest["struct_diff"]["counts"]["disp8_to_disp32_crossings"],
        1
    );

    let counts_str = fs::read_to_string(&report.counts).unwrap();
    let counts_json: Value = serde_json::from_str(&counts_str).unwrap();
    assert_eq!(counts_json["struct_diff"]["shifted_fields"], 1);
    assert!(!counts_str.contains(&base_exe.build));
    assert!(!counts_str.contains(&cur_exe.build));
    assert!(!counts_str.contains("Player"));
    assert!(!counts_str.contains("game.exe"));

    // Verify viewer.js has ZERO unsafe DOM/JS sinks.
    let viewer_js =
        fs::read_to_string(report.manifest.parent().unwrap().join("viewer.js")).unwrap();
    for forbidden in [
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "document.write",
        "eval(",
        "new Function",
    ] {
        assert!(
            !viewer_js.contains(forbidden),
            "viewer.js must not contain {forbidden}"
        );
    }

    // Verify every paged JS row loads cleanly and matches manifest["total"].
    let mut rows = Vec::new();
    for page in manifest["pages"].as_array().unwrap() {
        let data = fs::read_to_string(
            report
                .manifest
                .parent()
                .unwrap()
                .join(page["file"].as_str().unwrap()),
        )
        .unwrap();
        let batch: Vec<Value> = serde_json::from_str(
            data.trim()
                .strip_prefix("window.receive(")
                .unwrap()
                .strip_suffix(");")
                .unwrap(),
        )
        .unwrap();
        assert_eq!(batch.len(), page["count"]);
        rows.extend(batch);
    }
    assert_eq!(rows.len(), manifest["total"]);
    assert!(rows.iter().any(|r| r["kind"] == "diff-field"));
    assert!(rows.iter().any(|r| r["kind"] == "diff-function"));

    // Verify CLI `run --baseline ... --structure ... --baseline-structure ...` does NOT mutate baseline project!
    let base_proj_before = fs::read(base_proj.join("project.json")).unwrap();
    let base_rev_before = Project::open(&base_proj).unwrap().revision;
    let cli_run = Command::new(env!("CARGO_BIN_EXE_sledgehammer-discover"))
        .args([
            "run",
            cur_install.to_str().unwrap(),
            "--out",
            cur_proj.to_str().unwrap(),
            "--resume",
            "--baseline",
            base_proj.to_str().unwrap(),
            "--structure",
            c_struct_path.to_str().unwrap(),
            "--baseline-structure",
            b_struct_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        cli_run.status.code(),
        Some(0),
        "run --baseline stderr: {}",
        String::from_utf8_lossy(&cli_run.stderr)
    );
    assert_eq!(
        fs::read(base_proj.join("project.json")).unwrap(),
        base_proj_before
    );
    assert_eq!(Project::open(&base_proj).unwrap().revision, base_rev_before);
    let run_out: Value = serde_json::from_slice(&cli_run.stdout).unwrap();
    assert_eq!(run_out["struct_diff"]["disp8_to_disp32_crossings"], 1);
    let cli_manifest: Value =
        serde_json::from_slice(&fs::read(run_out["report"]["manifest"].as_str().unwrap()).unwrap())
            .unwrap();
    assert_eq!(cli_manifest["struct_diff"]["schema"], STRUCT_DIFF_SCHEMA);
    let _ = base_run;
}

#[test]
fn field_review_never_promotes_non_param0_global_nested_deref_or_address() {
    let f0_code = [
        0x48, 0x83, 0xEC, 0x20, 0x8B, 0x41, 0x10, 0x48, 0x83, 0xC4, 0x20, 0xC3,
    ];
    let base_exe = build_synthetic_exe(&[&f0_code], 0x00);
    let cur_exe = build_synthetic_exe(&[&f0_code], 0x20);

    let make_sites = |fn_rva: u32| {
        let mut nested = site(
            fn_rva + 4,
            AccessKind::Read,
            4,
            ValueKind::Int,
            param_owner(0, None),
            0x10,
        );
        nested.deref_path = vec![0x20];

        let p1 = site(
            fn_rva + 5,
            AccessKind::Read,
            4,
            ValueKind::Int,
            param_owner(1, None),
            0x10,
        );

        let glob = site(
            fn_rva + 6,
            AccessKind::Read,
            4,
            ValueKind::Int,
            OwnerHypothesis {
                kind: OwnerKind::Global,
                index: None,
                global_rva: Some(section_rva(2) + 0x10),
                type_name: None,
                evidence: "global_ref".to_owned(),
            },
            0x10,
        );

        let addr = site(
            fn_rva + 7,
            AccessKind::Address,
            0,
            ValueKind::Pointer,
            param_owner(0, Some("Player")),
            0x10,
        );

        vec![nested, p1, glob, addr]
    };

    let b_batch = empty_batch(
        &base_exe.build,
        vec![ok_fn(
            base_exe.fn_rv_list[0],
            make_sites(base_exe.fn_rv_list[0]),
            2,
            "int",
        )],
    );
    let c_batch = empty_batch(
        &cur_exe.build,
        vec![ok_fn(
            cur_exe.fn_rv_list[0],
            make_sites(cur_exe.fn_rv_list[0]),
            2,
            "int",
        )],
    );

    let cur_review = synthetic_review_bundle(
        &cur_exe.build,
        vec![
            json!({
                "id": "player.fn",
                "kind": "function",
                "expected": cur_exe.fn_rv_list[0],
                "signatures": [],
                "proposal": {
                    "subject": format!("{}+0x{:X}", cur_exe.build, cur_exe.fn_rv_list[0]),
                    "status": "inferred_role",
                    "fields": ["Player+0x10:u32"]
                }
            }),
            json!({
                "id": "player.health",
                "kind": "field_offset",
                "expected": 0x10,
                "owner": "Player",
                "scalar": "u32",
                "signatures": []
            }),
        ],
        vec![
            json!({
                "id": "player.fn",
                "reviewer": "lab",
                "contract_revision": 1,
                "decision": "approve",
                "basis": "independent_fixture",
                "rationale": "verified function",
                "alternatives": "none"
            }),
            json!({
                "id": "player.health",
                "reviewer": "lab",
                "contract_revision": 1,
                "decision": "approve",
                "basis": "independent_fixture",
                "rationale": "verified field",
                "alternatives": "none"
            }),
        ],
    );

    let report = diff_builds(
        &BuildInputs {
            build: &base_exe.build,
            structure: Some(&b_batch),
            exe: None,
            module_index: None,
            reviewed: None,
        },
        &BuildInputs {
            build: &cur_exe.build,
            structure: Some(&c_batch),
            exe: None,
            module_index: None,
            reviewed: Some(&cur_review),
        },
        &DiffOptions::default(),
    )
    .unwrap();

    // None of the 4 non-matching sites (nested deref, Param(1), Global, Address) may be promoted!
    for f in report
        .fields
        .iter()
        .filter(|f| f.owner_kind != "reviewed_field")
    {
        assert_ne!(
            f.bucket,
            DiffBucket::IndependentlyReviewed,
            "unexpected promotion for {f:?}"
        );
        assert!(!f.verified, "unexpected verified=true for {f:?}");
    }
}

#[test]
fn standalone_field_review_prefers_exact_id_over_owner_fallback() {
    let base_build = "a".repeat(64);
    let cur_build = "b".repeat(64);

    let base_review = synthetic_review_bundle(
        &base_build,
        vec![
            json!({
                "id": "player.health",
                "kind": "field_offset",
                "expected": 0x10,
                "owner": "Player",
                "scalar": "u32",
                "signatures": []
            }),
            json!({
                "id": "player.stamina",
                "kind": "field_offset",
                "expected": 0x24,
                "owner": "Player",
                "scalar": "u32",
                "signatures": []
            }),
        ],
        vec![
            json!({
                "id": "player.health",
                "reviewer": "lab",
                "contract_revision": 1,
                "decision": "approve",
                "basis": "independent_fixture",
                "rationale": "verified health",
                "alternatives": "none"
            }),
            json!({
                "id": "player.stamina",
                "reviewer": "lab",
                "contract_revision": 1,
                "decision": "approve",
                "basis": "independent_fixture",
                "rationale": "verified stamina",
                "alternatives": "none"
            }),
        ],
    );

    // Current re-reviews ONLY player.stamina (and adds an unrelated player.mana before it!).
    let cur_review = synthetic_review_bundle(
        &cur_build,
        vec![
            json!({
                "id": "player.mana",
                "kind": "field_offset",
                "expected": 0x30,
                "owner": "Player",
                "scalar": "u32",
                "signatures": []
            }),
            json!({
                "id": "player.stamina",
                "kind": "field_offset",
                "expected": 0x28,
                "owner": "Player",
                "scalar": "u32",
                "signatures": []
            }),
        ],
        vec![
            json!({
                "id": "player.mana",
                "reviewer": "lab",
                "contract_revision": 1,
                "decision": "approve",
                "basis": "independent_fixture",
                "rationale": "verified mana",
                "alternatives": "none"
            }),
            json!({
                "id": "player.stamina",
                "reviewer": "lab",
                "contract_revision": 2,
                "decision": "approve",
                "basis": "independent_fixture",
                "rationale": "verified stamina",
                "alternatives": "none"
            }),
        ],
    );

    let report = diff_builds(
        &BuildInputs {
            build: &base_build,
            structure: None,
            exe: None,
            module_index: None,
            reviewed: Some(&base_review),
        },
        &BuildInputs {
            build: &cur_build,
            structure: None,
            exe: None,
            module_index: None,
            reviewed: Some(&cur_review),
        },
        &DiffOptions::default(),
    )
    .unwrap();

    let stamina = report
        .fields
        .iter()
        .find(|f| f.current_review_id.as_deref() == Some("player.stamina"))
        .expect("player.stamina field");
    assert_eq!(stamina.old_offset, Some(0x24));
    assert_eq!(stamina.new_offset, Some(0x28));
    assert_eq!(stamina.delta, Some(4));
    assert_eq!(stamina.bucket, DiffBucket::IndependentlyReviewed);

    let mana = report
        .fields
        .iter()
        .find(|f| f.current_review_id.as_deref() == Some("player.mana"))
        .expect("player.mana field");
    assert_eq!(mana.old_offset, None);

    let health = report
        .fields
        .iter()
        .find(|f| {
            f.prior_review_note
                .as_deref()
                .is_some_and(|n| n.contains("player.health"))
        })
        .expect("un-reviewed baseline player.health");
    assert!(!health.approval_carried_forward);
    assert_ne!(health.bucket, DiffBucket::IndependentlyReviewed);
    assert_eq!(report.counts.prior_reviews_not_carried_forward, 1);
}

#[test]
fn function_conflicts_block_reviewed_or_changed_and_native_param_mismatch_fails_closed() {
    // At +4: mov edx, [rdx+0x10] (native resolves param_index=1, offset=0x10).
    let f0_code = [
        0x48, 0x83, 0xEC, 0x20, 0x8B, 0x52, 0x10, 0x89, 0xD0, 0x48, 0x83, 0xC4, 0x20, 0xC3,
    ];
    let base_exe = build_synthetic_exe(&[&f0_code], 0x00);
    let cur_exe = build_synthetic_exe(&[&f0_code], 0x20);

    let b_batch = empty_batch(
        &base_exe.build,
        vec![ok_fn(
            base_exe.fn_rv_list[0],
            vec![site(
                base_exe.fn_rv_list[0] + 4,
                AccessKind::Read,
                4,
                ValueKind::Int,
                param_owner(1, Some("Player")),
                0x10,
            )],
            2,
            "int",
        )],
    );

    // On current: P-Code claims param_index=0 at +4 while native resolved param_index=1 -> parameter conflict!
    let c_batch = empty_batch(
        &cur_exe.build,
        vec![ok_fn(
            cur_exe.fn_rv_list[0],
            vec![site(
                cur_exe.fn_rv_list[0] + 4,
                AccessKind::Read,
                4,
                ValueKind::Int,
                param_owner(0, Some("Player")),
                0x20,
            )],
            2,
            "int",
        )],
    );

    let cur_review = synthetic_review_bundle(
        &cur_exe.build,
        vec![json!({
            "id": "player.fn",
            "kind": "function",
            "expected": cur_exe.fn_rv_list[0],
            "signatures": [],
            "proposal": {
                "subject": format!("{}+0x{:X}", cur_exe.build, cur_exe.fn_rv_list[0]),
                "status": "inferred_role",
                "fields": ["Player+0x20:u32"]
            }
        })],
        vec![json!({
            "id": "player.fn",
            "reviewer": "lab",
            "contract_revision": 1,
            "decision": "approve",
            "basis": "independent_fixture",
            "rationale": "verified function",
            "alternatives": "none"
        })],
    );

    let report = diff_builds(
        &BuildInputs {
            build: &base_exe.build,
            structure: Some(&b_batch),
            exe: Some(&base_exe.bytes),
            module_index: None,
            reviewed: None,
        },
        &BuildInputs {
            build: &cur_exe.build,
            structure: Some(&c_batch),
            exe: Some(&cur_exe.bytes),
            module_index: None,
            reviewed: Some(&cur_review),
        },
        &DiffOptions {
            hints: BTreeMap::from([(base_exe.fn_rv_list[0], cur_exe.fn_rv_list[0])]),
            ..DiffOptions::default()
        },
    )
    .unwrap();

    assert!(report.fields.iter().any(|f| {
        f.bucket == DiffBucket::AmbiguousConflicting
            && f.reason
                .contains("native CFG/flow vs P-Code parameter conflict")
    }));

    // Conflict inside the function must block promoting FunctionDiff to IndependentlyReviewed or Changed!
    let fn_diff = &report.functions[0];
    assert_eq!(fn_diff.bucket, DiffBucket::AmbiguousConflicting);
    assert!(!fn_diff.verified);
}
