//! Phase 3 tests: P3.1 RTTI seeding & struct recovery, P3.3 multi-hop pointer &
//! singleton propagation, P3.4 ABI draft extraction, P3.5 runtime harvest bridge,
//! and CLI `rtti-targets` / `object-graph`.

use std::process::Command;

use sledgehammer_discover::contract::{Receiver, ReturnTransport, StateEffect};
use sledgehammer_discover::ghidra::{embedded_exporter_sha256, parse_targets_json};
use sledgehammer_discover::live::{harvest_image, Harvest};
use sledgehammer_discover::naming::file_sha256;
use sledgehammer_discover::object_graph::{
    analyze, extract_abi_drafts, propagate_pointers, recover_structs, rtti_targets_from_harvest,
    rtti_targets_from_image, ClassHierarchy, ObjectGraphOptions, ObjectGraphReport,
    RttiTargetOptions, RttiTargetPlan, OBJECT_GRAPH_SCHEMA, RTTI_TARGETS_SCHEMA,
};
use sledgehammer_discover::structure_v2::{
    AccessKind, ArgFlowHypothesis, BatchSettings, CallHypothesis, FunctionHypothesis,
    FunctionSignatureHypothesis, FunctionStatus, OwnerHypothesis, OwnerKind, ParamSignature,
    SiteHypothesis, StructureBatch, ValueKind, STRUCTURE_V2_SCHEMA,
};
use sledgehammer_scan::testing::{
    section_rva, Blob, PeBuilder, DEFAULT_IMAGE_BASE, SCN_CODE, SCN_DATA, SCN_RDATA,
};
use sledgehammer_scan::PeImage;

struct SyntheticRttiWorld {
    file_bytes: Vec<u8>,
    mapped_bytes: Vec<u8>,
    build: String,
    // Virtual methods
    entity_dtor: u32,
    entity_get_pos: u32,
    player_take_damage: u32,
    player_bad_override: u32,
    horse_gallop: u32,
    shared_icf_stub: u32,
    world_update: u32,
    // Non-virtual helpers & callers
    world_tick_caller: u32,
    inner_helper: u32,
    outer_helper: u32,
    bad_helper: u32,
    caller_of_bad_helper: u32,
    free_getter: u32,
    free_out_writer: u32,
    free_bad_abi: u32,
    // Globals in .data
    g_world: u32,
    g_world_instance: u32,
    g_conflict: u32,
}

fn build_rtti_world() -> SyntheticRttiWorld {
    let text_rva = section_rva(0);
    let rdata_rva = section_rva(1);
    let data_rva = section_rva(2);
    let pdata_rva = section_rva(3);

    let mut text = Blob::code(text_rva, 0x800);

    // Virtual methods
    let entity_dtor = text.put(0x00, &[0x48, 0x89, 0x4C, 0x24, 0x08, 0xC3]);
    let entity_get_pos = text.put(0x20, &[0xF3, 0x0F, 0x10, 0x41, 0x10, 0xC3]);
    let player_take_damage = text.put(0x40, &[0x48, 0x83, 0xEC, 0x28, 0xC3]);
    let player_bad_override = text.put(0x60, &[0x48, 0x8B, 0x41, 0x10, 0xC3]);
    let horse_gallop = text.put(0x80, &[0xF3, 0x0F, 0x10, 0x41, 0x18, 0xC3]);
    let shared_icf_stub = text.put(0xA0, &[0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3]);
    let world_update = text.put(
        0xC0,
        &[0x48, 0x83, 0xEC, 0x28, 0x48, 0x83, 0xC4, 0x28, 0xC3],
    );

    // Caller of world_update & entity_get_pos (so CallGraph detects direct caller).
    let world_tick_caller = text.put(0x100, &[0x48, 0x83, 0xEC, 0x28]);
    text.put_call(0x104, world_update);
    text.put_call(0x109, entity_get_pos);
    text.put(0x10E, &[0x48, 0x83, 0xC4, 0x28, 0xC3]);

    // Helpers & free functions
    let inner_helper = text.put(0x140, &[0x48, 0x83, 0xEC, 0x28]);
    text.put_call(0x144, player_take_damage);
    text.put(0x149, &[0x48, 0x83, 0xC4, 0x28, 0xC3]);

    let outer_helper = text.put(0x160, &[0x48, 0x83, 0xEC, 0x28]);
    text.put_call(0x164, inner_helper);
    text.put(0x169, &[0x48, 0x83, 0xC4, 0x28, 0xC3]);

    let bad_helper = text.put(0x180, &[0x48, 0x83, 0xEC, 0x28]);
    text.put_call(0x184, player_take_damage);
    text.put_call(0x189, horse_gallop);
    text.put(0x18E, &[0x48, 0x83, 0xC4, 0x28, 0xC3]);

    let caller_of_bad_helper = text.put(0x1A0, &[0x48, 0x83, 0xEC, 0x28]);
    text.put_call(0x1A4, bad_helper);
    text.put(0x1A9, &[0x48, 0x83, 0xC4, 0x28, 0xC3]);

    let free_getter = text.put(0x1C0, &[0xF3, 0x0F, 0x10, 0x41, 0x10, 0xC3]);
    let free_out_writer = text.put(0x1E0, &[0xC7, 0x02, 0x01, 0x00, 0x00, 0x00, 0xC3]);
    let free_bad_abi = text.put(0x200, &[0x8B, 0x42, 0x04, 0xC3]);

    // .rdata: unwind stub + MSVC RTTI structures
    let mut rdata = Blob::data(rdata_rva, 0x1000);
    let unwind_rva = rdata.put(0x10, &[0x01, 0x00, 0x00, 0x00]);

    let classes: [(&str, &[usize], Vec<u32>); 4] = [
        (".?AVEntity@@", &[], vec![entity_dtor, entity_get_pos]),
        (
            ".?AVPlayer@@",
            &[0],
            vec![
                entity_dtor,
                entity_get_pos,
                player_take_damage,
                player_bad_override,
                shared_icf_stub,
            ],
        ),
        (
            ".?AVHorse@@",
            &[0],
            vec![entity_dtor, entity_get_pos, horse_gallop, shared_icf_stub],
        ),
        (".?AVWorld@@", &[], vec![world_update]),
    ];

    let td: Vec<u32> = classes
        .iter()
        .enumerate()
        .map(|(i, (name, ..))| {
            let at = 0x100 + i * 0x40;
            rdata.put_u64(at, 0);
            rdata.put_u64(at + 8, 0);
            rdata.put_cstr(at + 16, name);
            rdata.rva + at as u32
        })
        .collect();

    let bcd: Vec<u32> = td
        .iter()
        .enumerate()
        .map(|(i, &t)| {
            let at = 0x300 + i * 0x20;
            rdata.put_u32(at, t);
            rdata.rva + at as u32
        })
        .collect();

    for (i, (_, bases, methods)) in classes.iter().enumerate() {
        let chd_at = 0x400 + i * 0x40;
        let chd = rdata.rva + chd_at as u32;
        rdata.put_u32(chd_at + 8, 1 + bases.len() as u32);
        rdata.put_u32(chd_at + 12, chd + 0x10);
        rdata.put_u32(chd_at + 0x10, bcd[i]);
        for (k, &b) in bases.iter().enumerate() {
            rdata.put_u32(chd_at + 0x14 + k * 4, bcd[b]);
        }

        let col_at = 0x580 + i * 0x20;
        let col = rdata.rva + col_at as u32;
        rdata.put_u32(col_at, 1);
        rdata.put_u32(col_at + 12, td[i]);
        rdata.put_u32(col_at + 16, chd);
        rdata.put_u32(col_at + 20, col);

        let vt_at = 0x700 + i * 0x80;
        rdata.put_u64(vt_at, DEFAULT_IMAGE_BASE + u64::from(col));
        for (slot, &m) in methods.iter().enumerate() {
            rdata.put_u64(vt_at + 8 + slot * 8, DEFAULT_IMAGE_BASE + u64::from(m));
        }
    }

    let mut data = Blob::data(data_rva, 0x200);
    let g_world = data.put(0x10, &[0u8; 8]);
    let g_world_instance = data.put(0x40, &[0u8; 16]);
    let g_conflict = data.put(0x80, &[0u8; 8]);

    let fn_entries = [
        (entity_dtor, 6u32),
        (entity_get_pos, 6),
        (player_take_damage, 5),
        (player_bad_override, 5),
        (horse_gallop, 6),
        (shared_icf_stub, 6),
        (world_update, 9),
        (world_tick_caller, 19),
        (inner_helper, 14),
        (outer_helper, 14),
        (bad_helper, 19),
        (caller_of_bad_helper, 14),
        (free_getter, 6),
        (free_out_writer, 7),
        (free_bad_abi, 4),
    ];
    let mut pdata = Blob::data(pdata_rva, fn_entries.len() * 12);
    for (idx, (begin, len)) in fn_entries.iter().enumerate() {
        pdata.put_u32(idx * 12, *begin);
        pdata.put_u32(idx * 12 + 4, begin + len);
        pdata.put_u32(idx * 12 + 8, unwind_rva);
    }

    let builder = PeBuilder::new()
        .section(".text", SCN_CODE, text.bytes)
        .section(".rdata", SCN_RDATA, rdata.bytes)
        .section(".data", SCN_DATA, data.bytes)
        .section(".pdata", SCN_RDATA, pdata.bytes)
        .data_directory(3, pdata_rva, (fn_entries.len() * 12) as u32);
    let file_bytes = builder.build_file();
    let mapped_bytes = builder.build_mapped();
    let build = file_sha256(&file_bytes);

    SyntheticRttiWorld {
        file_bytes,
        mapped_bytes,
        build,
        entity_dtor,
        entity_get_pos,
        player_take_damage,
        player_bad_override,
        horse_gallop,
        shared_icf_stub,
        world_update,
        world_tick_caller,
        inner_helper,
        outer_helper,
        bad_helper,
        caller_of_bad_helper,
        free_getter,
        free_out_writer,
        free_bad_abi,
        g_world,
        g_world_instance,
        g_conflict,
    }
}

fn param_site(
    site_rva: u32,
    param_idx: u32,
    access: AccessKind,
    width: u32,
    value_kind: ValueKind,
    offset: i64,
) -> SiteHypothesis {
    SiteHypothesis {
        site_rva,
        access,
        width,
        value_kind,
        owner: OwnerHypothesis {
            kind: OwnerKind::Param,
            index: Some(param_idx),
            global_rva: None,
            type_name: None,
            evidence: "decompiler_param".to_owned(),
        },
        deref_path: Vec::new(),
        offset,
        indexed: false,
        alternatives: Vec::new(),
        limitations: Vec::new(),
    }
}

fn sig(
    params: Vec<(&str, u32, &str)>,
    return_storage: &str,
    return_size: u32,
    return_kind: &str,
    mutates_memory: bool,
) -> FunctionSignatureHypothesis {
    let param_count = params.len() as u32;
    FunctionSignatureHypothesis {
        calling_convention: "__fastcall".to_owned(),
        param_count,
        params: params
            .into_iter()
            .enumerate()
            .map(|(i, (storage, size, kind))| ParamSignature {
                index: i as u32,
                storage: storage.to_owned(),
                size,
                kind: kind.to_owned(),
            })
            .collect(),
        return_storage: return_storage.to_owned(),
        return_size,
        return_kind: return_kind.to_owned(),
        mutates_memory,
    }
}

fn make_batch(w: &SyntheticRttiWorld, functions: Vec<FunctionHypothesis>) -> StructureBatch {
    StructureBatch {
        schema: STRUCTURE_V2_SCHEMA.to_owned(),
        build: w.build.clone(),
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

fn ok_fn(
    entry_rva: u32,
    sites: Vec<SiteHypothesis>,
    calls: Vec<CallHypothesis>,
    signature: Option<FunctionSignatureHypothesis>,
) -> FunctionHypothesis {
    FunctionHypothesis {
        entry_rva,
        status: FunctionStatus::Ok,
        reason: None,
        decompile_ms: Some(4),
        sites,
        calls,
        signature,
        limitations: Vec::new(),
    }
}

fn run_cli(args: &[&str]) -> (i32, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_sledgehammer-discover"))
        .args(args)
        .output()
        .expect("binary runs");
    let combined =
        String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
    (out.status.code().unwrap_or(-1), combined)
}

#[test]
fn p3_1_rtti_seeding_struct_aggregation_and_base_overlap_conflicts() {
    let w = build_rtti_world();
    let image = PeImage::from_file_bytes(&w.file_bytes).unwrap();

    // Test deterministic RTTI seeding and most-base selection + ICF conflict exclusion.
    let plan = rtti_targets_from_image(&image, &RttiTargetOptions::default()).unwrap();
    assert_eq!(plan.schema, RTTI_TARGETS_SCHEMA);
    assert!(!plan.verified);
    assert_eq!(plan.hierarchy.classes.len(), 4);

    let hint_of = |rva: u32| -> Option<&str> {
        plan.targets
            .iter()
            .find(|t| t.rva == rva)
            .and_then(|t| t.type_hints.get(&0))
            .map(String::as_str)
    };
    assert_eq!(hint_of(w.entity_dtor), Some("Entity"));
    assert_eq!(hint_of(w.entity_get_pos), Some("Entity"));
    assert_eq!(hint_of(w.player_take_damage), Some("Player"));
    assert_eq!(hint_of(w.player_bad_override), Some("Player"));
    assert_eq!(hint_of(w.horse_gallop), Some("Horse"));
    assert_eq!(hint_of(w.world_update), Some("World"));

    // Unrelated classes sharing `shared_icf_stub` MUST leave it unseeded and record a conflict!
    assert_eq!(hint_of(w.shared_icf_stub), None);
    assert_eq!(plan.conflicts.len(), 1);
    assert_eq!(plan.conflicts[0].method_rva, w.shared_icf_stub);
    assert_eq!(plan.conflicts[0].classes, vec!["Horse", "Player"]);

    // Caller `world_tick_caller` calling seeded virtual methods is included within budget.
    assert!(plan.caller_rvas.contains(&w.world_tick_caller));
    assert!(plan.targets.iter().any(|t| t.rva == w.world_tick_caller));

    // Max-functions budget enforces deterministic truncation.
    let tight = rtti_targets_from_image(
        &image,
        &RttiTargetOptions {
            max_functions: 3,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(tight.targets.len(), 3);

    // Struct layout recovery:
    // - Entity aggregates across entity_dtor (+0x10 f32 write, +0x20 u64) and entity_get_pos (+0x10 f32 read, +0x24 u32).
    //   Notice +0x20 (8B) and +0x24 (4B) overlap -> both flagged conflicting = true!
    // - Player accesses +0x10 incompatibly (8B i64 in player_bad_override) -> BaseOverlapConflict!
    // - Horse accesses +0x10 compatibly (4B f32) -> inherited_from = Some("Entity")!
    let batch = make_batch(
        &w,
        vec![
            ok_fn(
                w.entity_dtor,
                vec![
                    param_site(
                        w.entity_dtor,
                        0,
                        AccessKind::Write,
                        4,
                        ValueKind::Float,
                        0x10,
                    ),
                    param_site(
                        w.entity_dtor + 1,
                        0,
                        AccessKind::Write,
                        8,
                        ValueKind::Int,
                        0x20,
                    ),
                ],
                vec![],
                Some(sig(vec![("RCX", 8, "pointer")], "void", 0, "unknown", true)),
            ),
            ok_fn(
                w.entity_get_pos,
                vec![
                    param_site(
                        w.entity_get_pos,
                        0,
                        AccessKind::Read,
                        4,
                        ValueKind::Float,
                        0x10,
                    ),
                    param_site(
                        w.entity_get_pos + 1,
                        0,
                        AccessKind::Read,
                        4,
                        ValueKind::Float,
                        0x24,
                    ),
                ],
                vec![],
                Some(sig(vec![("RCX", 8, "pointer")], "XMM0", 4, "float", false)),
            ),
            ok_fn(
                w.player_take_damage,
                vec![
                    param_site(
                        w.player_take_damage,
                        0,
                        AccessKind::Write,
                        4,
                        ValueKind::Int,
                        0x48,
                    ),
                    // Same-offset int vs float collision inside Player!
                    param_site(
                        w.player_take_damage + 1,
                        0,
                        AccessKind::Read,
                        4,
                        ValueKind::Float,
                        0x48,
                    ),
                ],
                vec![],
                Some(sig(
                    vec![("RCX", 8, "pointer"), ("XMM1", 4, "float")],
                    "void",
                    0,
                    "unknown",
                    true,
                )),
            ),
            ok_fn(
                w.player_bad_override,
                vec![param_site(
                    w.player_bad_override,
                    0,
                    AccessKind::Read,
                    8,
                    ValueKind::Int,
                    0x10,
                )],
                vec![],
                Some(sig(vec![("RCX", 8, "pointer")], "RAX", 8, "int", false)),
            ),
            ok_fn(
                w.horse_gallop,
                vec![
                    param_site(
                        w.horse_gallop,
                        0,
                        AccessKind::Read,
                        4,
                        ValueKind::Float,
                        0x10,
                    ),
                    param_site(
                        w.horse_gallop + 1,
                        0,
                        AccessKind::Write,
                        4,
                        ValueKind::Float,
                        0x50,
                    ),
                ],
                vec![],
                Some(sig(vec![("RCX", 8, "pointer")], "void", 0, "unknown", true)),
            ),
        ],
    );

    let report = analyze(Some(&image), None, &batch, &ObjectGraphOptions::default()).unwrap();
    assert_eq!(report.schema, OBJECT_GRAPH_SCHEMA);
    assert!(!report.verified);
    assert_eq!(report.evidence_class, "static_hypothesis_unverified");

    let entity = report
        .structs
        .iter()
        .find(|s| s.class_name == "Entity")
        .unwrap();
    let entity_10 = entity.fields.iter().find(|f| f.offset == 0x10).unwrap();
    assert_eq!(entity_10.reads, 1);
    assert_eq!(entity_10.writes, 1);
    assert_eq!(
        entity_10.methods.iter().copied().collect::<Vec<_>>(),
        vec![w.entity_dtor, w.entity_get_pos]
    );
    assert!(!entity_10.conflicting);

    let entity_20 = entity.fields.iter().find(|f| f.offset == 0x20).unwrap();
    let entity_24 = entity.fields.iter().find(|f| f.offset == 0x24).unwrap();
    assert!(entity_20.conflicting);
    assert!(entity_24.conflicting);

    let horse = report
        .structs
        .iter()
        .find(|s| s.class_name == "Horse")
        .unwrap();
    let horse_10 = horse.fields.iter().find(|f| f.offset == 0x10).unwrap();
    assert!(!horse_10.conflicting);
    assert_eq!(horse_10.inherited_from.as_deref(), Some("Entity"));

    let player = report
        .structs
        .iter()
        .find(|s| s.class_name == "Player")
        .unwrap();
    let player_10 = player.fields.iter().find(|f| f.offset == 0x10).unwrap();
    assert!(player_10.conflicting);
    let player_48 = player.fields.iter().find(|f| f.offset == 0x48).unwrap();
    assert!(player_48.conflicting);

    assert_eq!(report.base_overlap_conflicts.len(), 1);
    assert_eq!(report.base_overlap_conflicts[0].derived_class, "Player");
    assert_eq!(report.base_overlap_conflicts[0].base_class, "Entity");
    assert_eq!(report.base_overlap_conflicts[0].offset, 0x10);
    assert_eq!(report.base_overlap_conflicts[0].derived_width, 8);
    assert_eq!(report.base_overlap_conflicts[0].base_width, 4);

    // Direct recover_structs call matches without propagation too.
    let direct = recover_structs(&plan.hierarchy, &batch);
    assert_eq!(direct.base_overlap_conflicts, report.base_overlap_conflicts);
}

#[test]
fn p3_3_multi_hop_propagation_and_fail_closed_conflicts() {
    let w = build_rtti_world();
    let image = PeImage::from_file_bytes(&w.file_bytes).unwrap();
    let plan = rtti_targets_from_image(&image, &RttiTargetOptions::default()).unwrap();

    let batch = make_batch(
        &w,
        vec![
            ok_fn(w.player_take_damage, vec![], vec![], None),
            ok_fn(w.horse_gallop, vec![], vec![], None),
            // World::update passes:
            // - *(this + 0x08) -> Player::take_damage
            // - *(this + 0x10) -> Horse::gallop
            // - *(this + 0x18) -> both Player::take_damage and Horse::gallop (conflict!)
            ok_fn(
                w.world_update,
                vec![],
                vec![
                    CallHypothesis {
                        site_rva: w.world_update,
                        callee_rva: Some(w.player_take_damage),
                        indirect: false,
                        arg_flows: vec![ArgFlowHypothesis {
                            arg_index: 0,
                            source_kind: "param_field".to_owned(),
                            param_index: Some(0),
                            global_rva: None,
                            deref_path: vec![0x08],
                            offset: 0,
                            is_deref: true,
                        }],
                    },
                    CallHypothesis {
                        site_rva: w.world_update + 1,
                        callee_rva: Some(w.horse_gallop),
                        indirect: false,
                        arg_flows: vec![ArgFlowHypothesis {
                            arg_index: 0,
                            source_kind: "param_field".to_owned(),
                            param_index: Some(0),
                            global_rva: None,
                            deref_path: vec![0x10],
                            offset: 0,
                            is_deref: true,
                        }],
                    },
                    CallHypothesis {
                        site_rva: w.world_update + 2,
                        callee_rva: Some(w.player_take_damage),
                        indirect: false,
                        arg_flows: vec![ArgFlowHypothesis {
                            arg_index: 0,
                            source_kind: "param_field".to_owned(),
                            param_index: Some(0),
                            global_rva: None,
                            deref_path: vec![0x18],
                            offset: 0,
                            is_deref: true,
                        }],
                    },
                    CallHypothesis {
                        site_rva: w.world_update + 3,
                        callee_rva: Some(w.horse_gallop),
                        indirect: false,
                        arg_flows: vec![ArgFlowHypothesis {
                            arg_index: 0,
                            source_kind: "param_field".to_owned(),
                            param_index: Some(0),
                            global_rva: None,
                            deref_path: vec![0x18],
                            offset: 0,
                            is_deref: true,
                        }],
                    },
                ],
                None,
            ),
            // 1-hop helper forwarding param 0 to Player::take_damage.
            ok_fn(
                w.inner_helper,
                vec![],
                vec![CallHypothesis {
                    site_rva: w.inner_helper,
                    callee_rva: Some(w.player_take_damage),
                    indirect: false,
                    arg_flows: vec![ArgFlowHypothesis {
                        arg_index: 0,
                        source_kind: "param".to_owned(),
                        param_index: Some(0),
                        global_rva: None,
                        deref_path: vec![],
                        offset: 0,
                        is_deref: false,
                    }],
                }],
                None,
            ),
            // 2-hop helper forwarding param 0 to inner_helper + reading Player+0x60.
            ok_fn(
                w.outer_helper,
                vec![param_site(
                    w.outer_helper,
                    0,
                    AccessKind::Read,
                    4,
                    ValueKind::Int,
                    0x60,
                )],
                vec![CallHypothesis {
                    site_rva: w.outer_helper + 1,
                    callee_rva: Some(w.inner_helper),
                    indirect: false,
                    arg_flows: vec![ArgFlowHypothesis {
                        arg_index: 0,
                        source_kind: "param".to_owned(),
                        param_index: Some(0),
                        global_rva: None,
                        deref_path: vec![],
                        offset: 0,
                        is_deref: false,
                    }],
                }],
                None,
            ),
            // Conflicting helper: passes param 0 to both Player and Horse!
            ok_fn(
                w.bad_helper,
                vec![],
                vec![
                    CallHypothesis {
                        site_rva: w.bad_helper,
                        callee_rva: Some(w.player_take_damage),
                        indirect: false,
                        arg_flows: vec![ArgFlowHypothesis {
                            arg_index: 0,
                            source_kind: "param".to_owned(),
                            param_index: Some(0),
                            global_rva: None,
                            deref_path: vec![],
                            offset: 0,
                            is_deref: false,
                        }],
                    },
                    CallHypothesis {
                        site_rva: w.bad_helper + 1,
                        callee_rva: Some(w.horse_gallop),
                        indirect: false,
                        arg_flows: vec![ArgFlowHypothesis {
                            arg_index: 0,
                            source_kind: "param".to_owned(),
                            param_index: Some(0),
                            global_rva: None,
                            deref_path: vec![],
                            offset: 0,
                            is_deref: false,
                        }],
                    },
                ],
                None,
            ),
            // Caller of bad_helper MUST NOT inherit any type (propagation stops!).
            ok_fn(
                w.caller_of_bad_helper,
                vec![],
                vec![CallHypothesis {
                    site_rva: w.caller_of_bad_helper,
                    callee_rva: Some(w.bad_helper),
                    indirect: false,
                    arg_flows: vec![ArgFlowHypothesis {
                        arg_index: 0,
                        source_kind: "param".to_owned(),
                        param_index: Some(0),
                        global_rva: None,
                        deref_path: vec![],
                        offset: 0,
                        is_deref: false,
                    }],
                }],
                None,
            ),
            // Global singletons and global -> field -> method chains:
            // - *g_world -> World::update
            // - &g_world_instance -> World::update AND *(g_world_instance + 0x00) -> Player::take_damage
            // - *g_conflict -> Player::take_damage AND Horse::gallop (conflict!)
            ok_fn(
                w.world_tick_caller,
                vec![],
                vec![
                    CallHypothesis {
                        site_rva: w.world_tick_caller,
                        callee_rva: Some(w.world_update),
                        indirect: false,
                        arg_flows: vec![ArgFlowHypothesis {
                            arg_index: 0,
                            source_kind: "global_deref".to_owned(),
                            param_index: None,
                            global_rva: Some(w.g_world),
                            deref_path: vec![0],
                            offset: 0,
                            is_deref: true,
                        }],
                    },
                    CallHypothesis {
                        site_rva: w.world_tick_caller + 1,
                        callee_rva: Some(w.world_update),
                        indirect: false,
                        arg_flows: vec![ArgFlowHypothesis {
                            arg_index: 0,
                            source_kind: "global".to_owned(),
                            param_index: None,
                            global_rva: Some(w.g_world_instance),
                            deref_path: vec![],
                            offset: 0,
                            is_deref: false,
                        }],
                    },
                    CallHypothesis {
                        site_rva: w.world_tick_caller + 2,
                        callee_rva: Some(w.player_take_damage),
                        indirect: false,
                        arg_flows: vec![ArgFlowHypothesis {
                            arg_index: 0,
                            source_kind: "global_deref".to_owned(),
                            param_index: None,
                            global_rva: Some(w.g_world_instance),
                            deref_path: vec![0],
                            offset: 0,
                            is_deref: true,
                        }],
                    },
                    CallHypothesis {
                        site_rva: w.world_tick_caller + 3,
                        callee_rva: Some(w.player_take_damage),
                        indirect: false,
                        arg_flows: vec![ArgFlowHypothesis {
                            arg_index: 0,
                            source_kind: "global_deref".to_owned(),
                            param_index: None,
                            global_rva: Some(w.g_conflict),
                            deref_path: vec![0],
                            offset: 0,
                            is_deref: true,
                        }],
                    },
                    CallHypothesis {
                        site_rva: w.world_tick_caller + 4,
                        callee_rva: Some(w.horse_gallop),
                        indirect: false,
                        arg_flows: vec![ArgFlowHypothesis {
                            arg_index: 0,
                            source_kind: "global_deref".to_owned(),
                            param_index: None,
                            global_rva: Some(w.g_conflict),
                            deref_path: vec![0],
                            offset: 0,
                            is_deref: true,
                        }],
                    },
                ],
                None,
            ),
        ],
    );

    // Verify hop limit: with max_hops = 1, 2-hop outer_helper does NOT propagate yet.
    let hop1 = propagate_pointers(&plan.hierarchy, &batch, &[], 1).unwrap();
    assert_eq!(hop1.resolved_param(w.inner_helper, 0), Some("Player"));
    assert_eq!(hop1.resolved_param(w.outer_helper, 0), None);

    // With default max_hops = 3, 2-hop outer_helper resolves to Player.
    let prop = propagate_pointers(&plan.hierarchy, &batch, &[], 3).unwrap();
    assert_eq!(prop.resolved_param(w.inner_helper, 0), Some("Player"));
    assert_eq!(prop.resolved_param(w.outer_helper, 0), Some("Player"));

    // Fail-closed parameter conflict: bad_helper conflicts and caller_of_bad_helper is clean/untyped!
    let bad_param = prop
        .param_types
        .iter()
        .find(|p| p.fn_rva == w.bad_helper && p.param_index == 0)
        .unwrap();
    assert!(bad_param.conflicting);
    assert_eq!(bad_param.resolved_type, None);
    assert_eq!(prop.resolved_param(w.caller_of_bad_helper, 0), None);

    // Globals: g_world -> World, g_world_instance -> World AND g_world_instance[0] -> Player, g_conflict -> conflicting!
    let g_world = prop
        .globals
        .iter()
        .find(|g| g.global_rva == w.g_world)
        .unwrap();
    assert_eq!(g_world.resolved_type.as_deref(), Some("World"));
    assert!(!g_world.conflicting);

    let g_inst_player = prop
        .globals
        .iter()
        .find(|g| g.global_rva == w.g_world_instance && g.deref_path == vec![0] && g.is_deref)
        .unwrap();
    assert_eq!(g_inst_player.resolved_type.as_deref(), Some("Player"));

    let g_conf = prop
        .globals
        .iter()
        .find(|g| g.global_rva == w.g_conflict)
        .unwrap();
    assert!(g_conf.conflicting);
    assert_eq!(g_conf.resolved_type, None);

    // Pointer edges on World:
    // +0x00 (from global -> field -> method chain!) -> Player
    // +0x08 -> Player
    // +0x10 -> Horse
    // +0x18 -> conflicting!
    let edge_00 = prop
        .pointer_edges
        .iter()
        .find(|e| e.owner_type == "World" && e.deref_path == vec![0] && e.is_deref)
        .unwrap();
    assert_eq!(edge_00.resolved_target.as_deref(), Some("Player"));
    assert!(!edge_00.conflicting);

    let edge_08 = prop
        .pointer_edges
        .iter()
        .find(|e| e.owner_type == "World" && e.deref_path == vec![0x08])
        .unwrap();
    assert_eq!(edge_08.resolved_target.as_deref(), Some("Player"));

    let edge_10 = prop
        .pointer_edges
        .iter()
        .find(|e| e.owner_type == "World" && e.deref_path == vec![0x10])
        .unwrap();
    assert_eq!(edge_10.resolved_target.as_deref(), Some("Horse"));

    let edge_18 = prop
        .pointer_edges
        .iter()
        .find(|e| e.owner_type == "World" && e.deref_path == vec![0x18])
        .unwrap();
    assert!(edge_18.conflicting);
    assert_eq!(edge_18.resolved_target, None);

    // Propagated field access inside outer_helper (+0x60) flows into Player struct layout!
    let report = analyze(Some(&image), None, &batch, &ObjectGraphOptions::default()).unwrap();
    let player = report
        .structs
        .iter()
        .find(|s| s.class_name == "Player")
        .unwrap();
    assert!(player.propagated_methods.contains(&w.outer_helper));
    assert!(player.fields.iter().any(|f| f.offset == 0x60));
}

#[test]
fn p3_4_abi_draft_extraction_and_negative_controls() {
    let w = build_rtti_world();
    let image = PeImage::from_file_bytes(&w.file_bytes).unwrap();
    let plan = rtti_targets_from_image(&image, &RttiTargetOptions::default()).unwrap();

    let batch = make_batch(
        &w,
        vec![
            // Pure getter (virtual)
            ok_fn(
                w.entity_get_pos,
                vec![param_site(
                    w.entity_get_pos,
                    0,
                    AccessKind::Read,
                    4,
                    ValueKind::Float,
                    0x10,
                )],
                vec![],
                Some(sig(vec![("RCX", 8, "pointer")], "XMM0", 4, "float", false)),
            ),
            // Mutator with XMM1 float parameter
            ok_fn(
                w.player_take_damage,
                vec![param_site(
                    w.player_take_damage,
                    0,
                    AccessKind::Write,
                    4,
                    ValueKind::Float,
                    0x48,
                )],
                vec![],
                Some(sig(
                    vec![("RCX", 8, "pointer"), ("XMM1", 4, "float")],
                    "void",
                    0,
                    "unknown",
                    true,
                )),
            ),
            // Free function with hidden output-pointer param at index 1 (write at +0 with no prior read)
            ok_fn(
                w.free_out_writer,
                vec![
                    param_site(
                        w.free_out_writer,
                        0,
                        AccessKind::Read,
                        4,
                        ValueKind::Float,
                        0x10,
                    ),
                    param_site(
                        w.free_out_writer + 1,
                        1,
                        AccessKind::Write,
                        4,
                        ValueKind::Int,
                        0,
                    ),
                ],
                vec![],
                Some(sig(
                    vec![("RCX", 8, "pointer"), ("RDX", 8, "pointer")],
                    "void",
                    0,
                    "unknown",
                    true,
                )),
            ),
            // Negative control: param 1 is read BEFORE written at +0 -> NOT output pointer,
            // plus undeclared param index 2 accessed -> audit_compatible == false!
            ok_fn(
                w.free_getter,
                vec![
                    param_site(w.free_getter, 1, AccessKind::Read, 4, ValueKind::Int, 0),
                    param_site(
                        w.free_getter + 1,
                        1,
                        AccessKind::Write,
                        4,
                        ValueKind::Int,
                        0,
                    ),
                    param_site(
                        w.free_getter + 2,
                        2,
                        AccessKind::Read,
                        4,
                        ValueKind::Int,
                        0x08,
                    ),
                ],
                vec![],
                Some(sig(
                    vec![("RCX", 8, "pointer"), ("RDX", 8, "pointer")],
                    "void",
                    0,
                    "unknown",
                    true,
                )),
            ),
            // Negative control: float XMM1 param dereferenced in sites -> audit_compatible == false!
            ok_fn(
                w.free_bad_abi,
                vec![param_site(
                    w.free_bad_abi,
                    1,
                    AccessKind::Read,
                    4,
                    ValueKind::Int,
                    0x04,
                )],
                vec![],
                Some(sig(
                    vec![("RCX", 8, "pointer"), ("XMM1", 4, "float")],
                    "EAX",
                    4,
                    "int",
                    false,
                )),
            ),
        ],
    );

    let drafts = extract_abi_drafts(&plan.hierarchy, &batch, None);
    let draft = |rva: u32| drafts.iter().find(|d| d.entry_rva == rva).unwrap();

    let getter = draft(w.entity_get_pos);
    assert!(getter.draft_only);
    assert!(!getter.verified);
    assert!(getter.audit_compatible);
    assert!(getter.contract_hints.contains(&"pure_getter".to_owned()));
    assert!(getter.contract_hints.contains(&"virtual_method".to_owned()));
    assert_eq!(
        getter.contract_draft.receiver,
        Some(Receiver::Instance("Entity".to_owned()))
    );
    assert_eq!(
        getter.contract_draft.state_effect,
        Some(StateEffect::ReadOnly)
    );

    let mutator = draft(w.player_take_damage);
    assert!(mutator.audit_compatible);
    assert!(mutator.contract_hints.contains(&"mutator".to_owned()));
    assert_eq!(mutator.params[1].storage, "XMM1");
    assert_eq!(mutator.params[1].kind, "float");
    assert!(!mutator.params[1].is_output_pointer);
    assert_eq!(
        mutator.contract_draft.state_effect,
        Some(StateEffect::Write)
    );

    let out_writer = draft(w.free_out_writer);
    assert!(out_writer.audit_compatible);
    assert!(!out_writer.params[0].is_output_pointer);
    assert!(out_writer.params[1].is_output_pointer);
    assert!(out_writer
        .contract_hints
        .contains(&"out_param_writer".to_owned()));
    assert_eq!(
        out_writer.contract_draft.return_transport,
        Some(ReturnTransport::Output {
            index: 1,
            value: sledgehammer_discover::bindings::AbiType::U32,
        })
    );

    let bad_undeclared = draft(w.free_getter);
    assert!(!bad_undeclared.params[1].is_output_pointer);
    assert!(!bad_undeclared.audit_compatible);
    assert!(bad_undeclared
        .audit_issues
        .iter()
        .any(|i| i.contains("undeclared param index 2")));

    let bad_float_deref = draft(w.free_bad_abi);
    assert!(!bad_float_deref.audit_compatible);
    assert!(bad_float_deref
        .audit_issues
        .iter()
        .any(|i| i.contains("dereferences param 1")));
}

#[test]
fn p3_5_runtime_harvest_bridge_works_without_disk_exe_and_cli_roundtrips() {
    let w = build_rtti_world();
    let mapped = PeImage::from_mapped(&w.mapped_bytes, DEFAULT_IMAGE_BASE).unwrap();
    let harvest = harvest_image(&mapped, &w.build, "in-process test");

    // Roundtrip Harvest through JSON so there is zero in-memory PE object anywhere.
    let harvest_json = serde_json::to_vec(&harvest).unwrap();
    let harvest: Harvest = serde_json::from_slice(&harvest_json).unwrap();

    let seed_plan = rtti_targets_from_harvest(&harvest, &RttiTargetOptions::default()).unwrap();
    assert_eq!(seed_plan.source, "runtime_harvest");
    assert_eq!(seed_plan.hierarchy.classes.len(), 4);
    assert!(seed_plan.caller_rvas.contains(&w.world_tick_caller));

    let batch = make_batch(
        &w,
        vec![
            ok_fn(
                w.entity_get_pos,
                vec![param_site(
                    w.entity_get_pos,
                    0,
                    AccessKind::Read,
                    4,
                    ValueKind::Float,
                    0x10,
                )],
                vec![],
                Some(sig(vec![("RCX", 8, "pointer")], "XMM0", 4, "float", false)),
            ),
            ok_fn(w.player_take_damage, vec![], vec![], None),
            ok_fn(
                w.world_tick_caller,
                vec![],
                vec![CallHypothesis {
                    site_rva: w.world_tick_caller,
                    callee_rva: Some(w.player_take_damage),
                    indirect: false,
                    arg_flows: vec![ArgFlowHypothesis {
                        arg_index: 0,
                        source_kind: "global_deref".to_owned(),
                        param_index: None,
                        global_rva: Some(w.g_world),
                        deref_path: vec![0],
                        offset: 0,
                        is_deref: true,
                    }],
                }],
                None,
            ),
        ],
    );

    // Analyze strictly from Harvest + StructureBatch (image = None!).
    let report = analyze(None, Some(&harvest), &batch, &ObjectGraphOptions::default()).unwrap();
    assert_eq!(report.source_mode, "runtime_harvest");
    assert!(!report.verified);
    assert_eq!(report.counts.classes, 4);
    assert_eq!(report.propagation.globals.len(), 1);
    assert_eq!(
        report.propagation.globals[0].resolved_type.as_deref(),
        Some("Player")
    );

    // Build mismatch between harvest and batch fails closed.
    let mut wrong_harvest = harvest.clone();
    wrong_harvest.exe_sha256 = "cd".repeat(32);
    assert!(analyze(
        None,
        Some(&wrong_harvest),
        &batch,
        &ObjectGraphOptions::default()
    )
    .is_err());

    // CLI roundtrip for `rtti-targets` and `object-graph` (--exe and --harvest modes).
    let dir = tempfile::tempdir().unwrap();
    let exe_path = dir.path().join("game.exe");
    let harvest_path = dir.path().join("harvest.json");
    let batch_path = dir.path().join("structure_v2.json");
    let targets_out = dir.path().join("targets.json");
    let graph_out = dir.path().join("graph.json");
    std::fs::write(&exe_path, &w.file_bytes).unwrap();
    std::fs::write(&harvest_path, &harvest_json).unwrap();
    std::fs::write(&batch_path, serde_json::to_vec(&batch).unwrap()).unwrap();

    let (code, stdout) = run_cli(&[
        "rtti-targets",
        "--exe",
        exe_path.to_str().unwrap(),
        "--max-functions",
        "8",
        "--out",
        targets_out.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code, 0, "{stdout}");
    let cli_plan: RttiTargetPlan = serde_json::from_str(&stdout).unwrap();
    assert_eq!(cli_plan.targets.len(), 8);
    let parsed_targets = parse_targets_json(&std::fs::read(&targets_out).unwrap()).unwrap();
    assert_eq!(parsed_targets, cli_plan.targets);

    let (code, stdout) = run_cli(&[
        "rtti-targets",
        "--harvest",
        harvest_path.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code, 0, "{stdout}");
    let cli_harvest_plan: RttiTargetPlan = serde_json::from_str(&stdout).unwrap();
    assert_eq!(cli_harvest_plan.source, "runtime_harvest");

    let (code, stdout) = run_cli(&[
        "object-graph",
        "--structure",
        batch_path.to_str().unwrap(),
        "--harvest",
        harvest_path.to_str().unwrap(),
        "--max-hops",
        "3",
        "--out",
        graph_out.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code, 0, "{stdout}");
    let cli_graph: ObjectGraphReport = serde_json::from_str(&stdout).unwrap();
    assert_eq!(cli_graph.schema, OBJECT_GRAPH_SCHEMA);
    assert!(!cli_graph.verified);
    assert_eq!(cli_graph.source_mode, "runtime_harvest");

    // Negative CLI controls exit 1.
    assert_eq!(run_cli(&["rtti-targets"]).0, 1);
    assert_eq!(
        run_cli(&[
            "rtti-targets",
            "--exe",
            exe_path.to_str().unwrap(),
            "--harvest",
            harvest_path.to_str().unwrap()
        ])
        .0,
        1
    );
    assert_eq!(
        run_cli(&[
            "object-graph",
            "--structure",
            batch_path.to_str().unwrap(),
            "--max-hops",
            "5"
        ])
        .0,
        1
    );

    // Ensure ClassHierarchy::from_rtti_classes handles cycle safety cleanly.
    let cyclic = ClassHierarchy::from_rtti_classes(&[
        sledgehammer_scan::rtti::RttiClass {
            decorated: ".?AVA@@".to_owned(),
            name: "A".to_owned(),
            type_descriptor: sledgehammer_scan::Rva(0x100),
            vtables: vec![],
            bases: vec![".?AVB@@".to_owned()],
        },
        sledgehammer_scan::rtti::RttiClass {
            decorated: ".?AVB@@".to_owned(),
            name: "B".to_owned(),
            type_descriptor: sledgehammer_scan::Rva(0x140),
            vtables: vec![],
            bases: vec![".?AVA@@".to_owned()],
        },
    ]);
    assert_eq!(cyclic.ancestors("A"), vec!["B"]);
}

#[test]
fn p3_3_mutual_recursion_poison_scrub_and_max_hops_cap_with_alternate_paths() {
    let w = build_rtti_world();
    let image = PeImage::from_file_bytes(&w.file_bytes).unwrap();
    let plan = rtti_targets_from_image(&image, &RttiTargetOptions::default()).unwrap();

    // Synthetic function RVAs (unique u32s inside batch; propagate_pointers operates structurally).
    let fn_m1 = w.inner_helper;
    let fn_m2 = w.outer_helper;
    let fn_a = w.bad_helper;
    let fn_b = w.caller_of_bad_helper;
    let fn_c = w.free_getter;
    let fn_d = w.free_out_writer;
    let fn_p1 = w.free_bad_abi;
    let fn_p2 = w.world_tick_caller;

    let call_param0 = |site_rva: u32, callee_rva: u32| CallHypothesis {
        site_rva,
        callee_rva: Some(callee_rva),
        indirect: false,
        arg_flows: vec![ArgFlowHypothesis {
            arg_index: 0,
            source_kind: "param".to_owned(),
            param_index: Some(0),
            global_rva: None,
            deref_path: vec![],
            offset: 0,
            is_deref: false,
        }],
    };

    // (a) Mutual recursion cycle B <-> C downstream of A that conflicts on hop 3:
    // - SeedPlayer = player_take_damage (hop 0), SeedHorse = horse_gallop (hop 0)
    // - M1 -> SeedHorse (hop 1), M2 -> M1 (hop 2)
    // - A -> SeedPlayer (hop 1) AND M2 (conflicts at hop 3!)
    // - B -> A AND C; C -> B  (cycle downstream of A!)
    let cycle_batch = make_batch(
        &w,
        vec![
            ok_fn(w.player_take_damage, vec![], vec![], None),
            ok_fn(w.horse_gallop, vec![], vec![], None),
            ok_fn(
                fn_m1,
                vec![],
                vec![call_param0(fn_m1, w.horse_gallop)],
                None,
            ),
            ok_fn(fn_m2, vec![], vec![call_param0(fn_m2, fn_m1)], None),
            ok_fn(
                fn_a,
                vec![],
                vec![
                    call_param0(fn_a, w.player_take_damage),
                    call_param0(fn_a + 1, fn_m2),
                ],
                None,
            ),
            ok_fn(
                fn_b,
                vec![],
                vec![call_param0(fn_b, fn_a), call_param0(fn_b + 1, fn_c)],
                None,
            ),
            ok_fn(fn_c, vec![], vec![call_param0(fn_c, fn_b)], None),
        ],
    );

    let cycle_prop = propagate_pointers(&plan.hierarchy, &cycle_batch, &[], 3).unwrap();
    assert!(cycle_prop.is_conflicting(fn_a, 0));
    assert_eq!(cycle_prop.resolved_param(fn_a, 0), None);
    assert_eq!(
        cycle_prop.resolved_param(fn_b, 0),
        None,
        "cycle node B must scrub cleanly after A conflicts on hop 3"
    );
    assert_eq!(
        cycle_prop.resolved_param(fn_c, 0),
        None,
        "cycle node C must scrub cleanly after A conflicts on hop 3"
    );

    // (b) A conflicts on hop 3 while B also has an alternate 3-hop path (B -> P2 -> P1 -> SeedPlayer):
    // C -> B (hop 4) and D -> C (hop 5) MUST NOT survive past max_hops = 3!
    let alt_path_batch = make_batch(
        &w,
        vec![
            ok_fn(w.player_take_damage, vec![], vec![], None),
            ok_fn(w.horse_gallop, vec![], vec![], None),
            ok_fn(
                fn_p1,
                vec![],
                vec![call_param0(fn_p1, w.player_take_damage)],
                None,
            ),
            ok_fn(fn_p2, vec![], vec![call_param0(fn_p2, fn_p1)], None),
            ok_fn(
                fn_m1,
                vec![],
                vec![call_param0(fn_m1, w.horse_gallop)],
                None,
            ),
            ok_fn(fn_m2, vec![], vec![call_param0(fn_m2, fn_m1)], None),
            ok_fn(
                fn_a,
                vec![],
                vec![
                    call_param0(fn_a, w.player_take_damage),
                    call_param0(fn_a + 1, fn_m2),
                ],
                None,
            ),
            ok_fn(
                fn_b,
                vec![],
                vec![call_param0(fn_b, fn_a), call_param0(fn_b + 1, fn_p2)],
                None,
            ),
            ok_fn(fn_c, vec![], vec![call_param0(fn_c, fn_b)], None),
            ok_fn(fn_d, vec![], vec![call_param0(fn_d, fn_c)], None),
        ],
    );

    let alt_prop = propagate_pointers(&plan.hierarchy, &alt_path_batch, &[], 3).unwrap();
    assert!(alt_prop.is_conflicting(fn_a, 0));
    assert_eq!(alt_prop.resolved_param(fn_b, 0), Some("Player"));
    let b_entry = alt_prop
        .param_types
        .iter()
        .find(|p| p.fn_rva == fn_b && p.param_index == 0)
        .unwrap();
    assert_eq!(b_entry.hop, 3);
    assert_eq!(
        alt_prop.resolved_param(fn_c, 0),
        None,
        "hop-4 node C must not survive past max_hops=3"
    );
    assert_eq!(
        alt_prop.resolved_param(fn_d, 0),
        None,
        "hop-5 node D must not survive past max_hops=3"
    );

    // max_hops == 0 must perform zero propagation hops (no globals or pointer edges emitted).
    let zero_batch = make_batch(
        &w,
        vec![
            ok_fn(w.player_take_damage, vec![], vec![], None),
            ok_fn(
                w.world_tick_caller,
                vec![],
                vec![CallHypothesis {
                    site_rva: w.world_tick_caller,
                    callee_rva: Some(w.player_take_damage),
                    indirect: false,
                    arg_flows: vec![ArgFlowHypothesis {
                        arg_index: 0,
                        source_kind: "global_deref".to_owned(),
                        param_index: None,
                        global_rva: Some(w.g_world),
                        deref_path: vec![0],
                        offset: 0,
                        is_deref: true,
                    }],
                }],
                None,
            ),
        ],
    );
    let zero_prop = propagate_pointers(&plan.hierarchy, &zero_batch, &[], 0).unwrap();
    assert!(zero_prop.globals.is_empty());
    assert!(zero_prop.pointer_edges.is_empty());
    assert_eq!(zero_prop.hops_run, 0);
}

#[test]
fn p3_4_abi_draft_suppresses_rtti_fallback_when_propagation_conflicts_and_mapped_validation_checks_globals(
) {
    let w = build_rtti_world();
    let image = PeImage::from_file_bytes(&w.file_bytes).unwrap();
    let plan = rtti_targets_from_image(&image, &RttiTargetOptions::default()).unwrap();

    // Seed an incompatible type ("Horse") onto Player's virtual method `player_take_damage`
    // so propagation marks `(player_take_damage, 0)` as conflicting.
    let batch = make_batch(
        &w,
        vec![ok_fn(
            w.player_take_damage,
            vec![param_site(
                w.player_take_damage,
                0,
                AccessKind::Write,
                4,
                ValueKind::Float,
                0x48,
            )],
            vec![],
            Some(sig(
                vec![("RCX", 8, "pointer"), ("XMM1", 4, "float")],
                "void",
                0,
                "unknown",
                true,
            )),
        )],
    );

    let prop = propagate_pointers(
        &plan.hierarchy,
        &batch,
        &[(w.player_take_damage, 0, "Horse".to_owned())],
        3,
    )
    .unwrap();
    assert!(prop.is_conflicting(w.player_take_damage, 0));
    assert_eq!(prop.resolved_param(w.player_take_damage, 0), None);

    let drafts = extract_abi_drafts(&plan.hierarchy, &batch, Some(&prop));
    let draft = drafts
        .iter()
        .find(|d| d.entry_rva == w.player_take_damage)
        .unwrap();
    assert_eq!(
        draft.params[0].resolved_type, None,
        "conflicted param must not fall back to rtti_owners"
    );
    assert_eq!(
        draft.contract_draft.receiver, None,
        "conflicted param 0 must suppress contract receiver"
    );
    assert!(!draft.params[0].is_output_pointer);
    assert!(!draft.audit_compatible);
    assert!(draft
        .audit_issues
        .iter()
        .any(|i| i.contains("conflicting pointer/class types")));

    // Mapped PE validation checks site/call/arg global_rva and call site/callee RVAs.
    let mapped = PeImage::from_mapped(&w.mapped_bytes, DEFAULT_IMAGE_BASE).unwrap();
    let mut bad_global_batch = make_batch(
        &w,
        vec![ok_fn(
            w.world_tick_caller,
            vec![SiteHypothesis {
                site_rva: w.world_tick_caller,
                access: AccessKind::Read,
                width: 8,
                value_kind: ValueKind::Pointer,
                owner: OwnerHypothesis {
                    kind: OwnerKind::Global,
                    index: None,
                    // Point global_rva inside executable .text section (invalid!).
                    global_rva: Some(w.entity_dtor),
                    type_name: None,
                    evidence: "global_ref".to_owned(),
                },
                deref_path: vec![],
                offset: 0,
                indexed: false,
                alternatives: vec![],
                limitations: vec![],
            }],
            vec![],
            None,
        )],
    );
    let err = analyze(
        Some(&mapped),
        None,
        &bad_global_batch,
        &ObjectGraphOptions::default(),
    )
    .unwrap_err();
    assert!(err.contains("non-executable"), "{err}");

    bad_global_batch.functions[0].sites.clear();
    bad_global_batch.functions[0].calls.push(CallHypothesis {
        site_rva: w.world_tick_caller,
        // Point callee_rva into non-executable .data section (invalid!).
        callee_rva: Some(w.g_world),
        indirect: false,
        arg_flows: vec![],
    });
    let err = analyze(
        Some(&mapped),
        None,
        &bad_global_batch,
        &ObjectGraphOptions::default(),
    )
    .unwrap_err();
    assert!(err.contains("executable PE section"), "{err}");
}
