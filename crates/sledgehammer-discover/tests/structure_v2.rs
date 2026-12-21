//! Offline integration tests for `sledgehammer.structure/2` schema validation,
//! `IndexedBatchProvider`, `structure::query` integration, Ghidra headless
//! runner bounds, resumable project caching + ledger state, and CLI `decompile`.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::fs;
use std::process::Command;

use serde_json::json;
use sledgehammer_discover::ghidra::{
    cache_job_id, cache_key, embedded_exporter_sha256, ledger_version, parse_targets_json,
    resolve_ready_toolchain_with_env, run_cached_with_executor, run_ghidra_batch_with_env,
    DecompileOptions, TargetRequest, ToolchainIdentity, EMBEDDED_EXPORTER_JAVA,
};
use sledgehammer_discover::naming::file_sha256;
use sledgehammer_discover::project::{self, Ledger, State};
use sledgehammer_discover::structure::{self, Native, Provider};
use sledgehammer_discover::structure_v2::{
    AccessKind, AlternativeHypothesis, ArgFlowHypothesis, BatchSettings, CallHypothesis,
    FunctionHypothesis, FunctionSignatureHypothesis, FunctionStatus, IndexedBatchProvider,
    OwnerHypothesis, OwnerKind, ParamSignature, SiteHypothesis, StructureBatch, ValueKind,
    MAX_BATCH_BYTES, MAX_FUNCTIONS, STRUCTURE_V2_SCHEMA,
};
use sledgehammer_scan::testing::{
    section_rva, Blob, PeBuilder, DEFAULT_IMAGE_BASE, SCN_CODE, SCN_DATA, SCN_RDATA,
};
use sledgehammer_scan::PeImage;

struct TestExe {
    bytes: Vec<u8>,
    build: String,
    f0: u32,
    f1: u32,
    f2: u32,
    f3: u32,
    rdata_global: u32,
    data_global: u32,
}

fn build_test_exe() -> TestExe {
    let text_rva = section_rva(0);
    let rdata_rva = section_rva(1);
    let data_rva = section_rva(2);
    let pdata_rva = section_rva(3);

    let mut text = Blob::code(text_rva, 0x200);
    // f0: mov eax, [rcx+0x10]; ret
    let f0 = text.put(0x00, &[0x8B, 0x41, 0x10, 0xC3]);
    // f1: mov edx, [rcx+0x20]; call f0; ret
    let f1 = text.put(0x20, &[0x8B, 0x51, 0x20]);
    text.put_call(0x23, f0);
    text.put(0x28, &[0xC3]);
    // f2: mov eax, 1; ret
    let f2 = text.put(0x40, &[0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3]);
    // f3: mov eax, 2; ret
    let f3 = text.put(0x60, &[0xB8, 0x02, 0x00, 0x00, 0x00, 0xC3]);

    let mut rdata = Blob::data(rdata_rva, 0x2000);
    let rdata_global = rdata.put_cstr(0x10, "player_health_table");
    // Minimal UNWIND_INFO stub (version 1, 0 prolog, 0 codes)
    let unwind_rva = rdata.put(0x100, &[0x01, 0x00, 0x00, 0x00]);

    let mut data = Blob::data(data_rva, 0x200);
    let data_global = data.put(0x20, &[1, 2, 3, 4]);

    let funcs = [(f0, 4u32), (f1, 9u32), (f2, 6u32), (f3, 6u32)];
    let mut pdata = Blob::data(pdata_rva, funcs.len() * 12);
    for (idx, (begin, len)) in funcs.iter().enumerate() {
        pdata.put_u32(idx * 12, *begin);
        pdata.put_u32(idx * 12 + 4, begin + len);
        pdata.put_u32(idx * 12 + 8, unwind_rva);
    }

    let bytes = PeBuilder::new()
        .section(".text", SCN_CODE, text.bytes)
        .section(".rdata", SCN_RDATA, rdata.bytes)
        .section(".data", SCN_DATA, data.bytes)
        .section(".pdata", SCN_RDATA, pdata.bytes)
        .data_directory(3, pdata_rva, (funcs.len() * 12) as u32)
        .build_file();
    let build = file_sha256(&bytes);

    TestExe {
        bytes,
        build,
        f0,
        f1,
        f2,
        f3,
        rdata_global,
        data_global,
    }
}

fn test_identity() -> ToolchainIdentity {
    ToolchainIdentity {
        provider: "ghidra.pcode".to_owned(),
        tool_version: "12.2".to_owned(),
        jdk_version: "25.0.5.1+2".to_owned(),
        exporter_sha256: embedded_exporter_sha256(),
    }
}

fn default_settings(options: &DecompileOptions) -> BatchSettings {
    BatchSettings {
        decompile_timeout_secs: options.decompile_timeout_secs,
        max_functions: options.max_functions,
        analysis_mode: options.analysis_mode.clone(),
        simplify_style: "decompile".to_owned(),
        c_output: false,
    }
}

fn sample_ok_function(fx: &TestExe, entry_rva: u32) -> FunctionHypothesis {
    FunctionHypothesis {
        entry_rva,
        status: FunctionStatus::Ok,
        reason: None,
        decompile_ms: Some(12),
        sites: vec![
            SiteHypothesis {
                site_rva: entry_rva,
                access: AccessKind::Read,
                width: 4,
                value_kind: ValueKind::Int,
                owner: OwnerHypothesis {
                    kind: OwnerKind::Param,
                    index: Some(0),
                    global_rva: None,
                    type_name: None,
                    evidence: "decompiler_param".to_owned(),
                },
                deref_path: vec![],
                offset: 0x10,
                indexed: false,
                alternatives: vec![AlternativeHypothesis {
                    owner: OwnerHypothesis {
                        kind: OwnerKind::Global,
                        index: None,
                        global_rva: Some(fx.data_global),
                        type_name: None,
                        evidence: "global_ref".to_owned(),
                    },
                    deref_path: vec![0],
                    offset: 0x10,
                    indexed: false,
                }],
                limitations: vec![],
            },
            SiteHypothesis {
                site_rva: entry_rva + 1,
                access: AccessKind::Address,
                width: 0,
                value_kind: ValueKind::Pointer,
                owner: OwnerHypothesis {
                    kind: OwnerKind::Global,
                    index: None,
                    global_rva: Some(fx.rdata_global),
                    type_name: None,
                    evidence: "global_ref".to_owned(),
                },
                deref_path: vec![],
                offset: 0,
                indexed: false,
                alternatives: vec![],
                limitations: vec![],
            },
        ],
        calls: vec![CallHypothesis {
            site_rva: entry_rva + 2,
            callee_rva: Some(fx.f0),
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
        signature: Some(FunctionSignatureHypothesis {
            calling_convention: "__fastcall".to_owned(),
            param_count: 1,
            params: vec![ParamSignature {
                index: 0,
                storage: "RCX".to_owned(),
                size: 8,
                kind: "pointer".to_owned(),
            }],
            return_storage: "EAX".to_owned(),
            return_size: 4,
            return_kind: "int".to_owned(),
            mutates_memory: false,
        }),
        limitations: vec![],
    }
}

fn sample_batch(fx: &TestExe, functions: Vec<FunctionHypothesis>) -> StructureBatch {
    let opts = DecompileOptions::default();
    let id = test_identity();
    StructureBatch {
        schema: STRUCTURE_V2_SCHEMA.to_owned(),
        build: fx.build.clone(),
        image_base: DEFAULT_IMAGE_BASE,
        provider: id.provider,
        tool_version: id.tool_version,
        jdk_version: id.jdk_version,
        exporter_sha256: id.exporter_sha256,
        settings: default_settings(&opts),
        functions,
    }
}

#[test]
fn embedded_exporter_and_target_request_wire_contract() {
    assert!(!EMBEDDED_EXPORTER_JAVA.is_empty());
    assert!(EMBEDDED_EXPORTER_JAVA.contains("sledgehammer.structure/2"));
    let digest = embedded_exporter_sha256();
    assert_eq!(digest.len(), 64);
    assert!(digest
        .bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));

    let mut hints = BTreeMap::new();
    hints.insert(0, "game::Player".to_owned());
    hints.insert(2, "game::Weapon".to_owned());
    let req = TargetRequest::with_hints(0x1000, hints);
    let wire_val = serde_json::to_value(&req).unwrap();
    assert_eq!(
        wire_val,
        json!({
            "rva": 0x1000,
            "type_hints": [
                { "param_index": 0, "type_name": "game::Player" },
                { "param_index": 2, "type_name": "game::Weapon" }
            ]
        })
    );

    let round_trip: TargetRequest = serde_json::from_value(wire_val).unwrap();
    assert_eq!(round_trip, req);

    // Map-style type_hints and {"targets": [...]} wrapper also parse cleanly.
    let wrapped = json!({
        "targets": [
            { "rva": 0x1000, "type_hints": { "0": "game::Player", "2": "game::Weapon" } }
        ]
    });
    let parsed = parse_targets_json(wrapped.to_string().as_bytes()).unwrap();
    assert_eq!(parsed, vec![req]);
}

#[test]
fn java_exporter_exact_json_shape_round_trips_and_validates() {
    let fx = build_test_exe();
    let image = PeImage::from_file_bytes(&fx.bytes).unwrap();
    let exporter_sha = embedded_exporter_sha256();

    // Matches ExportSledgehammerPcode.java::renderOutput field-for-field:
    // - decompile_ms and function-level limitations omitted
    // - reason: null on ok, signature: null on unmapped
    // - owner omits global_rva for param and omits index/type_name for global
    let java_json = json!({
        "schema": "sledgehammer.structure/2",
        "build": fx.build,
        "image_base": DEFAULT_IMAGE_BASE,
        "provider": "ghidra.pcode",
        "tool_version": "12.2",
        "jdk_version": "25.0.5.1",
        "exporter_sha256": exporter_sha,
        "settings": {
            "decompile_timeout_secs": 30,
            "max_functions": 256,
            "analysis_mode": "targeted",
            "simplify_style": "decompile",
            "c_output": false
        },
        "functions": [
            {
                "entry_rva": fx.f0,
                "status": "ok",
                "reason": null,
                "sites": [
                    {
                        "site_rva": fx.f0,
                        "access": "read",
                        "width": 4,
                        "value_kind": "int",
                        "owner": {
                            "kind": "param",
                            "index": 0,
                            "evidence": "rtti_this",
                            "type_name": "game::Player"
                        },
                        "deref_path": [],
                        "offset": 16,
                        "indexed": false,
                        "alternatives": [],
                        "limitations": []
                    },
                    {
                        "site_rva": fx.f0 + 1,
                        "access": "read",
                        "width": 4,
                        "value_kind": "int",
                        "owner": {
                            "kind": "param",
                            "index": 1,
                            "evidence": "type_hint",
                            "type_name": "game::Weapon"
                        },
                        "deref_path": [],
                        "offset": 8,
                        "indexed": false,
                        "alternatives": [],
                        "limitations": []
                    },
                    {
                        "site_rva": fx.f0 + 2,
                        "access": "write",
                        "width": 8,
                        "value_kind": "pointer",
                        "owner": {
                            "kind": "global",
                            "global_rva": fx.data_global,
                            "evidence": "global_ref"
                        },
                        "deref_path": [8],
                        "offset": 0,
                        "indexed": false,
                        "alternatives": [],
                        "limitations": ["deref_limit"]
                    }
                ],
                "calls": [
                    {
                        "site_rva": fx.f1 + 3,
                        "callee_rva": fx.f0,
                        "indirect": false,
                        "arg_flows": [
                            {
                                "arg_index": 0,
                                "source_kind": "param_field",
                                "param_index": 0,
                                "global_rva": null,
                                "deref_path": [],
                                "offset": 16,
                                "is_deref": false
                            }
                        ]
                    }
                ],
                "signature": {
                    "calling_convention": "__fastcall",
                    "param_count": 1,
                    "params": [
                        {
                            "index": 0,
                            "storage": "RCX",
                            "size": 8,
                            "kind": "pointer"
                        }
                    ],
                    "return_storage": "EAX",
                    "return_size": 4,
                    "return_kind": "int",
                    "mutates_memory": true
                }
            },
            {
                "entry_rva": 0xDEAD0000u32,
                "status": "unmapped",
                "reason": "address not in executable memory",
                "sites": [],
                "calls": [],
                "signature": null
            }
        ]
    });

    let raw = serde_json::to_vec(&java_json).unwrap();
    let parsed = StructureBatch::parse(&raw).unwrap();
    parsed.validate_against_image(&fx.bytes, &image).unwrap();

    // Round-trip through Rust serialization.
    let reencoded = serde_json::to_vec(&parsed).unwrap();
    let reparsed = StructureBatch::parse(&reencoded).unwrap();
    assert_eq!(parsed, reparsed);
}

#[test]
fn validation_rejects_all_negative_controls() {
    let fx = build_test_exe();
    let image = PeImage::from_file_bytes(&fx.bytes).unwrap();
    let valid_batch = sample_batch(&fx, vec![sample_ok_function(&fx, fx.f0)]);

    // 1. Oversized batch (> MAX_BATCH_BYTES).
    let oversized = vec![b' '; MAX_BATCH_BYTES + 1];
    assert!(StructureBatch::parse(&oversized).is_err());

    // 2. Too many functions (> MAX_FUNCTIONS).
    let mut too_many = valid_batch.clone();
    too_many.functions = (0..=MAX_FUNCTIONS)
        .map(|i| FunctionHypothesis {
            entry_rva: fx.f0 + i as u32,
            status: FunctionStatus::Unmapped,
            reason: None,
            decompile_ms: None,
            sites: vec![],
            calls: vec![],
            signature: None,
            limitations: vec![],
        })
        .collect();
    assert!(too_many.validate_structural().is_err());

    // 3. Unknown fields rejected (deny_unknown_fields).
    let mut val = serde_json::to_value(&valid_batch).unwrap();
    val["forged"] = json!(true);
    assert!(StructureBatch::parse(val.to_string().as_bytes()).is_err());

    // 4. Wrong schema.
    let mut bad_schema = valid_batch.clone();
    bad_schema.schema = "sledgehammer.structure/1".into();
    assert!(bad_schema.validate_structural().is_err());

    // 5. c_output: true rejected.
    let mut c_out = valid_batch.clone();
    c_out.settings.c_output = true;
    assert!(c_out.validate_structural().is_err());

    // 6. Invalid header tokens / digests.
    let mut bad_exporter = valid_batch.clone();
    bad_exporter.exporter_sha256 = "not-sha256".into();
    assert!(bad_exporter.validate_structural().is_err());

    let mut bad_provider = valid_batch.clone();
    bad_provider.provider = "bad provider with spaces".into();
    assert!(bad_provider.validate_structural().is_err());

    // 7. Duplicate entry_rva rejected.
    let mut dup_rva = valid_batch.clone();
    dup_rva.functions.push(sample_ok_function(&fx, fx.f0));
    assert!(dup_rva.validate_structural().is_err());

    // 8. Site width > 64 rejected.
    let mut wide_site = valid_batch.clone();
    wide_site.functions[0].sites[0].width = 128;
    assert!(wide_site.validate_structural().is_err());

    // 9. Wrong build SHA-256 rejected against image.
    let mut wrong_build = valid_batch.clone();
    wrong_build.build = "a".repeat(64);
    assert!(wrong_build
        .validate_against_image(&fx.bytes, &image)
        .is_err());

    // 10. Wrong image_base rejected against image.
    let mut wrong_base = valid_batch.clone();
    wrong_base.image_base = 0x7FF7_0000_0000;
    assert!(wrong_base
        .validate_against_image(&fx.bytes, &image)
        .is_err());

    // 11. FunctionStatus::Ok with non-code entry_rva rejected.
    let mut non_code_entry = valid_batch.clone();
    non_code_entry.functions[0].entry_rva = fx.data_global;
    assert!(non_code_entry
        .validate_against_image(&fx.bytes, &image)
        .is_err());

    // 12. Out-of-section site_rva rejected.
    let mut bad_site_rva = valid_batch.clone();
    bad_site_rva.functions[0].sites[0].site_rva = 0x9999_0000;
    assert!(bad_site_rva
        .validate_against_image(&fx.bytes, &image)
        .is_err());

    // 13. Non-code site_rva (pointing into .data) rejected.
    let mut data_site_rva = valid_batch.clone();
    data_site_rva.functions[0].sites[0].site_rva = fx.data_global;
    assert!(data_site_rva
        .validate_against_image(&fx.bytes, &image)
        .is_err());

    // 14. OwnerKind::Global pointing into executable code section rejected.
    let mut code_global_owner = valid_batch.clone();
    code_global_owner.functions[0].sites[1].owner.global_rva = Some(fx.f0);
    assert!(code_global_owner
        .validate_against_image(&fx.bytes, &image)
        .is_err());

    // 15. OwnerKind::Global out-of-section rejected.
    let mut oob_global_owner = valid_batch.clone();
    oob_global_owner.functions[0].sites[1].owner.global_rva = Some(0x8888_0000);
    assert!(oob_global_owner
        .validate_against_image(&fx.bytes, &image)
        .is_err());

    // 16. AlternativeHypothesis with code-section global_rva rejected.
    let mut bad_alt = valid_batch.clone();
    bad_alt.functions[0].sites[0].alternatives[0]
        .owner
        .global_rva = Some(fx.f0);
    assert!(bad_alt.validate_against_image(&fx.bytes, &image).is_err());

    // 17. Param / RttiThis without index rejected.
    let mut missing_index = valid_batch.clone();
    missing_index.functions[0].sites[0].owner.kind = OwnerKind::RttiThis;
    missing_index.functions[0].sites[0].owner.index = None;
    assert!(missing_index.validate_structural().is_err());

    // 18. Call site/callee outside code section rejected.
    let mut bad_call_callee = valid_batch;
    bad_call_callee.functions[0].calls[0].callee_rva = Some(fx.data_global);
    assert!(bad_call_callee
        .validate_against_image(&fx.bytes, &image)
        .is_err());
}

#[test]
fn structure_v2_accepts_pe_iat_callee_in_rdata_and_rejects_non_iat_rdata() {
    let text_rva = section_rva(0);
    let rdata_rva = section_rva(1);

    let mut text = Blob::code(text_rva, 0x200);
    // f0: mov eax, [rcx+0x10]; ret
    let f0 = text.put(0x00, &[0x8B, 0x41, 0x10, 0xC3]);

    // Build a real PE32+ static import directory + IAT slot in .rdata (non-executable).
    let mut rdata = Blob::data(rdata_rva, 0x1000);
    let dll_name_rva = rdata.put_cstr(0x200, "kernel32.dll");
    let hint_name_rva = rdata.put(0x240, &[0x00, 0x00]);
    rdata.put_cstr(0x242, "EnterCriticalSection");
    let ilt_rva = rdata_rva + 0x280;
    rdata.put_u64(0x280, u64::from(hint_name_rva));
    rdata.put_u64(0x288, 0);
    let iat_slot_rva = rdata_rva + 0x2A0;
    rdata.put_u64(0x2A0, u64::from(hint_name_rva));
    rdata.put_u64(0x2A8, 0);
    let non_iat_rdata_rva = rdata.put_cstr(0x300, "not_an_import_slot");

    let import_dir_rva = rdata_rva + 0x100;
    rdata.put_u32(0x100, ilt_rva); // OriginalFirstThunk
    rdata.put_u32(0x104, 0); // TimeDateStamp
    rdata.put_u32(0x108, 0); // ForwarderChain
    rdata.put_u32(0x10C, dll_name_rva); // Name
    rdata.put_u32(0x110, iat_slot_rva); // FirstThunk (IAT)
                                        // Null terminator descriptor at +0x114..+0x128 is already zeroed.

    let bytes = PeBuilder::new()
        .section(".text", SCN_CODE, text.bytes)
        .section(".rdata", SCN_RDATA, rdata.bytes)
        .data_directory(1, import_dir_rva, 40)
        .build_file();
    let image = PeImage::from_file_bytes(&bytes).unwrap();
    assert!(!image.is_code(u64::from(iat_slot_rva)));
    assert!(image
        .imports()
        .expect("import table")
        .slot_at(iat_slot_rva)
        .is_some());

    let make_batch = |callee_rva: u32| StructureBatch {
        schema: STRUCTURE_V2_SCHEMA.to_owned(),
        build: file_sha256(&bytes),
        image_base: DEFAULT_IMAGE_BASE,
        provider: "ghidra.pcode".to_owned(),
        tool_version: "12.0.1".to_owned(),
        jdk_version: "25.0.0".to_owned(),
        exporter_sha256: "b".repeat(64),
        settings: default_settings(&DecompileOptions::default()),
        functions: vec![FunctionHypothesis {
            entry_rva: f0,
            status: FunctionStatus::Ok,
            reason: None,
            decompile_ms: Some(10),
            signature: Some(FunctionSignatureHypothesis {
                calling_convention: "__fastcall".to_owned(),
                param_count: 0,
                params: vec![],
                return_storage: "void".to_owned(),
                return_kind: "unknown".to_owned(),
                return_size: 0,
                mutates_memory: true,
            }),
            sites: vec![],
            calls: vec![CallHypothesis {
                site_rva: f0,
                callee_rva: Some(callee_rva),
                indirect: false,
                arg_flows: vec![],
            }],
            limitations: vec![],
        }],
    };

    // Valid IAT slot in .rdata passes both structure_v2 and object_graph validators.
    let ok_batch = make_batch(iat_slot_rva);
    ok_batch
        .validate_against_image(&bytes, &image)
        .expect("IAT slot in .rdata should be accepted as call callee");

    // Arbitrary non-IAT .rdata address must still fail closed.
    let bad_batch = make_batch(non_iat_rdata_rva);
    let err = bad_batch
        .validate_against_image(&bytes, &image)
        .expect_err("non-IAT .rdata callee must be rejected");
    assert!(err.contains("is not in an executable PE section"), "{err}");
}

#[test]
fn indexed_provider_and_structure_query_v1_v2_compatibility() {
    let fx = build_test_exe();
    let image = PeImage::from_file_bytes(&fx.bytes).unwrap();

    // Index the synthetic EXE into a real project (no observations.json).
    let tmp = tempfile::tempdir().unwrap();
    let install_dir = tmp.path().join("install");
    let proj_dir = tmp.path().join("project");
    fs::create_dir_all(&install_dir).unwrap();
    fs::write(install_dir.join("game.exe"), &fx.bytes).unwrap();
    project::run(
        &install_dir,
        &proj_dir,
        &project::IndexOptions::default(),
        false,
        false,
        false,
    )
    .unwrap();
    assert!(!project::Project::open(&proj_dir)
        .unwrap()
        .has_observations());

    // Build structure/2 batch matching f0's native read [rcx+0x10] (width 4) + one extra site.
    let batch = sample_batch(
        &fx,
        vec![FunctionHypothesis {
            entry_rva: fx.f0,
            status: FunctionStatus::Ok,
            reason: None,
            decompile_ms: Some(9),
            sites: vec![
                SiteHypothesis {
                    site_rva: fx.f0,
                    access: AccessKind::Read,
                    width: 4,
                    value_kind: ValueKind::Int,
                    owner: OwnerHypothesis {
                        kind: OwnerKind::Param,
                        index: Some(0),
                        global_rva: None,
                        type_name: None,
                        evidence: "decompiler_param".to_owned(),
                    },
                    deref_path: vec![],
                    offset: 0x10,
                    indexed: false,
                    alternatives: vec![],
                    limitations: vec![],
                },
                SiteHypothesis {
                    site_rva: fx.f0 + 1,
                    access: AccessKind::Read,
                    width: 8,
                    value_kind: ValueKind::Pointer,
                    owner: OwnerHypothesis {
                        kind: OwnerKind::Global,
                        index: None,
                        global_rva: Some(fx.data_global),
                        type_name: None,
                        evidence: "global_ref".to_owned(),
                    },
                    deref_path: vec![],
                    offset: 0,
                    indexed: false,
                    alternatives: vec![],
                    limitations: vec![],
                },
            ],
            calls: vec![],
            signature: None,
            limitations: vec![],
        }],
    );

    let provider = IndexedBatchProvider::new(batch.clone()).unwrap();
    assert_eq!(provider.len(), 1);
    assert!(provider.get(fx.f0).is_some());
    assert!(provider.get(fx.f1).is_none());

    let native_pkt = Native(&fx.bytes).summarize(&fx.build, fx.f0).unwrap();
    let cmp = provider.compare_with_native(&native_pkt, fx.f0);
    assert_eq!(cmp["evidence_class"], "correlated_static_unverified");
    assert_eq!(cmp["verified"], false);
    assert_eq!(cmp["agreed_count"], 1);
    assert_eq!(cmp["native_only_count"], 0);
    assert_eq!(cmp["decompiler_only_count"], 1);

    // Query with structure/2 + exe -> attaches static_comparison.
    let batch_bytes = serde_json::to_vec(&batch).unwrap();
    let subject = format!("{}+0x{:X}", fx.build, fx.f0);
    let q_v2_with_exe =
        structure::query(&proj_dir, &subject, 1, Some(&fx.bytes), Some(&batch_bytes)).unwrap();
    assert_eq!(
        q_v2_with_exe["annotations"]["schema"],
        "sledgehammer.structure/2"
    );
    assert_eq!(q_v2_with_exe["annotations"]["verified"], false);
    assert_eq!(
        q_v2_with_exe["static_comparison"]["evidence_class"],
        "correlated_static_unverified"
    );
    assert_eq!(q_v2_with_exe["static_comparison"]["verified"], false);
    assert_eq!(q_v2_with_exe["static_comparison"]["agreed_count"], 1);

    // Query with structure/2 and exe: None -> summarizes without static_comparison.
    let q_v2_no_exe = structure::query(&proj_dir, &subject, 1, None, Some(&batch_bytes)).unwrap();
    assert_eq!(
        q_v2_no_exe["annotations"]["schema"],
        "sledgehammer.structure/2"
    );
    assert!(q_v2_no_exe.get("static_comparison").is_none());

    // Query with structure/1 stays 100% backwards-compatible.
    let v1_json = json!({
        "schema": "sledgehammer.structure/1",
        "build": fx.build,
        "provider": "test",
        "version": "1",
        "notes": [
            { "kind": "read", "function": fx.f0, "field": "Player+0x10:u32" }
        ]
    });
    let q_v1 = structure::query(
        &proj_dir,
        &subject,
        1,
        Some(&fx.bytes),
        Some(v1_json.to_string().as_bytes()),
    )
    .unwrap();
    assert_eq!(q_v1["annotations"]["status"], "unverified");
    assert_eq!(q_v1["annotations"]["count"], 1);
    assert!(q_v1.get("static_comparison").is_none());

    // Tampered structure/2 (out-of-section site_rva) rejected when exe is provided.
    let mut bad_batch = batch;
    bad_batch.functions[0].sites[0].site_rva = fx.data_global;
    let bad_bytes = serde_json::to_vec(&bad_batch).unwrap();
    assert!(structure::query(&proj_dir, &subject, 1, Some(&fx.bytes), Some(&bad_bytes)).is_err());
    assert!(StructureBatch::parse(&bad_bytes)
        .unwrap()
        .validate_against_image(&fx.bytes, &image)
        .is_err());

    // Ensure observations.json was never created.
    assert!(!project::Project::open(&proj_dir)
        .unwrap()
        .has_observations());
}

#[test]
fn cached_executor_cold_warm_partial_resume_invalidation_and_ledger() {
    let fx = build_test_exe();
    let tmp = tempfile::tempdir().unwrap();
    let exe_path = tmp.path().join("game.exe");
    let proj_dir = tmp.path().join("project");
    fs::write(&exe_path, &fx.bytes).unwrap();
    fs::create_dir_all(&proj_dir).unwrap();

    let options = DecompileOptions::default();
    let identity = test_identity();
    let settings = default_settings(&options);
    let expected_key = cache_key(&fx.build, &identity, &settings);
    let expected_job_id = cache_job_id(&fx.build, &expected_key);
    let expected_version = ledger_version(&identity, &settings);

    // 1. Cold run: [f0, f1] -> executor called once with both RVAs.
    let calls = Cell::new(0usize);
    let mut captured_rvas: Vec<Vec<u32>> = Vec::new();
    let targets_1 = vec![TargetRequest::new(fx.f1), TargetRequest::new(fx.f0)];
    let cold = run_cached_with_executor(
        &proj_dir,
        &exe_path,
        &targets_1,
        &options,
        &identity,
        |missing, opts, id| {
            calls.set(calls.get() + 1);
            let rvas: Vec<u32> = missing.iter().map(|t| t.rva).collect();
            captured_rvas.push(rvas.clone());
            Ok(StructureBatch {
                schema: STRUCTURE_V2_SCHEMA.to_owned(),
                build: fx.build.clone(),
                image_base: DEFAULT_IMAGE_BASE,
                provider: id.provider.clone(),
                tool_version: id.tool_version.clone(),
                jdk_version: id.jdk_version.clone(),
                exporter_sha256: id.exporter_sha256.clone(),
                settings: default_settings(opts),
                functions: rvas.iter().map(|&r| sample_ok_function(&fx, r)).collect(),
            })
        },
    )
    .unwrap();

    assert_eq!(calls.get(), 1);
    assert_eq!(captured_rvas, vec![vec![fx.f0, fx.f1]]);
    assert_eq!(cold.cache_hits, 0);
    assert_eq!(cold.executed, 2);
    assert_eq!(cold.cache_key, expected_key);
    assert_eq!(
        cold.cache_path,
        Some(
            proj_dir
                .join("structure")
                .join("v2")
                .join(format!("{expected_key}.json"))
        )
    );
    assert_eq!(
        cold.batch
            .functions
            .iter()
            .map(|f| f.entry_rva)
            .collect::<Vec<_>>(),
        vec![fx.f0, fx.f1]
    );

    let ledger = Ledger::load(&proj_dir).unwrap();
    let job = ledger
        .jobs
        .get(&expected_job_id)
        .expect("ledger job exists");
    assert_eq!(job.state, State::Done);
    assert_eq!(job.version, expected_version);

    // 2. Warm run: [f0, f1] -> zero executor invocations, 2 cache hits.
    let warm = run_cached_with_executor(
        &proj_dir,
        &exe_path,
        &targets_1,
        &options,
        &identity,
        |_, _, _| panic!("executor must not run on warm cache hit"),
    )
    .unwrap();
    assert_eq!(warm.cache_hits, 2);
    assert_eq!(warm.executed, 0);
    assert_eq!(warm.batch, cold.batch);

    // 3. Simulated interruption (ledger left in Running) + partial cache hit [f0, f1, f2]:
    // Only [f2] should run, ledger transitions Running -> Done, merged cache stays sorted.
    let mut interrupted = Ledger::load(&proj_dir).unwrap();
    interrupted.set(&expected_job_id, State::Running);
    interrupted.save(&proj_dir).unwrap();

    let mut partial_rvas = Vec::new();
    let targets_2 = vec![
        TargetRequest::new(fx.f2),
        TargetRequest::new(fx.f0),
        TargetRequest::new(fx.f1),
    ];
    let partial = run_cached_with_executor(
        &proj_dir,
        &exe_path,
        &targets_2,
        &options,
        &identity,
        |missing, opts, id| {
            let rvas: Vec<u32> = missing.iter().map(|t| t.rva).collect();
            partial_rvas.extend_from_slice(&rvas);
            Ok(StructureBatch {
                schema: STRUCTURE_V2_SCHEMA.to_owned(),
                build: fx.build.clone(),
                image_base: DEFAULT_IMAGE_BASE,
                provider: id.provider.clone(),
                tool_version: id.tool_version.clone(),
                jdk_version: id.jdk_version.clone(),
                exporter_sha256: id.exporter_sha256.clone(),
                settings: default_settings(opts),
                functions: rvas.iter().map(|&r| sample_ok_function(&fx, r)).collect(),
            })
        },
    )
    .unwrap();
    assert_eq!(partial_rvas, vec![fx.f2]);
    assert_eq!(partial.cache_hits, 2);
    assert_eq!(partial.executed, 1);
    assert_eq!(
        partial
            .batch
            .functions
            .iter()
            .map(|f| f.entry_rva)
            .collect::<Vec<_>>(),
        vec![fx.f0, fx.f1, fx.f2]
    );
    assert_eq!(
        Ledger::load(&proj_dir).unwrap().state(&expected_job_id),
        Some(State::Done)
    );

    // 4. Stale type_hints invalidation: changing type_hints on f0 re-runs ONLY f0!
    let mut hints = BTreeMap::new();
    hints.insert(0, "game::Player".to_owned());
    let targets_3 = vec![
        TargetRequest::with_hints(fx.f0, hints),
        TargetRequest::new(fx.f1),
    ];
    let mut stale_rvas = Vec::new();
    let stale_run = run_cached_with_executor(
        &proj_dir,
        &exe_path,
        &targets_3,
        &options,
        &identity,
        |missing, opts, id| {
            let rvas: Vec<u32> = missing.iter().map(|t| t.rva).collect();
            stale_rvas.extend_from_slice(&rvas);
            let funcs = missing
                .iter()
                .map(|t| {
                    let mut f = sample_ok_function(&fx, t.rva);
                    if let Some(hint) = t.type_hints.get(&0) {
                        f.sites[0].owner.type_name = Some(hint.clone());
                        f.sites[0].owner.evidence = "rtti_this".to_owned();
                    }
                    f
                })
                .collect();
            Ok(StructureBatch {
                schema: STRUCTURE_V2_SCHEMA.to_owned(),
                build: fx.build.clone(),
                image_base: DEFAULT_IMAGE_BASE,
                provider: id.provider.clone(),
                tool_version: id.tool_version.clone(),
                jdk_version: id.jdk_version.clone(),
                exporter_sha256: id.exporter_sha256.clone(),
                settings: default_settings(opts),
                functions: funcs,
            })
        },
    )
    .unwrap();
    assert_eq!(stale_rvas, vec![fx.f0]);
    assert_eq!(stale_run.cache_hits, 1);
    assert_eq!(stale_run.executed, 1);
    assert_eq!(
        stale_run.batch.functions[0].sites[0]
            .owner
            .type_name
            .as_deref(),
        Some("game::Player")
    );
    // Requested subset only returned [f0, f1], while disk cache preserves f2!
    assert_eq!(
        stale_run
            .batch
            .functions
            .iter()
            .map(|f| f.entry_rva)
            .collect::<Vec<_>>(),
        vec![fx.f0, fx.f1]
    );
    let disk_cached =
        StructureBatch::parse(&fs::read(stale_run.cache_path.as_ref().unwrap()).unwrap()).unwrap();
    assert_eq!(
        disk_cached
            .functions
            .iter()
            .map(|f| f.entry_rva)
            .collect::<Vec<_>>(),
        vec![fx.f0, fx.f1, fx.f2]
    );

    // 5. Executor failure marks ledger State::Failed while keeping prior cache intact.
    let err = run_cached_with_executor(
        &proj_dir,
        &exe_path,
        &[TargetRequest::new(fx.f3)],
        &options,
        &identity,
        |_, _, _| Err("simulated decompile crash".to_owned()),
    )
    .unwrap_err();
    assert!(err.contains("simulated decompile crash"));
    assert_eq!(
        Ledger::load(&proj_dir).unwrap().state(&expected_job_id),
        Some(State::Failed)
    );
    let still_cached = run_cached_with_executor(
        &proj_dir,
        &exe_path,
        &[TargetRequest::new(fx.f2)],
        &options,
        &identity,
        |_, _, _| panic!("f2 must still be cached"),
    )
    .unwrap();
    assert_eq!(still_cached.cache_hits, 1);
    assert_eq!(still_cached.executed, 0);
    assert_eq!(
        Ledger::load(&proj_dir).unwrap().state(&expected_job_id),
        Some(State::Done)
    );

    // 6. use_cache = false forces execution even when cached.
    let mut no_cache = options;
    no_cache.use_cache = false;
    let mut no_cache_rvas = Vec::new();
    let forced = run_cached_with_executor(
        &proj_dir,
        &exe_path,
        &[TargetRequest::new(fx.f1), TargetRequest::new(fx.f2)],
        &no_cache,
        &identity,
        |missing, opts, id| {
            let rvas: Vec<u32> = missing.iter().map(|t| t.rva).collect();
            no_cache_rvas.extend_from_slice(&rvas);
            Ok(StructureBatch {
                schema: STRUCTURE_V2_SCHEMA.to_owned(),
                build: fx.build.clone(),
                image_base: DEFAULT_IMAGE_BASE,
                provider: id.provider.clone(),
                tool_version: id.tool_version.clone(),
                jdk_version: id.jdk_version.clone(),
                exporter_sha256: id.exporter_sha256.clone(),
                settings: default_settings(opts),
                functions: rvas.iter().map(|&r| sample_ok_function(&fx, r)).collect(),
            })
        },
    )
    .unwrap();
    assert_eq!(no_cache_rvas, vec![fx.f1, fx.f2]);
    assert_eq!(forced.cache_hits, 0);
    assert_eq!(forced.executed, 2);

    // 7. Corrupt/tampered cache on disk safely falls back to re-execution instead of trusting bad data.
    fs::write(forced.cache_path.as_ref().unwrap(), b"{not valid json").unwrap();
    let mut recovered_rvas = Vec::new();
    let recovered = run_cached_with_executor(
        &proj_dir,
        &exe_path,
        &[TargetRequest::new(fx.f0)],
        &DecompileOptions::default(),
        &identity,
        |missing, opts, id| {
            let rvas: Vec<u32> = missing.iter().map(|t| t.rva).collect();
            recovered_rvas.extend_from_slice(&rvas);
            Ok(StructureBatch {
                schema: STRUCTURE_V2_SCHEMA.to_owned(),
                build: fx.build.clone(),
                image_base: DEFAULT_IMAGE_BASE,
                provider: id.provider.clone(),
                tool_version: id.tool_version.clone(),
                jdk_version: id.jdk_version.clone(),
                exporter_sha256: id.exporter_sha256.clone(),
                settings: default_settings(opts),
                functions: rvas.iter().map(|&r| sample_ok_function(&fx, r)).collect(),
            })
        },
    )
    .unwrap();
    assert_eq!(recovered_rvas, vec![fx.f0]);
    assert_eq!(recovered.cache_hits, 0);
    assert_eq!(recovered.executed, 1);

    // 8. Cached FunctionStatus::Timeout entries are NOT warm hits and automatically retry.
    let timeout_first = run_cached_with_executor(
        &proj_dir,
        &exe_path,
        &[TargetRequest::new(fx.f3)],
        &DecompileOptions::default(),
        &identity,
        |missing, opts, id| {
            assert_eq!(missing.len(), 1);
            Ok(StructureBatch {
                schema: STRUCTURE_V2_SCHEMA.to_owned(),
                build: fx.build.clone(),
                image_base: DEFAULT_IMAGE_BASE,
                provider: id.provider.clone(),
                tool_version: id.tool_version.clone(),
                jdk_version: id.jdk_version.clone(),
                exporter_sha256: id.exporter_sha256.clone(),
                settings: default_settings(opts),
                functions: vec![FunctionHypothesis {
                    entry_rva: fx.f3,
                    status: FunctionStatus::Timeout,
                    reason: Some("batch deadline exceeded".to_owned()),
                    decompile_ms: None,
                    sites: vec![],
                    calls: vec![],
                    signature: None,
                    limitations: vec![],
                }],
            })
        },
    )
    .unwrap();
    assert_eq!(timeout_first.executed, 1);
    assert_eq!(
        timeout_first.batch.functions[0].status,
        FunctionStatus::Timeout
    );

    let retry_opts = DecompileOptions {
        batch_timeout_secs: 600,
        ..Default::default()
    };
    let mut retried_rvas = Vec::new();
    let timeout_retried = run_cached_with_executor(
        &proj_dir,
        &exe_path,
        &[TargetRequest::new(fx.f0), TargetRequest::new(fx.f3)],
        &retry_opts,
        &identity,
        |missing, opts, id| {
            let rvas: Vec<u32> = missing.iter().map(|t| t.rva).collect();
            retried_rvas.extend_from_slice(&rvas);
            Ok(StructureBatch {
                schema: STRUCTURE_V2_SCHEMA.to_owned(),
                build: fx.build.clone(),
                image_base: DEFAULT_IMAGE_BASE,
                provider: id.provider.clone(),
                tool_version: id.tool_version.clone(),
                jdk_version: id.jdk_version.clone(),
                exporter_sha256: id.exporter_sha256.clone(),
                settings: default_settings(opts),
                functions: rvas.iter().map(|&r| sample_ok_function(&fx, r)).collect(),
            })
        },
    )
    .unwrap();
    assert_eq!(retried_rvas, vec![fx.f3]);
    assert_eq!(timeout_retried.cache_hits, 1);
    assert_eq!(timeout_retried.executed, 1);
    assert_eq!(
        timeout_retried.batch.functions[1].status,
        FunctionStatus::Ok
    );

    // 9. Duplicate target RVAs with conflicting type_hints fail closed.
    let mut hints_a = BTreeMap::new();
    hints_a.insert(0, "game::Player".to_owned());
    let mut hints_b = BTreeMap::new();
    hints_b.insert(0, "game::Enemy".to_owned());
    let conflict_err = run_cached_with_executor(
        &proj_dir,
        &exe_path,
        &[
            TargetRequest::with_hints(fx.f0, hints_a),
            TargetRequest::with_hints(fx.f0, hints_b),
        ],
        &DecompileOptions::default(),
        &identity,
        |_, _, _| panic!("executor must not run on conflicting target hints"),
    )
    .unwrap_err();
    assert!(conflict_err.contains("conflicting type_hints"));

    let dup_wire_json = json!([
        {
            "rva": fx.f0,
            "type_hints": [
                { "param_index": 1, "type_name": "game::Weapon" },
                { "param_index": 1, "type_name": "game::Shield" }
            ]
        }
    ]);
    assert!(parse_targets_json(dup_wire_json.to_string().as_bytes()).is_err());
}

#[test]
fn missing_toolchain_fails_with_actionable_message_and_cli_smoke() {
    let fx = build_test_exe();
    let tmp = tempfile::tempdir().unwrap();
    let empty_tools = tmp.path().join("empty-tools");
    fs::create_dir_all(&empty_tools).unwrap();
    let exe_path = tmp.path().join("game.exe");
    fs::write(&exe_path, &fx.bytes).unwrap();

    let empty_env = BTreeMap::new();
    let err = resolve_ready_toolchain_with_env(Some(&empty_tools), &empty_env).unwrap_err();
    assert!(
        err.contains("toolchain install ghidra"),
        "expected actionable install hint, got: {err}"
    );
    assert!(
        err.contains("SLEDGEHAMMER_GHIDRA_HOME") && err.contains("SLEDGEHAMMER_JAVA_HOME"),
        "expected env var hints, got: {err}"
    );

    let opts = DecompileOptions {
        tools_dir: Some(empty_tools.clone()),
        ..Default::default()
    };
    let batch_err =
        run_ghidra_batch_with_env(&exe_path, &[TargetRequest::new(fx.f0)], &opts, &empty_env)
            .unwrap_err();
    assert!(
        batch_err.contains("toolchain install ghidra"),
        "expected actionable batch error, got: {batch_err}"
    );

    // CLI decompile --help succeeds and lists decompile.
    let help = Command::new(env!("CARGO_BIN_EXE_sledgehammer-discover"))
        .args(["decompile", "--help"])
        .output()
        .unwrap();
    assert!(help.status.success());
    let help_out = String::from_utf8_lossy(&help.stdout);
    assert!(help_out.contains("decompile --exe"));

    // CLI decompile with missing toolchain reports actionable error cleanly.
    let missing_cli = Command::new(env!("CARGO_BIN_EXE_sledgehammer-discover"))
        .env_remove("SLEDGEHAMMER_GHIDRA_HOME")
        .env_remove("SLEDGEHAMMER_JAVA_HOME")
        .env("SLEDGEHAMMER_TOOLS_DIR", &empty_tools)
        .args([
            "decompile",
            "--exe",
            exe_path.to_str().unwrap(),
            "--rvas",
            "0x1000",
        ])
        .output()
        .unwrap();
    assert_eq!(missing_cli.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&missing_cli.stderr);
    assert!(
        stderr.contains("toolchain install ghidra"),
        "unexpected stderr: {stderr}"
    );
}

fn find_python() -> (&'static str, &'static [&'static str]) {
    let candidates: &[(&str, &[&str])] = if cfg!(windows) {
        &[("python", &[]), ("py", &["-3"]), ("python3", &[])]
    } else {
        &[("python3", &[]), ("python", &[])]
    };
    for &(prog, prefix) in candidates {
        let ok = Command::new(prog)
            .args(prefix)
            .args([
                "-c",
                "import sys; raise SystemExit(0 if sys.version_info >= (3, 7) else 1)",
            ])
            .output()
            .is_ok_and(|o| o.status.success());
        if ok {
            return (prog, prefix);
        }
    }
    panic!("Python 3 is required for stub Ghidra headless test");
}

#[test]
fn ghidra_runner_and_cli_decompile_end_to_end_with_stub_toolchain() {
    let fx = build_test_exe();
    let tmp = tempfile::tempdir().unwrap();
    let install_dir = tmp.path().join("install");
    let proj_dir = tmp.path().join("project");
    let exe_path = install_dir.join("game.exe");
    fs::create_dir_all(&install_dir).unwrap();
    fs::write(&exe_path, &fx.bytes).unwrap();
    project::run(
        &install_dir,
        &proj_dir,
        &project::IndexOptions::default(),
        false,
        false,
        false,
    )
    .unwrap();

    // Create stub Ghidra + JDK directories honoring SLEDGEHAMMER_GHIDRA_HOME / SLEDGEHAMMER_JAVA_HOME.
    let ghidra_home = tmp.path().join("ghidra_home");
    let java_home = tmp.path().join("java_home");
    fs::create_dir_all(ghidra_home.join("support")).unwrap();
    fs::create_dir_all(ghidra_home.join("Ghidra")).unwrap();
    fs::create_dir_all(java_home.join("bin")).unwrap();
    fs::write(
        ghidra_home.join("Ghidra").join("application.properties"),
        "application.version=12.2\n",
    )
    .unwrap();
    fs::write(java_home.join("release"), "JAVA_VERSION=\"25.0.5.1\"\n").unwrap();

    let java_ep = if cfg!(windows) {
        java_home.join("bin").join("java.exe")
    } else {
        java_home.join("bin").join("java")
    };
    fs::write(&java_ep, b"stub").unwrap();

    let args_log = tmp.path().join("stub_invocations.jsonl");
    let args_log_json = serde_json::to_string(&args_log.display().to_string()).unwrap();
    let stub_py = tmp.path().join("stub_headless.py");
    let stub_script = format!(
        r#"import json, os, sys
from pathlib import Path

args = sys.argv[1:]
log_path = Path({args_log_json})
record = {{
    "args": args,
    "java_home": os.environ.get("JAVA_HOME", ""),
    "path_head": os.environ.get("PATH", "").split(os.pathsep)[0],
}}
with open(log_path, "a", encoding="utf-8") as f:
    f.write(json.dumps(record) + "\n")

ps_idx = args.index("-postScript")
script_name = args[ps_idx + 1]
req_path = Path(args[ps_idx + 2])
out_path = Path(args[ps_idx + 3])
sp_idx = args.index("-scriptPath")
script_dir = Path(args[sp_idx + 1])
assert (script_dir / script_name).is_file(), "exporter script missing in -scriptPath"

req = json.loads(req_path.read_text(encoding="utf-8"))
funcs = []
for t in req["targets"]:
    funcs.append({{
        "entry_rva": t["rva"],
        "status": "ok",
        "reason": None,
        "sites": [
            {{
                "site_rva": t["rva"],
                "access": "read",
                "width": 4,
                "value_kind": "int",
                "owner": {{
                    "kind": "param",
                    "index": 0,
                    "evidence": "decompiler_param"
                }},
                "deref_path": [],
                "offset": 16,
                "indexed": False,
                "alternatives": [],
                "limitations": []
            }}
        ],
        "calls": [],
        "signature": None
    }})

out = {{
    "schema": "sledgehammer.structure/2",
    "build": req["build"],
    "image_base": req["expected_image_base"],
    "provider": "ghidra.pcode",
    "tool_version": "12.2",
    "jdk_version": "25.0.5.1",
    "exporter_sha256": req["exporter_sha256"],
    "settings": {{
        "decompile_timeout_secs": req["decompile_timeout_secs"],
        "max_functions": req["max_functions"],
        "analysis_mode": req["analysis_mode"],
        "simplify_style": "decompile",
        "c_output": False
    }},
    "functions": funcs
}}
out_path.write_text(json.dumps(out), encoding="utf-8")
"#
    );
    fs::write(&stub_py, stub_script).unwrap();

    let (py_prog, py_prefix) = find_python();
    let py_cmd = if py_prefix.is_empty() {
        py_prog.to_owned()
    } else {
        format!("{py_prog} {}", py_prefix.join(" "))
    };

    let headless_ep = if cfg!(windows) {
        let ep = ghidra_home.join("support").join("analyzeHeadless.bat");
        let bat = format!("@echo off\r\n{py_cmd} \"{}\" %*\r\n", stub_py.display());
        fs::write(&ep, bat).unwrap();
        ep
    } else {
        let ep = ghidra_home.join("support").join("analyzeHeadless");
        let sh = format!(
            "#!/bin/sh\nexec {py_cmd} \"{}\" \"$@\"\n",
            stub_py.display()
        );
        fs::write(&ep, sh).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(&ep).unwrap().permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&ep, perms).unwrap();
        }
        ep
    };
    assert!(headless_ep.is_file());

    let mut env_map = BTreeMap::new();
    env_map.insert(
        "SLEDGEHAMMER_GHIDRA_HOME".to_owned(),
        ghidra_home.display().to_string(),
    );
    env_map.insert(
        "SLEDGEHAMMER_JAVA_HOME".to_owned(),
        java_home.display().to_string(),
    );

    let mut hints = BTreeMap::new();
    hints.insert(0, "game::Player".to_owned());
    let targeted_opts = DecompileOptions::default();
    let batch_targeted = run_ghidra_batch_with_env(
        &exe_path,
        &[TargetRequest::with_hints(fx.f0, hints)],
        &targeted_opts,
        &env_map,
    )
    .unwrap();
    assert_eq!(batch_targeted.functions.len(), 1);
    assert_eq!(batch_targeted.functions[0].entry_rva, fx.f0);

    let auto_opts = DecompileOptions {
        analysis_mode: "auto".to_owned(),
        ..Default::default()
    };
    let batch_auto = run_ghidra_batch_with_env(
        &exe_path,
        &[TargetRequest::new(fx.f1)],
        &auto_opts,
        &env_map,
    )
    .unwrap();
    assert_eq!(batch_auto.functions[0].entry_rva, fx.f1);

    let log_lines: Vec<serde_json::Value> = fs::read_to_string(&args_log)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(log_lines.len(), 2);
    let expected_java_bin = java_home.join("bin");
    assert_eq!(log_lines[0]["java_home"], java_home.display().to_string());
    assert_eq!(
        log_lines[0]["path_head"],
        expected_java_bin.display().to_string()
    );
    let args0: Vec<&str> = log_lines[0]["args"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(
        args0.contains(&"-noanalysis"),
        "targeted must pass -noanalysis"
    );
    assert!(args0.contains(&"-deleteProject"));

    let args1: Vec<&str> = log_lines[1]["args"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(
        !args1.contains(&"-noanalysis"),
        "auto must omit -noanalysis"
    );

    // CLI decompile with --project (omitting --rvas/--targets) selects sorted index functions up to --max-functions,
    // writes validated StructureBatch JSON to --out, caches under <project>/structure/v2/, and hits cache on rerun.
    let out_file = tmp.path().join("decompile_out.json");
    let cli_1 = Command::new(env!("CARGO_BIN_EXE_sledgehammer-discover"))
        .env("SLEDGEHAMMER_GHIDRA_HOME", &ghidra_home)
        .env("SLEDGEHAMMER_JAVA_HOME", &java_home)
        .args([
            "decompile",
            "--exe",
            exe_path.to_str().unwrap(),
            "--project",
            proj_dir.to_str().unwrap(),
            "--max-functions",
            "2",
            "--out",
            out_file.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        cli_1.status.success(),
        "cli_1 failed: {}",
        String::from_utf8_lossy(&cli_1.stderr)
    );
    let rep_1: serde_json::Value = serde_json::from_slice(&cli_1.stdout).unwrap();
    assert_eq!(rep_1["cache_hits"], 0);
    assert_eq!(rep_1["executed"], 2);
    assert_eq!(rep_1["batch"]["functions"].as_array().unwrap().len(), 2);
    assert_eq!(rep_1["batch"]["functions"][0]["entry_rva"], fx.f0);
    assert_eq!(rep_1["batch"]["functions"][1]["entry_rva"], fx.f1);

    let out_parsed = StructureBatch::parse(&fs::read(&out_file).unwrap()).unwrap();
    assert_eq!(out_parsed.functions.len(), 2);

    // Second run with same flags hits cache cleanly (executed == 0, cache_hits == 2).
    let cli_2 = Command::new(env!("CARGO_BIN_EXE_sledgehammer-discover"))
        .env("SLEDGEHAMMER_GHIDRA_HOME", &ghidra_home)
        .env("SLEDGEHAMMER_JAVA_HOME", &java_home)
        .args([
            "decompile",
            "--exe",
            exe_path.to_str().unwrap(),
            "--project",
            proj_dir.to_str().unwrap(),
            "--max-functions",
            "2",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(cli_2.status.success());
    let rep_2: serde_json::Value = serde_json::from_slice(&cli_2.stdout).unwrap();
    assert_eq!(rep_2["cache_hits"], 2);
    assert_eq!(rep_2["executed"], 0);
    // Stub log line count remains 3 (two earlier + cli_1, none for cli_2).
    let final_lines = fs::read_to_string(&args_log).unwrap().lines().count();
    assert_eq!(final_lines, 3);
}

#[test]
fn ghidra_direct_java_launch_handles_parentheses_paths_and_bypasses_bat() {
    let fx = build_test_exe();
    let tmp = tempfile::tempdir().unwrap();

    // Place both the target EXE and Ghidra home under paths containing spaces and parentheses
    // like `Program Files (x86)\Steam\steamapps\common\Sample Game`.
    let steam_game_dir = tmp
        .path()
        .join("Program Files (x86)")
        .join("Steam")
        .join("steamapps")
        .join("common")
        .join("Sample Game");
    fs::create_dir_all(&steam_game_dir).unwrap();
    let exe_path = steam_game_dir.join("game (x64).exe");
    fs::write(&exe_path, &fx.bytes).unwrap();

    let ghidra_home = tmp.path().join("Program Files (x86)").join("Ghidra (12.2)");
    let utility_jar = ghidra_home
        .join("Ghidra")
        .join("Framework")
        .join("Utility")
        .join("lib")
        .join("Utility.jar");
    let launch_support_jar = ghidra_home.join("support").join("LaunchSupport.jar");
    fs::create_dir_all(utility_jar.parent().unwrap()).unwrap();
    fs::create_dir_all(launch_support_jar.parent().unwrap()).unwrap();
    fs::write(&utility_jar, b"stub-utility-jar").unwrap();
    fs::write(&launch_support_jar, b"stub-launchsupport-jar").unwrap();
    fs::write(
        ghidra_home.join("Ghidra").join("application.properties"),
        "application.version=12.2\n",
    )
    .unwrap();

    // Put a poison analyzeHeadless script that always exits 255 if ever invoked.
    let headless_ep = if cfg!(windows) {
        let ep = ghidra_home.join("support").join("analyzeHeadless.bat");
        fs::write(&ep, "@echo off\r\nexit /b 255\r\n").unwrap();
        ep
    } else {
        let ep = ghidra_home.join("support").join("analyzeHeadless");
        fs::write(&ep, "#!/bin/sh\nexit 255\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(&ep).unwrap().permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&ep, perms).unwrap();
        }
        ep
    };
    assert!(headless_ep.is_file());

    let java_home = tmp.path().join("Java (25)");
    fs::create_dir_all(java_home.join("bin")).unwrap();
    fs::write(java_home.join("release"), "JAVA_VERSION=\"25.0.5.1\"\n").unwrap();
    let java_ep = if cfg!(windows) {
        java_home.join("bin").join("java.exe")
    } else {
        java_home.join("bin").join("java")
    };

    let stub_rs = tmp.path().join("stub_java.rs");
    let stub_src = r#"use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;

fn extract_str(json: &str, key: &str) -> String {
    let needle = format!("\"{key}\": \"");
    let start = json.find(&needle).expect("missing string key") + needle.len();
    let end = start + json[start..].find('"').expect("unterminated string");
    json[start..end].to_owned()
}

fn extract_u64(json: &str, key: &str) -> u64 {
    let needle = format!("\"{key}\": ");
    let start = json.find(&needle).expect("missing u64 key") + needle.len();
    let end = start
        + json[start..]
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(json.len() - start);
    json[start..end].parse().expect("invalid u64")
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let exe_dir = std::env::current_exe()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let log_path = exe_dir.join("java_invocations.log");
    let mut log = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
        .unwrap();
    writeln!(log, "{}", args.join("\t")).unwrap();

    if args.iter().any(|a| a == "LaunchSupport") {
        println!("-Djava.awt.headless=true");
        println!("--add-exports=java.base/sun.nio.ch=ALL-UNNAMED");
        return;
    }

    let ps_idx = args
        .iter()
        .position(|a| a == "-postScript")
        .expect("-postScript missing");
    let script_name = &args[ps_idx + 1];
    let req_path = PathBuf::from(&args[ps_idx + 2]);
    let out_path = PathBuf::from(&args[ps_idx + 3]);
    let sp_idx = args
        .iter()
        .position(|a| a == "-scriptPath")
        .expect("-scriptPath missing");
    assert!(PathBuf::from(&args[sp_idx + 1]).join(script_name).is_file());

    let req_text = fs::read_to_string(&req_path).unwrap();
    let build = extract_str(&req_text, "build");
    let image_base = extract_u64(&req_text, "expected_image_base");
    let timeout = extract_u64(&req_text, "decompile_timeout_secs");
    let max_fns = extract_u64(&req_text, "max_functions");
    let mode = extract_str(&req_text, "analysis_mode");
    let exp_sha = extract_str(&req_text, "exporter_sha256");
    let rva = extract_u64(&req_text, "rva");

    let out_json = format!(
        "{{\"schema\":\"sledgehammer.structure/2\",\"build\":\"{build}\",\"image_base\":{image_base},\"provider\":\"ghidra.pcode\",\"tool_version\":\"12.2\",\"jdk_version\":\"25.0.5.1\",\"exporter_sha256\":\"{exp_sha}\",\"settings\":{{\"decompile_timeout_secs\":{timeout},\"max_functions\":{max_fns},\"analysis_mode\":\"{mode}\",\"simplify_style\":\"decompile\",\"c_output\":false}},\"functions\":[{{\"entry_rva\":{rva},\"status\":\"ok\",\"reason\":null,\"sites\":[],\"calls\":[],\"signature\":null}}]}}"
    );
    fs::write(&out_path, out_json).unwrap();
}
"#;
    fs::write(&stub_rs, stub_src).unwrap();
    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let compile = Command::new(&rustc)
        .args(["--edition", "2021", "-o"])
        .arg(&java_ep)
        .arg(&stub_rs)
        .output()
        .expect("rustc runs");
    assert!(
        compile.status.success(),
        "stub java compile failed: {}",
        String::from_utf8_lossy(&compile.stderr)
    );

    let mut env_map = BTreeMap::new();
    env_map.insert(
        "SLEDGEHAMMER_GHIDRA_HOME".to_owned(),
        ghidra_home.display().to_string(),
    );
    env_map.insert(
        "SLEDGEHAMMER_JAVA_HOME".to_owned(),
        java_home.display().to_string(),
    );

    let batch = run_ghidra_batch_with_env(
        &exe_path,
        &[TargetRequest::new(fx.f0)],
        &DecompileOptions::default(),
        &env_map,
    )
    .unwrap();
    assert_eq!(batch.functions.len(), 1);
    assert_eq!(batch.functions[0].entry_rva, fx.f0);

    let log_text = fs::read_to_string(java_home.join("bin").join("java_invocations.log")).unwrap();
    let lines: Vec<&str> = log_text.lines().collect();
    assert_eq!(
        lines.len(),
        2,
        "expected LaunchSupport + direct java invocations: {log_text}"
    );
    let ls_args: Vec<&str> = lines[0].split('\t').collect();
    assert_eq!(ls_args[0], "-cp");
    assert_eq!(ls_args[1], launch_support_jar.to_string_lossy());
    assert_eq!(ls_args[2], "LaunchSupport");
    assert_eq!(ls_args[3], ghidra_home.to_string_lossy());
    assert_eq!(ls_args[4], "-vmargs");

    let run_args: Vec<&str> = lines[1].split('\t').collect();
    assert!(run_args.contains(&"-Djava.awt.headless=true"));
    assert!(run_args.contains(&"--add-exports=java.base/sun.nio.ch=ALL-UNNAMED"));
    if cfg!(windows) && std::env::var_os("USERPROFILE").is_some_and(|v| !v.is_empty()) {
        assert!(run_args.iter().any(|a| a.starts_with("-Duser.home=")));
    }
    assert!(run_args.contains(&"-Xmx2G"));
    assert!(run_args.contains(&"-XX:ParallelGCThreads=2"));
    assert!(run_args.contains(&"-XX:CICompilerCount=2"));
    assert!(run_args.contains(&"ghidra.Ghidra"));
    assert!(run_args.contains(&"ghidra.app.util.headless.AnalyzeHeadless"));
    assert!(run_args.contains(&"-noanalysis"));
    let exe_str = exe_path.to_string_lossy();
    assert!(
        run_args.iter().any(|a| *a == exe_str),
        "parentheses path must reach AnalyzeHeadless intact: {run_args:?}"
    );
}
