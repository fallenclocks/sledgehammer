//! Phase P4 exit-gate test suite: orthogonal multi-locator synthesis (P4.2),
//! decompiler-backed patch repair for Function & FieldOffset IDs (P4.3),
//! three-build synthetic PE patch drill (disp8 -> disp32 survival, body rewrites,
//! address reuse & conflict blocking), clean-room triage packets, and CLI coverage.

use std::process::Command;

use sledgehammer_discover::catalog;
use sledgehammer_discover::ghidra::embedded_exporter_sha256;
use sledgehammer_discover::locator_synth::{
    synthesize_field_locators, synthesize_function_locators, synthesize_table_draft,
    AnchorSynthesisRequest, FieldAccessSite,
};
use sledgehammer_discover::naming::file_sha256;
use sledgehammer_discover::struct_diff::{
    diff_builds, BuildInputs, CorrespondenceMethod, DiffBucket, DiffOptions, FieldDiff,
    FunctionDiff, StructDiffReport,
};
use sledgehammer_discover::structure_v2::{
    AccessKind, AlternativeHypothesis, BatchSettings, FunctionHypothesis,
    FunctionSignatureHypothesis, FunctionStatus, OwnerHypothesis, OwnerKind, ParamSignature,
    SiteHypothesis, StructureBatch, ValueKind, STRUCTURE_V2_SCHEMA,
};
use sledgehammer_discover::{
    patch, patch_with_structure_diff, regenerate, triage_packets, ApplyPolicy, Confidence,
    NewBuild, PatchEntry, PatchOptions, PatchReport, PatchStatus, Repair, Source,
    MAX_TRIAGE_PACKETS, PATCH_REPORT_SCHEMA,
};
use sledgehammer_scan::resolver::scan_id;
use sledgehammer_scan::testing::{
    section_rva, Blob, PeBuilder, DEFAULT_IMAGE_BASE, SCN_CODE, SCN_DATA, SCN_RDATA,
};
use sledgehammer_scan::{Anchor, AnchorTable, BytePattern, PeImage, Rva, Signature, TargetKind};

fn encode_mov_rbx_rcx(disp: u32) -> Vec<u8> {
    match disp {
        0 => vec![0x48, 0x8B, 0x19],
        1..=0x7F => vec![0x48, 0x8B, 0x59, disp as u8],
        _ => {
            let mut v = vec![0x48, 0x8B, 0x99];
            v.extend_from_slice(&disp.to_le_bytes());
            v
        }
    }
}

fn encode_mov_eax_rcx(disp: u32) -> Vec<u8> {
    match disp {
        0 => vec![0x8B, 0x01],
        1..=0x7F => vec![0x8B, 0x41, disp as u8],
        _ => {
            let mut v = vec![0x8B, 0x81];
            v.extend_from_slice(&disp.to_le_bytes());
            v
        }
    }
}

fn encode_mov_rcx_edx(disp: u32) -> Vec<u8> {
    match disp {
        0 => vec![0x89, 0x11],
        1..=0x7F => vec![0x89, 0x51, disp as u8],
        _ => {
            let mut v = vec![0x89, 0x91];
            v.extend_from_slice(&disp.to_le_bytes());
            v
        }
    }
}

/// Encodes `lea rdx, [rip+disp32]` (REX.W `8D /r`, mod=00 reg=RDX rm=101 -> ModRM 0x15).
fn put_lea_rdx(text: &mut Blob, at: usize, target_rva: u32) -> u32 {
    let insn = text.rva + at as u32;
    let disp = i64::from(target_rva) - (i64::from(insn) + 7);
    let mut b = vec![0x48, 0x8D, 0x15];
    b.extend_from_slice(&(disp as i32).to_le_bytes());
    text.put(at, &b)
}

#[derive(Clone)]
struct DrillBuild {
    bytes: Vec<u8>,
    sha: String,
    player_tick: u32,
    player_tick_mana_site: u32,
    player_set_mana: u32,
    player_set_mana_site: u32,
    world_update: u32,
    combat_reused: u32,
    combat_ambig_fn: u32,
    combat_ambig_field_fn: u32,
    batch: StructureBatch,
}

#[derive(Clone, Copy)]
enum BuildStage {
    Build1,
    Build2,
    Build3,
}

fn make_fn_hyp(
    entry_rva: u32,
    sites: Vec<SiteHypothesis>,
    param_count: u32,
    ret_kind: &str,
) -> FunctionHypothesis {
    let mutates = sites
        .iter()
        .any(|s| matches!(s.access, AccessKind::Write | AccessKind::ReadWrite));
    FunctionHypothesis {
        entry_rva,
        status: FunctionStatus::Ok,
        reason: None,
        decompile_ms: Some(12),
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
            return_storage: if ret_kind == "void" { "void" } else { "RAX" }.to_owned(),
            return_size: if ret_kind == "void" { 0 } else { 4 },
            return_kind: ret_kind.to_owned(),
            mutates_memory: mutates,
        }),
        limitations: Vec::new(),
    }
}

fn param_site(
    site_rva: u32,
    access: AccessKind,
    width: u32,
    value_kind: ValueKind,
    owner_type: Option<&str>,
    offset: i64,
) -> SiteHypothesis {
    SiteHypothesis {
        site_rva,
        access,
        width,
        value_kind,
        owner: OwnerHypothesis {
            kind: OwnerKind::Param,
            index: Some(0),
            global_rva: None,
            type_name: owner_type.map(str::to_owned),
            evidence: "decompiler_param".to_owned(),
        },
        deref_path: Vec::new(),
        offset,
        indexed: false,
        alternatives: Vec::new(),
        limitations: Vec::new(),
    }
}

fn build_drill_image(stage: BuildStage) -> DrillBuild {
    let text_rva = section_rva(0);
    let rdata_rva = section_rva(1);
    let data_rva = section_rva(2);
    let pdata_rva = section_rva(3);

    let mut text = Blob::code(text_rva, 0x4000);
    let mut rdata = Blob::data(rdata_rva, 0x2000);
    let data = Blob::data(data_rva, 0x200);

    let (earlier_disp, mana_disp): (u32, u32) = match stage {
        BuildStage::Build1 => (0x10, 0x74),
        BuildStage::Build2 => (0x120, 0x90),
        BuildStage::Build3 => (0x120, 0xA8),
    };

    let s_player_tick = rdata.put_cstr(0x20, "PlayerTick: step");
    let s_disagree = rdata.put_cstr(0x50, "DisagreeDiagMarker");
    let unwind_rva = rdata.put(0x1F00, &[0x01, 0x00, 0x00, 0x00]);

    // Fixed offsets in .text that reorder/shift across Build 1 -> Build 2 -> Build 3.
    let (
        off_tick,
        off_set_mana,
        off_world,
        off_reused_slot,
        off_helper_or_reused_new,
        off_ambig_1,
        off_ambig_2,
        off_ambig_field,
        off_disagree,
        off_disagree_other,
    ) = match stage {
        BuildStage::Build1 => (
            0x100, 0x200, 0x300, 0x500, 0x600, 0x800, 0x900, 0xA00, 0xB00, 0xC00,
        ),
        BuildStage::Build2 => (
            0x180, 0x280, 0x3A0, 0x500, 0x700, 0x840, 0x940, 0xA40, 0xB40, 0xC40,
        ),
        BuildStage::Build3 => (
            0x220, 0x320, 0x440, 0x580, 0x780, 0x880, 0x980, 0xA80, 0xB80, 0xC80,
        ),
    };

    let mut pdata_entries: Vec<(u32, u32)> = Vec::new();
    let mut add_fn = |text: &mut Blob, at: usize, code: &[u8]| -> u32 {
        let rva = text.put(at, code);
        pdata_entries.push((rva, rva + code.len() as u32));
        rva
    };

    // 1. player.tick (RTTI .?AVPlayerCharacter@@ slot 0 + StringRef + Pattern):
    //    mov [rsp+8], rbx; push rdi; sub rsp, 0x20;
    //    lea rdx, [rip+"PlayerTick: step"];
    //    mov rbx, [rcx+earlier_disp];   (8-byte Pointer, grows 4B -> 7B on disp8->disp32)
    //    mov eax, [rcx+mana_disp];      (4-byte Int, grows 3B -> 6B on disp8->disp32)
    //    add rsp, 0x20; pop rdi; ret
    let mut tick_bytes = vec![0x48, 0x89, 0x5C, 0x24, 0x08, 0x57, 0x48, 0x83, 0xEC, 0x20];
    let lea_off = tick_bytes.len();
    tick_bytes.extend_from_slice(&[0u8; 7]);
    tick_bytes.extend_from_slice(&encode_mov_rbx_rcx(earlier_disp));
    let tick_mana_rel = tick_bytes.len();
    tick_bytes.extend_from_slice(&encode_mov_eax_rcx(mana_disp));
    tick_bytes.extend_from_slice(&[0x48, 0x83, 0xC4, 0x20, 0x5F, 0xC3]);
    let player_tick = add_fn(&mut text, off_tick, &tick_bytes);
    put_lea_rdx(&mut text, off_tick + lea_off, s_player_tick);
    let player_tick_mana_site = player_tick + tick_mana_rel as u32;

    // 2. player.set_mana (non-RTTI, no string, unique 6-byte prologue before write):
    //    push rbp; sub rsp, 0x30; mov [rcx+mana_disp], edx; add rsp, 0x30; pop rbp; ret
    let mut set_bytes = vec![0x40, 0x55, 0x48, 0x83, 0xEC, 0x30];
    let set_mana_rel = set_bytes.len();
    set_bytes.extend_from_slice(&encode_mov_rcx_edx(mana_disp));
    set_bytes.extend_from_slice(&[0x48, 0x83, 0xC4, 0x30, 0x5D, 0xC3]);
    let player_set_mana = add_fn(&mut text, off_set_mana, &set_bytes);
    let player_set_mana_site = player_set_mana + set_mana_rel as u32;

    // 3. world.update (RTTI .?AVWorldSystem@@ slot 0):
    //    Build 1 has original code bytes; Build 2 & 3 rewrite the entire body cleanly.
    let world_body: Vec<u8> = match stage {
        BuildStage::Build1 => vec![
            0x48, 0x83, 0xEC, 0x38, 0x48, 0x8B, 0xC1, 0xB8, 0x11, 0x22, 0x33, 0x44, 0x48, 0x83,
            0xC4, 0x38, 0xC3,
        ],
        BuildStage::Build2 | BuildStage::Build3 => vec![
            0x53, 0x56, 0x57, 0x48, 0x83, 0xEC, 0x40, 0x48, 0x89, 0xCE, 0x31, 0xFF, 0xFF, 0xC7,
            0x89, 0xF8, 0x48, 0x83, 0xC4, 0x40, 0x5F, 0x5E, 0x5B, 0xC3,
        ],
    };
    let world_update = add_fn(&mut text, off_world, &world_body);

    // 4. Address reuse pair:
    //    Build 1: combat.reused at off_reused_slot (`48 83 EC 28 33 C0 83 C0 01 ...`, unique!)
    //             combat.helper at off_helper_or_reused_new (`48 83 EC 28 33 C0 83 C0 09 ...`)
    //    Build 2/3: combat.helper moves INTO off_reused_slot (now carrying prefix `48 83 EC 28 33 C0 83 C0 01`!),
    //               while combat.reused moves to off_helper_or_reused_new (`48 83 EC 28 BA 2A 00 ...`)!
    let reused_orig = [
        0x48, 0x83, 0xEC, 0x28, 0x33, 0xC0, 0x83, 0xC0, 0x01, 0x8B, 0x41, 0x24, 0x48, 0x83, 0xC4,
        0x28, 0xC3,
    ];
    let helper_b1 = [
        0x48, 0x83, 0xEC, 0x28, 0x33, 0xC0, 0x83, 0xC0, 0x09, 0x48, 0x89, 0xD1, 0x8B, 0x41, 0x40,
        0x48, 0x83, 0xC4, 0x28, 0xC3,
    ];
    let helper_b2 = [
        0x48, 0x83, 0xEC, 0x28, 0x33, 0xC0, 0x83, 0xC0, 0x01, 0x48, 0x89, 0xD1, 0x8B, 0x41, 0x40,
        0x48, 0x83, 0xC4, 0x28, 0xC3,
    ];
    let reused_moved = [
        0x48, 0x83, 0xEC, 0x28, 0xBA, 0x2A, 0x00, 0x00, 0x00, 0x8B, 0x41, 0x24, 0x48, 0x83, 0xC4,
        0x28, 0xC3,
    ];
    let (combat_reused, combat_helper) = match stage {
        BuildStage::Build1 => (
            add_fn(&mut text, off_reused_slot, &reused_orig),
            add_fn(&mut text, off_helper_or_reused_new, &helper_b1),
        ),
        BuildStage::Build2 | BuildStage::Build3 => {
            let helper = add_fn(&mut text, off_reused_slot, &helper_b2);
            let reused = add_fn(&mut text, off_helper_or_reused_new, &reused_moved);
            (reused, helper)
        }
    };

    // 5. combat.ambig_fn:
    //    Build 1: unique function.
    //    Build 2/3: prologue changed (old pattern breaks) AND duplicated identically at off_ambig_2.
    let ambig_b1 = [
        0x55, 0x48, 0x89, 0xE5, 0x48, 0x83, 0xEC, 0x10, 0x8B, 0x41, 0x18, 0x48, 0x83, 0xC4, 0x10,
        0x5D, 0xC3,
    ];
    let ambig_b2 = [
        0x55, 0x48, 0x89, 0xE5, 0x48, 0x83, 0xEC, 0x20, 0x8B, 0x41, 0x18, 0x48, 0x83, 0xC4, 0x20,
        0x5D, 0xC3,
    ];
    let combat_ambig_fn = match stage {
        BuildStage::Build1 => {
            let fn1 = add_fn(&mut text, off_ambig_1, &ambig_b1);
            // Distinct filler at off_ambig_2 in Build 1.
            add_fn(
                &mut text,
                off_ambig_2,
                &[
                    0x48, 0x83, 0xEC, 0x50, 0xB8, 0x7E, 0x00, 0x00, 0x00, 0x48, 0x83, 0xC4, 0x50,
                    0xC3,
                ],
            );
            fn1
        }
        BuildStage::Build2 | BuildStage::Build3 => {
            let fn1 = add_fn(&mut text, off_ambig_1, &ambig_b2);
            add_fn(&mut text, off_ambig_2, &ambig_b2);
            fn1
        }
    };

    // 6. combat.ambig_field_fn:
    //    Build 1: 34-byte body reading [rcx+0x30] at +15
    //    Build 2/3: same prologue/epilogue (>75% 4-gram match) but offset shifts 0x30->0x88 (disp32, breaking FieldDisp!)
    //               and StructureBatch carries phi_alternatives -> AmbiguousConflicting.
    let mut ambig_field_body = vec![
        0x48, 0x89, 0x5C, 0x24, 0x10, 0x48, 0x89, 0x74, 0x24, 0x18, 0x57, 0x48, 0x83, 0xEC, 0x20,
    ];
    let ambig_field_rel = ambig_field_body.len();
    match stage {
        BuildStage::Build1 => ambig_field_body.extend_from_slice(&encode_mov_eax_rcx(0x30)),
        BuildStage::Build2 | BuildStage::Build3 => {
            ambig_field_body.extend_from_slice(&encode_mov_eax_rcx(0x88))
        }
    }
    ambig_field_body.extend_from_slice(&[
        0x48, 0x8B, 0x5C, 0x24, 0x30, 0x48, 0x8B, 0x74, 0x24, 0x38, 0x48, 0x83, 0xC4, 0x20, 0x5F,
        0xC3,
    ]);
    let combat_ambig_field_fn = add_fn(&mut text, off_ambig_field, &ambig_field_body);
    let combat_ambig_field_site = combat_ambig_field_fn + ambig_field_rel as u32;

    // 7. combat.disagree:
    //    Build 1: prologue + `lea rdx, [rip+"DisagreeDiagMarker"]` inside the same function.
    //    Build 2/3: prologue stays at off_disagree, while `lea rdx, [rip+"DisagreeDiagMarker"]` moves to off_disagree_other!
    let (_combat_disagree, _) = match stage {
        BuildStage::Build1 => {
            let mut body = vec![0x48, 0x83, 0xEC, 0x18, 0x31, 0xC0, 0x83, 0xC0, 0x42];
            let lea_at = body.len();
            body.extend_from_slice(&[0u8; 7]);
            body.extend_from_slice(&[0x48, 0x83, 0xC4, 0x18, 0xC3]);
            let f1 = add_fn(&mut text, off_disagree, &body);
            put_lea_rdx(&mut text, off_disagree + lea_at, s_disagree);
            let f2 = add_fn(
                &mut text,
                off_disagree_other,
                &[
                    0x48, 0x83, 0xEC, 0x48, 0x33, 0xC0, 0x48, 0x83, 0xC4, 0x48, 0xC3,
                ],
            );
            (f1, f2)
        }
        BuildStage::Build2 | BuildStage::Build3 => {
            let f1 = add_fn(
                &mut text,
                off_disagree,
                &[
                    0x48, 0x83, 0xEC, 0x18, 0x31, 0xC0, 0x83, 0xC0, 0x42, 0x48, 0x83, 0xC4, 0x18,
                    0xC3,
                ],
            );
            let mut body2 = vec![0x48, 0x83, 0xEC, 0x48, 0x33, 0xC0, 0x83, 0xC0, 0x05];
            let lea_at = body2.len();
            body2.extend_from_slice(&[0u8; 7]);
            body2.extend_from_slice(&[0x48, 0x83, 0xC4, 0x48, 0xC3]);
            let f2 = add_fn(&mut text, off_disagree_other, &body2);
            put_lea_rdx(&mut text, off_disagree_other + lea_at, s_disagree);
            (f1, f2)
        }
    };

    // MSVC RTTI vtables.
    rdata.put_rtti_vtable(
        0x200,
        DEFAULT_IMAGE_BASE,
        ".?AVPlayerCharacter@@",
        &[player_tick],
    );
    rdata.put_rtti_vtable(
        0x400,
        DEFAULT_IMAGE_BASE,
        ".?AVWorldSystem@@",
        &[world_update],
    );

    // Sorted .pdata exception directory entries.
    pdata_entries.sort_by_key(|&(b, _)| b);
    let mut pdata = Blob::data(pdata_rva, pdata_entries.len() * 12);
    for (i, (b, e)) in pdata_entries.iter().enumerate() {
        pdata.put_u32(i * 12, *b);
        pdata.put_u32(i * 12 + 4, *e);
        pdata.put_u32(i * 12 + 8, unwind_rva);
    }

    let bytes = PeBuilder::new()
        .section(".text", SCN_CODE, text.bytes)
        .section(".rdata", SCN_RDATA, rdata.bytes)
        .section(".data", SCN_DATA, data.bytes)
        .section(".pdata", SCN_RDATA, pdata.bytes)
        .data_directory(3, pdata_rva, (pdata_entries.len() * 12) as u32)
        .build_file();
    let sha = file_sha256(&bytes);

    // Build matching StructureBatch for `diff_builds`.
    let mut ambig_field_site = param_site(
        combat_ambig_field_site,
        AccessKind::Read,
        4,
        ValueKind::Int,
        Some("CombatActor"),
        if matches!(stage, BuildStage::Build1) {
            0x30
        } else {
            0x88
        },
    );
    if !matches!(stage, BuildStage::Build1) {
        ambig_field_site.alternatives.push(AlternativeHypothesis {
            owner: OwnerHypothesis {
                kind: OwnerKind::Param,
                index: Some(0),
                global_rva: None,
                type_name: Some("CombatActor".to_owned()),
                evidence: "decompiler_param".to_owned(),
            },
            deref_path: Vec::new(),
            offset: 0x44,
            indexed: false,
        });
        ambig_field_site
            .limitations
            .push("phi_alternatives".to_owned());
    }

    let mut functions = vec![
        make_fn_hyp(
            player_tick,
            vec![
                param_site(
                    player_tick + 17,
                    AccessKind::Read,
                    8,
                    ValueKind::Pointer,
                    Some("PlayerCharacter"),
                    i64::from(earlier_disp),
                ),
                param_site(
                    player_tick_mana_site,
                    AccessKind::Read,
                    4,
                    ValueKind::Int,
                    Some("PlayerCharacter"),
                    i64::from(mana_disp),
                ),
            ],
            1,
            "int",
        ),
        make_fn_hyp(
            player_set_mana,
            vec![param_site(
                player_set_mana_site,
                AccessKind::Write,
                4,
                ValueKind::Int,
                Some("PlayerCharacter"),
                i64::from(mana_disp),
            )],
            2,
            "void",
        ),
        make_fn_hyp(
            world_update,
            vec![param_site(
                world_update + 4,
                AccessKind::Read,
                8,
                ValueKind::Pointer,
                Some("WorldSystem"),
                0x18,
            )],
            1,
            "void",
        ),
        make_fn_hyp(
            combat_reused,
            vec![param_site(
                combat_reused + 9,
                AccessKind::Read,
                4,
                ValueKind::Int,
                Some("ReusedObj"),
                0x24,
            )],
            1,
            "int",
        ),
        make_fn_hyp(
            combat_helper,
            vec![param_site(
                combat_helper + 12,
                AccessKind::Read,
                4,
                ValueKind::Int,
                Some("HelperObj"),
                0x40,
            )],
            2,
            "int",
        ),
        make_fn_hyp(
            combat_ambig_fn,
            vec![param_site(
                combat_ambig_fn + 8,
                AccessKind::Read,
                4,
                ValueKind::Int,
                Some("AmbigActor"),
                0x18,
            )],
            1,
            "int",
        ),
        make_fn_hyp(combat_ambig_field_fn, vec![ambig_field_site], 1, "int"),
    ];
    if !matches!(stage, BuildStage::Build1) {
        // Add the identical twin at off_ambig_2 so struct_diff sees a tie -> AmbiguousConflicting.
        let twin_rva = text_rva + 0x940;
        functions.push(make_fn_hyp(
            twin_rva,
            vec![param_site(
                twin_rva + 8,
                AccessKind::Read,
                4,
                ValueKind::Int,
                Some("AmbigActor"),
                0x18,
            )],
            1,
            "int",
        ));
    }

    let batch = StructureBatch {
        schema: STRUCTURE_V2_SCHEMA.to_owned(),
        build: sha.clone(),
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
    };

    DrillBuild {
        bytes,
        sha,
        player_tick,
        player_tick_mana_site,
        player_set_mana,
        player_set_mana_site,
        world_update,
        combat_reused,
        combat_ambig_fn,
        combat_ambig_field_fn,
        batch,
    }
}

fn new_build(b: &DrillBuild, steam: u64) -> NewBuild {
    NewBuild {
        exe_sha256: b.sha.clone(),
        exe_version: format!("1.0.{steam}.0"),
        steam_build_id: Some(steam),
    }
}

#[test]
fn p4_2_synthesizes_orthogonal_function_and_field_locators_and_draft_table() {
    let b1 = build_drill_image(BuildStage::Build1);
    let img = PeImage::from_file_bytes(&b1.bytes).unwrap();
    let cat = catalog::harvest(&img);

    // 1. Function anchor with all 3 orthogonal locator kinds (VtableSlot + StringRef + Pattern).
    let fn_synth = synthesize_function_locators(&img, &cat, Rva(b1.player_tick)).unwrap();
    assert_eq!(fn_synth.kind, TargetKind::Function);
    assert_eq!(fn_synth.expected, Rva(b1.player_tick));
    assert_eq!(fn_synth.signatures.len(), 3, "{fn_synth:#?}");
    assert_eq!(fn_synth.orthogonal_kinds, 3);
    assert!(fn_synth.warnings.is_empty(), "{fn_synth:#?}");
    assert!(fn_synth
        .signatures
        .iter()
        .any(|s| matches!(s, Signature::VtableSlot { type_name, slot: 0 } if type_name == ".?AVPlayerCharacter@@")));
    assert!(fn_synth
        .signatures
        .iter()
        .any(|s| matches!(s, Signature::StringRef { string, .. } if string == "PlayerTick: step")));
    assert!(fn_synth.signatures.iter().any(|s| matches!(
        s,
        Signature::Pattern {
            offset: 0,
            rip: None,
            ..
        }
    )));
    for sig in &fn_synth.signatures {
        assert_eq!(sig.resolve(&img).unwrap(), Rva(b1.player_tick));
    }

    // 2. Field anchor with 2 independent accessing functions (VtableSlot reader + Pattern writer).
    let field_synth = synthesize_field_locators(
        &img,
        &cat,
        0x74,
        &[
            FieldAccessSite {
                function_rva: b1.player_tick,
                site_rva: b1.player_tick_mana_site,
                base_reg: Some(1),
            },
            FieldAccessSite {
                function_rva: b1.player_set_mana,
                site_rva: b1.player_set_mana_site,
                base_reg: Some(1),
            },
            // Duplicate function_rva must be deduplicated cleanly.
            FieldAccessSite {
                function_rva: b1.player_set_mana,
                site_rva: b1.player_set_mana_site,
                base_reg: Some(1),
            },
        ],
    )
    .unwrap();
    assert_eq!(field_synth.kind, TargetKind::FieldOffset);
    assert_eq!(field_synth.expected, Rva(0x74));
    assert_eq!(field_synth.signatures.len(), 2, "{field_synth:#?}");
    assert_eq!(field_synth.orthogonal_kinds, 2);
    assert!(field_synth.warnings.is_empty(), "{field_synth:#?}");
    assert!(matches!(
        &field_synth.signatures[0],
        Signature::FieldInsn {
            type_name: Some(t),
            slot: Some(0),
            offset: 0,
            insn_index: 5,
            base_reg: Some(1),
            ..
        } if t == ".?AVPlayerCharacter@@"
    ));
    assert!(matches!(
        &field_synth.signatures[1],
        Signature::FieldInsn {
            pattern: Some(_),
            offset: 6,
            insn_index: 0,
            base_reg: Some(1),
            ..
        }
    ));
    for sig in &field_synth.signatures {
        assert_eq!(sig.resolve(&img).unwrap(), Rva(0x74));
    }

    // 3. Draft table synthesis: tracks per-ID orthogonal_kinds, warns when < 2, never auto-approves.
    let draft = synthesize_table_draft(
        &img,
        &cat,
        &[
            AnchorSynthesisRequest {
                id: "player.tick".to_owned(),
                kind: TargetKind::Function,
                expected: Rva(b1.player_tick),
                field_sites: Vec::new(),
            },
            AnchorSynthesisRequest {
                id: "player.set_mana".to_owned(),
                kind: TargetKind::Function,
                expected: Rva(b1.player_set_mana),
                field_sites: Vec::new(),
            },
            AnchorSynthesisRequest {
                id: "player.mana".to_owned(),
                kind: TargetKind::FieldOffset,
                expected: Rva(0x74),
                field_sites: vec![
                    FieldAccessSite {
                        function_rva: b1.player_tick,
                        site_rva: b1.player_tick_mana_site,
                        base_reg: Some(1),
                    },
                    FieldAccessSite {
                        function_rva: b1.player_set_mana,
                        site_rva: b1.player_set_mana_site,
                        base_reg: Some(1),
                    },
                ],
            },
        ],
    )
    .unwrap();
    assert!(!draft.verified);
    assert!(draft.needs_review);
    assert!(draft.table.builds.is_empty());
    assert!(draft.failed.is_empty());
    let set_summary = draft
        .summaries
        .iter()
        .find(|s| s.id == "player.set_mana")
        .unwrap();
    assert_eq!(set_summary.orthogonal_kinds, 1);
    assert!(
        set_summary
            .warnings
            .iter()
            .any(|w| w.contains("orthogonal")),
        "{set_summary:#?}"
    );

    // 4. Negative controls: mid-function RVA, wrong base_reg, wrong offset.
    assert!(synthesize_function_locators(&img, &cat, Rva(b1.player_tick + 5)).is_err());
    assert!(synthesize_field_locators(
        &img,
        &cat,
        0x74,
        &[FieldAccessSite {
            function_rva: b1.player_tick,
            site_rva: b1.player_tick_mana_site,
            base_reg: Some(2), // instruction uses RCX (1), not RDX (2)
        }]
    )
    .is_err());
    assert!(synthesize_field_locators(
        &img,
        &cat,
        0x999,
        &[FieldAccessSite {
            function_rva: b1.player_tick,
            site_rva: b1.player_tick_mana_site,
            base_reg: Some(1),
        }]
    )
    .is_err());
}

#[test]
fn p4_exit_gate_three_build_patch_drill_survives_disp8_to_disp32_and_blocks_conflicts() {
    let b1 = build_drill_image(BuildStage::Build1);
    let b2 = build_drill_image(BuildStage::Build2);
    let b3 = build_drill_image(BuildStage::Build3);

    let img1 = PeImage::from_file_bytes(&b1.bytes).unwrap();
    let img2 = PeImage::from_file_bytes(&b2.bytes).unwrap();
    let img3 = PeImage::from_file_bytes(&b3.bytes).unwrap();
    let cat1 = catalog::harvest(&img1);

    // Synthesize Build 1 multi-locators for player.tick and player.mana.
    let tick_synth = synthesize_function_locators(&img1, &cat1, Rva(b1.player_tick)).unwrap();
    let mana_synth = synthesize_field_locators(
        &img1,
        &cat1,
        0x74,
        &[
            FieldAccessSite {
                function_rva: b1.player_tick,
                site_rva: b1.player_tick_mana_site,
                base_reg: Some(1),
            },
            FieldAccessSite {
                function_rva: b1.player_set_mana,
                site_rva: b1.player_set_mana_site,
                base_reg: Some(1),
            },
        ],
    )
    .unwrap();

    // Build initial AnchorTable on Build 1 combining synthesized P4.2 anchors, legacy anchors,
    // and intentional fail-closed traps.
    let mut table = AnchorTable::new();
    table.anchors.insert(
        "player.tick".to_owned(),
        Anchor::new(TargetKind::Function, tick_synth.signatures),
    );
    table.anchors.insert(
        "player.mana".to_owned(),
        Anchor::new(TargetKind::FieldOffset, mana_synth.signatures),
    );
    // Legacy pattern-only anchor whose body will be rewritten on Build 2.
    table.anchors.insert(
        "world.update".to_owned(),
        Anchor::new(
            TargetKind::Function,
            vec![Signature::Pattern {
                pattern: BytePattern::parse("48 83 EC 38 48 8B C1 B8 11 22 33 44").unwrap(),
                offset: 0,
                rip: None,
            }],
        ),
    );
    // Legacy disp8 FieldDisp anchor (`size: 1`) that breaks when 0x74 shifts to 0x90.
    table.anchors.insert(
        "player.mana_legacy".to_owned(),
        Anchor::new(
            TargetKind::FieldOffset,
            vec![Signature::FieldDisp {
                pattern: Some(BytePattern::parse("8B 41 ?? 48 83 C4 20 5F C3").unwrap()),
                string: None,
                offset: 0,
                disp_at: 2,
                size: 1,
            }],
        ),
    );
    // Address-reuse anchor whose short pattern will match combat.helper placed at the old RVA on Build 2.
    table.anchors.insert(
        "combat.reused".to_owned(),
        Anchor::new(
            TargetKind::Function,
            vec![Signature::Pattern {
                pattern: BytePattern::parse("48 83 EC 28 33 C0 83 C0 01").unwrap(),
                offset: 0,
                rip: None,
            }],
        ),
    );
    // Anchor whose Build 2 body is duplicated identically -> AmbiguousConflicting.
    table.anchors.insert(
        "combat.ambig_fn".to_owned(),
        Anchor::new(
            TargetKind::Function,
            vec![Signature::Pattern {
                pattern: BytePattern::parse("55 48 89 E5 48 83 EC 10 8B 41 18").unwrap(),
                offset: 0,
                rip: None,
            }],
        ),
    );
    // Legacy FieldDisp whose Build 2 function carries phi_alternatives -> AmbiguousConflicting.
    table.anchors.insert(
        "combat.ambig_field".to_owned(),
        Anchor::new(
            TargetKind::FieldOffset,
            vec![Signature::FieldDisp {
                pattern: Some(
                    BytePattern::parse("57 48 83 EC 20 8B 41 ?? 48 8B 5C 24 30").unwrap(),
                ),
                string: None,
                offset: 5,
                disp_at: 2,
                size: 1,
            }],
        ),
    );
    // Two-locator function anchor that disagrees on Build 2 (pattern stays at off_disagree,
    // string_ref moves to off_disagree_other).
    table.anchors.insert(
        "combat.disagree".to_owned(),
        Anchor::new(
            TargetKind::Function,
            vec![
                Signature::Pattern {
                    pattern: BytePattern::parse("48 83 EC 18 31 C0 83 C0 42").unwrap(),
                    offset: 0,
                    rip: None,
                },
                Signature::StringRef {
                    string: "DisagreeDiagMarker".to_owned(),
                    offset: -9,
                    rip: None,
                },
            ],
        ),
    );

    let (t1, regen1) = regenerate(&table, &new_build(&b1, 100), &img1).unwrap();
    assert!(!regen1.has_broken(), "Build 1 baseline broken: {regen1:#?}");

    // Compute two-build StructDiffReport (Build 1 -> Build 2) using real P2 batches & PE bytes.
    let diff12 = diff_builds(
        &BuildInputs {
            build: &b1.sha,
            structure: Some(&b1.batch),
            exe: Some(&b1.bytes),
            module_index: None,
            reviewed: None,
        },
        &BuildInputs {
            build: &b2.sha,
            structure: Some(&b2.batch),
            exe: Some(&b2.bytes),
            module_index: None,
            reviewed: None,
        },
        &DiffOptions::default(),
    )
    .unwrap();
    assert!(diff12
        .functions
        .iter()
        .any(|f| f.baseline_rva == Some(b1.combat_ambig_fn)
            && f.bucket == DiffBucket::AmbiguousConflicting));
    assert!(diff12.fields.iter().any(|fd| fd.baseline_function_rva
        == Some(b1.combat_ambig_field_fn)
        && fd.bucket == DiffBucket::AmbiguousConflicting));
    assert!(diff12.fields.iter().any(|fd| fd.old_offset == Some(0x74)
        && fd.new_offset == Some(0x90)
        && fd.disp8_to_disp32_crossing));

    // Patch Build 1 -> Build 2 with ApplyPolicy::High.
    let (t2, report2) = patch_with_structure_diff(
        &t1,
        &new_build(&b2, 200),
        &img2,
        Some(&img1),
        Some(&diff12),
        &PatchOptions {
            apply: ApplyPolicy::High,
            ..PatchOptions::default()
        },
    )
    .unwrap();

    fn by_id<'a>(
        r: &'a sledgehammer_discover::PatchReport,
        id: &str,
    ) -> &'a sledgehammer_discover::PatchEntry {
        r.ids.iter().find(|e| e.id == id).unwrap()
    }

    // 1. Multi-locator anchors survived disp8 -> disp32 (+3B earlier growth!) with ZERO breakage.
    let e_tick = by_id(&report2, "player.tick");
    assert_eq!(e_tick.status, PatchStatus::Moved, "{e_tick:#?}");
    assert_eq!(e_tick.new_rva, Some(Rva(b2.player_tick)));

    let e_mana = by_id(&report2, "player.mana");
    assert_eq!(e_mana.status, PatchStatus::Moved, "{e_mana:#?}");
    assert_eq!(e_mana.new_rva, Some(Rva(0x90)));

    // 2. Broken function rewrite repaired via StructDiffReport + fresh locators synthesized!
    let e_world = by_id(&report2, "world.update");
    assert_eq!(e_world.status, PatchStatus::Repaired, "{e_world:#?}");
    assert_eq!(e_world.applied.as_deref(), Some("auto"));
    assert_eq!(e_world.new_rva, Some(Rva(b2.world_update)));
    let world_best = &e_world.repair.as_ref().unwrap().candidates[0];
    assert!(world_best.sources.contains(&Source::StructureDiff));
    assert!(world_best.signatures.len() >= 2, "{world_best:#?}");
    assert_eq!(
        scan_id(&img2, &t2, "world.update").unwrap().rva,
        Rva(b2.world_update)
    );

    // 3. Broken legacy FieldDisp repaired into FieldInsn via StructDiffReport!
    let e_legacy = by_id(&report2, "player.mana_legacy");
    assert_eq!(e_legacy.status, PatchStatus::Repaired, "{e_legacy:#?}");
    assert_eq!(e_legacy.applied.as_deref(), Some("auto"));
    assert_eq!(e_legacy.new_rva, Some(Rva(0x90)));
    let legacy_best = &e_legacy.repair.as_ref().unwrap().candidates[0];
    assert!(legacy_best.sources.contains(&Source::StructureDiff));
    assert!(legacy_best
        .signatures
        .iter()
        .all(|s| matches!(s, Signature::FieldInsn { .. })));
    assert_eq!(
        scan_id(&img2, &t2, "player.mana_legacy").unwrap().rva,
        Rva(0x90)
    );

    // 4. Intentional fail-closed traps MUST NOT auto-apply!
    let e_reused = by_id(&report2, "combat.reused");
    assert_eq!(e_reused.status, PatchStatus::Suspect, "{e_reused:#?}");
    assert_eq!(e_reused.applied, None);
    assert!(!t2.anchors["combat.reused"]
        .signatures
        .iter()
        .any(|s| s.resolve(&img2) == Ok(Rva(b2.combat_reused))));

    let e_ambig_fn = by_id(&report2, "combat.ambig_fn");
    assert_eq!(
        e_ambig_fn.status,
        PatchStatus::NeedsReview,
        "{e_ambig_fn:#?}"
    );
    assert_eq!(e_ambig_fn.applied, None);
    assert_eq!(
        e_ambig_fn.repair.as_ref().unwrap().confidence,
        Some(Confidence::Low)
    );
    assert!(!t2.builds[&b2.sha].offsets.contains_key("combat.ambig_fn"));

    let e_ambig_field = by_id(&report2, "combat.ambig_field");
    assert!(e_ambig_field.status.needs_attention(), "{e_ambig_field:#?}");
    assert_eq!(e_ambig_field.applied, None);
    assert_ne!(
        e_ambig_field.repair.as_ref().and_then(|r| r.confidence),
        Some(Confidence::High)
    );
    assert!(!t2.builds[&b2.sha]
        .offsets
        .contains_key("combat.ambig_field"));

    let e_disagree = by_id(&report2, "combat.disagree");
    assert_eq!(
        e_disagree.status,
        PatchStatus::NeedsReview,
        "{e_disagree:#?}"
    );
    assert_eq!(e_disagree.applied, None);
    assert!(e_disagree.checks.iter().any(|c| c.contains("disagree")));

    assert_eq!(report2.needs_attention, 4);

    // 5. Clean-room triage_packets check.
    let packets_a = triage_packets(&report2);
    let packets_b = triage_packets(&report2);
    assert_eq!(packets_a, packets_b);
    assert_eq!(packets_a.len(), 4);
    assert!(packets_a
        .iter()
        .all(|p| p.needs_attention && p.status.needs_attention()));
    let packet_ids: Vec<&str> = packets_a.iter().map(|p| p.id.as_str()).collect();
    assert_eq!(
        packet_ids,
        vec![
            "combat.ambig_field",
            "combat.ambig_fn",
            "combat.disagree",
            "combat.reused"
        ]
    );
    let triage_json = serde_json::to_string(&packets_a).unwrap();
    for forbidden in [
        "PlayerTick",
        "DisagreeDiagMarker",
        "48 89 5C",
        "40 55 48",
        "8B 41",
        "55 48 89",
        "__fastcall",
        "FUN_",
        "undefined4",
        "param_",
        "*(uint",
        "return ",
    ] {
        assert!(
            !triage_json.contains(forbidden),
            "triage packet leaked '{forbidden}': {triage_json}"
        );
    }

    // Build 2 -> Build 3: keep the healthy/repaired anchors and verify all 4 track Build 3 (0x90 -> 0xA8)!
    let mut clean_t2 = t2.clone();
    clean_t2.anchors.retain(|id, _| {
        matches!(
            id.as_str(),
            "player.tick" | "player.mana" | "world.update" | "player.mana_legacy"
        )
    });
    for b in clean_t2.builds.values_mut() {
        b.offsets.retain(|id, _| clean_t2.anchors.contains_key(id));
    }

    let (_t3, report3) = patch_with_structure_diff(
        &clean_t2,
        &new_build(&b3, 300),
        &img3,
        Some(&img2),
        None,
        &PatchOptions {
            apply: ApplyPolicy::High,
            ..PatchOptions::default()
        },
    )
    .unwrap();
    assert_eq!(report3.needs_attention, 0, "{report3:#?}");
    assert_eq!(report3.count(PatchStatus::Moved), 4, "{report3:#?}");
    assert_eq!(
        by_id(&report3, "player.tick").new_rva,
        Some(Rva(b3.player_tick))
    );
    assert_eq!(by_id(&report3, "player.mana").new_rva, Some(Rva(0xA8)));
    assert_eq!(
        by_id(&report3, "world.update").new_rva,
        Some(Rva(b3.world_update))
    );
    assert_eq!(
        by_id(&report3, "player.mana_legacy").new_rva,
        Some(Rva(0xA8))
    );
    assert!(triage_packets(&report3).is_empty());
}

#[test]
fn p4_3_duplicate_target_and_competing_field_offsets_fail_closed() {
    let b1 = build_drill_image(BuildStage::Build1);
    let b2 = build_drill_image(BuildStage::Build2);
    let img1 = PeImage::from_file_bytes(&b1.bytes).unwrap();
    let img2 = PeImage::from_file_bytes(&b2.bytes).unwrap();

    // Two distinct broken Function anchors that both resolve/repair to b2.player_set_mana
    // (one via Bytes body similarity, one via StructDiffReport).
    let mut table = AnchorTable::new();
    table.anchors.insert(
        "dup.a".to_owned(),
        Anchor::new(
            TargetKind::Function,
            vec![Signature::Pattern {
                pattern: BytePattern::parse("48 83 EC 38 48 8B C1 B8 11 22 33 44").unwrap(),
                offset: 0,
                rip: None,
            }],
        ),
    );
    table.anchors.insert(
        "dup.b".to_owned(),
        Anchor::new(
            TargetKind::Function,
            vec![Signature::Pattern {
                pattern: BytePattern::parse("55 48 89 E5 48 83 EC 10 8B 41 18").unwrap(),
                offset: 0,
                rip: None,
            }],
        ),
    );
    // A legacy FieldDisp at +0x74 where two different new_offsets (+0x90 vs +0xA0) compete.
    table.anchors.insert(
        "field.compete".to_owned(),
        Anchor::new(
            TargetKind::FieldOffset,
            vec![Signature::FieldDisp {
                pattern: Some(BytePattern::parse("8B 41 ?? 48 83 C4 20 5F C3").unwrap()),
                string: None,
                offset: 0,
                disp_at: 2,
                size: 1,
            }],
        ),
    );

    let (t1, _) = regenerate(&table, &new_build(&b1, 100), &img1).unwrap();

    let mut custom_diff: StructDiffReport = diff_builds(
        &BuildInputs {
            build: &b1.sha,
            structure: Some(&b1.batch),
            exe: Some(&b1.bytes),
            module_index: None,
            reviewed: None,
        },
        &BuildInputs {
            build: &b2.sha,
            structure: Some(&b2.batch),
            exe: Some(&b2.bytes),
            module_index: None,
            reviewed: None,
        },
        &DiffOptions::default(),
    )
    .unwrap();

    // Point dup.b (b1.combat_ambig_fn) cleanly at b2.world_update as well, colliding with dup.a (b1.world_update -> b2.world_update).
    if let Some(fd) = custom_diff
        .functions
        .iter_mut()
        .find(|f| f.baseline_rva == Some(b1.combat_ambig_fn))
    {
        fd.current_rva = Some(b2.world_update);
        fd.bucket = DiffBucket::CorroboratedStaticUnverified;
        fd.correspondence = sledgehammer_discover::struct_diff::CorrespondenceMethod::ExplicitHint;
        fd.confidence = 95;
        fd.competing_candidates.clear();
    }

    // Also inject a competing FieldDiff for b1.player_tick (+0x74 -> +0xA0) alongside (+0x74 -> +0x90).
    let mut competing = custom_diff
        .fields
        .iter()
        .find(|fd| fd.baseline_function_rva == Some(b1.player_tick) && fd.old_offset == Some(0x74))
        .unwrap()
        .clone();
    competing.new_offset = Some(0xA0);
    competing.delta = Some(0x2C);
    custom_diff.fields.push(competing);

    let (t2, report) = patch_with_structure_diff(
        &t1,
        &new_build(&b2, 200),
        &img2,
        Some(&img1),
        Some(&custom_diff),
        &PatchOptions {
            apply: ApplyPolicy::High,
            ..PatchOptions::default()
        },
    )
    .unwrap();

    assert_eq!(report.count(PatchStatus::Repaired), 0, "{report:#?}");
    assert_eq!(report.needs_attention, 3, "{report:#?}");
    for id in ["dup.a", "dup.b", "field.compete"] {
        let e = report.ids.iter().find(|x| x.id == id).unwrap();
        assert_eq!(e.status, PatchStatus::NeedsReview, "{id}: {e:#?}");
        assert_eq!(e.applied, None);
        assert!(!t2.builds[&b2.sha].offsets.contains_key(id));
    }
    let field_e = report.ids.iter().find(|x| x.id == "field.compete").unwrap();
    assert_eq!(
        field_e.repair.as_ref().unwrap().confidence,
        Some(Confidence::Low)
    );
}

fn run_cli(args: &[&str]) -> (i32, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_sledgehammer-discover"))
        .args(args)
        .output()
        .expect("binary executes");
    let text =
        String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
    (out.status.code().unwrap_or(-1), text)
}

#[test]
fn p4_cli_synth_locators_and_patch_diff_end_to_end() {
    let b1 = build_drill_image(BuildStage::Build1);
    let b2 = build_drill_image(BuildStage::Build2);
    let dir = tempfile::tempdir().unwrap();
    let exe1 = dir.path().join("b1.exe");
    let exe2 = dir.path().join("b2.exe");
    std::fs::write(&exe1, &b1.bytes).unwrap();
    std::fs::write(&exe2, &b2.bytes).unwrap();

    // 1. synth-locators --function
    let fn_arg = format!("0x{:X}", b1.player_tick);
    let (code, out) = run_cli(&[
        "synth-locators",
        "--exe",
        exe1.to_str().unwrap(),
        "--function",
        &fn_arg,
        "--json",
    ]);
    assert_eq!(code, 0, "{out}");
    let fn_json: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(fn_json["orthogonal_kinds"], 3);
    assert_eq!(fn_json["signatures"].as_array().unwrap().len(), 3);

    // 2. synth-locators --field --sites
    let sites_arg = format!(
        "0x{:X}:0x{:X}:1,0x{:X}:0x{:X}:1",
        b1.player_tick, b1.player_tick_mana_site, b1.player_set_mana, b1.player_set_mana_site
    );
    let (code, out) = run_cli(&[
        "synth-locators",
        "--exe",
        exe1.to_str().unwrap(),
        "--field",
        "0x74",
        "--sites",
        &sites_arg,
        "--json",
    ]);
    assert_eq!(code, 0, "{out}");
    let field_json: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(field_json["orthogonal_kinds"], 2);
    assert_eq!(field_json["signatures"].as_array().unwrap().len(), 2);

    // A name that no list in the EXE registers, and two targets at once, exit 1.
    for extra in [
        &["--name", "NoSuchName"][..],
        &["--name", "x", "--function", &fn_arg],
    ] {
        let args = [&["synth-locators", "--exe", exe1.to_str().unwrap()], extra].concat();
        assert_eq!(run_cli(&args).0, 1);
    }

    // Invalid synth-locators usage exits 1.
    assert_eq!(
        run_cli(&[
            "synth-locators",
            "--exe",
            exe1.to_str().unwrap(),
            "--function",
            &fn_arg,
            "--sites",
            &sites_arg,
        ])
        .0,
        1
    );

    // 3. patch-diff --table --new-exe --old-exe --struct-diff --apply high --out-table --out-report --json
    let img1 = PeImage::from_file_bytes(&b1.bytes).unwrap();
    let mut table = AnchorTable::new();
    table.anchors.insert(
        "world.update".to_owned(),
        Anchor::new(
            TargetKind::Function,
            vec![Signature::Pattern {
                pattern: BytePattern::parse("48 83 EC 38 48 8B C1 B8 11 22 33 44").unwrap(),
                offset: 0,
                rip: None,
            }],
        ),
    );
    table.anchors.insert(
        "player.mana_legacy".to_owned(),
        Anchor::new(
            TargetKind::FieldOffset,
            vec![Signature::FieldDisp {
                pattern: Some(BytePattern::parse("8B 41 ?? 48 83 C4 20 5F C3").unwrap()),
                string: None,
                offset: 0,
                disp_at: 2,
                size: 1,
            }],
        ),
    );
    let (t1, _) = regenerate(&table, &new_build(&b1, 100), &img1).unwrap();
    let diff = diff_builds(
        &BuildInputs {
            build: &b1.sha,
            structure: Some(&b1.batch),
            exe: Some(&b1.bytes),
            module_index: None,
            reviewed: None,
        },
        &BuildInputs {
            build: &b2.sha,
            structure: Some(&b2.batch),
            exe: Some(&b2.bytes),
            module_index: None,
            reviewed: None,
        },
        &DiffOptions::default(),
    )
    .unwrap();

    let table_path = dir.path().join("anchors.json");
    let diff_path = dir.path().join("diff.json");
    let out_table = dir.path().join("updated.json");
    let out_report = dir.path().join("report.json");
    std::fs::write(&table_path, serde_json::to_vec_pretty(&t1).unwrap()).unwrap();
    std::fs::write(&diff_path, serde_json::to_vec_pretty(&diff).unwrap()).unwrap();

    let (code, out) = run_cli(&[
        "patch-diff",
        "--table",
        table_path.to_str().unwrap(),
        "--new-exe",
        exe2.to_str().unwrap(),
        "--old-exe",
        exe1.to_str().unwrap(),
        "--struct-diff",
        diff_path.to_str().unwrap(),
        "--apply",
        "high",
        "--out-table",
        out_table.to_str().unwrap(),
        "--out-report",
        out_report.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code, 0, "{out}");
    let rep: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(rep["needs_attention"], 0, "{out}");
    assert_eq!(rep["counts"]["repaired"], 2, "{out}");
    assert!(out_table.is_file());
    assert!(out_report.is_file());
    let updated: AnchorTable = serde_json::from_slice(&std::fs::read(&out_table).unwrap()).unwrap();
    assert_eq!(
        updated.builds[&b2.sha].offsets["world.update"],
        Rva(b2.world_update)
    );
    assert_eq!(
        updated.builds[&b2.sha].offsets["player.mana_legacy"],
        Rva(0x90)
    );
}

struct MiniPe {
    text: Blob,
    rdata: Blob,
    data: Blob,
    pdata_rva: u32,
    unwind_rva: u32,
    pdata_entries: Vec<(u32, u32)>,
}

impl MiniPe {
    fn new() -> Self {
        let mut rdata = Blob::data(section_rva(1), 0x2000);
        let unwind_rva = rdata.put(0x1F00, &[0x01, 0x00, 0x00, 0x00]);
        Self {
            text: Blob::code(section_rva(0), 0x2000),
            rdata,
            data: Blob::data(section_rva(2), 0x200),
            pdata_rva: section_rva(3),
            unwind_rva,
            pdata_entries: Vec::new(),
        }
    }

    fn add_fn(&mut self, at: usize, code: &[u8]) -> u32 {
        let rva = self.text.put(at, code);
        self.pdata_entries.push((rva, rva + code.len() as u32));
        rva
    }

    fn finish(mut self) -> (Vec<u8>, String) {
        self.pdata_entries.sort_by_key(|&(b, _)| b);
        let mut pdata = Blob::data(self.pdata_rva, self.pdata_entries.len().max(1) * 12);
        for (i, (b, e)) in self.pdata_entries.iter().enumerate() {
            pdata.put_u32(i * 12, *b);
            pdata.put_u32(i * 12 + 4, *e);
            pdata.put_u32(i * 12 + 8, self.unwind_rva);
        }
        let bytes = PeBuilder::new()
            .section(".text", SCN_CODE, self.text.bytes)
            .section(".rdata", SCN_RDATA, self.rdata.bytes)
            .section(".data", SCN_DATA, self.data.bytes)
            .section(".pdata", SCN_RDATA, pdata.bytes)
            .data_directory(3, self.pdata_rva, (self.pdata_entries.len() * 12) as u32)
            .build_file();
        let sha = file_sha256(&bytes);
        (bytes, sha)
    }
}

fn empty_struct_diff(base_sha: &str, new_sha: &str) -> StructDiffReport {
    diff_builds(
        &BuildInputs::new(base_sha),
        &BuildInputs::new(new_sha),
        &DiffOptions::default(),
    )
    .unwrap()
}

fn new_build_meta(sha: &str, steam: u64) -> NewBuild {
    NewBuild {
        exe_sha256: sha.to_owned(),
        exe_version: format!("1.0.{steam}"),
        steam_build_id: Some(steam),
    }
}

#[test]
fn scrub_redacts_strings_with_interior_single_and_double_quotes() {
    let secret = r#"Player's "Secret" Health"#;

    let mut p1 = MiniPe::new();
    let s1 = p1.rdata.put_cstr(0x40, secret);
    let mut fn1_code = vec![0x48, 0x83, 0xEC, 0x28, 0x33, 0xC0];
    let lea_off = fn1_code.len();
    fn1_code.extend_from_slice(&[0u8; 7]);
    fn1_code.extend_from_slice(&[0x83, 0xC0, 0x07, 0x48, 0x83, 0xC4, 0x28, 0xC3]);
    let fn1 = p1.add_fn(0x100, &fn1_code);
    put_lea_rdx(&mut p1.text, 0x100 + lea_off, s1);
    p1.rdata.put_rtti_vtable(
        0x200,
        DEFAULT_IMAGE_BASE,
        ".?AVPlayerSecretHealth@@",
        &[fn1],
    );
    let (b1, sha1) = p1.finish();

    let mut p2 = MiniPe::new();
    let s2 = p2.rdata.put_cstr(0x40, "UnrelatedDiagnosticMarker");
    let mut fn2_code = vec![0x48, 0x83, 0xEC, 0x28, 0x33, 0xC0];
    let lea_off2 = fn2_code.len();
    fn2_code.extend_from_slice(&[0u8; 7]);
    fn2_code.extend_from_slice(&[0x83, 0xC0, 0x07, 0x48, 0x83, 0xC4, 0x28, 0xC3]);
    let fn2 = p2.add_fn(0x220, &fn2_code);
    put_lea_rdx(&mut p2.text, 0x220 + lea_off2, s2);
    p2.rdata.put_rtti_vtable(
        0x200,
        DEFAULT_IMAGE_BASE,
        ".?AVPlayerSecretHealth@@",
        &[fn2],
    );
    let (b2, sha2) = p2.finish();

    let img1 = PeImage::from_file_bytes(&b1).unwrap();
    let img2 = PeImage::from_file_bytes(&b2).unwrap();

    let mut table = AnchorTable::default();
    table.anchors.insert(
        "combat.hud_metric".to_owned(),
        Anchor::new(
            TargetKind::Function,
            vec![Signature::StringRef {
                string: secret.to_owned(),
                offset: -(lea_off as i32),
                rip: None,
            }],
        ),
    );
    let (t1, _) = regenerate(&table, &new_build_meta(&sha1, 100), &img1).unwrap();
    let (_, report) = patch(
        &t1,
        &new_build_meta(&sha2, 200),
        &img2,
        Some(&img1),
        &PatchOptions::default(),
    )
    .unwrap();

    let entry = report
        .ids
        .iter()
        .find(|e| e.id == "combat.hud_metric")
        .unwrap();
    assert!(!entry.attempts.is_empty());
    for e in &report.ids {
        for a in &e.attempts {
            assert!(
                !a.contains("Player") && !a.contains("Secret") && !a.contains("Health"),
                "leaked string fragment in attempt: {a}"
            );
            assert!(a.contains("[redacted]"), "expected redaction marker: {a}");
        }
        if let Some(rep) = &e.repair {
            for n in &rep.notes {
                assert!(
                    !n.contains("Player") && !n.contains("Secret") && !n.contains("Health"),
                    "leaked string fragment in repair note: {n}"
                );
            }
            for c in &rep.candidates {
                for ev in c.evidence.iter().chain(&c.notes) {
                    assert!(
                        !ev.contains("Player") && !ev.contains("Secret") && !ev.contains("Health"),
                        "leaked string fragment in candidate evidence/note: {ev}"
                    );
                }
            }
        }
    }

    let packets = triage_packets(&report);
    let packets_json = serde_json::to_string(&packets).unwrap();
    assert!(
        !packets_json.contains("Player")
            && !packets_json.contains("Secret")
            && !packets_json.contains("Health"),
        "leaked string fragment in triage packets: {packets_json}"
    );

    // Also confirm triage_packets scrubs Repair.notes containing interior quotes and RTTI names
    // while keeping harmless English possessives intact.
    let mut synth = report;
    synth.ids[0].status = PatchStatus::NeedsReview;
    let rep = synth.ids[0].repair.get_or_insert_with(|| Repair {
        confidence: None,
        candidates: Vec::new(),
        notes: Vec::new(),
    });
    rep.notes.push(format!(
        "string ref \"{secret}\" near .?AVPlayerSecretHealth@@ missed previous build's pattern '48 83 ??'"
    ));
    let synth_packets = triage_packets(&synth);
    let synth_json = serde_json::to_string(&synth_packets).unwrap();
    assert!(
        !synth_json.contains("Player")
            && !synth_json.contains("Secret")
            && !synth_json.contains("Health"),
        "leaked string fragment in scrubbed repair note: {synth_json}"
    );
    assert!(synth_json.contains("[redacted]"), "{synth_json}");
    assert!(synth_json.contains("<rtti_type>"), "{synth_json}");
    assert!(synth_json.contains("build's"), "{synth_json}");
}

#[test]
fn struct_diff_address_reuse_blocks_unmatched_baseline_anchor() {
    let marker = "CombatAddressReuseUniqueMarker";

    // Build 1: fn_a at 0x1100, fn_b (unrelated body) at 0x1200, plus a decoy neighbor.
    let mut p1 = MiniPe::new();
    let s1 = p1.rdata.put_cstr(0x40, marker);
    let mut fn_a_code = vec![0x48, 0x83, 0xEC, 0x28, 0x33, 0xC0, 0x83, 0xC0, 0x55];
    let lea_a = fn_a_code.len();
    fn_a_code.extend_from_slice(&[0u8; 7]);
    fn_a_code.extend_from_slice(&[0x8B, 0x41, 0x18, 0x48, 0x83, 0xC4, 0x28, 0xC3]);
    let fn_a = p1.add_fn(0x100, &fn_a_code);
    put_lea_rdx(&mut p1.text, 0x100 + lea_a, s1);
    let fn_b = p1.add_fn(
        0x200,
        &[
            0x53, 0x48, 0x83, 0xEC, 0x20, 0x31, 0xDB, 0x90, 0x90, 0x48, 0x83, 0xC4, 0x20, 0x5B,
            0xC3,
        ],
    );
    let _fn_pad1 = p1.add_fn(
        0x500,
        &[
            0x48, 0x83, 0xEC, 0x40, 0xB8, 0x05, 0x00, 0x00, 0x00, 0x48, 0x83, 0xC4, 0x40, 0xC3,
        ],
    );
    let (b1, sha1) = p1.finish();
    let img1 = PeImage::from_file_bytes(&b1).unwrap();

    // Case (a): Build 2 places fn_a's exact bytes+string at fn_c (0x1300) so A's locators resolve to fn_c,
    // while struct_diff marks fn_a Unmatched and maps fn_b -> fn_c cleanly.
    let mut p2_resolved = MiniPe::new();
    let s2a = p2_resolved.rdata.put_cstr(0x40, marker);
    let fn_c_res = p2_resolved.add_fn(0x300, &fn_a_code);
    put_lea_rdx(&mut p2_resolved.text, 0x300 + lea_a, s2a);
    let _fn_pad2a = p2_resolved.add_fn(
        0x500,
        &[
            0x48, 0x83, 0xEC, 0x40, 0xB8, 0x05, 0x00, 0x00, 0x00, 0x48, 0x83, 0xC4, 0x40, 0xC3,
        ],
    );
    let (b2_res, sha2_res) = p2_resolved.finish();
    let img2_res = PeImage::from_file_bytes(&b2_res).unwrap();

    let make_reuse_diff = |new_sha: &str, target_c: u32| -> StructDiffReport {
        let mut sd = empty_struct_diff(&sha1, new_sha);
        sd.functions = vec![
            FunctionDiff {
                baseline_rva: Some(fn_a),
                current_rva: None,
                bucket: DiffBucket::UnknownUnavailable,
                verified: false,
                approval_carried_forward: false,
                baseline_status: Some("ok".to_owned()),
                current_status: None,
                correspondence: CorrespondenceMethod::Unmatched,
                confidence: 0,
                competing_candidates: Vec::new(),
                baseline_site_count: 1,
                current_site_count: 0,
                shifted_field_count: 0,
                conflicting_site_count: 0,
                native_agreed_sites: 0,
                prior_review_note: None,
                current_review_id: None,
                reason: "unmatched in structural diff".to_owned(),
                evidence: Vec::new(),
            },
            FunctionDiff {
                baseline_rva: Some(fn_b),
                current_rva: Some(target_c),
                bucket: DiffBucket::CorroboratedStaticUnverified,
                verified: false,
                approval_carried_forward: false,
                baseline_status: Some("ok".to_owned()),
                current_status: Some("ok".to_owned()),
                correspondence: CorrespondenceMethod::ShapeOnly,
                confidence: 92,
                competing_candidates: Vec::new(),
                baseline_site_count: 1,
                current_site_count: 1,
                shifted_field_count: 0,
                conflicting_site_count: 0,
                native_agreed_sites: 1,
                prior_review_note: None,
                current_review_id: None,
                reason: "matched from distinct baseline fn_b".to_owned(),
                evidence: Vec::new(),
            },
        ];
        sd
    };

    let mut table_res = AnchorTable::default();
    table_res.anchors.insert(
        "combat.anchor_a".to_owned(),
        Anchor::new(
            TargetKind::Function,
            vec![
                Signature::Pattern {
                    pattern: BytePattern::parse("48 83 EC 28 33 C0 83 C0 55").unwrap(),
                    offset: 0,
                    rip: None,
                },
                Signature::StringRef {
                    string: marker.to_owned(),
                    offset: -(lea_a as i32),
                    rip: None,
                },
            ],
        ),
    );
    let (t1_res, _) = regenerate(&table_res, &new_build_meta(&sha1, 100), &img1).unwrap();
    let sd_res = make_reuse_diff(&sha2_res, fn_c_res);
    let opts = PatchOptions {
        apply: ApplyPolicy::High,
        ..PatchOptions::default()
    };
    let (_, rep_res) = patch_with_structure_diff(
        &t1_res,
        &new_build_meta(&sha2_res, 200),
        &img2_res,
        Some(&img1),
        Some(&sd_res),
        &opts,
    )
    .unwrap();
    let entry_res = rep_res
        .ids
        .iter()
        .find(|e| e.id == "combat.anchor_a")
        .unwrap();
    assert_eq!(entry_res.new_rva, Some(Rva(fn_c_res)));
    assert_eq!(
        entry_res.status,
        PatchStatus::Suspect,
        "resolved address reuse must stay Suspect even when single-build repair matches: {entry_res:#?}"
    );
    assert!(
        entry_res.checks.iter().any(|c| c.contains("address reuse")),
        "{:?}",
        entry_res.checks
    );
    assert!(rep_res.needs_attention >= 1);

    // Case (b): Broken anchor_a (prologue byte changed so Pattern breaks), while fn_c still carries
    // anchor_a's marker string & tail bytes so Repair proposes fn_c. Under ApplyPolicy::High, it must
    // be downgraded to Low and never auto-applied.
    let mut p2_broken = MiniPe::new();
    let s2b = p2_broken.rdata.put_cstr(0x40, marker);
    let mut fn_c_brk_code = fn_a_code.clone();
    fn_c_brk_code[3] = 0x38; // `sub rsp, 0x38` breaks Build 1 Pattern `48 83 EC 28 ...`
    fn_c_brk_code[fn_a_code.len() - 2] = 0x38;
    let fn_c_brk = p2_broken.add_fn(0x300, &fn_c_brk_code);
    put_lea_rdx(&mut p2_broken.text, 0x300 + lea_a, s2b);
    let _fn_pad2b = p2_broken.add_fn(
        0x500,
        &[
            0x48, 0x83, 0xEC, 0x40, 0xB8, 0x05, 0x00, 0x00, 0x00, 0x48, 0x83, 0xC4, 0x40, 0xC3,
        ],
    );
    let (b2_brk, sha2_brk) = p2_broken.finish();
    let img2_brk = PeImage::from_file_bytes(&b2_brk).unwrap();

    let mut table_brk = AnchorTable::default();
    table_brk.anchors.insert(
        "combat.anchor_a".to_owned(),
        Anchor::new(
            TargetKind::Function,
            vec![Signature::Pattern {
                pattern: BytePattern::parse("48 83 EC 28 33 C0 83 C0 55").unwrap(),
                offset: 0,
                rip: None,
            }],
        ),
    );
    let (t1_brk, _) = regenerate(&table_brk, &new_build_meta(&sha1, 100), &img1).unwrap();
    let sd_brk = make_reuse_diff(&sha2_brk, fn_c_brk);
    let (upd_brk, rep_brk) = patch_with_structure_diff(
        &t1_brk,
        &new_build_meta(&sha2_brk, 201),
        &img2_brk,
        Some(&img1),
        Some(&sd_brk),
        &opts,
    )
    .unwrap();
    let entry_brk = rep_brk
        .ids
        .iter()
        .find(|e| e.id == "combat.anchor_a")
        .unwrap();
    assert_eq!(entry_brk.status, PatchStatus::NeedsReview, "{entry_brk:#?}");
    assert_eq!(entry_brk.applied, None);
    let repair_brk = entry_brk.repair.as_ref().unwrap();
    assert!(
        repair_brk
            .candidates
            .iter()
            .any(|c| c.target == Rva(fn_c_brk)),
        "expected candidate fn_c in {repair_brk:#?}"
    );
    assert_eq!(repair_brk.confidence, Some(Confidence::Low));
    assert!(!upd_brk.builds[&sha2_brk]
        .offsets
        .contains_key("combat.anchor_a"));
}

#[test]
fn patch_without_old_image_validates_baseline_and_blocks_unverified_field_repairs() {
    let b1 = build_drill_image(BuildStage::Build1);
    let b2 = build_drill_image(BuildStage::Build2);
    let b3 = build_drill_image(BuildStage::Build3);
    let img1 = PeImage::from_file_bytes(&b1.bytes).unwrap();
    let img2 = PeImage::from_file_bytes(&b2.bytes).unwrap();
    let img3 = PeImage::from_file_bytes(&b3.bytes).unwrap();

    let mut table = AnchorTable::default();
    table.anchors.insert(
        "player.mana_legacy".to_owned(),
        Anchor::new(
            TargetKind::FieldOffset,
            vec![
                Signature::FieldDisp {
                    pattern: Some(BytePattern::parse("8B 41 ?? 48 83 C4 20 5F C3").unwrap()),
                    string: None,
                    offset: 0,
                    disp_at: 2,
                    size: 1,
                },
                Signature::FieldDisp {
                    pattern: Some(BytePattern::parse("89 51 ?? 48 83 C4 30 5D C3").unwrap()),
                    string: None,
                    offset: 0,
                    disp_at: 2,
                    size: 1,
                },
            ],
        ),
    );
    let (t1, _) = regenerate(&table, &new_build(&b1, 100), &img1).unwrap();
    let (t12, _) = regenerate(&t1, &new_build(&b2, 200), &img2).unwrap();

    let diff_1_2 = diff_builds(
        &BuildInputs {
            build: &b1.sha,
            structure: Some(&b1.batch),
            exe: Some(&b1.bytes),
            module_index: None,
            reviewed: None,
        },
        &BuildInputs {
            build: &b2.sha,
            structure: Some(&b2.batch),
            exe: Some(&b2.bytes),
            module_index: None,
            reviewed: None,
        },
        &DiffOptions::default(),
    )
    .unwrap();

    let opts = PatchOptions {
        apply: ApplyPolicy::High,
        ..PatchOptions::default()
    };

    // 1. Mismatched baseline_build when old_image is None MUST return Err(...).
    let mut wrong_diff = diff_1_2.clone();
    wrong_diff.baseline_build = "0".repeat(64);
    let err_missing = patch_with_structure_diff(
        &t1,
        &new_build(&b2, 200),
        &img2,
        None,
        Some(&wrong_diff),
        &opts,
    )
    .unwrap_err();
    assert!(err_missing.contains("baseline_build"), "{err_missing}");

    // Multi-build table where regenerate_from(..., None) selects b2 as baseline, while diff claims b1.
    let diff_1_3 = diff_builds(
        &BuildInputs::new(&b1.sha),
        &BuildInputs::new(&b3.sha),
        &DiffOptions::default(),
    )
    .unwrap();
    let err_wrong_base = patch_with_structure_diff(
        &t12,
        &new_build(&b3, 300),
        &img3,
        None,
        Some(&diff_1_3),
        &opts,
    )
    .unwrap_err();
    assert!(
        err_wrong_base.contains("baseline_build"),
        "{err_wrong_base}"
    );

    // 2. old_image: None with clean single-build+struct_diff field shift cannot auto-apply
    //    (cannot verify baseline sites without old_image -> capped at Medium).
    let (upd_no_old, rep_no_old) = patch_with_structure_diff(
        &t1,
        &new_build(&b2, 200),
        &img2,
        None,
        Some(&diff_1_2),
        &opts,
    )
    .unwrap();
    let entry_no_old = rep_no_old
        .ids
        .iter()
        .find(|e| e.id == "player.mana_legacy")
        .unwrap();
    assert_eq!(entry_no_old.applied, None);
    assert_eq!(entry_no_old.status, PatchStatus::NeedsReview);
    let rep_meta = entry_no_old.repair.as_ref().unwrap();
    assert_ne!(rep_meta.confidence, Some(Confidence::High));
    assert!(!upd_no_old.builds[&b2.sha]
        .offsets
        .contains_key("player.mana_legacy"));

    // 3. old_image: None MUST also fail-closed to Low when diff.functions marks the field's
    //    baseline or current function as AmbiguousConflicting (checked regardless of old_image).
    let mut diff_conflicted = diff_1_2;
    for fd in &mut diff_conflicted.fields {
        if fd.old_offset == Some(0x74) && fd.new_offset == Some(0x90) {
            fd.bucket = DiffBucket::Changed;
        }
    }
    diff_conflicted.fields.retain(|fd| {
        fd.old_offset == Some(0x74)
            && fd.new_offset == Some(0x90)
            && fd.current_function_rva == Some(b2.player_tick)
    });
    for f in &mut diff_conflicted.functions {
        if f.baseline_rva == Some(b1.player_tick) || f.current_rva == Some(b2.player_tick) {
            f.bucket = DiffBucket::AmbiguousConflicting;
            f.correspondence = CorrespondenceMethod::CompeteConflict;
        }
    }
    let (_, rep_conflicted) = patch_with_structure_diff(
        &t1,
        &new_build(&b2, 200),
        &img2,
        None,
        Some(&diff_conflicted),
        &opts,
    )
    .unwrap();
    let entry_conflicted = rep_conflicted
        .ids
        .iter()
        .find(|e| e.id == "player.mana_legacy")
        .unwrap();
    assert_eq!(entry_conflicted.applied, None);
    assert_eq!(entry_conflicted.status, PatchStatus::NeedsReview);
    assert_eq!(
        entry_conflicted.repair.as_ref().unwrap().confidence,
        Some(Confidence::Low)
    );
}

#[test]
fn find_field_site_skips_rsp_and_triage_packets_sorts_before_truncating() {
    // Part 1: fallback field site search in repair.rs must ignore `[rsp + disp]` (`base_reg == 4`)
    // and match `[rcx + disp]` (`base_reg == 1`) after it.
    let mut p1 = MiniPe::new();
    let fn1 = p1.add_fn(
        0x100,
        &[
            0x48, 0x83, 0xEC, 0x20, // sub rsp, 0x20
            0x8B, 0x41, 0x74, // mov eax, [rcx+0x74]
            0x48, 0x83, 0xC4, 0x20, 0xC3, // add rsp, 0x20; ret
        ],
    );
    let (b1, sha1) = p1.finish();

    let mut p2 = MiniPe::new();
    let fn2 = p2.add_fn(
        0x180,
        &[
            0x48, 0x83, 0xEC, 0x28, // insn 0: sub rsp, 0x28
            0x8B, 0x84, 0x24, 0x90, 0x00, 0x00,
            0x00, // insn 1: mov eax, [rsp+0x90] (base_reg=4!)
            0x8B, 0x81, 0x90, 0x00, 0x00, 0x00, // insn 2: mov eax, [rcx+0x90] (base_reg=1!)
            0x48, 0x83, 0xC4, 0x28, 0xC3, // insn 3..4: add rsp, 0x28; ret
        ],
    );
    let (b2, sha2) = p2.finish();

    let img1 = PeImage::from_file_bytes(&b1).unwrap();
    let img2 = PeImage::from_file_bytes(&b2).unwrap();

    let mut table = AnchorTable::default();
    table.anchors.insert(
        "player.rsp_filter".to_owned(),
        Anchor::new(
            TargetKind::FieldOffset,
            vec![Signature::FieldDisp {
                pattern: Some(BytePattern::parse("8B 41 ?? 48 83 C4 20 C3").unwrap()),
                string: None,
                offset: 0,
                disp_at: 2,
                size: 1,
            }],
        ),
    );
    let (t1, _) = regenerate(&table, &new_build_meta(&sha1, 100), &img1).unwrap();

    let mut sd = empty_struct_diff(&sha1, &sha2);
    sd.functions = vec![FunctionDiff {
        baseline_rva: Some(fn1),
        current_rva: Some(fn2),
        bucket: DiffBucket::Changed,
        verified: false,
        approval_carried_forward: false,
        baseline_status: Some("ok".to_owned()),
        current_status: Some("ok".to_owned()),
        correspondence: CorrespondenceMethod::BodyAndShape,
        confidence: 95,
        competing_candidates: Vec::new(),
        baseline_site_count: 1,
        current_site_count: 1,
        shifted_field_count: 1,
        conflicting_site_count: 0,
        native_agreed_sites: 1,
        prior_review_note: None,
        current_review_id: None,
        reason: "matched function".to_owned(),
        evidence: Vec::new(),
    }];
    sd.fields = vec![FieldDiff {
        baseline_function_rva: Some(fn1),
        current_function_rva: Some(fn2),
        baseline_site_rva: Some(fn1 + 4),
        current_site_rva: None, // force fallback find_field_site_in_fn scan
        owner_kind: "param".to_owned(),
        owner_index: Some(0),
        owner_type: None,
        deref_path: Vec::new(),
        access: Some(AccessKind::Read),
        value_kind: Some(ValueKind::Int),
        old_offset: Some(0x74),
        new_offset: Some(0x90),
        delta: Some(0x1C),
        old_width: Some(4),
        new_width: Some(4),
        old_value_kind: Some(ValueKind::Int),
        new_value_kind: Some(ValueKind::Int),
        disp8_to_disp32_crossing: true,
        bucket: DiffBucket::Changed,
        verified: false,
        approval_carried_forward: false,
        native_corroborated: true,
        prior_review_note: None,
        current_review_id: None,
        reason: "offset shifted 0x74 -> 0x90 without cached site RVA".to_owned(),
    }];

    let opts = PatchOptions {
        apply: ApplyPolicy::High,
        ..PatchOptions::default()
    };
    let (updated, report) = patch_with_structure_diff(
        &t1,
        &new_build_meta(&sha2, 200),
        &img2,
        Some(&img1),
        Some(&sd),
        &opts,
    )
    .unwrap();
    let entry = report
        .ids
        .iter()
        .find(|e| e.id == "player.rsp_filter")
        .unwrap();
    assert_eq!(entry.status, PatchStatus::Repaired, "{entry:#?}");
    assert_eq!(
        updated.builds[&sha2].offsets["player.rsp_filter"],
        Rva(0x90)
    );
    match &updated.anchors["player.rsp_filter"].signatures[0] {
        sig @ Signature::FieldInsn {
            base_reg,
            offset,
            insn_index,
            ..
        } => {
            assert_eq!(
                *base_reg,
                Some(1),
                "must select RCX (reg 1), not RSP (reg 4)"
            );
            let anchor = sig.code_anchor(&img2).unwrap().unwrap();
            let start = u32::try_from(i64::from(anchor.0) + i64::from(*offset)).unwrap();
            // Whether anchored at fn2 (insn_index 2) or on the prefix bytes right before [rcx+0x90]
            // (start = fn2 + 11, insn_index 0), the targeted instruction is fn2 + 11 (skipping fn2 + 4 [rsp+0x90]).
            if *insn_index == 0 {
                assert_eq!(start, fn2 + 11, "must skip [rsp+0x90] at fn2+4");
            } else {
                assert_eq!(start, fn2);
                assert_eq!(*insn_index, 2);
            }
        }
        other => panic!("expected repaired FieldInsn, got {other:?}"),
    }

    // Part 2: triage_packets sorts by id BEFORE truncating to MAX_TRIAGE_PACKETS.
    let total = MAX_TRIAGE_PACKETS + 5;
    let ids: Vec<PatchEntry> = (0..total)
        .rev()
        .map(|i| PatchEntry {
            id: format!("anchor.{i:03}"),
            kind: TargetKind::Function,
            status: PatchStatus::NeedsReview,
            old_rva: Some(Rva(0x1000 + i as u32)),
            new_rva: None,
            signature: None,
            checks: Vec::new(),
            attempts: Vec::new(),
            repair: None,
            applied: None,
            roads: None,
        })
        .collect();
    let synthetic_report = PatchReport {
        schema: PATCH_REPORT_SCHEMA.to_owned(),
        new_build: new_build_meta(&sha2, 200),
        baseline: None,
        table_version_before: 1,
        table_version_after: 1,
        counts: std::collections::BTreeMap::from([(PatchStatus::NeedsReview, total)]),
        needs_attention: total,
        ids,
        road_counts: None,
    };
    let packets = triage_packets(&synthetic_report);
    assert_eq!(packets.len(), MAX_TRIAGE_PACKETS);
    assert_eq!(packets[0].id, "anchor.000");
    assert_eq!(
        packets[MAX_TRIAGE_PACKETS - 1].id,
        format!("anchor.{:03}", MAX_TRIAGE_PACKETS - 1)
    );
}
