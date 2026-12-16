//! End-to-end tests for IAT boundary harvesting, 1-4 caller-hop API anchors,
//! Harvest merging, ModuleIndex/offline publication, and the `api-anchors` CLI.

use std::collections::BTreeMap;
use std::process::Command;

use sledgehammer_discover::api_anchors::{
    build_api_anchors, AnchorOptions, ApiAnchorReport, ApiCategory, API_ANCHORS_SCHEMA,
};
use sledgehammer_discover::callgraph::CallGraph;
use sledgehammer_discover::catalog::{harvest, ImportUseKind};
use sledgehammer_discover::live::harvest_image;
use sledgehammer_discover::module_index::{ModuleIndex, Origin};
use sledgehammer_discover::naming::file_sha256;
use sledgehammer_discover::offline;
use sledgehammer_scan::testing::{section_rva, Blob, PeBuilder, SCN_CODE, SCN_RDATA};
use sledgehammer_scan::{PeImage, Rva};

struct Fixture {
    file: Vec<u8>,
    mapped: Vec<u8>,
    mapped_overwritten_iat: Vec<u8>,
    render_leaf: u32,
    render_mid: u32,
    render_top: u32,
    file_loader: u32,
    asset_stream: u32,
    input_poll: u32,
    input_load: u32,
    other_only: u32,
    qpc_callers: [u32; 3],
}

fn put_rel32_insn(code: &mut Blob, at: usize, prefix: &[u8], target_rva: u32) -> usize {
    let insn_rva = code.rva + at as u32;
    let next_ip = insn_rva + prefix.len() as u32 + 4;
    let disp = target_rva.wrapping_sub(next_ip);
    let mut bytes = Vec::with_capacity(prefix.len() + 4);
    bytes.extend_from_slice(prefix);
    bytes.extend_from_slice(&disp.to_le_bytes());
    code.put(at, &bytes);
    at + bytes.len()
}

fn build_fixture() -> Fixture {
    let text_rva = section_rva(0);
    let rdata_rva = section_rva(1);
    let pdata_rva = section_rva(2);

    // Build .rdata with a PE64 Import Directory (DataDirectory[1]) at rdata_rva + 0.
    let specs: &[(&str, &[&str])] = &[
        ("d3d12.dll", &["D3D12CreateDevice"]),
        (
            "KERNEL32.dll",
            &[
                "CreateFileW",
                "GetCurrentThreadId",
                "QueryPerformanceCounter",
            ],
        ),
        ("XINPUT1_4.dll", &["XInputGetState"]),
    ];

    let mut rdata = Blob::data(rdata_rva, 0x1000);
    let mut cursor = (specs.len() + 1) * 20;
    let mut iat_rvas: BTreeMap<(&str, &str), u32> = BTreeMap::new();
    let mut iat_offsets: Vec<usize> = Vec::new();

    for (desc_i, (dll, funcs)) in specs.iter().enumerate() {
        cursor = (cursor + 7) & !7;
        let ilt_off = cursor;
        cursor += (funcs.len() + 1) * 8;
        let iat_off = cursor;
        cursor += (funcs.len() + 1) * 8;

        for (j, func) in funcs.iter().enumerate() {
            cursor = (cursor + 1) & !1;
            let hint_rva = rdata_rva + cursor as u32;
            rdata.put(cursor, &[0, 0]);
            cursor += 2;
            rdata.put(cursor, func.as_bytes());
            cursor += func.len() + 1; // NUL-terminated

            let entry_val = u64::from(hint_rva);
            rdata.put_u64(ilt_off + j * 8, entry_val);
            rdata.put_u64(iat_off + j * 8, entry_val);
            let slot_rva = rdata_rva + (iat_off + j * 8) as u32;
            iat_rvas.insert((*dll, *func), slot_rva);
            iat_offsets.push(iat_off + j * 8);
        }

        let dll_rva = rdata_rva + cursor as u32;
        rdata.put(cursor, dll.as_bytes());
        cursor += dll.len() + 1;

        let desc_off = desc_i * 20;
        rdata.put_u32(desc_off, rdata_rva + ilt_off as u32); // OriginalFirstThunk (ILT)
        rdata.put_u32(desc_off + 12, dll_rva); // Name
        rdata.put_u32(desc_off + 16, rdata_rva + iat_off as u32); // FirstThunk (IAT)
    }

    let iat_d3d12 = iat_rvas[&("d3d12.dll", "D3D12CreateDevice")];
    let iat_create_file = iat_rvas[&("KERNEL32.dll", "CreateFileW")];
    let iat_get_tid = iat_rvas[&("KERNEL32.dll", "GetCurrentThreadId")];
    let iat_qpc = iat_rvas[&("KERNEL32.dll", "QueryPerformanceCounter")];
    let iat_xinput = iat_rvas[&("XINPUT1_4.dll", "XInputGetState")];

    let mut code = Blob::code(text_rva, 0x1000);
    let mut pdata = Blob::data(pdata_rva, 0x400);
    let unwind_rva = pdata.put(0x300, &[1, 0, 0, 0]);
    let mut pdata_entries: Vec<(u32, u32)> = Vec::new();
    let mut add_fn = |start_off: usize, end_off: usize| -> u32 {
        let begin = text_rva + start_off as u32;
        let end = text_rva + end_off as u32;
        pdata_entries.push((begin, end));
        begin
    };

    // Un-unwound 6-byte import thunk for CreateFileW: `jmp qword ptr [rip + iat_create_file]`.
    let thunk_create_file_off = 0x40;
    let thunk_create_file_rva = text_rva + thunk_create_file_off as u32;
    put_rel32_insn(
        &mut code,
        thunk_create_file_off,
        &[0xFF, 0x25],
        iat_create_file,
    );

    // 1. render_leaf: direct `call [rip + iat_d3d12]; ret`
    let mut p = put_rel32_insn(&mut code, 0x100, &[0xFF, 0x15], iat_d3d12);
    code.put(p, &[0xC3]);
    let render_leaf = add_fn(0x100, p + 1);

    // 2. render_mid (hop 1): `call render_leaf; ret`
    p = put_rel32_insn(&mut code, 0x140, &[0xE8], render_leaf);
    code.put(p, &[0xC3]);
    let render_mid = add_fn(0x140, p + 1);

    // 3. render_top (hop 2): `call render_mid; ret`
    p = put_rel32_insn(&mut code, 0x180, &[0xE8], render_mid);
    code.put(p, &[0xC3]);
    let render_top = add_fn(0x180, p + 1);

    // 4. file_loader (hop 0 via thunk): `call thunk_create_file; ret`
    p = put_rel32_insn(&mut code, 0x200, &[0xE8], thunk_create_file_rva);
    code.put(p, &[0xC3]);
    let file_loader = add_fn(0x200, p + 1);

    // 5. asset_stream (hop 1): `call file_loader; ret`
    p = put_rel32_insn(&mut code, 0x240, &[0xE8], file_loader);
    code.put(p, &[0xC3]);
    let asset_stream = add_fn(0x240, p + 1);

    // 6. input_poll (hop 0 tail jump): `jmp qword ptr [rip + iat_xinput]`
    p = put_rel32_insn(&mut code, 0x300, &[0xFF, 0x25], iat_xinput);
    let input_poll = add_fn(0x300, p);

    // 7. input_load (hop 0 address load): `mov rax, [rip + iat_xinput]; ret`
    p = put_rel32_insn(&mut code, 0x340, &[0x48, 0x8B, 0x05], iat_xinput);
    code.put(p, &[0xC3]);
    let input_load = add_fn(0x340, p + 1);

    // 8. other_only: calls GetCurrentThreadId (ApiCategory::Other)
    p = put_rel32_insn(&mut code, 0x400, &[0xFF, 0x15], iat_get_tid);
    code.put(p, &[0xC3]);
    let other_only = add_fn(0x400, p + 1);

    // 9. Three callers of QueryPerformanceCounter to exercise hub suppression.
    let mut qpc_callers = [0u32; 3];
    for (idx, slot) in qpc_callers.iter_mut().enumerate() {
        let off = 0x500 + idx * 0x40;
        p = put_rel32_insn(&mut code, off, &[0xFF, 0x15], iat_qpc);
        code.put(p, &[0xC3]);
        *slot = add_fn(off, p + 1);
    }

    pdata_entries.sort_by_key(|&(begin, _)| begin);
    for (idx, &(begin, end)) in pdata_entries.iter().enumerate() {
        pdata.put_u32(idx * 12, begin);
        pdata.put_u32(idx * 12 + 4, end);
        pdata.put_u32(idx * 12 + 8, unwind_rva);
    }
    let pdata_size = (pdata_entries.len() * 12) as u32;
    let import_dir_size = ((specs.len() + 1) * 20) as u32;

    let builder = PeBuilder::new()
        .section(".text", SCN_CODE, code.bytes.clone())
        .section(".rdata", SCN_RDATA, rdata.bytes.clone())
        .section(".pdata", SCN_RDATA, pdata.bytes.clone())
        .data_directory(1, rdata_rva, import_dir_size)
        .data_directory(3, pdata_rva, pdata_size);

    let file = builder.build_file();
    let mapped = builder.build_mapped();

    // Simulate a live loaded image where the Windows loader overwrote the IAT slots
    // with runtime pointers while leaving OriginalFirstThunk (ILT) intact.
    let mut rdata_live = rdata.bytes;
    for (idx, &off) in iat_offsets.iter().enumerate() {
        let runtime_ptr = 0x7FF8_CAFE_0000_0000u64 + (idx as u64) * 0x100;
        rdata_live[off..off + 8].copy_from_slice(&runtime_ptr.to_le_bytes());
    }
    let mapped_overwritten_iat = PeBuilder::new()
        .section(".text", SCN_CODE, code.bytes)
        .section(".rdata", SCN_RDATA, rdata_live)
        .section(".pdata", SCN_RDATA, pdata.bytes)
        .data_directory(1, rdata_rva, import_dir_size)
        .data_directory(3, pdata_rva, pdata_size)
        .build_mapped();

    Fixture {
        file,
        mapped,
        mapped_overwritten_iat,
        render_leaf,
        render_mid,
        render_top,
        file_loader,
        asset_stream,
        input_poll,
        input_load,
        other_only,
        qpc_callers,
    }
}

#[test]
fn harvests_all_iat_call_forms_across_file_and_mapped_layouts() {
    let fx = build_fixture();
    let images = [
        PeImage::from_file_bytes(&fx.file).unwrap(),
        PeImage::from_mapped(&fx.mapped, 0x1_4000_0000).unwrap(),
        PeImage::from_mapped(&fx.mapped_overwritten_iat, 0x7FF7_0000_0000).unwrap(),
    ];

    for image in &images {
        let cat = harvest(image);
        assert_eq!(cat.imports.len(), 5);
        let counts = cat.counts();
        assert_eq!(counts.referenced_imports, 5);
        assert_eq!(counts.functions_with_imports, 8);

        let by_sym: BTreeMap<&str, _> = cat
            .imports
            .iter()
            .map(|imp| (imp.symbol.as_str(), imp))
            .collect();

        let d3d = by_sym["D3D12CreateDevice"];
        assert_eq!(d3d.uses.len(), 1);
        assert_eq!(d3d.uses[0].function, Some(Rva(fx.render_leaf)));
        assert_eq!(d3d.uses[0].kind, ImportUseKind::DirectCall);

        let cf = by_sym["CreateFileW"];
        assert_eq!(cf.uses.len(), 1);
        assert_eq!(cf.uses[0].function, Some(Rva(fx.file_loader)));
        assert_eq!(cf.uses[0].kind, ImportUseKind::ThunkCall);

        let xi = by_sym["XInputGetState"];
        assert_eq!(xi.uses.len(), 2);
        assert!(xi
            .uses
            .iter()
            .any(|u| u.function == Some(Rva(fx.input_poll)) && u.kind == ImportUseKind::TailJump));
        assert!(xi.uses.iter().any(
            |u| u.function == Some(Rva(fx.input_load)) && u.kind == ImportUseKind::AddressLoad
        ));
    }
}

#[test]
fn anchor_outward_walks_callers_records_paths_and_suppresses_hubs() {
    let fx = build_fixture();
    let image = PeImage::from_file_bytes(&fx.file).unwrap();
    let cat = harvest(&image);
    let graph = CallGraph::build(&image);

    let report = build_api_anchors(
        &cat,
        &graph,
        &AnchorOptions {
            max_hops: 4,
            max_api_callers: 2,
            max_hop_fanin: 32,
            max_nodes: 256,
            include_other: false,
        },
    );

    assert_eq!(report.schema, API_ANCHORS_SCHEMA);
    assert_eq!(report.counts.referenced_imports, 5);
    assert_eq!(report.counts.boundary_imports, 4);
    assert_eq!(report.counts.suppressed_hubs, 1); // QueryPerformanceCounter (3 callers > 2)
    assert_eq!(report.counts.suppressed_hop_hubs, 0);
    assert_eq!(report.counts.direct_callers, 4); // render_leaf, file_loader, input_poll, input_load
    assert_eq!(report.counts.anchored_functions, 7);

    let by_rva: BTreeMap<u32, _> = report.anchors.iter().map(|h| (h.rva.0, h)).collect();

    // Render chain: render_top -> render_mid -> render_leaf -> D3D12CreateDevice
    assert_eq!(by_rva[&fx.render_leaf].category, ApiCategory::Render);
    assert_eq!(by_rva[&fx.render_leaf].min_hops, 0);
    assert!(by_rva[&fx.render_leaf].path_to_api.is_empty());

    assert_eq!(by_rva[&fx.render_mid].category, ApiCategory::Render);
    assert_eq!(by_rva[&fx.render_mid].min_hops, 1);
    assert_eq!(
        by_rva[&fx.render_mid].path_to_api,
        vec![Rva(fx.render_leaf)]
    );

    assert_eq!(by_rva[&fx.render_top].category, ApiCategory::Render);
    assert_eq!(by_rva[&fx.render_top].min_hops, 2);
    assert_eq!(
        by_rva[&fx.render_top].path_to_api,
        vec![Rva(fx.render_mid), Rva(fx.render_leaf)]
    );

    // File I/O chain via import thunk: asset_stream -> file_loader -> thunk -> CreateFileW
    assert_eq!(by_rva[&fx.file_loader].category, ApiCategory::FileIo);
    assert_eq!(by_rva[&fx.file_loader].min_hops, 0);
    assert_eq!(by_rva[&fx.asset_stream].category, ApiCategory::FileIo);
    assert_eq!(by_rva[&fx.asset_stream].min_hops, 1);
    assert_eq!(
        by_rva[&fx.asset_stream].path_to_api,
        vec![Rva(fx.file_loader)]
    );

    // Input boundary (tail jump + address load)
    assert_eq!(by_rva[&fx.input_poll].category, ApiCategory::Input);
    assert_eq!(by_rva[&fx.input_load].category, ApiCategory::Input);

    // Other and suppressed hub callers excluded
    assert!(!by_rva.contains_key(&fx.other_only));
    for qpc_fn in fx.qpc_callers {
        assert!(!by_rva.contains_key(&qpc_fn));
    }

    // Opting into include_other brings in GetCurrentThreadId.
    let with_other = build_api_anchors(
        &cat,
        &graph,
        &AnchorOptions {
            max_hops: 1,
            max_api_callers: 2,
            max_hop_fanin: 32,
            max_nodes: 256,
            include_other: true,
        },
    );
    assert!(with_other
        .anchors
        .iter()
        .any(|h| h.rva == Rva(fx.other_only)));
}

#[test]
fn harvest_merge_preserves_imports_and_reads_legacy_harvests() {
    let fx = build_fixture();
    let sha = file_sha256(&fx.file);
    let img = PeImage::from_file_bytes(&fx.file).unwrap();
    let full = harvest_image(&img, &sha, "pass 2");

    // Simulate a legacy harvest JSON written before `imports` existed.
    let mut raw = serde_json::to_value(&full).unwrap();
    raw["catalog"].as_object_mut().unwrap().remove("imports");
    let mut legacy: sledgehammer_discover::live::Harvest = serde_json::from_value(raw).unwrap();
    assert!(legacy.catalog.imports.is_empty());

    let added = legacy.merge(full.clone()).unwrap();
    assert_eq!(added.imports, 5);
    assert_eq!(legacy.catalog.imports, full.catalog.imports);
    assert!(legacy.merge(full).unwrap().is_empty());
}

#[test]
fn module_index_offline_run_and_cli_surface_imports_and_api_anchors() {
    let fx = build_fixture();
    let index = ModuleIndex::decode(&fx.file).unwrap();
    assert!(index.functions[&Rva(fx.render_leaf)]
        .origins
        .contains(&Origin::ImportCaller));
    assert!(index.functions[&Rva(fx.file_loader)]
        .origins
        .contains(&Origin::ImportCaller));
    assert!(!index.functions[&Rva(fx.render_top)]
        .origins
        .contains(&Origin::ImportCaller));

    let temp = tempfile::tempdir().unwrap();
    let game_dir = temp.path().join("game");
    let project_dir = temp.path().join("project");
    std::fs::create_dir_all(&game_dir).unwrap();
    let exe_path = game_dir.join("SampleGame.exe");
    std::fs::write(&exe_path, &fx.file).unwrap();

    let mut opts = offline::Options {
        root: game_dir,
        out: project_dir,
        ..Default::default()
    };
    opts.index.exe = Some(exe_path.clone());
    opts.index.exe_only = true;
    let outcome = offline::run(&opts, || false, |_| {}).unwrap();
    assert_eq!(outcome.run.index.imports, 5);

    let counts_bytes = std::fs::read(&outcome.report.counts).unwrap();
    let counts_json: serde_json::Value = serde_json::from_slice(&counts_bytes).unwrap();
    assert_eq!(counts_json["disk"]["imports"], 5);
    assert_eq!(counts_json["kinds"]["import"], 5);

    // Exercise the `api-anchors` CLI on both --exe and --harvest.
    let out_report = temp.path().join("anchors.json");
    let cli = env!("CARGO_BIN_EXE_sledgehammer-discover");
    let exe_out = Command::new(cli)
        .args([
            "api-anchors",
            "--exe",
            exe_path.to_str().unwrap(),
            "--hops",
            "4",
            "--max-callers",
            "2",
            "--out",
            out_report.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        exe_out.status.success(),
        "api-anchors --exe failed: {}",
        String::from_utf8_lossy(&exe_out.stderr)
    );
    let stdout_counts: serde_json::Value = serde_json::from_slice(&exe_out.stdout).unwrap();
    assert_eq!(stdout_counts["referenced_imports"], 5);
    assert_eq!(stdout_counts["suppressed_hubs"], 1);
    assert_eq!(stdout_counts["suppressed_hop_hubs"], 0);
    assert_eq!(stdout_counts["anchored_functions"], 7);
    assert!(stdout_counts.get("anchors").is_none()); // stdout is counts-only

    let saved: ApiAnchorReport =
        serde_json::from_slice(&std::fs::read(&out_report).unwrap()).unwrap();
    assert_eq!(saved.schema, API_ANCHORS_SCHEMA);
    assert_eq!(saved.anchors.len(), 7);

    // Same counts when fed a clean-room in-memory harvest JSON.
    let harvest_path = temp.path().join("harvest.json");
    let sha = file_sha256(&fx.file);
    let mapped_img = PeImage::from_mapped(&fx.mapped_overwritten_iat, 0x7FF7_0000_0000).unwrap();
    let h = harvest_image(&mapped_img, &sha, "in-process");
    std::fs::write(&harvest_path, serde_json::to_vec(&h).unwrap()).unwrap();

    let harv_out = Command::new(cli)
        .args([
            "api-anchors",
            "--harvest",
            harvest_path.to_str().unwrap(),
            "--hops",
            "4",
            "--max-callers",
            "2",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        harv_out.status.success(),
        "api-anchors --harvest failed: {}",
        String::from_utf8_lossy(&harv_out.stderr)
    );
    let harv_counts: serde_json::Value = serde_json::from_slice(&harv_out.stdout).unwrap();
    assert_eq!(harv_counts, stdout_counts);
}

#[test]
fn delay_load_render_imports_and_hop_hub_fanin_cap() {
    let text_rva = section_rva(0);
    let rdata_rva = section_rva(1);
    let pdata_rva = section_rva(2);

    let mut rdata = Blob::data(rdata_rva, 0x1000);
    // Static import: kernel32.dll!WriteFile at DataDirectory[1] (offset 0, 2 descriptors = 40 bytes).
    let mut cursor = 2 * 20;
    cursor = (cursor + 7) & !7;
    let ilt_k32 = cursor;
    cursor += 16;
    let iat_k32 = cursor;
    cursor += 16;
    let hint_write = cursor;
    rdata.put(cursor, &[0, 0]);
    cursor += 2;
    rdata.put(cursor, b"WriteFile\0");
    cursor += 10;
    let dll_k32 = cursor;
    rdata.put(cursor, b"KERNEL32.dll\0");
    cursor += 13;

    rdata.put_u64(ilt_k32, u64::from(rdata_rva + hint_write as u32));
    rdata.put_u64(iat_k32, u64::from(rdata_rva + hint_write as u32));
    rdata.put_u32(0, rdata_rva + ilt_k32 as u32);
    rdata.put_u32(12, rdata_rva + dll_k32 as u32);
    rdata.put_u32(16, rdata_rva + iat_k32 as u32);
    let iat_write_file = rdata_rva + iat_k32 as u32;

    // Delay-load imports (`DataDirectory[13]`): dxgi.dll!CreateDXGIFactory2 and sl.interposer.dll!slInit.
    cursor = (cursor + 7) & !7;
    let delay_dir_off = cursor;
    let delay_specs: &[(&str, &str)] = &[
        ("dxgi.dll", "CreateDXGIFactory2"),
        ("sl.interposer.dll", "slInit"),
    ];
    let delay_dir_size = ((delay_specs.len() + 1) * 32) as u32;
    cursor += delay_dir_size as usize;

    let mut delay_iats = Vec::new();
    for (idx, &(dll, sym)) in delay_specs.iter().enumerate() {
        cursor = (cursor + 7) & !7;
        let int_off = cursor;
        cursor += 16;
        let iat_off = cursor;
        cursor += 16;

        cursor = (cursor + 1) & !1;
        let hint_off = cursor;
        rdata.put(cursor, &[0, 0]);
        cursor += 2;
        rdata.put(cursor, sym.as_bytes());
        cursor += sym.len() + 1;

        let dll_off = cursor;
        rdata.put(cursor, dll.as_bytes());
        cursor += dll.len() + 1;

        rdata.put_u64(int_off, u64::from(rdata_rva + hint_off as u32));
        // Delay IAT starts pointing at a linker `__imp_load_*` stub, never a Hint/Name RVA.
        rdata.put_u64(iat_off, 0x1_4000_9000 + (idx as u64) * 0x20);

        let base = delay_dir_off + idx * 32;
        rdata.put_u32(base, 1); // dlattrRva
        rdata.put_u32(base + 4, rdata_rva + dll_off as u32);
        rdata.put_u32(base + 12, rdata_rva + iat_off as u32);
        rdata.put_u32(base + 16, rdata_rva + int_off as u32);
        delay_iats.push(rdata_rva + iat_off as u32);
    }
    let iat_dxgi = delay_iats[0];
    let iat_sl = delay_iats[1];

    let mut code = Blob::code(text_rva, 0x1000);
    let mut pdata = Blob::data(pdata_rva, 0x400);
    let unwind_rva = pdata.put(0x300, &[1, 0, 0, 0]);
    let mut pdata_entries: Vec<(u32, u32)> = Vec::new();
    let mut add_fn = |start_off: usize, end_off: usize| -> u32 {
        let begin = text_rva + start_off as u32;
        let end = text_rva + end_off as u32;
        pdata_entries.push((begin, end));
        begin
    };

    // Un-unwound delay-load thunk for sl.interposer!slInit.
    let sl_thunk_rva = text_rva + 0x40;
    put_rel32_insn(&mut code, 0x40, &[0xFF, 0x25], iat_sl);

    // 1. dxgi_init -> delay-load call [rip + iat_dxgi]
    let mut p = put_rel32_insn(&mut code, 0x100, &[0xFF, 0x15], iat_dxgi);
    code.put(p, &[0xC3]);
    let dxgi_init = add_fn(0x100, p + 1);

    // 2. render_loop (hop 1) -> call dxgi_init
    p = put_rel32_insn(&mut code, 0x140, &[0xE8], dxgi_init);
    code.put(p, &[0xC3]);
    let render_loop = add_fn(0x140, p + 1);

    // 3. sl_boot (hop 0 via delay-load thunk) -> call sl_thunk_rva
    p = put_rel32_insn(&mut code, 0x180, &[0xE8], sl_thunk_rva);
    code.put(p, &[0xC3]);
    let sl_boot = add_fn(0x180, p + 1);

    // 4. log_wrapper (hop 0) -> calls WriteFile directly; will have 4 callers (> max_hop_fanin=2).
    p = put_rel32_insn(&mut code, 0x200, &[0xFF, 0x15], iat_write_file);
    code.put(p, &[0xC3]);
    let log_wrapper = add_fn(0x200, p + 1);

    let mut log_callers = [0u32; 4];
    for (idx, slot) in log_callers.iter_mut().enumerate() {
        let off = 0x300 + idx * 0x40;
        p = put_rel32_insn(&mut code, off, &[0xE8], log_wrapper);
        code.put(p, &[0xC3]);
        *slot = add_fn(off, p + 1);
    }

    // Grandparent calling log_callers[0] (hop 2 if uncapped, excluded when log_wrapper is capped).
    p = put_rel32_insn(&mut code, 0x500, &[0xE8], log_callers[0]);
    code.put(p, &[0xC3]);
    let log_grandparent = add_fn(0x500, p + 1);

    pdata_entries.sort_by_key(|&(begin, _)| begin);
    for (idx, &(begin, end)) in pdata_entries.iter().enumerate() {
        pdata.put_u32(idx * 12, begin);
        pdata.put_u32(idx * 12 + 4, end);
        pdata.put_u32(idx * 12 + 8, unwind_rva);
    }

    let builder = PeBuilder::new()
        .section(".text", SCN_CODE, code.bytes)
        .section(".rdata", SCN_RDATA, rdata.bytes)
        .section(".pdata", SCN_RDATA, pdata.bytes)
        .data_directory(1, rdata_rva, 40)
        .data_directory(3, pdata_rva, (pdata_entries.len() * 12) as u32)
        .data_directory(13, rdata_rva + delay_dir_off as u32, delay_dir_size);

    let file = builder.build_file();
    let mapped = builder.build_mapped();

    for img in [
        PeImage::from_file_bytes(&file).unwrap(),
        PeImage::from_mapped(&mapped, 0x1_4000_0000).unwrap(),
    ] {
        let cat = harvest(&img);
        let graph = CallGraph::build(&img);
        assert_eq!(cat.imports.len(), 3);

        // With max_hop_fanin = 2, log_wrapper (4 callers) is kept as a hub_capped anchor
        // without expanding into log_callers/log_grandparent, while render_loop still expands.
        let capped = build_api_anchors(
            &cat,
            &graph,
            &AnchorOptions {
                max_hops: 4,
                max_api_callers: 64,
                max_hop_fanin: 2,
                max_nodes: 256,
                include_other: false,
            },
        );
        assert_eq!(capped.counts.referenced_imports, 3);
        assert_eq!(capped.counts.boundary_imports, 3);
        assert_eq!(capped.counts.suppressed_hubs, 0);
        assert_eq!(capped.counts.suppressed_hop_hubs, 1);
        assert_eq!(capped.counts.anchored_functions, 4); // dxgi_init, sl_boot, log_wrapper, render_loop
        assert_eq!(
            capped.counts.by_category.get(&ApiCategory::Render),
            Some(&3)
        );
        assert_eq!(
            capped.counts.by_category.get(&ApiCategory::FileIo),
            Some(&1)
        );

        let by_rva: BTreeMap<u32, _> = capped.anchors.iter().map(|h| (h.rva.0, h)).collect();
        assert!(by_rva[&log_wrapper].hub_capped);
        assert!(!by_rva[&dxgi_init].hub_capped);
        assert_eq!(by_rva[&render_loop].category, ApiCategory::Render);
        assert_eq!(by_rva[&sl_boot].category, ApiCategory::Render);
        for lc in log_callers {
            assert!(!by_rva.contains_key(&lc));
        }
        assert!(!by_rva.contains_key(&log_grandparent));

        // Disabling max_hop_fanin (0) lets log_wrapper expand into all 5 callers/grandparent.
        let uncapped = build_api_anchors(
            &cat,
            &graph,
            &AnchorOptions {
                max_hops: 4,
                max_api_callers: 64,
                max_hop_fanin: 0,
                max_nodes: 256,
                include_other: false,
            },
        );
        assert_eq!(uncapped.counts.suppressed_hop_hubs, 0);
        assert_eq!(uncapped.counts.anchored_functions, 9);
    }

    // Exercise `--max-hop-fanin` via the CLI.
    let temp = tempfile::tempdir().unwrap();
    let exe_path = temp.path().join("DelayGame.exe");
    std::fs::write(&exe_path, &file).unwrap();
    let cli = env!("CARGO_BIN_EXE_sledgehammer-discover");
    let out = Command::new(cli)
        .args([
            "api-anchors",
            "--exe",
            exe_path.to_str().unwrap(),
            "--hops",
            "4",
            "--max-hop-fanin",
            "2",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "api-anchors --max-hop-fanin failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let counts: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(counts["suppressed_hop_hubs"], 1);
    assert_eq!(counts["anchored_functions"], 4);
    assert_eq!(counts["by_category"]["render"], 3);
}
