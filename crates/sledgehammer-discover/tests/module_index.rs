//! File-only indexing and exact search on generated PE images.

use sledgehammer_discover::module_index::{ModuleIndex, Origin};
use sledgehammer_scan::testing::{
    call_graph_game, section_rva, Blob, PeBuilder, DEFAULT_IMAGE_BASE, SCN_CODE, SCN_RDATA,
};
use sledgehammer_scan::Rva;

#[test]
fn file_layout_and_module_identity_survive_a_round_trip() {
    let fx = call_graph_game();
    let index = ModuleIndex::decode(&fx.file).unwrap();
    assert_eq!(index.harvest.taken, "disk");
    index.harvest.check(&index.sha256).unwrap();
    assert_eq!(index.functions.len(), fx.f.len());
    let origins = |i: usize| &index.functions[&Rva(fx.f[i])].origins;
    assert!(origins(0).contains(&Origin::DirectTarget));
    assert!(origins(0).contains(&Origin::RegistryTarget));
    assert!(origins(8).contains(&Origin::StringOwner));
    assert!(origins(8).contains(&Origin::Caller));
    assert!(origins(10).contains(&Origin::GlobalUser));
    assert!(origins(11).contains(&Origin::VtableSlot));
    assert_eq!(index.search("game::Actor::vf0")[0].rva, Rva(fx.f[11]));
    assert!(index.search("NATIVE").is_empty());
    assert!(index.search("native_3").is_empty());

    let bytes = serde_json::to_vec(&index).unwrap();
    let cached: ModuleIndex = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(index, cached);
    let mut changed = fx.file;
    changed.push(0);
    let other = ModuleIndex::decode(&changed).unwrap();
    let first = &cached.search("NATIVE_3")[0];
    let second = &other.search("NATIVE_3")[0];
    assert!(!first.uncertain);
    assert_eq!(first.rva, second.rva);
    assert_ne!(first.module_sha256, second.module_sha256);
}

#[test]
fn an_isolated_unwind_range_is_still_indexed() {
    let start = section_rva(0);
    let mut pdata = Blob::data(section_rva(1), 16);
    pdata.put_u32(0, start);
    pdata.put_u32(4, start + 8);
    pdata.put_u32(8, pdata.rva + 12);
    pdata.put_u32(12, 1);
    let file = PeBuilder::new()
        .section(".text", SCN_CODE, Blob::code(start, 8).bytes)
        .data_directory(3, pdata.rva, 12)
        .section(".pdata", SCN_RDATA, pdata.bytes)
        .build_file();
    let index = ModuleIndex::decode(&file).unwrap();
    assert!(index.harvest.call_graph().functions().is_empty());
    assert_eq!(index.functions.len(), 1);
    assert!(index.functions[&Rva(start)]
        .origins
        .contains(&Origin::Unwind));
}

#[test]
fn keep_alternate_names_and_all_targets_with_unknown_boundaries() {
    let text = Blob::code(section_rva(0), 256);
    let mut data = Blob::data(section_rva(1), 512);
    for i in 0..8 {
        let label = format!("NAME_{}", i.max(1));
        let name = data.put_cstr(16 * i, &label);
        let target = text.rva + 16 * (i as u32).min(6);
        data.put_u64(256 + 16 * i, DEFAULT_IMAGE_BASE + u64::from(name));
        data.put_u64(264 + 16 * i, DEFAULT_IMAGE_BASE + u64::from(target));
    }
    let file = PeBuilder::new()
        .section(".text", SCN_CODE, text.bytes)
        .section(".rdata", SCN_RDATA, data.bytes)
        .build_file();
    let index = ModuleIndex::decode(&file).unwrap();
    let hits = index.search("NAME_1");
    assert_eq!(hits.len(), 2);
    assert!(hits[0].rva < hits[1].rva);
    assert!(hits.iter().all(|hit| hit.uncertain));
    assert_eq!(index.search("NAME_6")[0].rva, index.search("NAME_7")[0].rva);
}

#[test]
fn malformed_modules_fail_before_harvesting() {
    assert!(ModuleIndex::decode(b"not an image").is_err());
    let file = PeBuilder::new()
        .section(".text", SCN_CODE, vec![0; 8])
        .data_directory(3, section_rva(0), u32::MAX)
        .build_file();
    assert!(ModuleIndex::decode(&file).is_err());
}
