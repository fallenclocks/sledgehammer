//! Harvester tests on a synthetic image with every registry shape.

use sledgehammer_discover::catalog::{harvest, EntryName, RegistryShape, CATALOG_FORMAT};
use sledgehammer_scan::testing::{
    section_rva, Blob, PeBuilder, DEFAULT_IMAGE_BASE, SCN_CODE, SCN_RDATA,
};
use sledgehammer_scan::{PeImage, Rva};

const FUNCS: usize = 12;

/// Code: `FUNCS` small functions at 0x100 * (i + 1), a registration function at 0x10,
/// a string registration routine at 0x2000 and a hashed one at 0x3000.
/// Data: names, a 24-byte pointer table and an RTTI vtable.
fn image() -> Vec<u8> {
    let mut code = Blob::code(section_rva(0), 0x4000);
    let mut data = Blob::data(section_rva(1), 0x2000);

    let code_rva = code.rva;
    let func = |i: usize| code_rva + 0x100 * (i as u32 + 1);
    let register = code.rva + 0x10;
    code.put(0x10, &[0xC3]);
    for i in 0..FUNCS {
        code.put(0x100 * (i + 1), &[0x31, 0xC0, 0xC3]);
    }

    // Names in data.
    let names: Vec<u32> = (0..FUNCS)
        .map(|i| data.put_cstr(0x40 * i, &format!("native_{i:02}")))
        .collect();

    // Call sites: lea rcx, name; lea rdx, func; call register.
    let mut at = 0x2000;
    for (i, &name) in names.iter().enumerate() {
        code.put_lea_rcx(at, name);
        let insn = code.rva + at as u32 + 7;
        let disp = i64::from(func(i)) - (i64::from(insn) + 7);
        let mut lea_rdx = vec![0x48, 0x8D, 0x15];
        lea_rdx.extend_from_slice(&(disp as i32).to_le_bytes());
        code.put(at + 7, &lea_rdx);
        code.put_call(at + 14, register);
        at += 19;
    }

    // Hashed call sites: mov rcx, imm64; lea rdx, func; call register2.
    let register2 = code.rva + 0x20;
    code.put(0x20, &[0xC3]);
    let mut at = 0x3000;
    for i in 0..FUNCS {
        let hash = 0xA5A5_0000_0000_0000u64 | (i as u64 * 0x1_0001);
        let mut mov = vec![0x48, 0xB9];
        mov.extend_from_slice(&hash.to_le_bytes());
        code.put(at, &mov);
        let insn = code.rva + at as u32 + 10;
        let disp = i64::from(func(i)) - (i64::from(insn) + 7);
        let mut lea_rdx = vec![0x48, 0x8D, 0x15];
        lea_rdx.extend_from_slice(&(disp as i32).to_le_bytes());
        code.put(at + 10, &lea_rdx);
        code.put_call(at + 17, register2);
        at += 22;
    }

    // Pointer table at 0x800: { name*, flags, func* } x FUNCS.
    for (i, &name) in names.iter().enumerate() {
        let e = 0x800 + 24 * i;
        data.put_u64(e, DEFAULT_IMAGE_BASE + u64::from(name));
        data.put_u64(e + 8, 7);
        data.put_u64(e + 16, DEFAULT_IMAGE_BASE + u64::from(func(i)));
    }

    data.put_rtti_vtable(
        0x1000,
        DEFAULT_IMAGE_BASE,
        ".?AVActor@game@@",
        &[func(0), func(1)],
    );

    PeBuilder::new()
        .section(".text", SCN_CODE, code.bytes)
        .section(".rdata", SCN_RDATA, data.bytes)
        .build_file()
}

#[test]
fn harvest_finds_classes_strings_and_all_registry_shapes() {
    let bytes = image();
    let pe = PeImage::from_file_bytes(&bytes).unwrap();
    let catalog = harvest(&pe);
    assert_eq!(catalog.format, CATALOG_FORMAT);

    assert!(catalog.classes.iter().any(|c| c.name == "game::Actor"));

    // Every name is referenced once, by the call-site routine.
    let native_strings: Vec<_> = catalog
        .strings
        .iter()
        .filter(|s| s.text.starts_with("native_"))
        .collect();
    assert_eq!(native_strings.len(), FUNCS);
    assert!(native_strings.iter().all(|s| s.uses.len() == 1));

    let table = catalog
        .registries
        .iter()
        .find(|r| matches!(r.shape, RegistryShape::PointerTable { .. }))
        .expect("pointer table");
    let RegistryShape::PointerTable {
        start,
        stride,
        name_offset,
        target_offset,
    } = table.shape
    else {
        unreachable!()
    };
    assert_eq!(start, Rva(section_rva(1) + 0x800));
    assert_eq!((stride, name_offset, target_offset), (24, 0, 16));
    assert_eq!(table.entries.len(), FUNCS);
    assert_eq!(table.entries[3].name, EntryName::Text("native_03".into()));
    assert_eq!(table.entries[3].target, Rva(section_rva(0) + 0x400));

    let calls: Vec<_> = catalog
        .registries
        .iter()
        .filter(|r| matches!(r.shape, RegistryShape::CallSites { .. }))
        .collect();
    assert_eq!(calls.len(), 2, "{calls:#?}");
    let text = calls.iter().find(|r| !r.hashed()).unwrap();
    assert_eq!(
        text.shape,
        RegistryShape::CallSites {
            function: Rva(section_rva(0) + 0x10)
        }
    );
    assert_eq!(text.entries.len(), FUNCS);
    assert_eq!(text.entries[5].name, EntryName::Text("native_05".into()));
    assert_eq!(text.entries[5].target, Rva(section_rva(0) + 0x600));
    let hashed = calls.iter().find(|r| r.hashed()).unwrap();
    assert_eq!(hashed.entries.len(), FUNCS);
    assert_eq!(hashed.entries[2].target, Rva(section_rva(0) + 0x300));

    let counts = catalog.counts();
    assert_eq!(counts.registries, 3);
    assert_eq!(counts.hashed_registries, 1);
    assert_eq!(counts.registry_entries, 3 * FUNCS);
    assert_eq!(counts.functions_named_by_registries, FUNCS);
    assert!(counts.classes >= 1);

    // Round-trips through JSON.
    let json = serde_json::to_string(&catalog).unwrap();
    let back: sledgehammer_discover::catalog::Catalog = serde_json::from_str(&json).unwrap();
    assert_eq!(back, catalog);
}

#[test]
fn short_runs_are_not_registries() {
    let mut code = Blob::code(section_rva(0), 0x1000);
    let mut data = Blob::data(section_rva(1), 0x1000);
    code.put(0x100, &[0xC3]);
    for i in 0..4 {
        let name = data.put_cstr(0x20 * i, &format!("cmd_{i}"));
        data.put_u64(0x800 + 16 * i, DEFAULT_IMAGE_BASE + u64::from(name));
        data.put_u64(
            0x808 + 16 * i,
            DEFAULT_IMAGE_BASE + u64::from(code.rva + 0x100),
        );
    }
    let bytes = PeBuilder::new()
        .section(".text", SCN_CODE, code.bytes)
        .section(".rdata", SCN_RDATA, data.bytes)
        .build_file();
    let catalog = harvest(&PeImage::from_file_bytes(&bytes).unwrap());
    assert!(catalog.registries.is_empty());
}
