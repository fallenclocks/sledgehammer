//! Synthetic table layouts with and without a reference from code.
use sledgehammer_discover::catalog::{harvest, Catalog, EntryName, RegistryShape};
use sledgehammer_scan::testing::{
    section_rva, Blob, PeBuilder, DEFAULT_IMAGE_BASE, SCN_CODE, SCN_RDATA,
};
use sledgehammer_scan::{PeImage, Rva};

const HASH: u32 = 0x895a_65e0;

fn fixture(
    width: usize,
    hashed: bool,
    rows: usize,
    consume: bool,
    edit: impl FnOnce(&mut Blob),
) -> Catalog {
    let mut code = Blob::code(section_rva(0), 0x1000);
    let mut data = Blob::data(section_rva(1), 0x1000);
    if consume {
        code.put_lea_rcx(0, data.rva);
        code.put_call(7, code.rva + 0x80);
        code.put(12, &[0xc3]);
        code.put(0x80, &[0xc3]);
    }
    for i in 0..rows {
        let target = code.put(0x100 + i * 16, &[0xc3]);
        let name = data.put_cstr(0x800 + i * 32, &format!("entry_{i}"));
        let offset = 2 * width * i;
        let hash = HASH + i as u32;
        if width == 4 {
            data.put_u32(offset, if hashed { hash } else { name });
            data.put_u32(offset + 4, target);
        } else {
            let key = if hashed {
                u64::from(hash) << 32 | u64::from(hash)
            } else {
                DEFAULT_IMAGE_BASE + u64::from(name)
            };
            data.put_u64(offset, key);
            data.put_u64(offset + 8, DEFAULT_IMAGE_BASE + u64::from(target));
        }
    }
    edit(&mut data);
    let bytes = PeBuilder::new()
        .section(".text", SCN_CODE, code.bytes)
        .section(".rdata", SCN_RDATA, data.bytes)
        .build_file();
    harvest(&PeImage::from_file_bytes(&bytes).unwrap())
}

#[test]
fn referenced_small_tables_use_a_single_layout_and_key_kind() {
    for width in [4, 8] {
        for hashed in [false, true] {
            let catalog = fixture(width, hashed, 4, true, |_| {});
            assert_eq!(
                catalog.registries.len(),
                1,
                "width={width}, hashed={hashed}"
            );
            let table = &catalog.registries[0];
            assert_eq!(
                table.shape,
                RegistryShape::PointerTable {
                    start: Rva(section_rva(1)),
                    stride: 2 * width as u32,
                    name_offset: 0,
                    target_offset: width as u32,
                }
            );
            assert_eq!(table.entries.len(), 4);
            let expected = match (hashed, width) {
                (false, _) => EntryName::Text("entry_3".into()),
                (true, 4) => EntryName::Hash(u64::from(HASH + 3)),
                _ => EntryName::Hash(u64::from(HASH + 3) * 0x1_0000_0001),
            };
            assert_eq!(table.entries[3].name, expected);
            assert_eq!(table.entries[3].target, Rva(section_rva(0) + 0x130));
            assert!(fixture(width, hashed, 4, false, |_| {})
                .registries
                .is_empty());
        }
    }
}

#[test]
fn weak_or_mixed_rows_do_not_promote_a_small_table() {
    for catalog in [
        fixture(4, true, 4, true, |data| data.put_u32(0, HASH + 1)),
        fixture(4, true, 4, true, |data| data.put_u32(8, data.rva + 0x820)),
        fixture(4, true, 4, true, |data| data.put_u32(12, data.rva)),
        fixture(4, true, 4, true, |data| data.put_u32(8, 7)),
        fixture(8, true, 4, true, |data| {
            data.put_u64(0, DEFAULT_IMAGE_BASE + u64::from(data.rva))
        }),
    ] {
        assert!(catalog.registries.is_empty());
    }
}

#[test]
fn ordinary_long_text_table_is_reported_once() {
    for consume in [true, false] {
        let catalog = fixture(8, false, 8, consume, |_| {});
        assert_eq!(catalog.registries.len(), 1);
        assert_eq!(catalog.registries[0].entries.len(), 8);
    }
}

#[test]
fn adjacent_referenced_tables_keep_equal_hashes_separate() {
    let mut code = Blob::code(section_rva(0), 0x1000);
    let mut data = Blob::data(section_rva(1), 0x1000);
    code.put(0x80, &[0xc3]);
    for table in [0, 1] {
        code.put_lea_rcx(table * 12, data.rva + table as u32 * 32);
        code.put_call(table * 12 + 7, code.rva + 0x80);
        for row in 0..4 {
            let offset = table * 32 + row * 8;
            let target = code.put(0x100 + offset, &[0xc3]);
            data.put_u32(offset, HASH + row as u32);
            data.put_u32(offset + 4, target);
        }
    }
    let bytes = PeBuilder::new()
        .section(".text", SCN_CODE, code.bytes)
        .section(".rdata", SCN_RDATA, data.bytes)
        .build_file();
    let catalog = harvest(&PeImage::from_file_bytes(&bytes).unwrap());
    assert_eq!(catalog.registries.len(), 2);
    let first = &catalog.registries[0];
    let second = &catalog.registries[1];
    assert_ne!(first.shape, second.shape);
    assert_eq!(first.entries[0].name, second.entries[0].name);
    assert_ne!(first.entries[0].target, second.entries[0].target);
    assert_eq!(first.entries.len(), 4);
    assert_eq!(second.entries.len(), 4);
}

#[test]
fn separate_consumers_split_adjacent_text_tables_and_ignore_overwritten_arguments() {
    let mut code = Blob::code(section_rva(0), 0x1000);
    let mut data = Blob::data(section_rva(1), 0x1000);
    for table in 0..3 {
        let start = table * 20;
        code.put_lea_rcx(start, data.rva + table as u32 * 64);
        if table == 2 {
            code.put(start + 7, &[0x31, 0xc9]); // xor ecx, ecx
            code.put_call(start + 9, code.rva + 0x80);
        } else {
            code.put_call(start + 7, code.rva + 0x80);
        }
        for row in 0..4 {
            let offset = table * 64 + row * 16;
            let name = data.put_cstr(0x800 + row * 32, &format!("entry_{row}"));
            let handler = code.put(0x100 + offset, &[0xc3]);
            data.put_u64(offset, DEFAULT_IMAGE_BASE + u64::from(name));
            data.put_u64(offset + 8, DEFAULT_IMAGE_BASE + u64::from(handler));
        }
    }
    let bytes = PeBuilder::new()
        .section(".text", SCN_CODE, code.bytes)
        .section(".rdata", SCN_RDATA, data.bytes)
        .build_file();
    let catalog = harvest(&PeImage::from_file_bytes(&bytes).unwrap());
    assert_eq!(catalog.registries.len(), 2);
    assert!(catalog.registries.iter().all(|r| r.entries.len() == 4));
}
