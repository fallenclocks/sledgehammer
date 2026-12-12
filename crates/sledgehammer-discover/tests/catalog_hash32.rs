//! 32-bit hash registries and UTF-16 strings in the catalog.

use sledgehammer_discover::catalog::{harvest, EntryName, RegistryShape};
use sledgehammer_scan::pe::PeImage;
use sledgehammer_scan::testing::{section_rva, Blob, PeBuilder, SCN_CODE, SCN_DATA, SCN_RDATA};

#[test]
fn hash32_call_sites_and_wide_strings() {
    let mut text = Blob::code(section_rva(0), 0x2000);
    let mut rdata = Blob::data(section_rva(1), 0x200);
    let data = Blob::data(section_rva(2), 0x100);
    let register = text.rva + 0x1800;
    text.put(0x1800, &[0xC3]);
    let handlers: Vec<u32> = (0..10).map(|i| text.rva + 0x1000 + 0x40 * i).collect();
    for &h in &handlers {
        text.put((h - text.rva) as usize, &[0xC3]);
    }
    // A wide string: L"textures\\ped.dds".
    let wide: Vec<u8> = "textures\\ped.dds"
        .encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect();
    let wide_rva = rdata.put(0x10, &wide);
    // The init function: ten registrations `mov ecx, hash; lea rdx, [handler]; call R`,
    // plus one small constant that is not a hash.
    let mut at = 0x100usize;
    for (i, &h) in handlers.iter().enumerate() {
        let hash: u32 = 0x9E37_79B1u32.wrapping_mul(i as u32 + 1) | 0x0100_0000;
        let mut b = vec![0xB9];
        b.extend_from_slice(&hash.to_le_bytes());
        text.put(at, &b);
        at += 5;
        let insn = text.rva + at as u32;
        let disp = (i64::from(h) - i64::from(insn + 7)) as i32;
        let mut b = vec![0x48, 0x8D, 0x15];
        b.extend_from_slice(&disp.to_le_bytes());
        text.put(at, &b);
        at += 7;
        text.put_call(at, register);
        at += 5;
    }
    text.put_lea_rcx(at, wide_rva);
    at += 7;
    text.put(at, &[0xB9, 0x10, 0x00, 0x00, 0x00, 0xC3]); // mov ecx, 16; ret

    let file = PeBuilder::new()
        .section(".text", SCN_CODE, text.bytes)
        .section(".rdata", SCN_RDATA, rdata.bytes)
        .section(".data", SCN_DATA, data.bytes)
        .build_file();
    let image = PeImage::from_file_bytes(&file).unwrap();
    let cat = harvest(&image);

    let reg = cat
        .registries
        .iter()
        .find(
            |r| matches!(r.shape, RegistryShape::CallSites { function } if function.0 == register),
        )
        .expect("the 32-bit hash registry");
    assert_eq!(reg.entries.len(), 10);
    assert!(reg.hashed());
    assert!(reg
        .entries
        .iter()
        .all(|e| matches!(e.name, EntryName::Hash(h) if h <= u64::from(u32::MAX))));
    assert_eq!(reg.entries[0].target.0, handlers[0]);

    let s = cat
        .strings
        .iter()
        .find(|s| s.rva.0 == wide_rva)
        .expect("the wide string");
    assert_eq!(s.text, "textures\\ped.dds");
    assert!(s.wide);
    assert_eq!(s.uses.len(), 1);
}
