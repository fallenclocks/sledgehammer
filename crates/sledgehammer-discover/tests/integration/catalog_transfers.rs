//! Generated x64 registration sites, independent of compiler optimization.
use sledgehammer_discover::catalog::{
    harvest, Catalog, EntryName, RegistryEntry, RegistryShape, TransferKind, Uncertainty,
};
use sledgehammer_scan::testing::{section_rva, Blob, PeBuilder, SCN_CODE, SCN_RDATA};
use sledgehammer_scan::{PeImage, Rva};

const START: u32 = section_rva(0) + 0x100;
const REGISTRAR: u32 = section_rva(0) + 0x800;
const KEY: u32 = 0xA55A_0000;

fn handler(i: u32) -> u32 {
    section_rva(0) + 0x900 + i * 16
}

fn relative(code: &mut Vec<u8>, opcode: &[u8], target: u32) {
    code.extend_from_slice(opcode);
    let next = START + code.len() as u32 + 4;
    code.extend_from_slice(&target.wrapping_sub(next).to_le_bytes());
}

fn arguments(code: &mut Vec<u8>, i: u32) {
    code.push(0xB9); // mov ecx, key
    code.extend_from_slice(&(KEY + i).to_le_bytes());
    relative(code, &[0x48, 0x8D, 0x15], handler(i)); // lea rdx, handler
}

/// Establish the argument positions with eight distinct direct calls. The last
/// block is supplied by the test. Its end defines the runtime function boundary.
fn catalog(last: impl FnOnce(&mut Vec<u8>)) -> Catalog {
    fixture(last, false)
}

fn fixture(last: impl FnOnce(&mut Vec<u8>), stray_branch: bool) -> Catalog {
    let mut code = Vec::new();
    for i in 0..8 {
        arguments(&mut code, i);
        relative(&mut code, &[0xE8], REGISTRAR);
    }
    last(&mut code);
    let mut text = Blob::code(section_rva(0), 0x1000);
    text.put((START - text.rva) as usize, &code);
    text.put((REGISTRAR - text.rva) as usize, &[0xC3]);
    for i in 0..9 {
        text.put((handler(i) - text.rva) as usize, &[0xC3]);
    }
    if stray_branch {
        // Linear decoding between runtime ranges can interpret padding or
        // embedded data as a jump into the middle of the second registration.
        let mut gap = vec![0xE9];
        gap.extend_from_slice(&(START + 17 + 5 - (text.rva + 5)).to_le_bytes());
        text.put(0, &gap);
    }
    let mut pdata = Blob::data(section_rva(1), 0x100);
    pdata.put_u32(0, START);
    pdata.put_u32(4, START + code.len() as u32);
    let unwind = pdata.put(0x40, &[1, 0, 0, 0]);
    pdata.put_u32(8, unwind);
    let file = PeBuilder::new()
        .data_directory(3, pdata.rva, 12)
        .section(".text", SCN_CODE, text.bytes)
        .section(".pdata", SCN_RDATA, pdata.bytes)
        .build_file();
    let image = PeImage::from_file_bytes(&file).unwrap();
    harvest(&image)
}

fn entries(last: impl FnOnce(&mut Vec<u8>)) -> Vec<RegistryEntry> {
    catalog(last)
        .registries
        .into_iter()
        .find(|r| {
            r.shape
                == RegistryShape::CallSites {
                    function: Rva(REGISTRAR),
                }
        })
        .expect("the eight direct calls establish a registrar")
        .entries
}

fn check_ninth(rows: &[RegistryEntry]) {
    assert_eq!(rows.len(), 9);
    assert_eq!(rows[8].name, EntryName::Hash(u64::from(KEY + 8)));
    assert_eq!(rows[8].target, Rva(handler(8)));
}

#[test]
fn terminal_jump_to_established_registrar_keeps_the_last_entry() {
    check_ninth(&entries(|code| {
        arguments(code, 8);
        relative(code, &[0xE9], REGISTRAR);
    }));
}

#[test]
fn copies_and_stack_reload_beat_nearer_unrelated_constants() {
    check_ninth(&entries(|code| {
        code.push(0xB8); // mov eax, key
        code.extend_from_slice(&(KEY + 8).to_le_bytes());
        code.extend_from_slice(&[0x89, 0xC1]); // mov ecx, eax
        relative(code, &[0x48, 0x8D, 0x05], handler(8)); // lea rax, handler
        code.extend_from_slice(&[0x48, 0x89, 0x44, 0x24, 0x20]); // mov [rsp+32], rax
        relative(code, &[0x48, 0x8D, 0x05], handler(0)); // unrelated code pointer
        code.extend_from_slice(&[0x48, 0x8B, 0x54, 0x24, 0x20]); // mov rdx, [rsp+32]
        code.extend_from_slice(&[0x41, 0xB8, 0xAB, 0xCD, 0x12, 0x34]); // mov r8d, decoy
        relative(code, &[0xE8], REGISTRAR);
        code.push(0xC3);
    }));
}

#[test]
fn clobbered_handler_is_not_a_registration() {
    let rows = entries(|code| {
        arguments(code, 8);
        code.extend_from_slice(&[0x31, 0xD2]); // xor edx, edx
        relative(code, &[0xE8], REGISTRAR);
        code.push(0xC3);
    });
    assert_eq!(rows.len(), 8);
}

#[test]
fn branch_disagreement_does_not_pick_the_fallthrough_key() {
    let rows = entries(|code| {
        arguments(code, 8);
        code.extend_from_slice(&[0x75, 5, 0xB9]); // jne call; mov ecx, another key
        code.extend_from_slice(&(KEY + 9).to_le_bytes());
        relative(code, &[0xE8], REGISTRAR);
        code.push(0xC3);
    });
    assert_eq!(rows.len(), 8);
}

#[test]
fn internal_jump_is_not_a_tail_registration() {
    let rows = entries(|code| {
        arguments(code, 8);
        // Same instructions as the successful tail case, except that the
        // registrar label now lies inside this runtime function.
        relative(code, &[0xE9], REGISTRAR);
        code.resize((REGISTRAR - START) as usize, 0x90);
        code.push(0xC3);
    });
    assert_eq!(rows.len(), 8);
}

#[test]
fn site_evidence_preserves_both_origins_and_indirect_alternatives() {
    let cat = catalog(|code| {
        arguments(code, 8);
        relative(code, &[0x48, 0x8d, 0x05], REGISTRAR);
        code.extend_from_slice(&[0xff, 0xd0]); // call rax
        arguments(code, 8);
        relative(code, &[0xe9], REGISTRAR);
    });
    let sites = cat.registration_sites.unwrap();
    assert_eq!(sites.len(), 10);
    assert_eq!(sites[8].transfer, TransferKind::Indirect);
    assert_eq!(sites[8].uncertainty, Some(Uncertainty::IndirectTarget));
    assert_eq!(cat.registries[0].entries.len(), 9);
    let tail = &sites[9];
    assert_eq!(tail.transfer, TransferKind::Tail);
    assert_eq!(tail.caller, Some(Rva(START)));
    assert_eq!(tail.registrar, Rva(REGISTRAR));
    assert_eq!(tail.width, Some(32));
    assert_eq!(tail.key_source, Some(Rva(tail.site.0 - 12)));
    assert_eq!(tail.handler_source, Some(Rva(tail.site.0 - 7)));
    assert_eq!(tail.target, Some(Rva(handler(8))));
    assert_eq!(tail.uncertainty, None);
}

#[test]
fn unowned_bytes_do_not_split_an_unrelated_runtime_function() {
    let cat = fixture(|code| code.push(0xc3), true);
    assert_eq!(cat.registries.len(), 1);
    assert_eq!(cat.registries[0].entries.len(), 8);
}

/// MSVC's dynamic initializers: leaf thunks with no unwind data that set up the
/// arguments and tail-jump to the registrar, padded with int3. No direct call
/// exists to learn the argument positions from.
fn thunks(between: &[u8]) -> Catalog {
    let base = section_rva(0) + 0x100;
    let mut text = Blob::code(section_rva(0), 0x1000);
    for i in 0..9u32 {
        let at = base + i * 32;
        let mut code = between.to_vec();
        code.push(0xB9); // mov ecx, key
        code.extend_from_slice(&(KEY + i).to_le_bytes());
        code.extend_from_slice(&[0x48, 0x8D, 0x15]); // lea rdx, handler
        let next = at + code.len() as u32 + 4;
        code.extend_from_slice(&handler(i).wrapping_sub(next).to_le_bytes());
        code.push(0xE9); // jmp registrar
        let next = at + code.len() as u32 + 4;
        code.extend_from_slice(&REGISTRAR.wrapping_sub(next).to_le_bytes());
        code.resize(32, 0xCC);
        text.put((at - text.rva) as usize, &code);
    }
    text.put((base - 16 - text.rva) as usize, &[0xCC; 16]);
    text.put((REGISTRAR - text.rva) as usize, &[0xC3]);
    for i in 0..9 {
        text.put((handler(i) - text.rva) as usize, &[0xC3]);
    }
    let file = PeBuilder::new()
        .section(".text", SCN_CODE, text.bytes)
        .build_file();
    harvest(&PeImage::from_file_bytes(&file).unwrap())
}

#[test]
fn initializer_thunks_without_unwind_data_are_registrations() {
    let cat = thunks(&[]);
    let reg = cat
        .registries
        .iter()
        .find(|r| {
            r.shape
                == RegistryShape::CallSites {
                    function: Rva(REGISTRAR),
                }
        })
        .expect("nine thunks establish a registrar");
    assert_eq!(reg.entries.len(), 9);
    assert_eq!(reg.entries[3].name, EntryName::Hash(u64::from(KEY + 3)));
    assert_eq!(reg.entries[3].target, Rva(handler(3)));
    let site = &cat.registration_sites.unwrap()[0];
    assert_eq!(site.transfer, TransferKind::Tail);
    assert_eq!(site.caller, Some(Rva(section_rva(0) + 0x100)));
}

#[test]
fn a_jump_after_a_conditional_branch_is_not_a_thunk() {
    // `test eax, eax; jne +0` before the arguments: the block no longer starts at
    // what looks like a function entry, so the jumps prove nothing.
    let cat = thunks(&[0x85, 0xC0, 0x75, 0x00]);
    assert!(cat.registries.iter().all(|r| r.shape
        != RegistryShape::CallSites {
            function: Rva(REGISTRAR)
        }));
}
