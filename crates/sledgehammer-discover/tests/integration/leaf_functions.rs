//! Functions with no unwind data (E15): recovered from the calls that reach them,
//! flagged as leaves in the address database and carried by `match-builds`.

use sha2::{Digest, Sha256};
use sledgehammer_discover::address_db::{build_address_db, export_runtime_table};
use sledgehammer_discover::leaf;
use sledgehammer_discover::match_builds::{match_builds, MatchReason};
use sledgehammer_scan::anchor::HookPreference;
use sledgehammer_scan::testing::{
    section_rva, Blob, PeBuilder, DEFAULT_IMAGE_BASE, SCN_CODE, SCN_DATA, SCN_RDATA,
};
use sledgehammer_scan::PeImage;

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Where each function sits, so a test can look it up in either build.
struct Layout {
    caller: u32,
    /// `mov eax, [rcx+40h]; add eax, edx; ret` (6 bytes, no unwind data).
    leaf_small: u32,
    /// A branchy leaf of 26 bytes with a string reference (no unwind data).
    leaf_branchy: u32,
    /// Calls another function but has no unwind data: must not be indexed.
    not_a_leaf: u32,
    /// Never called: must not be indexed.
    orphan: u32,
}

/// One image. `shift` moves every function so the second build is a relink.
fn image(shift: usize, extra_constant: u32) -> (Vec<u8>, Layout) {
    let text_rva = section_rva(0);
    let rdata_rva = section_rva(1);
    let data_rva = section_rva(2);
    let pdata_rva = section_rva(3);

    let mut text = Blob::code(text_rva, 0x1000);
    let mut rdata = Blob::data(rdata_rva, 0x1000);
    let data = Blob::data(data_rva, 0x200);

    let anchor_string = rdata.put_cstr(0x10, "Caller::AnchorString_Unique");
    let leaf_string = rdata.put_cstr(0x40, "Leaf::OnlyTheLeafUsesThis");
    let unwind = rdata_rva + 0x800;
    rdata.put(0x800, &[0x01, 0x04, 0x00, 0x00]);

    let at = |off: usize| off + shift;

    // Leaf 1: mov eax,[rcx+40h]; add eax,edx; ret; then int3 padding.
    let leaf_small = text.put(at(0x200), &[0x8B, 0x41, 0x40, 0x01, 0xD0, 0xC3]);
    text.put(at(0x206), &[0xCC; 10]);

    // Leaf 2: test ecx,ecx; jz +N; lea rax,[leaf_string]; mov edx,imm; ret; xor eax,eax; ret.
    let leaf_branchy = text.put(at(0x220), &[0x85, 0xC9, 0x74, 0x0D]);
    text.put_lea_rcx(at(0x224), leaf_string);
    let k = extra_constant.to_le_bytes();
    text.put(
        at(0x22B),
        &[0xBA, k[0], k[1], k[2], k[3], 0xC3, 0x31, 0xC0, 0xC3],
    );
    text.put(at(0x234), &[0xCC; 12]);

    // Not a leaf: calls leaf_small with no unwind data of its own.
    let not_a_leaf = text.put(at(0x260), &[]);
    text.put_call(at(0x260), leaf_small);
    text.put(at(0x265), &[0xC3]);
    text.put(at(0x266), &[0xCC; 10]);

    // An orphan leaf nobody points at.
    let orphan = text.put(at(0x280), &[0x31, 0xC0, 0xC3]);

    // Caller with unwind data: sub rsp,28h; lea rcx,[anchor]; call each; add rsp,28h; ret.
    let caller = text.put(at(0x100), &[0x48, 0x83, 0xEC, 0x28]);
    text.put_lea_rcx(at(0x104), anchor_string);
    text.put_call(at(0x10B), leaf_small);
    text.put_call(at(0x110), leaf_branchy);
    text.put_call(at(0x115), not_a_leaf);
    text.put(at(0x11A), &[0x48, 0x83, 0xC4, 0x28, 0xC3]);
    let entries = [(caller, caller + 0x1F, unwind)];

    let mut pdata = Blob::data(pdata_rva, entries.len() * 12);
    for (i, (begin, end, unwind_rva)) in entries.iter().enumerate() {
        pdata.put_u32(i * 12, *begin);
        pdata.put_u32(i * 12 + 4, *end);
        pdata.put_u32(i * 12 + 8, *unwind_rva);
    }
    let pdata_len = u32::try_from(entries.len() * 12).unwrap();

    let exe = PeBuilder::new()
        .section(".text", SCN_CODE, text.bytes)
        .section(".rdata", SCN_RDATA, rdata.bytes)
        .section(".data", SCN_DATA, data.bytes)
        .section(".pdata", SCN_RDATA, pdata.bytes)
        .data_directory(3, pdata_rva, pdata_len)
        .build_file();
    (
        exe,
        Layout {
            caller,
            leaf_small,
            leaf_branchy,
            not_a_leaf,
            orphan,
        },
    )
}

#[test]
fn leaf_scan_keeps_called_leaves_and_rejects_the_rest() {
    let (exe, at) = image(0, 7);
    let pe = PeImage::from_file_bytes(&exe).unwrap();
    let scan = leaf::find(
        &pe,
        [at.leaf_small, at.leaf_branchy, at.not_a_leaf, at.caller],
    );
    let starts: Vec<(u32, u32)> = scan.functions.iter().map(|f| (f.start, f.end)).collect();
    assert_eq!(
        starts,
        vec![
            (at.leaf_small, at.leaf_small + 6),
            (at.leaf_branchy, at.leaf_branchy + 0x14),
        ]
    );
    // The caller has unwind data and is not a candidate at all.
    assert_eq!(scan.candidates, 3);
    assert_eq!(
        scan.rejected_flow, 1,
        "the function that calls is not a leaf"
    );
    assert_eq!(scan.rejected_bound, 0);
    assert_eq!(
        scan.containing(at.leaf_branchy + 4).map(|f| f.start),
        Some(at.leaf_branchy)
    );
    assert!(scan.containing(at.orphan).is_none());
}

#[test]
fn a_leaf_that_runs_into_the_next_start_is_rejected() {
    let (exe, at) = image(0, 7);
    let pe = PeImage::from_file_bytes(&exe).unwrap();
    // A start in the middle of the branchy leaf cuts it short: neither is trusted to
    // own those bytes, so the first one is refused rather than guessed.
    let scan = leaf::find(&pe, [at.leaf_branchy, at.leaf_branchy + 4]);
    assert!(scan.functions.iter().all(|f| f.start != at.leaf_branchy));
    assert_eq!(scan.rejected_flow + scan.rejected_bound, 1);
}

#[test]
fn address_db_lists_called_leaves_and_flags_them() {
    let (exe, at) = image(0, 7);
    let pe = PeImage::from_file_bytes(&exe).unwrap();
    let db = build_address_db(&pe, &sha256_hex(&exe)).unwrap();

    let rec = |rva: u32| db.functions.iter().find(|f| f.rva == rva);
    let caller = rec(at.caller).expect("function with unwind data");
    assert!(!caller.leaf);
    let small = rec(at.leaf_small).expect("called leaf is indexed");
    assert!(small.leaf);
    assert_eq!(small.size, 6);
    let branchy = rec(at.leaf_branchy).expect("called leaf is indexed");
    assert!(branchy.leaf);
    assert_eq!(
        branchy.fingerprint.string_hashes.len(),
        1,
        "the string used inside the leaf belongs to it"
    );
    assert!(rec(at.not_a_leaf).is_none());
    assert!(rec(at.orphan).is_none());
    assert_eq!(db.counts.leaf_functions, 2);
    // Leaves are numbered after every function with unwind data.
    assert!(small.id > caller.id && branchy.id > caller.id);

    let table = export_runtime_table(&db, None).unwrap();
    let hook = |id: u64| table.entries[&format!("fn.{id}")].hook_mechanism;
    assert_eq!(hook(small.id), Some(HookPreference::IntraFuncCallSite));
    assert_eq!(hook(branchy.id), Some(HookPreference::InlinePrologue));

    // An index with no leaves serialises exactly as before: no new keys.
    let json = serde_json::to_value(&db).unwrap();
    assert_eq!(json["counts"]["leaf_functions"], 2);
    assert!(json["functions"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rva"] == at.caller)
        .all(|f| f.get("leaf").is_none()));
}

#[test]
fn match_builds_carries_leaves_across_a_relink() {
    let (old_exe, old) = image(0, 7);
    let (new_exe, new) = image(0x40, 7);
    let report = match_builds(
        &PeImage::from_file_bytes(&old_exe).unwrap(),
        &sha256_hex(&old_exe),
        &PeImage::from_file_bytes(&new_exe).unwrap(),
        &sha256_hex(&new_exe),
    )
    .unwrap();

    let find = |rva: u32| report.matches.iter().find(|m| m.old_rva == rva).unwrap();
    let branchy = find(old.leaf_branchy);
    assert!(branchy.leaf);
    assert_eq!(branchy.new_rva, Some(new.leaf_branchy));
    assert_eq!(branchy.reason, MatchReason::UniqueStrings);
    let small = find(old.leaf_small);
    assert!(small.leaf);
    assert!(
        small.new_rva.is_none() || small.new_rva == Some(new.leaf_small),
        "a leaf may stay unmatched but never pairs with the wrong function: {small:?}"
    );
    assert!(!find(old.caller).leaf);
    assert_eq!(report.counts.old_leaf_functions, 2);
    assert!(report.counts.matched_leaf >= 1);
    for m in &report.matches {
        if let Some(new_rva) = m.new_rva {
            let expected = match m.old_rva {
                r if r == old.caller => new.caller,
                r if r == old.leaf_small => new.leaf_small,
                r if r == old.leaf_branchy => new.leaf_branchy,
                other => panic!("unexpected function {other:#x}"),
            };
            assert_eq!(new_rva, expected, "{m:?}");
        }
    }
}

/// Leaves nobody calls: one stored as a pointer in data, one whose address a
/// function takes with `lea`, one a function tail-jumps to, and one reached only by a
/// jump out of that leaf. A pointer to int3 padding is not a function.
#[test]
fn leaves_reached_by_pointers_lea_and_jumps_are_indexed() {
    let text_rva = section_rva(0);
    let rdata_rva = section_rva(1);
    let data_rva = section_rva(2);
    let pdata_rva = section_rva(3);

    let mut text = Blob::code(text_rva, 0x1000);
    let mut rdata = Blob::data(rdata_rva, 0x1000);
    let mut data = Blob::data(data_rva, 0x200);
    let unwind = rdata_rva + 0x800;
    rdata.put(0x800, &[0x01, 0x04, 0x00, 0x00]);

    let jmp = |text: &mut Blob, at: usize, target: u32| {
        let from = text_rva + u32::try_from(at).unwrap() + 5;
        let rel = target.wrapping_sub(from).to_le_bytes();
        text.put(at, &[0xE9, rel[0], rel[1], rel[2], rel[3]]);
    };

    let by_pointer = text.put(0x200, &[0x8B, 0x41, 0x08, 0xC3]); // mov eax,[rcx+8]; ret
    text.put(0x204, &[0xCC; 12]);
    let by_lea = text.put(0x220, &[0x8D, 0x04, 0x11, 0xC3]); // lea eax,[rcx+rdx]; ret
    text.put(0x224, &[0xCC; 12]);
    // Before the leaf that jumps to it, so the jump leaves that leaf's bytes.
    let chained = text.put(0x230, &[0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3]); // mov eax,1; ret
    text.put(0x236, &[0xCC; 10]);
    let by_jump = text.put(0x240, &[0x85, 0xC9, 0x75, 0x03, 0x31, 0xC0, 0xC3]); // test; jnz; xor; ret
    jmp(&mut text, 0x247, chained);
    text.put(0x24C, &[0xCC; 4]);
    let padding = text_rva + 0x2F0;
    text.put(0x2F0, &[0xCC; 16]);

    // A function with unwind data: sub rsp,28h; lea rcx,[by_lea]; add rsp,28h; jmp by_jump.
    let caller = text.put(0x100, &[0x48, 0x83, 0xEC, 0x28]);
    text.put_lea_rcx(0x104, by_lea);
    text.put(0x10B, &[0x48, 0x83, 0xC4, 0x28]);
    jmp(&mut text, 0x10F, by_jump);

    data.put_u64(0x10, DEFAULT_IMAGE_BASE + u64::from(by_pointer));
    data.put_u64(0x18, DEFAULT_IMAGE_BASE + u64::from(padding));

    let mut pdata = Blob::data(pdata_rva, 12);
    pdata.put_u32(0, caller);
    pdata.put_u32(4, caller + 0x14);
    pdata.put_u32(8, unwind);
    let exe = PeBuilder::new()
        .section(".text", SCN_CODE, text.bytes)
        .section(".rdata", SCN_RDATA, rdata.bytes)
        .section(".data", SCN_DATA, data.bytes)
        .section(".pdata", SCN_RDATA, pdata.bytes)
        .data_directory(3, pdata_rva, 12)
        .build_file();

    let pe = PeImage::from_file_bytes(&exe).unwrap();
    let db = build_address_db(&pe, &sha256_hex(&exe)).unwrap();
    let mut leaves: Vec<u32> = db
        .functions
        .iter()
        .filter(|f| f.leaf)
        .map(|f| f.rva)
        .collect();
    leaves.sort_unstable();
    assert_eq!(leaves, vec![by_pointer, by_lea, chained, by_jump]);
    assert!(db.functions.iter().all(|f| f.rva != padding));
}

/// `mov rax, [rcx]` and then one indirect jump, for each of `jumps`: the leaves found.
fn leaves_ending_in(jumps: &[&[u8]]) -> Vec<bool> {
    let text_rva = section_rva(0);
    let mut text = Blob::code(text_rva, 0x1000);
    let starts: Vec<u32> = jumps
        .iter()
        .enumerate()
        .map(|(i, jump)| {
            let at = 0x100 + i * 0x20;
            text.put(at, &[0xCC; 0x20]);
            let start = text.put(at, &[0x48, 0x8B, 0x01]);
            text.put(at + 3, jump);
            start
        })
        .collect();
    let exe = PeBuilder::new()
        .section(".text", SCN_CODE, text.bytes)
        .build_file();
    let pe = PeImage::from_file_bytes(&exe).unwrap();
    let scan = leaf::find(&pe, starts.iter().copied());
    for f in &scan.functions {
        let i = starts.iter().position(|&s| s == f.start).unwrap();
        assert_eq!(f.end as usize, f.start as usize + 3 + jumps[i].len());
    }
    starts
        .iter()
        .map(|&s| scan.functions.iter().any(|f| f.start == s))
        .collect()
}

#[test]
fn a_jump_through_a_pointer_that_ends_a_function_keeps_the_leaf() {
    let kept = leaves_ending_in(&[
        &[0x48, 0xFF, 0x60, 0x08], // rex.w jmp [rax+8]: a virtual call at the end
        &[0x48, 0xFF, 0xE0],       // rex.w jmp rax
        &[0x49, 0xFF, 0xE0],       // rex.w jmp r8
        &[0xF2, 0x48, 0xFF, 0xE0], // bnd rex.w jmp rax
        &[0xFF, 0x25, 0x00, 0x10, 0x00, 0x00], // jmp [rip+1000h]: an import
    ]);
    assert_eq!(kept, [true; 5]);
}

/// Nothing says these leave the function: each could be a `switch` whose arms follow.
#[test]
fn a_jump_that_may_be_a_switch_still_rejects_the_leaf() {
    let kept = leaves_ending_in(&[
        &[0xFF, 0xE0],                               // jmp rax
        &[0x41, 0xFF, 0xE0],                         // jmp r8: a REX prefix without W
        &[0xFF, 0x60, 0x08],                         // jmp [rax+8]
        &[0xFF, 0x24, 0xC8],                         // jmp [rax+rcx*8]
        &[0x48, 0xFF, 0x2D, 0x00, 0x10, 0x00, 0x00], // jmp far [rip+1000h]
    ]);
    assert_eq!(kept, [false; 5]);
}
