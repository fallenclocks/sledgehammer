//! Soundness regressions for `match-builds`: pairs the matcher must never commit.
//!
//! Each test builds two synthetic PE images that differ in one function and asserts
//! that the old function is NOT carried over to an unrelated new one.

use sha2::{Digest, Sha256};
use sledgehammer_discover::match_builds::{match_builds, MatchEntry, MatchReason, MatchReport};
use sledgehammer_scan::testing::{section_rva, Blob, PeBuilder, SCN_CODE, SCN_DATA, SCN_RDATA};
use sledgehammer_scan::PeImage;

const HELPER_AT: usize = 0x300;
const CALLER_AT: usize = 0x100;

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// One image with `helper` at a fixed place. With `with_caller`, a second function that
/// references a unique string and calls the helper is added (an exact-match anchor).
fn image(helper: &[u8], with_caller: bool) -> (Vec<u8>, u32) {
    let text_rva = section_rva(0);
    let rdata_rva = section_rva(1);
    let data_rva = section_rva(2);
    let pdata_rva = section_rva(3);

    let mut text = Blob::code(text_rva, 0x1000);
    let mut rdata = Blob::data(rdata_rva, 0x1000);
    let data = Blob::data(data_rva, 0x200);

    let unique_string = rdata.put_cstr(0x10, "Caller::OnlyHere_UniqueString");
    let unwind = rdata_rva + 0x800;
    rdata.put(0x800, &[0x01, 0x04, 0x00, 0x00]);

    let helper_rva = text.put(HELPER_AT, helper);
    let helper_len = u32::try_from(helper.len()).unwrap();
    let mut entries = vec![(helper_rva, helper_rva + helper_len, unwind)];

    if with_caller {
        // sub rsp,28h; lea rcx,[unique_string]; call helper; add rsp,28h; ret
        let caller = text.put(CALLER_AT, &[0x48, 0x83, 0xEC, 0x28]);
        text.put_lea_rcx(CALLER_AT + 4, unique_string);
        text.put_call(CALLER_AT + 11, helper_rva);
        text.put(CALLER_AT + 16, &[0x48, 0x83, 0xC4, 0x28, 0xC3]);
        entries.push((caller, caller + 21, unwind));
    }

    entries.sort_by_key(|e| e.0);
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
    (exe, helper_rva)
}

fn run(old_exe: &[u8], new_exe: &[u8]) -> MatchReport {
    match_builds(
        &PeImage::from_file_bytes(old_exe).unwrap(),
        &sha256_hex(old_exe),
        &PeImage::from_file_bytes(new_exe).unwrap(),
        &sha256_hex(new_exe),
    )
    .unwrap()
}

fn entry(report: &MatchReport, old_rva: u32) -> &MatchEntry {
    report
        .matches
        .iter()
        .find(|m| m.old_rva == old_rva)
        .expect("old function is in the report")
}

/// One matched caller and a similar size must not be enough to pair two bodies that
/// agree on nothing. Before the fix this committed as `CallGraphWave`, score 6.
#[test]
fn wave_does_not_pair_the_last_callee_left_with_an_unrelated_function() {
    // sub rsp,28h; mov eax,11111111h; add rsp,28h; ret; nop x6   (a pure getter)
    let getter = [
        0x48, 0x83, 0xEC, 0x28, 0xB8, 0x11, 0x11, 0x11, 0x11, 0x48, 0x83, 0xC4, 0x28, 0xC3, 0x90,
        0x90, 0x90, 0x90, 0x90, 0x90,
    ];
    // push rbx; xor eax,eax; mov [rcx+10h],eax; mov [rcx+14h],eax;
    // lock inc dword [rcx+18h]; pop rbx; ret; nop x5              (a mutator)
    let mutator = [
        0x53, 0x33, 0xC0, 0x89, 0x41, 0x10, 0x89, 0x41, 0x14, 0xF0, 0xFF, 0x41, 0x18, 0x5B, 0xC3,
        0x90, 0x90, 0x90, 0x90, 0x90,
    ];
    let (old_exe, old_helper) = image(&getter, true);
    let (new_exe, new_helper) = image(&mutator, true);

    let report = run(&old_exe, &new_exe);
    let helper = entry(&report, old_helper);

    assert_ne!(
        helper.new_rva,
        Some(new_helper),
        "an unrelated function inherited the old one's identity: {helper:?}"
    );
}

/// Equal mnemonics are not an exact match. Before the fix this committed as
/// `ExactFingerprint`, score 85: a read of `[rcx+40h]` paired with a write to `[r8+7Ch]`.
#[test]
fn exact_fingerprint_tells_operands_apart() {
    // sub rsp,28h; mov eax,[rcx+40h]; add rsp,28h; ret; nop x4
    let reads_field = [
        0x48, 0x83, 0xEC, 0x28, 0x8B, 0x41, 0x40, 0x48, 0x83, 0xC4, 0x28, 0xC3, 0x90, 0x90, 0x90,
        0x90,
    ];
    // sub rsp,28h; mov [r8+7Ch],edx; add rsp,28h; ret; nop x4
    let writes_other_field = [
        0x48, 0x83, 0xEC, 0x28, 0x41, 0x89, 0x50, 0x7C, 0x48, 0x83, 0xC4, 0x28, 0xC3, 0x90, 0x90,
        0x90, 0x90,
    ];
    let (old_exe, old_rva) = image(&reads_field, false);
    let (new_exe, new_rva) = image(&writes_other_field, false);

    let report = run(&old_exe, &new_exe);
    let hit = entry(&report, old_rva);

    assert_ne!(
        hit.new_rva,
        Some(new_rva),
        "functions that touch different fields and registers matched: {hit:?}"
    );
}

/// The control: a function that only moved keeps its identity as an exact match.
#[test]
fn exact_fingerprint_still_follows_an_unchanged_function() {
    // sub rsp,28h; mov eax,[rcx+40h]; add rsp,28h; ret; nop x4
    let body = [
        0x48, 0x83, 0xEC, 0x28, 0x8B, 0x41, 0x40, 0x48, 0x83, 0xC4, 0x28, 0xC3, 0x90, 0x90, 0x90,
        0x90,
    ];
    let (old_exe, old_rva) = image(&body, false);
    let (new_exe, new_rva) = image(&body, true);

    let report = run(&old_exe, &new_exe);
    let hit = entry(&report, old_rva);

    assert_eq!(hit.new_rva, Some(new_rva), "{hit:?}");
}

/// Two compilers' versions of one loop share no bytes, instruction sequence or flow graph.
/// They read and write the same fields, and that pairs them.
#[test]
fn a_recompiled_function_is_followed_by_what_it_does() {
    // xor eax,eax; test edx,edx; jle 2f; 1: add eax,[rcx]; add rcx,4; dec edx; jnz 1b;
    // 2: mov [r8+18h],eax; ret
    let by_pointer = [
        0x31, 0xC0, 0x85, 0xD2, 0x7E, 0x0A, 0x03, 0x01, 0x48, 0x83, 0xC1, 0x04, 0xFF, 0xCA, 0x75,
        0xF6, 0x41, 0x89, 0x40, 0x18, 0xC3,
    ];
    // push rbx; xor ebx,ebx; xor r10d,r10d; jmp 2f; 1: movsxd r11,r10d;
    // mov r9d,[rcx+r11*4]; lea ebx,[rbx+r9]; inc r10d; 2: cmp r10d,edx; jl 1b;
    // mov [r8+18h],ebx; mov eax,ebx; pop rbx; ret
    let by_index = [
        0x53, 0x31, 0xDB, 0x45, 0x31, 0xD2, 0xEB, 0x0E, 0x4D, 0x63, 0xDA, 0x46, 0x8B, 0x0C, 0x99,
        0x42, 0x8D, 0x1C, 0x0B, 0x41, 0xFF, 0xC2, 0x41, 0x39, 0xD2, 0x7C, 0xED, 0x41, 0x89, 0x58,
        0x18, 0x89, 0xD8, 0x5B, 0xC3,
    ];
    let (old_exe, old_rva) = image(&by_pointer, false);
    let (new_exe, new_rva) = image(&by_index, true);

    let report = run(&old_exe, &new_exe);
    let hit = entry(&report, old_rva);

    assert_eq!(hit.new_rva, Some(new_rva), "{hit:?}");
    assert_eq!(hit.reason, MatchReason::Behaviour);
    assert_eq!(report.counts.matched_behaviour, 1);
}
