//! Hold-out calibration of `match-builds` (E6): counts per road, the bound, the gate.

use sha2::{Digest, Sha256};
use sledgehammer_discover::calibration::{
    match_and_calibrate, upper_bound_95, CalibrationOptions, MatchCalibration,
    MATCH_CALIBRATION_SCHEMA,
};
use sledgehammer_discover::match_builds::{match_builds, MatchReason};
use sledgehammer_scan::testing::{section_rva, Blob, PeBuilder, SCN_CODE, SCN_DATA, SCN_RDATA};
use sledgehammer_scan::PeImage;

const FUNCTIONS: usize = 40;

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// A chain of functions. Function `i` loads string `strings[i]`, sets a constant of
/// its own, calls function `i + 1` and spells `i` in its instructions, so every exact pass and the call graph can
/// find it. `shift` moves the code, as a relink does.
fn image(shift: usize, strings: &[usize]) -> Vec<u8> {
    let text_rva = section_rva(0);
    let rdata_rva = section_rva(1);
    let data_rva = section_rva(2);
    let pdata_rva = section_rva(3);

    let mut text = Blob::code(text_rva, 0x2000);
    let mut rdata = Blob::data(rdata_rva, 0x2000);
    let data = Blob::data(data_rva, 0x200);
    let unwind = rdata_rva + 0x1800;
    rdata.put(0x1800, &[0x01, 0x04, 0x00, 0x00]);

    let texts: Vec<u32> = (0..FUNCTIONS)
        .map(|i| rdata.put_cstr(0x20 + i * 0x30, &format!("Chain::Step{i:02}_Unique")))
        .collect();
    let start = |i: usize| text_rva + u32::try_from(0x100 + shift + i * 0x40).unwrap();

    let mut entries = Vec::new();
    for i in 0..FUNCTIONS {
        let off = 0x100 + shift + i * 0x40;
        text.put(off, &[0x48, 0x83, 0xEC, 0x28]);
        text.put_lea_rcx(off + 4, texts[strings[i]]);
        let k = u32::try_from(0x1000 + i * 7).unwrap().to_le_bytes();
        text.put(off + 11, &[0xB8, k[0], k[1], k[2], k[3]]);
        if i + 1 < FUNCTIONS {
            text.put_call(off + 16, start(i + 1));
        } else {
            text.put(off + 16, &[0x90; 5]);
        }
        // Six `inc eax` / `dec eax` spell `i` in the instructions themselves, so no
        // two bodies are near-twins that differ only in a constant.
        for bit in 0..6 {
            let op = if i >> bit & 1 == 1 { 0xC0 } else { 0xC8 };
            text.put(off + 21 + bit * 2, &[0xFF, op]);
        }
        text.put(off + 33, &[0x48, 0x83, 0xC4, 0x28, 0xC3]);
        entries.push((start(i), start(i) + 38, unwind));
    }

    let mut pdata = Blob::data(pdata_rva, entries.len() * 12);
    for (i, (begin, end, unwind_rva)) in entries.iter().enumerate() {
        pdata.put_u32(i * 12, *begin);
        pdata.put_u32(i * 12 + 4, *end);
        pdata.put_u32(i * 12 + 8, *unwind_rva);
    }
    let pdata_len = u32::try_from(entries.len() * 12).unwrap();
    PeBuilder::new()
        .section(".text", SCN_CODE, text.bytes)
        .section(".rdata", SCN_RDATA, rdata.bytes)
        .section(".data", SCN_DATA, data.bytes)
        .section(".pdata", SCN_RDATA, pdata.bytes)
        .data_directory(3, pdata_rva, pdata_len)
        .build_file()
}

fn calibrate(old: &[u8], new: &[u8], options: CalibrationOptions) -> MatchCalibration {
    let (report, cal) = match_and_calibrate(
        &PeImage::from_file_bytes(old).unwrap(),
        &sha256_hex(old),
        &PeImage::from_file_bytes(new).unwrap(),
        &sha256_hex(new),
        options,
    )
    .unwrap();
    // The match report is exactly what match-builds gives.
    let plain = match_builds(
        &PeImage::from_file_bytes(old).unwrap(),
        &sha256_hex(old),
        &PeImage::from_file_bytes(new).unwrap(),
        &sha256_hex(new),
    )
    .unwrap();
    assert_eq!(report, plain);
    cal
}

#[test]
fn agreeing_roads_are_scored_right_and_the_wave_is_held_out() {
    let order: Vec<usize> = (0..FUNCTIONS).collect();
    let old = image(0, &order);
    let new = image(0x20, &order);
    let cal = calibrate(&old, &new, CalibrationOptions::default());

    assert_eq!(cal.schema, MATCH_CALIBRATION_SCHEMA);
    assert_eq!(cal.exact_disagreements, 0);
    assert_eq!(cal.holdout_pairs, FUNCTIONS as u64);

    let strings = cal.road(MatchReason::ExactUniqueStrings).unwrap();
    assert_eq!(strings.method, "cross_exact");
    assert_eq!(strings.score.right, FUNCTIONS as u64, "{strings:?}");
    assert_eq!(strings.score.wrong, 0);
    let fp = cal.road(MatchReason::ExactFingerprint).unwrap();
    assert_eq!(fp.score.right, FUNCTIONS as u64, "{fp:?}");

    let wave = cal.road(MatchReason::CallGraphWave).unwrap();
    assert_eq!(wave.method, "holdout");
    assert_eq!(
        wave.score.right + wave.score.wrong + wave.score.declined,
        FUNCTIONS as u64,
        "every hidden function is scored once: {wave:?}"
    );
    assert_eq!(wave.score.wrong, 0, "{wave:?}");
    assert!(wave.score.right > 0, "{wave:?}");

    // Forty agreeing answers are far too few to clear 100 per million.
    let bound = upper_bound_95(0, FUNCTIONS as u64) * 1e6;
    assert!((strings.wrong_ppm_upper - bound).abs() < 1e-6);
    assert!(!strings.clears_gate);
    assert!(!cal.road_clears_gate(MatchReason::ExactUniqueStrings));
    // A loose gate lets them through; a road with nothing scored never clears.
    let loose = calibrate(
        &old,
        &new,
        CalibrationOptions {
            gate_wrong_ppm: 100_000.0,
            ..CalibrationOptions::default()
        },
    );
    assert!(loose.road_clears_gate(MatchReason::ExactUniqueStrings));
    assert!(!loose.road_clears_gate(MatchReason::ExactRttiSlot));

    let pair = cal
        .pairs
        .iter()
        .find(|p| {
            p.roads
                == [
                    MatchReason::ExactUniqueStrings,
                    MatchReason::ExactFingerprint,
                ]
        })
        .unwrap();
    assert_eq!(pair.agreed, FUNCTIONS as u64);
    assert_eq!(pair.disagreed, 0);
    assert!(cal.pair_is_trusted(
        MatchReason::ExactUniqueStrings,
        MatchReason::ExactFingerprint
    ));
    assert!(!cal.pair_is_trusted(MatchReason::ExactFingerprint, MatchReason::ExactFingerprint));

    // Counts only: no address and no name in the file.
    let json = serde_json::to_string(&cal).unwrap();
    assert!(!json.contains("Chain::"));
    assert!(!json.contains("rva"));
}

#[test]
fn two_exact_roads_that_disagree_are_counted_and_neither_is_paired() {
    let order: Vec<usize> = (0..FUNCTIONS).collect();
    let mut swapped = order.clone();
    swapped.swap(3, 4);
    let old = image(0, &order);
    let new = image(0, &swapped);
    let cal = calibrate(&old, &new, CalibrationOptions::default());

    // Strings follow the swapped text; the bodies did not move. Both functions get
    // two answers that name different partners.
    assert_eq!(cal.exact_disagreements, 2, "{cal:?}");
    let strings = cal.road(MatchReason::ExactUniqueStrings).unwrap();
    assert_eq!(strings.score.wrong, 2);
    let pair = cal
        .pairs
        .iter()
        .find(|p| {
            p.roads
                == [
                    MatchReason::ExactUniqueStrings,
                    MatchReason::ExactFingerprint,
                ]
        })
        .unwrap();
    assert_eq!(pair.disagreed, 2);
    assert!(!cal.pair_is_trusted(
        MatchReason::ExactUniqueStrings,
        MatchReason::ExactFingerprint
    ));
    assert_eq!(cal.disagreements.len(), 2);
    assert!(sledgehammer_discover::calibration::summary(&cal).contains("disagreement old=0x"));

    // The matcher pairs neither: not by the strings, not by the bodies, and not by
    // the call graph afterwards. Everything else still matches.
    let report = match_builds(
        &PeImage::from_file_bytes(&old).unwrap(),
        &sha256_hex(&old),
        &PeImage::from_file_bytes(&new).unwrap(),
        &sha256_hex(&new),
    )
    .unwrap();
    assert_eq!(report.counts.contested_exact, 2, "{:?}", report.counts);
    let contested: Vec<_> = report
        .matches
        .iter()
        .filter(|m| m.reason == MatchReason::Ambiguous)
        .collect();
    // The function after them in the chain is left too: only its string names it,
    // and its one caller is one of the two, so no caller vouches for the pair.
    assert_eq!(contested.len(), 3, "{:?}", report.matches);
    assert_eq!(report.counts.contradicted, 1, "{:?}", report.counts);
    assert!(contested.iter().all(|m| m.new_rva.is_none()));
    assert_eq!(
        report.counts.matched_total,
        FUNCTIONS - 3,
        "{:?}",
        report.counts
    );
}

#[test]
fn bad_options_are_refused() {
    let order: Vec<usize> = (0..FUNCTIONS).collect();
    let exe = image(0, &order);
    let img = PeImage::from_file_bytes(&exe).unwrap();
    let sha = sha256_hex(&exe);
    for options in [
        CalibrationOptions {
            folds: 1,
            ..CalibrationOptions::default()
        },
        CalibrationOptions {
            gate_wrong_ppm: f64::NAN,
            ..CalibrationOptions::default()
        },
    ] {
        assert!(match_and_calibrate(&img, &sha, &img, &sha, options).is_err());
    }
}

#[test]
fn the_held_out_check_compares_runs_with_and_without_the_strongest_evidence() {
    use sledgehammer_discover::held_out::{held_out_check, DEFAULT_HELD_OUT, HELD_OUT_SCHEMA};
    let order: Vec<usize> = (0..FUNCTIONS).collect();
    let old = image(0, &order);
    let new = image(0x20, &order);
    let held = held_out_check(
        &PeImage::from_file_bytes(&old).unwrap(),
        &sha256_hex(&old),
        &PeImage::from_file_bytes(&new).unwrap(),
        &sha256_hex(&new),
        &DEFAULT_HELD_OUT,
    )
    .unwrap();
    assert_eq!(held.schema, HELD_OUT_SCHEMA);
    let strings = held
        .rows
        .iter()
        .find(|r| r.road == MatchReason::ExactUniqueStrings)
        .unwrap();
    // The string pass pairs every function; without it the fingerprints and the call
    // graph pair every one the same way.
    assert_eq!(strings.with_evidence, FUNCTIONS as u64, "{held:?}");
    assert_eq!(strings.blind_same, FUNCTIONS as u64, "{held:?}");
    assert!(held.disagreements.is_empty());
    assert_eq!(held.blind_pairs, FUNCTIONS as u64);
    // Only exact passes can be held out.
    assert!(held_out_check(
        &PeImage::from_file_bytes(&old).unwrap(),
        &sha256_hex(&old),
        &PeImage::from_file_bytes(&new).unwrap(),
        &sha256_hex(&new),
        &[MatchReason::CallGraphWave],
    )
    .is_err());
}
