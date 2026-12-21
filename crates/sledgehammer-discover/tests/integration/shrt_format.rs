//! The `.shrt` format end to end: the writer here, the reader in `sledgehammer-scan`.

use std::collections::BTreeMap;
use std::process::Command;

use sledgehammer_discover::shrt_writer::{dump, encode, expected_dump, pack, ShrtRecord};
use sledgehammer_scan::shrt::{layout, PrologueCheck, ShrtError, ShrtTable};
use sledgehammer_scan::{
    BytePattern, HookPreference, RuntimeEntry, RuntimeTable, TargetKind, RUNTIME_TABLE_SCHEMA,
};

fn record(id: u64, name: Option<&str>, value: u32) -> ShrtRecord {
    ShrtRecord {
        id,
        name: name.map(str::to_owned),
        kind: TargetKind::Function,
        value,
        quarantined: false,
        icf_shared: id & 1 == 0,
        hook: Some(HookPreference::InlinePrologue),
        domain: Some(["cap.a", "cap.b", "cap.b"][(id % 3) as usize].to_owned()),
        prologue: Some(BytePattern::parse("48 89 5C 24 ?? 57 48 83 EC 20 8B DA").unwrap()),
    }
}

fn sample() -> Vec<u8> {
    let mut records = vec![
        record(10, Some("player.apply_damage"), 0x1000),
        record(11, None, 0x2000),
        record(13, Some("world.spawn_item"), 0x3000),
    ];
    records[1].quarantined = true;
    records[1].kind = TargetKind::Vtable;
    encode(&[7u8; 32], 42, &records).unwrap()
}

fn reseal(bytes: &mut [u8]) {
    let sum = layout::fnv64(bytes, 24..32);
    bytes[24..32].copy_from_slice(&sum.to_le_bytes());
}

#[test]
fn round_trips_every_field() {
    let table = ShrtTable::parse(sample().into()).unwrap();
    assert_eq!(table.build(), &[7u8; 32]);
    assert_eq!(table.table_version(), 42);
    assert_eq!(table.id_count(), 4);

    let first = table.get(10).unwrap();
    assert_eq!(first.kind, TargetKind::Function);
    assert_eq!(first.value, 0x1000);
    assert!(first.icf_shared && !first.quarantined);
    assert_eq!(first.hook, Some(HookPreference::InlinePrologue));
    assert_eq!(table.domain(first.domain.unwrap()), Some("cap.b"));

    let check = first.prologue.unwrap();
    let live = [
        0x48, 0x89, 0x5C, 0x24, 0x08, 0x57, 0x48, 0x83, 0xEC, 0x20, 0x8B, 0xDA,
    ];
    assert!(check.matches(&live));
    let mut other_slot = live;
    other_slot[4] = 0x10; // under the wildcard
    assert!(check.matches(&other_slot));
    let mut detoured = live;
    detoured[..5].copy_from_slice(&[0xE9, 1, 2, 3, 4]);
    assert!(!check.matches(&detoured) && check.tail_matches(&detoured));
    let mut wrong = live;
    wrong[9] = 0x28;
    assert!(!check.matches(&wrong) && !check.tail_matches(&wrong));

    // With nothing concrete behind the jump there is nothing to recognise.
    for pattern in ["48 89 5C 24 08", "48 89 5C 24 08 ?? ?? ??"] {
        let short = PrologueCheck::from_pattern(&BytePattern::parse(pattern).unwrap()).unwrap();
        assert!(short.matches(&live));
        assert!(!short.tail_matches(&live) && !short.tail_matches(&detoured));
    }

    let second = table.get(11).unwrap();
    assert!(second.quarantined && second.value == 0 && second.prologue.is_none());
    assert_eq!(second.kind, TargetKind::Vtable);

    assert!(table.get(12).is_none(), "a hole in the id range");
    assert!(table.get(9).is_none() && table.get(14).is_none());
    assert_eq!(
        table.find("world.spawn_item").map(|(id, e)| (id, e.value)),
        Some((13, 0x3000))
    );
    assert!(table.find("world.spawn_items").is_none());
}

#[test]
fn refuses_damaged_or_foreign_input() {
    let good = sample();
    assert_eq!(
        ShrtTable::parse(good[..40].into()).unwrap_err(),
        ShrtError::Truncated
    );
    assert_eq!(
        ShrtTable::parse(good[..good.len() - 1].into()).unwrap_err(),
        ShrtError::Truncated
    );

    let mut bad = good.clone();
    bad[1] = b'X';
    assert_eq!(
        ShrtTable::parse(bad.into()).unwrap_err(),
        ShrtError::BadMagic
    );

    let mut bad = good.clone();
    bad[8] = 2;
    reseal(&mut bad);
    assert_eq!(
        ShrtTable::parse(bad.into()).unwrap_err(),
        ShrtError::UnsupportedVersion(2)
    );

    let mut bad = good.clone();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    assert_eq!(
        ShrtTable::parse(bad.into()).unwrap_err(),
        ShrtError::Checksum
    );

    // A section that points outside the file is refused even with a valid checksum.
    let mut bad = good.clone();
    bad[layout::HEADER_LEN + 16..layout::HEADER_LEN + 24].copy_from_slice(&u64::MAX.to_le_bytes());
    reseal(&mut bad);
    assert!(matches!(
        ShrtTable::parse(bad.into()),
        Err(ShrtError::Malformed(_))
    ));

    // Two sections with one tag: which one counts would be the reader's guess.
    let mut bad = good.clone();
    assert_eq!(
        bad[layout::HEADER_LEN..layout::HEADER_LEN + 4],
        layout::TAG_RVA
    );
    bad[layout::HEADER_LEN..layout::HEADER_LEN + 4].copy_from_slice(&layout::TAG_META);
    reseal(&mut bad);
    assert_eq!(
        ShrtTable::parse(bad.into()).unwrap_err(),
        ShrtError::Malformed("duplicate section")
    );
}

/// Every lookup a reader can make, so a damaged table that parses is exercised too.
fn exercise(table: &ShrtTable) {
    for id in 0..32 {
        if let Some(entry) = table.get(id) {
            if let Some(domain) = entry.domain {
                let _ = table.domain(domain);
            }
            if let Some(check) = entry.prologue {
                let _ = check.matches(&[0x48; 16]) || check.tail_matches(&[0xE9; 16]);
            }
        }
    }
    for name in ["player.apply_damage", "world.spawn_item", "", "x"] {
        let _ = table.find(name);
    }
}

#[test]
fn every_truncation_of_a_valid_file_is_refused_without_panicking() {
    let good = sample();
    for len in 0..good.len() {
        assert!(
            ShrtTable::parse(good[..len].into()).is_err(),
            "a file cut to {len} of {} bytes was accepted",
            good.len()
        );
    }
    assert!(ShrtTable::parse(good.into()).is_ok());
}

#[test]
fn every_single_byte_change_is_refused_or_harmless() {
    let good = sample();
    for at in 0..good.len() {
        for flip in [0x01u8, 0x80, 0xFF] {
            // As damaged: the checksum catches every change.
            let mut bad = good.clone();
            bad[at] ^= flip;
            assert!(
                ShrtTable::parse(bad.clone().into()).is_err(),
                "byte {at} ^ {flip:#x} was accepted"
            );
            // As edited, with a valid checksum: refused, or parsed and safe to use.
            reseal(&mut bad);
            if let Ok(table) = ShrtTable::parse(bad.into()) {
                exercise(&table);
            }
        }
    }
}

#[test]
fn an_unknown_optional_section_is_skipped_and_a_critical_one_refused() {
    let mut newer = sample();
    newer[10] = 9; // minor
                   // Rename the optional name index to a tag this reader does not know.
    let dir = (0..8)
        .map(|i| layout::HEADER_LEN + i * layout::DIR_ENTRY_LEN)
        .find(|d| newer[*d..*d + 4] == layout::TAG_NAME)
        .unwrap();
    newer[dir..dir + 4].copy_from_slice(b"XTRA");
    reseal(&mut newer);
    let table = ShrtTable::parse(newer.clone().into()).unwrap();
    assert_eq!(table.get(13).unwrap().value, 0x3000);
    assert!(table.find("world.spawn_item").is_none());

    // The same unknown section marked critical is refused.
    newer[dir + 4] = 1;
    reseal(&mut newer);
    assert_eq!(
        ShrtTable::parse(newer.into()).unwrap_err(),
        ShrtError::UnknownCriticalSection(*b"XTRA")
    );
}

/// A runtime table with every kind of entry: plain, quarantined (address and field
/// sentinels), with and without invariants, wildcards, domains, shared bodies and every
/// hook preference.
fn generated_table(n: u32) -> RuntimeTable {
    let hooks = [
        None,
        Some(HookPreference::InlinePrologue),
        Some(HookPreference::IntraFuncCallSite),
        Some(HookPreference::RdataVtableSlot),
        Some(HookPreference::InstanceShadowVtable),
    ];
    let kinds = [
        TargetKind::Function,
        TargetKind::Data,
        TargetKind::Vtable,
        TargetKind::FieldOffset,
    ];
    let mut entries = BTreeMap::new();
    for i in 0..n {
        let kind = kinds[(i % 4) as usize];
        let quarantined = i % 11 == 3;
        let value = match (quarantined, kind) {
            (true, TargetKind::FieldOffset) => u32::MAX,
            (true, _) => 0,
            (false, TargetKind::FieldOffset) => (i % 4096) * 8,
            (false, _) => 0x1000 + i * 16,
        };
        let prologue = (!quarantined && kind == TargetKind::Function && i % 3 != 0).then(|| {
            let bytes: Vec<String> = (0..4 + i % 13)
                .map(|k| {
                    if k == 4 && i % 2 == 0 {
                        "??".to_owned()
                    } else {
                        format!("{:02X}", (i.wrapping_mul(31).wrapping_add(k * 7)) & 0xFF)
                    }
                })
                .collect();
            BytePattern::parse(&bytes.join(" ")).unwrap()
        });
        let icf_shared = kind == TargetKind::Function && i % 13 == 0;
        let hook_mechanism = hooks[(i % 5) as usize].filter(|hook| {
            // Inline detours only go on functions that do not share their body.
            *hook != HookPreference::InlinePrologue || (kind == TargetKind::Function && !icf_shared)
        });
        entries.insert(
            format!(
                "{}.entry_{i:06}",
                ["player", "world", "ui"][(i % 3) as usize]
            ),
            RuntimeEntry {
                kind,
                value,
                quarantined,
                prologue,
                domain: (i % 5 != 0).then(|| format!("cap.{}", i % 7)),
                icf_shared,
                hook_mechanism,
            },
        );
    }
    RuntimeTable {
        schema: RUNTIME_TABLE_SCHEMA.to_owned(),
        build: "0123456789abcdef".repeat(4),
        table_version: 7,
        entries,
    }
}

#[test]
fn json_and_shrt_give_the_same_answers() {
    let json = generated_table(2_000);
    json.validate().unwrap();
    let shrt = ShrtTable::parse(pack(&json).unwrap().into()).unwrap();
    assert_eq!(shrt.table_version(), json.table_version);
    assert_eq!(shrt.id_count(), json.entries.len());

    for (key, entry) in &json.entries {
        let (id, got) = shrt
            .find(key)
            .unwrap_or_else(|| panic!("'{key}' is in the JSON but not found in the .shrt"));
        assert_eq!(shrt.get(id), Some(got), "'{key}': get and find disagree");
        assert_eq!(got.kind, entry.kind, "'{key}' kind");
        assert_eq!(got.quarantined, entry.quarantined, "'{key}' quarantined");
        if !entry.quarantined {
            assert_eq!(got.value, entry.value, "'{key}' value");
        }
        assert_eq!(got.icf_shared, entry.icf_shared, "'{key}' icf_shared");
        assert_eq!(got.hook, entry.hook_mechanism, "'{key}' hook");
        assert_eq!(
            got.domain.and_then(|d| shrt.domain(d)),
            entry.domain.as_deref(),
            "'{key}' domain"
        );
        match (&entry.prologue, got.prologue) {
            (None, None) => {}
            (Some(_), None) if entry.quarantined => {}
            (Some(pattern), Some(check)) => {
                assert_eq!(check.len(), pattern.len(), "'{key}' invariant length");
                assert!(check.matches(pattern.bytes()), "'{key}' invariant");
                let mut other = pattern.bytes().to_vec();
                if let Some(at) = pattern.mask().iter().rposition(|c| *c) {
                    other[at] ^= 0x5A;
                    assert!(
                        !check.matches(&other),
                        "'{key}' invariant accepts other bytes"
                    );
                }
            }
            (want, got) => panic!("'{key}': invariant {want:?} came back as {got:?}"),
        }
    }
    for missing in ["", "player.entry", "player.entry_999999", "x"] {
        assert!(shrt.find(missing).is_none(), "'{missing}' found");
    }
}

#[test]
fn pack_then_dump_round_trips_a_160000_entry_table() {
    let json = generated_table(160_000);
    let bytes = pack(&json).unwrap();
    let shrt = ShrtTable::parse(bytes.clone().into()).unwrap();
    let dumped = dump(&shrt);
    assert_eq!(dumped.entries.len(), 160_000);
    assert_eq!(dumped, expected_dump(&json).unwrap());
    assert_eq!(dumped.build, json.build);
    // Packing is deterministic, so two packs of one table diff clean.
    assert_eq!(pack(&json).unwrap(), bytes);
    assert!(
        bytes.len() * 2 < serde_json::to_vec(&json).unwrap().len(),
        "the binary form should be well under half the size of compact JSON"
    );
}

#[test]
fn a_dump_keys_unnamed_entries_by_id() {
    let mut records = vec![record(5, Some("named.one"), 0x10), record(6, None, 0x20)];
    records[0].prologue = None;
    let shrt = ShrtTable::parse(encode(&[1u8; 32], 1, &records).unwrap().into()).unwrap();
    let dumped = dump(&shrt);
    let keys: Vec<&str> = dumped.entries.keys().map(String::as_str).collect();
    assert_eq!(keys, ["#6", "named.one"]);
    assert_eq!(dumped.entries["#6"].id, 6);
    assert_eq!(dumped.entries["named.one"].value, 0x10);
}

#[test]
fn pack_refuses_an_invalid_table() {
    let mut json = generated_table(10);
    json.build = "not-a-digest".to_owned();
    assert!(pack(&json).is_err());

    let mut json = generated_table(10);
    let first = json.entries.values_mut().next().unwrap();
    first.quarantined = true;
    first.value = 0x1234; // a quarantined entry must carry the sentinel
    assert!(pack(&json).is_err());
}

#[test]
fn the_cli_packs_and_dumps() {
    let dir = tempfile::tempdir().unwrap();
    let json_path = dir.path().join("runtime.json");
    let shrt_path = dir.path().join("table.shrt");
    let dump_path = dir.path().join("dump.json");
    let json = generated_table(300);
    std::fs::write(&json_path, serde_json::to_vec_pretty(&json).unwrap()).unwrap();

    let bin = env!("CARGO_BIN_EXE_sledgehammer-discover");
    let status = Command::new(bin)
        .args(["shrt-pack", "--table"])
        .arg(&json_path)
        .arg("--out")
        .arg(&shrt_path)
        .status()
        .unwrap();
    assert!(status.success());
    let status = Command::new(bin)
        .args(["shrt-dump", "--shrt"])
        .arg(&shrt_path)
        .arg("--out")
        .arg(&dump_path)
        .status()
        .unwrap();
    assert!(status.success());

    let dumped: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&dump_path).unwrap()).unwrap();
    let expected = serde_json::to_value(expected_dump(&json).unwrap()).unwrap();
    assert_eq!(dumped, expected);

    // A damaged file is refused with a reason, not dumped.
    let mut damaged = std::fs::read(&shrt_path).unwrap();
    let last = damaged.len() - 1;
    damaged[last] ^= 1;
    std::fs::write(&shrt_path, damaged).unwrap();
    let out = Command::new(bin)
        .args(["shrt-dump", "--shrt"])
        .arg(&shrt_path)
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("checksum"));
}
