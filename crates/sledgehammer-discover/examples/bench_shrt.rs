//! Review measurement: the same universal table as JSON and as `.shrt`.
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Instant;

use sledgehammer_discover::shrt_writer::{encode, ShrtRecord};
use sledgehammer_scan::runtime_table::{RuntimeEntry, RuntimeTable, RUNTIME_TABLE_SCHEMA};
use sledgehammer_scan::shrt::ShrtTable;
use sledgehammer_scan::{BytePattern, HookPreference, TargetKind};

fn main() {
    let n: u32 = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(160_000);
    let with_prologue = std::env::args().nth(2).as_deref() != Some("no-prologue");
    let mut code = vec![0u8; 5000 * 12 + 0x100];
    for (i, b) in code.iter_mut().enumerate() {
        *b = (i as u32).wrapping_mul(2_654_435_761).to_le_bytes()[1];
    }

    let mut entries = BTreeMap::new();
    for i in 0..n {
        let off = ((i % 5000) * 12) as usize;
        let hex: Vec<String> = code[off..off + 12]
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect();
        entries.insert(
            format!("fn.{}", i + 1),
            RuntimeEntry {
                kind: TargetKind::Function,
                value: 0x1000 + (i % 5000) * 12,
                quarantined: false,
                prologue: with_prologue.then(|| BytePattern::parse(&hex.join(" ")).unwrap()),
                domain: None,
                icf_shared: i % 17 == 0,
                hook_mechanism: Some(HookPreference::InlinePrologue),
            },
        );
    }
    let table = RuntimeTable {
        schema: RUNTIME_TABLE_SCHEMA.to_owned(),
        build: "a".repeat(64),
        table_version: 1,
        entries,
    };

    let json_pretty = serde_json::to_vec_pretty(&table).unwrap();
    let json = serde_json::to_vec(&table).unwrap();
    let t = Instant::now();
    let parsed: RuntimeTable = serde_json::from_slice(&json_pretty).unwrap();
    let json_ms = t.elapsed().as_secs_f64() * 1e3;

    let records: Vec<ShrtRecord> = parsed
        .entries
        .iter()
        .map(|(key, e)| ShrtRecord {
            id: key.trim_start_matches("fn.").parse().unwrap(),
            name: None,
            kind: e.kind,
            value: e.value,
            quarantined: e.quarantined,
            icf_shared: e.icf_shared,
            hook: e.hook_mechanism,
            domain: e.domain.clone(),
            prologue: e.prologue.clone(),
        })
        .collect();
    let t = Instant::now();
    let bin = encode(&[0xAA; 32], 1, &records).unwrap();
    let encode_ms = t.elapsed().as_secs_f64() * 1e3;

    let shared: Arc<[u8]> = bin.clone().into();
    let t = Instant::now();
    let rounds = 20;
    for _ in 0..rounds {
        std::hint::black_box(ShrtTable::parse(Arc::clone(&shared)).unwrap());
    }
    let parse_ms = t.elapsed().as_secs_f64() * 1e3 / f64::from(rounds);
    let shrt = ShrtTable::parse(shared).unwrap();

    let lookups = 2_000_000u32;
    let t = Instant::now();
    let mut acc = 0u64;
    for i in 0..lookups {
        let id = u64::from(i.wrapping_mul(7919) % n) + 1;
        acc += u64::from(shrt.get(id).unwrap().value);
    }
    let get_ns = t.elapsed().as_secs_f64() * 1e9 / f64::from(lookups);

    // Every value survives the trip.
    for (key, e) in &parsed.entries {
        let id: u64 = key.trim_start_matches("fn.").parse().unwrap();
        let got = shrt.get(id).unwrap();
        assert_eq!(
            (got.value, got.icf_shared, got.hook),
            (e.value, e.icf_shared, e.hook_mechanism)
        );
        if let Some(p) = &e.prologue {
            assert!(got.prologue.unwrap().matches(p.bytes()));
        }
    }

    println!("entries {n}, prologues {with_prologue}");
    println!(
        "json: {:.2} MB pretty, {:.2} MB compact, parse {json_ms:.1} ms",
        json_pretty.len() as f64 / 1e6,
        json.len() as f64 / 1e6
    );
    println!(
        "shrt: {:.2} MB, encode {encode_ms:.1} ms, parse+validate {parse_ms:.2} ms, get {get_ns:.1} ns [{acc}]",
        bin.len() as f64 / 1e6
    );
}
