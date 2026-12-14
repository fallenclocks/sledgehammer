//! Review measurement: boot cost of a universal JSON runtime table.
use std::collections::BTreeMap;
use std::time::Instant;

use sledgehammer_rt::RuntimeSession;
use sledgehammer_scan::runtime_table::{RuntimeEntry, RuntimeTable, RUNTIME_TABLE_SCHEMA};
use sledgehammer_scan::testing::{PeBuilder, DEFAULT_IMAGE_BASE, SCN_CODE, SCN_RDATA};
use sledgehammer_scan::{BytePattern, HookPreference, PeImage, TargetKind};

fn main() {
    let n: u32 = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(160_000);
    let domain = std::env::args().nth(2);
    let stride = 12u32;
    let slots = 5000u32;
    let mut code = vec![0u8; (slots * stride + 0x100) as usize];
    for (i, b) in code.iter_mut().enumerate() {
        *b = (i as u32).wrapping_mul(2654435761).to_le_bytes()[1];
    }
    let builder = PeBuilder::new()
        .section(".text", SCN_CODE, code.clone())
        .section(".rdata", SCN_RDATA, vec![0u8; 0x1000]);
    let mapped = builder.build_mapped();
    let image = PeImage::from_mapped(&mapped, DEFAULT_IMAGE_BASE).unwrap();
    let text_rva = image.sections()[0].virtual_address;

    let mut entries = BTreeMap::new();
    for i in 0..n {
        let rva = text_rva + (i % slots) * stride;
        let off = ((i % slots) * stride) as usize;
        let hex: Vec<String> = code[off..off + 12]
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect();
        entries.insert(
            format!("fn.{}", i + 1),
            RuntimeEntry {
                kind: TargetKind::Function,
                value: rva,
                quarantined: false,
                prologue: Some(BytePattern::parse(&hex.join(" ")).unwrap()),
                domain: domain.clone(),
                icf_shared: false,
                hook_mechanism: Some(HookPreference::InlinePrologue),
            },
        );
    }
    let sha = "a".repeat(64);
    let table = RuntimeTable {
        schema: RUNTIME_TABLE_SCHEMA.to_owned(),
        build: sha.clone(),
        table_version: 1,
        entries,
    };
    let json = serde_json::to_vec_pretty(&table).unwrap();
    println!("entries: {n}, json: {:.2} MB", json.len() as f64 / 1e6);

    let t = Instant::now();
    let parsed: RuntimeTable = serde_json::from_slice(&json).unwrap();
    let parse_ms = t.elapsed().as_secs_f64() * 1e3;

    let t = Instant::now();
    let session = RuntimeSession::from_runtime_table(parsed, &sha, &image, 0).unwrap();
    let boot_ms = t.elapsed().as_secs_f64() * 1e3;
    println!("parse: {parse_ms:.1} ms, session boot (validate+resolve+quarantine): {boot_ms:.1} ms, resolved: {}", session.resolved().len());

    let t = Instant::now();
    let mut acc = 0u64;
    let lookups = 100_000u32;
    for i in 0..lookups {
        let id = format!("fn.{}", (i.wrapping_mul(7919) % n) + 1);
        acc += u64::from(session.resolve_rva(&id).unwrap().0);
    }
    println!(
        "RuntimeSession::resolve_rva: {:.0} ns/lookup (incl. key format) [{acc}]",
        t.elapsed().as_secs_f64() * 1e9 / f64::from(lookups)
    );

    let resolution = session
        .table()
        .expect("a JSON session")
        .resolve(&sha, &image);
    let t = Instant::now();
    let k = 20u32;
    for i in 0..k {
        let id = format!("fn.{}", i + 1);
        let _ = session
            .table()
            .expect("a JSON session")
            .resolve_checked(&resolution, &id);
    }
    println!(
        "RuntimeTable::resolve_checked: {:.3} ms/lookup (domain={:?})",
        t.elapsed().as_secs_f64() * 1e3 / f64::from(k),
        domain
    );
}
