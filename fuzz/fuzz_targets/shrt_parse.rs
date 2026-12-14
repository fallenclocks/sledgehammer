//! `ShrtTable::parse` on arbitrary bytes, then every lookup a reader can make on what it
//! accepts. Seed the corpus with `cargo run -p sledgehammer-discover --example
//! shrt_fuzz_seeds -- fuzz/corpus/shrt_parse`: valid tables reach far deeper than noise,
//! because the checksum refuses almost every random buffer.
#![no_main]

use std::sync::Arc;

use libfuzzer_sys::fuzz_target;
use sledgehammer_scan::shrt::{layout, ShrtTable};

fuzz_target!(|data: &[u8]| {
    // As given (damage: the checksum should refuse almost all of it), then resealed with
    // a valid checksum (a deliberate edit), which is what reaches the section checks.
    check(data);
    if data.len() >= 32 {
        let mut sealed = data.to_vec();
        let sum = layout::fnv64(&sealed, 24..32);
        sealed[24..32].copy_from_slice(&sum.to_le_bytes());
        check(&sealed);
    }
});

fn check(data: &[u8]) {
    let bytes: Arc<[u8]> = data.into();
    let Ok(table) = ShrtTable::parse(bytes) else {
        return;
    };
    let _ = (table.build(), table.table_version(), table.byte_len());
    let probe = [0x48u8; 32];
    let jumped = [0xE9u8; 32];
    for (id, entry) in table.entries().take(4096) {
        assert_eq!(table.get(id), Some(entry));
        if let Some(domain) = entry.domain {
            assert!(table.domain(domain).is_some());
        }
        if let Some(check) = entry.prologue {
            let _ = check.matches(&probe) || check.tail_matches(&jumped);
            let _ = check.matches(&probe[..check.len().min(probe.len()) / 2]);
        }
    }
    for index in 0..table.domain_count().min(64) {
        let _ = table.domain(u16::try_from(index).unwrap_or(u16::MAX));
    }
    let base = table.id_base();
    for id in [0, 1, base.wrapping_sub(1), base, u64::MAX] {
        let _ = table.get(id);
    }
    let names: Vec<(u64, String)> = table
        .names()
        .take(1024)
        .map(|(id, name)| (id, name.to_owned()))
        .collect();
    for (_, name) in &names {
        // Two names may share a hash; `find` returns an entry whose name matches.
        let _ = table.find(name);
    }
    let _ = table.find("");
}
