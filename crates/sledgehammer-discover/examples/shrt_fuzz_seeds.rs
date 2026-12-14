//! Writes a few valid `.shrt` tables into a folder, as the seed corpus for the
//! `shrt_parse` fuzz target (`fuzz/`). Usage: `shrt_fuzz_seeds <dir>`.
use sledgehammer_discover::shrt_writer::{encode, ShrtRecord};
use sledgehammer_scan::{BytePattern, HookPreference, TargetKind};

fn record(id: u64, variant: u64) -> ShrtRecord {
    let kinds = [
        TargetKind::Function,
        TargetKind::Data,
        TargetKind::Vtable,
        TargetKind::FieldOffset,
    ];
    let kind = kinds[(variant % 4) as usize];
    let prologue = match (kind, variant % 3) {
        (TargetKind::Function, 0) => Some("48 89 5C 24 ?? 57 48 83 EC 20 8B DA"),
        (TargetKind::Function, 1) => Some("40 53 48 83"),
        _ => None,
    };
    ShrtRecord {
        id,
        name: (variant % 4 != 3).then(|| format!("seed.{variant}.{id}")),
        kind,
        value: 0x1000 + u32::try_from(id % 0x10_000).unwrap_or(0) * 16,
        quarantined: variant % 7 == 5,
        icf_shared: false,
        hook: (kind == TargetKind::Function).then_some(HookPreference::InlinePrologue),
        domain: variant
            .is_multiple_of(2)
            .then(|| format!("cap.{}", variant % 3)),
        prologue: prologue.map(|p| BytePattern::parse(p).expect("seed pattern")),
    }
}

fn main() {
    let dir = std::env::args()
        .nth(1)
        .expect("usage: shrt_fuzz_seeds <dir>");
    std::fs::create_dir_all(&dir).expect("create the corpus folder");
    for (n, (base, count)) in [(1u64, 1u64), (10, 3), (100, 17), (1 << 40, 64)]
        .into_iter()
        .enumerate()
    {
        let records: Vec<ShrtRecord> = (0..count)
            .filter(|i| count < 4 || i % 5 != 2) // leave holes in the larger tables
            .map(|i| record(base + i, i + n as u64))
            .collect();
        let bytes = encode(&[n as u8; 32], 1, &records).expect("seed table");
        std::fs::write(format!("{dir}/seed-{n}.shrt"), bytes).expect("write a seed");
    }
    std::fs::write(
        format!("{dir}/seed-empty.shrt"),
        encode(&[0; 32], 0, &[]).expect("empty table"),
    )
    .expect("write a seed");
}
