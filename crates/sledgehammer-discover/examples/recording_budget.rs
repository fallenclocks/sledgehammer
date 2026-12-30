//! Accelerated recorder workload. No game, microphone or process access.
//! Usage: recording_budget [mixed|dense|scattered|resident|offloaded] [MiB] [sweeps]
use std::time::{Duration, Instant};

use sledgehammer_discover::play::{
    keeper::Pace,
    log::{self, Writer, PAGE},
    Keeper,
};
use sledgehammer_emu::frozen::{Region, Source};

struct Workload {
    regions: Vec<Region>,
    dense: bool,
    step: u32,
    fixed_end: u64,
}

impl Source for Workload {
    fn regions(&self) -> &[Region] {
        &self.regions
    }

    fn read(&self, address: u64, buffer: &mut [u8]) -> bool {
        // Produce the same data at every worker count. One quarter of the
        // mixed pages have data. Some of them become quiet after warm-up.
        for (i, page) in buffer.as_chunks_mut::<PAGE>().0.iter_mut().enumerate() {
            let id = address / PAGE as u64 + i as u64;
            if !self.dense && !id.is_multiple_of(4) {
                page.fill(0);
                continue;
            }
            page.fill((id / 4 % 251) as u8 + 1);
            let value = if address < self.fixed_end {
                41
            } else if id.is_multiple_of(32) {
                self.step / 7
            } else {
                self.step.min(18)
            };
            page[..4].copy_from_slice(&value.to_le_bytes());
        }
        true
    }

    fn modules(&self) -> &[u64] {
        &[]
    }

    fn thread(&self) -> u64 {
        0
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let profile = args.next().unwrap_or_else(|| "mixed".to_owned());
    let mib = args.next().as_deref().unwrap_or("64").parse::<u64>()?;
    let sweeps = args.next().as_deref().unwrap_or("360").parse::<u32>()?;
    if !matches!(
        profile.as_str(),
        "mixed" | "dense" | "scattered" | "resident" | "offloaded"
    ) || !(1..=1024).contains(&mib)
        || !(1..=10000).contains(&sweeps)
    {
        return Err(
            "expected mixed|dense|scattered|resident|offloaded, 1..1024 MiB, 1..10000 sweeps"
                .into(),
        );
    }
    let stride = if profile == "scattered" {
        1 << 32
    } else {
        1 << 20
    };
    let fixed = if matches!(profile.as_str(), "resident" | "offloaded") {
        mib / 2
    } else {
        0
    };
    let base = 1 << 36;
    let fixed_end = base + (fixed << 20);
    let images = if fixed > 0 {
        vec![(base, fixed_end)]
    } else {
        Vec::new()
    };
    let mut source = Workload {
        regions: (0..mib)
            .map(|i| Region {
                start: base + i * stride,
                len: 1 << 20,
                writable: i >= fixed,
                executable: false,
                private: true,
            })
            .collect(),
        dense: profile == "dense" || fixed > 0,
        fixed_end,
        step: 0,
    };
    let dir = tempfile::tempdir()?;
    let changes = dir.path().join("changes.bin");
    let checkpoint = dir.path().join("memory.bin");
    let mut output = Writer::create(&changes)?;
    let mut keeper = Keeper::default();
    if profile == "offloaded" {
        keeper.offload_fixed(dir.path())?;
    }
    let start = Instant::now();
    let mut expected = 0;
    for step in 0..sweeps {
        source.step = step;
        let (groups, stats) = keeper.look(
            &source,
            &images,
            &Pace {
                now: &|| step * 10_000,
                over: Duration::ZERO,
                threads: 2,
                glance: None,
                stop: &|| false,
            },
        );
        expected += stats.changes;
        output.look(&groups)?;
    }
    let capture_ms = start.elapsed().as_millis();
    let (ram, disk) = keeper.payload_bytes();
    keeper.save(&checkpoint)?;
    let saved_ms = start.elapsed().as_millis() - capture_ms;
    drop(keeper);
    let mut actual = 0;
    log::read(&changes, |group| actual += group.words.len() as u64)?;
    assert_eq!(actual, expected);
    let saved = log::Saved::open(&checkpoint)?;
    assert_eq!(saved.payload_bytes(), ram + disk);
    let mut page = [0; PAGE];
    let mut want = [0; PAGE];
    for region in &source.regions {
        for at in (region.start..region.start + region.len).step_by(PAGE) {
            assert!(source.read(at, &mut want) && saved.read(at, &mut page));
            assert_eq!(page, want);
        }
    }
    println!(
        "{}",
        serde_json::json!({
            "profile": profile, "mib": mib, "sweeps": sweeps, "capture_ms": capture_ms,
            "page_bytes_ram": ram, "page_bytes_disk": disk, "replay_page_bytes": saved.payload_bytes(),
            "save_ms": saved_ms, "changes": actual, "trace_bytes": output.bytes,
            "checkpoint_bytes": checkpoint.metadata()?.len()
        })
    );
    Ok(())
}
