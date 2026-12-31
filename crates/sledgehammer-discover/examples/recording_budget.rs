//! Accelerated recorder workload. No game, microphone or process access.
//! Usage: recording_budget [mixed|dense|scattered|resident|offloaded|compact] [MiB] [sweeps]
//! [wall interval ms] [checkpoint every N sweeps]. No pacing by default.
//! Or: recording_budget sample-cold <memory.bin>. Local, aggregate-only
//! upper bound on savings if the sampled pages were completely quiet.
use std::time::{Duration, Instant};

use sledgehammer_discover::naming::reader_sha256;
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

fn p95(mut samples: Vec<u128>) -> Option<u128> {
    samples.sort_unstable();
    let rank = (samples.len() * 95).div_ceil(100);
    samples.get(rank.checked_sub(1)?).copied()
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

/// Sample up to 256 MiB of full writable chunks across a saved checkpoint.
/// Do not print any addresses or store a second copy. These are cold data,
/// so this says nothing about the fraction that stays quiet during play.
fn sample_cold(file: &str) -> Result<(), Box<dyn std::error::Error>> {
    use sledgehammer_discover::play::log::{Saved, CHUNK};
    let saved = Saved::open(std::path::Path::new(file))?;
    let block = CHUNK as u64;
    let addresses = || {
        saved
            .regions()
            .iter()
            .filter(|r| r.writable && !r.executable)
            .flat_map(|r| (r.start.div_ceil(block)..(r.start + r.len) / block).map(|n| n * block))
    };
    let stride = addresses().count().div_ceil(4096).max(1);
    let mut bytes = vec![0; CHUNK];
    let mut check = vec![0; CHUNK];
    let (mut sampled, mut empty, mut unavailable, mut original, mut compressed) = (0, 0, 0, 0, 0);
    let mut packing = Duration::ZERO;
    let mut unpacking = Duration::ZERO;
    for at in addresses().step_by(stride) {
        if !saved.read(at, &mut bytes) {
            unavailable += 1;
            continue;
        }
        sampled += 1;
        let mut used = 0;
        for page in 0..16 {
            let start = page * PAGE;
            if bytes[start..start + PAGE] != [0; PAGE] {
                bytes.copy_within(start..start + PAGE, used);
                used += PAGE;
            }
        }
        if used == 0 {
            empty += 1;
            continue;
        }
        original += used;
        let begin = Instant::now();
        let packed = lz4_flex::block::compress(&bytes[..used]);
        packing += begin.elapsed();
        if packed.len() > used * 3 / 4 {
            compressed += used;
            continue;
        }
        compressed += packed.len();
        let begin = Instant::now();
        let len = lz4_flex::block::decompress_into(&packed, &mut check)?;
        unpacking += begin.elapsed();
        if len != used || bytes[..used] != check[..used] {
            return Err("cold chunk failed to round trip".into());
        }
    }
    println!(
        "{}",
        serde_json::json!({
            "profile":"sample-cold", "chunks":sampled, "unavailable": unavailable,
            "zero_chunks":empty, "before":original, "after":compressed, "pack_us":packing.as_micros(),
            "unpack_us":unpacking.as_micros(), "verified":true, "live_savings":null
        })
    );
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let profile = args.next().unwrap_or_else(|| "mixed".to_owned());
    if profile == "sample-cold" {
        let file = args.next().ok_or("expected memory.bin")?;
        if args.next().is_some() {
            return Err("expected only memory.bin".into());
        }
        return sample_cold(&file);
    }
    let mib = args.next().as_deref().unwrap_or("64").parse::<u64>()?;
    let sweeps = args.next().as_deref().unwrap_or("360").parse::<u32>()?;
    let period = args.next().as_deref().unwrap_or("0").parse::<u32>()?;
    let every = args.next().as_deref().unwrap_or("0").parse::<u32>()?;
    if !matches!(
        profile.as_str(),
        "mixed" | "dense" | "scattered" | "resident" | "offloaded" | "compact"
    ) || !(1..=1024).contains(&mib)
        || !(1..=10000).contains(&sweeps)
        || period > 60_000
        || args.next().is_some()
    {
        return Err(
            "expected profile, 1..1024 MiB, 1..10000 sweeps, 0..60000 ms, checkpoint interval"
                .into(),
        );
    }
    let stride = if profile == "scattered" {
        1 << 32
    } else {
        1 << 20
    };
    let fixed = if matches!(profile.as_str(), "resident" | "offloaded" | "compact") {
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
    if matches!(profile.as_str(), "offloaded" | "compact") {
        keeper.offload_fixed(dir.path())?;
    }
    keeper.compress_quiet = profile == "compact";
    let start = Instant::now();
    let mut expected = 0;
    let interval = Duration::from_millis(u64::from(period));
    let mut previous = start;
    let mut longest_gap = Duration::ZERO;
    let mut longest_sweep = Duration::ZERO;
    let mut gaps_us = Vec::new();
    let mut sweep_us = Vec::new();
    let mut dropped = 0;
    let mut omitted = 0;
    let mut checkpoints = Vec::new();
    for step in 0..sweeps {
        let before = Instant::now();
        if step > 0 {
            let gap = before.duration_since(previous);
            longest_gap = longest_gap.max(gap);
            gaps_us.push(gap.as_micros());
        }
        previous = before;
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
        dropped += stats.dropped;
        omitted = omitted.max(stats.left_out);
        output.look(&groups)?;
        let elapsed = before.elapsed();
        longest_sweep = longest_sweep.max(elapsed);
        sweep_us.push(elapsed.as_micros());
        if every > 0 && (step + 1).is_multiple_of(every) && step + 1 < sweeps {
            let begin = Instant::now();
            keeper.checkpoint(&checkpoint)?;
            checkpoints.push(begin.elapsed().as_millis());
            eprintln!("checkpoint after {} sweeps, {expected} changes", step + 1);
        }
        if let Some(time) = (interval * (step + 1)).checked_sub(start.elapsed()) {
            std::thread::sleep(time);
        }
    }
    let capture_ms = start.elapsed().as_millis();
    let (ram, disk) = keeper.payload_bytes();
    let compressed_savings = keeper.compressed_savings();
    keeper.checkpoint(&checkpoint)?;
    let saved_ms = start.elapsed().as_millis() - capture_ms;
    drop(keeper);
    let mut actual = 0;
    log::read(&changes, |group| actual += group.words.len() as u64)?;
    assert_eq!(actual, expected);
    let file = std::fs::File::open(&changes)?;
    let checksum = reader_sha256(&file, file.metadata()?.len())?;
    let saved = log::Saved::open(&checkpoint)?;
    assert_eq!(saved.payload_bytes(), ram + disk + compressed_savings);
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
            "compressed_savings": compressed_savings,
            "save_ms": saved_ms, "changes": actual, "trace_bytes": output.bytes,
            "trace_sha256": checksum,
            "p95_sweep_us": p95(sweep_us), "p95_gap_us": p95(gaps_us),
            "checkpoint_bytes": checkpoint.metadata()?.len(),
            "period_ms": period, "checkpoints_ms": checkpoints,
            "max_sweep_ms": longest_sweep.as_millis(), "max_gap_ms": longest_gap.as_millis(),
            "dropped": dropped, "left_out_bytes": omitted
        })
    );
    Ok(())
}
