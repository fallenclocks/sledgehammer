//! Write a synthetic recording for scripts/discovery/benchmark.py. No process access.
use std::{fs, io};

use serde::Deserialize;
use sledgehammer_discover::play::{
    files,
    log::{self, Changed, Piece, Writer, CHUNK},
    Session, PLAY_SCHEMA,
};
use sledgehammer_emu::frozen::Region;
use sledgehammer_scan::testing::section_rva;

#[path = "support/shop.rs"]
mod shop;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Run {
    build: String,
    start: u64,
    rows: Vec<Vec<u32>>,
    #[serde(default)]
    installed: bool,
    /// Put the row in an object behind two pointers that relocate on every launch.
    #[serde(default)]
    indirect: bool,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::args_os().nth(1).ok_or("missing new directory")?;
    let dir = std::path::Path::new(&dir);
    if std::env::args_os().nth(2).is_some_and(|s| s == "--install") {
        // A closed, inert test image. Use the real digest and data layout in
        // both the library and consumer tests.
        let version: u8 = std::env::args().nth(3).ok_or("version")?.parse()?;
        let image = shop::image(version);
        fs::create_dir(dir)?;
        fs::write(dir.join("WalletFixture.exe"), image)?;
        println!("{}", section_rva(1));
        return Ok(());
    }
    let run: Run = serde_json::from_reader(io::stdin().lock())?;
    let n = run.rows.first().ok_or("empty recording")?.len();
    if !(1..=1024).contains(&n)
        || !(2..=512).contains(&run.rows.len())
        || run.rows.iter().any(|row| row.len() != n)
    {
        return Err("expected 2..512 equal rows of 1..1024 words".into());
    }
    fs::create_dir(dir)?;
    let base = 0x1_4000_0000 + (run.start % 256) * CHUNK as u64;
    let heap = 0x1_9000_0000 + (run.start % 256) * CHUNK as u64;
    let row_at = if run.indirect { heap } else { base };
    let row_offset = if run.indirect {
        0x4000 + (run.start as usize % 8) * 0x400
    } else {
        0
    };
    let mut writer = Writer::create(&dir.join(files::CHANGES))?;
    let mut session = Session {
        schema: PLAY_SCHEMA.into(),
        build: run.build,
        start: run.start,
        base: if run.installed {
            base - u64::from(section_rva(1))
        } else {
            base
        },
        every_ms: 1000,
        looks: run.rows.len() as u32,
        ms: run.rows.len() as u32 * 1000,
        ..Session::default()
    };
    session.memory_ms = Some(session.ms);
    for (i, pair) in run.rows.windows(2).enumerate() {
        let after = (i as u32 + 1) * 1000;
        let words: Vec<_> = pair[0]
            .iter()
            .zip(&pair[1])
            .enumerate()
            .filter(|(_, (a, b))| a != b)
            .map(|(j, (&a, &b))| ((row_offset / 4 + j) as u16, a, b))
            .collect();
        session.changes += words.len() as u64;
        writer.look(&[Changed {
            chunk: row_at,
            before: after - 100,
            after,
            words,
        }])?;
    }
    let mut bytes = vec![0; CHUNK];
    for (dst, word) in bytes[row_offset..]
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .zip(&run.rows[run.rows.len() - 1])
    {
        dst.copy_from_slice(&word.to_le_bytes());
    }
    let region = Region {
        start: base,
        len: CHUNK as u64,
        writable: true,
        executable: false,
        private: false,
    };
    let mut regions = vec![region];
    let mut pieces = Vec::new();
    let mut data;
    if run.indirect {
        data = vec![0; CHUNK];
        data[0x20..0x28].copy_from_slice(&(heap + 0x100).to_le_bytes());
        bytes[0x128..0x130].copy_from_slice(&(heap + row_offset as u64).to_le_bytes());
        regions.push(Region {
            start: heap,
            len: CHUNK as u64,
            writable: true,
            executable: false,
            private: true,
        });
        pieces.push(Piece {
            at: base,
            pages: u16::MAX,
            bytes: &data,
        });
    }
    pieces.push(Piece {
        at: row_at,
        pages: u16::MAX,
        bytes: &bytes,
    });
    log::save(
        &dir.join(files::MEMORY),
        &regions,
        &[(session.base, base + CHUNK as u64)],
        &pieces,
    )?;
    fs::write(dir.join(files::SESSION), serde_json::to_vec(&session)?)?;
    Ok(())
}
