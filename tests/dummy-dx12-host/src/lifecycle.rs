//! Save, load and log fixtures for the operating-system labels of the self-test's
//! record scenario, handed to the test core through one data export,
//! `sh_dummy_lifecycle` (see `dummy_host_api::DummyLifecycle`). `build.rs` exports it.
//!
//! With `--save-every n` the frame loop saves every `n` frames, alternating between
//! two callers (an autosave and a menu save), and reads a save back every third time.
//! With `--log-every n` it writes and reads a log file, the decoy: it goes through the
//! same file helpers and the same frame loop, so only the save functions themselves
//! are specific to saving. None of these is inlined, and none ends in a tail call, so
//! each one is on the stack when its file is opened.

use std::hint::black_box;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use dummy_host_api::{DummyLifecycle, DUMMY_LIFECYCLE_VERSION};

struct Config {
    save_every: u64,
    log_every: u64,
    saves: PathBuf,
    logs: PathBuf,
}

static CONFIG: OnceLock<Config> = OnceLock::new();

/// Sets the cadence and creates `saves` and `logs` next to the EXE. Off when both
/// are 0.
pub fn configure(save_every: u64, log_every: u64) -> Result<(), String> {
    if save_every == 0 && log_every == 0 {
        return Ok(());
    }
    let exe = std::env::current_exe().map_err(|e| format!("no EXE path: {e}"))?;
    let dir = exe.parent().ok_or("the EXE has no folder")?;
    let (saves, logs) = (dir.join("saves"), dir.join("logs"));
    for d in [&saves, &logs] {
        std::fs::create_dir_all(d).map_err(|e| format!("{}: {e}", d.display()))?;
    }
    println!(
        "dummy-dx12-host: saving every {save_every} frames to {}, logging every {log_every} frames",
        saves.display()
    );
    let _ = CONFIG.set(Config {
        save_every,
        log_every,
        saves,
        logs,
    });
    Ok(())
}

/// Called once per presented frame.
pub fn tick(frame: u64) {
    let Some(c) = CONFIG.get() else { return };
    if c.save_every > 0 && frame.is_multiple_of(c.save_every) {
        let n = frame / c.save_every;
        if n.is_multiple_of(2) {
            let _ = autosave(n);
        } else {
            // A menu save is followed by a load, so a short recording sees enough of
            // both (the ranking wants at least five of each).
            let _ = menu_save(n);
            let _ = sh_dummy_load_game(1);
        }
    }
    if c.log_every > 0 && frame.is_multiple_of(c.log_every) {
        let _ = sh_dummy_write_log(frame);
    }
}

/// The one helper every write goes through.
#[inline(never)]
fn write_bytes(path: &Path, bytes: &[u8]) -> u64 {
    match std::fs::write(black_box(path), black_box(bytes)) {
        Ok(()) => bytes.len() as u64,
        Err(e) => {
            eprintln!("dummy-dx12-host: writing {}: {e}", path.display());
            0
        }
    }
}

/// The one helper every read goes through.
#[inline(never)]
fn read_bytes(path: &Path) -> u64 {
    std::fs::read(black_box(path)).map_or(0, |b| b.len() as u64)
}

#[inline(never)]
fn autosave(n: u64) -> u64 {
    black_box(sh_dummy_save_game(black_box(0))) + n
}

#[inline(never)]
fn menu_save(n: u64) -> u64 {
    black_box(sh_dummy_save_game(black_box(1))) + n
}

/// Writes one save through `write_save_file`.
#[inline(never)]
pub extern "C" fn sh_dummy_save_game(slot: u64) -> u64 {
    black_box(sh_dummy_write_save_file(black_box(slot))) + 1
}

/// Writes `saves\slot<n>.sav`.
#[inline(never)]
pub extern "C" fn sh_dummy_write_save_file(slot: u64) -> u64 {
    let Some(c) = CONFIG.get() else { return 0 };
    let body = [0x53u8, 0x41, 0x56, 0x45, (slot & 0xFF) as u8];
    black_box(write_bytes(&c.saves.join(format!("slot{slot}.sav")), &body)) + 1
}

/// Reads a save back through `read_save_file`.
#[inline(never)]
pub extern "C" fn sh_dummy_load_game(slot: u64) -> u64 {
    black_box(sh_dummy_read_save_file(black_box(slot))) + 1
}

/// Reads `saves\slot<n>.sav`.
#[inline(never)]
pub extern "C" fn sh_dummy_read_save_file(slot: u64) -> u64 {
    let Some(c) = CONFIG.get() else { return 0 };
    black_box(read_bytes(&c.saves.join(format!("slot{slot}.sav")))) + 1
}

/// The decoy: writes the log, then reads it back, through the same helpers.
#[inline(never)]
pub extern "C" fn sh_dummy_write_log(frame: u64) -> u64 {
    let Some(c) = CONFIG.get() else { return 0 };
    let path = c.logs.join("host.log");
    let line = format!("frame {frame}\n");
    let wrote = black_box(write_bytes(&path, line.as_bytes()));
    wrote + black_box(read_bytes(&path)) + 1
}

/// The table the test core finds with `GetProcAddress` on the host EXE.
// Exported by name (build.rs); the test core reads it, nothing writes it.
#[allow(unsafe_code)] // `no_mangle`: the test core finds the table by name.
#[no_mangle]
#[allow(non_upper_case_globals)]
pub static sh_dummy_lifecycle: DummyLifecycle = DummyLifecycle {
    struct_size: core::mem::size_of::<DummyLifecycle>() as u32,
    version: DUMMY_LIFECYCLE_VERSION,
    save_game: Some(sh_dummy_save_game),
    write_save_file: Some(sh_dummy_write_save_file),
    load_game: Some(sh_dummy_load_game),
    read_save_file: Some(sh_dummy_read_save_file),
    write_log: Some(sh_dummy_write_log),
};
