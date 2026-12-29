//! Harvesting the running game (Windows only).
//!
//! Some EXEs are protected: their code is scrambled on disk and restored in memory once
//! the game runs, so a harvest of the file finds almost nothing. [`Harvester`] waits,
//! copies the game's own module from memory into a private buffer (pages it cannot read
//! stay zero), and runs [`sledgehammer_discover::live::harvest_image`] on the copy on a
//! low-priority background thread. Only the result is written: strings, class names,
//! registries and call edges. The copy itself never leaves memory. Later passes (code
//! some protections decode only on first use) are merged into the same file.

#![allow(unsafe_code)] // Module and page queries are FFI; the copy reads game memory.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde::Serialize;
use sledgehammer_discover::address_db::AddressDb;
use sledgehammer_discover::frozen_types::FrozenTypes;
use sledgehammer_discover::live::{
    harvest_image, harvest_structure_with_catalog, Harvest, MergeCounts,
};
use sledgehammer_discover::live_registry::ModuleMap;
use sledgehammer_discover::member_lists;
use sledgehammer_discover::memory_db::{harvest_memory_db, merge_passes, PlaintextCounts};
use sledgehammer_discover::snapshot::{DataLook, Pass, Snapshots};
use sledgehammer_emu::process::GameData;
use sledgehammer_scan::PeImage;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Memory::{
    VirtualQuery, MEMORY_BASIC_INFORMATION, MEM_COMMIT, PAGE_GUARD, PAGE_NOACCESS,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentThread, SetThreadPriority, THREAD_PRIORITY_LOWEST,
};

use crate::sampler::sha256_file;

/// One harvest pass, in counts (safe to share).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct HarvestSummary {
    /// 1 for the first pass.
    pub pass: u32,
    /// Bytes of the module copied.
    pub image_bytes: u64,
    /// Bytes that could not be read (left zero).
    pub unreadable_bytes: u64,
    /// RTTI classes in the file after this pass.
    pub classes: usize,
    /// Code-referenced strings in the file after this pass.
    pub strings: usize,
    /// Name/function registries in the file after this pass.
    pub registries: usize,
    /// Distinct call edges in the file after this pass.
    pub call_edges: usize,
    /// What this pass added to the earlier ones (all of it for the first pass).
    pub added: MergeCounts,
    /// Milliseconds the copy and harvest took.
    pub millis: u64,
    /// With an address database requested: what this pass found, by plaintext class
    /// (`sledgehammer_discover::memory_db`), and the functions in the merged database.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address_db: Option<AddressDbSummary>,
    /// With live descriptor registries requested: accepted groups and entries captured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub live_registries: Option<LiveRegistriesSummary>,
    /// With a snapshot report requested: what the tools for program files found in this pass.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<Pass>,
}

/// The address-database part of one pass, in counts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct AddressDbSummary {
    /// Functions of this pass by class.
    pub pass: PlaintextCounts,
    /// Functions in the database after merging every pass.
    pub functions: usize,
}

/// The live descriptor-registry part of one pass, in counts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct LiveRegistriesSummary {
    /// Accepted descriptor groups (unique vtable + unambiguous name/value fields).
    pub groups: usize,
    /// Total name/value entries across all accepted groups.
    pub entries: usize,
    /// Groups with enough objects that were rejected as ambiguous.
    pub rejected: usize,
}

/// What a harvest writes besides the harvest file.
#[derive(Debug, Clone, Default)]
pub struct HarvestOptions {
    /// Metadata-only `sledgehammer.structure/2` JSON, written each pass.
    pub structure_out: Option<PathBuf>,
    /// Most functions in the structure harvest.
    pub max_structure_functions: usize,
    /// The address database built from memory (`sledgehammer.address-db/1`, no code
    /// bytes, only functions whose bytes are shown to be real code), merged across
    /// passes. Its report (`sledgehammer.memory-db-report/1`, `image_source: memory`)
    /// goes next to it as `<stem>.report.json`.
    pub address_db_out: Option<PathBuf>,
    /// Build-bound runtime-populated descriptor registries (`sledgehammer.live-registries/1`,
    /// zero code bytes), scanned from process heap/data after dropping the private module copy.
    pub live_registries_out: Option<PathBuf>,
    /// What the tools for program files find in the copy, in counts and without names
    /// (`sledgehammer.snapshot/1`), pass by pass. What they found in the last pass goes next
    /// to it as `<stem>.found.json`: names and addresses, no code. The list of types in the
    /// game's data goes to `<stem>.data.json`.
    pub snapshot_out: Option<PathBuf>,
    /// Stop after this many passes (0: go on until cancelled).
    pub max_passes: u32,
}

type Results = Arc<Mutex<Vec<Result<HarvestSummary, String>>>>;

/// Harvest passes running on their own thread.
pub struct Harvester {
    cancel: Arc<AtomicBool>,
    results: Results,
    thread: Option<JoinHandle<()>>,
}

impl Harvester {
    /// Waits `first` (cancellable), then harvests the main module of this process into
    /// `out` (JSON, see [`sledgehammer_discover::live::Harvest`]); with `every`, harvests
    /// again at that interval until cancelled, merging what each pass adds into the same
    /// file. `exe` is hashed so the file matches its build.
    ///
    /// # Errors
    ///
    /// The thread could not be started.
    pub fn start(
        out: PathBuf,
        exe: PathBuf,
        first: Duration,
        every: Option<Duration>,
    ) -> std::io::Result<Self> {
        Self::start_with_structure(out, None, 0, exe, first, every)
    }

    /// Waits `first` (cancellable), then harvests the main module of this process into
    /// `out` (JSON, see [`sledgehammer_discover::live::Harvest`]) and optionally runs
    /// [`sledgehammer_discover::live::harvest_structure`] on the in-memory module copy
    /// before dropping it, atomically writing metadata-only `sledgehammer.structure/2`
    /// JSON to `structure_out`. The memory copy never leaves RAM.
    ///
    /// # Errors
    ///
    /// The thread could not be started.
    pub fn start_with_structure(
        out: PathBuf,
        structure_out: Option<PathBuf>,
        max_structure_functions: usize,
        exe: PathBuf,
        first: Duration,
        every: Option<Duration>,
    ) -> std::io::Result<Self> {
        Self::start_with_options(
            out,
            HarvestOptions {
                structure_out,
                max_structure_functions,
                ..HarvestOptions::default()
            },
            exe,
            first,
            every,
        )
    }

    /// [`Harvester::start`] with the extra outputs of `options`. The module copy never
    /// leaves memory; only the outputs named are written.
    ///
    /// # Errors
    ///
    /// The thread could not be started.
    pub fn start_with_options(
        out: PathBuf,
        options: HarvestOptions,
        exe: PathBuf,
        first: Duration,
        every: Option<Duration>,
    ) -> std::io::Result<Self> {
        let cancel = Arc::new(AtomicBool::new(false));
        let results: Results = Arc::default();
        let (flag, sink) = (Arc::clone(&cancel), Arc::clone(&results));
        let thread = std::thread::Builder::new()
            .name("sledgehammer-harvest".into())
            .spawn(move || {
                // SAFETY: Lowers this thread's own priority; no other effect.
                unsafe {
                    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_LOWEST);
                }
                let begun = Instant::now();
                let push = |r| {
                    if let Ok(mut v) = sink.lock() {
                        v.push(r);
                    }
                };
                let sha = match sha256_file(&exe) {
                    Ok(s) => s,
                    Err(e) => return push(Err(format!("{}: {e}", exe.display()))),
                };
                let mut merged: Option<Harvest> = None;
                let mut merged_db: Option<AddressDb> = None;
                let mut snapshots = options.snapshot_out.as_ref().map(|_| Snapshots::new(&sha));
                let mut next = first;
                let mut pass = 0u32;
                loop {
                    while begun.elapsed() < next {
                        if flag.load(Ordering::Acquire) {
                            return;
                        }
                        std::thread::sleep(Duration::from_millis(200));
                    }
                    pass += 1;
                    let every = every.filter(|e| !e.is_zero());
                    let last = every.is_none() || pass == options.max_passes;
                    // Reading the program file is much work, so it never falls into the
                    // game's start: it comes with the last pass, or the first of no fixed end.
                    let read_file = last || (options.max_passes == 0 && pass == 1);
                    let taken = format!(
                        "in-process, {pass} pass(es), the last {} s after the first frame",
                        begun.elapsed().as_secs()
                    );
                    push(run(
                        &out,
                        &options,
                        &sha,
                        &taken,
                        pass,
                        read_file.then_some(exe.as_path()),
                        &mut merged,
                        &mut merged_db,
                        &mut snapshots,
                    ));
                    match every {
                        Some(e) if !last => next = begun.elapsed() + e,
                        _ => return,
                    }
                }
            })?;
        Ok(Self {
            cancel,
            results,
            thread: Some(thread),
        })
    }

    /// Results of the passes finished since the last call.
    #[must_use]
    pub fn drain(&self) -> Vec<Result<HarvestSummary, String>> {
        self.results
            .lock()
            .map(|mut v| std::mem::take(&mut *v))
            .unwrap_or_default()
    }

    /// `true` once no more passes will run.
    #[must_use]
    pub fn is_finished(&self) -> bool {
        self.thread.as_ref().is_none_or(JoinHandle::is_finished)
    }

    /// Waits until no more passes will run (only returns on its own without `every`),
    /// then returns every result not yet drained.
    #[must_use]
    pub fn join(mut self) -> Vec<Result<HarvestSummary, String>> {
        if let Some(t) = self.thread.take() {
            if t.join().is_err() {
                return vec![Err("the harvest thread panicked".to_owned())];
            }
        }
        self.drain()
    }
}

impl Drop for Harvester {
    fn drop(&mut self) {
        // Do not wait: at process exit the thread may already be gone.
        self.cancel.store(true, Ordering::Release);
    }
}

fn write_json_atomic<T: Serialize>(path: &std::path::Path, value: &T) -> Result<(), String> {
    use std::io::Write;
    if let Some(dir) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    let mut tmp_name = path
        .file_name()
        .map(std::ffi::OsString::from)
        .ok_or_else(|| format!("{}: missing file name", path.display()))?;
    tmp_name.push(".tmp");
    let tmp = path.with_file_name(tmp_name);
    {
        let file = std::fs::File::create(&tmp).map_err(|e| format!("{}: {e}", tmp.display()))?;
        let mut writer = std::io::BufWriter::new(file);
        serde_json::to_writer(&mut writer, value).map_err(|e| e.to_string())?;
        writer
            .flush()
            .map_err(|e| format!("{}: {e}", tmp.display()))?;
        let inner = writer
            .into_inner()
            .map_err(|e| format!("{}: {}", tmp.display(), e.error()))?;
        inner
            .sync_all()
            .map_err(|e| format!("{}: {e}", tmp.display()))?;
    }
    std::fs::rename(&tmp, path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(())
}

#[allow(clippy::too_many_arguments)] // One pass: the outputs asked for and what earlier passes left.
fn run(
    out: &std::path::Path,
    options: &HarvestOptions,
    sha: &str,
    taken: &str,
    pass: u32,
    file: Option<&std::path::Path>,
    merged: &mut Option<Harvest>,
    merged_db: &mut Option<AddressDb>,
    snapshots: &mut Option<Snapshots>,
) -> Result<HarvestSummary, String> {
    let started = Instant::now();
    let structure_out = options.structure_out.as_deref();
    let (base, copy, holes) = copy_main_module_with_holes()?;
    let unreadable: u64 = holes.iter().map(|(lo, hi)| u64::from(hi - lo)).sum();
    let image = PeImage::from_mapped(&copy, base).map_err(|e| e.to_string())?;
    let h = harvest_image(&image, sha, taken);
    let structure_batch = structure_out.map(|_| {
        harvest_structure_with_catalog(
            &image,
            sha,
            &h.catalog,
            &[],
            options.max_structure_functions,
        )
    });
    let db_pass = match &options.address_db_out {
        Some(_) => Some(harvest_memory_db(&image, sha, &holes)?),
        None => None,
    };
    let found = snapshots
        .as_mut()
        .map(|s| s.add(&image, &holes, &h.catalog, &h.call_graph()));
    let registry_map = options
        .live_registries_out
        .as_ref()
        .map(|_| ModuleMap::from_image(base, &image, true));
    let image_bytes = copy.len() as u64;
    drop(image);
    drop(copy);
    if let (Some(path), Some(found), Some(s)) = (&options.snapshot_out, found, snapshots.as_mut()) {
        // Written before the file is read, so that nothing which happens there loses the pass.
        write_json_atomic(path, s.report())?;
        write_json_atomic(&path.with_extension("found.json"), &found)?;
        drop(found);
        let (look, list) = read_own_data(sha);
        s.add_data(look);
        write_json_atomic(path, s.report())?;
        if let Some(list) = list {
            write_json_atomic(&path.with_extension("data.json"), &list)?;
        }
        if let Some(exe) = file {
            let file = std::fs::read(exe).map_err(|e| format!("{}: {e}", exe.display()))?;
            s.read_file(&file);
            write_json_atomic(path, s.report())?;
        }
    }
    // Scan heap/data descriptor objects only after dropping the private module copy
    // so our own copy buffer is never scanned as heap.
    let live_registries = match (&options.live_registries_out, registry_map) {
        (Some(path), Some(map)) => {
            let report = crate::live::scan_live_registries(&map, sha, 4);
            report.validate_for(sha)?;
            write_json_atomic(path, &report)?;
            let entries = report.scan.groups.iter().map(|g| g.entries.len()).sum();
            Some(LiveRegistriesSummary {
                groups: report.scan.groups.len(),
                entries,
                rejected: report.scan.rejected.len(),
            })
        }
        _ => None,
    };
    let added = match merged {
        Some(m) => m.merge(h)?,
        None => {
            let counts = h.catalog.counts();
            let first = MergeCounts {
                strings: counts.referenced_strings,
                classes: counts.classes,
                registries: counts.registries,
                registration_sites: h.catalog.registration_sites.as_ref().map_or(0, Vec::len),
                call_edges: h.graph.calls.len(),
                globals: h.graph.globals.len(),
                global_writes: h.graph.global_writes.len(),
                imports: counts.referenced_imports,
            };
            *merged = Some(h);
            first
        }
    };
    let Some(m) = merged.as_ref() else {
        return Err("nothing harvested".into());
    };
    write_json_atomic(out, m)?;
    if let (Some(path), Some(batch)) = (structure_out, structure_batch) {
        batch.validate_structural()?;
        write_json_atomic(path, &batch)?;
    }
    let address_db = match (&options.address_db_out, db_pass) {
        (Some(path), Some((mut db, report))) => {
            if let Some(earlier) = merged_db.as_ref() {
                merge_passes(earlier, &mut db)?;
            }
            write_json_atomic(path, &db)?;
            write_json_atomic(&path.with_extension("report.json"), &report)?;
            let functions = db.functions.len();
            *merged_db = Some(db);
            Some(AddressDbSummary {
                pass: report.counts,
                functions,
            })
        }
        _ => None,
    };
    let counts = m.catalog.counts();
    Ok(HarvestSummary {
        pass,
        image_bytes,
        unreadable_bytes: unreadable,
        classes: counts.classes,
        strings: counts.referenced_strings,
        registries: counts.registries,
        call_edges: m.graph.calls.len(),
        added,
        millis: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        address_db,
        live_registries,
        snapshot: snapshots
            .as_ref()
            .and_then(|s| s.report().passes.last().cloned()),
    })
}

/// Looks for the list of types in this process's data. The module is copied after the data, so
/// that its copy is no part of that. It shows functions that the file keeps scrambled and the
/// game has restored, and some places stand only there. Both copies are dropped here.
#[must_use]
pub fn read_own_data(sha: &str) -> (DataLook, Option<FrozenTypes>) {
    let started = Instant::now();
    let mut megabytes = 0;
    let list = GameData::take_own()
        .map_err(|why| why.to_string())
        .and_then(|data| {
            megabytes = data.parts.iter().map(|p| p.bytes.len() as u64).sum::<u64>() >> 20;
            let (base, copy, _) = copy_main_module_with_holes()?;
            let image = PeImage::from_mapped(&copy, base).map_err(|e| e.to_string())?;
            let list = member_lists::read(&data, &image, None, sha, &|_| {});
            list.ok_or_else(|| "no list of types found in the game's data".to_owned())
        });
    let millis = started.elapsed().as_millis() as u64;
    let look = DataLook::new(megabytes, millis, list.as_ref().map_err(Clone::clone));
    (look, list.ok())
}

/// Copies this process's main module into a new buffer laid out as mapped. Returns the
/// load base, the copy and how many bytes could not be read (zero in the copy).
pub fn copy_main_module() -> Result<(u64, Vec<u8>, u64), String> {
    let (base, copy, holes) = copy_main_module_with_holes()?;
    let unreadable = holes.iter().map(|(lo, hi)| u64::from(hi - lo)).sum();
    Ok((base, copy, unreadable))
}

/// `[start, end)` RVA ranges of a module copy that could not be read.
pub type Holes = Vec<(u32, u32)>;

/// [`copy_main_module`], with the `[start, end)` RVA ranges that could not be read
/// (zero in the copy) instead of their total.
pub fn copy_main_module_with_holes() -> Result<(u64, Vec<u8>, Holes), String> {
    // SAFETY: The main module's handle is its load address; no reference is taken.
    let base = unsafe { GetModuleHandleW(std::ptr::null()) } as u64;
    if base == 0 {
        return Err("no main module".into());
    }
    // SAFETY: The headers of a loaded module are mapped and readable: e_lfanew at 0x3C,
    // SizeOfImage at offset 0x50 of the NT headers (PE32+).
    let size = unsafe {
        let nt = base + u64::from((base as *const u8).add(0x3C).cast::<u32>().read_unaligned());
        (nt as *const u8).add(0x50).cast::<u32>().read_unaligned() as usize
    };
    let mut copy = vec![0u8; size];
    let mut holes: Holes = Vec::new();
    let mut hole = |lo: usize, hi: usize| {
        let (lo, hi) = (
            u32::try_from(lo).unwrap_or(u32::MAX),
            u32::try_from(hi).unwrap_or(u32::MAX),
        );
        match holes.last_mut() {
            Some(last) if last.1 == lo => last.1 = hi,
            _ => holes.push((lo, hi)),
        }
    };
    let mut at = 0usize;
    while at < size {
        // SAFETY: MEMORY_BASIC_INFORMATION is plain data; all zeros is a valid value.
        let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: Queries the region holding an address inside the module.
        let got = unsafe {
            VirtualQuery(
                (base as usize + at) as *const std::ffi::c_void,
                &raw mut mbi,
                std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };
        if got == 0 {
            hole(at, size);
            break;
        }
        let region_end = (mbi.BaseAddress as usize + mbi.RegionSize).saturating_sub(base as usize);
        let end = region_end.clamp(at + 1, size);
        let readable = mbi.State == MEM_COMMIT
            && mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD) == 0
            && mbi.Protect != 0;
        if readable {
            let dst = &mut copy[at..end];
            // Use `ReadProcessMemory` rather than a raw pointer copy inside an SEH guard:
            // engines with strict Vectored Exception Handlers (such as Unreal Engine 5)
            // can intercept first-chance access violations before SEH catches them.
            if !crate::live::guarded_read(base + at as u64, dst) {
                dst.fill(0);
                hole(at, end);
            }
        } else {
            hole(at, end);
        }
        at = end;
    }
    Ok((base, copy, holes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sledgehammer_discover::structure_v2::{StructureBatch, STRUCTURE_V2_SCHEMA};

    #[test]
    fn start_with_structure_emits_metadata_only_structure_v2() {
        let dir = std::env::temp_dir().join(format!("sh-harvest-struct-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let out = dir.join("harvest.json");
        let struct_out = dir.join("structure.json");
        let exe = std::env::current_exe().unwrap();

        let h = Harvester::start_with_structure(
            out.clone(),
            Some(struct_out.clone()),
            16,
            exe,
            Duration::ZERO,
            None,
        )
        .unwrap();
        let results = h.join();
        assert_eq!(results.len(), 1);
        assert!(results[0].is_ok(), "{results:?}");

        let harvest_bytes = std::fs::read(&out).unwrap();
        let _harvest: Harvest = serde_json::from_slice(&harvest_bytes).unwrap();

        let struct_bytes = std::fs::read(&struct_out).unwrap();
        let batch = StructureBatch::parse(&struct_bytes).unwrap();
        assert_eq!(batch.schema, STRUCTURE_V2_SCHEMA);
        assert_eq!(batch.provider, "sledgehammer.live_flow");
        assert!(!batch.settings.c_output);
        assert_eq!(batch.settings.analysis_mode, "in_memory_flow");
        assert!(batch.functions.len() <= 16);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
