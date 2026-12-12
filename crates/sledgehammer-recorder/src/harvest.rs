//! Harvesting the running game (Windows only).
//!
//! Some EXEs are protected: their code is scrambled on disk and restored in memory once
//! the game runs, so a harvest of the file finds almost nothing. [`Harvester`] waits,
//! copies the game's own module from memory into a private buffer (pages it cannot read
//! stay zero), and runs [`sledgehammer_discover::live::harvest_image`] on the copy on a
//! low-priority background thread. Only the result is written: strings, class names,
//! registries and call edges. The copy itself never leaves memory.

#![allow(unsafe_code)] // Module and page queries are FFI; the copy reads game memory.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde::Serialize;
use sledgehammer_discover::live::harvest_image;
use sledgehammer_scan::PeImage;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Memory::{
    VirtualQuery, MEMORY_BASIC_INFORMATION, MEM_COMMIT, PAGE_GUARD, PAGE_NOACCESS,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentThread, SetThreadPriority, THREAD_PRIORITY_LOWEST,
};

use crate::sampler::sha256_file;

/// What a harvest found, in counts (safe to share).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct HarvestSummary {
    /// Bytes of the module copied.
    pub image_bytes: u64,
    /// Bytes that could not be read (left zero).
    pub unreadable_bytes: u64,
    /// RTTI classes.
    pub classes: usize,
    /// Code-referenced strings.
    pub strings: usize,
    /// Name/function registries.
    pub registries: usize,
    /// Distinct call edges.
    pub call_edges: usize,
    /// Milliseconds the copy and harvest took.
    pub millis: u64,
}

/// A harvest running on its own thread.
pub struct Harvester {
    cancel: Arc<AtomicBool>,
    thread: Option<JoinHandle<Result<HarvestSummary, String>>>,
}

impl Harvester {
    /// Waits `delay` (cancellable), then harvests the main module of this process into
    /// `out` (JSON, see [`sledgehammer_discover::live::Harvest`]). `exe` is hashed so the
    /// file matches its build; `taken` says when, in words.
    ///
    /// # Errors
    ///
    /// The thread could not be started.
    pub fn start(
        out: PathBuf,
        exe: PathBuf,
        delay: Duration,
        taken: String,
    ) -> std::io::Result<Self> {
        let cancel = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&cancel);
        let thread = std::thread::Builder::new()
            .name("sledgehammer-harvest".into())
            .spawn(move || {
                // SAFETY: Lowers this thread's own priority; no other effect.
                unsafe {
                    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_LOWEST);
                }
                let until = Instant::now() + delay;
                while Instant::now() < until {
                    if flag.load(Ordering::Acquire) {
                        return Err("cancelled before it started".into());
                    }
                    std::thread::sleep(Duration::from_millis(200));
                }
                run(&out, &exe, &taken)
            })?;
        Ok(Self {
            cancel,
            thread: Some(thread),
        })
    }

    /// `true` once the harvest has finished (or failed).
    #[must_use]
    pub fn is_finished(&self) -> bool {
        self.thread.as_ref().is_none_or(JoinHandle::is_finished)
    }

    /// Waits for the result.
    ///
    /// # Errors
    ///
    /// Why the harvest failed.
    pub fn join(mut self) -> Result<HarvestSummary, String> {
        self.thread
            .take()
            .ok_or_else(|| "already joined".to_owned())?
            .join()
            .map_err(|_| "the harvest thread panicked".to_owned())?
    }
}

impl Drop for Harvester {
    fn drop(&mut self) {
        // Do not wait: at process exit the thread may already be gone.
        self.cancel.store(true, Ordering::Release);
    }
}

fn run(
    out: &std::path::Path,
    exe: &std::path::Path,
    taken: &str,
) -> Result<HarvestSummary, String> {
    let started = Instant::now();
    let sha = sha256_file(exe).map_err(|e| format!("{}: {e}", exe.display()))?;
    let (base, copy, unreadable) = copy_main_module()?;
    let image = PeImage::from_mapped(&copy, base).map_err(|e| e.to_string())?;
    let h = harvest_image(&image, &sha, taken);
    let counts = h.catalog.counts();
    let summary = HarvestSummary {
        image_bytes: copy.len() as u64,
        unreadable_bytes: unreadable,
        classes: counts.classes,
        strings: counts.referenced_strings,
        registries: counts.registries,
        call_edges: h.graph.calls.len(),
        millis: 0,
    };
    drop(copy);
    if let Some(dir) = out.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    let tmp = out.with_extension("tmp");
    let file = std::fs::File::create(&tmp).map_err(|e| format!("{}: {e}", tmp.display()))?;
    serde_json::to_writer(std::io::BufWriter::new(file), &h).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, out).map_err(|e| format!("{}: {e}", out.display()))?;
    Ok(HarvestSummary {
        millis: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        ..summary
    })
}

/// Copies this process's main module into a new buffer laid out as mapped. Returns the
/// load base, the copy and how many bytes could not be read (zero in the copy).
fn copy_main_module() -> Result<(u64, Vec<u8>, u64), String> {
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
    let mut unreadable = 0u64;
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
            unreadable += (size - at) as u64;
            break;
        }
        let region_end = (mbi.BaseAddress as usize + mbi.RegionSize).saturating_sub(base as usize);
        let end = region_end.clamp(at + 1, size);
        let readable = mbi.State == MEM_COMMIT
            && mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD) == 0
            && mbi.Protect != 0;
        if readable {
            let dst = &mut copy[at..end];
            let src = (base as usize + at) as *const u8;
            let len = dst.len();
            let dst_ptr = dst.as_mut_ptr();
            // A page can change protection between the query and the read; the guard
            // turns that fault into a status instead of a crash.
            let status =
                sledgehammer_seh::guarded(c"sledgehammer_recorder", c"harvest_copy", -1, || {
                    // SAFETY: `src..src+len` is committed and readable per the query above
                    // (a race is caught by the guard); `dst` is our own buffer of `len` bytes.
                    unsafe { std::ptr::copy_nonoverlapping(src, dst_ptr, len) };
                    0
                });
            if status != 0 {
                copy[at..end].fill(0);
                unreadable += (end - at) as u64;
            }
        } else {
            unreadable += (end - at) as u64;
        }
        at = end;
    }
    Ok((base, copy, unreadable))
}
