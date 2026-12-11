//! Fixture plugin that installs `sledgehammer-io`'s swapchain hooks inside the dummy
//! host and checks, frame by frame, that the hooks see every `Present` the host makes.
//!
//! - Loaded with `--plugin-first`, the hooks go in before the host creates its
//!   swapchain, so the creation detour hooks it (the proxy-at-startup case).
//! - Loaded normally, the swapchain already exists; the first `on_present` hooks
//!   `Present` from a probe swapchain (the late-boot case).
//!
//! On unload it disables the hooks (the detours live in this DLL) and compares what it
//! saw with `SH_SWAPCHAIN_EXPECT`, a comma-separated list such as
//! `path=probe,resizes=3,color_spaces=3,final_format=28`. Any mismatch fails the run.

#![allow(unsafe_code)]

use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use dummy_host_api::{status, DummyHostApi, DummyPluginVTable, DUMMY_HOST_API_VERSION};
use sledgehammer_io::swapchain::SwapchainEvent;

/// Environment variable holding the expectations checked on unload.
pub const EXPECT_VAR: &str = "SH_SWAPCHAIN_EXPECT";

static CREATED: AtomicU64 = AtomicU64::new(0);
static PRESENTS: AtomicU64 = AtomicU64::new(0);
static RESIZES: AtomicU64 = AtomicU64::new(0);
static COLOR_SPACES: AtomicU64 = AtomicU64::new(0);
static LAST_FORMAT: AtomicU32 = AtomicU32::new(0);
/// Host frame on which the probe hooked Present (0: the creation detour did).
static PROBED_AT: AtomicU64 = AtomicU64::new(0);
static FAILED: AtomicBool = AtomicBool::new(false);
/// Frames presented through our hook before this plugin started counting.
#[cfg_attr(not(windows), allow(dead_code))]
static FRAMES_AT_LOAD: AtomicU64 = AtomicU64::new(0);

fn fail(msg: &str) -> u32 {
    println!("dummy_swapchain_plugin: FAIL: {msg}");
    FAILED.store(true, Ordering::Release);
    status::FAILED
}

#[cfg_attr(not(windows), allow(dead_code))]
fn on_event(e: &SwapchainEvent) {
    match *e {
        SwapchainEvent::Created { format, .. } => {
            CREATED.fetch_add(1, Ordering::AcqRel);
            LAST_FORMAT.store(format, Ordering::Release);
        }
        SwapchainEvent::Present { .. } => {
            PRESENTS.fetch_add(1, Ordering::AcqRel);
        }
        SwapchainEvent::AfterResize { format, .. } => {
            RESIZES.fetch_add(1, Ordering::AcqRel);
            LAST_FORMAT.store(format, Ordering::Release);
        }
        SwapchainEvent::ColorSpace { .. } => {
            COLOR_SPACES.fetch_add(1, Ordering::AcqRel);
        }
        SwapchainEvent::BeforeResize { .. } => {}
    }
}

/// Counts the plugin saw, as compared with [`EXPECT_VAR`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Seen {
    /// `creation` or `probe`.
    pub path: &'static str,
    /// Successful resizes.
    pub resizes: u64,
    /// `SetColorSpace1` calls.
    pub color_spaces: u64,
    /// The last backbuffer format reported.
    pub final_format: u32,
}

/// Compares `seen` with an expectation string; returns the mismatches.
pub fn check_expectations(spec: &str, seen: &Seen) -> Vec<String> {
    let mut wrong = Vec::new();
    for item in spec.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let Some((key, want)) = item.split_once('=') else {
            wrong.push(format!("malformed expectation '{item}'"));
            continue;
        };
        let got = match key {
            "path" => seen.path.to_string(),
            "resizes" => seen.resizes.to_string(),
            "color_spaces" => seen.color_spaces.to_string(),
            "final_format" => seen.final_format.to_string(),
            other => {
                wrong.push(format!("unknown expectation '{other}'"));
                continue;
            }
        };
        if got != want {
            wrong.push(format!("{key}={got} (want {want})"));
        }
    }
    wrong
}

#[cfg(windows)]
mod hooks {
    use std::sync::Arc;

    use super::*;
    use sledgehammer_hook::MinHookBackend;
    use sledgehammer_io::frame;
    use sledgehammer_io::swapchain::{self, Dx12Hooks, SwapchainHookConfig};

    pub fn install() -> Result<(), String> {
        swapchain::swapchain_events().register(0, Arc::new(on_event));
        let config = SwapchainHookConfig {
            hooks: Dx12Hooks::Full,
            exit_process: false,
            late_boot_watch: false,
        };
        let report = swapchain::install(Arc::new(MinHookBackend), &config)
            .map_err(|e| format!("install: {e}"))?;
        if let Some((point, e)) = report.failed.first() {
            return Err(format!("install: {point}: {e}"));
        }
        FRAMES_AT_LOAD.store(frame::frames_presented(), Ordering::Release);
        println!(
            "dummy_swapchain_plugin: installed {:?}",
            swapchain::hooked_points()
        );
        Ok(())
    }

    pub fn on_present(frame: u64) -> u32 {
        if !swapchain::present_hooked() {
            match swapchain::hook_from_probe_swapchain() {
                Ok(true) => {
                    PROBED_AT.store(frame, Ordering::Release);
                    println!(
                        "dummy_swapchain_plugin: hooked from the probe at frame {frame}: {:?}",
                        swapchain::hooked_points()
                    );
                }
                Ok(false) => return fail("the probe did not hook Present"),
                Err(e) => return fail(&format!("probe: {e}")),
            }
        }
        // The host calls on_present after each Present, so every Present since the
        // hook went in has been counted.
        let ours = frame::frames_presented() - FRAMES_AT_LOAD.load(Ordering::Acquire);
        let want = frame - PROBED_AT.load(Ordering::Acquire);
        if ours != want {
            return fail(&format!(
                "frame {frame}: the Present hook counted {ours} frames, want {want}"
            ));
        }
        if PRESENTS.load(Ordering::Acquire) != want {
            return fail(&format!(
                "frame {frame}: {} Present events, want {want}",
                PRESENTS.load(Ordering::Acquire)
            ));
        }
        status::OK
    }

    pub fn unload() -> Result<(), String> {
        swapchain::disable_all().map_err(|e| format!("disable_all: {e}"))
    }

    pub fn current_format() -> u32 {
        swapchain::current_format().unwrap_or(0)
    }
}

unsafe extern "C" fn on_present(frame: u64) -> u32 {
    #[cfg(windows)]
    {
        hooks::on_present(frame)
    }
    #[cfg(not(windows))]
    {
        let _ = frame;
        status::FAILED
    }
}

unsafe extern "C" fn on_unload() -> u32 {
    #[cfg(windows)]
    if let Err(e) = hooks::unload() {
        return fail(&e);
    }
    let seen = Seen {
        path: if PROBED_AT.load(Ordering::Acquire) == 0 {
            "creation"
        } else {
            "probe"
        },
        resizes: RESIZES.load(Ordering::Acquire),
        color_spaces: COLOR_SPACES.load(Ordering::Acquire),
        final_format: LAST_FORMAT.load(Ordering::Acquire),
    };
    #[cfg(windows)]
    let tracked = hooks::current_format();
    #[cfg(not(windows))]
    let tracked = 0;
    println!(
        "dummy_swapchain_plugin: path={} created={} presents={} resizes={} color_spaces={} \
         final_format={} tracked_format={tracked}",
        seen.path,
        CREATED.load(Ordering::Acquire),
        PRESENTS.load(Ordering::Acquire),
        seen.resizes,
        seen.color_spaces,
        seen.final_format,
    );
    if seen.path == "creation" && CREATED.load(Ordering::Acquire) != 1 {
        return fail("the creation detour did not report the host's swapchain");
    }
    if seen.path == "probe" && CREATED.load(Ordering::Acquire) != 0 {
        return fail("a Created event was sent for the probe swapchain");
    }
    if seen.final_format != 0 && tracked != seen.final_format {
        return fail(&format!(
            "current_format() is {tracked} but the last event said {}",
            seen.final_format
        ));
    }
    let spec = std::env::var(EXPECT_VAR).unwrap_or_default();
    let wrong = check_expectations(&spec, &seen);
    if !wrong.is_empty() {
        return fail(&wrong.join(", "));
    }
    if FAILED.load(Ordering::Acquire) {
        return status::FAILED;
    }
    status::OK
}

/// Fixture entry point.
///
/// # Safety
///
/// `out` must be null or valid writable storage for a [`DummyPluginVTable`].
#[no_mangle]
pub unsafe extern "C" fn sh_dummy_plugin_entry(
    host: *const DummyHostApi,
    out: *mut DummyPluginVTable,
) -> u32 {
    if out.is_null() {
        return status::INVALID_ARGUMENT;
    }
    if !host.is_null() {
        // SAFETY: The host passes a valid `DummyHostApi` for the duration of this call.
        if unsafe { &*host }.version != DUMMY_HOST_API_VERSION {
            return status::VERSION_MISMATCH;
        }
    }
    #[cfg(windows)]
    if let Err(e) = hooks::install() {
        return fail(&e);
    }
    // SAFETY: Checked non-null above; the caller guarantees it is writable.
    unsafe {
        *out = DummyPluginVTable {
            on_present: Some(on_present),
            on_unload: Some(on_unload),
            ..DummyPluginVTable::empty()
        };
    }
    status::OK
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seen() -> Seen {
        Seen {
            path: "probe",
            resizes: 3,
            color_spaces: 3,
            final_format: 28,
        }
    }

    #[test]
    fn matching_expectations_pass() {
        assert!(check_expectations(
            "path=probe,resizes=3,color_spaces=3,final_format=28",
            &seen()
        )
        .is_empty());
        assert!(check_expectations("", &seen()).is_empty());
    }

    #[test]
    fn mismatches_and_typos_are_reported() {
        let wrong = check_expectations("path=creation, resizes=2,bogus=1,nokey", &seen());
        assert_eq!(wrong.len(), 4, "{wrong:?}");
        assert!(wrong[0].starts_with("path=probe"));
    }
}
