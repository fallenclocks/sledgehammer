//! The late-boot case: the swapchain exists before the hooks, so Present is hooked from
//! a probe swapchain and still fires for the pre-existing one.
#![cfg(windows)]
#![allow(unsafe_code)]

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use sledgehammer_hook::MinHookBackend;
use sledgehammer_io::classify::HdrColorMode;
use sledgehammer_io::frame;
use sledgehammer_io::swapchain::{self, Dx12Hooks, HookPoint, SwapchainEvent, SwapchainHookConfig};
use windows::Win32::Graphics::Dxgi::DXGI_PRESENT;

#[test]
fn probe_hooks_present_for_a_swapchain_created_earlier() {
    let created = Arc::new(AtomicUsize::new(0));
    let c = Arc::clone(&created);
    swapchain::swapchain_events().register(
        0,
        Arc::new(move |e: &SwapchainEvent| {
            if matches!(e, SwapchainEvent::Created { .. }) {
                c.fetch_add(1, Ordering::SeqCst);
            }
        }),
    );

    let sc = common::TestSwapchain::create();
    assert_eq!(
        swapchain::hook_from_probe_swapchain().unwrap_err().kind(),
        swapchain::SwapchainErrorKind::NotInstalled
    );
    let config = SwapchainHookConfig {
        hooks: Dx12Hooks::PresentOnly,
        exit_process: false,
        late_boot_watch: false,
    };
    swapchain::install(Arc::new(MinHookBackend), &config).expect("install");
    assert!(!swapchain::present_hooked());

    assert!(swapchain::hook_from_probe_swapchain().expect("probe"));
    let hooked = swapchain::hooked_points();
    assert!(hooked.contains(&HookPoint::Present), "{hooked:?}");
    assert!(
        !hooked.contains(&HookPoint::ResizeBuffers),
        "PresentOnly must not hook ResizeBuffers: {hooked:?}"
    );
    assert_eq!(
        created.load(Ordering::SeqCst),
        0,
        "the probe is not the game's swapchain"
    );
    // Probing again is a no-op.
    assert!(swapchain::hook_from_probe_swapchain().expect("second probe"));

    let before = frame::frames_presented();
    for _ in 0..2 {
        // SAFETY: Presenting a live swapchain created before the hooks.
        unsafe { sc.swapchain.Present(0, DXGI_PRESENT(0)) }
            .ok()
            .expect("Present");
    }
    assert_eq!(frame::frames_presented() - before, 2);
    // The format of a pre-existing swapchain is learned on its first Present.
    assert_eq!(swapchain::current_color_mode(), Some(HdrColorMode::Sdr8));
    swapchain::disable_all().expect("disable_all");
}
