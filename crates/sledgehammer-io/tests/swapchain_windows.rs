//! Swapchain hooks installed before the swapchain exists: the creation detours see it,
//! hook its vtable and every hooked method reports through the event chain.
#![cfg(windows)]
#![allow(unsafe_code)]

mod common;

use std::sync::{Arc, Mutex};

use sledgehammer_hook::MinHookBackend;
use sledgehammer_io::classify::{dxgi_colorspaces, dxgi_formats, HdrColorMode};
use sledgehammer_io::frame;
use sledgehammer_io::swapchain::{
    self, Dx12Hooks, HookPoint, SwapchainErrorKind, SwapchainEvent, SwapchainHookConfig,
};
use windows::Win32::Graphics::Dxgi::Common::{
    DXGI_COLOR_SPACE_RGB_FULL_G2084_NONE_P2020, DXGI_FORMAT_R10G10B10A2_UNORM,
};
use windows::Win32::Graphics::Dxgi::{DXGI_PRESENT, DXGI_PRESENT_PARAMETERS, DXGI_SWAP_CHAIN_FLAG};

#[test]
fn creation_hooks_then_swapchain_methods() {
    let events = Arc::new(Mutex::new(Vec::<SwapchainEvent>::new()));
    let sink = Arc::clone(&events);
    swapchain::swapchain_events().register(
        0,
        Arc::new(move |e: &SwapchainEvent| {
            sink.lock().unwrap().push(*e);
        }),
    );
    let config = SwapchainHookConfig {
        hooks: Dx12Hooks::Full,
        exit_process: false,
        late_boot_watch: false,
    };
    let report = swapchain::install(Arc::new(MinHookBackend), &config).expect("install");
    assert!(
        report.failed.is_empty(),
        "install failures: {:?}",
        report.failed
    );
    assert!(report.hooked.contains(&HookPoint::CreateSwapChainForHwnd));
    assert!(!swapchain::present_hooked());
    let again = swapchain::install(Arc::new(MinHookBackend), &config).unwrap_err();
    assert_eq!(again.kind(), SwapchainErrorKind::AlreadyInstalled);

    let sc = common::TestSwapchain::create();
    let hooked = swapchain::hooked_points();
    for point in [
        HookPoint::Present,
        HookPoint::Present1,
        HookPoint::ResizeBuffers,
        HookPoint::ResizeBuffers1,
        HookPoint::SetColorSpace1,
    ] {
        assert!(hooked.contains(&point), "{point} not hooked: {hooked:?}");
    }
    match events.lock().unwrap().first() {
        Some(SwapchainEvent::Created {
            queue,
            swapchain,
            format,
        }) => {
            assert_eq!(*queue, windows::core::Interface::as_raw(&sc.queue) as usize);
            assert_ne!(*swapchain, 0);
            assert_eq!(*format, dxgi_formats::R8G8B8A8_UNORM);
        }
        other => panic!("expected a Created event first, got {other:?}"),
    }
    assert_eq!(swapchain::current_color_mode(), Some(HdrColorMode::Sdr8));

    // Present and Present1 each drive the frame clock once.
    let before = frame::frames_presented();
    for _ in 0..3 {
        // SAFETY: Presenting a live swapchain.
        unsafe { sc.swapchain.Present(0, DXGI_PRESENT(0)) }
            .ok()
            .expect("Present");
    }
    let params = DXGI_PRESENT_PARAMETERS::default();
    // SAFETY: As above, with empty present parameters.
    unsafe { sc.swapchain.Present1(0, DXGI_PRESENT(0), &params) }
        .ok()
        .expect("Present1");
    assert_eq!(frame::frames_presented() - before, 4);
    let presents = events
        .lock()
        .unwrap()
        .iter()
        .filter(|e| matches!(e, SwapchainEvent::Present { .. }))
        .count();
    assert_eq!(presents, 4);

    // Resize to HDR10, then set the HDR10 color space.
    events.lock().unwrap().clear();
    // SAFETY: No backbuffer references are held.
    unsafe {
        sc.swapchain.ResizeBuffers(
            2,
            320,
            240,
            DXGI_FORMAT_R10G10B10A2_UNORM,
            DXGI_SWAP_CHAIN_FLAG(0),
        )
    }
    .expect("ResizeBuffers");
    // 10-bit alone is not HDR10: games use it for SDR too.
    assert_eq!(swapchain::current_color_mode(), Some(HdrColorMode::Sdr8));
    // SAFETY: Plain call on a live swapchain. WARP may refuse the color space; the
    // event fires before the original runs either way.
    let _ = unsafe {
        sc.swapchain
            .SetColorSpace1(DXGI_COLOR_SPACE_RGB_FULL_G2084_NONE_P2020)
    };
    let raw = events.lock().unwrap().clone();
    let swapchain_addr = match raw.first() {
        Some(SwapchainEvent::BeforeResize { swapchain, .. }) => *swapchain,
        other => panic!("expected BeforeResize first, got {other:?}"),
    };
    assert_eq!(
        raw,
        vec![
            SwapchainEvent::BeforeResize {
                swapchain: swapchain_addr,
                format: dxgi_formats::R10G10B10A2_UNORM,
            },
            SwapchainEvent::AfterResize {
                swapchain: swapchain_addr,
                format: dxgi_formats::R10G10B10A2_UNORM,
            },
            SwapchainEvent::ColorSpace {
                swapchain: swapchain_addr,
                color_space: dxgi_colorspaces::RGB_FULL_G2084_NONE_P2020,
            },
        ]
    );
    assert_eq!(swapchain::current_color_mode(), Some(HdrColorMode::Hdr10));

    // After disable_all the originals run untouched.
    swapchain::disable_all().expect("disable_all");
    assert!(swapchain::hooked_points().is_empty());
    let before = frame::frames_presented();
    // SAFETY: Presenting a live swapchain.
    unsafe { sc.swapchain.Present(0, DXGI_PRESENT(0)) }
        .ok()
        .expect("Present after disable");
    assert_eq!(frame::frames_presented(), before);
}
