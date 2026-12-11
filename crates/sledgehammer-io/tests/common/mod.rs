//! A hidden window, a WARP device, a direct queue and a flip swapchain, for the
//! swapchain hook tests. Each test file is its own process, so each gets fresh
//! process-wide hook state.
#![allow(unsafe_code, dead_code)]

use windows::core::{w, Interface, PCWSTR};
use windows::Win32::Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, WPARAM};
use windows::Win32::Graphics::Direct3D::D3D_FEATURE_LEVEL_11_0;
use windows::Win32::Graphics::Direct3D12::{
    D3D12CreateDevice, ID3D12CommandQueue, ID3D12Device, D3D12_COMMAND_LIST_TYPE_DIRECT,
    D3D12_COMMAND_QUEUE_DESC, D3D12_COMMAND_QUEUE_FLAG_NONE,
};
use windows::Win32::Graphics::Dxgi::Common::{
    DXGI_ALPHA_MODE_IGNORE, DXGI_FORMAT_R8G8B8A8_UNORM, DXGI_SAMPLE_DESC,
};
use windows::Win32::Graphics::Dxgi::{
    CreateDXGIFactory1, IDXGIAdapter, IDXGIFactory2, IDXGIFactory4, IDXGIOutput, IDXGISwapChain3,
    DXGI_SCALING_STRETCH, DXGI_SWAP_CHAIN_DESC1, DXGI_SWAP_EFFECT_FLIP_DISCARD,
    DXGI_USAGE_RENDER_TARGET_OUTPUT,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, RegisterClassExW, WINDOW_EX_STYLE, WNDCLASSEXW,
    WS_OVERLAPPEDWINDOW,
};

unsafe extern "system" fn wnd_proc(hwnd: HWND, msg: u32, w: WPARAM, l: LPARAM) -> LRESULT {
    // SAFETY: Default handling for the hidden test window.
    unsafe { DefWindowProcW(hwnd, msg, w, l) }
}

/// Everything a test swapchain needs, kept alive together.
pub struct TestSwapchain {
    pub hwnd: HWND,
    pub device: ID3D12Device,
    pub queue: ID3D12CommandQueue,
    pub swapchain: IDXGISwapChain3,
}

impl TestSwapchain {
    /// Creates the window, a WARP device and queue, and a 640x360 R8G8B8A8 swapchain.
    pub fn create() -> Self {
        let class = w!("SledgehammerIoTestWindow");
        // SAFETY: NULL module = this test exe.
        let hinstance = HINSTANCE(unsafe { GetModuleHandleW(PCWSTR::null()) }.unwrap().0);
        let wc = WNDCLASSEXW {
            cbSize: core::mem::size_of::<WNDCLASSEXW>() as u32,
            lpfnWndProc: Some(wnd_proc),
            hInstance: hinstance,
            lpszClassName: class,
            ..Default::default()
        };
        // SAFETY: Valid class descriptor; a second registration just fails harmlessly.
        unsafe { RegisterClassExW(&wc) };
        // SAFETY: A hidden (never shown) window of the class above.
        let hwnd = unsafe {
            CreateWindowExW(
                WINDOW_EX_STYLE(0),
                class,
                w!("sledgehammer-io test"),
                WS_OVERLAPPEDWINDOW,
                0,
                0,
                640,
                360,
                None,
                None,
                Some(hinstance),
                None,
            )
        }
        .expect("CreateWindowExW");

        // SAFETY: Plain object creation on the WARP software adapter.
        let factory: IDXGIFactory4 = unsafe { CreateDXGIFactory1() }.expect("factory");
        // SAFETY: Enumerating the software adapter.
        let warp: IDXGIAdapter = unsafe { factory.EnumWarpAdapter() }.expect("WARP adapter");
        let mut device: Option<ID3D12Device> = None;
        // SAFETY: Creating a device on the WARP adapter.
        unsafe { D3D12CreateDevice(&warp, D3D_FEATURE_LEVEL_11_0, &mut device) }
            .expect("D3D12CreateDevice(WARP)");
        let device = device.expect("device");
        let q_desc = D3D12_COMMAND_QUEUE_DESC {
            Type: D3D12_COMMAND_LIST_TYPE_DIRECT,
            Priority: 0,
            Flags: D3D12_COMMAND_QUEUE_FLAG_NONE,
            NodeMask: 0,
        };
        // SAFETY: Valid queue descriptor.
        let queue: ID3D12CommandQueue =
            unsafe { device.CreateCommandQueue(&q_desc) }.expect("queue");
        let factory2: IDXGIFactory2 = factory.cast().expect("factory2");
        let desc = DXGI_SWAP_CHAIN_DESC1 {
            Width: 640,
            Height: 360,
            Format: DXGI_FORMAT_R8G8B8A8_UNORM,
            Stereo: false.into(),
            SampleDesc: DXGI_SAMPLE_DESC {
                Count: 1,
                Quality: 0,
            },
            BufferUsage: DXGI_USAGE_RENDER_TARGET_OUTPUT,
            BufferCount: 2,
            Scaling: DXGI_SCALING_STRETCH,
            SwapEffect: DXGI_SWAP_EFFECT_FLIP_DISCARD,
            AlphaMode: DXGI_ALPHA_MODE_IGNORE,
            Flags: 0,
        };
        // SAFETY: Valid queue, window and descriptor.
        let sc1 = unsafe {
            factory2.CreateSwapChainForHwnd(&queue, hwnd, &desc, None, None::<&IDXGIOutput>)
        }
        .expect("CreateSwapChainForHwnd");
        Self {
            hwnd,
            device,
            queue,
            swapchain: sc1.cast().expect("IDXGISwapChain3"),
        }
    }

    /// The swapchain as a raw interface address, as events carry it.
    pub fn raw(&self) -> usize {
        self.swapchain.as_raw() as usize
    }
}

impl Drop for TestSwapchain {
    fn drop(&mut self) {
        // SAFETY: Destroying the window this struct created.
        let _ = unsafe { DestroyWindow(self.hwnd) };
    }
}
