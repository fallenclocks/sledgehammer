// Ported from fable-ext: tests/dummy-dx12-host/src/main.rs @ fb986d3
// The WARP harness (window, device, copy and direct queues, flip swapchain, fence,
// format/colour-space resize) is carried over as is; the per-frame plugin callback is new.

//! Headless DX12 on the WARP software adapter: a hidden window, a device, a copy
//! queue and a direct queue, and a flip-model swapchain created on the direct queue.
//! Every frame submits to both queues and presents, which is what a game does and
//! what the swapchain hooks need to see.

#![allow(unsafe_code)]
#![allow(clippy::undocumented_unsafe_blocks)] // Straight-line D3D12/DXGI COM calls.

use windows::core::{w, Interface, PCWSTR};
use windows::Win32::Foundation::{HANDLE, HINSTANCE, HWND, LPARAM, LRESULT, WPARAM};
use windows::Win32::Graphics::Direct3D::D3D_FEATURE_LEVEL_11_0;
use windows::Win32::Graphics::Direct3D12::{
    D3D12CreateDevice, ID3D12CommandAllocator, ID3D12CommandList, ID3D12CommandQueue, ID3D12Device,
    ID3D12Fence, ID3D12GraphicsCommandList, ID3D12PipelineState, D3D12_COMMAND_LIST_TYPE_COPY,
    D3D12_COMMAND_LIST_TYPE_DIRECT, D3D12_COMMAND_QUEUE_DESC, D3D12_COMMAND_QUEUE_FLAG_NONE,
    D3D12_FENCE_FLAG_NONE,
};
use windows::Win32::Graphics::Dxgi::Common::{
    DXGI_ALPHA_MODE_IGNORE, DXGI_COLOR_SPACE_TYPE, DXGI_FORMAT, DXGI_FORMAT_R8G8B8A8_UNORM,
    DXGI_SAMPLE_DESC,
};
use windows::Win32::Graphics::Dxgi::{
    CreateDXGIFactory1, IDXGIAdapter, IDXGIFactory2, IDXGIFactory4, IDXGIOutput, IDXGISwapChain1,
    IDXGISwapChain3, DXGI_PRESENT, DXGI_SCALING_STRETCH, DXGI_SWAP_CHAIN_DESC1,
    DXGI_SWAP_CHAIN_FLAG, DXGI_SWAP_EFFECT_FLIP_DISCARD, DXGI_USAGE_RENDER_TARGET_OUTPUT,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Threading::{CreateEventW, WaitForSingleObject, INFINITE};
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, RegisterClassExW, UnregisterClassW,
    WINDOW_EX_STYLE, WNDCLASSEXW, WS_OVERLAPPEDWINDOW,
};

/// The WARP device, queues and swapchain, plus the frames presented so far.
pub struct WarpDx12Harness {
    hwnd: HWND,
    class_name: PCWSTR,
    hinstance: HINSTANCE,
    device: ID3D12Device,
    copy_queue: ID3D12CommandQueue,
    direct_queue: ID3D12CommandQueue,
    swapchain: IDXGISwapChain3,
    copy_alloc: ID3D12CommandAllocator,
    copy_list: ID3D12GraphicsCommandList,
    direct_alloc: ID3D12CommandAllocator,
    direct_list: ID3D12GraphicsCommandList,
    fence: ID3D12Fence,
    fence_event: HANDLE,
    fence_val: u64,
    frames_presented: u64,
}

impl WarpDx12Harness {
    /// Creates the window, the WARP device, both queues and the swapchain.
    pub fn create() -> Result<Self, String> {
        let class_name = w!("DummyDx12HostWindowClass");
        let hmod = unsafe { GetModuleHandleW(PCWSTR::null()) }.unwrap_or_default();
        let hinstance = HINSTANCE(hmod.0);
        let wc = WNDCLASSEXW {
            cbSize: core::mem::size_of::<WNDCLASSEXW>() as u32,
            lpfnWndProc: Some(host_wnd_proc),
            hInstance: hinstance,
            lpszClassName: class_name,
            ..Default::default()
        };
        let _ = unsafe { RegisterClassExW(&wc) };
        let hwnd = unsafe {
            CreateWindowExW(
                WINDOW_EX_STYLE(0),
                class_name,
                w!("DummyDx12Host"),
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
        .map_err(|e| format!("CreateWindowExW failed: {e}"))?;

        let factory4: IDXGIFactory4 = unsafe { CreateDXGIFactory1() }
            .map_err(|e| format!("CreateDXGIFactory1 failed: {e}"))?;
        let warp: IDXGIAdapter = unsafe { factory4.EnumWarpAdapter() }
            .map_err(|e| format!("EnumWarpAdapter failed: {e}"))?;

        let mut device_opt: Option<ID3D12Device> = None;
        unsafe { D3D12CreateDevice(&warp, D3D_FEATURE_LEVEL_11_0, &mut device_opt) }
            .map_err(|e| format!("D3D12CreateDevice(WARP) failed: {e}"))?;
        let device = device_opt.ok_or("D3D12CreateDevice returned null device")?;

        let copy_queue: ID3D12CommandQueue = unsafe {
            device.CreateCommandQueue(&D3D12_COMMAND_QUEUE_DESC {
                Type: D3D12_COMMAND_LIST_TYPE_COPY,
                Priority: 0,
                Flags: D3D12_COMMAND_QUEUE_FLAG_NONE,
                NodeMask: 0,
            })
        }
        .map_err(|e| format!("CreateCommandQueue(COPY) failed: {e}"))?;

        let direct_queue: ID3D12CommandQueue = unsafe {
            device.CreateCommandQueue(&D3D12_COMMAND_QUEUE_DESC {
                Type: D3D12_COMMAND_LIST_TYPE_DIRECT,
                Priority: 0,
                Flags: D3D12_COMMAND_QUEUE_FLAG_NONE,
                NodeMask: 0,
            })
        }
        .map_err(|e| format!("CreateCommandQueue(DIRECT) failed: {e}"))?;

        let factory2: IDXGIFactory2 = factory4
            .cast()
            .map_err(|e| format!("cast IDXGIFactory2 failed: {e}"))?;
        let sc_desc = DXGI_SWAP_CHAIN_DESC1 {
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
        let sc1: IDXGISwapChain1 = unsafe {
            factory2.CreateSwapChainForHwnd(
                &direct_queue,
                hwnd,
                &sc_desc,
                None,
                None::<&IDXGIOutput>,
            )
        }
        .map_err(|e| format!("CreateSwapChainForHwnd failed: {e}"))?;
        let swapchain: IDXGISwapChain3 = sc1
            .cast()
            .map_err(|e| format!("cast IDXGISwapChain3 failed: {e}"))?;

        let copy_alloc: ID3D12CommandAllocator =
            unsafe { device.CreateCommandAllocator(D3D12_COMMAND_LIST_TYPE_COPY) }
                .map_err(|e| format!("CreateCommandAllocator(COPY) failed: {e}"))?;
        let copy_list: ID3D12GraphicsCommandList = unsafe {
            device.CreateCommandList(
                0,
                D3D12_COMMAND_LIST_TYPE_COPY,
                &copy_alloc,
                None::<&ID3D12PipelineState>,
            )
        }
        .map_err(|e| format!("CreateCommandList(COPY) failed: {e}"))?;
        let _ = unsafe { copy_list.Close() };

        let direct_alloc: ID3D12CommandAllocator =
            unsafe { device.CreateCommandAllocator(D3D12_COMMAND_LIST_TYPE_DIRECT) }
                .map_err(|e| format!("CreateCommandAllocator(DIRECT) failed: {e}"))?;
        let direct_list: ID3D12GraphicsCommandList = unsafe {
            device.CreateCommandList(
                0,
                D3D12_COMMAND_LIST_TYPE_DIRECT,
                &direct_alloc,
                None::<&ID3D12PipelineState>,
            )
        }
        .map_err(|e| format!("CreateCommandList(DIRECT) failed: {e}"))?;
        let _ = unsafe { direct_list.Close() };

        let fence: ID3D12Fence = unsafe { device.CreateFence(0, D3D12_FENCE_FLAG_NONE) }
            .map_err(|e| format!("CreateFence failed: {e}"))?;
        let fence_event = unsafe { CreateEventW(None, false, false, None) }
            .map_err(|e| format!("CreateEventW failed: {e}"))?;

        Ok(Self {
            hwnd,
            class_name,
            hinstance,
            device,
            copy_queue,
            direct_queue,
            swapchain,
            copy_alloc,
            copy_list,
            direct_alloc,
            direct_list,
            fence,
            fence_event,
            fence_val: 0,
            frames_presented: 0,
        })
    }

    /// Frames presented so far.
    pub fn frames_presented(&self) -> u64 {
        self.frames_presented
    }

    /// Submits to both queues and presents `frames` times, calling `after_present`
    /// with the running frame count after each `Present`.
    pub fn submit_both_queues_and_present(
        &mut self,
        frames: usize,
        after_present: &mut dyn FnMut(u64) -> Result<(), String>,
    ) -> Result<(), String> {
        for _ in 0..frames {
            unsafe {
                self.copy_alloc
                    .Reset()
                    .map_err(|e| format!("copy Reset: {e}"))?;
                self.copy_list
                    .Reset(&self.copy_alloc, None::<&ID3D12PipelineState>)
                    .map_err(|e| format!("copy list Reset: {e}"))?;
                self.copy_list
                    .Close()
                    .map_err(|e| format!("copy Close: {e}"))?;
                let c_cmd: ID3D12CommandList = self
                    .copy_list
                    .cast()
                    .map_err(|e| format!("cast cmd: {e}"))?;
                self.copy_queue.ExecuteCommandLists(&[Some(c_cmd)]);
            }
            self.wait_queue(&self.copy_queue.clone())?;

            unsafe {
                self.direct_alloc
                    .Reset()
                    .map_err(|e| format!("direct Reset: {e}"))?;
                self.direct_list
                    .Reset(&self.direct_alloc, None::<&ID3D12PipelineState>)
                    .map_err(|e| format!("direct list Reset: {e}"))?;
                self.direct_list
                    .Close()
                    .map_err(|e| format!("direct Close: {e}"))?;
                let d_cmd: ID3D12CommandList = self
                    .direct_list
                    .cast()
                    .map_err(|e| format!("cast d_cmd: {e}"))?;
                self.direct_queue.ExecuteCommandLists(&[Some(d_cmd)]);
            }

            let hr = unsafe { self.swapchain.Present(0, DXGI_PRESENT(0)) };
            hr.ok()
                .map_err(|e| format!("SwapChain::Present failed: {e}"))?;
            self.wait_queue(&self.direct_queue.clone())?;
            unsafe { self.device.GetDeviceRemovedReason() }
                .map_err(|e| format!("DXGI_ERROR_DEVICE_REMOVED: {e}"))?;
            self.frames_presented += 1;
            after_present(self.frames_presented)?;
        }
        Ok(())
    }

    /// Waits for the GPU, then resizes the swapchain to a new size, format and colour space.
    pub fn resize_format(
        &mut self,
        width: u32,
        height: u32,
        format: DXGI_FORMAT,
        colorspace: DXGI_COLOR_SPACE_TYPE,
    ) -> Result<(), String> {
        self.wait_queue(&self.direct_queue.clone())?;
        unsafe {
            self.swapchain
                .ResizeBuffers(2, width, height, format, DXGI_SWAP_CHAIN_FLAG(0))
                .map_err(|e| format!("ResizeBuffers failed (fmt={}): {e}", format.0))?;
            let _ = self.swapchain.SetColorSpace1(colorspace);
        }
        unsafe { self.device.GetDeviceRemovedReason() }
            .map_err(|e| format!("DXGI_ERROR_DEVICE_REMOVED after resize: {e}"))?;
        Ok(())
    }

    fn wait_queue(&mut self, queue: &ID3D12CommandQueue) -> Result<(), String> {
        self.fence_val = self.fence_val.saturating_add(1);
        unsafe {
            queue
                .Signal(&self.fence, self.fence_val)
                .map_err(|e| format!("fence Signal failed: {e}"))?;
            if self.fence.GetCompletedValue() < self.fence_val {
                self.fence
                    .SetEventOnCompletion(self.fence_val, self.fence_event)
                    .map_err(|e| format!("SetEventOnCompletion failed: {e}"))?;
                WaitForSingleObject(self.fence_event, INFINITE);
            }
        }
        Ok(())
    }
}

impl Drop for WarpDx12Harness {
    fn drop(&mut self) {
        if !self.fence_event.is_invalid() {
            let _ = unsafe { windows::Win32::Foundation::CloseHandle(self.fence_event) };
        }
        let _ = unsafe { DestroyWindow(self.hwnd) };
        let _ = unsafe { UnregisterClassW(self.class_name, Some(self.hinstance)) };
    }
}

unsafe extern "system" fn host_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
}
