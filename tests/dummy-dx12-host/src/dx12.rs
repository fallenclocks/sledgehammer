// Ported from fable-ext: tests/dummy-dx12-host/src/main.rs @ fb986d3
// The WARP harness (window, device, copy and direct queues, flip swapchain, fence,
// format/colour-space resize) is carried over as is; the per-frame plugin callback is new.

//! Headless DX12 on the WARP software adapter: a hidden window, a device, a copy
//! queue and a direct queue, and a flip-model swapchain created on the direct queue.
//! Every frame submits to both queues and presents, which is what a game does and
//! what the swapchain hooks need to see.
//!
//! With `--show` the window is shown and asks for the foreground, like a game's: for
//! runs that send input to the host or take pictures of its window. The host then
//! prints every key that reaches the window, so a test can tell that its input arrived.
//!
//! With `--money` (see `money.rs`) the window's client area is exactly the swapchain's
//! 640 by 360, and every frame clears the current back buffer as the money's five
//! bands on the direct list, between a transition to render target and one back to
//! present. SPACE spends in the window procedure, and the frames print the money's
//! changes and run the spend effect. Without `--money` none of this exists: no
//! render-target views, no barriers, an empty direct list, the window as before.

#![allow(unsafe_code)]
#![allow(clippy::undocumented_unsafe_blocks)] // Straight-line D3D12/DXGI COM calls.

use std::io::Write;
use std::mem::ManuallyDrop;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::Instant;

use windows::core::{w, Interface, PCWSTR};
use windows::Win32::Foundation::{HANDLE, HINSTANCE, HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows::Win32::Graphics::Direct3D::D3D_FEATURE_LEVEL_11_0;
use windows::Win32::Graphics::Direct3D12::{
    D3D12CreateDevice, ID3D12CommandAllocator, ID3D12CommandList, ID3D12CommandQueue,
    ID3D12DescriptorHeap, ID3D12Device, ID3D12Fence, ID3D12GraphicsCommandList,
    ID3D12PipelineState, ID3D12Resource, D3D12_COMMAND_LIST_TYPE_COPY,
    D3D12_COMMAND_LIST_TYPE_DIRECT, D3D12_COMMAND_QUEUE_DESC, D3D12_COMMAND_QUEUE_FLAG_NONE,
    D3D12_CPU_DESCRIPTOR_HANDLE, D3D12_DESCRIPTOR_HEAP_DESC, D3D12_DESCRIPTOR_HEAP_FLAG_NONE,
    D3D12_DESCRIPTOR_HEAP_TYPE_RTV, D3D12_FENCE_FLAG_NONE, D3D12_RESOURCE_BARRIER,
    D3D12_RESOURCE_BARRIER_0, D3D12_RESOURCE_BARRIER_ALL_SUBRESOURCES,
    D3D12_RESOURCE_BARRIER_FLAG_NONE, D3D12_RESOURCE_BARRIER_TYPE_TRANSITION,
    D3D12_RESOURCE_STATES, D3D12_RESOURCE_STATE_PRESENT, D3D12_RESOURCE_STATE_RENDER_TARGET,
    D3D12_RESOURCE_TRANSITION_BARRIER,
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
    AdjustWindowRectEx, CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW,
    GetClientRect, GetForegroundWindow, PeekMessageW, RegisterClassExW, SetForegroundWindow,
    ShowWindow, TranslateMessage, UnregisterClassW, MSG, PM_REMOVE, SW_SHOWNORMAL, WINDOW_EX_STYLE,
    WINDOW_STYLE, WM_CLOSE, WM_KEYDOWN, WNDCLASSEXW, WS_OVERLAPPEDWINDOW,
};

use crate::money::{Frame, MoneyFrames};

/// Set when the shown window was asked to close (the self-test harness closes a game
/// this way): the host stops presenting and exits normally.
static CLOSE_REQUESTED: AtomicBool = AtomicBool::new(false);

/// With `--money`: the money's heap allocation, for the window procedure.
static MONEY: OnceLock<&'static AtomicI32> = OnceLock::new();

/// With `--money`: the spends so far. The window procedure counts them; the first
/// frame that sees the count move starts the spend effect.
static SPENDS: AtomicU64 = AtomicU64::new(0);

/// With `--money`: the looks (E) so far. The window procedure counts them; the first
/// frame that sees the count move starts the look effect.
static LOOKS: AtomicU64 = AtomicU64::new(0);

/// The virtual-key code of SPACE (`VK_SPACE`; the `windows` crate keeps it under a
/// feature the host needs for nothing else).
const VK_SPACE: usize = 0x20;

/// The virtual-key code of E: a look, the action hunt's competing action.
const VK_E: usize = 0x45;

/// The window's style, for `CreateWindowExW` and for `AdjustWindowRectEx`, which sizes
/// the window around a client area.
const STYLE: WINDOW_STYLE = WS_OVERLAPPEDWINDOW;
/// The window's extended style, likewise.
const EX_STYLE: WINDOW_EX_STYLE = WINDOW_EX_STYLE(0);

struct HostWindow {
    hwnd: HWND,
    class_name: PCWSTR,
    hinstance: HINSTANCE,
}

/// The WARP device, queues and swapchain, plus the frames presented so far.
pub struct WarpDx12Harness {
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
    /// The window is on screen (`--show`): its messages are pumped every frame.
    shown: bool,
    /// With `--money`: the swapchain's buffers as render targets, and the frames' state.
    bands: Option<MoneyBands>,
    // Fields drop in declaration order. Keep the HWND alive through all COM releases.
    window: HostWindow,
}

impl WarpDx12Harness {
    /// Creates the window, the WARP device, both queues and the swapchain. With `money`
    /// (`--money`) the window's client area is the swapchain's 640 by 360, and every
    /// frame draws the money's bands; the window procedure spends it on SPACE.
    pub fn create(money: Option<&'static AtomicI32>) -> Result<Self, String> {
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
        // With --money the window grows around a client area of exactly the swapchain's
        // size, so the bands reach the screen pixel for pixel. Without it the window is
        // 640 by 360 outside, as it always was.
        let (width, height) = if money.is_some() {
            window_size_for_client(crate::money::WIDTH, crate::money::HEIGHT)?
        } else {
            (640, 360)
        };
        let hwnd = unsafe {
            CreateWindowExW(
                EX_STYLE,
                class_name,
                w!("DummyDx12Host"),
                STYLE,
                0,
                0,
                width,
                height,
                None,
                None,
                Some(hinstance),
                None,
            )
        }
        .map_err(|e| format!("CreateWindowExW failed: {e}"))?;
        if money.is_some() {
            check_client_area(hwnd)?;
        }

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

        let bands = match money {
            Some(money) => {
                let bands = MoneyBands::create(&device, &swapchain, sc_desc.BufferCount, money)?;
                // From here SPACE spends: the window procedure finds the money.
                let _ = MONEY.set(money);
                Some(bands)
            }
            None => None,
        };

        Ok(Self {
            window: HostWindow {
                hwnd,
                class_name,
                hinstance,
            },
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
            shown: false,
            bands,
        })
    }

    /// Shows the window and asks for the foreground, like a game. From then on every
    /// frame pumps the window's messages, so it stays responsive and keeps the focus,
    /// and a request to close it ends the presenting. Returns whether the window is
    /// in front (the system may refuse: a hosted runner has no user who clicked).
    pub fn show(&mut self) -> bool {
        self.shown = true;
        unsafe {
            let _ = ShowWindow(self.window.hwnd, SW_SHOWNORMAL);
            let _ = SetForegroundWindow(self.window.hwnd);
        }
        self.pump();
        unsafe { GetForegroundWindow() == self.window.hwnd }
    }

    fn pump(&self) {
        unsafe {
            let mut msg = MSG::default();
            while PeekMessageW(&mut msg, None, 0, 0, PM_REMOVE).as_bool() {
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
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
            if self.shown {
                self.pump();
                if CLOSE_REQUESTED.load(Ordering::Acquire) {
                    println!(
                        "dummy-dx12-host: asked to close after {} frames",
                        self.frames_presented
                    );
                    break;
                }
            }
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
            }
            // With --money the list clears the back buffer as the money's bands;
            // without it the list stays empty, as it always was.
            let money = match self.bands.as_mut() {
                Some(bands) => {
                    let index = unsafe { self.swapchain.GetCurrentBackBufferIndex() };
                    Some(bands.record(&self.direct_list, index)?)
                }
                None => None,
            };
            unsafe {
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
            if let Some(frame) = money {
                after_money_frame(&frame);
            }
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
    }
}

impl Drop for HostWindow {
    fn drop(&mut self) {
        let _ = unsafe { DestroyWindow(self.hwnd) };
        let _ = unsafe { UnregisterClassW(self.class_name, Some(self.hinstance)) };
    }
}

/// With `--money`: the swapchain's buffers as render targets, one view each, and what
/// the frames keep from one to the next. The views and the buffers live as long as the
/// swapchain is never resized, which only `hdr-resize` does.
struct MoneyBands {
    money: &'static AtomicI32,
    /// One render-target view per swapchain buffer, in buffer order.
    rtv_heap: ID3D12DescriptorHeap,
    rtv_step: usize,
    buffers: Vec<ID3D12Resource>,
    frames: MoneyFrames,
}

impl MoneyBands {
    fn create(
        device: &ID3D12Device,
        swapchain: &IDXGISwapChain3,
        count: u32,
        money: &'static AtomicI32,
    ) -> Result<Self, String> {
        let rtv_heap: ID3D12DescriptorHeap = unsafe {
            device.CreateDescriptorHeap(&D3D12_DESCRIPTOR_HEAP_DESC {
                Type: D3D12_DESCRIPTOR_HEAP_TYPE_RTV,
                NumDescriptors: count,
                Flags: D3D12_DESCRIPTOR_HEAP_FLAG_NONE,
                NodeMask: 0,
            })
        }
        .map_err(|e| format!("CreateDescriptorHeap(RTV) failed: {e}"))?;
        let rtv_step =
            unsafe { device.GetDescriptorHandleIncrementSize(D3D12_DESCRIPTOR_HEAP_TYPE_RTV) }
                as usize;
        let start = unsafe { rtv_heap.GetCPUDescriptorHandleForHeapStart() };
        let mut buffers = Vec::new();
        for i in 0..count {
            let buffer: ID3D12Resource = unsafe { swapchain.GetBuffer(i) }
                .map_err(|e| format!("swapchain GetBuffer({i}) failed: {e}"))?;
            let view = D3D12_CPU_DESCRIPTOR_HANDLE {
                ptr: start.ptr + i as usize * rtv_step,
            };
            // No view description: the buffer's own format (R8G8B8A8_UNORM), level 0.
            unsafe { device.CreateRenderTargetView(&buffer, None, view) };
            buffers.push(buffer);
        }
        Ok(Self {
            money,
            rtv_heap,
            rtv_step,
            buffers,
            frames: MoneyFrames::new(money.load(Ordering::Acquire)),
        })
    }

    /// Records this frame's bands into the open direct list: back buffer `index` to
    /// render target, one clear per band, back to present. Returns what else the frame
    /// does (see `MoneyFrames::frame`), which reads the money from its heap allocation.
    fn record(&mut self, list: &ID3D12GraphicsCommandList, index: u32) -> Result<Frame, String> {
        let buffer = self.buffers.get(index as usize).ok_or_else(|| {
            format!(
                "back buffer {index}: the swapchain gave {} buffers",
                self.buffers.len()
            )
        })?;
        let start = unsafe { self.rtv_heap.GetCPUDescriptorHandleForHeapStart() };
        let view = D3D12_CPU_DESCRIPTOR_HANDLE {
            ptr: start.ptr + index as usize * self.rtv_step,
        };
        let frame = self.frames.frame(
            self.money,
            SPENDS.load(Ordering::Acquire),
            LOOKS.load(Ordering::Acquire),
            Instant::now(),
        );
        unsafe {
            list.ResourceBarrier(&[transition(
                buffer,
                D3D12_RESOURCE_STATE_PRESENT,
                D3D12_RESOURCE_STATE_RENDER_TARGET,
            )]);
            for (band, colour) in frame.colours.iter().enumerate() {
                let [left, top, right, bottom] = crate::money::band_rect(band);
                let rect = [RECT {
                    left,
                    top,
                    right,
                    bottom,
                }];
                list.ClearRenderTargetView(view, colour, Some(rect.as_slice()));
            }
            list.ResourceBarrier(&[transition(
                buffer,
                D3D12_RESOURCE_STATE_RENDER_TARGET,
                D3D12_RESOURCE_STATE_PRESENT,
            )]);
        }
        Ok(frame)
    }
}

/// A transition barrier for every subresource of `resource`. The barrier borrows the
/// resource's interface pointer without a reference of its own: no `AddRef` now, and no
/// `Release` later, because the field is `ManuallyDrop` and the barrier is never
/// dropped as an interface. It is used at once, while `resource` lives.
fn transition(
    resource: &ID3D12Resource,
    before: D3D12_RESOURCE_STATES,
    after: D3D12_RESOURCE_STATES,
) -> D3D12_RESOURCE_BARRIER {
    D3D12_RESOURCE_BARRIER {
        Type: D3D12_RESOURCE_BARRIER_TYPE_TRANSITION,
        Flags: D3D12_RESOURCE_BARRIER_FLAG_NONE,
        Anonymous: D3D12_RESOURCE_BARRIER_0 {
            Transition: ManuallyDrop::new(D3D12_RESOURCE_TRANSITION_BARRIER {
                // SAFETY: `ID3D12Resource` and `ManuallyDrop<Option<ID3D12Resource>>`
                // are both one non-null interface pointer; the copy takes no reference.
                pResource: unsafe { std::mem::transmute_copy(resource) },
                Subresource: D3D12_RESOURCE_BARRIER_ALL_SUBRESOURCES,
                StateBefore: before,
                StateAfter: after,
            }),
        },
    }
}

/// The outer size of a window with the host's style whose client area is `width` by
/// `height`.
fn window_size_for_client(width: i32, height: i32) -> Result<(i32, i32), String> {
    let mut rect = RECT {
        left: 0,
        top: 0,
        right: width,
        bottom: height,
    };
    unsafe { AdjustWindowRectEx(&mut rect, STYLE, false, EX_STYLE) }
        .map_err(|e| format!("AdjustWindowRectEx failed: {e}"))?;
    Ok((rect.right - rect.left, rect.bottom - rect.top))
}

/// With `--money`: the client area must be exactly the swapchain's size, or the bands
/// would be stretched on screen and no longer 128 pixels wide.
fn check_client_area(hwnd: HWND) -> Result<(), String> {
    let mut rect = RECT::default();
    unsafe { GetClientRect(hwnd, &mut rect) }.map_err(|e| format!("GetClientRect failed: {e}"))?;
    let (width, height) = (rect.right - rect.left, rect.bottom - rect.top);
    let want = (crate::money::WIDTH, crate::money::HEIGHT);
    if (width, height) != want {
        return Err(format!(
            "the window's client area is {width}x{height}, not {}x{}",
            want.0, want.1
        ));
    }
    Ok(())
}

/// With `--money`, after the frame is presented: the change line when the value it drew
/// is not the last frame's, and the spend effect while it runs. Errors writing stdout
/// are ignored, as the key line ignores them.
fn after_money_frame(frame: &Frame) {
    if let Some(line) = &frame.line {
        let _ = std::io::stdout().write_all(line.as_bytes());
    }
    if frame.effect {
        std::hint::black_box(crate::money::spend_effect());
    }
    if frame.look {
        std::hint::black_box(crate::money::look_effect());
    }
}

/// E with `--money`: counts a look for the frames, which run the look effect. Atomics
/// only, as for SPACE.
fn look_on_e() {
    if MONEY.get().is_some() {
        LOOKS.fetch_add(1, Ordering::AcqRel);
    }
}

/// SPACE with `--money`: spends through the rule in `money.rs`, and counts the spend
/// for the frames. Atomics only: nothing here can panic inside the window procedure.
fn spend_on_space() {
    if let Some(money) = MONEY.get() {
        if crate::money::spend(money) {
            SPENDS.fetch_add(1, Ordering::AcqRel);
        }
    }
}

unsafe extern "system" fn host_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if msg == WM_CLOSE {
        // Not destroyed here: the present loop sees the flag and ends the run.
        CLOSE_REQUESTED.store(true, Ordering::Release);
        return LRESULT(0);
    }
    // Bit 30 of lparam: the key was already down (auto-repeat).
    if msg == WM_KEYDOWN && lparam.0 & (1 << 30) == 0 {
        // Only a shown window gets keys. Never a panic in a window procedure.
        let _ = writeln!(
            std::io::stdout(),
            "dummy-dx12-host: key down 0x{:02X}",
            wparam.0
        );
        // The first WM_KEYDOWN of a press of SPACE spends (with --money).
        if wparam.0 == VK_SPACE {
            spend_on_space();
        }
        // And of E, a look (with --money).
        if wparam.0 == VK_E {
            look_on_e();
        }
    }
    unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
}
