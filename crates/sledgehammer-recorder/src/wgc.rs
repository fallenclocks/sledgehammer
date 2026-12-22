//! Persistent `Windows.Graphics.Capture` (WGC) capture backend for DX12 / borderless
//! game windows (Wave 4A).
//!
//! Runs on a dedicated MTA worker thread so WinRT / COM initialization and D3D11 staging
//! readback never touch the game's own render or UI threads. Keeps a **single persistent
//! `GraphicsCaptureSession` + `Direct3D11CaptureFramePool`** and reuses the CPU-readable
//! D3D11 staging texture across frames (dropping frame acquisition from ~75 ms to ~2-4 ms
//! for 30 Hz reactive triggers and sub-5 ms screenshots). Any error or window teardown
//! automatically resets the session and lets [`crate::capture`] fall back cleanly to GDI.

#![allow(unsafe_code)] // WinRT / D3D11 FFI.

use std::sync::{mpsc, Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

use windows::core::Interface;
use windows::Foundation::TypedEventHandler;
use windows::Graphics::Capture::{
    Direct3D11CaptureFrame, Direct3D11CaptureFramePool, GraphicsCaptureItem, GraphicsCaptureSession,
};
use windows::Graphics::DirectX::Direct3D11::IDirect3DDevice;
use windows::Graphics::DirectX::DirectXPixelFormat;
use windows::Graphics::SizeInt32;
use windows::Win32::Foundation::{HWND, POINT, RECT};
use windows::Win32::Graphics::Direct3D::{D3D_DRIVER_TYPE_HARDWARE, D3D_DRIVER_TYPE_WARP};
use windows::Win32::Graphics::Direct3D11::{
    D3D11CreateDevice, ID3D11Device, ID3D11DeviceContext, ID3D11Texture2D, D3D11_CPU_ACCESS_READ,
    D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_MAPPED_SUBRESOURCE, D3D11_MAP_READ, D3D11_SDK_VERSION,
    D3D11_TEXTURE2D_DESC, D3D11_USAGE_STAGING,
};
use windows::Win32::Graphics::Dwm::{DwmGetWindowAttribute, DWMWA_EXTENDED_FRAME_BOUNDS};
use windows::Win32::Graphics::Dxgi::IDXGIDevice;
use windows::Win32::Graphics::Gdi::ClientToScreen;
use windows::Win32::System::WinRT::Direct3D11::{
    CreateDirect3D11DeviceFromDXGIDevice, IDirect3DDxgiInterfaceAccess,
};
use windows::Win32::System::WinRT::Graphics::Capture::IGraphicsCaptureItemInterop;
use windows::Win32::System::WinRT::{RoInitialize, RO_INIT_MULTITHREADED};
use windows::Win32::UI::WindowsAndMessaging::{GetClientRect, GetWindowRect};

use crate::frame::Frame;

/// Maximum wait for the very first WGC frame when opening a fresh capture session.
const FIRST_FRAME_TIMEOUT: Duration = Duration::from_millis(450);
/// Maximum wait for a fresh frame on an already-active persistent capture session.
const STEADY_FRAME_TIMEOUT: Duration = Duration::from_millis(120);
/// Idle gap after which frames sitting in the 2-buffer WGC pool are considered pre-action
/// stale (because WGC stops capturing once all pool buffers fill during `live_play`).
const IDLE_STALE_THRESHOLD: Duration = Duration::from_millis(80);

struct Job {
    hwnd: usize,
    reply: mpsc::SyncSender<Result<Frame, String>>,
}

struct ActiveSession {
    hwnd: usize,
    _item: GraphicsCaptureItem,
    pool: Direct3D11CaptureFramePool,
    session: GraphicsCaptureSession,
    token: i64,
    arrived: Arc<(Mutex<bool>, Condvar)>,
    pool_size: SizeInt32,
    staging: Option<(u32, u32, u32, ID3D11Texture2D)>,
    last_frame: Option<Frame>,
    last_grab_at: Option<Instant>,
}

impl ActiveSession {
    fn open(ws: &WorkerState, hwnd: HWND) -> Result<Self, String> {
        let interop = windows::core::factory::<GraphicsCaptureItem, IGraphicsCaptureItemInterop>()
            .map_err(|e| format!("GraphicsCaptureItem interop factory failed: {e}"))?;
        // SAFETY: `hwnd` is a foreground game window verified by the caller.
        let item: GraphicsCaptureItem = unsafe { interop.CreateForWindow(hwnd) }
            .map_err(|e| format!("CreateForWindow failed: {e}"))?;
        let size = item
            .Size()
            .map_err(|e| format!("GraphicsCaptureItem::Size failed: {e}"))?;
        if size.Width <= 0 || size.Height <= 0 {
            return Err("WGC reported empty window bounds".into());
        }

        let pool = Direct3D11CaptureFramePool::CreateFreeThreaded(
            &ws.winrt_device,
            DirectXPixelFormat::B8G8R8A8UIntNormalized,
            3,
            size,
        )
        .map_err(|e| format!("CreateFreeThreaded frame pool failed: {e}"))?;

        let arrived = Arc::new((Mutex::new(false), Condvar::new()));
        let arrived_cb = Arc::clone(&arrived);
        let handler = TypedEventHandler::new(move |_, _| {
            let (lock, cvar) = &*arrived_cb;
            if let Ok(mut ready) = lock.lock() {
                *ready = true;
                cvar.notify_all();
            }
            Ok(())
        });
        let token = pool
            .FrameArrived(&handler)
            .map_err(|e| format!("FrameArrived registration failed: {e}"))?;

        let session = pool
            .CreateCaptureSession(&item)
            .map_err(|e| format!("CreateCaptureSession failed: {e}"))?;
        let _ = session.SetIsCursorCaptureEnabled(false);
        let _ = session.SetIsBorderRequired(false);
        session
            .StartCapture()
            .map_err(|e| format!("StartCapture failed: {e}"))?;

        Ok(Self {
            hwnd: hwnd.0 as usize,
            _item: item,
            pool,
            session,
            token,
            arrived,
            pool_size: size,
            staging: None,
            last_frame: None,
            last_grab_at: None,
        })
    }

    fn close(self) {
        let _ = self.pool.RemoveFrameArrived(self.token);
        let _ = self.session.Close();
        let _ = self.pool.Close();
    }

    /// Drains queued frames so the caller always receives the freshest presented image,
    /// waiting up to `timeout` if no new frame has arrived yet (or if the 2-buffer WGC pool
    /// sat idle long enough that buffered frames predate a `live_play` action).
    fn grab_latest(
        &mut self,
        ws: &WorkerState,
        hwnd: HWND,
        timeout: Duration,
    ) -> Result<Frame, String> {
        let pool_went_idle = self
            .last_grab_at
            .is_some_and(|t| t.elapsed() > IDLE_STALE_THRESHOLD);

        let mut drained: Option<Direct3D11CaptureFrame> = None;
        while let Ok(frame) = self.pool.TryGetNextFrame() {
            if let Some(prev) = drained.replace(frame) {
                let _ = prev.Close();
            }
        }

        // If the capture pool sat idle (for example during `live_play`), any frames already
        // queued in the 2-buffer pool were captured at the start of the idle gap before the
        // pool filled. Release them back to DWM and wait briefly for a post-action frame,
        // keeping only a static-window fallback if nothing repaints before `timeout`.
        let (mut latest, stale_fallback) = if pool_went_idle {
            (None, drained)
        } else {
            (drained, None)
        };

        if latest.is_none() {
            if let Ok(mut ready) = self.arrived.0.lock() {
                *ready = false;
            }
            let deadline = Instant::now() + timeout;
            loop {
                while let Ok(frame) = self.pool.TryGetNextFrame() {
                    if let Some(prev) = latest.replace(frame) {
                        let _ = prev.Close();
                    }
                }
                if latest.is_some() {
                    break;
                }
                let now = Instant::now();
                if now >= deadline {
                    break;
                }
                if let Ok(guard) = self.arrived.0.lock() {
                    if !*guard {
                        let _ = self.arrived.1.wait_timeout(guard, deadline - now);
                    }
                }
            }
        }

        let wgc_frame = match (latest, stale_fallback) {
            (Some(fresh), Some(stale)) => {
                let _ = stale.Close();
                Some(fresh)
            }
            (Some(fresh), None) => Some(fresh),
            (None, Some(fallback)) => Some(fallback),
            (None, None) => None,
        };

        let Some(wgc_frame) = wgc_frame else {
            // If the window is completely static (e.g., idle menu with no redraws) and we
            // already have a valid cached frame from this persistent session, return it!
            if let Some(cached) = &self.last_frame {
                self.last_grab_at = Some(Instant::now());
                return Ok(cached.clone());
            }
            return Err("timed out waiting for WGC frame".into());
        };

        let content = wgc_frame
            .ContentSize()
            .map_err(|e| format!("ContentSize failed: {e}"))?;
        if content.Width > 0
            && content.Height > 0
            && (content.Width != self.pool_size.Width || content.Height != self.pool_size.Height)
        {
            let _ = self.pool.Recreate(
                &ws.winrt_device,
                DirectXPixelFormat::B8G8R8A8UIntNormalized,
                3,
                content,
            );
            self.pool_size = content;
            self.staging = None;
        }

        let surface = wgc_frame
            .Surface()
            .map_err(|e| format!("Frame::Surface failed: {e}"))?;
        let access: IDirect3DDxgiInterfaceAccess = surface
            .cast()
            .map_err(|e| format!("Surface cast to IDirect3DDxgiInterfaceAccess failed: {e}"))?;
        // SAFETY: `access` wraps a valid Direct3D11 capture texture.
        let texture: ID3D11Texture2D = unsafe { access.GetInterface() }
            .map_err(|e| format!("GetInterface<ID3D11Texture2D> failed: {e}"))?;
        let frame_res = readback_client_area(
            ws,
            hwnd,
            &texture,
            content.Width,
            content.Height,
            &mut self.staging,
        );
        // Release the WGC buffer back to DWM immediately so subsequent frames never stall.
        let _ = wgc_frame.Close();
        let frame = frame_res?;
        self.last_frame = Some(frame.clone());
        self.last_grab_at = Some(Instant::now());
        Ok(frame)
    }
}

struct WorkerState {
    device: ID3D11Device,
    context: ID3D11DeviceContext,
    winrt_device: IDirect3DDevice,
    active: Option<ActiveSession>,
}

fn worker_tx() -> Result<&'static mpsc::Sender<Job>, String> {
    static TX: OnceLock<Result<mpsc::Sender<Job>, String>> = OnceLock::new();
    TX.get_or_init(|| {
        let (tx, rx) = mpsc::channel::<Job>();
        std::thread::Builder::new()
            .name("sledgehammer-wgc".into())
            .spawn(move || worker_loop(&rx))
            .map_err(|e| format!("failed to start WGC capture worker: {e}"))?;
        Ok(tx)
    })
    .as_ref()
    .map_err(Clone::clone)
}

fn init_worker() -> Result<WorkerState, String> {
    // SAFETY: Runs once on our dedicated capture thread; `S_FALSE` / `RPC_E_CHANGED_MODE`
    // is harmless if the thread apartment is already initialized.
    unsafe {
        let _ = RoInitialize(RO_INIT_MULTITHREADED);
    }
    if !GraphicsCaptureSession::IsSupported().unwrap_or(false) {
        return Err("Windows.Graphics.Capture is not supported on this OS".into());
    }
    let (device, context) = create_d3d11_device()?;
    let dxgi: IDXGIDevice = device
        .cast()
        .map_err(|e| format!("D3D11 device cast to IDXGIDevice failed: {e}"))?;
    // SAFETY: `dxgi` is a valid COM pointer created above.
    let inspectable = unsafe { CreateDirect3D11DeviceFromDXGIDevice(&dxgi) }
        .map_err(|e| format!("CreateDirect3D11DeviceFromDXGIDevice failed: {e}"))?;
    let winrt_device: IDirect3DDevice = inspectable
        .cast()
        .map_err(|e| format!("cast to WinRT IDirect3DDevice failed: {e}"))?;
    Ok(WorkerState {
        device,
        context,
        winrt_device,
        active: None,
    })
}

fn create_d3d11_device() -> Result<(ID3D11Device, ID3D11DeviceContext), String> {
    for driver in [D3D_DRIVER_TYPE_HARDWARE, D3D_DRIVER_TYPE_WARP] {
        let mut device = None;
        let mut context = None;
        // SAFETY: Standard D3D11 device creation with out pointers on the stack.
        let res = unsafe {
            D3D11CreateDevice(
                None,
                driver,
                windows::Win32::Foundation::HMODULE::default(),
                D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                None,
                D3D11_SDK_VERSION,
                Some(&mut device),
                None,
                Some(&mut context),
            )
        };
        if res.is_ok() {
            if let (Some(d), Some(c)) = (device, context) {
                return Ok((d, c));
            }
        }
    }
    Err("D3D11CreateDevice failed for both hardware and WARP adapters".into())
}

fn worker_loop(rx: &mpsc::Receiver<Job>) {
    let mut state: Option<Result<WorkerState, String>> = None;
    while let Ok(job) = rx.recv() {
        let initialized = state.get_or_insert_with(init_worker);
        let outcome = match initialized {
            Ok(ws) => capture_persistent(ws, HWND(job.hwnd as *mut core::ffi::c_void)),
            Err(e) => Err(e.clone()),
        };
        let _ = job.reply.send(outcome);
    }
    if let Some(Ok(mut ws)) = state {
        if let Some(active) = ws.active.take() {
            active.close();
        }
    }
}

/// Captures one native-resolution client-area frame of `hwnd` via the persistent
/// `Windows.Graphics.Capture` session.
pub(crate) fn capture_window(hwnd: windows_sys::Win32::Foundation::HWND) -> Result<Frame, String> {
    let tx = worker_tx()?;
    let (reply_tx, reply_rx) = mpsc::sync_channel(1);
    tx.send(Job {
        hwnd: hwnd as usize,
        reply: reply_tx,
    })
    .map_err(|_| "WGC capture worker is no longer running".to_owned())?;
    reply_rx
        .recv_timeout(FIRST_FRAME_TIMEOUT + Duration::from_millis(300))
        .map_err(|_| "WGC capture timed out".to_owned())?
}

fn capture_persistent(ws: &mut WorkerState, hwnd: HWND) -> Result<Frame, String> {
    let target_id = hwnd.0 as usize;
    let reusing = ws.active.as_ref().is_some_and(|a| a.hwnd == target_id);
    if !reusing {
        if let Some(old) = ws.active.take() {
            old.close();
        }
        ws.active = Some(ActiveSession::open(ws, hwnd)?);
    }

    let timeout = if reusing {
        STEADY_FRAME_TIMEOUT
    } else {
        FIRST_FRAME_TIMEOUT
    };
    let mut active = ws
        .active
        .take()
        .ok_or_else(|| "WGC active session missing".to_owned())?;
    match active.grab_latest(ws, hwnd, timeout) {
        Ok(frame) => {
            ws.active = Some(active);
            Ok(frame)
        }
        Err(first_err) => {
            active.close();
            if !reusing {
                return Err(first_err);
            }
            // Stale session (window recreated / lost device): rebuild once cleanly.
            let mut fresh = ActiveSession::open(ws, hwnd)?;
            match fresh.grab_latest(ws, hwnd, FIRST_FRAME_TIMEOUT) {
                Ok(frame) => {
                    ws.active = Some(fresh);
                    Ok(frame)
                }
                Err(e) => {
                    fresh.close();
                    Err(e)
                }
            }
        }
    }
}

fn readback_client_area(
    ws: &WorkerState,
    hwnd: HWND,
    texture: &ID3D11Texture2D,
    content_w: i32,
    content_h: i32,
    staging_cache: &mut Option<(u32, u32, u32, ID3D11Texture2D)>,
) -> Result<Frame, String> {
    let mut desc = D3D11_TEXTURE2D_DESC::default();
    // SAFETY: `texture` is a valid D3D11 texture.
    unsafe { texture.GetDesc(&mut desc) };
    let cap_w = (content_w.max(0) as u32).min(desc.Width);
    let cap_h = (content_h.max(0) as u32).min(desc.Height);
    if cap_w == 0 || cap_h == 0 {
        return Err("WGC delivered an empty frame".into());
    }

    let key = (desc.Width, desc.Height, desc.Format.0 as u32);
    let need_new = !matches!(staging_cache, Some((w, h, fmt, _)) if (*w, *h, *fmt) == key);
    if need_new {
        let mut staging_desc = desc;
        staging_desc.Usage = D3D11_USAGE_STAGING;
        staging_desc.BindFlags = 0;
        staging_desc.CPUAccessFlags = D3D11_CPU_ACCESS_READ.0 as u32;
        staging_desc.MiscFlags = 0;
        let mut created = None;
        // SAFETY: Creating a matching CPU-readable staging texture on our isolated device.
        unsafe {
            ws.device
                .CreateTexture2D(&staging_desc, None, Some(&mut created))
        }
        .map_err(|e| format!("CreateTexture2D staging failed: {e}"))?;
        let tex =
            created.ok_or_else(|| "CreateTexture2D returned null staging texture".to_owned())?;
        *staging_cache = Some((key.0, key.1, key.2, tex));
    }
    let staging = &staging_cache
        .as_ref()
        .ok_or_else(|| "WGC staging texture cache empty".to_owned())?
        .3;

    let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
    // SAFETY: Copy from GPU capture texture into our reused staging texture and map for CPU read.
    unsafe {
        ws.context.CopyResource(staging, texture);
        ws.context
            .Map(staging, 0, D3D11_MAP_READ, 0, Some(&mut mapped))
            .map_err(|e| format!("D3D11 Map staging failed: {e}"))?;
    }

    let (crop_x, crop_y, out_w, out_h) = client_crop_in_window(hwnd, cap_w, cap_h);
    let mut bgra = Vec::with_capacity(out_w as usize * out_h as usize * 4);
    let row_pitch = mapped.RowPitch as usize;
    let src_base = mapped.pData as *const u8;
    let copy_ok = if !src_base.is_null() && (crop_x as usize + out_w as usize) * 4 <= row_pitch {
        // SAFETY: `mapped.pData` is valid for `desc.Height * row_pitch` bytes while mapped;
        // `crop_y + out_h <= cap_h <= desc.Height` and `(crop_x + out_w) * 4 <= row_pitch`.
        unsafe {
            for row in 0..out_h as usize {
                let offset = (crop_y as usize + row) * row_pitch + crop_x as usize * 4;
                let slice = std::slice::from_raw_parts(src_base.add(offset), out_w as usize * 4);
                bgra.extend_from_slice(slice);
            }
        }
        true
    } else {
        false
    };
    // SAFETY: Always unmap the staging texture before returning.
    unsafe {
        ws.context.Unmap(staging, 0);
    }
    if !copy_ok {
        return Err("WGC staging texture row pitch was smaller than captured width".into());
    }
    Frame::from_bgra(out_w, out_h, &bgra)
        .ok_or_else(|| "WGC captured frame had an unsupported size".to_owned())
}

/// Computes the client-area sub-rectangle inside a WGC window capture so windowed games
/// exclude titlebars/borders and match `GetClientRect` coordinates pixel-for-pixel.
fn client_crop_in_window(hwnd: HWND, cap_w: u32, cap_h: u32) -> (u32, u32, u32, u32) {
    let mut client_rc = RECT::default();
    let mut client_origin = POINT::default();
    // SAFETY: Valid Win32 window queries for `hwnd`.
    let has_client = unsafe {
        GetClientRect(hwnd, &mut client_rc).is_ok()
            && ClientToScreen(hwnd, &mut client_origin).as_bool()
    };
    if !has_client {
        return (0, 0, cap_w, cap_h);
    }
    let cw = (client_rc.right - client_rc.left).max(0) as u32;
    let ch = (client_rc.bottom - client_rc.top).max(0) as u32;
    if cw == 0 || ch == 0 || cw > cap_w || ch > cap_h {
        return (0, 0, cap_w, cap_h);
    }
    if cw == cap_w && ch == cap_h {
        return (0, 0, cap_w, cap_h);
    }
    let mut frame_rc = RECT::default();
    // SAFETY: Standard DWM extended frame bounds query with fallback to `GetWindowRect`.
    let has_frame = unsafe {
        DwmGetWindowAttribute(
            hwnd,
            DWMWA_EXTENDED_FRAME_BOUNDS,
            (&raw mut frame_rc).cast(),
            std::mem::size_of::<RECT>() as u32,
        )
        .is_ok()
            || GetWindowRect(hwnd, &mut frame_rc).is_ok()
    };
    if !has_frame {
        return (0, 0, cap_w, cap_h);
    }
    let dx = (client_origin.x - frame_rc.left).max(0) as u32;
    let dy = (client_origin.y - frame_rc.top).max(0) as u32;
    if dx + cw <= cap_w && dy + ch <= cap_h {
        (dx, dy, cw, ch)
    } else {
        (0, 0, cap_w, cap_h)
    }
}
