//! Takes a picture of the game window (Windows only).
//!
//! The picture is copied from the screen at the place of the window's client area, so
//! it shows what the developer sees and needs nothing from the game: no hook, no
//! message to its window, no wait on its threads. It is taken only while the game's
//! own window is the one in front, so no other program's window is ever captured.
//! A game in exclusive full screen may give a black picture; borderless or windowed
//! mode works.
//!
//! This module also says what "the game's own window" is, for the recorder and the
//! replay: [`is_game_window`].

#![allow(unsafe_code)] // GDI and window queries are FFI.

use std::sync::atomic::{AtomicU32, Ordering};

use windows_sys::core::BOOL;
use windows_sys::Win32::Foundation::{HWND, LPARAM, POINT, RECT};
use windows_sys::Win32::Graphics::Gdi::{
    BitBlt, ClientToScreen, CreateCompatibleDC, CreateDIBSection, DeleteDC, DeleteObject, GdiFlush,
    GetDC, ReleaseDC, SelectObject, SetBrushOrgEx, SetStretchBltMode, StretchBlt, BITMAPINFO,
    BITMAPINFOHEADER, DIB_RGB_COLORS, HALFTONE, SRCCOPY,
};
use windows_sys::Win32::System::Console::GetConsoleWindow;
use windows_sys::Win32::System::Threading::{
    AttachThreadInput, GetCurrentProcessId, GetCurrentThreadId,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetClientRect, GetCursorPos, GetForegroundWindow, GetWindowThreadProcessId,
    IsIconic, IsWindowVisible, SetForegroundWindow, ShowWindow, WindowFromPoint, SW_RESTORE,
};

use crate::frame::{validate_crop_norm, Frame, Thumbnail, CROP_NORM_MAX};

/// The game, when it is another process than this one. 0 stands for this one.
static GAME: AtomicU32 = AtomicU32::new(0);

/// Takes the pictures of another process from now on, for a recorder that is not in the game.
pub(crate) fn follow(pid: u32) {
    GAME.store(pid, Ordering::Relaxed);
}

fn game() -> u32 {
    match GAME.load(Ordering::Relaxed) {
        // SAFETY: No preconditions.
        0 => unsafe { GetCurrentProcessId() },
        pid => pid,
    }
}

/// Smallest client area worth a picture.
const MIN_SIDE: i32 = 64;

/// `true` when `hwnd` is a window of the game: one of this process's, and not its
/// console. Windows counts a console as a window of the program that opened it, but
/// keys typed there are not input to the game and a picture of it shows no game.
pub(crate) fn is_game_window(hwnd: HWND) -> bool {
    if hwnd.is_null() {
        return false;
    }
    let mut pid = 0u32;
    // SAFETY: Plain queries; `pid` is a valid out pointer.
    unsafe {
        GetWindowThreadProcessId(hwnd, &raw mut pid);
        pid == game() && hwnd != GetConsoleWindow()
    }
}

/// `true` when the window in front is the game's.
pub(crate) fn game_in_front() -> bool {
    // SAFETY: No preconditions.
    is_game_window(unsafe { GetForegroundWindow() })
}

/// `true` when the mouse pointer is over a window of this process: a click lands in
/// the game and nowhere else.
pub(crate) fn pointer_on_game() -> bool {
    let mut pt = POINT { x: 0, y: 0 };
    // SAFETY: `pt` is a valid out pointer; the window handle is only compared.
    unsafe { GetCursorPos(&raw mut pt) != 0 && is_game_window(WindowFromPoint(pt)) }
}

/// Finds the largest visible non-console window of the current game process and attempts
/// to bring it to the foreground (restoring it if minimized). Returns `Ok(true)` if the
/// game window is in front afterwards, `Ok(false)` if Windows declined focus transfer, or
/// `Err` if no visible game window exists.
pub(crate) fn focus_game_window() -> Result<bool, String> {
    // SAFETY: Plain Win32 foreground query.
    let current_fg = unsafe { GetForegroundWindow() };
    if is_game_window(current_fg) {
        return Ok(true);
    }

    struct Best {
        pid: u32,
        console: HWND,
        hwnd: HWND,
        area: i64,
    }
    unsafe extern "system" fn enum_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
        // SAFETY: `lparam` points to `Best` on the caller's stack for the duration of `EnumWindows`.
        let best = unsafe { &mut *(lparam as *mut Best) };
        if hwnd == best.console {
            return 1;
        }
        let mut pid = 0u32;
        // SAFETY: Plain Win32 window queries on an enumerated handle.
        let visible = unsafe {
            GetWindowThreadProcessId(hwnd, &raw mut pid);
            pid == best.pid && IsWindowVisible(hwnd) != 0
        };
        if !visible {
            return 1;
        }
        let mut rc = RECT {
            left: 0,
            top: 0,
            right: 0,
            bottom: 0,
        };
        // SAFETY: Valid out pointer for `GetClientRect`.
        let area = if unsafe { GetClientRect(hwnd, &raw mut rc) } != 0 {
            i64::from((rc.right - rc.left).max(0)) * i64::from((rc.bottom - rc.top).max(0))
        } else {
            0
        };
        if best.hwnd.is_null() || area > best.area {
            best.hwnd = hwnd;
            best.area = area;
        }
        1
    }

    let mut best = Best {
        pid: game(),
        // SAFETY: Plain Win32 queries.
        console: unsafe { GetConsoleWindow() },
        hwnd: std::ptr::null_mut(),
        area: -1,
    };
    // SAFETY: `best` lives on the stack for the entire synchronous `EnumWindows` call.
    unsafe {
        EnumWindows(Some(enum_cb), (&raw mut best) as LPARAM);
    }
    if best.hwnd.is_null() {
        return Err("no visible game window was found to focus".into());
    }
    // SAFETY: `best.hwnd` is a visible window of the current process.
    unsafe {
        if IsIconic(best.hwnd) != 0 {
            ShowWindow(best.hwnd, SW_RESTORE);
        }
        if SetForegroundWindow(best.hwnd) == 0 && !current_fg.is_null() {
            let fg_tid = GetWindowThreadProcessId(current_fg, std::ptr::null_mut());
            let my_tid = GetCurrentThreadId();
            if fg_tid != 0 && fg_tid != my_tid && AttachThreadInput(my_tid, fg_tid, 1) != 0 {
                let _ = SetForegroundWindow(best.hwnd);
                AttachThreadInput(my_tid, fg_tid, 0);
            }
        }
    }
    Ok(game_in_front())
}

/// Client-area origin `(x, y)` in screen pixels and size `(width, height)` of the
/// foreground game window, or `None` when the game is not in front, minimised, or tiny.
pub(crate) fn game_client_rect() -> Option<((i32, i32), (i32, i32))> {
    // SAFETY: No preconditions.
    let hwnd = unsafe { GetForegroundWindow() };
    if !is_game_window(hwnd) {
        return None;
    }
    let mut rc = RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    let mut origin = POINT { x: 0, y: 0 };
    // SAFETY: `hwnd` is a foreground window handle; out pointers are valid.
    let sized = unsafe {
        IsIconic(hwnd) == 0
            && GetClientRect(hwnd, &raw mut rc) != 0
            && ClientToScreen(hwnd, &raw mut origin) != 0
    };
    let (w, h) = (rc.right - rc.left, rc.bottom - rc.top);
    if !sized || w < MIN_SIDE || h < MIN_SIDE {
        return None;
    }
    Some(((origin.x, origin.y), (w, h)))
}

/// A picture of the game window, at most `max_side` pixels on its longer side.
///
/// # Errors
/// No window of this process is in front, it is minimised or tiny, or the copy failed.
#[allow(dead_code)]
pub(crate) fn game_window(max_side: u32) -> Result<Frame, String> {
    game_window_cropped(max_side, None).map(|(frame, _)| frame)
}

/// Captures the full foreground game window client area as a native [`Frame`] using
/// the persistent `Windows.Graphics.Capture` session when available, falling back to GDI.
///
/// Returns `(frame, backend)` where `backend` is `"wgc"` or `"gdi"`.
pub(crate) fn game_window_full() -> Result<(Frame, &'static str), String> {
    // SAFETY: No preconditions.
    let hwnd = unsafe { GetForegroundWindow() };
    if !is_game_window(hwnd) {
        return Err("the game window is not in front, so no picture was taken".into());
    }
    let captured = match crate::wgc::capture_window(hwnd) {
        Ok(full) if !full.is_blank() => (full, "wgc"),
        _ => (window_gdi(hwnd, 4096, None)?, "gdi"),
    };
    // Whatever was in front while the pixels were copied must still be the game.
    // SAFETY: No preconditions.
    if unsafe { GetForegroundWindow() } != hwnd {
        return Err(
            "the game window lost focus during the capture: the picture was dropped".into(),
        );
    }
    Ok(captured)
}

/// Captures a compact `96x60` grayscale thumbnail plus 64-bit `dhash` layout fingerprint
/// of the foreground game window for cheap `FrameGate` change/settle gating.
pub(crate) fn game_window_thumbnail() -> Result<(Thumbnail, u64), String> {
    let (frame, _) = game_window_cropped(320, None)?;
    Ok((frame.thumbnail(), frame.fingerprint()))
}

/// A picture of the game window (or an optional normalized `[x, y, w, h]` native-res crop),
/// at most `max_side` pixels on its longer side. Tries `Windows.Graphics.Capture` first
/// for DX12 / HDR / borderless compatibility and falls back automatically to GDI `BitBlt`.
///
/// Returns `(frame, backend)` where `backend` is `"wgc"` or `"gdi"`.
///
/// # Errors
/// No window of this process is in front, it is minimised or tiny, crop is invalid, or
/// both capture backends failed.
pub(crate) fn game_window_cropped(
    max_side: u32,
    crop: Option<[u16; 4]>,
) -> Result<(Frame, &'static str), String> {
    if let Some(c) = crop {
        validate_crop_norm(c)?;
    }
    // SAFETY: No preconditions.
    let hwnd = unsafe { GetForegroundWindow() };
    if !is_game_window(hwnd) {
        return Err("the game window is not in front, so no picture was taken".into());
    }
    let captured = match crate::wgc::capture_window(hwnd) {
        Ok(full) if !full.is_blank() => {
            let cropped = match crop {
                Some(c) => full
                    .crop_norm(c)
                    .ok_or_else(|| "the requested crop rectangle is empty".to_owned())?,
                None => full,
            };
            (cropped.resize_fit(max_side), "wgc")
        }
        _ => (window_gdi(hwnd, max_side, crop)?, "gdi"),
    };
    // Whatever was in front while the pixels were copied must still be the game.
    // SAFETY: No preconditions.
    if unsafe { GetForegroundWindow() } != hwnd {
        return Err(
            "the game window lost focus during the capture: the picture was dropped".into(),
        );
    }
    Ok(captured)
}

/// The scaled size of a `w` by `h` area whose longer side may be at most `max_side`.
fn fit(w: i32, h: i32, max_side: u32) -> (i32, i32) {
    let max = i64::from(max_side.max(1));
    let long = i64::from(w.max(h));
    if long <= max {
        return (w, h);
    }
    let scale = |v: i32| ((i64::from(v) * max + long / 2) / long).max(1) as i32;
    (scale(w), scale(h))
}

/// Copies the client area (or normalized sub-rectangle) of `hwnd` from the screen via GDI.
fn window_gdi(hwnd: HWND, max_side: u32, crop: Option<[u16; 4]>) -> Result<Frame, String> {
    let mut rc = RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    let mut origin = POINT { x: 0, y: 0 };
    // SAFETY: `hwnd` is a window handle; both out pointers are valid.
    let sized = unsafe {
        IsIconic(hwnd) == 0
            && GetClientRect(hwnd, &raw mut rc) != 0
            && ClientToScreen(hwnd, &raw mut origin) != 0
    };
    let (full_w, full_h) = (rc.right - rc.left, rc.bottom - rc.top);
    if !sized || full_w < MIN_SIDE || full_h < MIN_SIDE {
        return Err("the game window is minimised or too small for a picture".into());
    }
    let (src_x, src_y, w, h) = if let Some([nx, ny, nw, nh]) = crop {
        let denom = i64::from(CROP_NORM_MAX);
        let x0 = ((i64::from(nx) * i64::from(full_w)) / denom).clamp(0, i64::from(full_w - 1));
        let y0 = ((i64::from(ny) * i64::from(full_h)) / denom).clamp(0, i64::from(full_h - 1));
        let x1 = (((i64::from(nx) + i64::from(nw)) * i64::from(full_w) + denom / 2) / denom)
            .clamp(x0 + 1, i64::from(full_w));
        let y1 = (((i64::from(ny) + i64::from(nh)) * i64::from(full_h) + denom / 2) / denom)
            .clamp(y0 + 1, i64::from(full_h));
        (
            origin.x + x0 as i32,
            origin.y + y0 as i32,
            (x1 - x0) as i32,
            (y1 - y0) as i32,
        )
    } else {
        (origin.x, origin.y, full_w, full_h)
    };
    let (tw, th) = fit(w, h, max_side);

    // SAFETY: Every GDI object made here is released below on every path; `bits`
    // points at `tw * th * 4` bytes owned by the bitmap until it is deleted, and they
    // are copied out before that.
    unsafe {
        let screen = GetDC(std::ptr::null_mut());
        if screen.is_null() {
            return Err("no screen to copy from".into());
        }
        let mem = CreateCompatibleDC(screen);
        let mut info: BITMAPINFO = std::mem::zeroed();
        info.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
        info.bmiHeader.biWidth = tw;
        info.bmiHeader.biHeight = -th; // Rows from the top.
        info.bmiHeader.biPlanes = 1;
        info.bmiHeader.biBitCount = 32;
        let mut bits: *mut std::ffi::c_void = std::ptr::null_mut();
        let bitmap = if mem.is_null() {
            std::ptr::null_mut()
        } else {
            CreateDIBSection(
                mem,
                &raw const info,
                DIB_RGB_COLORS,
                &raw mut bits,
                std::ptr::null_mut(),
                0,
            )
        };
        let mut result = Err("the picture could not be copied from the screen".to_owned());
        if !bitmap.is_null() && !bits.is_null() {
            let old = SelectObject(mem, bitmap);
            let copied = if (tw, th) == (w, h) {
                BitBlt(mem, 0, 0, w, h, screen, src_x, src_y, SRCCOPY)
            } else {
                // Averages the pixels it folds together, so small text stays readable.
                SetStretchBltMode(mem, HALFTONE);
                SetBrushOrgEx(mem, 0, 0, std::ptr::null_mut());
                StretchBlt(mem, 0, 0, tw, th, screen, src_x, src_y, w, h, SRCCOPY)
            };
            GdiFlush();
            if copied != 0 {
                let len = tw as usize * th as usize * 4;
                let bgra = std::slice::from_raw_parts(bits.cast::<u8>(), len);
                result = Frame::from_bgra(tw as u32, th as u32, bgra)
                    .ok_or_else(|| "the picture has an impossible size".to_owned());
            }
            SelectObject(mem, old);
        }
        if !bitmap.is_null() {
            DeleteObject(bitmap);
        }
        if !mem.is_null() {
            DeleteDC(mem);
        }
        ReleaseDC(std::ptr::null_mut(), screen);
        result
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use windows_sys::Win32::Foundation::{LPARAM, LRESULT, WPARAM};
    use windows_sys::Win32::Graphics::Gdi::{
        BeginPaint, CreateSolidBrush, EndPaint, FillRect, PAINTSTRUCT,
    };
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, PeekMessageW,
        RegisterClassW, TranslateMessage, MSG, PM_REMOVE, WM_ERASEBKGND, WM_PAINT, WNDCLASSW,
        WS_EX_TOOLWINDOW, WS_EX_TOPMOST, WS_POPUP, WS_VISIBLE,
    };

    use super::*;

    const LEFT: u32 = 0x0000_30D0; // COLORREF 0x00BBGGRR: red 208, green 48, blue 0.
    const RIGHT: u32 = 0x00E0_5010; // Red 16, green 80, blue 224.

    unsafe extern "system" fn paint(hwnd: HWND, msg: u32, w: WPARAM, l: LPARAM) -> LRESULT {
        match msg {
            WM_ERASEBKGND => 1,
            WM_PAINT => {
                // SAFETY: Called by the system for a window of this test.
                unsafe {
                    let mut ps: PAINTSTRUCT = std::mem::zeroed();
                    let dc = BeginPaint(hwnd, &raw mut ps);
                    let mut rc = RECT {
                        left: 0,
                        top: 0,
                        right: 0,
                        bottom: 0,
                    };
                    GetClientRect(hwnd, &raw mut rc);
                    let mid = rc.right / 2;
                    for (colour, from, to) in [(LEFT, 0, mid), (RIGHT, mid, rc.right)] {
                        let brush = CreateSolidBrush(colour);
                        let half = RECT {
                            left: from,
                            top: 0,
                            right: to,
                            bottom: rc.bottom,
                        };
                        FillRect(dc, &raw const half, brush);
                        DeleteObject(brush);
                    }
                    EndPaint(hwnd, &raw const ps);
                }
                0
            }
            // SAFETY: The default handling of every other message.
            _ => unsafe { DefWindowProcW(hwnd, msg, w, l) },
        }
    }

    fn pump(for_ms: u64) {
        let until = Instant::now() + Duration::from_millis(for_ms);
        while Instant::now() < until {
            // SAFETY: A message loop for this thread's windows.
            unsafe {
                let mut msg: MSG = std::mem::zeroed();
                while PeekMessageW(&raw mut msg, std::ptr::null_mut(), 0, 0, PM_REMOVE) != 0 {
                    TranslateMessage(&raw const msg);
                    DispatchMessageW(&raw const msg);
                }
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn near(px: [u8; 3], want: [u8; 3]) -> bool {
        px.iter().zip(want).all(|(a, b)| a.abs_diff(b) <= 24)
    }

    #[test]
    fn a_scaled_size_keeps_the_shape() {
        assert_eq!(fit(1280, 720, 1280), (1280, 720));
        assert_eq!(fit(3840, 2160, 1280), (1280, 720));
        assert_eq!(fit(1080, 1920, 960), (540, 960));
        assert_eq!(fit(5000, 3, 1000), (1000, 1));
    }

    /// A window of our own, kept above every other one, painted in two colours: the
    /// picture must show them, at full size and scaled.
    #[test]
    fn a_picture_shows_what_the_window_shows() {
        let class: Vec<u16> = "sledgehammer-capture-test\0".encode_utf16().collect();
        // SAFETY: A window class and a window owned by this test, destroyed below.
        let hwnd = unsafe {
            let module = GetModuleHandleW(std::ptr::null());
            let mut wc: WNDCLASSW = std::mem::zeroed();
            wc.lpfnWndProc = Some(paint);
            wc.hInstance = module;
            wc.lpszClassName = class.as_ptr();
            RegisterClassW(&raw const wc);
            CreateWindowExW(
                WS_EX_TOPMOST | WS_EX_TOOLWINDOW,
                class.as_ptr(),
                class.as_ptr(),
                WS_POPUP | WS_VISIBLE,
                40,
                40,
                480,
                300,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                module,
                std::ptr::null(),
            )
        };
        assert!(!hwnd.is_null(), "the test window was not created");
        assert!(is_game_window(hwnd));
        // SAFETY: No preconditions; null when the test runs without a console.
        let console = unsafe { GetConsoleWindow() };
        assert!(!is_game_window(console), "a console is not the game");
        assert!(!is_game_window(std::ptr::null_mut()));

        // The desktop shows a new window a moment after it is painted.
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut seen = String::new();
        let mut ok = false;
        while Instant::now() < deadline && !ok {
            pump(200);
            match window_gdi(hwnd, 4000, None) {
                Ok(full) => {
                    assert_eq!((full.width(), full.height()), (480, 300));
                    let px = |x: u32| {
                        let i = (150 * 480 + x as usize) * 3;
                        [full.rgb()[i], full.rgb()[i + 1], full.rgb()[i + 2]]
                    };
                    seen = format!("left {:?}, right {:?}", px(120), px(360));
                    ok = near(px(120), [208, 48, 0]) && near(px(360), [16, 80, 224]);
                }
                Err(e) => seen = e,
            }
        }
        let small = window_gdi(hwnd, 240, None);
        let cropped_right = window_gdi(hwnd, 4000, Some([500, 0, 500, 1000]));
        // SAFETY: Our own window.
        unsafe { DestroyWindow(hwnd) };
        assert!(ok, "the picture does not show the window: {seen}");

        let small = small.unwrap();
        assert_eq!((small.width(), small.height()), (240, 150));
        assert!(!small.is_blank());
        let px = |x: usize| {
            let i = (75 * 240 + x) * 3;
            [small.rgb()[i], small.rgb()[i + 1], small.rgb()[i + 2]]
        };
        assert!(near(px(60), [208, 48, 0]), "{:?}", px(60));
        assert!(near(px(180), [16, 80, 224]), "{:?}", px(180));

        let cropped_right = cropped_right.unwrap();
        assert_eq!((cropped_right.width(), cropped_right.height()), (240, 300));
        let mid = (150 * 240 + 120) * 3;
        let right_px = [
            cropped_right.rgb()[mid],
            cropped_right.rgb()[mid + 1],
            cropped_right.rgb()[mid + 2],
        ];
        assert!(near(right_px, [16, 80, 224]), "cropped_right={right_px:?}");
    }
}
