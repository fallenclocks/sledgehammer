// Single-window Win32 bindings for Blood. No recorder, file or game access.
#define WIN32_LEAN_AND_MEAN
#define UNICODE
#define _UNICODE
#include <windows.h>
#include <windowsx.h>
#include <dwmapi.h>
#include <stdint.h>

static HWND window;
static HDC canvas;
static HBITMAP bitmap, original;
static HICON small_icon, large_icon, logo;
static int logo_size;
static int width, height, dpi;
static RECT action;
static const DWORD style = WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX;
// Small fixed palette of type sizes and weights. Reuse GDI objects between
// ticks and drop all device-dependent fonts when the window moves to a new DPI.
static struct { int size, weight; HFONT handle; } fonts[20];
static int font_count;

static void free_fonts(void) {
    while (font_count) DeleteObject(fonts[--font_count].handle);
}

static int px(int n) { return MulDiv(n, dpi, 96); }
static COLORREF rgb(uint32_t color) { return RGB(color >> 16, color >> 8, color); }

// Keep one handle per use. Windows selects the nearest embedded SVG render.
static void set_icon(HICON *slot, int size) {
    HICON next = LoadImage(GetModuleHandle(NULL), MAKEINTRESOURCE(1), IMAGE_ICON,
                           size, size, LR_DEFAULTCOLOR);
    if (next) {
        HICON old = *slot;
        *slot = next;
        if (slot != &logo) SendMessage(window, WM_SETICON, slot == &small_icon ? ICON_SMALL : ICON_BIG, (LPARAM)next);
        if (old) DestroyIcon(old);
    }
}

static BOOL CALLBACK second(HMONITOR monitor, HDC dc, LPRECT rect, LPARAM result) {
    MONITORINFO info = { sizeof(info) };
    if (GetMonitorInfo(monitor, &info) && !(info.dwFlags & MONITORINFOF_PRIMARY)) {
        *(HMONITOR *)result = monitor;
        return FALSE;
    }
    return TRUE;
}

static BOOL resize(HWND win, HMONITOR monitor, int scale, const RECT *at) {
    MONITORINFO info = { sizeof(info) };
    if (!GetMonitorInfo(monitor, &info)) return FALSE;
    RECT work = info.rcWork;
    int w = work.right - work.left, h = work.bottom - work.top;
    RECT frame = {0};
    AdjustWindowRectExForDpi(&frame, style, FALSE, 0, scale);
    int edge = frame.right - frame.left, bar = frame.bottom - frame.top;
    int next_dpi = min(scale, min((w - edge - 8) * 96 / width, (h - bar - 8) * 96 / height));
    if (next_dpi <= 0) return FALSE;
    HDC dc = GetDC(win);
    HBITMAP next = CreateCompatibleBitmap(dc, MulDiv(width, next_dpi, 96), MulDiv(height, next_dpi, 96));
    ReleaseDC(win, dc);
    if (!next) return FALSE;
    if (dpi != next_dpi) free_fonts();
    dpi = next_dpi;
    set_icon(&small_icon, GetSystemMetricsForDpi(SM_CXSMICON, scale));
    set_icon(&large_icon, GetSystemMetricsForDpi(SM_CXICON, scale));
    HBITMAP old = SelectObject(canvas, next);
    if (!bitmap) original = old;
    else DeleteObject(old);
    bitmap = next;
    int x = at ? at->left : work.left + (w - px(width) - edge) / 2;
    int y = at ? at->top : work.top + (h - px(height) - bar) / 2;
    SetWindowPos(win, NULL, x, y, px(width) + edge, px(height) + bar, SWP_NOACTIVATE | SWP_NOZORDER);
    return TRUE;
}

static LRESULT CALLBACK events(HWND win, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_MOUSEACTIVATE:
        if (LOWORD(lp) == HTCLIENT) return MA_NOACTIVATE;
        break;
    case WM_SETCURSOR: {
        POINT p;
        GetCursorPos(&p);
        ScreenToClient(win, &p);
        if (!PtInRect(&action, p)) break;
        SetCursor(LoadCursor(NULL, IDC_HAND));
        return TRUE;
    }
    case WM_LBUTTONUP: {
        POINT p = { GET_X_LPARAM(lp), GET_Y_LPARAM(lp) };
        if (PtInRect(&action, p)) PostMessage(win, WM_APP, 0, 0);
        return 0;
    }
    case WM_DPICHANGED:
        if (canvas && resize(win, MonitorFromRect((RECT *)lp, MONITOR_DEFAULTTONEAREST),
                             HIWORD(wp), (RECT *)lp)) PostMessage(win, WM_APP + 1, 0, 0);
        return 0;
    case WM_SIZE:
        if (canvas && wp == SIZE_RESTORED) PostMessage(win, WM_APP + 1, 0, 0);
        return 0;
    case WM_ERASEBKGND: return 1;
    case WM_PRINTCLIENT:
    case WM_PAINT: {
        PAINTSTRUCT paint;
        HDC dc = msg == WM_PAINT ? BeginPaint(win, &paint) : (HDC)wp;
        if (bitmap) BitBlt(dc, 0, 0, px(width), px(height), canvas, 0, 0, SRCCOPY);
        if (msg == WM_PAINT) EndPaint(win, &paint);
        return 0;
    }
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProc(win, msg, wp, lp);
}

int sh_open(int w, int h) {
    SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    width = w;
    height = h;
    HMONITOR monitor = MonitorFromPoint((POINT){0}, MONITOR_DEFAULTTOPRIMARY);
    EnumDisplayMonitors(NULL, NULL, second, (LPARAM)&monitor);
    MONITORINFO info = { sizeof(info) };
    if (!GetMonitorInfo(monitor, &info)) return 0;
    WNDCLASS cls = {0};
    cls.hInstance = GetModuleHandle(NULL);
    cls.hCursor = LoadCursor(NULL, IDC_ARROW);
    cls.lpfnWndProc = events;
    cls.lpszClassName = L"SledgehammerPlayMonitor";
    if (!RegisterClass(&cls)) return 0;
    window = CreateWindow(cls.lpszClassName, L"Sledgehammer  /  Play monitor", style,
                          info.rcWork.left, info.rcWork.top, w, h, NULL, NULL, cls.hInstance, NULL);
    if (!window) return 0;
    BOOL dark = TRUE;
    DwmSetWindowAttribute(window, 20, &dark, sizeof(dark));
    canvas = CreateCompatibleDC(NULL);
    if (!canvas || !resize(window, monitor, GetDpiForWindow(window), NULL)) return 0;
    SetBkMode(canvas, TRANSPARENT);
    return SetTimer(window, 1, 1000, NULL) != 0;
}

// Exercise the same 1 Hz parser, advice and painting in the recorder soak.
// No window, screen capture, input hooks, or desktop compositor are involved.
int sh_offscreen(int w, int h) {
    width = w;
    height = h;
    dpi = 96;
    canvas = CreateCompatibleDC(NULL);
    if (!canvas) return 0;
    BITMAPINFO info = {0};
    info.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    info.bmiHeader.biWidth = w;
    info.bmiHeader.biHeight = -h;
    info.bmiHeader.biPlanes = 1;
    info.bmiHeader.biBitCount = 32;
    void *pixels;
    bitmap = CreateDIBSection(canvas, &info, DIB_RGB_COLORS, &pixels, NULL, 0);
    if (!bitmap) { DeleteDC(canvas); return 0; }
    original = SelectObject(canvas, bitmap);
    SetBkMode(canvas, TRANSPARENT);
    return 1;
}

void sh_finish(void) {
    free_fonts();
    if (logo) DestroyIcon(logo);
    if (small_icon) DestroyIcon(small_icon);
    if (large_icon) DestroyIcon(large_icon);
    SelectObject(canvas, original);
    DeleteObject(bitmap);
    DeleteDC(canvas);
}

int sh_next(void) {
    if (!window) { Sleep(1000); return 1; }
    MSG msg;
    while (GetMessage(&msg, NULL, 0, 0) > 0) {
        if (msg.message == WM_APP) return 2;
        if (msg.message == WM_TIMER && IsIconic(window)) continue;
        if (msg.message == WM_APP + 1 || msg.message == WM_TIMER) return 1;
        TranslateMessage(&msg);
        DispatchMessage(&msg);
    }
    sh_finish();
    return 0;
}

void sh_action(int x, int y, int w, int h) {
    SetRect(&action, px(x), px(y), px(x+w), px(y+h));
}

void sh_logo(int x, int y, int size) {
    if (logo_size != px(size)) {
        logo_size = px(size);
        set_icon(&logo, logo_size);
    }
    if (logo) DrawIconEx(canvas, px(x), px(y), logo, logo_size, logo_size, 0, NULL, DI_NORMAL);
}

void sh_rect(int x, int y, int w, int h, int r, uint32_t color) {
    HGDIOBJ old = SelectObject(canvas, GetStockObject(DC_BRUSH));
    SetDCBrushColor(canvas, rgb(color));
    HGDIOBJ pen = SelectObject(canvas, GetStockObject(NULL_PEN));
    RoundRect(canvas, px(x), px(y), px(x+w)+1, px(y+h)+1, px(2*r), px(2*r));
    SelectObject(canvas, pen);
    SelectObject(canvas, old);
}

void sh_text(int x, int y, int w, int h, int size, int weight, uint32_t color, int align,
             const uint8_t *bytes, size_t length) {
    WCHAR text[1024];
    if (!length || length > sizeof(text)) return;
    int n = MultiByteToWideChar(CP_UTF8, 0, (const char *)bytes, (int)length, text, 1024);
    int i = 0;
    while (i < font_count && (fonts[i].size != size || fonts[i].weight != weight)) ++i;
    if (i == font_count) {
        if (font_count == ARRAYSIZE(fonts)) return;
        fonts[i].handle = CreateFont(-px(size), 0, 0, 0, weight, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                                     0, 0, CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Segoe UI");
        if (!fonts[i].handle) return;
        fonts[i].size = size;
        fonts[i].weight = weight;
        ++font_count;
    }
    HFONT font = fonts[i].handle;
    HGDIOBJ old = SelectObject(canvas, font);
    SetTextColor(canvas, rgb(color));
    RECT area = {px(x), px(y), px(x+w), px(y+h)};
    UINT flags = align == 3 ? DT_WORDBREAK : DT_SINGLELINE | DT_VCENTER | align;
    DrawText(canvas, text, n, &area, flags | DT_NOPREFIX | DT_END_ELLIPSIS);
    SelectObject(canvas, old);
}

void sh_present(int idle) {
    if (!window) { GdiFlush(); return; }
    if (idle) KillTimer(window, 1);
    if (!IsWindowVisible(window)) ShowWindow(window, SW_SHOWNOACTIVATE);
    InvalidateRect(window, NULL, FALSE);
}
