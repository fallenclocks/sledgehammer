// Build-only helper. Windows renders the README's SVG mark directly into
// PNG icon resources. The monitor itself needs neither Direct2D nor an SVG file.
#define WIN32_LEAN_AND_MEAN
#define UNICODE
#define _UNICODE
#include <windows.h>
#include <d3d11.h>
#include <d2d1_3.h>
#include <shlwapi.h>
#include <wincodec.h>
#include <wrl/client.h>
#include <cstdio>
#include <vector>

using Microsoft::WRL::ComPtr;

static void check(HRESULT result) {
    if (FAILED(result)) throw result;
}

static void require(BOOL ok) {
    if (!ok) {
        const auto error = GetLastError();
        throw error ? HRESULT_FROM_WIN32(error) : E_FAIL;
    }
}

// RT_GROUP_ICON stores resource IDs in place of the file offsets in an ICO.
#pragma pack(push, 2)
struct Entry {
    BYTE width, height, colors, reserved;
    WORD planes, bits;
    DWORD length;
    WORD id;
};
constexpr unsigned sizes[] = {16, 20, 24, 28, 32, 40, 48, 50, 60, 64, 70, 80, 96, 120, 128, 256};
struct Group {
    WORD reserved = 0, type = 1, count = ARRAYSIZE(sizes);
    Entry entries[ARRAYSIZE(sizes)] = {};
};
#pragma pack(pop)
static_assert(sizeof(Entry) == 14);
static_assert(sizeof(Group) == 6 + ARRAYSIZE(sizes) * sizeof(Entry));

// Check the staged file through the same resource loader as the window before
// replacing the installed monitor. Loading it as data never runs its code.
static void verify(const wchar_t *path) {
    HMODULE file = LoadLibraryEx(path, nullptr, LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE);
    require(file != nullptr);
    for (unsigned i = 0; i < ARRAYSIZE(sizes); ++i) {
        int size = int(sizes[i]);
        HRSRC entry = FindResource(file, MAKEINTRESOURCE(i + 1), RT_ICON);
        require(entry != nullptr);
        HICON icon = static_cast<HICON>(LoadImage(file, MAKEINTRESOURCE(1), IMAGE_ICON, size, size, LR_DEFAULTCOLOR));
        require(icon != nullptr);
        DestroyIcon(icon);
    }
    FreeLibrary(file);
}

struct Renderer {
    ComPtr<ID2D1DeviceContext5> context;
    ComPtr<IWICImagingFactory2> factory;
    ComPtr<IWICImageEncoder> encoder;
    ComPtr<IStream> source;

    explicit Renderer(const wchar_t *path) {
        check(SHCreateStreamOnFileEx(path, STGM_READ | STGM_SHARE_DENY_WRITE, 0, FALSE, nullptr, &source));
        ComPtr<ID3D11Device> software;
        check(D3D11CreateDevice(nullptr, D3D_DRIVER_TYPE_WARP, nullptr, D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                               nullptr, 0, D3D11_SDK_VERSION, &software, nullptr, nullptr));
        ComPtr<IDXGIDevice> dxgi;
        check(software.As(&dxgi));
        ComPtr<ID2D1Device> device;
        check(D2D1CreateDevice(dxgi.Get(), nullptr, &device));
        ComPtr<ID2D1DeviceContext> base;
        check(device->CreateDeviceContext(D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &base));
        check(base.As(&context));
        check(CoCreateInstance(CLSID_WICImagingFactory2, nullptr, CLSCTX_INPROC_SERVER,
                               IID_PPV_ARGS(&factory)));
        check(factory->CreateImageEncoder(device.Get(), &encoder));
    }

    std::vector<BYTE> png(unsigned size) {
        check(source->Seek({}, STREAM_SEEK_SET, nullptr));
        ComPtr<ID2D1SvgDocument> svg;
        check(context->CreateSvgDocument(source.Get(), D2D1::SizeF(float(size), float(size)), &svg));
        ComPtr<ID2D1Bitmap1> bitmap;
        auto props = D2D1::BitmapProperties1(D2D1_BITMAP_OPTIONS_TARGET,
            D2D1::PixelFormat(DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED));
        check(context->CreateBitmap({size, size}, nullptr, 0, props, &bitmap));
        context->SetTarget(bitmap.Get());
        context->BeginDraw();
        context->Clear(D2D1::ColorF(0, 0.0f));
        context->DrawSvgDocument(svg.Get());
        check(context->EndDraw());
        context->SetTarget(nullptr);

        ComPtr<IStream> stream;
        check(CreateStreamOnHGlobal(nullptr, TRUE, &stream));
        ComPtr<IWICBitmapEncoder> png;
        check(factory->CreateEncoder(GUID_ContainerFormatPng, nullptr, &png));
        check(png->Initialize(stream.Get(), WICBitmapEncoderNoCache));
        ComPtr<IWICBitmapFrameEncode> frame;
        check(png->CreateNewFrame(&frame, nullptr));
        check(frame->Initialize(nullptr));
        check(encoder->WriteFrame(bitmap.Get(), frame.Get(), nullptr));
        check(frame->Commit());
        check(png->Commit());
        STATSTG stat = {};
        check(stream->Stat(&stat, STATFLAG_NONAME));
        std::vector<BYTE> bytes(stat.cbSize.LowPart);
        check(stream->Seek({}, STREAM_SEEK_SET, nullptr));
        ULONG read = 0;
        check(stream->Read(bytes.data(), DWORD(bytes.size()), &read));
        if (!read || read != bytes.size()) throw E_FAIL;
        return bytes;
    }
};

int wmain(int argc, wchar_t **argv) {
    if (argc != 3) return 2;
    HANDLE update = nullptr;
    try {
        check(CoInitializeEx(nullptr, COINIT_MULTITHREADED));
        Renderer renderer(argv[1]);
        Group icons;
        update = BeginUpdateResource(argv[2], FALSE);
        require(update != nullptr);
        for (WORD i = 0; i < icons.count; ++i) {
            auto image = renderer.png(sizes[i]);
            BYTE size = BYTE(sizes[i]); // Zero denotes 256 in an icon group.
            WORD id = i + 1;
            icons.entries[i] = {size, size, 0, 0, 1, 32, DWORD(image.size()), id};
            require(UpdateResource(update, RT_ICON, MAKEINTRESOURCE(id), 0, image.data(), DWORD(image.size())));
        }
        require(UpdateResource(update, RT_GROUP_ICON, MAKEINTRESOURCE(1), 0, &icons, sizeof(icons)));
        BOOL ok = EndUpdateResource(update, FALSE);
        update = nullptr;
        require(ok);
        verify(argv[2]);
    } catch (HRESULT error) {
        if (update) EndUpdateResource(update, TRUE);
        std::fprintf(stderr, "Could not embed the Sledgehammer logo (0x%08lx)\n", static_cast<unsigned long>(error));
        return 1;
    }
    CoUninitialize();
    return 0;
}
