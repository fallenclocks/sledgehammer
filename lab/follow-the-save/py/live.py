# live.py: the memory of a copy that `catch` keeps, read from its process (Windows). Same answers as flow.Snap gives for a file.
import bisect, ctypes, json, struct
from ctypes import wintypes as W
K = ctypes.WinDLL('kernel32', use_last_error=True)
K.OpenProcess.restype = W.HANDLE; K.OpenProcess.argtypes = [W.DWORD, W.BOOL, W.DWORD]
K.ReadProcessMemory.argtypes = [W.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
class MBI(ctypes.Structure):
    _fields_ = [('base', ctypes.c_uint64), ('abase', ctypes.c_uint64), ('aprot', W.DWORD), ('part', W.WORD), ('pad', W.WORD), ('size', ctypes.c_uint64), ('state', W.DWORD), ('protect', W.DWORD), ('type', W.DWORD), ('pad2', W.DWORD)]
K.VirtualQueryEx.argtypes = [W.HANDLE, ctypes.c_void_p, ctypes.POINTER(MBI), ctypes.c_size_t]; K.VirtualQueryEx.restype = ctypes.c_size_t
class Live:
    def __init__(s, moment):
        m = json.load(open(moment)); s.h = K.OpenProcess(0x410, False, int(m['copy'].split(':')[1]))
        if not s.h: raise OSError('the copy is gone')
        s.R = []; s.pages = {}; at = 0; i = MBI()
        s.mods = sorted((int(b, 16), n) for b, n in m['modules']); s.base = int(m['base'], 16)
        while K.VirtualQueryEx(s.h, at, ctypes.byref(i), ctypes.sizeof(i)):
            p = i.protect & 0xff
            if i.state == 0x1000 and p not in (0, 1) and not i.protect & 0x700: s.R.append((i.base, i.size, 0, int(p in (4, 8, 0x40, 0x80)) | int(p >= 0x10) << 1, '' if i.type == 0x20000 else 'mapped'))
            if i.base + i.size <= at: break
            at = i.base + i.size
        s.S = [r[0] for r in s.R]; s.L = []
        for b, n in s.mods:
            e = struct.unpack('<I', s.read(b + 0x3c, 4))[0]; size = struct.unpack('<I', s.read(b + e + 80, 4))[0]
            if b == s.base: s.end = b + size
            else: s.L.append((b, b + size))
        s.L.sort(); s.LS = [x[0] for x in s.L]
    def lib(s, a): i = bisect.bisect_right(s.LS, a) - 1; return i >= 0 and a < s.L[i][1]
    def region(s, a):
        i = bisect.bisect_right(s.S, a) - 1
        return s.R[i] if i >= 0 and a < s.R[i][0] + s.R[i][1] else None
    def page(s, p):
        if p not in s.pages:
            b = ctypes.create_string_buffer(4096); n = ctypes.c_size_t()
            s.pages[p] = b.raw if K.ReadProcessMemory(s.h, p * 4096, b, 4096, ctypes.byref(n)) else None
        return s.pages[p]
    def read(s, a, n):
        out = b''
        while len(out) < n:
            p = s.page((a + len(out)) // 4096)
            if p is None: return out or None
            o = (a + len(out)) % 4096; out += p[o:o + n - len(out)]
        return out
    def u64(s, a): b = s.read(a, 8); return struct.unpack('<Q', b)[0] if b and len(b) == 8 else None
    def writable(s, a): r = s.region(a); return bool(r and r[3] & 1)
    def is_ptr(s, a): v = s.u64(a & ~7); return v is not None and v > 0x70000000 and s.region(v) is not None
