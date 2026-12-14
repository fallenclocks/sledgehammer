//! Looks for an existing detour at a hook target in the running process.

use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows_sys::Win32::System::LibraryLoader::{
    GetModuleFileNameW, GetModuleHandleExW, GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
    GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

use crate::ExistingDetour;
use sledgehammer_scan::detour::{decode_jump, JumpKind};

/// Most short jumps followed before giving up, so a jump loop can't hang the check.
const MAX_HOPS: usize = 4;

/// Reads up to `buf.len()` bytes at `addr`, shrinking the read when the full
/// length crosses into unmapped memory. Returns the number of bytes read.
///
/// `ReadProcessMemory` on the current process reports an unreadable address as
/// an error instead of faulting, so this is safe on any address.
#[allow(unsafe_code)]
fn read_bytes(addr: usize, buf: &mut [u8]) -> usize {
    for len in [16, 8, 6, 5, 2] {
        let len = len.min(buf.len());
        let mut read = 0usize;
        // SAFETY: `buf` is valid for `len` writable bytes; the source range is checked
        // by the kernel, which fails the call rather than faulting on unmapped memory.
        let ok = unsafe {
            ReadProcessMemory(
                GetCurrentProcess(),
                addr as *const core::ffi::c_void,
                buf.as_mut_ptr().cast(),
                len,
                &mut read,
            )
        };
        if ok != 0 && read == len {
            return len;
        }
    }
    0
}

/// File name, without its directory, of the module that holds `addr`.
#[allow(unsafe_code)]
fn module_name(addr: usize) -> Option<String> {
    let mut module = core::ptr::null_mut();
    // SAFETY: With FROM_ADDRESS the "name" argument is an address to look up, not a
    // string; UNCHANGED_REFCOUNT means the handle must not (and need not) be freed.
    let ok = unsafe {
        GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            addr as *const u16,
            &mut module,
        )
    };
    if ok == 0 || module.is_null() {
        return None;
    }
    let mut path = [0u16; 1024];
    // SAFETY: `path` is valid for `path.len()` UTF-16 units; `module` is a loaded module.
    let len = unsafe { GetModuleFileNameW(module, path.as_mut_ptr(), path.len() as u32) };
    let len = (len as usize).min(path.len());
    if len == 0 {
        return None;
    }
    // Only the file name: full paths name the player's folders and don't belong in logs.
    let path = String::from_utf16_lossy(&path[..len]);
    path.rsplit(['\\', '/']).next().map(str::to_owned)
}

/// Checks whether `target` already starts with a jump, as left by another hook
/// engine, an overlay or a mod loader, and reports where it leads.
///
/// Short jumps are followed (the hot-patch form jumps back into padding that holds
/// the real jump), and the pointer slot of a `jmp [rip+disp32]` is read. Returns
/// `None` for ordinary code and for unreadable targets.
#[must_use]
pub fn inspect_target(target: usize) -> Option<ExistingDetour> {
    let mut buf = [0u8; 16];
    let mut addr = target;
    let mut first_kind = None;
    for _ in 0..MAX_HOPS {
        let len = read_bytes(addr, &mut buf);
        let Some(jump) = decode_jump(&buf[..len], addr as u64) else {
            break;
        };
        first_kind.get_or_insert(jump.kind);
        let destination = match (jump.destination, jump.slot) {
            (Some(dest), _) => Some(dest as usize),
            (None, Some(slot)) => {
                let mut ptr = [0u8; 8];
                (read_bytes(slot as usize, &mut ptr) == 8).then(|| u64::from_le_bytes(ptr) as usize)
            }
            (None, None) => None,
        };
        match (jump.kind, destination) {
            (JumpKind::Rel8, Some(dest)) if dest != addr => addr = dest,
            (_, destination) => {
                return Some(ExistingDetour {
                    kind: first_kind.unwrap_or(jump.kind),
                    destination,
                    module: destination.and_then(module_name),
                });
            }
        }
    }
    // A short jump that leads to ordinary code (or loops) is reported as itself.
    first_kind.map(|kind| ExistingDetour {
        kind,
        destination: Some(addr),
        module: module_name(addr),
    })
}
