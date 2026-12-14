//! One process-wide, reference-counted way to make code or data pages writable for a
//! patch and give them back.
//!
//! Every hook primitive that writes to a protected page goes through
//! [`windows_page_protect`]. Users of one page are counted: the first one finds the
//! page's protection with `VirtualQuery`, makes it writable while keeping everything
//! else about it (an executable page stays executable, a data page does not become
//! executable), and the last one to release it restores exactly what the first one
//! found. Two hooks on one page that overlap in time therefore never leave each other
//! a read-only page to write to, and never leave the page writable afterwards.

use crate::HookError;

/// Makes `[addr, addr + len)` writable (`make_writable = true`) or releases a previous
/// call for the same range (`false`). Calls for one range come in pairs.
pub type PageProtectFn =
    unsafe fn(addr: usize, len: usize, make_writable: bool) -> Result<(), HookError>;

/// Bytes per page for protection changes.
pub const PAGE_SIZE: usize = 0x1000;

/// The pages `[addr, addr + len)` touches, first to last. `None` for an empty range or
/// one that wraps the address space.
#[cfg(any(windows, test))]
pub(crate) fn pages_of(addr: usize, len: usize) -> Option<(usize, usize)> {
    if addr == 0 || len == 0 {
        return None;
    }
    let end_inclusive = addr.checked_add(len - 1)?;
    Some((addr & !(PAGE_SIZE - 1), end_inclusive & !(PAGE_SIZE - 1)))
}

/// The writable protection that keeps everything else about `current`: an executable
/// page stays executable, a data page stays data, and guard or cache flags are kept.
#[cfg(any(windows, test))]
pub(crate) const fn writable(current: u32) -> u32 {
    // Win32 PAGE_* values; kept here so the mapping can be tested on every system.
    const PAGE_NOACCESS: u32 = 0x01;
    const PAGE_READONLY: u32 = 0x02;
    const PAGE_READWRITE: u32 = 0x04;
    const PAGE_EXECUTE: u32 = 0x10;
    const PAGE_EXECUTE_READ: u32 = 0x20;
    const PAGE_EXECUTE_READWRITE: u32 = 0x40;
    let flags = current & !0xFF;
    let base = match current & 0xFF {
        PAGE_EXECUTE | PAGE_EXECUTE_READ => PAGE_EXECUTE_READWRITE,
        PAGE_READONLY | PAGE_NOACCESS => PAGE_READWRITE,
        // Already writable, or copy-on-write (which becomes private on first write).
        other => other,
    };
    base | flags
}

/// Win32 implementation of [`PageProtectFn`]: `VirtualQuery` on first use of a page,
/// `VirtualProtect` to [`writable`] of it, and the exact original protection back when
/// the last user releases it. Releasing a page this helper does not hold does nothing.
///
/// The lock is held across the query, the protection change and the bookkeeping, not
/// across the caller's write. If a later page of a range fails, the pages already taken
/// by this call are released before the error is returned.
///
/// # Safety
///
/// `[addr, addr + len)` must lie in committed memory of this process.
#[cfg(windows)]
#[allow(unsafe_code)]
pub unsafe fn windows_page_protect(
    addr: usize,
    len: usize,
    make_writable: bool,
) -> Result<(), HookError> {
    use core::ffi::c_void;
    use std::collections::BTreeMap;
    use std::sync::Mutex;
    use windows_sys::Win32::System::Memory::{
        VirtualProtect, VirtualQuery, MEMORY_BASIC_INFORMATION,
    };

    use crate::HookErrorKind;

    struct Held {
        /// Protection found when the first user arrived.
        original: u32,
        users: usize,
    }

    static PAGES: Mutex<BTreeMap<usize, Held>> = Mutex::new(BTreeMap::new());

    fn set(page: usize, prot: u32) -> Result<(), HookError> {
        let mut old = 0u32;
        // SAFETY: The caller of `windows_page_protect` guarantees the page is committed.
        let ok = unsafe { VirtualProtect(page as *const c_void, PAGE_SIZE, prot, &mut old) };
        if ok == 0 {
            return Err(HookError::new(
                HookErrorKind::MemoryProtect,
                format!(
                    "VirtualProtect({prot:#x}) failed at page {page:#x}: {}",
                    std::io::Error::last_os_error()
                ),
            ));
        }
        Ok(())
    }

    fn query(page: usize) -> Result<u32, HookError> {
        let mut mbi = MEMORY_BASIC_INFORMATION::default();
        // SAFETY: `mbi` is a valid out-buffer of the size passed.
        let n = unsafe {
            VirtualQuery(
                page as *const c_void,
                &mut mbi,
                core::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };
        if n == 0 {
            return Err(HookError::new(
                HookErrorKind::MemoryProtect,
                format!(
                    "VirtualQuery failed at page {page:#x}: {}",
                    std::io::Error::last_os_error()
                ),
            ));
        }
        Ok(mbi.Protect)
    }

    fn release(pages: &mut BTreeMap<usize, Held>, page: usize) -> Result<(), HookError> {
        let Some(held) = pages.get_mut(&page) else {
            return Ok(());
        };
        held.users -= 1;
        if held.users == 0 {
            let original = held.original;
            pages.remove(&page);
            set(page, original)?;
        }
        Ok(())
    }

    let (first, last) = pages_of(addr, len).ok_or_else(|| {
        HookError::new(
            HookErrorKind::MemoryProtect,
            format!("invalid protection range addr={addr:#x} len={len}"),
        )
    })?;
    let mut pages = PAGES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    if make_writable {
        let mut page = first;
        loop {
            let taken = match pages.get_mut(&page) {
                Some(held) => {
                    held.users += 1;
                    Ok(())
                }
                None => query(page).and_then(|current| {
                    set(page, writable(current))?;
                    pages.insert(
                        page,
                        Held {
                            original: current,
                            users: 1,
                        },
                    );
                    Ok(())
                }),
            };
            if let Err(err) = taken {
                let mut back = first;
                while back < page {
                    let _ = release(&mut pages, back);
                    back += PAGE_SIZE;
                }
                return Err(err);
            }
            if page == last {
                break;
            }
            page += PAGE_SIZE;
        }
        Ok(())
    } else {
        let mut first_err = None;
        let mut page = first;
        loop {
            if let Err(err) = release(&mut pages, page) {
                first_err.get_or_insert(err);
            }
            if page == last {
                break;
            }
            page += PAGE_SIZE;
        }
        first_err.map_or(Ok(()), Err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writable_keeps_execute_and_data_apart() {
        assert_eq!(writable(0x20), 0x40); // execute-read -> execute-read-write
        assert_eq!(writable(0x10), 0x40);
        assert_eq!(writable(0x02), 0x04); // read-only -> read-write, not executable
        assert_eq!(writable(0x04), 0x04);
        assert_eq!(writable(0x08), 0x08); // write-copy stays
        assert_eq!(writable(0x02 | 0x200), 0x04 | 0x200); // flags kept
    }

    #[test]
    fn pages_of_covers_a_range_that_crosses_a_page() {
        assert_eq!(pages_of(0x1FFE, 4), Some((0x1000, 0x2000)));
        assert_eq!(pages_of(0x1000, 8), Some((0x1000, 0x1000)));
        assert_eq!(pages_of(0, 4), None);
        assert_eq!(pages_of(0x10, 0), None);
        assert_eq!(pages_of(usize::MAX - 1, 4), None);
    }
}
