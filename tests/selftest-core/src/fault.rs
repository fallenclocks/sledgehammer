//! The crash scenario's deliberate fault.

/// Faults inside a guarded call owned by [`FAULT_OWNER`] at [`FAULT_SITE`]. Never
/// returns: the guard records the fault, crashwatch takes the dump, and the exception
/// ends the process.
///
/// [`FAULT_OWNER`]: crate::checks::FAULT_OWNER
/// [`FAULT_SITE`]: crate::checks::FAULT_SITE
pub(crate) fn deliberate_fault() {
    sledgehammer_seh::guarded(c"sledgehammer_selftest", c"deliberate_fault", -1, || {
        write_to_unmapped_page();
        0
    });
}

/// Writes through an address in the never-mapped bottom 64 KiB, so the CPU raises the
/// access violation itself. Inline asm keeps Rust's own null-pointer checks from
/// aborting first.
#[inline(never)]
#[allow(unsafe_code)]
fn write_to_unmapped_page() {
    #[cfg(target_arch = "x86_64")]
    // SAFETY: Deliberately faults. The SEH guard reports it and lets it end the process;
    // nothing follows the write.
    unsafe {
        core::arch::asm!(
            "mov byte ptr [rax], 0xAA",
            in("rax") 0x10usize,
            options(nostack, preserves_flags),
        );
    }
}

#[cfg(test)]
mod tests {
    use crate::checks::{FAULT_OWNER, FAULT_SITE};

    #[test]
    fn names_match_the_guard() {
        // The guard's C strings above must match what the harness looks for.
        assert_eq!(FAULT_OWNER, "sledgehammer_selftest");
        assert_eq!(FAULT_SITE, "deliberate_fault");
    }
}
