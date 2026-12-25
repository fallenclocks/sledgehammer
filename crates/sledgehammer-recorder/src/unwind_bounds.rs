//! Checks that one unwind step only reads the stack it was given.
//!
//! `RtlVirtualUnwind` follows the frame register of the context it gets. A sampled
//! context can hold anything there, and the unwinder then reads memory that is not
//! mapped. Catching that fault is too late in some games: a vectored exception handler
//! sees it before any `__except` does, and the game's own may treat it as a crash. So
//! the reads are worked out from the unwind information first, and a step that would
//! leave the stack is not taken.
//!
//! Nothing here allocates or locks: the watchpoint handler runs it inside an exception.

const PUSH_NONVOL: u8 = 0;
const ALLOC_LARGE: u8 = 1;
const ALLOC_SMALL: u8 = 2;
const SET_FPREG: u8 = 3;
const SAVE_NONVOL: u8 = 4;
const SAVE_NONVOL_FAR: u8 = 5;
const EPILOG: u8 = 6;
const SPARE: u8 = 7;
const SAVE_XMM128: u8 = 8;
const SAVE_XMM128_FAR: u8 = 9;
const PUSH_MACHFRAME: u8 = 10;

/// `UNW_FLAG_CHAININFO`: another function entry follows the codes.
const FLAG_CHAINED: u8 = 4;
/// Longest chain followed; the system's unwinder stops at the same length.
const MAX_CHAIN: usize = 32;
/// The stack pointer's place among the general registers.
const RSP: usize = 4;

/// Bytes of an `UNWIND_INFO` with `codes` code slots, chained entry included.
pub(crate) const fn info_len(flags: u8, codes: u8) -> usize {
    let slots = (codes as usize + 1) & !1;
    4 + slots * 2 + if flags & FLAG_CHAINED != 0 { 12 } else { 0 }
}

/// What one `UNWIND_INFO` does to the stack.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Frame {
    /// Bytes between the frame's base and its caller's stack pointer, return address
    /// not counted.
    bytes: u64,
    /// The frame register and how far above the base it points, when there is one.
    register: Option<(usize, u64)>,
    /// Prologue offset after which the frame register is set.
    set_at: Option<u8>,
    prolog: u8,
    /// Registers this frame saved, one bit each.
    saved: u16,
    /// A machine frame was pushed: the return is read from it instead.
    machine: bool,
    /// The unwind information of the entry this one is chained to.
    chained: Option<u32>,
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes([*b.get(at)?, *b.get(at + 1)?]))
}

/// Reads an `UNWIND_INFO`. `None` for a version or a code that is not known.
fn parse(info: &[u8]) -> Option<Frame> {
    let &[first, prolog, count, frame] = info.first_chunk::<4>()?;
    let (version, flags) = (first & 7, first >> 3);
    if !(1..=2).contains(&version) {
        return None;
    }
    let mut out = Frame {
        bytes: 0,
        register: (frame & 15 != 0)
            .then_some((usize::from(frame & 15), u64::from(frame >> 4) * 16)),
        set_at: None,
        prolog,
        saved: 0,
        machine: false,
        chained: None,
    };
    let count = usize::from(count);
    let slot = |i: usize| {
        if i < count {
            u16_at(info, 4 + i * 2)
        } else {
            None
        }
    };
    let mut i = 0;
    while i < count {
        let [offset, op] = slot(i)?.to_le_bytes();
        let value = op >> 4;
        i += match op & 15 {
            PUSH_NONVOL => {
                out.bytes += 8;
                out.saved |= 1 << value;
                1
            }
            ALLOC_SMALL => {
                out.bytes += u64::from(value) * 8 + 8;
                1
            }
            ALLOC_LARGE if value == 0 => {
                out.bytes += u64::from(slot(i + 1)?) * 8;
                2
            }
            ALLOC_LARGE => {
                out.bytes += u64::from(slot(i + 1)?) | (u64::from(slot(i + 2)?) << 16);
                3
            }
            SET_FPREG => {
                out.set_at = Some(offset);
                1
            }
            SAVE_NONVOL => {
                out.saved |= 1 << value;
                2
            }
            SAVE_NONVOL_FAR => {
                out.saved |= 1 << value;
                3
            }
            EPILOG if version == 2 => 1,
            SPARE if version == 2 => 2,
            SAVE_XMM128 => 2,
            SAVE_XMM128_FAR => 3,
            PUSH_MACHFRAME => {
                out.machine = true;
                // An error code below the machine frame, when there is one.
                out.bytes += u64::from(value) * 8;
                1
            }
            _ => return None,
        };
    }
    if flags & FLAG_CHAINED != 0 {
        // RUNTIME_FUNCTION: begin, end, unwind information.
        let at = 4 + ((count + 1) & !1) * 2 + 8;
        let b = info.get(at..at + 4)?;
        out.chained = Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
    }
    Some(out)
}

/// `true` when unwinding one frame reads only inside `lo..hi`.
///
/// `registers` are the general registers in their encoding order (rax, rcx, rdx, rbx,
/// rsp, ...), `offset` is how far into its function the instruction pointer is, and
/// `info` gives the bytes of the `UNWIND_INFO` at an RVA.
pub(crate) fn step_stays_inside<'a>(
    registers: &[u64; 16],
    offset: u64,
    unwind: u32,
    mut info: impl FnMut(u32) -> Option<&'a [u8]>,
    lo: u64,
    hi: u64,
) -> bool {
    // An epilogue is unwound from the stack pointer, with or without a frame register.
    let mut lowest = registers[RSP];
    let mut highest = registers[RSP];
    let (mut bytes, mut saved, mut machine) = (0u64, 0u16, false);
    let mut next = Some(unwind);
    for depth in 0..MAX_CHAIN {
        let Some(at) = next else { break };
        let Some(frame) = info(at).and_then(parse) else {
            return false;
        };
        let is_set = depth > 0
            || frame.chained.is_some()
            || offset >= u64::from(frame.prolog)
            || frame.set_at.is_some_and(|set| offset >= u64::from(set));
        if let Some((register, above)) = frame.register.filter(|_| is_set) {
            // Taken back from the stack earlier in this same step: not known here.
            if saved & (1 << register) != 0 {
                return false;
            }
            let Some(base) = registers[register].checked_sub(above) else {
                return false;
            };
            lowest = lowest.min(base);
            highest = highest.max(base);
        }
        bytes += frame.bytes;
        saved |= frame.saved;
        machine |= frame.machine;
        next = frame.chained;
    }
    // The return address, or a machine frame (rip, cs, flags, rsp, ss).
    let end = bytes + if machine { 40 } else { 8 };
    next.is_none() && lowest >= lo && highest.checked_add(end).is_some_and(|end| end <= hi)
}

#[cfg(windows)]
pub(crate) use system::{general_registers, step};

#[cfg(windows)]
#[allow(unsafe_code)] // Reads a loaded module's unwind information and calls the unwinder.
mod system {
    use windows_sys::Win32::System::Diagnostics::Debug::{CONTEXT, IMAGE_RUNTIME_FUNCTION_ENTRY};

    use super::{info_len, step_stays_inside};

    /// The general registers in their encoding order.
    pub(crate) fn general_registers(ctx: &CONTEXT) -> [u64; 16] {
        [
            ctx.Rax, ctx.Rcx, ctx.Rdx, ctx.Rbx, ctx.Rsp, ctx.Rbp, ctx.Rsi, ctx.Rdi, ctx.R8, ctx.R9,
            ctx.R10, ctx.R11, ctx.R12, ctx.R13, ctx.R14, ctx.R15,
        ]
    }

    /// Unwinds one frame of `ctx`, whose stack is `lo..hi`. Returns `false`, and leaves
    /// `ctx` as it was, when the step would read outside of it. Also `false` when the
    /// step faults after all; the context may be partly updated then.
    ///
    /// # Safety
    ///
    /// `entry` is what `RtlLookupFunctionEntry` returned for `ctx.Rip` (or the call
    /// before it) with `image_base`, not null, and `lo..hi` is readable.
    pub(crate) unsafe fn step(
        image_base: u64,
        entry: *const IMAGE_RUNTIME_FUNCTION_ENTRY,
        ctx: &mut CONTEXT,
        lo: u64,
        hi: u64,
    ) -> bool {
        // SAFETY: An entry of a loaded module's (or a registered) function table: begin,
        // end and the unwind information's RVA.
        let [begin, _, unwind] = unsafe { entry.cast::<[u32; 3]>().read_unaligned() };
        let offset = ctx.Rip.wrapping_sub(image_base + u64::from(begin));
        let info = |rva: u32| {
            // The low bit marks an entry that points at another entry. Rare: not walked.
            if rva & 1 != 0 {
                return None;
            }
            let at = (image_base + u64::from(rva)) as *const u8;
            // SAFETY: The unwinder reads the same bytes: the header gives the length.
            unsafe {
                let header = at.cast::<[u8; 4]>().read_unaligned();
                Some(std::slice::from_raw_parts(
                    at,
                    info_len(header[0] >> 3, header[2]),
                ))
            }
        };
        let registers = general_registers(ctx);
        if !step_stays_inside(&registers, offset, unwind, info, lo, hi) {
            return false;
        }
        let pc = ctx.Rip;
        // SAFETY: `entry` belongs to `image_base`, the context is ours and aligned, and
        // the reads stay in `lo..hi`.
        unsafe {
            sledgehammer_seh::try_virtual_unwind(
                image_base,
                pc,
                entry.cast_mut().cast(),
                std::ptr::from_mut(ctx).cast(),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LO: u64 = 0x1000;
    const HI: u64 = 0x2000;

    fn registers(rsp: u64, rbp: u64) -> [u64; 16] {
        let mut r = [0; 16];
        r[RSP] = rsp;
        r[5] = rbp;
        r
    }

    /// push rbp; sub rsp, 0x40; lea rbp, [rsp+0x20]
    const WITH_FRAME: [u8; 12] = [1, 10, 3, 0x25, 10, 0x03, 5, 0x72, 1, 0x50, 0, 0];
    /// sub rsp, 0x28
    const PLAIN: [u8; 8] = [1, 4, 1, 0, 4, 0x42, 0, 0];

    fn inside(info: &'static [u8], r: &[u64; 16], offset: u64) -> bool {
        step_stays_inside(r, offset, 0, |_| Some(info), LO, HI)
    }

    #[test]
    fn a_frame_register_that_is_no_address_is_not_followed() {
        assert!(inside(&WITH_FRAME, &registers(0x1100, 0x1120), 50));
        for bad in [0, 0x10, 0x50, 0x9000, u64::MAX, 0x7FFF_0000_0000_0000] {
            assert!(
                !inside(&WITH_FRAME, &registers(0x1100, bad), 50),
                "{bad:#x}"
            );
        }
        // Before the prologue sets it, the register is the caller's and is not read.
        assert!(inside(&WITH_FRAME, &registers(0x1100, 0x50), 5));
    }

    #[test]
    fn the_whole_frame_has_to_fit() {
        // 0x28 bytes and the return address.
        assert!(inside(&PLAIN, &registers(HI - 0x30, 0), 50));
        assert!(!inside(&PLAIN, &registers(HI - 0x28, 0), 50));
        assert!(!inside(&PLAIN, &registers(LO - 8, 0), 50));
        assert!(!inside(&PLAIN, &registers(u64::MAX - 8, 0), 50));
    }

    #[test]
    fn large_and_machine_frames_are_counted() {
        // sub rsp, 0x12340 in both of its forms.
        let near = [1, 7, 2, 0, 7, 0x01, 0x68, 0x24, 0, 0, 0, 0];
        assert_eq!(parse(&near).unwrap().bytes, 0x12340);
        let far = [1, 7, 3, 0, 7, 0x11, 0x40, 0x23, 1, 0, 0, 0];
        assert_eq!(parse(&far).unwrap().bytes, 0x12340);
        let trap: &'static [u8] = &[1, 0, 1, 0, 0, 0x1A, 0, 0];
        assert!(inside(trap, &registers(HI - 48, 0), 0));
        assert!(!inside(trap, &registers(HI - 40, 0), 0));
    }

    #[test]
    fn chained_entries_add_up() {
        // Saves rsi in a slot, then goes on at the entry with the frame register.
        let chained: &[u8] = &[
            0x21, 0, 2, 0, 0, 0x64, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x99, 0, 0, 0,
        ];
        assert_eq!(chained.len(), info_len(4, 2));
        let read = |rva| {
            Some(if rva == 0x99 {
                &WITH_FRAME[..]
            } else {
                chained
            })
        };
        let go = |rbp| step_stays_inside(&registers(0x1100, rbp), 50, 0, read, LO, HI);
        assert!(go(0x1120));
        assert!(!go(0x50));
        // The same, but rbp itself was saved: its value is only known during the step.
        let saves_rbp: &[u8] = &[
            0x21, 0, 2, 0, 0, 0x54, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x99, 0, 0, 0,
        ];
        let read = |rva| {
            Some(if rva == 0x99 {
                &WITH_FRAME[..]
            } else {
                saves_rbp
            })
        };
        assert!(!step_stays_inside(
            &registers(0x1100, 0x1120),
            50,
            0,
            read,
            LO,
            HI
        ));
        // A chain that never ends.
        let read = |_| Some(chained);
        assert!(!step_stays_inside(
            &registers(0x1100, 0),
            50,
            0,
            read,
            LO,
            HI
        ));
    }

    #[test]
    fn unknown_or_cut_information_ends_the_walk() {
        let r = registers(0x1100, 0x1120);
        assert!(!inside(&[], &r, 50));
        assert!(!inside(&[3, 4, 0, 0], &r, 50));
        assert!(!inside(&[1, 4, 1, 0, 4, 0x0F], &r, 50));
        assert!(!inside(&[1, 4, 2, 0, 4, 0x01], &r, 50));
    }
}
