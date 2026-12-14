//! Recognises the jumps that hook engines write at the start of a function.
//!
//! Pure byte decoding, so it is tested on every host. Only the forms detour
//! libraries and overlays actually write are recognised; anything else is treated
//! as ordinary code.

use std::fmt;

/// The jump form found at the start of a function.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum JumpKind {
    /// `E9 rel32`: near jump, the form MinHook and most detour libraries write.
    Rel32,
    /// `EB rel8`: short jump, usually a hot-patch jump into the padding above the function.
    Rel8,
    /// `FF 25 disp32`: jump through a pointer slot at `rip + disp32`.
    RipIndirect,
    /// `48 B8 imm64; FF E0` (or `50 C3`): absolute jump through `rax`.
    MovRaxJump,
    /// `49 BA/BB imm64; 41 FF E2/E3`: absolute jump through `r10` or `r11`.
    MovR1xJump,
    /// `68 imm32; C7 44 24 04 imm32; C3`, or `68 imm32; C3`: absolute jump by `push`/`ret`.
    PushRet,
}

impl fmt::Display for JumpKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            JumpKind::Rel32 => "jmp rel32",
            JumpKind::Rel8 => "jmp rel8",
            JumpKind::RipIndirect => "jmp [rip+disp32]",
            JumpKind::MovRaxJump => "mov rax/jmp rax",
            JumpKind::MovR1xJump => "mov r10-r11/jmp",
            JumpKind::PushRet => "push/ret",
        })
    }
}

/// A jump decoded from the first bytes of a function.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PrologueJump {
    /// The jump form.
    pub kind: JumpKind,
    /// Length of the jump instruction sequence in bytes.
    pub len: usize,
    /// Where a direct jump leads. `None` for [`JumpKind::RipIndirect`].
    pub destination: Option<u64>,
    /// Address of the pointer slot for [`JumpKind::RipIndirect`].
    pub slot: Option<u64>,
}

impl PrologueJump {
    fn direct(kind: JumpKind, len: usize, destination: u64) -> Self {
        Self {
            kind,
            len,
            destination: Some(destination),
            slot: None,
        }
    }
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

fn u64_at(bytes: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(bytes.get(at..at + 8)?.try_into().ok()?))
}

/// Decodes a jump at the start of `bytes`, which were read from address `addr`.
///
/// Returns `None` when the bytes don't start with a recognised jump, or are too
/// short to hold the whole instruction.
#[must_use]
pub fn decode_jump(bytes: &[u8], addr: u64) -> Option<PrologueJump> {
    let rel = |len: usize, disp: i64| addr.wrapping_add(len as u64).wrapping_add(disp as u64);
    match *bytes {
        [0xE9, ..] => {
            let disp = i64::from(u32_at(bytes, 1)? as i32);
            Some(PrologueJump::direct(JumpKind::Rel32, 5, rel(5, disp)))
        }
        [0xEB, disp, ..] => Some(PrologueJump::direct(
            JumpKind::Rel8,
            2,
            rel(2, i64::from(disp as i8)),
        )),
        [0xFF, 0x25, ..] => {
            let disp = i64::from(u32_at(bytes, 2)? as i32);
            Some(PrologueJump {
                kind: JumpKind::RipIndirect,
                len: 6,
                destination: None,
                slot: Some(rel(6, disp)),
            })
        }
        [0x48, 0xB8, ..] => {
            let dest = u64_at(bytes, 2)?;
            match bytes.get(10..12)? {
                [0xFF, 0xE0] => Some(PrologueJump::direct(JumpKind::MovRaxJump, 12, dest)),
                [0x50, 0xC3] => Some(PrologueJump::direct(JumpKind::MovRaxJump, 12, dest)),
                _ => None,
            }
        }
        [0x49, reg @ (0xBA | 0xBB), ..] => {
            let dest = u64_at(bytes, 2)?;
            let jmp = [0x41, 0xFF, 0xE0 | (reg & 0x07)];
            (bytes.get(10..13)? == jmp)
                .then(|| PrologueJump::direct(JumpKind::MovR1xJump, 13, dest))
        }
        [0x68, ..] => {
            let low = u32_at(bytes, 1)?;
            match bytes.get(5..)? {
                [0xC7, 0x44, 0x24, 0x04, ..] => {
                    let high = u32_at(bytes, 9)?;
                    (*bytes.get(13)? == 0xC3).then(|| {
                        let dest = u64::from(high) << 32 | u64::from(low);
                        PrologueJump::direct(JumpKind::PushRet, 14, dest)
                    })
                }
                // `push imm32` sign-extends to 64 bits.
                [0xC3, ..] => Some(PrologueJump::direct(
                    JumpKind::PushRet,
                    6,
                    i64::from(low as i32) as u64,
                )),
                _ => None,
            }
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ADDR: u64 = 0x1_4000_1000;

    #[test]
    fn rel32_forward_and_backward() {
        let j = decode_jump(&[0xE9, 0x10, 0x00, 0x00, 0x00, 0xCC], ADDR).unwrap();
        assert_eq!(j.kind, JumpKind::Rel32);
        assert_eq!(j.len, 5);
        assert_eq!(j.destination, Some(ADDR + 5 + 0x10));
        let j = decode_jump(&[0xE9, 0xFB, 0xFF, 0xFF, 0xFF], ADDR).unwrap();
        assert_eq!(j.destination, Some(ADDR));
    }

    #[test]
    fn rel8_hot_patch_jump_goes_back_into_padding() {
        // `jmp $-5`: the hot-patch form, which lands on a long jump above the function.
        let j = decode_jump(&[0xEB, 0xF9], ADDR).unwrap();
        assert_eq!(j.kind, JumpKind::Rel8);
        assert_eq!(j.destination, Some(ADDR + 2 - 7));
    }

    #[test]
    fn rip_indirect_reports_the_slot() {
        let j = decode_jump(&[0xFF, 0x25, 0x00, 0x00, 0x00, 0x00], ADDR).unwrap();
        assert_eq!(j.kind, JumpKind::RipIndirect);
        assert_eq!(j.destination, None);
        assert_eq!(j.slot, Some(ADDR + 6));
    }

    #[test]
    fn absolute_register_jumps() {
        let dest = 0x7FF8_1234_5678_u64;
        let mut rax = vec![0x48, 0xB8];
        rax.extend_from_slice(&dest.to_le_bytes());
        for tail in [[0xFF, 0xE0], [0x50, 0xC3]] {
            let mut bytes = rax.clone();
            bytes.extend_from_slice(&tail);
            let j = decode_jump(&bytes, ADDR).unwrap();
            assert_eq!(
                (j.kind, j.len, j.destination),
                (JumpKind::MovRaxJump, 12, Some(dest))
            );
        }
        for (reg, modrm) in [(0xBA, 0xE2), (0xBB, 0xE3)] {
            let mut bytes = vec![0x49, reg];
            bytes.extend_from_slice(&dest.to_le_bytes());
            bytes.extend_from_slice(&[0x41, 0xFF, modrm]);
            let j = decode_jump(&bytes, ADDR).unwrap();
            assert_eq!(
                (j.kind, j.len, j.destination),
                (JumpKind::MovR1xJump, 13, Some(dest))
            );
        }
        // `mov r11, imm64; jmp r10` is not a detour pattern.
        let mut bytes = vec![0x49, 0xBB];
        bytes.extend_from_slice(&dest.to_le_bytes());
        bytes.extend_from_slice(&[0x41, 0xFF, 0xE2]);
        assert_eq!(decode_jump(&bytes, ADDR), None);
    }

    #[test]
    fn push_ret_forms() {
        let bytes = [
            0x68, 0x78, 0x56, 0x34, 0x12, 0xC7, 0x44, 0x24, 0x04, 0xF8, 0x7F, 0x00, 0x00, 0xC3,
        ];
        let j = decode_jump(&bytes, ADDR).unwrap();
        assert_eq!((j.kind, j.len), (JumpKind::PushRet, 14));
        assert_eq!(j.destination, Some(0x7FF8_1234_5678));
        let j = decode_jump(&[0x68, 0x00, 0x10, 0x40, 0x00, 0xC3], ADDR).unwrap();
        assert_eq!(j.destination, Some(0x40_1000));
        let j = decode_jump(&[0x68, 0x00, 0x00, 0x00, 0x80, 0xC3], ADDR).unwrap();
        assert_eq!(j.destination, Some(0xFFFF_FFFF_8000_0000));
    }

    #[test]
    fn ordinary_prologues_and_truncated_bytes_are_not_jumps() {
        let ordinary: [&[u8]; 6] = [
            &[0x48, 0x89, 0x5C, 0x24, 0x08],       // mov [rsp+8], rbx
            &[0x40, 0x53, 0x48, 0x83, 0xEC, 0x20], // push rbx; sub rsp, 20h
            &[0x48, 0x8B, 0xC4],                   // mov rax, rsp
            &[0xCC, 0xCC],                         // int3 padding
            &[0x68, 0x00, 0x00, 0x00, 0x00, 0x90], // push imm32; nop
            &[],
        ];
        for bytes in ordinary {
            assert_eq!(decode_jump(bytes, ADDR), None, "{bytes:02X?}");
        }
        let truncated: [&[u8]; 5] = [
            &[0xE9, 0x00, 0x00],
            &[0xEB],
            &[0xFF, 0x25, 0x00],
            &[0x48, 0xB8, 0x00, 0x00],
            &[0x68, 0x00, 0x00, 0x00, 0x00, 0xC7, 0x44, 0x24, 0x04, 0x00],
        ];
        for bytes in truncated {
            assert_eq!(decode_jump(bytes, ADDR), None, "{bytes:02X?}");
        }
    }
}
