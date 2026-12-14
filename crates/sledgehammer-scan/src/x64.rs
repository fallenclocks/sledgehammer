//! Pure-Rust x86-64 instruction length and memory-operand decoder.
//!
//! Decodes legacy prefixes, `REX`, `VEX2`/`VEX3`, `EVEX`, 1/2/3-byte opcodes,
//! `ModRM`, `SIB`, signed displacements, and immediates in 64-bit mode with zero
//! external dependencies and `#![forbid(unsafe_code)]`.
//!
//! Fails closed (`None`) on truncated inputs, instructions exceeding 15 bytes,
//! unmapped or invalid x64 encodings, and `EVEX` `mod == 01` compressed `disp8 * N`
//! forms where the per-opcode tuple scale `N` would otherwise be ambiguous.

/// Maximum byte length of a valid x86-64 instruction.
pub const MAX_INSN_LEN: usize = 15;

/// Decoded x86-64 memory operand (`ModRM` + optional `SIB` + optional displacement).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryOperand {
    /// Base register (`0..=15`: `0`=RAX, `1`=RCX, `2`=RDX, `3`=RBX, `4`=RSP, `5`=RBP,
    /// `6`=RSI, `7`=RDI, `8..=15`=R8..R15), or `None` for RIP-relative or disp32-only.
    pub base_reg: Option<u8>,
    /// Scaled index register (`0..=15`), if an `SIB` byte supplies an index (`index != 4`
    /// after applying `REX.X`).
    pub index_reg: Option<u8>,
    /// `true` when `ModRM` encodes RIP-relative addressing (`mod == 00 && rm == 5`).
    pub rip_relative: bool,
    /// Exact signed displacement (`0` when `disp_size == 0`, sign-extended `disp8` when
    /// `mod == 01`, `disp32` when `mod == 10` or `mod == 00` disp32 forms).
    pub disp: i32,
    /// Width of the encoded displacement in bytes (`0`, `1`, or `4`).
    pub disp_size: u8,
    /// Byte offset of the displacement within the instruction, or `0` if `disp_size == 0`.
    pub disp_offset: u8,
}

/// Decoded x86-64 instruction length and optional memory operand.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodedInsn {
    /// Total length of the instruction in bytes (`1..=15`).
    pub len: u8,
    /// Memory operand decoded from `ModRM`/`SIB`, if the instruction accesses memory
    /// (or computes an effective address via `lea`).
    pub memory: Option<MemoryOperand>,
}

#[derive(Debug, Default, Clone, Copy)]
struct Prefixes {
    has_66: bool,
    has_67: bool,
    has_f2: bool,
    has_f3: bool,
    has_lock: bool,
    rex_w: bool,
    rex_r: bool,
    rex_x: bool,
    rex_b: bool,
    is_vex_or_evex: bool,
    is_evex: bool,
    evex_ll: u8,
    evex_b: bool,
}

impl Prefixes {
    const fn iz_bytes(self) -> u8 {
        if !self.rex_w && self.has_66 {
            2
        } else {
            4
        }
    }

    const fn iv_bytes(self) -> u8 {
        if self.rex_w {
            8
        } else if self.has_66 {
            2
        } else {
            4
        }
    }

    const fn conflicts_with_vex(self) -> bool {
        self.has_66 || self.has_f2 || self.has_f3 || self.has_lock
    }
}

#[derive(Debug, Clone, Copy)]
enum ImmRule {
    None,
    Fixed(u8),
    Iz,
    Group3Byte,
    Group3Word,
    Group11Byte,
    Group11Word,
    Group1A,
    Group4,
    Group5,
    Group8,
    Lea,
    Sreg,
}

#[derive(Debug, Clone, Copy)]
enum Shape {
    NoModRm { imm_size: u8 },
    ModRm { imm: ImmRule, clear_memory: bool },
}

const fn is_legacy_prefix(b: u8) -> bool {
    matches!(
        b,
        0xF0 | 0xF2 | 0xF3 | 0x2E | 0x36 | 0x3E | 0x26 | 0x64 | 0x65 | 0x66 | 0x67
    )
}

#[derive(Debug, Clone, Copy)]
enum OpcodeMap {
    OneByte,
    Escape0F,
    Escape0F38,
    Escape0F3A,
}

/// Decodes one x86-64 instruction at the start of `bytes`.
///
/// Returns `None` if `bytes` is empty, truncated mid-instruction, exceeds 15 bytes,
/// encodes an invalid 64-bit opcode, or uses an `EVEX` `mod == 01` compressed
/// `disp8 * N` displacement whose scaling factor `N` depends on per-opcode tuple rules.
#[must_use]
pub fn decode_insn(bytes: &[u8]) -> Option<DecodedInsn> {
    let mut pos = 0usize;
    let mut p = Prefixes::default();

    while pos < bytes.len() && pos < MAX_INSN_LEN && is_legacy_prefix(bytes[pos]) {
        match bytes[pos] {
            0xF0 => p.has_lock = true,
            0xF2 => p.has_f2 = true,
            0xF3 => p.has_f3 = true,
            0x66 => p.has_66 = true,
            0x67 => p.has_67 = true,
            _ => {}
        }
        pos += 1;
    }

    if pos >= bytes.len() || pos >= MAX_INSN_LEN {
        return None;
    }

    let (map, opcode) = match bytes[pos] {
        // VEX2: C5 [~R ~vvvv L pp] opcode
        0xC5 => {
            if p.conflicts_with_vex() {
                return None;
            }
            let b1 = *bytes.get(pos + 1)?;
            p.rex_r = (b1 & 0x80) == 0;
            p.is_vex_or_evex = true;
            let op = *bytes.get(pos + 2)?;
            pos += 3;
            (OpcodeMap::Escape0F, op)
        }
        // VEX3: C4 [~R ~X ~B mmmmm] [W ~vvvv L pp] opcode
        0xC4 => {
            if p.conflicts_with_vex() {
                return None;
            }
            let b1 = *bytes.get(pos + 1)?;
            let b2 = *bytes.get(pos + 2)?;
            let map = match b1 & 0x1F {
                1 => OpcodeMap::Escape0F,
                2 => OpcodeMap::Escape0F38,
                3 => OpcodeMap::Escape0F3A,
                _ => return None,
            };
            p.rex_r = (b1 & 0x80) == 0;
            p.rex_x = (b1 & 0x40) == 0;
            p.rex_b = (b1 & 0x20) == 0;
            p.rex_w = (b2 & 0x80) != 0;
            p.is_vex_or_evex = true;
            let op = *bytes.get(pos + 3)?;
            pos += 4;
            (map, op)
        }
        // EVEX: 62 [~R ~X ~B R' 0 0 mm] [W ~vvvv 1 pp] [z L' L b V' aaa] opcode
        0x62 => {
            if p.conflicts_with_vex() {
                return None;
            }
            let p0 = *bytes.get(pos + 1)?;
            let p1 = *bytes.get(pos + 2)?;
            let p2 = *bytes.get(pos + 3)?;
            if (p0 & 0x0C) != 0 || (p1 & 0x04) == 0 {
                return None;
            }
            let map = match p0 & 0x03 {
                1 => OpcodeMap::Escape0F,
                2 => OpcodeMap::Escape0F38,
                3 => OpcodeMap::Escape0F3A,
                _ => return None,
            };
            p.rex_r = (p0 & 0x80) == 0;
            p.rex_x = (p0 & 0x40) == 0;
            p.rex_b = (p0 & 0x20) == 0;
            p.rex_w = (p1 & 0x80) != 0;
            p.is_vex_or_evex = true;
            p.is_evex = true;
            p.evex_ll = (p2 >> 5) & 0x03;
            p.evex_b = (p2 & 0x10) != 0;
            let op = *bytes.get(pos + 4)?;
            pos += 5;
            (map, op)
        }
        // Legacy / REX path
        first => {
            let mut b = first;
            if (0x40..=0x4F).contains(&b) {
                p.rex_w = (b & 0x08) != 0;
                p.rex_r = (b & 0x04) != 0;
                p.rex_x = (b & 0x02) != 0;
                p.rex_b = (b & 0x01) != 0;
                pos += 1;
                b = *bytes.get(pos)?;
            }
            if b == 0x0F {
                pos += 1;
                let b2 = *bytes.get(pos)?;
                pos += 1;
                match b2 {
                    0x38 => {
                        let op = *bytes.get(pos)?;
                        pos += 1;
                        (OpcodeMap::Escape0F38, op)
                    }
                    0x3A => {
                        let op = *bytes.get(pos)?;
                        pos += 1;
                        (OpcodeMap::Escape0F3A, op)
                    }
                    op => (OpcodeMap::Escape0F, op),
                }
            } else {
                pos += 1;
                (OpcodeMap::OneByte, b)
            }
        }
    };

    if pos > MAX_INSN_LEN {
        return None;
    }

    let shape = match map {
        OpcodeMap::OneByte => shape_one_byte(opcode, p)?,
        OpcodeMap::Escape0F => shape_map1_0f(opcode, p)?,
        OpcodeMap::Escape0F38 => Shape::ModRm {
            imm: ImmRule::None,
            clear_memory: false,
        },
        OpcodeMap::Escape0F3A => Shape::ModRm {
            imm: ImmRule::Fixed(1),
            clear_memory: false,
        },
    };

    let memory = match shape {
        Shape::NoModRm { imm_size } => {
            pos += usize::from(imm_size);
            None
        }
        Shape::ModRm { imm, clear_memory } => {
            let (mem, next_pos) = decode_modrm(bytes, pos, p, imm)?;
            pos = next_pos;
            if clear_memory {
                None
            } else {
                mem
            }
        }
    };

    if pos == 0 || pos > MAX_INSN_LEN || pos > bytes.len() {
        return None;
    }

    Some(DecodedInsn {
        len: pos as u8,
        memory,
    })
}

fn decode_modrm(
    bytes: &[u8],
    mut pos: usize,
    p: Prefixes,
    imm: ImmRule,
) -> Option<(Option<MemoryOperand>, usize)> {
    let modrm = *bytes.get(pos)?;
    pos += 1;
    let md = (modrm >> 6) & 0x03;
    let reg = (modrm >> 3) & 0x07;
    let rm = modrm & 0x07;

    if p.is_evex {
        if p.evex_ll == 3 && (md != 3 || !p.evex_b) {
            return None;
        }
        // EVEX mod == 01 encodes compressed disp8 * N (tuple scale N varies per instruction).
        if md == 1 {
            return None;
        }
    }

    let imm_size = resolve_imm_size(p, imm, md, reg, rm)?;

    let memory = if md == 3 {
        None
    } else {
        let (base_reg, index_reg, rip_relative, disp_size) = if rm == 4 {
            let sib = *bytes.get(pos)?;
            pos += 1;
            let sib_index = (sib >> 3) & 0x07;
            let sib_base = sib & 0x07;
            let index_full = sib_index | if p.rex_x { 8 } else { 0 };
            let index_reg = if index_full == 4 {
                None
            } else {
                Some(index_full)
            };
            if sib_base == 5 && md == 0 {
                (None, index_reg, false, 4u8)
            } else {
                let base_full = sib_base | if p.rex_b { 8 } else { 0 };
                let disp_size = match md {
                    0 => 0,
                    1 => 1,
                    _ => 4,
                };
                (Some(base_full), index_reg, false, disp_size)
            }
        } else if md == 0 && rm == 5 {
            (None, None, true, 4u8)
        } else {
            let base_full = rm | if p.rex_b { 8 } else { 0 };
            let disp_size = match md {
                0 => 0,
                1 => 1,
                _ => 4,
            };
            (Some(base_full), None, false, disp_size)
        };

        let (disp, disp_offset) = match disp_size {
            0 => (0i32, 0u8),
            1 => {
                let off = u8::try_from(pos).ok()?;
                let b = *bytes.get(pos)?;
                pos += 1;
                (i32::from(b as i8), off)
            }
            4 => {
                let off = u8::try_from(pos).ok()?;
                let end = pos.checked_add(4)?;
                let slice = bytes.get(pos..end)?;
                pos = end;
                (
                    i32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]),
                    off,
                )
            }
            _ => return None,
        };

        Some(MemoryOperand {
            base_reg,
            index_reg,
            rip_relative,
            disp,
            disp_size,
            disp_offset,
        })
    };

    pos = pos.checked_add(usize::from(imm_size))?;
    Some((memory, pos))
}

const fn resolve_imm_size(p: Prefixes, imm: ImmRule, md: u8, reg: u8, rm: u8) -> Option<u8> {
    match imm {
        ImmRule::None => Some(0),
        ImmRule::Fixed(n) => Some(n),
        ImmRule::Iz => Some(p.iz_bytes()),
        ImmRule::Group3Byte => Some(if reg <= 1 { 1 } else { 0 }),
        ImmRule::Group3Word => Some(if reg <= 1 { p.iz_bytes() } else { 0 }),
        ImmRule::Group11Byte => {
            if reg == 0 || (reg == 7 && md == 3 && rm == 0) {
                Some(1)
            } else {
                None
            }
        }
        ImmRule::Group11Word => {
            if reg == 0 || (reg == 7 && md == 3 && rm == 0) {
                Some(p.iz_bytes())
            } else {
                None
            }
        }
        ImmRule::Group1A => {
            if reg == 0 {
                Some(0)
            } else {
                None
            }
        }
        ImmRule::Group4 => {
            if reg <= 1 {
                Some(0)
            } else {
                None
            }
        }
        ImmRule::Group5 => {
            if reg <= 6 {
                Some(0)
            } else {
                None
            }
        }
        ImmRule::Group8 => {
            if reg >= 4 {
                Some(1)
            } else {
                None
            }
        }
        ImmRule::Lea => {
            if md == 3 {
                None
            } else {
                Some(0)
            }
        }
        ImmRule::Sreg => {
            if reg <= 5 {
                Some(0)
            } else {
                None
            }
        }
    }
}

const fn shape_one_byte(op: u8, p: Prefixes) -> Option<Shape> {
    match op {
        0x00..=0x3F => match op & 0x07 {
            0..=3 => Some(Shape::ModRm {
                imm: ImmRule::None,
                clear_memory: false,
            }),
            4 => Some(Shape::NoModRm { imm_size: 1 }),
            5 => Some(Shape::NoModRm {
                imm_size: p.iz_bytes(),
            }),
            _ => None,
        },
        0x50..=0x5F | 0x6C..=0x6F | 0x90..=0x99 | 0x9B..=0x9F | 0xA4..=0xA7 | 0xAA..=0xAF => {
            Some(Shape::NoModRm { imm_size: 0 })
        }
        0x63 | 0x84..=0x8B | 0xD0..=0xD3 | 0xD8..=0xDF => Some(Shape::ModRm {
            imm: ImmRule::None,
            clear_memory: false,
        }),
        0x68 => Some(Shape::NoModRm {
            imm_size: p.iz_bytes(),
        }),
        0x69 | 0x81 => Some(Shape::ModRm {
            imm: ImmRule::Iz,
            clear_memory: false,
        }),
        0x6A | 0x70..=0x7F | 0xA8 | 0xB0..=0xB7 | 0xCD | 0xE0..=0xE7 | 0xEB => {
            Some(Shape::NoModRm { imm_size: 1 })
        }
        0x6B | 0x80 | 0x83 | 0xC0..=0xC1 => Some(Shape::ModRm {
            imm: ImmRule::Fixed(1),
            clear_memory: false,
        }),
        0x8C | 0x8E => Some(Shape::ModRm {
            imm: ImmRule::Sreg,
            clear_memory: false,
        }),
        0x8D => Some(Shape::ModRm {
            imm: ImmRule::Lea,
            clear_memory: false,
        }),
        0x8F => Some(Shape::ModRm {
            imm: ImmRule::Group1A,
            clear_memory: false,
        }),
        0xA0..=0xA3 => Some(Shape::NoModRm {
            imm_size: if p.has_67 { 4 } else { 8 },
        }),
        0xA9 => Some(Shape::NoModRm {
            imm_size: p.iz_bytes(),
        }),
        0xB8..=0xBF => Some(Shape::NoModRm {
            imm_size: p.iv_bytes(),
        }),
        0xC2 | 0xCA => Some(Shape::NoModRm { imm_size: 2 }),
        0xC3
        | 0xC9
        | 0xCB
        | 0xCC
        | 0xCF
        | 0xD7
        | 0xEC..=0xEF
        | 0xF1
        | 0xF4
        | 0xF5
        | 0xF8..=0xFD => Some(Shape::NoModRm { imm_size: 0 }),
        0xC6 => Some(Shape::ModRm {
            imm: ImmRule::Group11Byte,
            clear_memory: false,
        }),
        0xC7 => Some(Shape::ModRm {
            imm: ImmRule::Group11Word,
            clear_memory: false,
        }),
        0xC8 => Some(Shape::NoModRm { imm_size: 3 }),
        0xE8 | 0xE9 => {
            if p.has_66 && !p.rex_w {
                None
            } else {
                Some(Shape::NoModRm { imm_size: 4 })
            }
        }
        0xF6 => Some(Shape::ModRm {
            imm: ImmRule::Group3Byte,
            clear_memory: false,
        }),
        0xF7 => Some(Shape::ModRm {
            imm: ImmRule::Group3Word,
            clear_memory: false,
        }),
        0xFE => Some(Shape::ModRm {
            imm: ImmRule::Group4,
            clear_memory: false,
        }),
        0xFF => Some(Shape::ModRm {
            imm: ImmRule::Group5,
            clear_memory: false,
        }),
        _ => None,
    }
}

const fn shape_map1_0f(op: u8, p: Prefixes) -> Option<Shape> {
    if p.is_vex_or_evex {
        return match op {
            0x10..=0x17
            | 0x28..=0x2F
            | 0x41
            | 0x42
            | 0x44..=0x47
            | 0x4A
            | 0x4B
            | 0x50..=0x6F
            | 0x74..=0x76
            | 0x7C..=0x7F
            | 0x90..=0x93
            | 0x98
            | 0x99
            | 0xAE
            | 0xD0..=0xFE => Some(Shape::ModRm {
                imm: ImmRule::None,
                clear_memory: false,
            }),
            0x78..=0x7B if p.is_evex => Some(Shape::ModRm {
                imm: ImmRule::None,
                clear_memory: false,
            }),
            0x70..=0x73 | 0xC2 | 0xC4..=0xC6 => Some(Shape::ModRm {
                imm: ImmRule::Fixed(1),
                clear_memory: false,
            }),
            0x77 => Some(Shape::NoModRm { imm_size: 0 }),
            _ => None,
        };
    }

    match op {
        0x00..=0x03
        | 0x0D
        | 0x10..=0x17
        | 0x28..=0x2F
        | 0x40..=0x6F
        | 0x74..=0x76
        | 0x7C..=0x7F
        | 0x90..=0x9F
        | 0xA3
        | 0xA5
        | 0xAB
        | 0xAD..=0xB7
        | 0xB9
        | 0xBB..=0xC1
        | 0xC3
        | 0xC7
        | 0xD0..=0xFE => Some(Shape::ModRm {
            imm: ImmRule::None,
            clear_memory: false,
        }),
        0x18..=0x1F => Some(Shape::ModRm {
            imm: ImmRule::None,
            clear_memory: true,
        }),
        // MOV CRn/DRn ignores ModRM `mod` and never encodes SIB or displacement.
        0x20..=0x23 => Some(Shape::NoModRm { imm_size: 1 }),
        0x05..=0x09
        | 0x0B
        | 0x0E
        | 0x30..=0x35
        | 0x37
        | 0x77
        | 0xA0..=0xA2
        | 0xA8..=0xAA
        | 0xC8..=0xCF => Some(Shape::NoModRm { imm_size: 0 }),
        0x70..=0x73 | 0xA4 | 0xAC | 0xC2 | 0xC4..=0xC6 => Some(Shape::ModRm {
            imm: ImmRule::Fixed(1),
            clear_memory: false,
        }),
        0x78..=0x79 => {
            if p.has_66 || p.has_f2 {
                None
            } else {
                Some(Shape::ModRm {
                    imm: ImmRule::None,
                    clear_memory: false,
                })
            }
        }
        0x80..=0x8F => {
            if p.has_66 && !p.rex_w {
                None
            } else {
                Some(Shape::NoModRm { imm_size: 4 })
            }
        }
        0xB8 => {
            if p.has_f3 {
                Some(Shape::ModRm {
                    imm: ImmRule::None,
                    clear_memory: false,
                })
            } else {
                None
            }
        }
        0xBA => Some(Shape::ModRm {
            imm: ImmRule::Group8,
            clear_memory: false,
        }),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_gpr_disp_widths() {
        // mov eax, [rcx]
        assert_eq!(
            decode_insn(&[0x8B, 0x01]),
            Some(DecodedInsn {
                len: 2,
                memory: Some(MemoryOperand {
                    base_reg: Some(1),
                    index_reg: None,
                    rip_relative: false,
                    disp: 0,
                    disp_size: 0,
                    disp_offset: 0,
                }),
            })
        );
        // mov eax, [rcx + 0x74]
        assert_eq!(
            decode_insn(&[0x8B, 0x41, 0x74]),
            Some(DecodedInsn {
                len: 3,
                memory: Some(MemoryOperand {
                    base_reg: Some(1),
                    index_reg: None,
                    rip_relative: false,
                    disp: 0x74,
                    disp_size: 1,
                    disp_offset: 2,
                }),
            })
        );
        // mov eax, [rcx + 0x130]
        assert_eq!(
            decode_insn(&[0x8B, 0x81, 0x30, 0x01, 0x00, 0x00]),
            Some(DecodedInsn {
                len: 6,
                memory: Some(MemoryOperand {
                    base_reg: Some(1),
                    index_reg: None,
                    rip_relative: false,
                    disp: 0x130,
                    disp_size: 4,
                    disp_offset: 2,
                }),
            })
        );
        // mov eax, [rcx - 8]
        assert_eq!(
            decode_insn(&[0x8B, 0x41, 0xF8]),
            Some(DecodedInsn {
                len: 3,
                memory: Some(MemoryOperand {
                    base_reg: Some(1),
                    index_reg: None,
                    rip_relative: false,
                    disp: -8,
                    disp_size: 1,
                    disp_offset: 2,
                }),
            })
        );
    }

    #[test]
    fn decodes_rex_and_sib_variants() {
        // mov eax, [r12 + 0x90] -> 41 8B 84 24 90 00 00 00
        assert_eq!(
            decode_insn(&[0x41, 0x8B, 0x84, 0x24, 0x90, 0x00, 0x00, 0x00]),
            Some(DecodedInsn {
                len: 8,
                memory: Some(MemoryOperand {
                    base_reg: Some(12),
                    index_reg: None,
                    rip_relative: false,
                    disp: 0x90,
                    disp_size: 4,
                    disp_offset: 4,
                }),
            })
        );
        // mov eax, [rcx + rax*4 + 0x90] -> 8B 84 81 90 00 00 00
        assert_eq!(
            decode_insn(&[0x8B, 0x84, 0x81, 0x90, 0x00, 0x00, 0x00]),
            Some(DecodedInsn {
                len: 7,
                memory: Some(MemoryOperand {
                    base_reg: Some(1),
                    index_reg: Some(0),
                    rip_relative: false,
                    disp: 0x90,
                    disp_size: 4,
                    disp_offset: 3,
                }),
            })
        );
        // mov eax, [r12*4 + 0x100] -> 42 8B 04 A5 00 01 00 00 (REX.X=1, sib_index=4 -> R12)
        assert_eq!(
            decode_insn(&[0x42, 0x8B, 0x04, 0xA5, 0x00, 0x01, 0x00, 0x00]),
            Some(DecodedInsn {
                len: 8,
                memory: Some(MemoryOperand {
                    base_reg: None,
                    index_reg: Some(12),
                    rip_relative: false,
                    disp: 0x100,
                    disp_size: 4,
                    disp_offset: 4,
                }),
            })
        );
        // mov eax, [rip + 0x1234] -> 8B 05 34 12 00 00
        assert_eq!(
            decode_insn(&[0x8B, 0x05, 0x34, 0x12, 0x00, 0x00]),
            Some(DecodedInsn {
                len: 6,
                memory: Some(MemoryOperand {
                    base_reg: None,
                    index_reg: None,
                    rip_relative: true,
                    disp: 0x1234,
                    disp_size: 4,
                    disp_offset: 2,
                }),
            })
        );
        // mov eax, [0x1234] -> 8B 04 25 34 12 00 00
        assert_eq!(
            decode_insn(&[0x8B, 0x04, 0x25, 0x34, 0x12, 0x00, 0x00]),
            Some(DecodedInsn {
                len: 7,
                memory: Some(MemoryOperand {
                    base_reg: None,
                    index_reg: None,
                    rip_relative: false,
                    disp: 0x1234,
                    disp_size: 4,
                    disp_offset: 3,
                }),
            })
        );
    }

    #[test]
    fn decodes_sse_group3_vex_and_3byte() {
        // movss xmm0, [rcx + 0x90]
        assert_eq!(
            decode_insn(&[0xF3, 0x0F, 0x10, 0x81, 0x90, 0x00, 0x00, 0x00]),
            Some(DecodedInsn {
                len: 8,
                memory: Some(MemoryOperand {
                    base_reg: Some(1),
                    index_reg: None,
                    rip_relative: false,
                    disp: 0x90,
                    disp_size: 4,
                    disp_offset: 4,
                }),
            })
        );
        // test byte ptr [rcx + 0x74], 0x10 (F6 /0 -> imm8)
        assert_eq!(
            decode_insn(&[0xF6, 0x41, 0x74, 0x10]),
            Some(DecodedInsn {
                len: 4,
                memory: Some(MemoryOperand {
                    base_reg: Some(1),
                    index_reg: None,
                    rip_relative: false,
                    disp: 0x74,
                    disp_size: 1,
                    disp_offset: 2,
                }),
            })
        );
        // not dword ptr [rcx + 0x74] (F7 /2 -> no imm)
        assert_eq!(
            decode_insn(&[0xF7, 0x51, 0x74]),
            Some(DecodedInsn {
                len: 3,
                memory: Some(MemoryOperand {
                    base_reg: Some(1),
                    index_reg: None,
                    rip_relative: false,
                    disp: 0x74,
                    disp_size: 1,
                    disp_offset: 2,
                }),
            })
        );
        // vmovss xmm0, [rcx + 0x90] (VEX2)
        assert_eq!(
            decode_insn(&[0xC5, 0xFA, 0x10, 0x81, 0x90, 0x00, 0x00, 0x00]),
            Some(DecodedInsn {
                len: 8,
                memory: Some(MemoryOperand {
                    base_reg: Some(1),
                    index_reg: None,
                    rip_relative: false,
                    disp: 0x90,
                    disp_size: 4,
                    disp_offset: 4,
                }),
            })
        );
        // vmovdqa ymm0, [r8 + 0x100] (VEX3: C4 C1 7D 6F 80 00 01 00 00; ~B=0 -> R8)
        assert_eq!(
            decode_insn(&[0xC4, 0xC1, 0x7D, 0x6F, 0x80, 0x00, 0x01, 0x00, 0x00]),
            Some(DecodedInsn {
                len: 9,
                memory: Some(MemoryOperand {
                    base_reg: Some(8),
                    index_reg: None,
                    rip_relative: false,
                    disp: 0x100,
                    disp_size: 4,
                    disp_offset: 5,
                }),
            })
        );
        // pmovzxbd xmm0, [rcx + 0x20] (66 0F 38 31 41 20)
        assert_eq!(
            decode_insn(&[0x66, 0x0F, 0x38, 0x31, 0x41, 0x20]),
            Some(DecodedInsn {
                len: 6,
                memory: Some(MemoryOperand {
                    base_reg: Some(1),
                    index_reg: None,
                    rip_relative: false,
                    disp: 0x20,
                    disp_size: 1,
                    disp_offset: 5,
                }),
            })
        );
        // vpalignr xmm0, xmm1, [rcx + 0x20], 4 (VEX3 map 3: C4 E3 71 0F 41 20 04)
        assert_eq!(
            decode_insn(&[0xC4, 0xE3, 0x71, 0x0F, 0x41, 0x20, 0x04]),
            Some(DecodedInsn {
                len: 7,
                memory: Some(MemoryOperand {
                    base_reg: Some(1),
                    index_reg: None,
                    rip_relative: false,
                    disp: 0x20,
                    disp_size: 1,
                    disp_offset: 5,
                }),
            })
        );
        // vzeroupper (C5 F8 77)
        assert_eq!(
            decode_insn(&[0xC5, 0xF8, 0x77]),
            Some(DecodedInsn {
                len: 3,
                memory: None,
            })
        );
        // multi-byte nop: 0F 1F 84 00 00 00 00 00
        assert_eq!(
            decode_insn(&[0x0F, 0x1F, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00]),
            Some(DecodedInsn {
                len: 8,
                memory: None,
            })
        );
    }

    #[test]
    fn evex_and_fail_closed_cases() {
        // EVEX mod == 10 (disp32 is unscaled): vmovdqu32 zmm0, [rcx + 0x100]
        // 62 F1 7E 48 6F 81 00 01 00 00
        assert_eq!(
            decode_insn(&[0x62, 0xF1, 0x7E, 0x48, 0x6F, 0x81, 0x00, 0x01, 0x00, 0x00]),
            Some(DecodedInsn {
                len: 10,
                memory: Some(MemoryOperand {
                    base_reg: Some(1),
                    index_reg: None,
                    rip_relative: false,
                    disp: 0x100,
                    disp_size: 4,
                    disp_offset: 6,
                }),
            })
        );
        // EVEX mod == 01 (compressed disp8 * N) fails closed
        assert_eq!(
            decode_insn(&[0x62, 0xF1, 0x7E, 0x48, 0x6F, 0x41, 0x04]),
            None
        );
        // Over 15 bytes fails closed
        let mut too_long = [0x66u8; 16];
        too_long[15] = 0x90;
        assert_eq!(decode_insn(&too_long), None);
        // Truncated disp32 fails closed
        assert_eq!(decode_insn(&[0x8B, 0x81, 0x30, 0x01]), None);
        // Empty input fails closed
        assert_eq!(decode_insn(&[]), None);
        // Invalid x64 opcodes fail closed
        assert_eq!(decode_insn(&[0x06]), None);
        assert_eq!(decode_insn(&[0x82, 0xC0, 0x01]), None);
        assert_eq!(decode_insn(&[0x48, 0xC5, 0xF8, 0x77]), None);
        assert_eq!(decode_insn(&[0x8D, 0xC1]), None); // lea reg, reg (#UD)
    }
}
