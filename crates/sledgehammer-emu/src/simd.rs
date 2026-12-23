//! What a vector instruction computes, as functions of its operands alone.
//!
//! [`combine`] covers the SSE forms on 128-bit values. The AVX forms are the same
//! operations with a separate destination, once per 128-bit half (`avx.rs`).

use iced_x86::Mnemonic;

pub(crate) fn mask(size: usize) -> u64 {
    if size >= 8 {
        u64::MAX
    } else {
        (1 << (size * 8)) - 1
    }
}

pub(crate) fn sign_bit(size: usize) -> u64 {
    1 << (size * 8 - 1)
}

pub(crate) fn sign_extend(value: u64, size: usize) -> i64 {
    let shift = 64 - size * 8;
    ((value << shift) as i64) >> shift
}

/// Applies `f` to every `size`-byte lane of two vectors.
pub(crate) fn lanes(a: u128, b: u128, size: usize, mut f: impl FnMut(u64, u64) -> u64) -> u128 {
    let m = mask(size);
    let mut out = 0;
    for i in 0..16 / size {
        let at = i * size * 8;
        let lane = f((a >> at) as u64 & m, (b >> at) as u64 & m) & m;
        out |= u128::from(lane) << at;
    }
    out
}

pub(crate) fn lane(v: u128, index: usize, size: usize) -> u64 {
    (v >> (index * size * 8)) as u64 & mask(size)
}

fn f32_op(a: u64, b: u64, f: impl Fn(f32, f32) -> f32) -> u64 {
    u64::from(f(f32::from_bits(a as u32), f32::from_bits(b as u32)).to_bits())
}

fn f64_op(a: u64, b: u64, f: impl Fn(f64, f64) -> f64) -> u64 {
    f(f64::from_bits(a), f64::from_bits(b)).to_bits()
}

/// Interleaves the low (or high) halves of `a` and `b`, lane by lane.
fn unpack(a: u128, b: u128, size: usize, high: bool) -> u128 {
    let count = 16 / size;
    let from = if high { count / 2 } else { 0 };
    let mut out = 0;
    for i in 0..count / 2 {
        out |= u128::from(lane(a, from + i, size)) << (2 * i * size * 8);
        out |= u128::from(lane(b, from + i, size)) << ((2 * i + 1) * size * 8);
    }
    out
}

/// Narrows the lanes of `a` then `b` to half their width with saturation.
fn pack(a: u128, b: u128, size: usize, low: i64, high: i64) -> u128 {
    let count = 16 / size;
    let mut out = 0;
    for (half, v) in [a, b].into_iter().enumerate() {
        for i in 0..count {
            let x = sign_extend(lane(v, i, size), size).clamp(low, high) as u64 & mask(size / 2);
            out |= u128::from(x) << ((half * count + i) * size * 4);
        }
    }
    out
}

/// Applies `f` to neighbouring lanes: those of `a` give the low half, those of `b` the high.
fn pairs(a: u128, b: u128, size: usize, f: impl Fn(u64, u64) -> u64) -> u128 {
    let half = 8 / size;
    let mut out = 0;
    for i in 0..2 * half {
        let (v, at) = if i < half { (a, i) } else { (b, i - half) };
        let x = f(lane(v, 2 * at, size), lane(v, 2 * at + 1, size)) & mask(size);
        out |= u128::from(x) << (i * size * 8);
    }
    out
}

/// The arithmetic a packed or scalar float instruction does.
#[derive(Clone, Copy)]
enum Float {
    Add,
    Sub,
    Mul,
    Div,
    Min,
    Max,
    Sqrt,
}

/// The lanes a float instruction works on.
#[derive(Clone, Copy)]
enum Shape {
    Ss,
    Sd,
    Ps,
    Pd,
}

impl Shape {
    fn lane_size(self) -> usize {
        match self {
            Self::Ss | Self::Ps => 4,
            Self::Sd | Self::Pd => 8,
        }
    }
}

fn float_kind(m: Mnemonic) -> Option<(Float, Shape)> {
    use Float::{Add, Div, Max, Min, Mul, Sqrt, Sub};
    use Shape::{Pd, Ps, Sd, Ss};
    Some(match m {
        Mnemonic::Addss => (Add, Ss),
        Mnemonic::Addsd => (Add, Sd),
        Mnemonic::Addps => (Add, Ps),
        Mnemonic::Addpd => (Add, Pd),
        Mnemonic::Subss => (Sub, Ss),
        Mnemonic::Subsd => (Sub, Sd),
        Mnemonic::Subps => (Sub, Ps),
        Mnemonic::Subpd => (Sub, Pd),
        Mnemonic::Mulss => (Mul, Ss),
        Mnemonic::Mulsd => (Mul, Sd),
        Mnemonic::Mulps => (Mul, Ps),
        Mnemonic::Mulpd => (Mul, Pd),
        Mnemonic::Divss => (Div, Ss),
        Mnemonic::Divsd => (Div, Sd),
        Mnemonic::Divps => (Div, Ps),
        Mnemonic::Divpd => (Div, Pd),
        Mnemonic::Minss => (Min, Ss),
        Mnemonic::Minsd => (Min, Sd),
        Mnemonic::Minps => (Min, Ps),
        Mnemonic::Minpd => (Min, Pd),
        Mnemonic::Maxss => (Max, Ss),
        Mnemonic::Maxsd => (Max, Sd),
        Mnemonic::Maxps => (Max, Ps),
        Mnemonic::Maxpd => (Max, Pd),
        Mnemonic::Sqrtss => (Sqrt, Ss),
        Mnemonic::Sqrtsd => (Sqrt, Sd),
        Mnemonic::Sqrtps => (Sqrt, Ps),
        Mnemonic::Sqrtpd => (Sqrt, Pd),
        _ => return None,
    })
}

fn float_apply(op: Float, size: usize, a: u64, b: u64) -> u64 {
    // MINxx and MAXxx give the second operand when either is NaN or both are zero.
    macro_rules! with {
        ($wrap:ident) => {
            match op {
                Float::Add => $wrap(a, b, |x, y| x + y),
                Float::Sub => $wrap(a, b, |x, y| x - y),
                Float::Mul => $wrap(a, b, |x, y| x * y),
                Float::Div => $wrap(a, b, |x, y| x / y),
                Float::Min => $wrap(a, b, |x, y| if x < y { x } else { y }),
                Float::Max => $wrap(a, b, |x, y| if x > y { x } else { y }),
                Float::Sqrt => $wrap(a, b, |_, y| y.sqrt()),
            }
        };
    }
    if size == 4 {
        with!(f32_op)
    } else {
        with!(f64_op)
    }
}

/// The predicate of CMPPS and its relatives, on already widened values. SSE knows the
/// first 8, AVX 32; the upper half of those differs only in which exceptions it raises.
fn float_compare(predicate: u8, x: f64, y: f64) -> bool {
    let unordered = x.is_nan() || y.is_nan();
    match predicate & 0xF {
        0 => x == y,
        1 => x < y,
        2 => x <= y,
        3 => unordered,
        4 => x != y,
        5 => unordered || x >= y,
        6 => unordered || x > y,
        7 => !unordered,
        8 => unordered || x == y,
        9 => unordered || x < y,
        10 => unordered || x <= y,
        11 => false,
        12 => !unordered && x != y,
        13 => x >= y,
        14 => x > y,
        _ => true,
    }
}

/// Float to integer as the CPU does it: out of range gives the smallest integer.
pub(crate) fn to_int(x: f64, size: usize) -> u64 {
    let limit = if size == 8 {
        2f64.powi(63)
    } else {
        2f64.powi(31)
    };
    if x >= -limit && x < limit {
        x as i64 as u64 & mask(size)
    } else {
        sign_bit(size)
    }
}

/// The vector operation of a two-operand integer SIMD instruction, if it has one.
fn vector_op(m: Mnemonic, a: u128, b: u128) -> Option<u128> {
    let add = |s| lanes(a, b, s, u64::wrapping_add);
    let sub = |s| lanes(a, b, s, u64::wrapping_sub);
    let eq = |s| lanes(a, b, s, |x, y| if x == y { u64::MAX } else { 0 });
    let gt = |s| {
        lanes(a, b, s, |x, y| {
            if sign_extend(x, s) > sign_extend(y, s) {
                u64::MAX
            } else {
                0
            }
        })
    };
    let signed = |s, f: fn(i64, i64) -> i64| {
        lanes(a, b, s, |x, y| {
            f(sign_extend(x, s), sign_extend(y, s)) as u64
        })
    };
    let saturate = |s: usize, f: fn(i64, i64) -> i64| {
        let top = (1i64 << (s * 8 - 1)) - 1;
        lanes(a, b, s, |x, y| {
            f(sign_extend(x, s), sign_extend(y, s)).clamp(-top - 1, top) as u64
        })
    };
    let count = b as u64;
    let shift = |s: usize, f: fn(u64, u32) -> u64| {
        if count >= s as u64 * 8 {
            0
        } else {
            lanes(a, 0, s, |x, _| f(x, count as u32))
        }
    };
    let shift_signed = |s: usize| {
        let by = count.min(s as u64 * 8 - 1) as u32;
        lanes(a, 0, s, |x, _| (sign_extend(x, s) >> by) as u64)
    };
    Some(match m {
        Mnemonic::Pand | Mnemonic::Andps | Mnemonic::Andpd => a & b,
        Mnemonic::Pandn | Mnemonic::Andnps | Mnemonic::Andnpd => !a & b,
        Mnemonic::Por | Mnemonic::Orps | Mnemonic::Orpd => a | b,
        Mnemonic::Pxor | Mnemonic::Xorps | Mnemonic::Xorpd => a ^ b,
        Mnemonic::Paddb => add(1),
        Mnemonic::Paddw => add(2),
        Mnemonic::Paddd => add(4),
        Mnemonic::Paddq => add(8),
        Mnemonic::Psubb => sub(1),
        Mnemonic::Psubw => sub(2),
        Mnemonic::Psubd => sub(4),
        Mnemonic::Psubq => sub(8),
        Mnemonic::Paddsb => saturate(1, |x, y| x + y),
        Mnemonic::Paddsw => saturate(2, |x, y| x + y),
        Mnemonic::Psubsb => saturate(1, |x, y| x - y),
        Mnemonic::Psubsw => saturate(2, |x, y| x - y),
        Mnemonic::Paddusb => lanes(a, b, 1, |x, y| (x + y).min(0xFF)),
        Mnemonic::Paddusw => lanes(a, b, 2, |x, y| (x + y).min(0xFFFF)),
        Mnemonic::Psubusb => lanes(a, b, 1, u64::saturating_sub),
        Mnemonic::Psubusw => lanes(a, b, 2, u64::saturating_sub),
        Mnemonic::Pcmpeqb => eq(1),
        Mnemonic::Pcmpeqw => eq(2),
        Mnemonic::Pcmpeqd => eq(4),
        Mnemonic::Pcmpeqq => eq(8),
        Mnemonic::Pcmpgtb => gt(1),
        Mnemonic::Pcmpgtw => gt(2),
        Mnemonic::Pcmpgtd => gt(4),
        Mnemonic::Pcmpgtq => gt(8),
        Mnemonic::Pmullw => signed(2, i64::wrapping_mul),
        Mnemonic::Pmulld => signed(4, i64::wrapping_mul),
        Mnemonic::Pmulhw => signed(2, |x, y| (x * y) >> 16),
        Mnemonic::Pmulhuw => lanes(a, b, 2, |x, y| (x * y) >> 16),
        Mnemonic::Pmuludq => lanes(a, b, 8, |x, y| (x & mask(4)) * (y & mask(4))),
        Mnemonic::Pmaddwd => lanes(a, b, 4, |x, y| {
            let part = |s: u32| sign_extend(x >> s, 2) * sign_extend(y >> s, 2);
            (part(0) + part(16)) as u64
        }),
        Mnemonic::Psadbw => lanes(a, b, 8, |x, y| {
            (0..8)
                .map(|i| (x >> (i * 8) & 0xFF).abs_diff(y >> (i * 8) & 0xFF))
                .sum()
        }),
        Mnemonic::Pavgb => lanes(a, b, 1, |x, y| (x + y + 1) >> 1),
        Mnemonic::Pavgw => lanes(a, b, 2, |x, y| (x + y + 1) >> 1),
        Mnemonic::Pminub => lanes(a, b, 1, u64::min),
        Mnemonic::Pmaxub => lanes(a, b, 1, u64::max),
        Mnemonic::Pminuw => lanes(a, b, 2, u64::min),
        Mnemonic::Pmaxuw => lanes(a, b, 2, u64::max),
        Mnemonic::Pminud => lanes(a, b, 4, u64::min),
        Mnemonic::Pmaxud => lanes(a, b, 4, u64::max),
        Mnemonic::Pminsb => signed(1, i64::min),
        Mnemonic::Pmaxsb => signed(1, i64::max),
        Mnemonic::Pminsw => signed(2, i64::min),
        Mnemonic::Pmaxsw => signed(2, i64::max),
        Mnemonic::Pminsd => signed(4, i64::min),
        Mnemonic::Pmaxsd => signed(4, i64::max),
        Mnemonic::Psllw => shift(2, |x, n| x << n),
        Mnemonic::Pslld => shift(4, |x, n| x << n),
        Mnemonic::Psllq => shift(8, |x, n| x << n),
        Mnemonic::Psrlw => shift(2, |x, n| x >> n),
        Mnemonic::Psrld => shift(4, |x, n| x >> n),
        Mnemonic::Psrlq => shift(8, |x, n| x >> n),
        Mnemonic::Psraw => shift_signed(2),
        Mnemonic::Psrad => shift_signed(4),
        Mnemonic::Pslldq if count < 16 => a << (count * 8),
        Mnemonic::Psrldq if count < 16 => a >> (count * 8),
        Mnemonic::Pslldq | Mnemonic::Psrldq => 0,
        Mnemonic::Punpcklbw => unpack(a, b, 1, false),
        Mnemonic::Punpcklwd => unpack(a, b, 2, false),
        Mnemonic::Punpckldq | Mnemonic::Unpcklps => unpack(a, b, 4, false),
        Mnemonic::Punpcklqdq | Mnemonic::Unpcklpd | Mnemonic::Movlhps => unpack(a, b, 8, false),
        Mnemonic::Punpckhbw => unpack(a, b, 1, true),
        Mnemonic::Punpckhwd => unpack(a, b, 2, true),
        Mnemonic::Punpckhdq | Mnemonic::Unpckhps => unpack(a, b, 4, true),
        Mnemonic::Punpckhqdq | Mnemonic::Unpckhpd => unpack(a, b, 8, true),
        Mnemonic::Movhlps => (a >> 64 << 64) | (b >> 64),
        Mnemonic::Packsswb => pack(a, b, 2, -128, 127),
        Mnemonic::Packssdw => pack(a, b, 4, -32768, 32767),
        Mnemonic::Packuswb => pack(a, b, 2, 0, 255),
        Mnemonic::Packusdw => pack(a, b, 4, 0, 65535),
        Mnemonic::Pabsb => lanes(b, 0, 1, |x, _| sign_extend(x, 1).unsigned_abs()),
        Mnemonic::Pabsw => lanes(b, 0, 2, |x, _| sign_extend(x, 2).unsigned_abs()),
        Mnemonic::Pabsd => lanes(b, 0, 4, |x, _| sign_extend(x, 4).unsigned_abs()),
        Mnemonic::Psignb => signed(1, |x, y| x * y.signum()),
        Mnemonic::Psignw => signed(2, |x, y| x * y.signum()),
        Mnemonic::Psignd => signed(4, |x, y| x * y.signum()),
        Mnemonic::Pmuldq => lanes(a, b, 8, |x, y| {
            sign_extend(x, 4).wrapping_mul(sign_extend(y, 4)) as u64
        }),
        Mnemonic::Pmulhrsw => signed(2, |x, y| (((x * y) >> 14) + 1) >> 1),
        Mnemonic::Pmaddubsw => lanes(a, b, 2, |x, y| {
            let part = |s: u32| (x >> s & 0xFF) as i64 * sign_extend(y >> s, 1);
            (part(0) + part(8)).clamp(-32768, 32767) as u64
        }),
        Mnemonic::Phaddw => pairs(a, b, 2, u64::wrapping_add),
        Mnemonic::Phaddd => pairs(a, b, 4, u64::wrapping_add),
        Mnemonic::Phsubw => pairs(a, b, 2, u64::wrapping_sub),
        Mnemonic::Phsubd => pairs(a, b, 4, u64::wrapping_sub),
        Mnemonic::Haddps => pairs(a, b, 4, |x, y| f32_op(x, y, |x, y| x + y)),
        Mnemonic::Haddpd => pairs(a, b, 8, |x, y| f64_op(x, y, |x, y| x + y)),
        Mnemonic::Hsubps => pairs(a, b, 4, |x, y| f32_op(x, y, |x, y| x - y)),
        Mnemonic::Hsubpd => pairs(a, b, 8, |x, y| f64_op(x, y, |x, y| x - y)),
        Mnemonic::Pshufb => lanes(b, 0, 1, |i, _| {
            if i & 0x80 != 0 {
                0
            } else {
                lane(a, i as usize & 15, 1)
            }
        }),
        _ => return None,
    })
}

/// `old` with its lowest lane replaced.
pub(crate) fn low(old: u128, value: u64, size: usize) -> u128 {
    (old & !u128::from(mask(size))) | u128::from(value & mask(size))
}

/// The lowest lane as a number.
pub(crate) fn float(v: u128, single: bool) -> f64 {
    if single {
        f64::from(f32::from_bits(v as u32))
    } else {
        f64::from_bits(v as u64)
    }
}

/// A number as the bits of a lane.
pub(crate) fn bits(x: f64, single: bool) -> u64 {
    if single {
        u64::from((x as f32).to_bits())
    } else {
        x.to_bits()
    }
}

fn is_single(m: Mnemonic) -> bool {
    matches!(
        m,
        Mnemonic::Cmpss
            | Mnemonic::Cmpps
            | Mnemonic::Roundss
            | Mnemonic::Roundps
            | Mnemonic::Dpps
            | Mnemonic::Addsubps
            | Mnemonic::Shufps
            | Mnemonic::Blendps
            | Mnemonic::Blendvps
    )
}

/// ROUNDPS and its relatives. Bit 2 asks for the thread's rounding mode, which is to
/// nearest unless a program changes it.
fn round(x: f64, how: u8) -> f64 {
    match how & 7 {
        1 => x.floor(),
        2 => x.ceil(),
        3 => x.trunc(),
        _ => x.round_ties_even(),
    }
}

/// How PMOVSX and PMOVZX widen: lane size before and after, and whether the sign goes along.
pub(crate) fn widening(m: Mnemonic) -> Option<(usize, usize, bool)> {
    Some(match m {
        Mnemonic::Pmovsxbw => (1, 2, true),
        Mnemonic::Pmovsxbd => (1, 4, true),
        Mnemonic::Pmovsxbq => (1, 8, true),
        Mnemonic::Pmovsxwd => (2, 4, true),
        Mnemonic::Pmovsxwq => (2, 8, true),
        Mnemonic::Pmovsxdq => (4, 8, true),
        Mnemonic::Pmovzxbw => (1, 2, false),
        Mnemonic::Pmovzxbd => (1, 4, false),
        Mnemonic::Pmovzxbq => (1, 8, false),
        Mnemonic::Pmovzxwd => (2, 4, false),
        Mnemonic::Pmovzxwq => (2, 8, false),
        Mnemonic::Pmovzxdq => (4, 8, false),
        _ => return None,
    })
}

/// Lanes of `b` where the lane of `pick` has its top bit set, of `a` elsewhere.
pub(crate) fn choose(a: u128, b: u128, pick: u128, size: usize) -> u128 {
    let from_b = lanes(pick, 0, size, |x, _| {
        if x & sign_bit(size) != 0 {
            u64::MAX
        } else {
            0
        }
    });
    a & !from_b | b & from_b
}

/// The result of an instruction that reads the vectors `a` (its destination) and `b` (its
/// source) and an immediate, and writes one vector. Instructions with a single source read
/// `b`. `None` when `m` is not such an instruction.
#[allow(clippy::too_many_lines)] // one arm per instruction family
pub(crate) fn combine(m: Mnemonic, a: u128, b: u128, imm: u8) -> Option<u128> {
    if let Some((op, shape)) = float_kind(m) {
        let size = shape.lane_size();
        return Some(match shape {
            Shape::Ps | Shape::Pd => lanes(a, b, size, |x, y| float_apply(op, size, x, y)),
            Shape::Ss | Shape::Sd => low(
                a,
                float_apply(op, size, lane(a, 0, size), lane(b, 0, size)),
                size,
            ),
        });
    }
    if let Some(r) = vector_op(m, a, b) {
        return Some(r);
    }
    if let Some((from, to, signed)) = widening(m) {
        return Some((0..16 / to).fold(0, |out, i| {
            let x = lane(b, i, from);
            let x = if signed {
                sign_extend(x, from) as u64 & mask(to)
            } else {
                x
            };
            out | u128::from(x) << (i * to * 8)
        }));
    }
    let single = is_single(m);
    let size = if single { 4 } else { 8 };
    let order = usize::from(imm);
    let number = |x: u64| float(u128::from(x), single);
    Some(match m {
        Mnemonic::Shufps | Mnemonic::Pshufd | Mnemonic::Shufpd => {
            let first = if m == Mnemonic::Pshufd { b } else { a };
            let (size, count, width) = if m == Mnemonic::Shufpd {
                (8, 2, 1)
            } else {
                (4, 4, 2)
            };
            (0..count).fold(0, |out, i| {
                let from = if i < count / 2 { first } else { b };
                let pick = order >> (i * width) & (count - 1);
                out | u128::from(lane(from, pick, size)) << (i * size * 8)
            })
        }
        Mnemonic::Pshuflw | Mnemonic::Pshufhw => {
            let base = if m == Mnemonic::Pshufhw { 4 } else { 0 };
            let kept = b & !(u128::from(u64::MAX) << (base * 16));
            (0..4).fold(kept, |out, i| {
                let x = lane(b, base + (order >> (i * 2) & 3), 2);
                out | u128::from(x) << ((base + i) * 16)
            })
        }
        Mnemonic::Palignr => match u32::from(imm) {
            0 => b,
            n @ 1..=15 => b >> (n * 8) | a << (128 - n * 8),
            n @ 16..=31 => a >> ((n - 16) * 8),
            _ => 0,
        },
        Mnemonic::Cmpss | Mnemonic::Cmpsd | Mnemonic::Cmpps | Mnemonic::Cmppd => {
            let hit = |x: u64, y: u64| {
                if float_compare(imm, number(x), number(y)) {
                    mask(size)
                } else {
                    0
                }
            };
            if matches!(m, Mnemonic::Cmpps | Mnemonic::Cmppd) {
                lanes(a, b, size, hit)
            } else {
                low(a, hit(lane(a, 0, size), lane(b, 0, size)), size)
            }
        }
        Mnemonic::Roundps | Mnemonic::Roundpd => {
            lanes(b, 0, size, |x, _| bits(round(number(x), imm), single))
        }
        Mnemonic::Roundss | Mnemonic::Roundsd => {
            low(a, bits(round(number(lane(b, 0, size)), imm), single), size)
        }
        // The CPU answers these four with about 12 correct bits, which differ by model.
        Mnemonic::Rcpps => lanes(b, 0, 4, |x, _| f32_op(x, 0, |x, _| 1.0 / x)),
        Mnemonic::Rcpss => low(a, f32_op(lane(b, 0, 4), 0, |x, _| 1.0 / x), 4),
        Mnemonic::Rsqrtps => lanes(b, 0, 4, |x, _| f32_op(x, 0, |x, _| 1.0 / x.sqrt())),
        Mnemonic::Rsqrtss => low(a, f32_op(lane(b, 0, 4), 0, |x, _| 1.0 / x.sqrt()), 4),
        Mnemonic::Dpps | Mnemonic::Dppd => {
            let count = 16 / size;
            let picked = |i: usize| {
                if order >> (4 + i) & 1 == 0 {
                    0.0
                } else {
                    number(bits(
                        number(lane(a, i, size)) * number(lane(b, i, size)),
                        single,
                    ))
                }
            };
            // The CPU adds neighbours first, and rounds each sum.
            let round = |x: f64| number(bits(x, single));
            let sum = if single {
                round(round(picked(0) + picked(1)) + round(picked(2) + picked(3)))
            } else {
                picked(0) + picked(1)
            };
            (0..count)
                .filter(|i| order >> i & 1 != 0)
                .fold(0, |out, i| {
                    out | u128::from(bits(sum, single)) << (i * size * 8)
                })
        }
        Mnemonic::Addsubps | Mnemonic::Addsubpd => (0..16 / size).fold(0, |out, i| {
            let (x, y) = (number(lane(a, i, size)), number(lane(b, i, size)));
            let r = if i % 2 == 0 { x - y } else { x + y };
            out | u128::from(bits(r, single)) << (i * size * 8)
        }),
        Mnemonic::Blendps | Mnemonic::Blendpd | Mnemonic::Pblendw => {
            let size = if m == Mnemonic::Pblendw { 2 } else { size };
            (0..16 / size).fold(0, |out, i| {
                let from = if order >> i & 1 != 0 { b } else { a };
                out | u128::from(lane(from, i, size)) << (i * size * 8)
            })
        }
        Mnemonic::Insertps => {
            let x = lane(b, order >> 6, 4);
            let to = order >> 4 & 3;
            (0..4).filter(|i| order >> i & 1 == 0).fold(0, |out, i| {
                let v = if i == to { x } else { lane(a, i, 4) };
                out | u128::from(v) << (i * 32)
            })
        }
        Mnemonic::Movddup => b << 64 | b & u128::from(u64::MAX),
        Mnemonic::Movsldup => {
            (0..4).fold(0, |out, i| out | u128::from(lane(b, i & !1, 4)) << (i * 32))
        }
        Mnemonic::Movshdup => {
            (0..4).fold(0, |out, i| out | u128::from(lane(b, i | 1, 4)) << (i * 32))
        }
        Mnemonic::Cvtss2sd => low(a, float(b, true).to_bits(), 8),
        Mnemonic::Cvtsd2ss => low(a, bits(float(b, false), true), 4),
        Mnemonic::Cvtdq2ps => lanes(b, 0, 4, |x, _| {
            u64::from((sign_extend(x, 4) as f32).to_bits())
        }),
        Mnemonic::Cvtdq2pd => {
            let part = |i| u128::from((sign_extend(lane(b, i, 4), 4) as f64).to_bits());
            part(0) | part(1) << 64
        }
        Mnemonic::Cvtps2pd => {
            let part = |i| u128::from(float(u128::from(lane(b, i, 4)), true).to_bits());
            part(0) | part(1) << 64
        }
        Mnemonic::Cvtpd2ps => {
            let part = |i| u128::from(bits(f64::from_bits(lane(b, i, 8)), true));
            part(0) | part(1) << 32
        }
        Mnemonic::Cvttps2dq => lanes(b, 0, 4, |x, _| {
            to_int(float(u128::from(x), true).trunc(), 4)
        }),
        Mnemonic::Cvtps2dq => lanes(b, 0, 4, |x, _| {
            to_int(float(u128::from(x), true).round_ties_even(), 4)
        }),
        Mnemonic::Cvttpd2dq | Mnemonic::Cvtpd2dq => {
            let part = |i| {
                let x = f64::from_bits(lane(b, i, 8));
                let x = if m == Mnemonic::Cvttpd2dq {
                    x.trunc()
                } else {
                    x.round_ties_even()
                };
                u128::from(to_int(x, 4))
            };
            part(0) | part(1) << 32
        }
        _ => return None,
    })
}
