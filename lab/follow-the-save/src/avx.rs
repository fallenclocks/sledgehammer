//! AVX, AVX2 and FMA: the instructions of `simd.rs` with a separate destination and twice
//! the width, and the few that have no SSE form.
//!
//! A 256-bit register is two halves here. Nearly every AVX instruction works on each half
//! by itself, so [`simd::combine`] answers it one half at a time. What crosses the middle
//! is spelled out below.

use iced_x86::{Instruction, Mnemonic, OpKind, Register};

use crate::cpu::{Cpu, Memory, Step, Stop};
use crate::simd::{self, choose, lane, lanes, mask, sign_bit, sign_extend};

/// A 256-bit value, low half first.
type Wide = [u128; 2];

macro_rules! sse_forms {
    ($($avx:ident => $sse:ident,)*) => {
        /// The SSE instruction that computes the same on 128 bits.
        pub(crate) fn sse_form(m: Mnemonic) -> Option<Mnemonic> {
            Some(match m {
                $(Mnemonic::$avx => Mnemonic::$sse,)*
                _ => return None,
            })
        }
    };
}

#[rustfmt::skip]
sse_forms! {
    Vaddss => Addss,
    Vaddsd => Addsd,
    Vaddps => Addps,
    Vaddpd => Addpd,
    Vsubss => Subss,
    Vsubsd => Subsd,
    Vsubps => Subps,
    Vsubpd => Subpd,
    Vmulss => Mulss,
    Vmulsd => Mulsd,
    Vmulps => Mulps,
    Vmulpd => Mulpd,
    Vdivss => Divss,
    Vdivsd => Divsd,
    Vdivps => Divps,
    Vdivpd => Divpd,
    Vminss => Minss,
    Vminsd => Minsd,
    Vminps => Minps,
    Vminpd => Minpd,
    Vmaxss => Maxss,
    Vmaxsd => Maxsd,
    Vmaxps => Maxps,
    Vmaxpd => Maxpd,
    Vsqrtss => Sqrtss,
    Vsqrtsd => Sqrtsd,
    Vsqrtps => Sqrtps,
    Vsqrtpd => Sqrtpd,
    Vpand => Pand,
    Vandps => Andps,
    Vandpd => Andpd,
    Vpandn => Pandn,
    Vandnps => Andnps,
    Vandnpd => Andnpd,
    Vpor => Por,
    Vorps => Orps,
    Vorpd => Orpd,
    Vpxor => Pxor,
    Vxorps => Xorps,
    Vxorpd => Xorpd,
    Vpaddb => Paddb,
    Vpaddw => Paddw,
    Vpaddd => Paddd,
    Vpaddq => Paddq,
    Vpsubb => Psubb,
    Vpsubw => Psubw,
    Vpsubd => Psubd,
    Vpsubq => Psubq,
    Vpaddsb => Paddsb,
    Vpaddsw => Paddsw,
    Vpsubsb => Psubsb,
    Vpsubsw => Psubsw,
    Vpaddusb => Paddusb,
    Vpaddusw => Paddusw,
    Vpsubusb => Psubusb,
    Vpsubusw => Psubusw,
    Vpcmpeqb => Pcmpeqb,
    Vpcmpeqw => Pcmpeqw,
    Vpcmpeqd => Pcmpeqd,
    Vpcmpeqq => Pcmpeqq,
    Vpcmpgtb => Pcmpgtb,
    Vpcmpgtw => Pcmpgtw,
    Vpcmpgtd => Pcmpgtd,
    Vpcmpgtq => Pcmpgtq,
    Vpmullw => Pmullw,
    Vpmulld => Pmulld,
    Vpmulhw => Pmulhw,
    Vpmulhuw => Pmulhuw,
    Vpmuludq => Pmuludq,
    Vpmuldq => Pmuldq,
    Vpmaddwd => Pmaddwd,
    Vpmaddubsw => Pmaddubsw,
    Vpmulhrsw => Pmulhrsw,
    Vpsadbw => Psadbw,
    Vpavgb => Pavgb,
    Vpavgw => Pavgw,
    Vpminub => Pminub,
    Vpmaxub => Pmaxub,
    Vpminuw => Pminuw,
    Vpmaxuw => Pmaxuw,
    Vpminud => Pminud,
    Vpmaxud => Pmaxud,
    Vpminsb => Pminsb,
    Vpmaxsb => Pmaxsb,
    Vpminsw => Pminsw,
    Vpmaxsw => Pmaxsw,
    Vpminsd => Pminsd,
    Vpmaxsd => Pmaxsd,
    Vpsllw => Psllw,
    Vpslld => Pslld,
    Vpsllq => Psllq,
    Vpsrlw => Psrlw,
    Vpsrld => Psrld,
    Vpsrlq => Psrlq,
    Vpsraw => Psraw,
    Vpsrad => Psrad,
    Vpslldq => Pslldq,
    Vpsrldq => Psrldq,
    Vpunpcklbw => Punpcklbw,
    Vpunpcklwd => Punpcklwd,
    Vpunpckldq => Punpckldq,
    Vunpcklps => Unpcklps,
    Vpunpcklqdq => Punpcklqdq,
    Vunpcklpd => Unpcklpd,
    Vpunpckhbw => Punpckhbw,
    Vpunpckhwd => Punpckhwd,
    Vpunpckhdq => Punpckhdq,
    Vunpckhps => Unpckhps,
    Vpunpckhqdq => Punpckhqdq,
    Vunpckhpd => Unpckhpd,
    Vmovlhps => Movlhps,
    Vmovhlps => Movhlps,
    Vpacksswb => Packsswb,
    Vpackssdw => Packssdw,
    Vpackuswb => Packuswb,
    Vpackusdw => Packusdw,
    Vpabsb => Pabsb,
    Vpabsw => Pabsw,
    Vpabsd => Pabsd,
    Vpsignb => Psignb,
    Vpsignw => Psignw,
    Vpsignd => Psignd,
    Vphaddw => Phaddw,
    Vphaddd => Phaddd,
    Vphsubw => Phsubw,
    Vphsubd => Phsubd,
    Vhaddps => Haddps,
    Vhaddpd => Haddpd,
    Vhsubps => Hsubps,
    Vhsubpd => Hsubpd,
    Vpshufb => Pshufb,
    Vpmovsxbw => Pmovsxbw,
    Vpmovsxbd => Pmovsxbd,
    Vpmovsxbq => Pmovsxbq,
    Vpmovsxwd => Pmovsxwd,
    Vpmovsxwq => Pmovsxwq,
    Vpmovsxdq => Pmovsxdq,
    Vpmovzxbw => Pmovzxbw,
    Vpmovzxbd => Pmovzxbd,
    Vpmovzxbq => Pmovzxbq,
    Vpmovzxwd => Pmovzxwd,
    Vpmovzxwq => Pmovzxwq,
    Vpmovzxdq => Pmovzxdq,
    Vshufps => Shufps,
    Vpshufd => Pshufd,
    Vshufpd => Shufpd,
    Vpshuflw => Pshuflw,
    Vpshufhw => Pshufhw,
    Vpalignr => Palignr,
    Vcmpss => Cmpss,
    Vcmpsd => Cmpsd,
    Vcmpps => Cmpps,
    Vcmppd => Cmppd,
    Vroundps => Roundps,
    Vroundpd => Roundpd,
    Vroundss => Roundss,
    Vroundsd => Roundsd,
    Vrcpps => Rcpps,
    Vrcpss => Rcpss,
    Vrsqrtps => Rsqrtps,
    Vrsqrtss => Rsqrtss,
    Vdpps => Dpps,
    Vdppd => Dppd,
    Vaddsubps => Addsubps,
    Vaddsubpd => Addsubpd,
    Vblendps => Blendps,
    Vblendpd => Blendpd,
    Vpblendw => Pblendw,
    Vinsertps => Insertps,
    Vmovddup => Movddup,
    Vmovsldup => Movsldup,
    Vmovshdup => Movshdup,
    Vcvtss2sd => Cvtss2sd,
    Vcvtsd2ss => Cvtsd2ss,
    Vcvtdq2ps => Cvtdq2ps,
    Vcvtdq2pd => Cvtdq2pd,
    Vcvtps2pd => Cvtps2pd,
    Vcvtpd2ps => Cvtpd2ps,
    Vcvttps2dq => Cvttps2dq,
    Vcvtps2dq => Cvtps2dq,
    Vcvttpd2dq => Cvttpd2dq,
    Vcvtpd2dq => Cvtpd2dq,
}

/// How a fused multiply-add uses its three operands: which two are multiplied, whether the
/// product and the sum's other part change sign, and the lanes.
struct Fused {
    order: Order,
    negate_product: bool,
    negate_other: bool,
    size: usize,
    scalar: bool,
}

/// The digits of the mnemonic: operands 1 and 3 times each other plus 2, and so on.
#[derive(Clone, Copy)]
enum Order {
    O132,
    O213,
    O231,
}

macro_rules! fused_forms {
    ($($name:ident: $order:ident $np:literal $no:literal $size:literal $scalar:literal,)*) => {
        fn fused(m: Mnemonic) -> Option<Fused> {
            Some(match m {
                $(Mnemonic::$name => Fused {
                    order: Order::$order,
                    negate_product: $np,
                    negate_other: $no,
                    size: $size,
                    scalar: $scalar,
                },)*
                _ => return None,
            })
        }
    };
}

#[rustfmt::skip]
fused_forms! {
    Vfmadd132ss: O132 false false 4 true,
    Vfmadd132sd: O132 false false 8 true,
    Vfmadd132ps: O132 false false 4 false,
    Vfmadd132pd: O132 false false 8 false,
    Vfmadd213ss: O213 false false 4 true,
    Vfmadd213sd: O213 false false 8 true,
    Vfmadd213ps: O213 false false 4 false,
    Vfmadd213pd: O213 false false 8 false,
    Vfmadd231ss: O231 false false 4 true,
    Vfmadd231sd: O231 false false 8 true,
    Vfmadd231ps: O231 false false 4 false,
    Vfmadd231pd: O231 false false 8 false,
    Vfmsub132ss: O132 false true 4 true,
    Vfmsub132sd: O132 false true 8 true,
    Vfmsub132ps: O132 false true 4 false,
    Vfmsub132pd: O132 false true 8 false,
    Vfmsub213ss: O213 false true 4 true,
    Vfmsub213sd: O213 false true 8 true,
    Vfmsub213ps: O213 false true 4 false,
    Vfmsub213pd: O213 false true 8 false,
    Vfmsub231ss: O231 false true 4 true,
    Vfmsub231sd: O231 false true 8 true,
    Vfmsub231ps: O231 false true 4 false,
    Vfmsub231pd: O231 false true 8 false,
    Vfnmadd132ss: O132 true false 4 true,
    Vfnmadd132sd: O132 true false 8 true,
    Vfnmadd132ps: O132 true false 4 false,
    Vfnmadd132pd: O132 true false 8 false,
    Vfnmadd213ss: O213 true false 4 true,
    Vfnmadd213sd: O213 true false 8 true,
    Vfnmadd213ps: O213 true false 4 false,
    Vfnmadd213pd: O213 true false 8 false,
    Vfnmadd231ss: O231 true false 4 true,
    Vfnmadd231sd: O231 true false 8 true,
    Vfnmadd231ps: O231 true false 4 false,
    Vfnmadd231pd: O231 true false 8 false,
    Vfnmsub132ss: O132 true true 4 true,
    Vfnmsub132sd: O132 true true 8 true,
    Vfnmsub132ps: O132 true true 4 false,
    Vfnmsub132pd: O132 true true 8 false,
    Vfnmsub213ss: O213 true true 4 true,
    Vfnmsub213sd: O213 true true 8 true,
    Vfnmsub213ps: O213 true true 4 false,
    Vfnmsub213pd: O213 true true 8 false,
    Vfnmsub231ss: O231 true true 4 true,
    Vfnmsub231sd: O231 true true 8 true,
    Vfnmsub231ps: O231 true true 4 false,
    Vfnmsub231pd: O231 true true 8 false,
}

impl Fused {
    fn apply(&self, first: u128, second: u128, third: u128) -> u128 {
        let size = self.size;
        let one = |i: usize| {
            let (x, y, z) = (
                lane(first, i, size),
                lane(second, i, size),
                lane(third, i, size),
            );
            let (mut p, q, mut other) = match self.order {
                Order::O132 => (x, z, y),
                Order::O213 => (y, x, z),
                Order::O231 => (y, z, x),
            };
            if self.negate_product {
                p ^= sign_bit(size);
            }
            if self.negate_other {
                other ^= sign_bit(size);
            }
            if size == 4 {
                let f = |v: u64| f32::from_bits(v as u32);
                u64::from(f(p).mul_add(f(q), f(other)).to_bits())
            } else {
                let f = f64::from_bits;
                f(p).mul_add(f(q), f(other)).to_bits()
            }
        };
        if self.scalar {
            return simd::low(first, one(0), size);
        }
        (0..16 / size).fold(0, |out, i| out | u128::from(one(i)) << (i * size * 8))
    }
}

/// Lane `i` of a 256-bit value.
fn wide_lane(v: Wide, i: usize, size: usize) -> u64 {
    lane(v[i * size / 16], i % (16 / size), size)
}

/// Builds a 256-bit value lane by lane.
fn build(size: usize, mut f: impl FnMut(usize) -> u64) -> Wide {
    let mut out = [0; 2];
    for i in 0..32 / size {
        out[i * size / 16] |= u128::from(f(i) & mask(size)) << (i % (16 / size) * size * 8);
    }
    out
}

fn is_shift(m: Mnemonic) -> bool {
    matches!(
        m,
        Mnemonic::Psllw
            | Mnemonic::Pslld
            | Mnemonic::Psllq
            | Mnemonic::Psrlw
            | Mnemonic::Psrld
            | Mnemonic::Psrlq
            | Mnemonic::Psraw
            | Mnemonic::Psrad
            | Mnemonic::Pslldq
            | Mnemonic::Psrldq
    )
}

/// Bytes in a lane of a fused multiply-add, and whether it works on the lowest lane alone.
pub(crate) fn fused_lanes(m: Mnemonic) -> Option<(usize, bool)> {
    fused(m).map(|f| (f.size, f.scalar))
}

impl Cpu {
    fn load_wide<M: Memory>(&self, ins: &Instruction, op: u32, mem: &mut M) -> Step<Wide> {
        if ins.op_kind(op) == OpKind::Register {
            let register = ins.op_register(op);
            if register.is_ymm() {
                let n = register.number();
                return Ok([self.xmm[n], self.ymm_high[n]]);
            }
            return Ok([self.load(ins, op, mem)?, 0]);
        }
        if ins.op_kind(op) == OpKind::Memory && ins.memory_size().size() == 32 {
            let at = self.address(ins, op, mem)?;
            let low = mem.read(at, 16).ok_or(Stop::Fault)?;
            let high = mem.read(at.wrapping_add(16), 16).ok_or(Stop::Fault)?;
            return Ok([low, high]);
        }
        Ok([self.load(ins, op, mem)?, 0])
    }

    /// Writes a vector destination. In a register the bits above it become zero.
    fn store_wide<M: Memory>(
        &mut self,
        ins: &Instruction,
        op: u32,
        value: Wide,
        mem: &mut M,
    ) -> Step {
        if ins.op_kind(op) == OpKind::Register {
            let register = ins.op_register(op);
            if register.is_ymm() || register.is_xmm() {
                let n = register.number();
                self.xmm[n] = value[0];
                self.ymm_high[n] = if register.is_ymm() { value[1] } else { 0 };
                return Ok(());
            }
            return self.store(ins, op, value[0], mem);
        }
        if ins.op_kind(op) == OpKind::Memory && ins.memory_size().size() == 32 {
            let at = self.address(ins, op, mem)?;
            mem.write(at, 16, value[0]).ok_or(Stop::Fault)?;
            return mem
                .write(at.wrapping_add(16), 16, value[1])
                .ok_or(Stop::Fault);
        }
        self.store(ins, op, value[0], mem)
    }

    /// One VEX-encoded vector instruction.
    pub(crate) fn avx<M: Memory>(&mut self, ins: &Instruction, mem: &mut M) -> Step {
        let m = ins.mnemonic();
        if m == Mnemonic::Vzeroupper || m == Mnemonic::Vzeroall {
            self.ymm_high = [0; 16];
            if m == Mnemonic::Vzeroall {
                self.xmm = [0; 16];
            }
            return Ok(());
        }
        let count = ins.op_count();
        if count < 2 {
            return Err(Stop::Unsupported);
        }
        if let Some(f) = fused(m) {
            let (x, y) = (self.load_wide(ins, 0, mem)?, self.load_wide(ins, 1, mem)?);
            let z = self.load_wide(ins, 2, mem)?;
            let r = [f.apply(x[0], y[0], z[0]), f.apply(x[1], y[1], z[1])];
            return self.store_wide(ins, 0, r, mem);
        }
        match sse_form(m) {
            Some(form) => {
                let r = self.combine_wide(ins, form, mem)?;
                self.store_wide(ins, 0, r, mem)
            }
            None => self.avx_only(ins, mem),
        }
    }

    fn combine_wide<M: Memory>(
        &self,
        ins: &Instruction,
        form: Mnemonic,
        mem: &mut M,
    ) -> Step<Wide> {
        let last = ins.op_count() - 1;
        let has_imm = ins.op_kind(last) == OpKind::Immediate8;
        let mut imm = if has_imm { ins.immediate8() } else { 0 };
        let vectors = last - u32::from(has_imm);
        let (a, b) = if is_shift(form) {
            // One count for both halves: an immediate, or the low half of a register.
            let by = if has_imm {
                u128::from(imm)
            } else {
                self.load_wide(ins, 2, mem)?[0]
            };
            (self.load_wide(ins, 1, mem)?, [by; 2])
        } else if vectors == 1 {
            ([0; 2], self.load_wide(ins, 1, mem)?)
        } else {
            (self.load_wide(ins, 1, mem)?, self.load_wide(ins, 2, mem)?)
        };
        let wide_result = ins.op0_register().is_ymm();
        // These widen: each half of the result comes from a part of the source's low half.
        let step = match form {
            Mnemonic::Cvtdq2pd | Mnemonic::Cvtps2pd => Some(64),
            _ => simd::widening(form).map(|(from, to, _)| 128 * from / to),
        };
        let one =
            |a: u128, b: u128, imm: u8| simd::combine(form, a, b, imm).ok_or(Stop::Unsupported);
        if let Some(step) = step {
            return Ok([
                one(0, b[0], 0)?,
                if wide_result {
                    one(0, b[0] >> step, 0)?
                } else {
                    0
                },
            ]);
        }
        // These narrow: two halves become one.
        if matches!(
            form,
            Mnemonic::Cvtpd2ps | Mnemonic::Cvttpd2dq | Mnemonic::Cvtpd2dq
        ) {
            return Ok([one(0, b[0], 0)? | one(0, b[1], 0)? << 64, 0]);
        }
        if form == Mnemonic::Insertps && ins.op_kind(2) == OpKind::Memory {
            imm &= 0x3F;
        }
        let low = one(a[0], b[0], imm)?;
        if !wide_result {
            return Ok([low, 0]);
        }
        // Where the immediate has bits for every lane, the high half has its own.
        let high_imm = match form {
            Mnemonic::Shufpd | Mnemonic::Blendpd => imm >> 2,
            Mnemonic::Blendps => imm >> 4,
            _ => imm,
        };
        Ok([low, one(a[1], b[1], high_imm)?])
    }

    /// The instructions without an SSE form, and the ones that move data.
    #[allow(clippy::too_many_lines)] // one arm per instruction family
    fn avx_only<M: Memory>(&mut self, ins: &Instruction, mem: &mut M) -> Step {
        let m = ins.mnemonic();
        let last = ins.op_count() - 1;
        let to_register = ins.op_kind(0) == OpKind::Register;
        let imm = if ins.op_kind(last) == OpKind::Immediate8 {
            usize::from(ins.immediate8())
        } else {
            0
        };
        let r = match m {
            Mnemonic::Vmovaps
            | Mnemonic::Vmovapd
            | Mnemonic::Vmovups
            | Mnemonic::Vmovupd
            | Mnemonic::Vmovdqa
            | Mnemonic::Vmovdqu
            | Mnemonic::Vlddqu
            | Mnemonic::Vmovntps
            | Mnemonic::Vmovntpd
            | Mnemonic::Vmovntdq
            | Mnemonic::Vmovntdqa => self.load_wide(ins, 1, mem)?,
            Mnemonic::Vmovd | Mnemonic::Vmovq => {
                let size = if m == Mnemonic::Vmovd { 4 } else { 8 };
                [self.load(ins, 1, mem)? & u128::from(mask(size)), 0]
            }
            Mnemonic::Vmovss | Mnemonic::Vmovsd => {
                let size = if m == Mnemonic::Vmovss { 4 } else { 8 };
                let v = self.load(ins, last, mem)? as u64 & mask(size);
                if last == 2 {
                    [simd::low(self.load(ins, 1, mem)?, v, size), 0]
                } else {
                    [u128::from(v), 0]
                }
            }
            Mnemonic::Vmovlps | Mnemonic::Vmovlpd | Mnemonic::Vmovhps | Mnemonic::Vmovhpd => {
                let high = matches!(m, Mnemonic::Vmovhps | Mnemonic::Vmovhpd);
                let old = self.load(ins, 1, mem)?;
                if to_register {
                    let v = self.load(ins, 2, mem)? & u128::from(u64::MAX);
                    if high {
                        [old & u128::from(u64::MAX) | v << 64, 0]
                    } else {
                        [simd::low(old, v as u64, 8), 0]
                    }
                } else {
                    [
                        if high {
                            old >> 64
                        } else {
                            old & u128::from(u64::MAX)
                        },
                        0,
                    ]
                }
            }
            Mnemonic::Vmovmskps | Mnemonic::Vmovmskpd | Mnemonic::Vpmovmskb => {
                let size = match m {
                    Mnemonic::Vmovmskps => 4,
                    Mnemonic::Vmovmskpd => 8,
                    _ => 1,
                };
                let v = self.load_wide(ins, 1, mem)?;
                let bits = (0..32 / size)
                    .filter(|&i| wide_lane(v, i, size) & sign_bit(size) != 0)
                    .fold(0, |bits, i| bits | 1u128 << i);
                [bits, 0]
            }
            Mnemonic::Vucomiss | Mnemonic::Vucomisd | Mnemonic::Vcomiss | Mnemonic::Vcomisd => {
                let single = matches!(m, Mnemonic::Vucomiss | Mnemonic::Vcomiss);
                let (a, b) = (self.load(ins, 0, mem)?, self.load(ins, 1, mem)?);
                self.compare_floats(simd::float(a, single), simd::float(b, single));
                return Ok(());
            }
            Mnemonic::Vptest | Mnemonic::Vtestps | Mnemonic::Vtestpd => {
                let signs = match m {
                    Mnemonic::Vtestps => lanes(0, 0, 4, |_, _| sign_bit(4)),
                    Mnemonic::Vtestpd => lanes(0, 0, 8, |_, _| sign_bit(8)),
                    _ => u128::MAX,
                };
                let (a, b) = (self.load_wide(ins, 0, mem)?, self.load_wide(ins, 1, mem)?);
                self.logic_flags(1, 8);
                self.pf = false;
                self.zf = (a[0] & b[0] | a[1] & b[1]) & signs == 0;
                self.cf = (!a[0] & b[0] | !a[1] & b[1]) & signs == 0;
                return Ok(());
            }
            Mnemonic::Vcvtsi2ss | Mnemonic::Vcvtsi2sd => {
                let old = self.load(ins, 1, mem)?;
                let v = sign_extend(self.load(ins, 2, mem)? as u64, Self::op_size(ins, 2));
                if m == Mnemonic::Vcvtsi2ss {
                    [simd::low(old, u64::from((v as f32).to_bits()), 4), 0]
                } else {
                    [simd::low(old, (v as f64).to_bits(), 8), 0]
                }
            }
            Mnemonic::Vcvttss2si
            | Mnemonic::Vcvttsd2si
            | Mnemonic::Vcvtss2si
            | Mnemonic::Vcvtsd2si => {
                let single = matches!(m, Mnemonic::Vcvttss2si | Mnemonic::Vcvtss2si);
                let x = simd::float(self.load(ins, 1, mem)?, single);
                let x = if matches!(m, Mnemonic::Vcvttss2si | Mnemonic::Vcvttsd2si) {
                    x.trunc()
                } else {
                    x.round_ties_even()
                };
                [u128::from(simd::to_int(x, Self::op_size(ins, 0))), 0]
            }
            Mnemonic::Vpinsrb | Mnemonic::Vpinsrw | Mnemonic::Vpinsrd | Mnemonic::Vpinsrq => {
                let size = match m {
                    Mnemonic::Vpinsrb => 1,
                    Mnemonic::Vpinsrw => 2,
                    Mnemonic::Vpinsrd => 4,
                    _ => 8,
                };
                let at = imm % (16 / size) * size * 8;
                let x = self.load(ins, 2, mem)? & u128::from(mask(size));
                let old = self.load(ins, 1, mem)?;
                [old & !(u128::from(mask(size)) << at) | x << at, 0]
            }
            Mnemonic::Vpextrb
            | Mnemonic::Vpextrw
            | Mnemonic::Vpextrd
            | Mnemonic::Vpextrq
            | Mnemonic::Vextractps => {
                let size = match m {
                    Mnemonic::Vpextrb => 1,
                    Mnemonic::Vpextrw => 2,
                    Mnemonic::Vpextrq => 8,
                    _ => 4,
                };
                let v = self.load(ins, 1, mem)?;
                [u128::from(lane(v, imm % (16 / size), size)), 0]
            }
            Mnemonic::Vbroadcastss
            | Mnemonic::Vbroadcastsd
            | Mnemonic::Vpbroadcastb
            | Mnemonic::Vpbroadcastw
            | Mnemonic::Vpbroadcastd
            | Mnemonic::Vpbroadcastq => {
                let size = match m {
                    Mnemonic::Vpbroadcastb => 1,
                    Mnemonic::Vpbroadcastw => 2,
                    Mnemonic::Vbroadcastss | Mnemonic::Vpbroadcastd => 4,
                    _ => 8,
                };
                let x = self.load(ins, 1, mem)? as u64;
                build(size, |_| x)
            }
            Mnemonic::Vbroadcastf128 | Mnemonic::Vbroadcasti128 => [self.load(ins, 1, mem)?; 2],
            Mnemonic::Vinsertf128 | Mnemonic::Vinserti128 => {
                let mut r = self.load_wide(ins, 1, mem)?;
                r[imm & 1] = self.load(ins, 2, mem)?;
                r
            }
            Mnemonic::Vextractf128 | Mnemonic::Vextracti128 => {
                [self.load_wide(ins, 1, mem)?[imm & 1], 0]
            }
            Mnemonic::Vperm2f128 | Mnemonic::Vperm2i128 => {
                let (a, b) = (self.load_wide(ins, 1, mem)?, self.load_wide(ins, 2, mem)?);
                [imm, imm >> 4].map(|pick| match pick & 0xB {
                    0 => a[0],
                    1 => a[1],
                    2 => b[0],
                    3 => b[1],
                    _ => 0,
                })
            }
            Mnemonic::Vpermq | Mnemonic::Vpermpd => {
                let v = self.load_wide(ins, 1, mem)?;
                build(8, |i| wide_lane(v, imm >> (i * 2) & 3, 8))
            }
            Mnemonic::Vpermd | Mnemonic::Vpermps => {
                let (pick, v) = (self.load_wide(ins, 1, mem)?, self.load_wide(ins, 2, mem)?);
                build(4, |i| wide_lane(v, wide_lane(pick, i, 4) as usize & 7, 4))
            }
            Mnemonic::Vpermilps | Mnemonic::Vpermilpd => {
                let size = if m == Mnemonic::Vpermilps { 4 } else { 8 };
                let v = self.load_wide(ins, 1, mem)?;
                let by_imm = ins.op_kind(2) == OpKind::Immediate8;
                let pick = if by_imm {
                    [0; 2]
                } else {
                    self.load_wide(ins, 2, mem)?
                };
                build(size, |i| {
                    let which = match (by_imm, size) {
                        (true, 4) => imm >> (i % 4 * 2) & 3,
                        (true, _) => imm >> i & 1,
                        (false, 4) => wide_lane(pick, i, 4) as usize & 3,
                        (false, _) => wide_lane(pick, i, 8) as usize >> 1 & 1,
                    };
                    lane(v[i * size / 16], which, size)
                })
            }
            Mnemonic::Vblendvps | Mnemonic::Vblendvpd | Mnemonic::Vpblendvb => {
                let size = match m {
                    Mnemonic::Vblendvps => 4,
                    Mnemonic::Vblendvpd => 8,
                    _ => 1,
                };
                let (a, b) = (self.load_wide(ins, 1, mem)?, self.load_wide(ins, 2, mem)?);
                let pick = self.load_wide(ins, 3, mem)?;
                [
                    choose(a[0], b[0], pick[0], size),
                    choose(a[1], b[1], pick[1], size),
                ]
            }
            Mnemonic::Vpblendd => {
                let (a, b) = (self.load_wide(ins, 1, mem)?, self.load_wide(ins, 2, mem)?);
                build(4, |i| {
                    wide_lane(if imm >> i & 1 == 0 { a } else { b }, i, 4)
                })
            }
            Mnemonic::Vpsllvd
            | Mnemonic::Vpsllvq
            | Mnemonic::Vpsrlvd
            | Mnemonic::Vpsrlvq
            | Mnemonic::Vpsravd => {
                let size = if matches!(m, Mnemonic::Vpsllvq | Mnemonic::Vpsrlvq) {
                    8
                } else {
                    4
                };
                let (v, by) = (self.load_wide(ins, 1, mem)?, self.load_wide(ins, 2, mem)?);
                build(size, |i| {
                    let (x, n) = (wide_lane(v, i, size), wide_lane(by, i, size));
                    let top = size as u64 * 8;
                    match m {
                        Mnemonic::Vpsravd => (sign_extend(x, 4) >> n.min(31)) as u64,
                        _ if n >= top => 0,
                        Mnemonic::Vpsllvd | Mnemonic::Vpsllvq => x << n,
                        _ => x >> n,
                    }
                })
            }
            Mnemonic::Vmaskmovps
            | Mnemonic::Vmaskmovpd
            | Mnemonic::Vpmaskmovd
            | Mnemonic::Vpmaskmovq => return self.masked_move(ins, mem),
            _ => return Err(Stop::Unsupported),
        };
        self.store_wide(ins, 0, r, mem)
    }

    /// VMASKMOVPS and its relatives touch only the lanes whose mask has its top bit set.
    fn masked_move<M: Memory>(&mut self, ins: &Instruction, mem: &mut M) -> Step {
        let size = if matches!(ins.mnemonic(), Mnemonic::Vmaskmovps | Mnemonic::Vpmaskmovd) {
            4
        } else {
            8
        };
        let pick = self.load_wide(ins, 1, mem)?;
        let loads = ins.op_kind(0) == OpKind::Register;
        let register = if loads {
            ins.op0_register()
        } else {
            ins.op2_register()
        };
        let lanes = Self::lane_count(register, size);
        let at = self.address(ins, if loads { 2 } else { 0 }, mem)?;
        let chosen = |i: &usize| wide_lane(pick, *i, size) & sign_bit(size) != 0;
        let place = |i: usize| at.wrapping_add((i * size) as u64);
        if loads {
            let mut r = [0; 2];
            for i in (0..lanes).filter(chosen) {
                let x = mem.read(place(i), size).ok_or(Stop::Fault)?;
                r[i * size / 16] |= x << (i % (16 / size) * size * 8);
            }
            return self.store_wide(ins, 0, r, mem);
        }
        let v = self.load_wide(ins, 2, mem)?;
        for i in (0..lanes).filter(chosen) {
            mem.write(place(i), size, u128::from(wide_lane(v, i, size)))
                .ok_or(Stop::Fault)?;
        }
        Ok(())
    }

    fn lane_count(register: Register, size: usize) -> usize {
        if register.is_ymm() {
            32 / size
        } else {
            16 / size
        }
    }
}
