//! A small x86-64 interpreter for running one function of a file on disk.
//!
//! It covers the integer, SSE and SSE2 instructions compilers emit by default, and the
//! common later ones. Anything else ends the run ([`Stop::Unsupported`]). It never runs
//! native code: every register, flag and byte of memory is data here.
//!
//! Known gaps, all of which end a run early or cost one recorded value: no AVX, no x87,
//! no exceptions (a fault is a stop), and the auxiliary carry flag is not kept.

use iced_x86::{Code, ConditionCode, Instruction, Mnemonic, OpKind, Register};

/// Why a run cannot go on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Stop {
    /// A read or write outside every known region, or a division fault.
    Fault,
    /// An instruction this interpreter does not know.
    Unsupported,
}

type Step<T = ()> = Result<T, Stop>;

/// Memory as the interpreted function sees it. Sizes are 1 to 16 bytes.
pub(super) trait Memory {
    fn read(&mut self, address: u64, size: usize) -> Option<u128>;
    fn write(&mut self, address: u64, size: usize, value: u128) -> Option<()>;
    /// Base address the GS segment stands for.
    fn gs_base(&self) -> u64;
}

#[derive(Debug, Clone, Default)]
pub(super) struct Cpu {
    /// RAX, RCX, RDX, RBX, RSP, RBP, RSI, RDI, R8 to R15.
    pub(super) gpr: [u64; 16],
    pub(super) xmm: [u128; 16],
    pub(super) rip: u64,
    cf: bool,
    pf: bool,
    zf: bool,
    sf: bool,
    of: bool,
    df: bool,
}

pub(super) const RAX: usize = 0;
pub(super) const RCX: usize = 1;
pub(super) const RDX: usize = 2;
pub(super) const RSP: usize = 4;
const RBP: usize = 5;
const RSI: usize = 6;
const RDI: usize = 7;
pub(super) const R8: usize = 8;
pub(super) const R9: usize = 9;

fn mask(size: usize) -> u64 {
    if size >= 8 {
        u64::MAX
    } else {
        (1 << (size * 8)) - 1
    }
}

fn sign_bit(size: usize) -> u64 {
    1 << (size * 8 - 1)
}

fn sign_extend(value: u64, size: usize) -> i64 {
    let shift = 64 - size * 8;
    ((value << shift) as i64) >> shift
}

/// Applies `f` to every `size`-byte lane of two vectors.
fn lanes(a: u128, b: u128, size: usize, mut f: impl FnMut(u64, u64) -> u64) -> u128 {
    let m = mask(size);
    let mut out = 0;
    for i in 0..16 / size {
        let at = i * size * 8;
        let lane = f((a >> at) as u64 & m, (b >> at) as u64 & m) & m;
        out |= u128::from(lane) << at;
    }
    out
}

fn lane(v: u128, index: usize, size: usize) -> u64 {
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

/// The predicate of CMPPS and its relatives, on already widened values.
fn float_compare(predicate: u8, x: f64, y: f64) -> bool {
    let unordered = x.is_nan() || y.is_nan();
    let plain = match predicate & 3 {
        0 => x == y,
        1 => x < y,
        2 => x <= y,
        _ => unordered,
    };
    plain != (predicate & 4 != 0)
}

/// Float to integer as the CPU does it: out of range gives the smallest integer.
fn to_int(x: f64, size: usize) -> u64 {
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

impl Cpu {
    fn gpr_slot(register: Register) -> Step<(usize, u32)> {
        Ok(match register {
            Register::AH => (0, 8),
            Register::CH => (1, 8),
            Register::DH => (2, 8),
            Register::BH => (3, 8),
            r if r.is_gpr() => (r.full_register().number(), 0),
            _ => return Err(Stop::Unsupported),
        })
    }

    fn register(&self, register: Register) -> Step<u128> {
        if register.is_xmm() {
            return Ok(self.xmm[register.number()]);
        }
        let (i, shift) = Self::gpr_slot(register)?;
        Ok(u128::from(self.gpr[i] >> shift & mask(register.size())))
    }

    /// Writes a general register: 32-bit writes clear the upper half, narrower ones keep
    /// the rest.
    fn set_register(&mut self, register: Register, value: u128) -> Step {
        if register.is_xmm() {
            self.xmm[register.number()] = value;
            return Ok(());
        }
        let (i, shift) = Self::gpr_slot(register)?;
        let size = register.size();
        let value = value as u64;
        self.gpr[i] = match size {
            8 => value,
            4 => value & mask(4),
            _ => (self.gpr[i] & !(mask(size) << shift)) | ((value & mask(size)) << shift),
        };
        Ok(())
    }

    fn address<M: Memory>(&self, ins: &Instruction, op: u32, mem: &M) -> Step<u64> {
        ins.virtual_address(op, 0, |register, _, _| match register {
            Register::GS => Some(mem.gs_base()),
            r if r.is_segment_register() => Some(0),
            r => Self::gpr_slot(r)
                .ok()
                .map(|(i, _)| self.gpr[i] & mask(r.size())),
        })
        .ok_or(Stop::Unsupported)
    }

    fn op_size(ins: &Instruction, op: u32) -> usize {
        match ins.op_kind(op) {
            OpKind::Register => ins.op_register(op).size(),
            OpKind::Memory => ins.memory_size().size(),
            _ => 8,
        }
    }

    fn load<M: Memory>(&self, ins: &Instruction, op: u32, mem: &mut M) -> Step<u128> {
        match ins.op_kind(op) {
            OpKind::Register => self.register(ins.op_register(op)),
            OpKind::Memory => {
                let size = ins.memory_size().size();
                if !(1..=16).contains(&size) {
                    return Err(Stop::Unsupported);
                }
                let at = self.address(ins, op, mem)?;
                mem.read(at, size).ok_or(Stop::Fault)
            }
            _ => ins
                .try_immediate(op)
                .map(u128::from)
                .map_err(|_| Stop::Unsupported),
        }
    }

    fn store<M: Memory>(&mut self, ins: &Instruction, op: u32, value: u128, mem: &mut M) -> Step {
        match ins.op_kind(op) {
            OpKind::Register => self.set_register(ins.op_register(op), value),
            OpKind::Memory => {
                let at = self.address(ins, op, mem)?;
                mem.write(at, ins.memory_size().size(), value)
                    .ok_or(Stop::Fault)
            }
            _ => Err(Stop::Unsupported),
        }
    }

    pub(super) fn push<M: Memory>(&mut self, value: u64, mem: &mut M) -> Step {
        self.gpr[RSP] = self.gpr[RSP].wrapping_sub(8);
        mem.write(self.gpr[RSP], 8, u128::from(value))
            .ok_or(Stop::Fault)
    }

    pub(super) fn pop<M: Memory>(&mut self, mem: &mut M) -> Step<u64> {
        let value = mem.read(self.gpr[RSP], 8).ok_or(Stop::Fault)? as u64;
        self.gpr[RSP] = self.gpr[RSP].wrapping_add(8);
        Ok(value)
    }

    fn flags_of(&mut self, result: u64, size: usize) {
        let r = result & mask(size);
        self.zf = r == 0;
        self.sf = r & sign_bit(size) != 0;
        self.pf = (r as u8).count_ones().is_multiple_of(2);
    }

    fn logic_flags(&mut self, result: u64, size: usize) {
        self.flags_of(result, size);
        self.cf = false;
        self.of = false;
    }

    fn add(&mut self, a: u64, b: u64, carry: bool, size: usize) -> u64 {
        let wide = u128::from(a & mask(size)) + u128::from(b & mask(size)) + u128::from(carry);
        let r = wide as u64 & mask(size);
        self.flags_of(r, size);
        self.cf = wide >> (size * 8) != 0;
        self.of = (a ^ r) & (b ^ r) & sign_bit(size) != 0;
        r
    }

    fn sub(&mut self, a: u64, b: u64, borrow: bool, size: usize) -> u64 {
        let (a, b) = (a & mask(size), b & mask(size));
        let r = a.wrapping_sub(b).wrapping_sub(u64::from(borrow)) & mask(size);
        self.flags_of(r, size);
        self.cf = u128::from(a) < u128::from(b) + u128::from(borrow);
        self.of = (a ^ b) & (a ^ r) & sign_bit(size) != 0;
        r
    }

    fn condition(&self, code: ConditionCode) -> bool {
        match code {
            ConditionCode::None => true,
            ConditionCode::o => self.of,
            ConditionCode::no => !self.of,
            ConditionCode::b => self.cf,
            ConditionCode::ae => !self.cf,
            ConditionCode::e => self.zf,
            ConditionCode::ne => !self.zf,
            ConditionCode::be => self.cf || self.zf,
            ConditionCode::a => !self.cf && !self.zf,
            ConditionCode::s => self.sf,
            ConditionCode::ns => !self.sf,
            ConditionCode::p => self.pf,
            ConditionCode::np => !self.pf,
            ConditionCode::l => self.sf != self.of,
            ConditionCode::ge => self.sf == self.of,
            ConditionCode::le => self.zf || self.sf != self.of,
            ConditionCode::g => !self.zf && self.sf == self.of,
        }
    }

    /// Runs one instruction, or one round of a repeated string instruction.
    pub(super) fn step<M: Memory>(&mut self, ins: &Instruction, mem: &mut M) -> Step {
        let next = ins.next_ip();
        self.rip = next;
        let m = ins.mnemonic();
        if ins.is_string_instruction() {
            return self.string(ins, mem);
        }
        if ins.is_jcc_short_or_near() {
            if self.condition(ins.condition_code()) {
                self.rip = ins.near_branch_target();
            }
            return Ok(());
        }
        if ins.condition_code() != ConditionCode::None {
            return self.conditional(ins, mem);
        }
        match m {
            Mnemonic::Mov | Mnemonic::Movnti => {
                let v = self.load(ins, 1, mem)?;
                self.store(ins, 0, v, mem)
            }
            Mnemonic::Movzx => {
                let v = self.load(ins, 1, mem)?;
                self.store(ins, 0, v, mem)
            }
            Mnemonic::Movsx | Mnemonic::Movsxd => {
                let v = self.load(ins, 1, mem)? as u64;
                let v = sign_extend(v, Self::op_size(ins, 1)) as u64;
                self.store(ins, 0, u128::from(v), mem)
            }
            Mnemonic::Lea => {
                let at = self.address(ins, 1, mem)?;
                self.store(ins, 0, u128::from(at), mem)
            }
            Mnemonic::Push => {
                if ins.stack_pointer_increment() != -8 {
                    return Err(Stop::Unsupported);
                }
                let v = self.load(ins, 0, mem)? as u64;
                self.push(v, mem)
            }
            Mnemonic::Pop => {
                if ins.stack_pointer_increment() != 8 {
                    return Err(Stop::Unsupported);
                }
                let v = self.pop(mem)?;
                self.store(ins, 0, u128::from(v), mem)
            }
            Mnemonic::Leave => {
                self.gpr[RSP] = self.gpr[RBP];
                self.gpr[RBP] = self.pop(mem)?;
                Ok(())
            }
            Mnemonic::Call => {
                let to = self.branch_target(ins, mem)?;
                self.push(next, mem)?;
                self.rip = to;
                Ok(())
            }
            Mnemonic::Jmp => {
                self.rip = self.branch_target(ins, mem)?;
                Ok(())
            }
            Mnemonic::Ret => {
                self.rip = self.pop(mem)?;
                if ins.op_count() == 1 {
                    self.gpr[RSP] = self.gpr[RSP].wrapping_add(u64::from(ins.immediate16()));
                }
                Ok(())
            }
            Mnemonic::Nop
            | Mnemonic::Endbr64
            | Mnemonic::Pause
            | Mnemonic::Mfence
            | Mnemonic::Lfence
            | Mnemonic::Sfence
            | Mnemonic::Prefetchnta
            | Mnemonic::Prefetcht0
            | Mnemonic::Prefetcht1
            | Mnemonic::Prefetcht2
            | Mnemonic::Prefetchw => Ok(()),
            Mnemonic::Cld => {
                self.df = false;
                Ok(())
            }
            Mnemonic::Std => {
                self.df = true;
                Ok(())
            }
            Mnemonic::Clc => {
                self.cf = false;
                Ok(())
            }
            Mnemonic::Stc => {
                self.cf = true;
                Ok(())
            }
            Mnemonic::Cmc => {
                self.cf = !self.cf;
                Ok(())
            }
            Mnemonic::Cbw => self.widen(1, 2),
            Mnemonic::Cwde => self.widen(2, 4),
            Mnemonic::Cdqe => self.widen(4, 8),
            Mnemonic::Cwd => self.spread_sign(Register::DX, 2),
            Mnemonic::Cdq => self.spread_sign(Register::EDX, 4),
            Mnemonic::Cqo => self.spread_sign(Register::RDX, 8),
            _ if ins.op_count() > 0 && Self::is_integer(ins) => self.integer(ins, mem),
            _ => self.vector(ins, mem),
        }
    }

    /// Whether every operand that is a register is a general one.
    fn is_integer(ins: &Instruction) -> bool {
        (0..ins.op_count())
            .all(|i| ins.op_kind(i) != OpKind::Register || ins.op_register(i).is_gpr())
    }

    fn widen(&mut self, from: usize, to: usize) -> Step {
        let v = sign_extend(self.gpr[RAX], from) as u64;
        self.gpr[RAX] = match to {
            2 => (self.gpr[RAX] & !mask(2)) | (v & mask(2)),
            _ => v & mask(to),
        };
        Ok(())
    }

    fn spread_sign(&mut self, high: Register, size: usize) -> Step {
        let v = (sign_extend(self.gpr[RAX], size) >> 63) as u64;
        self.set_register(high, u128::from(v))
    }

    fn branch_target<M: Memory>(&self, ins: &Instruction, mem: &mut M) -> Step<u64> {
        match ins.op_kind(0) {
            OpKind::NearBranch64 => Ok(ins.near_branch64()),
            // A far pointer also names a segment.
            OpKind::Register | OpKind::Memory if Self::op_size(ins, 0) == 8 => {
                Ok(self.load(ins, 0, mem)? as u64)
            }
            _ => Err(Stop::Unsupported),
        }
    }

    fn conditional<M: Memory>(&mut self, ins: &Instruction, mem: &mut M) -> Step {
        let yes = self.condition(ins.condition_code());
        if ins.op_count() == 1 {
            // SETcc
            return self.store(ins, 0, u128::from(yes), mem);
        }
        // CMOVcc reads its source and clears the upper half either way.
        let v = self.load(ins, 1, mem)?;
        let v = if yes { v } else { self.load(ins, 0, mem)? };
        self.store(ins, 0, v, mem)
    }

    fn integer<M: Memory>(&mut self, ins: &Instruction, mem: &mut M) -> Step {
        let m = ins.mnemonic();
        let size = Self::op_size(ins, 0);
        let bits = size as u32 * 8;
        // Two-operand forms that read both sides.
        let mut pair =
            |cpu: &Self| Ok((cpu.load(ins, 0, mem)? as u64, cpu.load(ins, 1, mem)? as u64));
        let result = match m {
            Mnemonic::Add => {
                let (a, b) = pair(self)?;
                self.add(a, b, false, size)
            }
            Mnemonic::Adc => {
                let (a, b) = pair(self)?;
                self.add(a, b, self.cf, size)
            }
            Mnemonic::Sub => {
                let (a, b) = pair(self)?;
                self.sub(a, b, false, size)
            }
            Mnemonic::Sbb => {
                let (a, b) = pair(self)?;
                self.sub(a, b, self.cf, size)
            }
            Mnemonic::Cmp => {
                let (a, b) = pair(self)?;
                self.sub(a, b, false, size);
                return Ok(());
            }
            Mnemonic::Test => {
                let (a, b) = pair(self)?;
                self.logic_flags(a & b, size);
                return Ok(());
            }
            Mnemonic::And | Mnemonic::Or | Mnemonic::Xor => {
                let (a, b) = pair(self)?;
                let r = match m {
                    Mnemonic::And => a & b,
                    Mnemonic::Or => a | b,
                    _ => a ^ b,
                };
                self.logic_flags(r, size);
                r
            }
            Mnemonic::Not => !(self.load(ins, 0, mem)? as u64),
            Mnemonic::Neg => {
                let a = self.load(ins, 0, mem)? as u64;
                self.sub(0, a, false, size)
            }
            Mnemonic::Inc | Mnemonic::Dec => {
                let a = self.load(ins, 0, mem)? as u64;
                let carry = self.cf;
                let r = if m == Mnemonic::Inc {
                    self.add(a, 1, false, size)
                } else {
                    self.sub(a, 1, false, size)
                };
                self.cf = carry;
                r
            }
            Mnemonic::Shl
            | Mnemonic::Sal
            | Mnemonic::Shr
            | Mnemonic::Sar
            | Mnemonic::Rol
            | Mnemonic::Ror => {
                let (a, n) = pair(self)?;
                let n = n as u32 & if size == 8 { 63 } else { 31 };
                if n == 0 {
                    a
                } else {
                    self.shift(m, a & mask(size), n, size)
                }
            }
            Mnemonic::Shld | Mnemonic::Shrd => {
                let (a, b) = pair(self)?;
                let n = self.load(ins, 2, mem)? as u32 & if size == 8 { 63 } else { 31 };
                if size < 4 {
                    return Err(Stop::Unsupported);
                }
                if n == 0 {
                    a
                } else {
                    let (r, carry) = if m == Mnemonic::Shld {
                        (a << n | b >> (bits - n), a >> (bits - n) & 1)
                    } else {
                        (a >> n | b << (bits - n), a >> (n - 1) & 1)
                    };
                    self.flags_of(r, size);
                    self.cf = carry != 0;
                    self.of = (a ^ r) & sign_bit(size) != 0;
                    r
                }
            }
            Mnemonic::Imul if ins.op_count() > 1 => {
                let last = ins.op_count() - 1;
                let a = self.load(ins, last - 1, mem)? as u64;
                let b = self.load(ins, last, mem)? as u64;
                let wide = i128::from(sign_extend(a, size)) * i128::from(sign_extend(b, size));
                let r = wide as u64;
                self.flags_of(r, size);
                self.cf = i128::from(sign_extend(r, size)) != wide;
                self.of = self.cf;
                r
            }
            Mnemonic::Imul | Mnemonic::Mul => return self.multiply(ins, mem),
            Mnemonic::Div | Mnemonic::Idiv => return self.divide(ins, mem),
            Mnemonic::Bt | Mnemonic::Bts | Mnemonic::Btr | Mnemonic::Btc => {
                return self.bit_test(ins, mem)
            }
            Mnemonic::Bsf | Mnemonic::Bsr => {
                let b = self.load(ins, 1, mem)? as u64;
                self.flags_of(b, size);
                if b == 0 {
                    return Ok(());
                }
                u64::from(if m == Mnemonic::Bsf {
                    b.trailing_zeros()
                } else {
                    63 - b.leading_zeros()
                })
            }
            Mnemonic::Tzcnt | Mnemonic::Lzcnt | Mnemonic::Popcnt => {
                let b = self.load(ins, 1, mem)? as u64;
                let r = match m {
                    Mnemonic::Tzcnt => b.trailing_zeros().min(bits),
                    Mnemonic::Lzcnt => b.leading_zeros() + bits - 64,
                    _ => b.count_ones(),
                };
                self.logic_flags(u64::from(r), size);
                if m == Mnemonic::Popcnt {
                    self.zf = b == 0;
                } else {
                    self.cf = b == 0;
                }
                u64::from(r)
            }
            Mnemonic::Bswap => {
                let a = self.load(ins, 0, mem)? as u64;
                a.swap_bytes() >> (64 - bits)
            }
            Mnemonic::Andn => {
                let (a, b) = (self.load(ins, 1, mem)?, self.load(ins, 2, mem)?);
                let r = (!a & b) as u64;
                self.logic_flags(r, size);
                r
            }
            Mnemonic::Shlx | Mnemonic::Shrx | Mnemonic::Sarx | Mnemonic::Rorx => {
                let a = self.load(ins, 1, mem)? as u64;
                let n = self.load(ins, 2, mem)? as u32 & (bits - 1);
                match m {
                    Mnemonic::Shlx => a << n,
                    Mnemonic::Shrx => a >> n,
                    Mnemonic::Sarx => (sign_extend(a, size) >> n) as u64,
                    _ if n == 0 => a,
                    _ => a >> n | a << (bits - n),
                }
            }
            Mnemonic::Xchg | Mnemonic::Xadd => {
                let (a, b) = pair(self)?;
                let kept = if m == Mnemonic::Xadd {
                    self.add(a, b, false, size)
                } else {
                    b
                };
                // Memory first, so that a fault leaves the registers alone.
                if ins.op_kind(0) == OpKind::Memory {
                    self.store(ins, 0, u128::from(kept), mem)?;
                    return self.store(ins, 1, u128::from(a), mem);
                }
                self.store(ins, 1, u128::from(a), mem)?;
                kept
            }
            Mnemonic::Cmpxchg => {
                let (a, b) = pair(self)?;
                let expected = self.gpr[RAX];
                self.sub(expected, a, false, size);
                if !self.zf {
                    let low = match size {
                        1 => Register::AL,
                        2 => Register::AX,
                        4 => Register::EAX,
                        _ => Register::RAX,
                    };
                    return self.set_register(low, u128::from(a));
                }
                b
            }
            _ => return Err(Stop::Unsupported),
        };
        self.store(ins, 0, u128::from(result & mask(size)), mem)
    }

    fn shift(&mut self, m: Mnemonic, a: u64, n: u32, size: usize) -> u64 {
        let bits = size as u32 * 8;
        let wide = u128::from(a);
        let sign = sign_bit(size);
        match m {
            Mnemonic::Shl | Mnemonic::Sal => {
                let r = (wide << n) as u64 & mask(size);
                self.flags_of(r, size);
                self.cf = wide << n >> bits & 1 != 0;
                self.of = (r & sign != 0) != self.cf;
                r
            }
            Mnemonic::Shr => {
                let r = a >> n;
                self.flags_of(r, size);
                self.cf = a >> (n - 1) & 1 != 0;
                self.of = a & sign != 0;
                r
            }
            Mnemonic::Sar => {
                let s = sign_extend(a, size);
                let r = (s >> n) as u64 & mask(size);
                self.flags_of(r, size);
                self.cf = s >> (n - 1) & 1 != 0;
                self.of = false;
                r
            }
            _ => {
                let left = if m == Mnemonic::Rol {
                    n % bits
                } else {
                    (bits - n % bits) % bits
                };
                let r = ((wide << left) | (wide >> (bits - left))) as u64 & mask(size);
                if m == Mnemonic::Rol {
                    self.cf = r & 1 != 0;
                    self.of = (r & sign != 0) != self.cf;
                } else {
                    self.cf = r & sign != 0;
                    self.of = self.cf != (r & (sign >> 1) != 0);
                }
                r
            }
        }
    }

    fn multiply<M: Memory>(&mut self, ins: &Instruction, mem: &mut M) -> Step {
        let size = Self::op_size(ins, 0);
        let b = self.load(ins, 0, mem)? as u64;
        let a = self.gpr[RAX] & mask(size);
        let signed = ins.mnemonic() == Mnemonic::Imul;
        let wide = if signed {
            (i128::from(sign_extend(a, size)) * i128::from(sign_extend(b, size))) as u128
        } else {
            u128::from(a) * u128::from(b)
        };
        let low = wide as u64 & mask(size);
        self.flags_of(low, size);
        self.cf = if signed {
            i128::from(sign_extend(low, size)) as u128 != wide
        } else {
            wide >> (size * 8) != 0
        };
        self.of = self.cf;
        self.set_wide(size, low, (wide >> (size * 8)) as u64 & mask(size))
    }

    /// Writes a double-width result to AX, DX:AX, EDX:EAX or RDX:RAX.
    fn set_wide(&mut self, size: usize, low: u64, high: u64) -> Step {
        let (l, h) = match size {
            1 => (Register::AL, Register::AH),
            2 => (Register::AX, Register::DX),
            4 => (Register::EAX, Register::EDX),
            _ => (Register::RAX, Register::RDX),
        };
        self.set_register(l, u128::from(low))?;
        self.set_register(h, u128::from(high))
    }

    fn divide<M: Memory>(&mut self, ins: &Instruction, mem: &mut M) -> Step {
        let size = Self::op_size(ins, 0);
        let bits = size * 8;
        let by = self.load(ins, 0, mem)? as u64;
        if by == 0 {
            return Err(Stop::Fault);
        }
        let high = if size == 1 {
            self.gpr[RAX] >> 8 & 0xFF
        } else {
            self.gpr[RDX] & mask(size)
        };
        let whole = u128::from(high) << bits | u128::from(self.gpr[RAX] & mask(size));
        let (q, r) = if ins.mnemonic() == Mnemonic::Div {
            let by = u128::from(by);
            let q = whole / by;
            if q >> bits != 0 {
                return Err(Stop::Fault);
            }
            (q as u64, (whole % by) as u64)
        } else {
            let unused = 128 - 2 * bits as u32;
            let whole = (whole << unused) as i128 >> unused;
            let by = i128::from(sign_extend(by, size));
            let q = whole.checked_div(by).ok_or(Stop::Fault)?;
            if i128::from(sign_extend(q as u64, size)) != q {
                return Err(Stop::Fault);
            }
            (q as u64, (whole % by) as u64)
        };
        self.set_wide(size, q & mask(size), r & mask(size))
    }

    fn bit_test<M: Memory>(&mut self, ins: &Instruction, mem: &mut M) -> Step {
        let size = Self::op_size(ins, 0);
        let bits = size as u64 * 8;
        let index = self.load(ins, 1, mem)? as u64;
        let bit = index & (bits - 1);
        // A register index into memory may name a bit outside the operand.
        let at = if ins.op_kind(0) == OpKind::Memory {
            let mut at = self.address(ins, 0, mem)?;
            if ins.op_kind(1) == OpKind::Register {
                let words = sign_extend(index, size).div_euclid(bits as i64);
                at = at.wrapping_add((words * size as i64) as u64);
            }
            Some(at)
        } else {
            None
        };
        let value = match at {
            Some(at) => mem.read(at, size).ok_or(Stop::Fault)? as u64,
            None => self.load(ins, 0, mem)? as u64,
        };
        self.cf = value >> bit & 1 != 0;
        let changed = match ins.mnemonic() {
            Mnemonic::Bts => value | 1 << bit,
            Mnemonic::Btr => value & !(1 << bit),
            Mnemonic::Btc => value ^ 1 << bit,
            _ => return Ok(()),
        };
        match at {
            Some(at) => mem.write(at, size, u128::from(changed)).ok_or(Stop::Fault),
            None => self.store(ins, 0, u128::from(changed), mem),
        }
    }

    /// One round of a string instruction. A repeated one stays on itself until done.
    fn string<M: Memory>(&mut self, ins: &Instruction, mem: &mut M) -> Step {
        let repeated = ins.has_rep_prefix() || ins.has_repne_prefix();
        if repeated && self.gpr[RCX] == 0 {
            return Ok(());
        }
        let size = ins.memory_size().size();
        let step = if self.df {
            (size as u64).wrapping_neg()
        } else {
            size as u64
        };
        let read = |mem: &mut M, at| Ok(mem.read(at, size).ok_or(Stop::Fault)? as u64);
        let (si, di) = (self.gpr[RSI], self.gpr[RDI]);
        let mut compares = false;
        match ins.mnemonic() {
            Mnemonic::Movsb | Mnemonic::Movsw | Mnemonic::Movsd | Mnemonic::Movsq => {
                let v = read(mem, si)?;
                mem.write(di, size, u128::from(v)).ok_or(Stop::Fault)?;
                self.gpr[RSI] = si.wrapping_add(step);
                self.gpr[RDI] = di.wrapping_add(step);
            }
            Mnemonic::Stosb | Mnemonic::Stosw | Mnemonic::Stosd | Mnemonic::Stosq => {
                let v = self.gpr[RAX] & mask(size);
                mem.write(di, size, u128::from(v)).ok_or(Stop::Fault)?;
                self.gpr[RDI] = di.wrapping_add(step);
            }
            Mnemonic::Lodsb | Mnemonic::Lodsw | Mnemonic::Lodsd | Mnemonic::Lodsq => {
                let v = read(mem, si)?;
                self.set_register(ins.op_register(0), u128::from(v))?;
                self.gpr[RSI] = si.wrapping_add(step);
            }
            Mnemonic::Scasb | Mnemonic::Scasw | Mnemonic::Scasd | Mnemonic::Scasq => {
                let v = read(mem, di)?;
                self.sub(self.gpr[RAX], v, false, size);
                self.gpr[RDI] = di.wrapping_add(step);
                compares = true;
            }
            Mnemonic::Cmpsb | Mnemonic::Cmpsw | Mnemonic::Cmpsd | Mnemonic::Cmpsq => {
                let (a, b) = (read(mem, si)?, read(mem, di)?);
                self.sub(a, b, false, size);
                self.gpr[RSI] = si.wrapping_add(step);
                self.gpr[RDI] = di.wrapping_add(step);
                compares = true;
            }
            _ => return Err(Stop::Unsupported),
        }
        if repeated {
            self.gpr[RCX] -= 1;
            let ended = compares && self.zf == ins.has_repne_prefix();
            if self.gpr[RCX] != 0 && !ended {
                self.rip = ins.ip();
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)] // one arm per instruction family
    fn vector<M: Memory>(&mut self, ins: &Instruction, mem: &mut M) -> Step {
        let m = ins.mnemonic();
        if let Some((op, shape)) = float_kind(m) {
            let b = self.load(ins, 1, mem)?;
            let a = self.load(ins, 0, mem)?;
            let size = shape.lane_size();
            let r = match shape {
                Shape::Ps | Shape::Pd => lanes(a, b, size, |x, y| float_apply(op, size, x, y)),
                Shape::Ss | Shape::Sd => Self::low(
                    a,
                    float_apply(op, size, lane(a, 0, size), lane(b, 0, size)),
                    size,
                ),
            };
            return self.store(ins, 0, r, mem);
        }
        // Whatever takes two whole vectors, or a vector and a shift count.
        if ins.op_count() == 2 && ins.op_kind(0) == OpKind::Register && ins.op0_register().is_xmm()
        {
            let known = vector_op(m, 0, 0).is_some();
            if known {
                let a = self.load(ins, 0, mem)?;
                let b = self.load(ins, 1, mem)?;
                let r = vector_op(m, a, b).ok_or(Stop::Unsupported)?;
                return self.store(ins, 0, r, mem);
            }
        }
        match m {
            Mnemonic::Movaps
            | Mnemonic::Movapd
            | Mnemonic::Movups
            | Mnemonic::Movupd
            | Mnemonic::Movdqa
            | Mnemonic::Movdqu
            | Mnemonic::Lddqu
            | Mnemonic::Movntps
            | Mnemonic::Movntdq
            | Mnemonic::Movd
            | Mnemonic::Movq => {
                let v = self.load(ins, 1, mem)?;
                // The narrow forms clear the rest of a vector and truncate one.
                let size = match m {
                    Mnemonic::Movd => 4,
                    Mnemonic::Movq => 8,
                    _ => 16,
                };
                let v = if size < 16 {
                    v & u128::from(mask(size))
                } else {
                    v
                };
                if ins.op_kind(0) == OpKind::Register && ins.op0_register().is_mm() {
                    return Err(Stop::Unsupported);
                }
                self.store(ins, 0, v, mem)
            }
            Mnemonic::Movss | Mnemonic::Movsd => {
                let size = if m == Mnemonic::Movss { 4 } else { 8 };
                let v = self.load(ins, 1, mem)? as u64 & mask(size);
                let both = ins.op_kind(0) == OpKind::Register && ins.op_kind(1) == OpKind::Register;
                let r = if both {
                    Self::low(self.load(ins, 0, mem)?, v, size)
                } else {
                    u128::from(v)
                };
                self.store(ins, 0, r, mem)
            }
            Mnemonic::Movlps | Mnemonic::Movlpd | Mnemonic::Movhps | Mnemonic::Movhpd => {
                let high = matches!(m, Mnemonic::Movhps | Mnemonic::Movhpd);
                if ins.op_kind(0) == OpKind::Memory {
                    let v = self.load(ins, 1, mem)?;
                    let v = if high {
                        v >> 64
                    } else {
                        v & u128::from(u64::MAX)
                    };
                    return self.store(ins, 0, v, mem);
                }
                let v = self.load(ins, 1, mem)?;
                let old = self.load(ins, 0, mem)?;
                let r = if high {
                    (old & u128::from(u64::MAX)) | v << 64
                } else {
                    Self::low(old, v as u64, 8)
                };
                self.store(ins, 0, r, mem)
            }
            Mnemonic::Movmskps | Mnemonic::Movmskpd | Mnemonic::Pmovmskb => {
                let size = match m {
                    Mnemonic::Movmskps => 4,
                    Mnemonic::Movmskpd => 8,
                    _ => 1,
                };
                let v = self.load(ins, 1, mem)?;
                let bits = (0..16 / size)
                    .filter(|&i| lane(v, i, size) & sign_bit(size) != 0)
                    .fold(0, |bits, i| bits | 1u128 << i);
                self.store(ins, 0, bits, mem)
            }
            Mnemonic::Ucomiss | Mnemonic::Ucomisd | Mnemonic::Comiss | Mnemonic::Comisd => {
                let single = matches!(m, Mnemonic::Ucomiss | Mnemonic::Comiss);
                let a = Self::float(self.load(ins, 0, mem)?, single);
                let b = Self::float(self.load(ins, 1, mem)?, single);
                let unordered = a.is_nan() || b.is_nan();
                self.zf = unordered || a == b;
                self.pf = unordered;
                self.cf = unordered || a < b;
                self.sf = false;
                self.of = false;
                Ok(())
            }
            Mnemonic::Ptest => {
                let (a, b) = (self.load(ins, 0, mem)?, self.load(ins, 1, mem)?);
                self.logic_flags(1, 8);
                self.zf = a & b == 0;
                self.cf = !a & b == 0;
                self.pf = false;
                Ok(())
            }
            Mnemonic::Shufps | Mnemonic::Pshufd | Mnemonic::Shufpd => {
                let order = ins.immediate8() as usize;
                let b = self.load(ins, 1, mem)?;
                let a = if m == Mnemonic::Pshufd {
                    b
                } else {
                    self.load(ins, 0, mem)?
                };
                let (size, count, bits) = if m == Mnemonic::Shufpd {
                    (8, 2, 1)
                } else {
                    (4, 4, 2)
                };
                let mut r = 0;
                for i in 0..count {
                    let from = if i < count / 2 { a } else { b };
                    let pick = order >> (i * bits) & (count - 1);
                    r |= u128::from(lane(from, pick, size)) << (i * size * 8);
                }
                self.store(ins, 0, r, mem)
            }
            Mnemonic::Pshuflw | Mnemonic::Pshufhw => {
                let order = ins.immediate8() as usize;
                let v = self.load(ins, 1, mem)?;
                let base = if m == Mnemonic::Pshufhw { 4 } else { 0 };
                let mut r = v & !(u128::from(u64::MAX) << (base * 16));
                for i in 0..4 {
                    let x = lane(v, base + (order >> (i * 2) & 3), 2);
                    r |= u128::from(x) << ((base + i) * 16);
                }
                self.store(ins, 0, r, mem)
            }
            Mnemonic::Palignr => {
                let n = u32::from(ins.immediate8());
                let (a, b) = (self.load(ins, 0, mem)?, self.load(ins, 1, mem)?);
                let r = match n {
                    0 => b,
                    1..=15 => b >> (n * 8) | a << (128 - n * 8),
                    16..=31 => a >> ((n - 16) * 8),
                    _ => 0,
                };
                self.store(ins, 0, r, mem)
            }
            Mnemonic::Pinsrb | Mnemonic::Pinsrw | Mnemonic::Pinsrd | Mnemonic::Pinsrq => {
                let size = Self::inserted_size(m);
                let at = ins.immediate8() as usize % (16 / size) * size * 8;
                let x = self.load(ins, 1, mem)? & u128::from(mask(size));
                let old = self.load(ins, 0, mem)?;
                let r = (old & !(u128::from(mask(size)) << at)) | x << at;
                self.store(ins, 0, r, mem)
            }
            Mnemonic::Pextrb | Mnemonic::Pextrw | Mnemonic::Pextrd | Mnemonic::Pextrq => {
                let size = Self::inserted_size(m);
                let v = self.load(ins, 1, mem)?;
                let x = lane(v, ins.immediate8() as usize % (16 / size), size);
                self.store(ins, 0, u128::from(x), mem)
            }
            Mnemonic::Cmpss | Mnemonic::Cmpsd | Mnemonic::Cmpps | Mnemonic::Cmppd => {
                let predicate = ins.immediate8();
                let single = matches!(m, Mnemonic::Cmpss | Mnemonic::Cmpps);
                let size = if single { 4 } else { 8 };
                let (a, b) = (self.load(ins, 0, mem)?, self.load(ins, 1, mem)?);
                let hit = |x: u64, y: u64| {
                    let (x, y) = (u128::from(x), u128::from(y));
                    if float_compare(predicate, Self::float(x, single), Self::float(y, single)) {
                        mask(size)
                    } else {
                        0
                    }
                };
                let r = if matches!(m, Mnemonic::Cmpps | Mnemonic::Cmppd) {
                    lanes(a, b, size, hit)
                } else {
                    Self::low(a, hit(lane(a, 0, size), lane(b, 0, size)), size)
                };
                self.store(ins, 0, r, mem)
            }
            _ => self.convert(ins, mem),
        }
    }

    fn convert<M: Memory>(&mut self, ins: &Instruction, mem: &mut M) -> Step {
        let m = ins.mnemonic();
        if ins.op_count() < 2 {
            return Err(Stop::Unsupported);
        }
        let single = |x: f64| u64::from((x as f32).to_bits());
        let old = |cpu: &Self| cpu.register(ins.op0_register());
        let r = match m {
            Mnemonic::Cvtsi2ss | Mnemonic::Cvtsi2sd => {
                let v = sign_extend(self.load(ins, 1, mem)? as u64, Self::op_size(ins, 1));
                if m == Mnemonic::Cvtsi2ss {
                    Self::low(old(self)?, u64::from((v as f32).to_bits()), 4)
                } else {
                    Self::low(old(self)?, (v as f64).to_bits(), 8)
                }
            }
            Mnemonic::Cvttss2si | Mnemonic::Cvttsd2si | Mnemonic::Cvtss2si | Mnemonic::Cvtsd2si => {
                let from_single = matches!(m, Mnemonic::Cvttss2si | Mnemonic::Cvtss2si);
                let x = Self::float(self.load(ins, 1, mem)?, from_single);
                let x = if matches!(m, Mnemonic::Cvttss2si | Mnemonic::Cvttsd2si) {
                    x.trunc()
                } else {
                    x.round_ties_even()
                };
                u128::from(to_int(x, Self::op_size(ins, 0)))
            }
            Mnemonic::Cvtss2sd => {
                let x = Self::float(self.load(ins, 1, mem)?, true);
                Self::low(old(self)?, x.to_bits(), 8)
            }
            Mnemonic::Cvtsd2ss => {
                let x = Self::float(self.load(ins, 1, mem)?, false);
                Self::low(old(self)?, single(x), 4)
            }
            Mnemonic::Cvtdq2ps => {
                let v = self.load(ins, 1, mem)?;
                lanes(v, 0, 4, |x, _| {
                    u64::from((sign_extend(x, 4) as f32).to_bits())
                })
            }
            Mnemonic::Cvtdq2pd => {
                let v = self.load(ins, 1, mem)?;
                let part = |i| u128::from((sign_extend(lane(v, i, 4), 4) as f64).to_bits());
                part(0) | part(1) << 64
            }
            Mnemonic::Cvttps2dq | Mnemonic::Cvtps2dq => {
                let v = self.load(ins, 1, mem)?;
                lanes(v, 0, 4, |x, _| {
                    let x = Self::float(u128::from(x), true);
                    let x = if m == Mnemonic::Cvttps2dq {
                        x.trunc()
                    } else {
                        x.round_ties_even()
                    };
                    to_int(x, 4)
                })
            }
            Mnemonic::Cvtps2pd => {
                let v = self.load(ins, 1, mem)?;
                let part = |i| u128::from(Self::float(u128::from(lane(v, i, 4)), true).to_bits());
                part(0) | part(1) << 64
            }
            Mnemonic::Cvtpd2ps => {
                let v = self.load(ins, 1, mem)?;
                let part = |i| u128::from(single(f64::from_bits(lane(v, i, 8))));
                part(0) | part(1) << 32
            }
            _ => return Err(Stop::Unsupported),
        };
        self.store(ins, 0, r, mem)
    }

    fn inserted_size(m: Mnemonic) -> usize {
        match m {
            Mnemonic::Pinsrb | Mnemonic::Pextrb => 1,
            Mnemonic::Pinsrw | Mnemonic::Pextrw => 2,
            Mnemonic::Pinsrd | Mnemonic::Pextrd => 4,
            _ => 8,
        }
    }

    /// `old` with its lowest lane replaced.
    fn low(old: u128, value: u64, size: usize) -> u128 {
        (old & !u128::from(mask(size))) | u128::from(value & mask(size))
    }

    /// The lowest lane as a number.
    fn float(v: u128, single: bool) -> f64 {
        if single {
            f64::from(f32::from_bits(v as u32))
        } else {
            f64::from_bits(v as u64)
        }
    }
}

/// Whether decoding gave a real instruction.
pub(super) fn is_valid(ins: &Instruction) -> bool {
    ins.code() != Code::INVALID
}

#[cfg(test)]
mod tests {
    use super::{Cpu, Memory, Stop, RAX, RCX, RDX, RSP};
    use iced_x86::{Decoder, DecoderOptions};

    const CODE: u64 = 0x1000;
    const BACK: u64 = 0xDEAD_0000;

    /// 256 bytes at address 0.
    struct Flat([u8; 256]);

    impl Memory for Flat {
        fn read(&mut self, address: u64, size: usize) -> Option<u128> {
            let at = usize::try_from(address).ok()?;
            let mut out = [0; 16];
            out[..size].copy_from_slice(self.0.get(at..at + size)?);
            Some(u128::from_le_bytes(out))
        }
        fn write(&mut self, address: u64, size: usize, value: u128) -> Option<()> {
            let at = usize::try_from(address).ok()?;
            let to = self.0.get_mut(at..at + size)?;
            to.copy_from_slice(&value.to_le_bytes()[..size]);
            Some(())
        }
        fn gs_base(&self) -> u64 {
            0
        }
    }

    /// Runs `code` until it returns, with RCX = 0x10 and RDX = 0x20.
    fn run(code: &[u8]) -> Result<(Cpu, Flat), Stop> {
        let mut mem = Flat(std::array::from_fn(|i| i as u8));
        let mut cpu = Cpu {
            rip: CODE,
            ..Cpu::default()
        };
        cpu.gpr[RCX] = 0x10;
        cpu.gpr[RDX] = 0x20;
        cpu.gpr[RSP] = 0xF0;
        cpu.push(BACK, &mut mem)?;
        while cpu.rip != BACK {
            let at = (cpu.rip - CODE) as usize;
            let ins = Decoder::with_ip(64, &code[at..], cpu.rip, DecoderOptions::NONE).decode();
            cpu.step(&ins, &mut mem)?;
        }
        Ok((cpu, mem))
    }

    #[test]
    fn overflow_sign_and_carry_follow_an_add() {
        // mov eax,7FFFFFFFh; add eax,1; seto cl; sets dl; setb r8b; ret
        let (cpu, _) = run(&[
            0xB8, 0xFF, 0xFF, 0xFF, 0x7F, 0x83, 0xC0, 0x01, 0x0F, 0x90, 0xC1, 0x0F, 0x98, 0xC2,
            0x41, 0x0F, 0x92, 0xC0, 0xC3,
        ])
        .unwrap();
        assert_eq!(cpu.gpr[RAX], 0x8000_0000);
        assert_eq!((cpu.gpr[RCX], cpu.gpr[RDX], cpu.gpr[8]), (1, 1, 0));
        assert_eq!(cpu.gpr[RSP], 0xF0);
    }

    #[test]
    fn signed_division_truncates_and_division_by_zero_stops() {
        // mov eax,-100; cdq; mov ecx,7; idiv ecx; ret
        let (cpu, _) = run(&[
            0xB8, 0x9C, 0xFF, 0xFF, 0xFF, 0x99, 0xB9, 0x07, 0x00, 0x00, 0x00, 0xF7, 0xF9, 0xC3,
        ])
        .unwrap();
        assert_eq!(cpu.gpr[RAX] as u32 as i32, -14);
        assert_eq!(cpu.gpr[RDX] as u32 as i32, -2);
        // xor ecx,ecx; div ecx; ret
        let zero = run(&[0x31, 0xC9, 0xF7, 0xF1, 0xC3]);
        assert_eq!(zero.err(), Some(Stop::Fault));
    }

    #[test]
    fn wide_multiply_and_shifts() {
        // mov rax,-2; mov rcx,3; mul rcx; ret
        let (cpu, _) = run(&[
            0x48, 0xC7, 0xC0, 0xFE, 0xFF, 0xFF, 0xFF, 0x48, 0xC7, 0xC1, 0x03, 0x00, 0x00, 0x00,
            0x48, 0xF7, 0xE1, 0xC3,
        ])
        .unwrap();
        assert_eq!((cpu.gpr[RAX], cpu.gpr[RDX]), (6u64.wrapping_neg(), 2));
        // mov eax,80000001h; mov ecx,eax; sar eax,4; rol ecx,1; mov edx,F0h; shr edx,4; ret
        let (cpu, _) = run(&[
            0xB8, 0x01, 0x00, 0x00, 0x80, 0x89, 0xC1, 0xC1, 0xF8, 0x04, 0xD1, 0xC1, 0xBA, 0xF0,
            0x00, 0x00, 0x00, 0xC1, 0xEA, 0x04, 0xC3,
        ])
        .unwrap();
        assert_eq!(
            (cpu.gpr[RAX], cpu.gpr[RCX], cpu.gpr[RDX]),
            (0xF800_0000, 3, 0xF)
        );
    }

    #[test]
    fn narrow_writes_keep_the_rest_and_32_bit_writes_clear_it() {
        // mov rax,-1; mov ax,1234h; mov ah,56h; mov rcx,-1; mov ecx,ecx; ret
        let (cpu, _) = run(&[
            0x48, 0xC7, 0xC0, 0xFF, 0xFF, 0xFF, 0xFF, 0x66, 0xB8, 0x34, 0x12, 0xB4, 0x56, 0x48,
            0xC7, 0xC1, 0xFF, 0xFF, 0xFF, 0xFF, 0x89, 0xC9, 0xC3,
        ])
        .unwrap();
        assert_eq!(cpu.gpr[RAX], 0xFFFF_FFFF_FFFF_5634);
        assert_eq!(cpu.gpr[RCX], 0xFFFF_FFFF);
    }

    #[test]
    fn a_repeated_copy_moves_the_bytes_and_counts_down() {
        // mov rsi,rcx; mov rdi,rdx; mov ecx,5; rep movsb; mov eax,[rdx]; ret
        let (cpu, mem) = run(&[
            0x48, 0x89, 0xCE, 0x48, 0x89, 0xD7, 0xB9, 0x05, 0x00, 0x00, 0x00, 0xF3, 0xA4, 0x8B,
            0x02, 0xC3,
        ])
        .unwrap();
        assert_eq!(cpu.gpr[RCX], 0);
        assert_eq!(cpu.gpr[RAX], 0x1312_1110);
        assert_eq!(mem.0[0x20..0x26], [0x10, 0x11, 0x12, 0x13, 0x14, 0x25]);
    }

    #[test]
    fn vector_and_float_instructions() {
        // mov eax,3; cvtsi2sd xmm0,eax; mulsd xmm0,xmm0; movd xmm1,eax; pshufd xmm1,xmm1,0;
        // paddd xmm1,xmm1; movmskps edx,xmm1; movd ecx,xmm1; cvttsd2si eax,xmm0; ret
        let (cpu, _) = run(&[
            0xB8, 0x03, 0x00, 0x00, 0x00, 0xF2, 0x0F, 0x2A, 0xC0, 0xF2, 0x0F, 0x59, 0xC0, 0x66,
            0x0F, 0x6E, 0xC8, 0x66, 0x0F, 0x70, 0xC9, 0x00, 0x66, 0x0F, 0xFE, 0xC9, 0x0F, 0x50,
            0xD1, 0x66, 0x0F, 0x7E, 0xC9, 0xF2, 0x0F, 0x2C, 0xC0, 0xC3,
        ])
        .unwrap();
        assert_eq!((cpu.gpr[RAX], cpu.gpr[RCX], cpu.gpr[RDX]), (9, 6, 0));
        assert_eq!(cpu.xmm[1], 0x0000_0006_0000_0006_0000_0006_0000_0006);
    }

    #[test]
    fn an_unknown_instruction_and_a_wild_address_stop_the_run() {
        // vaddps ymm0,ymm0,ymm0; ret
        let avx = run(&[0xC5, 0xFC, 0x58, 0xC0, 0xC3]);
        assert_eq!(avx.err(), Some(Stop::Unsupported));
        // mov eax,[rcx+1000h]; ret
        let wild = run(&[0x8B, 0x81, 0x00, 0x10, 0x00, 0x00, 0xC3]);
        assert_eq!(wild.err(), Some(Stop::Fault));
    }
}
