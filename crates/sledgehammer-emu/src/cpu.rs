//! A small x86-64 interpreter for running one function of a file on disk.
//!
//! It covers the integer and SSE instructions compilers emit by default, and AVX, AVX2,
//! FMA and BMI for programs built for those (`avx.rs`). Anything else ends the run
//! ([`Stop::Unsupported`]). It never runs native code: every register, flag and byte of
//! memory is data here.
//!
//! Known gaps, all of which end a run early or cost one recorded value: no AVX-512, no
//! x87, no exceptions (a fault is a stop), and the auxiliary carry flag is not kept.

use iced_x86::{Code, ConditionCode, EncodingKind, Instruction, Mnemonic, OpKind, Register};

use crate::simd::{self, lane, mask, sign_bit, sign_extend, to_int};

/// Why a run cannot go on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stop {
    /// A read or write outside every known region, or a division fault.
    Fault,
    /// An instruction this interpreter does not know.
    Unsupported,
}

pub(crate) type Step<T = ()> = Result<T, Stop>;

/// Memory as the interpreted function sees it. Sizes are 1 to 16 bytes.
pub trait Memory {
    /// The bytes at `address`, or `None` where there is no memory.
    fn read(&mut self, address: u64, size: usize) -> Option<u128>;
    /// Stores the low `size` bytes, or `None` where nothing can be written.
    fn write(&mut self, address: u64, size: usize, value: u128) -> Option<()>;
    /// Base address the GS segment stands for.
    fn gs_base(&self) -> u64;
}

/// The registers and flags.
#[derive(Debug, Clone, Default)]
pub struct Cpu {
    /// RAX, RCX, RDX, RBX, RSP, RBP, RSI, RDI, R8 to R15.
    pub gpr: [u64; 16],
    /// XMM0 to XMM15, the low halves of YMM0 to YMM15.
    pub xmm: [u128; 16],
    /// The high halves of YMM0 to YMM15.
    pub ymm_high: [u128; 16],
    /// Address of the next instruction.
    pub rip: u64,
    pub(crate) cf: bool,
    pub(crate) pf: bool,
    pub(crate) zf: bool,
    pub(crate) sf: bool,
    pub(crate) of: bool,
    pub(crate) df: bool,
}

/// Index of RAX in [`Cpu::gpr`].
pub const RAX: usize = 0;
/// Index of RCX in [`Cpu::gpr`].
pub const RCX: usize = 1;
/// Index of RDX in [`Cpu::gpr`].
pub const RDX: usize = 2;
/// Index of RSP in [`Cpu::gpr`].
pub const RSP: usize = 4;
const RBP: usize = 5;
const RSI: usize = 6;
const RDI: usize = 7;
/// Index of R8 in [`Cpu::gpr`].
pub const R8: usize = 8;
/// Index of R9 in [`Cpu::gpr`].
pub const R9: usize = 9;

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

    pub(crate) fn address<M: Memory>(&self, ins: &Instruction, op: u32, mem: &M) -> Step<u64> {
        ins.virtual_address(op, 0, |register, _, _| match register {
            Register::GS => Some(mem.gs_base()),
            r if r.is_segment_register() => Some(0),
            r => Self::gpr_slot(r)
                .ok()
                .map(|(i, _)| self.gpr[i] & mask(r.size())),
        })
        .ok_or(Stop::Unsupported)
    }

    pub(crate) fn op_size(ins: &Instruction, op: u32) -> usize {
        match ins.op_kind(op) {
            OpKind::Register => ins.op_register(op).size(),
            OpKind::Memory => ins.memory_size().size(),
            _ => 8,
        }
    }

    pub(crate) fn load<M: Memory>(&self, ins: &Instruction, op: u32, mem: &mut M) -> Step<u128> {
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

    pub(crate) fn store<M: Memory>(
        &mut self,
        ins: &Instruction,
        op: u32,
        value: u128,
        mem: &mut M,
    ) -> Step {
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

    /// The status flags as RFLAGS holds them: carry, parity, zero, sign, direction and
    /// overflow.
    #[must_use]
    pub fn flag_bits(&self) -> u64 {
        u64::from(self.cf)
            | u64::from(self.pf) << 2
            | u64::from(self.zf) << 6
            | u64::from(self.sf) << 7
            | u64::from(self.df) << 10
            | u64::from(self.of) << 11
    }

    /// Sets the status flags from RFLAGS bits.
    pub fn set_flag_bits(&mut self, bits: u64) {
        let on = |at: u32| bits >> at & 1 != 0;
        (self.cf, self.pf, self.zf) = (on(0), on(2), on(6));
        (self.sf, self.df, self.of) = (on(7), on(10), on(11));
    }

    /// Pushes 8 bytes.
    pub fn push<M: Memory>(&mut self, value: u64, mem: &mut M) -> Step {
        self.gpr[RSP] = self.gpr[RSP].wrapping_sub(8);
        mem.write(self.gpr[RSP], 8, u128::from(value))
            .ok_or(Stop::Fault)
    }

    /// Pops 8 bytes.
    pub fn pop<M: Memory>(&mut self, mem: &mut M) -> Step<u64> {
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

    pub(crate) fn logic_flags(&mut self, result: u64, size: usize) {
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
    pub fn step<M: Memory>(&mut self, ins: &Instruction, mem: &mut M) -> Step {
        // AVX-512 has registers and masks that this interpreter does not hold.
        let encoding = ins.code().encoding();
        if !matches!(encoding, EncodingKind::Legacy | EncodingKind::VEX) {
            return Err(Stop::Unsupported);
        }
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
            // With a memory source these name no vector register at all.
            Mnemonic::Cvttss2si | Mnemonic::Cvttsd2si | Mnemonic::Cvtss2si | Mnemonic::Cvtsd2si => {
                self.convert(ins, mem)
            }
            // The rounding mode and the masks stay as a thread starts with them.
            Mnemonic::Ldmxcsr | Mnemonic::Vldmxcsr => self.load(ins, 0, mem).map(|_| ()),
            Mnemonic::Stmxcsr | Mnemonic::Vstmxcsr => self.store(ins, 0, 0x1F80, mem),
            _ if ins.encoding() == EncodingKind::VEX && !Self::is_bit_manipulation(m) => {
                self.avx(ins, mem)
            }
            _ if ins.op_count() > 0 && Self::is_integer(ins) => self.integer(ins, mem),
            _ => self.vector(ins, mem),
        }
    }

    /// The VEX-encoded instructions that work on general registers.
    fn is_bit_manipulation(m: Mnemonic) -> bool {
        matches!(
            m,
            Mnemonic::Andn
                | Mnemonic::Bextr
                | Mnemonic::Blsi
                | Mnemonic::Blsmsk
                | Mnemonic::Blsr
                | Mnemonic::Bzhi
                | Mnemonic::Mulx
                | Mnemonic::Pdep
                | Mnemonic::Pext
                | Mnemonic::Rorx
                | Mnemonic::Sarx
                | Mnemonic::Shlx
                | Mnemonic::Shrx
        )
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
                if m == Mnemonic::Popcnt {
                    self.logic_flags(1, size);
                    self.pf = false;
                    self.zf = b == 0;
                } else {
                    self.logic_flags(u64::from(r), size);
                    self.cf = b == 0;
                }
                u64::from(r)
            }
            Mnemonic::Crc32 => {
                let from = Self::op_size(ins, 1);
                let (sum, b) = pair(self)?;
                b.to_le_bytes()[..from]
                    .iter()
                    .fold(sum as u32, |sum, &byte| {
                        (0..8).fold(sum ^ u32::from(byte), |s, _| {
                            s >> 1 ^ if s & 1 == 0 { 0 } else { 0x82F6_3B78 }
                        })
                    })
                    .into()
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
            Mnemonic::Blsi | Mnemonic::Blsmsk | Mnemonic::Blsr => {
                let a = self.load(ins, 1, mem)? as u64;
                let less = a.wrapping_sub(1);
                let r = match m {
                    Mnemonic::Blsi => a & a.wrapping_neg(),
                    Mnemonic::Blsmsk => a ^ less,
                    _ => a & less,
                };
                self.logic_flags(r, size);
                self.cf = (a == 0) != (m == Mnemonic::Blsi);
                r
            }
            Mnemonic::Bzhi | Mnemonic::Bextr => {
                let a = self.load(ins, 1, mem)? as u64;
                let how = self.load(ins, 2, mem)? as u32;
                let (from, count) = if m == Mnemonic::Bzhi {
                    (0, how & 0xFF)
                } else {
                    (how & 0xFF, how >> 8 & 0xFF)
                };
                let kept = 1u64.checked_shl(count).map_or(u64::MAX, |top| top - 1);
                let r = a.checked_shr(from).unwrap_or(0) & kept;
                self.logic_flags(r, size);
                self.cf = m == Mnemonic::Bzhi && count >= bits;
                r
            }
            Mnemonic::Mulx => {
                let a = u128::from(self.gpr[RDX] & mask(size));
                let wide = a * self.load(ins, 2, mem)?;
                // The low half goes first: with both to one register the high half stays.
                self.set_register(ins.op1_register(), wide & u128::from(mask(size)))?;
                (wide >> bits) as u64
            }
            Mnemonic::Movbe => {
                let a = self.load(ins, 1, mem)? as u64;
                a.swap_bytes() >> (64 - bits)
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

    fn vector<M: Memory>(&mut self, ins: &Instruction, mem: &mut M) -> Step {
        let m = ins.mnemonic();
        match m {
            Mnemonic::Movaps
            | Mnemonic::Movapd
            | Mnemonic::Movups
            | Mnemonic::Movupd
            | Mnemonic::Movdqa
            | Mnemonic::Movdqu
            | Mnemonic::Lddqu
            | Mnemonic::Movntps
            | Mnemonic::Movntpd
            | Mnemonic::Movntdq
            | Mnemonic::Movntdqa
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
                    simd::low(self.load(ins, 0, mem)?, v, size)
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
                    simd::low(old, v as u64, 8)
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
                let a = simd::float(self.load(ins, 0, mem)?, single);
                let b = simd::float(self.load(ins, 1, mem)?, single);
                self.compare_floats(a, b);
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
            Mnemonic::Extractps => {
                let v = self.load(ins, 1, mem)?;
                let x = lane(v, ins.immediate8() as usize & 3, 4);
                self.store(ins, 0, u128::from(x), mem)
            }
            Mnemonic::Pblendvb | Mnemonic::Blendvps | Mnemonic::Blendvpd => {
                let size = match m {
                    Mnemonic::Pblendvb => 1,
                    Mnemonic::Blendvps => 4,
                    _ => 8,
                };
                let (a, b) = (self.load(ins, 0, mem)?, self.load(ins, 1, mem)?);
                let r = simd::choose(a, b, self.xmm[0], size);
                self.store(ins, 0, r, mem)
            }
            _ => match self.combined(ins, mem)? {
                Some(r) => self.store(ins, 0, r, mem),
                None => self.convert(ins, mem),
            },
        }
    }

    /// The flags of UCOMISS and its relatives.
    pub(crate) fn compare_floats(&mut self, a: f64, b: f64) {
        let unordered = a.is_nan() || b.is_nan();
        self.zf = unordered || a == b;
        self.pf = unordered;
        self.cf = unordered || a < b;
        self.sf = false;
        self.of = false;
    }

    /// The result of an instruction [`simd::combine`] knows: one or two vectors, or a
    /// vector and a shift count, with or without an immediate.
    fn combined<M: Memory>(&self, ins: &Instruction, mem: &mut M) -> Step<Option<u128>> {
        let m = ins.mnemonic();
        let count = ins.op_count();
        if count < 2
            || ins.op_kind(0) != OpKind::Register
            || !ins.op0_register().is_xmm()
            || (ins.op_kind(1) == OpKind::Register && !ins.op1_register().is_xmm())
        {
            return Ok(None);
        }
        let mut imm = if count == 3 && ins.op_kind(2) == OpKind::Immediate8 {
            ins.immediate8()
        } else {
            0
        };
        match m {
            // SSE knows 8 predicates and ignores the rest of the byte.
            Mnemonic::Cmpss | Mnemonic::Cmpsd | Mnemonic::Cmpps | Mnemonic::Cmppd => imm &= 7,
            // Memory holds the one lane to insert, a register the four to pick from.
            Mnemonic::Insertps if ins.op_kind(1) == OpKind::Memory => imm &= 0x3F,
            Mnemonic::Cvtsi2ss | Mnemonic::Cvtsi2sd => return Ok(None),
            _ => {}
        }
        let a = self.load(ins, 0, mem)?;
        let b = self.load(ins, 1, mem)?;
        Ok(simd::combine(m, a, b, imm))
    }

    fn convert<M: Memory>(&mut self, ins: &Instruction, mem: &mut M) -> Step {
        let m = ins.mnemonic();
        if ins.op_count() < 2 {
            return Err(Stop::Unsupported);
        }
        let old = |cpu: &Self| cpu.register(ins.op0_register());
        let r = match m {
            Mnemonic::Cvtsi2ss | Mnemonic::Cvtsi2sd => {
                let v = sign_extend(self.load(ins, 1, mem)? as u64, Self::op_size(ins, 1));
                if m == Mnemonic::Cvtsi2ss {
                    simd::low(old(self)?, u64::from((v as f32).to_bits()), 4)
                } else {
                    simd::low(old(self)?, (v as f64).to_bits(), 8)
                }
            }
            Mnemonic::Cvttss2si | Mnemonic::Cvttsd2si | Mnemonic::Cvtss2si | Mnemonic::Cvtsd2si => {
                let from_single = matches!(m, Mnemonic::Cvttss2si | Mnemonic::Cvtss2si);
                let x = simd::float(self.load(ins, 1, mem)?, from_single);
                let x = if matches!(m, Mnemonic::Cvttss2si | Mnemonic::Cvttsd2si) {
                    x.trunc()
                } else {
                    x.round_ties_even()
                };
                u128::from(to_int(x, Self::op_size(ins, 0)))
            }
            _ => return Err(Stop::Unsupported),
        };
        self.store(ins, 0, r, mem)
    }

    pub(crate) fn inserted_size(m: Mnemonic) -> usize {
        match m {
            Mnemonic::Pinsrb | Mnemonic::Pextrb => 1,
            Mnemonic::Pinsrw | Mnemonic::Pextrw => 2,
            Mnemonic::Pinsrd | Mnemonic::Pextrd => 4,
            _ => 8,
        }
    }
}

/// Whether decoding gave a real instruction.
pub fn is_valid(ins: &Instruction) -> bool {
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
    fn a_float_in_memory_converts_to_an_integer() {
        // mov dword ptr [rcx],0C1480000h (-12.5); cvttss2si eax,[rcx]; cvtss2si edx,[rcx]; ret
        let (cpu, _) = run(&[
            0xC7, 0x01, 0x00, 0x00, 0x48, 0xC1, 0xF3, 0x0F, 0x2C, 0x01, 0xF3, 0x0F, 0x2D, 0x11,
            0xC3,
        ])
        .unwrap();
        assert_eq!(cpu.gpr[RAX] as u32 as i32, -12);
        assert_eq!(cpu.gpr[RDX] as u32 as i32, -12);
    }

    #[test]
    fn avx_uses_both_halves_and_a_128_bit_result_clears_the_upper_one() {
        // vbroadcastss ymm1,[rcx]; vaddps ymm2,ymm1,ymm1; vextractf128 xmm3,ymm2,1; ret
        let code = [
            0xC4, 0xE2, 0x7D, 0x18, 0x09, 0xC5, 0xF4, 0x58, 0xD1, 0xC4, 0xE3, 0x7D, 0x19, 0xD3,
            0x01, 0xC3,
        ];
        let (cpu, _) = run(&code).unwrap();
        let one = f32::from_bits(0x1312_1110);
        let twice = u128::from((one + one).to_bits()) * 0x0000_0001_0000_0001_0000_0001_0000_0001;
        assert_eq!((cpu.xmm[2], cpu.ymm_high[2]), (twice, twice));
        assert_eq!((cpu.xmm[3], cpu.ymm_high[3]), (twice, 0));
        // vpcmpeqd ymm0,ymm0,ymm0; vfmadd231ss xmm0,xmm1,xmm1 (0 * 0 + NaN); vmovd eax,xmm0; ret
        let (cpu, _) = run(&[
            0xC5, 0xFD, 0x76, 0xC0, 0xC4, 0xE2, 0x71, 0xB9, 0xC1, 0xC5, 0xF9, 0x7E, 0xC0, 0xC3,
        ])
        .unwrap();
        assert!(f32::from_bits(cpu.gpr[RAX] as u32).is_nan());
        assert_eq!(cpu.ymm_high[0], 0);
    }

    #[test]
    fn an_unknown_instruction_and_a_wild_address_stop_the_run() {
        // vaddps zmm0,zmm0,zmm0; ret
        let avx512 = run(&[0x62, 0xF1, 0x7C, 0x48, 0x58, 0xC0, 0xC3]);
        assert_eq!(avx512.err(), Some(Stop::Unsupported));
        // fld1; ret
        let x87 = run(&[0xD9, 0xE8, 0xC3]);
        assert_eq!(x87.err(), Some(Stop::Unsupported));
        // mov eax,[rcx+1000h]; ret
        let wild = run(&[0x8B, 0x81, 0x00, 0x10, 0x00, 0x00, 0xC3]);
        assert_eq!(wild.err(), Some(Stop::Fault));
    }
}
