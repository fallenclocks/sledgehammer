//! The old floating-point unit (x87), just well enough to get through code that prints and
//! reads numbers. Compilers for 64-bit Windows do not use it, except those of the GNU project
//! for `long double`.
//!
//! It keeps 53 bits of each number where the real one keeps 64, so results can differ in the
//! last digits.

use iced_x86::{Instruction, MemorySize, Mnemonic, OpKind, Register};

use crate::cpu::{Cpu, Memory, RAX};

/// The registers of the unit.
#[derive(Debug, Clone)]
pub(super) struct Float {
    stack: Vec<f64>,
    control: u16,
    status: u16,
}

impl Default for Float {
    fn default() -> Self {
        Self {
            stack: Vec::new(),
            control: 0x37F,
            status: 0,
        }
    }
}

/// The ten bytes that hold `x`.
fn wide(x: f64) -> u128 {
    let bits = x.to_bits();
    let sign = u128::from(bits >> 63) << 79;
    let exponent = bits >> 52 & 0x7FF;
    let fraction = bits & ((1 << 52) - 1);
    let (exponent, mantissa) = match exponent {
        0 if fraction == 0 => (0, 0),
        0 => {
            let up = fraction.leading_zeros();
            (16383 - 1022 + 11 - u64::from(up), fraction << up)
        }
        0x7FF => (0x7FFF, 1 << 63 | fraction << 11),
        e => (e + 16383 - 1023, 1 << 63 | fraction << 11),
    };
    sign | u128::from(exponent) << 64 | u128::from(mantissa)
}

/// The number that ten bytes hold.
fn narrow(bits: u128) -> f64 {
    let mantissa = bits as u64;
    let exponent = (bits >> 64) as i32 & 0x7FFF;
    let size = match (exponent, mantissa) {
        (_, 0) => 0.0,
        (0x7FFF, 0x8000_0000_0000_0000) => f64::INFINITY,
        (0x7FFF, _) => f64::NAN,
        _ => {
            // In two steps, so that very small numbers are not lost on the way.
            let by = exponent - 16383 - 63;
            mantissa as f64 * 2f64.powi(by / 2) * 2f64.powi(by - by / 2)
        }
    };
    if bits >> 79 & 1 != 0 {
        -size
    } else {
        size
    }
}

impl Float {
    fn at(&self, i: usize) -> Option<usize> {
        self.stack.len().checked_sub(i + 1)
    }

    fn get(&self, i: usize) -> Option<f64> {
        self.at(i).map(|i| self.stack[i])
    }

    fn set(&mut self, i: usize, x: f64) -> Option<()> {
        let at = self.at(i)?;
        self.stack[at] = x;
        Some(())
    }

    fn push(&mut self, x: f64) {
        if self.stack.len() == 8 {
            self.stack.remove(0);
        }
        self.stack.push(x);
    }

    /// Rounds as the control word says.
    fn round(&self, x: f64) -> f64 {
        match self.control >> 10 & 3 {
            0 => x.round_ties_even(),
            1 => x.floor(),
            2 => x.ceil(),
            _ => x.trunc(),
        }
    }

    fn operand<M: Memory>(
        &self,
        ins: &Instruction,
        op: u32,
        cpu: &Cpu,
        mem: &mut M,
    ) -> Option<f64> {
        if ins.op_kind(op) == OpKind::Register {
            return self.get(slot(ins.op_register(op))?);
        }
        let at = cpu.address(ins, op, mem).ok()?;
        let bits = mem.read(at, ins.memory_size().size())?;
        Some(match ins.memory_size() {
            MemorySize::Float32 => f64::from(f32::from_bits(bits as u32)),
            MemorySize::Float64 => f64::from_bits(bits as u64),
            MemorySize::Float80 => narrow(bits),
            MemorySize::Int16 => f64::from(bits as i16),
            MemorySize::Int32 => f64::from(bits as i32),
            MemorySize::Int64 => bits as i64 as f64,
            _ => return None,
        })
    }

    fn compare(a: f64, b: f64) -> (bool, bool, bool) {
        if a.is_nan() || b.is_nan() {
            (true, true, true)
        } else {
            (a == b, false, a < b)
        }
    }

    /// Runs one instruction. None when it is not one of these.
    pub(super) fn step<M: Memory>(
        &mut self,
        ins: &Instruction,
        cpu: &mut Cpu,
        mem: &mut M,
    ) -> Option<()> {
        use Mnemonic as M;
        let m = ins.mnemonic();
        match m {
            M::Fld | M::Fild => {
                let x = self.operand(ins, ins.op_count() - 1, cpu, mem)?;
                self.push(x);
            }
            M::Fld1 => self.push(1.0),
            M::Fldz => self.push(0.0),
            M::Fldpi => self.push(std::f64::consts::PI),
            M::Fldl2e => self.push(std::f64::consts::LOG2_E),
            M::Fldl2t => self.push(std::f64::consts::LOG2_10),
            M::Fldln2 => self.push(std::f64::consts::LN_2),
            M::Fldlg2 => self.push(std::f64::consts::LOG10_2),
            M::Fst | M::Fstp | M::Fist | M::Fistp | M::Fisttp => {
                let x = self.get(0)?;
                if ins.op0_kind() == OpKind::Register {
                    self.set(slot(ins.op0_register())?, x)?;
                } else {
                    let whole = if m == M::Fisttp {
                        x.trunc()
                    } else {
                        self.round(x)
                    };
                    let bits = match ins.memory_size() {
                        MemorySize::Float32 => u128::from((x as f32).to_bits()),
                        MemorySize::Float64 => u128::from(x.to_bits()),
                        MemorySize::Float80 => wide(x),
                        MemorySize::Int16 => u128::from(whole as i16 as u16),
                        MemorySize::Int32 => u128::from(whole as i32 as u32),
                        MemorySize::Int64 => u128::from(whole as i64 as u64),
                        _ => return None,
                    };
                    let at = cpu.address(ins, 0, mem).ok()?;
                    mem.write(at, ins.memory_size().size(), bits)?;
                }
                if !matches!(m, M::Fst | M::Fist) {
                    self.stack.pop();
                }
            }
            M::Fxch => {
                let with = slot(ins.op1_register())?;
                let (a, b) = (self.get(0)?, self.get(with)?);
                self.set(0, b)?;
                self.set(with, a)?;
            }
            M::Fadd
            | M::Fsub
            | M::Fsubr
            | M::Fmul
            | M::Fdiv
            | M::Fdivr
            | M::Fiadd
            | M::Fisub
            | M::Fisubr
            | M::Fimul
            | M::Fidiv
            | M::Fidivr
            | M::Faddp
            | M::Fsubp
            | M::Fsubrp
            | M::Fmulp
            | M::Fdivp
            | M::Fdivrp => {
                let (to, a, b) = if ins.op_count() == 2 {
                    let to = slot(ins.op0_register())?;
                    (to, self.get(to)?, self.get(slot(ins.op1_register())?)?)
                } else {
                    (0, self.get(0)?, self.operand(ins, 0, cpu, mem)?)
                };
                let x = match m {
                    M::Fadd | M::Fiadd | M::Faddp => a + b,
                    M::Fsub | M::Fisub | M::Fsubp => a - b,
                    M::Fsubr | M::Fisubr | M::Fsubrp => b - a,
                    M::Fmul | M::Fimul | M::Fmulp => a * b,
                    M::Fdiv | M::Fidiv | M::Fdivp => a / b,
                    _ => b / a,
                };
                self.set(to, x)?;
                if matches!(
                    m,
                    M::Faddp | M::Fsubp | M::Fsubrp | M::Fmulp | M::Fdivp | M::Fdivrp
                ) {
                    self.stack.pop();
                }
            }
            M::Fchs | M::Fabs | M::Fsqrt | M::Frndint => {
                let x = self.get(0)?;
                let x = match m {
                    M::Fchs => -x,
                    M::Fabs => x.abs(),
                    M::Fsqrt => x.sqrt(),
                    _ => self.round(x),
                };
                self.set(0, x)?;
            }
            M::Fscale => {
                let (x, by) = (
                    self.get(0)?,
                    self.get(1)?.trunc().clamp(-3000.0, 3000.0) as i32,
                );
                self.set(0, x * 2f64.powi(by / 2) * 2f64.powi(by - by / 2))?;
            }
            M::Fcomi | M::Fcomip | M::Fucomi | M::Fucomip => {
                let b = self.get(slot(ins.op1_register())?)?;
                (cpu.zf, cpu.pf, cpu.cf) = Self::compare(self.get(0)?, b);
                if matches!(m, M::Fcomip | M::Fucomip) {
                    self.stack.pop();
                }
            }
            M::Fcom | M::Fcomp | M::Fcompp | M::Fucom | M::Fucomp | M::Fucompp | M::Ftst => {
                let b = match m {
                    M::Ftst => 0.0,
                    M::Fcompp | M::Fucompp => self.get(1)?,
                    _ => self.operand(ins, ins.op_count() - 1, cpu, mem)?,
                };
                let (zero, parity, carry) = Self::compare(self.get(0)?, b);
                self.status =
                    u16::from(carry) << 8 | u16::from(parity) << 10 | u16::from(zero) << 14;
                let pops = match m {
                    M::Fcomp | M::Fucomp => 1,
                    M::Fcompp | M::Fucompp => 2,
                    _ => 0,
                };
                self.stack.truncate(self.stack.len().saturating_sub(pops));
            }
            M::Fxam => {
                self.status = match self.get(0) {
                    None => 0x4100,
                    Some(x) => {
                        let class = match x.classify() {
                            std::num::FpCategory::Nan => 0x0100,
                            std::num::FpCategory::Infinite => 0x0500,
                            std::num::FpCategory::Zero => 0x4000,
                            std::num::FpCategory::Subnormal => 0x4400,
                            std::num::FpCategory::Normal => 0x0400,
                        };
                        class | u16::from(x.is_sign_negative()) << 9
                    }
                };
            }
            M::Fcmovb
            | M::Fcmove
            | M::Fcmovbe
            | M::Fcmovu
            | M::Fcmovnb
            | M::Fcmovne
            | M::Fcmovnbe
            | M::Fcmovnu => {
                let from = self.get(slot(ins.op1_register())?)?;
                let holds = match m {
                    M::Fcmovb => cpu.cf,
                    M::Fcmove => cpu.zf,
                    M::Fcmovbe => cpu.cf || cpu.zf,
                    M::Fcmovu => cpu.pf,
                    M::Fcmovnb => !cpu.cf,
                    M::Fcmovne => !cpu.zf,
                    M::Fcmovnbe => !cpu.cf && !cpu.zf,
                    _ => !cpu.pf,
                };
                if holds {
                    self.set(0, from)?;
                }
            }
            M::Fnstcw | M::Fstcw => {
                let at = cpu.address(ins, 0, mem).ok()?;
                mem.write(at, 2, self.control.into())?;
            }
            M::Fldcw => {
                let at = cpu.address(ins, 0, mem).ok()?;
                self.control = mem.read(at, 2)? as u16;
            }
            M::Fnstsw | M::Fstsw => {
                if ins.op0_kind() == OpKind::Register {
                    cpu.gpr[RAX] = cpu.gpr[RAX] & !0xFFFF | u64::from(self.status);
                } else {
                    let at = cpu.address(ins, 0, mem).ok()?;
                    mem.write(at, 2, self.status.into())?;
                }
            }
            M::Fninit | M::Finit => *self = Self::default(),
            M::Fnclex | M::Fclex | M::Wait => {}
            M::Ffree => {
                if slot(ins.op0_register())? == 0 {
                    self.stack.pop();
                }
            }
            _ => return None,
        }
        cpu.rip = ins.next_ip();
        Some(())
    }
}

fn slot(register: Register) -> Option<usize> {
    register.is_st().then(|| register.number())
}

#[cfg(test)]
mod tests {
    use super::{narrow, wide};

    #[test]
    fn ten_bytes_hold_the_same_number() {
        for x in [
            0.0,
            1.0,
            -2.5,
            743.0,
            1e300,
            -1e-300,
            5e-324,
            0.1,
            f64::INFINITY,
        ] {
            assert_eq!(narrow(wide(x)), x, "{x}");
        }
        // One and a half, as the processor writes it.
        assert_eq!(wide(1.5), 0x3FFF_C000_0000_0000_0000);
        assert!(narrow(wide(f64::NAN)).is_nan());
        assert!(narrow(wide(-0.0)).is_sign_negative());
    }
}
