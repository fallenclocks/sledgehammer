//! The few x87 instructions that number formatting in MinGW libraries uses. Values keep all
//! 80 bits when moved; arithmetic is done in 64-bit floats.
use iced_x86::{Instruction, Mnemonic as M, OpKind, Register};

use super::label::L;
use super::taint::Taint;
use crate::cpu::{Cpu, RAX};
use crate::frozen::Space;

#[derive(Default, Clone)]
pub struct Fpu { pub st: Vec<u128>, lb: Vec<L>, cw: u16, sw: u16 }

pub fn wide(x: f64) -> u128 {
    let b = x.to_bits();
    let sign = u128::from(b >> 63) << 79;
    let (e, m) = ((b >> 52) & 0x7FF, b & ((1 << 52) - 1));
    if e == 0 && m == 0 { return sign }
    if e == 0x7FF { return sign | 0x7FFFu128 << 64 | u128::from(1u64 << 63 | m << 11) }
    if e == 0 { let s = m.leading_zeros(); return sign | u128::from((16383 - 1022 - (s as u64 - 11)) as u16) << 64 | u128::from(m << s) }
    sign | u128::from((e + 16383 - 1023) as u16) << 64 | u128::from(1u64 << 63 | m << 11)
}
pub fn narrow(v: u128) -> f64 {
    let m = v as u64; let e = (v >> 64) as u16; let s = if e >> 15 != 0 { -1.0 } else { 1.0 }; let e = i32::from(e & 0x7FFF);
    if e == 0x7FFF { return if m << 1 == 0 { s * f64::INFINITY } else { f64::NAN } }
    if m == 0 { return s * 0.0 }
    let e = e - 16383 - 63;
    // two steps, so that small results do not lose the scale
    s * (m as f64) * 2f64.powi(e / 2) * 2f64.powi(e - e / 2)
}
fn from_int(x: i64) -> u128 {
    if x == 0 { return 0 }
    let a = x.unsigned_abs(); let s = a.leading_zeros();
    u128::from(u8::from(x < 0)) << 79 | u128::from((16383 + 63 - s) as u16) << 64 | u128::from(a << s)
}
fn to_int(v: u128, truncate: bool) -> i64 {
    let m = v as u64; let e = i32::from((v >> 64) as u16 & 0x7FFF) - 16383 - 63; let neg = v >> 79 & 1 != 0;
    let a: i128 = if e <= -64 { if !truncate && e == -64 && m > 1 << 63 { 1 } else { 0 } } else if e < 0 {
        let q = i128::from(m >> -e); let rest = m & ((1u64 << -e) - 1); let half = 1u64 << (-e - 1);
        if !truncate && (rest > half || rest == half && q & 1 == 1) { q + 1 } else { q }
    } else if e == 0 { i128::from(m) } else { return i64::MIN };
    let a = if neg { -a } else { a };
    i64::try_from(a).unwrap_or(i64::MIN)
}

impl Fpu {
    fn at(ins: &Instruction, op: u32) -> usize { let r = ins.op_register(op); if r >= Register::ST0 && r <= Register::ST7 { r as usize - Register::ST0 as usize } else { 0 } }
    fn get(&self, i: usize) -> Option<(u128, L)> { let n = self.st.len(); (i < n).then(|| (self.st[n - 1 - i], self.lb[n - 1 - i])) }
    fn set(&mut self, i: usize, v: (u128, L)) { let n = self.st.len(); if i < n { self.st[n - 1 - i] = v.0; self.lb[n - 1 - i] = v.1 } }
    fn push(&mut self, v: (u128, L)) { self.st.push(v.0); self.lb.push(v.1) }
    fn pop(&mut self) { self.st.pop(); self.lb.pop(); }

    /// Runs `ins` when it is an x87 instruction it knows.
    pub fn step<'w>(&mut self, ins: &Instruction, cpu: &mut Cpu, s: &mut Space<'w>, t: &mut Option<Taint<'w>>) -> Option<()> {
        if self.cw == 0 { self.cw = 0x37F }
        let m = ins.mnemonic();
        let memory = ins.op_count() > 0 && ins.op_kind(0) == OpKind::Memory;
        let at = if memory { ins.virtual_address(0, 0, |r, _, _| Some(if r.is_segment_register() { 0 } else { cpu.gpr[r.full_register().number()] }))? } else { 0 };
        let n = if memory { ins.memory_size().size() } else { 0 };
        let load = |s: &mut Space<'w>, t: &mut Option<Taint<'w>>| -> Option<([u8; 16], L)> {
            let mut b = [0; 16];
            if n > 16 || !s.read(at, &mut b[..n]) { return None }
            let l = match t { Some(t) => { let ls: Vec<L> = (0..n as u64).map(|i| t.get(at + i, s)).collect(); if ls[0] == at { let step = t.step; t.access.entry(at).or_insert(super::taint::Access { size: n as u32, float: true, base: 0, pointer: 0, rip: ins.ip(), step }); } t.labels.all(&ls) } None => 0 };
            Some((b, l))
        };
        let float = |b: &[u8; 16]| match n { 4 => wide(f64::from(f32::from_le_bytes(b[..4].try_into().unwrap()))), 8 => wide(f64::from_le_bytes(b[..8].try_into().unwrap())), _ => u128::from_le_bytes(*b) };
        let int = |b: &[u8; 16]| match n { 2 => i64::from(i16::from_le_bytes([b[0], b[1]])), 4 => i64::from(i32::from_le_bytes(b[..4].try_into().unwrap())), _ => i64::from_le_bytes(b[..8].try_into().unwrap()) };
        let save = |s: &mut Space<'w>, t: &mut Option<Taint<'w>>, b: &[u8], l: L| -> Option<()> {
            if !s.write(at, b) { return None }
            if let Some(t) = t { t.fill(at, b.len() as u64, l, s) }
            Some(())
        };
        let join = |t: &mut Option<Taint<'w>>, a: L, b: L| t.as_mut().map_or(0, |t| t.labels.join(a, b));
        match m {
            M::Fld if memory => { let (b, l) = load(s, t)?; self.push((float(&b), l)) }
            M::Fld => { let v = self.get(Self::at(ins, 0))?; self.push(v) }
            M::Fldz => self.push((0, 0)),
            M::Fld1 => self.push((wide(1.0), 0)),
            M::Fild => { let (b, l) = load(s, t)?; self.push((from_int(int(&b)), l)) }
            M::Fst | M::Fstp => {
                let v = self.get(0)?;
                if memory { let b = match n { 4 => (narrow(v.0) as f32).to_le_bytes().to_vec(), 8 => narrow(v.0).to_le_bytes().to_vec(), _ => v.0.to_le_bytes()[..10].to_vec() }; save(s, t, &b, v.1)? } else { self.set(Self::at(ins, 0), v) }
                if m == M::Fstp { self.pop() }
            }
            M::Fist | M::Fistp | M::Fisttp => {
                let v = self.get(0)?; let x = to_int(v.0, m == M::Fisttp || self.cw >> 10 & 3 == 3);
                save(s, t, &x.to_le_bytes()[..n], v.1)?;
                if m != M::Fist { self.pop() }
            }
            M::Fxch => { let i = if ins.op_count() > 1 { Self::at(ins, 1) } else { Self::at(ins, 0) }; let (a, b) = (self.get(0)?, self.get(i)?); self.set(0, b); self.set(i, a) }
            M::Fabs => { let v = self.get(0)?; self.set(0, (v.0 & !(1 << 79), v.1)) }
            M::Fchs => { let v = self.get(0)?; self.set(0, (v.0 ^ 1 << 79, v.1)) }
            M::Fadd | M::Faddp | M::Fsub | M::Fsubp | M::Fsubr | M::Fsubrp | M::Fmul | M::Fmulp | M::Fdiv | M::Fdivp | M::Fdivr | M::Fdivrp | M::Fiadd | M::Fimul | M::Fisub | M::Fidiv => {
                let (to, a, b) = if memory { let (b, l) = load(s, t)?; (0, self.get(0)?, if matches!(m, M::Fiadd | M::Fimul | M::Fisub | M::Fidiv) { (from_int(int(&b)), l) } else { (float(&b), l) }) } else { let (i, j) = (Self::at(ins, 0), Self::at(ins, 1)); (i, self.get(i)?, self.get(j)?) };
                let (x, y) = (narrow(a.0), narrow(b.0));
                let r = match m { M::Fadd | M::Faddp | M::Fiadd => x + y, M::Fsub | M::Fsubp | M::Fisub => x - y, M::Fsubr | M::Fsubrp => y - x, M::Fmul | M::Fmulp | M::Fimul => x * y, M::Fdiv | M::Fdivp | M::Fidiv => x / y, _ => y / x };
                let l = join(t, a.1, b.1); self.set(to, (wide(r), l));
                if matches!(m, M::Faddp | M::Fsubp | M::Fsubrp | M::Fmulp | M::Fdivp | M::Fdivrp) { self.pop() }
            }
            M::Fcomi | M::Fcomip | M::Fucomi | M::Fucomip => {
                let (a, b) = (self.get(0)?, self.get(Self::at(ins, 1))?); let (x, y) = (narrow(a.0), narrow(b.0));
                cpu.compare_floats(x, y); let l = join(t, a.1, b.1); if let Some(t) = t { t.flags = l }
                if matches!(m, M::Fcomip | M::Fucomip) { self.pop() }
            }
            M::Fxam => { let v = self.st.last().copied().unwrap_or(0); let e = (v >> 64) as u16 & 0x7FFF; let k = if self.st.is_empty() { 0x4100 } else if e == 0x7FFF { if (v as u64) << 1 == 0 { 0x500 } else { 0x100 } } else if v as u64 == 0 { 0x4000 } else if e == 0 { 0x4400 } else { 0x400 }; self.sw = k | u16::from(v >> 79 & 1 != 0) << 9 }
            M::Fnstsw | M::Fstsw => if memory { save(s, t, &self.sw.to_le_bytes(), 0)? } else { cpu.gpr[RAX] = cpu.gpr[RAX] & !0xFFFF | u64::from(self.sw); if let Some(t) = t { t.g[RAX][..2].fill(0) } },
            M::Fnstcw | M::Fstcw => save(s, t, &self.cw.to_le_bytes(), 0)?,
            M::Fldcw => { let (b, _) = load(s, t)?; self.cw = u16::from_le_bytes([b[0], b[1]]) }
            M::Frndint => { let v = self.get(0)?; let x = narrow(v.0); let r = match self.cw >> 10 & 3 { 0 => x.round_ties_even(), 1 => x.floor(), 2 => x.ceil(), _ => x.trunc() }; self.set(0, (wide(r), v.1)) }
            M::Fninit => { self.st.clear(); self.lb.clear(); self.cw = 0x37F }
            M::Wait | M::Fnclex => {}
            _ => return None,
        }
        cpu.rip = ins.next_ip();
        Some(())
    }
}
