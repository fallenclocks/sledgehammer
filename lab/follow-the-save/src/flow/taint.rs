//! Follows where every byte came from, one instruction at a time, beside the interpreter.
use iced_x86::{Instruction, Mnemonic as M, OpKind, Register};

use crate::cpu::{Cpu, RAX, RCX, RDX, RSP};
use crate::frozen::{FastMap, Space, World, PAGE};
use crate::simd;

use super::label::{Labels, L, MANY};

const RSI: usize = 6;
const RDI: usize = 7;
const NEAR: usize = 1 << 13;

/// How a byte of the frozen moment was first reached.
#[derive(Clone, Copy, Debug)]
pub struct Access {
    pub size: u32,
    pub float: bool,
    /// Value of the base register, and the frozen cell that this pointer was read from.
    pub base: u64,
    pub pointer: u64,
    pub rip: u64,
    pub step: u64,
}

pub struct Taint<'w> {
    pub(super) w: &'w World<'w>,
    pub labels: Labels,
    pub g: [[L; 8]; 16],
    pub x: [[L; 16]; 16],
    /// The high halves of the 256-bit registers.
    pub y: [[L; 16]; 16],
    pub flags: L,
    pub st: [L; 8],
    mem: Vec<(u64, Box<[L; PAGE]>)>,
    index: FastMap<u64, u32>,
    /// Page number and its place in `mem`, or `u32::MAX` when nothing was stored there yet, by the low bits of the page number.
    near: Box<[std::cell::Cell<(u64, u32)>]>,
    pub access: FastMap<u64, Access>,
    /// (step, address of the branch, label): decisions taken on values of the frozen moment.
    pub branches: Vec<(u64, u64, L)>,
    pub decisions: bool,
    /// (address, bytes) stored by the current instruction.
    pub stores: Vec<(u64, u32)>,
    pub step: u64,
    /// AVX instructions met.
    pub avx: u64,
}

fn slot(r: Register) -> (usize, usize) {
    match r {
        Register::AH => (0, 1), Register::CH => (1, 1), Register::DH => (2, 1), Register::BH => (3, 1),
        r => (r.full_register().number(), 0),
    }
}

impl<'w> Taint<'w> {
    pub fn new(w: &'w World<'w>) -> Self {
        Self { w, labels: Labels::new(), g: [[0; 8]; 16], x: [[0; 16]; 16], y: [[0; 16]; 16], flags: 0, st: [0; 8], mem: vec![], index: FastMap::default(), near: vec![std::cell::Cell::new((u64::MAX, u32::MAX)); NEAR].into_boxed_slice(), access: FastMap::default(), branches: vec![], decisions: true, stores: vec![], step: 0, avx: 0 }
    }
    fn page(&self, p: u64, s: &Space<'_>) -> Box<[L; PAGE]> {
        let a = p * PAGE as u64;
        let mut b: Box<[L; PAGE]> = vec![0; PAGE].into_boxed_slice().try_into().unwrap();
        if !s.is_scratch(a) && a >> 47 == 0 { for (i, l) in b.iter_mut().enumerate() { *l = a + i as u64 } }
        b
    }
    fn place(&self, p: u64) -> u32 {
        let c = &self.near[p as usize % NEAR]; let (q, i) = c.get();
        if q == p { return i }
        let i = self.index.get(&p).copied().unwrap_or(u32::MAX); c.set((p, i)); i
    }
    pub fn get(&self, a: u64, s: &Space<'_>) -> L {
        match self.place(a / PAGE as u64) {
            u32::MAX => if s.is_scratch(a) || a >> 47 != 0 { 0 } else { a },
            i => self.mem[i as usize].1[a as usize % PAGE],
        }
    }
    pub fn set(&mut self, a: u64, l: L, s: &Space<'_>) {
        let p = a / PAGE as u64; let mut i = self.place(p);
        if i == u32::MAX { let b = self.page(p, s); i = self.mem.len() as u32; self.mem.push((p, b)); self.index.insert(p, i); self.near[p as usize % NEAR].set((p, i)); }
        self.mem[i as usize].1[a as usize % PAGE] = l;
    }
    pub fn copy(&mut self, to: u64, from: u64, n: u64, s: &Space<'_>) {
        let ls: Vec<L> = (0..n).map(|i| self.get(from + i, s)).collect();
        if n > 0 && ls[0] == from { let (l, step) = (self.whole(RDX), self.step); let p = self.labels.pointer(l, self.w); self.access.entry(from).or_insert(Access { size: n as u32, float: false, base: from, pointer: p, rip: 0, step }); }
        for (i, l) in ls.into_iter().enumerate() { self.set(to + i as u64, l, s) }
    }
    pub fn fill(&mut self, to: u64, n: u64, l: L, s: &Space<'_>) { for i in 0..n { self.set(to + i, l, s) } }
    pub fn whole(&mut self, r: usize) -> L { let v = self.g[r]; self.labels.all(&v) }
    fn register(&mut self, r: Register) -> L { if r == Register::None || r == Register::RIP || !r.is_gpr() { 0 } else { self.whole(r.full_register().number()) } }

    pub(super) fn address(ins: &Instruction, cpu: &Cpu, s: &Space<'_>) -> u64 {
        ins.virtual_address((0..ins.op_count()).find(|&i| ins.op_kind(i) == OpKind::Memory).unwrap_or(0), 0, |r, _, _| match r {
            Register::GS => Some(s.gs),
            r if r.is_segment_register() => Some(0),
            r => Some(cpu.gpr[r.full_register().number()] & simd::mask(r.size())),
        }).unwrap_or(0)
    }
    /// The labels of `n` bytes read from memory by `ins`.
    pub(super) fn load(&mut self, ins: &Instruction, cpu: &Cpu, n: usize, s: &Space<'_>) -> [L; 16] {
        let at = Self::address(ins, cpu, s);
        let mut out = [0; 16];
        for (i, o) in out.iter_mut().enumerate().take(n.min(16)) { *o = self.get(at + i as u64, s) }
        let (base, index) = (ins.memory_base(), ins.memory_index());
        let bl = self.register(base);
        let il = self.register(index);
        if out[0] == at && !self.access.contains_key(&at) {
            // what is read in fewer than 8 bytes is no pointer, whatever it looks like together with its neighbours
            if n < 8 { self.labels.not_pointer(at) }
            let p = self.labels.pointer(bl, self.w);
            let p = if p == 0 { self.labels.pointer(il, self.w) } else { p };
            let bv = if base.is_gpr() { cpu.gpr[base.full_register().number()] } else { 0 };
            let float = matches!(ins.mnemonic(), M::Movss | M::Movsd | M::Cvtss2sd | M::Cvttss2si | M::Cvttsd2si | M::Addss | M::Subss | M::Mulss | M::Comiss | M::Ucomiss | M::Divss | M::Cvtsd2ss | M::Fld);
            self.access.insert(at, Access { size: n as u32, float, base: bv, pointer: p, rip: ins.ip(), step: self.step });
        }
        if bl != 0 || il != 0 {
            let l = self.labels.join(bl, il);
            let v = self.labels.value(l, self.w);
            if v != 0 { let v = self.labels.via(v); for o in out.iter_mut().take(n.min(16)) { *o = self.labels.join(*o, v) } }
        }
        out
    }
    pub(super) fn size(ins: &Instruction, op: u32) -> usize {
        match ins.op_kind(op) { OpKind::Register => ins.op_register(op).size(), OpKind::Memory => ins.memory_size().size(), _ => 8 }
    }
    pub(super) fn operand(&mut self, ins: &Instruction, op: u32, cpu: &Cpu, s: &Space<'_>) -> ([L; 16], usize) {
        let n = Self::size(ins, op);
        match ins.op_kind(op) {
            OpKind::Register => {
                let r = ins.op_register(op);
                if r.is_xmm() || r.is_ymm() { return (self.x[r.number()], 16) }
                if !r.is_gpr() { return ([0; 16], n) }
                let (i, h) = slot(r);
                let mut o = [0; 16];
                o[..n].copy_from_slice(&self.g[i][h..h + n]);
                (o, n)
            }
            OpKind::Memory => (self.load(ins, cpu, n, s), n.min(16)),
            _ => ([0; 16], n),
        }
    }
    pub(super) fn join_of(&mut self, o: &([L; 16], usize)) -> L { self.labels.all(&o.0[..o.1.min(16)]) }
    pub(super) fn put(&mut self, ins: &Instruction, op: u32, v: &[L; 16], cpu: &Cpu, s: &Space<'_>) {
        match ins.op_kind(op) {
            OpKind::Register => {
                let r = ins.op_register(op);
                if r.is_xmm() || r.is_ymm() { self.x[r.number()] = *v; return }
                if !r.is_gpr() { return }
                let (i, h) = slot(r);
                let n = r.size();
                self.g[i][h..h + n].copy_from_slice(&v[..n]);
                if n == 4 { self.g[i][4..].fill(0) }
            }
            OpKind::Memory => {
                let at = Self::address(ins, cpu, s);
                let n = ins.memory_size().size().min(16);
                for (i, l) in v.iter().enumerate().take(n) { self.set(at + i as u64, *l, s) }
                self.stores.push((at, n as u32));
            }
            _ => {}
        }
    }
    fn branch(&mut self, ins: &Instruction) {
        let l = self.labels.value(self.flags, self.w);
        if l != 0 && self.decisions { self.branches.push((self.step, ins.ip(), l)) }
    }

    /// Follows `ins`, which `cpu` is about to run.
    #[allow(clippy::too_many_lines)]
    pub fn follow(&mut self, ins: &Instruction, cpu: &Cpu, s: &mut Space<'w>) {
        self.stores.clear();
        let m = ins.mnemonic();
        if ins.encoding() == iced_x86::EncodingKind::VEX && self.vex(ins, cpu, s) { return }
        if ins.is_jcc_short_or_near() { self.branch(ins); return }
        if ins.is_string_instruction() { self.string(ins, cpu, s); return }
        let n0 = if ins.op_count() > 0 { Self::size(ins, 0) } else { 0 };
        if ins.condition_code() != iced_x86::ConditionCode::None {
            if ins.op_count() == 1 { let v = [self.flags; 16]; self.put(ins, 0, &v, cpu, s); return }
            self.branch(ins);
            let yes = condition(ins, cpu);
            let v = self.operand(ins, u32::from(yes), cpu, s).0;
            self.put(ins, 0, &v, cpu, s);
            return;
        }
        let same = ins.op_count() == 2 && ins.op_kind(0) == OpKind::Register && ins.op_kind(1) == OpKind::Register && ins.op0_register() == ins.op1_register();
        match m {
            M::Mov | M::Movnti | M::Movzx | M::Movaps | M::Movapd | M::Movups | M::Movupd | M::Movdqa | M::Movdqu | M::Lddqu | M::Movntps | M::Movntpd | M::Movntdq | M::Movntdqa => {
                let (v, _) = self.operand(ins, 1, cpu, s); self.put(ins, 0, &v, cpu, s);
            }
            M::Movd | M::Movq => {
                let (mut v, n) = self.operand(ins, 1, cpu, s);
                for l in v.iter_mut().skip(n.min(if m == M::Movd { 4 } else { 8 })) { *l = 0 }
                self.put(ins, 0, &v, cpu, s);
            }
            M::Movsx | M::Movsxd => {
                let (mut v, n) = self.operand(ins, 1, cpu, s);
                let top = v[n - 1]; for l in v.iter_mut().skip(n) { *l = top }
                self.put(ins, 0, &v, cpu, s);
            }
            M::Movss | M::Movsd => {
                let n = if m == M::Movss { 4 } else { 8 };
                let (v, _) = self.operand(ins, 1, cpu, s);
                let mut r = if ins.op_kind(0) == OpKind::Register && ins.op_kind(1) == OpKind::Register { self.x[ins.op0_register().number()] } else { [0; 16] };
                r[..n].copy_from_slice(&v[..n]);
                self.put(ins, 0, &r, cpu, s);
            }
            M::Movlps | M::Movlpd | M::Movhps | M::Movhpd => {
                let high = matches!(m, M::Movhps | M::Movhpd);
                let (v, _) = self.operand(ins, 1, cpu, s);
                if ins.op_kind(0) == OpKind::Memory { let mut r = [0; 16]; let o = if high { 8 } else { 0 }; r[..8].copy_from_slice(&v[o..o + 8]); self.put(ins, 0, &r, cpu, s) }
                else { let mut r = self.x[ins.op0_register().number()]; let o = if high { 8 } else { 0 }; r[o..o + 8].copy_from_slice(&v[..8]); self.put(ins, 0, &r, cpu, s) }
            }
            M::Lea => { let (b, i) = (self.register(ins.memory_base()), self.register(ins.memory_index())); let l = self.labels.join(b, i); self.put(ins, 0, &[l; 16], cpu, s) }
            M::Push => { let (v, _) = self.operand(ins, 0, cpu, s); let at = cpu.gpr[RSP].wrapping_sub(8); for i in 0..8 { self.set(at + i, v[i as usize], s) } }
            M::Pop => { let at = cpu.gpr[RSP]; let mut v = [0; 16]; for i in 0..8 { v[i as usize] = self.get(at + i, s) } self.put(ins, 0, &v, cpu, s) }
            M::Leave => { let at = cpu.gpr[5]; for i in 0..8 { self.g[5][i as usize] = self.get(at + i, s) } self.g[RSP] = [0; 8]; }
            M::Call => { let at = cpu.gpr[RSP].wrapping_sub(8); for i in 0..8 { self.set(at + i, 0, s) } }
            M::Cmp | M::Test | M::Ucomiss | M::Ucomisd | M::Comiss | M::Comisd | M::Ptest | M::Bt => {
                let a = self.operand(ins, 0, cpu, s); let b = self.operand(ins, 1, cpu, s);
                let n = match m { M::Ucomiss | M::Comiss => 4, M::Ucomisd | M::Comisd => 8, _ => 16 };
                let a = self.labels.all(&a.0[..a.1.min(n)]); let b = self.labels.all(&b.0[..b.1.min(n)]);
                self.flags = self.labels.join(a, b);
            }
            M::Sub | M::Sbb | M::Xor if same => { let l = if m == M::Sbb { self.flags } else { 0 }; self.flags = l; self.put(ins, 0, &[l; 16], cpu, s) }
            M::Pxor | M::Xorps | M::Xorpd | M::Pcmpeqb | M::Pcmpeqw | M::Pcmpeqd | M::Pcmpeqq | M::Psubb | M::Psubw | M::Psubd | M::Psubq if same => self.put(ins, 0, &[0; 16], cpu, s),
            M::Add | M::Sub | M::Adc | M::Sbb => {
                let a = self.operand(ins, 0, cpu, s); let b = self.operand(ins, 1, cpu, s);
                let a = self.join_of(&a); let b = self.join_of(&b); let mut l = self.labels.join(a, b);
                if matches!(m, M::Adc | M::Sbb) { l = self.labels.join(l, self.flags) }
                self.flags = l; self.put(ins, 0, &[l; 16], cpu, s);
            }
            M::And | M::Or | M::Xor => {
                let a = self.operand(ins, 0, cpu, s); let b = self.operand(ins, 1, cpu, s);
                let imm = ins.try_immediate(1).ok();
                let mut r = [0; 16];
                for i in 0..n0.min(8) {
                    let k = imm.map(|v| (v >> (i * 8)) as u8);
                    r[i] = match (m, k) { (M::And, Some(0)) | (M::Or, Some(0xFF)) => 0, (_, Some(_)) => a.0[i], _ => self.labels.join(a.0[i], b.0[i]) };
                }
                self.flags = self.labels.all(&r[..n0.min(8)]); self.put(ins, 0, &r, cpu, s);
            }
            M::Not => { let a = self.operand(ins, 0, cpu, s); self.put(ins, 0, &a.0, cpu, s) }
            M::Inc | M::Dec | M::Neg => { let a = self.operand(ins, 0, cpu, s); let l = self.join_of(&a); self.flags = l; self.put(ins, 0, &[l; 16], cpu, s) }
            M::Shl | M::Sal | M::Shr | M::Sar | M::Rol | M::Ror => {
                let a = self.operand(ins, 0, cpu, s); let c = self.operand(ins, 1, cpu, s);
                let count = match ins.try_immediate(1) { Ok(v) => v, _ => cpu.gpr[RCX] } as usize & if n0 == 8 { 63 } else { 31 };
                let cl = self.join_of(&c); let cl = self.labels.value(cl, self.w); let cl = self.labels.via(cl);
                let (by, odd) = (count / 8, count % 8 != 0);
                let mut r = [0; 16];
                for i in 0..n0 {
                    let pick = |t: &Self, j: isize| -> L {
                        let n = n0 as isize;
                        match m { M::Rol | M::Ror => a.0[j.rem_euclid(n) as usize], M::Sar if j >= n => a.0[n0 - 1], _ if j < 0 || j >= n => 0, _ => { let _ = t; a.0[j as usize] } }
                    };
                    let i = i as isize; let by = by as isize;
                    let (p, q) = if matches!(m, M::Shl | M::Sal | M::Rol) { (i - by, i - by - 1) } else { (i + by, i + by + 1) };
                    let (p, q) = (pick(self, p), if odd { pick(self, q) } else { 0 });
                    let l = self.labels.join(p, q);
                    r[i as usize] = self.labels.join(l, cl);
                }
                self.flags = self.labels.all(&r[..n0]); self.put(ins, 0, &r, cpu, s);
            }
            M::Bswap | M::Movbe => {
                let o = if m == M::Bswap { 0 } else { 1 };
                let a = self.operand(ins, o, cpu, s); let mut r = [0; 16]; for i in 0..n0 { r[i] = a.0[n0 - 1 - i] } self.put(ins, 0, &r, cpu, s);
            }
            M::Cbw | M::Cwde | M::Cdqe => { let n = match m { M::Cbw => 1, M::Cwde => 2, _ => 4 }; let t = self.g[RAX][n - 1]; for i in n..n * 2 { self.g[RAX][i] = t } if m == M::Cwde { self.g[RAX][4..].fill(0) } }
            M::Cwd | M::Cdq | M::Cqo => { let n = match m { M::Cwd => 2, M::Cdq => 4, _ => 8 }; let t = self.g[RAX][n - 1]; self.g[RDX][..n].fill(t); if n == 4 { self.g[RDX][4..].fill(0) } }
            M::Mul | M::Imul | M::Div | M::Idiv if ins.op_count() == 1 => {
                let a = self.operand(ins, 0, cpu, s); let mut l = self.join_of(&a);
                let v = self.g[RAX]; let r = self.labels.all(&v[..n0]); l = self.labels.join(l, r);
                if matches!(m, M::Div | M::Idiv) && n0 > 1 { let v = self.g[RDX]; let r = self.labels.all(&v[..n0]); l = self.labels.join(l, r) }
                let mut v = [l; 8]; if n0 == 4 { v[4..].fill(0) }
                if n0 == 1 { self.g[RAX][..2].fill(l) } else if n0 == 2 { self.g[RAX][..2].fill(l); self.g[RDX][..2].fill(l) } else { self.g[RAX] = v; self.g[RDX] = v }
                self.flags = l;
            }
            M::Xchg => { let a = self.operand(ins, 0, cpu, s); let b = self.operand(ins, 1, cpu, s); self.put(ins, 0, &b.0, cpu, s); self.put(ins, 1, &a.0, cpu, s) }
            M::Xadd => { let a = self.operand(ins, 0, cpu, s); let b = self.operand(ins, 1, cpu, s); let x = self.join_of(&a); let y = self.join_of(&b); let l = self.labels.join(x, y); self.put(ins, 0, &[l; 16], cpu, s); self.put(ins, 1, &a.0, cpu, s); self.flags = l }
            M::Cmpxchg => { let b = self.operand(ins, 1, cpu, s); let a = self.operand(ins, 0, cpu, s); let x = self.join_of(&a); let y = self.whole(RAX); self.flags = self.labels.join(x, y); self.put(ins, 0, &b.0, cpu, s); }
            M::Pinsrb | M::Pinsrw | M::Pinsrd | M::Pinsrq => { let n = Cpu::inserted_size(m); let at = ins.immediate8() as usize % (16 / n) * n; let b = self.operand(ins, 1, cpu, s); let mut r = self.x[ins.op0_register().number()]; r[at..at + n].copy_from_slice(&b.0[..n]); self.put(ins, 0, &r, cpu, s) }
            M::Pextrb | M::Pextrw | M::Pextrd | M::Pextrq => { let n = Cpu::inserted_size(m); let at = ins.immediate8() as usize % (16 / n) * n; let b = self.operand(ins, 1, cpu, s); let mut r = [0; 16]; r[..n].copy_from_slice(&b.0[at..at + n]); self.put(ins, 0, &r, cpu, s) }
            M::Cvtsi2ss | M::Cvtsi2sd => { let b = self.operand(ins, 1, cpu, s); let l = self.join_of(&b); let mut r = self.x[ins.op0_register().number()]; r[..if m == M::Cvtsi2ss { 4 } else { 8 }].fill(l); self.put(ins, 0, &r, cpu, s) }
            M::Cvttss2si | M::Cvttsd2si | M::Cvtss2si | M::Cvtsd2si => { let b = self.operand(ins, 1, cpu, s); let l = self.labels.all(&b.0[..if matches!(m, M::Cvttss2si | M::Cvtss2si) { 4 } else { 8 }]); self.put(ins, 0, &[l; 16], cpu, s) }
            M::Movmskps | M::Movmskpd | M::Pmovmskb => { let b = self.operand(ins, 1, cpu, s); let l = self.join_of(&b); self.put(ins, 0, &[l; 16], cpu, s) }
            M::Vzeroupper | M::Vzeroall | M::Nop | M::Ret | M::Jmp | M::Endbr64 | M::Pause | M::Mfence | M::Lfence | M::Sfence | M::Prefetchnta | M::Prefetcht0 | M::Prefetcht1 | M::Prefetcht2 | M::Prefetchw | M::Cld | M::Std | M::Ldmxcsr => {}
            M::Cpuid | M::Rdtsc | M::Rdtscp | M::Xgetbv => { for r in [0, 1, 2, 3] { self.g[r] = [0; 8] } }
            M::Packuswb | M::Packsswb | M::Packusdw | M::Packssdw => { let b = self.operand(ins, 1, cpu, s).0; let a = self.x[ins.op0_register().number()]; self.put(ins, 0, &packed(m, &a, &b), cpu, s) }
            _ if is_shuffle(m) => {
                let one = ins.op_count() >= 2 && ins.op_kind(1) != OpKind::Immediate8;
                let a = self.x[ins.op0_register().number()];
                let b = if one { self.operand(ins, 1, cpu, s).0 } else { [0; 16] };
                let tag = |from: u8| u128::from_le_bytes(std::array::from_fn(|i| from + i as u8));
                // Byte shifts take their count where the others take a second vector.
                let r = if one { simd::combine(m, tag(1), tag(17), if ins.op_count() > 2 { ins.immediate8() } else { 0 }) } else { simd::combine(m, tag(1), u128::from(ins.immediate8()), 0) };
                let r = r.unwrap_or(0).to_le_bytes();
                let v: [L; 16] = std::array::from_fn(|i| match r[i] { 0 => 0, t @ 1..=16 => a[t as usize - 1], t => b[(t - 17) as usize & 15] });
                self.put(ins, 0, &v, cpu, s);
            }
            M::Pshufb => {
                let b = self.operand(ins, 1, cpu, s).0; let a = self.x[ins.op0_register().number()];
                let k = if ins.op_kind(1) == OpKind::Register { cpu.xmm[ins.op1_register().number()] } else { let mut k = [0; 16]; s.read(Self::address(ins, cpu, s), &mut k); u128::from_le_bytes(k) }.to_le_bytes();
                let mut v = [0; 16];
                for i in 0..16 { let l = if k[i] & 0x80 != 0 { 0 } else { a[k[i] as usize & 15] }; let c = self.labels.value(b[i], self.w); let c = self.labels.via(c); v[i] = self.labels.join(l, c) }
                self.put(ins, 0, &v, cpu, s);
            }
            _ => self.other(ins, cpu, s, n0),
        }
    }

    /// Anything else: every lane written may come from the same lane of every operand.
    fn other(&mut self, ins: &Instruction, cpu: &Cpu, s: &mut Space<'w>, n0: usize) {
        if ins.op_count() == 0 { return }
        let vector = ins.op_kind(0) == OpKind::Register && (ins.op0_register().is_xmm() || ins.op0_register().is_ymm());
        let m = ins.mnemonic();
        if !vector {
            let mut l = 0;
            for op in u32::from(ins.op_count() > 1 && !matches!(m, M::Bts | M::Btr | M::Btc | M::Shld | M::Shrd) && !(m == M::Imul && ins.op_count() == 2))..ins.op_count() { let o = self.operand(ins, op, cpu, s); let o = self.join_of(&o); l = self.labels.join(l, o) }
            if matches!(m, M::Bsf | M::Bsr | M::Tzcnt | M::Lzcnt | M::Popcnt | M::Bts | M::Btr | M::Btc | M::Shld | M::Shrd | M::Imul) { self.flags = l }
            self.put(ins, 0, &[l; 16], cpu, s);
            return;
        }
        let single = matches!(m, M::Addss | M::Subss | M::Mulss | M::Divss | M::Minss | M::Maxss | M::Sqrtss | M::Cmpss | M::Roundss | M::Cvtsd2ss | M::Rcpss | M::Rsqrtss);
        let double = matches!(m, M::Addsd | M::Subsd | M::Mulsd | M::Divsd | M::Minsd | M::Maxsd | M::Sqrtsd | M::Cmpsd | M::Roundsd | M::Cvtss2sd);
        if single || double {
            let a = self.x[ins.op0_register().number()];
            let b = self.operand(ins, 1, cpu, s).0;
            let from = match m { M::Cvtsd2ss => 8, M::Cvtss2sd => 4, _ if single => 4, _ => 8 };
            let to = if single { 4 } else { 8 };
            let mut l = self.labels.all(&b[..from]);
            if !matches!(m, M::Sqrtss | M::Sqrtsd | M::Cvtsd2ss | M::Cvtss2sd | M::Roundss | M::Roundsd | M::Rcpss | M::Rsqrtss) { let x = self.labels.all(&a[..to]); l = self.labels.join(l, x) }
            let mut r = a; r[..to].fill(l);
            self.put(ins, 0, &r, cpu, s);
            return;
        }
        let lane = lane_of(m);
        let mut sources = vec![];
        let first = u32::from(ins.op_count() > 1 && matches!(m, M::Cvtdq2ps | M::Cvttps2dq | M::Cvtps2dq | M::Cvtdq2pd | M::Cvtps2pd | M::Sqrtps | M::Sqrtpd));
        for op in first..ins.op_count() { if ins.op_kind(op) != OpKind::Immediate8 { sources.push(self.operand(ins, op, cpu, s).0) } }
        let mut r = [0; 16];
        for i in (0..16).step_by(lane) {
            let mut l = 0;
            for o in &sources { let x = self.labels.all(&o[i..i + lane]); l = self.labels.join(l, x) }
            r[i..i + lane].fill(l);
        }
        let _ = n0;
        self.put(ins, 0, &r, cpu, s);
    }

    fn string(&mut self, ins: &Instruction, cpu: &Cpu, s: &mut Space<'w>) {
        if (ins.has_rep_prefix() || ins.has_repne_prefix()) && cpu.gpr[RCX] == 0 { return }
        let n = ins.memory_size().size();
        let (si, di) = (cpu.gpr[RSI], cpu.gpr[RDI]);
        match ins.mnemonic() {
            M::Movsb | M::Movsw | M::Movsd | M::Movsq => { for i in 0..n as u64 { let l = self.get(si + i, s); self.set(di + i, l, s) } if self.get(si, s) != 0 && !self.access.contains_key(&si) { let l = self.whole(RSI); let p = self.labels.pointer(l, self.w); self.access.insert(si, Access { size: n as u32, float: false, base: si, pointer: p, rip: ins.ip(), step: self.step }); } self.stores.push((di, n as u32)) }
            M::Stosb | M::Stosw | M::Stosd | M::Stosq => { for i in 0..n { let l = self.g[RAX][i]; self.set(di + i as u64, l, s) } self.stores.push((di, n as u32)) }
            M::Lodsb | M::Lodsw | M::Lodsd | M::Lodsq => { for i in 0..n { self.g[RAX][i] = self.get(si + i as u64, s) } if n == 4 { self.g[RAX][4..].fill(0) } }
            M::Scasb | M::Scasw | M::Scasd | M::Scasq => { let l = self.get(di, s); let a = self.g[RAX][0]; self.flags = self.labels.join(l, a) }
            _ => { let a = self.get(si, s); let b = self.get(di, s); self.flags = self.labels.join(a, b) }
        }
    }
    /// Every byte of the game's own memory whose label is not the byte itself: what the run wrote.
    pub fn written(&self, s: &Space<'_>) -> Vec<(u64, L)> {
        let mut out = vec![];
        for (p, ls) in &self.mem { let a = p * PAGE as u64; for (i, l) in ls.iter().enumerate() { let at = a + i as u64; if *l != at && *l != 0 { out.push((at, *l)) } } }
        let _ = s; out.sort_unstable(); out
    }
    pub fn is_many(l: L) -> bool { l == MANY }
}

/// A pack keeps the low half of every lane: the lanes of the first source, then those of the second.
pub(super) fn packed(m: M, a: &[L; 16], b: &[L; 16]) -> [L; 16] {
    let half = if matches!(m, M::Packuswb | M::Packsswb) { 1 } else { 2 };
    std::array::from_fn(|i| { let (v, i) = if i < 8 { (a, i) } else { (b, i - 8) }; v[i / half * half * 2 + i % half] })
}

/// Bytes that go together in an operation on vectors.
pub(super) fn lane_of(m: M) -> usize {
    let bytewise = matches!(m, M::Pand | M::Pandn | M::Por | M::Pxor | M::Andps | M::Andpd | M::Andnps | M::Andnpd | M::Orps | M::Orpd | M::Xorps | M::Xorpd | M::Pminub | M::Pmaxub | M::Paddb | M::Psubb | M::Pcmpeqb | M::Pcmpgtb | M::Paddusb | M::Psubusb | M::Pavgb);
    let words = matches!(m, M::Paddw | M::Psubw | M::Pmullw | M::Pmulhw | M::Pmulhuw | M::Pcmpeqw | M::Pcmpgtw | M::Psllw | M::Psrlw | M::Psraw | M::Pminsw | M::Pmaxsw);
    let dwords = matches!(m, M::Paddd | M::Psubd | M::Pmulld | M::Pcmpeqd | M::Pcmpgtd | M::Pslld | M::Psrld | M::Psrad | M::Addps | M::Subps | M::Mulps | M::Divps | M::Minps | M::Maxps | M::Cvtdq2ps | M::Cvttps2dq | M::Cvtps2dq | M::Pmaddwd);
    if bytewise { 1 } else if words { 2 } else if dwords { 4 } else if matches!(m, M::Paddq | M::Psubq | M::Pmuludq | M::Psllq | M::Psrlq | M::Psadbw | M::Addpd | M::Subpd | M::Mulpd | M::Divpd | M::Minpd | M::Maxpd | M::Cvtdq2pd | M::Cvtps2pd) { 8 } else { 16 }
}

fn is_shuffle(m: M) -> bool {
    matches!(m, M::Punpcklbw | M::Punpcklwd | M::Punpckldq | M::Punpcklqdq | M::Punpckhbw | M::Punpckhwd | M::Punpckhdq | M::Punpckhqdq | M::Unpcklps | M::Unpcklpd | M::Unpckhps | M::Unpckhpd | M::Movlhps | M::Movhlps | M::Shufps | M::Shufpd | M::Pshufd | M::Pshuflw | M::Pshufhw | M::Palignr | M::Pslldq | M::Psrldq | M::Blendps | M::Blendpd | M::Pblendw | M::Insertps | M::Movddup | M::Movsldup | M::Movshdup | M::Pmovzxbw | M::Pmovzxbd | M::Pmovzxbq | M::Pmovzxwd | M::Pmovzxwq | M::Pmovzxdq)
}

fn condition(ins: &Instruction, cpu: &Cpu) -> bool {
    use iced_x86::ConditionCode as C;
    let (cf, pf, zf, sf, of) = (cpu.cf, cpu.pf, cpu.zf, cpu.sf, cpu.of);
    match ins.condition_code() {
        C::None => true, C::o => of, C::no => !of, C::b => cf, C::ae => !cf, C::e => zf, C::ne => !zf, C::be => cf || zf, C::a => !cf && !zf,
        C::s => sf, C::ns => !sf, C::p => pf, C::np => !pf, C::l => sf != of, C::ge => sf == of, C::le => zf || sf != of, C::g => !zf && sf == of,
    }
}
