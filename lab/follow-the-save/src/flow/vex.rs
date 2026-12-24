//! The same for AVX. What only moves bytes about is run once more on numbered bytes, by the interpreter itself:
//! the numbers that come out say where each byte went. Everything else goes lane by lane.
use iced_x86::{Instruction, Mnemonic as M, OpKind, Register};

use crate::avx::{fused_lanes, sse_form};
use crate::cpu::{Cpu, Memory, RDX};
use crate::frozen::Space;

use super::label::L;
use super::taint::{lane_of, Taint};

type Wide = [[L; 16]; 2];

/// Memory whose bytes are numbers from `tag` on, or the real ones where they only choose.
struct Numbered<'a, 'w> { real: &'a mut Space<'w>, at: u64, tag: Option<u8>, wrote: Vec<(u64, u8)> }
impl Memory for Numbered<'_, '_> {
    fn read(&mut self, address: u64, size: usize) -> Option<u128> {
        let Some(tag) = self.tag else { return Memory::read(self.real, address, size) };
        let from = address.wrapping_sub(self.at) as u8;
        let mut b = [0; 16]; for (i, x) in b.iter_mut().enumerate().take(size) { *x = tag + from + i as u8 }
        Some(u128::from_le_bytes(b))
    }
    fn write(&mut self, address: u64, size: usize, value: u128) -> Option<()> {
        for (i, x) in value.to_le_bytes().iter().enumerate().take(size) { self.wrote.push((address + i as u64, *x)) }
        Some(())
    }
    fn gs_base(&self) -> u64 { self.real.gs }
}

fn vector(r: Register) -> bool { r.is_xmm() || r.is_ymm() }

impl<'w> Taint<'w> {
    fn wide(&mut self, ins: &Instruction, op: u32, cpu: &Cpu, s: &Space<'w>) -> Wide {
        match ins.op_kind(op) {
            OpKind::Register if vector(ins.op_register(op)) => { let r = ins.op_register(op); [self.x[r.number()], if r.is_ymm() { self.y[r.number()] } else { [0; 16] }] }
            OpKind::Memory => {
                let n = ins.memory_size().size(); let low = self.load(ins, cpu, n, s); let mut high = [0; 16];
                if n > 16 {
                    let at = Self::address(ins, cpu, s);
                    // an index that picked the first byte picked all of them
                    let first = self.get(at, s); let picked = if low[0] == first { 0 } else { let v = self.labels.list(low[0]).into_iter().filter(|a| a & super::label::VIA != 0); let mut l = 0; for a in v.collect::<Vec<_>>() { l = self.labels.join(l, a) } l };
                    for i in 0..(n - 16).min(16) { let l = self.get(at + 16 + i as u64, s); high[i] = self.labels.join(l, picked) }
                }
                [low, high]
            }
            _ => [self.operand(ins, op, cpu, s).0, [0; 16]],
        }
    }
    fn wide_put(&mut self, ins: &Instruction, op: u32, v: &Wide, cpu: &Cpu, s: &Space<'w>) {
        match ins.op_kind(op) {
            OpKind::Register if vector(ins.op_register(op)) => { let r = ins.op_register(op); self.x[r.number()] = v[0]; self.y[r.number()] = if r.is_ymm() { v[1] } else { [0; 16] } }
            OpKind::Memory => {
                let at = Self::address(ins, cpu, s); let n = ins.memory_size().size().min(32);
                for i in 0..n { self.set(at + i as u64, v[i / 16][i % 16], s) }
                self.stores.push((at, n as u32));
            }
            _ => self.put(ins, op, &v[0], cpu, s),
        }
    }
    fn whole_of(&mut self, v: &Wide, n: usize) -> L { let a = self.labels.all(&v[0][..n.min(16)]); let b = if n > 16 { self.labels.all(&v[1]) } else { 0 }; self.labels.join(a, b) }
    /// What only decided something: values, not the pointers beside them.
    fn chose(&mut self, l: L) -> L { let l = self.labels.value(l, self.w); self.labels.via(l) }

    /// Follows an AVX instruction. False: it works on the general registers alone, like any other.
    pub(super) fn vex(&mut self, ins: &Instruction, cpu: &Cpu, s: &mut Space<'w>) -> bool {
        let m = ins.mnemonic(); let count = ins.op_count(); self.avx += 1;
        match m {
            M::Vzeroupper => { self.y = [[0; 16]; 16]; return true }
            M::Vzeroall => { self.x = [[0; 16]; 16]; self.y = [[0; 16]; 16]; return true }
            M::Mulx => { let b = self.operand(ins, 2, cpu, s); let b = self.join_of(&b); let d = self.whole(RDX); let l = self.labels.join(b, d); self.put(ins, 1, &[l; 16], cpu, s); self.put(ins, 0, &[l; 16], cpu, s); return true }
            _ => {}
        }
        if !(0..count).any(|o| ins.op_kind(o) == OpKind::Register && vector(ins.op_register(o))) { return m == M::Vldmxcsr || m == M::Vstmxcsr }
        if matches!(m, M::Vmovaps | M::Vmovapd | M::Vmovups | M::Vmovupd | M::Vmovdqa | M::Vmovdqu | M::Vlddqu | M::Vmovntps | M::Vmovntpd | M::Vmovntdq | M::Vmovntdqa) {
            let v = self.wide(ins, 1, cpu, s); self.wide_put(ins, 0, &v, cpu, s); return true
        }
        if matches!(m, M::Vucomiss | M::Vucomisd | M::Vcomiss | M::Vcomisd | M::Vptest | M::Vtestps | M::Vtestpd) {
            let n = match m { M::Vucomiss | M::Vcomiss => 4, M::Vucomisd | M::Vcomisd => 8, _ => 32 };
            let (a, b) = (self.wide(ins, 0, cpu, s), self.wide(ins, 1, cpu, s)); let (a, b) = (self.whole_of(&a, n), self.whole_of(&b, n)); self.flags = self.labels.join(a, b); return true
        }
        let same = count == 3 && ins.op_kind(1) == OpKind::Register && ins.op_kind(2) == OpKind::Register && ins.op1_register() == ins.op2_register();
        if same && matches!(m, M::Vpxor | M::Vxorps | M::Vxorpd | M::Vpcmpeqb | M::Vpcmpeqw | M::Vpcmpeqd | M::Vpcmpeqq | M::Vpsubb | M::Vpsubw | M::Vpsubd | M::Vpsubq) { self.wide_put(ins, 0, &[[0; 16]; 2], cpu, s); return true }
        if moves(m) && self.moved(ins, cpu, s) { return true }
        if matches!(m, M::Vmovmskps | M::Vmovmskpd | M::Vpmovmskb | M::Vcvttss2si | M::Vcvttsd2si | M::Vcvtss2si | M::Vcvtsd2si) {
            let n = match m { M::Vcvttss2si | M::Vcvtss2si => 4, M::Vcvttsd2si | M::Vcvtsd2si => 8, _ => 32 };
            let b = self.wide(ins, 1, cpu, s); let l = self.whole_of(&b, n); self.put(ins, 0, &[l; 16], cpu, s); return true
        }
        let from = |s: &str| format!("{m:?}").ends_with(s);
        let fused = fused_lanes(m); let last = count - 1;
        if fused.is_some_and(|f| f.1) || fused.is_none() && !matches!(m, M::Vpabsd | M::Vpsignd) && (from("ss") || from("sd") || matches!(m, M::Vcvtss2sd | M::Vcvtsd2ss)) || matches!(m, M::Vcvtsi2ss | M::Vcvtsi2sd) {
            // the lowest lane is worked out, the rest comes from the first source
            let (to, of) = match m { M::Vcvtss2sd => (8, 4), M::Vcvtsd2ss => (4, 8), M::Vcvtsi2ss => (4, 8), M::Vcvtsi2sd => (8, 8), _ => { let n = fused.map_or(if from("ss") { 4 } else { 8 }, |f| f.0); (n, n) } };
            let a = self.wide(ins, u32::from(fused.is_none()), cpu, s); let b = self.wide(ins, 2, cpu, s);
            let mut l = self.whole_of(&b, of);
            if let Some((n, _)) = fused { let c = self.wide(ins, 1, cpu, s); let (c, a) = (self.whole_of(&c, n), self.whole_of(&a, n)); l = self.labels.join(l, c); l = self.labels.join(l, a) }
            else if !matches!(m, M::Vsqrtss | M::Vsqrtsd | M::Vcvtsd2ss | M::Vcvtss2sd | M::Vroundss | M::Vroundsd | M::Vrcpss | M::Vrsqrtss | M::Vcvtsi2ss | M::Vcvtsi2sd) { let a = self.whole_of(&a, of); l = self.labels.join(l, a) }
            let mut r = [a[0], [0; 16]]; r[0][..to].fill(l); self.wide_put(ins, 0, &r, cpu, s); return true
        }
        let form = sse_form(m).unwrap_or(M::INVALID);
        let widens = matches!(form, M::Cvtdq2pd | M::Cvtps2pd); let narrows = matches!(form, M::Cvtpd2ps | M::Cvttpd2dq | M::Cvtpd2dq);
        if widens || narrows {
            let b = self.wide(ins, 1, cpu, s); let mut r = [[0; 16]; 2];
            for i in 0..4 { let (to, of) = if widens { (8, 4) } else { (4, 8) }; let (p, q) = (i * of, i * to); let l = self.labels.all(&b[p / 16][p % 16..p % 16 + of]); r[q / 16][q % 16..q % 16 + to].fill(l) }
            self.wide_put(ins, 0, &r, cpu, s); return true
        }
        if matches!(form, M::Packuswb | M::Packsswb | M::Packusdw | M::Packssdw) {
            let (a, b) = (self.wide(ins, 1, cpu, s), self.wide(ins, 2, cpu, s));
            let r = [super::taint::packed(form, &a[0], &b[0]), super::taint::packed(form, &a[1], &b[1])]; self.wide_put(ins, 0, &r, cpu, s); return true
        }
        let shift = matches!(form, M::Psllw | M::Pslld | M::Psllq | M::Psrlw | M::Psrld | M::Psrlq | M::Psraw | M::Psrad);
        let lane = match m { _ if fused.is_some() => fused.unwrap().0, M::Vpsllvd | M::Vpsrlvd | M::Vpsravd => 4, M::Vpsllvq | M::Vpsrlvq => 8, _ => lane_of(form) };
        let mut sources = vec![]; let mut by = 0;
        for op in u32::from(fused.is_none())..count {
            if ins.op_kind(op) == OpKind::Immediate8 { continue }
            let v = self.wide(ins, op, cpu, s);
            if shift && op == last { let l = self.whole_of(&v, 8); by = self.chose(l); } else { sources.push(v) }
        }
        let mut r = [[0; 16]; 2];
        for (h, r) in r.iter_mut().enumerate() { for i in (0..16).step_by(lane) {
            let mut l = 0; for o in &sources { let x = self.labels.all(&o[h][i..i + lane]); l = self.labels.join(l, x) }
            if l != 0 { l = self.labels.join(l, by) } r[i..i + lane].fill(l);
        } }
        self.wide_put(ins, 0, &r, cpu, s); true
    }

    /// Runs an instruction that only moves bytes on numbered bytes.
    fn moved(&mut self, ins: &Instruction, cpu: &Cpu, s: &mut Space<'w>) -> bool {
        let m = ins.mnemonic(); let count = ins.op_count(); let stores = ins.op_kind(0) == OpKind::Memory;
        let chooser = match m {
            M::Vpshufb => Some(2), M::Vpermilps | M::Vpermilpd if ins.op_kind(2) != OpKind::Immediate8 => Some(2), M::Vpermd | M::Vpermps => Some(1),
            M::Vpblendvb | M::Vblendvps | M::Vblendvpd => Some(3), M::Vmaskmovps | M::Vmaskmovpd | M::Vpmaskmovd | M::Vpmaskmovq => Some(1), _ => None,
        };
        let mut c = Cpu { gpr: cpu.gpr, rip: cpu.rip, ..Cpu::default() }; let mut from: [Wide; 4] = [[[0; 16]; 2]; 4]; let mut by: Wide = [[0; 16]; 2]; let mut tag = None;
        if let Some(k) = chooser {
            by = self.wide(ins, k, cpu, s);
            if ins.op_kind(k) == OpKind::Register {
                let r = ins.op_register(k); let n = r.number(); c.xmm[n] = cpu.xmm[n]; c.ymm_high[n] = cpu.ymm_high[n];
                if (1..count).any(|o| o != k && ins.op_kind(o) == OpKind::Register && ins.op_register(o).number() == n) { return false }
            }
        }
        for op in 1..count {
            if chooser == Some(op) || ins.op_kind(op) == OpKind::Immediate8 { continue }
            from[op as usize] = self.wide(ins, op, cpu, s); let first = (op as u8 - 1) * 32 + 1;
            let number = |half: u8| u128::from_le_bytes(std::array::from_fn(|i| first + half * 16 + i as u8));
            match ins.op_kind(op) {
                OpKind::Register => { let r = ins.op_register(op); if vector(r) { c.xmm[r.number()] = number(0); c.ymm_high[r.number()] = number(1) } else { c.gpr[r.full_register().number()] = number(0) as u64 } }
                _ => tag = Some(first),
            }
        }
        let at = if (0..count).any(|o| ins.op_kind(o) == OpKind::Memory) { Self::address(ins, cpu, s) } else { 0 };
        let mut memory = Numbered { real: s, at, tag, wrote: vec![] };
        if c.avx(ins, &mut memory).is_err() { return false }
        let wrote = memory.wrote;
        let mut last = 0; let signed = matches!(m, M::Vpmovsxbw | M::Vpmovsxbd | M::Vpmovsxbq | M::Vpmovsxwd | M::Vpmovsxwq | M::Vpmovsxdq);
        let of = |t: u8| -> L { if t == 0 { 0 } else { let k = usize::from(t - 1); from[k / 32 + 1][k % 32 / 16][k % 16] } };
        let mut label = |t: u8| -> L { let l = of(t); if signed && t == 0 { last } else { last = l; l } };
        if stores {
            for (a, t) in &wrote { let l = label(*t); self.set(*a, l, s) }
            if let (Some(a), Some(z)) = (wrote.first(), wrote.last()) { self.stores.push((a.0, (z.0 + 1 - a.0) as u32)) }
            return true;
        }
        let r = ins.op0_register();
        if !vector(r) { let v: [u8; 16] = u128::from(c.gpr[r.full_register().number()]).to_le_bytes(); let v = v.map(&mut label); self.put(ins, 0, &v, cpu, s); return true }
        let mut v = [c.xmm[r.number()], c.ymm_high[r.number()]].map(|h| h.to_le_bytes().map(&mut label));
        if chooser.is_some() {
            let n = if m == M::Vpshufb || m == M::Vpblendvb { 1 } else if matches!(m, M::Vpermilpd | M::Vblendvpd | M::Vmaskmovpd | M::Vpmaskmovq) { 8 } else { 4 };
            for h in 0..2 { for i in (0..16).step_by(n) { let l = self.labels.all(&by[h][i..i + n]); let l = self.chose(l); if l != 0 { for k in i..i + n { v[h][k] = self.labels.join(v[h][k], l) } } } }
        }
        self.wide_put(ins, 0, &v, cpu, s); true
    }
}

/// Instructions whose result is made of whole bytes of their sources.
fn moves(m: M) -> bool {
    matches!(m, M::Vmovd | M::Vmovq | M::Vmovss | M::Vmovsd | M::Vmovlps | M::Vmovlpd | M::Vmovhps | M::Vmovhpd | M::Vmovlhps | M::Vmovhlps | M::Vmovddup | M::Vmovsldup | M::Vmovshdup
        | M::Vbroadcastss | M::Vbroadcastsd | M::Vbroadcastf128 | M::Vbroadcasti128 | M::Vpbroadcastb | M::Vpbroadcastw | M::Vpbroadcastd | M::Vpbroadcastq
        | M::Vextractf128 | M::Vextracti128 | M::Vinsertf128 | M::Vinserti128 | M::Vperm2f128 | M::Vperm2i128 | M::Vpermq | M::Vpermpd | M::Vpermd | M::Vpermps | M::Vpermilps | M::Vpermilpd
        | M::Vpshufb | M::Vpshufd | M::Vpshufhw | M::Vpshuflw | M::Vshufps | M::Vshufpd | M::Vunpcklps | M::Vunpcklpd | M::Vunpckhps | M::Vunpckhpd
        | M::Vpunpcklbw | M::Vpunpcklwd | M::Vpunpckldq | M::Vpunpcklqdq | M::Vpunpckhbw | M::Vpunpckhwd | M::Vpunpckhdq | M::Vpunpckhqdq | M::Vpalignr | M::Vpslldq | M::Vpsrldq
        | M::Vblendps | M::Vblendpd | M::Vblendvps | M::Vblendvpd | M::Vpblendw | M::Vpblendd | M::Vpblendvb | M::Vinsertps | M::Vextractps
        | M::Vpinsrb | M::Vpinsrw | M::Vpinsrd | M::Vpinsrq | M::Vpextrb | M::Vpextrw | M::Vpextrd | M::Vpextrq
        | M::Vpmovzxbw | M::Vpmovzxbd | M::Vpmovzxbq | M::Vpmovzxwd | M::Vpmovzxwq | M::Vpmovzxdq | M::Vpmovsxbw | M::Vpmovsxbd | M::Vpmovsxbq | M::Vpmovsxwd | M::Vpmovsxwq | M::Vpmovsxdq
        | M::Vmaskmovps | M::Vmaskmovpd | M::Vpmaskmovd | M::Vpmaskmovq)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frozen::World;
    use iced_x86::{Decoder, DecoderOptions};

    fn run(code: &[u8], set: impl Fn(&mut Taint<'_>, &mut Cpu)) -> (Wide, Vec<(u64, u32)>, Vec<L>) {
        let w = World::empty(); let mut s = Space::new(&w); let mut t = Taint::new(&w); let mut c = Cpu::default(); let at = s.stack_top() - 0x1000; c.gpr[1] = at; s.write(at, &[0; 64]);
        set(&mut t, &mut c); let mut stores = vec![];
        for ins in Decoder::with_ip(64, code, 0x1000, DecoderOptions::NONE) { t.follow(&ins, &c, &mut s); c.step(&ins, &mut s).unwrap(); stores.extend(t.stores.clone()); }
        let m = (0..32).map(|i| t.get(at + i, &s)).collect(); ([t.x[0], t.y[0]], stores.into_iter().map(|(a, n)| (a - at, n)).collect(), m)
    }
    fn numbers(t: &mut Taint<'_>, r: usize, from: u64) { t.x[r] = std::array::from_fn(|i| from + i as u64); t.y[r] = std::array::from_fn(|i| from + 16 + i as u64) }

    #[test]
    fn a_wide_copy_keeps_all_32_bytes() {
        // vmovdqu [rcx],ymm1; vmovdqu ymm0,[rcx]
        let (r, stores, m) = run(&[0xC5, 0xFE, 0x7F, 0x09, 0xC5, 0xFE, 0x6F, 0x01], |t, _| numbers(t, 1, 0x100));
        assert_eq!(stores, [(0, 32)]); assert_eq!(m, (0x100..0x120).collect::<Vec<_>>()); assert_eq!((r[0][0], r[1][15]), (0x100, 0x11F));
    }
    #[test]
    fn a_shuffle_moves_the_labels_with_the_bytes() {
        // vextracti128 xmm0,ymm1,1
        let (r, ..) = run(&[0xC4, 0xE3, 0x7D, 0x39, 0xC8, 0x01], |t, _| numbers(t, 1, 0x100)); assert_eq!((r[0][0], r[0][15], r[1]), (0x110, 0x11F, [0; 16]));
        // vpunpcklbw ymm0,ymm1,ymm2
        let (r, ..) = run(&[0xC5, 0xF5, 0x60, 0xC2], |t, _| { numbers(t, 1, 0x100); numbers(t, 2, 0x200) }); assert_eq!((r[0][0], r[0][1], r[0][2], r[1][0], r[1][1]), (0x100, 0x200, 0x101, 0x110, 0x210));
        // vpbroadcastd ymm0,xmm1
        let (r, ..) = run(&[0xC4, 0xE2, 0x7D, 0x58, 0xC1], |t, _| numbers(t, 1, 0x100)); assert_eq!((r[0][5], r[1][15]), (0x101, 0x103));
        // vmovd xmm0,eax
        let (r, ..) = run(&[0xC5, 0xF9, 0x6E, 0xC0], |t, _| t.g[0] = std::array::from_fn(|i| 0x300 + i as u64)); assert_eq!((r[0][3], r[0][4]), (0x303, 0));
    }
    #[test]
    fn a_sum_joins_lane_by_lane() {
        // vpaddd ymm0,ymm1,ymm2
        let (r, ..) = run(&[0xC5, 0xF5, 0xFE, 0xC2], |t, _| { t.x[1][0] = 0x100; t.y[1][4] = 0x101; });
        assert_eq!((r[0][3], r[0][4], r[1][3], r[1][7]), (0x100, 0, 0, 0x101));
        // vaddss xmm0,xmm1,xmm2: the rest comes from xmm1
        let (r, ..) = run(&[0xC5, 0xF2, 0x58, 0xC2], |t, _| { t.x[1] = [0x100; 16]; t.x[2] = [0; 16]; t.y[0] = [7; 16] });
        assert_eq!((r[0][0], r[0][15], r[1][0]), (0x100, 0x100, 0));
    }
}
