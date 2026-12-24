//! One run, with files caught and, when asked for, provenance.
use iced_x86::{Decoder, DecoderOptions, Instruction, Mnemonic};

use super::label::L;
use super::os::{self, Os};
use super::taint::Taint;
use super::team::{self, Away, Team, Wait};
use super::x87::Fpu;
use crate::cpu::{Cpu, Stop, R8, R9, RAX, RCX, RDX, RSP};
use crate::frozen::library::{self, Library};
use crate::frozen::{End, FastMap, Space, World, PAGE};

pub const DONE: u64 = 0x7FFF_FFFF_0000;
const DECODED: usize = 1 << 16;

/// Bytes that one place in the code stored one after another at rising addresses.
#[derive(Default, Clone)]
pub struct Run { pub start: u64, pub bytes: Vec<u8>, pub labels: Vec<L>, pub steps: Vec<u64>, /** When it was last written. */ last: u64 }
impl Run { fn end(&self) -> u64 { self.start + self.bytes.len() as u64 } }
/// A copy of a few bytes stores its first and its last part over each other. That much may overlap, within that many instructions.
const OVERLAP: u64 = 256;
const TOGETHER: u64 = 200;
/// Bytes that stand side by side in memory and were stored during the run, whichever instructions stored them. `open`: by the address of the first byte.
#[derive(Default)]
pub struct Buffers { /** Keep when each byte was written. */ pub steps: bool, open: std::collections::BTreeMap<u64, Run>, /** Where the buffer starts that ends here. */ ends: FastMap<u64, u64>, pub done: Vec<Run> }
impl Buffers {
    /// Write times of the `n` bytes at `from`, when a buffer starts there: a copy keeps them.
    fn times(&self, from: u64, n: usize) -> Option<Vec<u64>> { let r = self.open.get(&from)?; (r.steps.len() >= n).then(|| r.steps[..n].to_vec()) }
    fn set_times(&mut self, at: u64, v: &[u64]) { if let Some(r) = self.open.get_mut(&at) { if r.steps.len() >= v.len() { r.steps[..v.len()].copy_from_slice(v) } } }
    fn stored(&mut self, at: u64, bytes: &[u8], labels: impl Iterator<Item = L>, step: u64) {
        let n = bytes.len();
        // the buffer that ends here, or whose end was written a moment ago and is written over by the next part of the same copy.
        // A smaller one may lie inside it, such as a size that was filled in later.
        let near = |r: &Run| at > r.start && at < r.end() && r.end() - at <= OVERLAP && step - r.last <= TOGETHER;
        let before = self.ends.get(&at).copied().filter(|s| *s != at && self.open.get(s).is_some_and(|r| r.end() == at));
        let before = before.or_else(|| self.open.range(..at).rev().take(4).find(|(_, r)| near(r)).map(|(s, _)| *s));
        let key = if let Some(s) = before { s } else {
            // written over from its start: what stood there is finished. In its middle: what stands before and after stays as it was
            if let Some(r) = self.open.insert(at, Run { start: at, ..Run::default() }) { self.keep(r) }
            at
        };
        // whatever lay wholly under these bytes is finished too
        let under: Vec<u64> = self.open.range(at..at + n as u64).filter(|(s, r)| **s != key && r.end() <= at + n as u64).map(|(s, _)| *s).collect();
        for s in under { if let Some(r) = self.open.remove(&s) { self.keep(r) } }
        let times = self.steps; let r = self.open.get_mut(&key).unwrap(); let o = (at - key) as usize; r.last = step;
        if r.bytes.len() < o + n { r.bytes.resize(o + n, 0); r.labels.resize(o + n, 0); if times { r.steps.resize(o + n, step) } }
        r.bytes[o..o + n].copy_from_slice(bytes); for (k, l) in labels.enumerate() { r.labels[o + k] = l } if times { r.steps[o..o + n].fill(step) }
        // the buffer that starts where this one now ends, or a little earlier
        let r_end = r.end();
        if let Some((s, last)) = self.open.range(key + 1..=r_end).next_back().map(|(_, r)| (r.start, r.last)) {
            if s == r_end || s >= at && r_end - s <= OVERLAP && step - last <= TOGETHER && self.open[&s].end() > r_end {
                let b = self.open.remove(&s).unwrap(); let r = self.open.get_mut(&key).unwrap(); let k = (r_end - s) as usize;
                r.bytes.extend_from_slice(&b.bytes[k..]); r.labels.extend_from_slice(&b.labels[k..]); if times { r.steps.extend_from_slice(&b.steps[k..]) }
            }
        }
        if let Some(r) = self.open.get(&key) { self.ends.insert(r.end(), key); }
        if self.ends.len() > 2_000_000 { let open = &self.open; self.ends.retain(|e, s| open.get(s).is_some_and(|r| r.end() == *e)) }
        if self.open.len() > 400_000 { let old = step.saturating_sub(1_000_000); self.open.retain(|_, r| r.bytes.len() >= 24 || r.last > old) }
    }
    fn finish(&mut self) { for (_, r) in std::mem::take(&mut self.open) { self.keep(r) } }
    /// A finished buffer that carries at least a few bytes of the frozen moment.
    fn keep(&mut self, mut r: Run) {
        if r.bytes.len() < 24 || r.labels.iter().filter(|l| **l != 0 && **l != super::label::MANY).count() < 8 { return }
        r.bytes.shrink_to_fit(); r.labels.shrink_to_fit(); self.done.push(r);
    }
}
#[derive(Default)]
pub struct Site { now: Run, pub runs: Vec<Run> }

pub struct Trace<'w> {
    pub space: Space<'w>,
    pub taint: Option<Taint<'w>>,
    pub os: Os,
    fpu: Fpu,
    decoded: Vec<Instruction>,
    pub sites: FastMap<u64, Site>,
    pub streams: bool,
    /// Follow buffers instead of store instructions.
    pub by_buffer: bool,
    pub buffers: Buffers,
    /// Library calls that could not be finished: name, why.
    pub given_up: std::collections::BTreeMap<String, u32>,
    pub max_away: u64,
    pub steps: u64,
    pub stopped: String,
    /// Stop as soon as a file is opened for writing.
    pub until_open: bool,
    pub calls: Option<Vec<(u64, u64, u64)>>,
    /// The other threads, when they take turns.
    pub team: Option<Team>,
    /// Instructions after which a thread that has not waited lets another one go on.
    pub turn: u64,
    /// Stack of the thread that runs now.
    stack: (u64, u64),
    away: Option<Away>,
}

impl<'w> Trace<'w> {
    pub fn new(w: &'w World<'w>, follow: bool) -> Self {
        Self { space: Space::new(w), taint: follow.then(|| Taint::new(w)), os: Os::default(), fpu: Fpu::default(), decoded: vec![Instruction::default(); DECODED], sites: FastMap::default(), streams: false, by_buffer: false, buffers: Buffers::default(), given_up: Default::default(), max_away: 50_000_000, steps: 0, stopped: String::new(), until_open: false, calls: None, team: None, turn: 20_000_000, stack: (0, 0), away: None }
    }
    pub fn clear(&mut self) { self.space.reset(); if let Some(t) = &mut self.taint { let (most, decisions) = (t.labels.most, t.decisions); *t = Taint::new(self.space.world()); t.labels.most = most; t.decisions = decisions; } let (given, follow_files) = (std::mem::take(&mut self.os.given), self.os.follow_files); self.os = Os::default(); self.os.given = given; self.os.follow_files = follow_files; self.fpu = Fpu::default(); self.sites.clear(); self.buffers = Buffers::default(); self.given_up.clear(); self.stopped.clear(); self.steps = 0; }

    fn fetch(&mut self, at: u64) -> Option<usize> {
        let slot = (at ^ at >> 16) as usize % DECODED;
        if self.decoded[slot].ip() == at && !self.decoded[slot].is_invalid() { return Some(slot) }
        let w = self.space.world();
        let mut b = [0; 15];
        if !(w.in_code(at) || w.region(at).is_some_and(|r| r.executable)) { return None }
        if !w.read(at, &mut b) { let left = (PAGE - at as usize % PAGE).min(15); if !w.read(at, &mut b[..left]) { return None } }
        self.decoded[slot] = Decoder::with_ip(64, &b, at, DecoderOptions::NONE).decode();
        Some(slot)
    }

    pub fn start(&mut self, function: u64, args: [u64; 4]) -> Cpu {
        let mut c = Cpu { rip: function, ..Cpu::default() };
        for (i, r) in [RCX, RDX, R8, R9].into_iter().enumerate() { c.gpr[r] = args[i] }
        let mut stack = [0; 0x58];
        stack[..8].copy_from_slice(&DONE.to_le_bytes());
        c.gpr[RSP] = self.space.stack_top();
        self.space.write(c.gpr[RSP], &stack);
        c
    }

    fn stored(&mut self, site: u64, at: u64, n: usize) {
        let Some(t) = &self.taint else { return };
        if self.space.gs == at & !0xFFF { return }
        // the stack holds passing values, not a save
        if self.by_buffer && (self.stack.0..self.stack.1).contains(&at) { return }
        if self.by_buffer { let mut b = [0; 64]; let mut b2; let v: &mut [u8] = if n <= 64 { &mut b[..n] } else { b2 = vec![0; n]; &mut b2 }; self.space.read(at, v); self.buffers.stored(at, v, (0..n as u64).map(|i| t.get(at + i, &self.space)), t.step); return }
        let s = self.sites.entry(site).or_default();
        let next = s.now.start + s.now.bytes.len() as u64;
        if at != next || s.now.bytes.is_empty() {
            // A growing buffer moves: the bytes just before the new place are then the ones written last.
            let k = s.now.bytes.len().min(16);
            let mut before = vec![0; k];
            let moved = k > 0 && self.space.read(at - k as u64, &mut before) && s.now.bytes.ends_with(&before) && (0..k).all(|i| t.get(at - (k - i) as u64, &self.space) == s.now.labels[s.now.labels.len() - k + i]);
            if moved { s.now.start = at - s.now.bytes.len() as u64 } else {
                if s.now.bytes.len() >= 24 { s.runs.push(std::mem::take(&mut s.now)) }
                s.now = Run { start: at, ..Run::default() };
            }
        }
        let mut b = vec![0; n];
        self.space.read(at, &mut b);
        s.now.bytes.extend(b);
        for i in 0..n as u64 { s.now.labels.push(t.get(at + i, &self.space)); s.now.steps.push(t.step) }
    }

    /// Runs from the registers in `c` until it returns to `DONE`, `until`, or for `budget` instructions.
    pub fn go(&mut self, c: &mut Cpu, budget: u64, until: Option<(u64, u64)>, mut on_call: impl FnMut(u64, &Cpu)) -> End {
        let w = self.space.world(); self.stand(); self.os.steps_before = self.steps;
        let mut away: Option<Away> = self.away.take();
        let mut steps = 0;
        let end = loop {
            if c.rip == DONE { break End::Returned }
            if until.is_some_and(|(rip, rsp)| c.rip == rip && c.gpr[RSP] >= rsp) { break End::Returned }
            if steps >= budget { break End::Budget }
            if let Some(t) = &mut self.taint { t.step = self.steps + steps }
            if w.in_code(c.rip) {
                away = away.filter(|a| c.gpr[RSP] < a.cpu.gpr[RSP] + 8);
            } else {
                if let Some(name) = w.names.get(&c.rip) {
                    if self.team.is_some() && team::known(name) {
                        let (result, wait) = self.team.as_mut().unwrap().call(name, c, &mut self.space);
                        steps += 1; c.gpr[RAX] = result; if let Some(t) = &mut self.taint { t.g[RAX] = [0; 8] }
                        if self.back(c).is_none() { break End::Fault }
                        if wait != Wait::Run && !self.switch(c, &mut away, wait, self.steps + steps) { self.stopped = "every thread waits".into(); break End::Returned }
                        continue;
                    }
                    if os::known(name) {
                        let (space, cc) = (&self.space as *const Space<'w>, c.clone());
                        // SAFETY: read only while the closure runs, before the space is changed.
                        let stack = || backtrace(w, unsafe { &mut *(space as *mut Space<'w>) }, &cc);
                        if self.os.call(name, c, &mut self.space, &mut self.taint, steps, &stack).is_some() {
                            steps += 1;
                            if self.os.crashed { self.stopped = "the game reports a crash".into(); break End::GaveUp }
                            if let Some(t) = &mut self.taint { t.g[RAX] = [0; 8] }
                            if let Some(team) = &mut self.team { for h in self.os.finished.drain(..) { team.signal(h) } }
                            if self.until_open && self.os.files.last().is_some_and(|f| f.write) { break End::Returned }
                            if self.back(c).is_none() { break End::Fault }
                            continue;
                        }
                    }
                }
                if let Some(known) = w.library(c.rip) {
                    let (a, b, d) = (c.gpr[RCX], c.gpr[RDX], c.gpr[R8]);
                    let ret = { let mut v = [0; 8]; self.space.read(c.gpr[RSP], &mut v); u64::from_le_bytes(v) };
                    let old = matches!(known, Library::Reallocate | Library::HeapReallocate).then(|| if known == Library::Reallocate { (a, b) } else { (d, c.gpr[R9]) });
                    let Some(cost) = library::answer(known, c, &mut self.space) else { self.stopped = format!("gave up in {}({a:x}, {b:x}, {d:x})", w.names.get(&c.rip).cloned().unwrap_or_default()); break End::GaveUp };
                    steps += cost;
                    if let Some(t) = &mut self.taint {
                        match known {
                            Library::Copy => { t.copy(a, b, d, &self.space); if self.streams && d > 0 { let times = self.buffers.times(b, d as usize); self.stored(ret, a, d as usize); if let Some(v) = times { self.buffers.set_times(a, &v) } } }
                            Library::Fill => { let l = t.g[RDX][0]; t.fill(a, d, l, &self.space); if self.by_buffer && d > 0 { self.stored(ret, a, d as usize) } }
                            Library::Allocate | Library::AllocateMany | Library::HeapAllocate => {}
                            _ => if let Some((from, n)) = old { if from != 0 && c.gpr[RAX] != 0 { let ls: Vec<L> = (0..n.min(1 << 22)).map(|i| t.get(from + i, &self.space)).collect(); for (i, l) in ls.into_iter().enumerate() { t.set(c.gpr[RAX] + i as u64, l, &self.space) } } },
                        }
                    }
                    if let Some(t) = &mut self.taint { t.g[RAX] = if known == Library::Copy || known == Library::Fill { t.g[RCX] } else { [0; 8] } }
                    if self.back(c).is_none() { break End::Fault }
                    continue;
                }
                if away.is_none() { away = Some(Away { cpu: c.clone(), since: self.steps + steps, name: c.rip }) }
            }
            // a thread that spins, or that runs very long, lets the others go on
            if self.team.as_ref().is_some_and(|t| t.pauses > 200 || self.steps + steps - t.since > self.turn) && !self.switch(c, &mut away, Wait::Run, self.steps + steps) { self.stopped = "nobody goes on".into(); break End::Returned }
            let at = c.rip;
            let stuck = away.as_ref().is_some_and(|a| self.steps + steps - a.since > self.max_away);
            let ins = if stuck { None } else { self.fetch(at) };
            let stop = match ins {
                Some(i) => {
                    let ins = self.decoded[i];
                    steps += 1;
                    if let Some(t) = &mut self.taint { t.follow(&ins, c, &mut self.space) }
                    let r = c.step(&ins, &mut self.space);
                    if r.is_ok() && self.streams {
                        if let Some(t) = &self.taint { if !t.stores.is_empty() { let st = t.stores.clone(); for (a, n) in st { self.stored(at, a, n as usize) } } }
                    }
                    match r {
                        Ok(()) => { if ins.mnemonic() == Mnemonic::Pause { if let Some(t) = &mut self.team { t.pauses += 1 } } None }
                        Err(Stop::Unsupported) if crate::frozen::system(&ins, c) || simple(&ins, c, &mut self.space) => None,
                        Err(Stop::Unsupported) => { c.rip = at; if self.fpu.step(&ins, c, &mut self.space, &mut self.taint).is_some() { None } else { Some((End::Unsupported, format!("{:?}", ins.code()))) } }
                        Err(Stop::Fault) => Some((End::Fault, format!("{:?}", ins.code()))),
                    }
                }
                None => Some((End::Lost, if stuck { "too long".into() } else { "no code".into() })),
            };
            if let Some((end, why)) = stop {
                let Some(from) = away.take() else { c.rip = at; self.stopped = format!("{end:?} at {at:x} {why}"); break end };
                let name = w.names.get(&from.name).cloned().unwrap_or_else(|| format!("{:x}", from.name));
                *self.given_up.entry(format!("{name}: {end:?} {why} at {at:x} ({})", nearest(w, at))).or_default() += 1;
                *c = from.cpu;
                c.gpr[RAX] = 0; c.xmm[0] = 0;
                if let Some(t) = &mut self.taint { t.g[RAX] = [0; 8] }
                if self.back(c).is_none() { break End::Fault }
                continue;
            }
            let entered = match ins.map(|i| self.decoded[i].mnemonic()) { Some(Mnemonic::Call) => true, Some(Mnemonic::Jmp) => w.is_function(c.rip), _ => false };
            if entered && w.in_code(c.rip) { on_call(c.rip, c) }
        };
        if end == End::Budget { self.away = away }
        self.steps += steps; if end != End::Budget || self.team.is_none() { self.buffers.finish(); }
        for s in self.sites.values_mut() { if s.now.bytes.len() >= 24 { s.runs.push(std::mem::take(&mut s.now)) } }
        end
    }
    fn stand(&mut self) { self.stack = ends(&self.space, self.space.gs) }
    /// Closes the buffers that are still open, for a run that was ended from outside.
    pub fn finish(&mut self) { self.buffers.finish() }
    /// Puts the present thread aside and lets the next one go on.
    fn switch(&mut self, c: &mut Cpu, away: &mut Option<Away>, wait: Wait, step: u64) -> bool {
        let team = self.team.as_mut().unwrap(); let n = team.now; let ran = step - team.since;
        let e = &mut team.members[n]; e.cpu = c.clone(); e.away = away.take().map(|a| Away { since: step - a.since, ..a }); e.wait = wait; e.ran += ran;
        std::mem::swap(&mut e.fpu, &mut self.fpu);
        if let Some(t) = &mut self.taint { e.g = t.g; e.x = t.x; e.flags = t.flags; e.st = t.st }
        let Some(k) = team.next() else { return false };
        team.now = k; team.since = step; team.pauses = 0; team.turns += 1;
        let e = &mut team.members[k]; *c = e.cpu.clone(); *away = e.away.take().map(|a| Away { since: step - a.since, ..a }); let teb = e.teb; self.space.gs = teb;
        std::mem::swap(&mut e.fpu, &mut self.fpu);
        self.stack = ends(&self.space, teb);
        if let Some(t) = &mut self.taint { t.g = e.g; t.x = e.x; t.flags = e.flags; t.st = e.st }
        true
    }
    fn back(&mut self, c: &mut Cpu) -> Option<()> { c.rip = c.pop(&mut self.space).ok()?; Some(()) }
}

/// Lowest and highest address of a thread's stack, from its environment block.
fn ends(s: &Space<'_>, teb: u64) -> (u64, u64) { let w = s.world(); (w.u64(teb + 0x10).unwrap_or(0), w.u64(teb + 8).unwrap_or(0)) }

/// MMX bookkeeping and the flags register on the stack.
fn simple(ins: &Instruction, c: &mut Cpu, s: &mut Space<'_>) -> bool {
    match ins.mnemonic() {
        Mnemonic::Emms => {}
        Mnemonic::Pcmpistri | Mnemonic::Pcmpistrm | Mnemonic::Pcmpestri | Mnemonic::Pcmpestrm | Mnemonic::Vpcmpistri | Mnemonic::Vpcmpistrm | Mnemonic::Vpcmpestri | Mnemonic::Vpcmpestrm => { if compare_text(ins, c, s).is_none() { return false } }
        Mnemonic::Pushfq => { let f = c.flag_bits() | 0x202; if c.push(f, s).is_err() { return false } }
        Mnemonic::Popfq => { let Ok(f) = c.pop(s) else { return false }; c.set_flag_bits(f) }
        _ => return false,
    }
    c.rip = ins.next_ip();
    true
}

/// Return addresses into the program on the stack above `c`, nearest first (by looking, not by unwinding).
pub fn backtrace(w: &World<'_>, s: &mut Space<'_>, c: &Cpu) -> Vec<u64> {
    let mut out = vec![];
    for i in 0..4096 {
        let mut b = [0; 8];
        if !s.read(c.gpr[RSP] + i * 8, &mut b) { break }
        let v = u64::from_le_bytes(b);
        if !w.in_code(v) { continue }
        // the bytes before a return address are a call
        let mut p = [0; 7];
        if !w.read(v - 7, &mut p) { continue }
        if p[2] == 0xE8 || p[5] == 0xFF && p[6] >> 3 & 7 == 2 || p[1] == 0xFF && p[2] >> 3 & 7 == 2 || p[4] == 0xFF && p[5] >> 3 & 7 == 2 || p[3] == 0xFF && p[4] >> 3 & 7 == 2 { out.push(v) }
        if out.len() > 60 { break }
    }
    out
}

pub fn nearest(w: &World<'_>, at: u64) -> String {
    w.names.iter().filter(|(a, _)| **a <= at && at - **a < 0x4000).max_by_key(|(a, _)| **a).map(|(a, n)| format!("{n}+{:x}", at - a)).unwrap_or_default()
}

/// The text comparisons of SSE4.2.
fn compare_text(ins: &Instruction, c: &mut Cpu, s: &mut Space<'_>) -> Option<()> {
    use iced_x86::{OpKind, Register};
    let a = c.xmm[ins.op0_register().number()];
    let b = if ins.op_kind(1) == OpKind::Memory {
        let gs = s.gs; let g = &c.gpr;
        let at = ins.virtual_address(1, 0, |r, _, _| Some(match r { Register::GS => gs, r if r.is_segment_register() => 0, r => g[r.full_register().number()] }))?;
        let mut v = [0; 16]; if !s.read(at, &mut v) { return None } u128::from_le_bytes(v)
    } else { c.xmm[ins.op1_register().number()] };
    let k = ins.try_immediate(2).ok()? as u8; let (size, n) = if k & 1 == 0 { (1, 16usize) } else { (2, 8) };
    let at = |v: u128, i: usize| -> i32 { let x = (v >> (i * size * 8)) as u16; match k & 3 { 0 => i32::from(x as u8), 1 => i32::from(x), 2 => i32::from(x as i8), _ => i32::from(x as i16) } };
    let explicit = matches!(ins.mnemonic(), Mnemonic::Pcmpestri | Mnemonic::Pcmpestrm | Mnemonic::Vpcmpestri | Mnemonic::Vpcmpestrm);
    let len = |v: u128, r: usize| if explicit { ((c.gpr[r] as i32).unsigned_abs() as usize).min(n) } else { (0..n).position(|i| at(v, i) == 0).unwrap_or(n) };
    let (la, lb) = (len(a, RAX), len(b, RDX));
    let mut r = 0u32;
    for j in 0..n {
        let hit = match k >> 2 & 3 {
            0 => j < lb && (0..la).any(|i| at(a, i) == at(b, j)),
            1 => j < lb && (0..la / 2).any(|i| at(a, i * 2) <= at(b, j) && at(b, j) <= at(a, i * 2 + 1)),
            2 => match (j < la, j < lb) { (true, true) => at(a, j) == at(b, j), (false, false) => true, _ => false },
            _ => (0..n - j).take_while(|i| *i < la).all(|i| j + i < lb && at(a, i) == at(b, j + i)),
        };
        r |= u32::from(hit) << j;
    }
    let all = (1u32 << n) - 1;
    r ^= match k >> 4 & 3 { 1 => all, 3 => (1 << lb) - 1, _ => 0 };
    if matches!(ins.mnemonic(), Mnemonic::Pcmpistri | Mnemonic::Pcmpestri | Mnemonic::Vpcmpistri | Mnemonic::Vpcmpestri) {
        c.gpr[RCX] = if r == 0 { n as u64 } else if k & 0x40 == 0 { u64::from(r.trailing_zeros()) } else { u64::from(31 - r.leading_zeros()) };
    } else {
        c.xmm[0] = if k & 0x40 == 0 { u128::from(r) } else { (0..n).filter(|i| r >> i & 1 != 0).fold(0, |v, i| v | ((1u128 << (size * 8)) - 1) << (i * size * 8)) };
    }
    let f = c.flag_bits() & !0x8D5;
    c.set_flag_bits(f | u64::from(r != 0) | u64::from(lb < n) << 6 | u64::from(la < n) << 7 | u64::from(r & 1) << 11);
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn put(b: &mut Buffers, at: u64, n: u64, step: u64) { b.stored(at, &(0..n).map(|i| (at + i) as u8).collect::<Vec<_>>(), (0..n).map(|i| at + i), step) }
    fn runs(mut b: Buffers) -> Vec<(u64, u64)> { b.finish(); for r in &b.done { assert!(r.labels.iter().enumerate().all(|(i, l)| *l == r.start + i as u64) && r.labels.len() == r.bytes.len()) } let mut v: Vec<_> = b.done.iter().map(|r| (r.start, r.end())).collect(); v.sort_unstable(); v }
    #[test]
    fn parts_of_a_copy_that_overlap_are_one_buffer() {
        // three times 12 bytes, each as its first 8 and its last 8
        let mut b = Buffers::default(); for k in 0..3 { put(&mut b, 100 + k * 12, 8, k * 10); put(&mut b, 104 + k * 12, 8, k * 10 + 1) } assert_eq!(runs(b), [(100, 136)]);
        // 100 bytes: the first 32, the last 32, then what lies between
        let mut b = Buffers::default(); for (i, at) in [0, 68, 32, 36].into_iter().enumerate() { put(&mut b, 1000 + at, 32, i as u64) } assert_eq!(runs(b), [(1000, 1100)]);
    }
    #[test]
    fn a_short_buffer_inside_a_longer_one_does_not_break_it() {
        let mut b = Buffers::default(); put(&mut b, 100, 32, 0); put(&mut b, 140, 2, 1); put(&mut b, 132, 32, 2); put(&mut b, 164, 32, 3); assert_eq!(runs(b), [(100, 196)]);
    }
    #[test]
    fn a_size_filled_in_later_does_not_end_the_buffer() {
        let mut b = Buffers::default(); for k in 0..4 { put(&mut b, 100 + k * 8, 8, k) } put(&mut b, 108, 4, 500); for k in 4..8 { put(&mut b, 100 + k * 8, 8, 500 + k) } assert_eq!(runs(b), [(100, 164)]);
    }
    #[test]
    fn a_buffer_that_is_filled_again_is_kept_first() {
        let mut b = Buffers::default(); for round in 0..2 { for k in 0..8 { put(&mut b, 100 + k * 8, 8, round * 1000 + k) } } assert_eq!(runs(b), [(100, 164), (100, 164)]);
        // much later, in the middle: another buffer
        let mut b = Buffers::default(); for k in 0..8 { put(&mut b, 100 + k * 8, 8, k) } for k in 0..3 { put(&mut b, 116 + k * 8, 8, 5000 + k) } assert_eq!(runs(b), [(100, 164), (116, 140)]);
    }
}
