//! All threads of the copy take turns on one processor. A thread runs until it has to wait for something
//! that has not happened yet; then the next one goes on. Locks are always free, because nobody is
//! interrupted while holding one, except a thread that runs very long without waiting.
use std::collections::HashMap;

use super::label::L;
use super::x87::Fpu;
use crate::cpu::{Cpu, R8, RAX, RCX, RDX, RSP};
use crate::frozen::{Space, World};
use crate::moment::Moment;
use crate::unwind::{self, Module};

#[derive(Clone, Debug, PartialEq)]
pub enum Wait { Run, Objects { handles: Vec<u64>, all: bool, ends: bool }, Woken { seen: u64 }, Later, Never }

/// A call into a library that is being run: where the game goes on when it cannot be finished.
#[derive(Clone)]
pub struct Away { pub cpu: Cpu, pub since: u64, pub name: u64 }

#[derive(Clone)]
pub struct Member { pub id: u32, pub teb: u64, pub cpu: Cpu, pub g: [[L; 8]; 16], pub x: [[L; 16]; 16], pub flags: L, pub st: [L; 8], pub fpu: Fpu, pub away: Option<Away>, pub wait: Wait, pub ran: u64, pub at: String }

#[derive(Default)]
pub struct Team { pub members: Vec<Member>, pub now: usize, counts: HashMap<u64, i64>, last: u64, wakes: u64, idle: u32, pub since: u64, pub pauses: u32, pub turns: u64, pub started: u64 }

const LIBRARIES: [&str; 6] = ["ntdll.dll", "kernelbase.dll", "kernel32.dll", "win32u.dll", "user32.dll", "ws2_32.dll"];
/// Turns without anything new after which everybody is taken to wait for good.
const IDLE: u32 = 4000;

pub fn known(name: &str) -> bool {
    matches!(name, "WaitForSingleObject" | "WaitForSingleObjectEx" | "NtWaitForSingleObject" | "ZwWaitForSingleObject" | "WaitForMultipleObjects" | "WaitForMultipleObjectsEx" | "SetEvent" | "ResetEvent" | "ReleaseSemaphore" | "NtSetEvent" | "NtReleaseSemaphore"
        | "SleepConditionVariableSRW" | "SleepConditionVariableCS" | "RtlSleepConditionVariableSRW" | "RtlSleepConditionVariableCS" | "WaitOnAddress" | "RtlWaitOnAddress" | "WakeConditionVariable" | "WakeAllConditionVariable" | "RtlWakeConditionVariable" | "RtlWakeAllConditionVariable"
        | "WakeByAddressSingle" | "WakeByAddressAll" | "RtlWakeAddressSingle" | "RtlWakeAddressAll" | "Sleep" | "SleepEx" | "SwitchToThread" | "NtYieldExecution" | "NtDelayExecution" | "SignalObjectAndWait")
}

impl Team {
    /// Every thread of the moment, back in the first code that is not one of Windows' own libraries.
    pub fn new(m: &Moment, w: &World<'_>) -> Self {
        let read = |a: u64, b: &mut [u8]| w.read(a, b);
        let modules: Vec<Module> = m.modules.iter().filter_map(|x| Module::load(x.0, &x.1, &read)).collect();
        let mut t = Self::default();
        for th in &m.threads {
            let mut cpu = Cpu::default(); cpu.gpr = th.gpr; cpu.rip = th.rip; cpu.xmm = th.xmm; cpu.set_flag_bits(th.flags & !0x100);
            let mut e = Member { id: th.id, teb: th.teb, cpu, g: [[0; 8]; 16], x: [[0; 16]; 16], flags: 0, st: [0; 8], fpu: Fpu::default(), away: None, wait: Wait::Run, ran: 0, at: String::new() };
            let frames = unwind::walk(&modules, &read, th.gpr, th.rip, 80);
            let windows = |f: &unwind::Frame| f.module != unwind::NO_MODULE && LIBRARIES.contains(&modules[f.module].name.as_str());
            let own = frames.iter().position(|f| f.module == 0);
            if th.id != m.hit {
                let Some(k) = frames.iter().position(|f| !windows(f)) else { continue };
                if k > 0 {
                    // the call it stands in, by the outermost Windows function that has a name
                    let name = frames[..k].iter().rev().find_map(|f| w.names.get(&f.function)).cloned().unwrap_or_default();
                    e.at = name.clone();
                    let f = &frames[k]; e.cpu.gpr = f.gpr; e.cpu.rip = f.at; e.cpu.gpr[RSP] = f.rsp;
                    let handle = th.gpr[10]; let status = name.starts_with("Rtl") || name.starts_with("Nt") || name.starts_with("Zw");
                    e.cpu.gpr[RAX] = u64::from(!status && !name.starts_with("WaitForS") && !name.starts_with("WaitForM"));
                    e.wait = match name.as_str() {
                        n if n.contains("ConditionVariable") || n.contains("OnAddress") || n.contains("Alert") => Wait::Woken { seen: 0 },
                        n if n.contains("WaitForSingleObject") => Wait::Objects { handles: if handle != 0 && handle < 1 << 32 { vec![handle] } else { vec![] }, all: false, ends: false },
                        n if n.contains("WaitForMultipleObjects") => Wait::Objects { handles: vec![], all: false, ends: false },
                        n if n.contains("Sleep") || n.contains("Delay") || n.contains("Yield") => Wait::Later,
                        n if n.contains("CriticalSection") || n.contains("SRWLock") => Wait::Run,
                        // stopped in the middle of a Windows function, not inside the system: it goes on from there
                        _ => { let mut b = [0; 2]; if w.read(th.rip - 2, &mut b) && b != [0x0F, 0x05] { e.cpu.gpr = th.gpr; e.cpu.rip = th.rip; Wait::Run } else { Wait::Never } }
                    };
                }
                if own.is_none() { e.wait = Wait::Never }
                if let (Some(o), true) = (own, frames[k].module != 0 || e.cpu.rip == th.rip) { let f = &frames[o]; let mut c = e.cpu.clone(); c.gpr = f.gpr; c.gpr[RSP] = f.rsp - 8; c.rip = f.at; e.away = Some(Away { cpu: c, since: 0, name: frames[k].function }) }
            }
            if e.at.is_empty() { e.at = unwind::place(&modules, th.rip) }
            t.members.push(e);
        }
        t.now = t.members.iter().position(|e| e.id == m.hit).unwrap_or(0);
        t
    }

    fn ready(&mut self, k: usize) -> bool {
        match self.members[k].wait.clone() {
            Wait::Run => true,
            Wait::Later | Wait::Never => false,
            Wait::Woken { seen } => self.wakes > seen,
            Wait::Objects { handles, all, .. } => {
                // what a thread waited for when the copy was made may not be known: then the last thing that happened
                let list = if handles.is_empty() { vec![self.last] } else { handles.clone() };
                let up = |t: &Self, h: u64| h != 0 && t.counts.get(&h).is_some_and(|n| *n > 0);
                if all && !list.iter().all(|h| up(self, *h)) { return false }
                let Some(i) = list.iter().position(|h| up(self, *h)) else { return false };
                for h in if all { list.clone() } else { vec![list[i]] } { *self.counts.get_mut(&h).unwrap() -= 1 }
                self.members[k].cpu.gpr[RAX] = if all { 0 } else { i as u64 };
                true
            }
        }
    }

    /// Who goes on after the present one. `None` when nobody can.
    pub fn next(&mut self) -> Option<usize> {
        let n = self.members.len();
        for i in 1..=n { let k = (self.now + i) % n; if self.ready(k) { self.members[k].wait = Wait::Run; self.idle = 0; return Some(k) } }
        self.idle += 1; if self.idle > IDLE { return None }
        // nothing has happened: a thread that only slept, or that may be woken without a reason
        for i in 1..=n { let k = (self.now + i) % n; if matches!(self.members[k].wait, Wait::Later | Wait::Woken { .. }) { self.members[k].wait = Wait::Run; return Some(k) } }
        None
    }

    /// A call that waits or wakes. Returns the result and what the caller now waits for.
    pub fn call(&mut self, name: &str, c: &Cpu, s: &mut Space<'_>) -> (u64, Wait) {
        let (a, b, d) = (c.gpr[RCX], c.gpr[RDX], c.gpr[R8]);
        let up = |t: &mut Self, h: u64, n: i64| { *t.counts.entry(h).or_default() += n; t.last = h };
        match name {
            "SetEvent" | "NtSetEvent" => { self.counts.insert(a, 1); self.last = a; (u64::from(name == "SetEvent"), Wait::Run) }
            "ResetEvent" => { self.counts.insert(a, 0); (1, Wait::Run) }
            "ReleaseSemaphore" | "NtReleaseSemaphore" => { up(self, a, i64::from(b as i32)); (u64::from(name == "ReleaseSemaphore"), Wait::Run) }
            "WaitForSingleObject" | "WaitForSingleObjectEx" => {
                if b as u32 == 0 { let n = self.counts.entry(a).or_default(); return if *n > 0 { *n -= 1; (0, Wait::Run) } else { (0x102, Wait::Run) } }
                (0, Wait::Objects { handles: vec![a], all: false, ends: b as u32 != u32::MAX })
            }
            "NtWaitForSingleObject" | "ZwWaitForSingleObject" => (0, Wait::Objects { handles: vec![a], all: false, ends: d != 0 }),
            "SignalObjectAndWait" => { up(self, a, 1); (0, Wait::Objects { handles: vec![b], all: false, ends: false }) }
            "WaitForMultipleObjects" | "WaitForMultipleObjectsEx" => {
                let handles = (0..(a as u32 as u64).min(64)).map(|i| { let mut v = [0; 8]; s.read(b + i * 8, &mut v); u64::from_le_bytes(v) }).collect();
                (0, Wait::Objects { handles, all: d as u32 != 0, ends: c.gpr[9] as u32 != u32::MAX })
            }
            n if n.contains("Wake") => { self.wakes += 1; (0, Wait::Run) }
            n if n.contains("ConditionVariable") => (u64::from(!n.starts_with("Rtl")), Wait::Woken { seen: self.wakes }),
            n if n.contains("OnAddress") => {
                // comes back at once when the value has changed already
                let size = d.min(8) as usize; let (mut x, mut y) = ([0; 8], [0; 8]); s.read(a, &mut x[..size]); s.read(b, &mut y[..size]);
                (u64::from(!n.starts_with("Rtl")), if x == y { Wait::Woken { seen: self.wakes } } else { Wait::Run })
            }
            _ => (0, Wait::Later),
        }
    }
    pub fn signal(&mut self, h: u64) { if h != 0 { *self.counts.entry(h).or_default() += 1; self.last = h } }
}
