//! Calls one function in the frozen moment.

use iced_x86::{Decoder, DecoderOptions, Instruction, Mnemonic, OpKind};

use crate::cpu::{Cpu, Stop, R8, R9, RAX, RCX, RDX, RSP};

use super::disk;
use super::float::Float;
use super::library;
use super::space::Space;
use super::world::World;

/// A return address no game has: the run is over when it is reached.
const DONE: u64 = 0x7FFF_FFFF_0000;
/// Decoded instructions kept, by address.
const DECODED: usize = 1 << 15;
/// Longest instruction.
const MAX_INSTRUCTION: usize = 15;

/// The registers that carry the first four arguments. The calling convention passes a
/// whole number or a pointer in one set and a decimal number in the other.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Args {
    /// RCX, RDX, R8 and R9.
    pub whole: [u64; 4],
    /// The low lanes of XMM0 to XMM3, as bits.
    pub decimal: [u32; 4],
}

/// How a run ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// The function returned.
    Returned,
    /// It used an address without memory, or divided by zero.
    Fault,
    /// It came to an instruction the interpreter does not know.
    Unsupported,
    /// It did not finish within the given number of instructions.
    Budget,
    /// It jumped to something that is not code.
    Lost,
    /// It called `abort`, threw an exception or the like.
    GaveUp,
}

/// The end of a run.
pub struct Outcome {
    /// How it ended.
    pub end: End,
    /// Instructions run.
    pub steps: u64,
    /// The registers at that point.
    pub cpu: Cpu,
    /// The instruction it ended at, if it was one.
    pub at: Option<Instruction>,
}

/// Calls functions one after another, each from the same frozen moment.
pub struct Runner<'w> {
    /// The memory of the last run, until the next one starts.
    pub space: Space<'w>,
    decoded: Vec<Instruction>,
}

/// A library call in progress, to go back to when it needs the system.
struct Away {
    cpu: Cpu,
    since: u64,
}

/// Instructions a library call may take before it counts as stuck.
const MAX_AWAY: u64 = 20_000;
/// The same for runs with files.
const MAX_AWAY_WITH_FILES: u64 = 2_000_000;

impl<'w> Runner<'w> {
    /// A runner for `world`.
    #[must_use]
    pub fn new(world: &'w World<'w>) -> Self {
        Self {
            space: Space::new(world),
            decoded: vec![Instruction::default(); DECODED],
        }
    }

    /// The place in `decoded` of the instruction at `at`.
    fn fetch(&mut self, at: u64) -> Option<usize> {
        let slot = (at ^ at >> 15) as usize % DECODED;
        if self.decoded[slot].ip() == at && !self.decoded[slot].is_invalid() {
            return Some(slot);
        }
        let world = self.space.world();
        let mut bytes = [0; MAX_INSTRUCTION];
        let known = world.in_code(at) || world.region(at).is_some_and(|r| r.executable);
        if !known {
            return None;
        }
        // The last instruction before a hole is shorter than what is asked for here.
        if !world.read(at, &mut bytes) {
            let left = (super::PAGE - at as usize % super::PAGE).min(MAX_INSTRUCTION);
            if !world.read(at, &mut bytes[..left]) {
                return None;
            }
        }
        self.decoded[slot] = Decoder::with_ip(64, &bytes, at, DecoderOptions::NONE).decode();
        Some(slot)
    }

    /// Goes back to the frozen moment and calls `function` for at most `budget`
    /// instructions. `on_call` hears of every function of the game that the run enters,
    /// this one included.
    pub fn call(
        &mut self,
        function: u64,
        args: &Args,
        budget: u64,
        on_call: impl FnMut(u64, &Cpu),
    ) -> Outcome {
        self.call_with(function, args, budget, |_| (), on_call)
    }

    /// The same, with changes that `prepare` makes to the frozen moment for this call alone.
    pub(super) fn call_with(
        &mut self,
        function: u64,
        args: &Args,
        budget: u64,
        prepare: impl FnOnce(&mut Space<'w>),
        mut on_call: impl FnMut(u64, &Cpu),
    ) -> Outcome {
        self.space.reset();
        prepare(&mut self.space);
        let world = self.space.world();
        let mut cpu = Cpu {
            rip: function,
            ..Cpu::default()
        };
        for (i, register) in [RCX, RDX, R8, R9].into_iter().enumerate() {
            cpu.gpr[register] = args.whole[i];
            cpu.xmm[i] = u128::from(args.decimal[i]);
        }
        let mut stack = [0; 0x58];
        stack[..8].copy_from_slice(&DONE.to_le_bytes());
        cpu.gpr[RSP] = self.space.stack_top();
        self.space.write(cpu.gpr[RSP], &stack);

        let mut steps = 0;
        let mut float = Float::default();
        let mut away: Option<Away> = None;
        // What reads and writes files does more in the libraries.
        let max_away = match self.space.files {
            Some(_) => MAX_AWAY_WITH_FILES,
            None => MAX_AWAY,
        };
        if let Some(files) = &mut self.space.files {
            files.enter(function, cpu.gpr[RSP]);
        }
        on_call(function, &cpu);
        let (end, at) = loop {
            if cpu.rip == DONE {
                break (End::Returned, None);
            }
            if steps >= budget && steps >= budget + self.space.more_time() {
                break (End::Budget, None);
            }
            if world.in_code(cpu.rip) {
                // Back from a library, unless the library called the game.
                away = away.filter(|a| cpu.gpr[RSP] != a.cpu.gpr[RSP] + 8);
            } else {
                let about_files = self.space.files.is_some().then(|| world.file_call(cpu.rip));
                if let Some(call) = about_files.flatten() {
                    let Some(cost) = disk::answer(call, &mut cpu, &mut self.space) else {
                        break (End::Fault, None);
                    };
                    steps += cost;
                    if self.give_back(&mut cpu).is_none() {
                        break (End::Fault, None);
                    }
                    continue;
                }
                if let Some(known) = world.library(cpu.rip) {
                    let Some(cost) = library::answer(known, &mut cpu, &mut self.space) else {
                        break (End::GaveUp, None);
                    };
                    steps += cost;
                    if self.give_back(&mut cpu).is_none() {
                        break (End::Fault, None);
                    }
                    continue;
                }
                if away.is_none() {
                    away = Some(Away {
                        cpu: cpu.clone(),
                        since: steps,
                    });
                }
            }

            let at = cpu.rip;
            let stuck = away.as_ref().is_some_and(|a| steps - a.since > max_away);
            let ins = if stuck { None } else { self.fetch(at) };
            let stop = match ins {
                Some(ins) => {
                    let ins = &self.decoded[ins];
                    self.space.locked = ins.has_lock_prefix();
                    steps += 1;
                    match cpu.step(ins, &mut self.space) {
                        Ok(()) => None,
                        Err(Stop::Unsupported) if system(ins, &mut cpu) => None,
                        // Only code about files needs it, to write numbers as text.
                        Err(Stop::Unsupported)
                            if self.space.files.is_some()
                                && float.step(ins, &mut cpu, &mut self.space).is_some() =>
                        {
                            None
                        }
                        Err(Stop::Unsupported) => Some(End::Unsupported),
                        Err(Stop::Fault) => Some(End::Fault),
                    }
                }
                None => Some(End::Lost),
            };
            if let Some(end) = stop {
                // Library code that cannot go on counts as a call that returned 0.
                let Some(from) = away.take() else {
                    cpu.rip = at;
                    break (end, ins.map(|i| self.decoded[i]));
                };
                cpu = from.cpu;
                cpu.gpr[RAX] = 0;
                cpu.xmm[0] = 0;
                if self.give_back(&mut cpu).is_none() {
                    break (End::Fault, None);
                }
                continue;
            }
            let entered = match ins.map(|i| self.decoded[i].mnemonic()) {
                Some(Mnemonic::Call) => true,
                Some(Mnemonic::Jmp) => world.is_function(cpu.rip),
                _ => false,
            };
            if entered && world.in_code(cpu.rip) {
                if let Some(files) = &mut self.space.files {
                    files.enter(cpu.rip, cpu.gpr[RSP]);
                }
                on_call(cpu.rip, &cpu);
            }
        };
        Outcome {
            end,
            steps,
            cpu,
            at,
        }
    }

    /// Returns from the call that is about to start.
    fn give_back(&mut self, cpu: &mut Cpu) -> Option<()> {
        cpu.rip = cpu.pop(&mut self.space).ok()?;
        Some(())
    }
}

/// Instructions that ask the processor about itself: the clock stands still, and no
/// optional feature is offered.
fn system(ins: &Instruction, cpu: &mut Cpu) -> bool {
    const RBX: usize = 3;
    match ins.mnemonic() {
        Mnemonic::Rdtsc | Mnemonic::Rdtscp | Mnemonic::Xgetbv => {
            cpu.gpr[RAX] = 1 << 30;
            cpu.gpr[RDX] = 0;
        }
        Mnemonic::Cpuid => {
            for register in [RAX, RBX, RCX, RDX] {
                cpu.gpr[register] = 0;
            }
        }
        _ => return false,
    }
    cpu.rip = ins.next_ip();
    true
}

/// The value of the base register of the memory operand that `outcome` ended at.
pub(super) fn base_register(outcome: &Outcome) -> Option<u64> {
    let ins = outcome.at.as_ref()?;
    (0..ins.op_count()).find(|&i| ins.op_kind(i) == OpKind::Memory)?;
    let base = ins.memory_base();
    (base.is_gpr64()).then(|| outcome.cpu.gpr[base.number()])
}
