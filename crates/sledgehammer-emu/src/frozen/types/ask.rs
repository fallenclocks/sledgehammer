//! Asking objects and functions of the game in the frozen moment.

use super::super::run::{Args, End, Runner};
use super::super::world::World;

/// Instructions that a virtual function without arguments may take.
const SHORT: u64 = 20_000;
/// Bytes of an answer that are looked at.
pub(super) const ANSWER: usize = 64;
/// What the place for the answer is filled with before a call.
const FILLER: u8 = 0xA5;

/// Calls short functions, each in the untouched frozen moment.
pub(super) struct Asker<'w> {
    runner: Runner<'w>,
}

/// What a function that scripts call has answered.
pub(super) struct Answer {
    /// The place for the answer, as the function left it.
    pub bytes: [u8; ANSWER],
    /// How many bytes from the first on it wrote. The last of them is taken for unwritten
    /// when it happens to look like the filler.
    pub wrote: usize,
    /// Instructions run.
    pub steps: u64,
}

/// Another value for a cell of the game's memory, for one call.
#[derive(Clone, Copy)]
pub(super) struct Change<'b> {
    pub at: u64,
    pub bytes: &'b [u8],
}

impl<'w> Asker<'w> {
    pub(super) fn new(world: &'w World<'w>) -> Self {
        Self {
            runner: Runner::new(world),
        }
    }

    /// The same for looking at objects all over memory, whose pages are let go again.
    pub(super) fn passing_through(world: &'w World<'w>) -> Self {
        let mut asker = Self::new(world);
        asker.runner.space.pass_through();
        asker
    }

    /// An object with nothing in it.
    pub(super) fn blank(&self) -> u64 {
        self.runner.space.blank(0)
    }

    /// Calls virtual function `slot` of the object at `object` without arguments. The
    /// object need not exist: with `table` it is an empty one of the class with that table.
    fn call(&mut self, object: u64, table: Option<u64>, slot: usize) -> Option<u64> {
        let world = self.runner.space.world();
        let functions = match table {
            Some(table) => table,
            None => {
                self.runner.space.reset();
                self.runner.space.u64(object)?
            }
        };
        let function = world
            .u64(functions + slot as u64 * 8)
            .filter(|f| world.in_code(*f))?;
        // An answer that is a small object comes back through a place the caller gives.
        let back = self.runner.space.blank(1);
        let args = Args {
            whole: [object, back, 0, 0],
            ..Args::default()
        };
        let outcome = self.runner.call_with(
            function,
            &args,
            SHORT,
            |space| {
                if let Some(table) = table {
                    space.write(object, &table.to_le_bytes());
                }
            },
            |_, _| (),
        );
        if outcome.end != End::Returned {
            return None;
        }
        match outcome.cpu.gpr[crate::cpu::RAX] {
            at if at == back => {
                let mut bytes = [0; 8];
                let read = self.runner.space.read(back, &mut bytes);
                read.then(|| u64::from_le_bytes(bytes))
            }
            answer => Some(answer),
        }
    }

    /// What virtual function `slot` of the object at `object` answers.
    pub(super) fn object(&mut self, object: u64, slot: usize) -> Option<u64> {
        self.call(object, None, slot)
    }

    /// The same, when the answer is a record in the game's own data.
    pub(super) fn record(&mut self, object: u64, slot: usize) -> Option<u64> {
        let answer = self.object(object, slot);
        answer.filter(|r| *r != object && self.is_record(*r))
    }

    /// The record that an empty object of the class with `table` answers with.
    pub(super) fn empty(&mut self, table: u64, slot: usize) -> Option<u64> {
        let answer = self.call(self.blank(), Some(table), slot);
        answer.filter(|r| self.is_record(*r))
    }

    fn is_record(&self, at: u64) -> bool {
        at.is_multiple_of(8) && self.runner.space.world().is_own_data(at)
    }

    /// Runs native code the way scripts do: with the object, a frame that says where the
    /// script stands, and a place for the answer. None when it does not return.
    pub(super) fn native(
        &mut self,
        code: u64,
        object: u64,
        budget: u64,
        change: Option<Change<'_>>,
    ) -> Option<Answer> {
        let space = &self.runner.space;
        let (frame, script, place) = (space.blank(1), space.blank(2), space.blank(3));
        let args = Args {
            whole: [object, frame, place, 0],
            ..Args::default()
        };
        let outcome = self.runner.call_with(
            code,
            &args,
            budget,
            |space| {
                space.write(frame, &script.to_le_bytes());
                space.write(place, &[FILLER; ANSWER]);
                if let Some(Change { at, bytes }) = change {
                    space.write(at, bytes);
                }
            },
            |_, _| (),
        );
        let mut bytes = [0; ANSWER];
        if outcome.end != End::Returned || !self.runner.space.read(place, &mut bytes) {
            return None;
        }
        Some(Answer {
            bytes,
            wrote: bytes
                .iter()
                .rposition(|byte| *byte != FILLER)
                .map_or(0, |last| last + 1),
            steps: outcome.steps,
        })
    }

    /// Whether the last call counted this cell (address and length) up or down.
    pub(super) fn counted(&self, cell: (u64, u8)) -> bool {
        self.runner.space.counted(cell)
    }

    /// The same as [`Asker::native`], with every cell of the game's memory that it read, as
    /// address and length, in order.
    pub(super) fn watched(
        &mut self,
        code: u64,
        object: u64,
        budget: u64,
    ) -> Option<(Answer, Vec<(u64, u8)>)> {
        self.runner.space.note_reads();
        let answer = self.native(code, object, budget, None);
        let mut read = Vec::new();
        for cell in self.runner.space.take_reads() {
            if !read.contains(&cell) {
                read.push(cell);
            }
        }
        answer.map(|answer| (answer, read))
    }
}
