//! The memory one run sees: the frozen moment, with private copies of the pages it writes.

use crate::cpu::Memory;

use super::disk::{Disk, FileUse, Files};
use super::world::{Page, World, PAGE, SCRATCH_LEN};
use super::FastMap;

/// Bytes at the start of the scratch range that hold made-up arguments, so that a run which
/// writes through a wrong pointer still finds memory there.
const BLANK_LEN: u64 = 1 << 20;
/// Bytes of the scratch range that hold what a run allocates.
const HEAP_LEN: u64 = 1 << 30;
const STACK_LEN: u64 = 4 << 20;
/// Bytes of one copied block that are noted as read.
const MAX_NOTED: u64 = 256;
/// Pages kept for the next run.
const MAX_SPARE: usize = 1024;
/// Pages that [`Space::pass_through`] holds before it lets them go.
const MAX_PASSING: usize = 256;
/// Entries of the page cache.
const CACHED: usize = 4096;

#[derive(Clone, Copy)]
enum Seen<'w> {
    Frozen(&'w Page),
    /// A page of the frozen moment with some of the values it is to start from.
    Start(u32),
    /// A page of the frozen moment that is let go again.
    Passing(u32),
    Own(u32),
    Nothing,
}

/// The number of the page that holds `address`.
pub(super) const fn page_of(address: u64) -> u64 {
    address / PAGE as u64
}

/// Address of blank writable memory number `n` of every run.
pub(super) fn blank_of(world: &World<'_>, n: usize) -> u64 {
    world.scratch + n as u64 % 16 * (BLANK_LEN / 16)
}

/// The memory of one run at a time. [`Space::reset`] goes back to the frozen moment.
pub struct Space<'w> {
    world: &'w World<'w>,
    own: Vec<(u64, Box<Page>)>,
    spare: Vec<Box<Page>>,
    index: FastMap<u64, u32>,
    /// Page number and what it is, by the low bits of the page number.
    cache: Vec<(u64, Seen<'w>)>,
    allocated: u64,
    sizes: FastMap<u64, u64>,
    start: Vec<(u64, Box<Page>)>,
    /// Pages that nothing else has needed, when somebody passes through all of memory.
    passing: Option<Vec<Box<Page>>>,
    /// What a run has read of the game's own memory, when somebody asked for it.
    log: Option<Vec<(u64, u8)>>,
    /// The instruction at hand has a `lock` prefix.
    pub(super) locked: bool,
    /// Cells that the run counted up or down in a way that is safe between threads.
    counted: Vec<(u64, u8)>,
    /// The files that a run finds, when somebody lets it have any.
    pub(super) files: Option<Box<Files<'w>>>,
}

impl<'w> Space<'w> {
    /// The frozen moment, unchanged.
    #[must_use]
    pub fn new(world: &'w World<'w>) -> Self {
        Self {
            world,
            own: Vec::new(),
            spare: Vec::new(),
            index: FastMap::default(),
            cache: vec![(u64::MAX, Seen::Nothing); CACHED],
            allocated: 0,
            sizes: FastMap::default(),
            start: Vec::new(),
            passing: None,
            log: None,
            locked: false,
            counted: Vec::new(),
            files: None,
        }
    }

    /// From now on, runs find the files of this disk. Nothing is ever written there.
    pub fn use_files(&mut self, disk: &'w dyn Disk) {
        self.files = Some(Box::new(Files::new(disk)));
    }

    /// Instructions that the run gets on top, because it is at work with files.
    pub(super) fn more_time(&self) -> u64 {
        let files = self.files.as_ref();
        files.map_or(0, |f| f.more_time())
    }

    /// What the last run did with files.
    #[must_use]
    pub fn files(&self) -> &[FileUse] {
        self.files.as_ref().map_or(&[], |f| &f.uses)
    }

    /// The frozen moment.
    #[must_use]
    pub fn world(&self) -> &'w World<'w> {
        self.world
    }

    /// Values (address and 4 bytes) that every run finds instead of the frozen ones.
    pub fn start_from(&mut self, values: &[(u64, u32)]) {
        self.start.clear();
        self.reset();
        for (at, value) in values {
            self.write(*at, &value.to_le_bytes());
        }
        self.start = std::mem::take(&mut self.own);
        self.index.clear();
        self.cache.fill((u64::MAX, Seen::Nothing));
    }

    /// From now on, lets go of pages that only these runs have needed. The frozen moment
    /// holds on to every other page, which is too much when runs look at all of its memory.
    pub(super) fn pass_through(&mut self) {
        self.passing = Some(Vec::new());
    }

    /// Forgets everything the last run did.
    pub fn reset(&mut self) {
        for (page, bytes) in self.own.drain(..) {
            self.cache[page as usize % CACHED] = (u64::MAX, Seen::Nothing);
            // One run that fills a huge block must not hold on to memory for all others.
            if self.spare.len() < MAX_SPARE {
                self.spare.push(bytes);
            }
        }
        if let Some(passing) = self.passing.as_mut().filter(|p| p.len() > MAX_PASSING) {
            let room = MAX_SPARE.saturating_sub(self.spare.len());
            self.spare.extend(passing.drain(..).take(room));
            self.cache.fill((u64::MAX, Seen::Nothing));
        }
        self.index.clear();
        self.counted.clear();
        self.allocated = 0;
        self.sizes.clear();
        if let Some(files) = &mut self.files {
            files.reset();
        }
    }

    /// Address of blank writable memory number `n`, 64 KiB each.
    pub(super) fn blank(&self, n: usize) -> u64 {
        blank_of(self.world, n)
    }

    /// Where a run's stack pointer starts.
    pub(super) fn stack_top(&self) -> u64 {
        self.world.scratch + BLANK_LEN + HEAP_LEN + STACK_LEN - 0x2008
    }

    pub(super) fn is_scratch(&self, address: u64) -> bool {
        address.wrapping_sub(self.world.scratch) < SCRATCH_LEN
    }

    fn has_scratch(&self, address: u64) -> bool {
        address.wrapping_sub(self.world.scratch) < BLANK_LEN + HEAP_LEN + STACK_LEN
    }

    fn take(&mut self, page: u64, from: Seen<'w>) -> u32 {
        let mut bytes = self.spare.pop().unwrap_or_else(|| Box::new([0; PAGE]));
        match from {
            Seen::Frozen(from) => bytes.copy_from_slice(from),
            Seen::Start(i) => bytes.copy_from_slice(&*self.start[i as usize].1),
            Seen::Passing(i) => {
                let passing = self.passing.as_ref().expect("it was seen there");
                bytes.copy_from_slice(&*passing[i as usize]);
            }
            Seen::Own(_) | Seen::Nothing => bytes.fill(0),
        }
        let at = self.own.len() as u32;
        self.own.push((page, bytes));
        self.index.insert(page, at);
        self.cache[page as usize % CACHED] = (page, Seen::Own(at));
        at
    }

    fn seen(&mut self, page: u64) -> Seen<'w> {
        let cached = self.cache[page as usize % CACHED];
        if cached.0 == page {
            return cached.1;
        }
        let address = page * PAGE as u64;
        let seen = if let Some(&at) = self.index.get(&page) {
            Seen::Own(at)
        } else if self.has_scratch(address) {
            return Seen::Own(self.take(page, Seen::Nothing));
        } else if let Some(at) = self.start.iter().position(|s| s.0 == page) {
            Seen::Start(at as u32)
        } else if let Some(at) = self.pass(address) {
            Seen::Passing(at)
        } else {
            self.world.page(address).map_or(Seen::Nothing, Seen::Frozen)
        };
        self.cache[page as usize % CACHED] = (page, seen);
        seen
    }

    /// Reads the page at `address` for these runs only, if nothing else holds it.
    fn pass(&mut self, address: u64) -> Option<u32> {
        let passing = self.passing.as_mut()?;
        if self.world.holds(address) {
            return None;
        }
        let mut page = self.spare.pop().unwrap_or_else(|| Box::new([0; PAGE]));
        if !self.world.source().read(address, &mut page[..]) {
            return None;
        }
        passing.push(page);
        Some(passing.len() as u32 - 1)
    }

    /// Starts to note what is read of the game's own memory.
    pub(super) fn note_reads(&mut self) {
        self.log = Some(Vec::new());
    }

    /// The notes since [`Space::note_reads`], as address and length, in order. Notes no more.
    pub(super) fn take_reads(&mut self) -> Vec<(u64, u8)> {
        self.log.take().unwrap_or_default()
    }

    /// Whether the last run counted this cell up or down, as code does with the number of
    /// users of an object that it is about to look at.
    pub(super) fn counted(&self, (at, len): (u64, u8)) -> bool {
        let end = |at: u64, len: u8| at + u64::from(len);
        let mut counted = self.counted.iter();
        counted.any(|c| c.0 < end(at, len) && at < end(c.0, c.1))
    }

    /// Copies memory at `address` into `into`. `false` when some of it is not there.
    pub fn read(&mut self, address: u64, into: &mut [u8]) -> bool {
        let mut done = 0;
        while done < into.len() {
            let at = address.wrapping_add(done as u64);
            let offset = at as usize % PAGE;
            let n = (PAGE - offset).min(into.len() - done);
            let page = match self.seen(at / PAGE as u64) {
                Seen::Frozen(page) => page,
                Seen::Start(i) => &*self.start[i as usize].1,
                Seen::Passing(i) => match &self.passing {
                    Some(passing) => &*passing[i as usize],
                    None => return false,
                },
                Seen::Own(i) => &*self.own[i as usize].1,
                Seen::Nothing => return false,
            };
            into[done..done + n].copy_from_slice(&page[offset..offset + n]);
            done += n;
        }
        true
    }

    /// Writes `bytes` at `address`, for this run only. `false` where the game could not.
    pub fn write(&mut self, address: u64, bytes: &[u8]) -> bool {
        let mut done = 0;
        while done < bytes.len() {
            let at = address.wrapping_add(done as u64);
            let offset = at as usize % PAGE;
            let n = (PAGE - offset).min(bytes.len() - done);
            let own = match self.seen(at / PAGE as u64) {
                Seen::Own(i) => i,
                from @ (Seen::Frozen(_) | Seen::Start(_) | Seen::Passing(_)) => {
                    if !self.world.region(at).is_some_and(|r| r.writable) {
                        return false;
                    }
                    self.take(at / PAGE as u64, from)
                }
                Seen::Nothing => return false,
            };
            self.own[own as usize].1[offset..offset + n].copy_from_slice(&bytes[done..done + n]);
            done += n;
        }
        true
    }

    /// The 4 bytes at `address`.
    pub fn u32(&mut self, address: u64) -> Option<u32> {
        let mut b = [0; 4];
        self.read(address, &mut b).then(|| u32::from_le_bytes(b))
    }

    /// The 8 bytes at `address`.
    pub(super) fn u64(&mut self, address: u64) -> Option<u64> {
        let mut b = [0; 8];
        self.read(address, &mut b).then(|| u64::from_le_bytes(b))
    }

    /// New zeroed memory, or 0 when this run has used up what there is.
    pub(super) fn allocate(&mut self, bytes: u64) -> u64 {
        const MAX: u64 = 1 << 26;
        if bytes > MAX || self.allocated + bytes + 64 > HEAP_LEN {
            return 0;
        }
        let at = self.world.scratch + BLANK_LEN + self.allocated;
        self.allocated += (bytes + 32).next_multiple_of(32);
        self.sizes.insert(at, bytes);
        at
    }

    /// The same as `realloc`. How large a block of the frozen moment is, is not known, so
    /// as much of it is copied as can be read.
    pub(super) fn reallocate(&mut self, old: u64, bytes: u64) -> u64 {
        const MAX_COPY: u64 = 1 << 20;
        let new = self.allocate(bytes);
        if new != 0 && old != 0 {
            let len = self.sizes.get(&old).map_or(bytes, |&n| n.min(bytes));
            for at in (0..len.min(MAX_COPY)).step_by(256) {
                if !self.copy(new + at, old + at, (len - at).min(256)) {
                    break;
                }
            }
        }
        new
    }

    /// `memmove`.
    pub(super) fn copy(&mut self, to: u64, from: u64, bytes: u64) -> bool {
        let own = !self.is_scratch(from);
        if let Some(log) = self.log.as_mut().filter(|_| own) {
            // In the pieces that a compiler would have copied it in.
            let pieces = (0..bytes.min(MAX_NOTED)).step_by(8);
            log.extend(pieces.map(|at| (from + at, (bytes - at).min(8) as u8)));
        }
        let mut block = vec![0; bytes as usize];
        if !self.read(from, &mut block) {
            return false;
        }
        if let Some(files) = self.files.as_mut().filter(|f| own && f.seeks(false)) {
            files.meet_block(from, &block);
        }
        self.write(to, &block)
    }

    pub(super) fn fill(&mut self, to: u64, byte: u8, bytes: u64) -> bool {
        self.write(to, &vec![byte; bytes as usize])
    }

    /// Every 4-byte cell of the game's own memory that this run left different: its address,
    /// what it held before and what it holds now.
    pub(super) fn changes(&self) -> impl Iterator<Item = (u64, u32, u32)> + '_ {
        self.own
            .iter()
            .filter(|(page, _)| !self.has_scratch(page * PAGE as u64))
            .filter_map(|(page, now)| {
                let start = self.start.iter().find(|s| s.0 == *page);
                let before = match start {
                    Some((_, start)) => &**start,
                    None => self.world.page(page * PAGE as u64)?,
                };
                Some((page * PAGE as u64, &**now, before))
            })
            .flat_map(|(at, now, before)| {
                let (now, before) = (now.as_chunks::<4>().0, before.as_chunks::<4>().0);
                (now.iter().zip(before).enumerate())
                    .filter(|(_, (a, b))| a != b)
                    .map(move |(i, (a, b))| {
                        let at = at + i as u64 * 4;
                        (at, u32::from_le_bytes(*b), u32::from_le_bytes(*a))
                    })
            })
    }

    /// How many 4-byte cells of the game's own memory this run left different.
    #[must_use]
    pub fn changed_cells(&self) -> usize {
        self.changes().count()
    }

    /// Whether this run has a private copy of the page that holds `address`.
    pub(super) fn touched(&self, address: u64) -> bool {
        self.index.contains_key(&page_of(address))
    }

    /// The pages this run has a private copy of, by number.
    pub(super) fn own_pages(&self) -> impl Iterator<Item = u64> + '_ {
        self.own.iter().map(|(page, _)| *page)
    }
}

impl Memory for Space<'_> {
    fn read(&mut self, address: u64, size: usize) -> Option<u128> {
        let own = !self.is_scratch(address);
        if let Some(log) = self.log.as_mut().filter(|_| own) {
            log.push((address, size as u8));
        }
        let mut b = [0; 16];
        let read = Space::read(self, address, &mut b[..size]).then(|| u128::from_le_bytes(b));
        if let Some(files) = self.files.as_mut().filter(|f| own && f.seeks(false)) {
            files.meet(address, size, read.unwrap_or(0) as u64);
        }
        read
    }
    fn write(&mut self, address: u64, size: usize, value: u128) -> Option<()> {
        if self.locked && !self.is_scratch(address) {
            let mut b = [0; 16];
            Space::read(self, address, &mut b[..size]);
            let old = u128::from_le_bytes(b);
            let by = |a: u128, b: u128| a.wrapping_sub(b) << (128 - size * 8);
            if by(value, old) == by(1, 0) || by(old, value) == by(1, 0) {
                self.counted.push((address, size as u8));
            }
        }
        // Values on the way through the stack have not arrived anywhere.
        let stack = address.wrapping_sub(self.stack_top() - STACK_LEN / 2) < STACK_LEN;
        if let Some(files) = self.files.as_mut().filter(|f| !stack && f.seeks(true)) {
            files.meet(address, size, value as u64);
        }
        Space::write(self, address, &value.to_le_bytes()[..size]).then_some(())
    }
    fn gs_base(&self) -> u64 {
        self.world.source().thread()
    }
}
