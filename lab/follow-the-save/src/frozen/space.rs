//! The memory one run sees: the frozen moment, with private copies of the pages it writes.

use crate::cpu::Memory;

use super::world::{Page, World, PAGE, SCRATCH_LEN};
use super::FastMap;

/// Bytes at the start of the scratch range that hold made-up arguments, so that a run which
/// writes through a wrong pointer still finds memory there.
const BLANK_LEN: u64 = 1 << 20;
/// Bytes of the scratch range that hold what a run allocates.
const HEAP_LEN: u64 = 1 << 39;
const STACK_LEN: u64 = 4 << 20;
/// Entries of the page cache.
const CACHED: usize = 4096;

#[derive(Clone, Copy)]
enum Seen<'w> {
    Frozen(&'w Page),
    /// A page of the frozen moment with some of the values it is to start from.
    Start(u32),
    Own(u32),
    Nothing,
}

/// The number of the page that holds `address`.
pub(crate) const fn page_of(address: u64) -> u64 {
    address / PAGE as u64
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
    /// Environment block of the thread that runs now.
    pub gs: u64,
    /// Pages that this run asked the system for at an address of its own choice, by page number.
    mapped: Vec<(u64, u64)>,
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
            gs: world.source().thread(),
            mapped: Vec::new(),
        }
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

    /// Forgets everything the last run did.
    pub fn reset(&mut self) {
        for (page, bytes) in self.own.drain(..) {
            self.cache[page as usize % CACHED] = (u64::MAX, Seen::Nothing);
            self.spare.push(bytes);
        }
        self.index.clear();
        self.allocated = 0;
        self.sizes.clear();
        self.mapped.clear();
    }

    /// Address of blank writable memory number `n`, 64 KiB each.
    pub(crate) fn blank(&self, n: usize) -> u64 {
        self.world.scratch + n as u64 % 16 * (BLANK_LEN / 16)
    }

    /// Where a run's stack pointer starts.
    pub(crate) fn stack_top(&self) -> u64 {
        self.world.scratch + BLANK_LEN + HEAP_LEN + STACK_LEN - 0x2008
    }

    pub(crate) fn is_scratch(&self, address: u64) -> bool {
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
        } else {
            match self.world.page(address) {
                Some(p) => Seen::Frozen(p),
                None if self.mapped.iter().any(|m| (m.0..m.1).contains(&page)) => return Seen::Own(self.take(page, Seen::Nothing)),
                None => Seen::Nothing,
            }
        };
        self.cache[page as usize % CACHED] = (page, seen);
        seen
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
                from @ (Seen::Frozen(_) | Seen::Start(_)) => {
                    if !self.world.region(at).is_some_and(|r| r.writable) && !self.mapped.iter().any(|m| (m.0..m.1).contains(&page_of(at))) {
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

    /// New zeroed memory, or 0 when this run has used up what there is.
    pub(crate) fn allocate(&mut self, bytes: u64) -> u64 {
        self.allocate_at(bytes, 32)
    }

    /// The same at a multiple of `align`, a power of two. Pages exist once they are used.
    pub(crate) fn allocate_at(&mut self, bytes: u64, align: u64) -> u64 {
        const MAX: u64 = 1 << 37;
        let align = align.max(32);
        let start = (self.world.scratch + BLANK_LEN + self.allocated).next_multiple_of(align) - self.world.scratch - BLANK_LEN;
        if bytes > MAX || start + bytes + 64 > HEAP_LEN {
            return 0;
        }
        let at = self.world.scratch + BLANK_LEN + start;
        self.allocated = start + (bytes + 32).next_multiple_of(32);
        self.sizes.insert(at, bytes);
        at
    }

    /// Makes the pages of `address..address + bytes` usable, as a commit does; what is there stays.
    pub(crate) fn map(&mut self, address: u64, bytes: u64) {
        self.mapped.push((page_of(address), page_of(address + bytes + PAGE as u64 - 1)));
        self.cache.fill((u64::MAX, Seen::Nothing));
    }

    /// The same as `realloc`. How large a block of the frozen moment is, is not known, so
    /// as much of it is copied as can be read.
    pub(crate) fn reallocate(&mut self, old: u64, bytes: u64) -> u64 {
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
    pub(crate) fn copy(&mut self, to: u64, from: u64, bytes: u64) -> bool {
        let mut block = vec![0; bytes as usize];
        self.read(from, &mut block) && self.write(to, &block)
    }

    pub(crate) fn fill(&mut self, to: u64, byte: u8, bytes: u64) -> bool {
        self.write(to, &vec![byte; bytes as usize])
    }

    /// How many 4-byte cells of the game's own memory this run left different.
    #[must_use]
    pub fn changed_cells(&self) -> usize {
        self.own
            .iter()
            .filter(|(page, _)| !self.has_scratch(page * PAGE as u64))
            .filter_map(|(page, now)| {
                let start = self.start.iter().find(|s| s.0 == *page);
                let before = match start {
                    Some((_, start)) => &**start,
                    None => self.world.page(page * PAGE as u64)?,
                };
                Some((now, before))
            })
            .map(|(now, before)| {
                let (now, before) = (now.as_chunks::<4>().0, before.as_chunks::<4>().0);
                now.iter().zip(before).filter(|(a, b)| a != b).count()
            })
            .sum()
    }

    /// Every byte of the game's own memory that differs from the frozen moment, with its new value.
    pub fn different(&self) -> Vec<(u64, u8)> {
        let mut out = vec![];
        for (page, now) in &self.own { let a = page * PAGE as u64; if self.has_scratch(a) { continue } let Some(old) = self.world.page(a) else { continue }; for i in 0..PAGE { if now[i] != old[i] { out.push((a + i as u64, now[i])) } } }
        out.sort_unstable(); out
    }
    /// The pages this run wrote, by number.
    pub fn written(&self) -> impl Iterator<Item = (u64, &Page)> + '_ { self.own.iter().map(|(p, b)| (*p, &**b)) }
    /// Whether this run has a private copy of the page that holds `address`.
    pub(crate) fn touched(&self, address: u64) -> bool {
        self.index.contains_key(&page_of(address))
    }

    /// The pages this run has a private copy of, by number.
    pub(crate) fn own_pages(&self) -> impl Iterator<Item = u64> + '_ {
        self.own.iter().map(|(page, _)| *page)
    }
}

impl Memory for Space<'_> {
    fn read(&mut self, address: u64, size: usize) -> Option<u128> {
        let mut b = [0; 16];
        Space::read(self, address, &mut b[..size]).then(|| u128::from_le_bytes(b))
    }
    fn write(&mut self, address: u64, size: usize, value: u128) -> Option<()> {
        Space::write(self, address, &value.to_le_bytes()[..size]).then_some(())
    }
    fn gs_base(&self) -> u64 {
        self.gs
    }
}
