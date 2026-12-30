//! A game's memory, read in pieces: a scan over everything that the game can write, and small
//! reads at many addresses. Nothing is kept beyond that, so a game
//! that uses many gigabytes does not need as many again here.

use sledgehammer_emu::frozen::{Region, Source};

const PAGE: u64 = 4096;
/// Addresses of a 64-bit Windows program end here.
const USER_END: u64 = 1 << 47;
const PAGES_PER_LEAF: usize = 1 << 20;
/// Bytes that one thread scans at a time.
const CHUNK: u64 = 4 << 20;
/// Bytes that are kept to compare them with what is there later.
const AT_ONCE: u64 = 1 << 30;
/// Small reads that lie this close together become one.
const NEAR: u64 = 4096;
const LARGEST_READ: u64 = 1 << 20;
/// Largest program image looked at.
const MAX_IMAGE: u64 = 2 << 30;

/// What an address points at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Place {
    /// Nothing readable, or nothing that matters here.
    Nowhere = 0,
    /// Memory that the game asked for.
    Heap,
    /// Data of the program that it can write.
    Data,
    /// Data of the program that never changes.
    Fixed,
    /// Code of the program.
    Code,
}

const PLACES: [Place; 5] = [
    Place::Nowhere,
    Place::Heap,
    Place::Data,
    Place::Fixed,
    Place::Code,
];

impl Place {
    /// Classify an existing region without constructing the random-access page index.
    pub(crate) fn of(region: &Region, images: &[(u64, u64)]) -> Self {
        if region.start >= USER_END || region.len > USER_END - region.start {
            return Self::Nowhere;
        }
        let in_image = images.iter().any(|i| (i.0..i.1).contains(&region.start));
        match (region.private, in_image) {
            (_, true) if region.executable => Self::Code,
            (_, true) if region.writable => Self::Data,
            (_, true) => Self::Fixed,
            (true, false) if region.writable => Self::Heap,
            _ => Self::Nowhere,
        }
    }

    /// Any of the four that can be read.
    #[must_use]
    pub const fn is_somewhere(self) -> bool {
        !matches!(self, Self::Nowhere)
    }

    /// Where a game keeps what it can change.
    #[must_use]
    pub const fn is_live(self) -> bool {
        matches!(self, Self::Heap | Self::Data)
    }
}

/// A game's memory: one copy of it, or the memory of the game while it runs.
pub struct Moment<'s> {
    source: &'s dyn Source,
    /// Writable memory of the game, by address.
    live: Vec<Region>,
    /// Everything of the program and its libraries, with what it is.
    programs: Vec<(Region, Place)>,
    /// Where the program and each library start and end.
    images: Vec<(u64, u64)>,
    /// For each 4 GB of address space, one more than its place in `leaves`.
    tops: Vec<u32>,
    leaves: Vec<Vec<u8>>,
}

impl<'s> Moment<'s> {
    /// Looks at what `source` holds. The program and its libraries are read from their
    /// headers.
    #[must_use]
    pub fn new(source: &'s dyn Source) -> Self {
        let images: Vec<(u64, u64)> = source
            .modules()
            .iter()
            .filter_map(|&base| Some((base, base + image_size(source, base)?)))
            .collect();
        Self::with_images(source, &images)
    }

    /// The same, told where the program and its libraries are.
    #[must_use]
    pub fn with_images(source: &'s dyn Source, images: &[(u64, u64)]) -> Self {
        let mut moment = Self {
            source,
            live: Vec::new(),
            programs: Vec::new(),
            images: images.to_vec(),
            tops: vec![0; (USER_END >> 32) as usize],
            leaves: Vec::new(),
        };
        for r in source.regions() {
            let place = Place::of(r, images);
            if place == Place::Nowhere {
                continue;
            }
            moment.mark(r, place);
            if place.is_live() {
                moment.live.push(*r);
            }
            if place != Place::Heap {
                moment.programs.push((*r, place));
            }
        }
        moment
    }

    fn mark(&mut self, r: &Region, place: Place) {
        for page in r.start / PAGE..(r.start + r.len).div_ceil(PAGE) {
            let (top, at) = (
                page as usize / PAGES_PER_LEAF,
                page as usize % PAGES_PER_LEAF,
            );
            if self.tops[top] == 0 {
                self.leaves.push(vec![0; PAGES_PER_LEAF]);
                self.tops[top] = self.leaves.len() as u32;
            }
            self.leaves[self.tops[top] as usize - 1][at] = place as u8;
        }
    }

    /// What `address` points at.
    #[must_use]
    pub fn place(&self, address: u64) -> Place {
        if address >= USER_END {
            return Place::Nowhere;
        }
        match self.tops[(address >> 32) as usize] {
            0 => Place::Nowhere,
            leaf => {
                let page = (address / PAGE) as usize % PAGES_PER_LEAF;
                PLACES[usize::from(self.leaves[leaf as usize - 1][page])]
            }
        }
    }

    /// Whether `value` can be the address of an object that the game made.
    #[must_use]
    pub fn is_object(&self, value: u64) -> bool {
        value.is_multiple_of(8) && self.place(value) == Place::Heap
    }

    /// Whether the game can change what is at `address`.
    #[must_use]
    pub fn is_live(&self, address: u64) -> bool {
        self.place(address).is_live()
    }

    /// Whether `address` is in the program or library that was loaded at `base`.
    #[must_use]
    pub fn is_in(&self, base: u64, address: u64) -> bool {
        self.end_of(base)
            .is_some_and(|end| (base..end).contains(&address))
    }

    /// Whether `from..to` is live memory of one piece.
    #[must_use]
    pub fn is_one_piece(&self, from: u64, to: u64) -> bool {
        let i = self.live.partition_point(|r| r.start <= from);
        let end = i.checked_sub(1).map(|i| &self.live[i]);
        end.is_some_and(|r| from < r.start + r.len && to <= r.start + r.len)
    }

    /// Bytes of memory that a scan goes over.
    #[must_use]
    pub fn live_bytes(&self) -> u64 {
        self.live.iter().map(|r| r.len).sum()
    }

    /// The regions of the program and its libraries.
    pub(crate) fn programs(&self) -> &[(Region, Place)] {
        &self.programs
    }

    /// Where the program or library that was loaded at `base` ends.
    pub(crate) fn end_of(&self, base: u64) -> Option<u64> {
        self.images.iter().find(|i| i.0 == base).map(|i| i.1)
    }

    /// Runs `job` on every piece of `regions`, on all cores, and returns the results by
    /// address. It gets the address of the piece and its words.
    pub(crate) fn scan<T: Send>(
        &self,
        regions: &[Region],
        job: impl Fn(u64, &[u64]) -> T + Sync,
    ) -> Vec<T> {
        let pieces: Vec<(u64, u64)> = regions
            .iter()
            .flat_map(|r| {
                (0..r.len.div_ceil(CHUNK))
                    .map(|i| (r.start + i * CHUNK, CHUNK.min(r.len - i * CHUNK)))
            })
            .collect();
        in_parallel(pieces.len(), |i| {
            let (start, len) = pieces[i];
            job(start, &self.piece(start, len))
        })
    }

    /// Runs `job` on every piece of live memory as it is now and as `later` has it. For a game
    /// that runs, `later` is the same and `gap` lets time pass between the two. Only what is
    /// being compared is in memory, so this needs no copy of the game. The job also gets the
    /// seconds between the two.
    pub(super) fn scan_twice<T: Send>(
        &self,
        later: &Self,
        gap: std::time::Duration,
        job: impl Fn(u64, &[u64], &[u64], f32) -> T + Sync,
    ) -> Vec<T> {
        let pieces: Vec<(u64, u64)> = (self.live.iter())
            .flat_map(|r| {
                (0..r.len.div_ceil(CHUNK))
                    .map(|i| (r.start + i * CHUNK, CHUNK.min(r.len - i * CHUNK)))
            })
            .collect();
        let workers = std::thread::available_parallelism().map_or(1, usize::from);
        // Many at once, so that the waiting does not add up.
        let at_once = (AT_ONCE / CHUNK) as usize / workers.min(pieces.len().max(1));
        let batches: Vec<&[(u64, u64)]> = pieces.chunks(at_once.max(1)).collect();
        let done = in_parallel(batches.len(), |b| {
            let start = std::time::Instant::now();
            let before: Vec<Vec<u64>> = (batches[b].iter())
                .map(|&(start, len)| self.piece(start, len))
                .collect();
            std::thread::sleep(gap);
            let both = batches[b].iter().zip(before);
            both.map(|(&(at, len), before)| {
                let now = later.piece(at, len);
                job(at, &before, &now, start.elapsed().as_secs_f32())
            })
            .collect::<Vec<T>>()
        });
        done.into_iter().flatten().collect()
    }

    /// The words of a piece of memory, with zeros for pages that cannot be read.
    fn piece(&self, start: u64, len: u64) -> Vec<u64> {
        let mut bytes = vec![0; len as usize];
        if !self.source.read(start, &mut bytes) {
            for (n, page) in bytes.chunks_mut(PAGE as usize).enumerate() {
                if !self.source.read(start + n as u64 * PAGE, page) {
                    page.fill(0);
                }
            }
        }
        words(&bytes)
    }

    /// The live regions, for [`scan`](Self::scan).
    pub(crate) fn live(&self) -> &[Region] {
        &self.live
    }

    /// Fills `into` from `address`.
    #[must_use]
    pub fn read(&self, address: u64, into: &mut [u8]) -> bool {
        self.source.read(address, into)
    }

    /// Reads `size` bytes at each address.
    #[must_use]
    pub fn gather(&self, addresses: &[u64], size: usize) -> Rows {
        let mut rows = Rows {
            starts: addresses.to_vec(),
            size,
            bytes: vec![0; addresses.len() * size],
            read: vec![false; addresses.len()],
        };
        let mut order: Vec<usize> = (0..addresses.len()).collect();
        if !addresses.is_sorted() {
            order.sort_unstable_by_key(|&i| addresses[i]);
        }
        let mut buffer = Vec::new();
        let mut from = 0;
        while from < order.len() {
            let start = addresses[order[from]];
            let end = |i: usize| addresses[order[i]].saturating_add(size as u64);
            let mut to = from + 1;
            while to < order.len()
                && addresses[order[to]] <= end(to - 1).saturating_add(NEAR)
                && end(to).saturating_sub(start) <= LARGEST_READ
            {
                to += 1;
            }
            buffer.resize((end(to - 1).saturating_sub(start)) as usize, 0);
            let fits = addresses[order[to - 1]].checked_add(size as u64).is_some();
            let whole = to > from + 1 && fits && self.source.read(start, &mut buffer);
            for &i in &order[from..to] {
                let row = &mut rows.bytes[i * size..(i + 1) * size];
                rows.read[i] = if whole {
                    let at = (addresses[i] - start) as usize;
                    row.copy_from_slice(&buffer[at..at + size]);
                    true
                } else {
                    self.place(addresses[i]).is_somewhere() && self.source.read(addresses[i], row)
                };
            }
            from = to;
        }
        rows
    }

    /// Reads one word at each address; 0 where that does not work.
    #[must_use]
    pub fn words_at(&self, addresses: &[u64]) -> Vec<u64> {
        words(&self.gather(addresses, 8).bytes)
    }
}

/// The same number of bytes from many addresses.
#[derive(Debug, Clone)]
pub struct Rows {
    /// Address of each row.
    pub starts: Vec<u64>,
    size: usize,
    bytes: Vec<u8>,
    /// Whether each row could be read. The others are zeros.
    pub read: Vec<bool>,
}

impl Rows {
    /// What `later`, read from the same addresses, holds in another way.
    pub(super) fn changes(&self, later: &Self) -> Changes {
        let (old, new) = (
            self.bytes.as_chunks::<8>().0,
            later.bytes.as_chunks::<8>().0,
        );
        Changes {
            words: (old.iter().zip(new).enumerate())
                .filter(|(_, (old, new))| old != new)
                .map(|(i, (_, &new))| (i as u32, new))
                .collect(),
            read: later.read.clone(),
        }
    }

    /// The rows as they were later.
    pub(super) fn with(&self, changes: &Changes) -> Self {
        let mut rows = self.clone();
        let words = rows.bytes.as_chunks_mut::<8>().0;
        for &(i, new) in &changes.words {
            words[i as usize] = new;
        }
        rows.read.clone_from(&changes.read);
        rows
    }

    /// The bytes of one row.
    #[must_use]
    pub fn row(&self, i: usize) -> &[u8] {
        &self.bytes[i * self.size..(i + 1) * self.size]
    }

    /// The word at `at` of row `i`.
    #[must_use]
    pub fn word(&self, i: usize, at: usize) -> u64 {
        let bytes = &self.row(i)[at..at + 8];
        u64::from_le_bytes(bytes.try_into().expect("eight bytes"))
    }

    /// The 32-bit number at `at` of row `i`.
    #[must_use]
    pub fn half(&self, i: usize, at: usize) -> u32 {
        let bytes = &self.row(i)[at..at + 4];
        u32::from_le_bytes(bytes.try_into().expect("four bytes"))
    }

    /// Bytes in a row.
    #[must_use]
    pub const fn size(&self) -> usize {
        self.size
    }

    /// Number of rows.
    #[must_use]
    pub fn len(&self) -> usize {
        self.read.len()
    }

    /// Whether there are none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.read.is_empty()
    }
}

/// What is different in rows that were read again. The size of a row has to be a multiple
/// of 8.
pub(super) struct Changes {
    words: Vec<(u32, [u8; 8])>,
    read: Vec<bool>,
}

fn words(bytes: &[u8]) -> Vec<u64> {
    let (words, _) = bytes.as_chunks::<8>();
    words.iter().map(|b| u64::from_le_bytes(*b)).collect()
}

/// `SizeOfImage` of the program file mapped at `base`.
fn image_size(source: &dyn Source, base: u64) -> Option<u64> {
    let mut at = [0; 4];
    source.read(base + 0x3C, &mut at).then_some(())?;
    let header = base + u64::from(u32::from_le_bytes(at));
    let mut size = [0; 4];
    source.read(header + 0x50, &mut size).then_some(())?;
    Some(u64::from(u32::from_le_bytes(size))).filter(|s| (PAGE..=MAX_IMAGE).contains(s))
}

/// Runs `job` for `0..count` on every core and returns the results in order.
pub(crate) fn in_parallel<T: Send>(count: usize, job: impl Fn(usize) -> T + Sync) -> Vec<T> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let workers = std::thread::available_parallelism().map_or(1, usize::from);
    let next = AtomicUsize::new(0);
    let mut parts: Vec<(usize, T)> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..workers.min(count))
            .map(|_| {
                scope.spawn(|| {
                    let mut done = Vec::new();
                    loop {
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        if i >= count {
                            return done;
                        }
                        done.push((i, job(i)));
                    }
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().unwrap_or_else(|e| std::panic::resume_unwind(e)))
            .collect()
    });
    parts.sort_unstable_by_key(|p| p.0);
    parts.into_iter().map(|p| p.1).collect()
}
