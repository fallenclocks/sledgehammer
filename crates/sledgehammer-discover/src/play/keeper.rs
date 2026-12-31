//! Watches all of a game's memory while somebody plays.
//!
//! A game changes thousands of places in every picture, and none of those is the gold. So a
//! place that changes in nearly every look is left out until it is quiet again, unless few places
//! around it do that, and so is a page that was filled with something else as a whole. What is
//! left is little enough to write down for hours.
//!
//! A look over all of it takes seconds, and much happens in between: a gun is empty and loaded
//! again. So the pages in which numbers changed lately are looked at in between, about once a
//! second. Those are few, as most of what a game changes are no numbers that somebody could count.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use sledgehammer_emu::frozen::{Region, Source};

use super::log::{Changed, CHUNK, PAGE};
use super::pages::{indices, Fixed, LivePages};
use crate::living::memory::Place;

/// Looks at the start that only learn what changes all the time.
pub const LEARNS: u32 = 6;
/// What a change adds to how busy a number is. A look without one takes 1 away, so a number that
/// changes in every fourth look or less never gets busy.
const BUSIER: u8 = 3;
/// What it adds at the start, so that what changes all the time is busy right after.
const LEARNING: u8 = 7;
/// A number is left out while it is busier than this. Health that fills up again changes for
/// some looks in a row, and has to stay.
const BUSY: u8 = 36;
/// And never gets busier than this, so that it is back after the looks between the two.
const BUSIEST: u8 = 50;
/// A page of which more numbers than this changed at once holds something else now.
const REPLACED: usize = PAGE / 4 / 3;
/// Changes of one look that are kept. Pages with few changes go first.
const MOST: usize = 2_000_000;
/// Busy numbers that are kept from each look all the same, those that are alone in their page
/// first. Sound and animation fill whole pages, and the health of somebody does not.
const ALONE: usize = 50_000;
/// Chunks that are read at once.
const TOGETHER: usize = 16;
/// Looks for which a page stays among those that are looked at in between.
const STAYS: u32 = 30;
/// Pages that are looked at in between. Those with the fewest numbers that change go first.
const QUICK: usize = 25_000;
/// Changes of one glance that are kept.
const GLANCE: usize = 100_000;
/// The largest number that somebody counts.
const COUNTED: u32 = 1_000_000;

/// Most tracked pages only have a few changing words. Start with a sorted
/// list, then switch to direct indexing for pages with many active words.
#[derive(Default)]
struct Busy {
    few: Vec<(u16, (u8, u8))>,
    many: Option<Box<[(u8, u8); PAGE / 4]>>,
}

impl Busy {
    /// Retire expired noise before the one-byte sweep clock wraps. An inactive
    /// word must not look busy again every 256 sweeps.
    fn prune(&mut self, look: u8) -> bool {
        let active = |&(level, last): &(u8, u8)| level > 0 && look.wrapping_sub(last) <= level;
        if let Some(all) = &mut self.many {
            let mut count = 0;
            for state in all.iter_mut() {
                if active(state) {
                    count += 1;
                } else {
                    *state = (0, 0);
                }
            }
            if count > 64 {
                return true;
            }
            self.few = all
                .iter()
                .copied()
                .enumerate()
                .filter(|(_, state)| state.0 != 0)
                .map(|(i, state)| (i as u16, state))
                .collect();
            self.many = None;
        } else {
            self.few.retain(|(_, state)| active(state));
        }
        !self.few.is_empty()
    }

    fn word(&mut self, index: u16) -> &mut (u8, u8) {
        if self.many.is_none() {
            match self.few.binary_search_by_key(&index, |entry| entry.0) {
                Ok(i) => return &mut self.few[i].1,
                Err(i) if self.few.len() < 128 => {
                    self.few.insert(i, (index, (0, 0)));
                    return &mut self.few[i].1;
                }
                Err(_) => {
                    let mut all = Box::new([(0, 0); PAGE / 4]);
                    for (slot, state) in std::mem::take(&mut self.few) {
                        all[usize::from(slot)] = state;
                    }
                    self.many = Some(all);
                }
            }
        }
        &mut self.many.as_mut().expect("dense page")[usize::from(index)]
    }
}

struct Kept {
    /// When it was read last.
    seen: u32,
    /// A bit for each page that the game has.
    pages: u16,
    bytes: LivePages,
    fast: bool,
    busy: [Option<Box<Busy>>; 16],
}

/// What one look found out.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Look {
    /// Bytes that were looked at.
    pub bytes: u64,
    /// Changes that are kept.
    pub changes: u64,
    /// Changes that were too many.
    pub dropped: u64,
    /// Excess ordinary changes in a full sweep.
    pub dropped_sweep: u64,
    /// Excess noisy words after keeping the sparsest changing pages.
    pub dropped_busy: u64,
    /// Excess changes between full sweeps.
    pub dropped_quick: u64,
    /// Bytes that did not fit.
    pub left_out: u64,
    /// Pages that were looked at in between, and how often.
    pub quick: (u32, u32),
}

/// The last known state of a game's memory.
#[derive(Default)]
pub struct Keeper {
    chunks: BTreeMap<u64, Kept>,
    /// Data of the program that never changes. Read once.
    fixed: Fixed,
    regions: Vec<Region>,
    images: Vec<(u64, u64)>,
    looks: u32,
    /// Pages that are looked at in between.
    lane: Vec<Quick>,
    /// For each of them the numbers whose changes come from there.
    owned: HashMap<u64, Numbers>,
    /// For each page in which a number changed lately: the look, and how many did.
    lively: HashMap<u64, (u32, u16)>,
    /// Most bytes to keep.
    pub most: Option<u64>,
    /// Lossless compression of unchanged live chunks between sweeps.
    pub compress_quiet: bool,
}

/// A bit for each number of a page.
type Numbers = [u64; PAGE / 4 / 64];

/// A page that is looked at in between.
struct Quick {
    at: u64,
    seen: u32,
    bytes: Box<[u8; PAGE]>,
    /// Numbers that are new here, and when they were seen before.
    fresh: (u32, Numbers),
    /// How busy each number is from glance to glance. The rounds in a gun can change in every
    /// second one, so a change adds no more than a glance without one takes away.
    level: Box<[u8; PAGE / 4]>,
    /// The most numbers that changed at once.
    lively: u16,
}

/// Whether this is a number that somebody can count, and no address, no angle and no text.
fn is_counted(v: u32) -> bool {
    let decimal = f32::from_bits(v);
    (v as i32).unsigned_abs() < COUNTED
        || (decimal.fract() == 0.0 && (1.0..COUNTED as f32).contains(&decimal.abs()))
}

fn has(numbers: &Numbers, i: usize) -> bool {
    numbers[i / 64] >> (i % 64) & 1 == 1
}

/// How to go about a look.
pub struct Pace<'a> {
    /// Milliseconds since the start of the recording.
    pub now: &'a (dyn Fn() -> u32 + Sync),
    /// Time to spread the reading over, so that the game never waits for it.
    pub over: Duration,
    /// Threads that read.
    pub threads: usize,
    /// Time from one glance to the next at the pages in which numbers changed lately. None to do
    /// without.
    pub glance: Option<Duration>,
    /// Ends the look early when it says so.
    pub stop: &'a (dyn Fn() -> bool + Sync),
}

impl Keeper {
    /// Keep read-only program pages in a private temporary file between saves.
    ///
    /// # Errors
    /// If called after the first sweep or the scratch directory is unavailable.
    pub fn offload_fixed(&mut self, folder: &std::path::Path) -> std::io::Result<()> {
        self.fixed.offload(folder)
    }

    /// Page payload bytes in RAM and on disk, excluding working buffers and tracking metadata.
    #[must_use]
    pub fn payload_bytes(&self) -> (u64, u64) {
        let live: u64 = self.chunks.values().map(|chunk| chunk.bytes.len()).sum();
        (live + self.fixed.resident_bytes(), self.fixed.disk_bytes)
    }

    /// Additional uncompressed page bytes needed when writing checkpoints.
    #[must_use]
    pub fn compressed_savings(&self) -> u64 {
        self.chunks.values().map(|chunk| chunk.bytes.saved()).sum()
    }

    /// Conservative staging budget, including readable zero pages, headers
    /// and compression overhead. The previous checkpoint stays on disk.
    #[must_use]
    pub fn checkpoint_space(&self) -> u64 {
        let chunks = self.chunks.len() + self.fixed.keys().count();
        let bytes = chunks as u64 * (CHUNK as u64 + 32)
            + (self.regions.len() + self.images.len()) as u64 * 32;
        bytes + bytes / 100 + (1 << 20)
    }

    /// The scratch file stopped accepting writes, so later pages stayed in RAM.
    #[must_use]
    pub fn offload_fallback(&self) -> bool {
        self.fixed.fallback
    }

    /// Looks since the start.
    #[must_use]
    pub const fn looks(&self) -> u32 {
        self.looks
    }

    /// Whether changes are written down by now.
    #[must_use]
    pub const fn has_learned(&self) -> bool {
        self.looks >= LEARNS
    }

    /// Looks over all of the memory that the game can change, and gives what changed since the
    /// last look, by address.
    pub fn look(
        &mut self,
        source: &dyn Source,
        images: &[(u64, u64)],
        pace: &Pace<'_>,
    ) -> (Vec<Changed>, Look) {
        // Sweeps visit whole regions in order. Building a Moment here used
        // a MiB per populated 4 GiB range for an index we never queried.
        let regions = source.regions();
        let now = pages_of(regions.iter().filter(|r| Place::of(r, images).is_live()));
        if self.fixed.is_empty() {
            let fixed = pages_of(
                regions
                    .iter()
                    .filter(|r| Place::of(r, images) == Place::Fixed),
            );
            let mut buffer = Vec::new();
            for (n, (at, pages)) in fixed.into_iter().enumerate() {
                if n % 256 == 0 && (pace.stop)() {
                    return (Vec::new(), Look::default());
                }
                buffer.resize(CHUNK, 0);
                let valid = read(source, at, pages, &mut buffer);
                self.fixed.insert(at, valid, &buffer);
            }
        }
        regions.clone_into(&mut self.regions);
        images.clone_into(&mut self.images);
        let mut done = Look::default();
        self.chunks.retain(|at, _| now.contains_key(at));
        let room = self.most.map_or(usize::MAX, |most| most as usize / CHUNK);
        for (n, (at, pages)) in now.iter().enumerate() {
            if n % 256 == 0 && (pace.stop)() {
                return (Vec::new(), done);
            }
            if self.chunks.contains_key(at) {
                continue;
            }
            if self.chunks.len() < room {
                self.chunks.insert(*at, Kept::new(0));
            } else {
                done.left_out += u64::from(pages.count_ones()) * PAGE as u64;
            }
        }
        done.bytes = self.chunks.len() as u64 * CHUNK as u64;
        self.choose(pace.glance.is_some());
        let look = self.looks as u8;
        let learning = !self.has_learned();
        let compress = self.compress_quiet;
        // What lies side by side is read at once.
        let mut jobs: Vec<Vec<(u64, u16, &mut Kept)>> = Vec::new();
        for (at, kept) in &mut self.chunks {
            // Stagger cleanup across sweeps, even if the page never changes again.
            if look % 64 == (at / CHUNK as u64 % 64) as u8 {
                for history in &mut kept.busy {
                    if history.as_mut().is_some_and(|busy| !busy.prune(look)) {
                        *history = None;
                    }
                }
            }
            let goes_on = jobs.last().is_some_and(|job| {
                job.len() < TOGETHER && job.last().is_some_and(|j| j.0 + CHUNK as u64 == *at)
            });
            if !goes_on {
                jobs.push(Vec::with_capacity(TOGETHER));
            }
            let job = jobs.last_mut().expect("one was just added");
            job.push((*at, now[at], kept));
        }
        let count = jobs.len().max(1);
        let jobs = Mutex::new(jobs.into_iter().enumerate());
        let found = Mutex::new((Limited::new(MOST), Limited::new(ALONE)));
        let lively = Mutex::new(Vec::new());
        let start = Instant::now();
        let (lane, owned) = (&mut self.lane, &self.owned);
        let open = AtomicUsize::new(pace.threads.max(1));
        let mut glanced = Vec::new();
        std::thread::scope(|scope| {
            let between = pace.glance.filter(|_| !lane.is_empty());
            let between = between.map(|every| {
                let open = &open;
                scope.spawn(move || glances(source, lane, owned, every, pace, open))
            });
            for _ in 0..pace.threads.max(1) {
                scope.spawn(|| {
                    let mut buffer = Vec::new();
                    loop {
                        let next = jobs.lock().map(|mut jobs| jobs.next());
                        let Ok(Some((n, job))) = next else { break };
                        let due = pace.over.mul_f64(n as f64 / count as f64);
                        if let Some(early) = due.checked_sub(start.elapsed()) {
                            if early > Duration::from_millis(5) {
                                // A slow sweep still has to respond to a stop or RAM pressure.
                                while let Some(left) = due.checked_sub(start.elapsed()) {
                                    if (pace.stop)() {
                                        break;
                                    }
                                    std::thread::sleep(left.min(Duration::from_millis(100)));
                                }
                            }
                        }
                        if (pace.stop)() {
                            break;
                        }
                        let some = one_job(
                            source,
                            job,
                            (look, learning, compress),
                            pace.now,
                            owned,
                            &mut buffer,
                        );
                        if let Ok(mut found) = found.lock() {
                            found.0.extend(some.0);
                            found.1.extend(some.1);
                        }
                        if pace.glance.is_some() {
                            if let Ok(mut lively) = lively.lock() {
                                lively.extend(some.2);
                            }
                        }
                    }
                    open.fetch_sub(1, Ordering::Relaxed);
                });
            }
            if let Some(Ok(some)) = between.map(std::thread::ScopedJoinHandle::join) {
                (glanced, done.quick.1, done.dropped_quick) = some;
            }
        });
        done.quick.0 = self.lane.len() as u32;
        self.settle();
        self.looks += 1;
        for (page, numbers) in lively.into_inner().unwrap_or_default() {
            self.lively.insert(page, (self.looks, numbers));
        }
        let (found, busy) = found
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (mut found, dropped) = found.finish();
        done.dropped_sweep = dropped;
        let (busy, dropped) = busy.finish();
        done.dropped_busy = dropped;
        done.dropped = done.dropped_busy + done.dropped_sweep + done.dropped_quick;
        found.extend(busy);
        found.extend(glanced);
        found.sort_by_key(|c| (c.chunk, c.after));
        done.changes = found.iter().map(|c| c.words.len() as u64).sum();
        (found, done)
    }

    /// Chooses the pages to look at in between, and which numbers of them.
    fn choose(&mut self, any: bool) {
        let mut before: HashMap<u64, Quick> =
            (self.lane.drain(..).map(|quick| (quick.at, quick))).collect();
        self.owned.clear();
        let looks = self.looks;
        self.lively.retain(|_, l| looks - l.0 < STAYS);
        if !any || !self.has_learned() {
            return;
        }
        let mut pages: Vec<(u16, u64)> = self.lively.iter().map(|(at, l)| (l.1, *at)).collect();
        pages.sort_unstable();
        pages.truncate(QUICK);
        pages.sort_unstable_by_key(|p| p.1);
        for (_, at) in pages {
            let chunk = at - at % CHUNK as u64;
            let page = (at - chunk) as usize / PAGE;
            let Some(kept) = self.chunks.get_mut(&chunk) else {
                continue;
            };
            if kept.pages >> page & 1 == 0 {
                continue;
            }
            kept.fast = true;
            let bytes = kept.bytes.writable().page(page);
            let known = before.remove(&at);
            let mut quick = known.unwrap_or_else(|| Quick {
                at,
                seen: kept.seen,
                bytes: Box::new([0; PAGE]),
                fresh: (0, Numbers::default()),
                level: Box::new([0; PAGE / 4]),
                lively: 0,
            });
            quick.lively = 0;
            quick.fresh = (kept.seen, Numbers::default());
            let mut own = Numbers::default();
            let words = bytes.as_chunks::<4>().0.iter();
            for (i, (word, had)) in words.zip(quick.bytes.as_chunks_mut::<4>().0).enumerate() {
                // Rounds in a gun change between any two looks, and still are quiet from one glance
                // to the next.
                if quick.level[i] <= BUSY && is_counted(u32::from_le_bytes(*word)) {
                    own[i / 64] |= 1 << (i % 64);
                    // Whatever it did since the look is told by the next glance.
                    if had != word {
                        *had = *word;
                        quick.fresh.1[i / 64] |= 1 << (i % 64);
                    }
                }
            }
            self.owned.insert(at, own);
            self.lane.push(quick);
        }
    }

    /// What was seen in between counts as seen by the look too.
    fn settle(&mut self) {
        for quick in &self.lane {
            let chunk = quick.at - quick.at % CHUNK as u64;
            let from = (quick.at - chunk) as usize;
            let Some(kept) = self.chunks.get_mut(&chunk) else {
                continue;
            };
            kept.fast = false;
            if quick.lively > 0 {
                self.lively.insert(quick.at, (self.looks + 1, quick.lively));
            }
            let own = &self.owned[&quick.at];
            let page = from / PAGE;
            if kept.pages & (1 << page) == 0 {
                continue;
            }
            let mut merged = [0; PAGE];
            let data = kept.bytes.writable();
            merged.copy_from_slice(data.page(page));
            let words = merged.as_chunks_mut::<4>().0;
            let seen = quick.bytes.as_chunks::<4>().0;
            for (i, (word, seen)) in words.iter_mut().zip(seen).enumerate() {
                if has(own, i) {
                    *word = *seen;
                }
            }
            if merged != data.page(page) {
                data.update(kept.pages, 1 << page, |_| &merged);
            }
        }
    }

    /// The number at an address, as the last look saw it.
    #[must_use]
    pub fn word(&self, address: u64) -> Option<u64> {
        let inside = (address % CHUNK as u64) as usize;
        let chunk = address - inside as u64;
        if inside + 8 > CHUNK {
            return None;
        }
        let mut word = [0; 8];
        let fixed = self.fixed.get(chunk).ok()?;
        let live = self.chunks.get(&chunk);
        let data = live.map(|kept| kept.bytes.view());
        for page in inside / PAGE..=(inside + 7) / PAGE {
            let bytes = if let Some((_, data)) =
                fixed.as_ref().filter(|(mask, _)| mask & (1 << page) != 0)
            {
                data.page(page)
            } else {
                live.filter(|kept| kept.pages & (1 << page) != 0)?;
                data.as_ref()?.page(page)
            };
            let start = (page * PAGE).max(inside);
            let end = ((page + 1) * PAGE).min(inside + 8);
            word[start - inside..end - inside]
                .copy_from_slice(&bytes[start - page * PAGE..end - page * PAGE]);
        }
        Some(u64::from_le_bytes(word))
    }

    /// Publish a complete, independently readable checkpoint. A failed write
    /// leaves the previous checkpoint in place, even with interrupted scratch data.
    ///
    /// # Errors
    /// Returns the write or rename error without replacing the last good file.
    pub fn checkpoint(&self, path: &std::path::Path) -> std::io::Result<()> {
        let free = path.parent().and_then(|dir| fs4::available_space(dir).ok());
        self.checkpoint_with_space(path, free)
    }

    pub(super) fn checkpoint_with_space(
        &self,
        path: &std::path::Path,
        free: Option<u64>,
    ) -> std::io::Result<()> {
        if free.is_some_and(|available| available < self.checkpoint_space()) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::StorageFull,
                "insufficient free disk space to stage a checkpoint, previous recording preserved",
            ));
        }
        let pending = path.with_extension("part");
        if pending == path {
            return Err(std::io::Error::other(
                "checkpoint needs a distinct staging path",
            ));
        }
        self.save(&pending)?;
        std::fs::rename(pending, path)
    }

    /// Saves all of it.
    ///
    /// # Errors
    /// When the file cannot be written.
    pub fn save(&self, path: &std::path::Path) -> std::io::Result<()> {
        let mut addresses: Vec<_> = self
            .chunks
            .keys()
            .chain(self.fixed.keys())
            .copied()
            .collect();
        addresses.sort_unstable();
        addresses.dedup();
        super::log::save_with(path, &self.regions, &self.images, &addresses, |at, out| {
            let live = self.chunks.get(at);
            let data = live.map(|kept| kept.bytes.view());
            let fixed = self.fixed.get(*at)?;
            let fixed_mask = fixed.as_ref().map_or(0, |(mask, _)| *mask);
            let mask = fixed_mask | live.map_or(0, |c| c.pages);
            out.extend(at.to_le_bytes());
            out.extend(mask.to_le_bytes());
            for page in indices(mask) {
                let bytes = if fixed_mask & (1 << page) != 0 {
                    fixed.as_ref().expect("fixed page").1.page(page)
                } else {
                    data.as_ref().expect("live page").page(page)
                };
                out.extend_from_slice(bytes);
            }
            Ok(())
        })
    }
}

impl Kept {
    fn new(pages: u16) -> Self {
        Self {
            seen: 0,
            pages,
            bytes: LivePages::default(),
            fast: false,
            busy: [const { None }; 16],
        }
    }
}

/// The chunks that these regions are in, each with its pages.
fn pages_of<'r>(regions: impl Iterator<Item = &'r Region>) -> BTreeMap<u64, u16> {
    let mut out: BTreeMap<u64, u16> = BTreeMap::new();
    for r in regions {
        let end = r.start + r.len;
        let mut at = r.start;
        while at < end {
            let chunk = at - at % CHUNK as u64;
            let to = end.min(chunk + CHUNK as u64);
            let (from, to_page) = ((at - chunk) / PAGE as u64, (to - chunk) / PAGE as u64);
            let bits = (from..to_page).fold(0, |bits, p| bits | 1u16 << p);
            *out.entry(chunk).or_default() |= bits;
            at = to;
        }
    }
    out.retain(|_, pages| *pages != 0);
    out
}

/// Reads a chunk, and says which of its pages could be read.
fn read(source: &dyn Source, at: u64, pages: u16, into: &mut [u8]) -> u16 {
    if pages == u16::MAX && source.read(at, into) {
        return pages;
    }
    let mut good = 0;
    for page in (0..16).filter(|p| pages >> p & 1 == 1) {
        let bytes = &mut into[page * PAGE..(page + 1) * PAGE];
        if source.read(at + (page * PAGE) as u64, bytes) {
            good |= 1 << page;
        }
    }
    good
}

fn one_job(
    source: &dyn Source,
    job: Vec<(u64, u16, &mut Kept)>,
    (look, learning, compress): (u8, bool, bool),
    now: &(dyn Fn() -> u32 + Sync),
    owned: &HashMap<u64, Numbers>,
    buffer: &mut Vec<u8>,
) -> (Vec<Changed>, Vec<Changed>, Vec<(u64, u16)>) {
    buffer.resize(job.len() * CHUNK, 0);
    let from = now();
    let whole = job.iter().all(|j| j.1 == u16::MAX)
        && job.first().is_some_and(|j| source.read(j.0, buffer));
    let good: Vec<u16> = (job.iter().zip(buffer.chunks_mut(CHUNK)))
        .map(|(j, bytes)| match whole {
            true => u16::MAX,
            false => read(source, j.0, j.1, bytes),
        })
        .collect();
    let to = now();
    let (mut out, mut all_busy, mut lively) = (Vec::new(), Vec::new(), Vec::new());
    for (n, (at, pages, kept)) in job.into_iter().enumerate() {
        let new = &buffer[n * CHUNK..(n + 1) * CHUNK];
        let mut words = Vec::new();
        let before = std::mem::replace(&mut kept.seen, from);
        let data = kept.bytes.view();
        if good[n] == u16::MAX && data.matches_dense(new) {
            if compress && !kept.fast {
                kept.bytes.quiet();
            }
            continue;
        }
        let mut dirty = 0;
        for page in indices(good[n]) {
            let place = page * PAGE..(page + 1) * PAGE;
            let (old, new) = (data.page(page), &new[place]);
            if kept.pages >> page & 1 == 0 {
                // The game has it only now.
                dirty |= 1 << page;
                kept.busy[page] = None;
                continue;
            }
            if old == new {
                continue;
            }
            let first = words.len();
            dirty |= 1 << page;
            compare(old, new, page, &mut words);
            if words.len() - first > REPLACED {
                words.truncate(first);
                kept.busy[page] = None;
                continue;
            }
            let busy = kept.busy[page].get_or_insert_with(Box::default);
            let mut left = first;
            let mut alone = Vec::new();
            for i in first..words.len() {
                let word = words[i];
                let (level, last) = busy.word(word.0 % (PAGE / 4) as u16);
                let quiet = look.wrapping_sub(*last).saturating_sub(1);
                let more = if learning { LEARNING } else { BUSIER };
                *level = (level.saturating_sub(quiet) + more).min(BUSIEST);
                *last = look;
                if learning {
                    continue;
                }
                if *level <= BUSY {
                    words[left] = word;
                    left += 1;
                } else {
                    alone.push(word);
                }
            }
            words.truncate(left);
            let page_at = at + (page * PAGE) as u64;
            let counted = |w: &&(u16, u32, u32)| is_counted(w.1) && is_counted(w.2);
            let numbers = words[first..].iter().filter(counted).count();
            if numbers > 0 && !learning {
                lively.push((page_at, numbers as u16));
            }
            // What was seen in between is not told twice.
            if let Some(own) = owned.get(&page_at) {
                let new = |w: &(u16, u32, u32)| !has(own, usize::from(w.0) % (PAGE / 4));
                let mut rest = words.split_off(first);
                rest.retain(new);
                words.append(&mut rest);
                alone.retain(new);
            }
            if !alone.is_empty() {
                all_busy.push(Changed {
                    chunk: at,
                    before,
                    after: to,
                    words: alone,
                });
            }
        }
        // What cannot be read right now stays as it was: the game may just be ending.
        let valid = kept.pages & pages | good[n];
        if dirty != 0 || valid != kept.pages {
            kept.pages = valid;
            kept.bytes
                .writable()
                .update(valid, dirty, |p| &new[p * PAGE..(p + 1) * PAGE]);
        } else if compress && good[n] == valid && !kept.fast {
            kept.bytes.quiet();
        }
        if !words.is_empty() {
            // Replaced pages may have left a large, mostly empty allocation behind.
            if words.capacity() > words.len() * 2 + 64 {
                words.shrink_to_fit();
            }
            out.push(Changed {
                chunk: at,
                before,
                after: to,
                words,
            });
        }
    }
    (out, all_busy, lively)
}

/// Looks at a few pages again and again until the look that goes on meanwhile is over.
fn glances(
    source: &dyn Source,
    lane: &mut [Quick],
    owned: &HashMap<u64, Numbers>,
    every: Duration,
    pace: &Pace<'_>,
    open: &AtomicUsize,
) -> (Vec<Changed>, u32, u64) {
    // Cap the whole sweep as well as each glance, even with --every 600.
    let (mut out, mut count, mut lost) = (Limited::new(MOST), 0, 0);
    let mut buffer = vec![0; TOGETHER * PAGE];
    let mut due = Instant::now();
    while open.load(Ordering::Relaxed) > 0 {
        if (pace.stop)() {
            break;
        }
        if let Some(early) = due.checked_duration_since(Instant::now()) {
            std::thread::sleep(early.min(Duration::from_millis(20)));
            continue;
        }
        due = Instant::now() + every;
        count += 1;
        let mut found = Limited::new(GLANCE);
        let mut from = 0;
        while from < lane.len() {
            let mut to = from + 1;
            while to < lane.len()
                && to - from < TOGETHER
                && lane[to].at == lane[to - 1].at + PAGE as u64
            {
                to += 1;
            }
            let bytes = &mut buffer[..(to - from) * PAGE];
            let when = (pace.now)();
            let good = source.read(lane[from].at, bytes);
            let after = (pace.now)();
            for (quick, new) in lane[from..to].iter_mut().zip(bytes.chunks(PAGE)) {
                let own = &owned[&quick.at];
                if good {
                    found.extend(quick.glance(new, own, when, after));
                }
            }
            from = to;
        }
        let (some, dropped) = found.finish();
        lost += dropped;
        out.extend(some);
    }
    let (out, dropped) = out.finish();
    (out, count, lost + dropped)
}

impl Quick {
    /// What changed since the last glance.
    fn glance(
        &mut self,
        new: &[u8],
        own: &Numbers,
        when: u32,
        after: u32,
    ) -> impl Iterator<Item = Changed> {
        let before = std::mem::replace(&mut self.seen, when);
        let chunk = self.at - self.at % CHUNK as u64;
        let first = ((self.at - chunk) / 4) as usize;
        let (mut words, mut fresh) = (Vec::new(), Vec::new());
        let old = self.bytes.as_chunks_mut::<4>().0;
        for (i, (old, new)) in old.iter_mut().zip(new.as_chunks::<4>().0).enumerate() {
            let level = &mut self.level[i];
            if old == new {
                *level = level.saturating_sub(1);
                continue;
            }
            *level = (*level + 1).min(BUSIEST);
            if has(own, i) {
                let both = [*old, *new].map(u32::from_le_bytes);
                let to = match has(&self.fresh.1, i) {
                    true => &mut fresh,
                    false => &mut words,
                };
                to.push(((first + i) as u16, both[0], both[1]));
            }
            *old = *new;
        }
        self.lively = self.lively.max((words.len() + fresh.len()) as u16);
        self.fresh.1 = Numbers::default();
        let both = [(before, words), (self.fresh.0, fresh)];
        let some = both.into_iter().filter(|(_, words)| !words.is_empty());
        some.map(move |(before, words)| Changed {
            chunk,
            before,
            after,
            words,
        })
    }
}

fn compare(old: &[u8], new: &[u8], page: usize, words: &mut Vec<(u16, u32, u32)>) {
    let first = words.len();
    let (old, new) = (old.as_chunks::<64>().0, new.as_chunks::<64>().0);
    for (block, (old, new)) in old.iter().zip(new).enumerate() {
        if old == new {
            continue;
        }
        let (old, new) = (old.as_chunks::<4>().0, new.as_chunks::<4>().0);
        for (i, (old, new)) in old.iter().zip(new).enumerate() {
            if old != new {
                let place = (page * PAGE / 4 + block * 16 + i) as u16;
                words.push((place, u32::from_le_bytes(*old), u32::from_le_bytes(*new)));
                // The caller discards a page that has been replaced wholesale.
                if words.len() - first > REPLACED {
                    return;
                }
            }
        }
    }
}

/// Bound the backlog while workers are still scanning. The retained prefix
/// can only shrink when more groups enter the same priority ordering.
struct Limited {
    groups: Vec<Changed>,
    words: usize,
    limit: usize,
    dropped: u64,
}

impl Limited {
    fn new(limit: usize) -> Self {
        Self {
            groups: Vec::new(),
            words: 0,
            limit,
            dropped: 0,
        }
    }

    fn extend(&mut self, changes: impl IntoIterator<Item = Changed>) {
        for c in changes {
            self.words += c.words.len();
            self.groups.push(c);
            if self.words > self.limit * 2 {
                let excess = shed(&mut self.groups, self.limit);
                self.words -= excess as usize;
                self.dropped += excess;
            }
        }
    }

    fn finish(mut self) -> (Vec<Changed>, u64) {
        self.dropped += shed(&mut self.groups, self.limit);
        (self.groups, self.dropped)
    }
}

/// Drops what is more than `most`, those with the most changes first. Says how many.
fn shed(found: &mut Vec<Changed>, most: usize) -> u64 {
    let all: usize = found.iter().map(|c| c.words.len()).sum();
    if all <= most {
        return 0;
    }
    found.sort_unstable_by_key(|c| (c.words.len(), c.chunk));
    let mut kept = 0;
    found.retain(|c| {
        kept += c.words.len();
        kept <= most
    });
    (all - found.iter().map(|c| c.words.len()).sum::<usize>()) as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn block_comparison_preserves_word_offsets_and_stops_at_replacement() {
        let old = [0; PAGE];
        let mut new = old;
        let mut words = vec![(7, 5, 4)];
        let mut expected = words.clone();
        for i in [0, 15, 16, 17, 511, 512, 1023] {
            let value = i as u32 + 1;
            new[i * 4..i * 4 + 4].copy_from_slice(&value.to_le_bytes());
            expected.push(((15 * PAGE / 4 + i) as u16, 0, value));
        }
        compare(&old, &new, 15, &mut words);
        assert_eq!(words, expected);
        compare(&old, &[255; PAGE], 0, &mut words);
        assert_eq!(words.len(), expected.len() + REPLACED + 1);
    }

    #[test]
    fn retire_noise_across_sweep_wraps_and_compact_dense_history() {
        let mut history = Busy::default();
        for i in 0..200 {
            *history.word(i) = (BUSIEST, 171);
        }
        *history.word(53) = (10, 253);
        assert!(history.many.is_some());
        assert!(history.prune(2));
        assert!(history.many.is_none());
        assert_eq!(history.few, [(53, (10, 253))]);
        assert!(!history.prune(66));
        assert_eq!(*history.word(53), (0, 0));
    }

    #[test]
    fn sparse_pages_preserve_history_when_they_fill() {
        let mut page = Busy::default();
        for i in (0..128u16).rev() {
            *page.word(i * 7) = (i as u8, 250);
        }
        assert!(page.many.is_none());
        assert_eq!(*page.word(14), (2, 250));
        assert_eq!(*page.word(1023), (0, 0));
        assert!(page.many.is_some());
        assert_eq!(page.few.capacity(), 0);
        for i in 0..128u16 {
            assert_eq!(*page.word(i * 7), (i as u8, 250));
        }
        let mut quiet = Busy::default();
        *quiet.word(5) = (3, 2);
        assert!(std::mem::size_of::<Busy>() + quiet.few.capacity() * 4 < 128);
    }

    #[test]
    fn incremental_trimming_matches_a_single_full_sort() {
        for limit in [0, 1, 13, 80, 1000, 5000] {
            let mut groups: Vec<_> = (0..500u64)
                .rev()
                .map(|chunk| Changed {
                    chunk,
                    words: vec![(1, 2, 3); (chunk * 31 % 17 + 1) as usize],
                    ..Changed::default()
                })
                .collect();
            let mut kept = Limited::new(limit);
            for group in &groups {
                kept.extend([group.clone()]);
                assert!(kept.words <= 2 * limit);
            }
            let dropped = shed(&mut groups, limit);
            let (mut result, lost) = kept.finish();
            groups.sort_by_key(|c| c.chunk);
            result.sort_by_key(|c| c.chunk);
            assert_eq!(result, groups);
            assert_eq!(lost, dropped);
        }
    }
}
