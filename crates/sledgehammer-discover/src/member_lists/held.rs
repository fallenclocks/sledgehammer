//! Memory of a program that is held in full, so that any address in it can be looked up.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

const PAGE: u64 = 4096;
/// Addresses of a 64-bit program end here.
const USER_END: u64 = 1 << 47;
// Each populated four-MiB range needs 4 KiB of page indices. A sparse DLL
// mapping should not reserve a full 4 MiB index for each 4 GiB address range.
const BLOCK: usize = 1 << 10;
type Directory = Vec<Option<Box<[u32; BLOCK]>>>;
/// Words that one thread goes over at a time.
const CHUNK: usize = 1 << 19;
/// Longest name that is read.
const LONGEST_NAME: usize = 79;
/// Longest text that a name can turn out to be.
pub(super) const LONGEST_TEXT: usize = 255;

/// One stretch of memory.
#[derive(Debug, Clone, Copy)]
pub struct Part<'b> {
    /// Its address.
    pub start: u64,
    /// What it holds.
    pub bytes: &'b [u8],
    /// It belongs to the program file or a library, and not to memory asked for later.
    pub program: bool,
}

/// Data of a program at one moment. Nothing in it is code.
pub struct Held<'b> {
    parts: Vec<Part<'b>>,
    /// For each 4 GiB of address space, one more than its directory index.
    tops: Vec<u32>,
    /// For each page, one more than its place in `parts`.
    directories: Vec<Directory>,
}

impl<'b> Held<'b> {
    /// Takes the parts, which may come in any order. Every part starts at a page.
    #[must_use]
    pub fn new(mut parts: Vec<Part<'b>>) -> Self {
        parts.retain(|p| p.start.saturating_add(p.bytes.len() as u64) <= USER_END);
        parts.sort_unstable_by_key(|p| p.start);
        let mut held = Self {
            parts,
            tops: vec![0; (USER_END >> 32) as usize],
            directories: Vec::new(),
        };
        for (i, part) in held.parts.iter().enumerate() {
            let end = part.start + part.bytes.len() as u64;
            for page in part.start / PAGE..end.div_ceil(PAGE) {
                let (top, block, at) = split(page);
                if held.tops[top] == 0 {
                    held.directories.push(vec![None; BLOCK]);
                    held.tops[top] = held.directories.len() as u32;
                }
                let directory = &mut held.directories[held.tops[top] as usize - 1];
                let pages = directory[block].get_or_insert_with(|| Box::new([0; BLOCK]));
                pages[at] = i as u32 + 1;
            }
        }
        held
    }

    /// The parts, by address.
    #[must_use]
    pub fn parts(&self) -> &[Part<'b>] {
        &self.parts
    }

    /// The part that holds `address`, and how far into it that is.
    #[must_use]
    pub fn find(&self, address: u64) -> Option<(usize, usize)> {
        if !(PAGE..USER_END).contains(&address) {
            return None;
        }
        let (top, block, at) = split(address / PAGE);
        let directory = self.tops[top].checked_sub(1)?;
        let pages = self.directories[directory as usize][block].as_ref()?;
        let part = pages[at].checked_sub(1)? as usize;
        let into = address.checked_sub(self.parts[part].start)? as usize;
        (into < self.parts[part].bytes.len()).then_some((part, into))
    }

    /// Everything from `address` to the end of its part.
    #[must_use]
    pub fn from(&self, address: u64) -> Option<&'b [u8]> {
        let (part, into) = self.find(address)?;
        Some(&self.parts[part].bytes[into..])
    }

    /// The word at `address`.
    #[must_use]
    pub fn word(&self, address: u64) -> Option<u64> {
        let (word, _) = self.from(address)?.split_first_chunk()?;
        Some(u64::from_le_bytes(*word))
    }

    /// The 32-bit number at `address`.
    #[must_use]
    pub fn half(&self, address: u64) -> Option<u32> {
        let (half, _) = self.from(address)?.split_first_chunk()?;
        Some(u32::from_le_bytes(*half))
    }

    /// The name at `address`: a short text that ends there with a zero.
    #[must_use]
    pub fn text(&self, address: u64) -> Option<&'b str> {
        let bytes = self.from(address)?;
        let starts = bytes[0].is_ascii_alphabetic() || bytes[0] == b'_';
        starts.then(|| ended(bytes, LONGEST_NAME, in_name))?
    }

    /// Any text at `address` that ends there with a zero.
    #[must_use]
    pub(super) fn long_text(&self, address: u64) -> Option<&'b str> {
        ended(self.from(address)?, LONGEST_TEXT, is_printed)
    }

    /// Runs `job` for every stretch of words, on all cores. It gets the number of the part,
    /// and the first and the last word but one of the stretch.
    pub fn scan<T: Send>(&self, job: impl Fn(usize, std::ops::Range<usize>) -> T + Sync) -> Vec<T> {
        let pieces: Vec<(usize, std::ops::Range<usize>)> = (self.parts.iter().enumerate())
            .flat_map(|(i, p)| {
                let words = p.bytes.len() / 8;
                (0..words.div_ceil(CHUNK))
                    .map(move |c| (i, c * CHUNK..((c + 1) * CHUNK).min(words)))
            })
            .collect();
        in_parallel(pieces.len(), |i| job(pieces[i].0, pieces[i].1.clone()))
    }

    /// Count completed words in a long pass. Pieces have very different sizes.
    /// Serialize only the end of each piece so that progress cannot run backwards.
    pub(super) fn scan_with_progress<T: Send>(
        &self,
        stage: &str,
        tell: &(dyn Fn(String) + Sync),
        job: impl Fn(usize, std::ops::Range<usize>) -> T + Sync,
    ) -> Vec<T> {
        let total: usize = self.parts.iter().map(|p| p.bytes.len() / 8).sum();
        if total == 0 {
            return Vec::new();
        }
        let completed = Mutex::new(0_usize);
        tell(format!("{stage}: 0% scanned"));
        self.scan(|p, range| {
            let words = range.len();
            let result = job(p, range);
            let mut done = completed.lock().expect("progress counter");
            let before = *done * 20 / total;
            *done += words;
            if *done * 20 / total > before {
                tell(format!("{stage}: {}% scanned", *done * 100 / total));
            }
            result
        })
    }
}

impl Part<'_> {
    /// Word `i` of the part.
    #[must_use]
    pub fn at(&self, i: usize) -> u64 {
        let bytes = &self.bytes[i * 8..i * 8 + 8];
        u64::from_le_bytes(bytes.try_into().expect("eight bytes"))
    }
}

const fn split(page: u64) -> (usize, usize, usize) {
    let n = page as usize;
    (n / (BLOCK * BLOCK), n / BLOCK % BLOCK, n % BLOCK)
}

#[cfg(test)]
#[test]
fn scan_progress_counts_whole_words_and_preserves_results() {
    let parts = [33, 3, 9].into_iter().enumerate().map(|(i, len)| Part {
        start: (i as u64 + 1) * PAGE,
        bytes: &[0; 33][..len],
        program: false,
    });
    let held = Held::new(parts.collect());
    let log = Mutex::new(Vec::new());
    let tell = |line| log.lock().unwrap().push(line);
    let job = |part, words: std::ops::Range<usize>| (part, words.len());
    assert_eq!(held.scan_with_progress("pass", &tell, job), held.scan(job));
    let lines = log.lock().unwrap();
    assert_eq!(lines[0], "pass: 0% scanned");
    // The smaller piece may finish first on another core.
    assert!(matches!(
        lines[1].as_str(),
        "pass: 20% scanned" | "pass: 80% scanned"
    ));
    assert_eq!(lines[2], "pass: 100% scanned");
    assert!(Held::new(vec![])
        .scan_with_progress("empty", &|_| panic!("empty pass"), job)
        .is_empty());
}

#[cfg(test)]
#[test]
fn sparse_lookup_handles_holes_and_both_directory_boundaries() {
    let two = vec![27; 2 * PAGE as usize];
    let here = |start| Part {
        start,
        bytes: &two,
        program: false,
    };
    let boundaries = [1 << 22, 1 << 32, USER_END];
    let held = Held::new(vec![
        here(USER_END - 2 * PAGE),
        here(boundaries[1] - PAGE),
        here(u64::MAX - PAGE),
        here(boundaries[0] - PAGE),
    ]);
    assert_eq!(held.parts().len(), 3);
    for (i, at) in boundaries.into_iter().enumerate() {
        let begin = at - if at == USER_END { 2 * PAGE } else { PAGE };
        assert_eq!(held.find(begin - 1), None);
        assert_eq!(held.find(begin), Some((i, 0)));
        assert_eq!(held.find(begin + 2 * PAGE - 1), Some((i, two.len() - 1)));
        assert_eq!(held.find(begin + 2 * PAGE), None);
    }
    let blocks = held
        .directories
        .iter()
        .flatten()
        .filter(|b| b.is_some())
        .count();
    assert_eq!(blocks, 5);
    assert_eq!(held.directories.len(), 3);
}

/// The text at the start of `bytes`, when it is made of what `fits` and ends with a zero.
fn ended(bytes: &[u8], longest: usize, fits: impl Fn(u8) -> bool) -> Option<&str> {
    let bytes = &bytes[..bytes.len().min(longest + 1)];
    let len = bytes.iter().position(|&b| !fits(b))?;
    (len >= 2 && bytes[len] == 0).then(|| std::str::from_utf8(&bytes[..len]).ok())?
}

pub(super) const fn is_printed(b: u8) -> bool {
    matches!(b, b' '..=b'~')
}

/// Whether `b` can stand in the name of a type or a member.
pub(super) const fn in_name(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'_' | b':' | b'<' | b'>' | b',' | b' ' | b'.' | b'*' | b'~' | b'-'
        )
}

/// Runs `job` for `0..count` on every core and returns the results in order. The threads are
/// as urgent as this one: inside a game, the game comes first.
pub(super) fn in_parallel<T: Send>(count: usize, job: impl Fn(usize) -> T + Sync) -> Vec<T> {
    let workers = std::thread::available_parallelism().map_or(1, usize::from);
    let next = AtomicUsize::new(0);
    #[cfg(windows)]
    let priority = sledgehammer_emu::process::priority();
    let mut parts: Vec<(usize, T)> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..workers.min(count))
            .map(|_| {
                scope.spawn(|| {
                    #[cfg(windows)]
                    sledgehammer_emu::process::set_priority(priority);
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
