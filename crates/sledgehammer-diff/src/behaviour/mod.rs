//! Pairs functions of two builds by what they do.
//!
//! A changed compiler rewrites almost every function, so the bytes, the instruction
//! sequence and the flow graph all stop matching. What a function does with the same
//! inputs mostly stays. This module runs each function of both builds in a small
//! interpreter ([`cpu`]) on the same made-up inputs, records what it touches, returns
//! and calls ([`trace`]), and pairs the functions whose records are each other's best and
//! clearly better than the runner-up.
//!
//! Nothing here runs native code or needs a running game. A file whose code is packed or
//! encrypted gives nothing, as with every other pass.
//!
//! A pair is one witness, of the code itself: it is filed under
//! [`Evidence::CodeShape`](crate::roads::Evidence::CodeShape).

mod cpu;
mod trace;

use std::sync::atomic::{AtomicUsize, Ordering};

use sledgehammer_index::address_db::FunctionRecord;
use sledgehammer_scan::pe::PeImage;

use trace::{Program, Runner, Sketch};

/// Smaller functions are stubs. The one that moves `this` by 0x40 in the new build does
/// what a different one did in the old build once a class has grown.
const MIN_BYTES: u32 = 16;
/// Least share of the weighted observations two functions must have in common.
const MIN_SIMILARITY: f64 = 0.6;
/// Least share of all their observations, unweighted, that a pair has in common. The
/// weighted share counts only what both builds do somewhere, so on its own it is blind to
/// a function that does something new.
const MIN_OVERLAP: f64 = 0.5;
/// How far the runner-up must be behind, seen from either side.
const MIN_LEAD: f64 = 0.03;
/// Observations more functions than this share suggest no candidates. They still count
/// when two candidates are compared.
const MAX_COMMON: usize = 400;
/// Candidates compared in full.
const MAX_CANDIDATES: usize = 60;

/// One pair, by index into the function lists.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct Pair {
    pub(crate) old: usize,
    pub(crate) new: usize,
    /// Percent of the weighted observations both share.
    pub(crate) score: u32,
    /// Percent the closest runner-up is behind.
    pub(crate) margin: u32,
}

/// Runs `job` for `0..count` on every core and returns the results in order.
fn in_parallel<T: Send, S>(
    count: usize,
    start: impl Fn() -> S + Sync,
    job: impl Fn(&mut S, usize) -> T + Sync,
) -> Vec<T> {
    const CHUNK: usize = 64;
    let workers = std::thread::available_parallelism().map_or(1, usize::from);
    let next = AtomicUsize::new(0);
    let mut parts: Vec<(usize, Vec<T>)> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..workers.min(count.div_ceil(CHUNK)))
            .map(|_| {
                scope.spawn(|| {
                    let mut state = start();
                    let mut parts = Vec::new();
                    loop {
                        let from = next.fetch_add(CHUNK, Ordering::Relaxed);
                        if from >= count {
                            return parts;
                        }
                        let to = (from + CHUNK).min(count);
                        parts.push((from, (from..to).map(|i| job(&mut state, i)).collect()));
                    }
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().unwrap_or_else(|e| std::panic::resume_unwind(e)))
            .collect()
    });
    parts.sort_unstable_by_key(|(from, _)| *from);
    parts.into_iter().flat_map(|(_, part)| part).collect()
}

fn sketches(image: &PeImage<'_>, functions: &[&FunctionRecord]) -> Vec<Sketch> {
    let program = Program::new(image);
    in_parallel(
        functions.len(),
        || Runner::new(&program),
        |runner, i| runner.sketch(functions[i].rva),
    )
}

/// One build's functions over the observations both builds share.
struct Side {
    /// Shared observations per function, ascending.
    of: Vec<Vec<u32>>,
    /// Functions per shared observation, ascending.
    by: Vec<Vec<u32>>,
    /// Total weight per function.
    weight: Vec<f64>,
}

impl Side {
    fn new(sketches: &[Sketch], shared: &[u32]) -> Self {
        let mut by = vec![Vec::new(); shared.len()];
        let of: Vec<Vec<u32>> = sketches
            .iter()
            .enumerate()
            .map(|(f, s)| {
                let of: Vec<u32> =
                    s.0.iter()
                        .filter_map(|o| shared.binary_search(o).ok())
                        .map(|o| o as u32)
                        .collect();
                for &o in &of {
                    by[o as usize].push(f as u32);
                }
                of
            })
            .collect();
        Self {
            of,
            by,
            weight: Vec::new(),
        }
    }

    fn weigh(&mut self, weights: &[f64]) {
        self.weight = self
            .of
            .iter()
            .map(|of| of.iter().map(|&o| weights[o as usize]).sum())
            .collect();
    }
}

/// The best partner of a function, its similarity and the runner-up's.
type Best = Option<(usize, f64, f64)>;

fn best(from: &Side, to: &Side, weights: &[f64], sums: &mut Vec<f64>, f: usize) -> Best {
    sums.resize(to.of.len(), 0.0);
    let mut candidates: Vec<u32> = Vec::new();
    for &o in &from.of[f] {
        let o = o as usize;
        if from.by[o].len() + to.by[o].len() > MAX_COMMON {
            continue;
        }
        for &t in &to.by[o] {
            if sums[t as usize] == 0.0 {
                candidates.push(t);
            }
            sums[t as usize] += weights[o];
        }
    }
    candidates.sort_unstable_by(|&a, &b| {
        sums[b as usize]
            .total_cmp(&sums[a as usize])
            .then(a.cmp(&b))
    });
    let mut first = None;
    let mut second = 0.0;
    for &t in candidates.iter().take(MAX_CANDIDATES) {
        let both = common_weight(&from.of[f], &to.of[t as usize], weights);
        let either = from.weight[f] + to.weight[t as usize] - both;
        let similarity = both / either.max(f64::MIN_POSITIVE);
        match first {
            Some((_, s)) if similarity <= s => second = similarity.max(second),
            _ => {
                second = first.map_or(0.0, |(_, s)| s);
                first = Some((t as usize, similarity));
            }
        }
    }
    for t in candidates {
        sums[t as usize] = 0.0;
    }
    first.map(|(t, s)| (t, s, second))
}

/// Weight of the observations in both ascending lists.
fn common_weight(a: &[u32], b: &[u32], weights: &[f64]) -> f64 {
    let (mut i, mut j) = (0, 0);
    let mut sum = 0.0;
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
            std::cmp::Ordering::Equal => {
                sum += weights[a[i] as usize];
                i += 1;
                j += 1;
            }
        }
    }
    sum
}

fn distinct(sketches: &[Sketch]) -> Vec<u32> {
    let mut all: Vec<u32> = sketches.iter().flat_map(|s| s.0.iter().copied()).collect();
    all.sort_unstable();
    all.dedup();
    all
}

/// Share of two functions' observations that both make.
fn overlap(a: &Sketch, b: &Sketch) -> f64 {
    let both = a.0.iter().filter(|o| b.0.binary_search(o).is_ok()).count();
    both as f64 / (a.0.len() + b.0.len() - both).max(1) as f64
}

/// Pairs the functions that are each other's best, similar enough and clear of the
/// runner-up on both sides.
fn pair_sketches(old: &[Sketch], new: &[Sketch]) -> Vec<Pair> {
    let other = distinct(new);
    let mut shared = distinct(old);
    shared.retain(|o| other.binary_search(o).is_ok());
    drop(other);
    let (mut a, mut b) = (Side::new(old, &shared), Side::new(new, &shared));
    // An observation few functions make says more than one most of them make.
    let all = (old.len() + new.len() + 1) as f64;
    let weights: Vec<f64> = (0..shared.len())
        .map(|o| (all / (a.by[o].len() + b.by[o].len()) as f64).ln())
        .collect();
    a.weigh(&weights);
    b.weigh(&weights);
    let clear = |(_, s, second): &(usize, f64, f64)| s - second > MIN_LEAD;
    let ahead = in_parallel(old.len(), Vec::new, |sums, f| {
        best(&a, &b, &weights, sums, f)
    });
    let back = in_parallel(new.len(), Vec::new, |sums, f| {
        best(&b, &a, &weights, sums, f)
    });
    ahead
        .iter()
        .enumerate()
        .filter_map(|(u, hit)| {
            let hit = (*hit).filter(clear)?;
            let (v, similarity, second) = hit;
            let (w, _, rival) = back[v].filter(clear)?;
            let lead = similarity - second.max(rival);
            let alike = similarity >= MIN_SIMILARITY && overlap(&old[u], &new[v]) >= MIN_OVERLAP;
            (w == u && alike).then_some(Pair {
                old: u,
                new: v,
                score: (similarity * 100.0).round() as u32,
                margin: (lead * 100.0).round() as u32,
            })
        })
        .collect()
}

/// Pairs functions of two images by what they do. Every function is compared, whatever
/// the other passes said about it, so an answer that differs from theirs is a sign that
/// one of the two is wrong.
pub(crate) fn pairs(
    old_image: &PeImage<'_>,
    old: &[&FunctionRecord],
    new_image: &PeImage<'_>,
    new: &[&FunctionRecord],
) -> Vec<Pair> {
    let mut pairs = pair_sketches(&sketches(old_image, old), &sketches(new_image, new));
    pairs.retain(|p| old[p.old].size >= MIN_BYTES && new[p.new].size >= MIN_BYTES);
    pairs
}

#[cfg(test)]
mod tests {
    use super::{pair_sketches, Program, Runner, Sketch};
    use sledgehammer_scan::pe::PeImage;
    use sledgehammer_scan::testing::{section_rva, Blob, PeBuilder, SCN_CODE};

    /// Adds up `rdx` numbers at `rcx` and stores the sum at `r8 + 18h`, walking a pointer:
    /// xor eax,eax; test edx,edx; jle 2f; 1: add eax,[rcx]; add rcx,4; dec edx; jnz 1b;
    /// 2: mov [r8+18h],eax; ret
    const SUM_BY_POINTER: [u8; 21] = [
        0x31, 0xC0, 0x85, 0xD2, 0x7E, 0x0A, 0x03, 0x01, 0x48, 0x83, 0xC1, 0x04, 0xFF, 0xCA, 0x75,
        0xF6, 0x41, 0x89, 0x40, 0x18, 0xC3,
    ];
    /// The same sum by index, as another compiler might write it: push rbx; xor ebx,ebx;
    /// xor r10d,r10d; jmp 2f; 1: movsxd r11,r10d; mov r9d,[rcx+r11*4]; lea ebx,[rbx+r9];
    /// inc r10d; 2: cmp r10d,edx; jl 1b; mov [r8+18h],ebx; mov eax,ebx; pop rbx; ret
    const SUM_BY_INDEX: [u8; 35] = [
        0x53, 0x31, 0xDB, 0x45, 0x31, 0xD2, 0xEB, 0x0E, 0x4D, 0x63, 0xDA, 0x46, 0x8B, 0x0C, 0x99,
        0x42, 0x8D, 0x1C, 0x0B, 0x41, 0xFF, 0xC2, 0x41, 0x39, 0xD2, 0x7C, 0xED, 0x41, 0x89, 0x58,
        0x18, 0x89, 0xD8, 0x5B, 0xC3,
    ];

    fn sketch(code: &[u8]) -> Sketch {
        let mut text = Blob::code(section_rva(0), 0x200);
        let at = text.put(0x40, code);
        let exe = PeBuilder::new()
            .section(".text", SCN_CODE, text.bytes)
            .build_file();
        let image = PeImage::from_file_bytes(&exe).unwrap();
        let program = Program::new(&image);
        let mut runner = Runner::new(&program);
        let first = runner.sketch(at);
        assert_eq!(first, runner.sketch(at), "a run leaves nothing behind");
        first
    }

    fn of(observations: &[u32]) -> Sketch {
        Sketch(observations.into())
    }

    #[test]
    fn two_ways_to_write_one_loop_do_the_same() {
        let (a, b) = (sketch(&SUM_BY_POINTER), sketch(&SUM_BY_INDEX));
        assert!(super::overlap(&a, &b) > 0.9, "{}", super::overlap(&a, &b));
        // The sum stored one field further on is another function.
        let mut other = SUM_BY_POINTER;
        other[19] = 0x1C;
        assert_ne!(sketch(&other), a);
    }

    #[test]
    fn a_function_that_never_returns_ends() {
        // 1: inc rax; jmp 1b
        assert!(!sketch(&[0x48, 0xFF, 0xC0, 0xEB, 0xFB]).0.is_empty());
    }

    #[test]
    fn each_others_best_pair_and_twins_do_not() {
        let old = [of(&[1, 2, 3, 4]), of(&[5, 6, 7]), of(&[8, 9, 10])];
        let new = [
            of(&[8, 9, 10]),
            of(&[1, 2, 3, 11]),
            of(&[5, 6, 7]),
            of(&[5, 6, 7]),
        ];
        let said: Vec<(usize, usize)> = pair_sketches(&old, &new)
            .iter()
            .map(|p| (p.old, p.new))
            .collect();
        // The second has two equal partners, so it gets none.
        assert_eq!(said, [(0, 1), (2, 0)]);
    }

    #[test]
    fn a_function_that_mostly_does_new_things_is_not_a_partner() {
        // All they share with the other build is one observation.
        let old = [of(&[1, 2, 3, 4]), of(&[20])];
        let new = [of(&[1, 5, 6, 7]), of(&[21])];
        assert!(pair_sketches(&old, &new).is_empty());
    }

    #[test]
    fn nothing_in_common_pairs_nothing() {
        assert!(pair_sketches(&[], &[]).is_empty());
        assert!(pair_sketches(&[of(&[])], &[of(&[1])]).is_empty());
    }
}
