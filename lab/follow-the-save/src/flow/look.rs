//! Holds what a run wrote against the save that the real game wrote from the same moment: which of its bytes stand
//! anywhere in the copy, and where they came from. Nothing is known here about the format, only the unpacked bytes.
use crate::frozen::{FastMap, PAGE};

use super::label::L;
use super::trace::Trace;

const SEED: usize = 16;
const LEAST: usize = 24;
const SKIP: usize = 16;
const AGAIN: usize = 12;

/// Bytes `from..from + labels.len()` of the save stand in the copy.
pub struct Piece { pub from: usize, pub labels: Vec<L> }

/// Whether these bytes are different enough to be recognised by.
fn varied(b: &[u8]) -> bool { let mut n = 0; let mut seen = [0u64; 4]; for x in b { let (i, k) = (usize::from(*x) / 64, 1 << (x % 64)); if seen[i] & k == 0 { seen[i] |= k; n += 1 } } n >= 5 }

struct Found<'a> { save: &'a [u8], seeds: FastMap<u64, Vec<u32>>, best: Vec<u32>, labels: Vec<L>, }
impl Found<'_> {
    /// Looks for parts of the save in `b`; `label` says where byte `i` of it came from.
    fn search(&mut self, b: &[u8], label: impl Fn(usize) -> L) {
        let save = self.save; let mut i = 0; let mut until: FastMap<i64, usize> = FastMap::default();
        while i + SEED <= b.len() {
            let key = u64::from_le_bytes(b[i..i + 8].try_into().unwrap());
            if let Some(places) = self.seeds.get(&key) {
                for &p in places {
                    let p = p as usize; let shift = p as i64 - i as i64;
                    if until.get(&shift).is_some_and(|u| i < *u) || p + SEED > save.len() || save[p..p + SEED] != b[i..i + SEED] { continue }
                    let back = (0..i.min(p)).take_while(|k| save[p - k - 1] == b[i - k - 1]).count();
                    // on to the end, over a few bytes that differ, such as a size that was filled in later or a time
                    let most = (b.len() - i).min(save.len() - p); let mut on = SEED;
                    loop {
                        while on < most && save[p + on] == b[i + on] { on += 1 }
                        match (1..=SKIP).find(|g| on + g + AGAIN <= most && save[p + on + g..p + on + g + AGAIN] == b[i + on + g..i + on + g + AGAIN] && varied(&b[i + on + g..i + on + g + AGAIN])) { Some(g) => on += g + AGAIN, None => break }
                    }
                    until.insert(shift, i + on); let n = back + on; if n < LEAST { continue }
                    for k in 0..n {
                        let at = p - back + k; if save[at] != b[i - back + k] { continue } let l = label(i - back + k); let known = l != 0 && l != super::label::MANY;
                        // a longer piece says more, and so does one whose origin is known
                        let worth = (n as u32).min(1 << 20) + if known { 1 << 21 } else { 0 };
                        if worth > self.best[at] { self.best[at] = worth; self.labels[at] = l }
                    }
                }
                if until.len() > 4096 { until.retain(|_, u| *u > i) }
            }
            i += 1;
        }
    }
}

/// The pieces of `save` that stand in memory that the run wrote, or in a buffer that it filled on the way.
pub fn look(t: &Trace<'_>, save: &[u8]) -> Vec<Piece> {
    let mut seeds: FastMap<u64, Vec<u32>> = FastMap::default();
    for at in (0..save.len().saturating_sub(SEED)).step_by(8) {
        if varied(&save[at..at + SEED]) { let v = seeds.entry(u64::from_le_bytes(save[at..at + 8].try_into().unwrap())).or_default(); if v.len() < 16 { v.push(at as u32) } }
    }
    let mut f = Found { save, seeds, best: vec![0; save.len()], labels: vec![0; save.len()] };
    // memory, side by side pages together
    let mut pages: Vec<(u64, &[u8; PAGE])> = t.space.written().collect(); pages.sort_unstable_by_key(|p| p.0);
    let mut i = 0;
    while i < pages.len() {
        let first = pages[i].0; let mut b = vec![];
        while i < pages.len() && pages[i].0 == first + (b.len() / PAGE) as u64 { b.extend_from_slice(pages[i].1); i += 1 }
        let at = first * PAGE as u64; let ta = t.taint.as_ref();
        f.search(&b, |k| ta.map_or(0, |x| x.get(at + k as u64, &t.space)));
    }
    for r in t.os.files.iter().filter(|r| r.write) { f.search(&r.data, |k| r.labels.get(k).copied().unwrap_or(0)) }
    for r in &t.buffers.done { f.search(&r.bytes, |k| r.labels[k]) }
    let mut out: Vec<Piece> = vec![]; let mut on = false;
    for at in 0..save.len() {
        if f.best[at] == 0 { on = false; continue }
        if !on { out.push(Piece { from: at, labels: vec![] }); on = true }
        out.last_mut().unwrap().labels.push(f.labels[at]);
    }
    out
}
