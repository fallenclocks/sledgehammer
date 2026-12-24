//! Where a byte came from: nothing, one byte of the frozen moment, or a small set of them.
use crate::frozen::{FastMap, World};

/// 0: a constant or something the run made itself. Bit 63 clear: one byte of the frozen
/// moment, by address; bit 62 says that it only picked which byte was read (an index).
/// Bit 63 set: a set of those, by number. `MANY`: more than `MAX`.
pub type L = u64;
pub const VIA: u64 = 1 << 62;
pub const SET: u64 = 1 << 63;
pub const MANY: L = u64::MAX;
pub const MAX: usize = 96;

#[derive(Default)]
pub struct Labels {
    /// Largest set that is still told apart. A smaller one needs less memory in a long run.
    pub most: usize,
    pub sets: Vec<Box<[u64]>>,
    /// Sets by a hash of their members; a later set with the same hash goes on the list in `more`.
    intern: FastMap<u64, u32>,
    more: FastMap<u32, u32>,
    spare: Vec<u64>,
    unions: FastMap<u64, FastMap<u64, L>>,
    values: FastMap<L, L>,
    vias: FastMap<L, L>,
    pointers: FastMap<u64, bool>,
}

impl Labels {
    pub fn new() -> Self { Self { most: MAX, ..Self::default() } }
    pub fn of(&self, l: L) -> &[u64] {
        if l == MANY || l & SET == 0 { &[] } else { &self.sets[(l & !SET) as usize] }
    }
    pub fn list(&self, l: L) -> Vec<u64> {
        if l == 0 || l == MANY { vec![] } else if l & SET == 0 { vec![l] } else { self.of(l).to_vec() }
    }
    fn make(&mut self, v: Vec<u64>) -> L {
        match v.len() {
            0 => 0,
            1 => v[0],
            n if n > self.most => MANY,
            _ => self.numbered(&v),
        }
    }
    /// The number of a sorted set of two or more.
    fn numbered(&mut self, v: &[u64]) -> L {
        let mut h = v.len() as u64;
        for x in v { h = (h.rotate_left(5) ^ x).wrapping_mul(0x517C_C1B7_2722_0A95) }
        let new = self.sets.len() as u32;
        match self.intern.entry(h) {
            std::collections::hash_map::Entry::Vacant(e) => { e.insert(new); }
            std::collections::hash_map::Entry::Occupied(e) => {
                let mut i = *e.get();
                loop {
                    if *self.sets[i as usize] == *v { return SET | u64::from(i) }
                    match self.more.get(&i) { Some(n) => i = *n, None => { self.more.insert(i, new); break } }
                }
            }
        }
        self.sets.push(v.into());
        SET | u64::from(new)
    }
    pub fn join(&mut self, a: L, b: L) -> L {
        if a == b || b == 0 { return a }
        if a == 0 { return b }
        if a == MANY || b == MANY { return MANY }
        let (a, b) = if a < b { (a, b) } else { (b, a) };
        if let Some(&l) = self.unions.get(&a).and_then(|m| m.get(&b)) { return l }
        // both are sorted: one pass puts them together
        let mut v = std::mem::take(&mut self.spare); v.clear();
        let (one, two) = ([a], [b]);
        let x: &[u64] = if a & SET == 0 { &one } else { &self.sets[(a & !SET) as usize] };
        let y: &[u64] = if b & SET == 0 { &two } else { &self.sets[(b & !SET) as usize] };
        let (mut i, mut j) = (0, 0);
        while i < x.len() && j < y.len() { let (p, q) = (x[i], y[j]); v.push(p.min(q)); i += usize::from(p <= q); j += usize::from(q <= p); }
        v.extend_from_slice(&x[i..]); v.extend_from_slice(&y[j..]);
        let l = if v.len() > self.most { MANY } else { self.numbered(&v) };
        self.spare = v;
        self.unions.entry(a).or_default().insert(b, l);
        l
    }
    pub fn all(&mut self, ls: &[L]) -> L {
        let mut out = 0;
        for &l in ls { if l != out { out = self.join(out, l) } }
        out
    }
    /// Whether the 8 bytes around `at` hold an address of the frozen moment.
    pub fn is_pointer(&mut self, at: u64, w: &World<'_>) -> bool {
        let at = (at & !VIA) & !7;
        *self.pointers.entry(at).or_insert_with(|| w.u64(at).is_some_and(|v| v > 0x7000_0000 && w.region(v).is_some()))
    }
    pub fn not_pointer(&mut self, at: u64) { if self.pointers.insert(at & !7, false) == Some(true) { self.values.clear() } }
    /// `l` without the bytes that hold pointers: what is left is a value that was used.
    pub fn value(&mut self, l: L, w: &World<'_>) -> L {
        if l == 0 || l == MANY { return 0 }
        if l & SET == 0 { return if self.is_pointer(l, w) { 0 } else { l } }
        if let Some(&v) = self.values.get(&l) { return v }
        let v: Vec<u64> = self.list(l).into_iter().filter(|a| !self.is_pointer(*a, w)).collect();
        let v = self.make(v);
        self.values.insert(l, v);
        v
    }
    /// The first source in `l` that holds a pointer.
    pub fn pointer(&mut self, l: L, w: &World<'_>) -> u64 {
        self.list(l).into_iter().filter(|a| a & VIA == 0).find(|a| self.is_pointer(*a, w)).map_or(0, |a| a & !7)
    }
    pub fn via(&mut self, l: L) -> L {
        if l == 0 || l == MANY { return 0 }
        if l & SET == 0 { return l | VIA }
        if let Some(&v) = self.vias.get(&l) { return v }
        let mut v: Vec<u64> = self.list(l).into_iter().map(|a| a | VIA).collect();
        v.sort_unstable();
        v.dedup();
        let v = self.make(v);
        self.vias.insert(l, v);
        v
    }
}
