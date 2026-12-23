//! Where a byte came from: nothing, one byte of the frozen moment, or a small set of them.
use crate::frozen::{FastMap, World};

/// 0: a constant or something the run made itself. Bit 63 clear: one byte of the frozen
/// moment, by address; bit 62 says that it only picked which byte was read (an index).
/// Bit 63 set: a set of those, by number. `MANY`: more than `MAX`.
pub type L = u64;
pub const VIA: u64 = 1 << 62;
pub const SET: u64 = 1 << 63;
pub const MANY: L = u64::MAX;
const MAX: usize = 96;

#[derive(Default)]
pub struct Labels {
    pub sets: Vec<Box<[u64]>>,
    intern: std::collections::HashMap<Box<[u64]>, u32>,
    unions: FastMap<u64, FastMap<u64, L>>,
    values: FastMap<L, L>,
    vias: FastMap<L, L>,
    pointers: FastMap<u64, bool>,
}

impl Labels {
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
            n if n > MAX => MANY,
            _ => {
                let b = v.into_boxed_slice();
                if let Some(&i) = self.intern.get(&b) { return SET | u64::from(i) }
                let i = self.sets.len() as u32;
                self.sets.push(b.clone());
                self.intern.insert(b, i);
                SET | u64::from(i)
            }
        }
    }
    pub fn join(&mut self, a: L, b: L) -> L {
        if a == b || b == 0 { return a }
        if a == 0 { return b }
        if a == MANY || b == MANY { return MANY }
        let (a, b) = if a < b { (a, b) } else { (b, a) };
        if let Some(&l) = self.unions.get(&a).and_then(|m| m.get(&b)) { return l }
        let mut v = self.list(a);
        v.extend(self.list(b));
        v.sort_unstable();
        v.dedup();
        let l = self.make(v);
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
