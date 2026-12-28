//! Classes that the program does not know as such.
//!
//! An engine with scripts or a designer's tool has one class in the program for many of the
//! game: the player, a guard and a cook are all the same to it, and have the same table of
//! virtual functions. What they are is told by a record of their type, that every object leads
//! to at one place.

use std::collections::{HashMap, HashSet};

use super::kinds::spread;
use super::memory::Moment;

/// Fewest types for a place to be the one that leads to them.
const TYPES: usize = 100;
/// Fewest of them whose records have the same table.
const ALIKE: usize = 5;
/// Fewest objects of a class that tell something.
const FEWEST: usize = 6;
/// Places that are looked at, from the start of an object.
const PLACES: std::ops::RangeInclusive<usize> = 1..=12;
/// Reads that are made at a time.
const BATCH: usize = 1 << 16;

/// Objects by class: the table of each, the record of its type where the class of the program
/// stands for several of the game and 0 for all others, and its address, sorted.
pub(super) struct Typed {
    pub(super) objects: Vec<(u64, u64, u64)>,
    /// The table of the records of the types.
    pub(super) record: Option<u64>,
}

/// Looks for the types. `objects` has the table and address of each, sorted, and `is_table`
/// tells a table of functions.
pub(super) fn with_types(
    moment: &Moment<'_>,
    objects: &[(u64, u64)],
    is_table: &dyn Fn(u64) -> bool,
) -> Typed {
    let mut out: Vec<(u64, u64, u64)> = objects.iter().map(|&(t, a)| (t, 0, a)).collect();
    let Some((place, sort)) = place(moment, objects, is_table) else {
        return Typed {
            objects: out,
            record: None,
        };
    };
    let mut known: HashMap<u64, bool> = HashMap::new();
    for part in out.chunks_mut(BATCH) {
        let at: Vec<u64> = part.iter().map(|o| o.2 + place).collect();
        let types = moment.words_at(&at);
        let mut new: Vec<u64> = types.clone();
        new.sort_unstable();
        new.dedup();
        new.retain(|t| !known.contains_key(t));
        let first = moment.words_at(&new);
        known.extend(new.into_iter().zip(first).map(|(t, w)| (t, w == sort)));
        for (object, kind) in part.iter_mut().zip(types) {
            if known[&kind] {
                object.1 = kind;
            }
        }
    }
    // A class of the program with one type stays whole, also the members without: a game that
    // runs on may have let go of them.
    for class in out.chunk_by_mut(|a, b| a.0 == b.0) {
        let first = class.iter().map(|o| o.1).find(|&t| t != 0);
        if class.iter().all(|o| o.1 == 0 || Some(o.1) == first) {
            class.iter_mut().for_each(|o| o.1 = 0);
        }
    }
    out.sort_unstable();
    Typed {
        objects: out,
        record: Some(sort),
    }
}

/// Where objects lead to the record of their type, and the table that the records of scripted
/// types have. All objects of most classes lead to the same record there, and other classes
/// to others. The records of the program's own classes can have a table each. What classes
/// have in common is then the few that stand for one scripted type.
fn place(
    moment: &Moment<'_>,
    objects: &[(u64, u64)],
    is_table: &dyn Fn(u64) -> bool,
) -> Option<(u64, u64)> {
    let mut sample = Vec::new();
    let mut classes = Vec::new();
    for class in objects.chunk_by(|a, b| a.0 == b.0) {
        if class.len() >= FEWEST {
            let some = spread(class, 20);
            classes.push(some.len());
            sample.extend(some.into_iter().map(|o| o.1));
        }
    }
    let mut best: Option<(usize, u64, u64)> = None;
    for place in PLACES.map(|i| i as u64 * 8) {
        let at: Vec<u64> = sample.iter().map(|a| a + place).collect();
        let words = moment.words_at(&at);
        let mut rest = words.as_slice();
        let mut same: HashSet<u64> = HashSet::new();
        for &n in &classes {
            let (class, more) = rest.split_at(n);
            rest = more;
            if class.iter().all(|&w| w == class[0]) && moment.place(class[0]).is_live() {
                same.insert(class[0]);
            }
        }
        let same: Vec<u64> = same.into_iter().collect();
        let mut sorts: HashMap<u64, usize> = HashMap::new();
        for sort in moment.words_at(&same).into_iter().filter(|&w| is_table(w)) {
            *sorts.entry(sort).or_default() += 1;
        }
        let types: usize = sorts.values().sum();
        let most = sorts.into_iter().max_by_key(|&(sort, n)| (n, sort));
        let Some((sort, _)) = most.filter(|m| m.1 >= ALIKE) else {
            continue;
        };
        if types >= TYPES && types * 2 >= same.len() && best.is_none_or(|b| types > b.0) {
            best = Some((types, place, sort));
        }
    }
    best.map(|(_, place, sort)| (place, sort))
}

#[cfg(test)]
mod tests {
    use sledgehammer_emu::frozen::{Region, Source};

    use super::{with_types, Moment};

    const HEAP: u64 = 0x2_0000_0000;
    const TABLE: u64 = 0x1_4000_0000;
    const RECORD: u64 = TABLE + 0x8000;

    struct Heap(Vec<u8>, [Region; 1]);

    impl Source for Heap {
        fn regions(&self) -> &[Region] {
            &self.1
        }
        fn read(&self, address: u64, into: &mut [u8]) -> bool {
            let at = address.checked_sub(HEAP).map(|a| a as usize);
            let from = at.and_then(|at| self.0.get(at..at + into.len()));
            from.is_some_and(|from| {
                into.copy_from_slice(from);
                true
            })
        }
        fn modules(&self) -> &[u64] {
            &[]
        }
        fn thread(&self) -> u64 {
            0
        }
    }

    /// Classes of six objects with a type each, and one of 60 objects with three. Objects
    /// lead to their type at 0x30, and all of a class to one more thing at 0x20.
    /// Only `alike` of the records have a table that others have too.
    fn split(classes: u64, alike: u64) -> Vec<(u64, u64, u64)> {
        let mut heap = vec![0; 0x20000];
        let mut put = |at: u64, word: u64| {
            let at = (at - HEAP) as usize;
            heap[at..at + 8].copy_from_slice(&word.to_le_bytes());
        };
        let record = |i: u64| HEAP + i * 0x20;
        for i in 0..classes + 3 {
            let own = i >= alike && i < classes;
            put(record(i), if own { RECORD + i * 8 } else { RECORD });
        }
        let mut objects = Vec::new();
        for n in 0..classes * 6 + 60 {
            let class = (n / 6).min(classes);
            let kind = if class < classes {
                class
            } else {
                classes + n % 3
            };
            let at = HEAP + 0x4000 + n * 0x40;
            put(at + 0x20, HEAP + 0x3000 + class * 8);
            // One of the many has been let go of.
            let gone = n == classes * 6;
            put(at + 0x30, if gone { 0 } else { record(kind) });
            objects.push((TABLE + class * 0x10, at));
        }
        let region = Region {
            start: HEAP,
            len: heap.len() as u64,
            writable: true,
            executable: false,
            private: true,
        };
        let heap = Heap(heap, [region]);
        with_types(&Moment::with_images(&heap, &[]), &objects, &|w| {
            (TABLE..HEAP).contains(&w)
        })
        .objects
    }

    #[test]
    fn a_class_that_stands_for_several_is_taken_apart() {
        let sizes = |classes, alike| {
            let all = split(classes, alike);
            let kinds = all.chunk_by(|a, b| (a.0, a.1) == (b.0, b.1));
            kinds
                .map(<[_]>::len)
                .filter(|&n| n != 6)
                .collect::<Vec<_>>()
        };
        assert_eq!(sizes(120, 120), [1, 19, 20, 20]);
        assert_eq!(sizes(120, 10), [1, 19, 20, 20]);
        assert_eq!(sizes(50, 50), [60], "too few to tell what a type is");
    }
}
