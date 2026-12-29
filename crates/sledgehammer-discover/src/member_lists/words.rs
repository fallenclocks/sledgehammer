//! Finds out with which function a program made its hashes, and which texts they stand for.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use super::held::{in_name, in_parallel, Held};
use super::slots::{fnv, Sieve};

/// Bytes of memory that are searched for texts at a time.
const PIECE: usize = 1 << 22;
/// Longest text that is tried.
const LONGEST: usize = 80;
/// Fewest hashes that a function has to explain.
const FEWEST: usize = 10;

type Function = fn(&[u8]) -> u64;

/// Functions that programs commonly use for names, with the bits of their result.
const FUNCTIONS: [(&str, u32, Function); 9] = [
    ("FNV-1a, 64 bits", 64, fnv),
    ("FNV-1, 64 bits", 64, |t| {
        t.iter().fold(0xCBF2_9CE4_8422_2325, |h, &b| {
            h.wrapping_mul(0x0100_0000_01B3) ^ u64::from(b)
        })
    }),
    ("FNV-1a", 32, |t| {
        let of = |h: u32, &b: &u8| (h ^ u32::from(b)).wrapping_mul(0x0100_0193);
        t.iter().fold(0x811C_9DC5, of).into()
    }),
    ("FNV-1", 32, |t| {
        let of = |h: u32, &b: &u8| h.wrapping_mul(0x0100_0193) ^ u32::from(b);
        t.iter().fold(0x811C_9DC5, of).into()
    }),
    ("Jenkins one at a time", 32, |t| {
        let mut h = t.iter().fold(0_u32, |h, &b| {
            let h = h.wrapping_add(b.into());
            let h = h.wrapping_add(h << 10);
            h ^ h >> 6
        });
        h = h.wrapping_add(h << 3);
        h ^= h >> 11;
        h.wrapping_add(h << 15).into()
    }),
    ("CRC-32", 32, |t| {
        let of = |h: u32, &b: &u8| {
            (0..8).fold(h ^ u32::from(b), |h, _| {
                h >> 1 ^ (0xEDB8_8320 & (h & 1).wrapping_neg())
            })
        };
        (!t.iter().fold(!0, of)).into()
    }),
    ("djb2", 32, |t| {
        let of = |h: u32, &b: &u8| h.wrapping_mul(33).wrapping_add(b.into());
        t.iter().fold(5381, of).into()
    }),
    ("sdbm", 32, |t| {
        let of = |h: u32, &b: &u8| h.wrapping_mul(65599).wrapping_add(b.into());
        t.iter().fold(0, of).into()
    }),
    ("MurmurHash3", 32, murmur3),
];

fn murmur3(text: &[u8]) -> u64 {
    let mix = |k: u32| (k.wrapping_mul(0xCC9E_2D51).rotate_left(15)).wrapping_mul(0x1B87_3593);
    let mut h = 0_u32;
    for part in text.chunks(4) {
        let mut word = [0; 4];
        word[..part.len()].copy_from_slice(part);
        h ^= mix(u32::from_le_bytes(word));
        if part.len() == 4 {
            h = h.rotate_left(13).wrapping_mul(5).wrapping_add(0xE654_6B64);
        }
    }
    h ^= text.len() as u32;
    h = (h ^ h >> 16).wrapping_mul(0x85EB_CA6B);
    h = (h ^ h >> 13).wrapping_mul(0xC2B2_AE35);
    (h ^ h >> 16).into()
}

/// Every text in the piece of `bytes` at `from` that could be a name.
fn texts(bytes: &[u8], from: usize) -> impl Iterator<Item = &str> {
    let end = from + PIECE;
    let mut at = from;
    if from > 0 {
        // The one that began before belongs to the piece before.
        at += (bytes[from - 1..].iter().position(|&b| !in_name(b))).unwrap_or(bytes.len());
    }
    std::iter::from_fn(move || loop {
        let start = at + bytes.get(at..)?.iter().position(|&b| in_name(b))?;
        if start >= end {
            return None;
        }
        let len = bytes[start..].iter().position(|&b| !in_name(b))?;
        at = start + len + 1;
        if (2..=LONGEST).contains(&len) {
            if let Ok(text) = std::str::from_utf8(&bytes[start..start + len]) {
                return Some(text);
            }
        }
    })
}

/// The names behind `hashes`, as far as a text of the program or one of `words` explains them.
/// A text that only stands there by chance can explain one too, so `tell` hears how many did
/// that for a function that is not the right one.
pub(super) fn names(
    held: &Held<'_>,
    words: &[String],
    hashes: &HashSet<u64>,
    bits: u32,
    tell: &dyn Fn(String),
) -> BTreeMap<u64, String> {
    // Each function takes the text as it is, or in lower case.
    let ways: Vec<(Function, bool)> = (FUNCTIONS.iter().filter(|f| f.1 == bits))
        .flat_map(|f| [(f.2, false), (f.2, true)])
        .collect();
    let sieve = Sieve::new(hashes.iter().copied());
    let explain = |text: &str, rank: u8, out: &mut BTreeSet<(usize, u64, u8, String)>| {
        for text in [Some(text), text.strip_prefix("m_")].into_iter().flatten() {
            let low = text.to_ascii_lowercase();
            for (w, (hash, lower)) in ways.iter().enumerate() {
                let hash = hash(if *lower {
                    low.as_bytes()
                } else {
                    text.as_bytes()
                });
                if sieve.may_hold(hash) && hashes.contains(&hash) {
                    out.insert((w, hash, rank, text.into()));
                }
            }
        }
    };
    let pieces: Vec<(usize, usize)> = (held.parts().iter().enumerate())
        .flat_map(|(p, part)| (0..part.bytes.len()).step_by(PIECE).map(move |at| (p, at)))
        .collect();
    let found = in_parallel(pieces.len(), |i| {
        let (part, at) = pieces[i];
        let part = &held.parts()[part];
        let mut out = BTreeSet::new();
        for text in texts(part.bytes, at) {
            explain(text, if part.program { 1 } else { 2 }, &mut out);
        }
        out
    });
    let mut all: BTreeSet<(usize, u64, u8, String)> = found.into_iter().flatten().collect();
    for word in words {
        explain(word.trim(), 0, &mut all);
    }

    let mut explained = vec![HashSet::new(); ways.len()];
    for (w, hash, ..) in &all {
        explained[*w].insert(*hash);
    }
    let count = |w: &usize| explained[*w].len();
    let mut order: Vec<usize> = (0..ways.len()).collect();
    order.sort_by_key(|w| std::cmp::Reverse(count(w)));
    let (best, by_chance) = (order[0], count(&order[order.len() / 2]));
    if count(&best) < FEWEST.max(by_chance * 3) {
        tell("no known function explains the hashes".into());
        return BTreeMap::new();
    }
    let function = FUNCTIONS.iter().filter(|f| f.1 == bits).nth(best / 2);
    tell(format!(
        "the hashes are {}{}: {} of {} have a text, about {by_chance} of them by chance",
        function.map_or("", |f| f.0),
        [", of the text in lower case", ""][usize::from(best % 2 == 0)],
        count(&best),
        hashes.len(),
    ));
    let mut texts: BTreeMap<u64, Vec<(u8, String)>> = BTreeMap::new();
    for (_, hash, rank, text) in all.into_iter().filter(|a| a.0 == best) {
        texts.entry(hash).or_default().push((rank, text));
    }
    // Where two texts explain a hash equally well, nobody can tell which one is meant.
    texts.retain(|_, t| t.len() == 1 || t[0].0 < t[1].0 || t[0].1.eq_ignore_ascii_case(&t[1].1));
    (texts.into_iter())
        .map(|(hash, mut t)| (hash, t.swap_remove(0).1))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::FUNCTIONS;

    #[test]
    fn functions_give_their_published_results() {
        let of = |name: &str, text: &str| {
            let function = FUNCTIONS.iter().find(|f| f.0 == name).expect("known");
            function.2(text.as_bytes())
        };
        assert_eq!(of("FNV-1a, 64 bits", "foobar"), 0x8594_4171_F739_67E8);
        assert_eq!(of("FNV-1, 64 bits", "foobar"), 0x340D_8765_A4DD_A9C2);
        assert_eq!(of("FNV-1a", "foobar"), 0xBF9C_F968);
        assert_eq!(of("FNV-1", "foobar"), 0x31F0_B262);
        assert_eq!(of("Jenkins one at a time", "a"), 0xCA2E_9442);
        assert_eq!(of("CRC-32", "123456789"), 0xCBF4_3926);
        assert_eq!(of("djb2", "a"), 5381 * 33 + 97);
        assert_eq!(of("sdbm", "ab"), 97 * 65599 + 98);
        assert_eq!(of("MurmurHash3", "hello"), 0x248B_FA47);
        assert_eq!(of("MurmurHash3", "test"), 0xBA6B_D213);
    }
}
