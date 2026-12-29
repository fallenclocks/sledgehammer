//! Where names stand in memory: pointers to a text, and hashes of one.

use std::collections::HashMap;

use super::held::{in_parallel, is_printed, Held, LONGEST_TEXT};

/// Finds out fast that a number is not in a set, which is nearly always so.
pub(super) struct Sieve(Vec<u64>);

impl Sieve {
    const BITS: u32 = 24;

    pub(super) fn new(of: impl Iterator<Item = u64>) -> Self {
        let mut sieve = Self(vec![0; 1 << (Self::BITS - 6)]);
        for x in of {
            let (word, bit) = Self::at(x);
            sieve.0[word] |= bit;
        }
        sieve
    }

    const fn at(x: u64) -> (usize, u64) {
        let h = x.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> (64 - Self::BITS);
        ((h >> 6) as usize, 1 << (h & 63))
    }

    pub(super) fn may_hold(&self, x: u64) -> bool {
        let (word, bit) = Self::at(x);
        self.0[word] & bit != 0
    }
}

/// The 64-bit FNV-1a hash of `text`.
pub(super) fn fnv(text: &[u8]) -> u64 {
    text.iter().fold(0xCBF2_9CE4_8422_2325, |h, &b| {
        (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01B3)
    })
}

/// Every text in `bytes` that ends with a zero and could be a name.
fn texts(bytes: &[u8]) -> impl Iterator<Item = &str> {
    let mut at = 0;
    std::iter::from_fn(move || loop {
        let from = at + bytes.get(at..)?.iter().position(|&b| is_printed(b))?;
        let len = bytes[from..].iter().position(|&b| !is_printed(b))?;
        at = from + len + 1;
        if (2..=LONGEST_TEXT).contains(&len) && bytes[from + len] == 0 {
            if let Ok(text) = std::str::from_utf8(&bytes[from..from + len]) {
                return Some(text);
            }
        }
    })
}

/// Names by their hash. Only the program's own texts are in it.
pub(super) struct Hashes<'b> {
    names: HashMap<u64, &'b str>,
    sieve: Sieve,
}

impl<'b> Hashes<'b> {
    fn new(held: &Held<'b>) -> Self {
        let parts = held.parts();
        let mut names = HashMap::new();
        let of_parts = in_parallel(parts.len(), |i| {
            let bytes = if parts[i].program {
                parts[i].bytes
            } else {
                &[]
            };
            texts(bytes)
                .map(|t| (fnv(t.as_bytes()), t))
                .collect::<Vec<_>>()
        });
        for (hash, text) in of_parts.into_iter().flatten() {
            // Smaller numbers are taken for pointers.
            if hash >> 47 != 0 {
                names.entry(hash).or_insert(text);
            }
        }
        let sieve = Sieve::new(names.keys().copied());
        Self { names, sieve }
    }

    fn get(&self, hash: u64) -> Option<&'b str> {
        if !self.sieve.may_hold(hash) {
            return None;
        }
        self.names.get(&hash).copied()
    }
}

/// Memory with its names and pointers marked.
pub(super) struct Slots<'h, 'b> {
    pub held: &'h Held<'b>,
    hashes: Hashes<'b>,
    /// For each part, a bit for every word that is a name.
    names: Vec<Vec<u64>>,
    /// The same for every other word that points to a word in memory.
    pointers: Vec<Vec<u64>>,
}

impl<'h, 'b> Slots<'h, 'b> {
    /// Marks everything in `held`.
    pub(super) fn new(held: &'h Held<'b>) -> Self {
        let hashes = Hashes::new(held);
        let found = held.scan(|part, words| {
            let p = &held.parts()[part];
            let (mut names, mut pointers) = (Vec::new(), Vec::new());
            for i in words {
                let x = p.at(i);
                if x >> 47 != 0 {
                    if hashes.get(x).is_some() {
                        names.push(i);
                    }
                } else if held.find(x).is_some() {
                    if held.text(x).is_some() {
                        names.push(i);
                    } else if x.is_multiple_of(8) {
                        pointers.push(i);
                    }
                }
            }
            (part, names, pointers)
        });
        let empty = || -> Vec<Vec<u64>> {
            (held.parts().iter())
                .map(|p| vec![0; (p.bytes.len() / 8).div_ceil(64)])
                .collect()
        };
        let (mut names, mut pointers) = (empty(), empty());
        for (part, of_names, of_pointers) in found {
            for (bits, found) in [(&mut names, of_names), (&mut pointers, of_pointers)] {
                for i in found {
                    bits[part][i / 64] |= 1 << (i % 64);
                }
            }
        }
        Self {
            held,
            hashes,
            names,
            pointers,
        }
    }

    /// Addresses of all words that are names.
    pub(super) fn all(&self) -> Vec<u64> {
        self.marked(&self.names)
            .map(|(part, i)| self.held.parts()[part].start + i as u64 * 8)
            .collect()
    }

    fn marked<'a>(&'a self, bits: &'a [Vec<u64>]) -> impl Iterator<Item = (usize, usize)> + 'a {
        bits.iter().enumerate().flat_map(|(part, words)| {
            words.iter().enumerate().flat_map(move |(w, &bits)| {
                (0..64)
                    .filter(move |b| bits >> b & 1 != 0)
                    .map(move |b| (part, w * 64 + b))
            })
        })
    }

    /// Stretches of four or more pointers, one behind the other: address and length.
    pub(super) fn pointer_runs(&self) -> Vec<(u64, usize)> {
        let mut out = Vec::new();
        let mut run = (0, 0, 0);
        let mut end = |(part, from, len): (usize, usize, usize)| {
            if len >= 4 {
                out.push((self.held.parts()[part].start + from as u64 * 8, len));
            }
        };
        for (part, i) in self.marked(&self.pointers) {
            if (part, i) == (run.0, run.1 + run.2) {
                run.2 += 1;
            } else {
                end(run);
                run = (part, i, 1);
            }
        }
        end(run);
        out
    }

    /// Whether the word at `address` is a name.
    pub(super) fn is_name(&self, address: u64) -> bool {
        self.held.find(address).is_some_and(|(part, into)| {
            let i = into / 8;
            into.is_multiple_of(8)
                && self.names[part]
                    .get(i / 64)
                    .is_some_and(|w| w >> (i % 64) & 1 != 0)
        })
    }

    /// Whether `word` is the hash of a known text.
    pub(super) fn is_hash(&self, word: u64) -> bool {
        self.hashes.get(word).is_some()
    }

    /// The name at `address`: a pointer to it, its hash, or a short text in place, as
    /// `std::string` keeps it.
    pub(super) fn name(&self, address: u64) -> Option<&'b str> {
        let word = self.held.word(address)?;
        let named = if word >> 47 != 0 {
            self.hashes.get(word)
        } else {
            self.held.text(word)
        };
        let short = |at| self.held.text(at).filter(|t| t.len() >= 3);
        named
            .or_else(|| short(address))
            .or_else(|| short(address + 1))
    }

    /// The same, when it can be the name of a member. A hash that has a text is one whatever
    /// the text looks like.
    pub(super) fn member(&self, address: u64) -> Option<&'b str> {
        let is_hash = self.held.word(address)? >> 47 != 0;
        let plain = |n: &&str| n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
        self.name(address).filter(|n| is_hash || plain(n))
    }

    /// The same, for an entry of a list. Names such as `x` and `y` are common there, but a
    /// letter with a zero behind it is nothing to recognise a list by.
    pub(super) fn listed(&self, address: u64) -> Option<&'b str> {
        let letter = || {
            let bytes = self.held.from(self.held.word(address)?)?.get(..2)?;
            let named = bytes[0].is_ascii_alphabetic() && bytes[1] == 0;
            named.then(|| std::str::from_utf8(&bytes[..1]).ok())?
        };
        self.member(address).or_else(letter)
    }

    /// The name of a type, once it is known that one stands here.
    pub(super) fn of_type(&self, address: u64) -> Option<&'b str> {
        let long = || self.held.long_text(self.held.word(address)?);
        self.name(address).or_else(long)
    }
}
