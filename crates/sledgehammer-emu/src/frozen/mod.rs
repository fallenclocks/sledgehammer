//! Calling a running game's functions in a frozen copy of its memory.
//!
//! The copy holds everything the game knew at one moment: the player, the world, every
//! table and pointer. A function called in it finds what it would find in the game, and
//! what it writes goes to private pages that are thrown away after the call. So every
//! function of a game can be tried in seconds, with nothing but one still screen of the
//! real game, and none of it can change, crash or save anything.
//!
//! - [`Source`] is where the memory comes from, [`World`] the frozen moment with its
//!   program image and functions.
//! - [`Runner`] calls one function in it.
//! - [`survey`] finds the numbers a player sees on the screen, and the objects.
//! - [`hunt`] calls everything and tells which functions add to those numbers, subtract
//!   from them or set them.
//! - [`effects`] calls everything on things of known kinds and tells which of their values
//!   each function changes.
//!
//! What comes out are leads. That a function changes health in the copy is strong
//! evidence of what it does, and still not a test in the game.

pub mod disk;
pub mod effects;
mod float;
mod handed;
pub mod hunt;
mod library;
mod run;
pub mod saves;
mod space;
pub mod survey;
pub mod types;
mod world;

use std::hash::{BuildHasherDefault, Hasher};

pub use run::{Args, End, Outcome, Runner};
pub use space::Space;
pub use world::{Function, Page, Region, Source, World, PAGE};

/// Hashes addresses. They come from the game's memory, but a crafted set of them would only
/// slow this tool down.
#[derive(Default, Clone)]
pub(crate) struct AddressHasher(u64);

impl Hasher for AddressHasher {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.write_u64(u64::from(b));
        }
    }
    fn write_u32(&mut self, x: u32) {
        self.write_u64(u64::from(x));
    }
    fn write_usize(&mut self, x: usize) {
        self.write_u64(x as u64);
    }
    fn write_u64(&mut self, x: u64) {
        let h = (self.0.rotate_left(5) ^ x).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        self.0 = h ^ h >> 32;
    }
}

pub(crate) type FastMap<K, V> = std::collections::HashMap<K, V, BuildHasherDefault<AddressHasher>>;
pub(crate) type FastSet<K> = std::collections::HashSet<K, BuildHasherDefault<AddressHasher>>;

/// Runs `job` for `0..count` on every core and returns the results in order. A job that
/// returns `None` leaves its place empty.
pub(crate) fn in_parallel<T: Send, S>(
    count: usize,
    chunk: usize,
    start: impl Fn() -> S + Sync,
    job: impl Fn(&mut S, usize) -> T + Sync,
) -> Vec<T> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let workers = std::thread::available_parallelism().map_or(1, usize::from);
    let next = AtomicUsize::new(0);
    let mut parts: Vec<(usize, Vec<T>)> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..workers.min(count.div_ceil(chunk)))
            .map(|_| {
                scope.spawn(|| {
                    let mut state = start();
                    let mut parts = Vec::new();
                    loop {
                        let from = next.fetch_add(chunk, Ordering::Relaxed);
                        if from >= count {
                            return parts;
                        }
                        let to = (from + chunk).min(count);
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
    parts.sort_unstable_by_key(|p| p.0);
    parts.into_iter().flat_map(|p| p.1).collect()
}
