// Ported from fable-ext: crates/forzatech-bridge/src/vfs.rs @ fb986d3
//! A ready-made redirect policy: replace files by path suffix.
//!
//! [`SuffixRedirects`] is an immutable index from relative keys such as
//! `media\characters\hero.bin` to replacement files on disk. A game path matches a
//! key when the key equals the whole path or one of its `\`-separated suffixes;
//! the longest match wins. Matching ignores ASCII case, treats `/` and `\` alike
//! and strips `\\?\` and `\??\` prefixes.
//!
//! Lookup does not allocate: one right-to-left pass hashes every suffix of the
//! game's UTF-16 path, candidates are confirmed by a case-folded compare, and the
//! match carries a NUL-terminated wide path ready for the original open.
//!
//! [`SwappableRedirects`] holds the current index behind an [`ArcSwap`], so a
//! framework rebuilds the index off the hot path whenever its mounts change and
//! publishes it atomically. Which files to mount, stacking and cache files for
//! in-memory payloads stay in the framework.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use arc_swap::ArcSwap;

use super::{OpenRequest, RedirectPolicy, WidePath};

const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

/// Folds one UTF-16 unit for matching: ASCII lowercase and `/` to `\`.
#[inline]
fn fold_unit(c: u16) -> u16 {
    match c {
        0x2F => 0x5C,
        0x41..=0x5A => c + 0x20,
        _ => c,
    }
}

#[inline]
fn is_separator(c: u16) -> bool {
    c == 0x5C || c == 0x2F
}

/// Right-to-left FNV-1a over folded units, so every suffix hash falls out of one pass.
#[inline]
fn hash_step(h: u64, c: u16) -> u64 {
    let c = fold_unit(c);
    let h = (h ^ u64::from(c & 0xFF)).wrapping_mul(FNV_PRIME);
    (h ^ u64::from(c >> 8)).wrapping_mul(FNV_PRIME)
}

fn hash_key(key: &[u16]) -> u64 {
    key.iter().rev().fold(FNV_OFFSET, |h, &c| hash_step(h, c))
}

fn strip_long_path_prefix(path: &[u16]) -> &[u16] {
    // `\\?\` and `\??\` are both four units.
    const LONG: [u16; 4] = [0x5C, 0x5C, 0x3F, 0x5C];
    const NT: [u16; 4] = [0x5C, 0x3F, 0x3F, 0x5C];
    if path.starts_with(&LONG) || path.starts_with(&NT) {
        &path[4..]
    } else {
        path
    }
}

fn trim_wide(mut path: &[u16]) -> &[u16] {
    while let [first, rest @ ..] = path {
        if *first == 0x20 || *first == 0x09 {
            path = rest;
        } else {
            break;
        }
    }
    while let [rest @ .., last] = path {
        if *last == 0x20 || *last == 0x09 {
            path = rest;
        } else {
            break;
        }
    }
    path
}

fn path_to_wide_nul(path: &Path) -> Box<[u16]> {
    #[cfg(windows)]
    let mut wide: Vec<u16> = {
        use std::os::windows::ffi::OsStrExt;
        path.as_os_str().encode_wide().collect()
    };
    #[cfg(not(windows))]
    let mut wide: Vec<u16> = path.to_string_lossy().encode_utf16().collect();
    wide.push(0);
    wide.into_boxed_slice()
}

/// Normalizes a redirect key: trimmed, no leading separator, `\` separators, ASCII lowercase.
#[must_use]
pub fn normalize_key(key: &str) -> String {
    key.trim()
        .trim_start_matches(['/', '\\'])
        .replace('/', "\\")
        .to_ascii_lowercase()
}

/// One replacement file, precomputed for the hook path.
#[derive(Debug)]
pub struct RedirectTarget {
    /// Normalized key, as UTF-16.
    key_wide: Box<[u16]>,
    /// Replacement path, NUL-terminated UTF-16.
    disk_path_wide: Box<[u16]>,
    disk_path: PathBuf,
    hits: Arc<AtomicU64>,
}

impl RedirectTarget {
    /// The replacement path as a NUL-terminated wide string.
    #[must_use]
    pub fn wide_path(&self) -> WidePath<'_> {
        WidePath::from_nul_terminated(&self.disk_path_wide)
            .expect("disk_path_wide is NUL-terminated by construction")
    }

    /// The replacement path.
    #[must_use]
    pub fn disk_path(&self) -> &Path {
        &self.disk_path
    }
}

/// Immutable suffix index from normalized keys to replacement files.
#[derive(Debug, Default)]
pub struct SuffixRedirects {
    by_hash: HashMap<u64, Vec<RedirectTarget>>,
    counters: BTreeMap<String, Arc<AtomicU64>>,
}

impl SuffixRedirects {
    /// Builds an index from `(key, replacement path)` pairs. Keys are normalized
    /// with [`normalize_key`]; for a repeated key the last pair wins.
    ///
    /// Pass the index being replaced as `previous` to carry its hit counters over,
    /// so counts survive unmounting and remounting a key.
    #[must_use]
    pub fn build<I, K, P>(entries: I, previous: Option<&SuffixRedirects>) -> Self
    where
        I: IntoIterator<Item = (K, P)>,
        K: AsRef<str>,
        P: Into<PathBuf>,
    {
        let mut latest: BTreeMap<String, PathBuf> = BTreeMap::new();
        for (key, path) in entries {
            let key = normalize_key(key.as_ref());
            if !key.is_empty() {
                latest.insert(key, path.into());
            }
        }
        let mut counters = previous.map(|p| p.counters.clone()).unwrap_or_default();
        let mut by_hash: HashMap<u64, Vec<RedirectTarget>> = HashMap::new();
        for (key, disk_path) in latest {
            let key_wide: Box<[u16]> = key.encode_utf16().collect();
            let hits = counters
                .entry(key)
                .or_insert_with(|| Arc::new(AtomicU64::new(0)))
                .clone();
            by_hash
                .entry(hash_key(&key_wide))
                .or_default()
                .push(RedirectTarget {
                    key_wide,
                    disk_path_wide: path_to_wide_nul(&disk_path),
                    disk_path,
                    hits,
                });
        }
        Self { by_hash, counters }
    }

    /// Number of keys in the index.
    #[must_use]
    pub fn len(&self) -> usize {
        self.by_hash.values().map(Vec::len).sum()
    }

    /// `true` when the index has no keys.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_hash.is_empty()
    }

    /// Finds the longest key equal to `raw` or to one of its `\`-separated
    /// suffixes. Does not allocate and does not count a hit.
    #[must_use]
    pub fn lookup(&self, raw: &[u16]) -> Option<&RedirectTarget> {
        if self.by_hash.is_empty() {
            return None;
        }
        let path = strip_long_path_prefix(trim_wide(raw));
        let mut h = FNV_OFFSET;
        let mut best: Option<&RedirectTarget> = None;
        for i in (0..path.len()).rev() {
            h = hash_step(h, path[i]);
            let at_boundary = i == 0 || is_separator(path[i - 1]);
            if !at_boundary {
                continue;
            }
            let suffix = &path[i..];
            if let Some(candidates) = self.by_hash.get(&h) {
                if let Some(t) = candidates.iter().find(|t| {
                    t.key_wide.len() == suffix.len()
                        && t.key_wide
                            .iter()
                            .zip(suffix)
                            .all(|(&k, &c)| k == fold_unit(c))
                }) {
                    // Walking right to left, each later hit is a longer suffix.
                    best = Some(t);
                }
            }
        }
        best
    }

    /// [`Self::lookup`] for a `&str` path; allocates, so meant for tests and tools.
    #[must_use]
    pub fn lookup_str(&self, path: &str) -> Option<&Path> {
        let wide: Vec<u16> = path.encode_utf16().collect();
        self.lookup(&wide).map(RedirectTarget::disk_path)
    }

    /// How many opens of `key` were redirected (by [`SwappableRedirects`]).
    #[must_use]
    pub fn hit_count(&self, key: &str) -> u64 {
        self.counters
            .get(&normalize_key(key))
            .map_or(0, |c| c.load(Ordering::Relaxed))
    }

    /// Every hit counter, keyed by normalized key.
    #[must_use]
    pub fn hit_counts(&self) -> BTreeMap<String, u64> {
        self.counters
            .iter()
            .map(|(k, c)| (k.clone(), c.load(Ordering::Relaxed)))
            .collect()
    }
}

/// A [`RedirectPolicy`] serving the current [`SuffixRedirects`], replaceable at any time.
///
/// Readers in the detours never block: [`Self::publish`] swaps the index
/// atomically and an open already in flight finishes on the index it loaded.
///
/// Only opens that leave the file as it is are redirected. An open that may write to,
/// empty or delete the file ([`OpenAccess::may_change_file`](super::OpenAccess::may_change_file))
/// gets the game's own path, so the game never changes a mod's file.
#[derive(Debug, Default)]
pub struct SwappableRedirects {
    current: ArcSwap<SuffixRedirects>,
}

impl SwappableRedirects {
    /// Creates a policy with an empty index (every open passes through).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Replaces the index. Build it with the current one as `previous` (see
    /// [`Self::current`]) to keep hit counts.
    pub fn publish(&self, index: SuffixRedirects) {
        self.current.store(Arc::new(index));
    }

    /// The index being served now.
    #[must_use]
    pub fn current(&self) -> Arc<SuffixRedirects> {
        self.current.load_full()
    }
}

impl RedirectPolicy for SwappableRedirects {
    fn redirect(&self, request: &OpenRequest<'_>, open: &mut dyn FnMut(WidePath<'_>)) {
        if request.access().may_change_file() {
            return;
        }
        let index = self.current.load();
        if let Some(target) = index.lookup(request.path()) {
            target.hits.fetch_add(1, Ordering::Relaxed);
            open(target.wide_path());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::files::{OpenAccess, OpenApi};

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    fn index(pairs: &[(&str, &str)]) -> SuffixRedirects {
        SuffixRedirects::build(pairs.iter().copied(), None)
    }

    #[test]
    fn matches_whole_components_only() {
        let idx = index(&[("data/world/weather.bxml", "/m/weather.bxml")]);
        assert!(idx.lookup_str(r"C:\Game\Data\World\Weather.BXML").is_some());
        assert!(idx.lookup_str("data/world/weather.bxml").is_some());
        // `xdata\...` is not a component boundary.
        assert!(idx
            .lookup_str(r"C:\Game\xdata\world\weather.bxml")
            .is_none());
        assert!(idx.lookup_str(r"C:\Game\world\weather.bxml").is_none());
        assert!(idx.lookup_str("").is_none());
    }

    #[test]
    fn strips_long_path_prefixes_and_whitespace() {
        let idx = index(&[("media/a.modelbin", "/m/a.modelbin")]);
        for raw in [
            r"\\?\C:\Game\Media\A.modelbin",
            r"\??\C:\Game\Media\A.modelbin",
            "  C:/Game/media/a.modelbin ",
        ] {
            assert_eq!(
                idx.lookup_str(raw),
                Some(Path::new("/m/a.modelbin")),
                "{raw}"
            );
        }
    }

    #[test]
    fn longest_suffix_wins_and_last_duplicate_wins() {
        let idx = index(&[
            ("a.bin", "/m/short"),
            ("media/a.bin", "/m/old"),
            ("/Media\\A.BIN", "/m/long"),
        ]);
        assert_eq!(idx.len(), 2);
        assert_eq!(
            idx.lookup_str(r"C:\x\media\a.bin"),
            Some(Path::new("/m/long"))
        );
        assert_eq!(
            idx.lookup_str(r"C:\x\other\a.bin"),
            Some(Path::new("/m/short"))
        );
    }

    #[test]
    fn policy_redirects_counts_hits_and_keeps_counts_across_rebuilds() {
        let policy = SwappableRedirects::new();
        let raw = wide(r"D:\Game\media\characters\hero\BODY.modelbin");
        let req = OpenRequest::new(OpenApi::CreateFileW, &raw);

        let mut opened = Vec::new();
        policy.redirect(&req, &mut |p| opened.push(p.units().to_vec()));
        assert!(opened.is_empty(), "empty index passes through");

        policy.publish(SuffixRedirects::build(
            [("media/characters/hero/body.modelbin", "/m/body")],
            None,
        ));
        for _ in 0..3 {
            policy.redirect(&req, &mut |p| {
                assert_eq!(p.with_nul().last(), Some(&0));
                opened.push(p.units().to_vec());
            });
        }
        assert_eq!(opened.len(), 3);
        assert_eq!(opened[0], wide("/m/body"));
        let key = r"media\characters\hero\body.modelbin";
        assert_eq!(policy.current().hit_count(key), 3);

        // Unmount, then remount with a new file: the count carries over.
        let empty = SuffixRedirects::build(Vec::<(&str, &str)>::new(), Some(&policy.current()));
        policy.publish(empty);
        policy.redirect(&req, &mut |_| panic!("unmounted"));
        let remount = SuffixRedirects::build([(key, "/m/body2")], Some(&policy.current()));
        policy.publish(remount);
        policy.redirect(&req, &mut |p| assert_eq!(p.units(), wide("/m/body2")));
        assert_eq!(
            policy
                .current()
                .hit_count("MEDIA/characters/hero/body.modelbin"),
            4
        );
        assert_eq!(policy.current().hit_counts().get(key), Some(&4));
    }

    #[test]
    fn opens_that_may_change_the_file_get_the_games_own_path() {
        let policy = SwappableRedirects::new();
        policy.publish(SuffixRedirects::build([("data/user.ini", "/m/user")], None));
        let raw = wide(r"C:\Game\data\user.ini");
        let redirected = |desired_access, creation_disposition| {
            let request = OpenRequest::new(OpenApi::CreateFileW, &raw).with_access(OpenAccess {
                desired_access,
                creation_disposition,
            });
            let mut opened = false;
            policy.redirect(&request, &mut |_| opened = true);
            opened
        };
        for (access, disposition) in [
            (0x8000_0000, 3), // read an existing file
            (0x8000_0000, 4), // read, OPEN_ALWAYS
            (0x0000_0001, 3), // FILE_READ_DATA
            (0x0000_0080, 3), // FILE_READ_ATTRIBUTES
            (0, 3),           // does it exist?
        ] {
            assert!(redirected(access, disposition), "{access:#x}/{disposition}");
        }
        for (access, disposition) in [
            (0x4000_0000, 2), // write, CREATE_ALWAYS: would empty the mod's file
            (0xC000_0000, 3), // read and write
            (0x1000_0000, 3), // GENERIC_ALL
            (0x0200_0000, 3), // MAXIMUM_ALLOWED
            (0x0001_0000, 3), // DELETE
            (0x0004_0000, 3), // WRITE_DAC
            (0x0008_0000, 3), // WRITE_OWNER
            (0x0000_0100, 3), // FILE_WRITE_ATTRIBUTES
            (0x0000_0010, 3), // FILE_WRITE_EA
            (0x0000_0004, 3), // FILE_APPEND_DATA
            (0x8000_0000, 1), // CREATE_NEW
            (0x8000_0000, 2), // CREATE_ALWAYS
            (0x8000_0000, 5), // TRUNCATE_EXISTING
        ] {
            assert!(
                !redirected(access, disposition),
                "{access:#x}/{disposition}"
            );
        }
        assert_eq!(policy.current().hit_count("data/user.ini"), 5);
    }
}
