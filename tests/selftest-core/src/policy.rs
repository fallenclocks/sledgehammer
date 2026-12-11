//! The test core's file redirect policy: one known redirect, and a count of the game's
//! own opens.

use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use sledgehammer_io::files::{OpenRequest, RedirectPolicy, SuffixRedirects, WidePath};

/// Fixture folder for the redirect case, relative to the Sledgehammer root.
pub const REDIRECT_DIR: &str = "_selftest/redirect";
/// The file the core opens.
pub const ORIGINAL_FILE: &str = "original.txt";
/// The file the hook must give it instead.
pub const REDIRECTED_FILE: &str = "redirected.txt";
/// What [`ORIGINAL_FILE`] holds.
pub const ORIGINAL_TEXT: &str = "original";
/// What [`REDIRECTED_FILE`] holds.
pub const REDIRECTED_TEXT: &str = "redirected";

/// Folds one UTF-16 unit for matching: ASCII lowercase and `/` to `\`.
fn fold(c: u16) -> u16 {
    match c {
        0x2F => 0x5C,
        0x41..=0x5A => c + 0x20,
        _ => c,
    }
}

/// `true` when `haystack` contains `needle` (already folded), ignoring ASCII case and
/// separator style. Doesn't allocate.
fn contains_folded(haystack: &[u16], needle: &[u16]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return needle.is_empty();
    }
    haystack
        .windows(needle.len())
        .any(|w| w.iter().zip(needle).all(|(&h, &n)| fold(h) == n))
}

/// Redirects `<root>\_selftest\redirect\original.txt` to `redirected.txt` next to it,
/// and counts every other open outside the root folder as one of the game's.
#[derive(Debug)]
pub struct SelftestRedirects {
    index: SuffixRedirects,
    /// `\<root folder name>\`, folded.
    own_folder: Vec<u16>,
    game_opens: AtomicU64,
    redirected: AtomicU64,
}

impl SelftestRedirects {
    /// A policy for the Sledgehammer root folder `root`.
    #[must_use]
    pub fn new(root: &Path) -> Self {
        let dir = root.join(REDIRECT_DIR);
        let root_name = root
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let key = format!(
            "{root_name}/{REDIRECT_DIR}/{ORIGINAL_FILE}",
            root_name = root_name
        );
        let own_folder = format!("\\{root_name}\\")
            .encode_utf16()
            .map(fold)
            .collect();
        Self {
            index: SuffixRedirects::build([(key, dir.join(REDIRECTED_FILE))], None),
            own_folder,
            game_opens: AtomicU64::new(0),
            redirected: AtomicU64::new(0),
        }
    }

    /// Opens of files outside the root folder seen so far.
    #[must_use]
    pub fn game_opens(&self) -> u64 {
        self.game_opens.load(Ordering::Relaxed)
    }

    /// Opens this policy redirected.
    #[must_use]
    pub fn redirected(&self) -> u64 {
        self.redirected.load(Ordering::Relaxed)
    }

    /// Writes the two fixture files the redirect case reads.
    ///
    /// # Errors
    ///
    /// Any I/O error creating the folder or the files.
    pub fn write_fixtures(root: &Path) -> std::io::Result<()> {
        let dir = root.join(REDIRECT_DIR);
        std::fs::create_dir_all(&dir)?;
        std::fs::write(dir.join(ORIGINAL_FILE), ORIGINAL_TEXT)?;
        std::fs::write(dir.join(REDIRECTED_FILE), REDIRECTED_TEXT)
    }
}

impl RedirectPolicy for SelftestRedirects {
    fn redirect(&self, request: &OpenRequest<'_>, open: &mut dyn FnMut(WidePath<'_>)) {
        if let Some(target) = self.index.lookup(request.path()) {
            self.redirected.fetch_add(1, Ordering::Relaxed);
            open(target.wide_path());
        } else if !contains_folded(request.path(), &self.own_folder) {
            self.game_opens.fetch_add(1, Ordering::Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sledgehammer_io::files::OpenApi;

    fn offer(policy: &SelftestRedirects, path: &str) -> Option<String> {
        let wide: Vec<u16> = path.encode_utf16().collect();
        let mut got = None;
        policy.redirect(&OpenRequest::new(OpenApi::CreateFileW, &wide), &mut |p| {
            got = Some(String::from_utf16_lossy(p.units()));
        });
        got
    }

    #[test]
    fn redirects_only_the_fixture_and_counts_game_opens() {
        let root = Path::new("C:/Games/Game/Sledgehammer");
        let policy = SelftestRedirects::new(root);
        let target = offer(
            &policy,
            r"C:\Games\Game\SLEDGEHAMMER\_selftest\redirect\Original.txt",
        )
        .expect("the fixture is redirected");
        assert!(target.ends_with("redirected.txt"), "{target}");
        assert_eq!(policy.redirected(), 1);

        assert_eq!(offer(&policy, r"C:\Games\Game\data\level.pak"), None);
        assert_eq!(offer(&policy, "shaders/cache.bin"), None);
        // The core's own files are not the game's.
        assert_eq!(
            offer(
                &policy,
                r"C:\Games\Game\Sledgehammer\_runtime\selftest\results.jsonl"
            ),
            None
        );
        assert_eq!(policy.game_opens(), 2);
    }

    #[test]
    fn fixtures_are_written() {
        let dir = tempfile::tempdir().unwrap();
        SelftestRedirects::write_fixtures(dir.path()).unwrap();
        let read = |f: &str| std::fs::read_to_string(dir.path().join(REDIRECT_DIR).join(f));
        assert_eq!(read(ORIGINAL_FILE).unwrap(), ORIGINAL_TEXT);
        assert_eq!(read(REDIRECTED_FILE).unwrap(), REDIRECTED_TEXT);
    }

    #[test]
    fn folded_search() {
        let w = |s: &str| s.encode_utf16().collect::<Vec<u16>>();
        let needle: Vec<u16> = w("\\sh\\").into_iter().map(fold).collect();
        assert!(contains_folded(&w("C:/x/SH/y"), &needle));
        assert!(!contains_folded(&w("C:/x/SHY/y"), &needle));
        assert!(!contains_folded(&w("sh"), &needle));
    }
}
