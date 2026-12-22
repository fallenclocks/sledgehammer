//! Co-hosted companion core list for [`crate::ProxyConfig`] (`S-11`).
//!
//! A framework's proxy DLL (`version.dll`, `winhttp.dll` or `dinput8.dll`) normally loads
//! one core DLL (for example `FableExtMods/_bin/fablex_core.dll`). During development it
//! is often necessary to run a second core in the same process — most notably Sledgehammer's
//! recorder (`Sledgehammer/_bin/sledgehammer_core.dll`) alongside a framework core so
//! action marks (`sledgehammer.action-marks/1`) and a `.shtrace` share one process and one
//! `QueryPerformanceCounter` clock.
//!
//! A companion loads outside the framework core's safety gate and mod checks, so
//! [`ProxyConfig::companion_cores`] decides at build time whether a proxy honours the list
//! at all. It is off in [`ProxyConfig::FABLEX`], which ships to players, and on in
//! [`ProxyConfig::SLEDGEHAMMER_DEFAULT`].
//!
//! Where it is on, companions are configured outside the binary:
//!
//! - A `sledgehammer-companions.txt` file next to the game EXE or proxy DLL (one entry per
//!   line; `#` starts a comment).
//! - The `SLEDGEHAMMER_COMPANION_CORES` environment variable (semicolon-separated entries).
//!
//! Each entry is `<dll_path>` (defaulting to bootstrap symbol `sledgehammer_bootstrap`),
//! `<dll_path>|<bootstrap_symbol>`, or `<dll_path>|-` (load without calling a bootstrap
//! export). Paths are relative to the game EXE's folder (then the proxy's folder) or
//! absolute.

use std::collections::HashSet;
use std::path::{Component, Path};

use crate::config::ProxyConfig;

/// Environment variable listing semicolon-separated companion core DLLs to load alongside
/// the proxy's primary core.
pub const COMPANION_CORES_ENV: &str = "SLEDGEHAMMER_COMPANION_CORES";

/// Optional line-delimited companion list file checked next to the game EXE and proxy DLL.
pub const COMPANION_CORES_FILE: &str = "sledgehammer-companions.txt";

/// Default C bootstrap export invoked on a companion core when no explicit symbol is given.
pub const DEFAULT_COMPANION_SYMBOL: &str = "sledgehammer_bootstrap";

/// Upper bound on companion cores loaded in one process.
pub const MAX_COMPANION_CORES: usize = 16;

/// One validated companion core DLL entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompanionSpec {
    /// Relative or absolute path to the companion DLL (always ends in `.dll`).
    pub dll_path: String,
    /// Optional `extern "C" fn() -> i32` bootstrap export to call after `LoadLibraryW`.
    pub bootstrap_symbol: Option<String>,
}

fn normalize_key(path: &str) -> String {
    let mut s = path.trim().replace('/', "\\").to_ascii_lowercase();
    while let Some(stripped) = s.strip_prefix(".\\") {
        s = stripped.to_owned();
    }
    s
}

fn has_parent_traversal(path: &str) -> bool {
    let p = Path::new(path);
    if p.is_absolute() {
        return false;
    }
    // Check both Windows and Unix separators so relative `..\foo.dll` is rejected on Linux too.
    if path.split(['\\', '/']).any(|seg| seg == "..") {
        return true;
    }
    p.components().any(|c| matches!(c, Component::ParentDir))
}

/// Parses a single companion entry (`<dll_path>`, `<dll_path>|<symbol>`, or `<dll_path>|-`).
///
/// Returns `None` for comments, empty entries, non-`.dll` paths, relative `..` traversal,
/// or malformed bootstrap symbol names.
#[must_use]
pub fn parse_companion_entry(raw: &str) -> Option<CompanionSpec> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    let (raw_path, raw_sym) = match trimmed.split_once('|') {
        Some((p, s)) => (p.trim(), Some(s.trim())),
        None => (trimmed, None),
    };
    if raw_path.is_empty()
        || raw_path.contains('\0')
        || !raw_path.to_ascii_lowercase().ends_with(".dll")
        || has_parent_traversal(raw_path)
    {
        return None;
    }
    let bootstrap_symbol = match raw_sym {
        None => Some(DEFAULT_COMPANION_SYMBOL.to_owned()),
        Some("") | Some("-") => None,
        Some(sym) => {
            if !sym.is_ascii() || sym.contains('\0') || sym.chars().any(char::is_whitespace) {
                return None;
            }
            Some(sym.to_owned())
        }
    };
    Some(CompanionSpec {
        dll_path: raw_path.to_owned(),
        bootstrap_symbol,
    })
}

/// Parses a `sledgehammer-companions.txt` file (one entry per line).
#[must_use]
pub fn parse_companion_list(text: &str) -> Vec<CompanionSpec> {
    let mut out = Vec::new();
    for line in text.lines() {
        // Strip UTF-8 BOM if present on the first line.
        let clean = line.trim_start_matches('\u{feff}');
        if let Some(spec) = parse_companion_entry(clean) {
            out.push(spec);
        }
    }
    out
}

/// Parses the `SLEDGEHAMMER_COMPANION_CORES` environment variable (`;`-separated).
#[must_use]
pub fn parse_companion_env(raw: &str) -> Vec<CompanionSpec> {
    raw.split(';').filter_map(parse_companion_entry).collect()
}

/// Companion cores `config`'s proxy should load: none when
/// [`ProxyConfig::companion_cores`] is off, otherwise what [`discover_companions`] finds.
#[must_use]
pub fn companions_for(
    config: &ProxyConfig,
    exe_dir: Option<&Path>,
    proxy_dir: Option<&Path>,
    env_val: Option<&str>,
) -> Vec<CompanionSpec> {
    if !config.companion_cores {
        return Vec::new();
    }
    discover_companions(exe_dir, proxy_dir, env_val, config.core_dll)
}

/// Discovers companion cores from `sledgehammer-companions.txt` in `exe_dir` / `proxy_dir`
/// and from `env_val`, deduplicating entries and excluding `primary_core_dll`.
#[must_use]
pub fn discover_companions(
    exe_dir: Option<&Path>,
    proxy_dir: Option<&Path>,
    env_val: Option<&str>,
    primary_core_dll: &str,
) -> Vec<CompanionSpec> {
    let mut seen: HashSet<String> = HashSet::new();
    seen.insert(normalize_key(primary_core_dll));

    let mut out = Vec::new();
    let mut push_unique = |spec: CompanionSpec| {
        if out.len() >= MAX_COMPANION_CORES {
            return;
        }
        let key = normalize_key(&spec.dll_path);
        if seen.insert(key) {
            out.push(spec);
        }
    };

    let mut dirs: Vec<&Path> = Vec::with_capacity(2);
    if let Some(d) = exe_dir {
        dirs.push(d);
    }
    if let Some(d) = proxy_dir {
        if !dirs.contains(&d) {
            dirs.push(d);
        }
    }
    for dir in dirs {
        let path = dir.join(COMPANION_CORES_FILE);
        if let Ok(text) = std::fs::read_to_string(&path) {
            for spec in parse_companion_list(&text) {
                push_unique(spec);
            }
        }
    }
    if let Some(raw) = env_val {
        for spec in parse_companion_env(raw) {
            push_unique(spec);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_default_explicit_and_load_only_entries() {
        assert_eq!(
            parse_companion_entry("Sledgehammer/_bin/sledgehammer_core.dll"),
            Some(CompanionSpec {
                dll_path: "Sledgehammer/_bin/sledgehammer_core.dll".into(),
                bootstrap_symbol: Some("sledgehammer_bootstrap".into()),
            })
        );
        assert_eq!(
            parse_companion_entry("  mods/marks.dll | cohost_marks_bootstrap "),
            Some(CompanionSpec {
                dll_path: "mods/marks.dll".into(),
                bootstrap_symbol: Some("cohost_marks_bootstrap".into()),
            })
        );
        assert_eq!(
            parse_companion_entry("mods/passive.dll|-"),
            Some(CompanionSpec {
                dll_path: "mods/passive.dll".into(),
                bootstrap_symbol: None,
            })
        );
        assert_eq!(
            parse_companion_entry("mods/passive.dll|"),
            Some(CompanionSpec {
                dll_path: "mods/passive.dll".into(),
                bootstrap_symbol: None,
            })
        );
    }

    #[test]
    fn rejects_invalid_or_unsafe_entries() {
        assert_eq!(parse_companion_entry(""), None);
        assert_eq!(parse_companion_entry("# comment"), None);
        assert_eq!(parse_companion_entry("not_a_dll.exe"), None);
        assert_eq!(parse_companion_entry("../escape.dll"), None);
        assert_eq!(parse_companion_entry("sub\\..\\escape.dll"), None);
        assert_eq!(parse_companion_entry("good.dll|bad symbol"), None);
        assert_eq!(parse_companion_entry("good.dll|bad\0sym"), None);
    }

    #[test]
    fn discovers_dedups_and_skips_primary_core() {
        let dir = std::env::temp_dir().join(format!("sh_proxy_companions_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join(COMPANION_CORES_FILE),
            "\u{feff}# Co-hosted recorder\n\
             FableExtMods\\_bin\\fablex_core.dll|fablex_bootstrap\n\
             Sledgehammer/_bin/sledgehammer_core.dll\n\
             ./Sledgehammer\\_bin\\sledgehammer_core.dll\n",
        )
        .unwrap();

        let env = "Sledgehammer/_bin/sledgehammer_core.dll;extra/marks.dll|marks_init";
        let found = discover_companions(
            Some(&dir),
            Some(&dir),
            Some(env),
            "FableExtMods/_bin/fablex_core.dll",
        );
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(
            found,
            vec![
                CompanionSpec {
                    dll_path: "Sledgehammer/_bin/sledgehammer_core.dll".into(),
                    bootstrap_symbol: Some("sledgehammer_bootstrap".into()),
                },
                CompanionSpec {
                    dll_path: "extra/marks.dll".into(),
                    bootstrap_symbol: Some("marks_init".into()),
                },
            ]
        );
    }

    #[test]
    fn switched_off_config_ignores_the_file_and_the_variable() {
        let dir =
            std::env::temp_dir().join(format!("sh_proxy_companions_off_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(COMPANION_CORES_FILE), "from_file.dll\n").unwrap();
        let load = |config: ProxyConfig| {
            companions_for(&config, Some(&dir), Some(&dir), Some("from_env.dll")).len()
        };

        let shipped = load(ProxyConfig::FABLEX);
        let switched_on = load(ProxyConfig::FABLEX.with_companion_cores(true));
        let own = load(ProxyConfig::SLEDGEHAMMER_DEFAULT);
        let own_off = load(ProxyConfig::SLEDGEHAMMER_DEFAULT.with_companion_cores(false));
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!((shipped, switched_on, own, own_off), (0, 2, 2, 0));
    }
}
