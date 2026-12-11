// Ported from fable-ext: crates/forzatech-bridge/src/build_id.rs @ fb986d3
//
//! Game build identity: PE file version, SHA-256 of the EXE and Steam build ID.
//!
//! Everything here is plain file parsing, so it is unit-tested on any OS. The staged boot
//! calls [`probe_build_identity`] once in Stage 0 and hands the result to the framework,
//! which may key its address table on [`GameBuild::exe_sha256`] and its version-range
//! checks on [`gating_build_string`].
//!
//! Hashing a large game EXE takes a moment, so the result is cached in
//! [`BUILD_IDENTITY_CACHE_FILE`] inside a cache folder the framework chooses, keyed by the
//! EXE's path, size and modified time.

use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// `VS_FIXEDFILEINFO.dwSignature`.
const VS_FFI_SIGNATURE: u32 = 0xFEEF_04BD;

/// File name of the build identity cache inside the framework's cache folder.
pub const BUILD_IDENTITY_CACHE_FILE: &str = "build_identity.json";

/// The identifying facts of a game build.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GameBuild {
    /// Steam app ID (`0` when the game isn't a Steam install).
    pub steam_app_id: u32,
    /// Steam depot build ID, which changes with every Steam update (`0` when unknown).
    pub steam_build_id: u64,
    /// PE file version, such as `"1.2.3.4"` (empty when the EXE has no version resource).
    pub exe_version: String,
    /// Lowercase hex SHA-256 of the game EXE.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exe_sha256: Option<String>,
}

/// A probed [`GameBuild`] and where each part of it came from, for logs and crash reports.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildIdentity {
    /// The identity itself.
    pub info: GameBuild,
    /// Absolute path of the executable that was probed.
    pub exe_path: Option<PathBuf>,
    /// Steam `appmanifest_<appid>.acf` the Steam IDs were read from, if any.
    pub appmanifest: Option<PathBuf>,
    /// `true` when the PE `VERSIONINFO` resource was found (otherwise `exe_version` is empty).
    pub has_file_version: bool,
    /// `true` when the SHA-256 came from the on-disk cache rather than a fresh hash.
    pub hash_from_cache: bool,
}

impl BuildIdentity {
    /// Returns `true` when nothing identifying was found (no version, hash or Steam build).
    #[must_use]
    pub fn is_unknown(&self) -> bool {
        !self.has_file_version && self.info.exe_sha256.is_none() && self.info.steam_build_id == 0
    }
}

/// Returns the build string a framework should check mod version ranges against.
///
/// Mod authors write ranges against the game's file version. When no file version is
/// known, `None` turns build checks off: the Steam build ID is a different number space
/// (comparing `16543210.0.0` against a file-version range would fail every bounded range),
/// so it is logged but never used for range checks.
#[must_use]
pub fn gating_build_string(info: &GameBuild) -> Option<String> {
    let version = info.exe_version.trim();
    (!version.is_empty()).then(|| version.to_owned())
}

/// Probes `exe_path` (file version, SHA-256, Steam app manifest), using and refreshing the
/// cache in `cache_dir` when given.
///
/// Never fails: anything that cannot be read is left empty (`steam_*` zero, `exe_version`
/// empty, `exe_sha256` `None`).
#[must_use]
pub fn probe_build_identity(exe_path: &Path, cache_dir: Option<&Path>) -> BuildIdentity {
    let mut identity = BuildIdentity {
        info: GameBuild {
            steam_app_id: 0,
            steam_build_id: 0,
            exe_version: String::new(),
            exe_sha256: None,
        },
        exe_path: Some(exe_path.to_path_buf()),
        ..BuildIdentity::default()
    };

    let stamp = file_stamp(exe_path);
    let cached = cache_dir
        .zip(stamp.as_ref())
        .and_then(|(dir, stamp)| read_cache(dir, exe_path, stamp));

    if let Some(hit) = cached {
        identity.info.exe_sha256 = Some(hit.sha256);
        identity.info.exe_version = hit.exe_version.clone();
        identity.has_file_version = !hit.exe_version.is_empty();
        identity.hash_from_cache = true;
    } else {
        if let Ok(Some(v)) = read_file_version_from_path(exe_path) {
            identity.info.exe_version = v;
            identity.has_file_version = true;
        }
        identity.info.exe_sha256 = sha256_file_hex(exe_path).ok();
        if let (Some(dir), Some(stamp), Some(hash)) =
            (cache_dir, stamp.as_ref(), identity.info.exe_sha256.as_ref())
        {
            write_cache(dir, exe_path, stamp, hash, &identity.info.exe_version);
        }
    }

    if let Some((manifest_path, manifest)) = find_steam_appmanifest(exe_path) {
        identity.info.steam_app_id = manifest.app_id;
        identity.info.steam_build_id = manifest.build_id;
        identity.appmanifest = Some(manifest_path);
    } else if let Some(app_id) = steam_app_id_from_env() {
        identity.info.steam_app_id = app_id;
    }

    identity
}

/// Probes the current process executable. See [`probe_build_identity`].
#[must_use]
pub fn probe_current_process(cache_dir: Option<&Path>) -> BuildIdentity {
    match std::env::current_exe() {
        Ok(exe) => probe_build_identity(&exe, cache_dir),
        Err(_) => BuildIdentity::default(),
    }
}

/// Lowercase hex SHA-256 of a file, streamed in 1 MiB chunks.
pub fn sha256_file_hex(path: &Path) -> io::Result<String> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(to_hex(&hasher.finalize()))
}

fn to_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Reads the PE `VERSIONINFO` file version of `path` as `"major.minor.build.revision"`.
///
/// Only the head of the file is needed in practice, but resources usually sit near the end,
/// so the whole file is read. Returns `Ok(None)` when there is no version resource.
pub fn read_file_version_from_path(path: &Path) -> io::Result<Option<String>> {
    let bytes = fs::read(path)?;
    Ok(read_pe_file_version(&bytes))
}

/// Finds `VS_FIXEDFILEINFO` in PE image bytes and formats its file version.
///
/// Looks for the UTF-16LE key `VS_VERSION_INFO` followed (on a 4-byte boundary) by the
/// `0xFEEF04BD` signature, which is how every `VERSIONINFO` resource is laid out. This avoids
/// walking the resource directory, which only matters for files with several languages.
#[must_use]
pub fn read_pe_file_version(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 2 || &bytes[..2] != b"MZ" {
        return None;
    }
    let key: Vec<u8> = "VS_VERSION_INFO\0"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let mut search_from = 0;
    while let Some(rel) = find_subslice(&bytes[search_from..], &key) {
        let key_at = search_from + rel;
        let mut sig_at = key_at + key.len();
        // Value starts at the next 32-bit boundary relative to the file (resource data is
        // 4-byte aligned in practice).
        sig_at = (sig_at + 3) & !3;
        if let Some(sig) = read_u32(bytes, sig_at) {
            if sig == VS_FFI_SIGNATURE {
                let ms = read_u32(bytes, sig_at + 8)?;
                let ls = read_u32(bytes, sig_at + 12)?;
                return Some(format!(
                    "{}.{}.{}.{}",
                    ms >> 16,
                    ms & 0xFFFF,
                    ls >> 16,
                    ls & 0xFFFF
                ));
            }
        }
        search_from = key_at + 2;
    }
    None
}

fn read_u32(bytes: &[u8], at: usize) -> Option<u32> {
    let slice = bytes.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes(slice.try_into().ok()?))
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// The fields the build identity needs from a Steam `appmanifest_<appid>.acf`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SteamAppManifest {
    /// `"appid"`.
    pub app_id: u32,
    /// `"buildid"`: changes with every depot update.
    pub build_id: u64,
    /// `"installdir"`: the folder name under `steamapps/common/`.
    pub install_dir: String,
}

/// Parses the top-level `appid`, `buildid` and `installdir` keys of an `.acf` (Valve KeyValues).
#[must_use]
pub fn parse_appmanifest(text: &str) -> Option<SteamAppManifest> {
    let mut out = SteamAppManifest::default();
    let mut depth = 0i32;
    let mut have_app = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('{') {
            depth += 1;
            continue;
        }
        if trimmed.starts_with('}') {
            depth -= 1;
            continue;
        }
        // Keys of "AppState" itself are at depth 1.
        if depth != 1 {
            continue;
        }
        let tokens = quoted_tokens(trimmed);
        let [key, value] = tokens.as_slice() else {
            continue;
        };
        match key.to_ascii_lowercase().as_str() {
            "appid" => {
                if let Ok(v) = value.parse() {
                    out.app_id = v;
                    have_app = true;
                }
            }
            "buildid" => out.build_id = value.parse().unwrap_or(0),
            "installdir" => out.install_dir.clone_from(value),
            _ => {}
        }
    }
    have_app.then_some(out)
}

fn quoted_tokens(line: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        if c != '"' {
            continue;
        }
        let mut tok = String::new();
        let mut escaped = false;
        for c in chars.by_ref() {
            if escaped {
                tok.push(c);
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                break;
            } else {
                tok.push(c);
            }
        }
        tokens.push(tok);
    }
    tokens
}

/// Finds the Steam app manifest for a game installed at
/// `<library>/steamapps/common/<installdir>/.../<exe>`.
#[must_use]
pub fn find_steam_appmanifest(exe_path: &Path) -> Option<(PathBuf, SteamAppManifest)> {
    for ancestor in exe_path.ancestors().skip(1) {
        let Some(common) = ancestor.parent() else {
            break;
        };
        let Some(steamapps) = common.parent() else {
            break;
        };
        let is_common = common
            .file_name()
            .is_some_and(|n| n.eq_ignore_ascii_case("common"));
        let is_steamapps = steamapps
            .file_name()
            .is_some_and(|n| n.eq_ignore_ascii_case("steamapps"));
        if is_common && is_steamapps {
            let install_dir = ancestor.file_name()?.to_string_lossy().into_owned();
            return scan_steamapps(steamapps, &install_dir);
        }
    }
    None
}

fn scan_steamapps(steamapps: &Path, install_dir: &str) -> Option<(PathBuf, SteamAppManifest)> {
    let preferred_id = steam_app_id_from_env();
    let mut matches = Vec::new();
    for entry in fs::read_dir(steamapps).ok()?.flatten() {
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if !(name.starts_with("appmanifest_") && name.ends_with(".acf")) {
            continue;
        }
        let Ok(text) = fs::read_to_string(entry.path()) else {
            continue;
        };
        if let Some(manifest) = parse_appmanifest(&text) {
            if manifest.install_dir.eq_ignore_ascii_case(install_dir) {
                matches.push((entry.path(), manifest));
            }
        }
    }
    matches.sort_by(|a, b| a.0.cmp(&b.0));
    if let Some(id) = preferred_id {
        if let Some(pos) = matches.iter().position(|(_, m)| m.app_id == id) {
            return Some(matches.swap_remove(pos));
        }
    }
    matches.into_iter().next()
}

/// `SteamAppId` / `SteamGameId`, which Steam sets when it launches a game.
#[must_use]
pub fn steam_app_id_from_env() -> Option<u32> {
    ["SteamAppId", "SteamGameId"]
        .iter()
        .filter_map(|k| std::env::var(k).ok())
        .find_map(|v| v.trim().parse::<u32>().ok().filter(|id| *id != 0))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct FileStamp {
    len: u64,
    modified_unix_nanos: u128,
}

#[derive(Debug, Serialize, Deserialize)]
struct CacheEntry {
    exe_path: PathBuf,
    stamp: FileStamp,
    sha256: String,
    exe_version: String,
}

fn file_stamp(path: &Path) -> Option<FileStamp> {
    let meta = fs::metadata(path).ok()?;
    let modified = meta.modified().ok()?.duration_since(UNIX_EPOCH).ok()?;
    Some(FileStamp {
        len: meta.len(),
        modified_unix_nanos: modified.as_nanos(),
    })
}

fn read_cache(dir: &Path, exe_path: &Path, stamp: &FileStamp) -> Option<CacheEntry> {
    let raw = fs::read_to_string(dir.join(BUILD_IDENTITY_CACHE_FILE)).ok()?;
    let entry: CacheEntry = serde_json::from_str(&raw).ok()?;
    (entry.exe_path == exe_path
        && &entry.stamp == stamp
        && entry.sha256.len() == 64
        && entry.sha256.bytes().all(|b| b.is_ascii_hexdigit()))
    .then_some(entry)
}

fn write_cache(dir: &Path, exe_path: &Path, stamp: &FileStamp, sha256: &str, exe_version: &str) {
    if fs::create_dir_all(dir).is_err() {
        return;
    }
    let entry = CacheEntry {
        exe_path: exe_path.to_path_buf(),
        stamp: stamp.clone(),
        sha256: sha256.to_owned(),
        exe_version: exe_version.to_owned(),
    };
    if let Ok(json) = serde_json::to_string_pretty(&entry) {
        let _ = fs::write(dir.join(BUILD_IDENTITY_CACHE_FILE), json);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a minimal byte blob with an `MZ` header and a `VERSIONINFO` block.
    fn fake_pe_with_version(ms: u32, ls: u32, pad: usize) -> Vec<u8> {
        let mut bytes = b"MZ".to_vec();
        bytes.resize(pad, 0);
        // wLength, wValueLength, wType
        bytes.extend_from_slice(&[0x34, 0x03, 0x34, 0x00, 0x00, 0x00]);
        bytes.extend(
            "VS_VERSION_INFO\0"
                .encode_utf16()
                .flat_map(u16::to_le_bytes),
        );
        while !bytes.len().is_multiple_of(4) {
            bytes.push(0);
        }
        bytes.extend_from_slice(&VS_FFI_SIGNATURE.to_le_bytes());
        bytes.extend_from_slice(&0x0001_0000u32.to_le_bytes()); // dwStrucVersion
        bytes.extend_from_slice(&ms.to_le_bytes());
        bytes.extend_from_slice(&ls.to_le_bytes());
        bytes.extend_from_slice(&[0u8; 40]);
        bytes
    }

    #[test]
    fn reads_fixed_file_version() {
        let pe = fake_pe_with_version((1 << 16) | 2, (345 << 16) | 6, 0x400);
        assert_eq!(read_pe_file_version(&pe).as_deref(), Some("1.2.345.6"));
        // Unaligned start of the block still resolves.
        let pe = fake_pe_with_version(3 << 16, 7, 0x402);
        assert_eq!(read_pe_file_version(&pe).as_deref(), Some("3.0.0.7"));
    }

    #[test]
    fn rejects_non_pe_and_missing_signature() {
        assert_eq!(read_pe_file_version(b"\x7fELF...."), None);
        let mut bytes = b"MZ".to_vec();
        bytes.extend(
            "VS_VERSION_INFO\0"
                .encode_utf16()
                .flat_map(u16::to_le_bytes),
        );
        bytes.extend_from_slice(&[0u8; 32]);
        assert_eq!(read_pe_file_version(&bytes), None);
    }

    #[test]
    fn sha256_matches_known_vector() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("abc.bin");
        fs::write(&p, b"abc").unwrap();
        assert_eq!(
            sha256_file_hex(&p).unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    const ACF: &str = r#""AppState"
{
	"appid"		"1234560"
	"Universe"		"1"
	"name"		"Example Game"
	"installdir"		"Example Game"
	"buildid"		"16543210"
	"InstalledDepots"
	{
		"1234561"
		{
			"manifest"		"999"
			"buildid"		"1"
		}
	}
}
"#;

    #[test]
    fn parses_appmanifest_top_level_keys_only() {
        let m = parse_appmanifest(ACF).unwrap();
        assert_eq!(m.app_id, 1_234_560);
        assert_eq!(m.build_id, 16_543_210);
        assert_eq!(m.install_dir, "Example Game");
        assert!(parse_appmanifest("\"AppState\"\n{\n}\n").is_none());
    }

    #[test]
    fn probes_exe_inside_steam_library_and_caches_hash() {
        let lib = tempfile::tempdir().unwrap();
        let steamapps = lib.path().join("steamapps");
        let game_dir = steamapps.join("common").join("Example Game").join("bin");
        fs::create_dir_all(&game_dir).unwrap();
        fs::write(steamapps.join("appmanifest_1234560.acf"), ACF).unwrap();
        fs::write(
            steamapps.join("appmanifest_42.acf"),
            ACF.replace("1234560", "42")
                .replace("Example Game", "Other Game"),
        )
        .unwrap();
        let exe = game_dir.join("Game.exe");
        fs::write(&exe, fake_pe_with_version(1 << 16, 9, 0x200)).unwrap();

        let cache = lib.path().join("cache");
        let first = probe_build_identity(&exe, Some(&cache));
        assert_eq!(first.info.steam_app_id, 1_234_560);
        assert_eq!(first.info.steam_build_id, 16_543_210);
        assert_eq!(first.info.exe_version, "1.0.0.9");
        assert!(first.has_file_version);
        assert!(!first.hash_from_cache);
        let hash = first.info.exe_sha256.clone().unwrap();
        assert_eq!(hash.len(), 64);
        assert!(first
            .appmanifest
            .as_ref()
            .unwrap()
            .ends_with("appmanifest_1234560.acf"));

        let second = probe_build_identity(&exe, Some(&cache));
        assert!(second.hash_from_cache);
        assert_eq!(second.info, first.info);

        // Changing the EXE invalidates the cache. Use a different size: on Windows a rewrite
        // within the same file-time tick keeps the modified time, so same-size content alone
        // would look unchanged to the (path, size, mtime) key.
        fs::write(&exe, fake_pe_with_version(2 << 16, 0, 0x300)).unwrap();
        let third = probe_build_identity(&exe, Some(&cache));
        assert!(!third.hash_from_cache);
        assert_eq!(third.info.exe_version, "2.0.0.0");
        assert_ne!(third.info.exe_sha256.unwrap(), hash);
    }

    #[test]
    fn exe_outside_steam_has_no_steam_ids() {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("host.exe");
        fs::write(&exe, b"not a pe").unwrap();
        let id = probe_build_identity(&exe, None);
        assert_eq!(id.info.steam_build_id, 0);
        assert!(!id.has_file_version);
        assert!(id.info.exe_sha256.is_some());
        assert!(!id.is_unknown());
    }

    #[test]
    fn gating_prefers_file_version_then_steam_build() {
        let mut info = GameBuild {
            steam_app_id: 1,
            steam_build_id: 77,
            exe_version: "1.4.0.2".to_owned(),
            exe_sha256: None,
        };
        assert_eq!(gating_build_string(&info).as_deref(), Some("1.4.0.2"));
        info.exe_version.clear();
        assert_eq!(
            gating_build_string(&info),
            None,
            "Steam build ids never gate"
        );
        info.steam_build_id = 0;
        assert_eq!(gating_build_string(&info), None);
    }
}
