//! Strict, bounded parsing of the data-only framework contract.
use super::{Profile, SyncConfig, MANIFEST};
use sledgehammer_discover::{
    engine_pack::Pack, naming::file_sha256, offline::read_private_input_with_limit as read,
    policy::AutopilotPolicy, run_directions::Directions,
};
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};
use toml_edit::{Document, InlineTable, Item, Table};

const MAX_FILE: u64 = 1 << 20;
const ROOT_KEYS: &[&str] = &["schema", "id", "name", "notice", "licenses", "profiles"];
const PROFILE_KEYS: &[&str] = &[
    "id",
    "title",
    "mode",
    "theme",
    "exe",
    "steam_folder",
    "exclude_exes",
    "provisional",
    "directions",
    "engine_pack",
    "diagnostics",
    "check",
    "required_checks",
    "sync",
    "autopilot",
];
const SYNC_KEYS: &[&str] = &[
    "protocol",
    "library",
    "table_path",
    "requirements",
    "branch_prefix",
];
const CORE: &[&str] = &[
    "schema",
    "scope",
    "status",
    "title",
    "build",
    "revision",
    "report_sha256",
    "engine_pack_sha256",
    "directions_sha256",
    "indexed_sources",
];

fn fields(table: &Table, keys: &[&str]) -> Result<(), String> {
    if let Some((k, _)) = table.iter().find(|(k, _)| !keys.contains(k)) {
        return Err(format!("Unsupported key {k:?}."));
    }
    Ok(())
}
fn line(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 256
        && s.trim() == s
        && !s
            .chars()
            .any(|c| c.is_control() || matches!(c,'\u{2028}'..='\u{202e}'|'\u{2066}'..='\u{2069}'))
}
fn text(table: &Table, key: &str) -> Result<String, String> {
    table
        .get(key)
        .and_then(Item::as_str)
        .filter(|s| line(s))
        .map(str::to_owned)
        .ok_or_else(|| format!("Expected a single nonempty line for {key}."))
}
fn optional(t: &Table, k: &str) -> Result<Option<String>, String> {
    t.contains_key(k).then(|| text(t, k)).transpose()
}
fn list(t: &Table, k: &str) -> Result<Vec<String>, String> {
    let Some(item) = t.get(k) else {
        return Ok(vec![]);
    };
    let values = item
        .as_array()
        .filter(|a| a.len() <= 32)
        .ok_or_else(|| format!("{k} must be an array with at most 32 strings."))?;
    let mut unique = BTreeSet::new();
    values
        .iter()
        .map(|item| {
            let value = item
                .as_str()
                .filter(|s| line(s))
                .ok_or_else(|| format!("Invalid string in {k}."))?;
            if !unique.insert(value.to_ascii_lowercase()) {
                return Err(format!("Duplicate value in {k}."));
            }
            Ok(value.to_string())
        })
        .collect()
}

fn basename(s: &str) -> bool {
    let stem = s
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end()
        .to_ascii_lowercase();
    let numbered = stem
        .strip_prefix("com")
        .or_else(|| stem.strip_prefix("lpt"));
    line(s)
        && s.len() <= 128
        && !s.ends_with('.')
        && !s.starts_with('.')
        && !s.contains(['/', '\\', ':', '<', '>', '|', '?', '*', '"'])
        && !matches!(
            stem.as_str(),
            "con" | "prn" | "aux" | "nul" | "clock$" | "conin$" | "conout$"
        )
        && !numbered.is_some_and(|n| {
            matches!(n, "¹" | "²" | "³") || (n.len() == 1 && n.as_bytes()[0].is_ascii_digit())
        })
}
fn slug(t: &Table) -> Result<String, String> {
    let s = text(t, "id")?;
    if !basename(&s)
        || s.len() > 64
        || s == "custom"
        || !s.as_bytes()[0].is_ascii_alphanumeric()
        || !s
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
    {
        return Err(format!("Invalid or reserved ID {s:?}."));
    }
    Ok(s)
}
fn exe(name: &str) -> bool {
    basename(name) && name.to_ascii_lowercase().ends_with(".exe")
}

fn relative(root: &Path, name: &str, license: bool) -> Result<PathBuf, String> {
    let parts = name.split('/').collect::<Vec<_>>();
    let file = parts.last().unwrap().to_ascii_lowercase();
    let valid = if license {
        file.ends_with(".txt")
            || file.ends_with(".md")
            || matches!(
                file.as_str(),
                "license"
                    | "copying"
                    | "notice"
                    | "license-mpl-2.0"
                    | "license-mit"
                    | "license-apache"
                    | "license-apache-2.0"
            )
    } else {
        file.ends_with(".json")
    };
    if !valid || parts.len() > 12 || !parts.iter().all(|s| basename(s)) {
        return Err(format!("Invalid relative framework file {name:?}."));
    }
    let mut path = root.to_owned();
    path.extend(parts);
    Ok(path)
}

fn relative_json_str(name: &str) -> Result<String, String> {
    let parts = name.split('/').collect::<Vec<_>>();
    let file = parts.last().unwrap().to_ascii_lowercase();
    if !file.ends_with(".json") || parts.len() > 12 || !parts.iter().all(|s| basename(s)) {
        return Err(format!("Invalid relative framework JSON path {name:?}."));
    }
    Ok(name.to_owned())
}

fn library_id(s: &str) -> bool {
    line(s)
        && s.len() <= 128
        && s.split('.').all(|part| {
            !part.is_empty()
                && part.as_bytes()[0].is_ascii_alphanumeric()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        })
}

fn valid_branch_prefix(s: &str) -> bool {
    if !line(s)
        || s.len() > 64
        || s.contains("..")
        || s.contains("@{")
        || matches!(
            s.to_ascii_lowercase().as_str(),
            "main" | "master" | "head" | "origin"
        )
    {
        return false;
    }
    let parts: Vec<&str> = s.split('/').collect();
    if parts.is_empty() || parts.len() > 4 {
        return false;
    }
    parts.iter().all(|seg| {
        !seg.is_empty()
            && seg.as_bytes()[0].is_ascii_alphanumeric()
            && !seg.ends_with('.')
            && !seg.to_ascii_lowercase().ends_with(".lock")
            && seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    })
}

fn parse_sync(item: &Item) -> Result<SyncConfig, String> {
    let table = item
        .as_table()
        .cloned()
        .or_else(|| item.as_inline_table().cloned().map(InlineTable::into_table))
        .ok_or("Expected [profiles.sync] to be a table.")?;
    fields(&table, SYNC_KEYS)?;
    let protocol = text(&table, "protocol")?;
    if protocol != "package-sync-v1" {
        return Err("Unsupported sync protocol. Expected \"package-sync-v1\".".into());
    }
    let library = text(&table, "library")?;
    if !library_id(&library) {
        return Err(format!("Invalid sync library identifier {library:?}."));
    }
    let table_path = relative_json_str(&text(&table, "table_path")?)?;
    let requirements = optional(&table, "requirements")?
        .map(|r| relative_json_str(&r))
        .transpose()?;
    let branch_prefix =
        optional(&table, "branch_prefix")?.unwrap_or_else(|| "sledgehammer".to_owned());
    if !valid_branch_prefix(&branch_prefix) {
        return Err(format!("Invalid sync branch_prefix {branch_prefix:?}."));
    }
    Ok(SyncConfig {
        protocol,
        library,
        table_path,
        requirements,
        branch_prefix,
    })
}

/// Checks `[profiles.autopilot]` (the Autopilot policy) with the same strict reader the CLI
/// and the Autopilot use: unknown keys, wrong types and values out of range are errors.
fn check_autopilot(item: &Item) -> Result<AutopilotPolicy, String> {
    let table = item
        .as_table()
        .cloned()
        .or_else(|| item.as_inline_table().cloned().map(InlineTable::into_table))
        .ok_or("Expected [profiles.autopilot] to be a table.")?;
    let mut object = serde_json::Map::new();
    for (key, value) in table.iter() {
        let value = value
            .as_value()
            .ok_or_else(|| format!("Unsupported [profiles.autopilot] value for {key}."))
            .and_then(policy_json)?;
        object.insert(key.to_owned(), value);
    }
    AutopilotPolicy::from_section(&serde_json::Value::Object(object))
        .map_err(|e| format!("Invalid [profiles.autopilot]: {e}"))
}

fn policy_json(value: &toml_edit::Value) -> Result<serde_json::Value, String> {
    use toml_edit::Value as V;
    Ok(match value {
        V::String(s) => serde_json::Value::String(s.value().clone()),
        V::Integer(i) => serde_json::Value::from(*i.value()),
        V::Float(f) => serde_json::Number::from_f64(*f.value())
            .map(serde_json::Value::Number)
            .ok_or("Expected a finite number in [profiles.autopilot].")?,
        V::Boolean(b) => serde_json::Value::Bool(*b.value()),
        V::Array(items) => serde_json::Value::Array(
            items
                .iter()
                .map(policy_json)
                .collect::<Result<Vec<_>, _>>()?,
        ),
        V::Datetime(_) | V::InlineTable(_) => {
            return Err("Unsupported value in [profiles.autopilot].".into())
        }
    })
}

fn capability(t: &Table, key: &str, version: &str) -> Result<bool, String> {
    match optional(t, key)? {
        None => Ok(false),
        Some(v) if v == version => Ok(true),
        _ => Err(format!("Unsupported {key} protocol.")),
    }
}
fn profile(base: &Profile, t: &Table) -> Result<Profile, String> {
    fields(t, PROFILE_KEYS)?;
    let mut p = base.clone();
    p.slug = slug(t)?;
    p.title = text(t, "title")?;
    p.mode = optional(t, "mode")?.unwrap_or_default();
    p.theme = optional(t, "theme")?.unwrap_or_else(|| "canyon".into());
    if !matches!(p.theme.as_str(), "canyon" | "forest") {
        return Err("Expected canyon or forest theme.".into());
    }
    p.exe = text(t, "exe")?;
    p.exclude_exes = list(t, "exclude_exes")?;
    p.steam_folder = optional(t, "steam_folder")?;
    if !exe(&p.exe)
        || p.exclude_exes
            .iter()
            .any(|s| !exe(s) || s.eq_ignore_ascii_case(&p.exe))
        || p.steam_folder.as_ref().is_some_and(|s| !basename(s))
    {
        return Err("Use distinct executable filenames and a single Steam folder name.".into());
    }
    p.provisional = t
        .get("provisional")
        .map(|i| i.as_bool().ok_or("Expected a provisional boolean."))
        .transpose()?
        .unwrap_or(false);
    p.diagnostics = capability(t, "diagnostics", "doctor-v1")?;
    p.check = capability(t, "check", "project-check-v1")?;
    p.required_checks = list(t, "required_checks")?;
    if (!p.check && t.contains_key("required_checks"))
        || p.required_checks.iter().any(|s| {
            CORE.contains(&s.as_str())
                || s.len() > 48
                || !s.as_bytes()[0].is_ascii_lowercase()
                || !s
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
        })
    {
        return Err("Invalid or reserved required_checks key, or missing check protocol.".into());
    }
    p.sync = t.get("sync").map(parse_sync).transpose()?;
    t.get("autopilot").map(check_autopilot).transpose()?;
    match (optional(t, "directions")?, optional(t, "engine_pack")?) {
        (None, None) if !p.check => {}
        (Some(d), Some(pack)) => {
            let d = relative(&p.root, &d, false)?;
            let pack = relative(&p.root, &pack, false)?;
            let db = read(&d, MAX_FILE).map_err(|e| format!("Cannot read directions. {e}"))?;
            let pb = read(&pack, MAX_FILE).map_err(|e| format!("Cannot read engine pack. {e}"))?;
            let directions = Directions::parse(&db)?;
            let engine = Pack::parse(&pb)?;
            directions.check_pack(&engine)?;
            if !directions.game.exe.eq_ignore_ascii_case(&p.exe)
                || !engine.titles.iter().any(|title| {
                    title.id == directions.game.title
                        && (title.exe.eq_ignore_ascii_case(&p.exe)
                            || (p.provisional && title.exe.is_empty()))
                })
            {
                return Err(format!("The framework pair must identify {}.", p.exe));
            }
            p.game = directions.game.title;
            p.counts = (
                directions.wishes.len(),
                directions
                    .wishes
                    .iter()
                    .filter(|wish| wish.action.is_none())
                    .count(),
            );
            p.pins = Some([file_sha256(&pb), file_sha256(&db)]);
            p.directions = Some(d);
            p.engine_pack = Some(pack);
        }
        _ => {
            return Err(
                "Supply directions and engine_pack together. Project checks need both files."
                    .into(),
            )
        }
    }
    Ok(p)
}

pub(super) fn load(root: &Path) -> Result<Vec<Profile>, String> {
    let root = std::path::absolute(root).map_err(|_| "Invalid framework directory.")?;
    let bytes = read(&root.join(MANIFEST), 65536)
        .map_err(|_| "Choose a readable sledgehammer.toml file up to 64 KiB, without links.")?;
    let source = std::str::from_utf8(&bytes).map_err(|_| "The manifest must be UTF-8.")?;
    let document = Document::parse(source).map_err(|e| format!("Invalid TOML. {}", e.message()))?;
    let t = document.as_table();
    fields(t, ROOT_KEYS)?;
    if t.get("schema").and_then(Item::as_integer) != Some(1) {
        return Err("Expected schema = 1.".into());
    }
    let mut base = Profile {
        root,
        framework_id: slug(t)?,
        framework_name: text(t, "name")?,
        notice: optional(t, "notice")?.unwrap_or_default(),
        ..Default::default()
    };
    for name in list(t, "licenses")? {
        let path = relative(&base.root, &name, true)?;
        let bytes = read(&path, MAX_FILE).map_err(|_| format!("Cannot read license {name}."))?;
        if bytes.contains(&0) || std::str::from_utf8(&bytes).is_err() {
            return Err(format!("Expected UTF-8 license text in {name}."));
        }
        base.licenses.push(path);
    }
    let tables = t
        .get("profiles")
        .and_then(Item::as_array_of_tables)
        .filter(|a| (1..=32).contains(&a.len()))
        .ok_or("Expected 1 to 32 [[profiles]] entries.")?;
    let mut ids = BTreeSet::new();
    let mut profiles = Vec::new();
    for table in tables.iter() {
        let p = profile(&base, table)?;
        if !ids.insert(p.slug.clone()) {
            return Err(format!("Duplicate profile ID {}.", p.slug));
        }
        profiles.push(p);
    }
    if profiles.iter().any(|p| {
        p.exclude_exes.iter().any(|name| {
            profiles
                .iter()
                .any(|other| other.exe.eq_ignore_ascii_case(name))
        })
    }) {
        return Err("A game's executable cannot also be an excluded launcher.".into());
    }
    Ok(profiles)
}
