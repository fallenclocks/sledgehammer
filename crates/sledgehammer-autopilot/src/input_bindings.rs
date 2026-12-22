//! Offline discovery of shipped PC keyboard/mouse bindings from a game install directory.
//!
//! Scans bounded engine input configuration files (Unreal Engine `DefaultInput.ini` /
//! `Input.ini`, XML input mapping files, and Unity Input System `*.inputactions` JSON)
//! and maps common RPG / action-game inputs (`inventory`, `map`, `character`, `journal`,
//! `reload`, `attack`, `jump`, `crouch`, `heal`, `interact`) into safe Sledgehammer play
//! script key names to pre-seed a freshly generated `directions.json`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sledgehammer_discover::run_directions::Directions;

/// Maximum directory depth walked when looking for shipped input config files.
const MAX_SCAN_DEPTH: usize = 5;
/// Maximum total directory entries inspected across an install tree.
const MAX_SCAN_ENTRIES: usize = 4_000;
/// Maximum input config file size read into memory (2 MiB).
const MAX_CONFIG_BYTES: u64 = 2 * 1024 * 1024;

/// A canonical gameplay action role discovered from shipped engine input configs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionRole {
    /// Open/toggle the inventory screen.
    Inventory,
    /// Open/toggle the world map.
    Map,
    /// Open/toggle the character/skills/perks sheet.
    Character,
    /// Open/toggle the quest journal / log.
    Journal,
    /// Open the menu hub that leads to the other menus.
    Hub,
    /// Reload the active ranged weapon.
    Reload,
    /// Primary attack / fire weapon.
    Attack,
    /// Jump action.
    Jump,
    /// Crouch / sneak toggle.
    Crouch,
    /// Use healing item / potion / inhaler.
    Heal,
    /// Interact / use world object.
    Interact,
    /// Cycle to the previous tab inside an opened UI menu.
    TabPrev,
    /// Cycle to the next tab inside an opened UI menu.
    TabNext,
}

impl ActionRole {
    /// Action identifier written into a seeded `directions.json`.
    #[must_use]
    pub const fn action_id(self) -> &'static str {
        match self {
            Self::Inventory => "ui.inventory.open",
            Self::Map => "ui.map.open",
            Self::Character => "ui.character.open",
            Self::Journal => "ui.journal.open",
            Self::Hub => "ui.hub.open",
            Self::Reload => "gameplay.reload",
            Self::Attack => "gameplay.attack",
            Self::Jump => "gameplay.jump",
            Self::Crouch => "gameplay.crouch",
            Self::Heal => "gameplay.heal",
            Self::Interact => "gameplay.interact",
            Self::TabPrev => "ui.tab.prev",
            Self::TabNext => "ui.tab.next",
        }
    }

    /// Whether this action opens a UI screen (rather than staying on `hud`).
    #[must_use]
    pub const fn opens_ui_screen(self) -> Option<&'static str> {
        match self {
            Self::Inventory => Some("inventory"),
            Self::Map => Some("map"),
            Self::Character => Some("character"),
            Self::Journal => Some("journal"),
            Self::Hub => Some("hub"),
            _ => None,
        }
    }

    /// Whether this binding navigates sub-tabs inside an already-open UI menu.
    #[must_use]
    pub const fn is_ui_tab_nav(self) -> bool {
        matches!(self, Self::TabPrev | Self::TabNext)
    }
}

/// One discovered input binding from a game's shipped configuration files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredBinding {
    /// Canonical gameplay or UI role.
    pub role: ActionRole,
    /// Normalized Sledgehammer play-script key name (e.g. `"I"`, `"R"`, `"SPACE"`, `"MOUSE_LEFT"`).
    pub key: String,
    /// Source file format (`"unreal_ini"`, `"xml_mapping"`, `"unity_inputactions"`).
    pub source_kind: &'static str,
}

/// Infers the game's install root from `exe_path` by stepping out of standard nested
/// executable subdirectories (`x64`, `win64`, `bin`, `binaries`, etc.) without ever
/// walking above a flat game folder or temporary test directory.
#[must_use]
pub fn infer_install_root(exe_path: &Path) -> Option<std::path::PathBuf> {
    let mut dir = exe_path.parent()?;
    for _ in 0..2 {
        let Some(name) = dir.file_name().and_then(|s| s.to_str()) else {
            break;
        };
        if matches!(
            name.to_ascii_lowercase().as_str(),
            "x64" | "x86" | "win64" | "win32" | "bin" | "binaries" | "retail" | "shipping"
        ) {
            if let Some(parent) = dir.parent() {
                dir = parent;
                continue;
            }
        }
        break;
    }
    Some(dir.to_path_buf())
}

/// Scans `install_root` (bounded depth and file count) for shipped input configuration
/// files and returns one deduplicated safe binding per [`ActionRole`].
#[must_use]
pub fn discover_input_bindings(install_root: &Path) -> Vec<DiscoveredBinding> {
    first_per_role(discover_all_bindings(install_root))
}

/// Every keyboard and mouse binding the shipped files give each role, in the order found.
/// One role often has several: a menu can open from more than one mapping.
#[must_use]
pub fn discover_all_bindings(install_root: &Path) -> Vec<DiscoveredBinding> {
    let mut found = Vec::new();
    let mut seen_entries = 0usize;
    walk_dir(install_root, 0, &mut seen_entries, &mut found);
    found
}

fn first_per_role(all: Vec<DiscoveredBinding>) -> Vec<DiscoveredBinding> {
    let mut first = BTreeMap::new();
    for b in all {
        first.entry(b.role).or_insert(b);
    }
    first.into_values().collect()
}

/// An action of the run directions whose key the game's own files do not give that role.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyMismatch {
    /// The action's ID.
    pub action: String,
    /// The key the directions press.
    pub pressed: String,
    /// The keys the shipped files bind to the role.
    pub bound: Vec<String>,
}

/// The run directions' keys held against the game's shipped bindings.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeyCheck {
    /// Actions that could be compared.
    pub compared: usize,
    /// Those that press another key.
    pub wrong: Vec<KeyMismatch>,
}

/// The role an action of the directions plays, when its ID says so plainly: `map.open`,
/// `ui.inventory.open`, `jump`. Only menus, reload, jump and crouch are compared, whose keys
/// do not depend on what the player holds or looks at. A closing action has no role.
fn action_role(id: &str) -> Option<ActionRole> {
    let mut parts: Vec<&str> = id.split('.').collect();
    if parts.last() == Some(&"open") {
        parts.pop();
    }
    let role = classify_action_name(parts.last()?)?;
    matches!(
        role,
        ActionRole::Inventory
            | ActionRole::Map
            | ActionRole::Character
            | ActionRole::Journal
            | ActionRole::Hub
            | ActionRole::Reload
            | ActionRole::Jump
            | ActionRole::Crouch
    )
    .then_some(role)
}

/// Compares each action of `d` that presses one key, and whose role is plain, with every key
/// `bindings` gives that role. An action from another menu, a role the files do not bind and
/// a key [`normalize_key`] does not know are not compared.
#[must_use]
pub fn check_directions_keys(d: &Directions, bindings: &[DiscoveredBinding]) -> KeyCheck {
    let mut out = KeyCheck::default();
    for a in &d.actions {
        if a.from != d.start {
            continue;
        }
        let mut inputs = a.steps.iter().filter(|s| {
            s.press.is_some() || s.hold.is_some() || s.mouse_move.is_some() || s.click.is_some()
        });
        let (Some(step), None) = (inputs.next(), inputs.next()) else {
            continue;
        };
        let Some(pressed) = step.press.as_deref().and_then(normalize_key) else {
            continue;
        };
        let Some(role) = action_role(&a.id) else {
            continue;
        };
        let bound: BTreeSet<&str> = bindings
            .iter()
            .filter(|b| b.role == role)
            .map(|b| b.key.as_str())
            .collect();
        if bound.is_empty() {
            continue;
        }
        out.compared += 1;
        if !bound.contains(pressed.as_str()) {
            out.wrong.push(KeyMismatch {
                action: a.id.clone(),
                pressed,
                bound: bound.into_iter().map(str::to_owned).collect(),
            });
        }
    }
    out
}

fn walk_dir(dir: &Path, depth: usize, seen: &mut usize, found: &mut Vec<DiscoveredBinding>) {
    if depth > MAX_SCAN_DEPTH || *seen >= MAX_SCAN_ENTRIES {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<_> = rd.flatten().collect();
    entries.sort_by_key(std::fs::DirEntry::file_name);
    for entry in entries {
        if *seen >= MAX_SCAN_ENTRIES {
            break;
        }
        *seen += 1;
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            let name = entry.file_name();
            let lower = name.to_string_lossy().to_ascii_lowercase();
            // Skip huge archive/media directories to keep scanning instant.
            if matches!(
                lower.as_str(),
                "paks" | "movies" | "video" | "videos" | "audio" | "sound" | "shaders" | "archive"
            ) {
                continue;
            }
            walk_dir(&path, depth + 1, seen, found);
            continue;
        }
        if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_CONFIG_BYTES {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if name == "defaultinput.ini" || name == "input.ini" {
            if let Ok(text) = fs::read_to_string(&path) {
                found.extend(all_unreal_ini(&text));
            }
        } else if name.ends_with(".xml") && name.contains("input") && name.contains("mapping") {
            if let Ok(text) = fs::read_to_string(&path) {
                found.extend(all_xml_mappings(&text));
            }
        } else if name.ends_with(".inputactions") {
            if let Ok(text) = fs::read_to_string(&path) {
                found.extend(all_unity_inputactions(&text));
            }
        }
    }
}

/// Parses Unreal Engine `DefaultInput.ini` / `Input.ini` `+ActionMappings=(...)` lines.
#[must_use]
pub fn parse_unreal_ini(text: &str) -> Vec<DiscoveredBinding> {
    first_per_role(all_unreal_ini(text))
}

fn all_unreal_ini(text: &str) -> Vec<DiscoveredBinding> {
    let mut out = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with("+ActionMappings=") && !trimmed.starts_with("ActionMappings=") {
            continue;
        }
        let Some(action) = extract_quoted_field(trimmed, "ActionName=") else {
            continue;
        };
        let Some(raw_key) = extract_token_field(trimmed, "Key=") else {
            continue;
        };
        // Skip chorded bindings with Shift/Ctrl/Alt modifiers to keep probe steps safe.
        if trimmed.contains("bAlt=True") || trimmed.contains("bCtrl=True") {
            continue;
        }
        if let (Some(role), Some(key)) = (classify_action_name(action), normalize_key(raw_key)) {
            out.push(DiscoveredBinding {
                role,
                key,
                source_kind: "unreal_ini",
            });
        }
    }
    out
}

/// Parses XML input mapping files (`<mapping name="..."><button id="IK_..." /></mapping>`).
#[must_use]
pub fn parse_xml_mappings(text: &str) -> Vec<DiscoveredBinding> {
    first_per_role(all_xml_mappings(text))
}

fn all_xml_mappings(text: &str) -> Vec<DiscoveredBinding> {
    let mut out = Vec::new();
    let mut current_role: Option<ActionRole> = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("<mapping ") || trimmed.contains("<mapping ") {
            current_role = extract_xml_attr(trimmed, "name").and_then(classify_action_name);
        }
        if let Some(role) = current_role {
            if trimmed.contains("<button ") {
                if let Some(id) = extract_xml_attr(trimmed, "id") {
                    if let Some(key) = normalize_key(id) {
                        out.push(DiscoveredBinding {
                            role,
                            key,
                            source_kind: "xml_mapping",
                        });
                    }
                }
            }
        }
        if trimmed.contains("</mapping>") {
            current_role = None;
        }
    }
    out
}

/// Parses Unity Input System `*.inputactions` JSON files.
#[must_use]
pub fn parse_unity_inputactions(text: &str) -> Vec<DiscoveredBinding> {
    first_per_role(all_unity_inputactions(text))
}

fn all_unity_inputactions(text: &str) -> Vec<DiscoveredBinding> {
    let mut out = Vec::new();
    let Ok(val) = serde_json::from_str::<Value>(text) else {
        return Vec::new();
    };
    let Some(maps) = val.get("maps").and_then(Value::as_array) else {
        return Vec::new();
    };
    for map in maps {
        let Some(bindings) = map.get("bindings").and_then(Value::as_array) else {
            continue;
        };
        for binding in bindings {
            let Some(action) = binding.get("action").and_then(Value::as_str) else {
                continue;
            };
            let Some(path) = binding.get("path").and_then(Value::as_str) else {
                continue;
            };
            if let (Some(role), Some(key)) = (classify_action_name(action), normalize_key(path)) {
                out.push(DiscoveredBinding {
                    role,
                    key,
                    source_kind: "unity_inputactions",
                });
            }
        }
    }
    out
}

fn extract_quoted_field<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let rest = line.split_once(key)?.1;
    let rest = rest.strip_prefix('"')?;
    let end = rest.find('"')?;
    Some(&rest[..end])
}

fn extract_token_field<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let rest = line.split_once(key)?.1;
    let end = rest.find([',', ')']).unwrap_or(rest.len());
    let tok = rest[..end].trim().trim_matches('"');
    (!tok.is_empty()).then_some(tok)
}

fn extract_xml_attr<'a>(tag: &'a str, attr: &str) -> Option<&'a str> {
    let needle = format!("{attr}=\"");
    let rest = tag.split_once(&needle)?.1;
    let end = rest.find('"')?;
    Some(&rest[..end])
}

/// Classifies an engine action identifier into a canonical [`ActionRole`], if recognized.
#[must_use]
pub fn classify_action_name(raw: &str) -> Option<ActionRole> {
    let low = raw.trim().to_ascii_lowercase();
    if low.is_empty() || low.contains("gamepad") || low.contains("pad_") || low.contains("debug") {
        return None;
    }
    // Some engines end every button's name in `_Button`.
    let low = low.strip_suffix("_button").unwrap_or(&low);
    if low == "hub" || low.contains("hubmenu") {
        Some(ActionRole::Hub)
    } else if low.contains("inventory") || low.contains("backpack") || low == "open_inventory" {
        Some(ActionRole::Inventory)
    } else if low == "map"
        || low.contains("open_map")
        || low.contains("openmap")
        || low.contains("togglemap")
        || low.contains("worldmap")
        || low == "world_map"
    {
        Some(ActionRole::Map)
    } else if low.contains("character")
        || low.contains("perks")
        || low.contains("skills")
        || low.contains("attributes")
        || low.contains("talent")
    {
        Some(ActionRole::Character)
    } else if low.contains("journal") || low.contains("questlog") || low.contains("quests") {
        Some(ActionRole::Journal)
    } else if low == "reload" || low.starts_with("reload_") || low.ends_with("_reload") {
        Some(ActionRole::Reload)
    } else if low == "fire"
        || low == "attack"
        || low.contains("primaryattack")
        || low.contains("ranged_attack")
        || low.contains("melee_attack")
        || low.contains("shoot")
    {
        Some(ActionRole::Attack)
    } else if low == "jump" || low.ends_with("_jump") {
        Some(ActionRole::Jump)
    } else if low == "crouch" || low.contains("togglecrouch") || low.contains("crouch_toggle") {
        Some(ActionRole::Crouch)
    } else if low.contains("heal") || low.contains("medkit") || low.contains("consumable") {
        Some(ActionRole::Heal)
    } else if low == "interact" || low == "use" || low.contains("choice1") {
        Some(ActionRole::Interact)
    } else if low.contains("prev_tab")
        || low.contains("prevtab")
        || low.contains("previous_tab")
        || low.contains("tab_left")
        || low.contains("tableft")
        || low.contains("prior_menu")
        || low.contains("prev_menu")
    {
        Some(ActionRole::TabPrev)
    } else if low.contains("next_tab")
        || low.contains("nexttab")
        || low.contains("tab_right")
        || low.contains("tabright")
        || low.contains("next_menu")
    {
        Some(ActionRole::TabNext)
    } else {
        None
    }
}

/// Normalizes common engine key names (`IK_I`, `SpaceBar`, `LeftMouseButton`, `<Keyboard>/r`)
/// into safe single-key Sledgehammer play-script key names. Rejects OS/overlay/destructive keys.
#[must_use]
pub fn normalize_key(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    // Strip Unity device prefixes like `<Keyboard>/i` or `<Mouse>/leftButton`.
    let token = if let Some(rest) = trimmed.strip_prefix("<Keyboard>/") {
        rest
    } else if let Some(rest) = trimmed.strip_prefix("<Mouse>/") {
        rest
    } else if trimmed.starts_with('<') {
        // Ignore gamepad/XR bindings.
        return None;
    } else {
        trimmed
    };
    // Strip REDengine / Unreal `IK_` prefix.
    let token = token.strip_prefix("IK_").unwrap_or(token);
    let upper = token.to_ascii_uppercase();
    // Reject gamepad / controller tokens.
    if upper.starts_with("PAD_")
        || upper.starts_with("GAMEPAD")
        || upper.starts_with("XBOX")
        || upper.starts_with("JOYSTICK")
    {
        return None;
    }
    let mapped = match upper.as_str() {
        "SPACE" | "SPACEBAR" => "SPACE",
        "TAB" => "TAB",
        "LEFTMOUSE" | "LEFTMOUSEBUTTON" | "LEFTBUTTON" | "MOUSE_LEFT" => "MOUSE_LEFT",
        "RIGHTMOUSE" | "RIGHTMOUSEBUTTON" | "RIGHTBUTTON" | "MOUSE_RIGHT" => "MOUSE_RIGHT",
        "LEFTCONTROL" | "LCTRL" | "CTRL" => "CTRL",
        "LEFTSHIFT" | "LSHIFT" | "SHIFT" => "SHIFT",
        s if s.len() == 1
            && (s.as_bytes()[0].is_ascii_uppercase() || s.as_bytes()[0].is_ascii_digit()) =>
        {
            return Some(s.to_owned());
        }
        _ => return None,
    };
    Some(mapped.to_owned())
}

/// Enriches a freshly bootstrapped `Directions` document with discovered shipped keybindings,
/// adding safe UI screen open/close action pairs and gameplay action definitions while
/// validating the final document through [`Directions::parse`].
///
/// # Errors
/// Returns an error if the resulting directions fail strict schema validation.
pub fn seed_directions_with_bindings(
    base: &Directions,
    bindings: &[DiscoveredBinding],
    settle_ms: u64,
) -> Result<Directions, String> {
    if bindings.is_empty() {
        return Ok(base.clone());
    }
    let mut val = serde_json::to_value(base).map_err(|e| format!("serialize directions: {e}"))?;
    let baseline = base.start.clone();
    let existing_states: Vec<String> = val
        .get("states")
        .and_then(Value::as_array)
        .ok_or("directions missing states array")?
        .iter()
        .filter_map(|s| s.get("id").and_then(Value::as_str).map(str::to_owned))
        .collect();
    let existing_actions: Vec<String> = val
        .get("actions")
        .and_then(Value::as_array)
        .ok_or("directions missing actions array")?
        .iter()
        .filter_map(|a| a.get("id").and_then(Value::as_str).map(str::to_owned))
        .collect();

    let mut add_states: Vec<Value> = Vec::new();
    let mut add_actions: Vec<Value> = Vec::new();
    let mut seen_states = existing_states;
    let mut seen_actions = existing_actions;

    for b in bindings {
        if b.role.is_ui_tab_nav() {
            continue;
        }
        let action_id = b.role.action_id();
        if seen_actions.iter().any(|id| id == action_id) {
            continue;
        }
        if let Some(screen_id) = b.role.opens_ui_screen() {
            if !seen_states.iter().any(|id| id == screen_id) {
                seen_states.push(screen_id.to_owned());
                add_states.push(json!({
                    "id": screen_id,
                    "looks_like": format!("In-game {screen_id} menu opened by {} (seeded from shipped {} config).", b.key, b.source_kind),
                }));
            }
            seen_actions.push(action_id.to_owned());
            add_actions.push(json!({
                "id": action_id,
                "from": baseline,
                "to": screen_id,
                "steps": [{ "press": b.key }],
                "settle_ms": settle_ms,
            }));
            let close_id = format!("ui.{screen_id}.close");
            if !seen_actions.iter().any(|id| id == &close_id) {
                seen_actions.push(close_id.clone());
                add_actions.push(json!({
                    "id": close_id,
                    "from": screen_id,
                    "to": baseline,
                    "steps": [{ "press": "ESC" }],
                    "settle_ms": settle_ms,
                }));
            }
        } else {
            let step = if b.key == "MOUSE_LEFT" {
                json!({ "click": "left" })
            } else if b.key == "MOUSE_RIGHT" {
                json!({ "click": "right" })
            } else {
                json!({ "press": b.key })
            };
            seen_actions.push(action_id.to_owned());
            add_actions.push(json!({
                "id": action_id,
                "from": baseline,
                "to": baseline,
                "steps": [step],
                "settle_ms": settle_ms,
            }));
        }
    }

    if let Some(states) = val.get_mut("states").and_then(Value::as_array_mut) {
        states.extend(add_states);
    }
    if let Some(actions) = val.get_mut("actions").and_then(Value::as_array_mut) {
        actions.extend(add_actions);
    }

    let bytes = serde_json::to_vec(&val).map_err(|e| format!("encode seeded directions: {e}"))?;
    Directions::parse(&bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::explore_ui::build_draft_directions;

    #[test]
    fn parses_unreal_ini_action_mappings() {
        let ini = r#"
[/Script/Engine.InputSettings]
+ActionMappings=(ActionName="Jump",bShift=False,bCtrl=False,bAlt=False,bCmd=False,Key=SpaceBar)
+ActionMappings=(ActionName="OpenInventory",bShift=False,bCtrl=False,bAlt=False,bCmd=False,Key=I)
+ActionMappings=(ActionName="PrimaryAttack",bShift=False,bCtrl=False,bAlt=False,bCmd=False,Key=LeftMouseButton)
+ActionMappings=(ActionName="Reload",bShift=False,bCtrl=False,bAlt=False,bCmd=False,Key=R)
+ActionMappings=(ActionName="UnsafeAltMap",bShift=False,bCtrl=False,bAlt=True,bCmd=False,Key=M)
"#;
        let found = parse_unreal_ini(ini);
        let map: BTreeMap<_, _> = found.into_iter().map(|b| (b.role, b.key)).collect();
        assert_eq!(
            map.get(&ActionRole::Jump).map(String::as_str),
            Some("SPACE")
        );
        assert_eq!(
            map.get(&ActionRole::Inventory).map(String::as_str),
            Some("I")
        );
        assert_eq!(
            map.get(&ActionRole::Attack).map(String::as_str),
            Some("MOUSE_LEFT")
        );
        assert_eq!(map.get(&ActionRole::Reload).map(String::as_str), Some("R"));
        assert!(!map.contains_key(&ActionRole::Map));
    }

    #[test]
    fn parses_xml_input_mappings_and_seeds_valid_directions() {
        let xml = r#"
<bindings>
  <mapping name="OpenInventory_Button" type="Button">
    <button id="IK_I" />
    <button id="IK_Pad_Start" />
  </mapping>
  <mapping name="Reload_Button" type="Button">
    <button id="IK_R" />
  </mapping>
  <mapping name="Ranged_Attack" type="Button">
    <button id="IK_LeftMouse" />
  </mapping>
</bindings>
"#;
        let found = parse_xml_mappings(xml);
        assert_eq!(found.len(), 3);
        let base = build_draft_directions("Sample RPG", "sample.exe", "hud", 700, &[]).unwrap();
        let seeded = seed_directions_with_bindings(&base, &found, 700).unwrap();
        assert!(seeded.states.iter().any(|s| s.id == "inventory"));
        assert!(seeded.actions.iter().any(|a| a.id == "ui.inventory.open"));
        assert!(seeded.actions.iter().any(|a| a.id == "ui.inventory.close"));
        assert!(seeded.actions.iter().any(|a| a.id == "gameplay.reload"));
        assert!(seeded.actions.iter().any(|a| a.id == "gameplay.attack"));
    }

    #[test]
    fn parses_unity_inputactions_json() {
        let json = r#"{
          "maps": [{
            "name": "Player",
            "bindings": [
              { "action": "Inventory", "path": "<Keyboard>/b" },
              { "action": "Attack", "path": "<Mouse>/leftButton" },
              { "action": "Jump", "path": "<Gamepad>/buttonSouth" }
            ]
          }]
        }"#;
        let found = parse_unity_inputactions(json);
        let map: BTreeMap<_, _> = found.into_iter().map(|b| (b.role, b.key)).collect();
        assert_eq!(
            map.get(&ActionRole::Inventory).map(String::as_str),
            Some("B")
        );
        assert_eq!(
            map.get(&ActionRole::Attack).map(String::as_str),
            Some("MOUSE_LEFT")
        );
        assert!(!map.contains_key(&ActionRole::Jump));
    }

    /// The mappings a REDengine game ships for its menus: two of them open the inventory.
    const MENUS: &str = r#"
<mapping name="Inventory_Button" type="Button" >
    <button id="IK_I" />
</mapping>
<mapping name="OpenInventoryMenu_Button" type="Button" >
    <button id="IK_B" overridableUI="inventory" />
</mapping>
<mapping name="OpenHubMenu_Button" type="Button" >
    <button id="IK_H" overridableUI="hub" />
    <button id="IK_Pad_Start" />
</mapping>
<mapping name="OpenMapMenu_Button" type="Button" >
    <button id="IK_M" overridableUI="map" />
</mapping>
<mapping name="Jump_Button" type="Button" >
    <button id="IK_Space" />
</mapping>
"#;

    fn pressing(keys: &[(&str, &str, &str)]) -> Directions {
        let actions: Vec<Value> = keys
            .iter()
            .map(|(id, to, key)| {
                json!({ "id": id, "from": "world", "to": to, "steps": [{ "press": key }], "settle_ms": 500 })
            })
            .collect();
        let d = json!({
            "schema": "sledgehammer.run-directions/1",
            "id": "keys",
            "version": 1,
            "maintained_in": "a test",
            "game": { "title": "keys", "exe": "keys.exe" },
            "mode": "Single player.",
            "states": [
                { "id": "world", "looks_like": "The world." },
                { "id": "menu", "looks_like": "A menu." }
            ],
            "start": "world",
            "actions": actions,
            "wishes": [],
            "values": []
        });
        Directions::parse(d.to_string().as_bytes()).unwrap()
    }

    #[test]
    fn a_key_the_game_gives_another_menu_is_a_mismatch() {
        let d = pressing(&[
            ("map.open", "menu", "M"),
            ("inventory.open", "menu", "O"),
            ("hub.open", "menu", "I"),
            ("jump", "world", "SPACE"),
        ]);
        let check = check_directions_keys(&d, &all_xml_mappings(MENUS));
        assert_eq!(check.compared, 4);
        let wrong: Vec<(&str, &str, Vec<&str>)> = check
            .wrong
            .iter()
            .map(|w| {
                (
                    w.action.as_str(),
                    w.pressed.as_str(),
                    w.bound.iter().map(String::as_str).collect(),
                )
            })
            .collect();
        assert_eq!(
            wrong,
            [
                ("inventory.open", "O", vec!["B", "I"]),
                ("hub.open", "I", vec!["H"])
            ]
        );
    }

    #[test]
    fn any_key_bound_to_the_role_will_do_and_unknown_roles_are_left_alone() {
        let d = pressing(&[
            ("ui.inventory.open", "menu", "B"),
            ("journal.open", "menu", "Z"),
            ("inventory.close", "world", "X"),
            ("dance", "world", "K"),
        ]);
        let check = check_directions_keys(&d, &all_xml_mappings(MENUS));
        assert_eq!((check.compared, check.wrong.len()), (1, 0));
    }
}
