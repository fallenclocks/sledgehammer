//! Clean-room offline Unity IL2CPP `global-metadata.dat` reader and `GameAssembly.dll`
//! registration scanner (`sledgehammer.il2cpp-metadata/1`).
//!
//! Reads unencrypted Unity IL2CPP metadata (`version 24..=31`, magic `0xFAB11BAF`) offline
//! with strict bounds and overflow checks, decoding assemblies/images, types, fields,
//! methods, and properties without executing game code or retaining raw binary dumps.
//!
//! Corrupt, truncated, encrypted, or obfuscated metadata files fail closed immediately.
//! Aggregate [`Il2CppCounts`] hold zero game strings or RVAs and are safe to print and
//! share; full [`Il2CppMetadataReport`] files and exported `sledgehammer.observations/1`
//! envelopes stay private on the developer's machine.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use sledgehammer_scan::pe::PeImage;

use crate::catalog::harvest;
use crate::naming::file_sha256;
use crate::observations::{Limits, Record, Source};

/// Schema identifier for serialized Unity IL2CPP metadata reports.
pub const IL2CPP_METADATA_SCHEMA: &str = "sledgehammer.il2cpp-metadata/1";

/// Expected little-endian magic number at byte 0 of `global-metadata.dat`.
pub const IL2CPP_METADATA_MAGIC: u32 = 0xFAB1_1BAF;

/// Lowest supported `global-metadata.dat` format version.
pub const MIN_IL2CPP_VERSION: i32 = 24;

/// Highest supported `global-metadata.dat` format version.
pub const MAX_IL2CPP_VERSION: i32 = 31;

/// Maximum `global-metadata.dat` file size accepted (256 MiB).
pub const MAX_METADATA_BYTES: usize = 256 * 1024 * 1024;

/// Maximum images/assemblies decoded from one metadata file.
pub const MAX_IL2CPP_IMAGES: usize = 8192;

/// Maximum type definitions decoded from one metadata file.
pub const MAX_IL2CPP_TYPES: usize = 500_000;

/// Maximum field definitions decoded from one metadata file.
pub const MAX_IL2CPP_FIELDS: usize = 2_000_000;

/// Maximum method definitions decoded from one metadata file.
pub const MAX_IL2CPP_METHODS: usize = 2_000_000;

/// Maximum property definitions decoded from one metadata file.
pub const MAX_IL2CPP_PROPERTIES: usize = 1_000_000;

/// Maximum length of a decoded metadata UTF-8 string in bytes.
pub const MAX_IL2CPP_STRING_BYTES: usize = 1024;

/// Maximum candidate `GameAssembly.dll` registration structs retained per kind.
pub const MAX_REGISTRATION_CANDIDATES: usize = 32;

/// Public IL2CPP runtime API clues checked inside `GameAssembly.dll`.
const IL2CPP_RUNTIME_CLUES: &[&str] = &[
    "il2cpp_init",
    "il2cpp_domain_get",
    "il2cpp_class_from_name",
    "il2cpp_runtime_invoke",
    "il2cpp_assembly_get_image",
    "il2cpp_method_get_name",
    "il2cpp_field_get_offset",
];

#[derive(Debug, Clone, Copy)]
struct VersionLayout {
    min_header_bytes: usize,
    images_header_off: usize,
    type_def_size: usize,
    type_field_start_off: usize,
    type_method_start_off: usize,
    type_property_start_off: usize,
    type_method_count_off: usize,
    type_property_count_off: usize,
    type_field_count_off: usize,
    type_token_off: usize,
    method_def_size: usize,
    method_token_off: usize,
    method_param_count_off: usize,
    field_def_size: usize,
    property_def_size: usize,
    property_token_off: usize,
    image_def_size: usize,
}

fn layout_for_version(version: i32) -> Result<VersionLayout, String> {
    match version {
        24..=26 => Ok(VersionLayout {
            min_header_bytes: 192,
            images_header_off: 176,
            type_def_size: 104,
            type_field_start_off: 48,
            type_method_start_off: 52,
            type_property_start_off: 60,
            type_method_count_off: 80,
            type_property_count_off: 82,
            type_field_count_off: 84,
            type_token_off: 100,
            method_def_size: 56,
            method_token_off: 44,
            method_param_count_off: 54,
            field_def_size: 12,
            property_def_size: 24,
            property_token_off: 20,
            image_def_size: 40,
        }),
        27..=28 => Ok(VersionLayout {
            min_header_bytes: 184,
            images_header_off: 168,
            type_def_size: 92,
            type_field_start_off: 36,
            type_method_start_off: 40,
            type_property_start_off: 48,
            type_method_count_off: 68,
            type_property_count_off: 70,
            type_field_count_off: 72,
            type_token_off: 88,
            method_def_size: 40,
            method_token_off: 28,
            method_param_count_off: 38,
            field_def_size: 12,
            property_def_size: 24,
            property_token_off: 20,
            image_def_size: 40,
        }),
        29..=30 => Ok(VersionLayout {
            min_header_bytes: 184,
            images_header_off: 168,
            type_def_size: 88,
            type_field_start_off: 32,
            type_method_start_off: 36,
            type_property_start_off: 44,
            type_method_count_off: 64,
            type_property_count_off: 66,
            type_field_count_off: 68,
            type_token_off: 84,
            method_def_size: 32,
            method_token_off: 20,
            method_param_count_off: 30,
            field_def_size: 12,
            property_def_size: 20,
            property_token_off: 16,
            image_def_size: 40,
        }),
        31 => Ok(VersionLayout {
            min_header_bytes: 184,
            images_header_off: 168,
            type_def_size: 88,
            type_field_start_off: 32,
            type_method_start_off: 36,
            type_property_start_off: 44,
            type_method_count_off: 64,
            type_property_count_off: 66,
            type_field_count_off: 68,
            type_token_off: 84,
            method_def_size: 36,
            method_token_off: 24,
            method_param_count_off: 34,
            field_def_size: 12,
            property_def_size: 20,
            property_token_off: 16,
            image_def_size: 40,
        }),
        _ => Err(format!(
            "unsupported IL2CPP metadata version {version} (supported: {MIN_IL2CPP_VERSION}..={MAX_IL2CPP_VERSION})"
        )),
    }
}

/// One decoded managed image/assembly from `global-metadata.dat`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Il2CppImage {
    /// Assembly image file name (for example `"Assembly-CSharp.dll"`).
    pub name: String,
    /// Index of the first [`Il2CppType`] belonging to this image.
    pub type_start: usize,
    /// Number of [`Il2CppType`] entries belonging to this image.
    pub type_count: usize,
    /// Metadata token of the image.
    pub token: u32,
}

/// One decoded field definition belonging to an [`Il2CppType`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Il2CppField {
    /// Field name.
    pub name: String,
    /// IL2CPP type index.
    pub type_index: i32,
    /// Metadata token (`0x04xxxxxx`).
    pub token: u32,
}

/// One decoded method definition belonging to an [`Il2CppType`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Il2CppMethod {
    /// Method name.
    pub name: String,
    /// Number of declared parameters.
    pub parameter_count: u16,
    /// Metadata token (`0x06xxxxxx`).
    pub token: u32,
}

/// One decoded property definition belonging to an [`Il2CppType`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Il2CppProperty {
    /// Property name.
    pub name: String,
    /// Metadata token (`0x17xxxxxx`).
    pub token: u32,
}

/// One decoded managed type definition from `global-metadata.dat`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Il2CppType {
    /// Optional owning image name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    /// Managed namespace (empty string for global namespace).
    pub namespace: String,
    /// Unqualified type name.
    pub name: String,
    /// Metadata token (`0x02xxxxxx`).
    pub token: u32,
    /// Declared fields.
    pub fields: Vec<Il2CppField>,
    /// Declared methods.
    pub methods: Vec<Il2CppMethod>,
    /// Declared properties.
    pub properties: Vec<Il2CppProperty>,
}

impl Il2CppType {
    /// Returns `"Namespace.Name"` or `"Name"` when `namespace` is empty.
    #[must_use]
    pub fn full_name(&self) -> String {
        if self.namespace.is_empty() {
            self.name.clone()
        } else {
            format!("{}.{}", self.namespace, self.name)
        }
    }
}

/// Unverified static candidate for `Il2CppCodeRegistration` or `Il2CppMetadataRegistration`
/// discovered inside `GameAssembly.dll`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Il2CppRegistrationCandidate {
    /// `"code_registration"` or `"metadata_registration"`.
    pub kind: String,
    /// RVA of the candidate struct inside `GameAssembly.dll`.
    pub rva: u32,
    /// Matching table count observed in the candidate struct.
    pub matched_count: usize,
    /// RVA of the companion pointer table verified to point inside `GameAssembly.dll`.
    pub table_rva: u32,
    /// Always `false`: static structural match only.
    pub verified: bool,
}

/// Optional `GameAssembly.dll` structural scan paired with a `global-metadata.dat` file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GameAssemblyScan {
    /// Lowercase hex SHA-256 of `GameAssembly.dll`.
    pub assembly_sha256: String,
    /// Number of `.pdata` runtime functions in `GameAssembly.dll`.
    pub runtime_functions: usize,
    /// Public IL2CPP runtime string clues observed in `GameAssembly.dll`.
    pub runtime_clue_strings: usize,
    /// Candidate `Il2CppCodeRegistration` structs matching metadata counts.
    pub code_registration_candidates: Vec<Il2CppRegistrationCandidate>,
    /// Candidate `Il2CppMetadataRegistration` structs matching metadata counts.
    pub metadata_registration_candidates: Vec<Il2CppRegistrationCandidate>,
}

/// Shareable aggregate counts from parsing `global-metadata.dat` (zero game strings or RVAs).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Il2CppCounts {
    /// Parsed `global-metadata.dat` format version (`24..=31`).
    pub version: i32,
    /// Total file size in bytes.
    pub metadata_bytes: usize,
    /// Decoded managed images/assemblies.
    pub images: usize,
    /// Decoded managed types.
    pub types: usize,
    /// Distinct non-empty managed namespaces.
    pub namespaces: usize,
    /// Decoded field definitions across all types.
    pub fields: usize,
    /// Decoded method definitions across all types.
    pub methods: usize,
    /// Decoded property definitions across all types.
    pub properties: usize,
    /// Candidate `Il2CppCodeRegistration` structs found when `--assembly` was given.
    pub code_registration_candidates: usize,
    /// Candidate `Il2CppMetadataRegistration` structs found when `--assembly` was given.
    pub metadata_registration_candidates: usize,
}

/// Complete private Unity IL2CPP metadata report (`sledgehammer.il2cpp-metadata/1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Il2CppMetadataReport {
    /// Schema identifier ([`IL2CPP_METADATA_SCHEMA`]).
    pub schema: String,
    /// Lowercase hex SHA-256 of `global-metadata.dat`.
    pub metadata_sha256: String,
    /// Always `false`: offline metadata is unverified until runtime/build confirmation.
    pub verified: bool,
    /// Shareable aggregate counts.
    pub counts: Il2CppCounts,
    /// Decoded managed images.
    pub images: Vec<Il2CppImage>,
    /// Decoded managed types with their fields, methods, and properties.
    pub types: Vec<Il2CppType>,
    /// Optional `GameAssembly.dll` structural scan.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assembly: Option<GameAssemblyScan>,
}

/// Counts-only shareable summary envelope for stdout printing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Il2CppMetadataSummary {
    /// Schema identifier ([`IL2CPP_METADATA_SCHEMA`]).
    pub schema: String,
    /// Lowercase hex SHA-256 of `global-metadata.dat`.
    pub metadata_sha256: String,
    /// Optional lowercase hex SHA-256 of `GameAssembly.dll`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assembly_sha256: Option<String>,
    /// Always `false`.
    pub verified: bool,
    /// Aggregate counts safe to share.
    pub counts: Il2CppCounts,
}

impl Il2CppMetadataReport {
    /// Returns the counts-only shareable summary with all names and RVAs stripped.
    #[must_use]
    pub fn to_summary(&self) -> Il2CppMetadataSummary {
        Il2CppMetadataSummary {
            schema: self.schema.clone(),
            metadata_sha256: self.metadata_sha256.clone(),
            assembly_sha256: self.assembly.as_ref().map(|a| a.assembly_sha256.clone()),
            verified: self.verified,
            counts: self.counts.clone(),
        }
    }

    /// Exports bounded declarative reflection facts as a `sledgehammer.observations/1` JSON
    /// document suitable for `sledgehammer-discover run --observations`.
    ///
    /// Caps output below [`Limits::default`] so the emitted observations document always
    /// passes strict validation cleanly.
    #[must_use]
    pub fn to_observations_value(
        &self,
        build_sha256: &str,
        metadata_locator: &str,
        max_records: usize,
    ) -> serde_json::Value {
        let cap = max_records.min(Limits::default().entries.saturating_sub(2));
        let source_id = "il2cpp-metadata".to_owned();
        let domain = "il2cpp.reflection".to_owned();
        let source = Source {
            id: source_id.clone(),
            kind: "content".into(),
            locator: metadata_locator.replace('\\', "/"),
            sha256: self.metadata_sha256.clone(),
            reader: "il2cpp-metadata".into(),
            version: format!("v{}", self.counts.version),
            domain: domain.clone(),
            member: None,
        };

        let mut records = Vec::new();
        let mut next_id = 0usize;
        'outer: for ty in &self.types {
            let full = ty.full_name();
            if full.trim().is_empty() {
                continue;
            }
            if records.len() >= cap {
                break;
            }
            let image_name = ty
                .image
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("unknown");
            records.push(Record {
                id: format!("r{next_id}"),
                source: source_id.clone(),
                subject: image_name.to_owned(),
                predicate: "il2cpp_declares_type".into(),
                object: full.clone(),
                scope: domain.clone(),
            });
            next_id += 1;

            for field in &ty.fields {
                if records.len() >= cap {
                    break 'outer;
                }
                if field.name.trim().is_empty() {
                    continue;
                }
                records.push(Record {
                    id: format!("r{next_id}"),
                    source: source_id.clone(),
                    subject: full.clone(),
                    predicate: "il2cpp_declares_field".into(),
                    object: field.name.clone(),
                    scope: domain.clone(),
                });
                next_id += 1;
            }

            for method in &ty.methods {
                if records.len() >= cap {
                    break 'outer;
                }
                if method.name.trim().is_empty() {
                    continue;
                }
                records.push(Record {
                    id: format!("r{next_id}"),
                    source: source_id.clone(),
                    subject: full.clone(),
                    predicate: "il2cpp_declares_method".into(),
                    object: method.name.clone(),
                    scope: domain.clone(),
                });
                next_id += 1;
            }

            for prop in &ty.properties {
                if records.len() >= cap {
                    break 'outer;
                }
                if prop.name.trim().is_empty() {
                    continue;
                }
                records.push(Record {
                    id: format!("r{next_id}"),
                    source: source_id.clone(),
                    subject: full.clone(),
                    predicate: "il2cpp_declares_property".into(),
                    object: prop.name.clone(),
                    scope: domain.clone(),
                });
                next_id += 1;
            }
        }

        serde_json::json!({
            "schema": "sledgehammer.observations/1",
            "fixture": false,
            "build": build_sha256.to_ascii_lowercase(),
            "sources": [source],
            "records": records,
        })
    }
}

fn read_u16(data: &[u8], at: usize) -> Result<u16, String> {
    let b = data
        .get(at..at.checked_add(2).ok_or("u16 offset overflow")?)
        .ok_or_else(|| format!("truncated u16 at 0x{at:X}"))?;
    Ok(u16::from_le_bytes([b[0], b[1]]))
}

fn read_u32(data: &[u8], at: usize) -> Result<u32, String> {
    let b = data
        .get(at..at.checked_add(4).ok_or("u32 offset overflow")?)
        .ok_or_else(|| format!("truncated u32 at 0x{at:X}"))?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_i32(data: &[u8], at: usize) -> Result<i32, String> {
    let b = data
        .get(at..at.checked_add(4).ok_or("i32 offset overflow")?)
        .ok_or_else(|| format!("truncated i32 at 0x{at:X}"))?;
    Ok(i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn section_slice<'a>(
    data: &'a [u8],
    header_off: usize,
    name: &str,
    entry_size: Option<usize>,
    max_entries: Option<usize>,
) -> Result<&'a [u8], String> {
    let raw_off = read_i32(data, header_off)?;
    let raw_size = read_i32(data, header_off + 4)?;
    if raw_off < 0 || raw_size < 0 {
        return Err(format!(
            "IL2CPP {name} section has negative offset ({raw_off}) or size ({raw_size})"
        ));
    }
    let off = usize::try_from(raw_off).map_err(|_| format!("IL2CPP {name} offset overflow"))?;
    let size = usize::try_from(raw_size).map_err(|_| format!("IL2CPP {name} size overflow"))?;
    let end = off
        .checked_add(size)
        .ok_or_else(|| format!("IL2CPP {name} range overflow"))?;
    let slice = data.get(off..end).ok_or_else(|| {
        format!(
            "IL2CPP {name} section [0x{off:X}..0x{end:X}] exceeds file size {}",
            data.len()
        )
    })?;
    if let Some(stride) = entry_size {
        if !size.is_multiple_of(stride) {
            return Err(format!(
                "IL2CPP {name} section size {size} is not a multiple of entry size {stride}"
            ));
        }
        let count = size / stride;
        if let Some(cap) = max_entries {
            if count > cap {
                return Err(format!("IL2CPP {name} count {count} exceeds limit {cap}"));
            }
        }
    }
    Ok(slice)
}

fn read_cstr(strings: &[u8], index: i32) -> Result<String, String> {
    if index < 0 {
        return Err(format!("negative IL2CPP string index {index}"));
    }
    let start = usize::try_from(index).map_err(|_| "IL2CPP string index overflow".to_owned())?;
    let tail = strings
        .get(start..)
        .ok_or_else(|| format!("IL2CPP string index 0x{start:X} exceeds string pool"))?;
    let max_scan = tail.len().min(MAX_IL2CPP_STRING_BYTES + 1);
    let nul = tail[..max_scan]
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| {
            format!(
                "IL2CPP string at 0x{start:X} missing NUL terminator within {MAX_IL2CPP_STRING_BYTES} bytes"
            )
        })?;
    std::str::from_utf8(&tail[..nul])
        .map(str::to_owned)
        .map_err(|_| format!("IL2CPP string at 0x{start:X} is not valid UTF-8"))
}

fn checked_range(
    start: i32,
    count: u16,
    total: usize,
    what: &str,
) -> Result<(usize, usize), String> {
    let n = usize::from(count);
    if n == 0 {
        return Ok((0, 0));
    }
    if start < 0 {
        return Err(format!(
            "IL2CPP {what} range has negative start {start} with count {n}"
        ));
    }
    let s = usize::try_from(start).map_err(|_| format!("IL2CPP {what} start overflow"))?;
    let end = s
        .checked_add(n)
        .ok_or_else(|| format!("IL2CPP {what} range overflow"))?;
    if end > total {
        return Err(format!(
            "IL2CPP {what} range {s}..{end} exceeds table length {total}"
        ));
    }
    Ok((s, end))
}

/// Parses a Unity IL2CPP `global-metadata.dat` buffer offline with strict bounds checking.
///
/// Fails closed on non-standard/obfuscated magic numbers, unsupported versions, truncated
/// headers, misaligned or out-of-bounds tables, invalid UTF-8 strings, or out-of-range
/// type/field/method/property slices.
///
/// # Errors
/// Returns a descriptive error explaining which header, table, or invariant check failed.
#[allow(clippy::too_many_lines)]
pub fn parse_global_metadata(bytes: &[u8]) -> Result<Il2CppMetadataReport, String> {
    if bytes.len() > MAX_METADATA_BYTES {
        return Err(format!(
            "global-metadata.dat size {} exceeds limit {MAX_METADATA_BYTES}",
            bytes.len()
        ));
    }
    if bytes.len() < 8 {
        return Err("global-metadata.dat is truncated before magic/version header".into());
    }
    let magic = read_u32(bytes, 0)?;
    if magic != IL2CPP_METADATA_MAGIC {
        return Err(format!(
            "invalid IL2CPP metadata magic 0x{magic:08X} (expected 0x{IL2CPP_METADATA_MAGIC:08X}; file may be encrypted or obfuscated)"
        ));
    }
    let version = read_i32(bytes, 4)?;
    let layout = layout_for_version(version)?;
    if bytes.len() < layout.min_header_bytes {
        return Err(format!(
            "IL2CPP v{version} header truncated: need at least {} bytes, found {}",
            layout.min_header_bytes,
            bytes.len()
        ));
    }

    let strings = section_slice(bytes, 24, "string", None, None)?;
    let props_raw = section_slice(
        bytes,
        40,
        "properties",
        Some(layout.property_def_size),
        Some(MAX_IL2CPP_PROPERTIES),
    )?;
    let methods_raw = section_slice(
        bytes,
        48,
        "methods",
        Some(layout.method_def_size),
        Some(MAX_IL2CPP_METHODS),
    )?;
    let fields_raw = section_slice(
        bytes,
        96,
        "fields",
        Some(layout.field_def_size),
        Some(MAX_IL2CPP_FIELDS),
    )?;
    let types_raw = section_slice(
        bytes,
        160,
        "typeDefinitions",
        Some(layout.type_def_size),
        Some(MAX_IL2CPP_TYPES),
    )?;
    let images_raw = section_slice(
        bytes,
        layout.images_header_off,
        "images",
        Some(layout.image_def_size),
        Some(MAX_IL2CPP_IMAGES),
    )?;

    // Decode flat field/method/property tables first.
    let field_count = fields_raw.len() / layout.field_def_size;
    let mut all_fields = Vec::with_capacity(field_count);
    for i in 0..field_count {
        let base = i * layout.field_def_size;
        let name = read_cstr(strings, read_i32(fields_raw, base)?)?;
        let type_index = read_i32(fields_raw, base + 4)?;
        let token = read_u32(fields_raw, base + 8)?;
        all_fields.push(Il2CppField {
            name,
            type_index,
            token,
        });
    }

    let method_count = methods_raw.len() / layout.method_def_size;
    let mut all_methods = Vec::with_capacity(method_count);
    for i in 0..method_count {
        let base = i * layout.method_def_size;
        let name = read_cstr(strings, read_i32(methods_raw, base)?)?;
        let token = read_u32(methods_raw, base + layout.method_token_off)?;
        let parameter_count = read_u16(methods_raw, base + layout.method_param_count_off)?;
        all_methods.push(Il2CppMethod {
            name,
            parameter_count,
            token,
        });
    }

    let prop_count = props_raw.len() / layout.property_def_size;
    let mut all_props = Vec::with_capacity(prop_count);
    for i in 0..prop_count {
        let base = i * layout.property_def_size;
        let name = read_cstr(strings, read_i32(props_raw, base)?)?;
        let token = read_u32(props_raw, base + layout.property_token_off)?;
        all_props.push(Il2CppProperty { name, token });
    }

    // Decode images and map type indices -> owning image name.
    let type_count = types_raw.len() / layout.type_def_size;
    let image_count = images_raw.len() / layout.image_def_size;
    let mut images = Vec::with_capacity(image_count);
    let mut type_owner: Vec<Option<String>> = vec![None; type_count];

    for i in 0..image_count {
        let base = i * layout.image_def_size;
        let name = read_cstr(strings, read_i32(images_raw, base)?)?;
        let raw_start = read_i32(images_raw, base + 8)?;
        let raw_count = read_u32(images_raw, base + 12)?;
        let token = read_u32(images_raw, base + 28)?;
        let count = usize::try_from(raw_count).map_err(|_| "IL2CPP image typeCount overflow")?;
        let start = if count == 0 {
            0
        } else {
            if raw_start < 0 {
                return Err(format!(
                    "IL2CPP image {name:?} has negative typeStart {raw_start}"
                ));
            }
            usize::try_from(raw_start).map_err(|_| "IL2CPP image typeStart overflow")?
        };
        let end = start
            .checked_add(count)
            .ok_or_else(|| format!("IL2CPP image {name:?} type range overflow"))?;
        if end > type_count {
            return Err(format!(
                "IL2CPP image {name:?} type range {start}..{end} exceeds type count {type_count}"
            ));
        }
        for slot in &mut type_owner[start..end] {
            *slot = Some(name.clone());
        }
        images.push(Il2CppImage {
            name,
            type_start: start,
            type_count: count,
            token,
        });
    }

    // Decode types and bind their field/method/property ranges.
    let mut types = Vec::with_capacity(type_count);
    let mut namespaces = BTreeSet::new();
    let mut total_fields = 0usize;
    let mut total_methods = 0usize;
    let mut total_properties = 0usize;

    for (i, owner) in type_owner.into_iter().enumerate() {
        let base = i * layout.type_def_size;
        let name = read_cstr(strings, read_i32(types_raw, base)?)?;
        let namespace = read_cstr(strings, read_i32(types_raw, base + 4)?)?;
        if !namespace.is_empty() {
            namespaces.insert(namespace.clone());
        }
        let field_start = read_i32(types_raw, base + layout.type_field_start_off)?;
        let method_start = read_i32(types_raw, base + layout.type_method_start_off)?;
        let prop_start = read_i32(types_raw, base + layout.type_property_start_off)?;
        let method_n = read_u16(types_raw, base + layout.type_method_count_off)?;
        let prop_n = read_u16(types_raw, base + layout.type_property_count_off)?;
        let field_n = read_u16(types_raw, base + layout.type_field_count_off)?;
        let token = read_u32(types_raw, base + layout.type_token_off)?;

        let (fs, fe) = checked_range(field_start, field_n, all_fields.len(), "field")?;
        let (ms, me) = checked_range(method_start, method_n, all_methods.len(), "method")?;
        let (ps, pe) = checked_range(prop_start, prop_n, all_props.len(), "property")?;

        let fields = all_fields[fs..fe].to_vec();
        let methods = all_methods[ms..me].to_vec();
        let properties = all_props[ps..pe].to_vec();
        total_fields += fields.len();
        total_methods += methods.len();
        total_properties += properties.len();

        types.push(Il2CppType {
            image: owner,
            namespace,
            name,
            token,
            fields,
            methods,
            properties,
        });
    }

    let counts = Il2CppCounts {
        version,
        metadata_bytes: bytes.len(),
        images: images.len(),
        types: types.len(),
        namespaces: namespaces.len(),
        fields: total_fields,
        methods: total_methods,
        properties: total_properties,
        code_registration_candidates: 0,
        metadata_registration_candidates: 0,
    };

    Ok(Il2CppMetadataReport {
        schema: IL2CPP_METADATA_SCHEMA.into(),
        metadata_sha256: file_sha256(bytes),
        verified: false,
        counts,
        images,
        types,
        assembly: None,
    })
}

fn ptr_to_rva(image: &PeImage<'_>, ptr: u64) -> Option<u32> {
    let rva = u32::try_from(ptr.checked_sub(image.image_base())?).ok()?;
    (rva < image.size_of_image()).then_some(rva)
}

fn is_data_rva(image: &PeImage<'_>, rva: u32) -> bool {
    image
        .section_for(u64::from(rva))
        .is_some_and(|sec| !sec.is_executable())
}

/// Pairs an already parsed [`Il2CppMetadataReport`] with a `GameAssembly.dll` PE image,
/// scanning non-executable data sections for structural `Il2CppCodeRegistration` and
/// `Il2CppMetadataRegistration` candidates whose declared counts agree with the metadata.
///
/// Every candidate emitted is marked `verified: false`.
pub fn attach_game_assembly_scan(
    report: &mut Il2CppMetadataReport,
    assembly_bytes: &[u8],
    image: &PeImage<'_>,
) {
    let cat = harvest(image);
    let runtime_clue_strings = cat
        .strings
        .iter()
        .filter(|s| IL2CPP_RUNTIME_CLUES.iter().any(|&clue| s.text == clue))
        .count();

    let mut code_cands = Vec::new();
    let mut meta_cands = Vec::new();

    let expected_types = u64::try_from(report.counts.types).unwrap_or(u64::MAX);
    let expected_methods = u64::try_from(report.counts.methods).unwrap_or(u64::MAX);

    for (section, sec_bytes) in image.data_sections() {
        if sec_bytes.len() < 16 {
            continue;
        }
        let mut off = 0usize;
        while off + 16 <= sec_bytes.len() {
            let count_val = u64::from_le_bytes([
                sec_bytes[off],
                sec_bytes[off + 1],
                sec_bytes[off + 2],
                sec_bytes[off + 3],
                sec_bytes[off + 4],
                sec_bytes[off + 5],
                sec_bytes[off + 6],
                sec_bytes[off + 7],
            ]);
            let ptr_val = u64::from_le_bytes([
                sec_bytes[off + 8],
                sec_bytes[off + 9],
                sec_bytes[off + 10],
                sec_bytes[off + 11],
                sec_bytes[off + 12],
                sec_bytes[off + 13],
                sec_bytes[off + 14],
                sec_bytes[off + 15],
            ]);

            if let Some(table_rva) = ptr_to_rva(image, ptr_val) {
                if is_data_rva(image, table_rva) {
                    let struct_rva = section.virtual_address.saturating_add(off as u32);
                    // Structural heuristic for Il2CppCodeRegistration:
                    // (methodPointersCount == methods || reversePInvokeWrapperCount / codeGenModulesCount)
                    // followed by a pointer table of image pointers.
                    if expected_methods > 0
                        && count_val == expected_methods
                        && code_cands.len() < MAX_REGISTRATION_CANDIDATES
                    {
                        code_cands.push(Il2CppRegistrationCandidate {
                            kind: "code_registration".into(),
                            rva: struct_rva,
                            matched_count: report.counts.methods,
                            table_rva,
                            verified: false,
                        });
                    }
                    // Structural heuristic for Il2CppMetadataRegistration:
                    // typeDefinitionsSizesCount (or fieldOffsetsCount) == report.counts.types
                    // followed by an in-image pointer table.
                    if expected_types > 0
                        && count_val == expected_types
                        && meta_cands.len() < MAX_REGISTRATION_CANDIDATES
                    {
                        meta_cands.push(Il2CppRegistrationCandidate {
                            kind: "metadata_registration".into(),
                            rva: struct_rva,
                            matched_count: report.counts.types,
                            table_rva,
                            verified: false,
                        });
                    }
                }
            }
            off += 8;
        }
    }

    report.counts.code_registration_candidates = code_cands.len();
    report.counts.metadata_registration_candidates = meta_cands.len();
    report.assembly = Some(GameAssemblyScan {
        assembly_sha256: file_sha256(assembly_bytes),
        runtime_functions: image.runtime_function_count(),
        runtime_clue_strings,
        code_registration_candidates: code_cands,
        metadata_registration_candidates: meta_cands,
    });
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use sledgehammer_scan::testing::{
        section_rva, Blob, PeBuilder, DEFAULT_IMAGE_BASE, SCN_CODE, SCN_DATA, SCN_RDATA,
    };

    use super::*;
    use crate::observations::{Observations, VerifiedSource};

    struct SyntheticMetadataBuilder {
        version: i32,
        strings: Vec<u8>,
    }

    impl SyntheticMetadataBuilder {
        fn new(version: i32) -> Self {
            Self {
                version,
                strings: vec![0], // index 0 = ""
            }
        }

        fn add_str(&mut self, text: &str) -> i32 {
            if text.is_empty() {
                return 0;
            }
            let idx = i32::try_from(self.strings.len()).unwrap();
            self.strings.extend_from_slice(text.as_bytes());
            self.strings.push(0);
            idx
        }

        fn build(&mut self) -> Vec<u8> {
            let layout = layout_for_version(self.version).unwrap();
            let s_asm = self.add_str("Assembly-CSharp.dll");
            let s_ns = self.add_str("Game.Gameplay");
            let s_player = self.add_str("PlayerController");
            let s_hp = self.add_str("health");
            let s_mp = self.add_str("mana");
            let s_damage = self.add_str("ApplyDamage");
            let s_is_alive = self.add_str("IsAlive");

            // 2 fields (12 bytes each).
            let mut fields = Vec::new();
            for (name_idx, tok) in [(s_hp, 0x0400_0001u32), (s_mp, 0x0400_0002u32)] {
                fields.extend_from_slice(&name_idx.to_le_bytes());
                fields.extend_from_slice(&1i32.to_le_bytes());
                fields.extend_from_slice(&tok.to_le_bytes());
            }

            // 1 method.
            let mut methods = vec![0u8; layout.method_def_size];
            methods[0..4].copy_from_slice(&s_damage.to_le_bytes());
            methods[layout.method_token_off..layout.method_token_off + 4]
                .copy_from_slice(&0x0600_0001u32.to_le_bytes());
            methods[layout.method_param_count_off..layout.method_param_count_off + 2]
                .copy_from_slice(&2u16.to_le_bytes());

            // 1 property.
            let mut props = vec![0u8; layout.property_def_size];
            props[0..4].copy_from_slice(&s_is_alive.to_le_bytes());
            props[layout.property_token_off..layout.property_token_off + 4]
                .copy_from_slice(&0x1700_0001u32.to_le_bytes());

            // 1 type.
            let mut types = vec![0u8; layout.type_def_size];
            types[0..4].copy_from_slice(&s_player.to_le_bytes());
            types[4..8].copy_from_slice(&s_ns.to_le_bytes());
            types[layout.type_field_start_off..layout.type_field_start_off + 4]
                .copy_from_slice(&0i32.to_le_bytes());
            types[layout.type_method_start_off..layout.type_method_start_off + 4]
                .copy_from_slice(&0i32.to_le_bytes());
            types[layout.type_property_start_off..layout.type_property_start_off + 4]
                .copy_from_slice(&0i32.to_le_bytes());
            types[layout.type_method_count_off..layout.type_method_count_off + 2]
                .copy_from_slice(&1u16.to_le_bytes());
            types[layout.type_property_count_off..layout.type_property_count_off + 2]
                .copy_from_slice(&1u16.to_le_bytes());
            types[layout.type_field_count_off..layout.type_field_count_off + 2]
                .copy_from_slice(&2u16.to_le_bytes());
            types[layout.type_token_off..layout.type_token_off + 4]
                .copy_from_slice(&0x0200_0001u32.to_le_bytes());

            // 1 image (40 bytes).
            let mut images = vec![0u8; layout.image_def_size];
            images[0..4].copy_from_slice(&s_asm.to_le_bytes());
            images[8..12].copy_from_slice(&0i32.to_le_bytes()); // typeStart
            images[12..16].copy_from_slice(&1u32.to_le_bytes()); // typeCount
            images[28..32].copy_from_slice(&0x2300_0001u32.to_le_bytes());

            let mut out = vec![0u8; 256];
            out[0..4].copy_from_slice(&IL2CPP_METADATA_MAGIC.to_le_bytes());
            out[4..8].copy_from_slice(&self.version.to_le_bytes());

            let mut append = |hdr_off: usize, section: &[u8]| {
                let off = i32::try_from(out.len()).unwrap();
                let size = i32::try_from(section.len()).unwrap();
                out[hdr_off..hdr_off + 4].copy_from_slice(&off.to_le_bytes());
                out[hdr_off + 4..hdr_off + 8].copy_from_slice(&size.to_le_bytes());
                out.extend_from_slice(section);
            };

            append(24, &self.strings);
            append(40, &props);
            append(48, &methods);
            append(96, &fields);
            append(160, &types);
            append(layout.images_header_off, &images);

            out
        }
    }

    #[test]
    fn parses_synthetic_v24_and_v29_metadata_and_validates_observations_export() {
        for version in [24, 27, 29, 31] {
            let bytes = SyntheticMetadataBuilder::new(version).build();
            let report =
                parse_global_metadata(&bytes).unwrap_or_else(|e| panic!("v{version} failed: {e}"));
            assert_eq!(report.schema, IL2CPP_METADATA_SCHEMA);
            assert!(!report.verified);
            assert_eq!(report.counts.version, version);
            assert_eq!(report.counts.images, 1);
            assert_eq!(report.counts.types, 1);
            assert_eq!(report.counts.namespaces, 1);
            assert_eq!(report.counts.fields, 2);
            assert_eq!(report.counts.methods, 1);
            assert_eq!(report.counts.properties, 1);

            let ty = &report.types[0];
            assert_eq!(ty.image.as_deref(), Some("Assembly-CSharp.dll"));
            assert_eq!(ty.full_name(), "Game.Gameplay.PlayerController");
            assert_eq!(ty.fields[0].name, "health");
            assert_eq!(ty.fields[1].name, "mana");
            assert_eq!(ty.methods[0].name, "ApplyDamage");
            assert_eq!(ty.methods[0].parameter_count, 2);
            assert_eq!(ty.properties[0].name, "IsAlive");

            // Observations export must validate cleanly against Observations::read.
            let build = "b".repeat(64);
            let locator = "Game_Data/il2cpp_data/Metadata/global-metadata.dat";
            let obs_val = report.to_observations_value(&build, locator, 100);
            let obs_bytes = serde_json::to_vec(&obs_val).unwrap();
            let mut inv = BTreeMap::new();
            inv.insert(
                "Game.exe".to_owned(),
                VerifiedSource {
                    sha256: build.clone(),
                    is_module: true,
                },
            );
            inv.insert(
                locator.to_owned(),
                VerifiedSource {
                    sha256: report.metadata_sha256.clone(),
                    is_module: false,
                },
            );
            let parsed_obs = Observations::read(obs_bytes.as_slice(), &build, &inv)
                .unwrap_or_else(|e| panic!("v{version} observations invalid: {e}"));
            assert_eq!(parsed_obs.len(), 5); // 1 type + 2 fields + 1 method + 1 property
        }
    }

    #[test]
    fn pairs_metadata_with_synthetic_game_assembly_dll() {
        let meta_bytes = SyntheticMetadataBuilder::new(29).build();
        let mut report = parse_global_metadata(&meta_bytes).unwrap();

        let text_rva = section_rva(0);
        let rdata_rva = section_rva(1);
        let data_rva = section_rva(2);
        let mut text = Blob::code(text_rva, 0x200);
        let mut rdata = Blob::data(rdata_rva, 0x400);
        let mut data = Blob::data(data_rva, 0x400);

        let s_init = rdata.put_cstr(0x20, "il2cpp_init");
        text.put_lea_rcx(0x20, s_init);
        text.put(0x27, &[0xC3]);

        // Place synthetic registration pair (count=1, ptr -> data+0x200) matching types=1 & methods=1.
        let table_rva = data_rva + 0x200;
        let reg_rva = data.rva + 0x100;
        data.put_u64(0x100, 1);
        data.put_u64(0x108, DEFAULT_IMAGE_BASE + u64::from(table_rva));

        let pe_bytes = PeBuilder::new()
            .section(".text", SCN_CODE, text.bytes)
            .section(".rdata", SCN_RDATA, rdata.bytes)
            .section(".data", SCN_DATA, data.bytes)
            .build_file();
        let img = PeImage::from_file_bytes(&pe_bytes).unwrap();

        attach_game_assembly_scan(&mut report, &pe_bytes, &img);
        let asm = report.assembly.as_ref().unwrap();
        assert_eq!(asm.runtime_clue_strings, 1);
        assert!(asm
            .code_registration_candidates
            .iter()
            .any(|c| c.rva == reg_rva && c.table_rva == table_rva));
        assert!(asm
            .metadata_registration_candidates
            .iter()
            .any(|c| c.rva == reg_rva && c.table_rva == table_rva));
    }

    #[test]
    fn fails_closed_on_corrupt_obfuscated_or_truncated_metadata() {
        // Corrupt magic (obfuscated/encrypted header).
        let mut bad_magic = SyntheticMetadataBuilder::new(29).build();
        bad_magic[0..4].copy_from_slice(&0xDEADBEEFu32.to_le_bytes());
        assert!(parse_global_metadata(&bad_magic)
            .unwrap_err()
            .contains("invalid IL2CPP metadata magic"));

        // Unsupported version.
        let mut bad_ver = SyntheticMetadataBuilder::new(29).build();
        bad_ver[4..8].copy_from_slice(&99i32.to_le_bytes());
        assert!(parse_global_metadata(&bad_ver)
            .unwrap_err()
            .contains("unsupported IL2CPP metadata version"));

        // Truncated file.
        assert!(parse_global_metadata(&[0xAF, 0x1B, 0xB1, 0xFA, 29, 0, 0, 0]).is_err());

        // Misaligned typeDefinitions size.
        let mut bad_align = SyntheticMetadataBuilder::new(29).build();
        bad_align[164..168].copy_from_slice(&7i32.to_le_bytes());
        assert!(parse_global_metadata(&bad_align)
            .unwrap_err()
            .contains("not a multiple of entry size"));
    }
}
