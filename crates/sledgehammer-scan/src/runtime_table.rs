//! Stripped, per-build O(1) runtime lookup table (`sledgehammer.runtime-table/1`).
//!
//! A [`RuntimeTable`] is compiled offline from an [`AnchorTable`] and a game image for
//! one exact build SHA-256. It strips every AOB pattern signature, string
//! reference, and MSVC RTTI descriptor, keeping only resolved values (or explicit
//! quarantine sentinels), capability domain metadata, hook mechanism metadata, and
//! bounded 4..=32-byte prologue invariants checked in O(1) at startup with zero `.text`
//! section scanning.
//!
//! The invariants are recorded from the image the address was matched in, after
//! matching, so they agree with that image by construction and cannot catch a wrong
//! match. They catch memory that differs from the file: another tool's hook (reported
//! as a foreign detour, see [`crate::classify_entry`]), a protected build, or our own hook.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::anchor::{
    classify_entry, is_false, is_valid_sha256, matches_bytes_at, validate_domain,
    validate_hook_mechanism, validate_prologue, AnchorTable, EntryState, HookPreference,
    TargetKind,
};
use crate::pattern::BytePattern;
use crate::pe::PeImage;
use crate::resolver::{
    checked_rva_lookup, collect_domain_quarantine, DomainLookupError, DomainQuarantine, Resolution,
    ResolveFailure, Resolved, ResolvedSource,
};
use crate::rva::Rva;
use crate::sig::MAX_FIELD_OFFSET;

/// Schema identifier for serialized stripped runtime tables.
pub const RUNTIME_TABLE_SCHEMA: &str = "sledgehammer.runtime-table/1";

const MIN_CAPTURED_PROLOGUE: usize = 8;
const MAX_CAPTURED_PROLOGUE: usize = 16;

const fn quarantined_sentinel(kind: TargetKind) -> u32 {
    match kind {
        TargetKind::FieldOffset => u32::MAX,
        TargetKind::Function | TargetKind::Data | TargetKind::Vtable => 0,
    }
}

fn capture_prologue(image: &PeImage<'_>, rva: Rva, prologue_len: usize) -> Option<BytePattern> {
    let len = prologue_len.clamp(MIN_CAPTURED_PROLOGUE, MAX_CAPTURED_PROLOGUE);
    let bytes = image.read(rva, len)?;
    let hex = bytes
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(" ");
    BytePattern::parse(&hex).ok()
}

/// One stripped anchor entry inside a [`RuntimeTable`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeEntry {
    /// What the entry points at.
    pub kind: TargetKind,
    /// Resolved RVA (or field offset), or the kind-appropriate sentinel when quarantined
    /// (`0` for address kinds, `u32::MAX` for `field_offset`).
    pub value: u32,
    /// `true` when this entry had no valid offset at compile time and must not resolve.
    #[serde(default)]
    pub quarantined: bool,
    /// Optional 4..=32-byte prologue invariant checked in O(1) directly at `value`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prologue: Option<BytePattern>,
    /// Optional capability domain name for atomic domain quarantine.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    /// Marks `/OPT:ICF`-folded RVAs where inline prologue detours are unsafe.
    #[serde(default, skip_serializing_if = "is_false")]
    pub icf_shared: bool,
    /// Declarative preferred hook mechanism.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hook_mechanism: Option<HookPreference>,
}

/// Stripped per-build O(1) lookup table containing zero multi-anchor signatures.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeTable {
    /// Schema identifier ([`RUNTIME_TABLE_SCHEMA`]).
    pub schema: String,
    /// Lowercase hex SHA-256 of the single game build this table targets.
    pub build: String,
    /// [`AnchorTable::revision`] used to compile this table.
    pub table_version: u32,
    /// Compiled entries keyed by stable anchor ID.
    pub entries: BTreeMap<String, RuntimeEntry>,
}

impl RuntimeTable {
    /// Compiles a stripped [`RuntimeTable`] for one verified `build_sha256` from `table`
    /// and `image`.
    ///
    /// Every anchor missing from `table.builds[build_sha256]` or failing `kind.check` is
    /// emitted as a quarantined sentinel entry (`0` for address kinds, `u32::MAX` for
    /// `field_offset`). When `kind == TargetKind::Function`, `anchor.prologue.is_none()`,
    /// and `prologue_len > 0`, captures exact `prologue_len` bytes (clamped to `8..=16`)
    /// directly from `image` at the resolved RVA.
    pub fn compile(
        table: &AnchorTable,
        build_sha256: &str,
        image: &PeImage<'_>,
        prologue_len: usize,
    ) -> Result<Self, String> {
        let build = build_sha256.to_ascii_lowercase();
        if !is_valid_sha256(&build) {
            return Err(format!(
                "build '{build_sha256}' is not a valid 64-hex SHA-256 digest"
            ));
        }
        table.validate().map_err(|e| e.to_string())?;
        let Some(build_entry) = table.builds.get(&build) else {
            return Err(format!("build '{build}' is absent from anchor table"));
        };

        let mut entries = BTreeMap::new();
        for (id, anchor) in &table.anchors {
            let sentinel = quarantined_sentinel(anchor.kind);
            let mut value = sentinel;
            let mut quarantined = true;
            let mut prologue = anchor.prologue.clone();

            if let Some(&rva) = build_entry.offsets.get(id) {
                if anchor.kind.check(image, rva).is_ok() && rva.0 != sentinel {
                    if let Some(ref pattern) = prologue {
                        // Explicit prologue invariants must match the target build bytes at
                        // compile time; mismatches fail closed into quarantine.
                        if matches_bytes_at(image, rva, pattern).is_ok() {
                            value = rva.0;
                            quarantined = false;
                        }
                    } else if anchor.kind == TargetKind::Function && prologue_len > 0 {
                        // Cannot read enough bytes for the requested prologue invariant ->
                        // stay quarantined.
                        if let Some(captured) = capture_prologue(image, rva, prologue_len) {
                            prologue = Some(captured);
                            value = rva.0;
                            quarantined = false;
                        }
                    } else {
                        value = rva.0;
                        quarantined = false;
                    }
                }
            }

            entries.insert(
                id.clone(),
                RuntimeEntry {
                    kind: anchor.kind,
                    value,
                    quarantined,
                    prologue,
                    domain: anchor.domain.clone(),
                    icf_shared: anchor.icf_shared,
                    hook_mechanism: anchor.hook_mechanism,
                },
            );
        }

        let compiled = Self {
            schema: RUNTIME_TABLE_SCHEMA.to_owned(),
            build,
            table_version: table.revision,
            entries,
        };
        compiled.validate()?;
        Ok(compiled)
    }

    /// Validates schema version, build digest, and per-entry hardening invariants.
    pub fn validate(&self) -> Result<(), String> {
        if self.schema != RUNTIME_TABLE_SCHEMA {
            return Err(format!(
                "unsupported runtime table schema '{}', expected '{RUNTIME_TABLE_SCHEMA}'",
                self.schema
            ));
        }
        if !is_valid_sha256(&self.build) {
            return Err(format!(
                "runtime table build '{}' is not a lowercase SHA-256 hex digest",
                self.build
            ));
        }
        for (id, entry) in &self.entries {
            validate_hook_mechanism(entry.kind, entry.icf_shared, entry.hook_mechanism)
                .map_err(|why| format!("entry '{id}': {why}"))?;
            if let Some(domain) = &entry.domain {
                validate_domain(domain).map_err(|why| format!("entry '{id}': {why}"))?;
            }
            if let Some(prologue) = &entry.prologue {
                validate_prologue(prologue, entry.kind)
                    .map_err(|why| format!("entry '{id}': {why}"))?;
            }
            let sentinel = quarantined_sentinel(entry.kind);
            if entry.quarantined {
                if entry.value != sentinel {
                    return Err(format!(
                        "entry '{id}': quarantined {:?} entry must use sentinel {sentinel:#X}, got {:#X}",
                        entry.kind, entry.value
                    ));
                }
            } else if entry.value == sentinel {
                return Err(format!(
                    "entry '{id}': non-quarantined {:?} entry must not use sentinel {sentinel:#X}",
                    entry.kind
                ));
            } else if entry.kind == TargetKind::FieldOffset && entry.value > MAX_FIELD_OFFSET {
                return Err(format!(
                    "entry '{id}': field offset {:#X} exceeds {MAX_FIELD_OFFSET:#X}",
                    entry.value
                ));
            }
        }
        Ok(())
    }

    /// Resolves every entry in O(1) without scanning `.text`: verifies the build SHA-256,
    /// entry quarantine flag, `TargetKind::check`, and any local `prologue` invariant.
    #[must_use]
    pub fn resolve(&self, exe_sha256: &str, image: &PeImage<'_>) -> Resolution {
        let exe_sha256 = exe_sha256.to_ascii_lowercase();
        let known_build = is_valid_sha256(&self.build) && self.build == exe_sha256;
        let mut resolution = Resolution {
            exe_sha256: exe_sha256.clone(),
            known_build,
            table_version: self.table_version,
            resolved: BTreeMap::new(),
            failed: BTreeMap::new(),
        };

        if let Err(why) = self.validate() {
            for id in self.entries.keys() {
                resolution.failed.insert(
                    id.clone(),
                    ResolveFailure {
                        attempts: vec![format!("invalid runtime table: {why}")],
                    },
                );
            }
            return resolution;
        }

        if !known_build {
            let msg = format!(
                "unknown build: runtime table targets {}, running {exe_sha256}",
                self.build
            );
            for id in self.entries.keys() {
                resolution.failed.insert(
                    id.clone(),
                    ResolveFailure {
                        attempts: vec![msg.clone()],
                    },
                );
            }
            return resolution;
        }

        for (id, entry) in &self.entries {
            if entry.quarantined || entry.value == quarantined_sentinel(entry.kind) {
                resolution.failed.insert(
                    id.clone(),
                    ResolveFailure {
                        attempts: vec!["entry is quarantined".to_owned()],
                    },
                );
                continue;
            }
            let rva = Rva(entry.value);
            if let Err(why) = entry.kind.check(image, rva) {
                resolution.failed.insert(
                    id.clone(),
                    ResolveFailure {
                        attempts: vec![why],
                    },
                );
                continue;
            }
            if let Some(prologue) = &entry.prologue {
                // A detour another tool placed is not a wrong address: the entry stays
                // resolved, and `entry_state` reports what was seen.
                if let Err(why) = classify_entry(image, rva, prologue) {
                    resolution.failed.insert(
                        id.clone(),
                        ResolveFailure {
                            attempts: vec![why],
                        },
                    );
                    continue;
                }
            }
            resolution.resolved.insert(
                id.clone(),
                Resolved {
                    rva,
                    source: ResolvedSource::Table,
                },
            );
        }

        resolution
    }

    /// How the entry bytes of `id` compare with its invariant in `image`. `None` when the
    /// entry is unknown, quarantined, carries no invariant, or does not match at all.
    #[must_use]
    pub fn entry_state(&self, id: &str, image: &PeImage<'_>) -> Option<EntryState> {
        let entry = self.entries.get(id)?;
        if entry.quarantined {
            return None;
        }
        let prologue = entry.prologue.as_ref()?;
        classify_entry(image, Rva(entry.value), prologue).ok()
    }

    /// Computes capability-domain quarantine across this runtime table for `resolution`.
    #[must_use]
    pub fn domain_quarantine(&self, resolution: &Resolution) -> DomainQuarantine {
        collect_domain_quarantine(
            resolution,
            self.entries
                .iter()
                .map(|(id, entry)| (id.as_str(), entry.domain.as_deref())),
        )
    }

    /// Returns the RVA of `id` from `resolution` only if `id` resolved AND its capability
    /// domain (if any) has zero failed entries in this runtime table.
    pub fn resolve_checked(
        &self,
        resolution: &Resolution,
        id: &str,
    ) -> Result<Rva, DomainLookupError> {
        let domain = self.entries.get(id).and_then(|e| e.domain.as_deref());
        checked_rva_lookup(
            resolution,
            domain,
            self.entries
                .iter()
                .map(|(entry_id, entry)| (entry_id.as_str(), entry.domain.as_deref())),
            id,
        )
    }
}
