//! Exact-build address packages. An external trust decision is required before opening.
use crate::{is_valid_sha256, shrt::ShrtTable, TargetKind};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

/// Manifest format identifier.
pub const SCHEMA: &str = "sledgehammer.address-package/1";
/// Supported platform triple.
pub const TARGET: &str = "x86_64-pc-windows-msvc";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
/// Disposition of a public binding.
pub enum Status {
    /// Reviewed for this build.
    Available,
    /// Explicitly unavailable on this build.
    Held,
    /// Permanently reserved identity.
    Retired,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
/// Public identity and compatibility metadata.
pub struct Symbol {
    /// Durable semantic name.
    pub key: String,
    /// Library-scoped number independent of table slots.
    pub id: u64,
    /// Location interpretation.
    pub kind: TargetKind,
    /// Capability group.
    pub domain: String,
    /// Reviewed contract version.
    pub contract_revision: u32,
    /// Release disposition.
    pub status: Status,
    /// Public field owner only.
    pub owner: Option<String>,
    /// Field size in bytes only.
    pub width: Option<u64>,
    /// Commitment to a database record across migrations.
    pub record_sha256: Option<String>,
    /// Commitment to reviewed semantics without private notes.
    pub contract_sha256: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
/// Public metadata for one release.
pub struct Manifest {
    /// Format identifier.
    pub schema: String,
    /// Publisher-selected namespace.
    pub library: String,
    /// Increasing revision starting at one.
    pub release: u32,
    /// Digest of previous manifest bytes.
    pub parent_sha256: Option<String>,
    /// Exact module SHA-256.
    pub build: String,
    /// Digest of the lineage database.
    pub database_sha256: String,
    /// Platform triple.
    pub target: String,
    /// Digest of the stripped table.
    pub payload_sha256: String,
    /// All public identities, including tombstones.
    pub symbols: Vec<Symbol>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
/// One client's feature requirements.
pub struct Requirements {
    /// Required library namespace.
    pub library: String,
    /// Independently evaluated features.
    pub features: Vec<Feature>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
/// One independently gated feature.
pub struct Feature {
    /// Client-defined label.
    pub name: String,
    /// All required and optional inputs.
    pub dependencies: Vec<Dependency>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
/// A typed dependency selected by exactly one name or number.
pub struct Dependency {
    /// Semantic selector.
    pub key: Option<String>,
    /// Numeric selector.
    pub id: Option<u64>,
    /// Expected location interpretation.
    pub kind: TargetKind,
    /// Required capability group.
    pub domain: String,
    /// Exact reviewed revision.
    pub contract_revision: u32,
    #[serde(default)]
    /// Exact reviewed contract commitment, copied from the manifest the client was
    /// built against. Absent accepts any commitment at `contract_revision`.
    pub contract_sha256: Option<String>,
    #[serde(default)]
    /// Whether failure leaves the feature enabled.
    pub optional: bool,
}
#[derive(Serialize)]
/// Compatibility results without locations.
pub struct Report {
    /// Whether all required dependencies resolve.
    pub compatible: bool,
    /// Individual feature decisions.
    pub features: Vec<FeatureReport>,
}
#[derive(Serialize)]
/// Decision for one feature.
pub struct FeatureReport {
    /// Requested feature.
    pub name: String,
    /// Whether all mandatory inputs resolve.
    pub enabled: bool,
    /// Results in request order.
    pub dependencies: Vec<Outcome>,
}
#[derive(Serialize)]
/// One compatibility decision.
pub struct Outcome {
    /// Requested semantic selector.
    pub key: Option<String>,
    /// Requested numeric selector.
    pub id: Option<u64>,
    /// Whether the dependency was optional.
    pub optional: bool,
    /// Failure reason or none on success.
    pub reason: Option<&'static str>,
}

/// An integrity-checked, library-scoped table.
pub struct Package {
    manifest: Manifest,
    ids: BTreeMap<u64, usize>,
    keys: BTreeMap<String, usize>,
    values: Vec<u32>,
}

fn identifier(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.split('.').all(|p| {
            !p.is_empty()
                && p.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        })
}

impl Package {
    /// Verify the complete manifest/table pair before exposing any individual binding.
    pub fn open(
        manifest: &[u8],
        payload: &[u8],
        library: &str,
        build: &str,
    ) -> Result<Self, String> {
        let m: Manifest = serde_json::from_slice(manifest).map_err(|e| e.to_string())?;
        if !is_valid_sha256(&m.database_sha256)
            || m.schema != SCHEMA
            || m.target != TARGET
            || m.library != library
            || !identifier(library)
            || m.build != build
            || !is_valid_sha256(build)
            || m.release == 0
            || m.symbols.is_empty()
            || m.symbols.windows(2).any(|pair| pair[0].id >= pair[1].id)
            || (m.release == 1) != m.parent_sha256.is_none()
            || m.parent_sha256
                .as_ref()
                .is_some_and(|s| !is_valid_sha256(s))
            || m.payload_sha256
                != Sha256::digest(payload)
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()
        {
            return Err("wrong library, build, release, schema, target or payload digest".into());
        }
        let table = ShrtTable::parse(payload.into()).map_err(|e| e.to_string())?;
        let expected = table
            .build()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        if expected != build
            || table.table_version() != m.release
            || table.id_base() != 1
            || table.id_count() != m.symbols.len()
            || table.entries().count() != m.symbols.len()
            || table.names().count() != m.symbols.len()
        {
            return Err("table header or count mismatch".into());
        }
        let mut ids = BTreeMap::new();
        let mut keys = BTreeMap::new();
        let mut values = Vec::new();
        let mut slots = BTreeSet::new();
        let mut domains = BTreeSet::new();
        for (index, s) in m.symbols.iter().enumerate() {
            let (slot, e) = table
                .find(&s.key)
                .ok_or_else(|| format!("missing {}", s.key))?;
            values.push(e.value);
            domains.insert(&s.domain);
            let field = match (&s.owner, s.width) {
                (Some(owner), Some(1 | 2 | 4 | 8)) => {
                    s.kind == TargetKind::FieldOffset && identifier(owner)
                }
                (None, None) => s.kind != TargetKind::FieldOffset,
                _ => false,
            };
            if !field
                || !identifier(&s.key)
                || !s.key.contains('.')
                || !identifier(&s.domain)
                || s.id == 0
                || s.contract_revision == 0
                || keys.insert(s.key.clone(), index).is_some()
                || ids.insert(s.id, index).is_some()
                || !slots.insert(slot)
                || s.record_sha256
                    .as_ref()
                    .is_some_and(|v| !is_valid_sha256(v))
                || s.contract_sha256
                    .as_ref()
                    .is_some_and(|v| !is_valid_sha256(v))
                || (s.status == Status::Available && s.contract_sha256.is_none())
                || (s.record_sha256.is_some()
                    != (matches!(s.kind, TargetKind::Function | TargetKind::Vtable)
                        && s.contract_sha256.is_some()))
                || e.hook.is_some()
                || e.prologue.is_some()
                || (e.icf_shared && (e.kind != TargetKind::Function || e.quarantined))
                || crate::anchor::validate_domain(&s.domain).is_err()
                || e.kind != s.kind
                || e.domain.and_then(|i| table.domain(i)) != Some(&s.domain)
                || e.quarantined != (s.status != Status::Available)
                || (e.quarantined && e.value != 0)
                || (!e.quarantined
                    && if e.kind == TargetKind::FieldOffset {
                        e.value > crate::MAX_FIELD_OFFSET
                    } else {
                        e.value == 0
                    })
            {
                return Err(format!("invalid or inconsistent symbol {}", s.key));
            }
        }
        if domains.len() != table.domain_count() {
            return Err("unexpected domain dictionary".into());
        }
        Ok(Self {
            manifest: m,
            keys,
            ids,
            values,
        })
    }
    /// Open the immediate predecessor pinned by this package, checking the complete
    /// identity history including tombstones. Trust derives from the current manifest.
    /// This verifies the previous declared build, not an installed previous executable.
    pub fn open_parent(&self, manifest: &[u8], payload: &[u8]) -> Result<Package, String> {
        let digest = Sha256::digest(manifest)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let current = &self.manifest;
        if current.parent_sha256.as_ref() != Some(&digest) {
            return Err("expected exact parent manifest".into());
        }
        let prior: Manifest = serde_json::from_slice(manifest).map_err(|e| e.to_string())?;
        if prior.release.checked_add(1) != Some(current.release) {
            return Err("nonconsecutive parent release".into());
        }
        let previous = Self::open(manifest, payload, &current.library, &prior.build)?;
        for old in &previous.manifest.symbols {
            let index = self.ids.get(&old.id).ok_or("parent identity omitted")?;
            let next = &current.symbols[*index];
            if next.key != old.key
                || next.kind != old.kind
                || next.domain != old.domain
                || next.owner != old.owner
                || next.width != old.width
                || next.contract_revision < old.contract_revision
                || (old.status == Status::Retired && next.status != Status::Retired)
                || (next.status != Status::Available
                    && (next.contract_revision != old.contract_revision
                        || next.contract_sha256 != old.contract_sha256
                        || next.record_sha256 != old.record_sha256))
                || (next.contract_revision == old.contract_revision
                    && old.contract_sha256.is_some()
                    && next.contract_sha256 != old.contract_sha256)
            {
                return Err(format!("incompatible parent identity {}", old.key));
            }
        }
        Ok(previous)
    }

    /// Metadata verified against the payload.
    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }
    /// A location only. This API provides no permission or ABI for calling code.
    pub fn lookup(&self, library: &str, d: &Dependency) -> Result<u32, &'static str> {
        if library != self.manifest.library {
            return Err("wrong_library");
        }
        let index = match (&d.key, d.id) {
            (Some(k), None) => self.keys.get(k),
            (None, Some(id)) => self.ids.get(&id),
            _ => return Err("invalid_selector"),
        }
        .ok_or("missing")?;
        let symbol = &self.manifest.symbols[*index];
        if d.kind != symbol.kind {
            return Err("wrong_kind");
        }
        if d.domain != symbol.domain {
            return Err("wrong_domain");
        }
        if d.contract_revision != symbol.contract_revision
            || d.contract_sha256
                .as_ref()
                .is_some_and(|c| symbol.contract_sha256.as_ref() != Some(c))
        {
            return Err("wrong_contract");
        }
        match symbol.status {
            Status::Held => Err("held"),
            Status::Retired => Err("retired"),
            Status::Available => Ok(self.values[*index]),
        }
    }
    /// Evaluate features independently without returning locations.
    pub fn check(&self, r: &Requirements) -> Result<Report, String> {
        if r.library != self.manifest.library || r.features.is_empty() {
            return Err("wrong library or empty requirements".into());
        }
        let mut features = Vec::new();
        let mut names = BTreeSet::new();
        for f in &r.features {
            if f.name.trim().is_empty() || !names.insert(&f.name) || f.dependencies.is_empty() {
                return Err("invalid or duplicate feature".into());
            }
            let mut dependencies = Vec::new();
            for d in &f.dependencies {
                if d.key.is_some() == d.id.is_some()
                    || d.key.as_ref().is_some_and(|k| !identifier(k))
                    || d.id == Some(0)
                    || d.contract_revision == 0
                    || !identifier(&d.domain)
                    || d.contract_sha256
                        .as_ref()
                        .is_some_and(|c| !is_valid_sha256(c))
                {
                    return Err("invalid dependency".into());
                }
                dependencies.push(Outcome {
                    key: d.key.clone(),
                    id: d.id,
                    optional: d.optional,
                    reason: self.lookup(&r.library, d).err(),
                });
            }
            features.push(FeatureReport {
                name: f.name.clone(),
                enabled: dependencies
                    .iter()
                    .all(|o| o.optional || o.reason.is_none()),
                dependencies,
            });
        }
        Ok(Report {
            compatible: features.iter().all(|f| f.enabled),
            features,
        })
    }
}

/// Independently authenticated Ed25519 key and optional upgrade constraints.
#[cfg(feature = "package-signing")]
pub struct PublisherPolicy<'a> {
    /// Trusted 32-byte compressed Ed25519 public key.
    pub public_key: [u8; 32],
    /// Lowest permissible revision, inclusive.
    pub minimum_release: Option<u32>,
    /// SHA-256 of the exact authenticated previous manifest for a direct upgrade.
    pub expected_parent: Option<&'a str>,
}

#[cfg(feature = "package-signing")]
impl Package {
    /// Authenticate exact manifest bytes, validate the payload and enforce upgrade policy.
    /// The trusted public key and expected identities must come from outside the package.
    pub fn open_verified(
        manifest: &[u8],
        payload: &[u8],
        library: &str,
        build: &str,
        policy: &PublisherPolicy<'_>,
        signature: &[u8],
    ) -> Result<Self, String> {
        use ed25519_dalek::{Signature, VerifyingKey};
        let key =
            VerifyingKey::from_bytes(&policy.public_key).map_err(|_| "invalid publisher key")?;
        let sig =
            Signature::from_slice(signature).map_err(|_| "expected 64-byte Ed25519 signature")?;
        key.verify_strict(manifest, &sig)
            .map_err(|_| "publisher signature verification failed")?;
        let package = Self::open(manifest, payload, library, build)?;
        let m = package.manifest();
        if policy
            .minimum_release
            .is_some_and(|n| n == 0 || m.release < n)
        {
            return Err("release below minimum or invalid minimum".into());
        }
        if policy
            .expected_parent
            .is_some_and(|hash| m.parent_sha256.as_deref() != Some(hash))
        {
            return Err("unexpected parent manifest".into());
        }
        Ok(package)
    }
}
