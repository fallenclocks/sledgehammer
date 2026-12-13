//! Checked import of private, declarative metadata. No locator is ever opened here.
//!
//! Version 1 uses a JSON envelope with `schema = "sledgehammer.observations/1"`,
//! `fixture = false`, the selected `build` SHA-256, `sources` and `records`.
//! Minor version 1.1 (`sledgehammer.observations/1.1`) adds an optional source
//! `member`, the normalized path of an archive member inside the package named by
//! `locator`. Other major versions and newer minors are reported as unsupported.
//! See [`Source`] and [`Record`] for the two row types. IDs are document-local
//! aliases on input and canonical SHA-256 keys on output. A canonical envelope can
//! be read again only against an inventory that still validates its sources.
//!
//! A content source may declare `requests` and `content_only` in its domain and
//! `uses_selector` in a registry scope such as `quest_vm.u16`. A registration
//! source declares `routes_to` in that exact scope. An access source declares
//! `calls`, `reads` and `writes` with a module digest as scope. Both native kinds
//! reference indexed modules using `sha256+0xRVA`. A field is `owner+0xOFFSET:u16`.
//! `display_text` takes a language tag as scope. Other predicates remain inert.
//! The original inputs and all explanations must stay on the developer's machine.

use std::collections::BTreeMap;
use std::io::Read;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sledgehammer_scan::is_valid_sha256;

mod query;
pub use query::{Explanation, Outcome};

/// Schema family shared with external metadata adapters.
pub const SCHEMA_FAMILY: &str = "sledgehammer.observations";
/// The only supported major version.
pub const SCHEMA_MAJOR: u32 = 1;
/// Newest understood minor version of [`SCHEMA_MAJOR`].
pub const SCHEMA_MINOR: u32 = 1;

/// Parse `sledgehammer.observations/MAJOR[.MINOR]`. A missing minor is 0.
#[must_use]
pub fn schema_version(schema: &str) -> Option<(u32, u32)> {
    let version = schema.strip_prefix(SCHEMA_FAMILY)?.strip_prefix('/')?;
    let (major, minor) = version.split_once('.').unwrap_or((version, "0"));
    // Canonical decimal only: no sign, no leading zero, at most nine digits.
    let number = |s: &str| {
        (!s.is_empty()
            && s.len() <= 9
            && s.bytes().all(|b| b.is_ascii_digit())
            && (s == "0" || !s.starts_with('0')))
        .then(|| s.parse().ok())
        .flatten()
    };
    Some((number(major)?, number(minor)?))
}

/// Identity supplied by the installation scanner, never by the metadata adapter.
#[derive(Debug, Clone)]
pub struct VerifiedSource {
    /// SHA-256 of this occurrence in the active inventory.
    pub sha256: String,
    /// True for a successfully decoded native module.
    pub is_module: bool,
}

/// Verified files by slash-separated, installation-relative path.
pub type Inventory = BTreeMap<String, VerifiedSource>;

/// A source occurrence. Distinct locators preserve separate provenance.
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Source {
    /// Source alias on input or stable occurrence key on output.
    pub id: String,
    /// `content`, `registration` or `access`.
    pub kind: String,
    /// Relative path to a verified inventory entry.
    pub locator: String,
    /// Digest of this package or module.
    pub sha256: String,
    /// Reader that supplied the facts.
    pub reader: String,
    /// Reader version.
    pub version: String,
    /// Declaration namespace shared by related facts.
    pub domain: String,
    /// Normalized archive member path inside the package at `locator` (1.1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member: Option<String>,
}

/// A single reported fact. No field can assert a reviewed binding.
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Record {
    /// Fact alias on input or immutable key on output.
    pub id: String,
    /// Owning [`Source::id`].
    pub source: String,
    /// Key, selector or native address.
    pub subject: String,
    /// Reported relation.
    pub predicate: String,
    /// Value or destination.
    pub object: String,
    /// Content domain, registry and width, module digest or language.
    pub scope: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    schema: String,
    fixture: bool,
    build: String,
    sources: Vec<Source>,
    records: Vec<Record>,
}

/// An immutable, validated exchange. Its lookup tables are rebuilt on load.
#[derive(Debug, Serialize)]
#[serde(transparent)]
pub struct Observations {
    doc: Envelope,
    #[serde(skip)]
    forward: BTreeMap<String, Vec<usize>>,
    #[serde(skip)]
    reverse: BTreeMap<String, Vec<usize>>,
}

/// Resource limits applied to expanded input, including adapters that decompress
/// bytes before handing their reader to this module.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Maximum expanded document size in bytes.
    pub bytes: usize,
    /// Maximum bytes in one decoded text field.
    pub field_bytes: usize,
    /// Maximum number of locator components.
    pub depth: usize,
    /// Maximum total source and record entries before deduplication.
    pub entries: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            bytes: 16 * 1024 * 1024,
            field_bytes: 4096,
            depth: 32,
            entries: 65_536,
        }
    }
}

fn key(parts: &[&str]) -> String {
    let mut hash = Sha256::new();
    for part in parts {
        hash.update((part.len() as u64).to_be_bytes());
        hash.update(part.as_bytes());
    }
    hash.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

fn check_path(path: &str, limits: Limits) -> Result<(), String> {
    if path.contains(['\\', ':'])
        || path.split('/').count() > limits.depth
        || path.split('/').any(|p| matches!(p, "" | "." | ".."))
    {
        return Err("invalid observation locator".into());
    }
    Ok(())
}

fn check_fields(fields: &[&str], limits: Limits) -> Result<(), String> {
    if fields
        .iter()
        .any(|s| s.trim().is_empty() || s.len() > limits.field_bytes || s.contains('\0'))
    {
        return Err("missing or oversized observation field".into());
    }
    Ok(())
}

fn width(scope: &str) -> Option<usize> {
    match scope {
        "u8" => Some(2),
        "u16" => Some(4),
        "u32" => Some(8),
        "u64" => Some(16),
        _ => None,
    }
}

fn hex(value: &str, digits: usize) -> Result<u64, String> {
    let s = value
        .strip_prefix("0x")
        .ok_or("expected hexadecimal value")?;
    if s.is_empty() || s.len() > digits || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid or overflowing hexadecimal value".into());
    }
    u64::from_str_radix(s, 16).map_err(|e| e.to_string())
}

fn selector(value: &str, scope: &str) -> Result<String, String> {
    let digits = scope
        .rsplit_once('.')
        .filter(|(n, _)| !n.is_empty())
        .and_then(|(_, w)| width(w))
        .ok_or("selector scope requires a registry and width")?;
    Ok(format!("0x{:0digits$X}", hex(value, digits)?))
}

fn address(value: &str, module: &str) -> Result<String, String> {
    let offset = value
        .strip_prefix(module)
        .and_then(|v| v.strip_prefix('+'))
        .ok_or("wrong observation module")?;
    Ok(format!("{module}+0x{:X}", hex(offset, 8)?))
}

fn field(value: &str) -> Result<String, String> {
    let (owner, rest) = value.split_once('+').ok_or("missing field owner")?;
    let (offset, w) = rest.split_once(':').ok_or("missing field width")?;
    if owner.trim().is_empty() || width(w).is_none() {
        return Err("invalid field owner or width".into());
    }
    Ok(format!("{owner}+0x{:X}:{w}", hex(offset, 8)?))
}

impl Source {
    fn validate(&self, inventory: &Inventory, limits: Limits) -> Result<(), String> {
        check_fields(
            &[
                &self.id,
                &self.kind,
                &self.locator,
                &self.sha256,
                &self.reader,
                &self.version,
                &self.domain,
            ],
            limits,
        )?;
        check_path(&self.locator, limits)?;
        if let Some(member) = &self.member {
            // Native sources are modules; only content can live inside a package.
            if self.kind != "content" {
                return Err("archive member on a native observation source".into());
            }
            // Members are checked like locators, so none can climb out of its package.
            check_fields(&[member], limits)?;
            check_path(member, limits)?;
        }
        let module = match self.kind.as_str() {
            "content" => false,
            "registration" | "access" => true,
            _ => return Err("unknown observation source kind".into()),
        };
        let file = inventory
            .get(&self.locator)
            .ok_or("observation source missing from inventory")?;
        if self.sha256 != file.sha256 || !is_valid_sha256(&self.sha256) || file.is_module != module
        {
            return Err("stale or incompatible observation source".into());
        }
        Ok(())
    }
}

impl Record {
    fn normalize(&mut self, src: &Source) -> Result<(), String> {
        let kind = src.kind.as_str();
        match self.predicate.as_str() {
            "requests" | "content_only" if kind == "content" && self.scope == src.domain => (),
            "uses_selector" if kind == "content" => {
                self.object = selector(&self.object, &self.scope)?
            }
            "routes_to" if kind == "registration" => {
                self.subject = selector(&self.subject, &self.scope)?;
                self.object = address(&self.object, &src.sha256)?;
            }
            "calls" | "reads" | "writes" if kind == "access" && self.scope == src.sha256 => {
                self.subject = address(&self.subject, &src.sha256)?;
                self.object = if self.predicate == "calls" {
                    address(&self.object, &src.sha256)?
                } else {
                    field(&self.object)?
                };
            }
            "requests" | "content_only" | "uses_selector" | "routes_to" | "calls" | "reads"
            | "writes" => return Err("observation source or scope mismatch".into()),
            _ => (), // Unknown facts are retained for inspection, never followed.
        }
        Ok(())
    }
}

/// Outcome of a reader attempt. Only a supported document reaches the sink.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// The complete document was checked and delivered.
    Supported,
    /// The schema requires a different reader.
    Unsupported,
    /// Reading stopped early because of a limit, I/O or cancellation.
    Partial,
    /// Malformed input or an identity mismatch.
    Invalid,
}

/// A reader report. Counts reflect facts and sources actually delivered.
#[derive(Debug)]
pub struct Report {
    /// Completion status.
    pub status: Status,
    /// Verified source occurrences delivered.
    pub sources: usize,
    /// Verified facts delivered.
    pub records: usize,
    /// Local diagnostics. Empty on success.
    pub detail: String,
}

impl Report {
    fn stopped(status: Status, detail: impl Into<String>) -> Self {
        Self {
            status,
            sources: 0,
            records: 0,
            detail: detail.into(),
        }
    }
}

impl From<String> for Report {
    fn from(detail: String) -> Self {
        Self::stopped(Status::Invalid, detail)
    }
}

impl From<&str> for Report {
    fn from(detail: &str) -> Self {
        Self::stopped(Status::Invalid, detail)
    }
}

impl Observations {
    /// Read and validate a complete exchange against the selected installation.
    ///
    /// # Errors
    /// Rejects fixtures, stale identities, malformed records and oversized input.
    pub fn read(input: impl Read, build: &str, inventory: &Inventory) -> Result<Self, String> {
        Self::checked(input, build, inventory, Limits::default(), || false).map_err(|e| e.detail)
    }

    /// Deliver the complete exchange to a sink after checking every source and
    /// record. On cancellation or any error the sink is never called.
    pub fn read_into(
        input: impl Read,
        build: &str,
        inventory: &Inventory,
        limits: Limits,
        cancelled: impl FnMut() -> bool,
        sink: impl FnOnce(Self),
    ) -> Report {
        match Self::checked(input, build, inventory, limits, cancelled) {
            Ok(set) => {
                let report = Report {
                    status: Status::Supported,
                    sources: set.sources().len(),
                    records: set.len(),
                    detail: String::new(),
                };
                sink(set);
                report
            }
            Err(report) => report,
        }
    }

    fn checked(
        input: impl Read,
        build: &str,
        inventory: &Inventory,
        limits: Limits,
        mut cancelled: impl FnMut() -> bool,
    ) -> Result<Self, Report> {
        if !is_valid_sha256(build) || !inventory.values().any(|s| s.is_module && s.sha256 == build)
        {
            return Err("unknown observation build".into());
        }
        let mut input = input.take((limits.bytes as u64).saturating_add(1));
        let mut bytes = Vec::new();
        let mut chunk = [0; 8192];
        loop {
            if cancelled() {
                return Err(Report::stopped(
                    Status::Partial,
                    "observation import cancelled",
                ));
            }
            let n = input
                .read(&mut chunk)
                .map_err(|e| Report::stopped(Status::Partial, e.to_string()))?;
            if n == 0 {
                break;
            }
            if bytes.len() + n > limits.bytes {
                return Err(Report::stopped(
                    Status::Partial,
                    "observation byte limit exceeded",
                ));
            }
            bytes.extend_from_slice(&chunk[..n]);
        }
        let mut doc: Envelope = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
        let minor = match schema_version(&doc.schema) {
            Some((SCHEMA_MAJOR, minor)) if minor <= SCHEMA_MINOR => minor,
            Some((SCHEMA_MAJOR, _)) => {
                return Err(Report::stopped(
                    Status::Unsupported,
                    "unsupported_minor: newer observation schema",
                ))
            }
            Some(_) => {
                return Err(Report::stopped(
                    Status::Unsupported,
                    "unsupported_major: unknown observation schema major version",
                ))
            }
            None => {
                return Err(Report::stopped(
                    Status::Unsupported,
                    "unsupported_schema: not an observation exchange",
                ))
            }
        };
        if doc.fixture || doc.build != build {
            return Err("fixture or mismatched observation build".into());
        }
        if doc.sources.len() + doc.records.len() > limits.entries {
            return Err(Report::stopped(
                Status::Partial,
                "observation entry limit exceeded",
            ));
        }

        let mut aliases = BTreeMap::new();
        let mut sources = BTreeMap::new();
        for mut s in doc.sources {
            if cancelled() {
                return Err(Report::stopped(
                    Status::Partial,
                    "observation import cancelled",
                ));
            }
            s.validate(inventory, limits)?;
            if s.member.is_some() && minor < 1 {
                return Err("archive member requires observation schema 1.1".into());
            }
            let mut parts = vec![
                "source", build, &s.kind, &s.locator, &s.sha256, &s.reader, &s.version, &s.domain,
            ];
            // Version 1.0 identities are unchanged; a member adds one more part.
            parts.extend(s.member.as_deref());
            let id = key(&parts);
            if aliases
                .insert(s.id, id.clone())
                .is_some_and(|old| old != id)
            {
                return Err("conflicting observation source IDs".into());
            }
            s.id = id.clone();
            sources.insert(id, s);
        }

        let mut seen = BTreeMap::new();
        let mut records = BTreeMap::new();
        for mut r in doc.records {
            if cancelled() {
                return Err(Report::stopped(
                    Status::Partial,
                    "observation import cancelled",
                ));
            }
            check_fields(
                &[
                    &r.id,
                    &r.source,
                    &r.subject,
                    &r.predicate,
                    &r.object,
                    &r.scope,
                ],
                limits,
            )?;
            r.source = aliases
                .get(&r.source)
                .ok_or("dangling observation source")?
                .clone();
            r.normalize(&sources[&r.source])?;
            let id = key(&[
                "record",
                &r.source,
                &r.subject,
                &r.predicate,
                &r.object,
                &r.scope,
            ]);
            if seen.insert(r.id, id.clone()).is_some_and(|old| old != id) {
                return Err("conflicting observation record IDs".into());
            }
            r.id = id.clone();
            records.insert(id, r);
        }
        doc.sources = sources.into_values().collect();
        doc.records = records.into_values().collect();
        // Replacing short local aliases with digest keys can grow a document.
        // Bound the persisted form too, so a subsequent read can always reopen it.
        if serde_json::to_vec(&doc).map_err(|e| e.to_string())?.len() > limits.bytes {
            return Err(Report::stopped(
                Status::Partial,
                "canonical observation byte limit exceeded",
            ));
        }
        let mut set = Self {
            doc,
            forward: BTreeMap::new(),
            reverse: BTreeMap::new(),
        };
        for (index, r) in set.doc.records.iter().enumerate() {
            set.forward
                .entry(r.subject.clone())
                .or_default()
                .push(index);
            set.reverse.entry(r.object.clone()).or_default().push(index);
        }
        Ok(set)
    }

    /// Number of distinct facts.
    #[must_use]
    pub fn len(&self) -> usize {
        self.doc.records.len()
    }

    /// True for a valid document with no observations.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.doc.records.is_empty()
    }

    /// Canonical facts, including unknown predicates.
    #[must_use]
    pub fn records(&self) -> &[Record] {
        &self.doc.records
    }

    /// Verified source occurrences, keyed by their canonical identities.
    #[must_use]
    pub fn sources(&self) -> &[Source] {
        &self.doc.sources
    }

    fn source(&self, r: &Record) -> &Source {
        // The reader validates every reference and sorts sources by canonical key.
        &self.doc.sources[self
            .doc
            .sources
            .binary_search_by(|s| s.id.cmp(&r.source))
            .unwrap()]
    }
}
