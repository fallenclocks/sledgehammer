//! Watchpoint observations: what a hardware watchpoint showed about one field, kept
//! apart from what the field is called.
//!
//! A recorded watchpoint hit proves a **locator**: this instruction, in this build,
//! touched the watched bytes through `[object + offset]`. It proves nothing about the
//! **label** (`player.health`): that is a proposal until other evidence supports it.
//! An observation therefore carries the locator facts the game reported, and a separate
//! [`WatchpointObservation::label_evidence`] grade that starts at
//! [`Evidence::AiProposed`]. Only a person, with a recorded reason, raises it today.
//!
//! The recorder writes these files (`sledgehammer-recorder::watch_promote`) and
//! `auto-bind` reads them. Both use the types here, so there is one definition.
//! Observation files hold game details (decorated class names among them) and stay in
//! `.sledgehammer-local/`.

use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::Path;

use serde::{Deserialize, Serialize};
use sledgehammer_scan::anchor::is_valid_sha256;
use sledgehammer_scan::sig::{Signature, MAX_FIELD_OFFSET};

use crate::naming::Evidence;

/// Schema identifier written for watchpoint observation batches.
pub const WATCHPOINT_OBSERVATION_SCHEMA: &str = "sledgehammer.watchpoint-observation/2";

/// The first schema. Read for compatibility: every label in it reads as
/// [`Evidence::AiProposed`], seen in one session, with no owner.
pub const WATCHPOINT_OBSERVATION_SCHEMA_V1: &str = "sledgehammer.watchpoint-observation/1";

/// Maximum byte length accepted for a capability domain string.
const MAX_DOMAIN_LEN: usize = 64;

/// Maximum byte length accepted for an observation anchor identifier.
const MAX_ID_LEN: usize = 128;

/// Game sessions remembered per observation (each one counts once in `sessions`).
pub const MAX_SESSION_IDS: usize = 64;

/// Maximum byte length of a decorated owner class name.
const MAX_CLASS_LEN: usize = 512;

/// Maximum byte length of a label reason.
const MAX_REASON_LEN: usize = 1024;

/// Batch of watchpoint field observations bound to one exact executable build.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WatchpointObservationBatch {
    /// Schema identifier ([`WATCHPOINT_OBSERVATION_SCHEMA`], or
    /// [`WATCHPOINT_OBSERVATION_SCHEMA_V1`] for an old file).
    pub schema: String,
    /// Lowercase hex SHA-256 of the executable file this batch belongs to.
    pub exe_sha256: String,
    /// Observations deduplicated by `id`.
    pub observations: Vec<WatchpointObservation>,
}

/// One recorded watchpoint access, promoted into a `FieldInsn` locator, with the label
/// it was given and how well that label is supported.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WatchpointObservation {
    /// The label: target anchor identifier (for example `"player.health"`).
    pub id: String,
    /// Optional capability domain name (for example `"cap.player"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    /// Containing `.pdata` primary function entry RVA.
    pub fn_rva: u32,
    /// RVA of the memory-access instruction the game reported.
    pub insn_rva: u32,
    /// Field byte offset (`0..=MAX_FIELD_OFFSET`).
    pub offset: u32,
    /// Accessed memory width in bytes (for example `1`, `2`, `4`, `8`).
    pub width: u32,
    /// What the watch was armed for (`"write"` or `"access"`; `"read"` and
    /// `"read_write"` appear in old files).
    pub access: String,
    /// Recorded hits at this instruction (`>= 1`).
    pub hit_count: u32,
    /// `FieldInsn` locator that resolves uniquely back to `offset`.
    pub signature: Signature,
    /// Bytes the watchpoint covered (1, 2, 4 or 8). Absent in old files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub watched_len: Option<u8>,
    /// Decorated RTTI name of the object the field belongs to, when the game could
    /// read one. Private: never copied into an exported artifact.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_class: Option<String>,
    /// RVA of that object's vtable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_vtable_rva: Option<u32>,
    /// In how many separate game sessions this instruction and offset were recorded.
    #[serde(default = "one")]
    pub sessions: u32,
    /// The game sessions counted in `sessions` (process id and module base), at most
    /// [`MAX_SESSION_IDS`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub session_ids: Vec<String>,
    /// How well the label is supported. A promotion writes
    /// [`Evidence::AiProposed`]; nothing a tool argument says can raise it.
    #[serde(default = "proposed")]
    pub label_evidence: Evidence,
    /// Why the label was raised above a suggestion grade, and by whom or what. Required
    /// whenever `label_evidence` is not a suggestion.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label_reason: Option<String>,
}

const fn one() -> u32 {
    1
}

const fn proposed() -> Evidence {
    Evidence::AiProposed
}

impl WatchpointObservationBatch {
    /// Creates an empty batch bound to `exe_sha256`.
    ///
    /// # Errors
    /// Returns an error if `exe_sha256` is not a valid lowercase 64-hex SHA-256 digest.
    pub fn new(exe_sha256: &str) -> Result<Self, String> {
        if !is_valid_sha256(exe_sha256) {
            return Err(format!(
                "invalid exe_sha256 '{exe_sha256}': expected 64 lowercase hex digits"
            ));
        }
        Ok(Self {
            schema: WATCHPOINT_OBSERVATION_SCHEMA.to_owned(),
            exe_sha256: exe_sha256.to_owned(),
            observations: Vec::new(),
        })
    }

    /// Parses a batch from JSON. A `/1` file is upgraded in memory: its labels read as
    /// [`Evidence::AiProposed`] and the schema becomes [`WATCHPOINT_OBSERVATION_SCHEMA`].
    ///
    /// # Errors
    /// Returns an error if the JSON is invalid, the schema is unknown, a `/1` file
    /// carries fields of `/2`, or an observation violates its invariants.
    pub fn parse_json(bytes: &[u8]) -> Result<Self, String> {
        let mut batch: Self = serde_json::from_slice(bytes)
            .map_err(|e| format!("invalid watchpoint observation JSON: {e}"))?;
        if batch.schema == WATCHPOINT_OBSERVATION_SCHEMA_V1 {
            // A /1 file cannot carry a label grade: anything but the defaults means the
            // file was edited to look old, so refuse it rather than guess.
            if batch.observations.iter().any(|o| {
                o.label_evidence != Evidence::AiProposed
                    || o.label_reason.is_some()
                    || o.watched_len.is_some()
                    || o.owner_class.is_some()
                    || o.owner_vtable_rva.is_some()
                    || o.sessions != 1
                    || !o.session_ids.is_empty()
            }) {
                return Err(format!(
                    "a {WATCHPOINT_OBSERVATION_SCHEMA_V1} file cannot carry fields of {WATCHPOINT_OBSERVATION_SCHEMA}"
                ));
            }
            batch.schema = WATCHPOINT_OBSERVATION_SCHEMA.to_owned();
        }
        if batch.schema != WATCHPOINT_OBSERVATION_SCHEMA {
            return Err(format!(
                "unsupported watchpoint observation schema '{}' (expected '{WATCHPOINT_OBSERVATION_SCHEMA}' or '{WATCHPOINT_OBSERVATION_SCHEMA_V1}')",
                batch.schema
            ));
        }
        for obs in &batch.observations {
            obs.validate()?;
        }
        Ok(batch)
    }

    /// Loads an existing batch from `path` (upgrading a `/1` file), or starts an empty
    /// one bound to `exe_sha256` if `path` does not exist yet.
    ///
    /// # Errors
    /// Returns an error if `exe_sha256` is invalid, reading `path` fails, JSON parsing
    /// fails, or the batch violates schema, build or observation invariants.
    pub fn load_or_new(path: &Path, exe_sha256: &str) -> Result<Self, String> {
        if !is_valid_sha256(exe_sha256) {
            return Err(format!(
                "invalid exe_sha256 '{exe_sha256}': expected 64 lowercase hex digits"
            ));
        }
        match fs::read(path) {
            Ok(bytes) => {
                let batch =
                    Self::parse_json(&bytes).map_err(|e| format!("{}: {e}", path.display()))?;
                batch.validate_for(exe_sha256)?;
                Ok(batch)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Self::new(exe_sha256),
            Err(e) => Err(format!("{}: {e}", path.display())),
        }
    }

    /// Validates batch metadata and every observation against `exe_sha256`.
    ///
    /// # Errors
    /// Returns an error if schema, build digest, or any observation invariant fails.
    pub fn validate_for(&self, exe_sha256: &str) -> Result<(), String> {
        if self.schema != WATCHPOINT_OBSERVATION_SCHEMA {
            return Err(format!(
                "unsupported watchpoint batch schema '{}', expected '{WATCHPOINT_OBSERVATION_SCHEMA}'",
                self.schema
            ));
        }
        if !is_valid_sha256(&self.exe_sha256) {
            return Err(format!(
                "watchpoint batch has invalid exe_sha256 '{}'",
                self.exe_sha256
            ));
        }
        if self.exe_sha256 != exe_sha256 {
            return Err(format!(
                "watchpoint batch belongs to build {} but target build is {exe_sha256}",
                self.exe_sha256
            ));
        }
        for obs in &self.observations {
            obs.validate()?;
        }
        Ok(())
    }

    /// Inserts or updates `obs`, deduplicated by `obs.id`.
    ///
    /// When the stored observation has the same instruction and offset, this is the same
    /// locator seen again: the hit count keeps the highest value, a new game session is
    /// counted once, and the label grade stays as it was. When the locator changed,
    /// `obs` replaces it entirely, so a label grade raised for the old locator does not
    /// carry over to the new one.
    pub fn upsert(&mut self, obs: WatchpointObservation) {
        if let Some(existing) = self.observations.iter_mut().find(|o| o.id == obs.id) {
            if existing.insn_rva == obs.insn_rva && existing.offset == obs.offset {
                existing.hit_count = existing.hit_count.max(obs.hit_count);
                for s in obs.session_ids {
                    if !existing.session_ids.contains(&s) {
                        if existing.session_ids.len() < MAX_SESSION_IDS {
                            existing.session_ids.push(s);
                        }
                        existing.sessions = existing.sessions.saturating_add(1);
                    }
                }
                existing.fn_rva = obs.fn_rva;
                existing.width = obs.width;
                existing.access = obs.access;
                existing.signature = obs.signature;
                existing.watched_len = obs.watched_len.or(existing.watched_len);
                existing.owner_class = obs.owner_class.or_else(|| existing.owner_class.take());
                existing.owner_vtable_rva = obs.owner_vtable_rva.or(existing.owner_vtable_rva);
                if obs.domain.is_some() {
                    existing.domain = obs.domain;
                }
            } else {
                let domain = obs.domain.clone().or_else(|| existing.domain.take());
                *existing = WatchpointObservation { domain, ..obs };
            }
        } else {
            self.observations.push(obs);
        }
        self.observations.sort_by(|a, b| a.id.cmp(&b.id));
    }

    /// Validates and atomically writes this batch as pretty JSON to `path`.
    ///
    /// # Errors
    /// Returns an error if validation fails, the parent directory cannot be created, or
    /// the atomic write or rename fails.
    pub fn save(&self, path: &Path) -> Result<(), String> {
        self.validate_for(&self.exe_sha256)?;
        if let Some(dir) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        }
        let mut tmp_name = path
            .file_name()
            .map(std::ffi::OsString::from)
            .ok_or_else(|| format!("{}: missing file name", path.display()))?;
        tmp_name.push(".tmp");
        let tmp = path.with_file_name(tmp_name);
        let write_res = (|| -> Result<(), String> {
            let file = File::create(&tmp).map_err(|e| format!("{}: {e}", tmp.display()))?;
            let mut writer = BufWriter::new(file);
            serde_json::to_writer_pretty(&mut writer, self)
                .map_err(|e| format!("{}: {e}", tmp.display()))?;
            writer
                .write_all(b"\n")
                .map_err(|e| format!("{}: {e}", tmp.display()))?;
            writer
                .flush()
                .map_err(|e| format!("{}: {e}", tmp.display()))?;
            let inner = writer
                .into_inner()
                .map_err(|e| format!("{}: {}", tmp.display(), e.error()))?;
            inner
                .sync_all()
                .map_err(|e| format!("{}: {e}", tmp.display()))?;
            Ok(())
        })();
        if let Err(err) = write_res {
            let _ = fs::remove_file(&tmp);
            return Err(err);
        }
        fs::rename(&tmp, path).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            format!("{}: {e}", path.display())
        })?;
        Ok(())
    }
}

impl WatchpointObservation {
    /// Checks the observation's own invariants (not that its signature resolves; that
    /// needs the image).
    ///
    /// # Errors
    /// Returns a message naming the observation and the broken rule.
    pub fn validate(&self) -> Result<(), String> {
        validate_id(&self.id)?;
        if let Some(d) = &self.domain {
            validate_domain(d)?;
        }
        validate_access(&self.access)?;
        let id = &self.id;
        if self.hit_count == 0 {
            return Err(format!("observation '{id}' hit_count must be >= 1"));
        }
        if self.offset > MAX_FIELD_OFFSET {
            return Err(format!(
                "observation '{id}' offset 0x{:X} exceeds 0x{MAX_FIELD_OFFSET:X}",
                self.offset
            ));
        }
        if !matches!(self.width, 1 | 2 | 4 | 8 | 10 | 16 | 32 | 64) {
            return Err(format!(
                "observation '{id}' has invalid width {}",
                self.width
            ));
        }
        if let Some(len) = self.watched_len {
            if !matches!(len, 1 | 2 | 4 | 8) {
                return Err(format!("observation '{id}' has invalid watched_len {len}"));
            }
        }
        if let Some(c) = &self.owner_class {
            if c.is_empty() || c.len() > MAX_CLASS_LEN || c.chars().any(char::is_control) {
                return Err(format!("observation '{id}' has an invalid owner_class"));
            }
        }
        if self.sessions == 0 {
            return Err(format!("observation '{id}' sessions must be >= 1"));
        }
        if self.session_ids.len() > MAX_SESSION_IDS
            || u32::try_from(self.session_ids.len()).map_or(true, |n| n > self.sessions)
        {
            return Err(format!(
                "observation '{id}' lists more session_ids than sessions"
            ));
        }
        match (&self.label_reason, self.label_evidence.is_suggestion()) {
            (None, false) => {
                return Err(format!(
                    "observation '{id}' raises its label to {} without a label_reason",
                    self.label_evidence.word()
                ));
            }
            (Some(r), _) if r.trim().is_empty() || r.len() > MAX_REASON_LEN => {
                return Err(format!(
                    "observation '{id}' label_reason must be 1 to {MAX_REASON_LEN} bytes"
                ));
            }
            _ => {}
        }
        self.signature
            .validate()
            .map_err(|e| format!("observation '{id}' invalid signature: {e}"))?;
        if !matches!(self.signature, Signature::FieldInsn { .. }) {
            return Err(format!("observation '{id}' signature must be field_insn"));
        }
        Ok(())
    }
}

/// Checks an anchor identifier: 1 to 128 bytes of ASCII `[A-Za-z0-9._-:]`.
///
/// # Errors
/// Returns a message saying which rule `id` breaks.
pub fn validate_id(id: &str) -> Result<(), String> {
    if id.is_empty() || id.len() > MAX_ID_LEN {
        return Err(format!("id must be 1 to {MAX_ID_LEN} bytes"));
    }
    if id.trim() != id || id.chars().any(char::is_control) {
        return Err(
            "id must not have leading/trailing whitespace or control characters".to_owned(),
        );
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
    {
        return Err(format!("id '{id}' must match ASCII [A-Za-z0-9._-:]"));
    }
    Ok(())
}

/// Checks a capability domain: 1 to 64 bytes of ASCII `[a-z0-9._-]`.
///
/// # Errors
/// Returns a message saying which rule `domain` breaks.
pub fn validate_domain(domain: &str) -> Result<(), String> {
    if domain.is_empty() || domain.len() > MAX_DOMAIN_LEN {
        return Err(format!("domain must be 1 to {MAX_DOMAIN_LEN} bytes"));
    }
    if !domain
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(format!("domain '{domain}' must match ASCII [a-z0-9._-]"));
    }
    Ok(())
}

/// Checks an access word: `write`, `read`, `access` or `read_write`.
///
/// # Errors
/// Returns a message naming the accepted words.
pub fn validate_access(access: &str) -> Result<(), String> {
    if matches!(access, "write" | "read" | "access" | "read_write") {
        Ok(())
    } else {
        Err(format!(
            "access must be 'write', 'read', 'access', or 'read_write', not '{access}'"
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sig() -> Signature {
        Signature::FieldInsn {
            pattern: None,
            string: None,
            type_name: Some(".?AVPlayer@@".to_owned()),
            slot: Some(0),
            offset: 0,
            insn_index: 1,
            base_reg: Some(1),
        }
    }

    fn obs(id: &str, insn_rva: u32, session: &str) -> WatchpointObservation {
        WatchpointObservation {
            id: id.to_owned(),
            domain: None,
            fn_rva: 0x1000,
            insn_rva,
            offset: 0x130,
            width: 4,
            access: "write".to_owned(),
            hit_count: 2,
            signature: sig(),
            watched_len: Some(4),
            owner_class: None,
            owner_vtable_rva: None,
            sessions: 1,
            session_ids: vec![session.to_owned()],
            label_evidence: Evidence::AiProposed,
            label_reason: None,
        }
    }

    const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    #[test]
    fn a_v1_observation_file_reads_as_ai_proposed() {
        let v1 = serde_json::json!({
            "schema": WATCHPOINT_OBSERVATION_SCHEMA_V1,
            "exe_sha256": SHA,
            "observations": [{
                "id": "player.health",
                "fn_rva": 0x1000,
                "insn_rva": 0x1010,
                "offset": 0x130,
                "width": 4,
                "access": "write",
                "hit_count": 3,
                "signature": sig(),
            }]
        });
        let batch =
            WatchpointObservationBatch::parse_json(&serde_json::to_vec(&v1).unwrap()).unwrap();
        assert_eq!(batch.schema, WATCHPOINT_OBSERVATION_SCHEMA);
        let o = &batch.observations[0];
        assert_eq!(o.label_evidence, Evidence::AiProposed);
        assert_eq!(o.sessions, 1);
        assert!(o.owner_class.is_none() && o.watched_len.is_none());
    }

    #[test]
    fn a_v1_file_with_a_raised_label_is_refused() {
        let v1 = serde_json::json!({
            "schema": WATCHPOINT_OBSERVATION_SCHEMA_V1,
            "exe_sha256": SHA,
            "observations": [{
                "id": "player.health", "fn_rva": 0x1000, "insn_rva": 0x1010,
                "offset": 0x130, "width": 4, "access": "write", "hit_count": 3,
                "signature": sig(),
                "label_evidence": "mutation_verified", "label_reason": "edited"
            }]
        });
        assert!(WatchpointObservationBatch::parse_json(&serde_json::to_vec(&v1).unwrap()).is_err());
    }

    #[test]
    fn a_raised_label_needs_a_reason() {
        let mut o = obs("player.health", 0x1010, "1:0x140000000");
        o.label_evidence = Evidence::MutationVerified;
        assert!(o.validate().unwrap_err().contains("label_reason"));
        o.label_reason = Some("wrote 50, the HUD showed 50 (session 1:0x140000000)".into());
        o.validate().unwrap();
    }

    #[test]
    fn upsert_counts_each_session_once_and_resets_the_label_when_the_locator_moves() {
        let mut b = WatchpointObservationBatch::new(SHA).unwrap();
        b.upsert(obs("player.health", 0x1010, "s1"));
        b.upsert(obs("player.health", 0x1010, "s1"));
        assert_eq!(b.observations[0].sessions, 1);
        b.upsert(obs("player.health", 0x1010, "s2"));
        assert_eq!(b.observations[0].sessions, 2);

        b.observations[0].label_evidence = Evidence::MutationVerified;
        b.observations[0].label_reason = Some("checked by hand".into());
        b.upsert(obs("player.health", 0x1010, "s3"));
        assert_eq!(b.observations[0].label_evidence, Evidence::MutationVerified);
        assert_eq!(b.observations[0].sessions, 3);

        b.upsert(obs("player.health", 0x2020, "s4"));
        let o = &b.observations[0];
        assert_eq!(o.insn_rva, 0x2020);
        assert_eq!(o.label_evidence, Evidence::AiProposed);
        assert!(o.label_reason.is_none());
        assert_eq!(o.sessions, 1);
        b.validate_for(SHA).unwrap();
    }
}
