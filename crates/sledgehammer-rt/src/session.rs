//! Unified O(1) runtime session orchestrator for stripped anchor tables.
//!
//! Validates a build-specific runtime table, in either form (the JSON
//! [`RuntimeTable`] or the binary [`ShrtTable`]), performs O(1) prologue and bounds
//! checks via [`RuntimeTable::resolve`] / [`ShrtTable::resolve`] with zero `.text`
//! section scanning,
//! builds atomic capability-domain quarantine, maps hook mechanism preferences to
//! [`HookGuardPolicy`] + [`HookMechanism`], and formats crashwatch patch-ledger snapshots.

use std::collections::BTreeMap;
use std::fmt;

use sledgehammer_abi::ShStatus;
use sledgehammer_hook::{patch_ledger, HookGuardPolicy, HookMechanism};
use sledgehammer_scan::shrt::ShrtTable;
use sledgehammer_scan::{
    is_valid_sha256, DomainQuarantine, EntryState, HookPreference, PeImage, RuntimeTable, Rva,
    TargetKind,
};

/// Default crashwatch snapshot slot (`0..4`) reserved for `"patched_rvas.json"`.
#[cfg(windows)]
pub const PATCH_LEDGER_SNAPSHOT_SLOT: usize = 3;

/// Error returned when [`RuntimeSession::from_runtime_table`] refuses to boot a table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuntimeSessionError {
    /// [`RuntimeTable::validate`] rejected malformed metadata or sentinel invariants.
    InvalidTable(String),
    /// Running executable SHA-256 was malformed or did not match [`RuntimeTable::build`].
    BuildMismatch {
        /// Build digest targeted by the runtime table.
        expected: String,
        /// Lowercase SHA-256 digest supplied for the running executable.
        actual: String,
    },
}

impl RuntimeSessionError {
    /// Maps this initialization failure to an [`ShStatus`] code.
    #[must_use]
    pub const fn status(&self) -> ShStatus {
        match self {
            Self::InvalidTable(_) => ShStatus::InvalidArgument,
            Self::BuildMismatch { .. } => ShStatus::NotFound,
        }
    }
}

impl fmt::Display for RuntimeSessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidTable(reason) => write!(f, "invalid runtime table: {reason}"),
            Self::BuildMismatch { expected, actual } => {
                write!(
                    f,
                    "runtime table build mismatch: table targets {expected}, running {actual}"
                )
            }
        }
    }
}

impl std::error::Error for RuntimeSessionError {}

/// Booted, O(1)-checked runtime session backed by a stripped [`RuntimeTable`].
///
/// The prologue check compares memory with bytes recorded from the same image the
/// address was matched in, so it catches memory that differs from the file (another
/// tool's hook, a protected build); it cannot catch a wrong match.
#[derive(Debug, Clone)]
pub struct RuntimeSession {
    table: Backing,
    exe_sha256: String,
    image_base: usize,
    resolved: BTreeMap<String, Rva>,
    domain_quarantine: DomainQuarantine,
    guard_policy: HookGuardPolicy,
}

/// The table a session runs on: either form gives the same answers.
#[derive(Debug, Clone)]
enum Backing {
    Json(RuntimeTable),
    Shrt(ShrtTable),
}

/// What the session needs of one entry, from either form.
struct EntryInfo {
    kind: TargetKind,
    domain: Option<String>,
    icf_shared: bool,
    hook: Option<HookPreference>,
}

impl Backing {
    fn entry(&self, id: &str) -> Option<EntryInfo> {
        match self {
            Self::Json(table) => table.entries.get(id).map(|e| EntryInfo {
                kind: e.kind,
                domain: e.domain.clone(),
                icf_shared: e.icf_shared,
                hook: e.hook_mechanism,
            }),
            Self::Shrt(table) => table.find_key(id).map(|(_, e)| EntryInfo {
                kind: e.kind,
                domain: e.domain.and_then(|d| table.domain(d)).map(str::to_owned),
                icf_shared: e.icf_shared,
                hook: e.hook,
            }),
        }
    }
}

impl RuntimeSession {
    /// Validates `table`, verifies `exe_sha256` against `table.build`, resolves entries
    /// in O(1) via [`RuntimeTable::resolve`] (zero `.text` section scanning), and builds
    /// atomic [`DomainQuarantine`] state.
    ///
    /// When `image_base` is non-zero, also registers it as the process-wide module base
    /// on [`patch_ledger()`].
    pub fn from_runtime_table(
        table: RuntimeTable,
        exe_sha256: &str,
        image: &PeImage<'_>,
        image_base: usize,
    ) -> Result<Self, RuntimeSessionError> {
        table
            .validate()
            .map_err(RuntimeSessionError::InvalidTable)?;

        let exe_sha256 = exe_sha256.to_ascii_lowercase();
        if !is_valid_sha256(&exe_sha256) || table.build != exe_sha256 {
            return Err(RuntimeSessionError::BuildMismatch {
                expected: table.build,
                actual: exe_sha256,
            });
        }

        let resolution = table.resolve(&exe_sha256, image);
        let domain_quarantine = table.domain_quarantine(&resolution);
        Ok(Self::booted(
            Backing::Json(table),
            exe_sha256,
            image_base,
            resolution,
            domain_quarantine,
        ))
    }

    /// The same as [`Self::from_runtime_table`] for the binary form. The table was
    /// validated by [`ShrtTable::parse`]; entry invariants are checked by hash
    /// ([`sledgehammer_scan::shrt::PrologueCheck::classify`]). Entries are keyed by
    /// name, or `#<id>` when the table carries no name for them.
    ///
    /// # Errors
    /// [`RuntimeSessionError::BuildMismatch`] when `exe_sha256` is not the table's build.
    pub fn from_shrt_table(
        table: ShrtTable,
        exe_sha256: &str,
        image: &PeImage<'_>,
        image_base: usize,
    ) -> Result<Self, RuntimeSessionError> {
        let exe_sha256 = exe_sha256.to_ascii_lowercase();
        let expected: String = table.build().iter().map(|b| format!("{b:02x}")).collect();
        if !is_valid_sha256(&exe_sha256) || expected != exe_sha256 {
            return Err(RuntimeSessionError::BuildMismatch {
                expected,
                actual: exe_sha256,
            });
        }
        let resolution = table.resolve(&exe_sha256, image);
        let domain_quarantine = table.domain_quarantine(&resolution);
        Ok(Self::booted(
            Backing::Shrt(table),
            exe_sha256,
            image_base,
            resolution,
            domain_quarantine,
        ))
    }

    fn booted(
        table: Backing,
        exe_sha256: String,
        image_base: usize,
        resolution: sledgehammer_scan::Resolution,
        domain_quarantine: DomainQuarantine,
    ) -> Self {
        let resolved = resolution
            .resolved
            .into_iter()
            .map(|(id, item)| (id, item.rva))
            .collect();
        if image_base != 0 {
            patch_ledger().set_module_base(image_base);
        }
        Self {
            table,
            exe_sha256,
            image_base,
            resolved,
            domain_quarantine,
            guard_policy: HookGuardPolicy::default(),
        }
    }

    /// The JSON [`RuntimeTable`] backing this session, when it runs on that form.
    #[must_use]
    pub fn table(&self) -> Option<&RuntimeTable> {
        match &self.table {
            Backing::Json(table) => Some(table),
            Backing::Shrt(_) => None,
        }
    }

    /// The binary [`ShrtTable`] backing this session, when it runs on that form.
    #[must_use]
    pub fn shrt_table(&self) -> Option<&ShrtTable> {
        match &self.table {
            Backing::Json(_) => None,
            Backing::Shrt(table) => Some(table),
        }
    }

    /// How the entry bytes of `id` compare with its invariant in `image`, from either
    /// form. `None` when the entry is unknown, quarantined, carries no invariant, or
    /// does not match at all.
    #[must_use]
    pub fn entry_state(&self, id: &str, image: &PeImage<'_>) -> Option<EntryState> {
        match &self.table {
            Backing::Json(table) => table.entry_state(id, image),
            Backing::Shrt(table) => table.entry_state(id, image),
        }
    }

    /// Returns the lowercase hex SHA-256 digest of the active build.
    #[must_use]
    pub fn exe_sha256(&self) -> &str {
        &self.exe_sha256
    }

    /// Returns the loaded module base address used for VA calculations and ledger RVAs.
    #[must_use]
    pub fn image_base(&self) -> usize {
        self.image_base
    }

    /// Returns the map of entry IDs that passed O(1) bounds and prologue checks.
    #[must_use]
    pub fn resolved(&self) -> &BTreeMap<String, Rva> {
        &self.resolved
    }

    /// Returns the session's default [`HookGuardPolicy`].
    #[must_use]
    pub fn guard_policy(&self) -> HookGuardPolicy {
        self.guard_policy
    }

    /// Returns the computed [`DomainQuarantine`] across all table entries.
    #[must_use]
    pub fn domain_quarantine(&self) -> &DomainQuarantine {
        &self.domain_quarantine
    }

    /// Reports [`ShStatus::DomainQuarantined`] if `domain` is quarantined, or [`ShStatus::Ok`].
    #[must_use]
    pub fn domain_status(&self, domain: &str) -> ShStatus {
        if self.domain_quarantine.is_quarantined(domain) {
            ShStatus::DomainQuarantined
        } else {
            ShStatus::Ok
        }
    }

    /// Resolves `id` to its checked [`Rva`] (or field offset), enforcing domain quarantine.
    ///
    /// - Returns [`Err(ShStatus::DomainQuarantined)`] whenever `id`'s capability domain has
    ///   any failed or quarantined anchor.
    /// - Returns [`Err(ShStatus::NotFound)`] when `id` is unknown or failed without a domain.
    pub fn resolve_rva(&self, id: &str) -> Result<Rva, ShStatus> {
        let Some(entry) = self.table.entry(id) else {
            return Err(ShStatus::NotFound);
        };
        if let Some(domain) = &entry.domain {
            if self.domain_quarantine.is_quarantined(domain) {
                return Err(ShStatus::DomainQuarantined);
            }
        }
        self.resolved.get(id).copied().ok_or(ShStatus::NotFound)
    }

    /// Resolves `id` to its absolute virtual address (`image_base + rva`), respecting
    /// domain quarantine, rejecting `FieldOffset` entries and zero `image_base`, and
    /// checking for arithmetic overflow.
    pub fn resolve_va(&self, id: &str) -> Result<usize, ShStatus> {
        if self.image_base == 0 {
            return Err(ShStatus::InvalidArgument);
        }
        let rva = self.resolve_rva(id)?;
        let entry = self.table.entry(id).ok_or(ShStatus::NotFound)?;
        if entry.kind == TargetKind::FieldOffset {
            return Err(ShStatus::InvalidArgument);
        }
        let offset = usize::try_from(rva.0).map_err(|_| ShStatus::InvalidArgument)?;
        self.image_base
            .checked_add(offset)
            .ok_or(ShStatus::InvalidArgument)
    }

    /// Returns `(target_va, mechanism, policy)` for hooking `id`, respecting domain
    /// quarantine and hard-blocking inline prologue detours on `icf_shared` entries.
    ///
    /// Returns [`Err(ShStatus::InvalidArgument)`] for non-hookable target/mechanism
    /// combinations (`FieldOffset`, `Data` without a vtable hook preference, or
    /// `Vtable` with a code hook preference).
    pub fn hook_policy_for(
        &self,
        id: &str,
    ) -> Result<(usize, HookMechanism, HookGuardPolicy), ShStatus> {
        let target_va = self.resolve_va(id)?;
        let entry = self.table.entry(id).ok_or(ShStatus::NotFound)?;
        let rva = self.resolved.get(id).copied().ok_or(ShStatus::NotFound)?;

        let mechanism = match entry.kind {
            TargetKind::FieldOffset => return Err(ShStatus::InvalidArgument),
            TargetKind::Data => match entry.hook {
                Some(HookPreference::RdataVtableSlot) => HookMechanism::RdataVtableSlot { slot: 0 },
                Some(HookPreference::InstanceShadowVtable) => {
                    HookMechanism::InstanceShadowVtable { slot: 0 }
                }
                Some(HookPreference::InlinePrologue | HookPreference::IntraFuncCallSite) | None => {
                    return Err(ShStatus::InvalidArgument);
                }
            },
            TargetKind::Vtable => match entry.hook {
                Some(HookPreference::RdataVtableSlot) | None => {
                    HookMechanism::RdataVtableSlot { slot: 0 }
                }
                Some(HookPreference::InstanceShadowVtable) => {
                    HookMechanism::InstanceShadowVtable { slot: 0 }
                }
                Some(HookPreference::InlinePrologue | HookPreference::IntraFuncCallSite) => {
                    return Err(ShStatus::InvalidArgument);
                }
            },
            TargetKind::Function => match entry.hook {
                Some(HookPreference::InlinePrologue) => HookMechanism::InlinePrologue,
                Some(HookPreference::IntraFuncCallSite) => {
                    HookMechanism::IntraFuncCallSite { call_rva: rva.0 }
                }
                Some(HookPreference::RdataVtableSlot) => HookMechanism::RdataVtableSlot { slot: 0 },
                Some(HookPreference::InstanceShadowVtable) => {
                    HookMechanism::InstanceShadowVtable { slot: 0 }
                }
                None => {
                    if entry.icf_shared {
                        HookMechanism::IntraFuncCallSite { call_rva: rva.0 }
                    } else {
                        HookMechanism::InlinePrologue
                    }
                }
            },
        };

        let policy = HookGuardPolicy {
            icf_shared: entry.icf_shared,
            allow_inline_on_icf: self.guard_policy.allow_inline_on_icf,
        };

        Ok((target_va, mechanism, policy))
    }

    /// Formats the global [`patch_ledger()`] as a `sledgehammer.patch-ledger/1` JSON
    /// snapshot relative to this session's `image_base`.
    #[must_use]
    pub fn patch_ledger_snapshot_json(&self) -> String {
        patch_ledger().to_json_with_base(self.image_base)
    }

    /// Publishes [`Self::patch_ledger_snapshot_json`] into `crash_session` under
    /// `"patched_rvas.json"` using [`PATCH_LEDGER_SNAPSHOT_SLOT`].
    #[cfg(windows)]
    pub fn publish_patch_ledger_snapshot(
        &self,
        crash_session: &sledgehammer_seh::crashwatch::Session,
    ) -> Result<(), String> {
        self.publish_patch_ledger_snapshot_in_slot(crash_session, PATCH_LEDGER_SNAPSHOT_SLOT)
    }

    /// Publishes [`Self::patch_ledger_snapshot_json`] into `crash_session` under
    /// `"patched_rvas.json"` at an explicit snapshot `slot`.
    #[cfg(windows)]
    pub fn publish_patch_ledger_snapshot_in_slot(
        &self,
        crash_session: &sledgehammer_seh::crashwatch::Session,
        slot: usize,
    ) -> Result<(), String> {
        let json = self.patch_ledger_snapshot_json();
        crash_session
            .set_snapshot(slot, "patched_rvas.json", &json)
            .map_err(|err| err.to_string())
    }
}
