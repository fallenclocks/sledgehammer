//! Lock-free, allocation-free patched-RVA crash ledger.
//!
//! Records every runtime patch applied by hook primitives (inline prologue
//! detours, intra-function call-site rewrites, `.rdata` vtable slot swaps, and
//! per-instance shadow vtable swaps) inside a fixed-capacity ring buffer of
//! atomic slots. Recording uses zero heap allocations, zero OS locks, and zero
//! `unsafe` code so it never blocks or faults on hook/crash paths.

use core::fmt::Write as _;
use core::sync::atomic::{fence, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::collections::HashSet;

use crate::HookMechanism;

/// Fixed capacity of [`PatchLedger`]'s lock-free table of records.
pub const MAX_LEDGER_ENTRIES: usize = 1024;

const MECH_INLINE_PROLOGUE: u8 = 1;
const MECH_INTRA_FUNC_CALL_SITE: u8 = 2;
const MECH_RDATA_VTABLE_SLOT: u8 = 3;
const MECH_INSTANCE_SHADOW_VTABLE: u8 = 4;

const SLOT_SPIN_LIMIT: usize = 64;

/// Lifecycle state of a recorded patch entry.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum PatchState {
    /// Hook detour/trampoline created, not yet enabled.
    Created = 1,
    /// Patch is actively redirecting execution.
    Enabled = 2,
    /// Patch was restored to its unhooked state.
    Disabled = 3,
}

impl PatchState {
    const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::Created),
            2 => Some(Self::Enabled),
            3 => Some(Self::Disabled),
            _ => None,
        }
    }

    /// Lowercase machine-readable name used in crashwatch JSON snapshots.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Enabled => "enabled",
            Self::Disabled => "disabled",
        }
    }
}

/// Snapshot of a single entry in [`PatchLedger`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PatchRecord {
    /// Virtual address of the patched target or slot.
    pub target_va: usize,
    /// Offset from the registered module base when `target_va >= module_base`
    /// and `target_va - module_base <= u32::MAX`.
    pub target_rva: Option<u32>,
    /// Mechanism used to install the hook.
    pub mechanism: HookMechanism,
    /// Number of executable `.text` bytes overwritten (`0` for non-`.text` hooks).
    pub patch_len: u8,
    /// Current lifecycle state of this patch.
    pub state: PatchState,
    /// Monotonic commit sequence number (`1, 2, ...`).
    pub seq: u64,
}

#[derive(Debug)]
struct AtomicPatchSlot {
    /// Seqlock counter: `0` = empty, odd = write in progress, even >= 2 = committed.
    version: AtomicU64,
    seq: AtomicU64,
    target_va: AtomicUsize,
    mech_kind: AtomicU8,
    mech_param: AtomicU64,
    patch_len: AtomicU8,
    state: AtomicU8,
}

impl AtomicPatchSlot {
    const fn new() -> Self {
        Self {
            version: AtomicU64::new(0),
            seq: AtomicU64::new(0),
            target_va: AtomicUsize::new(0),
            mech_kind: AtomicU8::new(0),
            mech_param: AtomicU64::new(0),
            patch_len: AtomicU8::new(0),
            state: AtomicU8::new(0),
        }
    }
}

/// Fixed-size, lock-free table tracking all runtime code and vtable patches.
///
/// Once every slot is in use, a new record takes the oldest slot whose patch is no
/// longer enabled. Only when every record describes an enabled patch does it overwrite
/// the oldest one, and then [`PatchLedger::lost_enabled_records`] counts the loss, so a
/// crash report can say that it may not list every active patch.
#[derive(Debug)]
pub struct PatchLedger {
    slots: [AtomicPatchSlot; MAX_LEDGER_ENTRIES],
    claim_count: AtomicUsize,
    next_seq: AtomicU64,
    module_base: AtomicUsize,
    lost_enabled: AtomicU64,
}

static GLOBAL_LEDGER: PatchLedger = PatchLedger::new();

/// Returns the process-wide patched-RVA crash ledger.
#[must_use]
pub fn patch_ledger() -> &'static PatchLedger {
    &GLOBAL_LEDGER
}

impl Default for PatchLedger {
    fn default() -> Self {
        Self::new()
    }
}

impl PatchLedger {
    /// Creates an empty ledger with no registered module base.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [const { AtomicPatchSlot::new() }; MAX_LEDGER_ENTRIES],
            claim_count: AtomicUsize::new(0),
            next_seq: AtomicU64::new(0),
            module_base: AtomicUsize::new(0),
            lost_enabled: AtomicU64::new(0),
        }
    }

    /// Records of enabled patches that were overwritten because the ledger was full, or
    /// that could not be written at all.
    #[must_use]
    pub fn lost_enabled_records(&self) -> u64 {
        self.lost_enabled.load(Ordering::Acquire)
    }

    /// Registers the primary target module base address used to compute RVAs.
    pub fn set_module_base(&self, base: usize) {
        self.module_base.store(base, Ordering::Release);
    }

    /// Returns the registered module base address (`0` if unset).
    #[must_use]
    pub fn module_base(&self) -> usize {
        self.module_base.load(Ordering::Acquire)
    }

    /// Records or updates a patch entry without blocking or heap allocation.
    ///
    /// If an existing slot holds `(target_va, mechanism)`, it is updated in place
    /// with a fresh sequence number and `state`. Otherwise the next unused slot is
    /// claimed; once all [`MAX_LEDGER_ENTRIES`] are in use, the oldest slot whose patch
    /// is not enabled, and only if there is none the oldest slot of all (counted in
    /// [`Self::lost_enabled_records`]).
    pub fn record(
        &self,
        target_va: usize,
        mechanism: HookMechanism,
        patch_len: u8,
        state: PatchState,
    ) {
        let (mech_kind, mech_param) = encode_mechanism(mechanism);
        let scan_len = self
            .claim_count
            .load(Ordering::Acquire)
            .min(MAX_LEDGER_ENTRIES);

        for slot in &self.slots[..scan_len] {
            if self
                .try_update_matching_slot(slot, target_va, mech_kind, mech_param, patch_len, state)
            {
                return;
            }
        }

        // A slot nobody has used yet.
        loop {
            let ticket = self.claim_count.load(Ordering::Acquire);
            if ticket >= MAX_LEDGER_ENTRIES {
                break;
            }
            if self
                .claim_count
                .compare_exchange(ticket, ticket + 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
                && self.try_claim_slot(
                    &self.slots[ticket],
                    None,
                    target_va,
                    mech_kind,
                    mech_param,
                    patch_len,
                    state,
                )
            {
                return;
            }
        }

        // Full: reuse the oldest record of a patch that is no longer enabled, else the
        // oldest record of all, and count that loss.
        for _ in 0..SLOT_SPIN_LIMIT {
            let Some((idx, version, was_enabled)) = self.pick_victim() else {
                core::hint::spin_loop();
                continue;
            };
            if self.try_claim_slot(
                &self.slots[idx],
                Some(version),
                target_va,
                mech_kind,
                mech_param,
                patch_len,
                state,
            ) {
                if was_enabled {
                    self.lost_enabled.fetch_add(1, Ordering::AcqRel);
                }
                return;
            }
        }
        if state == PatchState::Enabled {
            self.lost_enabled.fetch_add(1, Ordering::AcqRel);
        }
    }

    /// The slot to overwrite once the ledger is full: `(index, version, enabled)` of the
    /// oldest committed slot whose patch is not enabled, or of the oldest committed slot.
    fn pick_victim(&self) -> Option<(usize, u64, bool)> {
        let mut oldest_free: Option<(u64, usize, u64)> = None;
        let mut oldest_any: Option<(u64, usize, u64)> = None;
        for (idx, slot) in self.slots.iter().enumerate() {
            let v1 = slot.version.load(Ordering::Acquire);
            if v1 == 0 || v1 & 1 == 1 {
                continue;
            }
            let seq = slot.seq.load(Ordering::Relaxed);
            let state = slot.state.load(Ordering::Relaxed);
            fence(Ordering::Acquire);
            if slot.version.load(Ordering::Relaxed) != v1 {
                continue;
            }
            let cand = (seq, idx, v1);
            if state != PatchState::Enabled as u8 && oldest_free.is_none_or(|o| seq < o.0) {
                oldest_free = Some(cand);
            }
            if oldest_any.is_none_or(|o| seq < o.0) {
                oldest_any = Some(cand);
            }
        }
        oldest_free
            .map(|(_, i, v)| (i, v, false))
            .or_else(|| oldest_any.map(|(_, i, v)| (i, v, true)))
    }

    fn try_update_matching_slot(
        &self,
        slot: &AtomicPatchSlot,
        target_va: usize,
        mech_kind: u8,
        mech_param: u64,
        patch_len: u8,
        state: PatchState,
    ) -> bool {
        for _ in 0..SLOT_SPIN_LIMIT {
            let v1 = slot.version.load(Ordering::Acquire);
            if v1 == 0 {
                return false;
            }
            if v1 & 1 == 1 {
                core::hint::spin_loop();
                continue;
            }
            let cur_va = slot.target_va.load(Ordering::Relaxed);
            let cur_kind = slot.mech_kind.load(Ordering::Relaxed);
            let cur_param = slot.mech_param.load(Ordering::Relaxed);
            fence(Ordering::Acquire);
            let v2 = slot.version.load(Ordering::Relaxed);
            if v1 != v2 {
                continue;
            }
            if cur_va != target_va || cur_kind != mech_kind || cur_param != mech_param {
                return false;
            }
            let (odd, next_even) = next_versions(v1);
            if slot
                .version
                .compare_exchange(v1, odd, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                self.write_slot_body(
                    slot, target_va, mech_kind, mech_param, patch_len, state, next_even,
                );
                return true;
            }
        }
        false
    }

    /// Claims `slot`. With `expected`, only if its version is still that one (the
    /// record that was chosen to be overwritten has not changed since).
    #[allow(clippy::too_many_arguments)]
    fn try_claim_slot(
        &self,
        slot: &AtomicPatchSlot,
        expected: Option<u64>,
        target_va: usize,
        mech_kind: u8,
        mech_param: u64,
        patch_len: u8,
        state: PatchState,
    ) -> bool {
        for _ in 0..SLOT_SPIN_LIMIT {
            let v = slot.version.load(Ordering::Acquire);
            if expected.is_some_and(|e| e != v) {
                return false;
            }
            if v & 1 == 1 {
                core::hint::spin_loop();
                continue;
            }
            let (odd, next_even) = next_versions(v);
            if slot
                .version
                .compare_exchange(v, odd, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                self.write_slot_body(
                    slot, target_va, mech_kind, mech_param, patch_len, state, next_even,
                );
                return true;
            }
        }
        false
    }

    #[allow(clippy::too_many_arguments)]
    fn write_slot_body(
        &self,
        slot: &AtomicPatchSlot,
        target_va: usize,
        mech_kind: u8,
        mech_param: u64,
        patch_len: u8,
        state: PatchState,
        next_even: u64,
    ) {
        fence(Ordering::Release);
        let seq = self.next_seq.fetch_add(1, Ordering::AcqRel).wrapping_add(1);
        // Never store `0` so readers/sorters always see positive monotonic sequences.
        let seq = if seq == 0 {
            self.next_seq.fetch_add(1, Ordering::AcqRel).wrapping_add(1)
        } else {
            seq
        };
        slot.seq.store(seq, Ordering::Relaxed);
        slot.target_va.store(target_va, Ordering::Relaxed);
        slot.mech_kind.store(mech_kind, Ordering::Relaxed);
        slot.mech_param.store(mech_param, Ordering::Relaxed);
        slot.patch_len.store(patch_len, Ordering::Relaxed);
        slot.state.store(state as u8, Ordering::Relaxed);
        slot.version.store(next_even, Ordering::Release);
    }

    /// Returns a snapshot of all currently retained entries, sorted by `seq`.
    ///
    /// Deduplicates by `(target_va, mechanism)` keeping only the newest record
    /// (highest `seq`), so concurrent same-key updates never produce duplicate
    /// entries in snapshots. Allocates a `Vec`; call outside crash filters
    /// (for example after patch installation or inside crashwatch snapshot updates).
    #[must_use]
    pub fn snapshot(&self) -> Vec<PatchRecord> {
        self.snapshot_with_base(self.module_base())
    }

    fn snapshot_with_base(&self, base: usize) -> Vec<PatchRecord> {
        let cap = self
            .claim_count
            .load(Ordering::Acquire)
            .min(MAX_LEDGER_ENTRIES);
        let mut records = Vec::with_capacity(cap);

        for slot in &self.slots {
            for _ in 0..SLOT_SPIN_LIMIT {
                let v1 = slot.version.load(Ordering::Acquire);
                if v1 == 0 {
                    break;
                }
                if v1 & 1 == 1 {
                    core::hint::spin_loop();
                    continue;
                }
                let seq = slot.seq.load(Ordering::Relaxed);
                let target_va = slot.target_va.load(Ordering::Relaxed);
                let mk = slot.mech_kind.load(Ordering::Relaxed);
                let mp = slot.mech_param.load(Ordering::Relaxed);
                let patch_len = slot.patch_len.load(Ordering::Relaxed);
                let state_raw = slot.state.load(Ordering::Relaxed);
                fence(Ordering::Acquire);
                let v2 = slot.version.load(Ordering::Relaxed);
                if v1 != v2 {
                    continue;
                }
                if let (Some(mechanism), Some(state)) =
                    (decode_mechanism(mk, mp), PatchState::from_u8(state_raw))
                {
                    records.push(PatchRecord {
                        target_va,
                        target_rva: compute_rva(base, target_va),
                        mechanism,
                        patch_len,
                        state,
                        seq,
                    });
                }
                break;
            }
        }

        records.sort_by_key(|record| record.seq);
        let mut seen = HashSet::with_capacity(records.len());
        let mut deduped = Vec::with_capacity(records.len());
        for record in records.into_iter().rev() {
            if seen.insert((record.target_va, record.mechanism)) {
                deduped.push(record);
            }
        }
        deduped.reverse();
        deduped
    }

    /// Returns only active entries that modify executable `.text` bytes.
    #[must_use]
    pub fn active_text_patches(&self) -> Vec<PatchRecord> {
        self.snapshot()
            .into_iter()
            .filter(|record| {
                record.state == PatchState::Enabled && record.mechanism.modifies_text()
            })
            .collect()
    }

    /// Serializes the current ledger snapshot as JSON suitable for crashwatch
    /// (`Session::set_snapshot(..., "patched_rvas.json", ...)`).
    #[must_use]
    pub fn to_crashwatch_json(&self) -> String {
        self.to_json_with_base(self.module_base())
    }

    /// The `sledgehammer.patch-ledger/1` JSON with RVAs relative to `base` (`0`: none).
    /// The one writer of that format: crash snapshots and sessions both use it.
    /// Readers must ignore keys they do not know.
    #[must_use]
    pub fn to_json_with_base(&self, base: usize) -> String {
        let entries = self.snapshot_with_base(base);
        let lost = self.lost_enabled_records();
        let active_text = entries
            .iter()
            .filter(|r| r.state == PatchState::Enabled && r.mechanism.modifies_text())
            .count();

        let mut out = String::with_capacity(128 + entries.len() * 176);
        let _ = write!(
            out,
            "{{\"schema\":\"sledgehammer.patch-ledger/1\",\"module_base\":\"0x{base:x}\",\"active_text_patches\":{active_text},\"lost_enabled_records\":{lost},\"entries\":["
        );

        for (idx, entry) in entries.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            let _ = write!(
                out,
                "{{\"seq\":{},\"target_va\":\"0x{:x}\",\"target_rva\":",
                entry.seq, entry.target_va
            );
            match entry.target_rva {
                Some(rva) => {
                    let _ = write!(out, "\"0x{rva:x}\"");
                }
                None => out.push_str("null"),
            }
            let _ = write!(out, ",\"mechanism\":\"{}\"", mechanism_str(entry.mechanism));
            match entry.mechanism {
                HookMechanism::InlinePrologue => {}
                HookMechanism::IntraFuncCallSite { call_rva } => {
                    let _ = write!(out, ",\"call_rva\":\"0x{call_rva:x}\"");
                }
                HookMechanism::RdataVtableSlot { slot }
                | HookMechanism::InstanceShadowVtable { slot } => {
                    let _ = write!(out, ",\"slot\":{slot}");
                }
            }
            let _ = write!(
                out,
                ",\"modifies_text\":{},\"patch_len\":{},\"state\":\"{}\"}}",
                entry.mechanism.modifies_text(),
                entry.patch_len,
                entry.state.as_str()
            );
        }

        out.push_str("]}");
        out
    }
}

const fn next_versions(even_or_zero: u64) -> (u64, u64) {
    if even_or_zero >= u64::MAX - 2 {
        (1, 2)
    } else {
        (even_or_zero + 1, even_or_zero + 2)
    }
}

const fn encode_mechanism(mechanism: HookMechanism) -> (u8, u64) {
    match mechanism {
        HookMechanism::InlinePrologue => (MECH_INLINE_PROLOGUE, 0),
        HookMechanism::IntraFuncCallSite { call_rva } => {
            (MECH_INTRA_FUNC_CALL_SITE, call_rva as u64)
        }
        HookMechanism::RdataVtableSlot { slot } => (MECH_RDATA_VTABLE_SLOT, slot as u64),
        HookMechanism::InstanceShadowVtable { slot } => (MECH_INSTANCE_SHADOW_VTABLE, slot as u64),
    }
}

fn decode_mechanism(kind: u8, param: u64) -> Option<HookMechanism> {
    match kind {
        MECH_INLINE_PROLOGUE => Some(HookMechanism::InlinePrologue),
        MECH_INTRA_FUNC_CALL_SITE => u32::try_from(param)
            .ok()
            .map(|call_rva| HookMechanism::IntraFuncCallSite { call_rva }),
        MECH_RDATA_VTABLE_SLOT => usize::try_from(param)
            .ok()
            .map(|slot| HookMechanism::RdataVtableSlot { slot }),
        MECH_INSTANCE_SHADOW_VTABLE => usize::try_from(param)
            .ok()
            .map(|slot| HookMechanism::InstanceShadowVtable { slot }),
        _ => None,
    }
}

const fn mechanism_str(mechanism: HookMechanism) -> &'static str {
    match mechanism {
        HookMechanism::InlinePrologue => "inline_prologue",
        HookMechanism::IntraFuncCallSite { .. } => "intra_func_call_site",
        HookMechanism::RdataVtableSlot { .. } => "rdata_vtable_slot",
        HookMechanism::InstanceShadowVtable { .. } => "instance_shadow_vtable",
    }
}

fn compute_rva(module_base: usize, target_va: usize) -> Option<u32> {
    if module_base == 0 || target_va < module_base {
        return None;
    }
    u32::try_from(target_va - module_base).ok()
}
