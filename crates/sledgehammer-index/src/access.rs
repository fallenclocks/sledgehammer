//! Evidence grouped by module, owner and access site. Never a layout declaration.
/// Module-scoped call references.
pub mod calls;
/// Feature roles and competing explanations.
pub mod roles;

use crate::{
    cfg::{Exit, Graph},
    flow::{self, Issue, Kind, Limits},
};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

/// Caller-provided evidence for an identity, never inferred from register order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Origin {
    /// A separately reviewed wrapper.
    Wrapper,
    /// A matching type descriptor.
    Descriptor,
    /// A known global slot.
    GlobalSlot,
    /// Agreement across the handlers of one registry. See `trace::infer_roles`.
    Consensus,
}

/// Meaning of an argument in the supplied signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// Candidate object instance.
    Object,
    /// Input pointer or buffer.
    Input,
    /// Output pointer or buffer, including a hidden result.
    Output,
}

/// Argument identity scoped to the caller's module. Use consistent IDs only
/// when independent evidence links two parameters to the same object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Argument {
    /// Caller-assigned identity.
    pub id: u32,
    /// Source of the identity.
    pub origin: Origin,
    /// Distinguishes provider, recipient and object parameters.
    pub role: Role,
}

/// Storage evidence. Does not imply a type or complete layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Storage {
    /// Direct access relative to the supplied argument.
    Inline,
    /// A pointer-sized read later used as a base.
    PointerSlot,
    /// Relative to a possible dereference.
    ThroughPointer,
    /// Indexed storage, with no assumption that the index is zero.
    Indexed,
    /// No stable path to the owner.
    Unknown,
}

/// One operation within a real enclosing function.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Site {
    /// SHA-256 of the containing module.
    pub module: String,
    /// Original entry, or the entry of the supplied helper.
    pub function: u32,
    /// Provenance of the agreed base.
    pub argument: Option<Argument>,
    /// How the storage was reached.
    pub storage: Storage,
    /// Address, direction, width, definitions and any competing hypotheses.
    pub access: flow::Site,
}

impl Site {
    /// Whether the observed byte intervals intersect on the same scoped path.
    /// Address computations alone do not touch an interval.
    #[must_use]
    pub fn overlaps(&self, other: &Self) -> bool {
        let (Some(a), Some(b)) = (&self.access.field, &other.access.field) else {
            return false;
        };
        let (Some(left), Some(right)) = (self.argument, other.argument) else {
            return false;
        };
        if self.module != other.module
            || left.role != right.role
            || a.owner != b.owner
            || a.path != b.path
            || self.access.width == 0
            || other.access.width == 0
        {
            return false;
        }
        let x = i128::from(a.offset);
        let y = i128::from(b.offset);
        x < y + i128::from(other.access.width) && y < x + i128::from(self.access.width)
    }

    /// Exactly the same observed span. This says nothing about padding or
    /// whether the underlying data type has additional bytes.
    #[must_use]
    pub fn same_field(&self, other: &Self) -> bool {
        self.overlaps(other)
            && self.access.width == other.access.width
            && self.access.field == other.access.field
    }
}

/// Access sites and analysis limits for a single function query.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Report {
    /// Observations, including unresolved accesses.
    pub sites: Vec<Site>,
    /// Reasons the query is incomplete.
    pub issues: BTreeSet<Issue>,
}

/// Compare argument-relative access in validated same-module graphs. Supply
/// parameters in RCX, RDX, R8, R9 order. Omit unknown identities.
///
/// # Errors
/// Rejects malformed digests and inconsistent uses of a single identity.
pub fn inspect(
    module: &str,
    graph: &Graph,
    args: [Option<Argument>; 4],
    helpers: &BTreeMap<u32, Graph>,
) -> Result<Report, String> {
    if !sledgehammer_scan::is_valid_sha256(module) {
        return Err("invalid module SHA-256".into());
    }
    let mut identities = BTreeMap::new();
    for arg in args.into_iter().flatten() {
        if identities
            .insert(arg.id, arg)
            .is_some_and(|prior| prior != arg)
        {
            return Err("conflicting argument evidence".into());
        }
    }
    let report = flow::analyze_inner(
        graph,
        args.map(|a| a.map(|v| v.id)),
        helpers,
        Limits::default(),
        true,
    );
    let used: BTreeSet<_> = report.sites.iter().filter_map(|s| s.via).collect();
    let mut functions = BTreeMap::new();
    let mut indexed = BTreeSet::new();
    let mut visited = BTreeSet::new();
    let mut index = |g: &Graph| {
        for i in g.blocks.values().flat_map(|b| &b.instructions) {
            if i.memory_index() != iced_x86::Register::None {
                indexed.insert((g.entry, i.ip() as u32));
            }
        }
    };
    index(graph);
    for block in graph.blocks.values() {
        if let (Exit::Call(Some(target)), Some(i)) = (block.exit, block.instructions.last()) {
            if !used.contains(&(i.ip() as u32)) {
                continue;
            }
            functions.insert(i.ip() as u32, target);
            if let Some(helper) = helpers
                .get(&target)
                .filter(|g| g.entry == target && visited.insert(target))
            {
                index(helper);
            }
        }
    }
    // A wide load on its own is not pointer evidence. Require a later use
    // through a candidate dereference with that defining instruction.
    let pointer_sources: BTreeSet<_> = report
        .sites
        .iter()
        .filter(|s| s.field.as_ref().is_some_and(|f| !f.path.is_empty()))
        .flat_map(|s| s.definitions.iter().copied().map(move |d| (s.via, d)))
        .collect();
    let mut sites = Vec::new();
    for access in report.sites {
        let function = access
            .via
            .and_then(|via| functions.get(&via).copied())
            .unwrap_or(graph.entry);
        let argument = access
            .field
            .as_ref()
            .and_then(|f| identities.get(&f.owner).copied());
        let storage = if indexed.contains(&(function, access.site)) {
            Storage::Indexed
        } else if let Some(f) = &access.field {
            if access.kind == Kind::Read
                && access.width == 8
                && pointer_sources.contains(&(access.via, access.site))
            {
                Storage::PointerSlot
            } else if f.path.is_empty() {
                Storage::Inline
            } else {
                Storage::ThroughPointer
            }
        } else {
            Storage::Unknown
        };
        sites.push(Site {
            module: module.into(),
            function,
            argument,
            storage,
            access,
        });
    }
    Ok(Report {
        sites,
        issues: report.issues,
    })
}
