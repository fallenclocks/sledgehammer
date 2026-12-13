//! Derive registration routes and field writes from one indexed module.
//!
//! The join links a registration site from the stored catalog to a registry
//! scope, then inspects the registered handler for writes through an argument
//! with the object role. Two inputs come from the caller: [`Binding`] says
//! which registrar serves which scope, and [`Signature`] gives argument roles
//! and owner names. Nothing here guesses either one. A route or write the
//! evidence cannot support is reported as [`Unresolved`], never emitted.
//!
//! The result is static evidence only. It proves no execution and is never
//! an export approval. [`Derived::exchange`] turns it into records for the
//! observation reader so the existing scoped query can follow it.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;
use sledgehammer_scan::{PeImage, Rva};

use crate::{
    access::{self, Argument, Role, Storage},
    catalog::{EntryName, TransferKind},
    cfg::{self, Exit},
    flow::Kind,
    module_index::ModuleIndex,
    naming::file_sha256,
    observations::{Record, Source},
};

/// Version of the join rules. Change it whenever a derived fact could differ.
pub const VERSION: &str = "trace/1";

/// A caller's claim that one registrar serves one registry scope.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Binding {
    /// Registrar RVA in the indexed module.
    pub registrar: Rva,
    /// Selector scope, a registry name and width such as `quest_vm.u32`.
    pub scope: String,
    /// Declaration domain shared with the content source.
    pub domain: String,
}

/// A caller's argument roles for one handler, in RCX, RDX, R8, R9 order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Signature {
    /// Handler entry RVA.
    pub entry: Rva,
    /// Argument identities. Omit unknown parameters.
    pub args: [Option<Argument>; 4],
    /// Owner names by argument identity, used in written field keys.
    pub owners: BTreeMap<u32, String>,
}

/// A registration site joined to a bound scope.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Route {
    /// Selector scope from the binding.
    pub scope: String,
    /// Declaration domain from the binding.
    pub domain: String,
    /// Registered key.
    pub selector: u64,
    /// Registered handler.
    pub handler: Rva,
    /// Registrar that received the key and handler.
    pub registrar: Rva,
    /// Transfer instruction.
    pub site: Rva,
    /// Instruction that defined the key.
    pub key_source: Option<Rva>,
    /// Instruction that defined the handler pointer.
    pub handler_source: Option<Rva>,
}

/// A write through an argument with the object role.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Write {
    /// Routed handler that was inspected.
    pub handler: Rva,
    /// Function holding the store: the handler or a direct helper.
    pub function: Rva,
    /// Call instruction in the handler, for a helper store.
    pub via: Option<Rva>,
    /// Store instruction.
    pub site: Rva,
    /// Field key, `owner+0xOFFSET:uN`.
    pub field: String,
}

/// Why a link was not derived.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    /// The key operand width disagrees with the bound scope.
    WidthMismatch,
    /// The key is text, missing or does not fit the scope.
    NoNumericKey,
    /// The site has a recorded uncertainty or an indirect transfer.
    UncertainSite,
    /// No signature was supplied for the handler.
    NoSignature,
    /// The handler is not a primary function with its own range.
    NoFunctionRange,
    /// Flow analysis stopped at a limit, gap or unresolved edge.
    IncompleteAnalysis,
    /// A store through the object has no owner name in the signature.
    UnnamedOwner,
    /// A store below the object pointer, which a field key cannot express.
    NegativeOffset,
}

/// A link the evidence could not support, with its reason.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Unresolved {
    /// Registration site for route reasons, handler entry otherwise.
    pub at: Rva,
    /// Why nothing was derived.
    pub reason: Reason,
}

/// Derived facts for one module, in deterministic order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Derived {
    /// SHA-256 of the module.
    pub module: String,
    /// [`VERSION`].
    pub version: &'static str,
    /// SHA-256 of the module digest, version, bindings and signatures.
    pub input: String,
    /// Routes in scope, selector and site order.
    pub routes: Vec<Route>,
    /// Writes in handler and site order.
    pub writes: Vec<Write>,
    /// Links left open.
    pub unresolved: Vec<Unresolved>,
}

fn scope_bits(scope: &str) -> Option<u8> {
    match scope.rsplit_once('.')?.1 {
        "u8" => Some(8),
        "u16" => Some(16),
        "u32" => Some(32),
        "u64" => Some(64),
        _ => None,
    }
}

fn width_name(bytes: u32) -> Option<&'static str> {
    match bytes {
        1 => Some("u8"),
        2 => Some("u16"),
        4 => Some("u32"),
        8 => Some("u64"),
        _ => None,
    }
}

fn input_digest(module: &str, bindings: &[Binding], signatures: &[Signature]) -> String {
    let mut bindings: Vec<_> = bindings.iter().collect();
    bindings.sort();
    let mut signatures: Vec<_> = signatures.iter().collect();
    signatures.sort_by_key(|s| s.entry);
    let doc = serde_json::json!([module, VERSION, bindings, signatures]);
    file_sha256(doc.to_string().as_bytes())
}

/// Join stored registration sites to bound scopes and inspect routed handlers.
/// `bytes` must be the exact file the module was indexed from.
///
/// # Errors
/// Rejects bytes that do not match the module, an unparsable image, a module
/// indexed without registration sites, duplicate or invalid bindings, and
/// duplicate signatures.
pub fn derive(
    module: &ModuleIndex,
    bytes: &[u8],
    bindings: &[Binding],
    signatures: &[Signature],
) -> Result<Derived, String> {
    if file_sha256(bytes) != module.sha256 {
        return Err("module bytes do not match the indexed digest".into());
    }
    let image = PeImage::from_file_bytes(bytes).map_err(|e| e.to_string())?;
    let sites = module
        .harvest
        .catalog
        .registration_sites
        .as_ref()
        .ok_or("module was indexed without registration sites")?;
    let mut by_registrar = BTreeMap::new();
    for b in bindings {
        if scope_bits(&b.scope).is_none() || b.domain.trim().is_empty() {
            return Err("binding needs a registry scope with a width and a domain".into());
        }
        if by_registrar.insert(b.registrar, b).is_some() {
            return Err("registrar bound more than once".into());
        }
    }
    let mut by_entry = BTreeMap::new();
    for s in signatures {
        if by_entry.insert(s.entry, s).is_some() {
            return Err("handler signature supplied more than once".into());
        }
    }

    let mut routes = BTreeSet::new();
    let mut unresolved = BTreeSet::new();
    for s in sites {
        let Some(binding) = by_registrar.get(&s.registrar) else {
            continue;
        };
        let open = |reason| Unresolved { at: s.site, reason };
        if s.uncertainty.is_some() || s.transfer == TransferKind::Indirect {
            unresolved.insert(open(Reason::UncertainSite));
            continue;
        }
        let bits = scope_bits(&binding.scope).unwrap_or_default();
        let (Some(EntryName::Hash(key)), Some(target)) = (&s.key, s.target) else {
            unresolved.insert(open(Reason::NoNumericKey));
            continue;
        };
        if s.width != Some(bits) {
            unresolved.insert(open(Reason::WidthMismatch));
            continue;
        }
        if bits < 64 && *key >> bits != 0 {
            unresolved.insert(open(Reason::NoNumericKey));
            continue;
        }
        routes.insert(Route {
            scope: binding.scope.clone(),
            domain: binding.domain.clone(),
            selector: *key,
            handler: target,
            registrar: s.registrar,
            site: s.site,
            key_source: s.key_source,
            handler_source: s.handler_source,
        });
    }

    let handlers: BTreeSet<_> = routes.iter().map(|r| r.handler).collect();
    let mut writes = BTreeSet::new();
    for handler in handlers {
        let open = |reason| Unresolved {
            at: handler,
            reason,
        };
        let Some(signature) = by_entry.get(&handler) else {
            unresolved.insert(open(Reason::NoSignature));
            continue;
        };
        let Ok(graph) = cfg::from_image(&image, handler) else {
            unresolved.insert(open(Reason::NoFunctionRange));
            continue;
        };
        // One explicit hop into direct callees that have their own range.
        let helpers: BTreeMap<_, _> = graph
            .blocks
            .values()
            .filter_map(|b| match b.exit {
                Exit::Call(Some(t)) => Some((t, cfg::from_image(&image, Rva(t)).ok()?)),
                _ => None,
            })
            .collect();
        let report = access::inspect(&module.sha256, &graph, signature.args, &helpers)?;
        if !report.issues.is_empty() {
            unresolved.insert(open(Reason::IncompleteAnalysis));
            continue;
        }
        for site in &report.sites {
            let (Some(argument), Some(field), Some(w)) = (
                site.argument,
                &site.access.field,
                width_name(site.access.width),
            ) else {
                continue;
            };
            if argument.role != Role::Object
                || site.storage != Storage::Inline
                || !matches!(site.access.kind, Kind::Write | Kind::ReadWrite)
            {
                continue;
            }
            let Some(owner) = signature.owners.get(&field.owner) else {
                unresolved.insert(open(Reason::UnnamedOwner));
                continue;
            };
            let Ok(offset) = u32::try_from(field.offset) else {
                unresolved.insert(open(Reason::NegativeOffset));
                continue;
            };
            writes.insert(Write {
                handler,
                function: Rva(site.function),
                via: site.access.via.map(Rva),
                site: Rva(site.access.site),
                field: format!("{owner}+0x{offset:X}:{w}"),
            });
        }
    }
    Ok(Derived {
        input: input_digest(&module.sha256, bindings, signatures),
        module: module.sha256.clone(),
        version: VERSION,
        routes: routes.into_iter().collect(),
        writes: writes.into_iter().collect(),
        unresolved: unresolved.into_iter().collect(),
    })
}

impl Derived {
    /// Sources and records for the observation reader. `locator` is the
    /// module's installation-relative path. Each domain gets its own
    /// registration and access source. A write is emitted in every domain
    /// that routes to its handler.
    #[must_use]
    pub fn exchange(&self, locator: &str) -> (Vec<Source>, Vec<Record>) {
        let mut sources = BTreeMap::new();
        let mut records = Vec::new();
        let mut source = |kind: &str, domain: &str| {
            let id = format!("{kind}:{domain}");
            sources.entry(id.clone()).or_insert_with(|| Source {
                id: id.clone(),
                kind: kind.into(),
                locator: locator.into(),
                sha256: self.module.clone(),
                reader: format!("derived.{kind}"),
                version: self.version.into(),
                domain: domain.into(),
            });
            id
        };
        let address = |rva: Rva| format!("{}+0x{:X}", self.module, rva.0);
        let mut domains = BTreeMap::<Rva, BTreeSet<&str>>::new();
        for r in &self.routes {
            records.push(Record {
                id: format!("route@{:X}", r.site.0),
                source: source("registration", &r.domain),
                subject: format!("0x{:X}", r.selector),
                predicate: "routes_to".into(),
                object: address(r.handler),
                scope: r.scope.clone(),
            });
            domains.entry(r.handler).or_default().insert(&r.domain);
        }
        for w in &self.writes {
            for domain in domains.get(&w.handler).into_iter().flatten() {
                let id = source("access", domain);
                if let Some(via) = w.via {
                    records.push(Record {
                        id: format!("call@{:X}:{domain}", via.0),
                        source: id.clone(),
                        subject: address(w.handler),
                        predicate: "calls".into(),
                        object: address(w.function),
                        scope: self.module.clone(),
                    });
                }
                records.push(Record {
                    id: format!("write@{:X}:{domain}:{}", w.site.0, w.field),
                    source: id,
                    subject: address(w.function),
                    predicate: "writes".into(),
                    object: w.field.clone(),
                    scope: self.module.clone(),
                });
            }
        }
        (sources.into_values().collect(), records)
    }
}
