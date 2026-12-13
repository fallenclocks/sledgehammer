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
    observations::{Observations, Record, Source},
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
                Exit::Call(Some(t)) | Exit::Tail(t) => {
                    Some((t, cfg::from_image(&image, Rva(t)).ok()?))
                }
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
                member: None,
            });
            id
        };
        let address = |rva: Rva| format!("{}+0x{:X}", self.module, rva.0);
        // A helper reached from several handlers writes through each caller's
        // object. Its writes are attributed to the calling handler, so one
        // handler's fields never appear on another's path.
        let mut callers = BTreeMap::<Rva, BTreeSet<Rva>>::new();
        for w in self.writes.iter().filter(|w| w.via.is_some()) {
            callers.entry(w.function).or_default().insert(w.handler);
        }
        let shared = |f: Rva| callers.get(&f).is_some_and(|c| c.len() > 1);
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
                let (id_suffix, writer) = if shared(w.function) {
                    (format!("@{:X}", w.handler.0), w.handler)
                } else {
                    (String::new(), w.function)
                };
                records.push(Record {
                    id: format!("write@{:X}:{domain}:{}{id_suffix}", w.site.0, w.field),
                    source: id,
                    subject: address(writer),
                    predicate: "writes".into(),
                    object: w.field.clone(),
                    scope: self.module.clone(),
                });
            }
        }
        (sources.into_values().collect(), records)
    }
}

/// Selectors one content domain declares in one registry scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Claim {
    /// Selector scope, a registry name and width.
    pub scope: String,
    /// Domain of the declaring content source.
    pub domain: String,
    /// Distinct declared selector values.
    pub selectors: BTreeSet<u64>,
}

/// Group `uses_selector` records by source domain and scope.
#[must_use]
pub fn claims(set: &Observations) -> Vec<Claim> {
    let domains: BTreeMap<_, _> = set
        .sources()
        .iter()
        .map(|s| (s.id.as_str(), s.domain.as_str()))
        .collect();
    let mut groups = BTreeMap::<(&str, &str), BTreeSet<u64>>::new();
    for r in set
        .records()
        .iter()
        .filter(|r| r.predicate == "uses_selector")
    {
        // The reader normalized every selector to 0x-prefixed hexadecimal.
        let Some(value) = r
            .object
            .strip_prefix("0x")
            .and_then(|h| u64::from_str_radix(h, 16).ok())
        else {
            continue;
        };
        groups
            .entry((domains[r.source.as_str()], r.scope.as_str()))
            .or_default()
            .insert(value);
    }
    groups
        .into_iter()
        .map(|((domain, scope), selectors)| Claim {
            scope: scope.into(),
            domain: domain.into(),
            selectors,
        })
        .collect()
}

/// One registrar compared with one claim.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Candidate {
    /// Registrar RVA.
    pub registrar: Rva,
    /// Distinct certain keys of the scope's width at this registrar.
    pub keys: usize,
    /// Claimed selectors registered here, outside the held-out third.
    pub training: usize,
    /// Claimed selectors registered here, in the held-out third.
    pub held_out: usize,
    /// Overlap of the claim with random key sets of the same size and width.
    pub controls: Vec<usize>,
    /// Passed training and held-out minimums and beat every control.
    pub supported: bool,
}

/// What the overlap evidence supports for one claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    /// Exactly one registrar is supported.
    Bound,
    /// More than one registrar is supported.
    Ambiguous,
    /// No registrar is supported.
    Unknown,
}

/// The result for one claim, keeping every overlapping registrar.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Inference {
    /// Claimed scope.
    pub scope: String,
    /// Claimed domain.
    pub domain: String,
    /// Distinct claimed selectors.
    pub selectors: usize,
    /// Registrars sharing at least one selector, by RVA.
    pub candidates: Vec<Candidate>,
    /// Outcome.
    pub decision: Decision,
    /// The binding, only when bound.
    pub binding: Option<Binding>,
}

/// Minimum independent training hits before a registrar can be bound.
pub const MIN_TRAINING: usize = 3;
const CONTROL_ROUNDS: u64 = 16;

// SplitMix64 with a fixed seed so null trials are reproducible.
fn control_keys(bits: u8, count: usize, round: u64) -> BTreeSet<u64> {
    let space = if bits >= 64 {
        usize::MAX
    } else {
        usize::try_from(1u64 << bits).unwrap_or(usize::MAX)
    };
    let count = count.min(space);
    let mut state = (round + 1) << 48;
    let mut keys = BTreeSet::new();
    while keys.len() < count {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        keys.insert(if bits >= 64 { z } else { z & ((1 << bits) - 1) });
    }
    keys
}

/// Propose registrar bindings from the overlap between declared selectors
/// and registered keys. A registrar is supported only with at least
/// [`MIN_TRAINING`] hits outside a held-out third of the claim, at least one
/// held-out hit, and more hits than any random key set of the same size and
/// width. Two supported registrars leave the claim ambiguous. Only sites
/// with no uncertainty and a key of the scope's width count.
///
/// # Errors
/// Rejects a module indexed without registration sites.
pub fn infer_bindings(module: &ModuleIndex, claims: &[Claim]) -> Result<Vec<Inference>, String> {
    let sites = module
        .harvest
        .catalog
        .registration_sites
        .as_ref()
        .ok_or("module was indexed without registration sites")?;
    let mut keys = BTreeMap::<(u8, Rva), BTreeSet<u64>>::new();
    for s in sites {
        if let (None, Some(EntryName::Hash(key)), Some(width), Some(_)) =
            (s.uncertainty, &s.key, s.width, s.target)
        {
            if s.transfer != TransferKind::Indirect {
                keys.entry((width, s.registrar)).or_default().insert(*key);
            }
        }
    }
    let mut out = Vec::new();
    for claim in claims {
        let Some(bits) = scope_bits(&claim.scope) else {
            continue;
        };
        let held: BTreeSet<_> = claim
            .selectors
            .iter()
            .enumerate()
            .filter(|(i, _)| i % 3 == 2)
            .map(|(_, &k)| k)
            .collect();
        let mut candidates = Vec::new();
        for (&(width, registrar), registered) in &keys {
            let shared: Vec<_> = claim.selectors.intersection(registered).collect();
            if width != bits || shared.is_empty() {
                continue;
            }
            let held_out = shared.iter().filter(|k| held.contains(k)).count();
            candidates.push(Candidate {
                registrar,
                keys: registered.len(),
                training: shared.len() - held_out,
                held_out,
                controls: (0..CONTROL_ROUNDS)
                    .map(|round| {
                        control_keys(bits, registered.len(), round)
                            .intersection(&claim.selectors)
                            .count()
                    })
                    .collect(),
                supported: false,
            });
        }
        let ceiling = candidates
            .iter()
            .flat_map(|c| &c.controls)
            .copied()
            .max()
            .unwrap_or_default();
        for c in &mut candidates {
            c.supported =
                c.training >= MIN_TRAINING && c.held_out > 0 && c.training + c.held_out > ceiling;
        }
        let supported: Vec<_> = candidates.iter().filter(|c| c.supported).collect();
        let (decision, binding) = match supported.as_slice() {
            [] => (Decision::Unknown, None),
            [one] => (
                Decision::Bound,
                Some(Binding {
                    registrar: one.registrar,
                    scope: claim.scope.clone(),
                    domain: claim.domain.clone(),
                }),
            ),
            _ => (Decision::Ambiguous, None),
        };
        out.push(Inference {
            scope: claim.scope.clone(),
            domain: claim.domain.clone(),
            selectors: claim.selectors.len(),
            candidates,
            decision,
            binding,
        });
    }
    // A registrar claimed by two scopes or domains serves neither for certain.
    let mut bound = BTreeMap::<Rva, usize>::new();
    for b in out.iter().filter_map(|i| i.binding.as_ref()) {
        *bound.entry(b.registrar).or_default() += 1;
    }
    for i in &mut out {
        if i.binding.as_ref().is_some_and(|b| bound[&b.registrar] > 1) {
            i.decision = Decision::Ambiguous;
            i.binding = None;
        }
    }
    Ok(out)
}

/// How the analyzed handlers of one registrar use one argument position.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Position {
    /// Handlers with a direct, non-address access relative to this argument.
    pub dereferenced: usize,
    /// Handlers with such a write.
    pub written: usize,
    /// Handlers with such a read.
    pub read: usize,
}

/// Argument roles proposed from the handlers of one registrar.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RoleInference {
    /// Registrar RVA.
    pub registrar: Rva,
    /// Handlers with a primary range and a complete analysis, by RVA.
    pub handlers: Vec<Rva>,
    /// Handlers left out, with the reason.
    pub skipped: Vec<Unresolved>,
    /// Evidence per position, RCX, RDX, R8, R9.
    pub positions: [Position; 4],
    /// Outcome.
    pub decision: Decision,
    /// Object position, only when bound.
    pub object: Option<usize>,
    /// The one qualifying position when it is only ever written. An output
    /// buffer looks the same, so it stays a candidate and is not bound.
    pub write_only: Option<usize>,
}

impl RoleInference {
    /// Signatures for the analyzed handlers: the object position with
    /// [`access::Origin::Consensus`] and every other position unknown. The
    /// owner name is caller-chosen, usually a stable placeholder.
    #[must_use]
    pub fn signatures(&self, owner: &str) -> Vec<Signature> {
        let Some(position) = self.object else {
            return Vec::new();
        };
        let mut args = [None; 4];
        args[position] = Some(Argument {
            id: 1,
            role: Role::Object,
            origin: access::Origin::Consensus,
        });
        self.handlers
            .iter()
            .map(|&entry| Signature {
                entry,
                args,
                owners: BTreeMap::from([(1, owner.to_owned())]),
            })
            .collect()
    }
}

/// Propose the object argument for every handler of one registrar. Each
/// certain handler with its own range is analyzed with one helper hop and
/// all four positions as separate identities. A position is the object when
/// at least [`MIN_TRAINING`] handlers and more than half of those analyzed
/// access fields directly through it, at least one handler reads through
/// it, and no other position qualifies. A position that is only written is
/// kept as [`RoleInference::write_only`] rather than bound. Two
/// qualifying positions leave the roles ambiguous: an input or output buffer
/// is dereferenced too, and nothing here can tell it from a second object.
///
/// # Errors
/// Rejects bytes that do not match the module or a module indexed without
/// registration sites.
pub fn infer_roles(
    module: &ModuleIndex,
    bytes: &[u8],
    registrar: Rva,
) -> Result<RoleInference, String> {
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
    let targets: BTreeSet<_> = sites
        .iter()
        .filter(|s| {
            s.registrar == registrar
                && s.uncertainty.is_none()
                && s.transfer != TransferKind::Indirect
        })
        .filter_map(|s| s.target)
        .collect();
    let mut result = RoleInference {
        registrar,
        handlers: Vec::new(),
        skipped: Vec::new(),
        positions: [Position::default(); 4],
        decision: Decision::Unknown,
        object: None,
        write_only: None,
    };
    for handler in targets {
        let open = |reason| Unresolved {
            at: handler,
            reason,
        };
        let Ok(graph) = cfg::from_image(&image, handler) else {
            result.skipped.push(open(Reason::NoFunctionRange));
            continue;
        };
        let helpers: BTreeMap<_, _> = graph
            .blocks
            .values()
            .filter_map(|b| match b.exit {
                Exit::Call(Some(t)) | Exit::Tail(t) => {
                    Some((t, cfg::from_image(&image, Rva(t)).ok()?))
                }
                _ => None,
            })
            .collect();
        let report = crate::flow::analyze_with_helpers(
            &graph,
            [Some(1), Some(2), Some(3), Some(4)],
            &helpers,
            crate::flow::Limits::default(),
        );
        if !report.issues.is_empty() {
            result.skipped.push(open(Reason::IncompleteAnalysis));
            continue;
        }
        let mut seen = [Position::default(); 4];
        for site in &report.sites {
            let Some(field) = site.field.as_ref().filter(|f| f.path.is_empty()) else {
                continue;
            };
            if site.kind == Kind::Address {
                continue;
            }
            let Some(p) = (field.owner as usize).checked_sub(1).filter(|&p| p < 4) else {
                continue;
            };
            seen[p].dereferenced = 1;
            if matches!(site.kind, Kind::Write | Kind::ReadWrite) {
                seen[p].written = 1;
            }
            if matches!(site.kind, Kind::Read | Kind::ReadWrite) {
                seen[p].read = 1;
            }
        }
        for (total, one) in result.positions.iter_mut().zip(seen) {
            total.dereferenced += one.dereferenced;
            total.written += one.written;
            total.read += one.read;
        }
        result.handlers.push(handler);
    }
    let analyzed = result.handlers.len();
    let qualifying: Vec<_> = (0..4)
        .filter(|&p| {
            let d = result.positions[p].dereferenced;
            d >= MIN_TRAINING && d * 2 > analyzed
        })
        .collect();
    (result.decision, result.object) = match qualifying.as_slice() {
        [] => (Decision::Unknown, None),
        // A position that is only ever written may be an output buffer.
        [p] if result.positions[*p].read == 0 => {
            result.write_only = Some(*p);
            (Decision::Unknown, None)
        }
        [p] => (Decision::Bound, Some(*p)),
        _ => (Decision::Ambiguous, None),
    };
    Ok(result)
}
