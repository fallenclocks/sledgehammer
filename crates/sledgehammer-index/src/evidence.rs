//! Bounded, read-only evidence queries over one project revision, shared by
//! the CLI and the MCP server.
//!
//! Every answer is a versioned [`Packet`] tied to the active revision. Long
//! lists are paged with a cursor that binds the revision, query and next offset.
//! A cursor from another revision is refused with [`Error::StaleCursor`]. A
//! subject is always build-scoped: a module digest plus RVA, an owner name or
//! an exact key, never a bare address. Missing capabilities are reported as
//! limitations rather than filled in.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::Serialize;
use serde_json::{json, Value};
use sledgehammer_scan::{PeImage, Rva};

use crate::cfg;
use crate::flow::{self, Limits};
use crate::naming::file_sha256;
use crate::observations::{Observations, Record, Source};
use crate::project::Project;

/// Packet schema.
pub const PACKET: &str = "sledgehammer.evidence/1";
/// Default page size for explanation items and field lists.
pub const DEFAULT_LIMIT: usize = 8;
/// Largest page a caller may request.
pub const MAX_LIMIT: usize = 40;

/// A typed refusal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case", tag = "error", content = "detail")]
pub enum Error {
    /// The cursor belongs to a different revision.
    StaleCursor,
    /// The cursor is malformed or belongs to a different query.
    BadCursor,
    /// A subject is not build-scoped or not well formed.
    BadSubject(String),
    /// The project could not be read.
    Project(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::StaleCursor => f.write_str("stale cursor: the project revision changed"),
            Self::BadCursor => f.write_str("malformed cursor or query mismatch"),
            Self::BadSubject(s) => write!(f, "bad subject: {s}"),
            Self::Project(s) => write!(f, "project: {s}"),
        }
    }
}

/// Overall status of an answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// The subject is known and the answer is complete for this page.
    Ok,
    /// No fact mentions the subject.
    Unknown,
    /// An answer exists but some evidence was unavailable or cut off.
    Limited,
}

/// A versioned answer with paging.
#[derive(Debug, Serialize)]
pub struct Packet {
    /// [`PACKET`].
    pub schema: &'static str,
    /// Active revision the answer and cursor belong to.
    pub revision: String,
    /// Main executable digest.
    pub build: String,
    /// Exact subject asked about.
    pub subject: String,
    /// Overall status.
    pub status: Status,
    /// Query-specific result.
    pub data: Value,
    /// Items on this page. Supporting and conflicting entries alternate.
    pub items: Vec<Value>,
    /// Total items across pages.
    pub total: usize,
    /// Cursor for the next page, absent on the last page.
    pub next: Option<String>,
    /// Capabilities the answer could not use, and cutoffs.
    pub limitations: Vec<String>,
}

/// Page request.
#[derive(Debug, Clone, Default)]
pub struct Page {
    /// Cursor from a previous packet.
    pub cursor: Option<String>,
    /// Items per page, clamped to 1 through [`MAX_LIMIT`].
    pub limit: Option<usize>,
}

struct Context {
    project: Project,
    facts: Option<Observations>,
}

fn open(out: &Path) -> Result<Context, Error> {
    let project = Project::open(out).map_err(Error::Project)?;
    let facts = if project.has_observations() {
        Some(project.observations(out).map_err(Error::Project)?)
    } else {
        None
    };
    Ok(Context { project, facts })
}

#[derive(Serialize)]
enum Query<'a> {
    Explain,
    LocalText,
    Struct,
    Function,
    Slice {
        operand: &'a str,
        direction: Direction,
    },
}

// Page size may change between requests. Include the offset in the digest to
// catch accidental edits. This is a consistency check, not authentication.
fn cursor(revision: &str, query: &Query<'_>, subject: &str, at: usize) -> String {
    let key = json!([PACKET, revision, query, subject, at]);
    let digest = file_sha256(key.to_string().as_bytes());
    format!("{revision}:{at}:{digest}")
}

fn offset(page: &Page, revision: &str, query: &Query<'_>, subject: &str) -> Result<usize, Error> {
    let Some(token) = &page.cursor else {
        return Ok(0);
    };
    let mut parts = token.split(':');
    let rev = parts.next().ok_or(Error::BadCursor)?;
    let at = parts
        .next()
        .ok_or(Error::BadCursor)?
        .parse()
        .map_err(|_| Error::BadCursor)?;
    // Preserve stale-revision diagnostics even for legacy revision:offset cursors.
    if rev != revision {
        return Err(Error::StaleCursor);
    }
    if *token != cursor(revision, query, subject, at) {
        return Err(Error::BadCursor);
    }
    Ok(at)
}

fn paged(
    ctx: &Context,
    (query, subject): (Query<'_>, &str),
    status: Status,
    data: Value,
    items: Vec<Value>,
    page: &Page,
    limitations: Vec<String>,
) -> Result<Packet, Error> {
    let revision = &ctx.project.revision;
    let start = offset(page, revision, &query, subject)?;
    let limit = page.limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT);
    let total = items.len();
    let end = start.saturating_add(limit).min(total);
    let next = (end < total).then(|| cursor(revision, &query, subject, end));
    Ok(Packet {
        schema: PACKET,
        revision: revision.clone(),
        build: ctx.project.main_sha256.clone(),
        subject: subject.into(),
        status,
        data,
        items: items
            .get(start.min(total)..end)
            .unwrap_or_default()
            .to_vec(),
        total,
        next,
        limitations,
    })
}

fn source_of<'a>(set: &'a Observations, r: &Record) -> Option<&'a Source> {
    set.sources().iter().find(|s| s.id == r.source)
}

fn item(set: &Observations, r: &Record, role: &str) -> Value {
    let source = source_of(set, r);
    json!({
        "role": role,
        "id": r.id,
        "subject": r.subject,
        "predicate": r.predicate,
        "object": r.object,
        "scope": r.scope,
        "origin": source.map(|s| if s.reader.starts_with("derived.") { "derived" } else { "supplied" }),
        "source": source.map(|s| json!({
            "kind": s.kind, "locator": s.locator, "sha256": s.sha256,
            "reader": s.reader, "version": s.version, "domain": s.domain
        })),
    })
}

/// Alternate supporting and conflicting entries so a page carries both.
fn interleave(support: Vec<Value>, conflict: Vec<Value>) -> Vec<Value> {
    let mut out = Vec::with_capacity(support.len() + conflict.len());
    let mut a = support.into_iter();
    let mut b = conflict.into_iter();
    loop {
        match (a.next(), b.next()) {
            (None, None) => break,
            (x, y) => out.extend(x.into_iter().chain(y)),
        }
    }
    out
}

/// Explain an exact key: outcome, endpoints and every supporting and
/// conflicting fact with its source.
///
/// # Errors
/// Unreadable project or a stale or malformed cursor.
pub fn explain(out: &Path, key: &str, page: &Page) -> Result<Packet, Error> {
    explain_inner(out, key, page, false)
}

/// Local desktop view including private catalog messages after path evidence.
///
/// # Errors
/// Unreadable project or a stale or malformed cursor.
pub fn explain_with_text(out: &Path, key: &str, page: &Page) -> Result<Packet, Error> {
    explain_inner(out, key, page, true)
}

fn explain_inner(out: &Path, key: &str, page: &Page, local: bool) -> Result<Packet, Error> {
    let query = if local {
        Query::LocalText
    } else {
        Query::Explain
    };
    let ctx = open(out)?;
    let Some(set) = &ctx.facts else {
        let limits = vec!["no observations in this revision".into()];
        return paged(
            &ctx,
            (query, key),
            Status::Unknown,
            Value::Null,
            Vec::new(),
            page,
            limits,
        );
    };
    let e = set.query(key);
    let status = match e.outcome {
        crate::observations::Outcome::Unknown => Status::Unknown,
        crate::observations::Outcome::Truncated => Status::Limited,
        _ => Status::Ok,
    };
    let data = json!({
        "outcome": e.outcome,
        "choices": e.choices, "content": e.content, "handlers": e.handlers,
        "writers": e.writers, "fields": e.fields, "exportable": false
    });
    let support = e.evidence.iter().map(|r| item(set, r, "support")).collect();
    let conflict = e
        .conflicts
        .iter()
        .map(|r| item(set, r, "conflict"))
        .collect();
    let limits = if status == Status::Limited {
        vec!["traversal bound reached".into()]
    } else {
        Vec::new()
    };
    let mut packet = paged(
        &ctx,
        (query, key),
        status,
        data,
        interleave(support, conflict),
        page,
        limits,
    )?;
    if local {
        let mut text: Vec<_> = set
            .records()
            .iter()
            .filter(|r| r.subject == key && r.predicate == "display_text")
            .collect();
        if !text.is_empty() {
            text.sort_unstable_by_key(|r| (&r.scope, &r.id));
            if packet.total == 0 && packet.status == Status::Unknown {
                packet.status = Status::Ok;
                packet.data["outcome"] = json!("localized_text");
            }
            packet.data["localized_records"] = json!(text.len());
            if packet.total > 0 || packet.status == Status::Limited {
                packet.limitations.push(
                "Localized text is observed content. It does not establish routing or execution."
                    .into(),
            );
            }
            // Append only the requested window of private messages after path records.
            let start = offset(page, &packet.revision, &Query::LocalText, key)?;
            let limit = page.limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT);
            let skip = start.saturating_sub(packet.total);
            packet.total += text.len();
            packet.items.extend(
                text.into_iter()
                    .skip(skip)
                    .take(limit - packet.items.len())
                    .map(|r| item(set, r, "localized_text")),
            );
            let end = start.saturating_add(limit);
            packet.next =
                (end < packet.total).then(|| cursor(&packet.revision, &Query::LocalText, key, end));
        }
    }
    Ok(packet)
}

/// Internal cross-crate helper: parse `<owner>+0x<offset>:<width>` into `(owner, offset, bytes)`.
#[doc(hidden)]
#[must_use]
pub fn parse_field(key: &str) -> Option<(&str, u64, u64)> {
    let (owner, rest) = key.split_once('+')?;
    let (offset, width) = rest.split_once(':')?;
    let offset = u32::from_str_radix(offset.strip_prefix("0x")?, 16).ok()?;
    let bytes = match width {
        "u8" => 1,
        "u16" => 2,
        "u32" => 4,
        "u64" => 8,
        _ => return None,
    };
    Some((owner, u64::from(offset), bytes))
}

/// Fields observed on one owner, with writer and reader functions,
/// overlapping intervals and whether the owner name was supplied or inferred.
///
/// # Errors
/// Unreadable project or a stale or malformed cursor.
pub fn inspect_struct(out: &Path, owner: &str, page: &Page) -> Result<Packet, Error> {
    if owner.is_empty() || owner.contains(['+', ':']) {
        return Err(Error::BadSubject("owner names have no '+' or ':'".into()));
    }
    let ctx = open(out)?;
    let Some(set) = &ctx.facts else {
        let limits = vec!["no observations in this revision".into()];
        return paged(
            &ctx,
            (Query::Struct, owner),
            Status::Unknown,
            Value::Null,
            Vec::new(),
            page,
            limits,
        );
    };
    let mut fields =
        BTreeMap::<(u64, u64, String), (BTreeSet<&str>, BTreeSet<&str>, BTreeSet<&str>)>::new();
    for r in set.records() {
        if !matches!(r.predicate.as_str(), "writes" | "reads") {
            continue;
        }
        let Some((o, off, w)) = parse_field(&r.object) else {
            continue;
        };
        if o != owner {
            continue;
        }
        let entry = fields.entry((off, w, r.object.clone())).or_default();
        if r.predicate == "writes" {
            entry.0.insert(&r.subject);
        } else {
            entry.1.insert(&r.subject);
        }
        if let Some(s) = source_of(set, r) {
            entry.2.insert(if s.reader.starts_with("derived.") {
                "derived"
            } else {
                "supplied"
            });
        }
    }
    let spans: Vec<_> = fields.keys().map(|(o, w, k)| (*o, *w, k.clone())).collect();
    let items: Vec<Value> = fields
        .iter()
        .map(|((off, width, key), (writers, readers, origins))| {
            let overlaps: Vec<_> = spans
                .iter()
                .filter(|(o, w, k)| k != key && *o < off + width && *off < o + w)
                .map(|(_, _, k)| k.clone())
                .collect();
            json!({
                "field": key, "offset": off, "bytes": width,
                "writers": writers, "readers": readers,
                "overlaps": overlaps, "origin": origins,
            })
        })
        .collect();
    let status = if items.is_empty() {
        Status::Unknown
    } else {
        Status::Ok
    };
    let inferred = owner
        .rsplit_once(".arg")
        .is_some_and(|(_, n)| n.parse::<u8>().is_ok());
    let data = json!({
        "owner": owner,
        "owner_basis": if inferred { "inferred_registry_argument" } else { "named_by_observation" },
        "layout": "partial: observed accesses only, no size or type",
    });
    paged(
        &ctx,
        (Query::Struct, owner),
        status,
        data,
        items,
        page,
        Vec::new(),
    )
}

/// Parse a build-scoped function `sha256+0xRVA` against the project's build.
///
/// # Errors
/// Returns an error when `key` is malformed or references a different build.
#[doc(hidden)]
pub fn function_key(key: &str, build: &str) -> Result<u32, Error> {
    let (module, rva) = key
        .split_once('+')
        .ok_or_else(|| Error::BadSubject("expected <module sha256>+0x<rva>".into()))?;
    if module != build {
        return Err(Error::BadSubject("function is not in this build".into()));
    }
    rva.strip_prefix("0x")
        .and_then(|h| u32::from_str_radix(h, 16).ok())
        .ok_or_else(|| Error::BadSubject("expected a hexadecimal RVA".into()))
}

/// Observations about one build-scoped function: routes that reach it,
/// its callers and callees, and the fields it reads or writes. A self-call
/// contributes to both direction counts but occupies one fact on one page.
///
/// # Errors
/// Unreadable project, a subject outside this build, or a bad cursor.
pub fn function_evidence(out: &Path, function: &str, page: &Page) -> Result<Packet, Error> {
    let ctx = open(out)?;
    let rva = function_key(function, &ctx.project.main_sha256)?;
    let canonical = format!("{}+0x{rva:X}", ctx.project.main_sha256);
    let Some(set) = &ctx.facts else {
        let limits = vec!["no observations in this revision".into()];
        return paged(
            &ctx,
            (Query::Function, &canonical),
            Status::Unknown,
            Value::Null,
            Vec::new(),
            page,
            limits,
        );
    };
    let mut routes = Vec::new();
    let mut callers = Vec::new();
    let mut self_calls = 0;
    let mut callees = Vec::new();
    let mut effects = Vec::new();
    for r in set.records() {
        match r.predicate.as_str() {
            "routes_to" if r.object == canonical => routes.push(item(set, r, "incoming_route")),
            "calls" if r.object == canonical && r.subject == canonical => {
                self_calls += 1;
                callers.push(item(set, r, "self_call"));
            }
            "calls" if r.object == canonical => callers.push(item(set, r, "caller")),
            "calls" if r.subject == canonical => callees.push(item(set, r, "callee")),
            "writes" | "reads" if r.subject == canonical => effects.push(item(set, r, "effect")),
            _ => (),
        }
    }
    let data = json!({
        "routes": routes.len(), "callers": callers.len(),
        "callees": callees.len() + self_calls, "effects": effects.len(),
    });
    let items: Vec<Value> = routes
        .into_iter()
        .chain(callers)
        .chain(callees)
        .chain(effects)
        .collect();
    let status = if items.is_empty() {
        Status::Unknown
    } else {
        Status::Ok
    };
    let limits = vec!["callers and callees are limited to observed or derived facts".into()];
    paged(
        &ctx,
        (Query::Function, &canonical),
        status,
        data,
        items,
        page,
        limits,
    )
}

/// Direction of a dataflow slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    /// Instructions that define the base of the memory operand at the site.
    Definitions,
    /// Memory sites whose base was defined by the instruction at the site.
    Uses,
}

/// A bounded slice inside one function, from the module's exact bytes. Only
/// the memory operand's base register is supported. All four argument
/// registers are distinct identities. Branch disagreement, unknown origins
/// and analysis cutoffs are reported, never resolved by guessing.
///
/// # Errors
/// Bytes that do not match the build, a subject outside this build, a
/// function without its own range, or an unsupported operand.
pub fn slice_dataflow(
    out: &Path,
    exe: &[u8],
    function: &str,
    site: u32,
    operand: &str,
    direction: Direction,
    page: &Page,
) -> Result<Packet, Error> {
    let ctx = open(out)?;
    if file_sha256(exe) != ctx.project.main_sha256 {
        return Err(Error::BadSubject("bytes do not match this build".into()));
    }
    if operand != "base" {
        return Err(Error::BadSubject(
            "only the memory operand base is supported".into(),
        ));
    }
    let entry = function_key(function, &ctx.project.main_sha256)?;
    let image = PeImage::from_file_bytes(exe).map_err(|e| Error::Project(e.to_string()))?;
    let graph = cfg::from_image(&image, Rva(entry)).map_err(Error::BadSubject)?;
    let report = flow::analyze(
        &graph,
        [Some(1), Some(2), Some(3), Some(4)],
        Limits::default(),
    );
    let mut limits: Vec<String> = report
        .issues
        .iter()
        .map(|i| format!("cutoff: {}", serde_json::to_value(i).unwrap_or_default()))
        .collect();
    let describe = |s: &flow::Site| {
        json!({
            "site": format!("0x{:X}", s.site), "kind": s.kind, "width": s.width,
            "definitions": s.definitions.iter().map(|d| format!("0x{d:X}")).collect::<Vec<_>>(),
            "field": s.field, "alternatives": s.alternatives, "unknown_origin": s.unknown,
        })
    };
    let items: Vec<Value> = match direction {
        Direction::Definitions => report
            .sites
            .iter()
            .filter(|s| s.site == site && s.via.is_none())
            .map(describe)
            .collect(),
        Direction::Uses => report
            .sites
            .iter()
            .filter(|s| s.via.is_none() && s.definitions.contains(&site))
            .map(describe)
            .collect(),
    };
    if items
        .iter()
        .any(|i| i["alternatives"].as_array().is_some_and(|a| a.len() > 1))
    {
        limits.push("branch ambiguity: more than one origin reaches the site".into());
    }
    if items.iter().any(|i| i["unknown_origin"] == true) {
        limits.push("incomplete origin on at least one path".into());
    }
    let status = if items.is_empty() {
        Status::Unknown
    } else if limits.is_empty() {
        Status::Ok
    } else {
        Status::Limited
    };
    let subject = format!("{}+0x{entry:X}@0x{site:X}", ctx.project.main_sha256);
    let data = json!({
        "direction": direction,
        "operand": operand,
        "arguments": "RCX, RDX, R8 and R9 are identities 1 to 4",
    });
    paged(
        &ctx,
        (Query::Slice { operand, direction }, &subject),
        status,
        data,
        items,
        page,
        limits,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn field_widths_are_explicit() {
        assert_eq!(parse_field("owner+0x10:u64"), Some(("owner", 16, 8)));
        assert_eq!(parse_field("owner+0x10:u128"), None);
        assert_eq!(parse_field("owner+0x10:"), None);
    }

    #[test]
    fn slice_cursor_binds_filters_and_site() {
        let slice = |operand, direction| Query::Slice { operand, direction };
        let query = slice("base", Direction::Uses);
        let page = Page {
            cursor: Some(cursor("rev", &query, "fn@1", 1)),
            limit: None,
        };
        assert_eq!(offset(&page, "rev", &query, "fn@1"), Ok(1));
        for (filter, site) in [
            (slice("index", Direction::Uses), "fn@1"),
            (slice("base", Direction::Definitions), "fn@1"),
            (query, "fn@2"),
        ] {
            assert_eq!(offset(&page, "rev", &filter, site), Err(Error::BadCursor));
        }
    }
}
