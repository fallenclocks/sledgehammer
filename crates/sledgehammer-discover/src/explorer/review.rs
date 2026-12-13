//! Keep observations, inferred roles, saved model output and independent
//! review decisions separate. No inference in this viewer can approve an ID.
use std::collections::{BTreeMap, BTreeSet};
use std::{fs, path::Path};

use serde_json::{json, Value};
use sledgehammer_scan::{is_valid_sha256, Rva};

use super::{function_key, Sink};
use crate::observations::{Limits, Observations, Outcome, Source};
use crate::project::{read_private, Project};
use crate::{audit, evidence, inventory, naming, worker};

pub(super) fn emit(
    sink: &mut Sink<'_>,
    out: &Path,
    project: &Project,
    reviewed: Option<&Value>,
) -> Result<(), String> {
    let facts = project
        .has_observations()
        .then(|| project.observations(out))
        .transpose()?;
    if let Some(set) = &facts {
        observations(sink, &project.main_sha256, set)?;
        if let Some(expected) = &project.trace_digest {
            let path = Path::new("revisions")
                .join(&project.revision)
                .join("trace.json");
            let bytes = read_private(out, &path, Limits::default().bytes as u64)
                .map_err(|e| e.to_string())?;
            if naming::file_sha256(&bytes) != *expected {
                return Err("trace digest mismatch".into());
            }
            derived(
                sink,
                &project.main_sha256,
                serde_json::from_slice(&bytes).map_err(|e| e.to_string())?,
            )?;
        }
    }
    suggestions(sink, out, project, facts.as_ref())?;
    if let Some(bundle) = reviewed {
        independent(sink, project, bundle)?;
    }
    Ok(())
}

fn origin(s: &Source) -> &'static str {
    if audit::model_source(s) {
        "model"
    } else if s.reader.starts_with("derived.") {
        "inferred"
    } else {
        "supplied"
    }
}

#[derive(Default)]
struct Field<'a> {
    readers: BTreeSet<&'a str>,
    writers: BTreeSet<&'a str>,
    origins: BTreeSet<&'a str>,
}

fn observations(sink: &mut Sink<'_>, build: &str, set: &Observations) -> Result<(), String> {
    let mut sources = BTreeMap::new();
    for source in set.sources() {
        let module = if source.kind == "content" {
            build
        } else {
            source.sha256.as_str()
        };
        let basis = origin(source);
        sources.insert(&source.id, (module, basis));
        sink.row(
            "observation-source",
            module,
            &format!("observation-source:{}", source.id),
            &source.locator,
            "observations",
            basis,
            "",
            json!(source),
            vec![],
        )?;
    }
    let mut fields = BTreeMap::<(&str, &str), BTreeMap<(u64, u64, &str), Field>>::new();
    let mut requests = BTreeSet::new();
    for r in set.records() {
        let (module, basis) = sources[&r.source];
        let mut links = vec![format!("observation-source:{}", r.source)];
        let native = |s| {
            evidence::function_key(s, module)
                .map(function_key)
                .map_err(|e| e.to_string())
        };
        match r.predicate.as_str() {
            "requests" => {
                requests.insert(&r.subject);
            }
            "routes_to" => links.push(native(&r.object)?),
            "calls" => links.extend([native(&r.subject)?, native(&r.object)?]),
            "reads" | "writes" => {
                let (owner, off, width) =
                    evidence::parse_field(&r.object).ok_or("invalid observation field")?;
                let field = fields
                    .entry((module, owner))
                    .or_default()
                    .entry((off, width, &r.object))
                    .or_default();
                if r.predicate == "reads" {
                    field.readers.insert(&r.subject);
                } else {
                    field.writers.insert(&r.subject);
                }
                field.origins.insert(basis);
                links.extend([native(&r.subject)?, format!("field:{}", r.object)]);
            }
            _ => {}
        }
        sink.row(
            "observation",
            module,
            &format!("observation:{}", r.id),
            &format!("{} · {} → {}", r.predicate, r.subject, r.object),
            "observations",
            basis,
            "",
            json!(r),
            links,
        )?;
    }
    for ((module, owner), spans) in fields {
        let inferred = owner
            .rsplit_once(".arg")
            .is_some_and(|(_, n)| n.parse::<u8>().is_ok());
        let owner_key = format!("owner:{owner}");
        sink.row("owner", module, &owner_key, owner, "observations",
            if inferred { "inferred" } else { "partial" }, "",
            json!({"fields": spans.len(), "layout": "Only reported accesses are known. Object type and size remain open."}), vec![])?;
        for (&(off, width, key), field) in &spans {
            // Eight bytes is the widest field supported by the exchange.
            let overlaps: Vec<_> = spans
                .range((off.saturating_sub(7), 0, "")..(off + width, 0, ""))
                .filter_map(|(&(start, size, k), _)| (k != key && start + size > off).then_some(k))
                .collect();
            let mut links = vec![owner_key.clone()];
            links.extend(overlaps.iter().map(|k| format!("field:{k}")));
            sink.row(
                "field",
                module,
                &format!("field:{key}"),
                key,
                "observations",
                if overlaps.is_empty() {
                    "partial"
                } else {
                    "conflict"
                },
                "",
                json!({"owner": owner, "offset": off, "bytes": width, "overlaps": overlaps,
                    "readers": field.readers, "writers": field.writers, "origins": field.origins}),
                links,
            )?;
        }
    }
    for subject in requests {
        let result = set.query(subject);
        let reason = match result.outcome {
            Outcome::Unknown => "No complete request path was identified.",
            Outcome::MissingRoute => {
                "Missing a scoped registration linking the request to a handler."
            }
            Outcome::ContentOnly => "The request ends at a content record.",
            Outcome::HandlerOnly => "No reported field write follows the handler.",
            Outcome::Ambiguous => "Multiple declarations, scopes or destinations remain possible.",
            Outcome::Truncated => "The query reached its depth or work limit. Evidence is partial.",
            Outcome::SupportedPath => {
                "A static path cannot establish execution or independently validate an ID."
            }
        };
        let links = result
            .evidence
            .iter()
            .chain(&result.conflicts)
            .map(|r| format!("observation:{}", r.id))
            .collect();
        sink.row(
            "review",
            build,
            &format!("request:{subject}"),
            subject,
            "observations",
            "withheld",
            "",
            json!({"outcome": result.outcome, "reason": reason, "exportable": false,
                "handlers": result.handlers, "writers": result.writers, "fields": result.fields,
                "content": result.content, "localization_families": result.localization_families,
                "evidence": result.evidence.iter().map(|r| &r.id).collect::<Vec<_>>(),
                "conflicts": result.conflicts.iter().map(|r| &r.id).collect::<Vec<_>>() }),
            links,
        )?;
    }
    Ok(())
}

fn derived(sink: &mut Sink<'_>, build: &str, doc: Value) -> Result<(), String> {
    for (kind, rows) in [
        ("binding", &doc["bindings"]),
        ("role", &doc["roles"]),
        ("route", &doc["derived"]["routes"]),
        ("write", &doc["derived"]["writes"]),
        ("unresolved", &doc["derived"]["unresolved"]),
    ] {
        for (i, row) in rows
            .as_array()
            .ok_or("invalid derived facts")?
            .iter()
            .enumerate()
        {
            let mut detail = row.clone();
            if let Some(selector) = row["selector"].as_u64() {
                detail["selector"] = json!(format!("0x{selector:X}"));
            }
            let mut links = Vec::new();
            for rva in [&row["registrar"], &row["handler"], &row["function"]]
                .into_iter()
                .chain(row["handlers"].as_array().into_iter().flatten())
                .chain(
                    row["candidates"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .map(|c| &c["registrar"]),
                )
            {
                if let Ok(rva) = serde_json::from_value::<Rva>(rva.clone()) {
                    links.push(function_key(rva.0));
                }
            }
            if let Some(field) = row["field"].as_str() {
                links.push(format!("field:{field}"));
            }
            let label = ["field", "scope", "registrar", "reason"]
                .iter()
                .find_map(|k| row[*k].as_str())
                .unwrap_or(kind);
            let status = row["decision"].as_str().unwrap_or(if kind == "unresolved" {
                "unresolved"
            } else {
                "static"
            });
            sink.row(
                kind,
                build,
                &format!("derived:{kind}:{i}"),
                label,
                "derived",
                &format!("inferred {status}"),
                "",
                detail,
                links,
            )?;
        }
    }
    Ok(())
}

fn suggestions(
    sink: &mut Sink<'_>,
    out: &Path,
    project: &Project,
    facts: Option<&Observations>,
) -> Result<(), String> {
    let dir = worker::results_dir(out);
    let mut skipped = 0usize;
    let mut keys = BTreeSet::new();
    match fs::symlink_metadata(&dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Ok(m) if m.is_dir() && !inventory::linked(&m) => match fs::read_dir(&dir) {
            Ok(entries) => {
                for entry in entries {
                    let Ok(entry) = entry else {
                        skipped += 1;
                        continue;
                    };
                    let path = entry.path();
                    if let Some(key) = path.file_stem().and_then(|s| s.to_str()).filter(|s| {
                        is_valid_sha256(s) && path.extension().is_some_and(|ext| ext == "json")
                    }) {
                        keys.insert(key.to_owned());
                    }
                }
            }
            Err(_) => skipped += 1,
        },
        _ => skipped += 1,
    }
    let build = &project.main_sha256;
    for key in keys {
        let relative = Path::new("naming").join(format!("{key}.json"));
        let Some(saved) = read_private(out, &relative, worker::MAX_RESPONSE as u64)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<worker::Answered>(&bytes).ok())
            .filter(|s| {
                s.key == key
                    && s.subject == s.proposal.subject
                    && s.attempts > 0
                    && worker::validate_proposal(&s.proposal).is_ok()
            })
        else {
            skipped += 1;
            continue;
        };
        let Ok(rva) = evidence::function_key(&saved.subject, build) else {
            skipped += 1;
            continue;
        };
        let p = &saved.proposal;
        let current = audit::audit_snapshot(project, facts, None, p).map_err(|e| e.to_string())?;
        let mut links = vec![function_key(rva)];
        links.extend(
            p.support
                .iter()
                .chain(&p.against)
                .filter(|id| {
                    facts.is_some_and(|s| s.records().binary_search_by(|r| r.id.cmp(id)).is_ok())
                })
                .map(|id| format!("observation:{id}")),
        );
        let claim = match p.status {
            audit::Claim::InferredRole => "inferred",
            audit::Claim::SubsystemOnly => "subsystem",
            audit::Claim::Unknown => "unknown",
        };
        sink.row("proposal", build, &format!("proposal:{key}"), p.label.as_deref().unwrap_or(&p.subject),
            "model", &format!("saved suggestion withheld {claim}"), "",
            json!({"proposal": p, "saved_audit": saved.audit, "current_audit": current, "attempts": saved.attempts,
                "reason": "Saved suggestion for this build. Rechecked against current observations. Original model settings and revision are unverified. Independent review required."}), links)?;
    }
    if skipped > 0 {
        sink.row(
            "naming-cache",
            build,
            "naming-cache",
            "Unavailable saved suggestions",
            "model",
            "skipped",
            "",
            json!({"skipped": skipped, "reason": "Unreadable, invalid or for a different build."}),
            vec![],
        )?;
    }
    Ok(())
}

// Called only with this invocation's output from export::export_review.
fn independent(sink: &mut Sink<'_>, project: &Project, bundle: &Value) -> Result<(), String> {
    if bundle["schema"] != "sledgehammer.review-candidates/1"
        || bundle["build"] != project.main_sha256
        || bundle["revision"] != project.revision
        || bundle["review_only"] != true
    {
        return Err("independent review does not match the active project".into());
    }
    let entries = bundle["candidates"]
        .as_array()
        .ok_or("missing reviewed candidates")?;
    let decisions = bundle["approved"]
        .as_array()
        .ok_or("missing review decisions")?;
    let rejected = bundle["rejected"]
        .as_array()
        .ok_or("missing withheld candidates")?;
    if entries.len() != decisions.len() {
        return Err("review decisions do not match candidates".into());
    }
    for (item, decision) in entries
        .iter()
        .zip(decisions)
        .map(|(e, d)| (e, Some(d)))
        .chain(rejected.iter().map(|e| (e, None)))
    {
        let id = item["id"].as_str().ok_or("missing review ID")?;
        if decision.is_some_and(|d| d["id"] != id || d["decision"] != "approve") {
            return Err("mismatched independent decision".into());
        }
        let mut links = Vec::new();
        if let Some(location) = item["expected"].as_u64() {
            if item["kind"] == "function" {
                links.push(function_key(
                    u32::try_from(location).map_err(|e| e.to_string())?,
                ));
            } else if let (Some(owner), Some(scalar)) =
                (item["owner"].as_str(), item["scalar"].as_str())
            {
                links.push(format!("field:{owner}+0x{location:X}:{scalar}"));
            }
        }
        sink.row(
            "review",
            &project.main_sha256,
            &format!("selection:{id}"),
            id,
            "independent",
            if decision.is_some() {
                "reviewed"
            } else {
                "withheld"
            },
            "",
            json!({"result": item, "decision": decision, "change": bundle["diff"][id],
                "review_only": true, "selection_sha256": bundle["selection_sha256"],
                "review_sha256": bundle["review_sha256"]}),
            links,
        )?;
    }
    Ok(())
}
