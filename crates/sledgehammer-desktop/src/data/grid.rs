//! Presentation rows are derived beside the CLI rows, from the same verified page.
use super::*;
use sledgehammer_discover::module_index::SearchHit;
use std::collections::BTreeMap;

type Rendered = ((String, String), GridRow);

fn fact_text(label: &str, text: &str) -> String {
    if matches!(label, "Name or alias" | "Checkpoint") {
        let mut spelling: String = text.chars().take(8192).collect();
        if spelling.len() < text.len() {
            spelling.push_str(" … [shortened]");
        }
        spelling
    } else {
        clipped(text)
    }
}

fn row<const N: usize>(
    cells: [String; N],
    key: Option<String>,
    facts: &[(&str, String)],
) -> GridRow {
    GridRow {
        cells: cells.into_iter().map(|v| clipped(&v)).collect(),
        key,
        facts: facts
            .iter()
            .map(|(k, v)| ((*k).into(), fact_text(k, v)))
            .collect(),
    }
}

fn listing<T>(
    q: &Request,
    items: impl IntoIterator<Item = T>,
    render: impl Fn(T) -> Rendered,
) -> Results {
    let mut page = Results::default();
    for item in items {
        if page.total >= q.offset && page.rows.len() < q.limit {
            let (pair, grid) = render(item);
            page.rows.push(pair);
            page.grid.push(grid);
        }
        page.total += 1;
    }
    page.next = (q.offset.saturating_add(q.limit) < page.total).then(String::new);
    page
}

pub(super) fn overview(q: &Request, p: &Project) -> Results {
    let needle = q.filter.trim().to_lowercase();
    let sources = p.sources.iter().filter(|s| {
        needle.is_empty()
            || s.locator.to_lowercase().contains(&needle)
            || s.sha256.as_deref().is_some_and(|sha| sha.contains(&needle))
            || format!("{:?} {:?}", s.kind, s.status)
                .to_lowercase()
                .contains(&needle)
    });
    listing(q, sources, |s| {
        let digest = s.sha256.as_deref().unwrap_or("No digest");
        let kind = format!("{:?}", s.kind);
        let status = format!("{:?}", s.status);
        (
            (
                clipped(&s.locator),
                format!("{kind}   ·   {status}\n{digest}"),
            ),
            row(
                [s.locator.clone(), kind.clone(), status.clone()],
                Some(s.locator.clone()),
                &[
                    ("File", s.locator.clone()),
                    ("Kind", kind),
                    ("Status", status),
                    ("SHA-256", digest.into()),
                ],
            ),
        )
    })
}

pub(super) fn jobs(q: &Request) -> Result<Results, String> {
    let ledger = Ledger::load(&q.root)?;
    let version = file_sha256(&serde_json::to_vec(&ledger).map_err(|e| e.to_string())?);
    if q.version.as_ref().is_some_and(|prev| prev != &version) {
        return Err("Saved jobs changed. Reload before continuing.".into());
    }
    let needle = q.filter.trim().to_lowercase();
    let jobs = ledger.jobs.iter().filter(|(id, job)| {
        needle.is_empty()
            || id.to_lowercase().contains(&needle)
            || job.version.to_lowercase().contains(&needle)
            || format!("{:?}", job.state).to_lowercase().contains(&needle)
            || job
                .upstream
                .iter()
                .any(|id| id.to_lowercase().contains(&needle))
    });
    let mut page = listing(q, jobs, |(id, job)| {
        let state = format!("{:?}", job.state);
        let count = job.upstream.len().to_string();
        (
            (
                format!("{state}   ·   {}", clipped(id)),
                format!(
                    "Rules {}   ·   {count} upstream jobs",
                    clipped(&job.version)
                ),
            ),
            row(
                [id.clone(), state.clone(), count.clone()],
                Some(id.clone()),
                &[
                    ("Checkpoint", id.clone()),
                    ("State", state),
                    ("Rules", job.version.clone()),
                    ("Upstream jobs", count),
                ],
            ),
        )
    });
    page.version = Some(version);
    page.note="Saved checkpoints only. A running entry may have been interrupted. Reload to read changes.".into();
    Ok(page)
}

// Cache a single forward window of names, never decoded modules. Recheck every
// referenced object before reuse, including those with no matches.
pub struct Names {
    root: PathBuf,
    revision: String,
    query: String,
    contains: bool,
    start: usize,
    total: usize,
    hits: Vec<SearchHit>,
}
pub(super) fn search(
    q: &Request,
    p: &Project,
    cache: &mut Option<Comparison>,
) -> Result<Results, String> {
    let query = q.input.trim();
    let reuse = match cache.as_ref() {
        Some(Comparison::Search(n)) => {
            let end = q.offset.saturating_add(q.limit).min(n.total);
            n.root == q.root
                && n.revision == p.revision
                && n.query == query
                && n.contains == q.contains
                && n.start <= q.offset
                && end <= n.start.saturating_add(n.hits.len())
        }
        _ => false,
    };
    if reuse {
        p.verify_search_objects(&q.root)?;
    } else {
        let (total, hits) = p.search_window(&q.root, query, q.contains, q.offset, 256)?;
        *cache = Some(Comparison::Search(Names {
            root: q.root.clone(),
            revision: p.revision.clone(),
            query: query.into(),
            contains: q.contains,
            start: q.offset,
            total,
            hits,
        }));
    }
    let Some(Comparison::Search(n)) = cache.as_ref() else {
        return Err("Missing name results".into());
    };
    let mut page = Results {
        total: n.total,
        next: (q.offset.saturating_add(q.limit) < n.total).then(String::new),
        ..Default::default()
    };
    for hit in n.hits.iter().skip(q.offset - n.start).take(q.limit) {
        let sha = &hit.module_sha256;
        let rva = format!("0x{:X}", hit.rva.0);
        let certainty = if hit.uncertain {
            "Uncertain start"
        } else {
            "Resolved start"
        };
        let module = p
            .sources
            .iter()
            .find(|s| s.sha256.as_ref() == Some(sha) && s.status == Status::Indexed)
            .map(|s| s.locator.rsplit(['/', '\\']).next().unwrap_or(&s.locator))
            .unwrap_or("Module");
        let origins = format!("{:?}", hit.origins);
        page.rows.push((
            format!("{}   ·   {rva}", clipped(&hit.name)),
            format!("{sha}\n{origins}   ·   {certainty}"),
        ));
        page.grid.push(row(
            [
                hit.name.clone(),
                rva.clone(),
                format!("{module} · {:.8}", sha),
                certainty.into(),
            ],
            Some(format!("{sha}+{rva}")),
            &[
                ("Name or alias", hit.name.clone()),
                ("RVA", rva),
                ("Module", module.into()),
                ("SHA-256", sha.clone()),
                ("Start", certainty.into()),
                ("Sources", origins),
            ],
        ));
    }
    page.note = if q.contains {
        "Partial names and aliases, ignoring case. Competing matches are retained."
    } else {
        "Exact spellings only. Competing matches are retained."
    }
    .into();
    Ok(page)
}

fn value(v: &Value) -> String {
    match v {
        Value::Number(n) => n.to_string(),
        Value::String(s) if !s.is_empty() => clipped(s),
        _ => "Unknown".into(),
    }
}

pub(super) fn investigation(v: &Value, focused: bool) -> GridRow {
    let sample = &v["sampling"];
    let location = v["id"]
        .as_str()
        .and_then(|id| id.rsplit('+').next())
        .filter(|s| s.starts_with("0x"));
    let mut result = row(
        [
            location.unwrap_or("Unknown").into(),
            value(&sample["leaf_hits"]),
            value(&sample["stack_hits"]),
            value(&sample["sampled_sessions"]),
            value(&v["typed_total"]),
            value(&sample["windows"]),
        ],
        location.map(str::to_owned),
        &[
            ("Next check", value(&v["next_check"])),
            ("Location", value(&v["id"])),
            ("Leaf hits", value(&sample["leaf_hits"])),
            ("Leaf windows", value(&sample["windows"])),
            ("Stack hits", value(&sample["stack_hits"])),
            ("Sampled sessions", value(&sample["sampled_sessions"])),
            ("Typed observations", value(&v["typed_total"])),
        ],
    );
    if let Some(verdict) = v["comparison"].as_str() {
        result.facts.push(("Comparison".into(), clipped(verdict)));
    }
    let cues = v["evidence"].as_array().map_or(&[][..], Vec::as_slice);
    let bound = if focused { 32 } else { 4 };
    let mut shown = 0;
    let mut observations = 0u64;
    let mut omitted = 0usize;
    for cue in cues.iter().filter(|cue| cue["kind"] != "sampling") {
        if cue["kind"] == "observation" {
            observations += 1;
        }
        let Some(summary) = cue["summary"].as_str().filter(|s| !s.trim().is_empty()) else {
            continue;
        };
        if shown == bound {
            omitted += 1;
            continue;
        }
        let text = match cue["id"].as_str().filter(|_| focused) {
            Some(id) => clipped(&format!("{} · {}", clipped(id), clipped(summary))),
            None => clipped(summary),
        };
        result.facts.push(("Saved cue".into(), text));
        shown += 1;
    }
    if focused {
        let mut citations = BTreeMap::new();
        for id in v["direct_citations"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .filter(|id| !id.is_empty())
        {
            if citations.len() == 32 {
                omitted += 1;
                continue;
            }
            citations.insert(id, None);
        }
        // A saved citation names an evidence ID, not a guessed source or a verified role.
        for cue in cues {
            let Some(id) = cue["id"].as_str() else {
                continue;
            };
            if let Some(slot) = citations.get_mut(id) {
                *slot = Some(if slot.is_none() { cue } else { &Value::Null });
            }
        }
        for (id, cue) in citations {
            let mut text = clipped(id);
            if let Some(cue) = cue.filter(|cue| !cue.is_null()) {
                if let Some(summary) = cue["summary"].as_str() {
                    text.push_str(&format!(" · {}", clipped(summary)));
                }
                let links = cue["links"].as_array().map_or(&[][..], Vec::as_slice);
                for link in links.iter().filter_map(Value::as_str).take(4) {
                    text.push_str(&format!(" · {}", clipped(link)));
                }
                omitted += links.len().saturating_sub(4);
            } else {
                text.push_str(" · No unique matching record in the saved packet");
            }
            result
                .facts
                .push(("Direct citation".into(), clipped(&text)));
        }
    }
    if omitted > 0 {
        result.facts.push((
            "Further records".into(),
            format!(
                "{} omitted from this view.",
                counted(omitted, "additional entry", "additional entries")
            ),
        ));
    }
    if let Some(total) = v["typed_total"].as_u64().filter(|&n| n > observations) {
        result.facts.push((
            "Further records".into(),
            format!(
                "{} typed observation{} outside the saved packet.",
                total - observations,
                if total - observations == 1 { "" } else { "s" }
            ),
        ));
    }
    result.facts.push((
        "Limitations".into(),
        "Sampling and topic cues show associations only. Verify outcomes independently.".into(),
    ));
    result
}

pub(crate) fn function_location(key: &str) -> Option<(&str, &str)> {
    let (sha, rva) = key.split_once('+')?;
    let hex = rva.strip_prefix("0x")?;
    (sledgehammer_scan::is_valid_sha256(sha)
        && !hex.is_empty()
        && hex.bytes().all(|b| b.is_ascii_hexdigit())
        && u32::from_str_radix(hex, 16).is_ok())
    .then_some((sha, rva))
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum KeyKind {
    Request,
    Destination,
    Location,
    Text,
}

fn directory(q: &Request, build: &str, keys: &BTreeMap<&str, (usize, KeyKind)>) -> Results {
    // The map provides alphabetical order within each group without cloning
    // all keys into a second sorted collection.
    let groups = [
        KeyKind::Request,
        KeyKind::Destination,
        KeyKind::Location,
        KeyKind::Text,
    ];
    let ordered = groups
        .into_iter()
        .flat_map(|group| keys.iter().filter(move |(_, (_, kind))| *kind == group));
    let mut page = listing(q, ordered, |(&key, &(count, kind))| {
        let label = match kind {
            KeyKind::Request => "Request",
            KeyKind::Destination => "Destination",
            KeyKind::Location => "Function location",
            KeyKind::Text => "Localized text",
        };
        let location = function_location(key);
        let display = match location {
            _ if kind == KeyKind::Text => format!("Localized text  |  {}", clipped(key)),
            Some((sha, rva)) if sha == build => format!("Function {rva}"),
            _ => clipped(key),
        };
        let id_label = if location.is_some() {
            "Location"
        } else {
            "Key"
        };
        (
            (
                clipped(key),
                counted(count, "direct record", "direct records"),
            ),
            row(
                [display, count.to_string()],
                Some(key.into()),
                &[
                    ("Kind", label.into()),
                    (id_label, key.into()),
                    ("Direct records", count.to_string()),
                ],
            ),
        )
    });
    page.headline = counted(page.total, "evidence key", "evidence keys");
    page
}

fn browse(q: &Request, p: &Project) -> Result<Results, String> {
    let needle = q.input.trim().to_lowercase();
    let set = p
        .has_observations()
        .then(|| p.observations(&q.root))
        .transpose()?;
    // Borrow keys directly from the bounded, digest-checked observation set.
    let mut keys = BTreeMap::<&str, (usize, KeyKind)>::new();
    let mut matched = std::collections::BTreeSet::new();
    let mut localized = std::collections::BTreeSet::new();
    for r in set.iter().flat_map(|set| set.records()) {
        if matches!(r.predicate.as_str(), "calls" | "reads" | "writes")
            && r.subject != r.object
            && function_location(&r.subject).is_some()
        {
            let entry = keys.entry(&r.subject).or_insert((0, KeyKind::Location));
            entry.0 += 1;
            if entry.1 == KeyKind::Text {
                entry.1 = KeyKind::Location;
            }
        }
        let (key, kind) = match r.predicate.as_str() {
            "requests" => (&r.subject, KeyKind::Request),
            "display_text" => (&r.subject, KeyKind::Text),
            "routes_to" | "calls" | "writes" | "content_only" => (
                &r.object,
                if function_location(&r.object).is_some() {
                    KeyKind::Location
                } else {
                    KeyKind::Destination
                },
            ),
            _ => continue,
        };
        if q.filter == "text" && kind == KeyKind::Text {
            localized.insert(key.as_str());
        }
        if !needle.is_empty() && kind == KeyKind::Text && r.object.to_lowercase().contains(&needle)
        {
            matched.insert(key.as_str());
        }
        let entry = keys.entry(key).or_insert((0, kind));
        entry.0 += 1;
        if kind == KeyKind::Request || entry.1 == KeyKind::Text {
            entry.1 = kind;
        }
    }
    if !needle.is_empty() {
        keys.retain(|key, _| matched.contains(key) || key.to_lowercase().contains(&needle));
    }
    match q.filter.as_str() {
        "text" => keys.retain(|key, _| localized.contains(key)),
        "functions" => keys.retain(|key, _| function_location(key).is_some()),
        _ => (),
    }
    let mut page = directory(q, &p.main_sha256, &keys);
    page.note = if set.is_none() {
        "No observations in this revision."
    } else {
        "Search keys or localized messages. Counts include every direct record for each matching key."
    }
    .into();
    Ok(page)
}

/// A locator the grid may show: relative, with no drive, no leading separator
/// and no `..` part. Anything else can name a private path.
fn safe_locator(s: &str) -> bool {
    !s.is_empty()
        && !s.contains(':')
        && !s.starts_with(['/', '\\'])
        && !s.split(['/', '\\']).any(|part| part == "..")
}

/// The original detail panel and its Copy button must not show what the grid hides.
fn hide_private_locator(v: &Value) -> Value {
    let mut v = v.clone();
    if let Some(locator) = v.pointer_mut("/source/locator") {
        if !locator.as_str().is_some_and(safe_locator) {
            *locator = Value::String("[hidden]".into());
        }
    }
    v
}

fn evidence_row(v: &Value) -> GridRow {
    let role = match v["role"].as_str() {
        Some("self_call") => "Self-call".into(),
        Some("caller") => "Caller".into(),
        Some("callee") => "Callee".into(),
        Some("support") => "Supporting".into(),
        Some("conflict") => "Conflicting".into(),
        _ => value(&v["role"]).replace('_', " "),
    };
    let relation = value(&v["predicate"]).replace('_', " ");
    let source = &v["source"];
    let locator = source["locator"]
        .as_str()
        .filter(|s| safe_locator(s))
        .map(clipped);
    let mut result = row(
        [
            role.clone(),
            relation.clone(),
            locator.clone().unwrap_or_else(|| "Unknown".into()),
        ],
        v["id"].as_str().map(str::to_owned),
        &[
            ("Role", role),
            ("Subject", value(&v["subject"])),
            ("Relationship", relation),
            ("Object", value(&v["object"])),
        ],
    );
    if let Some(endpoint) = match v["role"].as_str() {
        Some("caller" | "self_call") => v["subject"].as_str(),
        Some("callee") => v["object"].as_str(),
        _ => None,
    } {
        result.cells[1] =
            function_location(endpoint).map_or_else(|| clipped(endpoint), |(_, rva)| rva.into());
    }
    if v["role"] == "localized_text" {
        let locale = value(&v["scope"]);
        let message = clipped(v["object"].as_str().unwrap_or_default());
        result.cells[0] = format!("Text ({locale})");
        result.cells[1] = message.clone();
        result.facts = vec![
            ("Locale".into(), locale),
            ("Message".into(), message),
            ("Key".into(), value(&v["subject"])),
        ];
    }
    if let Some(locator) = locator {
        result.facts.push(("Source".into(), locator));
    }
    for (label, item) in [
        ("Source SHA-256", &source["sha256"]),
        ("Reader", &source["reader"]),
        ("Reader version", &source["version"]),
        ("Domain", &source["domain"]),
        ("Record ID", &v["id"]),
        ("Origin", &v["origin"]),
    ] {
        if let Some(text) = item
            .as_str()
            .filter(|s| !s.trim().is_empty() && !s.contains(['/', '\\']))
        {
            result.facts.push((label.into(), clipped(text)));
        }
    }
    result
}

fn conclusion(data: &Value, mode: EvidenceMode) -> Vec<(String, String)> {
    let mut facts = Vec::new();
    if mode == EvidenceMode::Key {
        let outcome = match data["outcome"].as_str() {
            Some("localized_text") => {
                "Observed localized text. No routing or execution is established."
            }
            Some("supported_path") => {
                "Supported path to a reported write. Execution is unverified."
            }
            Some("ambiguous") => "Ambiguous. Multiple interpretations remain possible.",
            Some("handler_only") => "Handler found without a known write.",
            Some("content_only") => "Content only. The path ends at a data record.",
            Some("missing_route") => "Missing route. A request or selector was found.",
            Some("truncated") => "Partial result. The traversal limit was reached.",
            _ => "Unknown. No matching path was established.",
        };
        facts.push(("Outcome".into(), outcome.into()));
    }
    for (key, label) in [
        ("localized_records", "Localized text records"),
        ("choices", "Choices"),
        ("content", "Content"),
        ("handlers", "Handlers"),
        ("writers", "Writers"),
        ("fields", "Fields"),
        ("routes", "Incoming routes"),
        ("callers", "Incoming calls"),
        ("callees", "Outgoing calls"),
        ("effects", "Effects"),
    ] {
        match &data[key] {
            Value::Number(n) => facts.push((label.into(), n.to_string())),
            Value::Array(values) if !values.is_empty() => {
                let mut items = values
                    .iter()
                    .take(4)
                    .map(value)
                    .collect::<Vec<_>>()
                    .join(", ");
                if values.len() > 4 {
                    items.push_str(&format!(" and {} more", values.len() - 4));
                }
                facts.push((label.into(), clipped(&items)));
            }
            _ => {}
        }
    }
    facts
}

pub(super) fn evidence_page(q: &Request, p: &Project) -> Result<Results, String> {
    let input = q.input.trim();
    if q.evidence_mode != EvidenceMode::Browse && q.offset != 0 && q.cursor.is_none() {
        return Err("Use the previous or next page to browse these evidence records.".into());
    }
    let options = evidence::Page {
        cursor: q.cursor.clone(),
        limit: Some(q.limit),
    };
    let packet = match q.evidence_mode {
        EvidenceMode::Browse => return browse(q, p),
        EvidenceMode::Key => evidence::explain_with_text(&q.root, input, &options),
        EvidenceMode::Function => {
            let key = if input.starts_with("0x") {
                format!("{}+{input}", p.main_sha256)
            } else {
                input.to_owned()
            };
            evidence::function_evidence(&q.root, &key, &options)
        }
    }
    .map_err(|e| e.to_string())?;
    check_revision(p, Some(&packet.revision))?;
    let mut summary = conclusion(&packet.data, q.evidence_mode);
    let note = packet.limitations.join(" · ");
    if !note.is_empty() {
        summary.push(("Limitations".into(), clipped(&note)));
    }
    Ok(Results {
        summary,
        outcome: packet.data["outcome"].as_str().map(str::to_owned),
        evidence_status: Some(packet.status),
        headline: format!(
            "{:?}   ·   {}   ·   {}",
            packet.status,
            clipped(input),
            counted(packet.total, "fact", "facts")
        ),
        note,
        total: packet.total,
        next: packet.next,
        grid: packet.items.iter().map(evidence_row).collect(),
        rows: packet
            .items
            .iter()
            .map(|v| {
                (
                    format!(
                        "{}   ·   {}   ·   {}",
                        v["role"].as_str().unwrap_or("Observation"),
                        clipped(v["predicate"].as_str().unwrap_or("Relationship")),
                        clipped(v["id"].as_str().unwrap_or_default())
                    ),
                    detail(&hide_private_locator(v)),
                )
            })
            .collect(),
        ..Default::default()
    })
}

pub(super) fn comparison(q: &Request, diff: &struct_diff::StructDiffReport) -> Results {
    let rva = |n: Option<u32>| n.map_or_else(|| "Unknown".into(), |v| format!("0x{v:X}"));
    let offset = |n: Option<i64>| n.map_or_else(|| "Unknown".into(), |v| v.to_string());
    listing(q, 0..diff.functions.len() + diff.fields.len(), |i| {
        if let Some(f) = diff.functions.get(i) {
            let a = rva(f.baseline_rva);
            let b = rva(f.current_rva);
            let change = f.bucket.as_str().replace('_', " ");
            (
                (
                    format!("{a} to {b}   ·   {change}"),
                    format!(
                        "{:?}   ·   {} changed fields   ·   {} conflicting sites",
                        f.correspondence, f.shifted_field_count, f.conflicting_site_count
                    ),
                ),
                row(
                    [a, b, change],
                    None,
                    &[
                        ("Correspondence", format!("{:?}", f.correspondence)),
                        ("Changed fields", f.shifted_field_count.to_string()),
                        ("Conflicting sites", f.conflicting_site_count.to_string()),
                    ],
                ),
            )
        } else {
            let f = &diff.fields[i - diff.functions.len()];
            (
                ("Field comparison".into(), detail(&serde_json::json!(f))),
                row(
                    [
                        offset(f.old_offset),
                        offset(f.new_offset),
                        format!("Field · {}", f.bucket.as_str().replace('_', " ")),
                    ],
                    None,
                    &[
                        (
                            "Owner",
                            f.owner_type.clone().unwrap_or_else(|| f.owner_kind.clone()),
                        ),
                        ("Offset change", offset(f.delta)),
                        ("Old site", rva(f.baseline_site_rva)),
                        ("New site", rva(f.current_site_rva)),
                    ],
                ),
            )
        }
    })
}

#[test]
fn investigation_details_distinguish_absence_from_zero() {
    let v = serde_json::json!({
        "id":"build+0x2A", "next_check":"Compare fresh sessions.",
        "sampling":{"leaf_hits":0,"sampled_sessions":3},"typed_total":0,
        "comparison":"rejected","evidence":[{"kind":"registration","summary":"Two matching labels."}]
    });
    let item = investigation(&v, true);
    assert_eq!(item.key.as_deref(), Some("0x2A"));
    assert_eq!(item.cells, ["0x2A", "0", "Unknown", "3", "0", "Unknown"]);
    assert!(item
        .facts
        .contains(&("Saved cue".into(), "Two matching labels.".into())));
    assert!(item
        .facts
        .contains(&("Next check".into(), "Compare fresh sessions.".into())));
    assert!(item
        .facts
        .contains(&("Comparison".into(), "rejected".into())));
}

#[test]
fn focused_cues_resolve_only_explicit_packet_citations() {
    use serde_json::json;
    let mut cues = vec![
        json!({"id":"C1","kind":"sampling","summary":"Repeated activity"}),
        json!({"id":"D2","kind":"string","summary":"One known owner","links":["string:3"]}),
        json!({"id":"T3","kind":"observation","summary":"supplied field access","links":["observation:fact-a"]}),
        json!({"id":"T4","kind":"observation","summary":"derived call","links":["observation:fact-b"]}),
    ];
    for n in 5..39 {
        cues.push(json!({"id":format!("D{n}"),"kind":"static","summary":format!("Cue {n}")}));
    }
    let v = json!({"id":"build+0xC0","typed_total":3,"evidence":cues,
        "direct_citations":["D2","T3","T3","unknown"]});
    let preview = investigation(&v, false);
    assert_eq!(
        preview
            .facts
            .iter()
            .filter(|(k, _)| k == "Saved cue")
            .count(),
        4
    );
    let item = investigation(&v, true);
    assert_eq!(item.cells[4], "3");
    assert_eq!(item.key.as_deref(), Some("0xC0"));
    let facts = |key: &str| {
        item.facts
            .iter()
            .filter(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
            .collect::<Vec<_>>()
    };
    let saved = facts("Saved cue");
    assert_eq!(saved.len(), 32);
    assert!(saved.contains(&"T4 · derived call"));
    assert!(!saved.iter().any(|s| s.contains("Repeated activity")));
    let direct = facts("Direct citation");
    assert_eq!(direct.len(), 3);
    assert!(direct.contains(&"D2 · One known owner · string:3"));
    assert!(direct.contains(&"T3 · supplied field access · observation:fact-a"));
    assert!(direct.iter().any(|s| s.contains("No unique matching")));
    assert_eq!(facts("Further records").len(), 2);
}

#[test]
fn the_detail_copy_hides_the_locator_the_grid_hides() {
    let item = |locator: &str| serde_json::json!({"id":"a1","source":{"locator":locator,"domain":"inventory"}});
    for private in ["C:/private/data", "/home/x/data", "..\\up", "a/../b"] {
        let shown = detail(&hide_private_locator(&item(private)));
        assert!(
            !shown.contains(private.trim_start_matches(['/', '.', '\\'])),
            "{shown}"
        );
        assert!(shown.contains("[hidden]"));
    }
    assert!(detail(&hide_private_locator(&item("data/a.bin"))).contains("data/a.bin"));
}

#[test]
fn long_identifiers_and_source_metadata_are_bounded() {
    let long = "界".repeat(3000);
    for label in ["Name or alias", "Checkpoint"] {
        let item = row([long.clone()], None, &[(label, long.clone())]);
        assert!(item.cells[0].ends_with("[shortened]"));
        assert_eq!(item.facts[0].1, long);
        assert!(fact_text(label, &long.repeat(3)).ends_with("[shortened]"));
    }
    let item = evidence_row(&serde_json::json!({
        "role":"conflict","predicate":"writes","id":"a1","origin":"derived",
        "source":{"locator":"C:/private/data","reader":"derived.inventory","domain":"inventory","version":"2"}
    }));
    assert_eq!(item.cells, ["Conflicting", "writes", "Unknown"]);
    for (label, text) in [
        ("Origin", "derived"),
        ("Reader version", "2"),
        ("Domain", "inventory"),
    ] {
        assert!(item.facts.contains(&(label.into(), text.into())));
    }
    assert!(!item.facts.iter().any(|(k, _)| k == "Source"));
    let missing = evidence_row(&serde_json::json!({"role":"support"}));
    assert!(!missing
        .facts
        .iter()
        .any(|(k, _)| k == "Domain" || k == "Reader version"));
}

#[test]
fn direct_citation_count_is_bounded() {
    let ids = (0..35).map(|n| format!("D{n}")).collect::<Vec<_>>();
    let item = investigation(&serde_json::json!({"direct_citations":ids}), true);
    assert_eq!(
        item.facts
            .iter()
            .filter(|(k, _)| k == "Direct citation")
            .count(),
        32
    );
    assert!(item
        .facts
        .iter()
        .any(|(k, v)| k == "Further records" && v.starts_with("3 ")));
}

#[test]
fn evidence_directory_groups_keys_without_shortening_foreign_ids() {
    let build = "a".repeat(64);
    let location = format!("{build}+0x1234");
    let other = format!("{}+0x1234", "b".repeat(64));
    let keys = BTreeMap::from([
        ("z.request", (1, KeyKind::Request)),
        ("a.request", (1, KeyKind::Request)),
        ("0.item", (3, KeyKind::Destination)),
        (location.as_str(), (2, KeyKind::Location)),
        (other.as_str(), (1, KeyKind::Location)),
    ]);
    let page = directory(&Request::open(PathBuf::new()), &build, &keys);
    assert_eq!(
        page.grid
            .iter()
            .map(|item| item.cells[0].as_str())
            .collect::<Vec<_>>(),
        [
            "a.request",
            "z.request",
            "0.item",
            "Function 0x1234",
            other.as_str()
        ]
    );
    assert_eq!(page.grid[3].key.as_deref(), Some(location.as_str()));
    assert!(page.grid[0]
        .facts
        .contains(&("Kind".into(), "Request".into())));
    assert!(page.grid[2]
        .facts
        .contains(&("Kind".into(), "Destination".into())));
    assert!(function_location(&format!("{build}+0xinvalid")).is_none());
}

#[test]
fn counts_label_one_sample_and_one_omission() {
    let v = serde_json::json!({"sampling":{"leaf_hits":1,"stack_hits":1,"sampled_sessions":1},"typed_total":1});
    let title = investigation_row(&v).0;
    assert!(title.contains("1 leaf hit   ·   1 stack hit   ·   1 sampled session\n"));
    assert!(investigation(&v, true).facts.iter().any(
        |(k, v)| k == "Further records" && v == "1 typed observation outside the saved packet."
    ));
    assert_eq!(counted(1, "match", "matches"), "1 match");
    assert_eq!(counted(0, "match", "matches"), "0 matches");
}

#[test]
fn localized_text_directory_and_local_pages() {
    use serde_json::json;
    use sledgehammer_discover::project::{run, IndexOptions};
    use std::fs;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("input");
    let out = tmp.path().join("project");
    let input = tmp.path().join("observations.json");
    fs::create_dir(&root).unwrap();
    let fx = sledgehammer_scan::testing::call_graph_game();
    let image = fx.file;
    let catalog = file_sha256(b"catalog");
    fs::write(root.join("messages.csv"), b"catalog").unwrap();
    let sha = file_sha256(&image);
    fs::write(root.join("main.exe"), image).unwrap();
    let a = format!("{sha}+0x{:X}", fx.f[0]);
    let b = format!("{sha}+0x{:X}", fx.f[1]);
    let doc = json!({
        "schema":"sledgehammer.observations/1","fixture":false,"build":sha,
        "sources":[{"id":"a","kind":"content","locator":"messages.csv","sha256":catalog,"reader":"sample","version":"1","domain":"quest"},
        {"id":"m","kind":"access","locator":"main.exe","sha256":sha,"reader":"sample","version":"1","domain":"quest"}],
        "records":[
            {"id":"1","source":"a","subject":"menu","predicate":"display_text","object":"Bonjour","scope":"fr"},
            {"id":"2","source":"a","subject":"menu","predicate":"display_text","object":"Hello","scope":"en"},
            {"id":"3","source":"a","subject":"choice","predicate":"requests","object":"action","scope":"quest"},
            {"id":"4","source":"a","subject":"choice","predicate":"display_text","object":"Choose","scope":"en"},
            {"id":"5","source":"m","subject":a,"predicate":"calls","object":b,"scope":sha},
            {"id":"6","source":"m","subject":b,"predicate":"calls","object":b,"scope":sha}
        ]
    });
    fs::write(&input, doc.to_string()).unwrap();
    run(
        &root,
        &out,
        &IndexOptions {
            observations: Some(input),
            ..Default::default()
        },
        false,
        false,
        false,
    )
    .unwrap();
    let project = Project::open(&out).unwrap();
    let mut q = Request::open(out.clone());
    q.limit = 1;
    q.filter = "text".into();
    assert_eq!(browse(&q, &project).unwrap().total, 2);
    q.filter = "functions".into();
    q.limit = 10;
    let functions = browse(&q, &project).unwrap();
    assert_eq!(functions.total, 2);
    assert_eq!(
        functions
            .grid
            .iter()
            .find(|r| r.key.as_ref() == Some(&b))
            .unwrap()
            .cells[1],
        "2"
    );
    q.evidence_mode = EvidenceMode::Function;
    q.input = a.clone();
    let outgoing = evidence_page(&q, &project).unwrap();
    assert_eq!(
        outgoing.grid[0].cells[..2],
        ["Callee".to_owned(), format!("0x{:X}", fx.f[1])]
    );
    q.input = b;
    let incoming = evidence_page(&q, &project).unwrap();
    assert!(incoming.grid.iter().any(|r| r.cells[0] == "Caller"
        && r.cells[1] == format!("0x{:X}", fx.f[0])
        && r.facts.contains(&("Subject".into(), a.clone()))));
    assert_eq!(incoming.total, 2);
    assert!(incoming
        .summary
        .contains(&("Incoming calls".into(), "2".into())));
    assert!(incoming
        .summary
        .contains(&("Outgoing calls".into(), "1".into())));
    assert_eq!(
        incoming
            .grid
            .iter()
            .filter(|r| r.cells[0] == "Self-call" && r.cells[1] == format!("0x{:X}", fx.f[1]))
            .count(),
        1
    );
    q.limit = 1;
    let first_call = evidence_page(&q, &project).unwrap();
    q.cursor = Some(first_call.next.unwrap());
    let last_call = evidence_page(&q, &project).unwrap();
    assert!(last_call.next.is_none());
    assert_ne!(first_call.grid[0].key, last_call.grid[0].key);
    q.cursor = None;
    q.filter.clear();
    q.input = "BONJ".into();
    let page = browse(&q, &project).unwrap();
    assert_eq!(page.total, 1);
    assert_eq!(page.grid[0].cells[1], "2");
    assert_eq!(page.grid[0].key.as_deref(), Some("menu"));
    q.input = "menu".into();
    q.evidence_mode = EvidenceMode::Key;
    let first = evidence_page(&q, &project).unwrap();
    assert_eq!(first.outcome.as_deref(), Some("localized_text"));
    assert!(first.note.is_empty());
    assert_eq!(first.grid[0].cells[1], "Hello");
    assert!(first.grid[0]
        .facts
        .contains(&("Source SHA-256".into(), catalog)));
    q.cursor = Some(first.next.unwrap());
    assert_eq!(
        evidence_page(&q, &project).unwrap().grid[0].cells[1],
        "Bonjour"
    );
    let next = evidence::Page {
        cursor: q.cursor.clone(),
        limit: None,
    };
    assert_eq!(
        evidence::explain(&out, "menu", &next).unwrap_err(),
        evidence::Error::BadCursor
    );
    assert_eq!(
        evidence::explain_with_text(&out, "choice", &next).unwrap_err(),
        evidence::Error::BadCursor
    );
    let public = evidence::explain(&out, "choice", &Default::default()).unwrap();
    let local = evidence::explain_with_text(&out, "choice", &Default::default()).unwrap();
    assert_eq!(public.data["outcome"], local.data["outcome"]);
    assert_eq!(local.total, public.total + 1);
    assert_eq!(local.items[..public.total], public.items);
    assert_eq!(local.items.last().unwrap()["role"], "localized_text");
}
