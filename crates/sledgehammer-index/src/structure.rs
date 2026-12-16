//! Private structural packets. Provider notes are kept out of verified observations,
//! naming, binding and the investigator's direct-citation set.
use crate::{
    audit,
    callgraph::CallGraph,
    cfg::{self, Exit},
    evidence, flow,
    module_index::ModuleIndex,
    naming::file_sha256,
    project::Project,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sledgehammer_scan::{PeImage, Rva};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    path::Path,
};

const CAP: usize = 32;

/// A local analysis provider produces a structural summary for one exact subject.
/// External data is never evaluated as code.
pub trait Provider {
    /// Return a bounded packet or explain why the subject cannot be analyzed.
    /// # Errors
    /// An invalid build, subject or provider record.
    fn summarize(&self, build: &str, entry: u32) -> Result<Value, String>;
}

/// File-layout image from the operator, analyzed with the native CFG and flow passes.
pub struct Native<'a>(pub &'a [u8]);

impl Provider for Native<'_> {
    fn summarize(&self, build: &str, entry: u32) -> Result<Value, String> {
        if file_sha256(self.0) != build {
            return Err("image does not match project".into());
        }
        let image = PeImage::from_file_bytes(self.0).map_err(|e| e.to_string())?;
        let graph = match cfg::from_image(&image, Rva(entry)) {
            Ok(g) => g,
            Err(reason) => return Ok(json!({"status":"unavailable","reason":reason})),
        };
        let blocks:Vec<_>=graph.blocks.iter().take(CAP).map(|(start,b)|{
            let (exit,target)=match b.exit{
                Exit::Next=>("next",None),Exit::Branch=>("branch",None),
                Exit::Call(t)=>("call",t),Exit::Tail(t)=>("tail",Some(t)),
                Exit::Return=>("return",None),Exit::Unresolved=>("unresolved",None),
                Exit::Gap=>("gap",None)
            };
            json!({"start":start,"exit":exit,"target":target,"successors":b.successors,"instructions":b.instructions.len()})
        }).collect();
        let helpers: BTreeMap<_, _> = graph
            .blocks
            .values()
            .filter_map(|b| match b.exit {
                Exit::Call(Some(t)) if t != entry => Some(t),
                _ => None,
            })
            .take(4)
            .filter_map(|t| cfg::from_image(&image, Rva(t)).ok().map(|g| (t, g)))
            .collect();
        let report = flow::analyze_with_helpers(
            &graph,
            [Some(1), Some(2), Some(3), Some(4)],
            &helpers,
            flow::Limits::default(),
        );
        let mut groups = BTreeMap::new();
        let mut unresolved = 0;
        for site in &report.sites {
            if let Some(field) = &site.field {
                groups
                    .entry((field, site.width))
                    .or_insert_with(Vec::new)
                    .push((site.via, site.site, site.kind));
            } else {
                unresolved += 1;
            }
        }
        let fields:Vec<_>=groups.iter().take(CAP).map(|((field,width),sites)|{
            json!({"argument":field.owner,"path":field.path,"offset":field.offset,"width":width,
                "uses":sites.iter().take(8).map(|(via,site,kind)|json!({"via":via,"site":site,"kind":kind})).collect::<Vec<_>>(),"total":sites.len()})
        }).collect();
        let uncertain: Vec<_> = report.sites.iter().filter(|s|s.field.is_none() && !s.alternatives.is_empty())
            .take(16).map(|s|json!({"site":s.site,"via":s.via,"kind":s.kind,"width":s.width,"unknown":s.unknown,
                "alternatives":s.alternatives.iter().take(4).collect::<Vec<_>>(),"alternative_count":s.alternatives.len()})).collect();
        Ok(
            json!({"provider":"native","version":1,"status":"partial","blocks":blocks,"block_count":graph.blocks.len(),
          "helpers":helpers.keys().collect::<Vec<_>>(),"issues":report.issues,"fields":fields,"field_count":groups.len(),
          "unresolved_sites":unresolved,"unresolved_hypotheses":uncertain,"scope":"Argument identities apply only within this query. A width is not a type. Counts include omitted rows."}),
        )
    }
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields, tag = "kind", rename_all = "snake_case")]
enum Note {
    Call { caller: u32, callee: u32 },
    Read { function: u32, field: String },
    Write { function: u32, field: String },
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Exchange {
    schema: String,
    build: String,
    provider: String,
    version: String,
    notes: Vec<Note>,
}

/// Untrusted, declarative call and field annotations in the interchange format.
pub struct Annotations<'a>(pub &'a [u8]);

impl Provider for Annotations<'_> {
    fn summarize(&self, build: &str, entry: u32) -> Result<Value, String> {
        if self.0.len() > 16 << 20 {
            return Err("annotation file exceeds 16 MiB".into());
        }
        let doc: Exchange = serde_json::from_slice(self.0).map_err(|e| e.to_string())?;
        if doc.schema != "sledgehammer.structure/1"
            || doc.build != build
            || doc.notes.len() > 100_000
            || [&doc.provider, &doc.version].iter().any(|v| {
                v.is_empty()
                    || v.len() > 96
                    || !v
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b))
            })
        {
            return Err("invalid annotation header, build or count".into());
        }
        let mut unique = BTreeSet::new();
        for note in doc.notes {
            let relevant = match &note {
                Note::Call { caller, callee } => {
                    if *caller == 0 || *callee == 0 {
                        return Err("zero annotation location".into());
                    }
                    *caller == entry || *callee == entry
                }
                Note::Read { function, field } | Note::Write { function, field } => {
                    let (owner, offset, width) =
                        evidence::parse_field(field).ok_or("invalid field")?;
                    if *function == 0
                        || owner.is_empty()
                        || owner.len() > 128
                        || !owner
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
                        || field != &format!("{owner}+0x{offset:X}:u{}", width * 8)
                    {
                        return Err("invalid field or function".into());
                    }
                    *function == entry
                }
            };
            if relevant {
                unique.insert(note);
            }
        }
        Ok(
            json!({"status":"unverified","provider":doc.provider,"version":doc.version,"source_sha256":file_sha256(self.0),
            "count":unique.len(),"notes":unique.iter().take(CAP).collect::<Vec<_>>()}),
        )
    }
}

fn neighborhood(index: &ModuleIndex, entry: u32, depth: usize) -> Value {
    let graph = CallGraph::from_edges(&index.harvest.graph);
    let names = index.names_by_function();
    let mut seen = BTreeSet::from([entry]);
    let mut queue = VecDeque::from([(entry, 0)]);
    let mut nodes = Vec::new();
    let mut edges = BTreeSet::new();
    let mut truncated = false;
    while let Some((r, d)) = queue.pop_front() {
        let key = Rva(r);
        let callers = graph.callers(key);
        let callees = graph.callees(key);
        let labels = names.get(&key).map_or(&[][..], Vec::as_slice);
        nodes.push(json!({"rva":r,"depth":d,"callers":callers.len(),"callees":callees.len(),
            "disk_names":labels.iter().take(3).map(|s|s.chars().take(120).collect::<String>()).collect::<Vec<_>>()}));
        if d == depth {
            continue;
        }
        for (incoming, mut list) in [(true, callers), (false, callees)] {
            list.sort_by_key(|n| (!names.contains_key(n), n.0));
            truncated |= list.len() > 8;
            for n in list.into_iter().take(8) {
                if !seen.contains(&n.0) {
                    if seen.len() == CAP {
                        truncated = true;
                        continue;
                    }
                    seen.insert(n.0);
                    queue.push_back((n.0, d + 1));
                }
                let (caller, callee) = if incoming { (n.0, r) } else { (r, n.0) };
                edges.insert(Note::Call { caller, callee });
            }
        }
    }
    let exchange = Exchange {
        schema: "sledgehammer.structure/1".into(),
        build: index.sha256.clone(),
        provider: "sledgehammer.disk".into(),
        version: "1".into(),
        notes: edges.into_iter().collect(),
    };
    json!({"nodes":nodes,"exchange":exchange,"truncated":truncated,"depth":depth})
}

/// Explore a build-scoped indexed location, optionally adding analysis providers.
/// # Errors
/// Reject an unindexed entry, depth outside 1–2, stale build or invalid providers.
pub fn query(
    out: &Path,
    subject: &str,
    depth: usize,
    exe: Option<&[u8]>,
    annotations: Option<&[u8]>,
) -> Result<Value, String> {
    if !(1..=2).contains(&depth) {
        return Err("depth must be 1 or 2".into());
    }
    let project = Project::open(out)?;
    let build = &project.main_sha256;
    let entry = evidence::function_key(subject, build).map_err(|e| e.to_string())?;
    let index = project.main_index(out)?;
    if !index.functions.contains_key(&Rva(entry)) {
        return Err("location is not indexed".into());
    }
    let native = exe.map(|b| Native(b).summarize(build, entry)).transpose()?;
    let (external, static_comparison) = match annotations {
        Some(bytes) if is_structure_v2(bytes) => {
            let batch = crate::structure_v2::StructureBatch::parse(bytes)?;
            batch.validate_build(build)?;
            if let Some(exe_bytes) = exe {
                let image = PeImage::from_file_bytes(exe_bytes).map_err(|e| e.to_string())?;
                batch.validate_against_image(exe_bytes, &image)?;
            }
            let provider = crate::structure_v2::IndexedBatchProvider::new(batch)?;
            let summary = provider.summarize(build, entry)?;
            let comparison = native
                .as_ref()
                .map(|nat| provider.compare_with_native(nat, entry));
            (Some(summary), comparison)
        }
        Some(bytes) => (Some(Annotations(bytes).summarize(build, entry)?), None),
        None => (None, None),
    };
    let mut fields = BTreeMap::new();
    if project.has_observations() {
        let facts = project.observations(out)?;
        let sources: BTreeMap<_, _> = facts
            .sources()
            .iter()
            .filter(|s| !audit::model_source(s))
            .map(|s| (&s.id, s))
            .collect();
        let key = format!("{build}+0x{entry:X}");
        // An owner's spelling alone cannot link two unrelated providers.
        for row in facts
            .records()
            .iter()
            .filter(|r| r.subject == key && matches!(r.predicate.as_str(), "reads" | "writes"))
        {
            if let Some(s) = sources.get(&row.source) {
                if fields.len() < CAP {
                    fields
                        .entry((s.id.clone(), row.object.clone()))
                        .or_insert(json!({"field":row.object,"source":s.id,
                        "reader":s.reader,"version":s.version,"uses":[],"count":0}));
                }
            }
        }
        for row in facts
            .records()
            .iter()
            .filter(|r| matches!(r.predicate.as_str(), "reads" | "writes"))
        {
            if let Some(v) = fields.get_mut(&(row.source.clone(), row.object.clone())) {
                let count = v["count"].as_u64().unwrap_or_default();
                if count < 8 {
                    if let Some(uses) = v["uses"].as_array_mut() {
                        uses.push(
                            json!({"record":row.id,"function":row.subject,"kind":row.predicate}),
                        );
                    }
                }
                v["count"] = json!(count + 1);
            }
        }
    }
    if Project::open(out)?.revision != project.revision {
        return Err("project changed during analysis".into());
    }
    let mut packet = json!({"schema":"sledgehammer.context/1","build":build,"revision":project.revision,"rva":entry,
        "neighborhood":neighborhood(&index,entry,depth),"observed_fields":fields.into_values().collect::<Vec<_>>(),
        "native":native,"annotations":external,"scope":"Private static hypotheses. No verified name, type, execution, signature or ID."});
    if let Some(cmp) = static_comparison {
        if let Some(obj) = packet.as_object_mut() {
            obj.insert("static_comparison".to_owned(), cmp);
        }
    }
    Ok(packet)
}

#[derive(Deserialize)]
struct SchemaPeek {
    #[serde(default)]
    schema: Option<String>,
}

fn is_structure_v2(bytes: &[u8]) -> bool {
    bytes.len() <= crate::structure_v2::MAX_BATCH_BYTES
        && serde_json::from_slice::<SchemaPeek>(bytes)
            .ok()
            .and_then(|p| p.schema)
            .as_deref()
            == Some(crate::structure_v2::STRUCTURE_V2_SCHEMA)
}
