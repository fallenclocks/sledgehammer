//! Blinded, deterministic comparison of two evidence sets for unnamed sampled
//! locations. Reconstruct the same facts at report time. No model sees another
//! model's predictions and no answer becomes a name-book or binding entry.
pub(super) mod queue;
mod results;
mod topics;
pub(super) use results::{cache_path, emit, load};

use super::{catalog, function_key, saved_import};
use crate::callgraph::CallGraph;
use crate::catalog::EntryName;
use crate::module_index::ModuleIndex;
use crate::naming::{file_sha256, ContextIndex};
use crate::project::Project;
use crate::recordings::{self, Import};
use serde::Serialize;
use serde_json::{json, Value};
use sledgehammer_scan::Rva;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

const COHORTS: [&str; 4] = ["string_write", "string", "neighbor", "control"];

#[derive(Serialize)]
struct Fact {
    #[serde(skip)]
    sole_owner_cue: bool,
    id: String,
    kind: &'static str,
    summary: String,
    links: Vec<String>,
}
#[derive(Serialize)]
struct Subject {
    id: String,
    cohort: &'static str,
    rva: Rva,
    #[serde(skip)]
    stack: bool,
    evidence: Vec<Fact>,
}
impl Subject {
    fn add(&mut self, arm: char, kind: &'static str, summary: String, links: Vec<String>) {
        let id = format!("{arm}{}", self.evidence.len() + 1);
        self.evidence.push(Fact {
            sole_owner_cue: false,
            id,
            kind,
            summary,
            links,
        });
    }
    fn blinded(&self, context: bool) -> Value {
        let facts = self
            .evidence
            .iter()
            .filter(|f| context || f.id.starts_with('D'))
            .map(|f| json!([f.id, f.kind, f.summary]))
            .collect::<Vec<_>>();
        json!({"id":self.id,"facts":facts})
    }
}

#[derive(Serialize)]
struct Study {
    schema: &'static str,
    build: String,
    revision: String,
    import_sha256: String,
    per_group: usize,
    population: BTreeMap<&'static str, usize>,
    subjects: Vec<Subject>,
}
impl Study {
    fn digest(&self) -> Result<String, String> {
        Ok(file_sha256(
            &serde_json::to_vec(self).map_err(super::error)?,
        ))
    }
    fn packets(&self) -> Result<Value, String> {
        let arm = |context| {
            self.subjects
                .iter()
                .map(|s| s.blinded(context))
                .collect::<Vec<_>>()
        };
        Ok(
            json!({"schema":self.schema,"digest":self.digest()?,"per_group":self.per_group,
            "population":self.population,"direct":arm(false),"context":arm(true)}),
        )
    }
}

#[derive(Default)]
struct Samples {
    stack: u64,
    leaf: u64,
    leaf_windows: usize,
    sessions: usize,
    links: Vec<String>,
}
fn activity(found: &Import) -> BTreeMap<u32, Samples> {
    let mut totals = BTreeMap::<u32, Samples>::new();
    for (session, trace) in found.verified() {
        let mut seen = BTreeSet::new();
        for window in &trace.windows {
            for &(r, n) in &window.leaf {
                if n == 0 {
                    continue;
                }
                let t = totals.entry(r).or_default();
                t.leaf += u64::from(n);
                t.leaf_windows += 1;
                seen.insert(r);
            }
            for &(r, n) in &window.hits {
                totals.entry(r).or_default().stack += u64::from(n);
                seen.insert(r);
            }
        }
        for r in seen {
            let t = totals.entry(r).or_default();
            t.sessions += 1;
            if t.links.len() < 4 {
                t.links
                    .push(format!("sample:{}:{r:08x}", session.trace_sha256));
            }
        }
    }
    totals
}

#[derive(Default)]
struct Index<'a> {
    graph: CallGraph,
    named: BTreeSet<u32>,
    registry: BTreeMap<u32, BTreeSet<&'a str>>,
    strings: BTreeMap<u32, BTreeMap<&'a str, String>>,
    owners: BTreeMap<&'a str, BTreeSet<u32>>,
    slots: BTreeMap<u32, BTreeSet<&'a str>>,
    overrides: Vec<ContextIndex>,
}
impl<'a> Index<'a> {
    fn build(main: &'a ModuleIndex, import: &'a Import) -> Result<Self, String> {
        let mut index = Self::default();
        index
            .named
            .extend(main.names_by_function().keys().map(|r| r.0));
        for (source, h) in std::iter::once((None, &main.harvest)).chain(
            import
                .harvests
                .iter()
                .zip(&import.harvest_data)
                .map(|(s, h)| (Some(s), h)),
        ) {
            index.graph.extend_edges(&h.graph);
            if source.is_some() {
                index
                    .named
                    .extend(catalog::harvest_names(h)?.keys().copied());
            }
            let suffix = source
                .map(|s| format!("@catalog:{}", s.sha256))
                .unwrap_or_default();
            for (i, s) in h.catalog.strings.iter().enumerate() {
                for owner in s.uses.iter().filter_map(|u| u.function) {
                    index.owners.entry(&s.text).or_default().insert(owner.0);
                    index
                        .strings
                        .entry(owner.0)
                        .or_default()
                        .entry(&s.text)
                        .or_insert_with(|| format!("string:{i}{suffix}"));
                }
            }
            for registry in &h.catalog.registries {
                for e in &registry.entries {
                    if let EntryName::Text(t) = &e.name {
                        index.registry.entry(e.target.0).or_default().insert(t);
                    }
                }
            }
            for c in &h.catalog.classes {
                for rva in c.vtables.iter().flat_map(|v| &v.slots) {
                    index.slots.entry(rva.0).or_default().insert(&c.name);
                }
            }
            index.overrides.push(ContextIndex::new(&h.catalog));
        }
        Ok(index)
    }
    fn cohort(&self, r: u32) -> Option<&'static str> {
        if self.named.contains(&r) {
            return None;
        }
        let rva = Rva(r);
        let globals = self.graph.globals(rva);
        if self
            .strings
            .get(&r)
            .is_some_and(|ss| ss.keys().any(|s| self.owners[s].len() == 1))
        {
            return Some(if globals.iter().any(|g| self.graph.writes(rva, *g)) {
                "string_write"
            } else {
                "string"
            });
        }
        let mut edges = self.graph.callers(rva);
        edges.extend(self.graph.callees(rva));
        if edges.iter().any(|n| self.registry.contains_key(&n.0)) {
            return Some("neighbor");
        }
        if !edges.is_empty()
            && !self.strings.contains_key(&r)
            && globals.is_empty()
            && !self.slots.contains_key(&r)
        {
            return Some("control");
        }
        None
    }
    fn describe(&self, r: u32) -> String {
        let mut descriptions = Vec::new();
        for (source, data) in [
            ("text registration", &self.registry),
            ("class", &self.slots),
        ] {
            if let Some(values) = data.get(&r) {
                descriptions.push(format!(
                    "{source} ({} spelling(s)) cues {:?}",
                    values.len(),
                    topics::classify(values)
                ));
            }
        }
        if let Some(values) = self.strings.get(&r) {
            let cues = topics::classify(values.keys().take(16));
            if !cues.is_empty() {
                descriptions.push(format!("referenced text cues {cues:?}"));
            }
        }
        descriptions.join(", ")
    }
    fn details(&self, subject: &mut Subject, samples: &Samples) {
        let rva = subject.rva;
        let graph = &self.graph;
        let mut globals = graph.globals(rva);
        let incoming = graph.callers(rva);
        let outgoing = graph.callees(rva);
        let links = vec![function_key(rva.0)];
        let mut strings: Vec<_> = self.strings.get(&rva.0).into_iter().flatten().collect();
        strings.sort_by_key(|(s, _)| self.owners[*s].len());
        let writes = globals.iter().filter(|g| graph.writes(rva, **g)).count();
        subject.add('D',"static",format!("{} referenced texts, {} global references including {writes} writes, {} callers, {} callees",strings.len(),globals.len(),incoming.len(),outgoing.len()),links.clone());
        for (s, key) in strings.into_iter().take(5) {
            let owners = self.owners[s].len();
            let cues = topics::classify([s]);
            subject.add(
                'D',
                "string",
                format!("Known owners {owners}, lexical cues {cues:?}"),
                vec![key.clone()],
            );
            subject.evidence.last_mut().unwrap().sole_owner_cue = owners == 1 && !cues.is_empty();
        }
        if let Some(classes) = self.slots.get(&rva.0) {
            subject.add(
                'D',
                "vtable",
                format!(
                    "{} class(es), cues {:?}",
                    classes.len(),
                    topics::classify(classes)
                ),
                links.clone(),
            );
        }
        subject.add('C',"sampling",format!("{} leaf hits in {} windows, {} stack hits across {} sampled session(s). Leaf data may cover fewer sessions.",samples.leaf,samples.leaf_windows,samples.stack,samples.sessions),samples.links.clone());
        globals.sort_by_key(|g| !graph.writes(rva, *g));
        for g in globals.into_iter().take(3) {
            let users = graph.users(g);
            let writers = users.iter().filter(|u| graph.writes(**u, g)).count();
            let named: Vec<_> = users
                .iter()
                .filter(|u| self.registry.contains_key(&u.0))
                .take(2)
                .collect();
            let names = named.iter().map(|u| self.describe(u.0)).collect::<Vec<_>>();
            let mut refs = links.clone();
            refs.extend(named.iter().map(|u| function_key(u.0)));
            let access = if graph.writes(rva, g) {
                "Static write"
            } else {
                "Reference, write unconfirmed"
            };
            subject.add('C',"global",format!("{access}, {} users, {writers} known writers. Registered co-user cues {names:?}",users.len()),refs);
        }
        let overrides = self
            .overrides
            .iter()
            .flat_map(|c| c.overrides(rva))
            .collect::<BTreeSet<_>>();
        for (kind, neighbors) in [
            ("caller", incoming),
            ("callee", outgoing),
            ("override", overrides.into_iter().collect()),
        ] {
            let mut ranked = neighbors;
            ranked.sort_by_key(|n| {
                (
                    !self.registry.contains_key(&n.0),
                    !self.slots.contains_key(&n.0),
                    !self.strings.contains_key(&n.0),
                    n.0,
                )
            });
            for n in ranked.into_iter().take(4) {
                let info = self.describe(n.0);
                if info.is_empty() {
                    continue;
                }
                subject.add(
                    'C',
                    kind,
                    format!(
                        "Static {kind} with {} incoming edges. {info}",
                        graph.callers(n).len()
                    ),
                    vec![function_key(n.0)],
                );
            }
        }
    }
}
fn study(
    active: &Project,
    main: &ModuleIndex,
    found: &Import,
    per_group: usize,
) -> Result<Study, String> {
    if !(1..=64).contains(&per_group) {
        return Err("expected 1 to 64 subjects per group".into());
    }
    let digest = file_sha256(&recordings::records(found));
    let samples = activity(found);
    let index = Index::build(main, found)?;
    let mut groups = BTreeMap::<_, Vec<_>>::new();
    for (&r, s) in &samples {
        if s.leaf == 0 {
            continue;
        }
        if let Some(group) = index.cohort(r) {
            // Rank by build and location, never by label familiarity, hit count or model answer.
            let rank = file_sha256(format!("pilot-v1:{}:{r}", active.main_sha256).as_bytes());
            groups.entry(group).or_default().push((rank, r, group));
        }
    }
    let mut population = BTreeMap::new();
    let mut selected = Vec::new();
    for group in COHORTS {
        let candidates = groups.entry(group).or_default();
        population.insert(group, candidates.len());
        if candidates.len() < per_group {
            return Err(format!("only {} eligible {group} subjects, need {per_group}. Use a smaller --per-group or supply matching leaf recordings",candidates.len()));
        }
        candidates.sort_unstable();
        selected.extend(candidates.drain(..per_group));
    }
    selected.sort_unstable();
    let mut subjects = Vec::new();
    for (_, r, cohort) in selected {
        let mut subject = Subject {
            id: format!("P{:02}", subjects.len() + 1),
            cohort,
            rva: Rva(r),
            stack: samples[&r].stack > 0,
            evidence: Vec::new(),
        };
        index.details(&mut subject, &samples[&r]);
        subjects.push(subject);
    }
    Ok(Study {
        schema: "sledgehammer.naming-pilot/1",
        build: main.sha256.clone(),
        revision: active.revision.clone(),
        import_sha256: digest,
        per_group,
        population,
        subjects,
    })
}

/// Prepare equal sized groups from an active project and its verified recording set.
/// Only fixed vocabulary and aggregate facts are exposed under each opaque ID.
///
/// # Errors
/// Returns an error for mismatched inputs, insufficient eligible subjects or unreadable files.
pub fn prepare(out: &Path, recordings: &Path, per_group: usize) -> Result<Value, String> {
    let project = Project::open(out)?;
    let saved = saved_import(out, &project)?.ok_or("run with --recordings first")?;
    let found = recordings::import(recordings, Some(&project.main_sha256));
    if file_sha256(&recordings::records(&found)) != saved.import_sha256 {
        return Err(
            "recordings differ from saved import, refresh with run --recordings first".into(),
        );
    }
    let main = project.main_index(out)?;
    let result = study(&project, &main, &found, per_group)?.packets()?;
    if Project::open(out)?.revision != project.revision
        || saved_import(out, &project)?.as_ref() != Some(&saved)
    {
        return Err("project changed during preparation".into());
    }
    Ok(result)
}
