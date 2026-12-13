//! Join only verified main-module locations. A location can have both kinds
//! of samples and several sources of static context without being counted twice.
use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;
use serde_json::{json, Value};
use sledgehammer_scan::Rva;
use sledgehammer_trace::{transitions, Trace};

use super::{catalog, function_key, Sink};
use crate::live::Harvest;
use crate::module_index::ModuleIndex;
use crate::recordings::{self, Identity, Import, Session};

const TOP: usize = 8;

#[derive(Default)]
struct Hits {
    stack: u64,
    leaf: u64,
}

impl Hits {
    fn flags(&self) -> &'static str {
        match (self.stack > 0, self.leaf > 0) {
            (true, true) => "leaf stack",
            (true, false) => "stack",
            (false, true) => "leaf",
            (false, false) => "",
        }
    }
}

type Samples = BTreeMap<u32, Hits>;

fn samples(trace: &Trace) -> Samples {
    let mut map = Samples::new();
    for window in &trace.windows {
        for &(rva, n) in &window.hits {
            map.entry(rva).or_default().stack += u64::from(n);
        }
        for &(rva, n) in &window.leaf {
            map.entry(rva).or_default().leaf += u64::from(n);
        }
    }
    map
}

#[derive(Default)]
pub(super) struct Activity {
    main_module: bool,
    harvest: BTreeSet<u32>,
    hits: Samples,
    names: BTreeMap<u32, Vec<String>>,
}

impl Activity {
    pub(super) fn names(&self, rva: u32) -> &[String] {
        self.names.get(&rva).map_or(&[], Vec::as_slice)
    }

    pub(super) fn flags(&self, rva: u32) -> &'static str {
        self.hits.get(&rva).map_or("", Hits::flags)
    }

    // Called on disk candidates, including secondary modules without activity.
    pub(super) fn status(&self, rva: u32) -> &'static str {
        if self.main_module {
            self.overlap(rva, true)
        } else {
            "disk"
        }
    }

    fn overlap(&self, rva: u32, disk: bool) -> &'static str {
        match (
            disk,
            self.harvest.contains(&rva),
            self.hits.contains_key(&rva),
        ) {
            (true, true, true) => "disk+harvest+trace",
            (true, true, false) => "disk+harvest",
            (true, false, true) => "disk+trace",
            (true, false, false) => "disk-only",
            (false, true, true) => "harvest+trace",
            (false, true, false) => "harvest-only",
            (false, false, _) => "trace-only",
        }
    }
}

// Avoid a scan of every edge for each sampled location.
const REGISTRATION: u8 = 1;
const STRING: u8 = 2;
const CALL: u8 = 4;
const GLOBAL: u8 = 8;
type Context = BTreeMap<u32, u8>;

fn context(h: &Harvest, sampled: &Samples) -> Context {
    let mut out = Context::new();
    let mut add = |rva, flag| {
        if sampled.contains_key(&rva) {
            *out.entry(rva).or_default() |= flag;
        }
    };
    for registry in &h.catalog.registries {
        for entry in &registry.entries {
            add(entry.target.0, REGISTRATION);
        }
    }
    for string in &h.catalog.strings {
        for owner in string.uses.iter().filter_map(|u| u.function) {
            add(owner.0, STRING);
        }
    }
    for &(from, to) in &h.graph.calls {
        add(from, CALL);
        add(to, CALL);
    }
    for &(function, _) in &h.graph.globals {
        add(function, GLOBAL);
    }
    out
}

#[derive(Default, Serialize)]
struct Counts {
    locations: usize,
    registration: usize,
    string: usize,
    call: usize,
    global: usize,
    any: usize,
}

impl Counts {
    fn add(&mut self, mask: u8) {
        self.locations += 1;
        self.registration += usize::from(mask & REGISTRATION != 0);
        self.string += usize::from(mask & STRING != 0);
        self.call += usize::from(mask & CALL != 0);
        self.global += usize::from(mask & GLOBAL != 0);
        self.any += usize::from(mask != 0);
    }
}

#[derive(Default, Serialize)]
struct Tallies {
    stack: Option<Counts>,
    leaf: Option<Counts>,
}

impl Tallies {
    fn add(&mut self, hit: &Hits, mask: u8) {
        if hit.stack > 0 {
            self.stack.get_or_insert_default().add(mask);
        }
        if hit.leaf > 0 {
            self.leaf.get_or_insert_default().add(mask);
        }
    }
}

#[derive(Default)]
struct Sources<'a> {
    disk: Context,
    harvests: Vec<(&'a recordings::HarvestSource, Context)>,
}

impl Sources<'_> {
    fn masks(&self, rva: u32, session: Option<&str>) -> [u8; 3] {
        let mut masks = [self.disk.get(&rva).copied().unwrap_or_default(), 0, 0];
        for (source, facts) in &self.harvests {
            let paired = session.is_some() && source.trace_sha256.as_deref() == session;
            if let Some(mask) = facts.get(&rva) {
                masks[if paired { 1 } else { 2 }] |= mask;
            }
        }
        masks
    }
}

fn categories(mask: u8) -> Vec<&'static str> {
    [
        (REGISTRATION, "registration"),
        (STRING, "string"),
        (CALL, "call"),
        (GLOBAL, "global"),
    ]
    .into_iter()
    .filter_map(|(bit, name)| (mask & bit != 0).then_some(name))
    .collect()
}

fn clock(ms: u64) -> String {
    format!("{:02}:{:02}.{:03}", ms / 60_000, ms / 1000 % 60, ms % 1000)
}

fn strongest(pairs: &[(u32, u32)]) -> Vec<(u32, u32)> {
    let mut top = pairs.to_vec();
    let rank = |&(rva, count): &(u32, u32)| (std::cmp::Reverse(count), rva);
    if top.len() > TOP {
        top.select_nth_unstable_by_key(TOP, rank);
        top.truncate(TOP);
    }
    top.sort_unstable_by_key(rank);
    top
}

fn timeline(sink: &mut Sink<'_>, session: &Session, trace: &Trace) -> Result<(), String> {
    let digest = &session.trace_sha256;
    let session_key = format!("session:{digest}");
    for (i, window) in trace.windows.iter().enumerate() {
        let leaf = strongest(&window.leaf);
        let stack = strongest(&window.hits);
        let mut links = vec![session_key.clone()];
        for &(rva, _) in leaf.iter().chain(&stack) {
            let key = function_key(rva);
            if !links.contains(&key) {
                links.push(key);
            }
        }
        sink.row(
            "window",
            &session.exe_sha256,
            &format!("window:{digest}:{i}"),
            &format!("{} · {} samples", clock(window.t), window.samples),
            "trace",
            "recorded",
            "",
            json!({
                "start_ms": window.t, "duration_ms": trace.window_ms,
                "samples": window.samples, "stack_locations": window.hits.len(),
                "leaf_locations": (!session.coverage.missing_leaf).then_some(window.leaf.len()),
                "top_stack": stack, "top_leaf": leaf, "limit_per_list": TOP,
                "pairs": "[RVA, hits] · sorted by relative location in the complete lists",
                "all_stack": window.hits,
                "all_leaf": (!session.coverage.missing_leaf).then_some(&window.leaf)
            }),
            links,
        )?;
    }
    for (i, event) in trace.events.iter().enumerate() {
        sink.row(
            "event",
            &session.exe_sha256,
            &format!("event:{digest}:{i}"),
            &format!("{} · {}", clock(event.t), event.kind),
            "trace",
            "recorded",
            "",
            json!(event),
            vec![session_key.clone()],
        )?;
    }
    Ok(())
}

fn session_rows(
    sink: &mut Sink<'_>,
    session: &Session,
    trace: &Trace,
    hits: &Samples,
    sources: &Sources<'_>,
) -> Result<Option<usize>, String> {
    let digest = &session.trace_sha256;
    let key = format!("session:{digest}");
    let module = &session.exe_sha256;
    let (mut disk, mut paired, mut other, mut combined) = (
        Tallies::default(),
        Tallies::default(),
        Tallies::default(),
        Tallies::default(),
    );
    let mut links = Vec::new();
    let mut others = 0;
    for (source, _) in &sources.harvests {
        if source.trace_sha256.as_ref() == Some(digest) {
            links.push(format!("harvest:{}", source.sha256));
        } else {
            others += 1;
        }
    }
    let has_pair = !links.is_empty();
    for (&rva, hit) in hits {
        let [d, p, o] = sources.masks(rva, Some(digest));
        disk.add(hit, d);
        paired.add(hit, p);
        other.add(hit, o);
        combined.add(hit, d | p | o);
        sink.row(
            "sample",
            module,
            &format!("sample:{digest}:{rva:08x}"),
            &format!("0x{rva:08X} · {} stack hits", hit.stack),
            "trace",
            "recorded",
            hit.flags(),
            json!({
                "rva": rva, "stack_hits": hit.stack,
                "leaf_hits": (!session.coverage.missing_leaf).then_some(hit.leaf),
                "disk": categories(d), "paired": has_pair.then(|| categories(p)),
                "other_harvests": (others > 0).then(|| categories(o)),
            }),
            vec![function_key(rva), key.clone()],
        )?;
    }
    // The reference detector allocates one bin per second, even for gaps.
    let params = transitions::Params::default();
    let detection = (session.coverage.duration_ms <= 7 * 86_400_000)
        .then(|| transitions::detect(trace, None, &params));
    let reason = match &detection {
        Some(d) => d.reason.as_deref(),
        None => Some("Transition scan limited to traces spanning at most seven days"),
    };
    let count = detection
        .as_ref()
        .filter(|d| d.supported)
        .map(|d| d.moments.len());
    for moment in detection.iter().flat_map(|d| &d.moments) {
        let moment_key = format!("transition:{digest}:{}", moment.t_ms);
        links.push(moment_key.clone());
        let review = transitions::review(trace, moment.t_ms, params.bin_ms, None, TOP);
        let mut related = vec![key.clone()];
        related.extend(
            review
                .rising
                .iter()
                .chain(&review.falling)
                .map(|item| function_key(item.rva)),
        );
        sink.row(
            "moment", module, &moment_key,
            &format!("{} · {:?} · {} → {}", clock(moment.t_ms), moment.direction, moment.before, moment.after),
            "trace", "transition inferred", "", json!({
                "transition": moment, "review": review, "limit_per_direction": TOP,
                "rates": "Share of windows containing the location before, during and after the selected second",
            }), related,
        )?;
    }
    if !trace.windows.is_empty() {
        links.push(format!("window:{digest}:0"));
    }
    sink.row(
        "session", module, &key, &format!("{} · {}", session.locator, clock(session.coverage.duration_ms)),
        "trace", if has_pair { "verified paired" } else { "verified unpaired" }, "",
        json!({
            "session": session, "samples": sample_count(trace),
            "distinct_sampled_locations": hits.len(), "combined_context": combined,
            "disk_context": disk, "paired_context": has_pair.then_some(paired),
            "other_harvest_context": (others > 0).then_some(other),
            "transitions": count, "transition_limit": params.limit, "transition_unavailable": reason,
            "transition_count_type": detection.as_ref().map(|d| d.count),
            "complete_bins": detection.as_ref().map(|d| d.complete_bins),
            "context_basis": "Distinct sampled locations with registry targets, string ownership, call endpoints or global references. Sources overlap.",
        }), links,
    )?;
    timeline(sink, session, trace)?;
    Ok(count)
}

fn sample_count(trace: &Trace) -> u64 {
    trace.windows.iter().map(|w| u64::from(w.samples)).sum()
}

fn group_rows(
    sink: &mut Sink<'_>,
    module: &str,
    groups: &recordings::Groups,
) -> Result<(), String> {
    let key = |i: usize| {
        let member = &groups.members[i];
        format!("change:{}:{}:{i}", member.session, member.change.t_ms)
    };
    for group in &groups.groups {
        let group_key = format!("group:{}", group.id);
        sink.row(
            "group",
            module,
            &group_key,
            &format!(
                "Group {} · {:?} · {} changes",
                group.id,
                group.kind,
                group.members.len()
            ),
            "trace",
            if group.one_off {
                "inferred singleton"
            } else {
                "inferred repeated"
            },
            "",
            json!({ "group": group, "count": groups.count, "example_key": key(group.example) }),
            group.members.iter().copied().map(key).collect(),
        )?;
    }
    // Keep one kind per run of rows so paged output does not flush a shard
    // for every singleton group.
    for group in &groups.groups {
        let group_key = format!("group:{}", group.id);
        for &i in &group.members {
            let member = &groups.members[i];
            let change = &member.change;
            let mut links = vec![group_key.clone(), format!("session:{}", member.session)];
            let mut locations: Vec<_> = change
                .profile
                .iter()
                .filter(|((phase, _), _)| *phase == 1)
                .collect();
            locations.sort_by(|a, b| b.1.total_cmp(a.1));
            links.extend(
                locations
                    .iter()
                    .take(TOP)
                    .map(|((_, rva), _)| function_key(*rva)),
            );
            sink.row(
                "moment", module, &key(i),
                &format!("{} · {:?} · Group {}", clock(change.t_ms), change.kind, group.id),
                "trace", "change inferred", "", json!({
                    "change": change, "count": groups.count,
                    "profile_format": "[phase (0 before, 1 during, 2 after), RVA, weight]",
                    "linked_during_limit": TOP, "interpretation": "Activity pattern only. No action or state change confirmed.",
                }), links,
            )?;
        }
    }
    Ok(())
}

fn union_rows(
    sink: &mut Sink<'_>,
    main: &ModuleIndex,
    activity: &Activity,
    has_harvest: bool,
    has_trace: bool,
) -> Result<BTreeMap<&'static str, usize>, String> {
    use crate::naming::is_placeholder_name;

    let mut counts = BTreeMap::from([("disk-only", 0)]);
    if has_harvest {
        counts.extend([("disk+harvest", 0), ("harvest-only", 0)]);
    }
    if has_trace {
        counts.extend([("disk+trace", 0), ("trace-only", 0)]);
    }
    if has_trace && has_harvest {
        counts.extend([("disk+harvest+trace", 0), ("harvest+trace", 0)]);
    }
    for rva in main.functions.keys() {
        *counts.entry(activity.overlap(rva.0, true)).or_default() += 1;
    }
    let extra = activity.harvest.iter().copied().chain(
        activity
            .hits
            .keys()
            .filter(|f| !activity.harvest.contains(f))
            .copied(),
    );
    for rva in extra {
        if main.functions.contains_key(&Rva(rva)) {
            continue;
        }
        let overlap = activity.overlap(rva, false);
        *counts.entry(overlap).or_default() += 1;
        let names = activity.names(rva);
        let label = names
            .iter()
            .find(|name| !is_placeholder_name(name))
            .or_else(|| names.first());
        let mut status = format!("uncertain {overlap}");
        match label {
            None => status.push_str(" unnamed"),
            Some(name) if is_placeholder_name(name) => status.push_str(" placeholder"),
            _ => {}
        }
        sink.row(
            "function", &main.sha256, &function_key(rva),
            label.map_or("Unnamed", String::as_str),
            if activity.harvest.contains(&rva) { "harvest" } else { "trace" },
            &status, activity.flags(rva), json!({
                "rva": rva, "harvest_labels": names,
                "uncertainty": "Location absent from disk candidates. Function boundary and role unverified.",
            }), vec![],
        )?;
    }
    Ok(counts)
}

pub(super) fn analyze(
    sink: &mut Sink<'_>,
    main: &ModuleIndex,
    import: Option<&Import>,
) -> Result<(Activity, Value), String> {
    let empty = Import::default();
    let import = import.unwrap_or(&empty);
    let mut activity = Activity {
        main_module: true,
        ..Activity::default()
    };
    let mut sessions = Vec::new();
    let mut total_samples = 0;
    let mut windows = 0;
    for (session, trace) in import.sessions.iter().zip(&import.traces) {
        if session.identity != Identity::Verified {
            sink.row(
                "session",
                "",
                &format!("session:{}", session.trace_sha256),
                &session.locator,
                "trace",
                "isolated",
                "",
                json!(session),
                vec![],
            )?;
            continue;
        }
        let hits = samples(trace);
        for (&rva, hit) in &hits {
            let all = activity.hits.entry(rva).or_default();
            all.stack += hit.stack;
            all.leaf += hit.leaf;
        }
        total_samples += sample_count(trace);
        windows += trace.windows.len();
        sessions.push((session, trace, hits));
    }
    let has_trace = windows > 0;
    let has_harvest = !import.harvests.is_empty();
    let mut sources = Sources::default();
    if !activity.hits.is_empty() {
        sources.disk = context(&main.harvest, &activity.hits);
    }
    for (source, h) in import.harvests.iter().zip(&import.harvest_data) {
        activity.harvest.extend(recordings::harvest_functions(h));
        for (rva, labels) in catalog::harvest_names(h)? {
            let names = activity.names.entry(rva).or_default();
            names.extend(labels);
            names.sort();
            names.dedup();
        }
        sources.harvests.push((source, context(h, &activity.hits)));
    }
    let mut tallies = Tallies::default();
    for (&rva, hit) in &activity.hits {
        let [d, _, h] = sources.masks(rva, None);
        tallies.add(hit, d | h);
    }
    let mut transitions = None;
    for (session, trace, hits) in &sessions {
        if let Some(n) = session_rows(sink, session, trace, hits, &sources)? {
            *transitions.get_or_insert(0) += n;
        }
    }
    let overlap = union_rows(sink, main, &activity, has_harvest, has_trace)?;
    let groups = has_trace.then(|| recordings::group_moments(import));
    if let Some(groups) = &groups {
        group_rows(sink, &main.sha256, groups)?;
    }
    let overview = json!({
        "disk": main.functions.len(),
        "harvest": has_harvest.then_some(activity.harvest.len()),
        "verified_sessions": sessions.len(), "windows": has_trace.then_some(windows),
        "samples": has_trace.then_some(total_samples),
        "sampled": has_trace.then_some(activity.hits.len()),
        "stack": tallies.stack.as_ref().map(|t| t.locations),
        "leaf": tallies.leaf.as_ref().map(|t| t.locations),
        "context": tallies, "union": overlap.values().sum::<usize>(), "overlap": overlap,
        "transitions": transitions,
        "changes": groups.as_ref().map(|g| g.members.len()),
        "groups": groups.as_ref().map(|g| g.groups.len()),
        "singletons": groups.as_ref().map(|g| g.groups.iter().filter(|g| g.one_off).count()),
        "sessions_excluded_from_groups": groups.as_ref().map(|g| g.other_count + g.other_build),
    });
    Ok((activity, overview))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::{CatalogString, StringUse};
    use crate::recordings::{HarvestRole, HarvestSource};
    use sledgehammer_scan::testing::call_graph_game;
    use sledgehammer_trace::Window;

    #[test]
    fn samples_keep_stack_and_leaf_separate_and_count_each_location_once() {
        let window = Window {
            t: 0,
            samples: 4,
            hits: vec![(1, 4), (2, 2)],
            leaf: vec![(2, 2)],
        };
        let trace = Trace {
            windows: vec![window.clone(), Window { t: 100, ..window }],
            ..Trace::default()
        };
        let hits = samples(&trace);
        assert_eq!(hits[&1].stack, 8);
        assert_eq!(hits[&1].flags(), "stack");
        assert_eq!(hits[&2].leaf, 4);
        assert_eq!(hits[&2].flags(), "leaf stack");
        let mut tallies = Tallies::default();
        tallies.add(&hits[&1], 0);
        tallies.add(&hits[&2], CALL | STRING);
        let stack = tallies.stack.unwrap();
        assert_eq!(
            (stack.locations, stack.call, stack.string, stack.any),
            (2, 1, 1, 1)
        );
        assert_eq!(tallies.leaf.unwrap().locations, 1);
    }

    #[test]
    fn a_string_owner_can_supply_context_without_a_call_or_registry() {
        let mut h = ModuleIndex::decode(&call_graph_game().file)
            .unwrap()
            .harvest;
        let rva = 0xfeed;
        assert!(!recordings::harvest_functions(&h).contains(&rva));
        h.catalog.strings.push(CatalogString {
            text: "example".into(),
            rva: Rva(40),
            wide: false,
            uses: vec![StringUse {
                insn: Rva(51),
                function: Some(Rva(rva)),
            }],
        });
        assert!(recordings::harvest_functions(&h).contains(&rva));
        let facts = context(&h, &Samples::from([(rva, Hits::default())]));
        let paired = HarvestSource {
            sha256: "a".repeat(64),
            locator: String::new(),
            stem: String::new(),
            run: String::new(),
            role: HarvestRole::Paired,
            trace_sha256: Some("first".into()),
            taken: String::new(),
            functions: 1,
            copies: Vec::new(),
        };
        let sources = Sources {
            disk: Context::from([(rva, CALL)]),
            harvests: vec![(&paired, facts)],
        };
        assert_eq!(sources.masks(rva, Some("first")), [CALL, STRING, 0]);
        assert_eq!(sources.masks(rva, Some("later")), [CALL, 0, STRING]);
        assert_eq!(sources.masks(rva, None), [CALL, 0, STRING]);
    }
}
