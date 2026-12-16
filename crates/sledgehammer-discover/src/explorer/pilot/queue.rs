//! Produce the next read-only investigations in deterministic evidence order.
//! Keep hypotheses out of the evidence pages consumed by the next pass.
use super::{activity, function_key, Import, Index, ModuleIndex, Project, Subject};
use crate::{
    audit, evidence, experiment,
    explorer::Sink,
    naming::file_sha256,
    observations::Observations,
    recordings,
    worker::{research::Researcher, Config},
};
use serde_json::{json, Value};
use sledgehammer_scan::Rva;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

fn typed(set: &Observations, build: &str) -> BTreeMap<u32, Vec<(String, String, bool)>> {
    let sources: BTreeMap<_, _> = set.sources().iter().map(|s| (&s.id, s)).collect();
    let mut facts = BTreeMap::<_, Vec<_>>::new();
    for row in set.records() {
        let source = sources[&row.source];
        if audit::model_source(source) {
            continue;
        }
        let derived = source.reader.starts_with("derived.");
        let origin = if derived { "derived" } else { "supplied" };
        let mut add = |address: &str, kind: &str| {
            if let Ok(r) = evidence::function_key(address, build) {
                facts.entry(r).or_default().push((
                    row.id.clone(),
                    format!("{origin} {kind}"),
                    !derived && row.predicate != "calls",
                ));
            }
        };
        match row.predicate.as_str() {
            "routes_to" => add(&row.object, "registration route"),
            // Both endpoints are canonical after observation validation.
            "calls" if row.subject == row.object => add(&row.subject, "self-call"),
            "calls" => {
                add(&row.subject, "outgoing call");
                add(&row.object, "incoming call");
            }
            "reads" => add(&row.subject, "field read"),
            "writes" => add(&row.subject, "field write"),
            _ => {}
        }
    }
    facts
}

// Only bounded, directed relationships go into the read-only investigation
// packet. Sources remain distinguishable even for a shared transfer.
fn transfers(
    index: &Index<'_>,
    entry: u32,
    disk: &BTreeSet<(u32, u32)>,
    harvested: &BTreeSet<(u32, u32)>,
) -> Value {
    let mut frontier = vec![entry];
    let mut seen = BTreeSet::from([entry]);
    let mut edges = BTreeSet::new();
    let mut truncated = false;
    for _ in 0..2 {
        let mut next = Vec::new();
        for r in frontier {
            for incoming in [true, false] {
                let mut iter = index.graph.adjacent(r, incoming);
                for n in iter.by_ref().take(3) {
                    let pair = if incoming { (n, r) } else { (r, n) };
                    edges.insert(pair);
                    if seen.insert(n) {
                        next.push(n);
                    }
                }
                truncated |= iter.next().is_some();
            }
        }
        frontier = next;
    }
    let edges: Vec<_> = edges
        .into_iter()
        .map(|pair| {
            let source = match (disk.contains(&pair), harvested.contains(&pair)) {
                (true, true) => "both",
                (false, true) => "harvest",
                _ => "disk",
            };
            (pair.0, pair.1, source)
        })
        .collect();
    json!({"caller_callee_source":edges,"truncated":truncated})
}

// Keep both halves of the frozen comparison with the authenticated investigation.
// Cohort names, example timestamps and experiment text stay off this page.
fn paired_counts(evaluation: &Value) -> Value {
    let mut pair = json!({"candidate_rva":evaluation["candidate_rva"],"rival_rva":evaluation["rival_rva"],
        "verdict":evaluation["verdict"],"plan_sha256":evaluation["plan_sha256"],
        "manual":evaluation["label_sources"]["manual"],"independent_marker":evaluation["label_sources"]["independent_marker"]});
    for split in ["train", "test"] {
        let result = &evaluation[split];
        pair[split] = json!({"margin":result["margin"],"margin_is_lower_bound":result["margin_is_lower_bound"]});
        for name in ["candidate", "rival"] {
            let row = &result[name];
            if row.is_null() {
                continue;
            }
            let mut counts = json!({"positive":row["positive"],"positive_trials":row["positive_trials"],"sessions":row["sessions"]});
            for role in ["matched_negative", "confounder"] {
                let mut hits = 0;
                let mut trials = 0;
                for (key, pair) in row["controls"].as_object().into_iter().flatten() {
                    if key.split('/').next() == Some(role) {
                        hits += pair[0].as_u64().unwrap_or_default();
                        trials += pair[1].as_u64().unwrap_or_default();
                    }
                }
                if trials > 0 {
                    counts[role] = json!({"hits":hits,"trials":trials});
                }
            }
            pair[split][name] = counts;
        }
    }
    pair
}

#[allow(clippy::too_many_arguments)]
pub(in crate::explorer) fn emit(
    sink: &mut Sink<'_>,
    out: &Path,
    project: &Project,
    main: &ModuleIndex,
    found: &Import,
    library_labels: &BTreeMap<u32, String>,
    plan: Option<&[u8]>,
    config: Option<&Config>,
) -> Result<Value, String> {
    let build = &project.main_sha256;
    let import_sha256 = file_sha256(&recordings::records(found));
    let evaluation = plan
        .map(|bytes| experiment::evaluate(found, bytes))
        .transpose()?;
    if let Some(v) = &evaluation {
        let keys =
            ["candidate_rva", "rival_rva"].map(|k| function_key(v[k].as_u64().unwrap() as u32));
        sink.row(
            "comparison",
            build,
            "comparison:held-out",
            "Action versus matched controls",
            "trace",
            &format!("association withheld {}", v["verdict"].as_str().unwrap()),
            "",
            v.clone(),
            keys.into(),
        )?;
    }
    let samples = activity(found);
    let mut researcher = config.map(|cfg| Researcher::new(out, cfg)).transpose()?;
    let typed = if project.has_observations() {
        typed(&project.observations(out)?, build)
    } else {
        BTreeMap::new()
    };
    let index = Index::build(main, found)?;
    let disk = main.harvest.graph.calls.iter().copied().collect();
    let harvested = found
        .harvest_data
        .iter()
        .flat_map(|h| h.graph.calls.iter().copied())
        .collect();
    let mut middleware_hidden = 0usize;
    let mut ranked = Vec::new();
    for (&r, s) in &samples {
        if s.leaf == 0 || index.named.contains(&r) {
            continue;
        }
        if library_labels.contains_key(&r) {
            middleware_hidden += 1;
            continue;
        }
        let cohort = index.cohort(r).unwrap_or("other");
        let priority = if typed.contains_key(&r) {
            0
        } else {
            match cohort {
                "string_write" => 1,
                "string" => 2,
                "neighbor" => 3,
                _ if index.strings.contains_key(&r) => 4,
                _ => 5,
            }
        };
        ranked.push((priority, std::cmp::Reverse(s.leaf_windows), r, cohort));
    }
    ranked.sort_unstable();
    let total = ranked.len();
    let mut positions = Vec::with_capacity(total);
    let progress = |worker: &Researcher<'_>| {
        let data = json!({"schema":1,"revision":project.revision,"import_sha256":import_sha256,
            "total":total,"visited":worker.totals.queued,"worker":worker.totals});
        crate::project::atomic(
            &out.join("investigator/progress.json"),
            data.to_string().as_bytes(),
        )
    };
    if let Some(worker) = &researcher {
        progress(worker)?;
    }
    let mut eligible = 0;
    let mut with_typed = 0;
    let mut linked = 0;
    let leaf_sessions = found
        .verified()
        .filter(|(s, _)| !s.coverage.missing_leaf)
        .count();
    for (_, _, r, cohort) in ranked {
        sink.check()?;
        let s = &samples[&r];
        let subject = format!("{build}+0x{r:X}");
        let mut packet = Subject {
            id: subject.clone(),
            rva: Rva(r),
            stack: s.stack > 0,
            cohort,
            evidence: Vec::new(),
        };
        index.details(&mut packet, s);
        let mut direct = BTreeSet::new();
        for fact in &packet.evidence {
            if fact.sole_owner_cue {
                direct.insert(fact.id.clone());
            }
        }
        let records = typed.get(&r).map_or(&[][..], Vec::as_slice);
        if !records.is_empty() {
            with_typed += 1;
        }
        for (id, summary, supplied) in records.iter().take(8) {
            packet.add(
                'T',
                "observation",
                summary.clone(),
                vec![format!("observation:{id}")],
            );
            if *supplied {
                direct.insert(packet.evidence.last().unwrap().id.clone());
            }
        }
        let mut links: Vec<_> = packet
            .evidence
            .iter()
            .flat_map(|e| e.links.iter().cloned())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let mut verdict = None;
        if let Some(v) = &evaluation {
            if v["candidate_rva"] == r || v["rival_rva"] == r {
                links.push("comparison:held-out".into());
                verdict = Some(if v["candidate_rva"] == r {
                    v["verdict"].as_str().unwrap()
                } else {
                    "rival"
                });
                linked += 1;
            }
        }
        let next = match verdict {
            Some("supported") => "Check an independent state outcome. A repeated association cannot identify a writer.",
            Some("rejected") => "Keep the failed prediction. Test a different explanation on new sessions.",
            _ if direct.is_empty() => "Find a direct content route or field observation before proposing a role.",
            _ if leaf_sessions < 2 => "Collect independent leaf sessions with labeled successes, matched controls and a competing action.",
            _ => "Freeze a prediction and rival before evaluating an independent labeled session.",
        };
        let ready = !direct.is_empty();
        if ready {
            eligible += 1;
        }
        let flags = if s.stack > 0 { "leaf stack" } else { "leaf" };
        let label = if ready {
            "Inspect direct evidence"
        } else {
            "Missing direct evidence"
        };
        let mut detail = json!(packet);
        detail["sampling"] = json!({"leaf_hits":s.leaf,"windows":s.leaf_windows,
            "stack_hits":s.stack,"sampled_sessions":s.sessions});
        if let Some(v) = evaluation.as_ref().filter(|_| verdict.is_some()) {
            detail["paired_comparison"] = paired_counts(v);
        }
        detail["transfers"] = transfers(&index, r, &disk, &harvested);
        detail["next_check"] = json!(next);
        detail["comparison"] = json!(verdict);
        detail["typed_total"] = json!(records.len());
        detail["direct_citations"] = json!(direct);
        let investigation = format!("investigation:{r:08x}");
        sink.row(
            "investigation",
            build,
            &investigation,
            &format!("{label} · 0x{r:X}"),
            "joined",
            if ready {
                "observed withheld candidate"
            } else {
                "observed withheld insufficient"
            },
            flags,
            detail,
            links,
        )?;
        positions.push(r);
        if let (Some(worker), Some(cfg)) = (&mut researcher, config) {
            let doc = json!({"subject":subject,"revision":project.revision,"import":import_sha256,
                "evidence":packet.blinded(true)["facts"],"direct_citations":direct});
            let before = worker.totals.requests;
            if let Some(p) = worker.suggest(build, &subject, &doc, &direct, sink.cancelled)? {
                let detail = json!({"proposal":p,"model":cfg.model,
                    "validation":"Checked shape and local citations only. No semantic or ABI approval."});
                sink.row(
                    "hypothesis",
                    build,
                    &format!("hypothesis:{r:08x}"),
                    p.label.as_deref().unwrap_or("Unknown"),
                    "model",
                    &format!(
                        "suggestion withheld {}",
                        crate::explorer::word(&json!(p.status))
                    ),
                    flags,
                    detail,
                    vec![investigation, function_key(r)],
                )?;
            }
            if before != worker.totals.requests
                || positions.len() % 256 == 0
                || positions.len() == total
            {
                progress(worker)?;
            }
        }
    }
    Ok(
        json!({"total":positions.len(),"rvas":positions,"eligible":eligible,"typed":with_typed,
        "middleware_hidden":middleware_hidden,
        "leaf_sessions":leaf_sessions,"comparison":evaluation,"linked":linked,
        "worker":researcher.map(|w|w.totals)}),
    )
}

#[test]
fn typed_calls_cite_each_record_once_per_location() {
    use crate::observations::{Inventory, VerifiedSource};
    let build = file_sha256(b"synthetic module");
    let inventory = Inventory::from([(
        "sample.exe".into(),
        VerifiedSource {
            sha256: build.clone(),
            is_module: true,
        },
    )]);
    for (reader, origin) in [("sample", "supplied"), ("derived.sample", "derived")] {
        let a = format!("{build}+0xAB");
        let doc = json!({
            "schema":"sledgehammer.observations/1","fixture":false,"build":build,
            "sources":[{"id":"m","kind":"access","locator":"sample.exe","sha256":build,
                "reader":reader,"version":"1","domain":"sample"}],
            "records":[
                {"id":"loop","source":"m","predicate":"calls","scope":build,
                    "subject":a,"object":format!("{build}+0x000000ab")},
                {"id":"edge","source":"m","predicate":"calls","scope":build,
                    "subject":a,"object":format!("{build}+0xCD")}
            ]
        });
        let set = Observations::read(doc.to_string().as_bytes(), &build, &inventory).unwrap();
        let cues = typed(&set, &build);
        assert_eq!(cues.len(), 2);
        assert_eq!(cues[&0xAB].len(), 2);
        assert_eq!(cues[&0xCD].len(), 1);
        for record in set.records() {
            let cue = |kind: &str| (record.id.clone(), format!("{origin} {kind}"), false);
            if record.subject == record.object {
                assert!(cues[&0xAB].contains(&cue("self-call")));
            } else {
                assert!(cues[&0xAB].contains(&cue("outgoing call")));
                assert_eq!(cues[&0xCD], [cue("incoming call")]);
            }
        }
    }
}
