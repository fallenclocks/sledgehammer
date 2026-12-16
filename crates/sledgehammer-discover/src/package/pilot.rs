//! Compare against private independent answers. Never serialize input records or private reports.
use super::{read, review_set::bounded};
use serde::Deserialize;
use serde_json::{json, Value};
use sledgehammer_scan::{
    package::{Dependency, Package, Report, Requirements, Status},
    TargetKind,
};
use std::{collections::BTreeMap, path::Path};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pilot {
    schema: String,
    library: String,
    build: String,
    answers: Vec<Answer>,
    active_review_seconds: Option<u32>,
    time_to_package_seconds: Option<u32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Answer {
    id: u64,
    kind: TargetKind,
    location: u32,
}

pub(super) fn score(
    package: &Package,
    req: &Requirements,
    report: &Report,
    path: &Path,
    parent: Option<&Path>,
    authenticated: bool,
) -> Result<(Value, bool), String> {
    let input: Pilot = serde_json::from_slice(
        &bounded(path, 4 * 1024 * 1024).map_err(|_| "cannot read pilot answers within 4 MiB")?,
    )
    .map_err(|_| "malformed pilot answers")?;
    let m = package.manifest();
    if input.schema != "sledgehammer.pilot-answers/1"
        || input.library != m.library
        || input.build != m.build
    {
        return Err("pilot schema, library or build mismatch".into());
    }
    let mut answers = BTreeMap::new();
    for answer in input.answers {
        if answer.id == 0 || answers.insert(answer.id, answer).is_some() {
            return Err("invalid or duplicate pilot ID".into());
        }
    }
    let (mut correct, mut wrong, mut unscored, mut held, mut retired) =
        (0usize, 0usize, 0usize, 0usize, 0usize);
    for symbol in &m.symbols {
        let answer = answers.remove(&symbol.id);
        if answer.as_ref().is_some_and(|a| a.kind != symbol.kind) {
            return Err("pilot kind mismatch".into());
        }
        match symbol.status {
            Status::Held => held += 1,
            Status::Retired => retired += 1,
            Status::Available => {
                let Some(answer) = answer else {
                    unscored += 1;
                    continue;
                };
                let location = package.lookup(
                    &m.library,
                    &Dependency {
                        key: None,
                        id: Some(symbol.id),
                        kind: symbol.kind,
                        domain: symbol.domain.clone(),
                        contract_revision: symbol.contract_revision,
                        contract_sha256: None,
                        optional: false,
                    },
                )?;
                if location == answer.location {
                    correct += 1
                } else {
                    wrong += 1
                }
            }
        }
    }
    if !answers.is_empty() {
        return Err("unknown pilot ID".into());
    }
    let restored = if let Some(dir) = parent {
        let old = package.open_parent(
            &read(dir.join("manifest.json"))?,
            &read(dir.join("table.shrt"))?,
        )?;
        let prior = old.check(req)?;
        Some(
            prior
                .features
                .iter()
                .zip(&report.features)
                .filter(|(before, after)| !before.enabled && after.enabled)
                .count(),
        )
    } else {
        None
    };
    let per_feature = input
        .active_review_seconds
        .zip(restored)
        .filter(|(_, n)| *n > 0)
        .map(|(seconds, n)| f64::from(seconds) / n as f64);
    let dependencies = |optional: bool| {
        let mut requested = 0usize;
        let mut available = 0usize;
        for d in report
            .features
            .iter()
            .flat_map(|f| &f.dependencies)
            .filter(|d| d.optional == optional)
        {
            requested += 1;
            available += usize::from(d.reason.is_none());
        }
        json!({"available":available,"requested":requested})
    };
    let enabled = report.features.iter().filter(|f| f.enabled).count();
    let summary = json!({
        "schema":"sledgehammer.pilot-score/1",
        "trust_mode":if authenticated{"verified"}else{"unsigned"},
        "bindings":{"correct":correct,"wrong":wrong,"unscored":unscored,"held":held,"retired":retired},
        "required":dependencies(false),"optional":dependencies(true),
        "features":{"enabled":enabled,"requested":report.features.len(),"restored":restored},
        "active_review_seconds":input.active_review_seconds,"time_to_package_seconds":input.time_to_package_seconds,
        "review_seconds_per_restored_feature":per_feature
    });
    Ok((summary, report.compatible && wrong == 0 && unscored == 0))
}
