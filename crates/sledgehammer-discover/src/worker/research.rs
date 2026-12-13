//! Optional loopback investigation pass. Only closed-vocabulary facts cross
//! the boundary. A checkpoint is an untrusted proposal, never another fact.
use super::{
    answer, endpoint, key, post, validate_proposal, write_atomic, Config, Endpoint, Totals,
    Transport, MAX_RESPONSE, PROMPT,
};
use crate::{
    audit::{Claim, Proposal},
    project,
};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    time::Duration,
};

const RULES:&str = "The evidence array contains [ID, kind, summary]. Topic cues are ambiguous. Counts do not prove behavior. Cite a specific direct fact for any claim. Provide a nonempty alternative and next_check even when abstaining.";

pub(crate) struct Researcher<'a> {
    config: &'a Config,
    out: &'a Path,
    at: Endpoint,
    pub totals: Totals,
}
impl<'a> Researcher<'a> {
    pub fn new(out: &'a Path, config: &'a Config) -> Result<Self, String> {
        let at = endpoint(&config.base_url)?;
        if config.workers != 1
            || !(1..=10).contains(&config.attempts)
            || config.model.trim().is_empty()
            || config.model.len() > 128
            || config.timeout_ms == 0
            || config.max_output_tokens == 0
        {
            return Err("expected one worker, a model, positive limits and 1–10 attempts".into());
        }
        project::directory(&out.join("investigator"))?;
        Ok(Self {
            config,
            out,
            at,
            totals: Totals::default(),
        })
    }
    pub fn suggest(
        &mut self,
        build: &str,
        subject: &str,
        doc: &Value,
        eligible: &BTreeSet<String>,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Option<Proposal>, String> {
        let cfg = self.config;
        let t = &mut self.totals;
        t.queued += 1;
        let facts = doc["evidence"].as_array().ok_or("missing evidence")?;
        let ids: BTreeMap<_, _> = facts
            .iter()
            .filter_map(|f| f[0].as_str())
            .map(|s| (s.to_owned(), s.to_owned()))
            .collect();
        let valid = |p: &Proposal| {
            p.subject == subject
                && validate_proposal(p).is_ok()
                && p.support
                    .iter()
                    .chain(&p.against)
                    .all(|id| ids.contains_key(id))
                && [&p.alternative, &p.next_check]
                    .iter()
                    .all(|s| s.as_ref().is_some_and(|v| !v.trim().is_empty()))
                && (p.status == Claim::Unknown
                    || p.label.as_ref().is_some_and(|v| !v.trim().is_empty())
                        && p.support.iter().any(|id| eligible.contains(id)))
        };
        let content = doc.to_string();
        if content.len() > cfg.max_context_bytes || eligible.is_empty() {
            t.unresolved += 1;
            return Ok(None);
        }
        let digest = key(build, subject, &json!([doc, RULES, cfg.base_url]), cfg);
        let relative = Path::new("investigator").join(format!("{digest}.json"));
        if let Ok(bytes) = project::read_private(self.out, &relative, MAX_RESPONSE as u64) {
            if let Ok(saved) = serde_json::from_slice::<Value>(&bytes) {
                if saved["digest"] == digest {
                    if let Ok(p) = serde_json::from_value::<Proposal>(saved["proposal"].clone()) {
                        if valid(&p) {
                            t.cached += 1;
                            return Ok(Some(p));
                        }
                    }
                }
            }
        }
        let body=serde_json::to_vec(&json!({
            "model":cfg.model,"temperature":0,"max_tokens":cfg.max_output_tokens,
            "response_format":{"type":"json_object"},
            "messages":[{"role":"system","content":format!("{PROMPT} {RULES}")},{"role":"user","content":content}]
        })).map_err(|e|e.to_string())?;
        for _ in 0..cfg.attempts {
            if cancelled() {
                return Err("report cancelled".into());
            }
            if t.stopped.is_some() || cfg.budget.is_some_and(|n| t.requests >= n) {
                t.deferred += 1;
                t.remaining += 1;
                return Ok(None);
            }
            t.requests += 1;
            let why = match post(&self.at, &body, Duration::from_millis(cfg.timeout_ms)) {
                Ok(response) => match answer(&response, subject, &ids) {
                    Ok(p) if valid(&p) => {
                        write_atomic(
                            &self.out.join(relative),
                            &json!({"digest":digest,"proposal":p}),
                        )?;
                        t.processed += 1;
                        if p.status == Claim::Unknown {
                            t.abstained += 1
                        }
                        return Ok(Some(p));
                    }
                    _ => "invalid_answer".to_owned(),
                },
                Err(Transport::Unavailable(reason)) => {
                    t.stopped = Some(reason);
                    t.deferred += 1;
                    t.remaining += 1;
                    return Ok(None);
                }
                Err(Transport::Failed(reason)) => reason,
            };
            *t.failures.entry(why).or_default() += 1;
        }
        t.failed += 1;
        t.remaining += 1;
        Ok(None)
    }
}
