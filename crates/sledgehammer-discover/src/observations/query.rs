//! Exact scoped joins. Reversing the traversal keeps the same join rules.
use std::collections::{BTreeSet, VecDeque};

use super::{Observations, Record, Source};
use serde::Serialize;

const MAX_EDGES: usize = 1024;
const MAX_DEPTH: usize = 16;

/// What the available static evidence supports.
#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// No matching key or typed endpoint.
    Unknown,
    /// A request or selector was found, but no route was supplied.
    MissingRoute,
    /// The action stops at a data record.
    ContentOnly,
    /// A route exists without a known write.
    HandlerOnly,
    /// A route can reach a reported write. This does not imply execution.
    SupportedPath,
    /// Different domains, declarations or destinations remain possible.
    Ambiguous,
    /// A depth or work bound was reached. Only partial evidence is shown.
    Truncated,
}

/// An exact result with the facts and source occurrences needed to check it.
#[derive(Debug, Serialize)]
pub struct Explanation<'a> {
    /// Exact input key.
    pub query: String,
    /// Strongest supported result.
    pub outcome: Outcome,
    /// All facts followed in breadth-first order.
    pub evidence: Vec<&'a Record>,
    /// Other declarations or routes competing with a reverse path. They
    /// do not establish a second path to the requested endpoint.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub conflicts: Vec<&'a Record>,
    /// Sources referenced by the evidence and its conflicts.
    pub sources: Vec<&'a Source>,
    /// Starting content choices.
    pub choices: BTreeSet<&'a str>,
    /// Data-only destinations.
    pub content: BTreeSet<&'a str>,
    /// Candidate native handlers.
    pub handlers: BTreeSet<&'a str>,
    /// Functions with a reported write.
    pub writers: BTreeSet<&'a str>,
    /// Written fields, including owner, displacement and width.
    pub fields: BTreeSet<&'a str>,
    /// Translations of the same key and domain count once. Never evidence of a route.
    pub localization_families: usize,
    /// Always false. Descriptive metadata cannot authorize a binding.
    pub exportable: bool,
}

impl Observations {
    // Reverse traversal starts at one destination. Check the other destinations
    // of this same typed key without following them to unrelated writes.
    fn competes(&self, fact: &Record, other: &Record) -> bool {
        let a = self.source(fact);
        let b = self.source(other);
        if a.domain != b.domain
            || (&fact.predicate, &fact.scope, &fact.object)
                == (&other.predicate, &other.scope, &other.object)
        {
            return false;
        }
        match (fact.predicate.as_str(), other.predicate.as_str()) {
            ("requests", "requests")
            | ("uses_selector" | "content_only", "uses_selector" | "content_only") => {
                a.sha256 == b.sha256
            }
            ("routes_to", "routes_to") => fact.scope == other.scope,
            _ => false,
        }
    }

    fn joins(&self, left: &Record, right: &Record) -> bool {
        let a = self.source(left);
        let b = self.source(right);
        if a.domain != b.domain {
            return false;
        }
        // Endpoints have already matched exactly via the index. The action
        // belongs to its pack; selector scope includes registry and width.
        match (left.predicate.as_str(), right.predicate.as_str()) {
            ("requests", "uses_selector" | "content_only") => a.sha256 == b.sha256,
            ("uses_selector", "routes_to") => left.scope == right.scope,
            ("routes_to" | "calls", "calls" | "writes") => a.sha256 == b.sha256,
            _ => false,
        }
    }

    /// Follow requests forward or look up a written field, function or content
    /// record in reverse. Keys are exact and case sensitive. Text is never a join.
    #[must_use]
    pub fn query(&self, key: &str) -> Explanation<'_> {
        let mut result = Explanation {
            query: key.to_owned(),
            outcome: Outcome::Unknown,
            evidence: Vec::new(),
            conflicts: Vec::new(),
            sources: Vec::new(),
            choices: BTreeSet::new(),
            content: BTreeSet::new(),
            handlers: BTreeSet::new(),
            writers: BTreeSet::new(),
            fields: BTreeSet::new(),
            localization_families: 0,
            exportable: false,
        };
        let mut languages = BTreeSet::new();
        let mut queue = VecDeque::new();
        let mut visited = BTreeSet::new();
        let mut remaining = MAX_EDGES;
        let mut truncated = false;
        for &i in self.forward.get(key).into_iter().flatten() {
            if remaining == 0 {
                truncated = true;
                break;
            }
            remaining -= 1;
            let r = &self.doc.records[i];
            match r.predicate.as_str() {
                "requests" => queue.push_back((i, 1)),
                "display_text" => {
                    languages.insert(&self.source(r).domain);
                }
                _ => (),
            }
        }
        result.localization_families = languages.len();
        let forward = !queue.is_empty();
        let mut endpoints = BTreeSet::new();
        if !forward {
            for &i in self.reverse.get(key).into_iter().flatten() {
                if remaining == 0 {
                    truncated = true;
                    break;
                }
                remaining -= 1;
                let r = &self.doc.records[i];
                if matches!(
                    r.predicate.as_str(),
                    "routes_to" | "content_only" | "calls" | "writes"
                ) {
                    let source = self.source(r);
                    endpoints.insert((&source.domain, &source.sha256));
                    queue.push_back((i, 1));
                }
            }
        }

        let mut sources = BTreeSet::new();
        let mut declarations = BTreeSet::new();
        let mut selectors = BTreeSet::new();
        let mut conflicts = BTreeSet::new();
        while let Some((i, depth)) = queue.pop_front() {
            if !visited.insert(i) {
                continue;
            }
            let r = &self.doc.records[i];
            let source = self.source(r);
            if sources.insert(&source.id) {
                result.sources.push(source);
            }
            result.evidence.push(r);
            match r.predicate.as_str() {
                "requests" => {
                    result.choices.insert(&r.subject);
                    declarations.insert((&source.domain, &source.sha256, &r.object));
                }
                "uses_selector" => {
                    selectors.insert((&source.domain, &r.scope, &r.object));
                }
                "content_only" => {
                    result.content.insert(&r.object);
                }
                "routes_to" => {
                    result.handlers.insert(&r.object);
                }
                "writes" => {
                    result.writers.insert(&r.subject);
                    result.fields.insert(&r.object);
                }
                _ => (),
            }
            if !forward
                && matches!(
                    r.predicate.as_str(),
                    "requests" | "uses_selector" | "content_only" | "routes_to"
                )
            {
                for &j in &self.forward[&r.subject] {
                    if remaining == 0 {
                        truncated = true;
                        break;
                    }
                    remaining -= 1;
                    if self.competes(r, &self.doc.records[j]) {
                        conflicts.insert(j);
                    }
                }
            }
            let next = if forward {
                self.forward.get(&r.object)
            } else {
                self.reverse.get(&r.subject)
            };
            for &j in next.into_iter().flatten() {
                if remaining == 0 {
                    truncated = true;
                    break;
                }
                remaining -= 1;
                if visited.contains(&j) {
                    continue;
                }
                let other = &self.doc.records[j];
                let (left, right) = if forward { (r, other) } else { (other, r) };
                if self.joins(left, right) {
                    if depth >= MAX_DEPTH {
                        truncated = true;
                        break;
                    }
                    queue.push_back((j, depth + 1));
                }
            }
        }
        for j in conflicts.difference(&visited) {
            let other = &self.doc.records[*j];
            result.conflicts.push(other);
            let source = self.source(other);
            if sources.insert(&source.id) {
                result.sources.push(source);
            }
        }
        result.outcome = if truncated {
            Outcome::Truncated
        } else if !conflicts.is_empty()
            || endpoints.len() > 1
            || declarations.len() > 1
            || selectors.len() + result.content.len() > 1
            || result.handlers.len() > 1
        {
            Outcome::Ambiguous
        } else if !result.content.is_empty() && !result.choices.is_empty() {
            Outcome::ContentOnly
        } else if result.choices.is_empty() {
            Outcome::Unknown
        } else if result.handlers.is_empty() {
            Outcome::MissingRoute
        } else if result.writers.is_empty() {
            Outcome::HandlerOnly
        } else {
            Outcome::SupportedPath
        };
        result
    }
}
