//! What was found again but not surely, side by side, and the answers to it.
//!
//! One answer settles a kind with all its values. It counts as a fact when the maps are
//! compared again, so it also helps to find what is near.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use super::carry::{carry_scored, By, KindMoved};
use super::map::Map;
use super::names::Names;
use super::tables::Pairs;
use super::values::Field;

/// Schema of [`Decisions`].
pub const DECISIONS_SCHEMA: &str = "sledgehammer.living-world-decisions/1";
/// Others that are shown beside a find, on each side.
const RIVALS: usize = 3;
/// Values shown of the ones where a find and its first rival differ.
const SHOWN: usize = 12;

/// Answers about the kinds and values of an old map in a new one.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Decisions {
    /// Always [`DECISIONS_SCHEMA`].
    pub schema: String,
    /// SHA-256 of the old program file.
    pub from: String,
    /// SHA-256 of the new program file.
    pub to: String,
    /// One answer for each kind of the old map, at most.
    #[serde(default)]
    pub kinds: Vec<Decision>,
    /// Bytes from the start of the object in the new version, by the ID of the value.
    #[serde(default)]
    pub values: BTreeMap<String, u32>,
}

/// The answer about a kind.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Decision {
    /// Its place in the old map.
    pub from: usize,
    /// Its place in the new map, when that is known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<usize>,
    /// Places in the new map where it surely is not.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not: Vec<usize>,
    /// What the answer rests on, for whoever reads it later.
    pub why: String,
}

impl Decisions {
    /// Whether the answers fit the two maps.
    ///
    /// # Errors
    /// Says which one does not.
    pub fn check(&self, old: &Map, new: &Map) -> Result<(), String> {
        if self.schema != DECISIONS_SCHEMA {
            return Err(format!("not a {DECISIONS_SCHEMA} file"));
        }
        if (&self.from, &self.to) != (&old.build, &new.build) {
            return Err("the answers belong to other versions than the maps".into());
        }
        let (mut from, mut to) = (HashSet::new(), HashSet::new());
        for answer in &self.kinds {
            let k = answer.from;
            if k >= old.kinds.len() || !from.insert(k) {
                return Err(format!("kind {k} is not in the old map, or there twice"));
            }
            let there = answer.to.iter().chain(&answer.not);
            if let Some(j) = there.clone().find(|&&j| j >= new.kinds.len()) {
                return Err(format!("the new map has no kind {j}"));
            }
            if there.count() == 0 {
                return Err(format!("kind {k} has no answer"));
            }
            if let Some(j) = answer.to {
                if answer.not.contains(&j) || !to.insert(j) {
                    return Err(format!("kind {j} of the new map has two answers"));
                }
            }
            if answer.why.trim().is_empty() {
                return Err(format!("the answer about kind {k} has no reason"));
            }
        }
        Ok(())
    }

    /// The kinds whose place is told.
    pub(super) fn told(&self) -> HashMap<usize, usize> {
        let told = self.kinds.iter().filter_map(|d| Some((d.from, d.to?)));
        told.collect()
    }

    /// The pairs that are wrong.
    pub(super) fn wrong(&self) -> HashSet<(usize, usize)> {
        let wrong = self.kinds.iter();
        wrong
            .flat_map(|d| d.not.iter().map(|&j| (d.from, j)))
            .collect()
    }
}

/// Compares two maps and writes a page about all that was found but is not sure. With `names`
/// only about the kinds in it.
#[must_use]
pub fn review(
    old: &Map,
    new: &Map,
    tables: &Pairs,
    answers: &Decisions,
    names: Option<&Names>,
) -> String {
    let (carried, scores) = carry_scored(old, new, tables, answers);
    let mut wanted: HashMap<usize, Vec<(usize, f64)>> = HashMap::new();
    for (&k, all) in &scores {
        for &(score, j) in all {
            wanted.entry(j).or_default().push((k, score));
        }
    }
    let page = Page {
        old,
        new,
        sure: (carried.kinds.iter())
            .filter(|m| m.sure)
            .map(|m| (m.from, m.to))
            .collect(),
    };
    let mut out = String::new();
    let mut count = 0;
    for moved in &carried.kinds {
        let ids: Vec<(&String, u32)> = (names.iter().flat_map(|n| n.kinds.values()))
            .filter(|n| n.kind == moved.from)
            .flat_map(|n| n.values.iter().map(|(id, v)| (id, v.offset)))
            .collect();
        if names.is_some() && ids.is_empty() {
            continue;
        }
        let open: Vec<&(&String, u32)> = (ids.iter())
            .filter(|(id, at)| {
                let field = moved.fields.iter().find(|f| f.from == *at);
                !answers.values.contains_key(*id) && field.is_some_and(|f| !moved.kept(f))
            })
            .collect();
        if moved.sure && open.is_empty() {
            continue;
        }
        count += 1;
        let empty = Vec::new();
        let mine = scores.get(&moved.from).unwrap_or(&empty);
        let theirs = wanted.get(&moved.to).map_or(&[][..], Vec::as_slice);
        if moved.sure {
            page.values(moved, &open, &mut out);
        } else {
            page.kind(moved, ids.len(), mine, theirs, &mut out);
        }
    }
    // The answers name both versions.
    let head = format!(
        "{count} to be settled, from {} to {}\n",
        old.build, new.build
    );
    head + &out
}

struct Page<'a> {
    old: &'a Map,
    new: &'a Map,
    sure: HashMap<usize, usize>,
}

impl Page<'_> {
    fn kind(
        &self,
        moved: &KindMoved,
        named: usize,
        mine: &[(f64, usize)],
        theirs: &[(usize, f64)],
        out: &mut String,
    ) {
        let (k, j) = (moved.from, moved.to);
        let (one, other) = (&self.old.kinds[k], &self.new.kinds[j]);
        let _ = writeln!(
            out,
            "\n== Is {} now {}? Found {}, {:.3} ahead; {named} named values",
            self.old.call(k),
            self.new.call(j),
            match moved.by {
                By::Told => "by an answer",
                By::Name => "by its name",
                By::Code => "by the functions of its table",
                By::Looks => "by its looks",
                By::Led => "by what leads to it",
                By::Rest => "as the only one left",
            },
            moved.lead
        );
        let _ = writeln!(
            out,
            "  size {:#x} -> {:#x}, members {} -> {}, values {} -> {}, {} of them paired",
            one.size,
            other.size,
            one.members,
            other.members,
            one.fields.len(),
            other.fields.len(),
            moved.fields.len()
        );
        self.neighbours(k, j, out);
        let mut mine: Vec<(f64, usize)> = mine.iter().copied().filter(|c| c.1 != j).collect();
        mine.sort_by(|a, b| b.0.total_cmp(&a.0).then(a.1.cmp(&b.1)));
        let taken: HashMap<usize, usize> = self.sure.iter().map(|(&k, &j)| (j, k)).collect();
        for &(score, rival) in mine.iter().take(RIVALS) {
            let seen = &self.new.kinds[rival];
            let _ = write!(
                out,
                "  instead of the new one: {} ({score:.3}), size {:#x}, members {}",
                self.new.call(rival),
                seen.size,
                seen.members
            );
            match taken.get(&rival) {
                Some(&owner) => {
                    let _ = writeln!(out, ", but that surely is {}", self.old.call(owner));
                }
                None => out.push('\n'),
            }
        }
        let mut theirs: Vec<(usize, f64)> = theirs.iter().copied().filter(|c| c.0 != k).collect();
        theirs.sort_by(|a, b| b.1.total_cmp(&a.1).then(a.0.cmp(&b.0)));
        for &(rival, score) in theirs.iter().take(RIVALS) {
            let seen = &self.old.kinds[rival];
            let _ = write!(
                out,
                "  instead of the old one: {} ({score:.3}), size {:#x}, members {}",
                self.old.call(rival),
                seen.size,
                seen.members
            );
            match self.sure.get(&rival) {
                Some(&there) => {
                    let _ = writeln!(out, ", but that surely is {} now", self.new.call(there));
                }
                None => out.push('\n'),
            }
        }
        out.push_str("  Values, old | new:\n");
        self.fields(moved, out);
        let open = mine.iter().filter(|c| !taken.contains_key(&c.1));
        for &(_, rival) in open.take(RIVALS) {
            self.apart(j, rival, out);
        }
    }

    /// What leads to the old one and to the new one, among all that is sure.
    fn neighbours(&self, k: usize, j: usize, out: &mut String) {
        let to = |map: &Map, from: usize, to: usize| -> Vec<u32> {
            let fields = map.kinds[from].fields.iter();
            let leads = fields.filter(|f| f.to == Some(to) && f.share >= 0.5);
            leads.map(|f| f.offset).collect()
        };
        let mut sure: Vec<(usize, usize)> = self.sure.iter().map(|(&a, &b)| (a, b)).collect();
        sure.sort_unstable();
        for (a, b) in sure {
            for (what, here, there) in [
                ("leads to it", to(self.old, a, k), to(self.new, b, j)),
                ("it leads to", to(self.old, k, a), to(self.new, j, b)),
            ] {
                if !here.is_empty() || !there.is_empty() {
                    let (name, now) = (self.old.call(a), self.new.call(b));
                    let _ = writeln!(out, "  {what}: {name} at {here:x?} | {now} at {there:x?}");
                }
            }
        }
    }

    fn fields(&self, moved: &KindMoved, out: &mut String) {
        let (one, other) = (&self.old.kinds[moved.from], &self.new.kinds[moved.to]);
        let there: HashMap<u32, u32> = moved.fields.iter().map(|f| (f.from, f.to)).collect();
        let back: HashMap<u32, u32> = moved.fields.iter().map(|f| (f.to, f.from)).collect();
        for f in &one.fields {
            let new = there.get(&f.offset);
            let new = new.and_then(|&at| other.fields.iter().find(|g| g.offset == at));
            self.line(Some(f), new, out);
        }
        for g in other
            .fields
            .iter()
            .filter(|g| !back.contains_key(&g.offset))
        {
            self.line(None, Some(g), out);
        }
    }

    fn line(&self, old: Option<&Field>, new: Option<&Field>, out: &mut String) {
        let tell = |map: &Map, f: Option<&Field>| f.map_or("-".to_owned(), |f| map.value(f));
        let (one, other) = (tell(self.old, old), tell(self.new, new));
        if one == other {
            let _ = writeln!(out, "    {one} | the same");
        } else {
            let _ = writeln!(out, "    {one} | {other}");
        }
    }

    /// Where the find and the first of its rivals differ.
    fn apart(&self, j: usize, rival: usize, out: &mut String) {
        let (one, other) = (&self.new.kinds[j], &self.new.kinds[rival]);
        let _ = writeln!(
            out,
            "  Where {} and {} of the new map differ:",
            self.new.call(j),
            self.new.call(rival)
        );
        // What never varies within a kind tells most, so all of that is shown first.
        let (mut fixed, mut others) = (Vec::new(), Vec::new());
        for f in &one.fields {
            let there = other.fields.iter().find(|g| g.offset == f.offset);
            let line = |g: Option<&Field>| g.map_or("-".to_owned(), |g| self.new.value(g));
            let (here, seen) = (line(Some(f)), line(there));
            if here != seen {
                let constant = f.distinct == 1 && there.is_some_and(|g| g.distinct == 1);
                let lines = if constant { &mut fixed } else { &mut others };
                lines.push(format!("    {here} | {seen}\n"));
            }
        }
        let more = others.len() > SHOWN;
        others.truncate(SHOWN);
        out.extend(fixed.into_iter().chain(others));
        if more {
            out.push_str("    and so on\n");
        }
    }

    fn values(&self, moved: &KindMoved, open: &[&(&String, u32)], out: &mut String) {
        let _ = writeln!(
            out,
            "\n== {} surely is {} now. Values in it that look different:",
            self.old.call(moved.from),
            self.new.call(moved.to)
        );
        let at = |map: &Map, k: usize, at: u32| -> String {
            let field = map.kinds[k].fields.iter().find(|f| f.offset == at);
            field.map_or("-".to_owned(), |f| map.value(f))
        };
        for (id, from) in open {
            let place = moved.fields.iter().position(|f| f.from == *from);
            let Some(place) = place else { continue };
            let _ = writeln!(out, "  {id}, with what stands next to it:");
            let near = place.saturating_sub(2)..(place + 3).min(moved.fields.len());
            for f in &moved.fields[near] {
                let mark = if f.from == *from { ">" } else { " " };
                let _ = writeln!(
                    out,
                    "  {mark} {} | {}",
                    at(self.old, moved.from, f.from),
                    at(self.new, moved.to, f.to)
                );
            }
        }
    }
}
