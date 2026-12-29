//! The report (`sledgehammer.living-world/1`).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use super::alone::alone;
use super::kinds::{spread, Found, Kind, Kinds};
use super::memory::{in_parallel, Moment};
use super::pools::{pools, Pool};
use super::ties::{is_society, Sort, Tie, Ties};
use super::values::{Change, Field, Role, Values};
use super::watch::Looks;
use super::ways::{holds, say_classes, ways, Goal, Way};
use super::world::{is_someone, world};

/// Schema of [`Map`].
pub const LIVING_WORLD_SCHEMA: &str = "sledgehammer.living-world/1";
/// Kinds whose ties are told.
const TOLD: usize = 40;
/// Kinds of the world that are told.
const WORLD: usize = 60;

/// What a game's world is made of. Places of one build, and texts from its memory: keep it
/// private.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Map {
    /// Always [`LIVING_WORLD_SCHEMA`].
    pub schema: String,
    /// SHA-256 of the program file.
    pub build: String,
    /// `clone` when the game played on while it was copied, `pause` when it stood still, and
    /// `live` when no copy was made and the running game was read.
    pub copied_by: String,
    /// Seconds from the first time the values were read to each.
    pub moments: Vec<f64>,
    /// Megabytes that the kinds were looked for in.
    pub megabytes: u64,
    /// Kinds whose members are tied to each other both ways, the most ties first. People
    /// with families are such a kind.
    pub societies: Vec<usize>,
    /// Kinds with many ties to others, the most first.
    pub hubs: Vec<usize>,
    /// What seems to be the game's world: things with an ID and a place, and what those lead
    /// to. The most likely ones first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub world: Vec<usize>,
    /// The same among the objects of the program's largest object system, such as Unreal's.
    /// They are parts of the engine, or the world of a game that is made in it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub world_objects: Vec<usize>,
    /// Every kind. Other parts of the map count from 0 here.
    pub kinds: Vec<KindSeen>,
}

/// One kind.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KindSeen {
    /// What the game calls it, when the program file says so.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The game's own label for its class, in hex, when it was told where to look.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// How many there are. A few of them can be something else.
    pub members: usize,
    /// Bytes of one. It can be too large.
    pub size: usize,
    /// Address of its table of virtual functions, from the start of the program.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub table: Option<u64>,
    /// How it was found: `table`, `list`, `field`, `members` or `records`.
    pub found: String,
    /// Its members stand side by side.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub side_by_side: bool,
    /// They are inside of the members of this kind.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inside: Option<usize>,
    /// What each member holds.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<Field>,
    /// Who they belong to. Only told for the kinds in [`Map::societies`],
    /// [`Map::world`], [`Map::world_objects`] and [`Map::hubs`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ties: Vec<Tie>,
    /// How to get there from a global of the program: to the thing itself when there is one, and
    /// to the list of all of them otherwise. The shortest first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ways: Vec<Way>,
}

/// What the report has to know about the copies.
#[derive(Debug, Clone, Default)]
pub struct About {
    /// SHA-256 of the program file.
    pub build: String,
    /// How the copies were taken.
    pub copied_by: String,
    /// Seconds from the first copy to each. For a running game this is found out here.
    pub moments: Vec<f64>,
    /// Load address of the program.
    pub base: u64,
    /// How to get from an object to the game's own label for its class: the bytes to add for
    /// each address on the way, and then for the label, a number of 8 bytes.
    pub label: Vec<u32>,
    /// Bytes of an object by the address of its table, where the program file tells them. What
    /// stands around the objects tells it for the others, less well.
    pub sizes: HashMap<u64, usize>,
    /// Keep classes with very few objects when one of these texts is in their name, in small
    /// letters. With any text, things that the program's globals lead to are kept too. Without
    /// it only those are kept that many other things lead to.
    pub wanted: Vec<String>,
}

/// The label that the members of a class lead to, if nearly all lead to the same. Some of
/// them can be gone in a game that runs on.
fn label(moment: &Moment<'_>, kind: &Kind, way: &[u32]) -> Option<String> {
    kind.table?;
    let sample = spread(&kind.members, 50);
    let mut at = sample.clone();
    for &step in way {
        let places: Vec<u64> = (at.iter())
            .map(|a| a.checked_add(step.into()).unwrap_or(0))
            .collect();
        at = moment.words_at(&places);
        at.retain(|&a| a != 0);
    }
    at.sort_unstable();
    let most = at.chunk_by(|a, b| a == b).max_by_key(|same| same.len())?;
    let sure = most.len() * 2 >= sample.len() && most.len() * 10 >= at.len() * 9;
    // An address is something else than a label.
    let is_label = !way.is_empty() && !moment.place(most[0]).is_somewhere();
    (sure && is_label).then(|| format!("{:016x}", most[0]))
}

/// Looks at a game, in copies of its memory or while it runs.
///
/// # Errors
/// When there is no copy or no kind of thing in the game.
pub fn map(
    looks: &Looks<'_, '_>,
    about: About,
    name: &dyn Fn(u64) -> Option<String>,
    say: &dyn Fn(&str),
) -> Result<Map, String> {
    Ok(map_with_members(looks, about, name, say)?.0)
}

/// The same, with the address of every member of each kind of the map.
///
/// # Errors
/// As [`map`].
pub fn map_with_members(
    looks: &Looks<'_, '_>,
    about: About,
    name: &dyn Fn(u64) -> Option<String>,
    say: &dyn Fn(&str),
) -> Result<(Map, Vec<Vec<u64>>), String> {
    let last = looks.last().ok_or("no copy of the game")?;
    let kinds = Kinds::find(last, about.sizes, say);
    let count = kinds.kinds.iter().filter(|k| !k.members.is_empty()).count();
    if count == 0 {
        return Err("no kind of thing was found in the game".into());
    }
    say(&format!("{count} kinds of things"));
    let values = Values::read(looks, &kinds);
    let fields: usize = values.fields.iter().map(Vec::len).sum();
    say(&format!("{fields} values"));

    let mut seen: Vec<KindSeen> = (kinds.kinds.iter())
        .zip(&values.fields)
        .map(|(kind, fields)| KindSeen {
            name: kind.table.and_then(name),
            label: label(last, kind, &about.label),
            members: kind.members.len(),
            size: kind.size,
            table: kind.table.map(|t| t.wrapping_sub(about.base)),
            found: match kind.found {
                Found::Table => "table",
                Found::List(_) => "list",
                Found::Field(..) => "field",
                Found::Members(..) => "members",
                Found::Records(..) => "records",
            }
            .into(),
            side_by_side: kind.side_by_side,
            inside: kind.inside,
            fields: fields.clone(),
            ties: Vec::new(),
            ways: Vec::new(),
        })
        .collect();
    let [world, world_objects] = world(&seen, WORLD);
    let hubs = hubs(&kinds, &values);

    let ties = Ties::new(last, &kinds, &values);
    // Types derive from each other, but they are no people.
    let is_type = |k: usize| kinds.record.is_some() && kinds.kinds[k].table == kinds.record;
    let mut societies: Vec<usize> = ties
        .societies()
        .into_iter()
        .map(|s| s.0)
        .filter(|&k| !is_type(k))
        .take(TOLD)
        .collect();
    let mut told: Vec<usize> = (societies.iter().chain(&world).chain(&world_objects))
        .chain(&hubs)
        .copied()
        .collect();
    told.sort_unstable();
    told.dedup();
    let found = in_parallel(told.len(), |i| ties.of(told[i]));
    for (&k, ties) in told.iter().zip(found) {
        seen[k].ties = ties;
    }
    societies.retain(|&k| is_someone(&seen[k]) && is_society(k, &seen[k].ties));
    // A home tells who owns it, and a person does not always. What many of the world are
    // tied to is a part of it, such as the factions.
    let mut led: BTreeMap<usize, usize> = BTreeMap::new();
    for (from, weight) in [(&societies, 1000), (&world, 1), (&world_objects, 1)] {
        for &k in from {
            let to: BTreeSet<usize> = seen[k].ties.iter().map(|t| t.to).collect();
            for to in to.into_iter().filter(|k| told.binary_search(k).is_err()) {
                *led.entry(to).or_default() += weight;
            }
        }
    }
    let mut more: Vec<usize> = led.keys().copied().filter(|&k| led[&k] >= 2).collect();
    more.sort_by_key(|&k| (!is_someone(&seen[k]), std::cmp::Reverse(led[&k])));
    more.truncate(TOLD);
    let found = in_parallel(more.len(), |i| ties.of(more[i]));
    for (&k, ties) in more.iter().zip(found) {
        seen[k].ties = ties;
    }
    told.append(&mut more);
    say(&format!("ties of {} kinds", told.len()));
    let few = kinds.few_from;
    let led = led_to(&seen, few);
    let is_wanted = |k: usize| {
        let name = seen[k].name.as_ref().map(|n| n.to_lowercase());
        name.is_some_and(|name| about.wanted.iter().any(|w| name.contains(w)))
    };
    let asked_for: Vec<usize> = (few..seen.len()).filter(|&k| is_wanted(k)).collect();
    let mut goals: Vec<Goal> = told
        .iter()
        .copied()
        .filter(|&k| k < few)
        .map(Goal::All)
        .collect();
    // Who is in a pool is worth a way, whatever is known about them.
    let pools: Vec<(usize, Pool)> = (pools(last).into_iter())
        .filter_map(|p| Some((p.kind(&kinds).filter(|&k| k < few)?, p)))
        .collect();
    say(&format!("{} pools", pools.len()));
    goals.extend(pools.iter().map(|p| Goal::All(p.0)));
    goals.sort_unstable_by_key(|g| g.kind());
    goals.dedup_by_key(|g| g.kind());
    let ones: BTreeSet<usize> = led.iter().chain(&asked_for).copied().collect();
    let ones = ones
        .into_iter()
        .filter(|&k| kinds.kinds[k].members.len() == 1);
    goals.extend(ones.map(Goal::One));
    let found = ways(looks, &kinds, about.base, &goals, &pools, name);
    for (goal, ways) in goals.iter().zip(found) {
        seen[goal.kind()].ways = ways;
    }
    let mut keep: BTreeSet<usize> = led.into_iter().chain(asked_for.iter().copied()).collect();
    if !about.wanted.is_empty() {
        let first: Vec<Way> = seen
            .iter()
            .filter_map(|k| k.ways.first().cloned())
            .collect();
        for (k, one) in alone(last, &kinds, about.base, &asked_for, &first) {
            keep.insert(k);
            (seen[k].fields, seen[k].size) = (one.fields, one.size);
            let way = one.way.filter(|_| seen[k].ways.is_empty());
            let way = way.map(|mut way| {
                let holds = holds(looks, &kinds, about.base, Goal::One(k), &mut way);
                say_classes(last, about.base, &mut way, name);
                holds.then_some(way)
            });
            seen[k].ways.extend(way.flatten());
        }
    }
    let kept = drop_unused(&mut seen, few, &keep);
    let led = seen.iter().filter(|k| !k.ways.is_empty()).count();
    say(&format!(
        "ways from the program to {led} of {} kinds",
        seen.len()
    ));
    let mut all: Vec<Vec<u64>> = kinds.kinds.into_iter().map(|k| k.members).collect();
    let members = kept.iter().map(|&k| std::mem::take(&mut all[k])).collect();

    let map = Map {
        schema: LIVING_WORLD_SCHEMA.into(),
        build: about.build,
        copied_by: about.copied_by,
        moments: if values.moments.is_empty() {
            about.moments
        } else {
            values.moments
        },
        megabytes: last.live_bytes() >> 20,
        societies,
        hubs,
        world,
        world_objects,
        kinds: seen,
    };
    Ok((map, members))
}

/// Kinds with few members that something leads to.
fn led_to(seen: &[KindSeen], few: usize) -> BTreeSet<usize> {
    let to = |kind: &KindSeen| -> Vec<usize> {
        let fields = kind.fields.iter().filter_map(|f| f.to);
        kind.ties.iter().map(|t| t.to).chain(fields).collect()
    };
    seen.iter().flat_map(to).filter(|&to| to >= few).collect()
}

/// Drops the kinds from `few` on that are not in `keep`. Returns the old places of the rest.
fn drop_unused(seen: &mut Vec<KindSeen>, few: usize, keep: &BTreeSet<usize>) -> Vec<usize> {
    let kept: Vec<usize> = (0..few.min(seen.len()))
        .chain(keep.iter().copied())
        .collect();
    let now: BTreeMap<usize, usize> = kept
        .iter()
        .enumerate()
        .map(|(new, &old)| (old, new))
        .collect();
    let all = std::mem::take(seen).into_iter().enumerate();
    seen.extend(
        all.filter(|(k, _)| now.contains_key(k))
            .map(|(_, kind)| kind),
    );
    for kind in seen {
        for tie in &mut kind.ties {
            tie.to = now[&tie.to];
        }
        for to in kind.fields.iter_mut().filter_map(|f| f.to.as_mut()) {
            *to = now[to];
        }
    }
    kept
}

/// Kinds that many others are tied to or that are tied to many others, and whose members
/// are alive: some of their values change.
fn hubs(kinds: &Kinds, values: &Values) -> Vec<usize> {
    let mut near: Vec<std::collections::BTreeSet<usize>> =
        vec![std::collections::BTreeSet::new(); kinds.kinds.len()];
    let good = |k: usize| {
        let kind = &kinds.kinds[k];
        kind.inside.is_none() && kind.members.len() >= 6
    };
    for (k, fields) in values.fields.iter().enumerate() {
        for f in fields {
            let leads = matches!(f.role, Role::Pointer | Role::List | Role::IdOf) && f.share > 0.5;
            if let Some(to) = f.to.filter(|&to| leads && to != k && good(k) && good(to)) {
                near[k].insert(to);
                near[to].insert(k);
            }
        }
    }
    let score = |k: usize| {
        let alive = values.fields[k]
            .iter()
            .filter(|f| f.changes > 0.0 && f.role != Role::Leftover)
            .count();
        near[k].len().min(30) + alive.min(30)
    };
    let mut order: Vec<usize> = (0..kinds.kinds.len())
        .filter(|&k| good(k) && score(k) > 3)
        .collect();
    order.sort_by_key(|&k| (std::cmp::Reverse(score(k)), k));
    order.truncate(TOLD);
    order
}

impl Map {
    /// What a kind is called here: its name, or its number.
    #[must_use]
    pub fn call(&self, k: usize) -> String {
        match self.kinds.get(k).and_then(|kind| kind.name.as_deref()) {
            Some(name) => format!("{name} (#{k})"),
            None => format!("#{k}"),
        }
    }

    /// Whether every place that the map speaks of is in it.
    ///
    /// # Errors
    /// When one is not, as in a file that was changed by hand.
    pub fn check(&self) -> Result<(), String> {
        let count = self.kinds.len();
        let leads = self.kinds.iter().flat_map(|kind| {
            let fields = kind.fields.iter().filter_map(|f| f.to);
            let ties = kind.ties.iter().map(|t| t.to);
            let steps = kind.ties.iter().flat_map(|t| t.path.iter().map(|s| s.kind));
            fields.chain(ties).chain(steps)
        });
        let mut told = self
            .societies
            .iter()
            .chain(&self.hubs)
            .chain(&self.world)
            .chain(&self.world_objects)
            .copied()
            .chain(leads);
        match told.find(|&k| k >= count) {
            Some(k) => Err(format!("it speaks of kind {k} and has only {count}")),
            None => Ok(()),
        }
    }

    /// Applies what is known today to a map that was made before: finds the kinds of the
    /// world if they are not told, and drops societies that are none.
    pub fn bring_up_to_date(&mut self) {
        let kinds = &self.kinds;
        self.societies
            .retain(|&k| is_someone(&kinds[k]) && is_society(k, &kinds[k].ties));
        if self.world.is_empty() && self.world_objects.is_empty() {
            [self.world, self.world_objects] = world(&self.kinds, WORLD);
        }
    }

    /// Counts alone: no names, texts, places or values.
    #[must_use]
    pub fn counts(&self) -> String {
        let kinds = self.kinds.iter().filter(|k| k.members > 0);
        let named = kinds.clone().filter(|k| k.name.is_some()).count();
        let tables = kinds.clone().filter(|k| k.table.is_some()).count();
        let fields = || self.kinds.iter().flat_map(|k| &k.fields);
        let with = |role: Role| fields().filter(|f| f.role == role).count();
        let mut out = format!(
            "{} MB, seen {} times over {:.0} s, by {}\n\
             {} kinds of things, {tables} with a table, {named} with a name, {} members\n\
             {} values, {} of them changed; {} pointers, {} lists, {} IDs, {} IDs of others\n",
            self.megabytes,
            self.moments.len(),
            self.moments.last().copied().unwrap_or(0.0),
            self.copied_by,
            kinds.clone().count(),
            kinds.map(|k| k.members).sum::<usize>(),
            fields().count(),
            fields().filter(|f| f.changes > 0.0).count(),
            with(Role::Pointer),
            with(Role::List),
            with(Role::Id),
            with(Role::IdOf),
        );
        let _ = writeln!(
            out,
            "{} kinds with members tied to each other both ways",
            self.societies.len()
        );
        let _ = writeln!(
            out,
            "{} kinds that seem to be the world, {} of them with a name",
            self.world.len(),
            (self.world.iter())
                .filter(|&&k| self.kinds[k].name.is_some())
                .count()
        );
        for &k in &self.societies {
            let kind = &self.kinds[k];
            let mut sorts: std::collections::BTreeMap<&str, usize> =
                std::collections::BTreeMap::new();
            for tie in kind.ties.iter().filter(|t| t.to == k) {
                *sorts.entry(sort(tie.sort)).or_default() += 1;
            }
            let _ = writeln!(out, "  {} members, sorts of ties: {sorts:?}", kind.members);
        }
        out
    }

    /// The map without anything that comes from the game: no names and no texts.
    #[must_use]
    pub fn without_names(mut self) -> Self {
        for kind in &mut self.kinds {
            kind.name = None;
            kind.label = None;
            for f in &mut kind.fields {
                f.texts.clear();
            }
            for step in kind.ways.iter_mut().flat_map(|w| &mut w.steps) {
                step.of = None;
            }
        }
        self
    }

    /// A page to read.
    #[must_use]
    pub fn summary(&self) -> String {
        let mut out = String::new();
        let kinds = self.kinds.iter().filter(|k| k.members > 0).count();
        let _ = writeln!(
            out,
            "{kinds} kinds of things in {} MB, seen {} times over {:.0} s",
            self.megabytes,
            self.moments.len(),
            self.moments.last().copied().unwrap_or(0.0)
        );
        if self.societies.is_empty() {
            let _ = writeln!(
                out,
                "\nNo kind has members that are tied to each other both ways."
            );
        } else {
            let _ = writeln!(
                out,
                "\nMembers tied to each other both ways, as people are:"
            );
            for &k in self.societies.iter().take(5) {
                self.describe(k, true, &mut out);
            }
        }
        for (kinds, title) in [
            (
                &self.world,
                "With an ID and a place in the world, and what those lead to:",
            ),
            (
                &self.world_objects,
                "The same among the objects of one large system, such as Unreal's:",
            ),
        ] {
            if !kinds.is_empty() {
                let _ = writeln!(out, "\n{title}");
            }
            for &k in kinds {
                self.describe(k, false, &mut out);
            }
        }
        let _ = writeln!(out, "\nTied to many other kinds, and alive:");
        for &k in self.hubs.iter().take(20) {
            self.describe(k, false, &mut out);
        }
        out
    }

    fn describe(&self, k: usize, ties: bool, out: &mut String) {
        let kind = &self.kinds[k];
        let alive = kind.fields.iter().filter(|f| f.changes > 0.0).count();
        let _ = writeln!(
            out,
            "  {}: {} of them, {:#x} bytes, {} values of which {alive} changed, {}",
            self.call(k),
            kind.members,
            kind.size,
            kind.fields.len(),
            if self.is_told(k) {
                format!("{} sorts of ties", kind.ties.len())
            } else {
                "ties not looked at".into()
            }
        );
        if ties {
            for tie in kind.ties.iter().filter(|t| t.mutual.is_some()) {
                let _ = writeln!(out, "    {}", self.tie(tie));
            }
        }
    }

    /// Whether the ties of a kind were looked at.
    fn is_told(&self, k: usize) -> bool {
        [
            &self.societies,
            &self.world,
            &self.world_objects,
            &self.hubs,
        ]
        .iter()
        .any(|told| told.contains(&k))
            || !self.kinds[k].ties.is_empty()
    }

    pub(super) fn tie(&self, tie: &Tie) -> String {
        let way: Vec<String> = tie
            .path
            .iter()
            .enumerate()
            .map(|(i, s)| {
                let list = if s.list { "[]" } else { "" };
                let of = if i == 0 {
                    String::new()
                } else {
                    format!(" of {}", self.call(s.kind))
                };
                format!("+{:#x}{list}{of}", s.offset)
            })
            .collect();
        let beside: Vec<String> = tie
            .beside
            .iter()
            .map(|b| {
                format!(
                    ", beside it at +{:#x} {} to {}",
                    b.offset, b.range.0, b.range.1
                )
            })
            .collect();
        format!(
            "{} {}: {} of them, {:.0}% have {:.1}, {:.1} share one ({}{})",
            sort(tie.sort),
            self.call(tie.to),
            tie.links,
            tie.have * 100.0,
            tie.each,
            tie.sharing,
            way.join(" > "),
            beside.concat()
        )
    }

    /// Everything about one kind.
    ///
    /// # Errors
    /// When the map has no such kind.
    pub fn card(&self, k: usize) -> Result<String, String> {
        let kind = self.kinds.get(k).ok_or("the map has no such kind")?;
        let mut out = String::new();
        self.describe(k, false, &mut out);
        // A person's home can be told by the house alone.
        let mut from = (self.kinds.iter().enumerate())
            .filter(|(other, _)| *other != k)
            .flat_map(|(other, seen)| seen.ties.iter().map(move |t| (other, t)))
            .filter(|(_, t)| t.to == k)
            .peekable();
        if from.peek().is_some() {
            out.push_str("  Tied to it:\n");
        }
        for (other, tie) in from {
            let _ = writeln!(out, "    {}: {}", self.call(other), self.tie(tie));
        }
        if !kind.ties.is_empty() {
            out.push_str("  Ties:\n");
            for tie in &kind.ties {
                let _ = writeln!(out, "    {}", self.tie(tie));
            }
        }
        if !kind.ways.is_empty() {
            out.push_str("  Ways from the program:\n");
            for way in &kind.ways {
                let _ = writeln!(out, "    {}", way.line());
            }
        }
        out.push_str("  Values:\n");
        for f in &kind.fields {
            let _ = writeln!(out, "  {}", self.value(f));
        }
        Ok(out)
    }

    /// A line about one value.
    pub(super) fn value(&self, f: &Field) -> String {
        let mut out = String::new();
        let _ = write!(out, "+{:#05x} {}", f.offset, role(f.role));
        if let Some(to) = f.to {
            let _ = write!(out, " {} ({:.0}%)", self.call(to), f.share * 100.0);
        }
        let _ = write!(out, ", {} different", f.distinct);
        if let Some((low, high)) = f.range {
            let _ = write!(out, ", {low} to {high}");
        }
        if !f.values.is_empty() {
            let _ = write!(out, ", {:?}", f.values);
        }
        if f.changes > 0.0 {
            let how = match f.change {
                Some(Change::Clock) => ", as a clock",
                Some(Change::Rises) => ", only up",
                Some(Change::Falls) => ", only down",
                Some(Change::Both) => ", up and down",
                None => "",
            };
            let _ = write!(out, ", {:.0}% changed{how}", f.changes * 100.0);
        }
        if !f.texts.is_empty() {
            let _ = write!(out, ", {:?}", f.texts);
        }
        out
    }
}

pub(super) const fn role(role: Role) -> &'static str {
    match role {
        Role::Table => "table",
        Role::Program => "place in the program",
        Role::Pointer => "points at",
        Role::Text => "text",
        Role::Own => "place in itself",
        Role::List => "list of",
        Role::Id => "its ID",
        Role::IdOf => "ID of",
        Role::State => "state",
        Role::Pair => "pair",
        Role::Decimal => "decimal",
        Role::Number => "number",
        Role::Letters => "letters",
        Role::Packed => "bits or hash",
        Role::Leftover => "leftover",
    }
}

pub(super) const fn sort(sort: Sort) -> &'static str {
    match sort {
        Sort::Partner => "partner",
        Sort::Mutual => "several, both ways",
        Sort::Up => "up, like a parent",
        Sort::Down => "down, like a child",
        Sort::Neighbour => "next in a row",
        Sort::OneSided => "one way only",
        Sort::BelongsTo => "belongs to",
        Sort::Own => "its own",
        Sort::Several => "several",
    }
}
