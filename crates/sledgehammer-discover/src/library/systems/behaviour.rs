//! What the things of the world do, for a game that names nothing.
//!
//! All of this only points somewhere. Two people who lead to each other can be married, or
//! fight each other.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use super::vocabulary::Vocabulary;
use super::{Known, Thing, Trust, Unknown};
use crate::library::words_of;
use crate::living::map::{KindSeen, Map};
use crate::living::ties::Sort;
use crate::living::values::{Change, Field, Role};

/// Fewest members of a kind that is told as unknown.
const FEWEST: usize = 6;
/// Different texts that have to speak of a system.
const TEXTS: usize = 2;
/// People who have to share something before it counts as theirs.
const SHARED: f64 = 3.0;
/// Values of an unknown kind that are told.
const VALUES: usize = 6;
/// Larger numbers are mostly bits of something else.
const SANE: f64 = 1e7;
/// Unknown kinds that are told.
const TOLD: usize = 60;

/// What the map tells without any name.
#[derive(Default)]
pub(super) struct Look {
    /// System, how sure, and what.
    pub(super) found: Vec<(&'static str, Trust, Thing)>,
    /// Kinds of the world without a name that says something.
    pub(super) rest: Vec<Unknown>,
}

/// Looks at every kind that no name explains.
pub(super) fn look(known: &Known, list: &Vocabulary) -> Look {
    let Some(map) = &known.map else {
        return Look::default();
    };
    let explained: Vec<bool> = (0..map.kinds.len())
        .map(|k| {
            known
                .name_of(k)
                .is_some_and(|name| says_something(name, list))
        })
        .collect();
    let mut out = Look::default();
    for &k in &map.societies {
        people(known, map, k, &explained, &mut out);
    }
    for (k, kind) in map.kinds.iter().enumerate().filter(|(k, _)| !explained[*k]) {
        clock(known, k, kind, &mut out);
        texts(known, list, k, kind, &mut out);
    }
    let world = (map.societies.iter())
        .chain(&map.world)
        .chain(&map.world_objects)
        .chain(&map.hubs);
    let mut seen = BTreeSet::new();
    for &k in world.filter(|&&k| !explained[k] && map.kinds[k].members >= FEWEST) {
        if out.rest.len() < TOLD && seen.insert(k) {
            out.rest.push(Unknown {
                kind: k,
                class: known.name_of(k).map(str::to_owned),
                members: map.kinds[k].members,
                looks: looks(map, k),
            });
        }
    }
    out
}

/// Whether a name has a word that is not in every program.
fn says_something(name: &str, list: &Vocabulary) -> bool {
    let words = words_of(name.rsplit("::").next().unwrap_or(name));
    !list.hits(&words).is_empty() || words.iter().any(|w| !list.is_common(w))
}

fn thing(known: &Known, k: usize, why: String) -> Thing {
    let kind = known.map.as_ref().map(|m| &m.kinds[k]);
    Thing {
        class: known.name_of(k).map(str::to_owned),
        kind: Some(k),
        members: kind.map_or(0, |k| k.members),
        places: 0,
        shown: false,
        why: Some(why),
    }
}

/// What ties between the members of a society can mean.
fn people(known: &Known, map: &Map, k: usize, explained: &[bool], out: &mut Look) {
    let ties = &map.kinds[k].ties;
    let own = |sorts: &[Sort]| {
        let all = ties.iter().filter(|t| t.to == k && sorts.contains(&t.sort));
        all.map(|t| t.links).sum::<usize>()
    };
    let pairs = own(&[Sort::Partner]);
    let friends = own(&[Sort::Mutual]);
    let families = own(&[Sort::Up, Sort::Down]);
    let moves = map.kinds[k]
        .fields
        .iter()
        .any(|f| f.role == Role::Decimal && f.changes > 0.0);
    // Pairs and parents in one kind are what people have. One of the two alone is common.
    let both = pairs > 0 && families > 0;
    let trust = if both { Trust::Likely } else { Trust::Hint };
    let mut add = |system, trust, k, why| out.found.push((system, trust, thing(known, k, why)));
    if !explained[k] {
        let walk = if moves { ", and some of them move" } else { "" };
        add(
            "residents",
            trust,
            k,
            format!("its members are tied to each other both ways{walk}"),
        );
    }
    if pairs > 0 {
        let why = format!("{pairs} members have one other each that points back, as spouses do");
        add("relationships", trust, k, why);
    } else if friends > 0 {
        let why = format!("{friends} ties between members stand both ways, as with friends");
        add("relationships", Trust::Hint, k, why);
    }
    if families > 0 {
        let why = format!("{families} ties go to one who has several, as with parents");
        add("family", trust, k, why);
    }
    for tie in ties.iter().filter(|t| t.path.len() > 1) {
        // Ties to a part of oneself have no number that means something between two.
        let number = tie.beside.iter().any(|b| b.distinct >= 5);
        if tie.to == k && number && tie.each > 1.0 {
            let why = "each tie between two members has a number beside it, as opinions do";
            add("reputation", Trust::Hint, k, why.into());
            break;
        }
    }
    let mut told = BTreeSet::new();
    for tie in ties.iter().filter(|t| t.to != k && !explained[t.to]) {
        let to = &map.kinds[tie.to];
        // One number can be the ID in two kinds. Which it is stays open.
        let step = tie.path.last();
        let same = ties
            .iter()
            .filter(|t| t.to != tie.to && t.path.last() == step);
        let same: BTreeSet<usize> = same.map(|t| t.to).collect();
        let shared = tie.sort == Sort::BelongsTo && tie.sharing >= SHARED && to.members >= 2;
        if !shared || !told.insert(tie.to) {
            continue;
        }
        let other = match same.first() {
            Some(other) => format!(" (or it is {}, which fits as well)", map.call(*other)),
            None => String::new(),
        };
        let many = format!(
            "about {:.0} people of #{k} share one of these{other}",
            tie.sharing
        );
        if crate::living::world::has_position(to) {
            add(
                "places",
                Trust::Hint,
                tie.to,
                format!("{many}, and it has a place in the world"),
            );
        } else {
            add(
                "factions",
                Trust::Hint,
                tie.to,
                format!("{many}, as with groups"),
            );
        }
    }
}

/// An hour with its minute behind it, of which there is one.
fn clock(known: &Known, k: usize, kind: &KindSeen, out: &mut Look) {
    if kind.members != 1 {
        return;
    }
    let whole = |f: &Field| {
        let number = matches!(f.role, Role::Number | Role::State | Role::Id);
        f.range.filter(|r| number && r.0 >= 0.0)
    };
    for pair in kind.fields.windows(2) {
        let (Some(hour), Some(minute)) = (whole(&pair[0]), whole(&pair[1])) else {
            continue;
        };
        let near = pair[0].offset + u32::from(pair[0].width) == pair[1].offset;
        let ran = pair[1].changes > 0.0 && pair[1].change != Some(Change::Falls);
        if near && ran && (1.0..24.0).contains(&hour.1) && minute.1 < 60.0 {
            let at = pair[0].offset;
            let why = format!("two numbers at +0x{at:X} look like an hour and a minute that runs");
            out.found.push(("time", Trust::Hint, thing(known, k, why)));
            return;
        }
    }
}

/// What the texts of a kind are names of.
fn texts(known: &Known, list: &Vocabulary, k: usize, kind: &KindSeen, out: &mut Look) {
    let mut of: BTreeMap<usize, BTreeSet<&str>> = BTreeMap::new();
    for text in kind.fields.iter().flat_map(|f| &f.texts) {
        for system in list.text_hits(text) {
            of.entry(system).or_default().insert(text);
        }
    }
    // A word such as `guard` fits several systems. The one that explains most of the texts is it.
    let most = of.values().map(BTreeSet::len).max().unwrap_or(0);
    if most < TEXTS {
        return;
    }
    let best: Vec<_> = of
        .into_iter()
        .filter(|(_, texts)| texts.len() == most)
        .collect();
    for (system, texts) in best.iter().take(2) {
        let texts: Vec<_> = texts.iter().take(3).map(|t| format!("\"{t}\"")).collect();
        let why = format!("its texts, such as {}", texts.join(", "));
        let Some(id) = ID.iter().find(|id| **id == list.systems[*system].id) else {
            continue;
        };
        out.found.push((id, Trust::Hint, thing(known, k, why)));
    }
}

/// Systems that texts can point to. What a text says is no sign of the others.
const ID: [&str; 19] = [
    "combat",
    "companions",
    "crafting",
    "crime",
    "effects",
    "factions",
    "family",
    "food",
    "housing",
    "inventory",
    "jobs",
    "magic",
    "monsters",
    "places",
    "quests",
    "skills",
    "stats",
    "vehicles",
    "weather",
];

/// A few words about a kind, for somebody who has to say what it is.
fn looks(map: &Map, k: usize) -> String {
    let kind = &map.kinds[k];
    let mut out = String::new();
    let mut part = |text: String| {
        let _ = write!(out, "{}{text}", if out.is_empty() { "" } else { "; " });
    };
    if map.societies.contains(&k) {
        part("tied to each other both ways".into());
    }
    if crate::living::world::has_position(kind) {
        part("has a place in the world".into());
    }
    let texts: BTreeSet<&str> = kind
        .fields
        .iter()
        .flat_map(|f| &f.texts)
        .map(String::as_str)
        .collect();
    if !texts.is_empty() {
        let some: Vec<String> = texts.iter().take(3).map(|t| format!("\"{t}\"")).collect();
        part(format!("texts such as {}", some.join(", ")));
    }
    let number = |f: &&Field| matches!(f.role, Role::Decimal | Role::Number | Role::State);
    let mut numbers: Vec<&Field> = kind.fields.iter().filter(number).collect();
    numbers.sort_by(|a, b| {
        b.changes
            .total_cmp(&a.changes)
            .then(a.offset.cmp(&b.offset))
    });
    let numbers: Vec<String> = (numbers.iter())
        .filter_map(|f| {
            let (low, high) = f.range?;
            let changed = if f.changes > 0.0 { ", changes" } else { "" };
            (low < high && -low.min(-high) < SANE)
                .then(|| format!("+0x{:X} from {low} to {high}{changed}", f.offset))
        })
        .take(VALUES)
        .collect();
    if !numbers.is_empty() {
        part(format!("numbers {}", numbers.join(", ")));
    }
    let to: BTreeSet<usize> = kind
        .ties
        .iter()
        .map(|t| t.to)
        .filter(|&to| to != k)
        .collect();
    if !to.is_empty() {
        let to: Vec<String> = to.iter().take(5).map(|&k| map.call(k)).collect();
        part(format!("tied to {}", to.join(", ")));
    }
    if out.is_empty() {
        out.push_str("nothing that tells more");
    }
    out
}
