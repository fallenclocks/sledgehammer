//! Finds each kind of an old map again in a map of another version of the game.
//!
//! Names settle it where both programs have them. Otherwise a kind is known by the roles of
//! its values in their order, its size and how many members it has. What was found then tells
//! about the rest: kinds that lead to the same ones, and tables that stand next to each other
//! in the program, as the order in which a program is put together seldom changes.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use serde::{Deserialize, Serialize};

use super::map::{KindSeen, Map};
use super::memory::in_parallel;
use super::review::Decisions;
use super::tables::Pairs;
use super::values::{Field, Role};

/// Schema of [`Carried`].
pub const CARRIED_SCHEMA: &str = "sledgehammer.living-world-carry/1";
/// Fewest members of a kind that is looked for by its looks.
const FEWEST: usize = 12;
/// Kinds of the new map that are compared value by value.
const COMPARED: usize = 40;
/// Values of a kind that are compared.
const VALUES: usize = 256;
/// Lead over the second best that is needed in each round, the last one for all others.
const LEADS: [f64; 4] = [0.25, 0.12, 0.06, 0.03];
/// Fewest tables next to each other that tell whether an update kept their order.
const PAIRS: usize = 20;
/// Rounds in which what was found leads to more.
const ROUNDS: usize = 8;
/// Least likeness of a find.
const LIKE: f64 = 0.6;
/// Likeness that a find needs when only its rivals are gone.
const WELL: f64 = 0.8;
/// Lead that it needs before they are.
const CLOSE: f64 = 0.1;
/// Values in a row that moved as far, from which they are not doubted.
const TOGETHER: usize = 4;
/// Lead from which a find is sure.
pub const SURE: f64 = 0.3;

/// Where the kinds of an old map are in a new one.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Carried {
    /// Always [`CARRIED_SCHEMA`].
    pub schema: String,
    /// SHA-256 of the old program file.
    pub from: String,
    /// SHA-256 of the new program file.
    pub to: String,
    /// The kinds that were found again.
    pub kinds: Vec<KindMoved>,
    /// Kinds of the old map that were looked for and not found.
    pub lost: Vec<usize>,
}

/// How a kind was found again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum By {
    /// Somebody said so.
    Told,
    /// Both programs call it the same.
    Name,
    /// The two programs have the same functions in its table.
    Code,
    /// By its looks and what it leads to.
    Looks,
    /// All that lead to it in the old map and were found lead to this one in the same place.
    Led,
    /// It is the only one left of the types that share a class in the program, such as the
    /// player beside all other people.
    Rest,
}

/// A kind that was found again.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KindMoved {
    /// Its place in the old map.
    pub from: usize,
    /// Its place in the new map.
    pub to: usize,
    /// How it was found.
    pub by: By,
    /// How far ahead of the second best it is.
    pub lead: f64,
    /// Whether that is far enough to rely on it. Check the others by hand.
    pub sure: bool,
    /// Its values.
    pub fields: Vec<FieldMoved>,
}

/// A value of a kind that was found again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FieldMoved {
    /// Bytes from the start of the object in the old version.
    pub from: u32,
    /// The same in the new version.
    pub to: u32,
    /// It still does the same.
    pub same: bool,
}

impl KindMoved {
    /// Whether the value of the kind is surely the one it was, when the kind is: it still
    /// does the same, or the nearest ones on both sides that do moved exactly as far. Another
    /// world can make a value look different.
    #[must_use]
    pub fn kept(&self, field: &FieldMoved) -> bool {
        let far = |f: &FieldMoved| i64::from(f.to) - i64::from(f.from);
        let same = || self.fields.iter().filter(|f| f.same);
        let before = same().rfind(|f| f.from < field.from);
        let behind = same().find(|f| f.from > field.from);
        field.same
            || before.is_some_and(|f| far(f) == far(field))
                && behind.is_some_and(|f| far(f) == far(field))
    }
}

/// A place in the other map with how much speaks for it.
type Candidate = (f64, usize);

/// Finds the kinds of `old` in `new`.
#[must_use]
pub fn carry(old: &Map, new: &Map) -> Carried {
    carry_with(old, new, &Pairs::default())
}

/// The same, with tables of virtual functions of the old program that are known in the new one,
/// as [`super::tables::pair`] tells them.
#[must_use]
pub fn carry_with(old: &Map, new: &Map, tables: &Pairs) -> Carried {
    carry_scored(old, new, tables, &Decisions::default()).0
}

/// The same, with answers that count as facts.
#[must_use]
pub fn carry_told(old: &Map, new: &Map, tables: &Pairs, answers: &Decisions) -> Carried {
    carry_scored(old, new, tables, answers).0
}

/// The same with answers, and how well each kind of the old map that was looked for fits the
/// ones of the new map that are like it.
pub(super) fn carry_scored(
    old: &Map,
    new: &Map,
    tables: &Pairs,
    answers: &Decisions,
) -> (Carried, HashMap<usize, Vec<Candidate>>) {
    let (told, wrong) = (answers.told(), answers.wrong());
    let there: HashSet<usize> = told.values().copied().collect();
    let mut names = by_name(old, new);
    names.retain(|k, j| !told.contains_key(k) && !there.contains(j) && !wrong.contains(&(*k, *j)));
    names.extend(&told);
    // An answer adds to what is sure, and takes nothing from it that it does not speak of.
    let mut before: HashMap<usize, KindMoved> = HashMap::new();
    if !answers.kinds.is_empty() {
        let kinds = carry_with(old, new, tables).kinds.into_iter();
        let stays = |m: &KindMoved| {
            let spoken_of = told.contains_key(&m.from) || there.contains(&m.to);
            m.sure && !spoken_of && !wrong.contains(&(m.from, m.to))
        };
        before.extend(kinds.filter(stays).map(|m| (m.from, m)));
        names.extend(before.values().map(|m| (m.from, m.to)));
    }
    let mut named = names.clone();
    let known = Tables::new(old, new, &tables.there);
    known.add_single(&mut named);
    named.retain(|k, j| !wrong.contains(&(*k, *j)));
    let taken: HashSet<usize> = named.values().copied().collect();
    let (one, other) = (Side::new(old), Side::new(new));
    let looked_for: Vec<usize> = (one.known.iter().copied())
        .filter(|k| !named.contains_key(k))
        .collect();
    let open: Vec<usize> = (other.known.iter().copied())
        .filter(|k| !taken.contains(k))
        .collect();
    let candidates = in_parallel(looked_for.len(), |i| {
        let k = looked_for[i];
        let open: Vec<usize> = (open.iter().copied())
            .filter(|&j| !wrong.contains(&(k, j)))
            .collect();
        candidates(old, new, k, &open, &known)
    });

    let mut found: HashMap<usize, usize> = named.clone();
    let mut leads: HashMap<usize, f64> = HashMap::new();
    let mut order = Order::default();
    for need in LEADS {
        // Kinds that look alike are only told apart when each side likes the other best.
        let mut firsts: Vec<(f64, f64, usize, usize)> = Vec::new();
        let mut wanted: HashMap<usize, Vec<Candidate>> = HashMap::new();
        for (&k, all) in looked_for.iter().zip(&candidates) {
            let mut scores: Vec<Candidate> = all
                .iter()
                .map(|&(s, j)| (s + one.around(&other, &found, &order, k, j), j))
                .collect();
            for &(score, j) in &scores {
                wanted.entry(j).or_default().push((score, k));
            }
            scores.sort_by(|a, b| b.0.total_cmp(&a.0).then(a.1.cmp(&b.1)));
            if let Some(&(first, j)) = scores.first() {
                let second = scores.get(1).map_or(0.0, |s| s.0);
                firsts.push((first - second, first, k, j));
            }
        }
        let mut best: Vec<(f64, f64, usize, usize)> = (firsts.into_iter())
            .map(|(lead, score, k, j)| {
                let others = wanted[&j].iter().filter(|w| w.1 != k).map(|w| w.0);
                (lead.min(score - others.fold(0.0, f64::max)), score, k, j)
            })
            .collect();
        best.sort_by(|a, b| b.0.total_cmp(&a.0).then(a.2.cmp(&b.2)));
        found.clone_from(&named);
        leads.clear();
        let mut used = taken.clone();
        for (lead, score, k, j) in best {
            if lead >= need && score >= LIKE && used.insert(j) {
                found.insert(k, j);
                leads.insert(k, lead);
            }
        }
        // The first finds do not rest on the order, so they tell what it is worth.
        order = order.or(&one, &other, &found);
    }

    let mut sure: HashSet<usize> = (named.iter())
        .filter(|&(k, &j)| {
            let (one, other) = (&old.kinds[*k], &new.kinds[j]);
            let (small, large) = (one.size.min(other.size), one.size.max(other.size));
            let cut = one.table.is_some_and(|t| tables.unsure.contains(&t));
            // No update makes a thing several times as large.
            names.contains_key(k) || (!cut && large <= 3 * small)
        })
        .map(|n| *n.0)
        .collect();
    sure.extend(told.keys());
    sure.extend(leads.iter().filter(|l| *l.1 >= SURE).map(|l| *l.0));
    let led = follow(old, new, &mut found, &mut sure, &known, &wrong);
    let mut rest = the_rest(old, new, &found);
    rest.retain(|pair| !wrong.contains(pair));
    found.extend(rest.iter().copied());
    let scores: HashMap<usize, Vec<Candidate>> = (looked_for.iter().zip(&candidates))
        .map(|(&k, all)| {
            let all = all.iter();
            let score = |&(s, j): &Candidate| (s + one.around(&other, &found, &order, k, j), j);
            (k, all.map(score).collect())
        })
        .collect();
    let same_size = |k: usize, j: usize| old.kinds[k].size == new.kinds[j].size;
    let how = |k: usize| {
        if leads.contains_key(&k) {
            By::Looks
        } else if named.contains_key(&k) {
            By::Code
        } else {
            By::Led
        }
    };
    let agreed = Agreed::new(old, new, &found, tables, &how);
    sure.extend(by_numbers(old, new, &found));
    loop {
        let before = sure.len();
        agreed.confirm(&mut sure);
        left_over(&scores, &found, &leads, &same_size, &mut sure);
        if sure.len() == before {
            break;
        }
    }
    let mut pairs: Vec<(usize, usize)> = found.iter().map(|(&k, &j)| (k, j)).collect();
    pairs.sort_unstable();
    let kinds = in_parallel(pairs.len(), |i| {
        let (from, to) = pairs[i];
        let lead = leads.get(&from).copied();
        let (one, other) = (&old.kinds[from], &new.kinds[to]);
        let fields = pair_values(one, other, &found);
        if let Some(moved) = before.get(&from) {
            return KindMoved {
                fields,
                ..moved.clone()
            };
        }
        KindMoved {
            from,
            to,
            by: match lead {
                Some(_) => By::Looks,
                None if led.contains(&from) => By::Led,
                None if rest.contains(&(from, to)) => By::Rest,
                None if told.contains_key(&from) => By::Told,
                None if names.contains_key(&from) => By::Name,
                None => By::Code,
            },
            lead: lead.unwrap_or(1.0),
            sure: sure.contains(&from) && (lead.is_none() || starts(one, &fields)),
            fields,
        }
    });
    let lost = (one.known.iter().copied())
        .filter(|k| pairs.binary_search_by_key(k, |p| p.0).is_err())
        .collect();
    let carried = Carried {
        schema: CARRIED_SCHEMA.into(),
        from: old.build.clone(),
        to: new.build.clone(),
        kinds,
        lost,
    };
    (carried, scores)
}

/// Which tables of virtual functions of the old program are which in the new one.
struct Tables<'a> {
    there: &'a HashMap<u64, u64>,
    back: HashMap<u64, u64>,
    /// The kinds with each table, here and there. Types of a script can share one.
    kinds: [HashMap<u64, Vec<usize>>; 2],
}

impl<'a> Tables<'a> {
    fn new(old: &Map, new: &Map, there: &'a HashMap<u64, u64>) -> Self {
        let kinds = [old, new].map(|map| {
            let mut kinds: HashMap<u64, Vec<usize>> = HashMap::new();
            for (k, kind) in map.kinds.iter().enumerate() {
                if let Some(table) = kind.table {
                    kinds.entry(table).or_default().push(k);
                }
            }
            kinds
        });
        Self {
            there,
            back: there.iter().map(|(&a, &b)| (b, a)).collect(),
            kinds,
        }
    }

    /// Whether two tables are the same one, when that is known of either.
    fn agree(&self, here: Option<u64>, there: Option<u64>) -> Option<bool> {
        let to = here.and_then(|t| self.there.get(&t));
        let from = there.and_then(|t| self.back.get(&t));
        (to.is_some() || from.is_some()).then(|| to.is_some() && to.copied() == there)
    }

    /// Adds the kinds that are the only one with their table in both.
    fn add_single(&self, found: &mut HashMap<usize, usize>) {
        let mut taken: HashSet<usize> = found.values().copied().collect();
        for (from, to) in self.there {
            let kinds = (self.kinds[0].get(from), self.kinds[1].get(to));
            if let (Some([k]), Some([j])) = (kinds.0.map(Vec::as_slice), kinds.1.map(Vec::as_slice))
            {
                if !found.contains_key(k) && taken.insert(*j) {
                    found.insert(*k, *j);
                }
            }
        }
    }
}

/// Pairs the values of a kind found again. What a value leads to tells more than what it looks
/// like.
fn pair_values(one: &KindSeen, other: &KindSeen, found: &HashMap<usize, usize>) -> Vec<FieldMoved> {
    let leads_there = |a: &Field, b: &Field| match (a.to.and_then(|k| found.get(&k)), b.to) {
        (Some(&there), Some(to)) if there == to => 0.5,
        (Some(_), Some(_)) => -0.5,
        _ => 0.0,
    };
    let kept_size = one.size == other.size;
    let proof = |a: &Field, b: &Field| {
        leads_there(a, b) > 0.0 || a.range.is_some_and(|r| telling(r) && b.range == Some(r))
    };
    let more = |a: &Field, b: &Field| {
        let mut more = leads_there(a, b);
        if a.range.is_some_and(telling) && a.range == b.range {
            more += 0.5;
        }
        // An object of the same size mostly still has everything in its place.
        if kept_size && a.offset == b.offset {
            more += 0.5;
        }
        // The same decimal can look like a plain number in a world with few of them.
        if matches!(
            (a.role, b.role),
            (Role::Number, Role::Decimal) | (Role::Decimal, Role::Number)
        ) {
            more += 0.4;
        }
        more
    };
    let mut pairs = align(&one.fields, &other.fields, &more).1;
    if kept_size {
        // One that moved all the same needs more than a look that many have, or some beside it
        // that moved just as far, as when a new one took room that was left at the end.
        let at = |kind: &KindSeen, offset: u32| kind.fields.iter().position(|f| f.offset == offset);
        let far = |p: &FieldMoved| i64::from(p.to) - i64::from(p.from);
        let mut start = 0;
        while start < pairs.len() {
            let moved = far(&pairs[start]);
            let run = pairs[start..].iter().take_while(|p| far(p) == moved);
            let end = start + run.count();
            let alike = pairs[start..end].iter().filter(|p| p.same).count();
            if moved != 0 && alike < TOGETHER {
                for pair in &mut pairs[start..end] {
                    let (a, b) = (at(one, pair.from), at(other, pair.to));
                    let sure =
                        (a.zip(b)).is_some_and(|(a, b)| proof(&one.fields[a], &other.fields[b]));
                    pair.same &= sure;
                }
            }
            start = end;
        }
    }
    pairs
}

/// Whether a smallest and a largest number say something. Many values go from 0 to a small one.
fn telling((low, high): (f64, f64)) -> bool {
    [low, high]
        .iter()
        .any(|x| x.abs() >= 16.0 || x.fract() != 0.0)
}

/// Whether two kinds start with the same. An object looks much like the part of it that starts
/// a little further on. Then the tables, which both start with, do not match each other.
fn starts(kind: &KindSeen, fields: &[FieldMoved]) -> bool {
    kind.table.is_none() || fields.first().is_some_and(|f| (f.from, f.to) == (0, 0))
}

/// Adds the kinds that the ones found lead to in the same place in both maps, however much an
/// update changed them, and what those lead to. One is only added when no other place speaks
/// against it. Returns which they are.
///
/// Such a kind is as sure as one that always leads there, when it kept about its size.
fn follow(
    old: &Map,
    new: &Map,
    found: &mut HashMap<usize, usize>,
    sure: &mut HashSet<usize>,
    tables: &Tables<'_>,
    wrong: &HashSet<(usize, usize)>,
) -> HashSet<usize> {
    let (mut led, mut always) = (HashSet::new(), HashSet::new());
    let mut said: [BTreeMap<usize, BTreeSet<usize>>; 2] = Default::default();
    let mut ask: Vec<(usize, usize)> = found.iter().map(|(&k, &j)| (k, j)).collect();
    for _ in 0..ROUNDS {
        let told = in_parallel(ask.len(), |i| {
            let (one, other) = (&old.kinds[ask[i].0], &new.kinds[ask[i].1]);
            let (here, there) = (leads_to(one), leads_to(other));
            if here.is_empty() || there.is_empty() {
                return Vec::new();
            }
            let fields = pair_values(one, other, found);
            let sure = sure.contains(&ask[i].0) && starts(one, &fields);
            (fields.iter())
                .filter_map(|f| {
                    let (k, j) = (here.get(&f.from)?, there.get(&f.to)?);
                    Some((k.0, j.0, sure && k.1 && j.1))
                })
                .collect()
        });
        for (k, j, sure) in told.into_iter().flatten() {
            if sure {
                always.insert((k, j));
            }
            said[0].entry(k).or_default().insert(j);
            said[1].entry(j).or_default().insert(k);
        }
        let taken: HashSet<usize> = found.values().copied().collect();
        ask = (said[0].iter())
            .filter(|(k, to)| to.len() == 1 && !found.contains_key(k))
            .filter_map(|(&k, to)| Some((k, *to.first()?)))
            .filter(|&(k, j)| {
                let (one, other) = (&old.kinds[k], &new.kinds[j]);
                said[1][&j].len() == 1
                    && !wrong.contains(&(k, j))
                    && !taken.contains(&j)
                    && home(one) == home(other)
                    && tables.agree(one.table, other.table) != Some(false)
            })
            .collect();
        if ask.is_empty() {
            break;
        }
        found.extend(ask.iter().copied());
        led.extend(ask.iter().map(|a| a.0));
        let kept = |&&(k, j): &&(usize, usize)| {
            let (a, b) = (old.kinds[k].size, new.kinds[j].size);
            always.contains(&(k, j)) && 3 * a.abs_diff(b) < a.max(b)
        };
        sure.extend(ask.iter().filter(kept).map(|a| a.0));
    }
    led
}

/// What else makes a find sure: that all sure ones agree on it which lead to it, or that its
/// table shares more functions with this one than with any other. Neither had a say in finding
/// it by its looks.
struct Agreed {
    found: HashMap<usize, usize>,
    /// For each find those that every member of it leads to, in both maps.
    leads: Vec<(usize, Vec<usize>)>,
    by_table: Vec<usize>,
}

impl Agreed {
    fn new(
        old: &Map,
        new: &Map,
        found: &HashMap<usize, usize>,
        tables: &Pairs,
        by: &dyn Fn(usize) -> By,
    ) -> Self {
        let all: Vec<(usize, usize)> = found.iter().map(|(&k, &j)| (k, j)).collect();
        let leads: Vec<Vec<(usize, usize, bool)>> = in_parallel(all.len(), |i| {
            let (one, other) = (&old.kinds[all[i].0], &new.kinds[all[i].1]);
            let (here, there) = (leads_to(one), leads_to(other));
            if here.is_empty() || there.is_empty() {
                return Vec::new();
            }
            // Without what was found: a pair of values must not rest on what it is to prove.
            let fields = align(&one.fields, &other.fields, &|_, _| 0.0).1;
            if !starts(one, &fields) {
                return Vec::new();
            }
            (fields.iter())
                .filter_map(|f| {
                    let (k, j) = (here.get(&f.from)?, there.get(&f.to)?);
                    Some((k.0, j.0, k.1 && j.1))
                })
                .collect()
        });
        let back: HashMap<usize, usize> = all.iter().map(|&(k, j)| (j, k)).collect();
        let mut against: HashSet<usize> = HashSet::new();
        for (k, j, _) in leads.iter().flatten() {
            if found.get(k).is_some_and(|to| to != j) {
                against.insert(*k);
            }
            against.extend(back.get(j).filter(|from| *from != k));
        }
        let fits = |k: usize, j: usize| {
            let (a, b) = (old.kinds[k].size, new.kinds[j].size);
            // A table that was cut can be the wrong one. Another size speaks for that.
            let kept = by(k) != By::Code || a == b;
            found.get(&k) == Some(&j)
                && !against.contains(&k)
                && kept
                && 3 * a.abs_diff(b) < a.max(b)
        };
        let by_table = |&&(k, j): &&(usize, usize)| {
            let table = old.kinds[k].table.and_then(|t| tables.likely.get(&t));
            // Sister classes share the functions of their parent, and are led to from the same
            // place. Only the looks tell them apart.
            by(k) == By::Looks
                && table.is_some()
                && table.copied() == new.kinds[j].table
                && fits(k, j)
        };
        Self {
            by_table: all.iter().filter(by_table).map(|p| p.0).collect(),
            leads: (all.iter().zip(&leads))
                .map(|(p, to)| {
                    let to = to.iter().filter(|l| l.2 && fits(l.0, l.1));
                    (p.0, to.map(|l| l.0).collect())
                })
                .collect(),
            found: found.clone(),
        }
    }

    /// Adds the finds that this makes sure.
    fn confirm(&self, sure: &mut HashSet<usize>) {
        debug_assert!(sure.iter().all(|k| self.found.contains_key(k)));
        sure.extend(&self.by_table);
        loop {
            let before = sure.len();
            for (k, to) in &self.leads {
                if sure.contains(k) {
                    sure.extend(to);
                }
            }
            if sure.len() == before {
                break;
            }
        }
    }
}

/// Finds that hold the same smallest and largest numbers: what the game defines, such as
/// prices and speeds, stays the same in another save. No other kind may share nearly as many.
pub(super) fn by_numbers(old: &Map, new: &Map, found: &HashMap<usize, usize>) -> Vec<usize> {
    /// Values with the same smallest and largest number that are needed.
    const NUMBERS: usize = 3;
    /// How many more than with any other kind.
    const MORE: usize = 2;
    type Range = (u8, u64, u64);
    let ranges = |map: &Map| -> Vec<BTreeMap<Range, usize>> {
        let of = |kind: &KindSeen| {
            let mut all: BTreeMap<Range, usize> = BTreeMap::new();
            for f in kind.fields.iter().filter(|f| f.distinct >= 3) {
                if let Some((low, high)) = f.range.filter(|&r| telling(r)) {
                    let range = (f.width, low.to_bits(), high.to_bits());
                    *all.entry(range).or_default() += 1;
                }
            }
            all
        };
        map.kinds.iter().map(of).collect()
    };
    let (ours, theirs) = (ranges(old), ranges(new));
    let holders = |all: &[BTreeMap<Range, usize>]| {
        let mut holders: HashMap<Range, Vec<usize>> = HashMap::new();
        for (k, ranges) in all.iter().enumerate() {
            for range in ranges.keys() {
                holders.entry(*range).or_default().push(k);
            }
        }
        holders
    };
    let (here, there) = (holders(&ours), holders(&theirs));
    // How many numbers a kind shares with each of the other map.
    let shared = |mine: &BTreeMap<Range, usize>,
                  holders: &HashMap<Range, Vec<usize>>,
                  all: &[BTreeMap<Range, usize>]| {
        let mut shared: HashMap<usize, usize> = HashMap::new();
        for (range, times) in mine {
            for &other in holders.get(range).into_iter().flatten() {
                *shared.entry(other).or_default() += *times.min(&all[other][range]);
            }
        }
        shared
    };
    (found.iter())
        .filter(|&(&k, &j)| {
            let forth = shared(&ours[k], &there, &theirs);
            let same = forth.get(&j).copied().unwrap_or(0);
            if same < NUMBERS {
                return false;
            }
            let back = shared(&theirs[j], &here, &ours);
            let rivals =
                (forth.iter().filter(|s| *s.0 != j)).chain(back.iter().filter(|s| *s.0 != k));
            same >= MORE + rivals.map(|s| *s.1).max().unwrap_or(0)
        })
        .map(|f| *f.0)
        .collect()
}

/// Adds the finds that are far enough ahead once the ones are gone that surely belong elsewhere.
fn left_over(
    scores: &HashMap<usize, Vec<Candidate>>,
    found: &HashMap<usize, usize>,
    leads: &HashMap<usize, f64>,
    same_size: &dyn Fn(usize, usize) -> bool,
    sure: &mut HashSet<usize>,
) {
    let gone: HashSet<usize> = sure.iter().map(|k| found[k]).collect();
    let mut wanted: HashMap<usize, Vec<Candidate>> = HashMap::new();
    for (&k, all) in scores.iter().filter(|s| !sure.contains(s.0)) {
        for &(score, j) in all {
            wanted.entry(j).or_default().push((score, k));
        }
    }
    let ahead: Vec<usize> = (leads.iter())
        .filter(|&(k, &lead)| !sure.contains(k) && lead >= CLOSE && same_size(*k, found[k]))
        .map(|l| *l.0)
        .filter(|&k| {
            let j = found[&k];
            let of = |all: &[Candidate], me: usize| all.iter().find(|c| c.1 == me).map(|c| c.0);
            let Some(score) = of(&scores[&k], j) else {
                return false;
            };
            let here = scores[&k]
                .iter()
                .filter(|c| c.1 != j && !gone.contains(&c.1));
            let there = wanted[&j].iter().filter(|c| c.1 != k);
            let next = here.chain(there).map(|c| c.0).fold(0.0, f64::max);
            score >= WELL && score - next >= SURE
        })
        .collect();
    sure.extend(ahead);
}

/// What most members of a kind lead to, by the place in them, and whether all do.
fn leads_to(kind: &KindSeen) -> HashMap<u32, (usize, bool)> {
    let most = kind.fields.iter().filter(|f| f.share >= 0.5);
    most.filter_map(|f| Some((f.offset, (f.to?, f.share >= 1.0))))
        .collect()
}

/// Kinds that are the only one left on both sides of those with the same table, when another
/// of them was found.
fn the_rest(old: &Map, new: &Map, found: &HashMap<usize, usize>) -> Vec<(usize, usize)> {
    let left = |map: &Map, taken: &HashSet<usize>| {
        let mut left: HashMap<u64, Vec<usize>> = HashMap::new();
        for (k, kind) in map.kinds.iter().enumerate() {
            if let Some(table) = kind.table.filter(|_| !taken.contains(&k)) {
                left.entry(table).or_default().push(k);
            }
        }
        left
    };
    let ours = left(old, &found.keys().copied().collect());
    let theirs = left(new, &found.values().copied().collect());
    let mut tables: BTreeMap<u64, Option<u64>> = BTreeMap::new();
    for (&k, &j) in found {
        if let (Some(from), Some(to)) = (old.kinds[k].table, new.kinds[j].table) {
            let same = tables.entry(from).or_insert(Some(to));
            *same = same.filter(|&t| t == to);
        }
    }
    let one = |left: Option<&Vec<usize>>| left.filter(|l| l.len() == 1).map(|l| l[0]);
    (tables.iter())
        .filter_map(|(from, to)| Some((one(ours.get(from))?, one(theirs.get(&(*to)?))?)))
        .collect()
}

/// Kinds with a name that only one kind has in either map.
fn by_name(old: &Map, new: &Map) -> HashMap<usize, usize> {
    let names = |map: &Map| {
        let mut names: HashMap<String, Option<usize>> = HashMap::new();
        for (k, kind) in map.kinds.iter().enumerate() {
            if let Some(name) = &kind.name {
                names
                    .entry(name.clone())
                    .and_modify(|k| *k = None)
                    .or_insert(Some(k));
            }
        }
        names
    };
    let theirs = names(new);
    names(old)
        .into_iter()
        .filter_map(|(name, k)| Some((k?, (*theirs.get(&name)?)?)))
        .collect()
}

/// The kinds of `new` that look the most like `k`.
fn candidates(
    old: &Map,
    new: &Map,
    k: usize,
    open: &[usize],
    tables: &Tables<'_>,
) -> Vec<Candidate> {
    let kind = &old.kinds[k];
    let roles = roles(kind);
    let mut close: Vec<Candidate> = (open.iter().copied())
        .filter_map(|j| {
            let other = &new.kinds[j];
            let (a, b) = (kind.fields.len(), other.fields.len());
            let apart = kind.size.abs_diff(other.size);
            let same_table = tables.agree(kind.table, other.table);
            if same_table == Some(false) {
                return None;
            }
            if same_table.is_none()
                && (home(kind) != home(other)
                    || a.abs_diff(b) > 3.max(a.max(b) / 3)
                    || apart as f64 > (0.15 * kind.size as f64).max(32.0))
            {
                return None;
            }
            let theirs = self::roles(other);
            let same: usize = roles.iter().zip(theirs).map(|(&a, b)| a.min(b)).sum();
            let size = if apart == 0 { 0.0 } else { 0.1 };
            Some((
                same as f64 / a.max(b) as f64 - size - count_apart(kind, other),
                j,
            ))
        })
        .collect();
    close.sort_by(|a, b| b.0.total_cmp(&a.0).then(a.1.cmp(&b.1)));
    close.truncate(COMPARED);
    let society = old.societies.contains(&k);
    for (score, j) in &mut close {
        let other = &new.kinds[*j];
        *score = align(first(&kind.fields), first(&other.fields), &|_, _| 0.0).0
            - count_apart(kind, other);
        // Few kinds are tied to themselves both ways, so that says a lot.
        match (society, new.societies.contains(j)) {
            (true, true) => *score += 0.5,
            (false, false) => {}
            _ => *score -= 0.3,
        }
    }
    close
}

/// Whether a kind has a table, and whether that is in the program and not in a library. A
/// class does not move from one to the other.
fn home(kind: &KindSeen) -> Option<bool> {
    /// No program is larger, and libraries are loaded farther away.
    const LARGEST_PROGRAM: u64 = 2 << 30;
    kind.table.map(|t| t < LARGEST_PROGRAM)
}

fn first(fields: &[Field]) -> &[Field] {
    &fields[..fields.len().min(VALUES)]
}

/// A little for numbers of members that differ, as another world was loaded.
fn count_apart(a: &KindSeen, b: &KindSeen) -> f64 {
    0.03 * ((a.members + 1) as f64 / (b.members + 1) as f64).ln().abs()
}

/// How many values have each role.
fn roles(kind: &KindSeen) -> [usize; 16] {
    let mut out = [0; 16];
    for f in &kind.fields {
        out[f.role as usize] += 1;
    }
    out
}

/// How alike two values are.
fn alike(a: &Field, b: &Field) -> Option<f64> {
    if a.width != b.width {
        return None;
    }
    let mut score = match (a.role == b.role, a.width) {
        (true, _) => 1.0,
        (_, 4) => 0.25,
        _ => 0.3,
    };
    if a.change.is_some() && a.change == b.change {
        score += 0.2;
    }
    if a.role == Role::State && a.values == b.values && !a.values.is_empty() {
        score += 0.4;
    }
    Some(if a.offset == b.offset {
        score
    } else {
        score - 0.02
    })
}

/// The best way to pair two lists of values without changing their order, and how good it is
/// for each value. `more` is what else speaks for two values being the same.
fn align(a: &[Field], b: &[Field], more: &dyn Fn(&Field, &Field) -> f64) -> (f64, Vec<FieldMoved>) {
    let (n, m) = (a.len(), b.len());
    let mut best = vec![0.0_f64; (n + 1) * (m + 1)];
    let at = |i: usize, j: usize| i * (m + 1) + j;
    for i in 0..n {
        for j in 0..m {
            let pair =
                alike(&a[i], &b[j]).map_or(f64::MIN, |s| best[at(i, j)] + s + more(&a[i], &b[j]));
            best[at(i + 1, j + 1)] = pair.max(best[at(i, j + 1)]).max(best[at(i + 1, j)]);
        }
    }
    let (mut i, mut j, mut pairs) = (n, m, Vec::new());
    while i > 0 && j > 0 {
        let here = best[at(i, j)];
        if here == best[at(i, j - 1)] {
            j -= 1;
        } else if here == best[at(i - 1, j)] {
            i -= 1;
        } else {
            i -= 1;
            j -= 1;
            pairs.push(FieldMoved {
                from: a[i].offset,
                to: b[j].offset,
                same: a[i].role == b[j].role,
            });
        }
    }
    pairs.reverse();
    (best[at(n, m)] / n.max(m).max(1) as f64, pairs)
}

/// How much the order of the tables in the program tells: nothing when an update shuffled them,
/// as another build with link-time optimization can.
#[derive(Default)]
struct Order {
    /// From 0 to 1. The same distance to the next table as before tells something either way.
    known: Option<f64>,
}

impl Order {
    /// Measures it on what was found, once there is enough.
    fn or(self, here: &Side<'_>, there: &Side<'_>, found: &HashMap<usize, usize>) -> Self {
        if self.known.is_some() {
            return self;
        }
        let both: Vec<(u64, u64)> = (here.tables.iter())
            .filter_map(|&(table, k)| Some((table, there.map.kinds[*found.get(&k)?].table?)))
            .collect();
        let pairs = both.len().saturating_sub(1);
        if pairs < PAIRS {
            return self;
        }
        let ordered = both.windows(2).filter(|w| w[0].1 < w[1].1).count() as f64;
        Self {
            // Half of them are in order by chance.
            known: Some((2.0 * ordered / pairs as f64 - 1.0).max(0.0)),
        }
    }
}

/// What the kinds of one map have to do with each other.
struct Side<'a> {
    map: &'a Map,
    /// The kinds that can be told by their looks.
    known: Vec<usize>,
    /// For each kind, the kinds that lead to it, and those it leads to, with how.
    near: [Vec<Vec<(usize, u16)>>; 2],
    /// Kinds with a table in the order of the tables, and the place of each in it.
    tables: Vec<(u64, usize)>,
    place: BTreeMap<usize, usize>,
}

impl<'a> Side<'a> {
    fn new(map: &'a Map) -> Self {
        let count = map.kinds.len();
        let mut near = [vec![Vec::new(); count], vec![Vec::new(); count]];
        let mut link = |from: usize, to: usize, how: u16| {
            near[0][to].push((from, how));
            near[1][from].push((to, how));
        };
        for (k, kind) in map.kinds.iter().enumerate() {
            for f in &kind.fields {
                if let Some(to) = f.to.filter(|_| f.share >= 0.5) {
                    link(k, to, f.role as u16);
                }
            }
            for tie in &kind.ties {
                if let Some(record) = tie.path.get(1) {
                    link(k, record.kind, 100 + tie.sort as u16);
                }
            }
        }
        let known: Vec<usize> = (0..count)
            .filter(|&k| !map.kinds[k].fields.is_empty() && map.kinds[k].members >= FEWEST)
            .collect();
        let mut tables: Vec<(u64, usize)> = known
            .iter()
            .filter_map(|&k| Some((map.kinds[k].table?, k)))
            .collect();
        tables.sort_unstable();
        let place = tables.iter().enumerate().map(|(i, t)| (t.1, i)).collect();
        Self {
            map,
            known,
            near,
            tables,
            place,
        }
    }

    /// What the kinds found so far say about `k` here being `j` there.
    fn around(
        &self,
        there: &Self,
        found: &HashMap<usize, usize>,
        order: &Order,
        k: usize,
        j: usize,
    ) -> f64 {
        let (mut all, mut same) = (0, 0);
        for (mine, theirs) in self.near.iter().zip(&there.near) {
            let theirs: HashSet<&(usize, u16)> = theirs[j].iter().collect();
            for &(other, how) in &mine[k] {
                if let Some(&moved) = found.get(&other) {
                    all += 1;
                    same += usize::from(theirs.contains(&(moved, how)));
                }
            }
        }
        let near = if all == 0 {
            0.0
        } else {
            0.6 * same as f64 / all as f64
        };
        near + order
            .known
            .map_or(0.0, |o| self.in_order(there, found, o, k, j))
    }

    fn in_order(
        &self,
        there: &Self,
        found: &HashMap<usize, usize>,
        order: f64,
        k: usize,
        j: usize,
    ) -> f64 {
        let (Some(&at), Some(table)) = (self.place.get(&k), there.map.kinds[j].table) else {
            return 0.0;
        };
        // How far a table found near this one is from it, here and there.
        let apart = |&(theirs, other): &(u64, usize)| {
            let moved = there.map.kinds[*found.get(&other)?].table?;
            Some((
                theirs.abs_diff(self.tables[at].0),
                moved,
                moved.abs_diff(table),
            ))
        };
        let before = self.tables[at.saturating_sub(11)..at].iter().rev();
        let behind = self.tables[at + 1..].iter().take(11);
        let (low, high) = (
            before.clone().find_map(apart),
            behind.clone().find_map(apart),
        );
        if low.is_none() && high.is_none() {
            return 0.0;
        }
        let ordered = usize::from(low.is_none_or(|l| l.1 < table))
            + usize::from(high.is_none_or(|h| table < h.1));
        let next = [
            before.take(1).find_map(apart),
            behind.take(1).find_map(apart),
        ];
        let close = next.iter().flatten().filter(|n| n.0 == n.2).count();
        0.15 * order * ordered as f64 + 0.35 * close as f64
    }
}

impl Carried {
    /// A page to read.
    #[must_use]
    pub fn summary(&self, old: &Map, new: &Map) -> String {
        use std::fmt::Write as _;
        let sure = self.kinds.iter().filter(|k| k.sure).count();
        let mut out = format!(
            "{} of {} kinds found again, {sure} of them surely\n",
            self.kinds.len(),
            self.kinds.len() + self.lost.len()
        );
        // The labels had no say in what was found, so they can tell how much of it is right.
        let labels = |m: &&KindMoved| {
            let (one, other) = (&old.kinds[m.from].label, &new.kinds[m.to].label);
            Some((one.as_ref()?, other.as_ref()?))
        };
        let looks = || {
            self.kinds
                .iter()
                .filter(|m| !matches!(m.by, By::Name | By::Told))
        };
        for (which, sure) in [("sure", true), ("other", false)] {
            let known = looks().filter(|m| m.sure == sure);
            let known: Vec<_> = known.filter_map(|m| labels(&m)).collect();
            if !known.is_empty() {
                let same = known.iter().filter(|(a, b)| a == b).count();
                let _ = writeln!(
                    out,
                    "{same} of {} {which} finds without a name have the same label in both",
                    known.len()
                );
            }
        }
        let told: Vec<usize> = (old
            .societies
            .iter()
            .chain(&old.world)
            .chain(&old.world_objects)
            .chain(&old.hubs))
        .copied()
        .collect();
        for k in told {
            let Some(moved) = self.kinds.iter().find(|m| m.from == k) else {
                let _ = writeln!(out, "  {}: not found", old.call(k));
                continue;
            };
            let kept = moved.fields.iter().filter(|f| f.same).count();
            let _ = writeln!(
                out,
                "  {} is {} now, {}; {kept} of {} values found",
                old.call(k),
                new.call(moved.to),
                if moved.sure {
                    "surely"
                } else {
                    "to be checked"
                },
                old.kinds[k].fields.len()
            );
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_find_is_sure_when_its_rivals_belong_elsewhere() {
        // 1 looks like 11 and nearly as much like 12, which surely is 2.
        let scores = HashMap::from([
            (1, vec![(1.0, 11), (0.85, 12)]),
            (2, vec![(1.5, 12), (0.9, 11)]),
        ]);
        let found = HashMap::from([(1, 11), (2, 12)]);
        let ask = |lead: f64, sure: &[usize], same: bool| {
            let mut sure: HashSet<usize> = sure.iter().copied().collect();
            let leads = HashMap::from([(1, lead)]);
            left_over(&scores, &found, &leads, &|_, _| same, &mut sure);
            sure.contains(&1)
        };
        assert!(ask(0.1, &[2], true));
        assert!(!ask(0.1, &[], true));
        assert!(!ask(0.05, &[2], true));
        assert!(!ask(0.1, &[2], false));
    }

    #[test]
    fn what_sure_finds_lead_to_is_sure() {
        let agreed = Agreed {
            found: (1..=5).map(|k| (k, k)).collect(),
            leads: vec![(1, vec![2]), (2, vec![3]), (4, vec![5])],
            by_table: Vec::new(),
        };
        let mut sure = HashSet::from([1]);
        agreed.confirm(&mut sure);
        assert_eq!(sure, [1, 2, 3].into());
    }
}
