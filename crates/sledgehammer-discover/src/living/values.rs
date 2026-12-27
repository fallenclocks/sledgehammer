//! What each value of a kind is, from its values over all members and over time.

use std::collections::{BTreeMap, HashMap, HashSet};

use serde::{Deserialize, Serialize};

use super::kinds::{percentile, spread, Kinds, List, ListForm, FITS};
use super::memory::{in_parallel, Moment, Place, Rows};
use super::watch::{Looks, Seen};

/// Fewest members for a kind to be looked at, with and without a table.
const FEWEST: (usize, usize) = (6, 12);
/// Numbers of a field that are looked up among the IDs.
const LOOKED_UP: usize = 200;
/// How unlikely it has to be that a field matches IDs by chance, as a natural logarithm.
const SURPRISE: f64 = 12.0;
/// Fields of one kind that can be its ID.
const MOST_IDS: usize = 4;
/// Above this a number is a hash, a decimal number or a set of bits.
const SMALL: u64 = 1 << 30;

/// What a value is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// The address of a table of virtual functions.
    Table,
    /// An address of the program's code or data.
    Program,
    /// The address of something the game made.
    Pointer,
    /// The address of a text.
    Text,
    /// A pointer to a place in the object itself: a short text or an empty list.
    Own,
    /// A list.
    List,
    /// A number that tells the members apart.
    Id,
    /// The ID of a member of some kind.
    IdOf,
    /// One of a few values.
    State,
    /// Two 16-bit numbers, such as a place on a map.
    Pair,
    /// A decimal number.
    Decimal,
    /// A whole number.
    Number,
    /// Letters in the object itself.
    Letters,
    /// Bits, a hash or something else that is no plain number.
    Packed,
    /// Bytes that nobody set.
    Leftover,
}

/// How a number changes over time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Change {
    /// By the same amount for all: time itself.
    Clock,
    /// It only rose.
    Rises,
    /// It only fell.
    Falls,
    /// It rose and fell.
    Both,
}

/// One value that every member of a kind has.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Field {
    /// Bytes from the start of the object.
    pub offset: u32,
    /// Bytes of the value.
    pub width: u8,
    /// What it is.
    pub role: Role,
    /// The kind it leads to, as a place in the list of kinds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<usize>,
    /// Part of the values that lead to that kind.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub share: f64,
    /// For the ID of something: where that kind keeps its ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to_offset: Option<u32>,
    /// Different values among the members looked at.
    pub distinct: usize,
    /// Members that have a value here, for pointers and lists.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filled: Option<usize>,
    /// Part of the members whose value changed.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub changes: f64,
    /// How it changed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change: Option<Change>,
    /// Smallest and largest value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub range: Option<(f64, f64)>,
    /// The values of a [`Role::State`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub values: Vec<i64>,
    /// Some of the texts.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub texts: Vec<String>,
    /// Bytes of an element of a list, 0 when not known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step: Option<usize>,
}

fn is_zero(x: &f64) -> bool {
    *x == 0.0
}

impl Field {
    const fn new(offset: usize, width: u8, role: Role) -> Self {
        Self {
            offset: offset as u32,
            width,
            role,
            to: None,
            share: 0.0,
            to_offset: None,
            distinct: 0,
            filled: None,
            changes: 0.0,
            change: None,
            range: None,
            values: Vec::new(),
            texts: Vec::new(),
            step: None,
        }
    }
}

/// Where a kind keeps an ID, and how wide it is.
pub(super) type IdField = (u32, u8);

/// A numbering: the IDs of a kind, or of several that share one.
pub(super) struct Numbering {
    pub(super) field: IdField,
    pub(super) kinds: Vec<usize>,
    /// Each ID with the kind that has it, sorted.
    pub(super) ids: Vec<(u64, u32)>,
}

impl Numbering {
    pub(super) fn owner(&self, id: u64) -> Option<u32> {
        let i = self.ids.partition_point(|x| x.0 < id);
        self.ids.get(i).filter(|x| x.0 == id).map(|x| x.1)
    }
}

/// The kind that numbers are IDs of.
#[derive(Debug, Clone)]
pub(super) struct Link {
    pub(super) numbering: usize,
    pub(super) to: usize,
    pub(super) share: f64,
}

/// The values of all kinds.
pub struct Values {
    /// One list of values for each kind; empty for those not looked at.
    pub fields: Vec<Vec<Field>>,
    /// Where each kind keeps its IDs.
    pub(super) ids: Vec<Vec<IdField>>,
    pub(super) numberings: Vec<Numbering>,
    /// For a running game, seconds from the first time its members were read to each.
    pub(super) moments: Vec<f64>,
}

/// Some members of a kind.
struct Sample {
    /// As they are now.
    now: Rows,
    /// Rows of `now` that are members.
    lasting: Vec<usize>,
    /// Members in every moment: the same ones, or fewer when a running game has too many
    /// kinds to keep as much of each.
    watched: Vec<Rows>,
    /// Rows of `watched` that were the same thing all along.
    steady: Vec<usize>,
    /// `watched` has the members of `now`.
    is_same: bool,
}

impl Sample {
    fn new(seen: &Seen<'_, '_>, kinds: &Kinds, k: usize) -> Self {
        let kind = &kinds.kinds[k];
        let watched = seen.rows(kinds, k);
        let is_one =
            |rows: &Rows, i: usize| rows.read[i] && kind.table.is_none_or(|t| rows.word(i, 0) == t);
        let last = watched.last().expect("at least one moment");
        let present =
            |rows: &Rows| -> Vec<usize> { (0..rows.len()).filter(|&i| is_one(rows, i)).collect() };
        let mut steady: Vec<usize> = (0..last.len())
            .filter(|&i| watched.iter().all(|r| is_one(r, i)))
            .collect();
        if steady.len() < 4 {
            steady = present(last);
        }
        let more = seen.more(kinds, k, last.len());
        let is_same = more.is_none();
        let now = more.unwrap_or_else(|| last.clone());
        let lasting = if is_same {
            steady.clone()
        } else {
            present(&now)
        };
        Self {
            now,
            lasting,
            watched,
            steady,
            is_same,
        }
    }

    /// The value of a member now.
    fn value(&self, i: usize, field: IdField) -> u64 {
        value(&self.now, self.lasting[i], field)
    }

    /// The value of a watched member at a moment.
    fn value_at(&self, t: usize, i: usize, field: IdField) -> u64 {
        value(&self.watched[t], self.steady[i], field)
    }
}

fn value(rows: &Rows, i: usize, (at, width): IdField) -> u64 {
    if width == 8 {
        rows.word(i, at as usize)
    } else {
        u64::from(rows.half(i, at as usize))
    }
}

/// Different values.
fn count_distinct(values: impl IntoIterator<Item = u64>) -> usize {
    values.into_iter().collect::<HashSet<_>>().len()
}

/// The numbers without the few that are far larger than the rest, which belong to members
/// that are something else.
fn without_strays(mut ids: Vec<u64>) -> Vec<u64> {
    if let Some(high) = percentile(&mut ids, 0.97) {
        ids.retain(|&v| v <= high.saturating_mul(4).saturating_add(16));
    }
    ids.sort_unstable();
    ids.dedup();
    ids
}

/// Whether the numbers look drawn at random over all their bits, as hashes do. Decimal
/// numbers and addresses share their upper bits.
fn is_random(values: &[u64], width: u8) -> bool {
    let shift = u32::from(width) * 8 - 8;
    let tops = count_distinct(values.iter().map(|v| v >> shift & 0xFF));
    values.len() >= 32 && tops >= 64.min(values.len() / 3)
}

impl Values {
    /// Looks at the values of every kind. The kinds were found in the last copy, or in the
    /// running game.
    ///
    /// # Panics
    /// When there is no copy.
    #[must_use]
    pub fn read(looks: &Looks<'_, '_>, kinds: &Kinds) -> Self {
        let last = looks.last().expect("at least one moment");
        let mut chosen: Vec<usize> = (0..kinds.kinds.len())
            .filter(|&k| {
                let kind = &kinds.kinds[k];
                let fewest = if kind.table.is_some() {
                    FEWEST.0
                } else {
                    FEWEST.1
                };
                kind.members.len() >= fewest && kind.size >= 16
            })
            .collect();
        chosen.sort_by_key(|&k| std::cmp::Reverse(kinds.kinds[k].members.len()));

        let (seen, moments) = Seen::new(looks, kinds, &chosen);
        let found = in_parallel(chosen.len(), |i| ids(last, &seen, kinds, chosen[i]));
        let mut ids = vec![Vec::new(); kinds.kinds.len()];
        let mut sets = Vec::new();
        for (&k, found) in chosen.iter().zip(found) {
            for (field, values) in found {
                ids[k].push(field);
                sets.push((field, k, values));
            }
        }
        let numberings = join_numberings(kinds, sets);
        let mut values = Self {
            fields: vec![Vec::new(); kinds.kinds.len()],
            ids,
            numberings,
            moments,
        };
        let index = Index::new(&values.numberings);
        let fields = in_parallel(chosen.len(), |i| {
            Reader {
                now: last,
                seen: &seen,
                kinds,
                values: &values,
                index: &index,
                k: chosen[i],
            }
            .fields()
        });
        for (k, fields) in chosen.into_iter().zip(fields) {
            values.fields[k] = fields;
        }
        values
    }
}

/// Fields that tell the members of a kind apart and stay with them, with the IDs of all
/// members.
fn ids(
    moment: &Moment<'_>,
    seen: &Seen<'_, '_>,
    kinds: &Kinds,
    k: usize,
) -> Vec<(IdField, Vec<u64>)> {
    let sample = Sample::new(seen, kinds, k);
    let n = sample.lasting.len();
    if n < 6 {
        return Vec::new();
    }
    let size = kinds.kinds[k].size / 8 * 8;
    let mut fields = Vec::new();
    for at in (0..size).step_by(4) {
        let widths: &[u8] = if at % 8 == 0 { &[4, 8] } else { &[4] };
        for &width in widths {
            let field = (at as u32, width);
            let values: Vec<u64> = (0..n).map(|i| sample.value(i, field)).collect();
            let small: Vec<u64> = values.iter().copied().filter(|&v| v < SMALL).collect();
            let plain = width == 4
                && small.len() as f64 >= FITS * n as f64
                && small.iter().max().is_some_and(|&m| m >= n as u64 - 1);
            let hashes = small.len() * 20 <= n && is_random(&values, width);
            if !plain && !hashes {
                continue;
            }
            let distinct = count_distinct(if plain { small } else { values.clone() }) as f64;
            let enough = if n >= 200 { FITS } else { 0.99 };
            if distinct < enough * n as f64 {
                continue;
            }
            // Not a part of a pointer. A small number and what is left over behind it can
            // be an address by chance, but seldom one where an object can start.
            let whole = at / 8 * 8;
            let pointers = (0..n)
                .filter(|&i| {
                    let word = sample.now.word(sample.lasting[i], whole);
                    moment.place(word).is_somewhere() && (hashes || word.is_multiple_of(8))
                })
                .count();
            if 10 * pointers > 3 * n || at % 8 == 4 && 50 * pointers > n {
                continue;
            }
            let (watched, last) = (sample.steady.len(), sample.watched.len() - 1);
            let same = (0..last)
                .map(|t| {
                    (0..watched)
                        .filter(|&i| {
                            sample.value_at(t, i, field) == sample.value_at(last, i, field)
                        })
                        .count()
                })
                .sum::<usize>() as f64
                / (last.max(1) * watched.max(1)) as f64;
            let steady = if last == 0 { 1.0 } else { same };
            if steady >= 0.55 {
                fields.push((steady, field));
            }
        }
    }
    let best = fields.iter().map(|f| f.0).fold(0.0, f64::max);
    fields.retain(|f| f.0 >= best - 0.03 || f.0 >= 0.97);
    // An 8-byte ID has two halves that tell the members apart as well.
    let wide: Vec<u32> = fields
        .iter()
        .filter(|f| f.1 .1 == 8)
        .map(|f| f.1 .0)
        .collect();
    fields.retain(|(_, (at, width))| *width == 8 || !wide.contains(&(at / 8 * 8)));
    fields.truncate(MOST_IDS);
    fields
        .into_iter()
        .filter_map(|(_, field)| {
            let at: Vec<u64> = (kinds.kinds[k].members.iter())
                .map(|m| m + u64::from(field.0))
                .collect();
            let rows = moment.gather(&at, usize::from(field.1));
            let all: Vec<u64> = (0..rows.len())
                .filter(|&i| rows.read[i])
                .map(|i| value(&rows, i, (0, field.1)))
                .collect();
            let hashes = all.iter().filter(|&&v| v >= SMALL).count() * 2 > all.len();
            let all: Vec<u64> = all.into_iter().filter(|&v| hashes || v < SMALL).collect();
            let count = all.len();
            let ids = without_strays(all);
            // It looked different for each member in the sample only.
            (ids.len() as f64 >= 0.93 * count as f64).then_some((field, ids))
        })
        .collect()
}

/// Kinds with a table that keep their IDs at the same place and never use one twice share
/// one numbering, as the classes that extend another do.
fn join_numberings(kinds: &Kinds, sets: Vec<(IdField, usize, Vec<u64>)>) -> Vec<Numbering> {
    let mut by_field: BTreeMap<IdField, Vec<(usize, Vec<u64>)>> = BTreeMap::new();
    for (field, k, ids) in sets {
        by_field.entry(field).or_default().push((k, ids));
    }
    let groups: Vec<_> = by_field.into_iter().collect();
    let joined = in_parallel(groups.len(), |i| {
        let (field, sets) = &groups[i];
        let mut order: Vec<&(usize, Vec<u64>)> = sets.iter().collect();
        order.sort_by_key(|(k, ids)| {
            (
                kinds.kinds[*k].table.is_none(),
                std::cmp::Reverse(ids.len()),
                *k,
            )
        });
        let mut out: Vec<(Vec<usize>, HashMap<u64, u32>)> = Vec::new();
        for (k, ids) in order {
            let classed = kinds.kinds[*k].table.is_some();
            let home = out.iter_mut().find(|(others, known)| {
                classed
                    && kinds.kinds[others[0]].table.is_some()
                    && !ids.iter().any(|id| known.contains_key(id))
            });
            let entries = ids.iter().map(|&id| (id, *k as u32));
            match home {
                Some((others, known)) => {
                    others.push(*k);
                    known.extend(entries);
                }
                None => out.push((vec![*k], entries.collect())),
            }
        }
        out.into_iter()
            .filter(|(_, ids)| ids.len() >= 8)
            .map(|(kinds, ids)| {
                let mut ids: Vec<(u64, u32)> = ids.into_iter().collect();
                ids.sort_unstable();
                Numbering {
                    field: *field,
                    kinds,
                    ids,
                }
            })
            .collect::<Vec<_>>()
    });
    joined.into_iter().flatten().collect()
}

/// The numberings that have a certain ID.
pub(super) struct Index(HashMap<u64, Vec<u32>>);

impl Index {
    pub(super) fn new(numberings: &[Numbering]) -> Self {
        let mut index: HashMap<u64, Vec<u32>> = HashMap::new();
        for (n, numbering) in numberings.iter().enumerate() {
            for &(id, _) in &numbering.ids {
                index.entry(id).or_default().push(n as u32);
            }
        }
        Self(index)
    }

    /// The kind that `values` are IDs of, if that cannot be chance. `own` is the numbering
    /// field that the values come from.
    pub(super) fn link(
        &self,
        numberings: &[Numbering],
        values: impl IntoIterator<Item = u64>,
        own: Option<(usize, IdField)>,
    ) -> Option<Link> {
        let mut looked: Vec<u64> = values
            .into_iter()
            .filter(|&v| v > 0 && v != u64::from(u32::MAX))
            .collect();
        looked.sort_unstable();
        looked.dedup();
        if looked.len() > 50 {
            let hashes = looked.iter().filter(|&&v| v >= SMALL).count() * 2 > looked.len();
            if !hashes {
                looked = without_strays(looked);
            }
        }
        if looked.len() < 4 {
            return None;
        }
        let looked = spread(&looked, LOOKED_UP);
        let n = looked.len();
        let (low, high) = (looked[0], looked[n - 1]);
        let mut counts: HashMap<u32, usize> = HashMap::new();
        let mut missing = 0;
        for v in &looked {
            match self.0.get(v) {
                Some(found) => found
                    .iter()
                    .for_each(|&f| *counts.entry(f).or_default() += 1),
                None => missing += 1,
            }
            if missing as f64 > 0.03 * n as f64 {
                return None;
            }
        }
        let mut best: Option<(f64, f64, Link)> = None;
        let mut candidates: Vec<(u32, usize)> = counts.into_iter().collect();
        candidates.sort_unstable();
        for (j, count) in candidates {
            let numbering = &numberings[j as usize];
            if (count as f64) < 0.97 * n as f64
                || own.is_some_and(|(k, f)| f == numbering.field && numbering.kinds.contains(&k))
            {
                continue;
            }
            let a = numbering.ids.partition_point(|x| x.0 < low);
            let b = numbering.ids.partition_point(|x| x.0 <= high);
            let among = &numbering.ids[a..b];
            // How often a number in this range is an ID by chance.
            let density = (among.len() as f64 / (high - low + 1) as f64).min(1.0);
            let mut hit: HashMap<u32, usize> = HashMap::new();
            for owner in looked.iter().filter_map(|&v| numbering.owner(v)) {
                *hit.entry(owner).or_default() += 1;
            }
            // And how often it would be the ID of one of these kinds and not of the others.
            let mut surprise = n as f64 * -density.max(1e-9).ln() - 2.0 * hit.len() as f64;
            if numbering.kinds.len() > 1 {
                let mut there: HashMap<u32, usize> = HashMap::new();
                for x in among {
                    *there.entry(x.1).or_default() += 1;
                }
                for (owner, &times) in &hit {
                    let expected = there[owner] as f64 / among.len() as f64;
                    let got = times as f64 / count as f64;
                    surprise += times as f64 * (got / expected).ln();
                }
            }
            if surprise <= SURPRISE {
                continue;
            }
            let covered = n as f64 / numbering.ids.len() as f64;
            let better = best
                .as_ref()
                .is_none_or(|b| (surprise.round(), covered) > (b.0.round(), b.1));
            if better {
                let (&to, &most) = hit
                    .iter()
                    .max_by_key(|(&k, &times)| (times, std::cmp::Reverse(k)))
                    .expect("found above");
                let link = Link {
                    numbering: j as usize,
                    to: to as usize,
                    share: most as f64 / count as f64,
                };
                best = Some((surprise, covered, link));
            }
        }
        best.map(|b| b.2)
    }
}

/// Reads the fields of one kind.
struct Reader<'a, 's> {
    now: &'a Moment<'s>,
    seen: &'a Seen<'a, 's>,
    kinds: &'a Kinds,
    values: &'a Values,
    index: &'a Index,
    k: usize,
}

impl Reader<'_, '_> {
    fn fields(&self) -> Vec<Field> {
        let mut sample = Sample::new(self.seen, self.kinds, self.k);
        // A place that was given to another thing meanwhile says nothing about change.
        if let Some(&id) = self.values.ids[self.k].first() {
            let last = sample.watched.len() - 1;
            let same: Vec<usize> = (0..sample.steady.len())
                .filter(|&i| {
                    let now = sample.value_at(last, i, id);
                    (0..last).all(|t| sample.value_at(t, i, id) == now)
                })
                .map(|i| sample.steady[i])
                .collect();
            if same.len() >= 6 {
                if sample.is_same {
                    sample.lasting.clone_from(&same);
                }
                sample.steady = same;
            }
        }
        if sample.lasting.len() < 4 {
            return Vec::new();
        }
        let size = sample.now.size();
        let mut out = Vec::new();
        let mut at = 0;
        while at < size {
            if let Some(list) = List::at(self.now, &sample.now, at) {
                out.push(self.list(&list, &sample.now));
                at += list.width();
            } else if let Some(field) = self.word(&sample, at) {
                out.push(field);
                at += 8;
            } else {
                out.extend(self.number(&sample, at));
                out.extend(self.number(&sample, at + 4));
                at += 8;
            }
        }
        out
    }

    fn list(&self, list: &List, rows: &Rows) -> Field {
        let mut field = Field::new(list.at, list.width() as u8, Role::List);
        field.filled = Some(list.filled);
        field.step = Some(if list.pointers { 0 } else { list.step });
        let mut places: Vec<u64> = list
            .elements(self.now, rows)
            .into_iter()
            .map(|e| e.1)
            .collect();
        places = spread(&places, 20_000);
        if list.pointers {
            places = self.now.words_at(&places);
        }
        field.distinct = count_distinct(places.iter().copied());
        self.leads_to(&mut field, &places);
        field
    }

    /// Notes the kind that most of `addresses` belong to.
    fn leads_to(&self, field: &mut Field, addresses: &[u64]) {
        let mut owners: BTreeMap<usize, usize> = BTreeMap::new();
        for k in addresses.iter().filter_map(|&a| self.kinds.of(a)) {
            *owners.entry(k).or_default() += 1;
        }
        if let Some((&k, &n)) = owners
            .iter()
            .max_by_key(|(&k, &n)| (n, std::cmp::Reverse(k)))
        {
            field.to = Some(k);
            field.share = n as f64 / addresses.len() as f64;
        }
    }

    /// A pointer or an 8-byte ID.
    fn word(&self, sample: &Sample, at: usize) -> Option<Field> {
        let moment = self.now;
        let (rows, n) = (&sample.now, sample.lasting.len());
        let values: Vec<u64> = sample.lasting.iter().map(|&i| rows.word(i, at)).collect();
        let places: Vec<Place> = values.iter().map(|&v| moment.place(v)).collect();
        let set = places.iter().filter(|p| p.is_somewhere()).count();
        let zero = values.iter().filter(|&&v| v == 0).count();
        if (set + zero) as f64 >= FITS * n as f64 && set * 50 >= n && set >= 3 {
            let live: Vec<u64> = values
                .iter()
                .zip(&places)
                .filter_map(|(&v, p)| p.is_live().then_some(v))
                .collect();
            let mut field = Field::new(at, 8, Role::Pointer);
            field.filled = Some(set);
            field.distinct = count_distinct(values.iter().copied().filter(|&v| v != 0));
            field.changes = changes(sample, (at as u32, 8));
            if 10 * live.len() < set {
                let first = self.kinds.kinds[self.k].table.is_some() && at == 0;
                let same = field.distinct == 1 && zero == 0;
                field.role = if first || same {
                    Role::Table
                } else {
                    Role::Program
                };
                return Some(field);
            }
            let own = sample
                .lasting
                .iter()
                .filter(|&&i| {
                    let start = rows.starts[i];
                    (start..start + rows.size() as u64).contains(&rows.word(i, at))
                })
                .count();
            if 10 * own > 4 * n {
                field.role = Role::Own;
                return Some(field);
            }
            if let Some(texts) = self.texts(&spread(&live, 60)) {
                field.role = Role::Text;
                field.texts = texts;
                return Some(field);
            }
            self.leads_to(&mut field, &live);
            return Some(field);
        }
        let wide = (at as u32, 8);
        if self.values.ids[self.k].contains(&wide) {
            let mut field = Field::new(at, 8, Role::Id);
            field.distinct = count_distinct(values);
            return Some(field);
        }
        let link = self.link(&values, wide)?;
        Some(self.id_of(&link, wide, sample, &values))
    }

    fn link(&self, values: &[u64], field: IdField) -> Option<Link> {
        if field.1 == 8 && values.iter().filter(|&&v| v >> 32 != 0).count() * 2 < values.len() {
            return None; // its lower half says it all
        }
        self.index.link(
            &self.values.numberings,
            values.iter().copied(),
            Some((self.k, field)),
        )
    }

    fn id_of(&self, link: &Link, at: IdField, sample: &Sample, values: &[u64]) -> Field {
        let mut field = Field::new(at.0 as usize, at.1, Role::IdOf);
        field.to = Some(link.to);
        field.share = link.share;
        field.to_offset = Some(self.values.numberings[link.numbering].field.0);
        field.distinct = count_distinct(values.iter().copied());
        field.changes = changes(sample, at);
        field
    }

    fn texts(&self, addresses: &[u64]) -> Option<Vec<String>> {
        let mut texts = Vec::new();
        for &a in addresses {
            let mut bytes = [0; 48];
            if !self.now.read(a, &mut bytes) {
                continue;
            }
            texts.extend(text(&bytes));
        }
        if texts.is_empty() || 10 * texts.len() < 8 * addresses.len() {
            return None;
        }
        texts.truncate(4);
        Some(texts)
    }

    fn number(&self, sample: &Sample, at: usize) -> Option<Field> {
        let n = sample.lasting.len();
        let id = (at as u32, 4);
        let now: Vec<u32> = (0..n).map(|i| sample.value(i, id) as u32).collect();
        let over_time: Vec<Vec<u32>> = (0..sample.watched.len())
            .map(|t| {
                let watched = 0..sample.steady.len();
                watched.map(|i| sample.value_at(t, i, id) as u32).collect()
            })
            .collect();
        if over_time.iter().flatten().chain(&now).all(|&v| v == 0) {
            return None;
        }
        let mut field = Field::new(at, 4, Role::Number);
        field.distinct = count_distinct(now.iter().map(|&v| u64::from(v)));
        field.changes = changes(sample, id);
        let as_signed = |v: u32| v as i32;
        let as_decimal = |v: u32| f32::from_bits(v);
        let part =
            |keep: &dyn Fn(u32) -> bool| now.iter().filter(|&&v| keep(v)).count() as f64 / n as f64;
        let decimal = part(&|v| {
            let x = as_decimal(v);
            x == 0.0 || (1e-6..1e8).contains(&x.abs())
        });
        let big = part(&|v| as_signed(v).unsigned_abs() > 1 << 24);
        let pairs = is_pair(&now);
        let letters = now.iter().all(|v| v.to_le_bytes().iter().all(u8::is_ascii))
            && part(&|v| v.to_le_bytes().iter().all(|b| (32..127).contains(b))) > 0.6;
        let junk = big > 0.03 && field.changes < 0.3 && field.distinct > 12 && decimal <= 0.98;

        let mut decimals = false;
        if self.values.ids[self.k].contains(&id) {
            field.role = Role::Id;
        } else if decimal > 0.98 && big > 0.05 {
            field.role = Role::Decimal;
            decimals = true;
        } else if letters {
            field.role = Role::Letters;
        } else {
            let wide: Vec<u64> = now.iter().map(|&v| u64::from(v)).collect();
            if let Some(link) = self.link(&wide, id) {
                return Some(self.id_of(&link, id, sample, &wide));
            }
            if junk && big <= 0.9 && !pairs {
                field.role = Role::Leftover;
                return Some(field);
            }
            if field.distinct <= 12 && n >= 12 && big == 0.0 {
                field.role = Role::State;
                field.values = now.iter().map(|&v| i64::from(as_signed(v))).collect();
                field.values.sort_unstable();
                field.values.dedup();
            } else if pairs {
                field.role = Role::Pair;
            } else if big > 0.5 {
                field.role = Role::Packed;
            }
        }
        let as_number = |v: u32| {
            if decimals {
                f64::from(as_decimal(v))
            } else {
                f64::from(as_signed(v))
            }
        };
        // A stray among decimals can be no number at all, which a report cannot hold.
        let numbers: Vec<f64> = (now.iter().map(|&v| as_number(v)))
            .filter(|x| !decimals || x.abs() < 1e8)
            .collect();
        if !numbers.is_empty() {
            field.range = Some((
                numbers.iter().copied().fold(f64::INFINITY, f64::min),
                numbers.iter().copied().fold(f64::NEG_INFINITY, f64::max),
            ));
        }
        if matches!(field.role, Role::Number | Role::Decimal) {
            field.change = how(&over_time, &as_number);
        }
        Some(field)
    }
}

/// Part of the members whose value changed.
fn changes(sample: &Sample, field: IdField) -> f64 {
    let (n, last) = (sample.steady.len(), sample.watched.len() - 1);
    let changed = (0..n)
        .filter(|&i| {
            let now = sample.value_at(last, i, field);
            (0..last).any(|t| sample.value_at(t, i, field) != now)
        })
        .count();
    changed as f64 / n.max(1) as f64
}

fn how(over_time: &[Vec<u32>], number: &dyn Fn(u32) -> f64) -> Option<Change> {
    let steps: Vec<f64> = over_time
        .windows(2)
        .flat_map(|w| w[1].iter().zip(&w[0]).map(|(&b, &a)| number(b) - number(a)))
        .collect();
    let part = |keep: fn(f64) -> bool| {
        steps.iter().filter(|&&d| keep(d)).count() as f64 / steps.len().max(1) as f64
    };
    let (up, down) = (part(|d| d > 0.0), part(|d| d < 0.0));
    let sizes = count_distinct(steps.iter().map(|d| d.to_bits()));
    if up > 0.9 && sizes <= over_time.len().max(2) {
        Some(Change::Clock)
    } else if up > 0.05 && down == 0.0 {
        Some(Change::Rises)
    } else if down > 0.05 && up == 0.0 {
        Some(Change::Falls)
    } else if up + down > 0.05 {
        Some(Change::Both)
    } else {
        None
    }
}

/// Two 16-bit numbers, each with several small values.
fn is_pair(values: &[u32]) -> bool {
    let halves = |shift: u32| values.iter().map(move |&v| (v >> shift) as u16 as i16);
    let varied = |shift| count_distinct(halves(shift).map(|v| v as u64)) > 4;
    [0, 16]
        .iter()
        .all(|&s| halves(s).all(|v| v.unsigned_abs() < 4096))
        && varied(0)
        && varied(16)
}

/// The text at the start of `bytes`, in one or two bytes a letter.
fn text(bytes: &[u8]) -> Option<String> {
    let printable = |b: &u8| (32..127).contains(b);
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    if end >= 2 && bytes[..end].iter().all(printable) {
        return Some(String::from_utf8_lossy(&bytes[..end]).into_owned());
    }
    let units: Vec<u8> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .take_while(|u| **u != [0, 0])
        .map(|u| if u[1] == 0 { u[0] } else { 0 })
        .collect();
    (units.len() >= 2 && units.iter().all(printable))
        .then(|| String::from_utf8_lossy(&units).into_owned())
}

/// How a list is kept, for the report.
impl std::fmt::Display for ListForm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Ends => "ends",
            Self::Count => "count_room",
            Self::RoomCount => "room_count",
            Self::Chain => "chain",
        })
    }
}
