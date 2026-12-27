//! Who belongs to whom: ties from the members of one kind to things of the same kind or of
//! another, and what sort of tie each is.
//!
//! A game that numbers its people from 1 without gaps makes every small number look like
//! somebody's ID. So a number that could be the ID of another member of the same kind only
//! counts when the other side says so too.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use super::kinds::{Kinds, List, FITS};
use super::memory::{in_parallel, Moment};
use super::parts::Beside;
use super::values::{Field, IdField, Index, Role, Values};

/// Members of a kind whose ties are read. Whether a tie goes both ways can only be told when
/// all of them are.
const MOST: usize = 500_000;
/// Ties of one sort that are read.
const MOST_LINKS: usize = 4_000_000;
/// Fewest ties of one sort.
pub(super) const FEWEST: usize = 8;
/// Fewer members than this part with a tie are strays.
const RARE: f64 = 0.002;
/// Largest record that is looked at as a tie, in bytes.
pub(super) const LINK_SIZE: usize = 256;

/// What sort of tie it is, by its numbers alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Sort {
    /// One each, and the other one points back: a spouse.
    Partner,
    /// Several each, and the others point back: friends, enemies, former spouses.
    Mutual,
    /// One or two each, and the other one has many the other way: a parent, a master.
    Up,
    /// The other side of [`Up`](Self::Up): a child, an apprentice.
    Down,
    /// Everyone has one, nobody shares one, and it stands the other way round in another
    /// tie: the next or previous in a row, which is how the game keeps them.
    Neighbour,
    /// To one of the same kind that does not point back.
    OneSided,
    /// One each, shared by many: a home, a workplace, a town, a class.
    BelongsTo,
    /// One each, and nobody else's.
    Own,
    /// Several each.
    Several,
}

/// A place on the way from a thing to the one it is tied to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Step {
    /// The kind of the record.
    pub kind: usize,
    /// Bytes from its start.
    pub offset: u32,
    /// There is a list there, and the tie is in one of its elements.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub list: bool,
    /// The list is a row of loose parts, and each has the address of the next one here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next: Option<u32>,
}

/// Ties of one sort from the members of a kind.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tie {
    /// The way there.
    pub path: Vec<Step>,
    /// The kind at the other end.
    pub to: usize,
    /// What sort it is.
    pub sort: Sort,
    /// How many there are.
    pub links: usize,
    /// Part of the members that have one.
    pub have: f64,
    /// How many each of those has.
    pub each: f64,
    /// How many members share one at the other end.
    pub sharing: f64,
    /// Part of the ties that also stand the other way round, for ties within the kind.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mutual: Option<f64>,
    /// Another tie in the list that is this one seen from the other side.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reverse_of: Option<usize>,
    /// Numbers that stand beside it in its record.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub beside: Vec<Beside>,
}

/// From, to.
pub(super) type Links = Vec<(u64, u64)>;

/// Ties as they are found.
pub(super) struct Found {
    pub(super) path: Vec<Step>,
    to: usize,
    links: Links,
}

/// Finds the ties of kinds.
pub struct Ties<'a, 's> {
    pub(super) moment: &'a Moment<'s>,
    pub(super) kinds: &'a Kinds,
    pub(super) values: &'a Values,
    pub(super) index: Index,
    /// For each kind and ID field asked about, the member with each ID.
    members: std::sync::Mutex<HashMap<usize, std::sync::Arc<HashMap<u64, u64>>>>,
}

/// Whether the members of `k` are tied to each other as people are. The parts of a machine
/// are too: a tree in which each has one parent and nothing else, a ring in which everyone
/// has a next one, or a row in which each points at the next and at the previous one.
pub(super) fn is_society(k: usize, ties: &[Tie]) -> bool {
    // The points of a path have the way to the next one and how far it is.
    let is_way = |t: &Tie| t.beside.iter().filter(|b| b.decimal).count() >= 3;
    let own = || ties.iter().filter(|t| t.to == k && !is_way(t));
    let up: Vec<&Tie> = own().filter(|t| t.sort == Sort::Up).collect();
    let in_row = |tie: &Tie| {
        let back = tie.reverse_of.and_then(|b| ties.get(b));
        tie.path.len() == 1 && back.is_some_and(|b| b.path.len() == 1 && b.sort == Sort::Partner)
    };
    let parents = up.len() > 1 || up.iter().any(|t| t.each > 1.2);
    parents
        || own().any(|t| t.sort == Sort::Mutual)
        || own().any(|t| t.sort == Sort::Partner && t.have < 0.97 && !in_row(t))
}

impl Tie {
    /// Whether it ties members of one kind to each other, and both sides say so.
    #[must_use]
    pub const fn is_both_ways(&self) -> bool {
        matches!(
            self.sort,
            Sort::Partner | Sort::Mutual | Sort::Up | Sort::Down
        )
    }
}

impl<'a, 's> Ties<'a, 's> {
    /// Gets ready to look in the last moment.
    #[must_use]
    pub fn new(moment: &'a Moment<'s>, kinds: &'a Kinds, values: &'a Values) -> Self {
        Self {
            moment,
            kinds,
            values,
            index: Index::new(&values.numberings),
            members: std::sync::Mutex::default(),
        }
    }

    /// Kinds whose members are tied to each other both ways, with how many such ties there
    /// are, the most first.
    #[must_use]
    pub fn societies(&self) -> Vec<(usize, usize)> {
        let found = in_parallel(self.kinds.kinds.len(), |k| {
            if self.kinds.kinds[k].inside.is_some() {
                return 0;
            }
            let both_ways = |f: &Found| f.links.len();
            let mut links: usize = self.both_ways(k).iter().map(both_ways).sum();
            let points_at_own = self.values.fields[k]
                .iter()
                .any(|f| matches!(f.role, Role::Pointer | Role::List) && f.to == Some(k));
            if points_at_own {
                let mut direct = Vec::new();
                self.direct(k, &mut direct);
                links += direct
                    .iter()
                    .filter(|f| f.to == k)
                    .filter(|f| {
                        let links = sorted(&f.links);
                        mutual(&links, &links).0 > 0.8 && !is_chain(&links)
                    })
                    .map(both_ways)
                    .sum::<usize>();
            }
            links
        });
        let mut out: Vec<(usize, usize)> =
            found.into_iter().enumerate().filter(|f| f.1 > 0).collect();
        out.sort_by_key(|&(k, links)| (std::cmp::Reverse(links), k));
        out
    }

    /// Every tie of the members of `k`.
    #[must_use]
    pub fn of(&self, k: usize) -> Vec<Tie> {
        let mut found = Vec::new();
        self.direct(k, &mut found);
        let heads = self.loose(k, &self.all(k), &[], &mut found);
        // One step into a part of its own that each member has. It can be of several classes,
        // such as what those near the player and those far away have.
        for field in &self.values.fields[k] {
            // Some lead to one of a kind, such as the player.
            if field.role == Role::Pointer && field.share <= 0.5 {
                let links = self.pointers(&self.all(k), field);
                let count = links.len();
                for (to, links) in self.by_kind(&links) {
                    if to >= self.kinds.few_from && links.len() * 50 >= count {
                        let step = Step {
                            kind: k,
                            offset: field.offset,
                            list: false,
                            next: None,
                        };
                        keep(&mut found, vec![step], to, links);
                    }
                }
            }
            let is_part = field.role == Role::Pointer
                && field.distinct as f64 >= 0.95 * field.filled.unwrap_or(0) as f64
                && !heads.contains(&field.offset);
            if !is_part {
                continue;
            }
            let links = self.pointers(&self.all(k), field);
            let count = links.len();
            for (part, links) in self.by_kind(&links) {
                let is_most = field.to == Some(part) && field.share > 0.9;
                // Something with an ID is a thing of its own.
                let is_class = self.kinds.kinds[part].table.is_some()
                    && self.values.ids[part].is_empty()
                    && links.len() * 50 >= count;
                if part == k || links.len() < FEWEST || !(is_most || is_class) {
                    continue;
                }
                let step = Step {
                    kind: k,
                    offset: field.offset,
                    list: false,
                    next: None,
                };
                self.ends(part, &links, &[step], &mut found);
                if self.is_loose(part) {
                    self.mixed(part, &links, &[step], &mut found);
                }
                self.lists(part, &links, &[step], &mut found);
            }
        }
        found.extend(self.both_ways(k));
        let mut ties = self.sort_out(k, found);
        for tie in &mut ties {
            tie.beside = self.beside(k, tie);
        }
        ties
    }

    /// Each member, as the owner of itself.
    pub(super) fn all(&self, k: usize) -> Links {
        let members = &self.kinds.kinds[k].members;
        members.iter().take(MOST).map(|&m| (m, m)).collect()
    }

    fn direct(&self, k: usize, out: &mut Vec<Found>) {
        let all = self.all(k);
        self.ends(k, &all, &[], out);
        self.lists(k, &all, &[], out);
    }

    pub(super) fn pointers(&self, records: &Links, field: &Field) -> Links {
        let at: Vec<u64> = records
            .iter()
            .map(|r| r.1 + u64::from(field.offset))
            .collect();
        let to = self.moment.words_at(&at);
        (records.iter().zip(to))
            .filter(|(_, to)| self.moment.place(*to).is_live())
            .map(|(r, to)| (r.0, to))
            .collect()
    }

    fn numbers(&self, records: &Links, (offset, width): IdField) -> Vec<(u64, u64)> {
        let at: Vec<u64> = records.iter().map(|r| r.1 + u64::from(offset)).collect();
        let rows = self.moment.gather(&at, usize::from(width));
        (0..rows.len())
            .filter(|&i| rows.read[i])
            .map(|i| {
                let number = if width == 8 {
                    rows.word(i, 0)
                } else {
                    u64::from(rows.half(i, 0))
                };
                (records[i].0, number)
            })
            .collect()
    }

    /// The member that has each ID of a numbering.
    fn members_by_id(&self, numbering: usize) -> std::sync::Arc<HashMap<u64, u64>> {
        if let Some(known) = self
            .members
            .lock()
            .expect("no panic while held")
            .get(&numbering)
        {
            return known.clone();
        }
        let n = &self.values.numberings[numbering];
        let mut by_id = HashMap::new();
        for &k in &n.kinds {
            let members: Links = self.kinds.kinds[k]
                .members
                .iter()
                .map(|&m| (m, m))
                .collect();
            for (member, id) in self.numbers(&members, n.field) {
                by_id.entry(id).or_insert(member);
            }
        }
        let by_id = std::sync::Arc::new(by_id);
        let mut all = self.members.lock().expect("no panic while held");
        all.insert(numbering, by_id.clone());
        by_id
    }

    /// The ties that records of kind `k` hold themselves. `records` has the owner and the
    /// address of each.
    pub(super) fn ends(&self, k: usize, records: &Links, path: &[Step], out: &mut Vec<Found>) {
        for field in &self.values.fields[k] {
            let Some(to) = field.to else { continue };
            let mut to = to;
            let links = match field.role {
                Role::Pointer if field.share > 0.5 => {
                    let mut links = self.pointers(records, field);
                    // Those that lead to another kind are another sort of tie. A tie to
                    // the own kind has to be one for everybody, or it says little.
                    if to != path.first().map_or(k, |s| s.kind) {
                        links.retain(|l| self.kinds.of(l.1).is_none_or(|k| k == to));
                    }
                    links
                }
                // Small records of several sorts can look like one kind. Those that are
                // reached on one way are of one sort.
                Role::Pointer if !path.is_empty() => {
                    let links = self.pointers(records, field);
                    let count = links.len();
                    let sorts = self.by_kind(&links).into_iter();
                    let Some((most, links)) = sorts.max_by_key(|(_, l)| l.len()) else {
                        continue;
                    };
                    if links.len() * 10 < count * 9 {
                        continue;
                    }
                    to = most;
                    links
                }
                Role::IdOf => {
                    let numbers = self.numbers(records, (field.offset, field.width));
                    let id = (field.to_offset.unwrap_or(0), field.width);
                    let Some(n) = self.numbering(to, id) else {
                        continue;
                    };
                    let by_id = self.members_by_id(n);
                    (numbers.iter())
                        .filter_map(|(from, id)| Some((*from, *by_id.get(id)?)))
                        .collect()
                }
                _ => continue,
            };
            let mut path = path.to_vec();
            path.push(Step {
                kind: k,
                offset: field.offset,
                list: false,
                next: None,
            });
            keep(out, path, to, links);
        }
    }

    fn numbering(&self, k: usize, field: IdField) -> Option<usize> {
        let all = &self.values.numberings;
        all.iter()
            .position(|n| n.field == field && n.kinds.contains(&k))
    }

    /// The elements of the list that records of kind `k` have at `at`: the owner of each and
    /// its address or, for a list of pointers, what it points at.
    pub(super) fn elements(&self, k: usize, at: u32, records: &Links) -> (Option<List>, Links) {
        let rows = self.kinds.kinds[k].size.min(at as usize + 24);
        if rows < at as usize + 16 {
            return (None, Vec::new());
        }
        // Only the list is read, from where it starts.
        let places: Vec<u64> = records.iter().map(|r| r.1 + u64::from(at)).collect();
        let rows = self.moment.gather(&places, 24);
        let Some(list) = List::at(self.moment, &rows, 0) else {
            return (None, Vec::new());
        };
        let mut elements = list.elements(self.moment, &rows);
        elements.truncate(MOST_LINKS);
        let mut to: Vec<u64> = elements.iter().map(|e| e.1).collect();
        if list.pointers {
            to = self.moment.words_at(&to);
        }
        let links = (elements.iter().zip(to))
            .filter(|(_, to)| self.moment.place(*to).is_live())
            .map(|(e, to)| (records[e.0].0, to))
            .collect();
        (Some(list), links)
    }

    fn lists(&self, k: usize, records: &Links, path: &[Step], out: &mut Vec<Found>) {
        for field in &self.values.fields[k] {
            if field.role != Role::List {
                continue;
            }
            let (Some(list), elements) = self.elements(k, field.offset, records) else {
                continue;
            };
            let mut path = path.to_vec();
            path.push(Step {
                kind: k,
                offset: field.offset,
                list: true,
                next: None,
            });
            if list.pointers || list.step >= 16 {
                for (to, links) in self.by_kind(&elements) {
                    if links.len() >= FEWEST {
                        self.ends(to, &links, &path, out);
                        // Something with an ID is no record of a tie.
                        let is_record = self.values.ids[to].is_empty();
                        let kind = &self.kinds.kinds[to];
                        if is_record && (kind.table.is_none() || kind.size <= LINK_SIZE) {
                            self.mixed(to, &links, &path, out);
                        }
                        keep(out, path.clone(), to, links);
                    }
                }
            }
            if !list.pointers && matches!(list.step, 4 | 8 | 12 | 16 | 20 | 24) {
                for at in (0..list.step as u32).step_by(4) {
                    let numbers = self.numbers(&elements, (at, 4));
                    let ids = numbers.iter().map(|n| n.1);
                    let Some(link) = self.index.link(&self.values.numberings, ids, None) else {
                        continue;
                    };
                    let by_id = self.members_by_id(link.numbering);
                    let links = (numbers.iter())
                        .filter_map(|(from, id)| Some((*from, *by_id.get(id)?)))
                        .collect();
                    keep(out, path.clone(), link.to, links);
                }
            }
        }
    }

    pub(super) fn by_kind(&self, links: &Links) -> Vec<(usize, Links)> {
        let mut out: std::collections::BTreeMap<usize, Links> = std::collections::BTreeMap::new();
        for &(from, to) in links {
            if let Some(k) = self.kinds.of(to) {
                out.entry(k).or_default().push((from, to));
            }
        }
        out.into_iter().collect()
    }

    /// Numbers that could be IDs of other members of the same kind, and of which the other
    /// side says the same.
    fn both_ways(&self, k: usize) -> Vec<Found> {
        let members = &self.kinds.kinds[k].members;
        let (Some(&id), true) = (self.values.ids[k].first(), members.len() <= MOST) else {
            return Vec::new();
        };
        let all = self.all(k);
        let own = self.numbers(&all, id);
        let Some(numbering) = self.numbering(k, id) else {
            return Vec::new();
        };
        // Strays among the members have numbers that are no IDs.
        let numbering = &self.values.numberings[numbering];
        let mut by_id: HashMap<u64, u64> = HashMap::new();
        for &(member, id) in own.iter().filter(|o| numbering.owner(o.1).is_some()) {
            by_id.entry(id).or_insert(member);
        }

        let mut found: Vec<(Vec<Step>, Links)> = Vec::new();
        let mut consider = |path: Vec<Step>, numbers: Vec<(u64, u64)>| {
            // -1 stands for nobody.
            let numbers: Vec<(u64, u64)> = (numbers.into_iter())
                .filter(|n| n.1 < 1 << 31 || id.1 == 8)
                .collect();
            if numbers.len() < 30 {
                return;
            }
            let links: Links = (numbers.iter())
                .filter_map(|(from, id)| Some((*from, *by_id.get(id)?)))
                .collect();
            let mut different: Vec<u64> = links.iter().map(|l| l.1).collect();
            different.sort_unstable();
            different.dedup();
            let itself = links.iter().filter(|l| l.0 == l.1).count();
            if links.len() as f64 >= FITS * numbers.len() as f64
                && different.len() as f64 >= (0.02 * links.len() as f64).max(8.0)
                && itself * 10 < links.len()
            {
                found.push((path, sorted(&links)));
            }
        };
        let step = |kind, offset, list| Step {
            kind,
            offset,
            list,
            next: None,
        };
        for field in &self.values.fields[k] {
            match field.role {
                Role::Number | Role::IdOf | Role::State if field.width == id.1 => {
                    let numbers = self.numbers(&all, (field.offset, field.width));
                    consider(vec![step(k, field.offset, false)], numbers);
                }
                Role::List => {
                    let (Some(list), elements) = self.elements(k, field.offset, &all) else {
                        continue;
                    };
                    let path = step(k, field.offset, true);
                    if !list.pointers && list.step < 16 {
                        for at in (0..list.step as u32).step_by(id.1.into()) {
                            consider(vec![path], self.numbers(&elements, (at, id.1)));
                        }
                        continue;
                    }
                    for (to, links) in self.by_kind(&elements) {
                        let record = &self.kinds.kinds[to];
                        if links.len() < 30 || record.size > LINK_SIZE {
                            continue;
                        }
                        let from = if record.table.is_some() { 8 } else { 0 };
                        for at in (from..record.size.min(64) as u32).step_by(id.1.into()) {
                            if at + u32::from(id.1) > record.size as u32 {
                                break;
                            }
                            let numbers = self.numbers(&links, (at, id.1));
                            consider(vec![path, step(to, at, false)], numbers);
                        }
                    }
                }
                _ => {}
            }
        }

        let n = by_id.len().max(1) as f64;
        let mut good = vec![false; found.len()];
        let backwards: Vec<Links> = found.iter().map(|f| turned(&f.1)).collect();
        for a in 0..found.len() {
            for b in 0..found.len() {
                let (one, other) = (&found[a].1, &backwards[b]);
                let hits = common(one, other) as f64;
                let (a_len, b_len) = (one.len() as f64, other.len() as f64);
                let chance = a_len * b_len / n / n;
                if hits >= FEWEST as f64
                    && hits >= 0.15 * a_len.min(b_len)
                    && hits > 20.0 * chance + 8.0
                {
                    good[a] = true;
                    good[b] = true;
                }
            }
        }
        (found.into_iter().zip(good))
            .filter(|(_, good)| *good)
            .map(|((path, links), _)| Found { path, to: k, links })
            .collect()
    }

    /// Counts the ties and tells their sorts.
    fn sort_out(&self, k: usize, found: Vec<Found>) -> Vec<Tie> {
        let members = self.kinds.kinds[k].members.len().min(MOST) as f64;
        let mut links: Vec<Links> = Vec::new();
        let mut ties: Vec<Tie> = Vec::new();
        for f in found {
            let all = sorted(&f.links);
            let itself = all.iter().filter(|l| l.0 == l.1).count();
            let known = ties.iter().any(|t| t.path == f.path && t.to == f.to);
            let from = different(all.iter().map(|l| l.0));
            // Records in a row show what the next one holds as well. The tie is in the one that
            // has it nearer to its start.
            let near = |path: &[Step]| path.last().map_or(0, |s| s.offset);
            if let Some(same) = links.iter().position(|l| *l == all) {
                if near(&f.path) < near(&ties[same].path) {
                    ties[same].path = f.path;
                }
                continue;
            }
            if 2 * itself > all.len() || known || (from as f64) < RARE * members {
                continue;
            }
            let to = different(all.iter().map(|l| l.1));
            ties.push(Tie {
                path: f.path,
                to: f.to,
                sort: Sort::Several,
                links: all.len(),
                have: from as f64 / members,
                each: all.len() as f64 / from as f64,
                sharing: all.len() as f64 / to as f64,
                mutual: None,
                reverse_of: None,
                beside: Vec::new(),
            });
            links.push(all);
        }
        let backwards: Vec<Option<Links>> = (ties.iter().zip(&links))
            .map(|(t, l)| (t.to == k).then(|| turned(l)))
            .collect();
        let mut back = vec![0.0; ties.len()];
        for a in 0..ties.len() {
            let Some(own) = &backwards[a] else { continue };
            let count = links[a].len() as f64;
            ties[a].mutual = Some(common(&links[a], own) as f64 / count);
            for (b, other) in backwards.iter().enumerate() {
                let Some(other) = other.as_ref().filter(|_| b != a) else {
                    continue;
                };
                let part = common(&links[a], other) as f64 / count;
                if part > back[a] && part > 0.3 {
                    back[a] = part;
                    ties[a].reverse_of = Some(b);
                }
            }
        }
        for a in 0..ties.len() {
            ties[a].sort = sort(&ties[a], back[a]);
        }
        // The other half of a couple can be told in another record, such as that of a widow.
        for a in 0..ties.len() {
            if let Some(b) = ties[a].reverse_of {
                if ties[b].sort == Sort::Partner && ties[a].each < 1.3 {
                    ties[a].sort = Sort::Partner;
                }
            }
        }
        ties
    }
}

fn sort(tie: &Tie, back: f64) -> Sort {
    let one = tie.each < 1.3;
    match tie.mutual {
        Some(mutual) if mutual > 0.8 => {
            if one && back > 0.8 {
                Sort::Neighbour // each the next and the previous of the other
            } else if one {
                Sort::Partner
            } else {
                Sort::Mutual
            }
        }
        Some(mutual) if one && tie.sharing < 1.3 && mutual > 0.1 && mutual + back > 0.9 => {
            Sort::Partner
        }
        Some(_) if tie.reverse_of.is_some() && one && tie.sharing < 1.05 && tie.have > 0.9 => {
            Sort::Neighbour
        }
        Some(_) if tie.reverse_of.is_some() => {
            if tie.each <= 2.05 && tie.sharing > tie.each {
                Sort::Up
            } else {
                Sort::Down
            }
        }
        Some(_) => Sort::OneSided,
        None if tie.each < 1.05 && tie.sharing > 1.3 => Sort::BelongsTo,
        None if tie.each < 1.05 => Sort::Own,
        None => Sort::Several,
    }
}

pub(super) fn keep(out: &mut Vec<Found>, path: Vec<Step>, to: usize, links: Links) {
    if links.len() >= FEWEST {
        out.push(Found { path, to, links });
    }
}

fn sorted(links: &Links) -> Links {
    let mut links = links.clone();
    links.sort_unstable();
    links.dedup();
    links
}

fn turned(links: &Links) -> Links {
    let mut links: Links = links.iter().map(|&(a, b)| (b, a)).collect();
    links.sort_unstable();
    links
}

/// Ties in both. Both are sorted and hold none twice.
fn common(a: &Links, b: &Links) -> usize {
    let (mut i, mut j, mut n) = (0, 0, 0);
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
            std::cmp::Ordering::Equal => {
                n += 1;
                i += 1;
                j += 1;
            }
        }
    }
    n
}

/// Part of `a` that stands the other way round in `b`.
fn mutual(a: &Links, b: &Links) -> (f64, usize) {
    let hits = common(a, &turned(b));
    (hits as f64 / a.len().max(1) as f64, hits)
}

/// Things that hang on each other in a row, as the entries of a list do: both neighbours
/// point back, and each has two of them. That is how the game keeps them and no tie.
fn is_chain(links: &Links) -> bool {
    let from = different(links.iter().map(|l| l.0));
    links.len() as f64 > 1.8 * from as f64 && (links.len() as f64) < 2.2 * from as f64
}

pub(super) fn different(all: impl Iterator<Item = u64>) -> usize {
    let mut all: Vec<u64> = all.collect();
    all.sort_unstable();
    all.dedup();
    all.len()
}

#[cfg(test)]
mod tests {
    use super::{is_society, Sort, Step, Tie};

    fn tie(sort: Sort, have: f64, each: f64, reverse_of: Option<usize>) -> Tie {
        let step = Step {
            kind: 0,
            offset: 8,
            list: false,
            next: None,
        };
        Tie {
            path: vec![step],
            to: 0,
            sort,
            links: 100,
            have,
            each,
            sharing: 1.0,
            mutual: None,
            reverse_of,
            beside: Vec::new(),
        }
    }

    #[test]
    fn families_are_a_society_and_trees_rings_and_rows_are_not() {
        let couple = tie(Sort::Partner, 0.4, 1.0, None);
        let parents = tie(Sort::Up, 0.8, 1.9, Some(1));
        let children = tie(Sort::Down, 0.3, 3.0, Some(0));
        assert!(is_society(0, &[parents, children.clone()]));
        assert!(is_society(0, std::slice::from_ref(&couple)));
        assert!(!is_society(1, &[couple]), "of another kind");

        let one_parent = tie(Sort::Up, 1.0, 1.0, Some(1));
        assert!(!is_society(0, &[one_parent, children]), "a tree");
        assert!(
            !is_society(0, &[tie(Sort::Partner, 1.0, 1.0, None)]),
            "a ring"
        );
        let next = tie(Sort::Partner, 0.8, 1.0, Some(1));
        let previous = tie(Sort::Partner, 0.8, 1.0, Some(0));
        assert!(!is_society(0, &[next, previous]), "a row");
    }
}
