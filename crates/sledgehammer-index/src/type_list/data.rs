//! Lists of members that a compiler laid down as tables: rows of equal size, or pointers to
//! records.

use std::cmp::{Ordering, Reverse};
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap, HashSet};

use super::group::{rising, Group, List, PlaceColumn, Written, FARTHEST};
use super::image::{Image, Places};
use super::owners::{families, grow_together, Family};
use super::{
    Doubt, FunctionTable, Grade, Member, NamedFunction, ProgramType, ProgramTypes, Source, Values,
};

/// Lengths of a row, in bytes.
const ROWS: std::ops::RangeInclusive<u32> = 16..=136;
/// Fewest rows of a table, and fewest pointers in a list.
const FEWEST_ROWS: usize = 4;
/// Share of the rows with a name in every place where a shorter row would begin.
const FULL: f64 = 0.5;
const FEWEST_RECORDS: usize = 3;
/// Farthest place of a record's name.
const FARTHEST_NAME: u32 = 48;
/// Fewest entries of one shape that are looked at.
const FEWEST_ENTRIES: usize = 8;
/// Words in which the end of a table is looked for.
const LONGEST_TABLE: i32 = 1 << 12;
/// Families of lists that are taken from one shape.
const ROUNDS: usize = 4;

/// Runs of pointers that stand next to each other and lead to records with a name at the same
/// place.
fn records(image: &Image) -> Vec<(u32, Vec<List>)> {
    let mut found: Vec<(usize, u32, Vec<List>)> = (0..=FARTHEST_NAME)
        .step_by(8)
        .map(|name| {
            let mut lists = Vec::new();
            let mut run = List {
                at: 0,
                entries: Vec::new(),
            };
            let mut close = |run: &mut List| {
                if run.entries.len() >= FEWEST_RECORDS {
                    lists.push(run.clone());
                }
                run.entries.clear();
            };
            for &(at, to) in &image.pointers {
                let fits = to % 8 == 0 && image.is_data(to) && image.leads_to_name(to + name);
                let next = run.at + 8 * run.entries.len() as u32;
                if !run.entries.is_empty() && (!fits || at != next || image.pointed.holds(at)) {
                    close(&mut run);
                }
                if fits {
                    if run.entries.is_empty() {
                        run.at = at;
                    }
                    run.entries.push(to);
                }
            }
            close(&mut run);
            let names = lists.iter().map(|l| different_names(image, l, name)).sum();
            (names, name, lists)
        })
        .collect();
    // A name differs from entry to entry. Of places that do so equally well, the first one: a
    // later one can be the name of the record behind it.
    let mut out = Vec::new();
    let mut taken = HashSet::new();
    while !found.is_empty() {
        let most = found.iter().map(|f| f.0).max().unwrap_or(0);
        let at = found.iter().position(|f| f.0 as f64 >= 0.95 * most as f64);
        let (_, name, mut lists) = found.remove(at.unwrap_or(0));
        // With another place for the name a part of a list can look like a list.
        lists.retain(|l| {
            let places = || (l.at..).step_by(8).take(l.entries.len());
            let known = places().filter(|at| taken.contains(at)).count();
            taken.extend(places());
            2 * known < l.entries.len()
        });
        if !lists.is_empty() {
            out.push((name, lists));
        }
    }
    out
}

fn different_names(image: &Image, list: &List, name: u32) -> usize {
    let names = list.entries.iter().filter_map(|e| image.name(e + name));
    let names: HashSet<String> = names.map(|t| t.to_text()).collect();
    names.len()
}

/// A table of rows of equal size, by the pointers to names in one column.
struct Rows {
    step: u32,
    names: Vec<u32>,
    /// What stands in the words of a row, counted from the name on and around.
    profile: Vec<Cell>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cell {
    Empty,
    Number,
    Pointer,
    Both,
}

impl Cell {
    fn with(self, other: Cell) -> Cell {
        match (self, other) {
            (Cell::Empty, x) | (x, Cell::Empty) => x,
            (x, y) if x == y => x,
            _ => Cell::Both,
        }
    }

    fn against(self, other: Cell) -> bool {
        matches!(
            (self, other),
            (Cell::Number, Cell::Pointer) | (Cell::Pointer, Cell::Number)
        )
    }
}

/// Tables whose rows hold a name, brought together when their rows can be of one kind. The
/// names at the places in `known` belong to records that stand next to each other.
fn rows(image: &Image, known: &HashSet<u32>) -> Vec<(u32, u32, Vec<List>)> {
    let mut held = Places::new(image.size());
    let mut at_names = Vec::new();
    let free = |at: u32| image.leads_to_name(at) && !known.contains(&at);
    for &(at, _) in image.pointers.iter().filter(|p| free(p.0)) {
        held.insert(at);
        at_names.push(at);
    }
    let mut used = Places::new(image.size());
    let run = |used: &Places, at: u32, step: u32| {
        let holds = |n: &u32| held.holds(at + n * step) && !used.holds(at + n * step);
        (0..1 << 20).take_while(holds).count()
    };
    // The longest runs first. Of runs that are equally long, the one with the shorter rows.
    let mut runs = BinaryHeap::new();
    for &at in &at_names {
        for step in ROWS.step_by(8) {
            if at < step || !held.holds(at - step) {
                let n = run(&used, at, step);
                if n >= FEWEST_ROWS {
                    runs.push((n, Reverse(step), Reverse(at)));
                }
            }
        }
    }
    let mut tables: Vec<Rows> = Vec::new();
    while let Some((n, Reverse(step), Reverse(at))) = runs.pop() {
        // An earlier table can have taken some of the rows.
        let left = run(&used, at, step);
        if left < n {
            if left >= FEWEST_ROWS {
                runs.push((left, Reverse(step), Reverse(at)));
            }
            let mut next = at + step * (left as u32 + 1);
            let end = at + step * n as u32;
            while next < end && run(&used, next, step) == 0 {
                next += step;
            }
            let more = if next < end {
                run(&used, next, step)
            } else {
                0
            };
            if more >= FEWEST_ROWS {
                runs.push((more, Reverse(step), Reverse(next)));
            }
            continue;
        }
        let names: Vec<u32> = (0..n as u32).map(|k| at + k * step).collect();
        // Short tables behind each other, seen in steps of two or more rows at once.
        let more_names = |s: u32| {
            let column = |k: u32| names.iter().filter(|&&n| held.holds(n + k * s)).count();
            (1..step / s).all(|k| column(k) as f64 >= FULL * n as f64)
        };
        let steps = (2..=4).filter(|k| step % (8 * k) == 0).map(|k| step / k);
        if steps.filter(|s| ROWS.contains(s)).any(more_names) {
            continue;
        }
        for &name in &names {
            used.insert(name);
        }
        let (step, names) = longer_rows(image, step, names);
        tables.push(Rows {
            step,
            profile: profile(image, step, &names),
            names,
        });
    }
    let mut tables = one_name(image, tables);
    tables.sort_by_key(|t| (Reverse(t.names.len()), t.names[0]));
    let mut kinds: Vec<(u32, Vec<Cell>, Vec<Rows>)> = Vec::new();
    for table in tables {
        let fit = |kind: &(u32, Vec<Cell>, Vec<Rows>)| {
            let pairs = || kind.1.iter().zip(&table.profile);
            if kind.0 != table.step || pairs().any(|(a, b)| a.against(*b)) {
                return None;
            }
            Some(pairs().filter(|(a, b)| a == b).count())
        };
        let best = (0..kinds.len())
            .filter_map(|n| Some((fit(&kinds[n])?, Reverse(n))))
            .max();
        match best {
            Some((_, Reverse(n))) => {
                for (cell, new) in kinds[n].1.iter_mut().zip(&table.profile) {
                    *cell = cell.with(*new);
                }
                kinds[n].2.push(table);
            }
            None => kinds.push((table.step, table.profile.clone(), vec![table])),
        }
    }
    kinds
        .into_iter()
        .map(|(step, _, tables)| cut_rows(image, step, &tables))
        .collect()
}

/// Several texts in a row look like more rows of a shorter table. Then every second or third
/// one of them holds other things than the ones between.
fn longer_rows(image: &Image, step: u32, names: Vec<u32>) -> (u32, Vec<u32>) {
    let mixed = |step: u32, names: &[u32]| {
        let cells = profile(image, step, names);
        cells.iter().filter(|c| **c == Cell::Both).count()
    };
    if mixed(step, &names) == 0 {
        return (step, names);
    }
    for k in 2..=4 {
        let longer = step * k as u32;
        if longer > *ROWS.end() || names.len() < FEWEST_ROWS * k {
            break;
        }
        let parts = (0..k).map(|n| names.iter().skip(n).step_by(k).copied().collect::<Vec<_>>());
        if parts.clone().all(|part| mixed(longer, &part) == 0) {
            return (longer, parts.into_iter().next().unwrap_or_default());
        }
    }
    (step, names)
}

fn profile(image: &Image, step: u32, names: &[u32]) -> Vec<Cell> {
    let mut profile = vec![Cell::Empty; (step / 8) as usize];
    for &name in &names[..names.len() - 1] {
        for (n, cell) in profile.iter_mut().enumerate() {
            let at = name + 8 * n as u32;
            *cell = cell.with(match image.pointer(at) {
                Some(_) => Cell::Pointer,
                None if image.number(at, 4) == 0 && image.number(at + 4, 4) == 0 => Cell::Empty,
                None => Cell::Number,
            });
        }
    }
    profile
}

/// Rows can hold several texts. Of tables that lie in each other, the one remains whose names
/// differ from row to row and have no blanks, or the first one.
fn one_name(image: &Image, mut tables: Vec<Rows>) -> Vec<Rows> {
    tables.retain(|t| !describes(image, t));
    tables.sort_by_key(|t| t.names[0]);
    let mut kept: Vec<Rows> = Vec::new();
    for table in tables {
        let (at, n) = (table.names[0], table.names.len());
        let inside = kept
            .iter_mut()
            .rev()
            .take(8)
            .find(|t| t.step == table.step && at < t.names[0] + t.step * t.names.len() as u32);
        match inside {
            None => kept.push(table),
            Some(other) if 2 * n > other.names.len() => {
                let good = good_names(image, &table.names) as f64;
                if good > 1.1 * good_names(image, &other.names) as f64 {
                    *other = table;
                }
            }
            Some(_) => {}
        }
    }
    kept
}

/// The texts are descriptions, and the names stand elsewhere in the same rows.
fn describes(image: &Image, table: &Rows) -> bool {
    let words = |distance: i32| {
        let texts = table
            .names
            .iter()
            .filter_map(|&n| image.name(n.checked_add_signed(distance)?));
        texts.filter(|t| t.one_word()).count()
    };
    let all = table.names.len();
    let around = (-(table.step as i32) + 8..table.step as i32).step_by(8);
    2 * words(0) < all && around.filter(|d| *d != 0).any(|d| 2 * words(d) >= all)
}

fn good_names(image: &Image, names: &[u32]) -> usize {
    let texts = names.iter().filter_map(|&n| image.name(n));
    let texts: HashSet<String> = texts
        .filter(|t| t.one_word())
        .map(|t| t.to_text())
        .collect();
    texts.len()
}

/// Finds where in the rows the name stands, by what points at the tables, and cuts tables that
/// follow each other apart.
fn cut_rows(image: &Image, step: u32, tables: &[Rows]) -> (u32, u32, Vec<List>) {
    let mut starts: BTreeMap<u32, usize> = BTreeMap::new();
    for table in tables {
        for before in (0..step).step_by(8) {
            if table.names[0]
                .checked_sub(before)
                .is_some_and(|at| image.pointed.holds(at))
            {
                *starts.entry(before).or_default() += 1;
            }
        }
    }
    let best = starts
        .iter()
        .max_by_key(|(before, count)| (**count, Reverse(**before)));
    let name = best.map_or(0, |(before, _)| *before);
    let mut lists = Vec::new();
    for table in tables {
        let mut entries: Vec<u32> = Vec::new();
        for row in table.names.iter().filter_map(|n| n.checked_sub(name)) {
            if entries.len() >= 2 && image.pointed.holds(row) {
                lists.push(List {
                    at: entries[0],
                    entries: std::mem::take(&mut entries),
                });
            }
            entries.push(row);
        }
        if let Some(&at) = entries.first() {
            lists.push(List { at, entries });
        }
    }
    (step, name, lists)
}

/// Whether the numbers of a group are places in objects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Meaning {
    Places,
    /// They count by one or double, as the values of a list of choices do, they never start
    /// again, they stand farther apart than members do, or few are a multiple of four.
    Values,
}

fn meaning(group: &Group<'_>) -> Meaning {
    if group.reading.place.is_none() {
        return Meaning::Places;
    }
    let (mut steps, mut choices, mut close) = (0, 0, 0);
    let (mut all, mut whole) = (0, 0);
    let mut spans = Vec::new();
    for list in group.lists.iter().filter(|l| l.entries.len() >= 3) {
        let entries = list.entries.iter();
        let numbers: Vec<u32> = entries
            .filter_map(|&e| group.entry(e))
            .map(|p| p.0)
            .collect();
        all += numbers.len();
        whole += numbers.iter().filter(|n| **n % 4 == 0).count();
        let line = rising(&numbers);
        for pair in line.windows(2) {
            let (a, b) = (numbers[pair[0]], numbers[pair[1]]);
            steps += 1;
            choices += usize::from(b == 2 * a || b == a + 1);
            close += usize::from(matches!(b - a, 1 | 2 | 4 | 8 | 16));
        }
        if let (Some(low), Some(high)) = (numbers.iter().min(), numbers.iter().max()) {
            spans.push((*low, *high));
        }
    }
    let again = spans.windows(2).filter(|w| w[1].0 <= w[0].1).count();
    if choices as f64 > 0.6 * steps.max(1) as f64
        || spans.len() < 3
        || (close as f64) < 0.4 * steps.max(1) as f64
        || 2 * whole < all
        || (again as f64) < 0.5 * (spans.len() - 1) as f64
    {
        Meaning::Values
    } else {
        Meaning::Places
    }
}

/// Reads every list that lies in data.
pub(super) fn read(image: &Image, tell: &dyn Fn(String)) -> ProgramTypes {
    let mut found = ProgramTypes::default();
    let mut known = HashSet::new();
    for (name, lists) in records(image) {
        read_shape(image, None, name, lists, tell, &mut found);
        let members = found.types.iter().flat_map(|t| &t.members);
        known.extend(members.map(|m| m.at + name));
    }
    for (step, name, lists) in rows(image, &known) {
        read_shape(image, Some(step), name, lists, tell, &mut found);
    }
    found
}

/// Reads the lists of one shape. Lists that one reading does not explain get another one.
fn read_shape(
    image: &Image,
    step: Option<u32>,
    name: u32,
    mut lists: Vec<List>,
    tell: &dyn Fn(String),
    found: &mut ProgramTypes,
) {
    for _ in 0..ROUNDS {
        if lists.iter().map(|l| l.entries.len()).sum::<usize>() < FEWEST_ENTRIES {
            return;
        }
        let mut group = Group::new(image, step, name, lists);
        group.settle();
        if group.entries() >= 40 {
            describe(&group, tell);
        }
        if group.reading.place.is_none() && group.reading.written.is_empty() {
            without_places(image, &group, found);
            return;
        }
        let all = std::mem::take(&mut group.lists);
        let explained = |l: &List| {
            let read = l.entries.iter().filter(|&&e| group.entry(e).is_some());
            2 * read.count() >= l.entries.len()
        };
        let (known, rest) = all.into_iter().partition(explained);
        (group.lists, lists) = (known, rest);
        if meaning(&group) == Meaning::Values {
            without_places(image, &group, found);
        } else {
            lists = with_places(image, group, lists, tell, found);
        }
    }
}

fn describe(group: &Group<'_>, tell: &dyn Fn(String)) {
    let reading = &group.reading;
    let shape = group
        .step
        .map_or("records".into(), |s| format!("rows of {s} bytes"));
    let place = reading.place.as_ref().map(|p| {
        format!(
            "place at +{} ({} bytes, {} kinds, {:.0} explained, {:.2} by one)",
            p.at,
            p.width,
            p.kinds.len(),
            p.score,
            p.by_one
        )
    });
    tell(format!(
        "{shape}, name at +{}: {} lists, {} entries, kind {:?}, {}, {} from tiny functions, {:?}",
        group.name,
        group.lists.len(),
        group.entries(),
        reading.kind,
        place.unwrap_or_else(|| "no place".into()),
        reading.written.len(),
        meaning(group),
    ));
}

/// Whether the tables of a group end with an empty row.
fn image_ends(image: &Image, group: &Group<'_>) -> bool {
    let Some(step) = group.step else {
        return false;
    };
    let ends = group
        .lists
        .iter()
        .filter(|l| is_empty(image, l.at + step * l.entries.len() as u32, step));
    ends.count() as f64 >= 0.75 * group.lists.len() as f64
}

fn is_empty(image: &Image, row: u32, step: u32) -> bool {
    (0..step)
        .step_by(4)
        .all(|at| image.number(row + at, 4) == 0)
}

/// Tables of a few rows that look like the known ones and end with an empty row. Something
/// must point at their start.
fn short_tables(image: &Image, group: &Group<'_>) -> Vec<List> {
    let Some(step) = group.step else {
        return Vec::new();
    };
    let shape = group.shape();
    let kinds = group.readable();
    let taken: HashSet<u32> = group
        .lists
        .iter()
        .flat_map(|l| &l.entries)
        .copied()
        .collect();
    let mut found = Vec::new();
    for &(at, _) in &image.pointers {
        let Some(start) = at.checked_sub(group.name) else {
            continue;
        };
        if !image.leads_to_name(at) || !image.pointed.holds(start) || taken.contains(&start) {
            continue;
        }
        let fits = |row: &u32| {
            image.leads_to_name(row + group.name)
                && kinds.contains(&group.kind_at(*row))
                && group.fits(*row, &shape)
        };
        let rows = (0..FEWEST_ROWS as u32).map(|n| start + n * step);
        let entries: Vec<u32> = rows.take_while(fits).collect();
        let end = start + step * entries.len() as u32;
        if !entries.is_empty() && entries.len() < FEWEST_ROWS && is_empty(image, end, step) {
            found.push(List { at: start, entries });
        }
    }
    found
}

/// Share of the functions in a table that stand there once.
const OWN: f64 = 0.8;
/// Longest list that is taken on the word of its owner alone.
const LONGEST_SHORT: u32 = 64;

/// Lists that are too short to be told from other data by themselves, or that another table
/// hid, but that a record laid out like the known owners points to and counts.
fn short_lists(image: &Image, group: &Group<'_>, families: &[Family]) -> Vec<List> {
    let known: HashSet<u32> = group.lists.iter().map(|l| l.at).collect();
    let taken: HashSet<u32> = group
        .lists
        .iter()
        .flat_map(|l| &l.entries)
        .copied()
        .collect();
    let mut found: BTreeMap<u32, List> = BTreeMap::new();
    for family in families.iter().filter(|f| f.owners.len() >= FEWEST_ENTRIES) {
        for &(at, to) in &image.pointers {
            if known.contains(&to) || found.contains_key(&to) || !image.is_data(to) {
                continue;
            }
            let Some((Some(count @ 1..=LONGEST_SHORT), size)) = family.other(image, at) else {
                continue;
            };
            let entry = |n: u32| match group.step {
                Some(step) => Some(to + n * step),
                None => image.pointer(to + 8 * n),
            };
            let fits = |entry: &u32| {
                image.is_data(*entry)
                    && image.leads_to_name(entry + group.name)
                    && !taken.contains(entry)
            };
            let entries = (0..count).map(|n| entry(n).filter(fits));
            let Some(entries) = entries.collect::<Option<Vec<u32>>>() else {
                continue;
            };
            let list = List { at: to, entries };
            let far = group.farthest(&list);
            if size.is_none_or(|size| far.is_none_or(|far| size > far)) {
                found.insert(to, list);
            }
        }
    }
    found.into_values().collect()
}

/// The types that own the lists of a group. Gives back the lists of `rest` that are none of
/// theirs.
fn with_places(
    image: &Image,
    mut group: Group<'_>,
    mut rest: Vec<List>,
    tell: &dyn Fn(String),
    found: &mut ProgramTypes,
) -> Vec<List> {
    let ends = image_ends(image, &group);
    if ends {
        let short = short_tables(image, &group);
        group.extend(short);
    }
    let mut families = families(image, &group);
    let by_itself: HashSet<u32> = group.lists.iter().map(|l| l.at).collect();
    let short = if ends {
        Vec::new()
    } else {
        short_lists(image, &group, &families)
    };
    // Lists that break the order, such as those of a type that keeps one of several members.
    let known: Vec<List> = rest
        .extract_if(.., |l| owned_by(image, &group, &families, l))
        .collect();
    let unread = |l: &&List| {
        let kinds = group.readable();
        2 * l
            .entries
            .iter()
            .filter(|&&e| !kinds.contains(&group.kind_at(e)))
            .count()
            > l.entries.len()
    };
    let unruly = known.iter().chain(short.iter().filter(unread));
    let unruly: HashSet<u32> = unruly.map(|l| l.at).collect();
    if !short.is_empty() || !known.is_empty() {
        let twice: HashSet<u32> = known.iter().map(|l| l.at).collect();
        let short = short.into_iter().filter(|l| !twice.contains(&l.at));
        group.extend(known.into_iter().chain(short).collect());
        families = super::owners::families(image, &group);
    }
    tell(format!("  {} lists with the short ones", group.lists.len()));
    let told = told_sizes(&group);
    if families.iter().all(|f| f.way.size.is_none()) && told.is_empty() && !places_differ(&group) {
        return rest;
    }
    let mut owned = HashSet::new();
    for family in &families {
        tell(format!(
            "  {} owners, length of the list {}, size {}, {} named, {} with a parent",
            family.owners.len(),
            if family.way.count.is_some() {
                "known"
            } else {
                "not kept"
            },
            if family.way.size.is_some() {
                "known"
            } else {
                "not kept"
            },
            family.owners.iter().filter(|o| o.name.is_some()).count(),
            family.owners.iter().filter(|o| o.parent.is_some()).count(),
        ));
        for owner in &family.owners {
            owned.insert(owner.list);
            let size = owner.size.or_else(|| told.get(&owner.list).copied());
            let mut members = members(image, &group, &group.lists[owner.list], size, &unruly);
            for m in members
                .iter_mut()
                .filter(|m| family.unclear_names && !m.part)
            {
                m.grade = Grade::Lead;
                m.doubt = m.doubt.or(Some(Doubt::Name));
            }
            found.types.push(ProgramType {
                name: owner.name.clone(),
                parent: owner.parent.and_then(|p| family.owners[p].name.clone()),
                parent_record: owner.parent.map(|p| family.owners[p].at),
                size,
                members,
                record: Some(owner.at),
                source: Source::Data(group.lists[owner.list].at),
            });
        }
    }
    for (n, list) in group.lists.iter().enumerate() {
        if owned.contains(&n) || !by_itself.contains(&list.at) {
            continue;
        }
        let size = told.get(&n).copied();
        found.types.push(ProgramType {
            name: None,
            parent: None,
            parent_record: None,
            size,
            members: members(image, &group, list, size, &unruly),
            record: None,
            source: Source::Data(list.at),
        });
    }
    rest
}

/// Whether nearly all members of a list stand at a place of their own. Without a size to
/// compare with, this is the least that places must do.
fn places_differ(group: &Group<'_>) -> bool {
    let (mut all, mut different) = (0, 0);
    for list in &group.lists {
        let places = list
            .entries
            .iter()
            .filter_map(|&e| group.entry(e))
            .filter(|p| p.0 > 0);
        let places: Vec<Written> = places.collect();
        all += places.len();
        different += places.iter().collect::<HashSet<_>>().len();
    }
    different as f64 >= 0.85 * all as f64
}

/// One of the families owns the list: the length of it and the size of the type fit.
fn owned_by(image: &Image, group: &Group<'_>, families: &[Family], list: &List) -> bool {
    let far = group.farthest(list);
    let count = list.entries.len() as u32;
    let fits = |family: &Family, at: u32| {
        family.other(image, at).is_some_and(|(c, size)| {
            c.is_none_or(|c| c == count)
                && size.is_some_and(|size| far.is_some_and(|far| size > far))
        })
    };
    let mut at = image.pointing(list.at);
    at.any(|at| families.iter().any(|f| fits(f, at)))
}

/// The number that the entries of one kind repeat in a list.
struct Told {
    list: usize,
    size: u32,
    /// It is the same in all of them and larger than the last place.
    fits: bool,
    /// There is more than one of them.
    again: bool,
}

/// A number that all members of a list repeat and that is larger than their last place: the
/// size of the type, told by its members. By list.
fn told_sizes(group: &Group<'_>) -> HashMap<usize, u32> {
    let place = group.reading.place.as_ref().map(|p| p.at / 4 * 4);
    let mut best: HashMap<usize, u32> = HashMap::new();
    for at in (0..group.length())
        .step_by(4)
        .filter(|at| Some(*at) != place)
    {
        let Some(numbers) = group.numbers(at, 4) else {
            continue;
        };
        let mut by_kind: BTreeMap<Option<u32>, Vec<Told>> = BTreeMap::new();
        for (n, list) in group.lists.iter().enumerate() {
            let last = group.last(list);
            let mut seen: BTreeMap<Option<u32>, (usize, HashSet<u32>)> = BTreeMap::new();
            for &entry in &list.entries {
                let number = numbers[group.index(entry)];
                let seen = seen.entry(group.kind_of(entry)).or_default();
                seen.0 += 1;
                seen.1.insert(number);
            }
            for (kind, (entries, numbers)) in seen {
                let one = numbers.iter().min().copied().unwrap_or(0);
                let fits = numbers.len() == 1 && one > last && one < FARTHEST;
                by_kind.entry(kind).or_default().push(Told {
                    list: n,
                    size: one,
                    fits,
                    again: entries > 1,
                });
            }
        }
        let mut told = HashMap::new();
        for lists in by_kind.values() {
            // One entry repeats nothing.
            let again: Vec<&Told> = lists.iter().filter(|l| l.again).collect();
            let fits = again.iter().filter(|l| l.fits).count();
            let different: HashSet<u32> = again.iter().map(|l| l.size).collect();
            if again.len() >= FEWEST_ENTRIES
                && fits as f64 > 0.97 * again.len() as f64
                && different.len() as f64 > 0.2 * again.len() as f64
                && grow_together(
                    again
                        .iter()
                        .map(|l| (group.last(&group.lists[l.list]), l.size)),
                )
            {
                told.extend(lists.iter().filter(|l| l.fits).map(|l| (l.list, l.size)));
            }
        }
        if told.len() > best.len() {
            best = told;
        }
    }
    best
}

fn members(
    image: &Image,
    group: &Group<'_>,
    list: &List,
    size: Option<u32>,
    unruly: &HashSet<u32>,
) -> Vec<Member> {
    let unruly = unruly.contains(&list.at);
    let place = |&entry: &u32| {
        let column = group.reading.place.as_ref().filter(|_| unruly);
        let number = |p: &PlaceColumn| (image.number(entry + p.at, p.width), None);
        group.entry(entry).or_else(|| column.map(number))
    };
    let places: Vec<Option<Written>> = list.entries.iter().map(place).collect();
    let known: Vec<usize> = (0..places.len()).filter(|&n| places[n].is_some()).collect();
    let numbers: Vec<u32> = known
        .iter()
        .filter_map(|&n| places[n])
        .map(|p| p.0)
        .collect();
    let line: HashSet<usize> = rising(&numbers).into_iter().map(|n| known[n]).collect();
    // Neighbours with the same name are one member and its parts. The one that stands farthest
    // is the member.
    let name = |n: usize| group.name_of(list.entries[n]);
    let far = |n: usize| places[n].map_or(u32::MAX, |p| p.0);
    let mut heads: HashMap<usize, usize> = HashMap::new();
    let mut first: Vec<usize> = Vec::with_capacity(places.len());
    for n in 0..places.len() {
        let before = (n.saturating_sub(3)..n).rev().find(|&b| name(b) == name(n));
        let of = before.map_or(n, |b| first[b]);
        first.push(of);
        let head = heads.entry(of).or_insert(n);
        if far(n) >= far(*head) {
            *head = n;
        }
    }
    let heads: HashSet<usize> = heads.into_values().collect();
    // A place of 0 behind other places says nothing about the object.
    let nowhere = |n: usize| places[n].is_some_and(|p| p.0 == 0) && !line.contains(&n);
    let is_part = |n: usize| !heads.contains(&n) || nowhere(n);
    let mut claimed: HashMap<Written, usize> = HashMap::new();
    for n in (0..places.len()).filter(|&n| !is_part(n)) {
        if let Some(place) = places[n] {
            *claimed.entry(place).or_default() += 1;
        }
    }
    let member = |(n, &entry): (usize, &u32)| {
        let place = places[n].filter(|_| !nowhere(n));
        let part = is_part(n);
        let doubt = place.and_then(|place| {
            if size.is_some_and(|size| place.0 >= size) {
                Some(Doubt::Outside)
            } else if !part && claimed.get(&place).is_some_and(|c| *c > 1) {
                Some(Doubt::Shared)
            } else if size.is_none() {
                Some(Doubt::Unconfirmed)
            } else if unruly || !part && place.1.is_none() && !line.contains(&n) {
                Some(Doubt::Order)
            } else {
                None
            }
        });
        Member {
            name: image
                .name(entry + group.name)
                .map(|t| t.to_text())
                .unwrap_or_default(),
            other_names: Vec::new(),
            offset: place.map(|p| p.0),
            bit: place.and_then(|p| p.1),
            kind: group.kind_of(entry).map(|k| k.to_string()),
            grade: if doubt.is_none() && !part && place.is_some() {
                Grade::Sure
            } else {
                Grade::Lead
            },
            doubt,
            part,
            at: entry,
        }
    };
    list.entries.iter().enumerate().map(member).collect()
}

/// What a word of a table is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Sort {
    Number,
    Code,
    Data,
}

impl Sort {
    /// `None` for an empty word.
    fn of(image: &Image, at: u32) -> Option<Self> {
        match image.pointer(at) {
            Some(to) if image.is_code(to) => Some(Sort::Code),
            Some(_) => Some(Sort::Data),
            None => (image.number(at, 4) | image.number(at + 4, 4) != 0).then_some(Sort::Number),
        }
    }
}

/// Where a row of the table around `list` can start, counted from an entry. A table goes on as
/// long as its words are of the sorts that stand in their column, also in rows whose name cannot
/// be read. It has to end where a row ends, seen from both sides. Empty words at an end can
/// belong to the table or lie behind it, and at a place that something points to another table
/// can begin.
fn edges(image: &Image, list: &List, name: i32, row: i32) -> Vec<i32> {
    let words = row / 8;
    let column = |k: i32| k.rem_euclid(words);
    let (Some(&first), Some(&last)) = (list.entries.first(), list.entries.last()) else {
        return Vec::new();
    };
    let Some(first_name) = first.checked_add_signed(name) else {
        return Vec::new();
    };
    let sort = |k: i32| Some(Sort::of(image, first_name.checked_add_signed(8 * k)?));
    let last = (last - first) as i32 / 8;
    let seen: HashSet<(i32, Option<Sort>)> = (0..=last)
        .filter_map(|k| Some((column(k), sort(k)?)))
        .collect();
    let starts = |with_empty: bool| -> Option<Vec<i32>> {
        let goes_on = |k: i32| {
            sort(k).is_some_and(|sort| {
                let empty = || with_empty || seen.contains(&(column(k), Some(Sort::Number)));
                seen.contains(&(column(k), sort)) || sort.is_none() && empty()
            })
        };
        let is_empty = |k: &i32| sort(*k).flatten().is_none();
        let before = (-LONGEST_TABLE..0).rev().find(|&k| !goes_on(k))?;
        let behind = (last + 1..last + LONGEST_TABLE).find(|&k| !goes_on(k))?;
        let first = (before + 1..0).find(|k| !is_empty(k)).unwrap_or(0);
        let end = (last..behind).rev().find(|k| !is_empty(k))? + 1;
        let pointed = |k: &i32| {
            let at = first_name.checked_add_signed(8 * k);
            at.is_some_and(|at| image.pointed.holds(at))
        };
        let ends = (end..=behind).chain((last + 1..behind).filter(pointed));
        let ends: HashSet<i32> = ends.map(column).collect();
        let starts = (before + 1..=first).chain((before + 1..=0).filter(pointed));
        let starts: BTreeSet<i32> = starts.map(column).collect();
        let both = starts.into_iter().filter(|c| ends.contains(c));
        Some(both.map(|c| name + 8 * c).collect())
    };
    let strict = starts(false).unwrap_or_default();
    if strict.is_empty() {
        return starts(true).unwrap_or_default();
    }
    strict
}

/// Lists of a group whose numbers are no places, each judged alone: names of functions, or
/// names of numbers.
fn without_places(image: &Image, group: &Group<'_>, found: &mut ProgramTypes) {
    let text = |entry: u32| {
        image
            .name(entry + group.name)
            .map(|t| t.to_text())
            .unwrap_or_default()
    };
    if group.step.is_none() {
        return;
    }
    // The names alone do not say where a row starts. The function can stand behind its name or
    // before it, and the same program can have both. So the places that lie as far from the
    // name in the row before and in the row behind count as well.
    let name = group.name as i32;
    let row = group.length() as i32;
    let columns: Vec<i32> = (0..row)
        .step_by(8)
        .chain((name + 8 - row..0).step_by(8))
        .chain((row..name + row).step_by(8))
        .filter(|at| *at != name)
        .collect();
    let function = |entry: u32, at: i32| {
        let target = image.pointer(entry.checked_add_signed(at)?);
        target.filter(|t| image.is_code(*t))
    };
    // A function that belongs to a name is there once. One that many rows share, such as the
    // reader of a kind of field, has a name of its own.
    let own: HashSet<i32> = columns
        .iter()
        .copied()
        .filter(|&at| {
            let places = group.lists.iter().flat_map(|l| &l.entries);
            let targets: Vec<u32> = places.filter_map(|&e| function(e, at)).collect();
            let different: HashSet<&u32> = targets.iter().collect();
            different.len() as f64 >= OWN * targets.len() as f64
        })
        .collect();
    // Rows that point to each other are a chain. A text at the start of a row is not the name of
    // the one that points there. The last row points nowhere, so it is none of the entries.
    let rows: BTreeSet<u32> = group
        .lists
        .iter()
        .flat_map(|l| &l.entries)
        .copied()
        .collect();
    let is_chain = |entry: u32| {
        let Some(to) = image.pointer(entry + group.name) else {
            return false;
        };
        let Some(row) = rows.range(..=to).next_back() else {
            return false;
        };
        // Names often lie right behind their table, where a next row would be. A real one holds
        // functions, too.
        let behind = (to - row) / group.length();
        let next = row + behind * group.length();
        let code = |at: u32| image.pointer(at).is_some_and(|to| image.is_code(to));
        let mut words = (0..group.length()).step_by(8);
        behind < 2 && words.any(|at| code(entry + at) && code(next + at))
    };
    for list in &group.lists {
        if list.entries.iter().any(|&e| is_chain(e)) {
            continue;
        }
        let code = |at: i32| -> Option<Vec<u32>> {
            list.entries.iter().map(|&e| function(e, at)).collect()
        };
        // Where the first row starts, when the function stands at `at`.
        let start = |at: i32| {
            list.at.checked_add_signed(if at < 0 {
                at
            } else if at < row {
                0
            } else {
                name
            })
        };
        let pointed = |at: i32| start(at).is_some_and(|s| image.pointed.holds(s));
        // The last function of a list that ends right before the table, or the first one of a
        // list that begins right behind it, is none of the table's.
        let strange = |at: i32| {
            let (end, beside) = if at < name {
                (list.entries.first(), at - 8)
            } else {
                (list.entries.last(), at + 8)
            };
            end.is_some_and(|&e| function(e, beside).is_some())
        };
        let full = columns.iter().filter_map(|&at| Some((at, code(at)?)));
        let full: Vec<(i32, Vec<u32>)> = full.collect();
        // Of several, the one whose table something points at, or the first. One row further
        // can stand a function for every name, too. Then the edges of the table must tell
        // which one is right.
        let first = full.iter().find(|c| pointed(c.0)).or(full.first());
        let twin = first.and_then(|f| full.iter().find(|c| (c.0 - f.0).abs() == row));
        // `Greater` when a row is more likely to hold its function at `a` than at `b`.
        let choice = |a: i32, b: i32, neighbours: bool| {
            let mut edge = edges(image, list, name, row).into_iter().map(|start| {
                let start = start - if start > name { row } else { 0 };
                let holds = |at: i32| at >= start && at < start + row;
                holds(a).cmp(&holds(b))
            });
            let one = edge.next().unwrap_or(Ordering::Equal);
            let agree = edge.all(|e| e == one);
            let beside = strange(b).cmp(&strange(a));
            let beside = if neighbours { beside } else { Ordering::Equal };
            let other = match pointed(a).cmp(&pointed(b)) {
                by_pointer if by_pointer == beside.reverse() => Ordering::Equal,
                by_pointer => by_pointer.then(beside),
            };
            if agree { one } else { Ordering::Equal }.then(other)
        };
        let best = match (first, twin) {
            (Some(first), Some(twin)) => match choice(first.0, twin.0, true) {
                Ordering::Greater => Some(first),
                Ordering::Less => Some(twin),
                Ordering::Equal => continue,
            },
            // One row further, a name has no function. That can be so in the right order, too.
            (Some(first), None) => {
                let at = first.0;
                let other = if at < name { at + row } else { at - row };
                if choice(at, other, false) == Ordering::Less {
                    continue;
                }
                Some(first)
            }
            _ => None,
        };
        if let Some(&(target, ref targets)) = best {
            let different: HashSet<u32> = targets.iter().copied().collect();
            if own.contains(&target) && different.len() as f64 >= OWN * targets.len() as f64 {
                let first = start(target).unwrap_or(list.at);
                let shift = first as i32 - list.at as i32;
                found
                    .function_tables
                    .extend(group.step.map(|step| FunctionTable {
                        start: first,
                        step,
                        name: (name - shift) as u32,
                        target: (target - shift) as u32,
                        rows: list.entries.len(),
                        pointed: image.pointing(first).next().is_some(),
                    }));
                let rows = list.entries.iter().zip(targets);
                found
                    .functions
                    .extend(rows.map(|(&at, &code)| NamedFunction {
                        name: text(at),
                        code,
                        at: at.wrapping_add_signed(shift),
                    }));
            }
            continue;
        }
        let counting = |at: u32| -> Option<Vec<u32>> {
            let words = list.entries.iter().map(|e| image.pointer((e + at) & !7));
            if words.flatten().next().is_some() {
                return None;
            }
            let numbers: Vec<u32> = list
                .entries
                .iter()
                .map(|e| image.number(e + at, 4))
                .collect();
            let different: HashSet<u32> = numbers.iter().copied().collect();
            let ones = numbers
                .windows(2)
                .filter(|w| w[1].wrapping_sub(w[0]) == 1)
                .count();
            (different.len() == numbers.len() && ones as f64 >= 0.6 * (numbers.len() - 1) as f64)
                .then_some(numbers)
        };
        if let Some(numbers) = (0..group.length()).step_by(4).find_map(counting) {
            found.values.push(Values {
                name: None,
                values: list.entries.iter().map(|&e| text(e)).zip(numbers).collect(),
                source: Source::Data(list.at),
            });
        }
    }
}
