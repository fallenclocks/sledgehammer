//! The types that own lists of members: how a type's record keeps the length of its list, its
//! name, its size and its parent.

use std::collections::{HashMap, HashSet};

use super::group::Group;
use super::image::Image;

/// Bytes around the pointer to a list that are looked at when its length stands there too.
const NEAR: i32 = 96;
/// The same when no length is found. Then a name and a size must both be there.
const FAR: i32 = 256;
/// Ways of keeping the length that one shape of list can have.
const WAYS: usize = 8;
/// Fewest types of one kind.
const FEWEST: usize = 5;
/// Pairs of types that must show whether sizes grow with the last place.
const FEWEST_PAIRS: usize = 20;
/// Largest size of an object.
const LARGEST: u32 = 1 << 24;

/// One place that points to a list.
#[derive(Debug, Clone)]
pub(super) struct Owner {
    pub at: u32,
    /// Position in [`Group::lists`].
    pub list: usize,
    count: u32,
    /// Largest place in the list.
    pub last: u32,
    pub name: Option<String>,
    pub size: Option<u32>,
    /// Position of the parent among the owners of the family.
    pub parent: Option<usize>,
}

/// Where the record of an owner keeps what, counted from the pointer to its list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) struct Way {
    /// The length of the list: distance, first bit and number of bits.
    pub count: Option<(i32, u32, u32)>,
    pub name: Option<i32>,
    /// Distance and width.
    pub size: Option<(i32, u8)>,
}

/// Owners whose records are laid out alike.
#[derive(Debug, Default)]
pub(super) struct Family {
    pub way: Way,
    pub owners: Vec<Owner>,
    /// The names may be those of the record beside.
    pub unclear_names: bool,
}

impl Family {
    /// The record at `at` as an owner of this family would keep it: the length of its list,
    /// and the size of its objects. `None` when a name or a number is missing.
    pub fn other(&self, image: &Image, at: u32) -> Option<(Option<u32>, Option<u32>)> {
        let count = self
            .way
            .count
            .map(|(d, shift, bits)| near(image, at, d, 4) >> shift & (u32::MAX >> (32 - bits)));
        if let Some(distance) = self.way.name {
            name_near(image, at, distance)?;
        }
        let size = self.way.size.map(|(d, width)| near(image, at, d, width));
        let sound = size.is_none_or(|s| s > 0 && s <= LARGEST);
        (sound && (self.way.name.is_some() || size.is_some())).then_some((count, size))
    }
}

/// Reads `width` bytes at a distance from a place.
fn near(image: &Image, at: u32, distance: i32, width: u8) -> u32 {
    at.checked_add_signed(distance)
        .map_or(0, |at| image.number(at, width))
}

fn name_near(image: &Image, at: u32, distance: i32) -> Option<String> {
    let text = image.name(at.checked_add_signed(distance)?)?;
    Some(text.to_text())
}

/// Every type that owns a list of the group, brought together by the way its record is laid out.
pub(super) fn families(image: &Image, group: &Group<'_>) -> Vec<Family> {
    let mut left: Vec<Owner> = Vec::new();
    for (n, list) in group.lists.iter().enumerate() {
        let last = group.last(list);
        left.extend(image.pointing(list.at).map(|at| Owner {
            at,
            list: n,
            count: list.entries.len() as u32,
            last,
            name: None,
            size: None,
            parent: None,
        }));
    }
    let mut families = Vec::new();
    for _ in 0..WAYS {
        let Some((count, counted, rest)) = counted(image, &left) else {
            break;
        };
        families.extend(by_name(image, counted).into_iter().map(|owners| Family {
            unclear_names: false,
            way: Way {
                count: Some(count),
                ..Way::default()
            },
            owners,
        }));
        left = rest;
    }
    families.extend(uncounted(image, &left));
    for family in &mut families {
        if family.way.count.is_some() {
            read_sizes(image, family);
            read_names(image, family);
        }
        read_parents(image, &mut family.owners);
    }
    families
}

type Counted = ((i32, u32, u32), Vec<Owner>, Vec<Owner>);

/// Owners that keep the length of their list at the same place, with that place, and the others.
fn counted(image: &Image, owners: &[Owner]) -> Option<Counted> {
    let weight = |o: &Owner| f64::from(o.count.min(8)) - 1.0;
    let mut best = (0.0, (0, 0, 32), Vec::new());
    for distance in (-NEAR..NEAR).step_by(4) {
        let numbers: Vec<u32> = owners
            .iter()
            .map(|o| near(image, o.at, distance, 4))
            .collect();
        for shift in 0..32 {
            let fits = |bits: u32| {
                let mask = u32::MAX >> (32 - bits);
                let pairs = owners.iter().zip(&numbers);
                pairs.map(move |(o, n)| n >> shift & mask == o.count & mask)
            };
            let score = |fit: &mut dyn Iterator<Item = bool>| -> f64 {
                owners
                    .iter()
                    .zip(fit)
                    .filter(|x| x.1)
                    .map(|x| weight(x.0))
                    .sum()
            };
            if score(&mut fits(4)) <= best.0 {
                continue;
            }
            for bits in [32u32, 16, 11, 8, 7, 6, 5] {
                if shift + bits > 32 || bits % 8 == 0 && shift % 8 != 0 {
                    continue;
                }
                let whole = |x: (bool, &Owner)| x.0 && (bits == 32 || x.1.count < 1 << bits);
                let fit: Vec<bool> = fits(bits).zip(owners).map(whole).collect();
                let sum = score(&mut fit.iter().copied()) * (1.0 + 0.002 * f64::from(bits));
                if sum > best.0 {
                    best = (sum, (distance, shift, bits), fit);
                }
            }
        }
    }
    let (score, way, fit) = best;
    let mut counted = Vec::new();
    let mut rest = Vec::new();
    for (owner, fits) in owners.iter().zip(fit) {
        if fits { &mut counted } else { &mut rest }.push(owner.clone());
    }
    let lengths: HashSet<u32> = counted.iter().map(|o| o.count).collect();
    (score >= 30.0 && lengths.len() >= 4).then_some((way, counted, rest))
}

/// Whether something points between two words of a record. Then another record starts there.
fn border(image: &Image, at: u32, distance: i32) -> bool {
    let Some(to) = at.checked_add_signed(distance) else {
        return true;
    };
    let (from, to) = (at.min(to) & !7, at.max(to));
    (from + 8..=to).step_by(8).any(|at| image.pointed.holds(at))
}

/// Which owners have a text at a distance, and how many different ones there are. Texts with
/// blanks are explanations and do not count, and neither do texts of the next record.
fn texts(image: &Image, owners: &[Owner], distance: i32) -> (Vec<Option<String>>, usize, usize) {
    let texts: Vec<Option<String>> = owners
        .iter()
        .map(|o| name_near(image, o.at, distance))
        .collect();
    let words = texts
        .iter()
        .zip(owners)
        .filter(|(_, o)| !border(image, o.at, distance));
    let words = words.filter_map(|(t, _)| t.as_ref());
    let different: HashSet<&String> = words.filter(|t| !t.contains(' ')).collect();
    let (different, all) = (different.len(), texts.iter().flatten().count());
    (texts, different, all)
}

/// Splits owners that count alike but keep their name at different places.
fn by_name(image: &Image, mut owners: Vec<Owner>) -> Vec<Vec<Owner>> {
    let mut out = Vec::new();
    while !owners.is_empty() {
        let best = (-NEAR..NEAR)
            .step_by(8)
            .map(|d| (texts(image, &owners, d), d))
            .max_by_key(|((_, different, all), d)| (*different, *all, -d.abs(), *d));
        let Some(((texts, different, all), _)) = best else {
            break;
        };
        let few = (all as f64) < 0.5 * owners.len() as f64
            || (different as f64) < (0.15 * all as f64).max(4.0);
        if few || all as f64 > 0.9 * owners.len() as f64 {
            break;
        }
        let mut named = texts.iter().map(Option::is_some);
        let (with, without) = owners
            .into_iter()
            .partition(|_| named.next().unwrap_or(false));
        out.push(with);
        owners = without;
    }
    if !owners.is_empty() {
        out.push(owners);
    }
    out
}

/// The number near the list that is never smaller than the last place, and closest to it.
fn sizes(image: &Image, owners: &[Owner], reach: i32) -> Option<(f64, (i32, u8), Vec<u32>)> {
    let mut best: Option<(f64, (i32, u8), Vec<u32>)> = None;
    let all = owners.len() as f64;
    for width in [4u8, 2] {
        for distance in (-reach..reach).step_by(usize::from(width)) {
            let numbers: Vec<u32> = owners
                .iter()
                .map(|o| near(image, o.at, distance, width))
                .collect();
            let fits: Vec<(u32, u32)> = numbers
                .iter()
                .zip(owners)
                .filter(|(n, o)| **n > o.last)
                .map(|(n, o)| (*n, o.last))
                .collect();
            let far = numbers.iter().filter(|n| **n > LARGEST).count();
            let beside = owners.iter().filter(|o| border(image, o.at, distance));
            let different: HashSet<u32> = numbers.iter().copied().collect();
            let same_as_count = numbers
                .iter()
                .zip(owners)
                .filter(|(n, o)| **n == o.count)
                .count();
            if (fits.len() as f64) < 0.97 * all
                || far as f64 > 0.02 * all
                || beside.count() as f64 > 0.5 * all
                || (different.len() as f64) < (all / 4.0).min(8.0)
                || same_as_count as f64 > 0.5 * all
            {
                continue;
            }
            let ratios = fits
                .iter()
                .map(|(n, last)| f64::from(*n) / (f64::from(*last) + 1.0));
            let apart = ratios.map(f64::log2).sum::<f64>() / fits.len().max(1) as f64;
            if apart < 4.0 && best.as_ref().is_none_or(|b| apart < b.0 - 0.01) {
                best = Some((apart, (distance, width), numbers));
            }
        }
    }
    best
}

fn read_sizes(image: &Image, family: &mut Family) {
    if family.owners.len() < FEWEST {
        return;
    }
    if let Some((_, way, sizes)) = sizes(image, &family.owners, NEAR) {
        for (owner, size) in family.owners.iter_mut().zip(sizes) {
            owner.size = (size > 0).then_some(size);
        }
        // Any large number is larger than the last place; a size also grows with it.
        if agree(&family.owners) {
            family.way.size = Some(way);
        } else {
            family.owners.iter_mut().for_each(|o| o.size = None);
        }
    }
}

/// Whether the names could be those of the record beside: where records stand in a row, a place
/// on the other side of the pointer to the list gives as many of them, each to another owner.
fn shifted(
    image: &Image,
    owners: &[Owner],
    names: &[Option<String>],
    distance: i32,
    reach: i32,
) -> bool {
    let own: HashSet<&String> = names.iter().flatten().collect();
    let mut rivals = (-reach..reach)
        .step_by(8)
        .filter(|d| d.signum() == -distance.signum());
    rivals.any(|d| {
        let near = |o: &Owner| name_near(image, o.at, d).filter(|_| !border(image, o.at, d));
        let others: Vec<Option<String>> = owners.iter().map(near).collect();
        let different: HashSet<&String> = others.iter().flatten().collect();
        let same = others.iter().zip(names).filter(|(a, b)| a == b).count();
        let shared = others.iter().flatten().filter(|t| own.contains(t)).count();
        different.len() >= own.len() && 2 * shared > others.len() && 10 * same < others.len()
    })
}

fn read_names(image: &Image, family: &mut Family) {
    let owners = &mut family.owners;
    let all = owners.len() as f64;
    let best = (-NEAR..NEAR)
        .step_by(8)
        .map(|d| (texts(image, owners, d), d))
        .filter(|((_, different, with), _)| {
            *with as f64 > 0.9 * all && *different as f64 >= (0.15 * all).max(4.0)
        })
        .max_by_key(|((_, different, _), d)| (*different, -d.abs(), -d));
    if let Some(((names, _, _), distance)) = best {
        family.unclear_names = shifted(image, owners, &names, distance, NEAR);
        for (owner, name) in owners.iter_mut().zip(names) {
            owner.name = name;
        }
        family.way.name = Some(distance);
    }
}

/// Owners whose record does not hold the length of the list. A name that differs from one to
/// the next and a size that fits the list must then stand at the same distances.
fn uncounted(image: &Image, owners: &[Owner]) -> Option<Family> {
    let mut best: Option<((usize, i32), Family)> = None;
    for distance in (-FAR..FAR).step_by(8) {
        let (names, different, all) = texts(image, owners, distance);
        if all < FEWEST || (different as f64) < 0.6 * all as f64 {
            continue;
        }
        let named = owners.iter().zip(names).filter_map(|(owner, name)| {
            let mut owner = owner.clone();
            owner.name = Some(name.filter(|n| !n.contains(' '))?);
            (!border(image, owner.at, distance)).then_some(owner)
        });
        let named: Vec<Owner> = named.collect();
        for at in (-FAR..FAR).step_by(4) {
            // Other things that point to a list have no size there, and a number behind the end of
            // the record is that of its neighbour.
            let own = named.iter().filter(|o| !border(image, o.at, at));
            let sized = own.filter_map(|owner| {
                let size = near(image, owner.at, at, 4);
                let fits = size > owner.last && size <= LARGEST.min(64 * owner.last + 16384);
                fits.then(|| Owner {
                    size: Some(size),
                    ..owner.clone()
                })
            });
            let sized: Vec<Owner> = sized.collect();
            let enough = sized.len() >= FEWEST && sized.len() as f64 >= 0.6 * named.len() as f64;
            if enough
                && best
                    .as_ref()
                    .is_none_or(|b| (sized.len(), -distance.abs()) > b.0)
                && apart(&sized) < 1.5
                && agree(&sized)
            {
                let way = Way {
                    count: None,
                    name: Some(distance),
                    size: Some((at, 4)),
                };
                best = Some((
                    (sized.len(), -distance.abs()),
                    Family {
                        way,
                        owners: sized,
                        unclear_names: false,
                    },
                ));
            }
        }
    }
    let mut family = best?.1;
    let names: Vec<Option<String>> = family.owners.iter().map(|o| o.name.clone()).collect();
    let distance = family.way.name.unwrap_or(0);
    family.unclear_names = shifted(image, &family.owners, &names, distance, FAR);
    Some(family)
}

/// How much larger sizes are than the last places, in doublings.
fn apart(owners: &[Owner]) -> f64 {
    let ratio = |o: &Owner| f64::from(o.size.unwrap_or(0)) / (f64::from(o.last) + 1.0);
    owners.iter().map(|o| ratio(o).log2()).sum::<f64>() / owners.len().max(1) as f64
}

/// Types whose last place is farther have a larger size, too, and sizes are whole words.
fn agree(owners: &[Owner]) -> bool {
    grow_together(owners.iter().map(|o| (o.last, o.size.unwrap_or(0))))
}

/// Whether sizes grow with the last places that they stand beside.
pub(super) fn grow_together(types: impl Iterator<Item = (u32, u32)>) -> bool {
    let types: Vec<(u32, u32)> = types.collect();
    let (mut same, mut all) = (0, 0);
    for (n, a) in types.iter().enumerate().take(2000) {
        for b in types[..n].iter().filter(|b| a.0 != b.0 && a.1 != b.1) {
            all += 1;
            same += usize::from((a.0 > b.0) == (a.1 > b.1));
        }
    }
    let whole = types.iter().filter(|t| t.1 % 4 == 0).count();
    all >= FEWEST_PAIRS
        && same as f64 >= 0.8 * all as f64
        && whole as f64 >= 0.9 * types.len() as f64
}

/// A pointer from one owner's record to another one's, always at the same place in both, and
/// never to a larger type.
fn read_parents(image: &Image, owners: &mut [Owner]) {
    if owners.len() < FEWEST || owners.iter().all(|o| o.size.is_none()) {
        return;
    }
    let mut by_place: Vec<(u32, usize)> =
        owners.iter().enumerate().map(|(n, o)| (o.at, n)).collect();
    by_place.sort_unstable();
    let mut ways: HashMap<(i32, u32), Vec<(usize, usize)>> = HashMap::new();
    for (n, owner) in owners.iter().enumerate() {
        for distance in (-NEAR..NEAR).step_by(8).filter(|d| *d != 0) {
            let Some(to) = owner
                .at
                .checked_add_signed(distance)
                .and_then(|at| image.pointer(at))
            else {
                continue;
            };
            // The record starts somewhere before the pointer to the list.
            let from = by_place.partition_point(|p| p.0 < to);
            for &(at, other) in by_place[from..]
                .iter()
                .take_while(|p| p.0 - to < NEAR as u32)
            {
                if other != n {
                    ways.entry((distance, at - to))
                        .or_default()
                        .push((n, other));
                }
            }
        }
    }
    let fits = |pairs: &[(usize, usize)]| {
        let larger =
            |&(child, parent): &(usize, usize)| match (owners[child].size, owners[parent].size) {
                (Some(child), Some(parent)) => child >= parent,
                _ => false,
            };
        pairs.iter().filter(|p| larger(p)).count()
    };
    let best = ways
        .iter()
        .filter(|(_, pairs)| {
            let parents: HashSet<usize> = pairs.iter().map(|p| p.1).collect();
            pairs.len() >= FEWEST.max(owners.len() / 4)
                && parents.len() >= 2
                && fits(pairs) as f64 >= 0.98 * pairs.len() as f64
        })
        .max_by_key(|(way, pairs)| (pairs.len(), std::cmp::Reverse(**way)));
    if let Some((_, pairs)) = best {
        for (child, parent) in pairs.clone() {
            owners[child].parent = Some(parent);
        }
    }
}
