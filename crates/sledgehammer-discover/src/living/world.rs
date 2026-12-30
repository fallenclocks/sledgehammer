//! Which kinds are the game's world and not its machinery.
//!
//! An engine has thousands of kinds of things. The ones that a player meets have a place in
//! the world and an ID that a save can refer to. What those lead to in a step or two is what
//! they are made of: the record of a person, a race, a schedule, the room they are in.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use super::map::KindSeen;
use super::values::{Field, Role};

/// Fewest members of a kind that is told.
const FEWEST: usize = 12;
/// Steps that are followed from what is in the world.
const STEPS: i32 = 2;
/// Part of the values that have to lead to a kind.
const SHARE: f64 = 0.9;

/// Kinds that have to share one sort of type record to count as objects of one system.
const SYSTEM: usize = 100;

/// The kinds of the world, the most likely ones first: those outside of the largest object
/// system in the program, and those in it. An engine such as Unreal keeps its own things as
/// objects of one system. A game can keep its world there too, or beside it.
pub(super) fn world(kinds: &[KindSeen], most: usize) -> [Vec<usize>; 2] {
    let system = object_system(kinds);
    let mut near = vec![BTreeSet::new(); kinds.len()];
    let mut out = vec![BTreeSet::new(); kinds.len()];
    for (k, kind) in kinds.iter().enumerate() {
        for to in kind.fields.iter().filter_map(leads_to) {
            if to != k {
                if system[k] == system[to] {
                    out[k].insert(to);
                }
                near[k].insert(to);
                near[to].insert(k);
            }
        }
    }
    let placed = placed(kinds);
    // What things with a place lead to, and what others with an ID and a name do.
    let mut score = [vec![0.0; kinds.len()], vec![0.0; kinds.len()]];
    for (seed, kind) in kinds.iter().enumerate() {
        if kind.members < FEWEST || kind.inside.is_some() || !has_id(kind) {
            continue;
        }
        let score = match (placed[seed], has_name(kind)) {
            (true, _) => &mut score[0],
            (false, true) => &mut score[1],
            (false, false) => continue,
        };
        let mut seen = BTreeSet::from([seed]);
        let mut next = VecDeque::from([(seed, 0)]);
        while let Some((k, steps)) = next.pop_front() {
            score[k] += 0.5_f64.powi(steps);
            if steps < STEPS {
                next.extend(
                    out[k]
                        .iter()
                        .filter(|&&to| seen.insert(to))
                        .map(|&to| (to, steps + 1)),
                );
            }
        }
    }
    let weight =
        |k: usize| (kinds[k].members as f64).log2() * (2.0 + near[k].len().min(30) as f64).log2();
    let [placed, named] = score.map(|score| {
        let mut found: Vec<(usize, f64)> = (0..kinds.len())
            .filter(|&k| {
                let kind = &kinds[k];
                kind.members >= FEWEST && kind.inside.is_none() && is_someone(kind)
            })
            .map(|k| (k, score[k] * weight(k)))
            .filter(|f| f.1 > 0.0)
            .collect();
        found.sort_by(|a, b| b.1.total_cmp(&a.1).then(a.0.cmp(&b.0)));
        found.into_iter().map(|f| f.0).collect::<Vec<usize>>()
    });
    [false, true].map(|inside| {
        let own = |found: &[usize]| -> Vec<usize> {
            let own = found.iter().copied().filter(|&k| system[k] == inside);
            own.collect()
        };
        let mut told = own(&placed);
        let mut rest = own(&named);
        rest.retain(|k| !told.contains(k));
        // Some room is kept for the others.
        told.truncate(most - rest.len().min(most / 4));
        rest.truncate(most - told.len());
        told.extend(rest);
        told
    })
}

/// Which kinds are objects of the largest object system: hundreds of kinds with a pointer at
/// the same place, beside their ID, that leads to one kind: the records of their types. Some types have
/// records of another kind, which are objects of the system themselves.
fn object_system(kinds: &[KindSeen]) -> Vec<bool> {
    let mut users: BTreeMap<(u32, usize), usize> = BTreeMap::new();
    let links = |kind: &KindSeen| -> Vec<(u32, usize)> {
        let pointers = kind.fields.iter().filter(|f| f.role == Role::Pointer);
        pointers
            .filter_map(|f| Some((f.offset, leads_to(f)?)))
            .collect()
    };
    // Parts that stand in rows inside of other things would outnumber the objects.
    let objects = kinds.iter().filter(|k| k.inside.is_none() && has_id(k));
    for link in objects.flat_map(links) {
        *users.entry(link).or_default() += 1;
    }
    let largest = users
        .into_iter()
        .max_by_key(|&(link, n)| (n, std::cmp::Reverse(link)));
    let Some(((at, types), _)) = largest.filter(|l| l.1 >= SYSTEM) else {
        return vec![false; kinds.len()];
    };
    let direct = |k: usize| links(&kinds[k]).contains(&(at, types));
    let is_in = |kind: &KindSeen| {
        let mut own = links(kind).into_iter().filter(|l| l.0 == at);
        own.any(|(_, to)| to == types || direct(to))
    };
    kinds.iter().map(is_in).collect()
}

fn leads_to(field: &Field) -> Option<usize> {
    let leads = matches!(field.role, Role::Pointer | Role::List | Role::IdOf);
    field.to.filter(|_| leads && field.share > SHARE)
}

fn has_id(kind: &KindSeen) -> bool {
    kind.fields.iter().any(|f| f.role == Role::Id)
}

/// Whether the members can be told apart by an ID or a name, as people can. The points of a
/// path are tied to each other as well.
pub(super) fn is_someone(kind: &KindSeen) -> bool {
    has_id(kind) || has_name(kind)
}

/// A text that differs for most members.
fn has_name(kind: &KindSeen) -> bool {
    let texts = |f: &&Field| matches!(f.role, Role::Text | Role::Letters);
    (kind.fields.iter().filter(texts)).any(|f| f.distinct >= FEWEST && differs(kind, f, 0.5))
}

/// Whether the value is another one for at least `part` of the members.
fn differs(kind: &KindSeen, field: &Field, part: f64) -> bool {
    field.distinct as f64 >= part * most_distinct(kind).min(kind.members) as f64
}

/// About as many members as were looked at.
fn most_distinct(kind: &KindSeen) -> usize {
    kind.fields.iter().map(|f| f.distinct).max().unwrap_or(0)
}

/// Which kinds have a place in the world: their own, or that of a part that each of them has
/// one of, and that leads back to it.
fn placed(kinds: &[KindSeen]) -> Vec<bool> {
    let own: Vec<bool> = kinds.iter().map(has_position).collect();
    let mut all = own.clone();
    for part in (0..kinds.len()).filter(|&k| own[k]) {
        let seen = most_distinct(&kinds[part]);
        for f in (kinds[part].fields.iter()).filter(|f| f.role == Role::Pointer) {
            let Some(whole) = leads_to(f).filter(|&to| to != part) else {
                continue;
            };
            let (parts, wholes) = (kinds[part].members, kinds[whole].members);
            let each = |of: usize| f.distinct * 10 >= of.min(seen) * 8;
            if parts * 2 <= wholes * 3 && each(parts) && each(wholes) {
                all[whole] = true;
            }
        }
    }
    all
}

/// Three whole numbers and then a direction: a place on a map that is too large for decimals.
fn has_fixed_position(kind: &KindSeen) -> bool {
    let is_number = |f: &Field| {
        f.width == 4
            && matches!(
                f.role,
                Role::Packed | Role::Number | Role::Id | Role::Decimal
            )
    };
    kind.fields.windows(3).any(|f| {
        let row = f.iter().all(is_number)
            && f[1].offset == f[0].offset + 4
            && f[2].offset == f[1].offset + 4;
        let turn = |f: &&Field| {
            matches!(f.role, Role::Decimal | Role::Leftover)
                && f.range
                    .is_some_and(|(low, high)| low >= -1.01 && high <= 1.01)
        };
        let behind = |start: u32| {
            let all = kind.fields.iter().filter(turn);
            all.filter(|t| (start..start + 16).contains(&t.offset))
                .count()
        };
        let far = f.iter().filter(|f| differs(kind, f, 0.5)).count() >= 2;
        row && far
            && (12..=16)
                .step_by(4)
                .any(|gap| behind(f[0].offset + gap) >= 3)
    })
}

/// Three decimals in a row that differ from member to member and are more than a direction
/// or a color, or two whole numbers in one word.
pub(crate) fn has_position(kind: &KindSeen) -> bool {
    // In a young world many things still stand together.
    let spread_out = |f: &Field| f.distinct >= 8 && differs(kind, f, 0.12);
    let far = |f: &Field| f.range.is_some_and(|(low, high)| high - low > 10.0);
    let triple = kind.fields.windows(3).any(|f| {
        let row = f.iter().all(|f| f.role == Role::Decimal)
            && f[1].offset == f[0].offset + 4
            && f[2].offset == f[1].offset + 4;
        row && f.iter().filter(|f| far(f) && spread_out(f)).count() >= 2
            && f.iter().all(|f| f.distinct > 4)
    });
    // The length and the room of a text stand behind its address.
    let is_length = |f: &Field| {
        kind.fields.iter().any(|before| {
            before.offset + 8 == f.offset
                && matches!(before.role, Role::Text | Role::Own | Role::Pointer)
        })
    };
    let pair = |f: &&Field| f.role == Role::Pair && spread_out(f);
    triple || has_fixed_position(kind) || (kind.fields.iter().filter(pair)).any(|f| !is_length(f))
}

#[cfg(test)]
mod tests {
    use super::super::map::KindSeen;
    use super::{is_someone, placed, world};

    fn kind(members: usize, fields: &str) -> KindSeen {
        let json = format!(
            r#"{{"members":{members},"size":64,"found":"table","fields":[{}]}}"#,
            fields.replace('\'', "\"")
        );
        serde_json::from_str(&json).unwrap()
    }

    fn position(high: f64) -> String {
        [16, 20, 24]
            .map(|at| {
                format!("{{'offset':{at},'width':4,'role':'decimal','distinct':90,'range':[0.0,{high:?}]}}")
            })
            .join(",")
    }

    #[test]
    fn people_and_what_they_lead_to_are_told_and_machinery_is_not() {
        let id = "{'offset':8,'width':4,'role':'id','distinct':100}";
        let to = |k: usize| {
            format!("{{'offset':32,'width':8,'role':'pointer','distinct':50,'to':{k},'share':1.0}}")
        };
        let kinds = [
            kind(5000, id),                                             // nothing leads here
            kind(2000, &format!("{id},{},{}", position(900.0), to(2))), // people
            kind(40, &format!("{id},{}", to(3))),                       // their record
            kind(15, id),                                               // its race
            kind(900, &format!("{id},{},{}", position(1.0), to(0))),    // with a direction
            kind(900, &format!("{},{}", position(900.0), to(0))),       // without an ID
        ];
        assert_eq!(world(&kinds, 10), [vec![1, 2, 3], vec![]]);
        assert_eq!(world(&kinds, 1), [vec![1], vec![]]);
        // A place in whole numbers, in a part that leads back to the one it belongs to.
        let field = |at, width, role: &str, more: &str| {
            format!("{{'offset':{at},'width':{width},'role':'{role}','distinct':90{more}}}")
        };
        let part = [
            vec![field(80, 8, "pointer", ",'to':1,'share':1.0")],
            [96, 100, 104].map(|at| field(at, 4, "packed", "")).to_vec(),
            [112, 116, 120, 124]
                .map(|at| field(at, 4, "decimal", ",'range':[-1.0,1.0]"))
                .to_vec(),
        ];
        let part = part.concat().join(",");
        assert_eq!(placed(&[kind(100, &part), kind(90, id)]), [true, true]);
        assert_eq!(placed(&[kind(9000, &part), kind(90, id)]), [true, false]);
        assert!(is_someone(&kinds[0]) && !is_someone(&kinds[5]));
    }

    #[test]
    fn the_length_of_a_text_is_no_place() {
        let id = "{'offset':8,'width':4,'role':'id','distinct':100}";
        let pair = "{'offset':24,'width':4,'role':'pair','distinct':90}";
        let text = "{'offset':16,'width':8,'role':'pointer','distinct':90}";
        let kinds = [
            kind(100, &format!("{id},{text},{pair}")),
            kind(100, &format!("{id},{pair}")),
        ];
        assert_eq!(world(&kinds, 10)[0], [1]);
    }

    #[test]
    fn objects_of_one_system_are_told_apart_from_the_rest() {
        let id = "{'offset':8,'width':4,'role':'id','distinct':100}";
        let types = |k: usize| {
            format!("{{'offset':16,'width':8,'role':'pointer','distinct':1,'to':{k},'share':1.0}}")
        };
        let place = position(900.0).replace("16", "40").replace("20", "44");
        let place = place.replace("24", "48");
        let mut kinds: Vec<KindSeen> = (0..150)
            .map(|_| kind(20, &format!("{id},{}", types(0))))
            .collect();
        kinds.push(kind(500, &format!("{id},{},{place}", types(0))));
        kinds.push(kind(500, &format!("{id},{place}")));
        kinds.push(kind(500, &format!("{id},{},{place}", types(3))));
        let [rest, objects] = world(&kinds, 10);
        assert_eq!(rest, [151]);
        assert!(objects.contains(&150) && objects.contains(&152));
    }
}
