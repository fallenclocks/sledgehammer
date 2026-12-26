//! Which kinds are the game's world and not its machinery.
//!
//! An engine has thousands of kinds of things. The ones that a player meets have a place in
//! the world and an ID that a save can refer to. What those lead to in a step or two is what
//! they are made of: the record of a person, a race, a schedule, the room they are in.

use std::collections::{BTreeSet, VecDeque};

use super::map::KindSeen;
use super::values::{Field, Role};

/// Fewest members of a kind that is told.
const FEWEST: usize = 12;
/// Steps that are followed from what is in the world.
const STEPS: u32 = 2;
/// Part of the values that have to lead to a kind.
const SHARE: f64 = 0.9;

/// The kinds of the world, the most likely ones first.
pub(super) fn world(kinds: &[KindSeen], most: usize) -> Vec<usize> {
    let mut near = vec![BTreeSet::new(); kinds.len()];
    let mut out = vec![BTreeSet::new(); kinds.len()];
    for (k, kind) in kinds.iter().enumerate() {
        for to in kind.fields.iter().filter_map(leads_to) {
            if to != k {
                out[k].insert(to);
                near[k].insert(to);
                near[to].insert(k);
            }
        }
    }
    let mut score = vec![0.0; kinds.len()];
    for seed in (0..kinds.len()).filter(|&k| is_placed(&kinds[k])) {
        let mut seen = BTreeSet::from([seed]);
        let mut next = VecDeque::from([(seed, 0)]);
        while let Some((k, steps)) = next.pop_front() {
            score[k] += 0.5_f64.powi(steps as i32);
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
    let score = |k: usize| {
        score[k] * (kinds[k].members as f64).log2() * (2.0 + near[k].len().min(30) as f64).log2()
    };
    let mut found: Vec<(usize, f64)> = (0..kinds.len())
        .filter(|&k| {
            let kind = &kinds[k];
            kind.members >= FEWEST && kind.inside.is_none() && (has_id(kind) || has_name(kind))
        })
        .map(|k| (k, score(k)))
        .filter(|f| f.1 > 0.0)
        .collect();
    found.sort_by(|a, b| b.1.total_cmp(&a.1).then(a.0.cmp(&b.0)));
    found.into_iter().map(|f| f.0).take(most).collect()
}

fn leads_to(field: &Field) -> Option<usize> {
    let leads = matches!(field.role, Role::Pointer | Role::List | Role::IdOf);
    field.to.filter(|_| leads && field.share > SHARE)
}

fn has_id(kind: &KindSeen) -> bool {
    kind.fields.iter().any(|f| f.role == Role::Id)
}

/// A text that differs for most members.
fn has_name(kind: &KindSeen) -> bool {
    let texts = |f: &&Field| matches!(f.role, Role::Text | Role::Letters);
    (kind.fields.iter().filter(texts)).any(|f| f.distinct >= FEWEST && differs(kind, f, 0.5))
}

/// Whether the value is another one for at least `part` of the members.
fn differs(kind: &KindSeen, field: &Field, part: f64) -> bool {
    let most = kind.fields.iter().map(|f| f.distinct).max().unwrap_or(0);
    field.distinct as f64 >= part * most.min(kind.members) as f64
}

/// Whether the members have an ID and stand somewhere.
fn is_placed(kind: &KindSeen) -> bool {
    kind.members >= FEWEST && kind.inside.is_none() && has_id(kind) && has_position(kind)
}

/// Three decimals in a row that differ from member to member and are more than a direction
/// or a color, or two whole numbers in one word.
fn has_position(kind: &KindSeen) -> bool {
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
    let pair = |f: &Field| f.role == Role::Pair && spread_out(f);
    triple || kind.fields.iter().any(pair)
}

#[cfg(test)]
mod tests {
    use super::super::map::KindSeen;
    use super::world;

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
        assert_eq!(world(&kinds, 10), [1, 2, 3]);
        assert_eq!(world(&kinds, 1), [1]);
    }
}
