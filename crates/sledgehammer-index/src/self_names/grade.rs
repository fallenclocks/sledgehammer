//! Decides which names are sure and which are leads.

use std::collections::HashMap;

use sledgehammer_scan::Rva;

use super::receivers::Spoken;
use super::{text, Contained, Doubt, Grade, SelfName};

/// Functions of one source file stand closer together than this.
const NEAR: u32 = 0x2_0000;
/// Named functions looked at on each side for one of the same class.
const NEIGHBOURS: usize = 3;
/// A shorter name may be any text.
const MIN_NAME: usize = 3;
/// Fewer names than this, without a file and a class, may be words of another kind, such as
/// the variables of a script that the program writes.
const MIN_BARE: usize = 8;

/// The names that one function hands to logs and assertions, in the order of its code.
#[derive(Debug)]
pub(super) struct Said {
    pub function: u32,
    pub names: Vec<Spoken>,
}

/// One name that a function says, with the first line it is said on.
fn contained(said: &Said) -> Vec<Contained> {
    let mut out: Vec<Contained> = Vec::new();
    for s in &said.names {
        match out.iter_mut().find(|c| c.name == s.name) {
            Some(c) => {
                if c.file.is_none() {
                    c.file.clone_from(&s.file);
                    c.line = s.line;
                } else if c.file == s.file {
                    c.line = c.line.into_iter().chain(s.line).min();
                }
            }
            None => out.push(Contained {
                name: s.name.clone(),
                file: s.file.clone(),
                line: s.line,
            }),
        }
    }
    out
}

/// A function whose name is not in doubt yet.
struct Candidate<'a> {
    function: u32,
    name: &'a Contained,
}

impl Candidate<'_> {
    fn class(&self) -> Option<&str> {
        self.name.name.rsplit("::").nth(1)
    }

    fn method(&self) -> &str {
        self.name.name.rsplit("::").next().unwrap_or_default()
    }

    /// Compilers sort the functions of a file by name, or leave them in the order of the
    /// source. Does this one come after `other` in either order?
    fn follows(&self, other: &Self) -> (bool, bool) {
        let key = |c: &Self| (c.method().to_owned(), c.name.name.clone());
        (key(other) < key(self), other.name.line < self.name.line)
    }
}

/// What tells two functions of the same name apart: the place in the source where the name
/// is first said. In a header it does not, since that code stands in many places.
fn place(name: &Contained) -> Option<(&str, u32)> {
    let file = name.file.as_deref().filter(|f| !text::is_header(f))?;
    Some((file, name.line?))
}

/// The name of every function that says one.
pub(super) fn names(said: &[Said]) -> Vec<SelfName> {
    let mentions: Vec<(u32, Vec<Contained>)> =
        said.iter().map(|s| (s.function, contained(s))).collect();
    let mut speakers: HashMap<&str, Vec<Option<(&str, u32)>>> = HashMap::new();
    for one in mentions.iter().flat_map(|(_, names)| names) {
        speakers.entry(&one.name).or_default().push(place(one));
    }
    // Is this function the only one that says the name, at least from that place?
    let alone = |name: &Contained| {
        let others = &speakers[name.name.as_str()];
        let here = place(name);
        others.len() == 1
            || here.is_some()
                && others.iter().all(Option::is_some)
                && others.iter().filter(|&&p| p == here).count() == 1
    };
    let own = |names: &[Contained]| -> Vec<usize> {
        (0..names.len()).filter(|&k| alone(&names[k])).collect()
    };
    let candidates: Vec<Candidate<'_>> = mentions
        .iter()
        .filter_map(|(function, names)| match own(names)[..] {
            [k] => Some(Candidate {
                function: *function,
                name: &names[k],
            }),
            _ => None,
        })
        .collect();
    let mut graded: Vec<SelfName> = mentions
        .iter()
        .map(|(function, names)| {
            let own = own(names);
            let at = own.first().copied().unwrap_or(0);
            let doubt = match own.len() {
                0 => Some(Doubt::SaidElsewhere),
                1 => {
                    let at = candidates.partition_point(|c| c.function < *function);
                    doubt(&candidates, at)
                }
                _ => Some(Doubt::SeveralNames),
            };
            let mut contains = names.clone();
            let Contained { name, file, line } = contains.remove(at);
            SelfName {
                function: Rva(*function),
                name,
                grade: if doubt.is_none() {
                    Grade::Sure
                } else {
                    Grade::Lead
                },
                doubt,
                file,
                line,
                contains,
            }
        })
        .collect();
    let bare =
        |n: &&mut SelfName| n.grade == Grade::Sure && n.file.is_none() && !n.name.contains("::");
    if graded.iter_mut().filter(bare).count() < MIN_BARE {
        for name in graded.iter_mut().filter(bare) {
            name.grade = Grade::Lead;
            name.doubt = Some(Doubt::FewNames);
        }
    }
    graded
}

fn doubt(candidates: &[Candidate<'_>], at: usize) -> Option<Doubt> {
    let c = &candidates[at];
    if c.method().starts_with('~') {
        Some(Doubt::Destructor)
    } else if c.method().len() < MIN_NAME || !text::is_compound(&c.name.name) {
        Some(Doubt::PlainWord)
    } else if c.name.file.as_deref().is_some_and(text::is_header) {
        Some(Doubt::Header)
    } else if out_of_order(candidates, at) {
        Some(Doubt::OutOfOrder)
    } else if among_strangers(candidates, at) {
        Some(Doubt::OtherClasses)
    } else {
        None
    }
}

/// Does the function stand between two of its file that neither the names nor the lines
/// put it between?
fn out_of_order(candidates: &[Candidate<'_>], at: usize) -> bool {
    let c = &candidates[at];
    if c.name.file.is_none() {
        return false;
    }
    let near = |x: &&Candidate<'_>| x.function.abs_diff(c.function) < NEAR;
    let same = |x: &&Candidate<'_>| x.name.file == c.name.file;
    let before = candidates[..at].iter().rfind(same).filter(near);
    let after = candidates[at + 1..].iter().find(same).filter(near);
    let (Some(before), Some(after)) = (before, after) else {
        return false;
    };
    let (a, b) = (c.follows(before), after.follows(c));
    !(a.0 && b.0 || a.1 && b.1)
}

/// Is the function a method of a class that no neighbour is of? Methods of a class stand
/// together, so it is often one that was built into another function.
fn among_strangers(candidates: &[Candidate<'_>], at: usize) -> bool {
    let c = &candidates[at];
    let Some(class) = c.class() else { return false };
    let from = at.saturating_sub(NEIGHBOURS);
    let to = (at + NEIGHBOURS + 1).min(candidates.len());
    let near = |x: &&Candidate<'_>| x.function.abs_diff(c.function) < NEAR;
    let others = candidates[from..at].iter().chain(&candidates[at + 1..to]);
    !others.filter(near).any(|x| x.class() == Some(class))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Functions in the order of their addresses. Each says names, with a file and a line.
    fn graded(functions: &[&[(&str, &str, u32)]]) -> Vec<(String, Option<Doubt>)> {
        let said: Vec<Said> = (1u32..)
            .zip(functions)
            .map(|(k, names)| Said {
                function: 0x1000 * k,
                names: names
                    .iter()
                    .map(|&(name, file, line)| Spoken {
                        name: name.into(),
                        file: (!file.is_empty()).then(|| file.into()),
                        line: (line > 0).then_some(line),
                    })
                    .collect(),
            })
            .collect();
        let graded = names(&said);
        for n in &graded {
            assert_eq!(n.grade == Grade::Sure, n.doubt.is_none());
        }
        graded.into_iter().map(|n| (n.name, n.doubt)).collect()
    }

    fn doubts(functions: &[&[(&str, &str, u32)]]) -> Vec<Option<Doubt>> {
        graded(functions)
            .into_iter()
            .map(|(_, doubt)| doubt)
            .collect()
    }

    #[test]
    fn a_name_that_several_functions_say_is_a_lead() {
        // `Clamp` was built into both. The names that only they say are their own.
        let clamp = ("ClampValue", "math.cpp", 9);
        assert_eq!(
            graded(&[
                &[clamp, ("HealUnit", "unit.cpp", 10)],
                &[("HurtUnit", "unit.cpp", 30), clamp],
                &[clamp],
            ]),
            [
                ("HealUnit".into(), None),
                ("HurtUnit".into(), None),
                ("ClampValue".into(), Some(Doubt::SaidElsewhere)),
            ]
        );
    }

    #[test]
    fn functions_of_the_same_name_are_told_apart_by_their_lines() {
        let two = |file, a, b| doubts(&[&[("AddUnit", file, a)], &[("AddUnit", file, b)]]);
        assert_eq!(two("unit.cpp", 10, 40), [None, None]);
        let lead = Some(Doubt::SaidElsewhere);
        assert_eq!(two("unit.cpp", 10, 10), [lead, lead]);
        // Without a line, or from a header, it may be the same function in two places.
        assert_eq!(two("unit.cpp", 0, 40), [lead, lead]);
        assert_eq!(two("unit.h", 10, 40), [lead, lead]);
    }

    #[test]
    fn names_that_are_often_of_built_in_functions_are_leads() {
        assert_eq!(
            doubts(&[
                &[("Unit::~Unit", "unit.cpp", 10)],
                &[("Unit::Heal", "unit.h", 20)],
                &[("Unit::Hurt", "unit.cpp", 30)],
                &[("terrain", "unit.cpp", 40)],
                &[("Unit::At", "unit.cpp", 50)],
                &[
                    ("Unit::Move", "unit.cpp", 60),
                    ("Unit::Stop", "unit.cpp", 70)
                ],
            ]),
            [
                Some(Doubt::Destructor),
                Some(Doubt::Header),
                None,
                Some(Doubt::PlainWord),
                Some(Doubt::PlainWord),
                Some(Doubt::SeveralNames),
            ]
        );
    }

    #[test]
    fn a_name_out_of_the_order_of_its_file_is_a_lead() {
        let middle = |name, line| {
            let file = "unit.cpp";
            let d = doubts(&[
                &[("DropUnit", file, 10)],
                &[(name, file, line)],
                &[("SaveUnit", file, 30)],
            ]);
            assert_eq!((d[0], d[2]), (None, None));
            d[1]
        };
        assert_eq!(middle("AddUnit", 20), None, "in the order of the lines");
        assert_eq!(middle("HealUnit", 90), None, "in the order of the names");
        assert_eq!(middle("AddUnit", 90), Some(Doubt::OutOfOrder));
    }

    #[test]
    fn a_method_among_other_classes_is_a_lead() {
        let d = doubts(&[
            &[("Unit::Drop", "", 0)],
            &[("Pool::Take", "", 0)],
            &[("Unit::Heal", "", 0)],
            &[("LoadAll", "", 0)],
        ]);
        let few = Some(Doubt::FewNames);
        assert_eq!(d, [None, Some(Doubt::OtherClasses), None, few]);
    }

    #[test]
    fn a_few_bare_words_are_leads() {
        let bare = |count: usize| {
            let names: Vec<String> = (0..count).map(|k| format!("_colorOut{k}")).collect();
            let said: Vec<_> = names.iter().map(|n| [(n.as_str(), "", 0)]).collect();
            doubts(&said.iter().map(|n| &n[..]).collect::<Vec<_>>())
        };
        assert_eq!(
            bare(MIN_BARE - 1),
            vec![Some(Doubt::FewNames); MIN_BARE - 1]
        );
        assert_eq!(bare(MIN_BARE), vec![None; MIN_BARE]);
    }

    #[test]
    fn the_first_line_of_each_name_is_kept() {
        let said = [Said {
            function: 0x1000,
            names: [40, 20, 30]
                .map(|line| Spoken {
                    name: "HealUnit".into(),
                    file: Some("unit.cpp".into()),
                    line: Some(line),
                })
                .to_vec(),
        }];
        let names = names(&said);
        assert_eq!(names.len(), 1);
        assert_eq!(names[0].line, Some(20));
        assert!(names[0].contains.is_empty());
    }
}
