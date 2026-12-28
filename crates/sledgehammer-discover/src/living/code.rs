//! The functions that change what is in a map (`sledgehammer.living-world-code/1`): which
//! code makes somebody like somebody, moves them into a house or puts a thing in their bag.
//!
//! Two roads lead there. In the frozen moment, every function of the game is called on
//! people, houses and the rest, and what it changes in them is noted. And the program file
//! tells which functions write to the same place of the same class. What both say is the
//! best there is without a test in the running game.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use sledgehammer_emu::frozen::effects::{Does, Effect, Effects, Group, Hint, Slot};
use sledgehammer_emu::frozen::hunt::Passed;
use sledgehammer_emu::frozen::survey::Class;
use sledgehammer_index::classes::{ClassReport, ClassesReport, Grade};

use super::kinds::LARGEST;
use super::map::{role, sort, Map};
use super::values::{Field, Role};

/// Schema of [`Code`].
pub const LIVING_CODE_SCHEMA: &str = "sledgehammer.living-world-code/1";
/// Kinds that functions are looked for.
const KINDS: usize = 64;
/// How many of them can be there because others are tied to one of its few members.
const SINGLE: usize = 8;
/// Objects of each class that show what goes with what.
const SHOWN: usize = 3;
/// Functions told for one value.
const TOLD: usize = 24;
/// Part of the values of a thing that a function changes when it makes, copies or loads one.
const WHOLE: f64 = 0.4;

/// The functions behind a world. Places of one build: keep it private.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Code {
    /// Always [`LIVING_CODE_SCHEMA`].
    pub schema: String,
    /// SHA-256 of the program file.
    pub build: String,
    /// Functions that were called in the frozen moment. 0 when only the file was read.
    pub tried: usize,
    /// Of these, the ones known to be made for things of these kinds.
    pub fitting: usize,
    /// Calls made.
    pub calls: u64,
    /// The kinds, in the order of the map's lists.
    pub kinds: Vec<KindCode>,
}

/// The functions behind one kind.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KindCode {
    /// Its number in the map.
    pub kind: usize,
    /// Its values that some function changes.
    pub values: Vec<ValueCode>,
}

/// The functions behind one value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValueCode {
    /// Bytes from the start of the thing.
    pub offset: u32,
    /// The functions, the best first.
    pub functions: Vec<Lead>,
    /// Functions left out here.
    #[serde(default, skip_serializing_if = "is_none")]
    pub more: usize,
}

fn is_none(x: &usize) -> bool {
    *x == 0
}

/// How far to trust a [`Lead`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Trust {
    /// It did so in the frozen moment, and the program file says that it writes there.
    Both,
    /// It did so in the frozen moment, on a thing that the game itself hands to it, or that
    /// the file says it is for.
    Called,
    /// The same, but that it is made for such a thing only follows from a guess or more
    /// about how functions hand things to each other.
    Guessed,
    /// Only the program file says that it writes there. It may do so in some cases only.
    File,
    /// It did so in the frozen moment, and nothing says that it is made for such a thing.
    Unsure,
}

/// One function that changes a value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Lead {
    /// Address of the function, from the start of the program.
    pub rva: u32,
    /// `adds`, `subtracts`, `sets`, `ties`, `grows`, `shrinks`, `raises`, `lowers`,
    /// `clears`, `changes`, or `writes` when only the file tells.
    pub does: String,
    /// The argument that it adds, subtracts, sets or ties to, counted from 1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub argument: Option<usize>,
    /// `whole` or `decimal`: the register that a number goes in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passed: Option<String>,
    /// The argument that is the thing itself, counted from 1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thing: Option<usize>,
    /// What its arguments pointed at: the argument, and the kind in the map.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub things: Vec<(usize, usize)>,
    /// How far to trust it.
    pub trust: Trust,
    /// How many guesses lie behind [`Trust::Guessed`].
    #[serde(default, skip_serializing_if = "is_none")]
    pub guesses: usize,
    /// How many different things it did this to.
    #[serde(default, skip_serializing_if = "is_none")]
    pub seen_on: usize,
    /// It changes a large part of the thing at once: it makes, copies or loads one.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub whole: bool,
    /// Other cells of the game's memory that the same call changed.
    #[serde(default, skip_serializing_if = "is_none")]
    pub other_changes: usize,
}

/// The kinds of a map that functions are looked for, the most interesting first: those whose
/// class name has one of the texts `about` in it, and then what the map's lists tell.
/// `members` has the things of every kind, when they are known.
#[must_use]
pub fn chosen(map: &Map, members: &[Vec<u64>], about: &[String]) -> Vec<usize> {
    let is_wanted = |k: &usize| {
        let name = map.kinds[*k].name.as_deref().unwrap_or("").to_lowercase();
        about.iter().any(|a| name.contains(&a.to_lowercase()))
    };
    let mut out: Vec<usize> = (0..map.kinds.len()).filter(is_wanted).collect();
    let lists = [&map.societies, &map.world, &map.hubs, &map.world_objects];
    let longest = lists.iter().map(|l| l.len()).max().unwrap_or(0);
    // Each list has its best first, so they take turns after the people.
    let turns = (0..longest).flat_map(|i| lists[1..].iter().filter_map(move |l| l.get(i)));
    let all = map.societies.iter().chain(turns).copied();
    // One of a kind, such as the player: only there because others are tied to it.
    let few = |k: usize| {
        let ties = map.kinds[k].ties.iter().map(|t| t.to);
        ties.filter(|&to| map.kinds[to].members < 6)
            .collect::<Vec<_>>()
    };
    let mut single = 0;
    for k in all.flat_map(|k| [k].into_iter().chain(few(k)).collect::<Vec<_>>()) {
        let kind = &map.kinds[k];
        let is_single = kind.members < 6;
        if is_single && single == SINGLE {
            continue;
        }
        if kind.inside.is_none() && kind.members > 0 && kind.size > 0 && !out.contains(&k) {
            let whole = around(map, members, k).filter(|j| !out.contains(j));
            out.extend(whole);
            out.push(k);
            single += usize::from(is_single);
        }
    }
    out.truncate(KINDS);
    out
}

/// The class that the things of kind `k` are a part of. A part with a table of its own looks
/// like a thing, and can be in the map's lists in place of what it belongs to.
fn around(map: &Map, members: &[Vec<u64>], k: usize) -> Option<usize> {
    let parts = members.get(k)?;
    let some = [0, parts.len() / 2, parts.len().checked_sub(1)?].map(|i| parts[i]);
    let offset = |whole: &[u64], part: u64| {
        let before = whole.partition_point(|&m| m < part).checked_sub(1)?;
        Some(part - whole[before])
    };
    (0..map.kinds.len())
        .filter(|&j| {
            let (kind, whole) = (&map.kinds[j], &members[j]);
            let first = offset(whole, some[0]);
            j != k
                && kind.table.is_some()
                && whole.len() * 2 >= parts.len()
                && parts.len() >= 6
                && first.is_some_and(|o| o < kind.size as u64)
                && some.iter().all(|&part| offset(whole, part) == first)
        })
        .max_by_key(|&j| map.kinds[j].size)
}

/// The things of the chosen kinds. `members` has those of every kind of the map.
#[must_use]
pub fn groups(map: &Map, chosen: &[usize], members: &[Vec<u64>]) -> Vec<Group> {
    let slot = |f: &Field| Slot {
        offset: f.offset,
        width: if f.role == Role::List { 24 } else { f.width },
        list: f.role == Role::List,
    };
    chosen
        .iter()
        .map(|&k| {
            let kind = &map.kinds[k];
            let mut fields: Vec<Slot> = kind.fields.iter().map(slot).collect();
            fields.sort_unstable();
            // What stands behind a short list is a value of its own.
            for i in 1..fields.len() {
                let next = fields[i].offset;
                let before = &mut fields[i - 1];
                let room = next.saturating_sub(before.offset).max(1);
                before.width = before.width.min(u8::try_from(room).unwrap_or(u8::MAX));
            }
            let id = kind.fields.iter().find(|f| f.role == Role::Id);
            Group {
                members: members[k].clone(),
                size: reach(kind.size, &members[k]),
                id: id.map(|f| (f.offset, f.width)),
                fields,
            }
        })
        .collect()
}

/// How far a thing goes. The map stops at [`LARGEST`] bytes; the largest things, such as
/// people, can go on behind that, at most to where the next one starts.
fn reach(size: usize, members: &[u64]) -> u64 {
    const FARTHEST: u64 = 0x8000;
    if size < LARGEST {
        return size as u64;
    }
    let next = members.windows(2).map(|w| w[1] - w[0]).min();
    next.unwrap_or(0)
        .clamp(size as u64, FARTHEST.max(size as u64))
}

/// Some objects of every class of the game, by their virtual table.
#[must_use]
pub fn classes(map: &Map, members: &[Vec<u64>], base: u64) -> BTreeMap<u64, Class> {
    (map.kinds.iter().zip(members))
        .filter_map(|(kind, members)| {
            let table = base.wrapping_add(kind.table?);
            let step = members.len().div_ceil(SHOWN).max(1);
            let class = Class {
                count: members.len(),
                objects: members.iter().step_by(step).copied().collect(),
            };
            Some((table, class))
        })
        .collect()
}

/// What the program file says about the classes of a map.
pub struct FromFile<'r> {
    classes: HashMap<&'r str, &'r ClassReport>,
}

fn number(text: &str) -> Option<u64> {
    let (minus, digits) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    let n = u64::from_str_radix(digits.strip_prefix("0x")?, 16).ok()?;
    (!minus).then_some(n)
}

impl<'r> FromFile<'r> {
    /// Reads the list of classes.
    #[must_use]
    pub fn new(report: &'r ClassesReport) -> Self {
        let classes = report.classes.iter().map(|c| (c.class.as_str(), c));
        Self {
            classes: classes.collect(),
        }
    }

    /// Bytes of the objects of each class, by the address of its table. The program is loaded
    /// at `base`.
    #[must_use]
    pub fn sizes(&self, base: u64) -> HashMap<u64, usize> {
        let size = |(label, class): (&&str, &&ClassReport)| {
            let table = number(label.strip_prefix("vtable ")?)?;
            let size = usize::try_from(class.size?).ok().filter(|&s| s >= 8)?;
            Some((base + table, size))
        };
        self.classes.iter().filter_map(size).collect()
    }

    /// The virtual functions of each class, by the address of its table from the start of the
    /// program.
    #[must_use]
    pub fn tables(&self) -> super::tables::TablesOf {
        let table = |(label, class): (&&str, &&ClassReport)| {
            let functions = class.virtual_functions.iter();
            let functions: Vec<u64> = functions.filter_map(|f| number(f)).collect();
            let table = number(label.strip_prefix("vtable ")?)?;
            (!functions.is_empty()).then_some((table, functions))
        };
        self.classes.iter().filter_map(table).collect()
    }

    /// The name of each class that has one, by the address of its table.
    #[must_use]
    pub fn names(&self, base: u64) -> HashMap<u64, String> {
        let name = |(label, class): (&&str, &&ClassReport)| {
            let table = number(label.strip_prefix("vtable ")?)?;
            Some((base + table, class.name.clone()?))
        };
        self.classes.iter().filter_map(name).collect()
    }

    /// The class with the table at `table`, and those above it.
    fn line(&self, table: u64) -> Vec<&'r ClassReport> {
        let mut out: Vec<&ClassReport> = Vec::new();
        let mut next = self.classes.get(format!("vtable 0x{table:X}").as_str());
        while let Some(class) = next {
            if out.iter().any(|c| c.class == class.class) {
                break;
            }
            out.push(class);
            let above = class.derives_from.as_deref();
            next = above.and_then(|above| self.classes.get(above));
        }
        out
    }

    /// Which arguments of which functions are things of the chosen kinds, or known to be
    /// something else.
    #[must_use]
    pub fn hints(&self, map: &Map, chosen: &[usize], base: u64) -> Vec<Hint> {
        let good = |grade: Grade| matches!(grade, Grade::Sure | Grade::Likely);
        let mut out = Vec::new();
        let mut ours: BTreeSet<(u64, usize)> = BTreeSet::new();
        let arguments = |class: &'r ClassReport| {
            class.arguments.iter().filter_map(move |a| {
                let function = base + number(&a.function)?;
                let first = a.offset.as_deref().is_none_or(|o| number(o) == Some(0));
                let argument = usize::from(a.argument).checked_sub(1)?;
                (good(a.grade) && first).then_some((function, argument))
            })
        };
        for (group, &k) in chosen.iter().enumerate() {
            let Some(table) = map.kinds[k].table else {
                continue;
            };
            for (function, argument) in self.line(table).into_iter().flat_map(arguments) {
                if ours.insert((function, argument)) {
                    out.push(Hint {
                        function,
                        argument,
                        group: Some(group),
                    });
                }
            }
        }
        for class in self.classes.values() {
            for (function, argument) in arguments(class) {
                if argument == 0 && ours.insert((function, argument)) {
                    out.push(Hint {
                        function,
                        argument,
                        group: None,
                    });
                }
            }
        }
        out.sort_unstable_by_key(|h| (h.function, h.argument));
        out
    }

    /// The functions that write to each place of the things with this table. Constructors
    /// and destructors are left out.
    fn writers(&self, table: u64) -> BTreeMap<u32, BTreeSet<u32>> {
        let mut out: BTreeMap<u32, BTreeSet<u32>> = BTreeMap::new();
        let line = self.line(table);
        let builders: BTreeSet<&str> = (line.iter())
            .flat_map(|c| c.builders.iter().map(String::as_str))
            .collect();
        for member in line.iter().flat_map(|c| &c.members) {
            let Ok(offset) = u32::try_from(member.at) else {
                continue;
            };
            let users = member.users.iter().filter(|u| {
                u.access.contains('w')
                    && u.grade != Grade::Lead
                    && !builders.contains(u.function.as_str())
            });
            let users = users.filter_map(|u| u32::try_from(number(&u.function)?).ok());
            out.entry(offset).or_default().extend(users);
        }
        out.retain(|_, users| !users.is_empty());
        out
    }
}

/// Puts both roads together. `effects` is empty when the game was not looked at.
#[must_use]
pub fn code(
    map: &Map,
    chosen: &[usize],
    effects: &Effects,
    file: Option<&FromFile<'_>>,
    base: u64,
) -> Code {
    let kinds = chosen.iter().enumerate().map(|(group, &k)| {
        let kind = &map.kinds[k];
        let written = (file.zip(kind.table)).map_or_else(BTreeMap::new, |(f, t)| f.writers(t));
        // The file tells of the place that an instruction uses, the map of the value there.
        let mut writers: BTreeMap<u32, BTreeSet<u32>> = BTreeMap::new();
        for (offset, functions) in written {
            let value = kind.fields.iter().find(|f| {
                let width = if f.role == Role::List {
                    24
                } else {
                    u32::from(f.width)
                };
                (f.offset..f.offset + width).contains(&offset)
            });
            let at = value.map_or(offset, |f| f.offset);
            writers.entry(at).or_default().extend(functions);
        }
        let slots = kind.fields.len().max(8) as f64;
        let mut values: BTreeMap<u32, Vec<Lead>> = BTreeMap::new();
        for e in effects.effects.iter().filter(|e| e.group == group) {
            let rva = e.function.wrapping_sub(base) as u32;
            let leads = values.entry(e.offset).or_default();
            let known = writers.get(&e.offset).is_some_and(|w| w.contains(&rva));
            let whole = e.makes || e.at_once as f64 > WHOLE * slots;
            let new = lead(e, rva, chosen, known, whole);
            // What it does can depend on the thing, and one line for each function will do.
            match leads.iter_mut().find(|l| l.rva == rva) {
                None => leads.push(new),
                Some(old) if old.argument.is_none() && new.argument.is_some() => *old = new,
                Some(old) if old.argument.is_none() && old.does != new.does => {
                    old.does = "changes".into();
                    old.whole |= new.whole;
                }
                Some(_) => {}
            }
        }
        for (offset, functions) in writers {
            let leads = values.entry(offset).or_default();
            for rva in functions {
                if !leads.iter().any(|l| l.rva == rva) {
                    leads.push(from_file(rva));
                }
            }
        }
        let values = values.into_iter().map(|(offset, mut functions)| {
            functions.sort_by_key(rank);
            let more = functions.len().saturating_sub(TOLD);
            functions.truncate(TOLD);
            ValueCode {
                offset,
                functions,
                more,
            }
        });
        KindCode {
            kind: k,
            values: values.collect(),
        }
    });
    Code {
        schema: LIVING_CODE_SCHEMA.into(),
        build: map.build.clone(),
        tried: effects.tried,
        fitting: effects.fitting,
        calls: effects.calls,
        kinds: kinds.collect(),
    }
}

fn lead(e: &Effect, rva: u32, chosen: &[usize], known: bool, whole: bool) -> Lead {
    let does = match e.does {
        Does::Adds(_) => "adds",
        Does::Subtracts(_) => "subtracts",
        Does::Sets(_) => "sets",
        Does::Ties(_) => "ties",
        Does::Grows => "grows",
        Does::Shrinks => "shrinks",
        Does::Raises => "raises",
        Does::Lowers => "lowers",
        Does::Clears => "clears",
        Does::Changes => "changes",
    };
    let passed = e.passed.map(|p| match p {
        Passed::Whole => "whole",
        Passed::Decimal => "decimal",
    });
    let things = e.things.iter().enumerate();
    Lead {
        rva,
        does: does.into(),
        argument: e.does.argument().map(|k| k + 1),
        passed: passed.map(Into::into),
        thing: e.thing.map(|k| k + 1),
        things: things
            .filter_map(|(k, group)| Some((k + 1, chosen[(*group)?])))
            .collect(),
        trust: match (e.fitting, known) {
            (true, true) => Trust::Both,
            (true, false) if e.guesses == 0 => Trust::Called,
            (true, false) => Trust::Guessed,
            (false, _) => Trust::Unsure,
        },
        guesses: usize::from(e.guesses),
        seen_on: e.seen_on,
        whole,
        other_changes: e.other_changes,
    }
}

fn from_file(rva: u32) -> Lead {
    Lead {
        rva,
        does: "writes".into(),
        argument: None,
        passed: None,
        thing: None,
        things: Vec::new(),
        trust: Trust::File,
        guesses: 0,
        seen_on: 0,
        whole: false,
        other_changes: 0,
    }
}

/// The best first: a function that does this one thing, by an argument.
fn rank(l: &Lead) -> (bool, bool, usize, bool, usize, u32) {
    (
        l.trust == Trust::Unsure,
        l.whole,
        l.guesses,
        l.argument.is_none(),
        l.other_changes,
        l.rva,
    )
}

impl Lead {
    fn words(&self, map: &Map) -> String {
        let argument = self.argument.unwrap_or(0);
        let mut out = match self.does.as_str() {
            "adds" => format!("adds argument {argument}"),
            "subtracts" => format!("subtracts argument {argument}"),
            "sets" => format!("sets it to argument {argument}"),
            "ties" => format!("ties it to argument {argument}"),
            "grows" => "makes the list longer".into(),
            "shrinks" => "makes the list shorter".into(),
            "raises" => "raises it".into(),
            "lowers" => "lowers it".into(),
            "clears" => "clears it".into(),
            "writes" => "writes to it".into(),
            _ => "changes it".into(),
        };
        if let Some(passed) = &self.passed {
            let _ = write!(out, " ({passed})");
        }
        let things: Vec<String> = (self.things.iter())
            .map(|&(k, kind)| format!("{k} = {}", map.call(kind)))
            .collect();
        if !things.is_empty() {
            let _ = write!(out, ", arguments {}", things.join(", "));
        }
        out += match self.trust {
            Trust::Both => ", called and by the file",
            Trust::Called => ", called",
            Trust::Guessed => ", called, a guess",
            Trust::File => ", by the file only",
            Trust::Unsure => ", called, unsure",
        };
        if self.trust != Trust::File {
            let _ = write!(out, ", {} other changes", self.other_changes);
        }
        if self.whole {
            out += ", changes most of the thing";
        }
        out
    }
}

impl Code {
    /// Whether it belongs to `map`.
    ///
    /// # Errors
    /// When it does not.
    pub fn check(&self, map: &Map) -> Result<(), String> {
        if self.schema != LIVING_CODE_SCHEMA {
            return Err(format!("not a {LIVING_CODE_SCHEMA} file"));
        }
        let things = |l: &Lead| l.things.iter().all(|t| t.1 < map.kinds.len());
        let good = self.kinds.iter().all(|k| {
            k.kind < map.kinds.len() && k.values.iter().flat_map(|v| &v.functions).all(things)
        });
        if self.build != map.build || !good {
            return Err("the functions and the map are not of the same game".into());
        }
        Ok(())
    }

    /// How many functions there are for each sort of trust, without the unsure ones, and how
    /// many values they change.
    #[must_use]
    pub fn counts(&self) -> String {
        let mut functions: BTreeMap<Trust, BTreeSet<u32>> = BTreeMap::new();
        let mut values = 0;
        for value in self.kinds.iter().flat_map(|k| &k.values) {
            values += usize::from(value.functions.iter().any(|l| l.trust != Trust::Unsure));
            for l in &value.functions {
                functions.entry(l.trust).or_default().insert(l.rva);
            }
        }
        let count = |t: Trust| functions.get(&t).map_or(0, BTreeSet::len);
        format!(
            "{} functions called, {} of them made for these kinds, {} calls\n\
             {values} values of {} kinds with functions that change them: {} functions seen \
             doing it and told by the file, {} only seen, {} seen after a guess, {} only told by \
             the file; {} unsure\n",
            self.tried,
            self.fitting,
            self.calls,
            self.kinds.len(),
            count(Trust::Both),
            count(Trust::Called),
            count(Trust::Guessed),
            count(Trust::File),
            count(Trust::Unsure)
        )
    }

    /// A page to read: some kinds with some of their functions, or one kind with all.
    #[must_use]
    pub fn summary(&self, map: &Map, kind: Option<usize>) -> String {
        const SHOWN: usize = 12;
        const EACH: usize = 3;
        let mut out = self.counts();
        let all = kind.is_some();
        let kinds = (self.kinds.iter()).filter(|k| kind.is_none_or(|wanted| k.kind == wanted));
        for code in kinds.take(if all { 1 } else { SHOWN }) {
            let seen = &map.kinds[code.kind];
            let _ = writeln!(out, "\n{}, {} members", map.call(code.kind), seen.members);
            for value in &code.values {
                let field = seen.fields.iter().find(|f| f.offset == value.offset);
                let wanted = |l: &&Lead| all || l.trust != Trust::Unsure && !l.whole;
                let mut functions = value.functions.iter().filter(wanted).peekable();
                if functions.peek().is_none() || !(all || field.is_some_and(is_told)) {
                    continue;
                }
                let what = field.map_or("not in the map", |f| role(f.role));
                let _ = write!(out, "  +{:#x} {what}", value.offset);
                let ties = seen
                    .ties
                    .iter()
                    .filter(|t| t.path.first().is_some_and(|s| s.offset == value.offset));
                let mut ties: Vec<String> = ties
                    .map(|t| format!("{} {}", sort(t.sort), map.call(t.to)))
                    .collect();
                ties.dedup();
                ties.truncate(EACH);
                if !ties.is_empty() {
                    let _ = write!(out, ": {}", ties.join("; "));
                }
                out.push('\n');
                for l in functions.take(if all { usize::MAX } else { EACH }) {
                    let _ = writeln!(out, "    0x{:X} {}", l.rva, l.words(map));
                }
            }
        }
        out.push_str(
            "\nThese are leads. Call one in the running game, or watch it run, before you rely \
             on it.\n",
        );
        out
    }
}

/// Values that say something about a thing.
fn is_told(f: &Field) -> bool {
    matches!(
        f.role,
        Role::Pointer | Role::List | Role::IdOf | Role::State | Role::Decimal | Role::Number
    )
}
