//! What kind of text each function takes, learnt from all the texts it is given.
//!
//! Nothing is known about any function by name. One that gets many texts with `%d` in them
//! is a log, one that gets file names and conditions reports assertions. An argument that
//! gets another name from nearly every caller, and the same one from all calls of a caller,
//! is given the caller's own name.

use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};
use std::ops::Range;

use xxhash_rust::xxh3::xxh3_64;

use super::follow::{Call, Callee};
use super::text;

/// Fewer different texts than this say nothing about the receiver.
const MIN_TEXTS: usize = 4;
/// Fewer callers than this do not show that each has a name of its own.
const MIN_CALLERS: usize = 4;
/// Callers with several calls that have to agree with themselves.
const MIN_REPEATED: usize = 3;
/// Different texts for each caller, at least. Below 1 since a function that was built into
/// others says its name in all of them.
const TEXTS_PER_CALLER: f64 = 0.35;
/// Names of functions are longer than this on average.
const NAME_LENGTH: usize = 5;

/// Numbers that can be the line of a source file.
const LINES: Range<u64> = 1..100_000;

/// An argument of a function.
type Port = (Callee, u8);

/// What the texts that an argument receives are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// Source files.
    File,
    /// The name of the calling function.
    Caller,
    /// The same, but too few callers make two calls to be certain: it may be the name of a
    /// variable that was checked.
    PerhapsCaller,
    /// Formats.
    Format,
    /// Conditions of assertions.
    Condition,
    Other,
}

/// The shape of one text.
#[derive(Debug, Clone, Copy)]
struct Shape {
    file: bool,
    function: bool,
    format: bool,
    condition: bool,
    length: usize,
}

/// The texts that one function hands to one port.
#[derive(Debug, Clone, Copy)]
struct Caller {
    first: u64,
    several: bool,
    differ: bool,
}

#[derive(Debug, Default)]
struct Uses {
    texts: HashMap<u64, Shape>,
    calls: usize,
    /// Calls that also get the name of a source file.
    filed: usize,
    callers: HashMap<u32, Caller>,
}

/// Counts over many functions, before anything is concluded.
#[derive(Debug, Default)]
pub(super) struct Counts {
    texts: HashMap<Port, Uses>,
    /// Numbers beside the name of a source file.
    lines: HashMap<Port, HashSet<u64>>,
}

impl Counts {
    /// Adds the calls of the function at `entry`.
    pub(super) fn add(&mut self, entry: u32, calls: &[Call]) {
        for call in calls.iter().filter(|c| c.callee != Callee::Unknown) {
            let file = |k: u8| {
                let mut others = call.texts.iter().filter(|(j, _)| *j != k);
                others.any(|(_, t)| text::is_source_file(t))
            };
            if file(u8::MAX) {
                for &(k, n) in call.numbers.iter().filter(|(_, n)| LINES.contains(n)) {
                    self.lines.entry((call.callee, k)).or_default().insert(n);
                }
            }
            for (k, text) in &call.texts {
                let hash = xxh3_64(text.as_bytes());
                let uses = self.texts.entry((call.callee, *k)).or_default();
                uses.texts.entry(hash).or_insert_with(|| Shape {
                    file: text::is_source_file(text),
                    function: text::function_name(text).is_some(),
                    format: text::is_format(text),
                    condition: text::is_condition(text),
                    length: text.len(),
                });
                uses.calls += 1;
                uses.filed += usize::from(file(*k));
                uses.callers
                    .entry(entry)
                    .and_modify(|c| {
                        c.several = true;
                        c.differ |= c.first != hash;
                    })
                    .or_insert(Caller {
                        first: hash,
                        several: false,
                        differ: false,
                    });
            }
        }
    }

    pub(super) fn conclude(self) -> Receivers {
        let mut kinds: HashMap<Port, Kind> = self
            .texts
            .iter()
            .filter(|(_, uses)| uses.texts.len() >= MIN_TEXTS)
            .map(|(&port, uses)| (port, uses.kind()))
            .collect();
        let with_file: HashSet<Callee> = kinds
            .iter()
            .filter(|(_, &kind)| kind == Kind::File)
            .map(|(&(callee, _), _)| callee)
            .collect();
        // A name beside a source file is the caller's even if no caller makes two calls.
        for (port, kind) in &mut kinds {
            let uses = &self.texts[port];
            if matches!(kind, Kind::Condition | Kind::Other)
                && with_file.contains(&port.0)
                && uses.filed * 5 >= uses.calls * 4
                && uses.names_callers(0.8)
            {
                *kind = Kind::PerhapsCaller;
            }
        }
        // The line is the number that differs most from call to call.
        let mut lines: HashMap<Callee, (usize, Reverse<u8>)> = HashMap::new();
        for ((callee, k), numbers) in &self.lines {
            let new = (numbers.len(), Reverse(*k));
            let best = lines.entry(*callee).or_insert(new);
            *best = new.max(*best);
        }
        Receivers {
            kinds,
            lines: lines.into_iter().map(|(c, (_, k))| (c, k.0)).collect(),
        }
    }
}

impl Uses {
    fn share(&self, f: impl Fn(&Shape) -> bool) -> f64 {
        self.texts.values().filter(|s| f(s)).count() as f64 / self.texts.len() as f64
    }

    /// Does nearly every caller have a name of its own here?
    fn names_callers(&self, share: f64) -> bool {
        let length: usize = self.texts.values().map(|s| s.length).sum();
        self.share(|s| s.function) > share
            && self.texts.len() as f64 > TEXTS_PER_CALLER * self.callers.len() as f64
            && length > NAME_LENGTH * self.texts.len()
    }

    /// Do the calls of one caller hand over the same text?
    fn callers_agree(&self) -> bool {
        let several = self.callers.values().filter(|c| c.several).count();
        let differ = self.callers.values().filter(|c| c.differ).count();
        self.callers.len() >= MIN_CALLERS && several >= MIN_REPEATED && differ * 10 < several * 4
    }

    fn kind(&self) -> Kind {
        if self.share(|s| s.file) > 0.6 {
            Kind::File
        } else if self.names_callers(0.85) && self.callers_agree() {
            Kind::Caller
        } else if self.share(|s| s.format) > 0.2 {
            Kind::Format
        } else if self.share(|s| s.condition) > 0.3 {
            Kind::Condition
        } else {
            Kind::Other
        }
    }
}

/// What the arguments of all functions take.
#[derive(Debug, Default)]
pub(super) struct Receivers {
    kinds: HashMap<Port, Kind>,
    /// The argument that takes a line of the source file.
    lines: HashMap<Callee, u8>,
}

/// The name of a function in one of the calls of a log or an assertion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Spoken {
    pub name: String,
    pub file: Option<String>,
    pub line: Option<u32>,
}

impl Receivers {
    /// The name of the caller in this call, if it is a log or an assertion.
    pub(super) fn spoken(&self, call: &Call) -> Option<Spoken> {
        let kind = |k: u8| self.kinds.get(&(call.callee, k)).copied();
        let caller = |k| matches!(k, Some(Kind::Caller | Kind::PerhapsCaller));
        let (at, text) = call.texts.iter().find(|(k, _)| caller(kind(*k)))?;
        let name = text::function_name(text)?;
        let mut others = call.texts.iter().filter(|(k, _)| k != at);
        let message = others
            .clone()
            .any(|(k, _)| matches!(kind(*k), Some(Kind::Format | Kind::Condition)));
        let file = others.find(|(_, t)| text::is_source_file(t));
        // Without a message or a file it is a list that functions enter other names in. With a
        // class in front, a name cannot be that of a variable.
        let certain = kind(*at) == Some(Kind::Caller) || text.contains("::");
        if !message && !(file.is_some() && certain) {
            return None;
        }
        let (file, line) = match file {
            Some((_, text)) => {
                let (file, line) = text::file_and_line(text);
                let line = line.or_else(|| {
                    let at = self.lines.get(&call.callee)?;
                    let (_, n) = call.numbers.iter().find(|(k, _)| k == at)?;
                    u32::try_from(*n).ok().filter(|_| LINES.contains(n))
                });
                (Some(file.to_owned()), line)
            }
            None => (None, None),
        };
        Some(Spoken { name, file, line })
    }
}
