//! Describes pieces for an AI model or a person: one line for each piece, to find the
//! right one, and one page with everything about a piece, to name its functions together.
//!
//! The text forms ([`std::fmt::Display`]) are short, because a model pays for every
//! character. `P12` is a piece, `#3` the third function of the piece on the page, and `x4`
//! says how many calls there are.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::{self, Display, Formatter, Write as _};
use std::ops::Range;

use serde::Serialize;
use sledgehammer_scan::pe::PeImage;
use sledgehammer_scan::rva::Rva;

use super::gather::{Table, Use};
use super::{Function, LinkKind, Pieces, Refusal, Trust};
use crate::callgraph::CallGraph;
use crate::catalog::Catalog;
use crate::flow::{self, Kind, Limits};
use crate::naming::{is_placeholder_name, Evidence, NameBook, NameRecord};

/// Texts, names and pieces on one line of [`Line`].
const ON_A_LINE: usize = 8;
/// Letters of a text on a line.
const LINE_TEXT: usize = 46;
/// Texts, and pieces on each side, for one function of a [`Page`].
const PER_FUNCTION: usize = 6;
/// Letters of a text for one function.
const FUNCTION_TEXT: usize = 70;
/// Offsets behind the first argument listed for one function, each way.
const MEMBERS: usize = 12;
/// A text that more pieces use does not describe any of them.
const COMMON: u32 = 30;

/// A program cut into pieces, with what the functions use.
#[derive(Debug)]
pub struct Contents {
    pieces: Pieces,
    /// By caller.
    calls: Vec<(u32, u32)>,
    /// `(called function, caller)`.
    callers: Vec<(u32, u32)>,
    tables: Vec<Table>,
    /// `(piece, place in tables)` for the tables that belong to a piece.
    tables_of: Vec<(u32, u32)>,
    /// `(function, place in tables)` for the tables that hold it.
    held_by: Vec<(u32, u32)>,
    texts: Vec<Text>,
    imports: Vec<Text>,
    /// `(function, place in texts)`.
    texts_of: Vec<(u32, u32)>,
    imports_of: Vec<(u32, u32)>,
    /// `(piece, piece it calls)` and how often, and the same from the called piece.
    to: BTreeMap<(u32, u32), u32>,
    by: BTreeMap<(u32, u32), u32>,
    /// Calls between each piece and all others.
    traffic: Vec<u32>,
}

#[derive(Debug)]
struct Text {
    text: String,
    /// How many pieces use it.
    pieces: u32,
}

/// One piece in one line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Line {
    /// Number of the piece.
    pub piece: usize,
    /// First function.
    pub start: Rva,
    /// How many functions it has.
    pub functions: usize,
    /// Bytes of code.
    pub bytes: u32,
    /// How sure it is that a new source file begins here.
    pub border: Trust,
    /// Only what runs after C++ exceptions, see [`super::Piece::handlers`].
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub handlers: bool,
    /// Class tables that belong to it.
    pub class_tables: usize,
    /// Its texts, those that few other pieces use first.
    pub texts: Vec<String>,
    /// Classes named by the program, those with most functions here first.
    pub classes: Vec<String>,
    /// Known names of its functions.
    pub names: Vec<String>,
    /// System functions it calls.
    pub imports: Vec<String>,
    /// Pieces that call it, those that it is most special to first.
    pub called_by: Vec<usize>,
    /// Pieces that it calls.
    pub calls: Vec<usize>,
}

/// Everything about one piece.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Page {
    /// The piece in one line.
    pub line: Line,
    /// Runs of functions, by number, that surely come from one source file.
    pub surely_together: Vec<Range<usize>>,
    /// Class tables that belong to it.
    pub class_tables: Vec<ClassTable>,
    /// The pieces beside it, and those that call it or that it calls.
    pub neighbours: Vec<Neighbour>,
    /// Its functions in the order of the file.
    pub functions: Vec<FunctionCard>,
    /// Functions before the first one listed.
    pub offset: usize,
}

/// A class table of a [`Page`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ClassTable {
    /// Its address.
    pub rva: Rva,
    /// How many slots it has.
    pub slots: usize,
    /// `(slot, number of the function)` for the functions of this piece.
    pub here: Vec<(usize, usize)>,
    /// Functions that write it into an object: constructors and destructors.
    pub installed_by: Vec<Other>,
}

/// Another piece, as seen from a [`Page`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Neighbour {
    /// Number of the piece.
    pub piece: usize,
    /// `before`, `after`, `calls this` or `called from here`.
    pub how: &'static str,
    /// What tells most about it.
    pub about: Vec<String>,
}

/// A function that calls or is called.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Other {
    /// First byte.
    pub rva: Rva,
    /// Its number, when it is in the same piece.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub number: Option<usize>,
    /// Its piece.
    pub piece: usize,
    /// Its name, when it has one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

/// One function on a [`Page`].
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct FunctionCard {
    /// Its place in the piece, from 1.
    pub number: usize,
    /// First byte.
    pub rva: Rva,
    /// Length.
    pub bytes: u32,
    /// The function that this is a part of.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub part_of: Option<Rva>,
    /// Its name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// What the name rests on.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence: Option<Evidence>,
    /// What a model wrote about it without being sure enough for a name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Functions of known name between whose names this one's should sort.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sorts_between: Option<(String, String)>,
    /// Functions that call it or hold its address.
    pub callers: Vec<Other>,
    /// Functions that it calls or whose address it holds.
    pub calls: Vec<Other>,
    /// Its texts.
    pub texts: Vec<String>,
    /// System functions that it calls.
    pub imports: Vec<String>,
    /// `(table, slot)`: the class tables that hold it.
    pub slots: Vec<(Rva, usize)>,
    /// `(offset, bytes)` that it reads behind its first argument, the object in a method.
    pub reads: Vec<(i64, u32)>,
    /// The same for writes.
    pub writes: Vec<(i64, u32)>,
}

/// The seconds of all pairs that start with `key`, from a sorted list.
fn row(list: &[(u32, u32)], key: usize) -> impl Iterator<Item = usize> + '_ {
    let from = list.partition_point(|p| (p.0 as usize) < key);
    list[from..]
        .iter()
        .take_while(move |p| p.0 as usize == key)
        .map(|p| p.1 as usize)
}

/// Numbers of functions and pieces fit in 32 bits.
#[allow(clippy::cast_possible_truncation)]
const fn small(i: usize) -> u32 {
    i as u32
}

impl Contents {
    /// Cuts `image` into pieces and collects what describes them. `catalog` and `graph`
    /// are those of the same image.
    ///
    /// # Errors
    /// The program does not suit the method. The [`Refusal`] says why.
    pub fn new(image: &PeImage<'_>, catalog: &Catalog, graph: &CallGraph) -> Result<Self, Refusal> {
        let (pieces, Use { calls, tables }) = super::cut(image, catalog, graph)?;
        let mut contents = Self {
            callers: calls.iter().map(|&(from, to)| (to, from)).collect(),
            calls,
            tables,
            tables_of: Vec::new(),
            held_by: Vec::new(),
            texts: Vec::new(),
            imports: Vec::new(),
            texts_of: Vec::new(),
            imports_of: Vec::new(),
            to: BTreeMap::new(),
            by: BTreeMap::new(),
            traffic: vec![0; pieces.pieces.len()],
            pieces,
        };
        contents.callers.sort_unstable();
        contents.place_tables();
        let strings = catalog.strings.iter().filter(|s| tells(&s.text));
        (contents.texts, contents.texts_of) =
            contents.users(strings.map(|s| (s.text.as_str(), s.uses.iter().map(|u| u.insn))));
        let imports = catalog.imports.iter();
        (contents.imports, contents.imports_of) =
            contents.users(imports.map(|i| (i.symbol.as_str(), i.uses.iter().map(|u| u.insn))));
        for i in 0..contents.calls.len() {
            let (from, to) = contents.calls[i];
            let piece = |f: u32| contents.pieces.piece_of(f as usize).map(small);
            if let (Some(from), Some(to)) = (piece(from), piece(to)) {
                if from != to {
                    *contents.to.entry((from, to)).or_default() += 1;
                    *contents.by.entry((to, from)).or_default() += 1;
                    contents.traffic[from as usize] += 1;
                    contents.traffic[to as usize] += 1;
                }
            }
        }
        Ok(contents)
    }

    fn place_tables(&mut self) {
        let piece = |f: &u32| self.pieces.piece_of(*f as usize).map(small);
        // How many of these functions are in each piece.
        let count = |functions: &mut dyn Iterator<Item = &u32>| {
            let mut pieces = BTreeMap::<u32, usize>::new();
            functions
                .filter_map(piece)
                .for_each(|p| *pieces.entry(p).or_default() += 1);
            pieces
        };
        for (t, table) in self.tables.iter().enumerate() {
            let slots = count(&mut table.slots.iter().flatten());
            let installers = count(&mut table.installed_by.iter());
            // Classes share functions, and constructors install the tables of parents too. So
            // a table belongs where most of its slots or of its installers are.
            let filled = slots.iter().filter(|(_, n)| *n * 2 > table.slots.len());
            let made = installers.iter();
            let made = made.filter(|(_, n)| *n * 2 > table.installed_by.len());
            self.tables_of
                .extend(filled.chain(made).map(|(&piece, _)| (piece, small(t))));
            let held = table.slots.iter().flatten().map(|&f| (f, small(t)));
            self.held_by.extend(held);
        }
        for list in [&mut self.tables_of, &mut self.held_by] {
            list.sort_unstable();
            list.dedup();
        }
    }

    /// The pieces themselves.
    #[must_use]
    pub const fn pieces(&self) -> &Pieces {
        &self.pieces
    }

    /// The function that holds `insn`, or the one that this part belongs to.
    fn owner(&self, insn: Rva) -> Option<usize> {
        let functions = &self.pieces.functions;
        let at = super::gather::holder(functions, insn.0)?;
        let whole = functions[at].part_of.and_then(|rva| self.at(Rva(rva)));
        Some(whole.unwrap_or(at))
    }

    fn at(&self, rva: Rva) -> Option<usize> {
        self.pieces.function(rva)
    }

    fn users<'a>(
        &self,
        things: impl Iterator<Item = (&'a str, impl Iterator<Item = Rva>)>,
    ) -> (Vec<Text>, Vec<(u32, u32)>) {
        // One text can stand at several addresses.
        let mut numbers: HashMap<&str, u32> = HashMap::new();
        let (mut texts, mut of) = (Vec::new(), Vec::new());
        for (text, uses) in things {
            let number = *numbers.entry(text).or_insert_with(|| {
                texts.push(Text {
                    text: text.to_owned(),
                    pieces: 0,
                });
                small(texts.len() - 1)
            });
            of.extend(
                uses.filter_map(|insn| self.owner(insn))
                    .map(|f| (small(f), number)),
            );
        }
        of.sort_unstable();
        of.dedup();
        let mut seen: Vec<(u32, u32)> = of
            .iter()
            .filter_map(|&(f, text)| Some((text, small(self.pieces.piece_of(f as usize)?))))
            .collect();
        seen.sort_unstable();
        seen.dedup();
        for (text, _) in seen {
            texts[text as usize].pieces += 1;
        }
        (texts, of)
    }

    fn range(&self, piece: usize) -> Range<usize> {
        self.pieces.pieces[piece].functions.clone()
    }

    /// Every piece that `query` fits, in the order of the file: each word of it is part of
    /// a text, a name or a system function of the piece, in upper or lower case. Without a
    /// query, all pieces that have something to say about themselves, or `silent` ones too.
    #[must_use]
    pub fn select(&self, query: &str, silent: bool, book: &NameBook) -> Vec<usize> {
        let words = words(query);
        if words.is_empty() {
            let all = 0..self.pieces.pieces.len();
            return all.filter(|&p| silent || self.speaks(p, book)).collect();
        }
        let hits =
            |texts: &[Text]| -> Vec<u64> { texts.iter().map(|t| found(&t.text, &words)).collect() };
        let (in_texts, in_imports) = (hits(&self.texts), hits(&self.imports));
        let every = u64::MAX >> (64 - words.len());
        let fits = |piece: &usize| {
            self.range(*piece).fold(0, |mut got, f| {
                for t in row(&self.texts_of, f) {
                    got |= in_texts[t];
                }
                for t in row(&self.imports_of, f) {
                    got |= in_imports[t];
                }
                let name = book.get(Rva(self.pieces.functions[f].start));
                got | name.map_or(0, |n| {
                    let alias = n.alias.as_ref().map_or("", |a| &a.name);
                    found(&n.name, &words) | found(alias, &words)
                })
            }) == every
        };
        (0..self.pieces.pieces.len()).filter(fits).collect()
    }

    fn speaks(&self, piece: usize, book: &NameBook) -> bool {
        row(&self.tables_of, piece).next().is_some()
            || self.range(piece).any(|f| {
                row(&self.imports_of, f).next().is_some()
                    || row(&self.texts_of, f).any(|t| self.texts[t].pieces <= COMMON)
                    || book.get(Rva(self.pieces.functions[f].start)).is_some()
            })
    }

    /// One piece in one line. Texts that `query` fits come first.
    ///
    /// # Panics
    /// There is no such piece.
    #[must_use]
    pub fn line(&self, piece: usize, query: &str, book: &NameBook) -> Line {
        let range = self.range(piece);
        let words = words(query);
        let functions = &self.pieces.functions[range.clone()];
        let texts = |of: &[(u32, u32)], all: &[Text], width: usize| -> Vec<String> {
            let own: BTreeSet<usize> = range.clone().flat_map(|f| row(of, f)).collect();
            self.best(own, all, &words, ON_A_LINE, width)
        };
        let (classes, names) = names(functions, book);
        Line {
            piece,
            start: Rva(functions[0].start),
            functions: functions.len(),
            bytes: functions.iter().map(|f| f.end - f.start).sum(),
            border: self.pieces.pieces[piece].border,
            handlers: self.pieces.pieces[piece].handlers,
            class_tables: row(&self.tables_of, piece).count(),
            texts: texts(&self.texts_of, &self.texts, LINE_TEXT),
            classes,
            names,
            imports: texts(&self.imports_of, &self.imports, LINE_TEXT),
            called_by: self.special(&self.by, piece),
            calls: self.special(&self.to, piece),
        }
    }

    /// Texts for a card: those with most of the words asked for, then a path of the source file, then the rare.
    fn best(
        &self,
        own: impl IntoIterator<Item = usize>,
        all: &[Text],
        words: &[String],
        most: usize,
        width: usize,
    ) -> Vec<String> {
        let mut own: Vec<&Text> = own.into_iter().map(|t| &all[t]).collect();
        own.retain(|t| t.pieces <= COMMON || found(&t.text, words) != 0);
        own.sort_by_cached_key(|t| {
            let asked = std::cmp::Reverse(found(&t.text, words).count_ones());
            (asked, !is_source(&t.text), t.pieces)
        });
        own.truncate(most);
        own.into_iter().map(|t| cut_text(&t.text, width)).collect()
    }

    /// The pieces that `piece` has most to do with, compared with what they do elsewhere.
    fn special(&self, links: &BTreeMap<(u32, u32), u32>, piece: usize) -> Vec<usize> {
        let piece = small(piece);
        let mut others: Vec<(f64, usize)> = links
            .range((piece, 0)..=(piece, u32::MAX))
            .map(|(&(_, other), &n)| {
                let traffic = f64::from(self.traffic[other as usize]);
                (-f64::from(n) / (3.0 + traffic), other as usize)
            })
            .collect();
        others.sort_by(|a, b| a.0.total_cmp(&b.0).then(a.1.cmp(&b.1)));
        others.truncate(ON_A_LINE - 2);
        others.into_iter().map(|(_, other)| other).collect()
    }

    /// Everything about `piece`, with at most `most` functions after the first `offset`.
    /// `None` when there is no such piece. `image` is the one that was cut.
    #[must_use]
    pub fn page(
        &self,
        image: &PeImage<'_>,
        piece: usize,
        (offset, most): (usize, usize),
        book: &NameBook,
    ) -> Option<Page> {
        let range = self.pieces.pieces.get(piece)?.functions.clone();
        let number = |f: usize| f + 1 - range.start;
        let shown = range.clone().skip(offset).take(most);
        let functions: Vec<_> = shown
            .map(|f| self.function(image, f, number(f), &range, book))
            .collect();
        let cores = &self.pieces.cores;
        let first = cores.partition_point(|c| c.end <= range.start);
        let surely_together = cores[first..]
            .iter()
            .take_while(|c| c.start < range.end)
            .filter(|c| c.len() > 1)
            .map(|c| number(c.start)..number(c.end))
            .collect();
        let mut neighbours = Vec::new();
        let mut add = |piece: usize, how| {
            let line = self.line(piece, "", book);
            let mut about: Vec<String> = line.classes.into_iter().take(1).collect();
            about.extend(line.names.into_iter().take(1));
            about = shortened(&about).collect();
            about.extend(line.texts.into_iter().take(2));
            neighbours.push(Neighbour { piece, how, about });
        };
        if let Some(before) = piece.checked_sub(1) {
            add(before, "before");
        }
        if piece + 1 < self.pieces.pieces.len() {
            add(piece + 1, "after");
        }
        for other in self.special(&self.by, piece) {
            add(other, "calls this");
        }
        for other in self.special(&self.to, piece) {
            add(other, "called from here");
        }
        Some(Page {
            line: self.line(piece, "", book),
            surely_together,
            class_tables: self.class_tables(piece, &range, book),
            neighbours,
            functions,
            offset,
        })
    }

    fn class_tables(&self, piece: usize, range: &Range<usize>, book: &NameBook) -> Vec<ClassTable> {
        let here = |f: &u32| range.contains(&(*f as usize));
        row(&self.tables_of, piece)
            .map(|t| &self.tables[t])
            .map(|t| {
                let slots = t.slots.iter().enumerate();
                let filled = slots.filter_map(|(slot, f)| Some((slot, f.filter(|f| here(f))?)));
                let installers = t.installed_by.iter();
                ClassTable {
                    rva: Rva(t.rva),
                    slots: t.slots.len(),
                    here: filled
                        .map(|(slot, f)| (slot, f as usize + 1 - range.start))
                        .collect(),
                    installed_by: installers
                        .map(|&f| self.other(f as usize, range, book))
                        .collect(),
                }
            })
            .collect()
    }

    fn other(&self, f: usize, range: &Range<usize>, book: &NameBook) -> Other {
        let rva = Rva(self.pieces.functions[f].start);
        Other {
            rva,
            number: range.contains(&f).then(|| f + 1 - range.start),
            piece: self.pieces.piece_of(f).unwrap_or(0),
            name: book.get(rva).map(|n| n.display().to_owned()),
        }
    }

    fn function(
        &self,
        image: &PeImage<'_>,
        f: usize,
        number: usize,
        range: &Range<usize>,
        book: &NameBook,
    ) -> FunctionCard {
        let function = self.pieces.functions[f];
        let rva = Rva(function.start);
        let name = book.get(rva);
        let others = |list: &[(u32, u32)]| -> Vec<Other> {
            row(list, f).map(|o| self.other(o, range, book)).collect()
        };
        let slots = row(&self.held_by, f).flat_map(|t| {
            let t = &self.tables[t];
            let mine = move |(slot, g): (usize, &Option<u32>)| {
                (*g == Some(small(f))).then_some((Rva(t.rva), slot))
            };
            t.slots.iter().enumerate().filter_map(mine)
        });
        let (reads, writes) = members(image, function);
        let texts = row(&self.texts_of, f);
        let imports = row(&self.imports_of, f);
        FunctionCard {
            number,
            rva,
            bytes: function.end - function.start,
            part_of: function.part_of.map(Rva),
            name: name.map(|n| n.display().to_owned()),
            evidence: name.map(|n| n.evidence),
            description: book.descriptions.get(&rva.0).map(|d| d.text.clone()),
            sorts_between: self.sorts_between(f, book),
            callers: others(&self.callers),
            calls: others(&self.calls),
            texts: self.best(texts, &self.texts, &[], PER_FUNCTION, FUNCTION_TEXT),
            imports: imports.map(|i| self.imports[i].text.clone()).collect(),
            slots: slots.collect(),
            reads,
            writes,
        }
    }

    /// The nearest functions before and behind `f` that have a name, when all three surely
    /// come from one file and the compiler sorted the file by name.
    fn sorts_between(&self, f: usize, book: &NameBook) -> Option<(String, String)> {
        let name = |g: usize| book.get(Rva(self.pieces.functions[g].start));
        if self.pieces.linked != LinkKind::Plain || !name(f).is_none_or(NameRecord::needs_meaning) {
            return None;
        }
        let known = |g: usize| {
            // A name for scripts need not be the one in the source.
            let name = name(g).filter(|n| n.evidence != Evidence::RegistryName)?;
            Some((sort_key(name.display())?, name.display()))
        };
        let core = self.pieces.core_of(f);
        let before = (core.start..f).rev().find_map(known)?;
        let after = (f + 1..core.end).find_map(known)?;
        (before.0 < after.0).then(|| (before.1.to_owned(), after.1.to_owned()))
    }
}

/// Where Microsoft's compiler sorts a name among the functions of one file: by what is
/// behind the question mark of the decorated name, so by method first and then by class.
/// `None` for names that say nothing about that.
#[must_use]
pub fn sort_key(name: &str) -> Option<String> {
    let mut parts: Vec<&str> = name.split("::").collect();
    let method = parts.pop()?;
    let plain = |s: &str| {
        !s.is_empty()
            && !s.starts_with(|c: char| c.is_ascii_digit())
            && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    };
    if !parts.iter().all(|p| plain(p)) || is_placeholder_name(name) {
        return None;
    }
    let mut key = match (method.strip_prefix('~'), parts.last()) {
        (Some(class), Some(own)) if class == *own => "?1".to_owned(),
        (None, Some(own)) if method == *own => "?0".to_owned(),
        (None, _) if plain(method) => format!("{method}@"),
        _ => return None,
    };
    for part in parts.iter().rev() {
        key.push_str(part);
        key.push('@');
    }
    Some(key)
}

/// `(classes, names)` that the book has for these functions.
fn names(functions: &[Function], book: &NameBook) -> (Vec<String>, Vec<String>) {
    let (mut classes, mut names) = (BTreeMap::<&str, usize>::new(), Vec::new());
    for record in functions.iter().filter_map(|f| book.get(Rva(f.start))) {
        let name = record.display();
        let class = record.name.rsplit_once("::vf").map(|(class, _)| class);
        // `?$` is a template, nearly always one of the standard library.
        if let Some(class) = class.filter(|c| !c.starts_with("?$")) {
            *classes.entry(class).or_default() += 1;
        }
        if !is_placeholder_name(name) && names.len() < ON_A_LINE {
            names.push(name.to_owned());
        }
    }
    let mut classes: Vec<_> = classes.into_iter().collect();
    classes.sort_by_key(|&(class, n)| (std::cmp::Reverse(n), class));
    classes.truncate(ON_A_LINE);
    let classes = classes.into_iter().map(|(class, _)| class.to_owned());
    (classes.collect(), names)
}

type Offsets = Vec<(i64, u32)>;

/// `(read, written)` memory behind the first argument.
fn members(image: &PeImage<'_>, function: Function) -> (Offsets, Offsets) {
    let start = Rva(function.start);
    let graph = crate::cfg::from_image(image, start).or_else(|e| {
        let bytes = image.read(start, (function.end - function.start) as usize);
        crate::cfg::build(start.0, bytes.ok_or(e)?)
    });
    let Ok(graph) = graph else {
        return Default::default();
    };
    let report = flow::analyze(&graph, [Some(0), None, None, None], Limits::default());
    let (mut reads, mut writes) = (BTreeSet::new(), BTreeSet::new());
    for site in report.sites.iter().filter(|s| !s.unknown && s.width > 0) {
        let mut fields = site.alternatives.iter();
        let (Some(field), None) = (fields.next(), fields.next()) else {
            continue;
        };
        if !field.path.is_empty() {
            continue;
        }
        let place = (field.offset, site.width);
        if site.kind != Kind::Write {
            reads.insert(place);
        }
        if site.kind != Kind::Read {
            writes.insert(place);
        }
    }
    let first = |set: BTreeSet<_>| set.into_iter().take(MEMBERS).collect();
    (first(reads), first(writes))
}

fn words(query: &str) -> Vec<String> {
    let words = query.split_whitespace().take(64);
    words.map(str::to_lowercase).collect()
}

/// One bit for each of `words` that is part of `text`.
fn found(text: &str, words: &[String]) -> u64 {
    if words.is_empty() {
        return 0;
    }
    let text = text.to_lowercase();
    let bits = words.iter().enumerate();
    bits.filter(|(_, w)| text.contains(w.as_str()))
        .fold(0, |got, (i, _)| got | 1 << i)
}

/// Whether a text can say anything.
fn tells(text: &str) -> bool {
    text.trim().len() >= 3 && text.chars().filter(|c| c.is_alphabetic()).count() >= 2
}

/// Whether a text is the path of a source file, as checks in the code leave them.
pub(super) fn is_source(text: &str) -> bool {
    let end = text.trim_end().rsplit_once('.').map_or("", |(_, end)| end);
    ["c", "cc", "cpp", "cxx"]
        .iter()
        .any(|e| end.eq_ignore_ascii_case(e))
}

/// At most `width` letters: the end of a path, and the beginning of anything else.
fn cut_text(text: &str, width: usize) -> String {
    let letters = text.chars().count();
    if letters <= width {
        text.to_owned()
    } else if is_source(text) {
        let end: String = text.chars().skip(letters - width).collect();
        format!("~{end}")
    } else {
        let start: String = text.chars().take(width).collect();
        format!("{start}~")
    }
}

/// `" <what> a b c"`, or nothing for an empty list.
fn list<T: Display>(what: &str, items: impl IntoIterator<Item = T>) -> String {
    let mut out = String::new();
    for item in items {
        if out.is_empty() {
            out.push_str(what);
        }
        let _ = write!(out, " {item}");
    }
    out
}

/// Names of templates can be thousands of letters long.
fn shortened(names: &[String]) -> impl Iterator<Item = String> + '_ {
    names.iter().map(|name| cut_text(name, LINE_TEXT))
}

fn quoted(texts: &[String]) -> impl Iterator<Item = String> + '_ {
    texts.iter().map(|t| format!("{t:?}"))
}

impl Display for Line {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let Self {
            piece,
            functions,
            bytes,
            ..
        } = self;
        write!(f, "P{piece} {functions}f {bytes}b")?;
        if self.class_tables > 0 {
            write!(f, " {}ct", self.class_tables)?;
        }
        if self.handlers {
            f.write_str(" (only exception handlers)")?;
        }
        let pieces = |list: &[usize]| list.iter().map(|p| format!("P{p}")).collect::<Vec<_>>();
        for part in [
            list("", quoted(&self.texts)),
            list("classes", shortened(&self.classes)),
            list("names", shortened(&self.names)),
            list("system", &self.imports),
            list("by", pieces(&self.called_by)),
            list("to", pieces(&self.calls)),
        ] {
            if !part.is_empty() {
                write!(f, " | {}", part.trim_start())?;
            }
        }
        Ok(())
    }
}

/// Functions of the page by number, named ones by name, all others as a count for each piece.
fn others(what: &str, others: &[Other]) -> String {
    let mut out = Vec::new();
    let mut pieces: BTreeMap<usize, usize> = BTreeMap::new();
    for other in others {
        match (other.number, &other.name) {
            (Some(number), _) => out.push(format!("#{number}")),
            (None, Some(name)) => {
                out.push(format!("P{}:{}", other.piece, cut_text(name, LINE_TEXT)));
            }
            (None, None) => *pieces.entry(other.piece).or_default() += 1,
        }
    }
    let more = out.len().saturating_sub(2 * PER_FUNCTION);
    out.truncate(2 * PER_FUNCTION);
    let left = pieces.len().saturating_sub(PER_FUNCTION);
    for (piece, n) in pieces.into_iter().take(PER_FUNCTION) {
        let times = if n > 1 {
            format!("x{n}")
        } else {
            String::new()
        };
        out.push(format!("P{piece}{times}"));
    }
    if more + left > 0 {
        out.push(format!("and {} more", more + left));
    }
    list(what, out)
}

impl Display for FunctionCard {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "#{} {} {}b", self.number, self.rva, self.bytes)?;
        if let Some(whole) = self.part_of {
            write!(f, " part of {whole}")?;
        }
        if let (Some(name), Some(evidence)) = (&self.name, self.evidence) {
            let name = cut_text(name, 2 * LINE_TEXT);
            write!(f, " {name} ({})", evidence.word())?;
        }
        if let Some(text) = &self.description {
            write!(f, " perhaps: {text}")?;
        }
        if let Some((before, after)) = &self.sorts_between {
            write!(f, " name between {before} and {after}")?;
        }
        let places = |list: &[(i64, u32)]| -> Vec<String> {
            let place = |&(offset, bytes): &(i64, u32)| {
                let sign = if offset < 0 { "-" } else { "" };
                format!("{sign}{:#x}/{bytes}", offset.unsigned_abs())
            };
            list.iter().map(place).collect()
        };
        let slots = self.slots.iter().take(PER_FUNCTION / 2);
        for part in [
            others("<-", &self.callers),
            others("->", &self.calls),
            list("", quoted(&self.texts)),
            list("system", &self.imports),
            list("slot", slots.map(|(table, slot)| format!("{table}.{slot}"))),
            list("reads", places(&self.reads)),
            list("writes", places(&self.writes)),
        ] {
            if !part.is_empty() {
                write!(f, " | {}", part.trim_start())?;
            }
        }
        Ok(())
    }
}

impl Display for Page {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        writeln!(f, "{}", self.line)?;
        let runs = self.surely_together.iter();
        let runs = runs.map(|r| format!("#{}-#{}", r.start, r.end - 1));
        let runs = list("surely from one file:", runs);
        if !runs.is_empty() {
            writeln!(f, "{runs}")?;
        }
        for table in &self.class_tables {
            let here = table.here.iter().map(|(slot, n)| format!("{slot}=#{n}"));
            write!(f, "class table {}, {} slots", table.rva, table.slots)?;
            write!(f, "{}", list(":", here))?;
            writeln!(f, "{}", others("; installed by", &table.installed_by))?;
        }
        for Neighbour { piece, how, about } in &self.neighbours {
            writeln!(f, "P{piece} {how}{}", list(":", quoted(about)))?;
        }
        for function in &self.functions {
            writeln!(f, "{function}")?;
        }
        let behind = self.offset + self.functions.len();
        if behind < self.line.functions {
            writeln!(f, "and {} more functions", self.line.functions - behind)?;
        }
        Ok(())
    }
}
