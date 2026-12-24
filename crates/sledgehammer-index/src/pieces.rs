//! Cuts a program back into its source files.
//!
//! Microsoft's linker takes the object files one after the other. Code, constants,
//! variables and unwind records of one source file stand together, in the same order of
//! files everywhere. So where the constants that functions use jump to a new place at the
//! same function as the variables and the unwind records do, a new file begins. Calls,
//! shared data and class tables say which functions belong together.
//!
//! [`find`] gives the [`Pieces`]. A piece is the best guess at one source file. Inside it,
//! [`Pieces::cores`] are the runs of functions that surely belong together. [`cards`]
//! describes pieces for an AI model or a person.
//!
//! It refuses programs that it does not suit, see [`Refusal`]. Nothing of this names a
//! file: names of files are not in a release build.

use std::ops::Range;

use serde::{Deserialize, Serialize};
use sledgehammer_scan::pe::{CodeState, PeImage};
use sledgehammer_scan::rva::Rva;

use crate::callgraph::CallGraph;
use crate::catalog::Catalog;

pub mod cards;
mod gather;
mod joined;
mod record;
mod split;
#[cfg(test)]
mod tests;

pub use cards::Contents;
pub use joined::Joined;
pub use record::LinkKind;

/// Fewer functions than this give the orders too little to compare.
const LEAST_FUNCTIONS: usize = 1000;
/// The same for a link-time build, whose orders tell less.
const LEAST_LINK_TIME: usize = 5000;
/// Borders this strong are right in about seven of ten cases, see [`Trust::Likely`].
const LIKELY_BORDER: f64 = 16.0;

/// How far an answer can be trusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Trust {
    /// A lead: more often wrong than right.
    Guess,
    /// Right in about seven of ten cases, and within two functions in nearly eight.
    Likely,
    /// Right in at least 95 of 100 cases.
    Sure,
}

impl Trust {
    /// As written in reports.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Guess => "guess",
            Self::Likely => "likely",
            Self::Sure => "sure",
        }
    }
}

/// Why a program is not cut into pieces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The bytes are a copy of a loaded module, without the linker's record.
    NotAFile,
    /// The program does not come from Microsoft's linker.
    OtherLinker,
    /// The linker put the code in the order of a profile.
    ProfileGuided,
    /// The code is scrambled or packed in the file.
    Unreadable,
    /// Too few functions for a program linked like this one.
    TooSmall {
        /// Functions found.
        functions: usize,
        /// Functions needed.
        least: usize,
    },
    /// What the functions use does not follow their order: something moved them.
    NoOrder,
    /// Not one place where a file clearly ends. In the one such program that was measured,
    /// the pieces were as bad as pieces of equal size.
    NoBorder,
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotAFile => f.write_str(
                "pieces need the program file: a copy from memory lacks the linker's record",
            ),
            Self::OtherLinker => f.write_str(
                "this program was not linked by Microsoft's linker. Others, such as those of \
                 gcc and clang, may mix the source files, and nothing in the program tells \
                 whether they did",
            ),
            Self::ProfileGuided => f.write_str(
                "this program was laid out by a profile, which takes the source files apart. \
                 Pieces of such programs are hardly better than cutting at random",
            ),
            Self::Unreadable => f.write_str("the code of this program is scrambled in its file"),
            Self::TooSmall { functions, least } => write!(
                f,
                "this program has {functions} functions, and one linked like this needs at least \
                 {least}"
            ),
            Self::NoOrder => f.write_str(
                "nothing shows that the functions of this program stand in the order of its \
                 source files",
            ),
            Self::NoBorder => f.write_str(
                "no place in this program clearly looks like the end of a source file. Pieces \
                 would be hardly better than cutting at random",
            ),
        }
    }
}

impl std::error::Error for Refusal {}

/// One function, or a part of one that stands elsewhere.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Function {
    /// First byte.
    pub start: u32,
    /// One past the last byte.
    pub end: u32,
    /// The function that this is a part of, when the compiler moved it away from there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub part_of: Option<u32>,
}

/// The best guess at one source file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Piece {
    /// Its functions, as places in [`Pieces::functions`].
    pub functions: Range<usize>,
    /// How sure it is that a new file begins with the first function.
    pub border: Trust,
    /// Whether it holds only what runs after a C++ exception. The compiler puts these parts
    /// of functions in a place of their own, in the same order of files.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub handlers: bool,
}

/// A program cut into pieces.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pieces {
    /// How the program was linked.
    pub linked: LinkKind,
    /// Whether several source files were compiled as one. If so, "source file" means such a
    /// joined file everywhere here.
    pub joined: Joined,
    /// All functions, in the order of the file.
    pub functions: Vec<Function>,
    /// The pieces, in the order of the file. Together they hold every function once.
    pub pieces: Vec<Piece>,
    /// Runs of functions that surely belong to one source file, each inside one piece.
    /// Together they hold every function once, so many hold a single one.
    pub cores: Vec<Range<usize>>,
}

impl Pieces {
    /// The piece that holds the code at `rva`.
    #[must_use]
    pub fn holding(&self, rva: Rva) -> Option<usize> {
        self.piece_of(gather::holder(&self.functions, rva.0)?)
    }

    /// The place in [`Self::functions`] of the function that starts at `rva`.
    #[must_use]
    pub fn function(&self, rva: Rva) -> Option<usize> {
        gather::find_start(&self.functions, rva)
    }

    /// The piece of a place in [`Self::functions`].
    #[must_use]
    pub fn piece_of(&self, function: usize) -> Option<usize> {
        let i = self
            .pieces
            .partition_point(|p| p.functions.start <= function);
        i.checked_sub(1)
            .filter(|&i| self.pieces[i].functions.contains(&function))
    }

    /// The core of a place in [`Self::functions`].
    #[must_use]
    pub fn core_of(&self, function: usize) -> Range<usize> {
        let i = self.cores.partition_point(|c| c.start <= function);
        i.checked_sub(1)
            .map_or(function..function + 1, |i| self.cores[i].clone())
    }
}

/// Cuts `image` into pieces. `catalog` and `graph` are those of the same image.
///
/// # Errors
/// The program does not suit the method. The [`Refusal`] says why.
pub fn find(image: &PeImage<'_>, catalog: &Catalog, graph: &CallGraph) -> Result<Pieces, Refusal> {
    cut(image, catalog, graph).map(|(pieces, _)| pieces)
}

fn cut(
    image: &PeImage<'_>,
    catalog: &Catalog,
    graph: &CallGraph,
) -> Result<(Pieces, gather::Use), Refusal> {
    if image.file_bytes().is_none() {
        return Err(Refusal::NotAFile);
    }
    let record = record::read(image).ok_or(Refusal::OtherLinker)?;
    if record.kind == LinkKind::ProfileGuided {
        return Err(Refusal::ProfileGuided);
    }
    if matches!(image.code_state(), CodeState::Unreadable { .. }) {
        return Err(Refusal::Unreadable);
    }
    let gathered = gather::gather(image, &record, catalog, graph);
    let functions = gathered.functions.len();
    let least = match record.kind {
        LinkKind::LinkTime => LEAST_LINK_TIME,
        _ => LEAST_FUNCTIONS,
    };
    if functions < least {
        return Err(Refusal::TooSmall { functions, least });
    }
    let evidence = &gathered.evidence;
    if !evidence.follows_files(record.kind != LinkKind::LinkTime) {
        return Err(Refusal::NoOrder);
    }
    let mut starts = split::best(evidence, split::PULL);
    merge(&mut starts, &gathered.group_starts);
    let mut strict = split::best(evidence, split::STRICT_PULL);
    merge(&mut strict, &starts);

    let strengths = split::strengths(evidence, &starts);
    let border = |(start, strength): (&usize, f64)| {
        if *start == 0 || gathered.group_starts.binary_search(start).is_ok() {
            Trust::Sure
        } else if strength >= LIKELY_BORDER {
            Trust::Likely
        } else {
            Trust::Guess
        }
    };
    let mut borders: Vec<Trust> = starts.iter().zip(strengths).map(border).collect();
    any_clear(&borders)?;
    let joined = joined::joined(record.kind, catalog, &gathered.functions, &starts);
    if joined == Joined::Yes {
        let likely = borders.iter_mut().filter(|b| **b == Trust::Likely);
        likely.for_each(|b| *b = Trust::Guess);
    }
    let is_handlers = |at: usize| {
        let group = record.group_at(gathered.functions[at].start);
        group.is_some_and(|name| name.starts_with(".text$x"))
    };
    let pieces = ranges(&starts, functions)
        .zip(borders)
        .map(|(functions, border)| Piece {
            handlers: is_handlers(functions.start),
            functions,
            border,
        })
        .collect();
    let pieces = Pieces {
        linked: record.kind,
        joined,
        pieces,
        cores: ranges(&strict, functions).collect(),
        functions: gathered.functions,
    };
    Ok((pieces, gathered.uses))
}

/// The linker's own groups do not count: they say nothing about the files inside them.
fn any_clear(borders: &[Trust]) -> Result<(), Refusal> {
    if borders.contains(&Trust::Likely) {
        Ok(())
    } else {
        Err(Refusal::NoBorder)
    }
}

fn merge(starts: &mut Vec<usize>, more: &[usize]) {
    starts.extend_from_slice(more);
    starts.sort_unstable();
    starts.dedup();
}

fn ranges(starts: &[usize], end: usize) -> impl Iterator<Item = Range<usize>> + '_ {
    let ends = starts.iter().skip(1).copied().chain([end]);
    starts.iter().copied().zip(ends).map(|(a, b)| a..b)
}
