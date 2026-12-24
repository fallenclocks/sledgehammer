//! Whether the source files were joined before they were compiled.
//!
//! Big engines paste many source files into one and compile that, to build faster. The
//! linker then knows the joined files only. Borders between them are hard to see, and most
//! of what looks like a border is where one source file ends inside a joined one.
//!
//! Checks in the code leave the path of their source file in the program. When each source
//! file was compiled on its own, a piece rarely holds the paths of two.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use super::cards::is_source;
use super::gather::holder;
use super::{Function, LinkKind};
use crate::catalog::Catalog;

/// Pieces with the path of a source file that it takes to tell.
const LEAST_PIECES: usize = 40;
/// One in this many of them may hold two paths. In eight programs that were compiled file by
/// file at most one in 32 did, and in two that were joined at least one in four.
const ONE_IN: usize = 10;

/// Whether several source files were compiled as one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Joined {
    /// Each source file was compiled on its own.
    No,
    /// Many were joined. No border inside a group of the linker is better than a guess.
    Yes,
    /// The program does not show it. Link-time builds never do: there, small files end up in
    /// one piece either way.
    Unknown,
}

impl Joined {
    /// What to keep in mind when reading the pieces. `None` when there is nothing.
    #[must_use]
    pub const fn warning(self) -> Option<&'static str> {
        match self {
            Self::No => None,
            Self::Yes => Some(
                "Several source files were joined and compiled as one here, as big engines do. \
                 Every border is a guess, and a run that is surely together comes from one \
                 joined file, not from one source file.",
            ),
            Self::Unknown => Some(
                "Nothing shows whether several source files were joined and compiled as one, as \
                 big engines do. If they were, likely borders are wrong more often than right.",
            ),
        }
    }
}

/// Looks for pieces with the paths of several source files. `starts` are the first functions
/// of the pieces.
pub(super) fn joined(
    linked: LinkKind,
    catalog: &Catalog,
    functions: &[Function],
    starts: &[usize],
) -> Joined {
    if linked != LinkKind::Plain {
        return Joined::Unknown;
    }
    let mut files = BTreeSet::new();
    for string in catalog.strings.iter().filter(|s| is_source(&s.text)) {
        let path = string.text.trim_end();
        let name = path.rsplit(['\\', '/']).next().unwrap_or(path);
        let name = name.to_ascii_lowercase();
        let users = string.uses.iter();
        for function in users.filter_map(|u| holder(functions, u.insn.0)) {
            let piece = starts.partition_point(|&s| s <= function);
            files.insert((piece, name.clone()));
        }
    }
    let files: Vec<usize> = files.into_iter().map(|(piece, _)| piece).collect();
    let pieces = files.chunk_by(|a, b| a == b);
    judge(pieces.map(<[usize]>::len))
}

/// From the number of source files in each piece that has any.
fn judge(files: impl Iterator<Item = usize>) -> Joined {
    let (all, several) = files.fold((0, 0), |(all, several), n| {
        (all + 1, several + usize::from(n > 1))
    });
    if all < LEAST_PIECES {
        Joined::Unknown
    } else if several * ONE_IN > all {
        Joined::Yes
    } else {
        Joined::No
    }
}

#[cfg(test)]
mod tests {
    use super::{judge, Joined};

    #[test]
    fn a_few_pieces_with_two_files_are_no_proof() {
        let pieces = |one: usize, two: usize| {
            judge(std::iter::repeat_n(1, one).chain(std::iter::repeat_n(2, two)))
        };
        assert_eq!(pieces(36, 4), Joined::No);
        assert_eq!(pieces(35, 5), Joined::Yes);
        assert_eq!(pieces(0, 39), Joined::Unknown);
    }
}
