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

/// With this many pieces that hold the path of a source file, one in [`ONE_IN`] of them may
/// hold two. In programs that were compiled file by file at most one in 16 did.
const MANY: usize = 40;
const ONE_IN: usize = 10;
/// With fewer, this many must hold two, and more than one in [`ONE_IN_FEW`].
const LEAST_SEVERAL: usize = 3;
const ONE_IN_FEW: usize = 4;

/// Whether several source files were compiled as one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Joined {
    /// Each source file was compiled on its own.
    No,
    /// Many were joined. No border is better than a guess, but for those between the linker's
    /// own groups.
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
                 No border is better than a guess, but for the few between the linker's own \
                 groups. A run that is surely together comes from one joined file, not from one \
                 source file.",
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
    let many = all >= MANY;
    if many && several * ONE_IN > all || several >= LEAST_SEVERAL && several * ONE_IN_FEW > all {
        Joined::Yes
    } else if many {
        Joined::No
    } else {
        Joined::Unknown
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
        assert_eq!(pieces(39, 0), Joined::Unknown);
        // Fewer pieces must show it more clearly.
        assert_eq!(pieces(30, 9), Joined::Unknown);
        assert_eq!(pieces(8, 3), Joined::Yes);
        assert_eq!(pieces(9, 3), Joined::Unknown);
        assert_eq!(pieces(0, 2), Joined::Unknown);
    }
}
