//! Shared file-only clues for blind kickoff and the interactive library command.
use std::collections::BTreeSet;

use sledgehammer_index::{type_list, type_names};
use sledgehammer_scan::PeImage;

use super::{find, Also, Known, Systems, Vocabulary};
use crate::frozen_types::{FrozenTypes, ValuesSeen};
use crate::library::words_of;
use crate::program_types;

/// Longest text of the program that can be a name.
const LONGEST: usize = 40;
/// Most words of such a text.
const WORDS: usize = 4;
/// Texts that are kept.
const TEXTS: usize = 20_000;

/// Names and vocabulary hits found in the program file. Keep this report private.
#[derive(Default, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileClues {
    classes: Vec<String>,
    choices: Vec<ValuesSeen>,
    texts: Vec<String>,
}

/// Texts in the program's data that look like a name and speak of a system.
fn texts(image: &PeImage<'_>, list: &Vocabulary) -> Vec<String> {
    let mut out = BTreeSet::new();
    for (_, bytes) in image.data_sections() {
        for text in bytes.split(|&b| b == 0) {
            let name = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b' ' | b':' | b'.');
            if !(4..=LONGEST).contains(&text.len()) || !text.iter().all(name) {
                continue;
            }
            let text = String::from_utf8_lossy(text);
            let words = words_of(&text);
            if words.len() <= WORDS && list.hits(&words).iter().any(|h| h.strong) {
                out.insert(text.into_owned());
            }
            if out.len() >= TEXTS {
                return out.into_iter().collect();
            }
        }
    }
    out.into_iter().collect()
}

impl FileClues {
    /// Collect the clues alone for an existing library.
    #[must_use]
    pub fn from_image(image: &PeImage<'_>) -> Self {
        let lists = type_list::read(image, &|_| {}).values;
        Self::read(image, &lists)
    }

    /// Collect both reports in a single pass over the program's type lists.
    #[must_use]
    pub fn with_types(image: &PeImage<'_>, build: &str) -> (FrozenTypes, Self) {
        let lists = type_list::read(image, &|_| {});
        let clues = Self::read(image, &lists.values);
        (program_types::report(build, lists), clues)
    }

    fn read(image: &PeImage<'_>, lists: &[type_list::Values]) -> Self {
        let found = type_names::read(image, lists, &|_| {});
        let own = found.types.into_iter().map(|t| t.name);
        let listed = found
            .registered
            .into_iter()
            .map(|t| t.type_name.unwrap_or(t.name));
        let classes: BTreeSet<String> = own.chain(listed).collect();
        let choices = found.choices.into_iter().map(|c| ValuesSeen {
            name: c.name,
            ..ValuesSeen::default()
        });
        Self {
            classes: classes.into_iter().collect(),
            choices: choices.filter(|c| c.name.is_some()).collect(),
            texts: texts(image, &Vocabulary::new()),
        }
    }

    /// Number of class names and distinct texts in this report.
    #[must_use]
    pub fn counts(&self) -> (usize, usize) {
        (self.classes.len(), self.texts.len())
    }

    /// Name candidate systems for this build. File-only callers supply no proven fields.
    #[must_use]
    pub fn name(
        self,
        known: &mut Known,
        list: &Vocabulary,
        proven: &[String],
        build: &str,
    ) -> Systems {
        known.class_names = self.classes;
        known.choices.extend(self.choices);
        find(
            known,
            list,
            &Also {
                texts: &self.texts,
                proven,
            },
            build,
        )
    }
}
