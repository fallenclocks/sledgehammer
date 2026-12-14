//! Where a piece of outside knowledge came from, and what it may be used for.

use serde::{Deserialize, Serialize};

/// What kind of thing a source is. The lane decides every allowed use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Lane {
    /// A method, or an observation about how an engine behaves.
    Technique,
    /// Layouts, formats and constants that someone else described.
    Facts,
    /// A list of names, hashes or addresses.
    DataList,
    /// Source code under a licence that allows copying with a notice.
    PermissiveCode,
    /// Source code that may be read but not copied.
    ReadOnlyCode,
    /// Leaks, non-retail symbols, keys, decryptors, dumps. Never an input.
    Forbidden,
}

/// What a recipe or a tool wants to do with a source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Use {
    /// Name the source as where a recipe's idea came from.
    CiteAsOrigin,
    /// Copy code from it into a repository, with its notice.
    CopyCode,
    /// Take names from it into a name book or a table.
    ImportNames,
    /// Compare our own results with it on the owner's machine, counts only.
    ScoreAgainst,
}

/// The standing choice about lists of names (decision 2 in the doc).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ListNames {
    /// Lists score the pipeline and nothing else. The default.
    #[default]
    Never,
    /// Lists may add suggestion-grade aliases that are never exported.
    SuggestionOnly,
}

/// SPDX identifiers that allow copying code into an MIT OR Apache-2.0 repository.
pub const PERMISSIVE: &[&str] = &[
    "MIT",
    "Apache-2.0",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "ISC",
    "Zlib",
    "BSL-1.0",
    "CC0-1.0",
    "Unlicense",
];

impl Lane {
    /// Whether `wanted` is allowed for a source in this lane.
    #[must_use]
    pub const fn allows(self, wanted: Use, lists: ListNames) -> bool {
        match (self, wanted) {
            (Self::Forbidden, _) => false,
            (Self::DataList, Use::ScoreAgainst) => true,
            (Self::DataList, Use::ImportNames) => matches!(lists, ListNames::SuggestionOnly),
            (Self::DataList, _) | (_, Use::ImportNames) => false,
            (Self::PermissiveCode, _) | (Self::Technique, Use::CiteAsOrigin) => true,
            (Self::Facts | Self::ReadOnlyCode, Use::CiteAsOrigin | Use::ScoreAgainst) => true,
            _ => false,
        }
    }
}

/// One entry of a pack's source ledger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    /// Short stable ID used by recipes, hazards and oracles.
    pub id: String,
    /// What the source is, in our own words.
    pub title: String,
    /// Public address. Empty for our own runs.
    pub url: String,
    /// The lane it was filed under.
    pub lane: Lane,
    /// SPDX identifier, `none` when the source states no licence, or `unknown`.
    pub license: String,
    /// The day someone last read it, as `YYYY-MM-DD`.
    pub reviewed: String,
    /// Why it is in this lane, and anything a later reader must know.
    pub note: String,
}

impl Source {
    /// Checks the entry on its own.
    ///
    /// # Errors
    /// A permissive-code lane without a permissive licence, or a malformed date.
    pub fn check(&self) -> Result<(), String> {
        if self.lane == Lane::PermissiveCode && !PERMISSIVE.contains(&self.license.as_str()) {
            return Err(format!(
                "source {}: lane permissive_code needs a permissive SPDX licence, found {:?}",
                self.id, self.license
            ));
        }
        let d = self.reviewed.as_bytes();
        let date_ok = d.len() == 10
            && d.iter().enumerate().all(|(i, b)| {
                if i == 4 || i == 7 {
                    *b == b'-'
                } else {
                    b.is_ascii_digit()
                }
            });
        if !date_ok {
            return Err(format!("source {}: reviewed must be YYYY-MM-DD", self.id));
        }
        Ok(())
    }
}

impl Lane {
    /// The lane as written in a pack.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Technique => "technique",
            Self::Facts => "facts",
            Self::DataList => "data_list",
            Self::PermissiveCode => "permissive_code",
            Self::ReadOnlyCode => "read_only_code",
            Self::Forbidden => "forbidden",
        }
    }

    /// What the lane allows, in one phrase for a notice.
    #[must_use]
    pub const fn allowed(self) -> &'static str {
        match self {
            Self::Technique => "cited as the idea behind a recipe",
            Self::Facts => "cited as the source of a layout or fact; may score our results",
            Self::DataList => "scores our results on the owner's machine, counts only",
            Self::PermissiveCode => "code may be copied with its notice",
            Self::ReadOnlyCode => "read, not copied",
            Self::Forbidden => "refused: never an input",
        }
    }
}

fn cell(text: &str) -> String {
    text.replace('|', "\\|").replace('\n', " ")
}

/// The source ledgers of `packs` as Markdown, for `THIRD-PARTY.md`: one table per
/// pack, every source with its lane, licence, the day it was read and what the lane
/// allows. Generated, so the notice and the ledger cannot drift.
#[must_use]
pub fn notices(packs: &[&super::pack::Pack]) -> String {
    let mut out = String::new();
    for pack in packs {
        out.push_str(&format!(
            "### `{}` (version {}, maintained in {})\n\n",
            pack.id, pack.version, pack.maintained_in
        ));
        if pack.sources.is_empty() {
            out.push_str("No outside sources: every recipe, hash and hazard is our own.\n\n");
            continue;
        }
        out.push_str(
            "| Source | Lane | Licence | Read | Allowed use |\n| --- | --- | --- | --- | --- |\n",
        );
        for s in &pack.sources {
            let name = if s.url.is_empty() {
                cell(&s.title)
            } else {
                format!("[{}]({})", cell(&s.title), s.url)
            };
            out.push_str(&format!(
                "| {name} (`{}`) | {} | {} | {} | {} |\n",
                s.id,
                s.lane.word(),
                cell(&s.license),
                s.reviewed,
                s.lane.allowed()
            ));
        }
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lanes_allow_only_what_the_policy_says() {
        use Lane::*;
        use Use::*;
        let never = ListNames::Never;
        for u in [CiteAsOrigin, CopyCode, ImportNames, ScoreAgainst] {
            assert!(!Forbidden.allows(u, never));
            assert!(!Forbidden.allows(u, ListNames::SuggestionOnly));
        }
        // No lane lets names in by default.
        for lane in [Technique, Facts, DataList, PermissiveCode, ReadOnlyCode] {
            assert!(!lane.allows(ImportNames, never), "{lane:?}");
        }
        assert!(DataList.allows(ImportNames, ListNames::SuggestionOnly));
        assert!(!Facts.allows(ImportNames, ListNames::SuggestionOnly));
        // A list scores, and is never where a recipe comes from.
        assert!(DataList.allows(ScoreAgainst, never));
        assert!(!DataList.allows(CiteAsOrigin, never));
        assert!(!DataList.allows(CopyCode, never));
        // Only permissive code may be copied.
        assert!(PermissiveCode.allows(CopyCode, never));
        for lane in [Technique, Facts, ReadOnlyCode] {
            assert!(!lane.allows(CopyCode, never), "{lane:?}");
            assert!(lane.allows(CiteAsOrigin, never), "{lane:?}");
        }
        assert!(Facts.allows(ScoreAgainst, never));
        assert!(ReadOnlyCode.allows(ScoreAgainst, never));
        assert!(!Technique.allows(ScoreAgainst, never));
    }

    #[test]
    fn a_source_checks_its_licence_and_date() {
        let mut s = Source {
            id: "x".into(),
            title: "t".into(),
            url: String::new(),
            lane: Lane::PermissiveCode,
            license: "MIT".into(),
            reviewed: "2026-12-14".into(),
            note: String::new(),
        };
        assert!(s.check().is_ok());
        s.license = "none".into();
        assert!(s.check().unwrap_err().contains("permissive"));
        s.lane = Lane::ReadOnlyCode;
        assert!(s.check().is_ok());
        s.reviewed = "14 Dec 2026".into();
        assert!(s.check().unwrap_err().contains("YYYY-MM-DD"));
    }
}
