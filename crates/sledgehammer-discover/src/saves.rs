//! The report of a search for the functions that save the game and load it
//! (`sledgehammer.saves/1`), and the files that such a search reads.

use std::path::Path;

use serde::{Deserialize, Serialize};
use sledgehammer_emu::frozen::disk::{Disk, Sought};
use sledgehammer_emu::frozen::saves::{Lead, Saves};
use sledgehammer_emu::frozen::World;

use crate::library::numbers::Shown;

/// Schema of [`SavesFound`].
pub const SAVES_SCHEMA: &str = "sledgehammer.saves/1";

/// What a search found. RVAs of one build and paths of this PC: keep it private.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SavesFound {
    /// Always [`SAVES_SCHEMA`].
    pub schema: String,
    /// SHA-256 of the program file.
    pub build: String,
    /// The numbers from the screen that were passed.
    pub numbers: Vec<String>,
    /// Functions that write a file, the likeliest save first.
    pub save: Vec<FileFunction>,
    /// Functions that read the file that the first of these writes, best first.
    pub load: Vec<FileFunction>,
    /// Functions beside the one that loads, which may tell that the world is ready.
    pub ready: Vec<ReadyFunction>,
    /// Functions that can open a file, as far as the code tells.
    pub candidates: usize,
    /// How many of them were tried in the given time.
    pub tried: usize,
}

/// A function that writes or reads a file.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileFunction {
    /// Address from the start of the program.
    pub rva: u32,
    /// The file. None for a function that was never seen to read it, but is handed its path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Bytes that it wrote or read.
    pub bytes: u64,
    /// The numbers from the screen that went into the file, or came back out of it.
    pub numbers: Vec<String>,
    /// The file is also on the disk.
    pub on_disk: bool,
    /// The numbers leave no other function.
    pub proven: bool,
}

/// A function that is called beside the one that loads.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadyFunction {
    /// Address from the start of the program.
    pub rva: u32,
    /// It is the one that loads.
    pub itself: bool,
    /// Functions whose code calls it.
    pub callers: usize,
}

/// The files of this PC, for functions that run in a copy. Nothing is ever written.
pub struct RealDisk;

impl Disk for RealDisk {
    fn read(&self, path: &str) -> Option<Vec<u8>> {
        std::fs::read(path).ok()
    }

    fn look(&self, path: &str) -> Option<(bool, u64)> {
        let found = Path::new(path).metadata().ok()?;
        (found.is_dir() || found.is_file()).then(|| (found.is_dir(), found.len()))
    }

    fn list(&self, folder: &str) -> Vec<(String, bool, u64)> {
        const MOST: usize = 10_000;
        let Ok(all) = std::fs::read_dir(folder) else {
            return Vec::new();
        };
        all.take(MOST)
            .flatten()
            .filter_map(|e| {
                let data = e.metadata().ok()?;
                let name = e.file_name().to_string_lossy().into_owned();
                Some((name, data.is_dir(), data.len()))
            })
            .collect()
    }
}

/// What the game may hold for the numbers that its screen shows. A time is left out: it stands
/// in too many forms.
#[must_use]
pub fn sought(shown: &[(String, Shown)]) -> Vec<Sought> {
    let mut out = Vec::new();
    for (number, (_, shown)) in shown.iter().enumerate() {
        let mut add = |value| out.push(Sought { number, value });
        match *shown {
            Shown::Number(n) => add(n),
            Shown::Cents(n) => {
                add(n);
                add((n * 100.0).round());
            }
            Shown::Time(_) => {}
        }
    }
    out
}

/// Turns what the search found into a report.
#[must_use]
pub fn report(
    world: &World<'_>,
    build: &str,
    shown: &[(String, Shown)],
    found: &Saves,
) -> SavesFound {
    let rva = |at: u64| at.wrapping_sub(world.base) as u32;
    let names = |lead: &Lead| -> Vec<String> {
        let all = lead.numbers.iter().filter_map(|&n| shown.get(n));
        all.map(|(id, _)| id.clone()).collect()
    };
    let one = |lead: &Lead, proven| FileFunction {
        rva: rva(lead.function),
        path: Some(lead.path.clone()),
        bytes: lead.bytes,
        numbers: names(lead),
        on_disk: lead.on_disk,
        proven,
    };
    let given_back = found.readers.first().is_some_and(|r| !r.numbers.is_empty());
    let first = found.writers.first().map(|w| w.function);
    // Without a function that takes the number back out, another file with it could be the save.
    let others = found.writers.iter().skip(1);
    let alone = !others
        .clone()
        .any(|w| !w.numbers.is_empty() && Some(w.function) != first);
    let mut save: Vec<FileFunction> = Vec::new();
    for (i, lead) in found.writers.iter().enumerate() {
        let proven = i == 0 && !lead.numbers.is_empty() && (given_back || alone) && !lead.made_up();
        // One function often writes several files.
        if save.iter().all(|s| s.rva != rva(lead.function)) {
            save.push(one(lead, proven));
        }
    }
    let ties = found
        .readers
        .iter()
        .filter(|r| !r.numbers.is_empty())
        .count();
    let mut load: Vec<FileFunction> = (found.readers.iter().enumerate())
        .map(|(i, r)| one(r, i == 0 && ties == 1))
        .collect();
    load.extend(found.handed.iter().map(|&f| FileFunction {
        rva: rva(f),
        ..FileFunction::default()
    }));
    let ready = found.ready.iter().map(|r| ReadyFunction {
        rva: rva(r.function),
        itself: r.itself,
        callers: r.callers,
    });
    SavesFound {
        schema: SAVES_SCHEMA.into(),
        build: build.into(),
        numbers: shown.iter().map(|(id, _)| id.clone()).collect(),
        save,
        load,
        ready: ready.collect(),
        candidates: found.candidates,
        tried: found.tried,
    }
}

impl FileFunction {
    /// What it did, in words, without the path.
    #[must_use]
    pub fn did(&self, saves: bool) -> String {
        let numbers = self.numbers.join(" and ");
        match (saves, self.path.is_some(), numbers.is_empty()) {
            (true, _, false) => format!("in a copy of the game it wrote a file that has {numbers}"),
            (true, _, true) => "in a copy of the game it wrote a file".into(),
            (false, true, false) => {
                format!("in a copy of the game it took {numbers} from the save")
            }
            (false, true, true) => "in a copy of the game it read the save".into(),
            (false, false, _) => "the code hands it the path of the save".into(),
        }
    }
}

/// The report in words, for the person at the PC.
#[must_use]
pub fn summary(report: &SavesFound) -> String {
    use std::fmt::Write as _;
    const TOLD: usize = 8;
    let mut out = String::new();
    for (saves, title, all) in [
        (true, "Saves the game", &report.save),
        (false, "Loads the game", &report.load),
    ] {
        let _ = writeln!(out, "{title}:");
        for f in all.iter().take(TOLD) {
            let sure = if f.proven {
                "proven in the copy"
            } else {
                "lead"
            };
            let _ = write!(out, "  0x{:X}  {sure}: {}", f.rva, f.did(saves));
            if let Some(path) = &f.path {
                let _ = write!(out, ", {} bytes, {path}", f.bytes);
            }
            out.push('\n');
        }
        if all.is_empty() {
            out.push_str("  nothing\n");
        }
    }
    out.push_str("May tell that the world is ready (leads only):\n");
    for r in &report.ready {
        let what = if r.itself {
            "the one that loads, when it returns".into()
        } else {
            format!("called beside it, and from {} places in all", r.callers)
        };
        let _ = writeln!(out, "  0x{:X}  {what}", r.rva);
    }
    let _ = writeln!(
        out,
        "\n{} of {} functions that can open a file were tried. Try each one in the running game \
         before you rely on it.",
        report.tried, report.candidates
    );
    if report.numbers.is_empty() {
        out.push_str(
            "Pass a number of the player with --shown, such as gold=743, to prove them.\n",
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{sought, FileFunction, SavesFound, Shown};

    #[test]
    fn money_is_looked_for_in_cents_too_and_a_time_is_not() {
        let shown = [
            ("gold".to_owned(), Shown::Cents(41.25)),
            ("day".to_owned(), Shown::parse("12:16").unwrap()),
            ("health".to_owned(), Shown::Number(93.0)),
        ];
        let all: Vec<_> = sought(&shown).iter().map(|s| (s.number, s.value)).collect();
        assert_eq!(all, [(0, 41.25), (0, 4125.0), (2, 93.0)]);
    }

    #[test]
    fn a_function_that_was_only_handed_the_path_did_not_read() {
        let handed = FileFunction::default();
        assert_eq!(handed.did(false), "the code hands it the path of the save");
        let text = super::summary(&SavesFound {
            load: vec![handed],
            ..SavesFound::default()
        });
        assert!(text.contains("lead: the code hands it"), "{text}");
        assert!(text.contains("--shown"), "{text}");
    }
}
