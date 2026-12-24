//! Names that a program's own logs and assertions give to its functions.
//!
//! Many programs keep some of their assertions and logs in the version that is sold. Each
//! hands over a message, and often also `__FUNCTION__`: the name of the function that it
//! stands in, with the source file and the line. [`learn`] collects these on disk:
//!
//! 1. It follows the texts and numbers through every function and notes which call receives
//!    which. Over the whole program that shows what each called function takes: source
//!    files, formats, conditions, or the name of its caller. No function is known by name.
//! 2. It grades each name. The trouble is inlining: the compiler builds small functions
//!    into others, where they still say their own names. So a name is only
//!    [`Grade::Sure`] when nothing speaks for that. Otherwise it is a lead: the function is
//!    the one named, or has its code in it.
//!
//! A program without such texts gets an empty report that says why.

use std::sync::atomic::{AtomicUsize, Ordering};

use serde::{Deserialize, Serialize};
use sledgehammer_scan::{CodeState, PeImage, Rva};

use crate::cfg::FunctionIndex;
use crate::naming::{Evidence, NameRecord};

mod follow;
mod grade;
mod receivers;
mod text;

/// Schema of [`Report`].
pub const SELF_NAMES_SCHEMA: &str = "sledgehammer.self-names/1";

/// How sure it is that the function is the one named.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Grade {
    /// The function is the one named, or has its code in it. Check before use.
    Lead,
    /// Right at least 95 times in 100, also on programs that the rules were not made for.
    Sure,
}

/// Why a name is only a lead.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Doubt {
    /// Other functions say the same name.
    SaidElsewhere,
    /// The function says several names that no other function says.
    SeveralNames,
    /// A destructor, which is often built into the function that also frees the object.
    Destructor,
    /// The name comes from a header, whose functions are often built into others.
    Header,
    /// Neither the names nor the lines of its file put it where it stands.
    OutOfOrder,
    /// Its neighbours are all of other classes.
    OtherClasses,
    /// One plain word, which may be the topic of a message.
    PlainWord,
    /// No file and no class with it, and the program has only a few names like that.
    FewNames,
}

/// A function's name from its own logs and assertions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelfName {
    /// The function.
    pub function: Rva,
    /// The name, without the arguments and those of a template.
    pub name: String,
    /// How sure it is that this function has the name.
    pub grade: Grade,
    /// Why it is only a lead.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doubt: Option<Doubt>,
    /// The source file, when the texts have it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    /// The first line of the file that is mentioned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
    /// Other functions that are named here. Their code was built into this one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub contains: Vec<Contained>,
}

/// A function that was built into another one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Contained {
    /// Its name.
    pub name: String,
    /// Its source file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    /// The first line of the file that is mentioned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
}

/// What a program says about its functions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    /// [`SELF_NAMES_SCHEMA`].
    pub schema: String,
    /// Lowercase SHA-256 of the program file.
    pub exe_sha256: String,
    /// Functions looked at.
    pub functions_seen: usize,
    /// Of these, functions that hand a text to a call.
    pub functions_with_texts: usize,
    /// Why there is no sure name, in plain words.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// The names, in the order of the functions' addresses.
    pub names: Vec<SelfName>,
}

impl SelfName {
    /// The name as a record for a name book.
    #[must_use]
    pub fn record(&self) -> NameRecord {
        let mut notes = vec!["its own logs or assertions say this name".to_owned()];
        if let Some(file) = &self.file {
            notes.push(match self.line {
                Some(line) => format!("{file}, line {line}"),
                None => file.clone(),
            });
        }
        if !self.contains.is_empty() {
            let names: Vec<&str> = self.contains.iter().map(|c| c.name.as_str()).collect();
            notes.push(format!("contains {}", names.join(", ")));
        }
        NameRecord {
            rva: self.function,
            name: self.name.clone(),
            evidence: Evidence::SelfNamed,
            confidence: 0.95,
            notes,
            signature: None,
            alias: None,
        }
    }
}

impl Report {
    /// The sure names as records for a name book. Leads are no names.
    pub fn records(&self) -> impl Iterator<Item = NameRecord> + '_ {
        self.names
            .iter()
            .filter(|n| n.grade == Grade::Sure)
            .map(SelfName::record)
    }
}

/// Runs `job` for every function on all cores, and returns the results in the same order.
fn on_all<T: Send>(functions: &[Rva], job: impl Fn(Rva) -> Option<T> + Sync) -> Vec<T> {
    const BATCH: usize = 64;
    let next = AtomicUsize::new(0);
    let cores = std::thread::available_parallelism().map_or(1, usize::from);
    let work = || {
        let mut done = Vec::new();
        loop {
            let at = next.fetch_add(BATCH, Ordering::Relaxed);
            let batch = match functions.get(at..) {
                Some(rest) if !rest.is_empty() => &rest[..rest.len().min(BATCH)],
                _ => return done,
            };
            done.push((at, batch.iter().filter_map(|&f| job(f)).collect()));
        }
    };
    let mut parts: Vec<(usize, Vec<T>)> = std::thread::scope(|scope| {
        let workers: Vec<_> = (0..cores).map(|_| scope.spawn(work)).collect();
        workers
            .into_iter()
            .flat_map(|w| w.join().unwrap_or_else(|e| std::panic::resume_unwind(e)))
            .collect()
    });
    parts.sort_unstable_by_key(|(at, _)| *at);
    parts.into_iter().flat_map(|(_, part)| part).collect()
}

/// Reads the names that the program in `image` gives its functions. `exe_sha256` is the
/// digest of its file. The image is only read.
#[must_use]
pub fn learn(image: &PeImage<'_>, exe_sha256: &str) -> Report {
    let index = FunctionIndex::from_image(image);
    let functions = index.starts();
    let mut report = Report {
        schema: SELF_NAMES_SCHEMA.to_owned(),
        exe_sha256: exe_sha256.to_ascii_lowercase(),
        functions_seen: functions.len(),
        functions_with_texts: 0,
        note: None,
        names: Vec::new(),
    };
    if functions.is_empty() {
        report.note = Some("The file has no list of its functions, so nothing was read.".into());
        return report;
    }
    if let CodeState::Unreadable { .. } = image.code_state() {
        report.note = Some(
            "The code in the file is not readable (encrypted or packed), so nothing was read."
                .into(),
        );
        return report;
    }

    let program = follow::Program::new(image, &index);
    let calls = on_all(&functions, |f| {
        let calls = follow::calls(&program, f);
        (!calls.is_empty()).then_some((f, calls))
    });
    let mut counts = receivers::Counts::default();
    for (f, calls) in &calls {
        counts.add(f.0, calls);
    }
    let receivers = counts.conclude();
    let said: Vec<grade::Said> = calls
        .iter()
        .map(|(f, calls)| grade::Said {
            function: f.0,
            names: calls.iter().filter_map(|c| receivers.spoken(c)).collect(),
        })
        .filter(|s| !s.names.is_empty())
        .collect();

    report.functions_with_texts = calls.len();
    report.names = grade::names(&said);
    if !report.names.iter().any(|n| n.grade == Grade::Sure) {
        report.note = Some(
            "No function has a sure name: the program's logs and assertions do not say where \
             they stand, or were left out of this build."
                .into(),
        );
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use sledgehammer_scan::testing::{
        section_rva, Blob, PeBuilder, DEFAULT_IMAGE_BASE, SCN_CODE, SCN_RDATA,
    };

    /// A program under construction: functions, and the texts they point at.
    struct Game {
        code: Blob,
        at: usize,
        data: Blob,
        texts: usize,
        functions: Vec<(u32, u32)>,
    }

    /// Where the called functions are. They only return.
    const REPORT: u32 = 0x10;
    const LOG: u32 = 0x20;
    const REGISTER: u32 = 0x30;
    const MAKE_STRING: u32 = 0x40;
    const UNWIND: usize = 0x4000;

    const RCX: [u8; 3] = [0x48, 0x8D, 0x0D];
    const RDX: [u8; 3] = [0x48, 0x8D, 0x15];
    const R9: [u8; 3] = [0x4C, 0x8D, 0x0D];

    impl Game {
        fn new() -> Self {
            let mut code = Blob::code(section_rva(0), 0x8000);
            for f in [REPORT, LOG, REGISTER, MAKE_STRING] {
                code.put(f as usize, &[0xC3]);
            }
            Self {
                code,
                at: 0x100,
                data: Blob::data(section_rva(1), 0x8000),
                texts: 0,
                functions: Vec::new(),
            }
        }

        fn put(&mut self, bytes: &[u8]) {
            self.code.put(self.at, bytes);
            self.at += bytes.len();
        }

        fn point(&mut self, register: [u8; 3], rva: u32) {
            self.put(&register);
            let next = self.code.rva + self.at as u32 + 4;
            self.put(&rva.wrapping_sub(next).to_le_bytes());
        }

        fn text(&mut self, register: [u8; 3], text: &str) {
            let rva = self.data.put_cstr(self.texts, text);
            self.texts += text.len() + 1;
            self.point(register, rva);
        }

        fn wide_text(&mut self, register: [u8; 3], text: &str) {
            self.texts += self.texts % 2;
            let wide: Vec<u8> = text
                .encode_utf16()
                .chain([0])
                .flat_map(u16::to_le_bytes)
                .collect();
            let rva = self.data.put(self.texts, &wide);
            self.texts += wide.len();
            self.point(register, rva);
        }

        fn call(&mut self, function: u32) {
            let next = self.at as u32 + 5;
            self.put(&[0xE8]);
            self.put(&function.wrapping_sub(next).to_le_bytes());
        }

        /// One function with its frame. Returns its address.
        fn function(&mut self, body: impl FnOnce(&mut Self)) -> Rva {
            let start = self.at;
            self.put(&[0x48, 0x83, 0xEC, 0x58]);
            body(self);
            self.put(&[0x48, 0x83, 0xC4, 0x58, 0xC3]);
            let rva = |at| section_rva(0) + at as u32;
            self.functions.push((rva(start), rva(self.at)));
            self.at = (self.at + 31) & !15;
            Rva(rva(start))
        }

        /// `Report("condition", "file", line, "function")`.
        fn assertion(&mut self, name: &str, file: &str, line: u32) {
            self.text(RCX, &format!("count > {line}"));
            self.text(RDX, file);
            self.put(&[0x41, 0xB8]);
            self.put(&line.to_le_bytes());
            self.text(R9, name);
            self.call(REPORT);
        }

        /// Enough of a program to see what `REPORT` takes: some functions in some files.
        fn filled(mut self) -> Self {
            for file in ["map", "net", "path", "sound"] {
                for (line, name) in [(20, "Load"), (40, "Save")] {
                    self.function(|g| {
                        g.assertion(
                            &format!("{file}::{name}All"),
                            &format!(r"src\{file}.cpp"),
                            line,
                        );
                    });
                }
            }
            self
        }

        fn builder(mut self) -> PeBuilder {
            // Unwind data of version 1 that describes nothing.
            self.data.put(0x7F00, &[1, 0, 0, 0]);
            for (k, &(start, end)) in self.functions.iter().enumerate() {
                self.data.put_u32(UNWIND + 12 * k, start);
                self.data.put_u32(UNWIND + 12 * k + 4, end);
                self.data
                    .put_u32(UNWIND + 12 * k + 8, section_rva(1) + 0x7F00);
            }
            PeBuilder::new()
                .section(".text", SCN_CODE, self.code.bytes)
                .section(".rdata", SCN_RDATA, self.data.bytes)
                .data_directory(
                    3,
                    section_rva(1) + UNWIND as u32,
                    12 * self.functions.len() as u32,
                )
        }

        fn learn(self) -> Report {
            let bytes = self.builder().build_mapped();
            let image = PeImage::from_mapped(&bytes, DEFAULT_IMAGE_BASE).unwrap();
            learn(&image, &"AB".repeat(32))
        }
    }

    fn named(report: &Report, function: Rva) -> Option<&SelfName> {
        report.names.iter().find(|n| n.function == function)
    }

    #[test]
    fn an_assertion_names_its_function_with_file_and_line() {
        let mut game = Game::new().filled();
        let heal = game.function(|g| {
            g.assertion("Unit::Heal", r"src\unit.cpp", 120);
            g.assertion("ClampValue", r"src\math.h", 9);
            g.assertion("Unit::Heal", r"src\unit.cpp", 110);
        });
        let hurt = game.function(|g| {
            g.assertion("ClampValue", r"src\math.h", 9);
            g.assertion("Unit::Hurt", r"src\unit.cpp", 140);
        });
        let clamp = game.function(|g| g.assertion("ClampValue", r"src\math.h", 9));
        let report = game.learn();

        assert_eq!(
            (report.functions_seen, report.functions_with_texts),
            (11, 11)
        );
        assert_eq!(report.exe_sha256, "ab".repeat(32));
        assert_eq!(report.note, None);
        let name = named(&report, heal).unwrap();
        assert_eq!(
            (name.name.as_str(), name.grade),
            ("Unit::Heal", Grade::Sure)
        );
        assert_eq!(
            (name.file.as_deref(), name.line),
            (Some(r"src\unit.cpp"), Some(110))
        );
        let clamped = Contained {
            name: "ClampValue".into(),
            file: Some(r"src\math.h".into()),
            line: Some(9),
        };
        assert_eq!(name.contains, [clamped]);
        assert_eq!(named(&report, hurt).unwrap().name, "Unit::Hurt");
        assert_eq!(
            named(&report, clamp).unwrap().doubt,
            Some(Doubt::SaidElsewhere)
        );

        // Only sure names go to the name book.
        let records: Vec<NameRecord> = report.records().collect();
        assert_eq!(records.len(), 10);
        assert!(records
            .iter()
            .all(|r| r.rva != clamp && r.evidence == Evidence::SelfNamed));
        let record = records.iter().find(|r| r.rva == heal).unwrap();
        assert_eq!(record.name, "Unit::Heal");
        assert_eq!(
            record.notes[1..],
            [r"src\unit.cpp, line 110", "contains ClampValue"]
        );
    }

    #[test]
    fn the_offline_index_finds_sure_names_and_no_leads() {
        let mut game = Game::new().filled();
        let heal = game.function(|g| {
            g.assertion("HealUnit", r"src\unit.cpp", 120);
            g.assertion("Unit::~Unit", r"src\unit.cpp", 9);
        });
        game.function(|g| g.assertion("Unit::~Unit", r"src\unit.cpp", 9));
        let index = crate::module_index::ModuleIndex::decode(&game.builder().build_file()).unwrap();
        let hits = index.search("HealUnit");
        assert_eq!(hits.iter().map(|h| h.rva).collect::<Vec<_>>(), [heal]);
        assert!(index.search("Unit::~Unit").is_empty());
    }

    #[test]
    fn a_log_that_gets_the_same_name_from_all_calls_of_a_function_takes_its_name() {
        let heal = |names: &[&str]| {
            let mut game = Game::new();
            let functions: Vec<Rva> = names
                .iter()
                .enumerate()
                .map(|(k, name)| {
                    game.function(|g| {
                        for part in 0..2 {
                            g.wide_text(RCX, name);
                            g.text(RDX, &format!("part {k}{part}: %d"));
                            g.call(LOG);
                        }
                    })
                })
                .collect();
            let report = game.learn();
            assert_eq!(report.names.len(), names.len());
            named(&report, functions[2]).unwrap().clone()
        };
        let names = [
            "DropUnit", "FindUnit", "HealUnit", "MoveUnit", "PickUnit", "SaveUnit", "SellUnit",
            "StopUnit",
        ];
        let name = heal(&names);
        assert_eq!((name.name.as_str(), name.grade), ("HealUnit", Grade::Sure));
        assert_eq!((&name.file, name.line), (&None, None));
        // A few such words could be anything.
        assert_eq!(heal(&names[..4]).doubt, Some(Doubt::FewNames));
    }

    #[test]
    fn a_list_that_functions_enter_names_in_names_nothing() {
        // The same as the log, but nothing tells that a message is reported.
        let mut game = Game::new();
        for (k, name) in ["DropUnit", "FindUnit", "HealUnit", "MoveUnit"]
            .iter()
            .enumerate()
        {
            game.function(|g| {
                for part in 0..2 {
                    g.text(RCX, name);
                    g.text(RDX, &format!("part {k}{part}"));
                    g.call(REGISTER);
                }
            });
        }
        let report = game.learn();
        assert_eq!(report.functions_with_texts, 4);
        assert!(report.names.is_empty());
        assert!(report.note.unwrap().contains("No function has a sure name"));
    }

    #[test]
    fn a_bare_word_beside_a_file_is_a_name_only_when_all_calls_of_a_function_agree() {
        // `Check("file", line, "word")`: the word may be a variable that was checked.
        let names = |calls: u32| {
            let mut game = Game::new();
            for (k, word) in ["DropUnit", "FindUnit", "HealUnit", "MoveUnit"]
                .iter()
                .enumerate()
            {
                game.function(|g| {
                    for call in 0..calls {
                        g.text(RDX, &format!(r"src\unit{k}.cpp"));
                        g.put(&[0x41, 0xB8, 10 + call as u8, 0, 0, 0]);
                        g.text(R9, word);
                        g.call(REPORT);
                    }
                });
            }
            game.learn().records().map(|r| r.name).collect::<Vec<_>>()
        };
        assert!(names(1).is_empty());
        assert_eq!(names(2), ["DropUnit", "FindUnit", "HealUnit", "MoveUnit"]);
    }

    #[test]
    fn a_text_in_a_string_object_is_followed() {
        let mut game = Game::new().filled();
        let heal = game.function(|g| {
            // MakeString(&name, "Unit::Heal"), which returns the object.
            g.put(&[0x48, 0x8D, 0x4C, 0x24, 0x30]);
            g.text(RDX, "Unit::Heal");
            g.call(MAKE_STRING);
            g.put(&[0x49, 0x89, 0xC1]);
            g.text(RCX, "count > 1");
            g.text(RDX, r"src\unit.cpp");
            g.put(&[0x41, 0xB8, 77, 0, 0, 0]);
            g.call(REPORT);
        });
        let report = game.learn();
        let name = named(&report, heal).unwrap();
        assert_eq!((name.name.as_str(), name.line), ("Unit::Heal", Some(77)));
    }

    #[test]
    fn arguments_on_the_stack_reach_one_call_only() {
        let mut game = Game::new();
        let heal = game.function(|g| {
            // lea rax, [name]; mov [rsp+20h], rax
            g.text([0x48, 0x8D, 0x05], "Unit::Heal");
            g.put(&[0x48, 0x89, 0x44, 0x24, 0x20]);
            g.text(RDX, "unit.cpp:12");
            g.call(REPORT);
            g.text(RCX, "healed");
            g.call(LOG);
        });
        let bytes = game.builder().build_mapped();
        let image = PeImage::from_mapped(&bytes, DEFAULT_IMAGE_BASE).unwrap();
        let index = FunctionIndex::from_image(&image);
        let calls = follow::calls(&follow::Program::new(&image, &index), heal);
        let texts: Vec<Vec<(u8, &str)>> = calls
            .iter()
            .map(|c| c.texts.iter().map(|(k, t)| (*k, t.as_str())).collect())
            .collect();
        assert_eq!(
            texts,
            [
                vec![(1, "unit.cpp:12"), (4, "Unit::Heal")],
                vec![(0, "healed")]
            ]
        );
    }

    #[test]
    fn a_text_that_only_one_path_brings_is_not_known() {
        let game = |jump: &[u8]| {
            let mut game = Game::new().filled();
            let f = game.function(|g| {
                g.text(R9, "Unit::Heal");
                g.text(RCX, "count > 1");
                g.put(&[0x85, 0xD2]);
                g.put(jump);
                g.text(R9, "Unit::Hurt");
                g.text(RDX, r"src\unit.cpp");
                g.call(REPORT);
            });
            let report = game.learn();
            named(&report, f).map(|n| n.name.clone())
        };
        assert_eq!(game(&[0x90, 0x90]).as_deref(), Some("Unit::Hurt"));
        // jne over the second name: either may arrive at the call.
        assert_eq!(game(&[0x75, 7]), None);
    }

    #[test]
    fn a_program_without_functions_or_readable_code_says_so() {
        let report = Game::new().learn();
        assert!(report.note.unwrap().contains("no list of its functions"));
        let mut game = Game::new().filled();
        for _ in 0..200 {
            let start = game.at;
            game.function(|_| {});
            game.code.put(start, &[0x06; 9]);
        }
        let report = game.learn();
        assert!(report.names.is_empty());
        assert!(report.note.unwrap().contains("not readable"));
    }
}
