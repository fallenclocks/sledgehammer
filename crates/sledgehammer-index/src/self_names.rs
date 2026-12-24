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
