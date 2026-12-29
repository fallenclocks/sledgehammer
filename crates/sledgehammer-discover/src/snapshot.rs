//! The tools that read a program file, on a copy of the running program.
//!
//! Some games keep a part of their code scrambled on disk. The recorder already copies the
//! game's own module from inside the game, for its harvest. [`Snapshots`] runs `types`,
//! `self-names`, `classes` and `pieces` on such a copy, and tells from pass to pass which
//! functions could be read. So it answers two questions: how much do these tools find once
//! the game runs, and is one copy enough.
//!
//! Many engines build the list of their types in memory of its own, outside the module. A pass
//! can also take the game's data ([`Snapshots::add_data`]) and look for the list there.
//!
//! The copy is only read, and only what the game has made readable is in it. The report
//! holds counts and no names. [`Found`] holds names and addresses of one build: keep it
//! private. Neither holds code.

use std::collections::hash_map::DefaultHasher;
use std::collections::BTreeMap;
use std::hash::{Hash, Hasher};
use std::time::Instant;

use serde::{Deserialize, Serialize};
use sledgehammer_index::classes::{Classes, ClassesReport};
use sledgehammer_index::type_list;
use sledgehammer_scan::{PeImage, Rva};

use crate::callgraph::CallGraph;
use crate::catalog::Catalog;
use crate::frozen_types::{FieldSeen, FrozenTypes};
use crate::memory_db::{classify, Plaintext, PlaintextCounts};
use crate::pieces::{self, Pieces, Trust};
use crate::program_types;
use crate::self_names::{self, Grade};

/// Schema of [`Report`].
pub const SNAPSHOT_SCHEMA: &str = "sledgehammer.snapshot/1";

/// What the passes found, in counts. It names nothing of the game.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    /// [`SNAPSHOT_SCHEMA`].
    pub schema: String,
    /// SHA-256 of the program file.
    pub build: String,
    /// The same questions put to the file on disk.
    pub on_disk: Option<Look>,
    /// One entry for each copy of the running program.
    pub passes: Vec<Pass>,
    /// Functions that could be read in at least one copy.
    pub read_in_any: usize,
}

/// One copy of the running program.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pass {
    /// 1 for the first.
    pub pass: u32,
    /// What could be read and found.
    #[serde(flatten)]
    pub look: Look,
    /// Functions that no earlier copy could read.
    pub newly_read: usize,
    /// Functions that an earlier copy could read and this one cannot.
    pub lost: usize,
    /// Functions with other bytes than when they were last read.
    pub changed: usize,
    /// The list of types in the game's data.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<DataLook>,
}

/// What the list of types in a game's data holds, in counts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataLook {
    /// Megabytes that were copied.
    pub megabytes: u64,
    /// Types.
    pub types: usize,
    /// Fields.
    pub fields: usize,
    /// Fields with a name and a sure place.
    pub sure_fields: usize,
    /// Fields whose place a small function told.
    pub from_functions: usize,
    /// Milliseconds that the copy and the search took.
    pub millis: u64,
    /// Why there is no answer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refused: Option<String>,
}

impl DataLook {
    /// Counts what `found` holds.
    #[must_use]
    pub fn new(megabytes: u64, millis: u64, found: Result<&FrozenTypes, String>) -> Self {
        let look = Self {
            megabytes,
            millis,
            ..Self::default()
        };
        let list = match found {
            Ok(list) => list,
            Err(why) => {
                return Self {
                    refused: Some(why),
                    ..look
                }
            }
        };
        let fields = || list.types.iter().flat_map(|t| &t.fields);
        let sure = |f: &&FieldSeen| !f.name.is_empty() && f.grade.as_deref() == Some("sure");
        Self {
            types: list.types.len(),
            fields: fields().count(),
            sure_fields: fields().filter(sure).count(),
            from_functions: fields().filter(|f| f.at.is_some()).count(),
            ..look
        }
    }
}

/// What can be read of a program, and what the tools find in it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Look {
    /// The functions of the exception directory, without the parts of others.
    pub functions: PlaintextCounts,
    /// What the tools found.
    pub found: Counts,
    /// Milliseconds that the tools took.
    pub millis: u64,
}

/// How much the tools found.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counts {
    /// `types`: types with a name.
    pub types: usize,
    /// `types`: fields with a sure place.
    pub sure_fields: usize,
    /// `types`: functions that a table names.
    pub named_functions: usize,
    /// `self-names`: sure names.
    pub self_names: usize,
    /// `self-names`: leads.
    pub self_name_leads: usize,
    /// `classes`: classes with a table of virtual functions.
    pub classes: usize,
    /// `classes`: members with a sure place.
    pub members: usize,
    /// `classes`: sure pairs of a member and a function that uses it.
    pub member_users: usize,
    /// `pieces`: pieces.
    pub pieces: usize,
    /// `pieces`: borders that are likely or sure.
    pub clear_borders: usize,
    /// Tools that gave no answer, and why.
    pub refused: BTreeMap<String, String>,
}

/// What the tools found, in full.
#[derive(Debug, Serialize)]
pub struct Found {
    /// The program's own list of types.
    pub types: FrozenTypes,
    /// Names from its assertions and logs.
    pub self_names: self_names::Report,
    /// Its classes.
    pub classes: Option<ClassesReport>,
    /// Its source files.
    pub pieces: Option<Pieces>,
}

impl Found {
    /// Runs the tools. `catalog` and `graph` are those of the same image.
    fn new(
        image: &PeImage<'_>,
        build: &str,
        catalog: &Catalog,
        graph: &CallGraph,
    ) -> (Self, Counts) {
        let mut refused = BTreeMap::new();
        let mut refuse = |tool: &str, why: String| {
            refused.insert(tool.to_owned(), why);
        };
        let list = type_list::read(image, &|_| {});
        let classes = Classes::find(image).map(|mut classes| {
            classes.name_by(image, &list);
            classes.report()
        });
        let found = Self {
            types: program_types::report(build, list),
            self_names: self_names::learn(image, build),
            classes: classes.map_err(|why| refuse("classes", why)).ok(),
            pieces: pieces::find(image, catalog, graph)
                .map_err(|why| refuse("pieces", why.to_string()))
                .ok(),
        };
        if let Some(note) = &found.self_names.note {
            refuse("self-names", note.clone());
        }
        let counts = Counts {
            refused,
            ..found.counts()
        };
        (found, counts)
    }

    fn counts(&self) -> Counts {
        let fields = self.types.types.iter().flat_map(|t| &t.fields);
        let names = &self.self_names.names;
        let self_names = names.iter().filter(|n| n.grade == Grade::Sure).count();
        let classes = || self.classes.iter().flat_map(|c| &c.classes);
        let sure = SURE;
        let members = || {
            classes()
                .flat_map(|c| &c.members)
                .filter(move |m| m.grade == sure)
        };
        let users = members().flat_map(|m| &m.users);
        let pieces = || self.pieces.iter().flat_map(|p| &p.pieces);
        Counts {
            types: self
                .types
                .types
                .iter()
                .filter(|t| !t.name.is_empty())
                .count(),
            sure_fields: fields
                .filter(|f| f.grade.as_deref() == Some("sure"))
                .count(),
            named_functions: self.types.functions.len(),
            self_names,
            self_name_leads: names.len() - self_names,
            classes: classes().filter(|c| c.grade == sure).count(),
            members: members().count(),
            member_users: users.filter(|u| u.grade == sure).count(),
            pieces: pieces().count(),
            clear_borders: pieces().filter(|p| p.border > Trust::Guess).count(),
            refused: BTreeMap::new(),
        }
    }
}

const SURE: sledgehammer_index::classes::Grade = sledgehammer_index::classes::Grade::Sure;

/// A function as a pass saw it: how it could be read, and its bytes as one number.
type Seen = BTreeMap<u32, (Plaintext, u64)>;

const fn is_read(class: Plaintext) -> bool {
    matches!(class, Plaintext::Proven | Plaintext::Weak)
}

/// Looks at every function of the exception directory. `holes` could not be copied.
fn functions(image: &PeImage<'_>, holes: &[(u32, u32)]) -> Seen {
    let all = (0..image.runtime_function_count()).filter_map(|i| image.runtime_function(i));
    // Many functions have parts elsewhere. These end anywhere, so nothing proves them.
    all.filter(|f| image.is_code(u64::from(f.begin)) && !image.is_chained_fragment(*f))
        .map(|f| {
            let class = classify(image, holes, f.begin, f.end, f.unwind);
            let mut hasher = DefaultHasher::new();
            let bytes = image.read(Rva(f.begin), (f.end - f.begin) as usize);
            bytes.hash(&mut hasher);
            (f.begin, (class, hasher.finish()))
        })
        .collect()
}

fn count(seen: &Seen) -> PlaintextCounts {
    let of = |class| seen.values().filter(|s| s.0 == class).count();
    PlaintextCounts {
        proven: of(Plaintext::Proven),
        weak: of(Plaintext::Weak),
        scrambled: of(Plaintext::Scrambled),
        virtualised: of(Plaintext::Virtualised),
        unreadable: of(Plaintext::Unreadable),
    }
}

/// The copies of one run, one after the other.
#[derive(Debug)]
pub struct Snapshots {
    report: Report,
    /// The bytes of each function when it was last read, as one number.
    read: BTreeMap<u32, u64>,
}

impl Snapshots {
    /// Starts without any copy. `build` is the SHA-256 of the program file.
    #[must_use]
    pub fn new(build: &str) -> Self {
        Self {
            report: Report {
                schema: SNAPSHOT_SCHEMA.into(),
                build: build.into(),
                on_disk: None,
                passes: Vec::new(),
                read_in_any: 0,
            },
            read: BTreeMap::new(),
        }
    }

    /// Reads the program file, to compare the copies with. One that cannot be read as a
    /// program is left out.
    pub fn read_file(&mut self, file: &[u8]) {
        self.report.on_disk = PeImage::from_file_bytes(file).ok().map(|image| {
            let (catalog, graph) = (crate::catalog::harvest(&image), CallGraph::build(&image));
            let start = Instant::now();
            let found = Found::new(&image, &self.report.build, &catalog, &graph).1;
            look(&functions(&image, &[]), found, start)
        });
    }

    /// Reads one more copy of the running program. `holes` are the ranges of it that could
    /// not be copied, `catalog` and `graph` are those of the copy.
    pub fn add(
        &mut self,
        image: &PeImage<'_>,
        holes: &[(u32, u32)],
        catalog: &Catalog,
        graph: &CallGraph,
    ) -> Found {
        let start = Instant::now();
        let (found, counts) = Found::new(image, &self.report.build, catalog, graph);
        let seen = functions(image, holes);
        let before = self.read.len();
        let (mut lost, mut changed) = (0, 0);
        for (&at, &(class, bytes)) in &seen {
            if is_read(class) {
                let old = self.read.insert(at, bytes);
                changed += usize::from(old.is_some_and(|old| old != bytes));
            } else {
                lost += usize::from(self.read.contains_key(&at));
            }
        }
        self.report.read_in_any = self.read.len();
        self.report.passes.push(Pass {
            pass: self.report.passes.len() as u32 + 1,
            look: look(&seen, counts, start),
            newly_read: self.read.len() - before,
            lost,
            changed,
            data: None,
        });
        found
    }

    /// Adds what the game's data holds to the last copy.
    pub fn add_data(&mut self, look: DataLook) {
        if let Some(pass) = self.report.passes.last_mut() {
            pass.data = Some(look);
        }
    }

    /// The counts so far.
    #[must_use]
    pub const fn report(&self) -> &Report {
        &self.report
    }
}

fn look(seen: &Seen, found: Counts, start: Instant) -> Look {
    Look {
        functions: count(seen),
        found,
        millis: start.elapsed().as_millis() as u64,
    }
}

impl std::fmt::Display for Pass {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (n, found) = (&self.look.functions, &self.look.found);
        let read = n.proven + n.weak;
        write!(
            f,
            "{read} of {} functions readable ({} new, {} lost, {} changed), {} classes, {} \
             members, {} types, {} named functions, {} pieces in {} s",
            read + n.scrambled + n.virtualised + n.unreadable,
            self.newly_read,
            self.lost,
            self.changed,
            found.classes,
            found.members,
            found.types,
            found.named_functions + found.self_names,
            found.pieces,
            self.look.millis / 1000
        )?;
        match &self.data {
            Some(DataLook {
                refused: Some(why), ..
            }) => write!(f, "; no names from the data: {why}"),
            Some(d) => write!(
                f,
                "; {} types and {} sure fields in {} MB of data in {} s",
                d.types,
                d.sure_fields,
                d.megabytes,
                d.millis / 1000
            ),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use sledgehammer_scan::testing::{load, source_files_game, SourceFiles};

    use super::*;
    use crate::frozen_types::TypeSeen;

    const BASE: u64 = 0x7FF6_1234_0000;

    fn add(snapshots: &mut Snapshots, memory: &[u8], holes: &[(u32, u32)]) -> Pass {
        let image = PeImage::from_mapped(memory, BASE).unwrap();
        let (catalog, graph) = (crate::catalog::harvest(&image), CallGraph::build(&image));
        snapshots.add(&image, holes, &catalog, &graph);
        snapshots.report().passes.last().unwrap().clone()
    }

    #[test]
    fn passes_tell_what_the_file_hid_and_what_came_later() {
        let plain = source_files_game(SourceFiles::default()).file;
        let memory = load(&plain, BASE);
        let image = PeImage::from_file_bytes(&plain).unwrap();
        let functions: Vec<_> = (0..image.runtime_function_count())
            .filter_map(|i| image.runtime_function(i))
            .collect();
        let scramble = |bytes: &mut [u8], shift: u32, skip: usize| {
            for f in functions.iter().skip(skip) {
                let range = (f.begin - shift) as usize..(f.end - shift) as usize;
                bytes[range].fill(0x06); // no instruction in 64-bit code
            }
        };
        let code = &image.sections()[0];
        let mut file = plain.clone();
        scramble(&mut file, code.virtual_address - code.raw_offset, 0);

        let mut snapshots = Snapshots::new(&"ab".repeat(32));
        assert!(snapshots.report().on_disk.is_none());
        snapshots.read_file(&file);
        let on_disk = snapshots.report().on_disk.clone().unwrap();
        assert_eq!(on_disk.functions.scrambled, functions.len());
        assert_eq!(on_disk.found.pieces, 0);
        assert!(on_disk.found.refused.contains_key("pieces"));

        // The game has restored all but the last 100 functions.
        let mut early = memory.clone();
        scramble(&mut early, 0, functions.len() - 100);
        let first = add(&mut snapshots, &early, &[]);
        assert_eq!(first.newly_read, functions.len() - 100);
        assert_eq!(first.look.functions.scrambled, 100);
        assert!(first.look.found.pieces > 0);

        // Later it has restored them all, but one page cannot be read.
        let hole = (functions[0].begin, functions[0].begin + 1);
        let second = add(&mut snapshots, &memory, &[hole]);
        assert_eq!(
            (second.newly_read, second.lost, second.changed),
            (100, 1, 0)
        );
        assert_eq!(second.look.functions.unreadable, 1);
        assert_eq!(snapshots.report().read_in_any, functions.len());
    }

    #[test]
    fn a_pass_tells_what_the_games_data_held() {
        let field = |name: &str, grade: &str, at| FieldSeen {
            name: name.into(),
            grade: Some(grade.into()),
            at,
            ..FieldSeen::default()
        };
        let list = FrozenTypes {
            types: vec![TypeSeen {
                fields: vec![
                    field("m_health", "sure", None),
                    field("m_gold", "sure", Some(0x1000)),
                    field("m_other", "lead", None),
                    field("", "sure", None),
                ],
                ..TypeSeen::default()
            }],
            ..crate::member_lists::report("build", Vec::new())
        };
        let look = DataLook::new(700, 2000, Ok(&list));
        assert_eq!((look.types, look.fields), (1, 4));
        assert_eq!((look.sure_fields, look.from_functions), (2, 1));

        let mut snapshots = Snapshots::new("build");
        snapshots.add_data(look.clone()); // no pass yet
        assert!(snapshots.report().passes.is_empty());
        let memory = load(&source_files_game(SourceFiles::default()).file, BASE);
        add(&mut snapshots, &memory, &[]);
        let last = |s: &Snapshots| s.report().passes.last().unwrap().to_string();
        assert!(last(&snapshots).ends_with(" s"));
        snapshots.add_data(look);
        assert!(last(&snapshots).ends_with("; 1 types and 2 sure fields in 700 MB of data in 2 s"));
        snapshots.add_data(DataLook::new(0, 5, Err("too little memory".into())));
        assert!(last(&snapshots).ends_with("; no names from the data: too little memory"));
    }
}
