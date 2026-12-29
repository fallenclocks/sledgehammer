//! Made-up programs that keep a list of their types in three different ways, and some that
//! keep lists of other things.

use std::collections::BTreeMap;

use sledgehammer_scan::pe::PeImage;
use sledgehammer_scan::testing::{section_rva, Blob, PeBuilder, SCN_CODE, SCN_DATA, SCN_RDATA};

use super::slots::fnv;
use super::{counts, find, read_file, report, Found, Held, Member, Part, Program};
use crate::frozen_types::FieldSeen;

const TEXTS: u64 = 0x7FF6_0000_0000;
const HEAP: u64 = 0x1_2340_0000;
const TYPES: usize = 120;

/// Two stretches of memory, with things put one after the other.
struct Memory {
    texts: Vec<u8>,
    heap: Vec<u8>,
    dice: u32,
}

/// A type with its members: name, place, and the number of the type of its value.
struct Truth {
    name: String,
    size: u32,
    members: Vec<(String, u32, usize)>,
}

impl Memory {
    fn new() -> Self {
        Self {
            texts: vec![0; 64],
            heap: vec![0; 64],
            dice: 7,
        }
    }

    fn roll(&mut self, sides: u32) -> u32 {
        self.dice = self.dice.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        (self.dice >> 16) % sides
    }

    fn text(&mut self, text: &str) -> u64 {
        let at = TEXTS + self.texts.len() as u64;
        self.texts.extend(text.bytes().chain([0]));
        at
    }

    /// A table of functions with `code` in its third slot.
    fn table(&mut self, code: u64) -> u64 {
        self.texts.resize(self.texts.len().next_multiple_of(8), 0);
        let at = TEXTS + self.texts.len() as u64;
        for word in [0, 0, code] {
            self.texts.extend(u64::to_le_bytes(word));
        }
        at
    }

    fn room(&mut self, bytes: usize) -> u64 {
        let at = HEAP + self.heap.len() as u64;
        self.heap
            .resize(self.heap.len() + bytes.next_multiple_of(16), 0);
        at
    }

    fn put(&mut self, at: u64, word: u64) {
        let at = (at - HEAP) as usize;
        self.heap[at..at + 8].copy_from_slice(&word.to_le_bytes());
    }

    fn put_half(&mut self, at: u64, half: u32) {
        let at = (at - HEAP) as usize;
        self.heap[at..at + 4].copy_from_slice(&half.to_le_bytes());
    }

    fn truth(&mut self) -> Vec<Truth> {
        (0..TYPES)
            .map(|t| {
                let mut place = 8;
                let members = (0..1 + self.roll(9))
                    .map(|m| {
                        let kind = self.roll(12) as usize;
                        let member = (format!("m_value{m}Of{t}"), place, kind);
                        place += [4, 4, 8, 12, 36, 120][self.roll(6) as usize];
                        member
                    })
                    .collect();
                Truth {
                    name: format!("Kind{t}Component"),
                    size: place,
                    members,
                }
            })
            .collect()
    }

    fn find(mut self, program: Option<Program<'_>>) -> Vec<Found> {
        self.texts
            .resize(self.texts.len().next_multiple_of(4096), 0);
        let held = Held::new(vec![
            Part {
                start: HEAP,
                bytes: &self.heap,
                program: false,
            },
            Part {
                start: TEXTS,
                bytes: &self.texts,
                program: true,
            },
        ]);
        find(&held, program, Some(&[]), &|_| {})
    }
}

/// Compares without printing everything.
#[track_caller]
fn same(found: &Places, wanted: &Places) {
    let wrong: Vec<_> = (wanted.iter())
        .filter(|(member, place)| found.get(*member) != Some(*place))
        .map(|(member, place)| (member, place, found.get(member)))
        .collect();
    let first = &wrong[..wrong.len().min(3)];
    assert!(wrong.is_empty(), "{} wrong: {first:?}", wrong.len());
    assert_eq!(found.len(), wanted.len(), "found and wanted");
}

type Places = BTreeMap<(String, u32, String), Option<u32>>;

fn wanted(truth: &[Truth]) -> Places {
    let member =
        |t: &Truth, m: &(String, u32, usize)| ((t.name.clone(), t.size, m.0.clone()), Some(m.1));
    (truth.iter())
        .flat_map(|t| t.members.iter().map(move |m| member(t, m)))
        .collect()
}

fn read(found: &[Found]) -> Places {
    let types = found.iter().flat_map(|f| &f.types);
    types
        .flat_map(|t| {
            let of = move |name: &str| (t.name.clone(), t.size, name.to_owned());
            t.members.iter().map(move |m| (of(&m.name), m.place))
        })
        .collect()
}

/// Some types get members with names of one letter, as places in a world have.
fn with_letters(mut truth: Vec<Truth>) -> Vec<Truth> {
    for of in truth.iter_mut().step_by(5) {
        for (member, letter) in of.members.iter_mut().zip(["x", "y", "z"]) {
            member.0 = letter.into();
        }
    }
    truth
}

#[test]
fn rows_with_their_names_as_text_are_found() {
    let mut memory = Memory::new();
    let truth = with_letters(memory.truth());
    for t in &truth {
        let rows = memory.room(t.members.len() * 40);
        for (i, (name, place, _)) in t.members.iter().enumerate() {
            let row = rows + i as u64 * 40;
            let (name, noise) = (memory.text(name), memory.roll(3));
            memory.put(row + 8, name);
            memory.put_half(row + 20, *place);
            memory.put_half(row + 32, noise);
        }
        let owner = memory.room(64);
        let name = memory.text(&t.name);
        memory.put(owner, name);
        memory.put_half(owner + 12, t.size);
        memory.put(owner + 24, rows);
        memory.put(owner + 32, rows + t.members.len() as u64 * 40);
    }
    let found = memory.find(None);
    assert_eq!(found.len(), 1, "one way to read them");
    same(&read(&found), &wanted(&truth));
    assert_eq!((found[0].layout.name, found[0].layout.place), (8, 12));
}

#[test]
fn records_behind_pointers_are_found() {
    let mut memory = Memory::new();
    let truth = with_letters(memory.truth());
    for t in &truth {
        let list = memory.room(t.members.len() * 8 + 16);
        for (i, (name, place, _)) in t.members.iter().enumerate() {
            let record = memory.room(64);
            // A short name in the record itself, as `std::string` keeps it, would do too.
            let name = memory.text(name);
            memory.put(list + i as u64 * 8, record);
            memory.put(record + 16, name);
            memory.put_half(record + 44, *place);
        }
        let owner = memory.room(96);
        let name = memory.text(&t.name);
        memory.put(owner + 8, name);
        memory.put(owner + 40, list);
        memory.put_half(owner + 48, t.members.len() as u32);
        memory.put_half(owner + 52, t.members.len() as u32 + 2);
        memory.put_half(owner + 64, t.size);
    }
    same(&read(&memory.find(None)), &wanted(&truth));
}

const GETTERS: u32 = 400;

/// A program whose function `n` returns the address of the member at `8 + 4 * n` of its second
/// argument.
fn program() -> Vec<u8> {
    let mut code = Blob::code(section_rva(0), GETTERS as usize * 16);
    for n in 0..GETTERS {
        // lea rax, [rdx + place]; ret
        let place = (8 + 4 * n).to_le_bytes();
        let bytes = [&[0x48, 0x8D, 0x82][..], &place, &[0xC3]].concat();
        code.put(n as usize * 16, &bytes);
    }
    PeBuilder::new()
        .section(".text", SCN_CODE, code.bytes)
        .build_file()
}

/// Lists in the order of the hashes of their names. The type's own record holds its name and
/// size, and leads to a body with the list. Bodies lie side by side. Most places
/// stand only in a function, which the record names itself, through a table, or not at all.
fn hashed(memory: &mut Memory, truth: &[Truth]) {
    const BASE: u64 = TEXTS - 0x100_0000;
    let types: Vec<u64> = truth.iter().map(|_| memory.room(64)).collect();
    let bodies = memory.room(truth.len() * 0x60);
    for (n, t) in truth.iter().enumerate() {
        let (own, body) = (types[n], bodies + n as u64 * 0x60);
        let name = memory.text(&t.name);
        memory.put(own + 16, name);
        // A few hashes are of a text that stands nowhere.
        let hash = fnv(t.name.as_bytes());
        memory.put(own + 24, if n % 20 == 1 { !hash } else { hash });
        memory.put(own + 32, body);
        memory.put_half(own + 44, t.size);
        memory.put(body + 8, own);
        let mut members: Vec<_> = t.members.iter().collect();
        members.sort_by_key(|m| fnv(m.0.as_bytes()));
        let rows = memory.room(members.len() * 16);
        for (i, (name, place, kind)) in members.into_iter().enumerate() {
            let record = memory.room(80);
            let hash = fnv(name.as_bytes());
            memory.text(name);
            memory.put(rows + i as u64 * 16, hash);
            memory.put(rows + i as u64 * 16 + 8, record);
            memory.put(record + 8, hash);
            memory.put(record + 32, types[*kind]);
            let code = BASE + u64::from(section_rva(0) + (place - 8) / 4 * 16);
            memory.put_half(record + 40, u32::MAX);
            match place / 4 % 5 {
                0 if *place < 8 + 4 * GETTERS => memory.put(record + 48, code),
                2 if *place < 8 + 4 * GETTERS => {
                    let table = memory.table(code);
                    memory.put(record + 56, table);
                }
                4 => {}
                _ => memory.put_half(record + 40, *place),
            }
        }
        // Another record uses the type and has a name of its own.
        if n % 3 == 0 {
            let user = memory.room(64);
            let name = memory.text(&format!("UserOf{n}"));
            memory.put(user + 16, name);
            memory.put(user + 32, body);
            memory.put_half(user + 44, t.size + 8);
        }
        memory.put(body + 0x40, rows);
        memory.put(body + 0x48, rows + t.members.len() as u64 * 16);
    }
}

#[test]
fn hashed_names_and_places_in_functions_are_found() {
    const BASE: u64 = TEXTS - 0x100_0000;
    let mut memory = Memory::new();
    let truth = memory.truth();
    hashed(&mut memory, &truth);
    let file = program();
    let image = PeImage::from_file_bytes(&file).unwrap();
    let found = memory.find(Some(Program {
        base: BASE,
        image: &image,
    }));
    assert_eq!(found.len(), 1);
    let (read, wanted) = (read(&found), wanted(&truth));
    assert_eq!(read.len(), wanted.len());
    for (member, place) in &wanted {
        let told = place.is_some_and(|p| p / 4 % 5 != 4);
        assert_eq!(read[member], place.filter(|_| told), "{member:?}");
    }
    let members = || found[0].types.iter().flat_map(|t| &t.members);
    let of = |rest| {
        let told = |m: &&Member| m.getter.is_some() && m.place.is_some_and(|p| p / 4 % 5 == rest);
        members().filter(told).count()
    };
    assert!(of(0) > 0 && of(2) > 0, "both ways to name a function");
    for t in &found[0].types {
        let of = truth.iter().find(|of| of.name == t.name).unwrap();
        for m in &t.members {
            let kind = of.members.iter().find(|w| w.0 == m.name).unwrap().2;
            assert_eq!(m.kind.as_deref(), Some(truth[kind].name.as_str()));
            assert_eq!(m.kind_size, truth[kind].size);
        }
    }
}

#[test]
fn other_lists_are_left_alone() {
    // Names with numbers that are no places, and types whose size is the length of the name.
    let mut memory = Memory::new();
    let truth = with_letters(memory.truth());
    for t in &truth {
        let rows = memory.room(t.members.len() * 24);
        for (i, (name, _, _)) in t.members.iter().enumerate() {
            let (name, number) = (memory.text(name), memory.roll(50_000));
            memory.put(rows + i as u64 * 24, name);
            memory.put_half(rows + i as u64 * 24 + 8, number);
        }
        let owner = memory.room(64);
        let name = memory.text(&t.name);
        memory.put(owner, name);
        memory.put_half(owner + 8, t.name.len() as u32);
        memory.put(owner + 24, rows);
        memory.put(owner + 32, rows + t.members.len() as u64 * 24);
    }
    assert_eq!(memory.find(None), []);
}

#[test]
fn the_report_says_which_places_are_sure() {
    let mut memory = Memory::new();
    let mut truth = memory.truth();
    // Two members at one place.
    let told = |m: &&(String, u32, usize)| ![0, 2, 4].contains(&(m.1 / 4 % 5));
    let long = truth
        .iter()
        .position(|t| t.members.iter().filter(told).count() > 1);
    let long = long.unwrap();
    let place = truth[long].members.iter().find(told).unwrap().1;
    let same = truth[long].members.iter().rposition(|m| told(&m)).unwrap();
    truth[long].members[same].1 = place;
    hashed(&mut memory, &truth);
    let found = memory.find(None);
    let report = report("abc", found);
    assert_eq!(report.copied_by, "data");
    let t = report.types.iter().find(|t| t.name == truth[long].name);
    let fields = &t.unwrap().fields;
    let shared = fields
        .iter()
        .filter(|f| f.doubt.as_deref() == Some("shared"));
    let sure = |f: &&FieldSeen| f.grade.as_deref() == Some("sure");
    assert_eq!(shared.count(), 2);
    let placed = fields.iter().filter(|f| f.offset.is_some()).count();
    assert_eq!(fields.iter().filter(sure).count(), placed - 2);
    let text = counts(&report);
    assert!(text.contains(&format!("types: {TYPES}\n")), "{text}");
    assert!(text.contains("leads outside the type: 0"), "{text}");
}

/// The 32-bit hash that some engines use for names.
fn joaat(text: &str) -> u32 {
    let mut h = text.bytes().fold(0_u32, |h, b| {
        let h = h.wrapping_add(b.into());
        let h = h.wrapping_add(h << 10);
        h ^ h >> 6
    });
    h = h.wrapping_add(h << 3);
    h ^= h >> 11;
    h.wrapping_add(h << 15)
}

/// A list with hashes for names, places in a second row, and an empty entry at the end. Only
/// the names of every third type are texts of the program.
fn only_hashes(m: &mut Memory, truth: &[Truth], with_sizes: bool) {
    let table = m.table(0);
    for (t, of) in truth.iter().enumerate() {
        if t % 3 == 0 {
            m.text(&of.name);
        }
        let entry = m.room(64);
        let records = m.room(8 * of.members.len() + 8);
        let places = m.room(4 * of.members.len());
        m.put_half(entry, joaat(&of.name));
        m.put(entry + 24, records);
        m.put(entry + 32, places);
        for (i, (name, place, kind)) in of.members.iter().enumerate() {
            if t % 3 == 0 {
                m.text(name);
            }
            let record = m.room(24);
            m.put_half(record, joaat(name));
            m.put_half(record + 16, *kind as u32);
            m.put(records + i as u64 * 8, record);
            m.put_half(places + i as u64 * 4, *place);
        }
        if with_sizes {
            let object = m.room(128);
            m.put(object, table);
            m.put_half(object + 48, joaat(&of.name));
            m.put_half(object + 72, of.size);
        }
    }
}

/// Types whose members have names that come back, as in a real program.
fn plain_truth(m: &mut Memory) -> Vec<Truth> {
    let mut truth = m.truth();
    for of in &mut truth {
        let used = m.roll(9) as usize;
        for (i, member) in of.members.iter_mut().enumerate() {
            if i % 2 == 0 {
                member.0 = format!("Common{}", used + i);
            }
        }
        // A few lists do not keep the order of the places.
        if used == 4 {
            of.members.reverse();
        }
    }
    truth
}

#[test]
fn names_that_are_only_hashes_are_found_by_everything_else() {
    for with_sizes in [true, false] {
        let mut m = Memory::new();
        let truth = plain_truth(&mut m);
        only_hashes(&mut m, &truth, with_sizes);
        let found = m.find(None);
        assert_eq!(found.len(), 1);
        let shown = |name: &str, texts: &[String]| {
            if texts.iter().any(|t| t == name) {
                name.to_owned()
            } else {
                format!("#{:08X}", joaat(name))
            }
        };
        let mut texts = Vec::new();
        for of in truth.iter().step_by(3) {
            texts.push(of.name.clone());
            texts.extend(of.members.iter().map(|m| m.0.clone()));
        }
        let mut wanted = BTreeMap::new();
        for of in &truth {
            for (name, place, _) in &of.members {
                let size = if with_sizes { of.size } else { 0 };
                wanted.insert(
                    (shown(&of.name, &texts), shown(name, &texts)),
                    (*place, size),
                );
            }
        }
        let mut seen = BTreeMap::new();
        for of in &found[0].types {
            for member in &of.members {
                let key = (of.name.clone(), member.name.clone());
                seen.insert(key, (member.place.expect("placed"), of.size));
            }
        }
        let missing = wanted.iter().find(|(k, v)| seen.get(*k) != Some(*v));
        let extra = seen.iter().find(|(k, v)| wanted.get(*k) != Some(*v));
        assert_eq!((missing, extra), (None, None));
    }
}

#[test]
fn lists_that_end_with_an_empty_entry_are_found() {
    let mut memory = Memory::new();
    let truth = with_letters(memory.truth());
    for t in &truth {
        let rows = memory.room((t.members.len() + 1) * 32);
        for (i, (name, place, _)) in t.members.iter().enumerate() {
            let row = rows + i as u64 * 32;
            let name = memory.text(name);
            memory.put(row, name);
            memory.put_half(row + 16, *place);
        }
        let owner = memory.room(64);
        let name = memory.text(&t.name);
        memory.put(owner + 8, name);
        memory.put(owner + 40, rows);
    }
    let found = memory.find(None);
    assert_eq!(found.len(), 1, "one way to read them");
    let without_size = truth.into_iter().map(|t| Truth { size: 0, ..t });
    same(&read(&found), &wanted(&without_size.collect::<Vec<_>>()));
}

#[test]
fn enumerations_are_no_types() {
    let mut memory = Memory::new();
    let truth = memory.truth();
    for t in &truth {
        let rows = memory.room((2 * t.members.len() + 1) * 24);
        for i in 0..2 * t.members.len() as u64 {
            let name = memory.text(&format!("{}_VALUE_{i}", t.name));
            memory.put(rows + i * 24, i);
            memory.put(rows + i * 24 + 8, name);
            memory.put(rows + i * 24 + 16, name + 4);
        }
        let owner = memory.room(48);
        let name = memory.text(&t.name);
        memory.put(owner, name);
        memory.put(owner + 32, rows);
    }
    assert_eq!(memory.find(None).len(), 0);
}

#[test]
fn lists_that_stand_ready_in_the_program_file_need_no_game() {
    let mut m = Memory::new();
    let truth = plain_truth(&mut m);
    only_hashes(&mut m, &truth[..60], false);
    let file = PeBuilder::new()
        .image_base(HEAP - u64::from(section_rva(0)))
        .section(".data", SCN_DATA, m.heap)
        .section(".rdata", SCN_RDATA, m.texts)
        .build_file();
    let image = PeImage::from_file_bytes(&file).unwrap();
    let words = [truth[1].name.clone()];
    let report = read_file(&image, Some(&words), "abc", &|_| {}).expect("found");
    assert_eq!(report.types.len(), 60);
    let known = |n: usize| report.types.iter().any(|t| t.name == truth[n].name);
    assert_eq!([known(0), known(1), known(2)], [true, true, false]);
    let fields: usize = report.types.iter().map(|t| t.fields.len()).sum();
    let wanted: usize = truth[..60].iter().map(|t| t.members.len()).sum();
    assert_eq!(fields, wanted);
    assert!(read_file(&image, None, "abc", &|_| {}).is_none());
}

#[test]
fn hashes_with_other_numbers_beside_them_are_no_types() {
    let far_apart: fn(u32) -> u32 = |place| place * 64;
    let often_odd: fn(u32) -> u32 = |place| place + place / 4 % 2;
    for change in [far_apart, often_odd] {
        let mut m = Memory::new();
        let mut truth = plain_truth(&mut m);
        for member in truth.iter_mut().flat_map(|t| &mut t.members) {
            member.1 = change(member.1);
        }
        only_hashes(&mut m, &truth, false);
        assert_eq!(m.find(None).len(), 0);
    }
}

#[test]
fn a_small_weak_list_does_not_hide_the_real_one() {
    let mut m = Memory::new();
    let truth = plain_truth(&mut m);
    // Tables of texts with numbers, of a library that is part of the game.
    for t in 0..40 {
        let rows = m.room(6 * 32);
        for i in 0..5 {
            let name = m.text(&format!("option{i}Of{t}"));
            m.put(rows + i * 32, name);
            let number = [0, 4, 8, 20, 24][i as usize];
            m.put_half(rows + i * 32 + 16, number);
        }
        let owner = m.room(64);
        let name = m.text(&format!("Library{t}"));
        m.put(owner + 8, name);
        m.put(owner + 40, rows);
    }
    only_hashes(&mut m, &truth, true);
    let found = m.find(None);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].types.len(), TYPES);
}
