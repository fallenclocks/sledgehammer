//! Small programs made on the spot, with lists of layouts drawn at random.

use sledgehammer_scan::testing::PeBuilder;
use sledgehammer_scan::testing::{section_rva, DEFAULT_IMAGE_BASE, SCN_CODE, SCN_DATA, SCN_RDATA};

use super::*;

/// Numbers that look random and are the same in every run.
struct Dice(u64);

impl Dice {
    fn roll(&mut self, sides: usize) -> usize {
        self.0 = self
            .0
            .wrapping_mul(0x5851_F42D_4C95_7F2D)
            .wrapping_add(0x1405_7B7E_F767_814F);
        ((self.0 >> 33) % sides as u64) as usize
    }

    fn shuffle<T>(&mut self, list: &mut [T]) {
        for n in (1..list.len()).rev() {
            list.swap(n, self.roll(n + 1));
        }
    }
}

/// A section that grows.
struct Sheet {
    rva: u32,
    bytes: Vec<u8>,
}

impl Sheet {
    fn new(section: usize) -> Self {
        Sheet {
            rva: section_rva(section),
            bytes: vec![0; 16],
        }
    }

    fn next(&mut self, align: usize) -> u32 {
        self.bytes
            .resize(self.bytes.len().next_multiple_of(align), 0);
        self.rva + self.bytes.len() as u32
    }

    fn put(&mut self, align: usize, bytes: &[u8]) -> u32 {
        let at = self.next(align);
        self.bytes.extend_from_slice(bytes);
        at
    }

    fn text(&mut self, text: &str) -> u32 {
        self.put(1, &[text.as_bytes(), &[0]].concat())
    }
}

fn pointer(rva: u32) -> [u8; 8] {
    if rva == 0 {
        [0; 8]
    } else {
        (DEFAULT_IMAGE_BASE + u64::from(rva)).to_le_bytes()
    }
}

/// Where each column of a row stands, in a random order that a compiler could give.
fn columns<const N: usize>(dice: &mut Dice, widths: [usize; N]) -> ([usize; N], usize) {
    let mut order: Vec<usize> = (0..N).collect();
    dice.shuffle(&mut order);
    let (mut at, mut end) = ([0; N], 0_usize);
    for n in order {
        at[n] = end.next_multiple_of(widths[n]);
        end = at[n] + widths[n];
    }
    (at, end.next_multiple_of(8))
}

fn set(row: &mut [u8], at: usize, bytes: &[u8]) {
    row[at..at + bytes.len()].copy_from_slice(bytes);
}

struct Field {
    name: String,
    offset: u32,
    kind: usize,
}

struct Class {
    name: String,
    size: u32,
    parent: Option<usize>,
    fields: Vec<Field>,
}

const FIRST: [&str; 8] = [
    "armor", "speed", "target", "slot", "timer", "color", "price", "level",
];
const SECOND: [&str; 8] = [
    "Now", "Limit", "Scale", "Index", "Rate", "Owner", "Left", "Base",
];

/// Types with fields in order. Kind 3 is a switch of one byte, kind 4 a list with elements.
fn classes(dice: &mut Dice, count: usize) -> Vec<Class> {
    let mut classes: Vec<Class> = Vec::new();
    for n in 0..count {
        let parent = (n > 0 && dice.roll(3) > 0).then(|| dice.roll(n));
        let mut end = parent.map_or(8, |p| classes[p].size);
        let mut fields = Vec::new();
        for f in 0..1 + dice.roll(8) {
            let kind = dice.roll(5);
            let width = [4, 8, 4, 1, 16][kind];
            end = end.next_multiple_of(width.min(8));
            let name = format!("{}{}{f}", FIRST[dice.roll(8)], SECOND[dice.roll(8)]);
            fields.push(Field {
                name,
                offset: end,
                kind,
            });
            end += width;
        }
        classes.push(Class {
            name: format!("Kind{}Of{}", n, FIRST[dice.roll(8)]),
            size: end.next_multiple_of(8),
            parent,
            fields,
        });
    }
    classes
}

struct Program {
    code: Sheet,
    tables: Sheet,
    data: Sheet,
}

impl Program {
    fn new() -> Self {
        Program {
            code: Sheet::new(0),
            tables: Sheet::new(1),
            data: Sheet::new(2),
        }
    }

    /// A function, and a pointer to it in data so that it is known to be one.
    fn function(&mut self, code: &[u8]) -> u32 {
        let at = self.code.put(16, code);
        self.data.put(8, &pointer(at));
        at
    }

    fn read(self) -> ProgramTypes {
        read(&PeImage::from_file_bytes(&self.file()).unwrap(), &|_| {})
    }

    fn file(self) -> Vec<u8> {
        PeBuilder::new()
            .section(".text", SCN_CODE, self.code.bytes)
            .section(".rdata", SCN_RDATA, self.tables.bytes)
            .section(".data", SCN_DATA, self.data.bytes)
            .build_file()
    }
}

/// What a compiled list leaves out.
#[derive(Clone, Copy, Default)]
struct Without {
    size: bool,
    name: bool,
    /// The number that a list's rows repeat is any number, and not the size.
    told: bool,
}

/// A number that is the same for all rows of a type and says nothing about it.
fn owners_number(record: u32) -> u32 {
    8 * ((1 << 12) + Dice(u64::from(record)).roll(1 << 12) as u32)
}

/// Lists of pointers to records, whose length depends on the kind, and a record for each type.
fn records(seed: u64, classes: &[Class], without: Without) -> (Program, Vec<u32>) {
    let dice = &mut Dice(seed);
    let mut p = Program::new();
    let (field, length) = columns(dice, [8, 4, 2, 4, 8]);
    let (owner, room) = columns(dice, [8, 8, 4, 4, 8, 4]);
    let shared = p.function(&[0x33, 0xC0, 0xC3]);
    let codes = [3_u16, 9, 12, 17, 20];
    let note = p.tables.text("a note for the editor");
    // The records stand first, so that they can point to each other.
    let owners: Vec<u32> = classes
        .iter()
        .map(|_| p.data.put(16, &vec![0; room]))
        .collect();
    for (class, &at) in classes.iter().zip(&owners) {
        let mut list = Vec::new();
        for f in &class.fields {
            let name = p.tables.text(&f.name);
            // The elements of a list are described beside it, at place 0.
            for part in 0..if f.kind == 4 { 2 } else { 1 } {
                let mut row = vec![0; length];
                set(&mut row, field[0], &pointer(name));
                // The place of a switch is written by a function of its own.
                let place = if f.kind == 3 {
                    1
                } else {
                    f.offset * (1 - part)
                };
                set(&mut row, field[1], &place.to_le_bytes());
                let code = if part == 1 { codes[0] } else { codes[f.kind] };
                set(&mut row, field[2], &code.to_le_bytes());
                set(
                    &mut row,
                    field[3],
                    &(1 + dice.roll(1000) as u32).to_le_bytes(),
                );
                set(
                    &mut row,
                    field[4],
                    &pointer(if dice.roll(2) == 0 { note } else { 0 }),
                );
                match f.kind {
                    1 => row.extend(pointer(note)),
                    3 => {
                        let mut write = vec![0xC6, 0x81];
                        write.extend(f.offset.to_le_bytes());
                        write.extend([1, 0xC3]);
                        let write = p.function(&write);
                        let told = if without.told {
                            owners_number(at)
                        } else {
                            class.size
                        };
                        row.extend(u64::from(told).to_le_bytes());
                        row.extend(pointer(write));
                    }
                    4 if part == 0 => row.extend(pointer(shared)),
                    _ => {}
                }
                list.push(p.tables.put(8, &row));
            }
        }
        let count = list.len() as u32;
        let list = p.tables.put(
            16,
            &list.iter().flat_map(|&r| pointer(r)).collect::<Vec<u8>>(),
        );
        let name = if without.name {
            0
        } else {
            p.tables.text(&class.name)
        };
        let size = if without.size { 0 } else { class.size };
        let mut row = vec![0; room];
        set(&mut row, owner[0], &pointer(list));
        set(&mut row, owner[1], &pointer(name));
        set(&mut row, owner[2], &count.to_le_bytes());
        set(&mut row, owner[3], &size.to_le_bytes());
        set(
            &mut row,
            owner[4],
            &pointer(class.parent.map_or(0, |parent| owners[parent])),
        );
        set(&mut row, owner[5], &(dice.roll(4) as u32).to_le_bytes());
        let at = (at - p.data.rva) as usize;
        set(&mut p.data.bytes, at, &row);
    }
    (p, owners)
}

/// How many fields were given their true place, and how many of those as sure. Panics when a
/// sure one is wrong.
fn right(classes: &[Class], found: &ProgramTypes) -> (usize, usize) {
    let (mut right, mut sure) = (0, 0);
    for t in &found.types {
        let class = t
            .name
            .as_ref()
            .and_then(|n| classes.iter().find(|c| c.name == *n));
        let Some(class) = class else {
            assert!(t.members.iter().all(|m| m.grade == Grade::Lead), "{t:?}");
            continue;
        };
        assert!(t.size.is_none_or(|s| s == class.size), "{t:?}");
        for m in t.members.iter().filter(|m| !m.part) {
            let is_it = |f: &&Field| f.name == m.name || m.other_names.contains(&f.name);
            let field = class
                .fields
                .iter()
                .find(is_it)
                .expect("a field of this type");
            let good = m.offset == Some(field.offset);
            assert!(good || m.grade == Grade::Lead, "{}: {m:?}", class.name);
            right += usize::from(good);
            sure += usize::from(m.grade == Grade::Sure);
        }
    }
    (right, sure)
}

fn all(classes: &[Class]) -> usize {
    classes.iter().map(|c| c.fields.len()).sum()
}

#[test]
fn records_of_any_layout_are_read() {
    let (mut found, mut sure, mut of) = (0, 0, 0);
    for seed in 1..=40 {
        let classes = classes(&mut Dice(seed), 30);
        let read = records(seed, &classes, Without::default()).0.read();
        let (a, b) = right(&classes, &read);
        (found, sure, of) = (found + a, sure + b, of + all(&classes));
        for t in &read.types {
            let of_it = |c: &&Class| Some(&c.name) == t.name.as_ref();
            let class = classes.iter().find(of_it).unwrap();
            let parent = class.parent.map(|p| &classes[p].name);
            assert!(
                t.parent.is_none() || t.parent.as_ref() == parent,
                "{seed}: {t:?}"
            );
            assert!(matches!(t.source, Source::Data(_)));
        }
    }
    assert!(found * 100 >= of * 97, "{found} of {of}");
    assert!(sure * 100 >= of * 90, "{sure} of {of}");
}

#[test]
fn the_elements_of_a_list_are_a_part_of_it() {
    let classes = classes(&mut Dice(5), 30);
    let read = records(5, &classes, Without::default()).0.read();
    let lists = classes
        .iter()
        .flat_map(|c| &c.fields)
        .filter(|f| f.kind == 4)
        .count();
    let parts = read
        .types
        .iter()
        .flat_map(|t| &t.members)
        .filter(|m| m.part);
    let parts: Vec<&Member> = parts.collect();
    assert_eq!(parts.len(), lists);
    // Their place of 0 is none in the object.
    let nowhere = |m: &&Member| m.offset.unwrap_or(0) == 0 && m.grade == Grade::Lead;
    assert!(parts.iter().all(nowhere));
}

#[test]
fn without_a_size_nothing_is_sure() {
    let mut classes = classes(&mut Dice(7), 30);
    // A switch tells the size of its type.
    for class in &mut classes {
        class.fields.retain(|f| f.kind != 3);
    }
    let without = Without {
        size: true,
        ..Without::default()
    };
    let read = records(7, &classes, without).0.read();
    let members: Vec<&Member> = read.types.iter().flat_map(|t| &t.members).collect();
    assert!(!members.is_empty());
    assert!(members.iter().all(|m| m.grade == Grade::Lead));
    assert!(members.iter().any(|m| m.doubt == Some(Doubt::Unconfirmed)));
}

#[test]
fn a_size_that_rows_repeat_grows_with_the_places() {
    let mut classes = classes(&mut Dice(11), 90);
    // Switches tell the size of their type, so there must be many.
    for field in classes.iter_mut().flat_map(|c| &mut c.fields) {
        if field.kind < 2 {
            field.kind = 3;
        }
    }
    for told in [false, true] {
        let without = Without {
            size: true,
            told,
            ..Without::default()
        };
        let read = records(11, &classes, without).0.read();
        assert!(!read.types.is_empty());
        let (_, sure) = right(&classes, &read);
        let sizes = read.types.iter().filter(|t| t.size.is_some()).count();
        assert_eq!((sure > 50, sizes > 20), (!told, !told), "{sure}, {sizes}");
        assert!(!told || sizes == 0);
    }
}

#[test]
fn places_that_cannot_be_are_marked() {
    let mut classes = classes(&mut Dice(11), 40);
    let whole = |c: &Class| c.fields.len() >= 5 && c.fields.iter().all(|f| f.kind != 3);
    let picked: Vec<usize> = (0..40).filter(|&n| whole(&classes[n])).take(3).collect();
    let [outside, shared, order] = picked[..] else {
        panic!("three types")
    };
    let size = classes[outside].size;
    classes[outside].fields.last_mut().unwrap().offset = size + 64;
    classes[shared].fields[2].offset = classes[shared].fields[1].offset;
    let (a, b) = (
        classes[order].fields[1].offset,
        classes[order].fields[3].offset,
    );
    classes[order].fields[1].offset = b;
    classes[order].fields[3].offset = a;
    let read = records(11, &classes, Without::default()).0.read();
    let doubts = |n: usize| -> Vec<Option<Doubt>> {
        let class = &classes[n];
        let t = read
            .types
            .iter()
            .find(|t| t.name.as_ref() == Some(&class.name))
            .unwrap();
        let members = t.members.iter().filter(|m| !m.part);
        members.map(|m| m.doubt).collect()
    };
    assert_eq!(doubts(outside).last(), Some(&Some(Doubt::Outside)));
    assert_eq!(doubts(shared)[1..3], [Some(Doubt::Shared); 2]);
    assert!(doubts(order).contains(&Some(Doubt::Order)));
}

/// A call of `target` that keeps the stack in order: `sub rsp,0x28; ...; call; add rsp,0x28; ret`.
fn calling(p: &mut Program, before: &[u8], target: u32) -> u32 {
    let at = p.code.next(16);
    let mut code = vec![0x48, 0x83, 0xEC, 0x28];
    code.extend(before);
    code.push(0xE8);
    let next = at + code.len() as u32 + 4;
    code.extend(target.wrapping_sub(next).to_le_bytes());
    code.extend([0x48, 0x83, 0xC4, 0x28, 0xC3]);
    p.function(&code)
}

#[test]
fn a_row_beside_the_function_names_a_type() {
    let classes = classes(&mut Dice(3), 40);
    let without = Without {
        size: true,
        name: true,
        ..Without::default()
    };
    let (mut p, owners) = records(3, &classes, without);
    let build = p.function(&[0x33, 0xC0, 0xC3]);
    let make_room = p.function(&[0x33, 0xC0, 0xC3, 0x90]);
    let mut rows = Vec::new();
    for (class, &owner) in classes.iter().zip(&owners) {
        let at = p.code.next(16) + 4;
        let lea = [
            &[0x48, 0x8D, 0x0D][..],
            &owner.wrapping_sub(at + 7).to_le_bytes(),
        ]
        .concat();
        let make = calling(&mut p, &lea, build);
        let size = [&[0xBA][..], &class.size.to_le_bytes()].concat();
        let size = calling(&mut p, &size, make_room);
        let name = p.tables.text(&class.name);
        rows.extend(
            [
                pointer(make),
                pointer(size),
                pointer(name),
                7_u64.to_le_bytes(),
            ]
            .concat(),
        );
    }
    p.data.put(8, &rows);
    let read = p.read();
    // A record that holds nothing but the list says too little about one with a field or two.
    let told = |t: &&ProgramType| t.name.is_some() && t.size.is_some();
    let named = read.types.iter().filter(told).count();
    assert!(
        named >= 25 && named + 1 >= read.types.len(),
        "{named} of {}",
        read.types.len()
    );
    let (found, sure) = right(&classes, &read);
    assert!(found * 100 >= all(&classes) * 85, "{found}");
    assert!(sure * 100 >= found * 90, "{sure} of {found}");
}

/// Rows of equal size: name, kind, place, flags and a note, with a row of zeros at the end.
#[test]
fn rows_of_equal_size_are_read_as_leads() {
    let dice = &mut Dice(9);
    let mut p = Program::new();
    let mut lists = Vec::new();
    for class in classes(dice, 40) {
        let mut rows = Vec::new();
        for f in &class.fields {
            rows.extend(pointer(p.tables.text(&f.name)));
            rows.extend(
                [[0, 19, 6, 14, 16][f.kind], 0_u32, f.offset, 0]
                    .map(u32::to_le_bytes)
                    .concat(),
            );
            rows.extend(((f.kind % 2) as u64).to_le_bytes());
            rows.extend(pointer(p.tables.text("says what it is")));
        }
        rows.extend([0; 40]);
        let at = p.data.put(16, &rows);
        lists.push((at, class));
    }
    // Something points at each table, as the record of its type does.
    for (at, _) in &lists {
        p.tables.put(8, &pointer(*at));
    }
    let read = p.read();
    let (mut found, mut astray) = (0, 0);
    for m in read
        .types
        .iter()
        .flat_map(|t| t.members.iter().map(move |m| (t.source, m)))
    {
        let (Source::Data(at), m) = m else {
            panic!("{m:?}")
        };
        // Tables of one row, one behind the other, can pass for one table of longer rows.
        let class = &lists.iter().rfind(|l| l.0 <= m.at).expect("a table").1;
        astray += usize::from(
            lists.iter().all(|l| l.0 != at) || lists.iter().any(|l| at < l.0 && l.0 <= m.at),
        );
        let field = class.fields.iter().find(|f| f.name == m.name).unwrap();
        assert_eq!((m.offset, m.grade), (Some(field.offset), Grade::Lead));
        found += 1;
    }
    let of: usize = lists.iter().map(|l| l.1.fields.len()).sum();
    assert!(
        found * 100 >= of * 80 && astray * 100 <= of * 5,
        "{found} of {of}, {astray} astray"
    );
}

/// Records in a row: type, list, length, function, size and name. Some describe a plain value.
/// They have one row, no length and no size, and the numbers of the record beside are not theirs.
#[test]
fn the_size_of_the_record_beside_is_not_taken() {
    let dice = &mut Dice(23);
    let mut p = Program::new();
    let mut sizes = HashMap::new();
    let mut records = Vec::new();
    let row = |p: &mut Program, name: &str, place: u32| {
        let name = p.tables.text(name);
        [
            u64::from(place).to_le_bytes(),
            pointer(name),
            pointer(p.tables.rva),
        ]
        .concat()
    };
    for (n, class) in classes(dice, 90).into_iter().enumerate() {
        if class.fields.len() < 2 {
            continue;
        }
        let (mut rows, mut plain) = (Vec::new(), Vec::new());
        if n % 4 == 0 {
            plain = row(&mut p, &format!("Plain{n}"), 0);
        }
        for f in &class.fields {
            rows.extend(row(&mut p, &f.name, f.offset));
        }
        // The one row stands right before the rows of the type beside.
        let at = p.data.put(8, &[plain.as_slice(), &rows].concat());
        let own = at + plain.len() as u32;
        let count = class.fields.len() as u32;
        if !plain.is_empty() {
            records.push((at, 0, 0, format!("Plain{n}")));
        }
        records.push((own, count, class.size, class.name.clone()));
        sizes.insert(class.name, class.size);
    }
    for (list, count, size, name) in records {
        let name = p.tables.text(&name);
        let record = p.data.put(
            8,
            &[
                1u64.to_le_bytes(),
                pointer(list),
                u64::from(count).to_le_bytes(),
                [0; 8],
                u64::from(size).to_le_bytes(),
                pointer(name),
            ]
            .concat(),
        );
        p.tables.put(8, &pointer(record));
    }
    let read = p.read();
    let named = || {
        read.types
            .iter()
            .filter_map(|t| Some((t.name.as_ref()?, t)))
    };
    for (name, t) in named() {
        assert_eq!(t.size, sizes.get(name).copied(), "{name}");
    }
    let sized = named().filter(|(_, t)| t.size.is_some()).count();
    assert!(3 * sized >= 2 * sizes.len(), "{sized} of {}", sizes.len());
}

/// Rows with a description before or behind the name, and tables of the same shape that give
/// choices of a value, which can be below zero, in place of a field.
#[test]
fn descriptions_and_choices_are_no_fields() {
    for first in [true, false] {
        let dice = &mut Dice(21);
        let mut p = Program::new();
        let mut fields = HashMap::new();
        for (n, class) in classes(dice, 60).into_iter().enumerate() {
            let mut rows = Vec::new();
            let choice = n % 3 == 0;
            for f in &class.fields {
                let name = if choice {
                    format!("pick_{}", f.name)
                } else {
                    f.name.clone()
                };
                let about = pointer(p.tables.text(&format!("set the {name} of it")));
                let name = pointer(p.tables.text(&name));
                rows.extend(if first { about } else { name });
                rows.extend(if first { name } else { about });
                let number = if choice {
                    u32::MAX - f.offset
                } else {
                    f.offset
                };
                let kind = if choice {
                    7
                } else {
                    [0, 19, 6, 14, 16][f.kind]
                };
                rows.extend([number, kind].map(u32::to_le_bytes).concat());
                if !choice {
                    fields.insert(f.name.clone(), f.offset);
                }
            }
            rows.extend([0; 24]);
            let at = p.data.put(16, &rows);
            p.tables.put(8, &pointer(at));
        }
        let read = p.read();
        let members: Vec<&Member> = read.types.iter().flat_map(|t| &t.members).collect();
        for m in &members {
            assert!(!m.name.contains(' '), "{m:?}");
            assert!(!m.name.starts_with("pick_") || m.offset.is_none(), "{m:?}");
        }
        let right = members
            .iter()
            .filter(|m| m.offset.is_some() && m.offset == fields.get(&m.name).copied());
        assert!(right.count() * 100 >= fields.len() * 80, "{first}");
    }
}

fn fnv(text: &str) -> u64 {
    text.bytes().fold(0xCBF2_9CE4_8422_2325, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x100_0000_01B3)
    })
}

/// Code that hands over one field after the other. `hashed` hands over the hash of the name,
/// and a second text beside it.
fn from_code(seed: u64, classes: &[Class], hashed: bool, sizes: bool) -> Program {
    let dice = &mut Dice(seed);
    let mut p = Program::new();
    // Which register takes what: the type, the name and the place.
    let mut registers = [0_usize, 1, 2, 3];
    dice.shuffle(&mut registers);
    let lea = [
        [0x48, 0x8D, 0x0D],
        [0x48, 0x8D, 0x15],
        [0x4C, 0x8D, 0x05],
        [0x4C, 0x8D, 0x0D],
    ];
    let load = lea.map(|[a, _, c]| [a, 0x8B, c]);
    let number: [&[u8]; 4] = [&[0xB9], &[0xBA], &[0x41, 0xB8], &[0x41, 0xB9]];
    let long = [[0x48, 0xB9], [0x48, 0xBA], [0x49, 0xB8], [0x49, 0xB9]];
    let hand_over = p.function(&[0x48, 0x89, 0x11, 0xC3]);
    let make_known = p.function(&[0x89, 0x51, 0x10, 0x33, 0xC0, 0xC3]);
    let nothing = p.function(&[0xC3]);
    let records: Vec<u32> = classes.iter().map(|_| p.data.put(16, &[0; 0x40])).collect();
    let globals: Vec<u32> = classes.iter().map(|_| p.data.put(8, &[0; 8])).collect();
    for (n, class) in classes.iter().enumerate() {
        // The record: its name, its size, its global and its parent's.
        let name = p.tables.text(&class.name);
        let at = p.code.next(16);
        let mut code = vec![0x48, 0x83, 0xEC, 0x28];
        let near = |code: &mut Vec<u8>, op: &[u8], to: u32| {
            code.extend(op);
            let next = at + code.len() as u32 + 4;
            code.extend(to.wrapping_sub(next).to_le_bytes());
        };
        near(&mut code, &lea[0], records[n]);
        if sizes {
            code.push(0xBA);
            code.extend(class.size.to_le_bytes());
        }
        near(&mut code, &lea[2], name);
        near(&mut code, &[0xE8], if sizes { make_known } else { nothing });
        near(&mut code, &[0x48, 0x8D, 0x05], records[n]);
        near(&mut code, &[0x48, 0x89, 0x05], globals[n]);
        if let Some(parent) = class.parent {
            near(&mut code, &[0x48, 0x8B, 0x0D], globals[parent]);
            code.extend([0x48, 0x89, 0x48, 0x18]);
        }
        code.extend([0x48, 0x83, 0xC4, 0x28, 0xC3]);
        p.function(&code);
        // The fields.
        let texts: Vec<(u32, u32)> = class
            .fields
            .iter()
            .map(|f| {
                (
                    p.tables.text(&f.name),
                    p.tables.text(&format!("m_{}", f.name)),
                )
            })
            .collect();
        let at = p.code.next(16);
        let near = |code: &mut Vec<u8>, op: &[u8], to: u32| {
            code.extend(op);
            let next = at + code.len() as u32 + 4;
            code.extend(to.wrapping_sub(next).to_le_bytes());
        };
        let mut code = vec![0x48, 0x83, 0xEC, 0x28];
        for (f, &(name, other)) in class.fields.iter().zip(&texts) {
            near(&mut code, &load[registers[0]], globals[n]);
            code.extend(number[registers[2]]);
            code.extend(f.offset.to_le_bytes());
            if hashed {
                near(&mut code, &lea[registers[3]], other);
                code.extend(long[registers[1]]);
                code.extend(fnv(&f.name).to_le_bytes());
            } else {
                near(&mut code, &lea[registers[1]], name);
            }
            near(&mut code, &[0xE8], hand_over);
        }
        code.extend([0x48, 0x83, 0xC4, 0x28, 0xC3]);
        p.function(&code);
    }
    p
}

#[test]
fn fields_that_code_hands_over_are_read() {
    let (mut found, mut sure, mut of, mut parents) = (0, 0, 0, 0);
    for seed in 1..=24 {
        let classes = classes(&mut Dice(seed), 30);
        let read = from_code(seed, &classes, seed % 2 == 0, true).read();
        let (a, b) = right(&classes, &read);
        (found, sure, of) = (found + a, sure + b, of + all(&classes));
        for t in &read.types {
            let class = classes
                .iter()
                .find(|c| Some(&c.name) == t.name.as_ref())
                .unwrap();
            assert_eq!(t.size, Some(class.size));
            assert_eq!(
                t.parent.as_ref(),
                class.parent.map(|p| &classes[p].name),
                "{seed}"
            );
            parents += usize::from(t.parent.is_some());
        }
    }
    assert_eq!((found, sure), (of, of));
    assert!(parents > 100);
}

#[test]
fn a_hashed_name_keeps_the_text_beside_it() {
    let classes = classes(&mut Dice(2), 30);
    let read = from_code(2, &classes, true, true).read();
    let members = read.types.iter().flat_map(|t| &t.members);
    for m in members {
        let texts = std::iter::once(&m.name).chain(&m.other_names);
        let mut texts: Vec<&str> = texts.map(|t| t.trim_start_matches("m_")).collect();
        assert_eq!(texts.len(), 2, "{m:?}");
        texts.dedup();
        assert_eq!(texts.len(), 1, "{m:?}");
    }
}

#[test]
fn numbers_that_rise_are_no_places_without_a_size() {
    // As with line numbers: a text and a higher number in each call, and nothing else.
    let classes = classes(&mut Dice(4), 30);
    let read = from_code(4, &classes, false, false).read();
    assert_eq!(read.types, []);
}

#[test]
fn a_program_without_lists_gives_nothing() {
    let dice = &mut Dice(1);
    let mut p = Program::new();
    for n in 0..200 {
        let name = p.tables.text(&format!("{}{n}", FIRST[dice.roll(8)]));
        let code = p.function(&[0x33, 0xC0, 0xC3]);
        // A text, code or a number with nothing in common with its neighbours.
        match dice.roll(3) {
            0 => p.data.put(8, &pointer(name)),
            1 => p.data.put(8, &pointer(code)),
            _ => p.data.put(8, &(dice.roll(1 << 30) as u64).to_le_bytes()),
        };
    }
    assert_eq!(p.read(), ProgramTypes::default());
    let empty = PeBuilder::new()
        .section(".text", SCN_CODE, vec![0xC3])
        .build_file();
    let empty = PeImage::from_file_bytes(&empty).unwrap();
    assert_eq!(read(&empty, &|_| {}), ProgramTypes::default());
}

#[test]
fn choices_and_functions_are_told_from_places() {
    let mut p = Program::new();
    let (mut choices, mut functions) = (Vec::new(), Vec::new());
    for n in 0..40_u32 {
        let name = p.tables.text(&format!("CHOICE_{n}"));
        choices.extend([pointer(name), u64::from(n).to_le_bytes()].concat());
        let name = p.tables.text(&format!("doThing{n}"));
        let code = p.function(&[0xB8, n as u8, 0, 0, 0, 0xC3]);
        functions.extend([pointer(name), pointer(code), [0; 8]].concat());
    }
    let choices = p.tables.put(64, &choices);
    p.data.put(8, &pointer(choices));
    p.data.put(64, &functions);
    let file = p.file();
    let image = PeImage::from_file_bytes(&file).unwrap();
    let read = read(&image, &|_| {});
    assert_eq!(read.types, []);
    assert_eq!(read.values.len(), 1);
    assert_eq!(read.values[0].values[7], ("CHOICE_7".to_owned(), 7));
    assert_eq!(read.functions.len(), 40);
    assert!(read.functions.iter().any(|f| f.name == "doThing9"));
    // The catalog has them once, whoever found them first.
    let catalog = crate::catalog::harvest(&image);
    let entries = catalog.registries.iter().flat_map(|r| &r.entries);
    assert_eq!(entries.count(), 40);
}

#[test]
fn a_short_table_of_functions_counts_when_something_points_to_it() {
    for pointed in [true, false] {
        let mut p = Program::new();
        let mut tables = Vec::new();
        for table in 0..6_u32 {
            let mut rows = Vec::new();
            for n in 0..5 {
                let name = p.tables.text(&format!("doThing{table}Of{n}"));
                let code = p.function(&[0xB8, n, table as u8, 0, 0, 0xC3]);
                rows.extend([pointer(name), pointer(code), [1; 8]].concat());
            }
            rows.extend([0; 24]);
            tables.push(rows);
        }
        for rows in tables {
            let at = p.data.put(64, &rows);
            if pointed {
                p.tables.put(8, &pointer(at));
            }
        }
        let file = p.file();
        let image = PeImage::from_file_bytes(&file).unwrap();
        assert_eq!(read_tables(&image).functions.len(), 30);
        let catalog = crate::catalog::harvest(&image);
        let entries = catalog.registries.iter().map(|r| r.entries.len());
        assert_eq!(entries.sum::<usize>(), if pointed { 30 } else { 0 });
    }
}

/// Each row names a field and the function that reads its kind.
#[test]
fn a_function_that_many_rows_share_has_none_of_their_names() {
    let dice = &mut Dice(4);
    let mut p = Program::new();
    let readers: Vec<u32> = (0..6)
        .map(|n| p.function(&[0xB8, n, 0, 0, 0, 0xC3]))
        .collect();
    let mut tables = Vec::new();
    for _ in 0..12 {
        let mut rows = Vec::new();
        for n in 0..4 {
            let name = p
                .tables
                .text(&format!("{}{}{n}", FIRST[dice.roll(8)], SECOND[n]));
            rows.extend(
                [
                    pointer(name),
                    pointer(readers[(dice.roll(3) + n) % 6]),
                    [1; 8],
                ]
                .concat(),
            );
        }
        rows.extend([0; 24]);
        tables.push(rows);
    }
    for rows in tables {
        let at = p.data.put(64, &rows);
        p.tables.put(8, &pointer(at));
    }
    let file = p.file();
    let image = PeImage::from_file_bytes(&file).unwrap();
    assert_eq!(read_tables(&image).functions, []);
}
