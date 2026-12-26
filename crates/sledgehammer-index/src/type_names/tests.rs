//! A small program made on the spot, with a list of types like the one of a large engine.

use sledgehammer_scan::testing::{
    section_rva, PeBuilder, DEFAULT_IMAGE_BASE, SCN_CODE, SCN_DATA, SCN_RDATA,
};

use super::*;

/// Types in the program.
const TYPES: usize = 20;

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

    fn next(&mut self) -> u32 {
        let length = self.bytes.len().next_multiple_of(16);
        self.bytes.resize(length, 0);
        self.rva + length as u32
    }

    fn put(&mut self, bytes: &[u8]) -> u32 {
        let at = self.next();
        self.bytes.extend_from_slice(bytes);
        at
    }

    fn text(&mut self, text: &str) -> u32 {
        self.put(&[text.as_bytes(), &[0]].concat())
    }
}

fn pointer(rva: u32) -> [u8; 8] {
    (DEFAULT_IMAGE_BASE + u64::from(rva)).to_le_bytes()
}

/// A piece of machine code, or an address relative to the end of the piece.
enum Op<'a> {
    Code(&'a [u8]),
    To(&'a [u8], u32),
}
use Op::{Code, To};

const CALL: &[u8] = &[0xE8];
const LEA_RAX: &[u8] = &[0x48, 0x8D, 0x05];
const LEA_RCX: &[u8] = &[0x48, 0x8D, 0x0D];
const LEA_RDX: &[u8] = &[0x48, 0x8D, 0x15];
const LEA_R8: &[u8] = &[0x4C, 0x8D, 0x05];
const ENTER: &[u8] = &[0x53, 0x48, 0x81, 0xEC, 0x80, 0, 0, 0];
const LEAVE: &[u8] = &[0x48, 0x81, 0xC4, 0x80, 0, 0, 0, 0x5B, 0xC3];
/// `mov rbx, rax`
const KEEP: &[u8] = &[0x48, 0x8B, 0xD8];
/// `mov rcx, rbx`
const KEPT: &[u8] = &[0x48, 0x8B, 0xCB];

struct Game {
    code: Sheet,
    tables: Sheet,
    data: Sheet,
    /// The class table of the records themselves.
    record_table: u32,
}

impl Game {
    fn new() -> Self {
        let mut game = Game {
            code: Sheet::new(0),
            tables: Sheet::new(1),
            data: Sheet::new(2),
            record_table: 0,
        };
        let nothing = game.function(&[Code(&[0xC3])]);
        game.record_table = game.tables.put(&pointer(nothing));
        game
    }

    fn function(&mut self, ops: &[Op<'_>]) -> u32 {
        let at = self.code.next();
        let mut code = Vec::new();
        for op in ops {
            match op {
                Code(bytes) => code.extend_from_slice(bytes),
                To(bytes, to) => {
                    code.extend_from_slice(bytes);
                    let next = at + code.len() as u32 + 4;
                    code.extend(to.wrapping_sub(next).to_le_bytes());
                }
            }
        }
        self.code.put(&code);
        self.data.put(&pointer(at));
        at
    }

    fn record(&mut self, name: &str) -> u32 {
        let head = [pointer(self.record_table), [0; 8]].concat();
        self.data.put(&[&head, name.as_bytes(), &[0]].concat())
    }

    /// The class table of a class with this name.
    fn class(&mut self, name: &str, functions: &[u32]) -> u32 {
        let record = self.record(name);
        let at = self.tables.next();
        let locator: Vec<u8> = [1, 0, 0, record, 0, at]
            .iter()
            .flat_map(|n: &u32| n.to_le_bytes())
            .collect();
        self.tables.put(&locator);
        self.tables.put(&[0; 8]);
        self.tables.bytes.extend(pointer(at));
        let table = self.tables.rva + self.tables.bytes.len() as u32;
        for f in functions {
            self.tables.bytes.extend(pointer(*f));
        }
        table
    }

    /// The table of functions that run first, and the code that runs them.
    fn run_first(&mut self, functions: &[u32]) {
        let list: Vec<u8> = functions.iter().flat_map(|f| pointer(*f)).collect();
        let from = self.tables.put(&list);
        let nothing = self.function(&[Code(&[0xC3])]);
        self.function(&[
            Code(ENTER),
            To(LEA_RDX, from + list.len() as u32),
            To(LEA_RCX, from),
            To(CALL, nothing),
            Code(LEAVE),
        ]);
    }

    fn read(self, lists: &[Values]) -> TypeNames {
        let file = PeBuilder::new()
            .section(".text", SCN_CODE, self.code.bytes)
            .section(".rdata", SCN_RDATA, self.tables.bytes)
            .section(".data", SCN_DATA, self.data.bytes)
            .build_file();
        read(&PeImage::from_file_bytes(&file).unwrap(), lists, &|_| {})
    }
}

/// The name on the list, which differs from the one in the source code.
fn short(n: usize) -> String {
    format!("Thing{n}")
}

/// `mov dword ptr [rbx + at], number`
fn set(at: u8, number: u32) -> Vec<u8> {
    [&[0xC7, 0x43, at][..], &number.to_le_bytes()].concat()
}

/// A program with a list of types. Each type has a function that builds it, a float that small
/// functions read and write, and a member with a name. Gives the functions that build.
fn engine(hash_loop: bool) -> (Game, Vec<u32>) {
    let mut g = Game::new();
    // Each has a body of its own, as the real ones do.
    let mut helper = |n: u8| g.function(&[Code(&[0xB0, n, 0xC3])]);
    let [list, add, make, make_known, allocate, describe, add_member] =
        [1, 2, 3, 4, 5, 6, 7].map(&mut helper);
    let float = helper(8);
    let (mut builders, mut first) = (Vec::new(), Vec::new());
    for n in 0..TYPES {
        let global = g.data.put(&[0; 16]);
        let gives = g.function(&[To(LEA_RAX, global), Code(&[0xC3])]);
        let name = g.tables.text(&short(n));
        let mut ops = vec![Code(ENTER)];
        if hash_loop {
            ops.extend([
                Code(&[0x48, 0xB9]),
                Code(&[0x25, 0x23, 0x22, 0x84, 0xE4, 0x9C, 0xF2, 0xCB]),
                To(LEA_R8, name),
                Code(&[0xB0, b'T']),
                Code(&[0x49, 0xB9, 0xB3, 1, 0, 0, 0, 1, 0, 0]),
                Code(&[0x48, 0x0F, 0xBE, 0xC0]), // movsx rax, al
                Code(&[0x4D, 0x8D, 0x40, 1]),
                Code(&[0x48, 0x33, 0xC8]),
                Code(&[0x41, 0x0F, 0xB6, 0]), // movzx eax, byte ptr [r8]
                Code(&[0x49, 0x0F, 0xAF, 0xC9]),
                Code(&[0x84, 0xC0]),
                Code(&[0x75, 0xEA]), // back to the movsx
                Code(&[0x48, 0x89, 0x4C, 0x24, 0x40]),
            ]);
        }
        ops.extend([
            To(CALL, list),
            Code(KEEP),
            To(CALL, gives),
            Code(&[0x4C, 0x8B, 0xC8]), // mov r9, rax
            Code(&[0xC6, 0x44, 0x24, 0x20, 0]),
            Code(&[0x4C, 0x8D, 0x44, 0x24, 0x40]),
            Code(KEPT),
            To(LEA_RDX, name),
            To(CALL, add),
            Code(LEAVE),
        ]);
        first.push(g.function(&ops));

        let made = g.class(
            &format!(
                ".?AV?$_Func_impl_no_alloc@V<lambda_1>@?1???0?$Creator@VSource{n}@game@@@engine@@\
                 QEAA@_N@Z@PEAXPEBX@std@@"
            ),
            &[list],
        );
        let member = g.tables.text(&format!("member{n}"));
        let offset = set(0x40, 0x20 + 8 * n as u32);
        builders.push(g.function(&[
            Code(ENTER),
            To(CALL, gives),
            Code(KEEP),
            To(LEA_RAX, made),
            Code(&[0x48, 0x89, 0x44, 0x24, 0x30]),
            Code(&[0x48, 0x8D, 0x4C, 0x24, 0x30]),
            To(CALL, make),
            Code(&[0x48, 0x8B, 0xD0]), // mov rdx, rax
            Code(KEPT),
            To(CALL, make_known),
            // The member.
            Code(&[0xB9, 0x48, 0, 0, 0]),
            To(CALL, allocate),
            Code(KEEP),
            To(CALL, float),
            Code(&[0x4C, 0x8B, 0xC0]), // mov r8, rax
            To(LEA_RCX, member),
            Code(&[0x48, 0x89, 0x4C, 0x24, 0x50]),
            Code(&[0x48, 0x8D, 0x54, 0x24, 0x50]), // lea rdx, [rsp + 50h]
            Code(KEPT),
            To(CALL, describe),
            Code(&offset),
            Code(&set(0x28, 0)),
            Code(&[0x48, 0x8B, 0xD3]), // mov rdx, rbx
            To(CALL, add_member),
            Code(LEAVE),
        ]));
        // `lea rax, [rdx + 18h]; ret` and `mov eax, [r8]; mov [rdx + 18h], eax; ret`
        let get = g.function(&[Code(&[0x48, 0x8D, 0x42, 0x18, 0xC3])]);
        let put = g.function(&[Code(&[0x41, 0x8B, 0, 0x89, 0x42, 0x18, 0xC3])]);
        let object = |k| format!("V<lambda_{k}>@?1???0Creates@game@@QEAA@XZ@");
        for (k, types, code) in [
            (1, format!("AEBMAEAVSource{n}@3@"), get),
            (2, format!("XAEAVSource{n}@3@AEBM"), put),
        ] {
            let name = format!(".?AV?$_Func_impl_no_alloc@{}{types}@std@@", object(k));
            g.class(&name, &[list, list, code]);
        }
    }
    first.extend(&builders);
    // Choices, one of them with a negative number and one with a short name.
    let add_value = helper_of(&mut g);
    for n in 0..TYPES {
        let global = g.data.put(&[0; 16]);
        let gives = g.function(&[To(LEA_RAX, global), Code(&[0xC3])]);
        let name = g.tables.text(&format!("Choice{n}"));
        first.push(g.function(&[
            Code(ENTER),
            To(CALL, list),
            Code(KEEP),
            To(CALL, gives),
            Code(&[0x4C, 0x8B, 0xC8]),
            Code(KEPT),
            To(LEA_RDX, name),
            To(CALL, add),
            Code(LEAVE),
        ]));
        let mut ops = vec![Code(ENTER), To(CALL, gives), Code(KEEP)];
        for (text, number) in [
            ("X", &[0x33, 0xD2][..]),
            ("None", &[0xBA, 0xFF, 0xFF, 0xFF, 0xFF]),
        ] {
            ops.extend([
                To(LEA_R8, g.tables.text(text)),
                Code(number),
                Code(KEPT),
                To(CALL, add_value),
            ]);
        }
        ops.extend([
            To(LEA_R8, g.tables.text("Far")),
            Code(&[0x48, 0xC7, 0xC2, 0xFE, 0xFF, 0xFF, 0xFF]), // mov rdx, -2
            Code(KEPT),
            To(CALL, add_value),
            To(LEA_R8, g.tables.text("Last")),
            Code(&[0xBA, 0xFD, 0xFF, 0xFF, 0xFF]), // mov edx, 0FFFFFFFDh
            Code(KEPT),
            To(CALL, add_value),
            Code(LEAVE),
        ]);
        first.push(g.function(&ops));
    }
    g.run_first(&first);
    (g, builders)
}

fn helper_of(g: &mut Game) -> u32 {
    g.function(&[Code(&[0xB0, 9, 0xC3])])
}

#[test]
fn the_list_of_an_engine_is_read() {
    for hash_loop in [false, true] {
        let (mut g, builders) = engine(hash_loop);
        g.record("1234      ");
        let numbers = vec![("Easy".to_owned(), 0), ("Hard".to_owned(), 1)];
        let list = Values {
            name: None,
            values: numbers,
            source: Source::Code(builders[3]),
        };
        let found = g.read(&[list]);
        assert_eq!(found.nameless, 1);
        assert_eq!(found.registered.len(), 2 * TYPES, "{hash_loop}");
        let mine = |name: &str| name.starts_with("Thing");
        for r in found.registered.iter().filter(|r| mine(&r.name)) {
            let number = r.name.strip_prefix("Thing").unwrap();
            assert_eq!(r.type_name, Some(format!("game::Source{number}")));
        }
        assert_eq!(found.choices.len(), TYPES + 1);
        for c in &found.choices {
            let name = c.name.as_deref().unwrap();
            let values: Vec<(&str, i64)> = c.values.iter().map(|v| (&*v.0, v.1)).collect();
            if mine(name) {
                assert_eq!(name, "Thing3");
                assert_eq!(values, [("Easy", 0), ("Hard", 1)]);
            } else {
                assert!(name.starts_with("Choice"));
                assert_eq!(values, [("X", 0), ("None", -1), ("Far", -2), ("Last", -3)]);
            }
        }
        // Named only inside other names.
        let source = found.types.iter().find(|t| t.name == "game::Source7");
        assert!(source.is_some_and(|t| !t.record && t.tag == Tag::Class));
        assert_eq!(found.members.len(), 2 * TYPES);
        for m in &found.members {
            let number: u32 = m
                .class
                .strip_prefix("game::Source")
                .unwrap()
                .parse()
                .unwrap();
            if let Some(name) = &m.name {
                assert_eq!(*name, format!("member{number}"));
                assert_eq!(m.offset, 0x20 + 8 * number);
                assert!(m.reads.is_empty() && m.writes.is_empty());
            } else {
                assert_eq!((m.offset, m.of.as_deref()), (0x18, Some("float")));
                assert_eq!((m.reads.len(), m.writes.len()), (1, 1));
            }
        }
    }
}

/// Reads one function that a `std::function` with these types would call.
fn small(types: &str, code: &[u8]) -> TypeNames {
    let mut g = Game::new();
    let nothing = g.function(&[Code(&[0xC3])]);
    let function = g.function(&[Code(code)]);
    let object = "V<lambda_1>@?1??load@Player@game@@QEAAXXZ@";
    let name = format!(".?AV?$_Func_impl_no_alloc@{object}{types}@std@@");
    g.class(&name, &[nothing, nothing, function]);
    g.read(&[])
}

#[test]
fn small_functions_tell_members() {
    for (types, code, wanted) in [
        // movss xmm0, [rdx + 18h]
        (
            "MAEBVPlayer@4@",
            &[0xF3, 0x0F, 0x10, 0x42, 0x18, 0xC3][..],
            Some(("float", false)),
        ),
        // mov rax, [rdx]; mov eax, [rax + 18h]: the function gets a pointer.
        (
            "HPEAVPlayer@4@",
            &[0x48, 0x8B, 0x02, 0x8B, 0x40, 0x18, 0xC3],
            Some(("int", false)),
        ),
        // movups xmm0, [r8 + 18h]; mov rax, rdx; movups [rdx], xmm0: a large result.
        (
            "UPlace@4@AEBVPlayer@4@",
            &[
                0x41, 0x0F, 0x10, 0x40, 0x18, 0x48, 0x8B, 0xC2, 0x0F, 0x11, 0x02, 0xC3,
            ],
            Some(("game::Place", false)),
        ),
        // mov al, [r8]; mov [rdx + 18h], al
        (
            "XAEAVPlayer@4@_N",
            &[0x41, 0x8A, 0, 0x88, 0x42, 0x18, 0xC3],
            Some(("bool", true)),
        ),
        // Eight bytes are no float.
        ("MAEBVPlayer@4@", &[0x48, 0x8B, 0x42, 0x18, 0xC3], None),
        // Two members.
        (
            "MAEBVPlayer@4@",
            &[
                0xF3, 0x0F, 0x10, 0x42, 0x18, 0xF3, 0x0F, 0x58, 0x42, 0x20, 0xC3,
            ],
            None,
        ),
        // The object is a number.
        ("MAEBM", &[0xF3, 0x0F, 0x10, 0x42, 0x18, 0xC3], None),
    ] {
        let found = small(types, code);
        let Some((of, writes)) = wanted else {
            assert_eq!(found.members, [], "{types}");
            // It is still known where the function comes from.
            assert_eq!(found.methods[0].method, "game::Player::load");
            continue;
        };
        let [m] = found.members.as_slice() else {
            panic!("{types}: {:?}", found.members);
        };
        assert_eq!((m.class.as_str(), m.offset), ("game::Player", 0x18));
        assert_eq!((m.of.as_deref(), !m.writes.is_empty()), (Some(of), writes));
        assert_eq!(found.methods, []);
    }
}

#[test]
fn a_function_that_two_methods_share_belongs_to_none() {
    let mut g = Game::new();
    let nothing = g.function(&[Code(&[0xC3])]);
    for method in ["load", "save"] {
        g.class(
            &format!(
                ".?AV?$_Func_impl_no_alloc@V<lambda_1>@?1??{method}@Player@game@@QEAAXXZ@X$$V@std@@"
            ),
            &[nothing, nothing, nothing],
        );
    }
    assert_eq!(g.read(&[]).methods, []);
}

#[test]
fn calls_that_only_look_like_a_list_are_none() {
    // One function gives nearly all objects; nothing runs first; there are two texts.
    for (shared, runs_first, second) in [
        (true, true, false),
        (false, false, false),
        (false, true, true),
    ] {
        let mut g = Game::new();
        g.record(".?AVPlayer@@");
        let add = g.function(&[Code(&[0xB0, 1, 0xC3])]);
        let mut first = Vec::new();
        for n in 0..TYPES {
            let own = g.function(&[Code(&[0xB0, n as u8, 0xC3])]);
            let gives = if shared && n > 4 { add } else { own };
            let name = g.tables.text(&short(n));
            let mut ops = vec![
                Code(ENTER),
                To(CALL, gives),
                Code(&[0x4C, 0x8B, 0xC8]),
                To(LEA_RDX, name),
            ];
            if second {
                ops.push(To(LEA_RCX, g.tables.text("about")));
            }
            ops.extend([To(CALL, add), Code(LEAVE)]);
            first.push(g.function(&ops));
        }
        if runs_first {
            g.run_first(&first);
        }
        let found = g.read(&[]);
        assert_eq!(found.types.len(), 1);
        assert_eq!(found.registered, [], "{shared} {runs_first} {second}");
    }
}

#[test]
fn scrambled_code_does_not_cut_functions() {
    let mut g = Game::new();
    let nothing = g.function(&[Code(&[0xC3])]);
    // `lea rax, [rdx + 18h]; ret`, and random bytes that hold a jump to its second half.
    let get = g.function(&[Code(&[0x48, 0x8D, 0x42, 0x18, 0xC3])]);
    let (one, two) = ([0x57; 40], [0x5E; 60]);
    let random = g.function(&[Code(&one), To(&[0xE9], get + 2), Code(&two)]);
    let end = random + 105;
    let unwind = g.tables.put(&[1, 0, 0, 0]);
    let entry = [random, end, unwind].map(u32::to_le_bytes).concat();
    let directory = g.tables.put(&entry);
    let name =
        ".?AV?$_Func_impl_no_alloc@V<lambda_1>@?1??load@Player@game@@QEAAXXZ@AEBMAEAVPlayer@4@@std@@";
    g.class(name, &[nothing, nothing, get]);
    let file = PeBuilder::new()
        .section(".text", SCN_CODE, g.code.bytes)
        .section(".rdata", SCN_RDATA, g.tables.bytes)
        .section(".data", SCN_DATA, g.data.bytes)
        .data_directory(3, directory, 12)
        .build_file();
    let image = PeImage::from_file_bytes(&file).unwrap();
    let found = read(&image, &[], &|_| {});
    assert_eq!(found.members.len(), 1, "{found:?}");
    // The random function is known, and nothing is read from it.
    let facts = values::collect(&Program::new(&image), true);
    let f = facts.iter().find(|f| f.start == random).unwrap();
    assert_eq!((f.size, f.accesses.len(), f.calls.len()), (0, 0, 0));
}

/// The size read of a function with odd bytes behind its return, among `others` ordinary ones.
fn odd_function(others: usize) -> u32 {
    let mut g = Game::new();
    let odd = g.function(&[Code(&[0x90, 0xC3]), Code(&[0x57; 78])]);
    let mut starts = vec![odd];
    starts.extend((0..others).map(|_| g.function(&[Code(&[0; 79]), Code(&[0xC3])])));
    let unwind = g.tables.put(&[1, 0, 0, 0]);
    let entries: Vec<u8> = starts
        .iter()
        .flat_map(|&s| [s, s + 80, unwind].map(u32::to_le_bytes).concat())
        .collect();
    let directory = g.tables.put(&entries);
    let file = PeBuilder::new()
        .section(".text", SCN_CODE, g.code.bytes)
        .section(".rdata", SCN_RDATA, g.tables.bytes)
        .section(".data", SCN_DATA, g.data.bytes)
        .data_directory(3, directory, entries.len() as u32)
        .build_file();
    let image = PeImage::from_file_bytes(&file).unwrap();
    let facts = values::collect(&Program::new(&image), false);
    facts.iter().find(|f| f.start == odd).unwrap().size
}

#[test]
fn a_few_odd_functions_do_not_make_a_program_scrambled() {
    assert_eq!(odd_function(10), 0);
    assert_eq!(odd_function(200), 2);
}

#[test]
fn a_bound_lambda_tells_its_function() {
    let mut g = Game::new();
    let nothing = g.function(&[Code(&[0xC3])]);
    let lambda = "V<lambda_1>@?1??load@Player@game@@QEAAXXZ@";
    g.class(
        &format!(
            ".?AV?$_Func_impl_no_alloc@V?$_Binder@U_Unforced@std@@AEA{lambda}@std@@X$$V@std@@"
        ),
        &[nothing, nothing, nothing],
    );
    let found = g.read(&[]);
    assert_eq!(found.methods[0].method, "game::Player::load");
}
