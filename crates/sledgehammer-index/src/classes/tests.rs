//! Small programs, assembled here, for the rules of the class pass.

use std::collections::{BTreeMap, BTreeSet};

use iced_x86::code_asm::*;
use iced_x86::{Code, Instruction, MemoryOperand, Register};
use sledgehammer_scan::testing::{
    section_rva, PeBuilder, DEFAULT_IMAGE_BASE as BASE, SCN_CODE, SCN_DATA, SCN_RDATA,
};
use sledgehammer_scan::PeImage;

use super::tables::Tables;
use super::{
    ClassReport, Classes, Grade, Holds, MemberReport, MemberUsers, Naming, Question, GNU_MARK,
};
use crate::type_list::{self, Member, ProgramType, ProgramTypes, Source};

const TEXT: u32 = section_rva(0);
const RDATA: u32 = section_rva(1);
const DATA: u32 = section_rva(2);
const PDATA: u32 = section_rva(3);
/// Where the unwind data of functions with a clean-up table stands.
const UNWIND: u32 = RDATA + 0x1000;

/// Where function `n` starts.
fn f(n: u32) -> u32 {
    TEXT + 0x100 * n
}

/// Where table `n` of virtual functions stands.
fn table(n: u32) -> u32 {
    RDATA + 0x40 * n
}

fn call(a: &mut CodeAssembler, n: u32) {
    a.call(BASE + u64::from(f(n))).unwrap();
}

/// `lea register, [rip + ...]`.
fn address(a: &mut CodeAssembler, register: Register, rva: u32) {
    let place = MemoryOperand::with_base_displ(Register::RIP, (BASE + u64::from(rva)) as i64);
    let lea = Instruction::with2(Code::Lea_r64_m, register, place).unwrap();
    a.add_instruction(lea).unwrap();
}

/// Stores table `n` at the start of the object in `rcx`.
fn set_table(a: &mut CodeAssembler, n: u32) {
    address(a, Register::RAX, table(n));
    a.mov(qword_ptr(rcx), rax).unwrap();
}

struct Game {
    code: BTreeMap<u32, Vec<u8>>,
    rdata: Vec<u8>,
    unwind: BTreeMap<u32, u32>,
}

impl Game {
    fn new() -> Self {
        Game {
            code: BTreeMap::new(),
            rdata: vec![0; 0x2000],
            unwind: BTreeMap::new(),
        }
    }

    fn function(&mut self, n: u32, body: impl FnOnce(&mut CodeAssembler)) {
        let mut a = CodeAssembler::new(64).unwrap();
        body(&mut a);
        let bytes = a.assemble(BASE + u64::from(f(n))).unwrap();
        assert!(bytes.len() < 0x100);
        self.code.insert(n, bytes);
    }

    fn table(&mut self, n: u32, functions: &[u32]) {
        for (k, &function) in functions.iter().enumerate() {
            let pointer = BASE + u64::from(f(function));
            self.put(table(n) + 8 * k as u32, &pointer.to_le_bytes());
        }
    }

    fn put(&mut self, rva: u32, bytes: &[u8]) {
        let at = (rva - RDATA) as usize;
        self.rdata[at..at + bytes.len()].copy_from_slice(bytes);
    }

    fn file(&self) -> Vec<u8> {
        let mut text = vec![0xCC; 0x100 * (*self.code.keys().last().unwrap() as usize + 1)];
        let mut pdata = Vec::new();
        for (&n, bytes) in &self.code {
            let at = 0x100 * n as usize;
            text[at..at + bytes.len()].copy_from_slice(bytes);
            // Plain unwind data, unless the function has its own.
            let unwind = self.unwind.get(&n).copied().unwrap_or(UNWIND - 0x10);
            for word in [f(n), f(n) + bytes.len() as u32, unwind] {
                pdata.extend_from_slice(&word.to_le_bytes());
            }
        }
        let mut rdata = self.rdata.clone();
        rdata[(UNWIND - 0x10 - RDATA) as usize] = 1;
        PeBuilder::new()
            .section(".text", SCN_CODE, text)
            .section(".rdata", SCN_RDATA, rdata)
            .section(".data", SCN_DATA, vec![0; 0x100])
            .data_directory(3, PDATA, pdata.len() as u32)
            .section(".pdata", SCN_RDATA, pdata)
            .build_file()
    }

    fn classes(&self) -> Classes {
        Classes::find(&PeImage::from_file_bytes(&self.file()).unwrap()).unwrap()
    }
}

/// What is claimed about a use of the member by function `n`.
fn user(answer: &MemberUsers, n: u32) -> Option<(Grade, &'static str)> {
    let function = format!("0x{:X}", f(n));
    let user = answer.users.iter().find(|u| u.function == function)?;
    Some((user.grade, user.why))
}

fn ask(classes: &Classes, n: u32, offset: i64) -> MemberUsers {
    let function = f(n);
    classes
        .member(&Question::Member { function, offset })
        .unwrap()
}

fn class(classes: &Classes, n: u32) -> ClassReport {
    let label = format!("vtable 0x{:X}", table(n));
    let mut all = classes.report().classes.into_iter();
    all.find(|c| c.class == label).unwrap()
}

fn member(class: &ClassReport, offset: &str) -> Option<MemberReport> {
    class.members.iter().find(|m| m.offset == offset).cloned()
}

/// A class with constructor 0 and the virtual functions 1 and 2, which both use offset 0x48.
fn one_class() -> Game {
    let mut game = Game::new();
    game.function(0, |a| {
        set_table(a, 0);
        a.mov(dword_ptr(rcx + 0x48), 100).unwrap();
        a.ret().unwrap();
    });
    game.function(1, |a| {
        a.mov(eax, dword_ptr(rcx + 0x48)).unwrap();
        a.add(eax, dword_ptr(rcx + 0x50)).unwrap();
        a.ret().unwrap();
    });
    game.function(2, |a| {
        a.sub(dword_ptr(rcx + 0x48), edx).unwrap();
        a.mov(byte_ptr(rcx + 0x58), 1).unwrap();
        a.ret().unwrap();
    });
    game.table(0, &[1, 2]);
    game
}

#[test]
fn functions_of_one_class_use_the_same_member() {
    let answer = ask(&one_class().classes(), 1, 0x48);
    let owner = answer.owner.as_ref().unwrap();
    assert_eq!(owner.class, format!("vtable 0x{:X}", table(0)));
    assert_eq!(owner.grade, Grade::Sure);
    assert_eq!((answer.offset.as_str(), answer.width), ("0x48", 4));
    let sure = Some((Grade::Sure, "both functions belong to the class"));
    assert_eq!((user(&answer, 0), user(&answer, 2)), (sure, sure));
    assert_eq!(answer.users.len(), 2);
    // Those that write come first, and each says what it does.
    let ways: Vec<_> = answer.users.iter().map(|u| (u.reads, u.writes)).collect();
    assert_eq!(ways, [(false, true), (true, true)]);
    let around: Vec<_> = answer.around.iter().map(|m| m.offset.as_str()).collect();
    assert_eq!(around, ["0x48", "0x50", "0x58"]);
}

#[test]
fn the_instructions_that_use_a_member_are_told() {
    let sites = one_class().classes().member_sites(table(0), 0x48);
    let functions: BTreeSet<u32> = sites.iter().map(|s| s.function).collect();
    assert_eq!(functions, [f(0), f(1), f(2)].into());
    assert!(sites
        .iter()
        .all(|s| s.grade == Grade::Sure && s.certain && s.at >= s.function));
    assert!(sites.iter().all(|s| s.width == 4));
    assert_eq!(one_class().classes().member_sites(table(0), 0x4c), []);
}

#[test]
fn two_functions_of_the_class_may_read_it_in_different_ways() {
    let mut game = one_class();
    // Half of what function 1 reads at 0x50.
    game.function(2, |a| {
        a.mov(edx, dword_ptr(rcx + 0x48)).unwrap();
        a.mov(ax, word_ptr(rcx + 0x50)).unwrap();
        a.ret().unwrap();
    });
    let answer = ask(&game.classes(), 1, 0x48);
    let why = "both functions belong to the class, but use it in different ways";
    assert_eq!(user(&answer, 2), Some((Grade::Likely, why)));
}

#[test]
fn a_watchpoint_names_the_instruction_or_the_next_one() {
    let classes = one_class().classes();
    let first = classes.member(&Question::At(f(1))).unwrap();
    // `mov eax, [rcx+48h]` has three bytes, and the next instruction uses another member.
    assert_eq!(first.offset, "0x48");
    assert_eq!(
        classes.member(&Question::At(f(1) + 3)).unwrap().offset,
        "0x50"
    );
    // The instruction after the last use uses nothing itself.
    assert_eq!(
        classes.member(&Question::At(f(1) + 6)).unwrap().offset,
        "0x50"
    );
    let error = classes.member(&Question::At(f(1) + 1)).unwrap_err();
    assert!(error.starts_with("no instruction at 0x1101"), "{error}");
}

#[test]
fn a_question_that_fits_nothing_says_what_there_is() {
    let classes = one_class().classes();
    let ask = |function, offset| classes.member(&Question::Member { function, offset });
    let error = ask(f(1), 0x4C).unwrap_err();
    assert!(error.ends_with("It uses 0x48, 0x50"), "{error}");
    let error = ask(f(1) + 4, 0x48).unwrap_err();
    assert!(error.starts_with("no function starts at"), "{error}");
}

#[test]
fn a_function_in_the_tables_of_two_classes_proves_nothing() {
    let mut game = one_class();
    // A class of its own that shares function 1.
    game.function(3, |a| {
        set_table(a, 1);
        a.ret().unwrap();
    });
    game.function(4, |a| {
        a.mov(rax, qword_ptr(rcx + 0x30)).unwrap();
        a.ret().unwrap();
    });
    game.table(1, &[1, 4]);
    let answer = ask(&game.classes(), 1, 0x48);
    assert!(answer.users.iter().all(|u| u.grade != Grade::Sure));
    assert!(answer.owner.is_none_or(|o| o.grade != Grade::Sure));
}

#[test]
fn a_function_that_only_two_children_share_is_not_surely_the_parents() {
    let mut game = one_class();
    for (n, own) in [(3, 1), (4, 2)] {
        game.function(n, |a| {
            set_table(a, 0);
            set_table(a, own);
            a.ret().unwrap();
        });
        game.table(own, &[1, 2, 5]);
    }
    game.function(5, |a| {
        a.mov(eax, dword_ptr(rcx + 0x50)).unwrap();
        a.ret().unwrap();
    });
    let parent = class(&game.classes(), 0);
    let function = format!("0x{:X}", f(5));
    let claim = parent.arguments.iter().find(|a| a.function == function);
    assert_eq!(
        claim.map(|c| (c.grade, c.or_relative)),
        Some((Grade::Likely, true))
    );
    // Function 1 reads the member too. The list counts it, and shows this one as a lead.
    let used = member(&parent, "0x50").unwrap();
    let user = used.users.iter().find(|u| u.function == function).unwrap();
    assert_eq!(
        (used.users.len(), used.readers, user.grade),
        (2, 1, Grade::Lead)
    );
}

/// Function 0 hands its object to functions 1 to 4. The body of each reads it.
fn hands_on(second: fn(&mut CodeAssembler), third: fn(&mut CodeAssembler)) -> Classes {
    let mut game = Game::new();
    game.function(0, |a| {
        a.push(rbx).unwrap();
        a.sub(rsp, 0x20).unwrap();
        a.mov(rbx, rcx).unwrap();
        for n in 1..=4 {
            a.mov(rcx, rbx).unwrap();
            call(a, n);
        }
        a.add(rsp, 0x20).unwrap();
        a.pop(rbx).unwrap();
        a.ret().unwrap();
    });
    let same = |a: &mut CodeAssembler| {
        a.mov(rax, qword_ptr(rcx + 0x28)).unwrap();
        a.ret().unwrap();
    };
    game.function(1, same);
    game.function(2, second);
    game.function(3, third);
    game.function(4, same);
    game.classes()
}

#[test]
fn the_same_object_leads_from_function_to_function() {
    let other = |a: &mut CodeAssembler| {
        a.mov(eax, dword_ptr(rcx + 0x38)).unwrap();
        a.ret().unwrap();
    };
    let answer = ask(&hands_on(other, other), 1, 0x28);
    let sure = Some((Grade::Sure, "the same object is handed to it"));
    assert_eq!(user(&answer, 4), sure);
    assert_eq!(user(&answer, 2), None);
}

#[test]
fn code_that_sorts_objects_by_kind_is_no_proof() {
    let whole = |a: &mut CodeAssembler| {
        a.mov(eax, dword_ptr(rcx + 0x28)).unwrap();
        a.ret().unwrap();
    };
    let decimal = |a: &mut CodeAssembler| {
        a.movss(xmm0, dword_ptr(rcx + 0x28)).unwrap();
        a.ret().unwrap();
    };
    let answer = ask(&hands_on(whole, decimal), 1, 0x28);
    assert_eq!(user(&answer, 4).unwrap().0, Grade::Lead);
}

#[test]
fn one_function_alone_does_not_show_how_large_an_object_is() {
    let far = |a: &mut CodeAssembler| {
        set_table(a, 0);
        a.mov(dword_ptr(rcx + 0x48), 1).unwrap();
        a.mov(dword_ptr(rcx + 0x200), 1).unwrap();
        a.ret().unwrap();
    };
    let mut game = one_class();
    game.function(0, far);
    let found = class(&game.classes(), 0);
    assert_eq!(member(&found, "0x48").unwrap().grade, Grade::Sure);
    assert_eq!(member(&found, "0x200").unwrap().grade, Grade::Likely);
    // A second function of the class goes as far.
    game.function(2, |a| {
        a.mov(dword_ptr(rcx + 0x208), 1).unwrap();
        a.ret().unwrap();
    });
    let found = class(&game.classes(), 0);
    assert_eq!(member(&found, "0x200").unwrap().grade, Grade::Sure);
}

#[test]
fn a_class_that_may_be_a_relative_says_so() {
    let mut game = one_class();
    // A class derived from the first: another function 4 in place of 1, and a new one.
    game.function(3, |a| {
        a.push(rbx).unwrap();
        a.sub(rsp, 0x20).unwrap();
        a.mov(rbx, rcx).unwrap();
        call(a, 0);
        address(a, Register::RAX, table(1));
        a.mov(qword_ptr(rbx), rax).unwrap();
        a.mov(rax, rbx).unwrap();
        a.add(rsp, 0x20).unwrap();
        a.pop(rbx).unwrap();
        a.ret().unwrap();
    });
    for (n, offset) in [(4, 0x60), (5, 0x68)] {
        game.function(n, |a| {
            a.mov(eax, dword_ptr(rcx + offset)).unwrap();
            a.ret().unwrap();
        });
    }
    game.table(1, &[4, 2, 5]);
    let classes = game.classes();
    let (parent, child) = (class(&classes, 0), class(&classes, 1));
    assert_eq!(child.derives_from.as_deref(), Some(parent.class.as_str()));
    let relative = |class: &ClassReport, n: u32| {
        let function = format!("0x{:X}", f(n));
        let claim = class.arguments.iter().find(|a| a.function == function);
        claim.map(|c| (c.argument, c.grade, c.or_relative))
    };
    // Constructors, and a function that replaces one of the parent, are of this class.
    assert_eq!(relative(&parent, 0), Some((1, Grade::Sure, false)));
    assert_eq!(relative(&child, 3), Some((1, Grade::Sure, false)));
    assert_eq!(relative(&child, 4), Some((1, Grade::Sure, false)));
    // One that is new here may come from a class in between that has no table.
    assert_eq!(relative(&child, 5), Some((1, Grade::Sure, true)));
    assert_eq!(relative(&parent, 2), Some((1, Grade::Sure, true)));
}

#[test]
fn a_number_that_is_only_copied_can_still_be_decimal() {
    let mut game = one_class();
    game.function(2, |a| {
        a.movss(dword_ptr(rcx + 0x48), xmm1).unwrap();
        a.ret().unwrap();
    });
    let found = class(&game.classes(), 0);
    assert_eq!(member(&found, "0x48").unwrap().holds, Some(Holds::Decimal));
    assert_eq!(member(&found, "0x50").unwrap().holds, Some(Holds::Whole));
}

#[test]
fn an_instruction_with_many_indexes_reads_no_single_member() {
    let mut game = one_class();
    game.function(2, |a| {
        a.vpgatherdd(ymm0.k1(), dword_ptr(rcx + ymm1 * 4 + 0x40))
            .unwrap();
        a.vgatherqpd(xmm3.k1(), qword_ptr(rcx + xmm4 * 8 + 0x60))
            .unwrap();
        a.ret().unwrap();
    });
    let found = class(&game.classes(), 0);
    let members: Vec<_> = found.members.iter().map(|m| m.offset.as_str()).collect();
    assert_eq!(members, ["0x48", "0x50"]);
}

/// `movsd` names two instructions: a move of a decimal number, and this one, which copies
/// memory and moves its pointers on.
#[test]
fn a_pointer_that_a_copy_moved_no_longer_points_to_the_object() {
    let mut game = one_class();
    game.function(2, |a| {
        a.mov(rdi, rcx).unwrap();
        a.mov(ecx, 4).unwrap();
        a.rep().movsd().unwrap();
        a.mov(eax, dword_ptr(rdi + 0x70)).unwrap();
        a.ret().unwrap();
    });
    let found = class(&game.classes(), 0);
    let members: Vec<_> = found.members.iter().map(|m| m.offset.as_str()).collect();
    assert_eq!(members, ["0x48", "0x50"]);
}

/// A constructor whose clean-up table says that function 8 destroys what stands at 0x58. The
/// table is in the format of compilers before 2019, or in the packed one.
fn with_cleanup(reuses_slot: bool, packed: bool) -> Game {
    let mut game = one_class();
    game.function(0, |a| {
        a.mov(qword_ptr(rsp + 8), rcx).unwrap();
        a.sub(rsp, 0x28).unwrap();
        if reuses_slot {
            a.mov(qword_ptr(rsp + 0x30), rdx).unwrap();
        }
        set_table(a, 0);
        a.mov(qword_ptr(rcx + 0x60), 0).unwrap();
        a.add(rsp, 0x28).unwrap();
        a.ret().unwrap();
    });
    // The clean-up function gets the frame in the second argument.
    game.function(7, |a| {
        a.mov(rcx, qword_ptr(rdx + 0x30)).unwrap();
        a.add(rcx, 0x58).unwrap();
        a.jmp(BASE + u64::from(f(8))).unwrap();
    });
    game.function(8, |a| {
        a.mov(rax, qword_ptr(rcx + 8)).unwrap();
        a.mov(qword_ptr(rcx + 8), 0).unwrap();
        a.ret().unwrap();
    });
    game.function(9, |a| a.ret().unwrap());
    // One code: 0x28 bytes of frame. Then the handler and its table.
    game.put(UNWIND, &[1 | 1 << 3, 4, 1, 0, 4, 4 << 4 | 2, 0, 0]);
    let (info, map) = (UNWIND + 0x40, UNWIND + 0x80);
    game.put(UNWIND + 8, &f(9).to_le_bytes());
    game.put(UNWIND + 12, &info.to_le_bytes());
    game.unwind.insert(0, UNWIND);
    if packed {
        // The packed format has no mark and is only known by many tables of that shape.
        for n in 10..16 {
            game.function(n, |a| a.ret().unwrap());
            game.unwind.insert(n, UNWIND);
        }
        game.put(info, &[1 << 3]);
        game.put(info + 1, &map.to_le_bytes());
        game.put(info + 5, &map.to_le_bytes());
        // One entry, of the kind that names a function. Small numbers are stored doubled.
        game.put(map, &[1 << 1, 3 << 1]);
        game.put(map + 2, &f(7).to_le_bytes());
    } else {
        for (n, word) in (0..).zip([0x1993_0522, 1, map]) {
            game.put(info + 4 * n, &u32::to_le_bytes(word));
        }
        game.put(map, &(-1i32).to_le_bytes());
        game.put(map + 4, &f(7).to_le_bytes());
    }
    game
}

#[test]
fn exception_tables_name_the_destructor_of_a_member() {
    for packed in [false, true] {
        let found = class(&with_cleanup(false, packed).classes(), 0);
        let member = member(&found, "0x58").unwrap();
        assert_eq!(member.destroyed_by, Some(format!("0x{:X}", f(8))));
        assert_eq!(member.grade, Grade::Sure);
    }
}

#[test]
fn a_reused_slot_makes_the_exception_table_worthless() {
    for packed in [false, true] {
        let found = class(&with_cleanup(true, packed).classes(), 0);
        assert!(found.members.iter().all(|m| m.destroyed_by.is_none()));
    }
}

#[test]
fn programs_that_do_not_suit_the_method_are_refused_or_marked() {
    let mut game = one_class();
    let notes = game.classes().report().notes;
    assert!(notes
        .iter()
        .any(|n| n.contains("no mark of Microsoft's linker")));
    assert!(notes.iter().any(|n| n.contains("only 3 functions")));
    game.put(RDATA + 0x800, GNU_MARK);
    let file = game.file();
    let error = Classes::find(&PeImage::from_file_bytes(&file).unwrap()).unwrap_err();
    assert!(error.contains("GCC or MinGW"), "{error}");
}

#[test]
fn a_program_without_classes_gets_groups_and_a_note() {
    let plain = |a: &mut CodeAssembler| {
        a.mov(eax, dword_ptr(rcx + 0x38)).unwrap();
        a.ret().unwrap();
    };
    let report = hands_on(plain, plain).report();
    assert!(report.notes.iter().any(|n| n.contains("no class tables")));
    assert!(report.classes.iter().all(|c| c.grade == Grade::Lead));
}

#[test]
fn two_runs_give_the_same_report() {
    let game = with_cleanup(false, false);
    assert_eq!(game.classes().report(), game.classes().report());
}

#[test]
fn a_global_leads_from_function_to_function() {
    let mut game = Game::new();
    for n in 0..2 {
        game.function(n, |a| {
            let place = MemoryOperand::with_base_displ(
                Register::RIP,
                (BASE + u64::from(DATA) + 0x20) as i64,
            );
            let load = Instruction::with2(Code::Mov_r64_rm64, Register::RAX, place).unwrap();
            a.add_instruction(load).unwrap();
            a.inc(dword_ptr(rax + 0x48)).unwrap();
            a.ret().unwrap();
        });
    }
    let answer = ask(&game.classes(), 0, 0x48);
    let sure = Some((Grade::Sure, "it takes its object from the same global"));
    assert_eq!(user(&answer, 1), sure);
}

/// A second class with table 1, and function 3, which stores the tables of both. It has no
/// result, so it can be a destructor that nothing names.
fn two_classes(second: &[u32]) -> Classes {
    let mut game = one_class();
    game.function(3, |a| {
        set_table(a, 1);
        a.mov(dword_ptr(rcx + 0x60), 0).unwrap();
        set_table(a, 0);
        a.xor(eax, eax).unwrap();
        a.ret().unwrap();
    });
    for (n, offset) in [(4, 0x60), (5, 0x68)] {
        game.function(n, |a| {
            a.mov(eax, dword_ptr(rcx + offset)).unwrap();
            a.ret().unwrap();
        });
    }
    game.table(1, second);
    game.classes()
}

#[test]
fn two_tables_without_a_direction_make_no_parent() {
    let classes = two_classes(&[4, 2]);
    assert_eq!(class(&classes, 0).derives_from, None);
    assert_eq!(class(&classes, 1).derives_from, None);
}

#[test]
fn the_class_with_more_virtual_functions_is_the_derived_one() {
    let classes = two_classes(&[4, 2, 5]);
    let (first, second) = (class(&classes, 0), class(&classes, 1));
    assert_eq!(first.derives_from, None);
    assert_eq!(second.derives_from, Some(first.class));
}

#[test]
fn a_class_is_not_smaller_than_the_one_above_it() {
    let mut tables = Tables::default();
    tables.parent = BTreeMap::from([(1, 9), (2, 9), (3, 9)]);
    tables.sizes = BTreeMap::from([(1, 0x40), (2, 0x20), (9, 0x30)]);
    tables.drop_smaller_parents();
    // Nothing is known about the size of the last one.
    assert_eq!(tables.parent, BTreeMap::from([(1, 9), (3, 9)]));
}

/// A type of the program's own list, whose record stands at the start of the data.
fn hero(size: u32, source: Source) -> ProgramTypes {
    let member = |name: &str, offset, grade| Member {
        name: name.into(),
        other_names: Vec::new(),
        offset: Some(offset),
        bit: None,
        kind: None,
        grade,
        doubt: None,
        part: false,
        at: RDATA + 0x800,
    };
    ProgramTypes {
        types: vec![ProgramType {
            name: Some("Hero".into()),
            parent: None,
            parent_record: None,
            size: Some(size),
            members: vec![
                member("health", 0x48, type_list::Grade::Sure),
                member("shield", 0x50, type_list::Grade::Lead),
                member("unused", 0x60, type_list::Grade::Sure),
            ],
            record: Some(DATA + 0x40),
            source,
        }],
        ..ProgramTypes::default()
    }
}

fn named(game: &Game, list: &ProgramTypes) -> (Classes, Naming) {
    let file = game.file();
    let image = PeImage::from_file_bytes(&file).unwrap();
    let mut classes = Classes::find(&image).unwrap();
    let naming = classes.name_by(&image, list);
    (classes, naming)
}

/// Function 6 enters the type: it takes up its name and function 5, which makes an object.
fn entered_with_a_maker() -> Game {
    let mut game = one_class();
    game.function(5, |a| {
        a.mov(rcx, rdx).unwrap();
        call(a, 0);
        a.nop().unwrap();
        a.ret().unwrap();
    });
    game.put(RDATA + 0x900, b"Hero\0");
    game.function(6, |a| {
        address(a, Register::RCX, RDATA + 0x900);
        address(a, Register::RDX, f(5));
        call(a, 7);
        a.nop().unwrap();
        a.ret().unwrap();
    });
    game.function(7, |a| {
        a.ret().unwrap();
    });
    game
}

#[test]
fn a_member_can_be_asked_for_by_its_name() {
    let list = hero(0x70, Source::Data(RDATA + 0x800));
    let (classes, naming) = named(&entered_with_a_maker(), &list);
    assert_eq!((naming.classes, naming.members, naming.made), (1, 2, 1));
    let answer = classes
        .member(&Question::Named("Hero.health".into()))
        .unwrap();
    assert_eq!(answer.name.as_deref(), Some("health"));
    assert_eq!(answer.owner.unwrap().name.as_deref(), Some("Hero"));
    let users: Vec<_> = answer.users.iter().map(|u| u.function.clone()).collect();
    assert_eq!(users.len(), 3, "{users:?}");
    assert!(answer.users.iter().all(|u| u.grade == Grade::Sure));
    // A place that is only a lead gives no name.
    let ask = |name: &str| classes.member(&Question::Named(name.into()));
    let error = ask("Hero.shield").unwrap_err();
    assert!(error.ends_with("It has health, unused"), "{error}");
    let error = ask("Hero.unused").unwrap_err();
    assert!(error.contains("offset 0x60 of vtable"), "{error}");
    assert!(ask("Villain.health").unwrap_err().contains("'Villain'"));
    assert!(ask("health").unwrap_err().contains("Type.member"));
    let class = class(&classes, 0);
    assert_eq!(class.name.as_deref(), Some("Hero"));
    assert_eq!(
        member(&class, "0x48").unwrap().name.as_deref(),
        Some("health")
    );
    assert_eq!(member(&class, "0x60").unwrap().readers, 0);
}

#[test]
fn an_object_that_stands_for_a_type_makes_objects_of_it() {
    // Function 6 fills the record: table 1 holds the function that makes objects.
    let mut game = entered_with_a_maker();
    game.table(1, &[5, 8]);
    game.function(6, |a| {
        address(a, Register::RAX, table(1));
        address(a, Register::RCX, DATA + 0x40);
        a.mov(qword_ptr(rcx), rax).unwrap();
        a.ret().unwrap();
    });
    game.function(8, |a| {
        a.mov(eax, 1).unwrap();
        a.ret().unwrap();
    });
    let list = hero(0x70, Source::Code(f(6)));
    let (classes, naming) = named(&game, &list);
    assert_eq!((naming.classes, naming.made), (1, 1), "{naming:?}");
    assert_eq!(class(&classes, 0).name.as_deref(), Some("Hero"));
}

#[test]
fn a_virtual_function_tells_the_type_of_its_objects() {
    let mut game = one_class();
    game.function(9, |a| {
        address(a, Register::RAX, DATA + 0x40);
        a.ret().unwrap();
    });
    game.table(0, &[1, 2, 9]);
    let list = hero(0x70, Source::Data(RDATA + 0x800));
    let (classes, naming) = named(&game, &list);
    assert_eq!((naming.classes, naming.told), (1, 1), "{naming:?}");
    assert_eq!(class(&classes, 0).name.as_deref(), Some("Hero"));
}

#[test]
fn a_type_of_another_size_gives_no_name() {
    // The virtual function 9 frees the object and says that it has 0x70 bytes.
    let sized = |size| {
        let mut game = entered_with_a_maker();
        let free = |a: &mut CodeAssembler, n: u32| {
            a.push(rbx).unwrap();
            a.sub(rsp, 0x20).unwrap();
            a.mov(rbx, rcx).unwrap();
            set_table(a, n);
            a.mov(edx, 0x70).unwrap();
            a.mov(rcx, rbx).unwrap();
            call(a, 10);
            a.add(rsp, 0x20).unwrap();
            a.pop(rbx).unwrap();
            a.ret().unwrap();
        };
        game.function(10, |a| {
            a.ret().unwrap();
        });
        game.table(0, &[1, 2, 9]);
        game.function(9, |a| free(a, 0));
        for n in 0..5 {
            game.function(11 + n, |a| free(a, 2 + n));
            game.table(2 + n, &[11 + n]);
        }
        named(&game, &hero(size, Source::Data(RDATA + 0x800))).1
    };
    let (right, wrong) = (sized(0x70), sized(0x80));
    assert_eq!((right.classes, right.same_size), (1, 1), "{right:?}");
    assert_eq!((wrong.classes, wrong.other_size), (0, 1), "{wrong:?}");
}

#[test]
fn a_type_has_the_members_of_the_ones_above_it() {
    let mut game = one_class();
    for (n, record) in [(9, 0x40), (10, 0x60)] {
        game.function(n, |a| {
            address(a, Register::RAX, DATA + record);
            a.ret().unwrap();
        });
    }
    game.table(0, &[1, 2, 9]);
    // Nothing in the code says that the second class derives from the first.
    game.function(3, |a| {
        set_table(a, 1);
        a.mov(dword_ptr(rcx + 0x78), 5).unwrap();
        a.ret().unwrap();
    });
    game.function(4, |a| {
        a.mov(eax, dword_ptr(rcx + 0x48)).unwrap();
        a.add(eax, dword_ptr(rcx + 0x78)).unwrap();
        a.ret().unwrap();
    });
    game.table(1, &[4, 10]);
    assert_eq!(class(&game.classes(), 1).derives_from, None);

    let mut list = hero(0x70, Source::Data(RDATA + 0x800));
    let mut boss = list.types[0].clone();
    boss.name = Some("Boss".into());
    (boss.parent, boss.size) = (Some("Hero".into()), Some(0x80));
    boss.record = Some(DATA + 0x60);
    boss.members.truncate(1);
    (boss.members[0].name, boss.members[0].offset) = ("rage".into(), Some(0x78));
    list.types.push(boss);
    let (classes, naming) = named(&game, &list);
    assert_eq!((naming.classes, naming.new_parent), (2, 1), "{naming:?}");
    let above = class(&classes, 1).derives_from.unwrap();
    assert!(above.ends_with("(Hero)"), "{above}");
    // The function of the child uses the parent's member, whoever is asked for.
    for name in ["Hero.health", "Boss.health"] {
        let answer = classes.member(&Question::Named(name.into())).unwrap();
        let users: Vec<_> = answer.users.iter().map(|u| u.function.clone()).collect();
        assert_eq!(answer.name.as_deref(), Some("health"));
        assert!(users.contains(&format!("0x{:X}", f(1))), "{users:?}");
        assert!(users.contains(&format!("0x{:X}", f(4))), "{users:?}");
    }
    let answer = classes.member(&Question::Named("Boss.rage".into()));
    assert_eq!(answer.unwrap().offset, "0x78");
}
