use sledgehammer_scan::pe::PeImage;
use sledgehammer_scan::rva::Rva;
use sledgehammer_scan::testing::{
    section_rva, source_files_game, SourceFiles, SourceFilesGame, FUNCTIONS_PER_FILE,
};

use super::cards::{sort_key, Contents};
use super::{find, Joined, LinkKind, Pieces, Refusal, Trust};
use crate::callgraph::CallGraph;
use crate::catalog::harvest;
use crate::naming::{rule_names, Description, Evidence, NameBook, NameRecord};

fn game(layout: SourceFiles) -> SourceFilesGame {
    source_files_game(layout)
}

fn cut(file: &[u8]) -> Result<Pieces, Refusal> {
    let image = PeImage::from_file_bytes(file).unwrap();
    find(&image, &harvest(&image), &CallGraph::build(&image))
}

fn contents(file: &[u8]) -> (Contents, NameBook) {
    let image = PeImage::from_file_bytes(file).unwrap();
    let catalog = harvest(&image);
    let contents = Contents::new(&image, &catalog, &CallGraph::build(&image)).unwrap();
    (contents, rule_names(&catalog, &"a".repeat(64)).unwrap())
}

fn call(book: &mut NameBook, rva: u32, name: &str) {
    book.offer(NameRecord {
        rva: Rva(rva),
        name: name.into(),
        evidence: Evidence::AiProposed,
        confidence: 0.9,
        notes: Vec::new(),
        signature: None,
        alias: None,
    });
}

#[test]
fn a_program_is_cut_where_its_source_files_end() {
    let game = game(SourceFiles::default());
    let pieces = cut(&game.file).unwrap();
    assert_eq!(pieces.linked, LinkKind::Plain);
    assert_eq!(pieces.functions.len(), game.f.len());
    let starts: Vec<usize> = pieces.pieces.iter().map(|p| p.functions.start).collect();
    let files: Vec<usize> = (0..100).map(|file| file * FUNCTIONS_PER_FILE).collect();
    assert_eq!(starts, files);
    // Every core lies in one file, and there are some.
    let one_file = |c: &std::ops::Range<usize>| {
        c.start / FUNCTIONS_PER_FILE == (c.end - 1) / FUNCTIONS_PER_FILE
    };
    assert!(pieces.cores.iter().all(one_file));
    assert!(pieces
        .cores
        .iter()
        .any(|c| c.len() > FUNCTIONS_PER_FILE / 2));
    assert_eq!(pieces.holding(Rva(game.f[40] + 9)), Some(3));
    assert_eq!(pieces.holding(Rva(game.f[40] + 25)), None);
}

#[test]
fn only_the_linkers_own_groups_make_a_border_sure() {
    let game = game(SourceFiles::default());
    let pieces = cut(&game.file).unwrap().pieces;
    let sure = |p: &super::Piece| p.border == Trust::Sure;
    assert!(sure(&pieces[0]) && sure(&pieces[99]));
    assert!(!pieces[1..99].iter().any(sure));
    // Two of three kinds of evidence are strong in this game.
    let likely = pieces.iter().filter(|p| p.border == Trust::Likely);
    assert_eq!(likely.count(), 98);
    assert!(pieces[99].handlers);
    assert!(!pieces[..99].iter().any(|p| p.handlers));
}

#[test]
fn no_border_is_likely_where_source_files_were_joined() {
    let joined = |joined| {
        let layout = SourceFiles {
            joined,
            ..SourceFiles::default()
        };
        cut(&game(layout).file).unwrap()
    };
    let (alone, together) = (joined(false), joined(true));
    assert_eq!((alone.joined, together.joined), (Joined::No, Joined::Yes));
    assert_eq!(alone.joined.warning(), None);
    let borders = |cut: &Pieces, trust| cut.pieces.iter().filter(|p| p.border == trust).count();
    assert_eq!(borders(&alone, Trust::Likely), 98);
    // The linker's own groups stay sure.
    assert_eq!(borders(&together, Trust::Likely), 0);
    assert_eq!(borders(&together, Trust::Guess), 98);
    assert_eq!(borders(&together, Trust::Sure), 2);
}

#[test]
fn programs_that_the_method_does_not_suit_are_refused() {
    let with = |layout| cut(&game(layout).file).unwrap_err();
    let usual = SourceFiles::default();
    assert_eq!(
        with(SourceFiles {
            stamp: false,
            ..usual
        }),
        Refusal::OtherLinker
    );
    // `PGU` stands backwards in the file.
    let linked = *b"\0UGP";
    assert_eq!(
        with(SourceFiles { linked, ..usual }),
        Refusal::ProfileGuided
    );
    let linked = *b"GCTL";
    assert_eq!(
        with(SourceFiles { linked, ..usual }),
        Refusal::TooSmall {
            functions: 1200,
            least: 5000
        }
    );
    assert_eq!(
        with(SourceFiles { files: 80, ..usual }),
        Refusal::TooSmall {
            functions: 960,
            least: 1000
        }
    );
    let in_order = false;
    assert_eq!(with(SourceFiles { in_order, ..usual }), Refusal::NoOrder);
    // Scrambled code.
    let mut file = game(usual).file;
    let code = 0x400..0x400 + 1200 * 0x24;
    file[code].iter_mut().for_each(|b| *b ^= 0x5A);
    assert_eq!(cut(&file), Err(Refusal::Unreadable));
    // A copy from memory.
    let file = game(usual).file;
    let image = PeImage::from_file_bytes(&file).unwrap();
    let (catalog, graph) = (harvest(&image), CallGraph::build(&image));
    let memory = [&file[..], &vec![0; 0x5_0000]].concat();
    let mapped = PeImage::from_mapped(&memory, 0x1_4000_0000).unwrap();
    assert_eq!(find(&mapped, &catalog, &graph), Err(Refusal::NotAFile));
}

#[test]
fn a_program_without_one_clear_border_is_refused() {
    let (guess, likely, sure) = (Trust::Guess, Trust::Likely, Trust::Sure);
    assert_eq!(super::any_clear(&[sure, guess, likely, guess]), Ok(()));
    let none = super::any_clear(&[sure, guess, guess, sure]);
    assert_eq!(none, Err(Refusal::NoBorder));
}

#[test]
fn a_piece_is_found_by_its_words() {
    let game = game(SourceFiles::default());
    let (contents, mut book) = contents(&game.file);
    // Both words are in piece 96, each in another text.
    assert_eq!(contents.select("TEXT 1161", false, &book), [96]);
    assert_eq!(contents.select("1161 file", false, &book), [96]);
    assert_eq!(contents.select("1161 nothing", false, &book), [0usize; 0]);
    call(&mut book, game.f[30], "Door::Open");
    assert_eq!(contents.select("door", false, &book), [2]);
    // The path of the source file says most, and what was asked for comes before it.
    let line = contents.line(5, "", &book);
    assert_eq!(line.texts[0], "src\\file 5.cpp");
    assert_eq!(contents.line(5, "61", &book).texts[0], "text 61");
    assert_eq!(contents.line(2, "", &book).names, ["Door::Open"]);
    assert_eq!(line.functions, FUNCTIONS_PER_FILE);
    assert!(
        line.to_string().starts_with("P5 12f 276b | \"src"),
        "{line}"
    );
}

#[test]
fn a_page_shows_all_functions_with_their_ties() {
    let game = game(SourceFiles::default());
    let image = PeImage::from_file_bytes(&game.file).unwrap();
    let (contents, mut book) = contents(&game.file);
    let description = Description {
        text: "opens something".into(),
        confidence: 0.5,
    };
    book.descriptions.insert(game.f[62], description);
    call(&mut book, game.f[61], "Door::Close");
    let page = contents.page(&image, 5, (0, 100), &book).unwrap();
    assert_eq!(page.functions.len(), FUNCTIONS_PER_FILE);
    let third = &page.functions[2];
    assert_eq!(third.rva, Rva(game.f[62]));
    assert_eq!(third.texts, ["text 62"]);
    assert_eq!(third.reads, [(0x10, 4)]);
    assert_eq!(third.calls[0].number, Some(2));
    assert_eq!(third.calls[0].name.as_deref(), Some("Door::Close"));
    assert_eq!(third.callers[0].number, Some(4));
    // Described, and still without a name.
    assert_eq!(third.name, None);
    let text = page.to_string();
    let line = text.lines().find(|l| l.starts_with("#3 ")).unwrap();
    assert!(line.contains("perhaps: opens something"), "{line}");
    assert!(line.contains("| <- #4 | -> #2 |"), "{line}");
    let neighbours: Vec<_> = page.neighbours.iter().map(|n| (n.piece, n.how)).collect();
    assert_eq!(neighbours, [(4, "before"), (6, "after")]);

    let rest = contents.page(&image, 5, (10, 1), &book).unwrap();
    assert_eq!(rest.functions[0].number, 11);
    assert!(rest.to_string().ends_with("and 1 more functions\n"));
    assert!(contents.page(&image, 100, (0, 1), &book).is_none());
}

#[test]
fn what_a_part_far_from_its_function_uses_counts_for_the_function() {
    let game = game(SourceFiles::default());
    let mut file = game.file.clone();
    let place = |rva: u32| {
        let image = PeImage::from_file_bytes(&game.file).unwrap();
        let section = image.section_for(u64::from(rva)).unwrap();
        (section.raw_offset + rva - section.virtual_address) as usize
    };
    // Function 500 becomes a part of function 62, by a chained unwind record in free space.
    let record = section_rva(1) + 1200 * 0x18 + 0x70;
    let (whole, part) = (62 * 12, 500 * 12);
    let rows = place(section_rva(3));
    let row = file[rows + whole..rows + whole + 12].to_vec();
    file[place(record)] = 0x21;
    file[place(record + 4)..place(record + 16)].copy_from_slice(&row);
    file[rows + part + 8..rows + part + 12].copy_from_slice(&record.to_le_bytes());

    let image = PeImage::from_file_bytes(&file).unwrap();
    let (contents, book) = contents(&file);
    let page = contents.page(&image, 5, (2, 1), &book).unwrap();
    assert_eq!(page.functions[0].texts, ["text 62", "text 500"]);
    let page = contents.page(&image, 41, (8, 1), &book).unwrap();
    assert_eq!(page.functions[0].part_of, Some(Rva(game.f[62])));
    assert!(page.functions[0].texts.is_empty());
}

#[test]
fn a_class_table_belongs_to_the_file_of_its_functions() {
    let game = game(SourceFiles {
        class_in: Some(5),
        ..SourceFiles::default()
    });
    let image = PeImage::from_file_bytes(&game.file).unwrap();
    let (contents, book) = contents(&game.file);
    let tables = |piece| contents.line(piece, "", &book).class_tables;
    assert_eq!((tables(4), tables(5), tables(6)), (0, 1, 0));
    let page = contents.page(&image, 5, (0, 100), &book).unwrap();
    let table = &page.class_tables[0];
    assert_eq!(table.here, [(0, 2), (1, 3), (2, 4), (3, 5)]);
    let installers: Vec<_> = table.installed_by.iter().map(|o| o.piece).collect();
    assert_eq!(installers, [5, 6]);
    assert_eq!(page.functions[0].writes, [(0, 8)]);
    assert_eq!(page.functions[3].slots, [(table.rva, 2)]);
    let text = page.to_string();
    let class = "4 slots: 0=#2 1=#3 2=#4 3=#5; installed by #1 P6";
    assert!(text.contains(class), "{text}");
}

#[test]
fn a_name_sorts_between_known_ones_of_the_same_file() {
    let game = game(SourceFiles::default());
    let image = PeImage::from_file_bytes(&game.file).unwrap();
    let (contents, mut book) = contents(&game.file);
    let core = contents.pieces().core_of(66);
    assert!(core.contains(&65) && core.contains(&68), "{core:?}");
    let hint = |book: &NameBook| {
        let page = contents.page(&image, 5, (7, 1), book).unwrap();
        page.functions[0].sorts_between.clone()
    };
    call(&mut book, game.f[65], "Door::Close");
    assert_eq!(hint(&book), None);
    call(&mut book, game.f[68], "Chest::Open");
    let between = ("Door::Close".to_owned(), "Chest::Open".to_owned());
    assert_eq!(hint(&book), Some(between));
    // Names that are not in order themselves prove nothing.
    call(&mut book, game.f[69], "Door::Aim");
    book.names.remove(&game.f[68]);
    assert_eq!(hint(&book), None);
}

#[test]
fn names_sort_by_method_and_constructors_come_first() {
    let sorted = [
        "Door::Door",
        "Door::~Door",
        "Close",
        "Chest::Close",
        "Door::Close",
        "game::Door::Close",
        "Open",
        "lower",
    ];
    let keys: Vec<_> = sorted.iter().map(|n| sort_key(n).unwrap()).collect();
    assert!(keys.is_sorted(), "{keys:?}");
    for unknown in [
        "Door::vf3",
        "Door::operator=",
        "List<int>::Add",
        "",
        "~Door",
    ] {
        assert_eq!(sort_key(unknown), None, "{unknown}");
    }
}
