//! Finds the SQLite library a game was built with, and its functions.
//!
//! SQLite is usually compiled into the game, without names. But it carries a list of
//! its own functions for loadable extensions (`sqlite3_api_routines` in the public
//! `sqlite3ext.h`), and that list only ever grows at its end: extensions built years ago
//! must keep working. So one find gives every function, on any build of any game, and
//! no signature is needed for any of them.
//!
//! The list proves itself. At fixed places it holds `sqlite3_libversion`, which returns
//! a text such as `3.45.1`, and `sqlite3_libversion_number`, which returns the same
//! version as a number. [`find_sqlite`] accepts a list only when the two agree.
//!
//! A library compiled with `SQLITE_OMIT_LOAD_EXTENSION` has no list. [`sqlite_sources`]
//! still tells that SQLite is there, and which version.

use crate::pe::PeImage;
use crate::Rva;

/// Place of `sqlite3_libversion` in the list.
const LIBVERSION: usize = 66;
/// Place of `sqlite3_libversion_number` in the list.
const LIBVERSION_NUMBER: usize = 67;
/// Most jumps followed from a list entry to the function's body.
const MAX_JUMPS: usize = 3;
/// Versions of SQLite 3, as `sqlite3_libversion_number` gives them.
const VERSIONS: std::ops::Range<u32> = 3_000_000..4_000_000;

/// The functions a framework needs to read a database, or to put its own rows in front
/// of it: name without `sqlite3_`, place in the list, and the first version whose list
/// is certain to be that long.
///
/// Places and versions are from the comments in `sqlite3ext.h`.
const FUNCTIONS: &[(&str, usize, u32)] = &[
    ("bind_blob", 2, 0),
    ("bind_double", 3, 0),
    ("bind_int64", 5, 0),
    ("bind_null", 6, 0),
    ("bind_parameter_count", 7, 0),
    ("bind_text", 10, 0),
    ("changes", 15, 0),
    ("close", 16, 0),
    ("column_blob", 19, 0),
    ("column_bytes", 20, 0),
    ("column_count", 22, 0),
    ("column_double", 27, 0),
    ("column_int64", 29, 0),
    ("column_name", 30, 0),
    ("column_text", 36, 0),
    ("column_type", 38, 0),
    ("db_handle", 49, 0),
    ("errcode", 52, 0),
    ("errmsg", 53, 0),
    ("exec", 55, 0),
    ("finalize", 57, 0),
    ("free", 58, 0),
    ("get_autocommit", 60, 0),
    ("libversion", LIBVERSION, 0),
    ("libversion_number", LIBVERSION_NUMBER, 0),
    ("open", 70, 0),
    ("prepare", 72, 0),
    ("reset", 77, 0),
    ("result_double", 79, 0),
    ("result_error", 80, 0),
    ("result_int64", 83, 0),
    ("result_text", 85, 0),
    ("result_value", 89, 0),
    ("step", 94, 0),
    ("total_changes", 97, 0),
    ("user_data", 101, 0),
    ("value_double", 105, 0),
    ("value_int64", 107, 0),
    ("value_text", 109, 0),
    ("value_type", 113, 0),
    ("prepare_v2", 116, 3_003_013),
    ("open_v2", 135, 3_007_016),
    ("limit", 151, 3_007_016),
    ("next_stmt", 152, 3_007_016),
    ("sql", 153, 3_007_016),
    ("create_function_v2", 162, 3_007_016),
    ("db_mutex", 164, 3_007_016),
    ("close_v2", 179, 3_007_016),
    ("db_filename", 180, 3_007_016),
    ("db_readonly", 181, 3_007_016),
    ("stmt_busy", 184, 3_007_016),
    ("stmt_readonly", 185, 3_007_016),
    ("auto_extension", 192, 3_008_007),
    ("trace_v2", 214, 3_014_000),
    ("prepare_v3", 217, 3_020_000),
    ("deserialize", 262, 3_039_000),
    ("serialize", 263, 3_039_000),
];

/// A SQLite library inside an image, found by its list of functions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqliteLibrary {
    /// Where the list starts.
    pub table: Rva,
    /// Version, such as `3_045_001` for 3.45.1.
    pub version: u32,
    /// The functions found, in the order of the list.
    functions: Vec<(&'static str, Rva)>,
}

impl SqliteLibrary {
    /// The function with this name, written without `sqlite3_`. `None` when this module
    /// does not know the name, or the library is too old or was compiled without it.
    #[must_use]
    pub fn function(&self, name: &str) -> Option<Rva> {
        self.functions
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, rva)| *rva)
    }

    /// Every function found: its name without `sqlite3_`, and where the list points.
    pub fn functions(&self) -> impl Iterator<Item = (&'static str, Rva)> + '_ {
        self.functions.iter().copied()
    }

    /// The version as people write it, such as `3.45.1`.
    #[must_use]
    pub fn version_text(&self) -> String {
        let v = self.version;
        format!("{}.{}.{}", v / 1_000_000, v / 1000 % 1000, v % 1000)
    }
}

/// Finds every SQLite library in `image` that carries its list of functions.
///
/// More than one is possible: a game and a middleware library linked into it can each
/// bring their own. Works on the file and on the loaded module.
#[must_use]
pub fn find_sqlite(image: &PeImage<'_>) -> Vec<SqliteLibrary> {
    let mut found = Vec::new();
    for section in image.sections() {
        let Some(bytes) = image.section_bytes(section) else {
            continue;
        };
        for (slot, word) in bytes
            .as_chunks::<8>()
            .0
            .iter()
            .enumerate()
            .skip(LIBVERSION_NUMBER)
        {
            let Some(version) = code_target(image, word).and_then(|f| version_number(image, f))
            else {
                continue;
            };
            let start = section.virtual_address as usize + (slot - LIBVERSION_NUMBER) * 8;
            if let Some(library) = u32::try_from(start)
                .ok()
                .and_then(|start| library_at(image, Rva(start), version))
            {
                found.push(library);
            }
        }
    }
    found
}

/// The source stamps of SQLite in `image`, such as `2024-01-30 16:01:20`, each once.
///
/// Every SQLite library carries one, also those without a list of functions.
#[must_use]
pub fn sqlite_sources(image: &PeImage<'_>) -> Vec<String> {
    const DATE: usize = 19;
    /// Shortest hash that follows the date: SHA-1 before 3.21, SHA3-256 since.
    const HASH: usize = 40;
    let mut found = Vec::new();
    for (_, bytes) in image.data_sections() {
        for window in bytes.windows(DATE + 1 + HASH) {
            if window[0] == b'2' && window[DATE] == b' ' && is_stamp(&window[..DATE]) {
                let hash = &window[DATE + 1..];
                let stamp = String::from_utf8_lossy(&window[..DATE]).into_owned();
                if hash.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                    && !found.contains(&stamp)
                {
                    found.push(stamp);
                }
            }
        }
    }
    // Other programs stamp themselves like this too. Only SQLite has its file header.
    let has_header = image
        .data_sections()
        .any(|(_, bytes)| bytes.windows(16).any(|w| w == b"SQLite format 3\0"));
    if has_header {
        found
    } else {
        Vec::new()
    }
}

/// Whether `text` has the shape `2024-01-30 16:01:20`.
fn is_stamp(text: &[u8]) -> bool {
    text.iter().zip(b"dddd-dd-dd dd:dd:dd").all(|(b, shape)| {
        if *shape == b'd' {
            b.is_ascii_digit()
        } else {
            b == shape
        }
    })
}

fn library_at(image: &PeImage<'_>, table: Rva, version: u32) -> Option<SqliteLibrary> {
    let entry = |slot: usize| -> Option<&[u8; 8]> {
        let at = table.0.checked_add(u32::try_from(slot * 8).ok()?)?;
        image.read(Rva(at), 8)?.first_chunk()
    };
    let text = version_text(image, code_target(image, entry(LIBVERSION)?)?)?;
    if text != version {
        return None;
    }
    // Everything before the version is in every SQLite 3. An entry is a function, or
    // empty when the library was compiled without it.
    for slot in 0..LIBVERSION {
        let word = entry(slot)?;
        if *word != [0; 8] && code_target(image, word).is_none() {
            return None;
        }
    }
    let functions = FUNCTIONS
        .iter()
        .filter(|(_, _, since)| version >= *since)
        .filter_map(|(name, slot, _)| Some((*name, code_target(image, entry(*slot)?)?)))
        .collect();
    Some(SqliteLibrary {
        table,
        version,
        functions,
    })
}

/// The code an 8-byte absolute address points to.
fn code_target(image: &PeImage<'_>, word: &[u8; 8]) -> Option<Rva> {
    let rva = u64::from_le_bytes(*word).checked_sub(image.image_base())?;
    (rva != 0 && image.is_code(rva)).then(|| u32::try_from(rva).ok().map(Rva))?
}

/// Follows the jumps that incremental linking puts in front of a function.
fn body(image: &PeImage<'_>, mut function: Rva) -> Option<Rva> {
    for _ in 0..MAX_JUMPS {
        if image.read(function, 1)? != [0xE9] {
            break;
        }
        function = relative(image, function, 1)?;
    }
    Some(function)
}

/// The target of the 32-bit displacement at `insn + at`, where the instruction ends.
fn relative(image: &PeImage<'_>, insn: Rva, at: u32) -> Option<Rva> {
    let field = insn.0.checked_add(at)?;
    let next = field.checked_add(4)?;
    next.checked_add_signed(image.read_i32(Rva(field))?)
        .map(Rva)
}

/// The number a function returns when all it does is `mov eax, <version>; ret`.
fn version_number(image: &PeImage<'_>, function: Rva) -> Option<u32> {
    let code = image.read(body(image, function)?, 6)?;
    if code[0] != 0xB8 || code[5] != 0xC3 {
        return None;
    }
    let number = u32::from_le_bytes([code[1], code[2], code[3], code[4]]);
    VERSIONS.contains(&number).then_some(number)
}

/// The version in the text a function returns when all it does is `lea rax, <text>; ret`.
fn version_text(image: &PeImage<'_>, function: Rva) -> Option<u32> {
    const LONGEST: u32 = 12;
    let function = body(image, function)?;
    let code = image.read(function, 8)?;
    if code[..3] != [0x48, 0x8D, 0x05] || code[7] != 0xC3 {
        return None;
    }
    let text = relative(image, function, 3)?;
    let bytes: Vec<u8> = (0..LONGEST)
        .map_while(|i| Some(image.read(Rva(text.0.checked_add(i)?), 1)?[0]))
        .take_while(|b| *b != 0)
        .collect();
    let mut parts = std::str::from_utf8(&bytes).ok()?.split('.');
    let mut number = 0u32;
    for (digits, limit) in [(parts.next()?, 4), (parts.next()?, 1000)] {
        let part = digits.parse::<u32>().ok().filter(|p| *p < limit)?;
        number = number * 1000 + part;
    }
    let patch = match parts.next() {
        Some(digits) => digits.parse::<u32>().ok().filter(|p| *p < 1000)?,
        None => 0,
    };
    Some(number * 1000 + patch)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{section_rva, Blob, PeBuilder, DEFAULT_IMAGE_BASE, SCN_CODE, SCN_RDATA};

    /// Where the fixture's list starts inside `.rdata`.
    const TABLE_AT: usize = 0x200;
    const SLOTS: usize = 270;

    struct Fixture {
        number: u32,
        text: &'static str,
        /// `sqlite3_libversion_number` is reached through a jump.
        thunk: bool,
        /// Entry to overwrite, with this value.
        change: Option<(usize, u64)>,
        base: u64,
    }

    impl Default for Fixture {
        fn default() -> Self {
            Self {
                number: 3_045_001,
                text: "3.45.1",
                thunk: false,
                change: None,
                base: DEFAULT_IMAGE_BASE,
            }
        }
    }

    /// Where entry `slot` of the fixture points: 16 bytes of code for each.
    fn function(slot: usize) -> Rva {
        Rva(section_rva(0) + slot as u32 * 16)
    }

    impl Fixture {
        fn builder(&self) -> PeBuilder {
            let mut text = Blob::code(section_rva(0), 0x2000);
            let mut data = Blob::data(section_rva(1), 0x2000);
            let version = data.put_cstr(0x20, self.text);
            data.put(0x40, b"SQLite format 3\0");
            data.put(0x60, b"2024-01-30 16:01:20 ");
            data.put(0x74, &[b'e'; 64]);

            let at = LIBVERSION * 16;
            let disp = version.wrapping_sub(function(LIBVERSION).0 + 7);
            text.put(at, &[0x48, 0x8D, 0x05]);
            text.put_u32(at + 3, disp);
            text.put(at + 7, &[0xC3]);

            let mut at = LIBVERSION_NUMBER * 16;
            if self.thunk {
                let far = 0x1800;
                text.put(at, &[0xE9]);
                text.put_u32(at + 1, (far - (at + 5)) as u32);
                at = far;
            }
            text.put(at, &[0xB8]);
            text.put_u32(at + 1, self.number);
            text.put(at + 5, &[0xC3]);

            for slot in 0..SLOTS {
                let address = self.base + u64::from(function(slot).0);
                data.put_u64(TABLE_AT + slot * 8, address);
            }
            if let Some((slot, value)) = self.change {
                data.put_u64(TABLE_AT + slot * 8, value);
            }
            PeBuilder::new()
                .section(".text", SCN_CODE, text.bytes)
                .section(".rdata", SCN_RDATA, data.bytes)
        }

        fn find(&self) -> Vec<SqliteLibrary> {
            let file = self.builder().build_file();
            find_sqlite(&PeImage::from_file_bytes(&file).unwrap())
        }
    }

    #[test]
    fn one_list_gives_every_function() {
        let found = Fixture::default().find();
        assert_eq!(found.len(), 1);
        let sqlite = &found[0];
        assert_eq!(sqlite.table, Rva(section_rva(1) + TABLE_AT as u32));
        assert_eq!(sqlite.version_text(), "3.45.1");
        assert_eq!(sqlite.function("step"), Some(function(94)));
        assert_eq!(sqlite.function("deserialize"), Some(function(262)));
        assert_eq!(sqlite.function("no_such_function"), None);
        assert_eq!(sqlite.functions().count(), FUNCTIONS.len());
    }

    #[test]
    fn the_running_game_gives_the_same_answer_wherever_it_is_loaded() {
        let base = 0x7FF6_1234_0000;
        let fixture = Fixture {
            base,
            ..Fixture::default()
        };
        let mapped = fixture.builder().build_mapped();
        let found = find_sqlite(&PeImage::from_mapped(&mapped, base).unwrap());
        assert_eq!(found, Fixture::default().find());
    }

    #[test]
    fn a_jump_in_front_of_a_function_is_followed() {
        let fixture = Fixture {
            thunk: true,
            ..Fixture::default()
        };
        assert_eq!(fixture.find().len(), 1);
    }

    #[test]
    fn a_text_and_a_number_that_disagree_are_not_sqlite() {
        for text in ["3.45.2", "3.45", "4.45.1", "3.45.1x", "", "99999999999.1.1"] {
            let fixture = Fixture {
                text,
                ..Fixture::default()
            };
            assert!(fixture.find().is_empty(), "{text}");
        }
    }

    #[test]
    fn a_function_left_out_of_the_library_is_missing_and_the_rest_is_found() {
        let fixture = Fixture {
            change: Some((94, 0)),
            ..Fixture::default()
        };
        let found = fixture.find();
        assert_eq!(found[0].function("step"), None);
        assert_eq!(found[0].function("exec"), Some(function(55)));
    }

    #[test]
    fn an_entry_that_points_at_data_refuses_the_list() {
        let fixture = Fixture {
            change: Some((10, DEFAULT_IMAGE_BASE + u64::from(section_rva(1)))),
            ..Fixture::default()
        };
        assert!(fixture.find().is_empty());
    }

    #[test]
    fn an_old_library_does_not_lend_names_to_what_lies_behind_its_list() {
        let fixture = Fixture {
            number: 3_008_011,
            text: "3.8.11",
            ..Fixture::default()
        };
        let found = fixture.find();
        assert_eq!(found[0].function("stmt_readonly"), Some(function(185)));
        assert_eq!(found[0].function("trace_v2"), None);
        assert_eq!(found[0].function("serialize"), None);
    }

    #[test]
    fn sqlite_without_a_list_is_still_noticed() {
        let fixture = Fixture {
            change: Some((LIBVERSION_NUMBER, 0)),
            ..Fixture::default()
        };
        let file = fixture.builder().build_file();
        let image = PeImage::from_file_bytes(&file).unwrap();
        assert!(find_sqlite(&image).is_empty());
        assert_eq!(sqlite_sources(&image), ["2024-01-30 16:01:20"]);
    }

    #[test]
    fn a_date_alone_is_not_sqlite() {
        let mut data = Blob::data(section_rva(0), 0x100);
        data.put(0x10, b"2024-01-30 16:01:20 ");
        data.put(0x24, &[b'e'; 64]);
        let file = PeBuilder::new()
            .section(".rdata", SCN_RDATA, data.bytes)
            .build_file();
        assert!(sqlite_sources(&PeImage::from_file_bytes(&file).unwrap()).is_empty());
    }

    #[test]
    fn the_places_are_in_order_and_named_once() {
        assert!(FUNCTIONS
            .windows(2)
            .all(|w| w[0].1 < w[1].1 && w[0].2 <= w[1].2));
    }
}
