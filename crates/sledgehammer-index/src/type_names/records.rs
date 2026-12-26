//! The records that the compiler keeps for types whose name the program can ask for.

use std::collections::HashMap;

use sledgehammer_scan::pe::PeImage;
use sledgehammer_scan::type_name::{TypeName, MAX_NAME};

/// Where the name starts in a record, behind the pointer to its class table and a spare one.
const NAME: usize = 16;

/// One record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Record {
    /// Address of the record.
    pub at: u32,
    /// The type; `None` when it is no class or enumeration, or when nothing says what it is.
    pub name: Option<TypeName>,
    /// Something else stands in the place of the name. Every name starts with a dot.
    pub removed: bool,
}

/// Every record, by address. All of them point to the same class table, and a name that can be
/// read tells which one. So records whose name was removed are found, too.
pub(super) fn read(image: &PeImage<'_>) -> Vec<Record> {
    let mut readable: HashMap<u64, usize> = HashMap::new();
    each(image, &mut |_, table, text| {
        if text.starts_with(b".?A") {
            *readable.entry(table).or_default() += 1;
        }
    });
    let Some((&table, _)) = readable
        .iter()
        .max_by_key(|&(&table, &count)| (count, table))
    else {
        return Vec::new();
    };
    let mut found = Vec::new();
    each(image, &mut |at, of, text| {
        if of != table {
            return;
        }
        let end = text.iter().take(MAX_NAME + 1).position(|b| *b == 0);
        let Some(text) = end.filter(|&n| n > 0).map(|n| &text[..n]) else {
            return;
        };
        let name = std::str::from_utf8(text).ok().and_then(TypeName::parse);
        found.push(Record {
            at,
            name,
            removed: text[0] != b'.',
        });
    });
    found
}

/// Calls `see` with the address, the first pointer and the text of everything that has the shape
/// of a record.
fn each<'a>(image: &'a PeImage<'_>, see: &mut dyn FnMut(u32, u64, &'a [u8])) {
    let number = |b: &[u8]| b.try_into().map_or(0, u64::from_le_bytes);
    for section in image.sections().iter().filter(|s| !s.is_executable()) {
        let bytes = image.section_bytes(section).unwrap_or_default();
        for (n, head) in bytes.as_chunks::<8>().0.iter().enumerate() {
            let at = n * 8;
            let table = number(head).wrapping_sub(image.image_base());
            if table == 0 || image.section_for(table).is_none() {
                continue;
            }
            let (Some(spare), Some(text)) = (bytes.get(at + 8..at + NAME), bytes.get(at + NAME..))
            else {
                break;
            };
            if number(spare) == 0 {
                see(section.virtual_address + at as u32, table, text);
            }
        }
    }
}
