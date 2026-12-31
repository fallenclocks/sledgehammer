//! Lists of types that belong to a library that the program carries, and not to the game.
//!
//! OpenSSL and its relatives (LibreSSL, BoringSSL) describe the parts of a certificate in
//! tables that look just like a game's own list of types: a name, a place and a size. A game
//! that talks to a server has more than a hundred of them, with members such as `holder` and
//! `issuer`. They are told by how their records are built and tied to each other, and not by
//! their names.

use std::collections::{BTreeSet, HashMap, HashSet};

use super::image::Image;
use super::{LibraryTypes, ProgramTypes, Source};

/// What the library is called in reports.
const OPENSSL: &str = "OpenSSL";
/// Bytes of a record that describes one type (`ASN1_ITEM`).
const ITEM: u32 = 48;
/// Where in it the pointer to its name stands.
const ITEM_NAME: u32 = 40;
/// Bytes of a row that describes one member (`ASN1_TEMPLATE`).
const ROW: u32 = 32;
/// Most members of one type.
const MOST_ROWS: u32 = 128;
/// Largest object.
const LARGEST: u32 = 1 << 16;
/// Most choices of a member whose type depends on another one.
const MOST_CHOICES: u32 = 256;
/// The bits of a row's flags that say so.
const BY_ANOTHER: u32 = 3 << 8;
/// Records that lead to each other before they count.
const FEWEST_TIED: usize = 6;

/// What a pointer to a record leads to: the record, or a small function that gives it.
fn given(image: &Image, to: u32) -> Option<u32> {
    if image.is_data(to) {
        return Some(to);
    }
    let mut at = to;
    // A program that was linked for debugging jumps there first.
    if let &[0xE9, a, b, c, d] = image.from(at, 5) {
        at = at
            .wrapping_add(5)
            .wrapping_add(u32::from_le_bytes([a, b, c, d]));
    }
    match image.from(at, 8) {
        // lea rax, [record]; ret
        &[0x48, 0x8D, 0x05, a, b, c, d, 0xC3] if image.is_code(at) => {
            let to = at
                .wrapping_add(7)
                .wrapping_add(u32::from_le_bytes([a, b, c, d]));
            image.is_data(to).then_some(to)
        }
        _ => None,
    }
}

/// Whether eight bytes hold a pointer or nothing.
fn pointer_or_none(image: &Image, at: u32) -> bool {
    image.pointer(at).is_some() || image.number(at, 4) == 0 && image.number(at + 4, 4) == 0
}

/// A row: flags, tag, place, name, and what gives the type of the member.
fn is_row(image: &Image, row: u32, size: u32) -> bool {
    let place = image.number(row + 8, 4);
    image.number(row + 12, 4) == 0
        && place < size.max(1)
        && image.pointer(row + 16).is_some_and(|t| image.is_data(t))
        && image.pointer(row + 24).is_some()
}

/// The rows of the record at `at`, when it is built like one of the library.
fn rows_of(image: &Image, at: u32) -> Option<Vec<u32>> {
    let (kind, count) = (image.number(at, 4), image.number(at + 16, 4));
    let size = image.number(at + 32, 4);
    let plain = kind <= 6
        && image.number(at + 20, 4) == 0
        && image.number(at + 36, 4) == 0
        && count <= MOST_ROWS
        && pointer_or_none(image, at + 8)
        && pointer_or_none(image, at + 24);
    if !plain {
        return None;
    }
    let Some(first) = image.pointer(at + 8) else {
        // A plain number or text. What stands for its size can mean something else.
        return (count == 0).then(Vec::new);
    };
    if size > LARGEST {
        return None;
    }
    // A type that only stands for another one has a row and does not count it.
    let rows: Vec<u32> = (0..count.max(1)).map(|n| first + n * ROW).collect();
    let fits = |row: &u32| is_row(image, *row, size);
    (image.is_data(first) && rows.iter().all(fits)).then_some(rows)
}

/// The rows for a member whose type depends on another one (`ASN1_ADB`).
fn choices(image: &Image, at: u32) -> Vec<u32> {
    let table = image.pointer(at + 16).filter(|&t| image.is_data(t));
    let count = image.number(at + 24, 4);
    let listed = table.filter(|_| count <= MOST_CHOICES).into_iter();
    let listed = listed.flat_map(|t| (0..count).map(move |n| t + n * (ROW + 8) + 8));
    let others = [32, 40].into_iter().filter_map(|n| image.pointer(at + n));
    listed
        .chain(others)
        .filter(|&row| is_row(image, row, LARGEST))
        .collect()
}

/// Every row of the library's tables.
fn rows(image: &Image) -> BTreeSet<u32> {
    let named = image.pointers.iter().map(|p| p.0);
    let named = named.filter(|&at| at >= ITEM_NAME && image.leads_to_name(at));
    let items: HashMap<u32, Vec<u32>> = named
        .map(|at| at - ITEM_NAME)
        .filter(|&at| image.is_data(at) && image.is_data(at + ITEM - 1))
        .filter_map(|at| Some((at, rows_of(image, at)?)))
        .collect();
    let leads_to = |row: u32| given(image, image.pointer(row + 24)?);
    // Other data can look like a record. Only the library's lead to each other.
    let tied: HashSet<u32> = items
        .iter()
        .filter(|(at, rows)| {
            let other = |to: u32| to != **at && items.contains_key(&to);
            rows.iter().any(|&row| leads_to(row).is_some_and(other))
        })
        .map(|(at, _)| *at)
        .collect();
    if tied.len() < FEWEST_TIED {
        return BTreeSet::new();
    }
    let mut found: BTreeSet<u32> = tied.iter().flat_map(|at| &items[at]).copied().collect();
    let by_another: Vec<u32> = found
        .iter()
        .filter(|&&row| image.number(row, 4) & BY_ANOTHER != 0)
        .filter_map(|&row| leads_to(row))
        .collect();
    found.extend(by_another.into_iter().flat_map(|at| choices(image, at)));
    found
}

/// Moves the types of a library out of what the game says about itself.
pub(super) fn set_apart(image: &Image, found: &mut ProgramTypes) {
    if !found
        .types
        .iter()
        .any(|t| matches!(t.source, Source::Data(_)))
    {
        return;
    }
    let rows = rows(image);
    if rows.is_empty() {
        return;
    }
    let all = std::mem::take(&mut found.types);
    let (theirs, own): (Vec<_>, _) = all.into_iter().partition(|t| {
        let known = t.members.iter().filter(|m| rows.contains(&m.at)).count();
        matches!(t.source, Source::Data(_)) && known > 0 && 2 * known >= t.members.len()
    });
    found.types = own;
    if !theirs.is_empty() {
        found.libraries.push(LibraryTypes {
            library: OPENSSL,
            types: theirs,
        });
    }
}
