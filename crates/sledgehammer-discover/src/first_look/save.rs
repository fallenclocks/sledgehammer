//! What kind of file a save is, and whether its values can be read.

use std::collections::BTreeSet;
use std::io::Read;

use flate2::read::ZlibDecoder;
use serde::Serialize;

/// How far into a save a packed block may begin.
const HEADER: usize = 1 << 16;
/// Most bytes unpacked from one save. Enough to judge what is inside.
const UNPACKED: u64 = 4 << 20;
/// Fewer unpacked bytes than this are not taken for a packed block.
const MIN_UNPACKED: usize = 256;
/// Bits per byte from which a block counts as packed or encrypted.
const DENSE: f64 = 7.5;
/// Bytes that the density is measured on. A shorter piece never looks dense, and a longer one
/// can hide packed parts behind empty ones.
const BLOCK: usize = 4096;
/// One dense block in this many makes a save partly packed. Fewer can be a picture.
const PARTLY: usize = 10;
/// Shortest text that counts as a name.
const MIN_NAME: usize = 5;
/// From this many different names on, a save is said to name its values.
pub(super) const MANY_NAMES: usize = 20;

/// Whether the values of a save can be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SaveState {
    /// The values lie open, as text, as a database or as plain numbers.
    Open,
    /// Some of the file is plain, and some is packed or encrypted.
    Partly,
    /// The values are packed in a common way, and unpacking a part worked.
    Unpacks,
    /// A common way of packing is marked, and no part was unpacked to check.
    Packed,
    /// Dense data without a known mark: packed in another way, or encrypted.
    Closed,
}

/// What a save file looks like.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SaveLook {
    /// Whether its values can be read.
    pub state: SaveState,
    /// The kind of file, in words.
    pub kind: &'static str,
    /// Bytes of the file.
    pub size: usize,
    /// Where the first packed block begins.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub packed_at: Option<usize>,
    /// Different texts that look like names, in the part that was read.
    pub names: usize,
}

/// Looks at the bytes of a save.
#[must_use]
pub fn look_at(bytes: &[u8]) -> SaveLook {
    let look = |state, kind, packed_at, names| SaveLook {
        state,
        kind,
        size: bytes.len(),
        packed_at,
        names,
    };
    let start = |mark: &[u8]| bytes.starts_with(mark);
    if start(b"SQLite format 3\0") {
        return look(SaveState::Open, "an SQLite database", None, names(bytes));
    }
    if let Some((at, inside)) = zlib(bytes) {
        return look(
            SaveState::Unpacks,
            "packed with zlib",
            Some(at),
            names(&inside),
        );
    }
    for (mark, kind) in [
        (&b"PK\x03\x04"[..], "a zip archive"),
        (&b"\x1F\x8B\x08"[..], "packed with gzip"),
        (&b"\x28\xB5\x2F\xFD"[..], "packed with Zstandard"),
        (&b"\x04\x22\x4D\x18"[..], "packed with LZ4"),
    ] {
        if start(mark) {
            return look(SaveState::Packed, kind, Some(0), 0);
        }
    }
    let head = &bytes[..bytes.len().min(HEADER)];
    if is_text(head) {
        let kind = match head.iter().find(|b| !b.is_ascii_whitespace()) {
            Some(b'{' | b'[') => "text, probably JSON",
            Some(b'<') => "text, probably XML",
            _ => "text",
        };
        return look(SaveState::Open, kind, None, names(bytes));
    }
    let blocks: Vec<bool> = bytes[..bytes.len().min(UNPACKED as usize)]
        .as_chunks::<BLOCK>()
        .0
        .iter()
        .filter(|block| block.iter().any(|&b| b != block[0]))
        .map(|block| density(block) >= DENSE)
        .collect();
    let dense = blocks.iter().filter(|&&dense| dense).count();
    if dense > 0 && dense * 2 >= blocks.len() {
        return look(
            SaveState::Closed,
            "dense data, packed in an unknown way or encrypted",
            None,
            names(head),
        );
    }
    if dense > 0 && dense * PARTLY >= blocks.len() {
        return look(
            SaveState::Partly,
            "binary data, in part packed or encrypted",
            None,
            names(bytes),
        );
    }
    look(SaveState::Open, "plain binary data", None, names(bytes))
}

/// The first block that zlib unpacks, and what is in it.
fn zlib(bytes: &[u8]) -> Option<(usize, Vec<u8>)> {
    let limit = bytes.len().min(HEADER);
    (0..limit.saturating_sub(1)).find_map(|at| {
        if bytes[at] != 0x78 || !matches!(bytes[at + 1], 0x01 | 0x5E | 0x9C | 0xDA) {
            return None;
        }
        let mut out = Vec::new();
        let whole = ZlibDecoder::new(&bytes[at..])
            .take(UNPACKED)
            .read_to_end(&mut out);
        // Two bytes agree by chance now and then. A block that ends well also has the right
        // checksum, and one that goes on beyond the limit did not fail for a long time.
        (whole.is_ok() && out.len() >= MIN_UNPACKED).then_some((at, out))
    })
}

fn is_text(head: &[u8]) -> bool {
    let odd = head
        .iter()
        .filter(|&&b| b < 0x20 && !b.is_ascii_whitespace() || b == 0x7F)
        .count();
    !head.is_empty() && odd == 0
}

/// Bits per byte.
fn density(bytes: &[u8]) -> f64 {
    let mut counts = [0u32; 256];
    for &b in bytes {
        counts[usize::from(b)] += 1;
    }
    #[allow(clippy::cast_precision_loss)]
    let total = bytes.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = f64::from(c) / total;
            -p * p.log2()
        })
        .sum()
}

/// Different texts of letters, digits and joining marks that begin with a letter.
fn names(bytes: &[u8]) -> usize {
    let joins = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'/');
    let bytes = &bytes[..bytes.len().min(UNPACKED as usize)];
    let found: BTreeSet<&[u8]> = bytes
        .split(|b| !joins(b))
        .filter(|t| t.len() >= MIN_NAME && t[0].is_ascii_alphabetic())
        .filter(|t| t.iter().filter(|b| b.is_ascii_lowercase()).count() * 2 >= t.len())
        .collect();
    found.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{write::ZlibEncoder, Compression};
    use std::io::Write;

    /// Bytes without a pattern, the same on every run.
    fn noise(len: usize) -> Vec<u8> {
        let mut x = 0x9E37_79B9_7F4A_7C15u64;
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x.to_le_bytes()[3]
            })
            .collect()
    }

    fn values() -> Vec<u8> {
        (0..400u32)
            .flat_map(|n| {
                let mut row = format!("player_value_{n}\0").into_bytes();
                row.extend((n * 7919).to_le_bytes());
                row
            })
            .collect()
    }

    #[test]
    fn a_packed_block_behind_a_header_is_unpacked() {
        let mut save = b"Header of the save\0\x01\x02".to_vec();
        let at = save.len();
        let mut pack = ZlibEncoder::new(Vec::new(), Compression::default());
        pack.write_all(&values()).unwrap();
        save.extend(pack.finish().unwrap());
        let look = look_at(&save);
        assert_eq!((look.state, look.packed_at), (SaveState::Unpacks, Some(at)));
        assert!(look.names >= MANY_NAMES, "{look:?}");
    }

    #[test]
    fn noise_is_closed_even_with_the_mark_of_zlib_in_it() {
        let mut save = b"Title of the save\0".to_vec();
        save.extend(noise(300_000));
        save[100..102].copy_from_slice(b"\x78\x9C");
        assert_eq!(look_at(&save).state, SaveState::Closed);
    }

    #[test]
    fn a_save_that_is_packed_in_part_is_not_called_open() {
        let mut save: Vec<u8> = (0..70 * BLOCK).map(|i| (i % 7) as u8).collect();
        save.extend(noise(30 * BLOCK));
        assert_eq!(look_at(&save).state, SaveState::Partly);
    }

    #[test]
    fn open_saves_are_told_apart() {
        assert_eq!(look_at(b"{\"gold\": 5}").kind, "text, probably JSON");
        assert_eq!(look_at(b"\n<save/>").kind, "text, probably XML");
        assert_eq!(look_at(b"SQLite format 3\0....").kind, "an SQLite database");
        let plain = look_at(&values());
        assert_eq!(
            (plain.state, plain.kind),
            (SaveState::Open, "plain binary data")
        );
        assert_eq!(look_at(b"PK\x03\x04....").state, SaveState::Packed);
        assert_eq!(look_at(b"").names, 0);
    }
}
