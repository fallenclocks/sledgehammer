//! What Microsoft's linker wrote down about its own work.
//!
//! Every program from `link.exe` has a "Rich" stamp in front of its headers, and recent
//! ones list their section groups in the debug directory (`IMAGE_DEBUG_TYPE_POGO`). The
//! first four bytes of that list say how the program was linked. Both are in release
//! builds too.

use serde::{Deserialize, Serialize};
use sledgehammer_scan::pe::PeImage;
use sledgehammer_scan::rva::Rva;

/// `IMAGE_DEBUG_TYPE_POGO`.
const DEBUG_TYPE_POGO: u32 = 13;
/// Bytes of one `IMAGE_DEBUG_DIRECTORY`.
const DEBUG_ENTRY: usize = 28;
/// Index of the debug directory in the optional header.
const DEBUG_DIRECTORY: usize = 6;

/// How the program was linked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkKind {
    /// Compiled before linking, one file after the other.
    Plain,
    /// Compiled at link time (`/LTCG`): file borders blur.
    LinkTime,
    /// Laid out by a profile (`/USEPROFILE`): code that runs often stands together.
    ProfileGuided,
    /// Microsoft's linker, but no record of how. Older than Visual Studio 2015, or removed.
    Unrecorded,
}

impl LinkKind {
    /// In plain words.
    #[must_use]
    pub const fn words(self) -> &'static str {
        match self {
            Self::Plain => "not compiled at link time",
            Self::LinkTime => "compiled at link time, which blurs file borders",
            Self::ProfileGuided => "laid out by a profile, which scatters the files",
            Self::Unrecorded => "no record of how it was linked",
        }
    }
}

/// One run of sections with the same name, such as `.text$mn`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Group {
    pub start: u32,
    pub size: u32,
    pub name: String,
}

/// The linker's record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Record {
    pub kind: LinkKind,
    pub groups: Vec<Group>,
}

impl Record {
    /// The name of the group of sections at `rva`.
    pub fn group_at(&self, rva: u32) -> Option<&str> {
        self.groups
            .iter()
            .find(|g| rva.checked_sub(g.start).is_some_and(|d| d < g.size))
            .map(|g| g.name.as_str())
    }
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    let bytes = data.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes(bytes.try_into().ok()?))
}

/// Reads the record, from a program file or from a copy of a loaded one. `None` when
/// Microsoft's linker did not make the program.
pub(super) fn read(image: &PeImage<'_>) -> Option<Record> {
    let data = image.headers();
    let headers = u32_at(data, 0x3C)? as usize;
    // Between the DOS stub and the headers, on a four-byte boundary.
    (0x40..headers.min(data.len()))
        .step_by(4)
        .find(|&at| data.get(at..at + 4) == Some(b"Rich"))?;
    let (kind, groups) = groups(image, headers).unwrap_or((LinkKind::Unrecorded, Vec::new()));
    Some(Record { kind, groups })
}

fn groups(image: &PeImage<'_>, headers: usize) -> Option<(LinkKind, Vec<Group>)> {
    let data = image.headers();
    let optional = headers.checked_add(24)?;
    if u32_at(data, optional + 108)? as usize <= DEBUG_DIRECTORY {
        return None;
    }
    let entry = optional + 112 + DEBUG_DIRECTORY * 8;
    let (rva, size) = (u32_at(data, entry)?, u32_at(data, entry + 4)? as usize);
    let count = (size / DEBUG_ENTRY).min(32);
    let entries = image.read(Rva(rva), count * DEBUG_ENTRY)?;
    let pogo = entries
        .as_chunks::<DEBUG_ENTRY>()
        .0
        .iter()
        .find(|e| u32_at(&e[..], 12) == Some(DEBUG_TYPE_POGO))?;
    let len = u32_at(pogo, 16)? as usize;
    let list = match image.file_bytes() {
        Some(file) => {
            let from = u32_at(pogo, 24)? as usize;
            file.get(from..from.checked_add(len)?)?
        }
        None => image.read(Rva(u32_at(pogo, 20)?), len)?,
    };
    // The four letters stand in a number, so they read backwards in the file.
    let kind = match &u32_at(list, 0)?.to_be_bytes() {
        [0, 0, 0, 0] => LinkKind::Plain,
        b"LTCG" => LinkKind::LinkTime,
        // PGU uses a profile, PGI collects one, PGO and SPGO are other forms of the first.
        b"PGU\0" | b"PGI\0" | b"PGO\0" | b"SPGO" => LinkKind::ProfileGuided,
        _ => LinkKind::Unrecorded,
    };
    let mut out = Vec::new();
    let mut at = 4;
    while let (Some(start), Some(size)) = (u32_at(list, at), u32_at(list, at + 4)) {
        let Some(name) = list
            .get(at + 8..)
            .and_then(|rest| rest.split(|&b| b == 0).next())
        else {
            break;
        };
        if start != 0 && size != 0 && !name.is_empty() {
            out.push(Group {
                start,
                size,
                name: String::from_utf8_lossy(name).into_owned(),
            });
        }
        at = (at + 8 + name.len() + 1).next_multiple_of(4);
    }
    Some((kind, out))
}
