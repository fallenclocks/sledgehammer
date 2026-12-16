//! Notice when a new build of a game was made with different tools. A change of
//! compiler moves almost every function, which is when carrying addresses forward by
//! comparison is weakest and deriving them again from recipes matters most.
//!
//! Both readings come from the executable's own headers. Nothing is unpacked.

/// One entry of the linker's "Rich" record: a tool, its build number and how many
/// objects it produced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct RichEntry {
    /// Tool kind as the linker numbers it.
    pub product: u16,
    /// Build number of that tool.
    pub build: u16,
    /// Number of objects made by it.
    pub count: u32,
}

/// The linker version stored in the PE optional header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct LinkerVersion {
    /// Major version: 14 for every Visual Studio from 2015 on.
    pub major: u8,
    /// Minor version: 0 for 2015, 10 to 16 for 2017, 20 to 29 for 2019, 30 to 49 for
    /// 2022, 50 and up for 2026.
    pub minor: u8,
}

impl LinkerVersion {
    /// The toolset generation this version belongs to. Each Visual Studio generation
    /// takes a band of ten minor versions, except 2022, which went from 14.3x to 14.4x
    /// in a routine update.
    #[must_use]
    pub fn generation(self) -> (u8, u8) {
        let band = match (self.major, self.minor) {
            (14, 30..=49) => 3,
            (_, minor) => minor / 10,
        };
        (self.major, band)
    }
}

/// How the tools changed between two builds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum EpochChange {
    /// Same linker version and the same tool builds.
    Same,
    /// A servicing update of the same toolset.
    Updated,
    /// A different toolset generation. Expect a broad shuffle.
    Replaced,
    /// One of the two builds carries no readable tool record.
    Unknown,
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    let b = bytes.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// Offset of the PE signature, when the file has one.
fn pe_offset(file: &[u8]) -> Option<usize> {
    if file.get(..2)? != b"MZ" {
        return None;
    }
    let at = u32_at(file, 0x3C)? as usize;
    (file.get(at..at.checked_add(4)?)? == b"PE\0\0").then_some(at)
}

/// Reads the linker version from the optional header.
#[must_use]
pub fn linker_version(file: &[u8]) -> Option<LinkerVersion> {
    let optional = pe_offset(file)?.checked_add(24)?;
    let magic = file.get(optional..optional.checked_add(4)?)?;
    matches!(magic[..2], [0x0B, 0x01] | [0x0B, 0x02]).then_some(LinkerVersion {
        major: magic[2],
        minor: magic[3],
    })
}

/// Reads the "Rich" record between the DOS header and the PE signature.
/// `None` when it is absent or does not decode cleanly.
#[must_use]
pub fn rich_entries(file: &[u8]) -> Option<Vec<RichEntry>> {
    let head = file.get(..pe_offset(file)?)?;
    let rich = (0x40..head.len().saturating_sub(7))
        .step_by(4)
        .find(|at| &head[*at..*at + 4] == b"Rich")?;
    let key = u32_at(head, rich + 4)?;
    let mut start = rich.checked_sub(4)?;
    while u32_at(head, start)? ^ key != u32::from_le_bytes(*b"DanS") {
        start = start.checked_sub(4).filter(|s| *s >= 0x40)?;
    }
    let body = start + 16;
    let padding_ok = (start + 4..body)
        .step_by(4)
        .all(|at| u32_at(head, at) == Some(key));
    if !padding_ok || body > rich || !(rich - body).is_multiple_of(8) {
        return None;
    }
    let mut entries = Vec::with_capacity((rich - body) / 8);
    for at in (body..rich).step_by(8) {
        let id = u32_at(head, at)? ^ key;
        entries.push(RichEntry {
            product: (id >> 16) as u16,
            build: id as u16,
            count: u32_at(head, at + 4)? ^ key,
        });
    }
    Some(entries)
}

/// The tools of one build: its linker version, and the distinct tool builds when the
/// "Rich" record is present.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tools {
    /// From the optional header.
    pub linker: LinkerVersion,
    /// Sorted distinct `(product, build)` pairs, or `None` without a record.
    pub builds: Option<Vec<(u16, u16)>>,
}

impl Tools {
    /// Reads both from an executable file's bytes.
    #[must_use]
    pub fn read(file: &[u8]) -> Option<Self> {
        let builds = rich_entries(file).map(|entries| {
            let mut pairs: Vec<(u16, u16)> = entries.iter().map(|e| (e.product, e.build)).collect();
            pairs.sort_unstable();
            pairs.dedup();
            pairs
        });
        Some(Self {
            linker: linker_version(file)?,
            builds,
        })
    }
}

/// Compares the tools of two builds.
#[must_use]
pub fn epoch_change(old: Option<&Tools>, new: Option<&Tools>) -> EpochChange {
    let (Some(old), Some(new)) = (old, new) else {
        return EpochChange::Unknown;
    };
    if old.linker.generation() != new.linker.generation() {
        EpochChange::Replaced
    } else if old.linker != new.linker {
        EpochChange::Updated
    } else {
        match (&old.builds, &new.builds) {
            (Some(a), Some(b)) if a == b => EpochChange::Same,
            (Some(_), Some(_)) => EpochChange::Updated,
            _ => EpochChange::Unknown,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An XOR key and `(product, build, count)` entries.
    type Rich<'a> = Option<(u32, &'a [(u16, u16, u32)])>;

    /// A minimal PE32+ file head with an optional "Rich" record.
    fn file(linker: (u8, u8), rich: Rich<'_>) -> Vec<u8> {
        let mut out = vec![0u8; 0x80];
        out[..2].copy_from_slice(b"MZ");
        if let Some((key, entries)) = rich {
            for word in [u32::from_le_bytes(*b"DanS"), 0, 0, 0] {
                out.extend((word ^ key).to_le_bytes());
            }
            for (product, build, count) in entries {
                let id = (u32::from(*product) << 16) | u32::from(*build);
                out.extend((id ^ key).to_le_bytes());
                out.extend((count ^ key).to_le_bytes());
            }
            out.extend(b"Rich");
            out.extend(key.to_le_bytes());
            out.extend([0u8; 8]);
        }
        let pe = out.len() as u32;
        out[0x3C..0x40].copy_from_slice(&pe.to_le_bytes());
        out.extend(b"PE\0\0");
        out.extend([0u8; 20]); // COFF header
        out.extend([0x0B, 0x02, linker.0, linker.1]);
        out.extend([0u8; 64]);
        out
    }

    const VS2015: &[(u16, u16, u32)] = &[
        (0x0105, 24215, 900),
        (0x0104, 24215, 40),
        (0x0102, 24215, 1),
    ];
    const VS2019: &[(u16, u16, u32)] = &[
        (0x0105, 30133, 950),
        (0x0104, 30133, 41),
        (0x0102, 30133, 1),
    ];
    const VS2019B: &[(u16, u16, u32)] = &[
        (0x0105, 30147, 951),
        (0x0104, 30147, 41),
        (0x0102, 30147, 1),
    ];

    #[test]
    fn the_rich_record_and_the_linker_version_are_read() {
        let bytes = file((14, 29), Some((0x5A17_C0DE, VS2019)));
        assert_eq!(
            linker_version(&bytes),
            Some(LinkerVersion {
                major: 14,
                minor: 29
            })
        );
        let entries = rich_entries(&bytes).unwrap();
        assert_eq!(entries.len(), 3);
        assert_eq!(
            entries[0],
            RichEntry {
                product: 0x0105,
                build: 30133,
                count: 950
            }
        );
        let tools = Tools::read(&bytes).unwrap();
        assert_eq!(
            tools.builds.unwrap(),
            [(0x0102, 30133), (0x0104, 30133), (0x0105, 30133)]
        );
    }

    #[test]
    fn a_missing_or_damaged_record_reads_as_none() {
        let plain = file((14, 29), None);
        assert_eq!(rich_entries(&plain), None);
        assert!(Tools::read(&plain).unwrap().builds.is_none());
        let mut damaged = file((14, 29), Some((7, VS2019)));
        damaged[0x84] ^= 0xFF; // padding no longer decodes to zero
        assert_eq!(rich_entries(&damaged), None);
        assert_eq!(linker_version(b"MZ"), None);
        assert_eq!(Tools::read(&[0u8; 512]), None);
    }

    #[test]
    fn a_new_toolset_generation_is_told_from_a_servicing_update() {
        let read = |linker, rich| Tools::read(&file(linker, rich)).unwrap();
        let old = read((14, 0), Some((1, VS2015)));
        let new = read((14, 29), Some((2, VS2019)));
        assert_eq!(epoch_change(Some(&old), Some(&new)), EpochChange::Replaced);
        let same = read((14, 29), Some((99, VS2019)));
        assert_eq!(epoch_change(Some(&new), Some(&same)), EpochChange::Same);
        let serviced = read((14, 29), Some((3, VS2019B)));
        assert_eq!(
            epoch_change(Some(&new), Some(&serviced)),
            EpochChange::Updated
        );
        let minor = read((14, 28), Some((3, VS2019)));
        assert_eq!(epoch_change(Some(&minor), Some(&new)), EpochChange::Updated);
        let bare = read((14, 29), None);
        assert_eq!(epoch_change(Some(&new), Some(&bare)), EpochChange::Unknown);
        assert_eq!(epoch_change(None, Some(&new)), EpochChange::Unknown);
        // Without a record, a different generation is still visible in the header.
        assert_eq!(epoch_change(Some(&old), Some(&bare)), EpochChange::Replaced);
    }

    #[test]
    fn the_2022_toolset_spans_two_bands_of_minor_versions() {
        let read = |linker| Tools::read(&file(linker, None)).unwrap();
        let change = |a, b| epoch_change(Some(&read(a)), Some(&read(b)));
        // 14.3x became 14.4x inside one generation.
        assert_eq!(change((14, 38), (14, 40)), EpochChange::Updated);
        assert_eq!(change((14, 29), (14, 30)), EpochChange::Replaced);
        assert_eq!(change((14, 44), (14, 50)), EpochChange::Replaced);
        assert_eq!(change((10, 0), (14, 0)), EpochChange::Replaced);
    }
}
