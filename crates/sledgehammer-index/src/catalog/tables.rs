//! Additional table layouts only considered at a base referenced from code.
//! Each table is its own registry. A hash match in another table has no bearing
//! on this one's keys, even if both tables point at the same handler.

use std::collections::{BTreeSet, HashMap, HashSet};

use super::{plausible_hash32, EntryName, PeImage, Registry, RegistryEntry, RegistryShape, Rva};

const MIN_KEYS: usize = 4;

// Either two 32-bit image-relative slots or two 64-bit absolute slots.
// The key slot can instead hold an inline hash.
fn row(image: &PeImage<'_>, strings: &HashMap<u32, &str>, bytes: &[u8]) -> Option<RegistryEntry> {
    let (key, pointer, base) = match bytes.len() {
        8 => (
            u64::from(u32::from_le_bytes(bytes[..4].try_into().ok()?)),
            u64::from(u32::from_le_bytes(bytes[4..].try_into().ok()?)),
            0,
        ),
        16 => (
            u64::from_le_bytes(bytes[..8].try_into().ok()?),
            u64::from_le_bytes(bytes[8..].try_into().ok()?),
            image.image_base(),
        ),
        _ => return None,
    };
    let target = pointer.checked_sub(base)?;
    if !image.is_code(target) {
        return None;
    }
    let target = Rva(u32::try_from(target).ok()?);
    image.read(target, 1)?;

    // An unrecognized in-image pointer must never fall through as a hash.
    let name = if let Some(rva) = key
        .checked_sub(base)
        .filter(|&v| v < u64::from(image.size_of_image()))
    {
        EntryName::Text((*strings.get(&(rva as u32))?).to_owned())
    } else if let Ok(value) = u32::try_from(key) {
        if value < image.size_of_image() || !plausible_hash32(value) {
            return None;
        }
        EntryName::Hash(key)
    } else if (16..=48).contains(&key.count_ones()) {
        EntryName::Hash(key)
    } else {
        return None;
    };
    Some(RegistryEntry { name, target })
}

pub(super) fn confirmed_tables(
    image: &PeImage<'_>,
    strings: &HashMap<u32, &str>,
    consumers: &BTreeSet<u32>,
    bases: &BTreeSet<u32>,
) -> Vec<Registry> {
    let mut tables = Vec::new();
    for (section, bytes) in image.data_sections() {
        let base = section.virtual_address;
        let mut starts = bases.range(base..).copied().peekable();
        while let Some(start) = starts.next() {
            let offset = (start - base) as usize;
            if offset >= bytes.len() {
                break;
            }
            // Even a clobbered address can delimit a run, but cannot support it.
            if !consumers.contains(&start) {
                continue;
            }
            // A second referenced base can start another registry with the
            // same keys. Do not let a run bridge the two scopes.
            let end = starts
                .peek()
                .map_or(bytes.len(), |&next| bytes.len().min((next - base) as usize));
            for stride in [8, 16] {
                if start % (stride / 2) != 0 {
                    continue;
                }
                let mut entries: Vec<RegistryEntry> = Vec::new();
                for chunk in bytes[offset..end].chunks_exact(stride as usize) {
                    let Some(entry) = row(image, strings, chunk) else {
                        break;
                    };
                    if let Some(first) = entries.first() {
                        if std::mem::discriminant(&first.name)
                            != std::mem::discriminant(&entry.name)
                        {
                            break;
                        }
                    }
                    entries.push(entry);
                }
                if entries.len() < MIN_KEYS {
                    continue;
                }
                let keys: HashSet<_> = entries.iter().map(|e| &e.name).collect();
                if keys.len() < MIN_KEYS {
                    continue;
                }
                tables.push(Registry {
                    shape: RegistryShape::PointerTable {
                        start: Rva(start),
                        stride,
                        name_offset: 0,
                        target_offset: stride / 2,
                    },
                    entries,
                });
                break;
            }
        }
    }
    tables
}
