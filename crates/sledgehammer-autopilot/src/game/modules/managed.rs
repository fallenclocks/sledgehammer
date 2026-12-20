//! Minimal PE32/PE32+ CLI directory and ECMA-335 stream header reader.
//! Only declared table row counts are reported. No IL, heaps or row contents.
use serde_json::{json, Value};

fn word(b: &[u8], at: usize) -> Option<usize> {
    Some(usize::from(u16::from_le_bytes(
        b.get(at..at + 2)?.try_into().ok()?,
    )))
}
fn dword(b: &[u8], at: usize) -> Option<usize> {
    usize::try_from(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?)).ok()
}

fn directory(b: &[u8]) -> Option<(&[u8], usize, usize)> {
    if !b.starts_with(b"MZ") {
        return None;
    }
    let pe = b.get(dword(b, 60)?..)?;
    if !pe.starts_with(b"PE\0\0") {
        return None;
    }
    let end = 24 + word(pe, 20)?;
    let opt = pe.get(24..end)?;
    let start = match word(opt, 0)? {
        0x10b => 96,
        0x20b => 112,
        _ => return None,
    };
    if dword(opt, start - 4)? < 15 {
        return None;
    }
    let cli = dword(opt, start + 14 * 8)?;
    let size = dword(opt, start + 14 * 8 + 4)?;
    if cli == 0 && size == 0 {
        return None;
    }
    Some((pe, cli, size))
}
pub(super) fn has_cli(b: &[u8]) -> bool {
    directory(b).is_some()
}

// ECMA-335 II.22 and II.24.2.6, optimized v2 tables only. Reject pointer,
// edit-and-continue and extension tables rather than guessing their layouts.
fn payload_size(rows: &[usize; 64], heaps: u8) -> Option<usize> {
    if heaps & !7 != 0 {
        return None;
    }
    let width = |wide: bool| if wide { 4usize } else { 2 };
    let s = width(heaps & 1 != 0);
    let g = width(heaps & 2 != 0);
    let b = width(heaps & 4 != 0);
    let index = |id: usize| width(rows[id] >= 65536);
    let coded =
        |bits: usize, ids: &[usize]| width(ids.iter().any(|&id| rows[id] >= (65536usize >> bits)));
    let ty = coded(2, &[2, 1, 27]);
    let method = coded(1, &[6, 10]);
    let implementation = coded(2, &[38, 35, 39]);
    let mut total = 0usize;
    for (id, &count) in rows.iter().enumerate() {
        if count == 0 {
            continue;
        }
        let size = match id {
            0 => 2 + s + 3 * g,
            1 => coded(2, &[0, 26, 35, 1]) + 2 * s,
            2 => 4 + 2 * s + ty + index(4) + index(6),
            4 => 2 + s + b,
            6 => 8 + s + b + index(8),
            8 => 4 + s,
            9 => index(2) + ty,
            10 => coded(3, &[2, 1, 26, 6, 27]) + s + b,
            11 => 2 + coded(2, &[4, 8, 23]) + b,
            12 => {
                coded(
                    5,
                    &[
                        6, 4, 1, 2, 8, 9, 10, 0, 14, 23, 20, 17, 26, 27, 32, 35, 38, 39, 40, 42,
                        44, 43,
                    ],
                ) + coded(3, &[6, 10])
                    + b
            }
            13 => coded(1, &[4, 8]) + b,
            14 => 2 + coded(2, &[2, 6, 32]) + b,
            15 => 6 + index(2),
            16 => 4 + index(4),
            17 | 27 => b,
            18 => index(2) + index(20),
            20 => 2 + s + ty,
            21 => index(2) + index(23),
            23 => 2 + s + b,
            24 => 2 + index(6) + coded(1, &[20, 23]),
            25 => index(2) + 2 * method,
            26 => s,
            28 => 2 + coded(1, &[4, 6]) + s + index(26),
            29 => 4 + index(4),
            32 => 16 + b + 2 * s,
            33 => 4,
            34 => 12,
            35 => 12 + 2 * b + 2 * s,
            36 => 4 + index(35),
            37 => 12 + index(35),
            38 => 4 + s + b,
            39 => 8 + 2 * s + implementation,
            40 => 8 + s + implementation,
            41 => 2 * index(2),
            42 => 4 + coded(1, &[2, 6]) + s,
            43 => method + b,
            44 => index(42) + ty,
            _ => return None,
        };
        total = total.checked_add(count.checked_mul(size)?)?;
    }
    Some(total)
}
pub(super) fn counts(b: &[u8]) -> Option<Value> {
    let (pe, cli, size) = directory(b)?;
    let n = word(pe, 6)?;
    if !(1..=96).contains(&n) || size < 72 {
        return None;
    }
    let start = 24 + word(pe, 20)?;
    let sections = pe.get(start..start + 40 * n)?;
    let map = |addr: usize, len: usize| {
        let mut found = None;
        for section in sections.as_chunks::<40>().0 {
            let Some(delta) = addr.checked_sub(dword(section, 12)?) else {
                continue;
            };
            // With VirtualSize zero use SizeOfRawData as the mapped extent.
            let mapped = dword(section, 8)?;
            let end = delta.checked_add(len)?;
            if end > dword(section, 16)? || (mapped != 0 && end > mapped) {
                continue;
            }
            if found.is_some() {
                return None;
            }
            let offset = dword(section, 20)?.checked_add(delta)?;
            found = Some(b.get(offset..offset.checked_add(len)?)?);
        }
        found
    };
    let header = map(cli, size)?;
    if !(72..=size).contains(&dword(header, 0)?) {
        return None;
    }
    let meta = map(dword(header, 8)?, dword(header, 12)?)?;
    if !meta.starts_with(b"BSJB") {
        return None;
    }
    let version = dword(meta, 12)?;
    if !(1..=256).contains(&version) {
        return None;
    }
    let mut pos = 16 + version.next_multiple_of(4);
    let streams = word(meta, pos + 2)?;
    if !(1..=32).contains(&streams) {
        return None;
    }
    pos += 4;
    let mut tables = None;
    let mut ranges = Vec::new();
    for _ in 0..streams {
        let offset = dword(meta, pos)?;
        let len = dword(meta, pos + 4)?;
        let end = offset.checked_add(len)?;
        let data = meta.get(offset..end)?;
        ranges.push((offset, end));
        pos += 8;
        let name_len = meta.get(pos..)?.iter().take(32).position(|&v| v == 0)?;
        let name = meta.get(pos..pos + name_len)?;
        if name == b"#-" || (name == b"#~" && tables.replace(data).is_some()) {
            return None;
        }
        pos += (name_len + 1).next_multiple_of(4);
    }
    ranges.sort_unstable();
    if ranges.first()?.0 < pos || ranges.windows(2).any(|w| w[0].1 > w[1].0) {
        return None;
    }
    let t = tables?;
    let valid = u64::from_le_bytes(t.get(8..16)?.try_into().ok()?);
    let mut rows = [0; 64];
    let mut at = 24;
    if t.get(4..6)? != [2, 0] || valid >> 45 != 0 {
        return None;
    }
    for (id, count) in rows.iter_mut().enumerate() {
        if valid & (1u64 << id) != 0 {
            *count = dword(t, at)?;
            if matches!(id, 3 | 5 | 7 | 19 | 22 | 30 | 31) {
                return None;
            }
            at += 4;
        }
    }
    if rows[0] != 1 || payload_size(&rows, t[6])? > t.get(at..)?.len() {
        return None;
    }
    Some(
        json!({"streams":streams,"declared_rows":{"types":rows[2],"fields":rows[4],"methods":rows[6]},"verified":false}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn index_widths_follow_table_and_heap_sizes() {
        let mut rows = [0usize; 64];
        rows[2] = 1;
        rows[1] = 16384;
        rows[4] = 65536;
        assert_eq!(payload_size(&rows, 0), Some(18 + 16384 * 8 + 65536 * 6));
        assert_eq!(payload_size(&rows, 7), Some(22 + 16384 * 12 + 65536 * 10));
        rows[45] = 1;
        assert!(payload_size(&rows, 0).is_none());
    }
    #[test]
    fn anycpu_declared_counts_require_a_bounded_tables_stream() {
        let mut b = vec![0u8; 1024];
        b[..2].copy_from_slice(b"MZ");
        b[60] = 64;
        let pe = &mut b[64..];
        pe[..2].copy_from_slice(b"PE");
        pe[6] = 1;
        pe[20] = 224;
        let opt = &mut pe[24..];
        opt[..2].copy_from_slice(&0x10bu16.to_le_bytes());
        opt[92] = 16;
        opt[209] = 0x10;
        opt[212] = 72;
        let section = &mut opt[224..];
        section[13] = 0x10;
        section[17] = 2;
        section[21] = 2;
        let cli = &mut b[512..];
        cli[0] = 72;
        cli[8] = 128;
        cli[9] = 0x10;
        cli[13] = 1;
        let m = &mut cli[128..];
        m[..4].copy_from_slice(b"BSJB");
        m[12] = 4;
        m[22] = 1;
        m[24] = 40;
        m[28] = 200;
        m[32..34].copy_from_slice(b"#~");
        let t = &mut m[40..];
        t[4] = 2;
        t[8] = 0x55;
        t[24] = 1;
        t[28] = 2;
        t[32] = 3;
        t[36] = 4;
        assert!(has_cli(&b));
        assert_eq!(
            counts(&b).unwrap()["declared_rows"],
            json!({"types":2,"fields":3,"methods":4})
        );
        for len in 0..896 {
            assert!(counts(&b[..len]).is_none());
        }
        // 40 header bytes plus 10 + 28 + 18 + 56 bytes of rows.
        for len in [60, 151, 255] {
            b[640 + 28] = len;
            assert!(counts(&b).is_none());
        }
        b[640 + 28] = 152;
        assert!(counts(&b).is_some());
        b[680 + 6] = 7;
        assert!(counts(&b).is_none());
        b[680 + 6] = 0;
        b[64 + 24 + 224 + 8..64 + 24 + 224 + 12].copy_from_slice(&384u32.to_le_bytes());
        assert!(counts(&b).is_some());
        b[64 + 24 + 224 + 8..64 + 24 + 224 + 12].copy_from_slice(&383u32.to_le_bytes());
        assert!(counts(&b).is_none());
    }
}
