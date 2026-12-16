// Ported from fable-ext: crates/forzatech-bridge/src/pe_imports.rs @ fb986d3
//
//! Static import table reader for PE32 and PE32+ images, with no `unsafe` and no OS
//! dependencies.
//!
//! Frameworks use it to log which system DLLs the game EXE imports (for example to see
//! whether a `version.dll`, `winhttp.dll` or `dinput8.dll` proxy will load, or which
//! other loaders such as Streamline or DirectStorage are present). Developer discovery
//! tooling uses [`PeImportTable::slots`] to resolve `call [rip+disp]` / `jmp [rip+disp]`
//! references to their imported API symbols. Works on raw file bytes and on a mapped
//! image.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

const IMAGE_DOS_SIGNATURE: u16 = 0x5A4D;
const IMAGE_NT_SIGNATURE: u32 = 0x0000_4550;
const IMAGE_NT_OPTIONAL_HDR32_MAGIC: u16 = 0x010B;
const IMAGE_NT_OPTIONAL_HDR64_MAGIC: u16 = 0x020B;
const IMAGE_ORDINAL_FLAG32: u32 = 0x8000_0000;
const IMAGE_ORDINAL_FLAG64: u64 = 0x8000_0000_0000_0000;
const DELAY_IMPORT_RVA_ATTR: u32 = 1;

const MAX_PE_HEADER_OFFSET: usize = 0x0100_0000;
const MAX_SECTIONS: usize = 1024;
const MAX_IMPORT_DESCRIPTORS: usize = 2048;
const MAX_THUNKS_PER_DLL: usize = 16_384;
const MAX_SYMBOL_NAME_LEN: usize = 1024;

/// Single imported DLL entry extracted from a PE/PE32+ Import Directory (`DataDirectory[1]`)
/// or Delay-Load Import Directory (`DataDirectory[13]`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeImportEntry {
    /// Imported module filename (e.g., `"dstorage.dll"`, `"version.dll"`).
    pub dll: String,
    /// Imported symbol names (or `"#<ordinal>"` for ordinal imports).
    pub functions: Vec<String>,
}

/// One resolved Import Address Table (IAT) or Delay-Load IAT pointer slot
/// (`FirstThunk + index * slot_size`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct PeImportSlot {
    /// RVA of the IAT slot referenced by `call [rip+disp]` / `jmp [rip+disp]`.
    pub iat_rva: u32,
    /// Imported module filename as recorded in the PE header (e.g., `"dxgi.dll"`).
    pub dll: String,
    /// Imported symbol name (or `"#<ordinal>"` for ordinal imports).
    pub symbol: String,
}

/// Parsed PE/PE32+ import table metadata (static imports plus delay-load imports).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeImportTable {
    /// `true` when Optional Header magic is PE32+ (`0x20B`); `false` for PE32 (`0x10B`).
    pub is_pe64: bool,
    /// COFF `Machine` identifier (e.g., `0x8664` for AMD64 / x86-64).
    pub machine: u16,
    /// Imported DLL entries in descriptor order (static followed by delay-load).
    pub imports: Vec<PeImportEntry>,
    /// Resolved static and delay-load IAT pointer slots, sorted by [`PeImportSlot::iat_rva`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub slots: Vec<PeImportSlot>,
}

impl PeImportTable {
    /// Returns `true` if `name` appears in `self.imports` (ASCII case-insensitive).
    #[must_use]
    pub fn has_dll(&self, name: &str) -> bool {
        self.imports
            .iter()
            .any(|entry| entry.dll.eq_ignore_ascii_case(name))
    }

    /// Returns the imported function list for `name` (ASCII case-insensitive), if present.
    #[must_use]
    pub fn functions_for_dll(&self, name: &str) -> Option<&[String]> {
        self.imports
            .iter()
            .find(|entry| entry.dll.eq_ignore_ascii_case(name))
            .map(|entry| entry.functions.as_slice())
    }

    /// Returns the imported symbol at IAT slot `iat_rva`, if present.
    #[must_use]
    pub fn slot_at(&self, iat_rva: u32) -> Option<&PeImportSlot> {
        let idx = self
            .slots
            .binary_search_by_key(&iat_rva, |slot| slot.iat_rva)
            .ok()?;
        self.slots.get(idx)
    }

    /// Returns all parsed IAT slots keyed by their RVA.
    #[must_use]
    pub fn slots_by_rva(&self) -> BTreeMap<u32, &PeImportSlot> {
        self.slots.iter().map(|s| (s.iat_rva, s)).collect()
    }
}

#[derive(Debug, Clone, Copy)]
struct PeSection {
    virtual_size: u32,
    virtual_address: u32,
    size_of_raw_data: u32,
    pointer_to_raw_data: u32,
}

#[derive(Debug)]
enum PeView<'a> {
    File {
        bytes: &'a [u8],
        sections: Vec<PeSection>,
    },
    Mapped {
        bytes: &'a [u8],
    },
}

impl<'a> PeView<'a> {
    fn is_mapped(&self) -> bool {
        matches!(self, Self::Mapped { .. })
    }

    fn rva_to_slice(&self, rva: u32, min_len: usize) -> Option<&'a [u8]> {
        match self {
            Self::File { bytes, sections } => {
                for sec in sections {
                    if sec.size_of_raw_data == 0 || rva < sec.virtual_address {
                        continue;
                    }
                    let delta = rva - sec.virtual_address;
                    let virtual_span = if sec.virtual_size == 0 {
                        sec.size_of_raw_data
                    } else {
                        sec.virtual_size.max(sec.size_of_raw_data)
                    };
                    if delta >= virtual_span || delta >= sec.size_of_raw_data {
                        continue;
                    }
                    let raw_start = sec.pointer_to_raw_data as usize;
                    let file_off = raw_start.checked_add(delta as usize)?;
                    let sec_end = raw_start
                        .checked_add(sec.size_of_raw_data as usize)?
                        .min(bytes.len());
                    if file_off.checked_add(min_len)? <= sec_end {
                        return bytes.get(file_off..sec_end);
                    }
                }
                None
            }
            Self::Mapped { bytes } => {
                let off = rva as usize;
                if off.checked_add(min_len)? <= bytes.len() {
                    bytes.get(off..)
                } else {
                    None
                }
            }
        }
    }

    fn read_u32_at_rva(&self, rva: u32) -> Option<u32> {
        let slice = self.rva_to_slice(rva, 4)?;
        read_u32(slice, 0)
    }

    fn read_u64_at_rva(&self, rva: u32) -> Option<u64> {
        let slice = self.rva_to_slice(rva, 8)?;
        read_u64(slice, 0)
    }

    fn read_cstr_at_rva(&self, rva: u32, max_len: usize) -> Option<String> {
        let slice = self.rva_to_slice(rva, 1)?;
        let limit = slice.len().min(max_len);
        let nul_pos = slice[..limit].iter().position(|&b| b == 0)?;
        let raw = &slice[..nul_pos];
        if raw.iter().any(|&b| b < 0x20 || b == 0x7F) {
            return None;
        }
        Some(String::from_utf8_lossy(raw).into_owned())
    }
}

/// Parses PE/PE32+ static and delay-load imports from raw on-disk executable/DLL bytes by
/// mapping RVAs through PE section headers (`[VirtualAddress, PointerToRawData, SizeOfRawData]`).
///
/// Returns `None` on truncated, malformed, or non-PE inputs without panicking.
#[must_use]
pub fn parse_pe64_imports_from_file_bytes(bytes: &[u8]) -> Option<PeImportTable> {
    parse_pe_imports_inner(bytes, false)
}

/// Parses PE/PE32+ static and delay-load imports from an in-memory mapped PE image slice
/// where RVAs map directly as offsets from the image base.
///
/// Returns `None` on truncated, malformed, or non-PE inputs without panicking.
#[must_use]
pub fn parse_pe64_imports_from_mapped_image(image: &[u8]) -> Option<PeImportTable> {
    parse_pe_imports_inner(image, true)
}

struct ParsedHeaders {
    is_pe64: bool,
    machine: u16,
    image_base: u64,
    num_sections: usize,
    import_rva: u32,
    delay_import_rva: u32,
    delay_import_size: u32,
    sec_table_off: usize,
}

fn parse_headers(data: &[u8], mapped: bool) -> Option<ParsedHeaders> {
    if data.len() < 0x40 {
        return None;
    }
    if read_u16(data, 0)? != IMAGE_DOS_SIGNATURE {
        return None;
    }
    let e_lfanew = read_u32(data, 0x3C)? as usize;
    if !(0x40..=MAX_PE_HEADER_OFFSET).contains(&e_lfanew) {
        return None;
    }
    if e_lfanew.checked_add(24)? > data.len() {
        return None;
    }
    if read_u32(data, e_lfanew)? != IMAGE_NT_SIGNATURE {
        return None;
    }

    let coff_off = e_lfanew.checked_add(4)?;
    let machine = read_u16(data, coff_off)?;
    let num_sections = read_u16(data, coff_off.checked_add(2)?)? as usize;
    let opt_size = read_u16(data, coff_off.checked_add(16)?)? as usize;

    if num_sections > MAX_SECTIONS {
        return None;
    }

    let opt_off = coff_off.checked_add(20)?;
    let sec_table_off = opt_off.checked_add(opt_size)?;
    if sec_table_off > data.len() {
        return None;
    }

    let sec_table_bytes = num_sections.checked_mul(40)?;
    if sec_table_off.checked_add(sec_table_bytes)? > data.len() {
        return None;
    }

    let magic = read_u16(data, opt_off)?;
    let (is_pe64, image_base, import_rva, delay_import_rva, delay_import_size, size_of_image) =
        match magic {
            IMAGE_NT_OPTIONAL_HDR64_MAGIC => {
                if opt_size < 112 {
                    return None;
                }
                let image_base = read_u64(data, opt_off + 24)?;
                let size_of_image = read_u32(data, opt_off + 56)? as usize;
                let num_dirs = read_u32(data, opt_off + 108)? as usize;
                let import_rva = if opt_size >= 128 && (num_dirs == 0 || num_dirs >= 2) {
                    read_u32(data, opt_off + 120)?
                } else {
                    0
                };
                let (delay_rva, delay_size) =
                    if opt_size >= 224 && (num_dirs == 0 || num_dirs >= 14) {
                        (
                            read_u32(data, opt_off + 216)?,
                            read_u32(data, opt_off + 220)?,
                        )
                    } else {
                        (0, 0)
                    };
                (
                    true,
                    image_base,
                    import_rva,
                    delay_rva,
                    delay_size,
                    size_of_image,
                )
            }
            IMAGE_NT_OPTIONAL_HDR32_MAGIC => {
                if opt_size < 96 {
                    return None;
                }
                let image_base = u64::from(read_u32(data, opt_off + 28)?);
                let size_of_image = read_u32(data, opt_off + 56)? as usize;
                let num_dirs = read_u32(data, opt_off + 92)? as usize;
                let import_rva = if opt_size >= 112 && (num_dirs == 0 || num_dirs >= 2) {
                    read_u32(data, opt_off + 104)?
                } else {
                    0
                };
                let (delay_rva, delay_size) =
                    if opt_size >= 208 && (num_dirs == 0 || num_dirs >= 14) {
                        (
                            read_u32(data, opt_off + 200)?,
                            read_u32(data, opt_off + 204)?,
                        )
                    } else {
                        (0, 0)
                    };
                (
                    false,
                    image_base,
                    import_rva,
                    delay_rva,
                    delay_size,
                    size_of_image,
                )
            }
            _ => return None,
        };

    if mapped && size_of_image != 0 && size_of_image < sec_table_off {
        return None;
    }

    Some(ParsedHeaders {
        is_pe64,
        machine,
        image_base,
        num_sections,
        import_rva,
        delay_import_rva,
        delay_import_size,
        sec_table_off,
    })
}

fn delay_field_to_rva(raw: u32, is_rva: bool, image_base: u64) -> Option<u32> {
    if raw == 0 {
        return Some(0);
    }
    if is_rva {
        Some(raw)
    } else {
        u32::try_from(u64::from(raw).checked_sub(image_base)?).ok()
    }
}

fn push_import_entry(imports: &mut Vec<PeImportEntry>, dll: String, functions: Vec<String>) {
    if let Some(existing) = imports
        .iter_mut()
        .find(|entry| entry.dll.eq_ignore_ascii_case(&dll))
    {
        for func in functions {
            if !existing.functions.iter().any(|f| f == &func) {
                existing.functions.push(func);
            }
        }
    } else {
        imports.push(PeImportEntry { dll, functions });
    }
}

fn parse_delay_imports(
    view: &PeView<'_>,
    hdr: &ParsedHeaders,
    imports: &mut Vec<PeImportEntry>,
    slots: &mut Vec<PeImportSlot>,
) {
    if hdr.delay_import_rva == 0 {
        return;
    }

    // Best-effort over DataDirectory[13] (`ImgDelayDescr`, 32 bytes each) so quirky delay-load
    // metadata on real binaries never discards valid static imports.
    for desc_idx in 0..MAX_IMPORT_DESCRIPTORS {
        let Some(desc_offset) = desc_idx.checked_mul(32).and_then(|v| u32::try_from(v).ok()) else {
            break;
        };
        if hdr.delay_import_size >= 32
            && desc_offset
                .checked_add(32)
                .is_none_or(|end| end > hdr.delay_import_size)
        {
            break;
        }
        let Some(desc_rva) = hdr.delay_import_rva.checked_add(desc_offset) else {
            break;
        };
        let Some(desc) = view.rva_to_slice(desc_rva, 32) else {
            break;
        };

        let Some(attrs) = read_u32(desc, 0) else {
            break;
        };
        let Some(dll_name_raw) = read_u32(desc, 4) else {
            break;
        };
        let Some(iat_raw) = read_u32(desc, 12) else {
            break;
        };
        let Some(int_raw) = read_u32(desc, 16) else {
            break;
        };

        if dll_name_raw == 0 && iat_raw == 0 && int_raw == 0 {
            break;
        }

        let is_rva = (attrs & DELAY_IMPORT_RVA_ATTR) != 0;
        let Some(dll_name_rva) = delay_field_to_rva(dll_name_raw, is_rva, hdr.image_base) else {
            break;
        };
        if dll_name_rva == 0 {
            break;
        }
        let Some(dll) = view.read_cstr_at_rva(dll_name_rva, MAX_SYMBOL_NAME_LEN) else {
            break;
        };
        if dll.is_empty() {
            break;
        }
        let iat_rva = delay_field_to_rva(iat_raw, is_rva, hdr.image_base).unwrap_or(0);
        let int_rva = delay_field_to_rva(int_raw, is_rva, hdr.image_base).unwrap_or(0);

        let mut functions = Vec::new();
        // Unlike static imports, a Delay IAT holds pointers to `__imp_load_*` stubs rather
        // than Hint/Name RVAs, so symbol names must come from the Delay INT (`rvaINT`).
        if int_rva != 0 {
            for thunk_idx in 0..MAX_THUNKS_PER_DLL {
                let Some((entry_off, symbol)) = (if hdr.is_pe64 {
                    let entry_off = thunk_idx.checked_mul(8).and_then(|v| u32::try_from(v).ok());
                    let Some(entry_off) = entry_off else {
                        break;
                    };
                    let Some(entry_rva) = int_rva.checked_add(entry_off) else {
                        break;
                    };
                    let Some(thunk) = view.read_u64_at_rva(entry_rva) else {
                        break;
                    };
                    if thunk == 0 {
                        break;
                    }
                    let sym = if (thunk & IMAGE_ORDINAL_FLAG64) != 0 {
                        Some(format!("#{}", thunk & 0xFFFF))
                    } else {
                        let hint_rva = if is_rva {
                            u32::try_from(thunk).ok().map(|v| v & 0x7FFF_FFFF)
                        } else {
                            thunk
                                .checked_sub(hdr.image_base)
                                .and_then(|v| u32::try_from(v).ok())
                                .map(|v| v & 0x7FFF_FFFF)
                        };
                        hint_rva
                            .and_then(|h| h.checked_add(2))
                            .and_then(|n| view.read_cstr_at_rva(n, MAX_SYMBOL_NAME_LEN))
                            .filter(|s| !s.is_empty())
                    };
                    sym.map(|s| (entry_off, s))
                } else {
                    let entry_off = thunk_idx.checked_mul(4).and_then(|v| u32::try_from(v).ok());
                    let Some(entry_off) = entry_off else {
                        break;
                    };
                    let Some(entry_rva) = int_rva.checked_add(entry_off) else {
                        break;
                    };
                    let Some(thunk) = view.read_u32_at_rva(entry_rva) else {
                        break;
                    };
                    if thunk == 0 {
                        break;
                    }
                    let sym = if (thunk & IMAGE_ORDINAL_FLAG32) != 0 {
                        Some(format!("#{}", thunk & 0xFFFF))
                    } else {
                        delay_field_to_rva(thunk, is_rva, hdr.image_base)
                            .map(|v| v & 0x7FFF_FFFF)
                            .and_then(|h| h.checked_add(2))
                            .and_then(|n| view.read_cstr_at_rva(n, MAX_SYMBOL_NAME_LEN))
                            .filter(|s| !s.is_empty())
                    };
                    sym.map(|s| (entry_off, s))
                }) else {
                    break;
                };

                if iat_rva != 0 {
                    if let Some(slot_rva) = iat_rva.checked_add(entry_off) {
                        slots.push(PeImportSlot {
                            iat_rva: slot_rva,
                            dll: dll.clone(),
                            symbol: symbol.clone(),
                        });
                    }
                }
                functions.push(symbol);
            }
        }

        push_import_entry(imports, dll, functions);
    }
}

fn parse_pe_imports_inner(data: &[u8], mapped: bool) -> Option<PeImportTable> {
    let hdr = parse_headers(data, mapped)?;

    if hdr.import_rva == 0 && hdr.delay_import_rva == 0 {
        return Some(PeImportTable {
            is_pe64: hdr.is_pe64,
            machine: hdr.machine,
            imports: Vec::new(),
            slots: Vec::new(),
        });
    }

    let view = if mapped {
        PeView::Mapped { bytes: data }
    } else {
        let mut sections = Vec::with_capacity(hdr.num_sections);
        for idx in 0..hdr.num_sections {
            let off = hdr.sec_table_off + idx * 40;
            let virtual_size = read_u32(data, off + 8)?;
            let virtual_address = read_u32(data, off + 12)?;
            let size_of_raw_data = read_u32(data, off + 16)?;
            let pointer_to_raw_data = read_u32(data, off + 20)?;
            sections.push(PeSection {
                virtual_size,
                virtual_address,
                size_of_raw_data,
                pointer_to_raw_data,
            });
        }
        PeView::File {
            bytes: data,
            sections,
        }
    };

    let mut imports = Vec::new();
    let mut slots = Vec::new();
    if hdr.import_rva != 0 {
        for desc_idx in 0..MAX_IMPORT_DESCRIPTORS {
            let desc_offset = u32::try_from(desc_idx.checked_mul(20)?).ok()?;
            let desc_rva = hdr.import_rva.checked_add(desc_offset)?;
            let desc = view.rva_to_slice(desc_rva, 20)?;

            let orig_first_thunk = read_u32(desc, 0)?;
            let name_rva = read_u32(desc, 12)?;
            let first_thunk = read_u32(desc, 16)?;

            if orig_first_thunk == 0 && name_rva == 0 && first_thunk == 0 {
                break;
            }
            if name_rva == 0 {
                return None;
            }

            let dll = view.read_cstr_at_rva(name_rva, MAX_SYMBOL_NAME_LEN)?;
            if dll.is_empty() {
                return None;
            }

            let using_ilt = orig_first_thunk != 0;
            let thunk_base_rva = if using_ilt {
                orig_first_thunk
            } else {
                first_thunk
            };

            let mut functions = Vec::new();
            if thunk_base_rva != 0 {
                for thunk_idx in 0..MAX_THUNKS_PER_DLL {
                    let (entry_off, symbol) = if hdr.is_pe64 {
                        let entry_off = u32::try_from(thunk_idx.checked_mul(8)?).ok()?;
                        let entry_rva = thunk_base_rva.checked_add(entry_off)?;
                        let thunk = view.read_u64_at_rva(entry_rva)?;
                        if thunk == 0 {
                            break;
                        }
                        let sym = if (thunk & IMAGE_ORDINAL_FLAG64) != 0 {
                            format!("#{}", thunk & 0xFFFF)
                        } else {
                            if thunk > u64::from(u32::MAX) {
                                if !using_ilt && view.is_mapped() {
                                    break;
                                }
                                return None;
                            }
                            let hint_name_rva = (thunk as u32) & 0x7FFF_FFFF;
                            let name_ptr_rva = hint_name_rva.checked_add(2)?;
                            match view.read_cstr_at_rva(name_ptr_rva, MAX_SYMBOL_NAME_LEN) {
                                Some(sym) if !sym.is_empty() => sym,
                                _ if !using_ilt && view.is_mapped() => break,
                                _ => return None,
                            }
                        };
                        (entry_off, sym)
                    } else {
                        let entry_off = u32::try_from(thunk_idx.checked_mul(4)?).ok()?;
                        let entry_rva = thunk_base_rva.checked_add(entry_off)?;
                        let thunk = view.read_u32_at_rva(entry_rva)?;
                        if thunk == 0 {
                            break;
                        }
                        let sym = if (thunk & IMAGE_ORDINAL_FLAG32) != 0 {
                            format!("#{}", thunk & 0xFFFF)
                        } else {
                            let hint_name_rva = thunk & 0x7FFF_FFFF;
                            let name_ptr_rva = hint_name_rva.checked_add(2)?;
                            match view.read_cstr_at_rva(name_ptr_rva, MAX_SYMBOL_NAME_LEN) {
                                Some(sym) if !sym.is_empty() => sym,
                                _ if !using_ilt && view.is_mapped() => break,
                                _ => return None,
                            }
                        };
                        (entry_off, sym)
                    };

                    if first_thunk != 0 {
                        if let Some(iat_rva) = first_thunk.checked_add(entry_off) {
                            slots.push(PeImportSlot {
                                iat_rva,
                                dll: dll.clone(),
                                symbol: symbol.clone(),
                            });
                        }
                    }
                    functions.push(symbol);
                }
            }

            push_import_entry(&mut imports, dll, functions);
        }
    }

    parse_delay_imports(&view, &hdr, &mut imports, &mut slots);

    slots.sort_by_key(|slot| slot.iat_rva);
    slots.dedup_by_key(|slot| slot.iat_rva);

    Some(PeImportTable {
        is_pe64: hdr.is_pe64,
        machine: hdr.machine,
        imports,
        slots,
    })
}

fn read_u16(data: &[u8], offset: usize) -> Option<u16> {
    let end = offset.checked_add(2)?;
    let bytes: [u8; 2] = data.get(offset..end)?.try_into().ok()?;
    Some(u16::from_le_bytes(bytes))
}

fn read_u32(data: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let bytes: [u8; 4] = data.get(offset..end)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

fn read_u64(data: &[u8], offset: usize) -> Option<u64> {
    let end = offset.checked_add(8)?;
    let bytes: [u8; 8] = data.get(offset..end)?.try_into().ok()?;
    Some(u64::from_le_bytes(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_u16(buf: &mut [u8], off: usize, val: u16) {
        buf[off..off + 2].copy_from_slice(&val.to_le_bytes());
    }

    fn write_u32(buf: &mut [u8], off: usize, val: u32) {
        buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
    }

    fn write_u64(buf: &mut [u8], off: usize, val: u64) {
        buf[off..off + 8].copy_from_slice(&val.to_le_bytes());
    }

    enum SynthLayout {
        FileWithRdata,
        MappedImage,
    }

    fn build_synthetic_pe64(
        specs: &[(&str, &[&str])],
        layout: SynthLayout,
        overwrite_mapped_iat: bool,
    ) -> (Vec<u8>, Vec<(u32, String, String)>) {
        // Headers fit inside 0x200 bytes; .rdata lives at RVA 0x2000 (file raw ptr 0x200 or mapped 0x2000).
        const RDATA_RVA: u32 = 0x2000;
        let rdata_file_off: usize = match layout {
            SynthLayout::FileWithRdata => 0x200,
            SynthLayout::MappedImage => RDATA_RVA as usize,
        };

        let mut rdata = Vec::<u8>::new();
        let desc_table_bytes = (specs.len() + 1) * 20;
        rdata.resize(desc_table_bytes, 0);

        struct BuiltEntry {
            ilt_rel: u32,
            iat_rel: u32,
            dll_name_rel: u32,
        }
        let mut built = Vec::with_capacity(specs.len());
        let mut expected_slots = Vec::new();

        for (dll, funcs) in specs {
            // Align to 8 bytes for thunks
            while !rdata.len().is_multiple_of(8) {
                rdata.push(0);
            }
            let ilt_rel = u32::try_from(rdata.len()).unwrap();
            let ilt_bytes = (funcs.len() + 1) * 8;
            rdata.resize(rdata.len() + ilt_bytes, 0);

            let iat_rel = u32::try_from(rdata.len()).unwrap();
            rdata.resize(rdata.len() + ilt_bytes, 0);

            for (i, func) in funcs.iter().enumerate() {
                let thunk_val = if let Some(ord_str) = func.strip_prefix('#') {
                    let ord: u64 = ord_str.parse().unwrap();
                    IMAGE_ORDINAL_FLAG64 | ord
                } else {
                    while !rdata.len().is_multiple_of(2) {
                        rdata.push(0);
                    }
                    let hint_rel = u32::try_from(rdata.len()).unwrap();
                    rdata.extend_from_slice(&0u16.to_le_bytes());
                    rdata.extend_from_slice(func.as_bytes());
                    rdata.push(0);
                    u64::from(RDATA_RVA + hint_rel)
                };
                write_u64(&mut rdata, ilt_rel as usize + i * 8, thunk_val);
                let iat_val = if overwrite_mapped_iat {
                    0x7FF8_DEAD_0000_0000u64 + (i as u64) * 0x10
                } else {
                    thunk_val
                };
                write_u64(&mut rdata, iat_rel as usize + i * 8, iat_val);
                expected_slots.push((
                    RDATA_RVA + iat_rel + (i * 8) as u32,
                    (*dll).to_owned(),
                    (*func).to_owned(),
                ));
            }

            let dll_name_rel = u32::try_from(rdata.len()).unwrap();
            rdata.extend_from_slice(dll.as_bytes());
            rdata.push(0);

            built.push(BuiltEntry {
                ilt_rel,
                iat_rel,
                dll_name_rel,
            });
        }

        for (i, entry) in built.iter().enumerate() {
            let base = i * 20;
            write_u32(&mut rdata, base, RDATA_RVA + entry.ilt_rel);
            write_u32(&mut rdata, base + 12, RDATA_RVA + entry.dll_name_rel);
            write_u32(&mut rdata, base + 16, RDATA_RVA + entry.iat_rel);
        }

        let rdata_size = u32::try_from(rdata.len()).unwrap();
        let total_len = rdata_file_off + rdata.len();
        let mut buf = vec![0u8; total_len];

        // DOS header
        write_u16(&mut buf, 0, IMAGE_DOS_SIGNATURE);
        let lfanew: usize = 0x80;
        write_u32(&mut buf, 0x3C, u32::try_from(lfanew).unwrap());

        // PE signature + COFF header
        write_u32(&mut buf, lfanew, IMAGE_NT_SIGNATURE);
        let coff = lfanew + 4;
        write_u16(&mut buf, coff, 0x8664); // AMD64
        write_u16(&mut buf, coff + 2, 1); // NumberOfSections
        write_u16(&mut buf, coff + 16, 240); // SizeOfOptionalHeader (PE32+)

        // Optional header (PE32+)
        let opt = coff + 20;
        write_u16(&mut buf, opt, IMAGE_NT_OPTIONAL_HDR64_MAGIC);
        write_u32(&mut buf, opt + 56, RDATA_RVA + rdata_size); // SizeOfImage
        write_u32(&mut buf, opt + 60, 0x200); // SizeOfHeaders
        write_u32(&mut buf, opt + 108, 16); // NumberOfRvaAndSizes
                                            // DataDirectory[1] = Import Table
        write_u32(&mut buf, opt + 120, RDATA_RVA);
        write_u32(
            &mut buf,
            opt + 124,
            u32::try_from(desc_table_bytes).unwrap(),
        );

        // Section[0]: .rdata
        let sec = opt + 240;
        buf[sec..sec + 6].copy_from_slice(b".rdata");
        write_u32(&mut buf, sec + 8, rdata_size); // VirtualSize
        write_u32(&mut buf, sec + 12, RDATA_RVA); // VirtualAddress
        write_u32(&mut buf, sec + 16, rdata_size); // SizeOfRawData
        write_u32(&mut buf, sec + 20, u32::try_from(rdata_file_off).unwrap()); // PointerToRawData

        buf[rdata_file_off..rdata_file_off + rdata.len()].copy_from_slice(&rdata);
        (buf, expected_slots)
    }

    #[test]
    fn parses_synthetic_pe64_file_and_mapped_imports_with_iat_slots() {
        let specs: &[(&str, &[&str])] = &[
            (
                "version.dll",
                &["GetFileVersionInfoSizeW", "VerQueryValueW"],
            ),
            ("dstorage.dll", &["DStorageGetFactory"]),
            ("sl.interposer.dll", &["slInit", "#42"]),
            ("steam_api64.dll", &["SteamAPI_Init"]),
            ("d3d12.dll", &["D3D12CreateDevice"]),
        ];

        for (layout, overwrite_iat) in [
            (SynthLayout::FileWithRdata, false),
            (SynthLayout::MappedImage, false),
            (SynthLayout::MappedImage, true),
        ] {
            let is_mapped = matches!(layout, SynthLayout::MappedImage);
            let (bytes, expected_slots) = build_synthetic_pe64(specs, layout, overwrite_iat);
            let table = if is_mapped {
                parse_pe64_imports_from_mapped_image(&bytes).expect("valid mapped PE64")
            } else {
                parse_pe64_imports_from_file_bytes(&bytes).expect("valid file PE64")
            };

            assert!(table.is_pe64);
            assert_eq!(table.machine, 0x8664);
            assert_eq!(table.imports.len(), 5);
            assert!(table.has_dll("VERSION.DLL"));
            assert!(table.has_dll("dstorage.dll"));
            assert!(table.has_dll("sl.interposer.dll"));
            assert!(table.has_dll("steam_api64.dll"));
            assert!(table.has_dll("D3D12.dll"));
            assert!(!table.has_dll("winhttp.dll"));

            assert_eq!(
                table.functions_for_dll("dstorage.dll").unwrap(),
                &["DStorageGetFactory".to_string()]
            );
            assert_eq!(
                table.functions_for_dll("sl.interposer.dll").unwrap(),
                &["slInit".to_string(), "#42".to_string()]
            );

            assert_eq!(table.slots.len(), expected_slots.len());
            for (rva, dll, symbol) in expected_slots {
                let slot = table
                    .slot_at(rva)
                    .unwrap_or_else(|| panic!("missing IAT slot at 0x{rva:X}"));
                assert_eq!(slot.dll, dll);
                assert_eq!(slot.symbol, symbol);
            }
            assert!(table.slot_at(0xFFFF_0000).is_none());
        }
    }

    #[test]
    fn handles_pe64_with_no_import_directory() {
        let (mut bytes, _) = build_synthetic_pe64(
            &[("kernel32.dll", &["ExitProcess"])],
            SynthLayout::FileWithRdata,
            false,
        );
        // Zero DataDirectory[1]
        let opt = 0x80 + 4 + 20;
        write_u32(&mut bytes, opt + 120, 0);
        write_u32(&mut bytes, opt + 124, 0);

        let table = parse_pe64_imports_from_file_bytes(&bytes).unwrap();
        assert!(table.is_pe64);
        assert!(table.imports.is_empty());
        assert!(table.slots.is_empty());
    }

    #[test]
    fn rejects_truncated_and_corrupt_inputs_without_panicking() {
        assert!(parse_pe64_imports_from_file_bytes(&[]).is_none());
        assert!(parse_pe64_imports_from_mapped_image(&[]).is_none());
        assert!(parse_pe64_imports_from_file_bytes(b"ELF\x7fnot-a-pe").is_none());

        let (valid, _) = build_synthetic_pe64(
            &[("d3d12.dll", &["D3D12CreateDevice"])],
            SynthLayout::FileWithRdata,
            false,
        );
        // Truncate at every prefix length
        for cut in 0..valid.len() {
            let _ = parse_pe64_imports_from_file_bytes(&valid[..cut]);
            let _ = parse_pe64_imports_from_mapped_image(&valid[..cut]);
        }

        // Corrupt e_lfanew to huge out-of-bounds offset
        let mut bad_lfanew = valid.clone();
        write_u32(&mut bad_lfanew, 0x3C, 0x7FFF_FFFF);
        assert!(parse_pe64_imports_from_file_bytes(&bad_lfanew).is_none());
        assert!(parse_pe64_imports_from_mapped_image(&bad_lfanew).is_none());

        // Corrupt Import Directory RVA out of bounds
        let mut bad_imp_rva = valid.clone();
        let opt = 0x80 + 4 + 20;
        write_u32(&mut bad_imp_rva, opt + 120, 0xDEAD_BEEF);
        assert!(parse_pe64_imports_from_file_bytes(&bad_imp_rva).is_none());
        assert!(parse_pe64_imports_from_mapped_image(&bad_imp_rva).is_none());

        // Corrupt section table count
        let mut bad_sections = valid;
        write_u16(&mut bad_sections, 0x80 + 4 + 2, u16::MAX);
        assert!(parse_pe64_imports_from_file_bytes(&bad_sections).is_none());
    }

    fn build_synthetic_pe64_with_delay_load(
        static_specs: &[(&str, &[&str])],
        delay_specs: &[(&str, &[&str])],
        layout: SynthLayout,
    ) -> (Vec<u8>, Vec<(u32, String, String)>) {
        const RDATA_RVA: u32 = 0x2000;
        let rdata_file_off: usize = match layout {
            SynthLayout::FileWithRdata => 0x200,
            SynthLayout::MappedImage => RDATA_RVA as usize,
        };

        let mut rdata = Vec::<u8>::new();
        let mut expected_slots = Vec::new();

        let import_dir_rva = if static_specs.is_empty() {
            0
        } else {
            RDATA_RVA
        };
        let import_dir_size = if static_specs.is_empty() {
            0
        } else {
            (static_specs.len() + 1) * 20
        };
        rdata.resize(import_dir_size, 0);

        for (desc_i, (dll, funcs)) in static_specs.iter().enumerate() {
            while !rdata.len().is_multiple_of(8) {
                rdata.push(0);
            }
            let ilt_rel = u32::try_from(rdata.len()).unwrap();
            let table_bytes = (funcs.len() + 1) * 8;
            rdata.resize(rdata.len() + table_bytes, 0);

            let iat_rel = u32::try_from(rdata.len()).unwrap();
            rdata.resize(rdata.len() + table_bytes, 0);

            for (j, func) in funcs.iter().enumerate() {
                let thunk_val = if let Some(ord_str) = func.strip_prefix('#') {
                    let ord: u64 = ord_str.parse().unwrap();
                    IMAGE_ORDINAL_FLAG64 | ord
                } else {
                    while !rdata.len().is_multiple_of(2) {
                        rdata.push(0);
                    }
                    let hint_rel = u32::try_from(rdata.len()).unwrap();
                    rdata.extend_from_slice(&0u16.to_le_bytes());
                    rdata.extend_from_slice(func.as_bytes());
                    rdata.push(0);
                    u64::from(RDATA_RVA + hint_rel)
                };
                write_u64(&mut rdata, ilt_rel as usize + j * 8, thunk_val);
                write_u64(&mut rdata, iat_rel as usize + j * 8, thunk_val);
                expected_slots.push((
                    RDATA_RVA + iat_rel + (j * 8) as u32,
                    (*dll).to_owned(),
                    (*func).to_owned(),
                ));
            }

            let dll_rel = u32::try_from(rdata.len()).unwrap();
            rdata.extend_from_slice(dll.as_bytes());
            rdata.push(0);

            let base = desc_i * 20;
            write_u32(&mut rdata, base, RDATA_RVA + ilt_rel);
            write_u32(&mut rdata, base + 12, RDATA_RVA + dll_rel);
            write_u32(&mut rdata, base + 16, RDATA_RVA + iat_rel);
        }

        // Delay-Load Import Directory (`DataDirectory[13]`, 32 bytes per `ImgDelayDescr`).
        while !rdata.len().is_multiple_of(8) {
            rdata.push(0);
        }
        let delay_dir_rel = u32::try_from(rdata.len()).unwrap();
        let delay_dir_size = if delay_specs.is_empty() {
            0
        } else {
            (delay_specs.len() + 1) * 32
        };
        rdata.resize(rdata.len() + delay_dir_size, 0);

        for (desc_i, (dll, funcs)) in delay_specs.iter().enumerate() {
            while !rdata.len().is_multiple_of(8) {
                rdata.push(0);
            }
            let int_rel = u32::try_from(rdata.len()).unwrap();
            let table_bytes = (funcs.len() + 1) * 8;
            rdata.resize(rdata.len() + table_bytes, 0);

            let iat_rel = u32::try_from(rdata.len()).unwrap();
            rdata.resize(rdata.len() + table_bytes, 0);

            for (j, func) in funcs.iter().enumerate() {
                let thunk_val = if let Some(ord_str) = func.strip_prefix('#') {
                    let ord: u64 = ord_str.parse().unwrap();
                    IMAGE_ORDINAL_FLAG64 | ord
                } else {
                    while !rdata.len().is_multiple_of(2) {
                        rdata.push(0);
                    }
                    let hint_rel = u32::try_from(rdata.len()).unwrap();
                    rdata.extend_from_slice(&0u16.to_le_bytes());
                    rdata.extend_from_slice(func.as_bytes());
                    rdata.push(0);
                    u64::from(RDATA_RVA + hint_rel)
                };
                write_u64(&mut rdata, int_rel as usize + j * 8, thunk_val);
                // Delay IAT slots initially point to `__imp_load_*` stubs, not Hint/Name RVAs.
                let stub_va = 0x1_4000_9000u64 + (j as u64) * 0x10;
                write_u64(&mut rdata, iat_rel as usize + j * 8, stub_va);
                expected_slots.push((
                    RDATA_RVA + iat_rel + (j * 8) as u32,
                    (*dll).to_owned(),
                    (*func).to_owned(),
                ));
            }

            let dll_rel = u32::try_from(rdata.len()).unwrap();
            rdata.extend_from_slice(dll.as_bytes());
            rdata.push(0);

            let base = delay_dir_rel as usize + desc_i * 32;
            write_u32(&mut rdata, base, DELAY_IMPORT_RVA_ATTR); // grAttrs = RVA-based
            write_u32(&mut rdata, base + 4, RDATA_RVA + dll_rel); // rvaDLLName
            write_u32(&mut rdata, base + 12, RDATA_RVA + iat_rel); // rvaIAT
            write_u32(&mut rdata, base + 16, RDATA_RVA + int_rel); // rvaINT
        }

        let rdata_size = u32::try_from(rdata.len()).unwrap();
        let total_len = rdata_file_off + rdata.len();
        let mut buf = vec![0u8; total_len];

        write_u16(&mut buf, 0, IMAGE_DOS_SIGNATURE);
        let lfanew: usize = 0x80;
        write_u32(&mut buf, 0x3C, u32::try_from(lfanew).unwrap());

        write_u32(&mut buf, lfanew, IMAGE_NT_SIGNATURE);
        let coff = lfanew + 4;
        write_u16(&mut buf, coff, 0x8664);
        write_u16(&mut buf, coff + 2, 1);
        write_u16(&mut buf, coff + 16, 240);

        let opt = coff + 20;
        write_u16(&mut buf, opt, IMAGE_NT_OPTIONAL_HDR64_MAGIC);
        write_u64(&mut buf, opt + 24, 0x1_4000_0000);
        write_u32(&mut buf, opt + 56, RDATA_RVA + rdata_size);
        write_u32(&mut buf, opt + 60, 0x200);
        write_u32(&mut buf, opt + 108, 16);
        write_u32(&mut buf, opt + 120, import_dir_rva);
        write_u32(&mut buf, opt + 124, u32::try_from(import_dir_size).unwrap());
        if !delay_specs.is_empty() {
            write_u32(&mut buf, opt + 216, RDATA_RVA + delay_dir_rel);
            write_u32(&mut buf, opt + 220, u32::try_from(delay_dir_size).unwrap());
        }

        let sec = opt + 240;
        buf[sec..sec + 6].copy_from_slice(b".rdata");
        write_u32(&mut buf, sec + 8, rdata_size);
        write_u32(&mut buf, sec + 12, RDATA_RVA);
        write_u32(&mut buf, sec + 16, rdata_size);
        write_u32(&mut buf, sec + 20, u32::try_from(rdata_file_off).unwrap());

        buf[rdata_file_off..rdata_file_off + rdata.len()].copy_from_slice(&rdata);
        (buf, expected_slots)
    }

    #[test]
    fn parses_pe64_delay_load_imports_with_and_without_static_imports() {
        let static_specs: &[(&str, &[&str])] = &[("kernel32.dll", &["CreateFileW"])];
        let delay_specs: &[(&str, &[&str])] = &[
            ("dxgi.dll", &["CreateDXGIFactory2"]),
            ("d3d12.dll", &["D3D12CreateDevice", "#101"]),
            ("KERNEL32.dll", &["ReadFile"]),
        ];

        for layout in [SynthLayout::FileWithRdata, SynthLayout::MappedImage] {
            let is_mapped = matches!(layout, SynthLayout::MappedImage);
            let (bytes, expected_slots) =
                build_synthetic_pe64_with_delay_load(static_specs, delay_specs, layout);
            let table = if is_mapped {
                parse_pe64_imports_from_mapped_image(&bytes).expect("valid mapped PE64")
            } else {
                parse_pe64_imports_from_file_bytes(&bytes).expect("valid file PE64")
            };

            assert!(table.has_dll("dxgi.dll"));
            assert!(table.has_dll("d3d12.dll"));
            assert!(table.has_dll("kernel32.dll"));
            // Duplicate DLL across static + delay-load merges into one PeImportEntry.
            assert_eq!(table.imports.len(), 3);
            assert_eq!(
                table.functions_for_dll("kernel32.dll").unwrap(),
                &["CreateFileW".to_string(), "ReadFile".to_string()]
            );
            assert_eq!(
                table.functions_for_dll("d3d12.dll").unwrap(),
                &["D3D12CreateDevice".to_string(), "#101".to_string()]
            );
            assert_eq!(table.slots.len(), expected_slots.len());
            for (rva, dll, sym) in expected_slots {
                let slot = table.slot_at(rva).expect("delay/static IAT slot");
                assert_eq!(slot.dll, dll);
                assert_eq!(slot.symbol, sym);
            }
        }

        // Delay-load-only PE (DataDirectory[1] == 0) still parses cleanly.
        let (delay_only, delay_slots) = build_synthetic_pe64_with_delay_load(
            &[],
            &[("dxgi.dll", &["CreateDXGIFactory2"])],
            SynthLayout::FileWithRdata,
        );
        let table = parse_pe64_imports_from_file_bytes(&delay_only).expect("delay-only PE64");
        assert!(table.has_dll("dxgi.dll"));
        assert_eq!(table.slots.len(), delay_slots.len());

        // Corrupt DataDirectory[13] must not discard valid static imports.
        let (mut corrupt_delay, _) = build_synthetic_pe64_with_delay_load(
            static_specs,
            delay_specs,
            SynthLayout::FileWithRdata,
        );
        let opt = 0x80 + 4 + 20;
        write_u32(&mut corrupt_delay, opt + 216, 0xDEAD_BEEF);
        let table =
            parse_pe64_imports_from_file_bytes(&corrupt_delay).expect("static imports preserved");
        assert!(table.has_dll("kernel32.dll"));
        assert!(!table.has_dll("dxgi.dll"));
    }
}
