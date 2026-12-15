//! Static import table reader for PE32 and PE32+ images, re-exported from
//! [`sledgehammer_scan::pe_imports`] along with the filesystem convenience wrapper
//! [`read_exe_imports`].

#![forbid(unsafe_code)]

pub use sledgehammer_scan::pe_imports::{
    parse_pe64_imports_from_file_bytes, parse_pe64_imports_from_mapped_image, PeImportEntry,
    PeImportSlot, PeImportTable,
};

/// Reads `path` and parses its static imports. `None` when the file can't be read or isn't
/// a well-formed PE image.
#[must_use]
pub fn read_exe_imports(path: &std::path::Path) -> Option<PeImportTable> {
    let bytes = std::fs::read(path).ok()?;
    parse_pe64_imports_from_file_bytes(&bytes)
}
