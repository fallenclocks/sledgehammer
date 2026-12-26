// Ported from fable-ext: crates/fablex-addrlib/src/lib.rs @ f52db8f
//! Finds things in a game image, on any build, in any game.
//!
//! A framework names what it needs (an [`Anchor`]: a function, a global, a vtable or a
//! struct field, with the [`Signature`]s that locate it) and this crate turns that name
//! into an address on whatever game build is running:
//!
//! 1. **Known build** (the EXE's SHA-256 is listed in the [`AnchorTable`]): the stored
//!    RVA is bounds checked before use.
//! 2. **Cached build** (seen before on this machine): RVAs come from the
//!    `addrlib/<sha256>.json` cache a previous scan wrote in the framework's runtime folder.
//! 3. **Unknown build** (a game patch the table has not caught up with): every anchor
//!    is rescanned with its signatures. Results are cached for the next boot.
//!
//! Only unique, kind-valid signatures can supply a target. A missing or ambiguous
//! signature allows fallback. When an anchor has multiple signatures, all such
//! targets must agree with one another and with any table or cached success.
//! A table offset can stand alone if all signatures fail.
//!
//! Signature kinds: unique byte [patterns](sig::Signature::Pattern), the code that
//! references a unique [string](sig::Signature::StringRef), a [vtable
//! slot](sig::Signature::VtableSlot) found through MSVC RTTI, the [name](registered) the
//! game registers a function under, and the displacement of an
//! instruction that reads a field ([`FieldDisp`](sig::Signature::FieldDisp) or the
//! instruction-decoded [`FieldInsn`](sig::Signature::FieldInsn)). [`rtti`] enumerates
//! every RTTI class in an image, which is how an explorer browses an undocumented engine.
//!
//! The crate knows nothing about any particular game, and holds no file format: a
//! framework keeps its own address table format and converts to [`AnchorTable`].
//! Discovery and patch-day repair, which run only on a developer's PC, are in
//! `sledgehammer-discover`.
//!
//! This crate forbids `unsafe` and has no OS dependencies. A framework hands it a byte
//! view of the mapped game image ([`PeImage::from_mapped`]); tools hand it the EXE file
//! from disk ([`PeImage::from_file_bytes`]).

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod anchor;
pub mod batch;
pub mod detour;
pub mod error;
#[cfg(feature = "address-package")]
pub mod package;
pub mod pattern;
pub mod pe;
pub mod pe_imports;
pub mod registered;
pub mod resolver;
pub mod rtti;
pub mod runtime_table;
pub mod rva;
pub mod shrt;
pub mod sig;
pub mod sqlite;
pub mod type_name;
pub mod x64;

#[cfg(any(test, feature = "test-support"))]
pub mod mock_world;
#[cfg(any(test, feature = "test-support"))]
pub mod testing;

pub use anchor::{
    classify_entry, is_valid_sha256, matches_bytes_at, Anchor, AnchorTable, BuildEntry, EntryState,
    HookPreference, TargetKind,
};
pub use batch::{batch_scan_unique, BatchScanStats, DEFAULT_MAX_THREADS};
pub use detour::{decode_jump, JumpKind, PrologueJump};
pub use error::{Error, SigError};
pub use pattern::{BytePattern, PatternError, ScanError};
pub use pe::{CodeState, PeImage, PeLayout, PeSection, RuntimeFunction, ScrambledCode};
pub use pe_imports::{
    parse_pe64_imports_from_file_bytes, parse_pe64_imports_from_mapped_image, PeImportEntry,
    PeImportSlot, PeImportTable,
};
pub use registered::{RegistryKey, RegistryVia};
pub use resolver::{
    missing_ids, resolve, resolve_with_holds, resolve_with_policy, resolve_with_stats, scan_anchor,
    scan_id, CacheFile, DomainLookupError, DomainQuarantine, Resolution, ResolutionHolds,
    ResolveFailure, ResolveOptions, ResolvePolicy, ResolveStats, Resolved, ResolvedSource,
    VerifiedCacheFile, VERIFIED_CACHE_FORMAT,
};
pub use rtti::{enumerate_classes, undecorate_type_name, RttiClass, RttiVtable};
pub use runtime_table::{RuntimeEntry, RuntimeTable, RUNTIME_TABLE_SCHEMA};
pub use rva::Rva;
pub use sig::{RipOperand, Signature, MAX_FIELD_OFFSET};
pub use sqlite::{find_sqlite, sqlite_sources, SqliteLibrary};
