//! Typed bindings: the last stage of the discovery pipeline.
//!
//! [`bind`] turns the names in a [`NameBook`] into an [`AnchorTable`]: one function
//! anchor per name whose [`Evidence`] reaches a floor, with signatures proposed by
//! [`propose_registered`] (the name the game registers it under, if any) and
//! [`discover::propose_signatures`] (strings the function uses first, a byte pattern
//! as the fallback) and checked to resolve back to the same function. The table also
//! records every bound RVA for the scanned build, so a framework skips the scan on that
//! build and falls back to the signatures on the next one.
//!
//! [`rust_bindings`] writes the matching Rust: one `Binding<F>` constant per anchor,
//! with the evidence in its doc comment and a typed function pointer when the name
//! carries a [`FnSig`]. The file depends on nothing, so a framework can drop it into
//! any crate.
//!
//! Both outputs hold the game's names and strings: keep them on the developer's PC.
//!
//! [`discover::propose_signatures`]: crate::discover::propose_signatures

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use sledgehammer_scan::{
    Anchor, AnchorTable, BuildEntry, HookPreference, PeImage, Rva, Signature, TargetKind,
};

use crate::catalog::Catalog;
use crate::discover::{data_strings, propose_signatures, CodeRef, StringHit};
use crate::locator_synth::detect_icf_shared_rvas;
use crate::naming::{Evidence, NameBook, NameRecord};
use crate::registered::propose_registered;

/// Most parameters a [`FnSig`] may have.
pub const MAX_PARAMS: usize = 16;

/// Most characters in a signature string.
pub const MAX_SIG_LEN: usize = 300;

/// Most strings tried as anchors for one function.
const MAX_STRING_ANCHORS: usize = 8;

/// One parameter or return type of a [`FnSig`]. A closed set, so the generated Rust
/// always compiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AbiType {
    /// No value (return only).
    Void,
    /// `bool` (one byte).
    Bool,
    /// `i8`.
    I8,
    /// `i16`.
    I16,
    /// `i32`.
    I32,
    /// `i64`.
    I64,
    /// `u8`.
    U8,
    /// `u16`.
    U16,
    /// `u32`.
    U32,
    /// `u64`.
    U64,
    /// `isize`.
    Isize,
    /// `usize`.
    Usize,
    /// `f32`.
    F32,
    /// `f64`.
    F64,
    /// Any pointer: `*mut c_void`.
    Ptr,
    /// A NUL-terminated string: `*const c_char`.
    Cstr,
}

impl AbiType {
    const ALL: [(&'static str, Self); 16] = [
        ("void", Self::Void),
        ("bool", Self::Bool),
        ("i8", Self::I8),
        ("i16", Self::I16),
        ("i32", Self::I32),
        ("i64", Self::I64),
        ("u8", Self::U8),
        ("u16", Self::U16),
        ("u32", Self::U32),
        ("u64", Self::U64),
        ("isize", Self::Isize),
        ("usize", Self::Usize),
        ("f32", Self::F32),
        ("f64", Self::F64),
        ("ptr", Self::Ptr),
        ("cstr", Self::Cstr),
    ];

    /// The word used in signature strings.
    #[must_use]
    pub fn word(self) -> &'static str {
        Self::ALL
            .iter()
            .find(|(_, t)| *t == self)
            .map_or("void", |(w, _)| w)
    }

    fn parse(word: &str) -> Option<Self> {
        Self::ALL.iter().find(|(w, _)| *w == word).map(|(_, t)| *t)
    }

    fn rust(self) -> &'static str {
        match self {
            Self::Void => "()",
            Self::Bool => "bool",
            Self::I8 => "i8",
            Self::I16 => "i16",
            Self::I32 => "i32",
            Self::I64 => "i64",
            Self::U8 => "u8",
            Self::U16 => "u16",
            Self::U32 => "u32",
            Self::U64 => "u64",
            Self::Isize => "isize",
            Self::Usize => "usize",
            Self::F32 => "f32",
            Self::F64 => "f64",
            Self::Ptr => "*mut ::core::ffi::c_void",
            Self::Cstr => "*const ::core::ffi::c_char",
        }
    }
}

/// A function's parameter and return types, written `fn(ptr, f32) -> bool`.
///
/// The words are those of [`AbiType`]; `-> void` or no arrow means no return value.
/// The calling convention is the platform's C convention (Windows x64 has one).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FnSig {
    /// Parameter types, in order.
    pub params: Vec<AbiType>,
    /// Return type.
    pub ret: AbiType,
}

impl FnSig {
    /// Parses `fn(ptr, f32) -> bool`.
    ///
    /// # Errors
    ///
    /// Says what is wrong in words, listing the allowed type words when one is unknown.
    pub fn parse(text: &str) -> Result<Self, String> {
        if text.len() > MAX_SIG_LEN {
            return Err(format!("a signature is at most {MAX_SIG_LEN} characters"));
        }
        let t = text.trim();
        let rest = t
            .strip_prefix("fn")
            .map(str::trim_start)
            .and_then(|r| r.strip_prefix('('))
            .ok_or("a signature looks like fn(ptr, f32) -> bool")?;
        let (inside, after) = rest
            .split_once(')')
            .ok_or("missing ')' after the parameters")?;
        let word = |w: &str| {
            AbiType::parse(w).ok_or_else(|| {
                let all: Vec<&str> = AbiType::ALL.iter().map(|(w, _)| *w).collect();
                format!("unknown type '{w}'; use one of {}", all.join(", "))
            })
        };
        let mut params = Vec::new();
        if !inside.trim().is_empty() {
            for p in inside.split(',') {
                let p = p.trim();
                let ty = word(p)?;
                if ty == AbiType::Void {
                    return Err("void is only a return type".into());
                }
                params.push(ty);
            }
        }
        if params.len() > MAX_PARAMS {
            return Err(format!("at most {MAX_PARAMS} parameters"));
        }
        let after = after.trim();
        let ret = if after.is_empty() {
            AbiType::Void
        } else {
            word(
                after
                    .strip_prefix("->")
                    .ok_or("expected '-> <type>' after the parameters")?
                    .trim(),
            )?
        };
        Ok(Self { params, ret })
    }

    /// The Rust function pointer type.
    #[must_use]
    pub fn rust(&self) -> String {
        let params: Vec<&str> = self.params.iter().map(|p| p.rust()).collect();
        let mut out = format!("unsafe extern \"C\" fn({})", params.join(", "));
        if self.ret != AbiType::Void {
            let _ = write!(out, " -> {}", self.ret.rust());
        }
        out
    }
}

impl std::fmt::Display for FnSig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let params: Vec<&str> = self.params.iter().map(|p| p.word()).collect();
        write!(f, "fn({})", params.join(", "))?;
        if self.ret != AbiType::Void {
            write!(f, " -> {}", self.ret.word())?;
        }
        Ok(())
    }
}

/// Which names [`bind`] turns into anchors.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BindOptions {
    /// Lowest evidence grade bound. The default, [`Evidence::RttiSlot`], leaves out
    /// AI proposals the game has not confirmed.
    pub min_evidence: Evidence,
    /// Lowest confidence bound.
    pub min_confidence: f32,
}

impl Default for BindOptions {
    fn default() -> Self {
        Self {
            min_evidence: Evidence::RttiSlot,
            min_confidence: 0.0,
        }
    }
}

/// One anchor [`bind`] made.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct BoundName {
    /// Anchor key: the name, or `name@0xRVA` when two functions share a name.
    pub anchor: String,
    /// The function on the scanned build.
    pub rva: Rva,
    /// The name record it came from.
    pub record: NameRecord,
    /// Signatures in the anchor, by kind: `string_ref`, `pattern`.
    pub signature_kinds: Vec<&'static str>,
}

/// A name [`bind`] left out, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Skipped {
    /// The function.
    pub rva: Rva,
    /// Its name.
    pub name: String,
    /// Why, in words.
    pub reason: String,
}

/// What [`bind`] produced.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Bindings {
    /// The anchor table, with this build's offsets filled in.
    pub table: AnchorTable,
    /// Every bound name, in anchor-key order.
    pub bound: Vec<BoundName>,
    /// Names below the floors (counted, not listed).
    pub below_floor: usize,
    /// Names that reached the floors but got no working signature.
    pub skipped: Vec<Skipped>,
}

/// Counts from [`Bindings`], safe to share.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BindCounts {
    /// Anchors made.
    pub bound: usize,
    /// Anchors with a string signature.
    pub with_string_ref: usize,
    /// Anchors with the name the game registers the function under.
    #[serde(default)]
    pub with_registered_name: usize,
    /// Anchors with only a byte pattern.
    pub pattern_only: usize,
    /// Anchors with a typed signature.
    pub typed: usize,
    /// Names below the floors.
    pub below_floor: usize,
    /// Names with no working signature.
    pub skipped: usize,
}

impl Bindings {
    /// Counts only.
    #[must_use]
    pub fn counts(&self) -> BindCounts {
        let with = |kind| {
            let has = |b: &&BoundName| b.signature_kinds.contains(&kind);
            self.bound.iter().filter(has).count()
        };
        let pattern_only = |b: &&BoundName| b.signature_kinds.iter().all(|k| *k == "pattern");
        BindCounts {
            bound: self.bound.len(),
            with_string_ref: with("string_ref"),
            with_registered_name: with("registered_name"),
            pattern_only: self.bound.iter().filter(pattern_only).count(),
            typed: self
                .bound
                .iter()
                .filter(|b| b.record.signature.is_some())
                .count(),
            below_floor: self.below_floor,
            skipped: self.skipped.len(),
        }
    }
}

fn signature_kind(sig: &Signature) -> &'static str {
    match sig {
        Signature::Pattern { .. } => "pattern",
        Signature::StringRef { .. } => "string_ref",
        Signature::VtableSlot { .. } => "vtable_slot",
        Signature::FieldDisp { .. } => "field_disp",
        Signature::FieldInsn { .. } => "field_insn",
        Signature::RegisteredName { .. } => "registered_name",
    }
}

/// Turns every name at or above `options`' floors into a function anchor.
///
/// `catalog` supplies the strings each function uses (from [`crate::catalog::harvest`]
/// of the same image), and `exe_sha256` keys this build's offsets in the table. Each
/// signature is resolved again before it is kept, so the table resolves on this build
/// by construction.
///
/// # Errors
/// The book is invalid, unbound, or associated with another EXE build.
pub fn bind(
    image: &PeImage<'_>,
    exe_sha256: &str,
    catalog: &Catalog,
    book: &NameBook,
    options: &BindOptions,
) -> Result<Bindings, String> {
    book.check(exe_sha256)?;
    // The old live_traced floor was higher than registry and archive
    // evidence. Demoting the grade must not silently broaden an old policy.
    let floor = match options.min_evidence {
        Evidence::LiveTraced => Evidence::MutationVerified,
        grade => grade,
    };
    // How many data-section strings share each text: a string_ref needs exactly one.
    let mut text_count: HashMap<String, usize> = HashMap::new();
    for (_, t) in data_strings(image) {
        *text_count.entry(t).or_default() += 1;
    }
    // Strings used by each function.
    let mut by_function: HashMap<u32, Vec<StringHit>> = HashMap::new();
    for s in &catalog.strings {
        let refs: Vec<CodeRef> = s
            .uses
            .iter()
            .map(|u| CodeRef {
                insn: u.insn,
                function: u.function,
            })
            .collect();
        let hit = StringHit {
            rva: s.rva,
            text: s.text.clone(),
            unique: text_count.get(&s.text).copied().unwrap_or(0) == 1,
            refs,
        };
        let mut seen = Vec::new();
        for f in s.uses.iter().filter_map(|u| u.function) {
            if !seen.contains(&f.0) {
                seen.push(f.0);
                by_function.entry(f.0).or_default().push(hit.clone());
            }
        }
    }

    let mut name_count: HashMap<&str, usize> = HashMap::new();
    for r in book.names.values().filter(|r| !r.evidence.is_suggestion()) {
        *name_count.entry(r.name.as_str()).or_default() += 1;
    }

    let rvas: Vec<Rva> = book.names.values().map(|r| r.rva).collect();
    let mut registered: HashMap<Rva, Signature> = propose_registered(image, catalog, &rvas)
        .into_iter()
        .zip(rvas)
        .filter_map(|(proposals, rva)| Some((rva, proposals.into_iter().next()?.signature)))
        .collect();

    let icf_shared_rvas = detect_icf_shared_rvas(catalog);
    let mut table = AnchorTable::new();
    let mut offsets = BTreeMap::new();
    let mut bound = Vec::new();
    let mut skipped = Vec::new();
    let mut below_floor = 0;
    for record in book.names.values() {
        if record.evidence.is_suggestion()
            || record.evidence < floor
            || record.confidence < options.min_confidence
        {
            below_floor += 1;
            continue;
        }
        let rva = record.rva;
        let mut strings = by_function.remove(&rva.0).unwrap_or_default();
        // Unique, singly referenced strings first; long ones are rarer.
        strings.sort_by_key(|h| {
            (
                !(h.unique && h.refs.len() == 1),
                std::cmp::Reverse(h.text.len()),
            )
        });
        strings.truncate(MAX_STRING_ANCHORS);
        let (proposals, notes) = propose_signatures(image, rva, &strings);
        let mut signatures: Vec<Signature> = Vec::new();
        for p in proposals {
            if p.signature.resolve(image) == Ok(rva) && !signatures.contains(&p.signature) {
                signatures.push(p.signature);
            }
        }
        // One string signature and the pattern are enough; more only slow scans.
        if let Some(first_string) = signatures
            .iter()
            .position(|s| matches!(s, Signature::StringRef { .. }))
        {
            let keep_string = signatures[first_string].clone();
            signatures.retain(|s| !matches!(s, Signature::StringRef { .. }));
            signatures.insert(0, keep_string);
        }
        if let Some(by_name) = registered.remove(&rva) {
            signatures.insert(0, by_name);
        }
        if signatures.is_empty() {
            skipped.push(Skipped {
                rva,
                name: record.name.clone(),
                reason: notes.last().map_or_else(
                    || "no signature resolves back to it".into(),
                    |n| n.chars().take(160).collect(),
                ),
            });
            continue;
        }
        let anchor_key = if name_count.get(record.name.as_str()).copied().unwrap_or(0) > 1 {
            format!("{}@{rva}", record.name)
        } else {
            record.name.clone()
        };
        let signature_kinds = signatures.iter().map(signature_kind).collect();
        let mut anchor = Anchor::new(TargetKind::Function, signatures);
        if icf_shared_rvas.contains(&rva.0) {
            let has_vtable_slot = anchor
                .signatures
                .iter()
                .any(|s| matches!(s, Signature::VtableSlot { .. }));
            anchor.icf_shared = true;
            anchor.hook_mechanism = Some(if has_vtable_slot {
                HookPreference::RdataVtableSlot
            } else {
                HookPreference::IntraFuncCallSite
            });
        }
        table.anchors.insert(anchor_key.clone(), anchor);
        offsets.insert(anchor_key.clone(), rva);
        bound.push(BoundName {
            anchor: anchor_key,
            rva,
            record: record.clone(),
            signature_kinds,
        });
    }
    if !offsets.is_empty() {
        table.builds.insert(
            exe_sha256.to_ascii_lowercase(),
            BuildEntry {
                exe_version: String::new(),
                steam_build_id: None,
                offsets,
                held: std::collections::BTreeSet::new(),
            },
        );
    }
    bound.sort_by(|a, b| a.anchor.cmp(&b.anchor));
    Ok(Bindings {
        table,
        bound,
        below_floor,
        skipped,
    })
}

/// A Rust identifier for `name` in `UPPER_SNAKE_CASE`: `game::Ped::vf3` becomes
/// `GAME__PED__VF3`. Characters that cannot appear become `_`, and a leading digit gets
/// a `_` in front.
#[must_use]
pub fn rust_ident(name: &str) -> String {
    let mut out: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect();
    if out.is_empty() || out.starts_with(|c: char| c.is_ascii_digit()) {
        out.insert(0, '_');
    }
    if out == "_" {
        out.push('_');
    }
    out
}

/// Text safe inside a `///` comment: one line, no control characters.
fn doc_text(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

/// Rust source for `bindings`: one `Binding<F>` constant per anchor in a `bindings`
/// module and a function type per anchor in `fns`, plus the small `Binding` type that
/// turns a resolved address into the typed pointer. The file needs no dependency.
#[must_use]
pub fn rust_bindings(bindings: &Bindings, exe_sha256: &str) -> String {
    let mut src = String::new();
    let _ = writeln!(
        src,
        "// Generated by `sledgehammer-discover bind`. Do not edit: run it again.\n\
         // Holds the game's own names: keep it out of public repositories.\n\
         //\n\
         // Scanned build (SHA-256): {}\n\
         // Anchors: {}\n",
        exe_sha256.to_ascii_lowercase(),
        bindings.bound.len()
    );
    src.push_str(
        "#![allow(dead_code, clippy::all)]\n\n\
         /// A function anchor and its type. Resolve `ANCHOR` through the anchor table, \
         then call [`Binding::at`] with the absolute address.\n\
         #[derive(Clone, Copy)]\n\
         pub struct Binding<F> {\n\
         \x20   /// Key in the anchor table.\n\
         \x20   pub anchor: &'static str,\n\
         \x20   /// RVA on the scanned build (the table holds it too).\n\
         \x20   pub rva: u32,\n\
         \x20   /// `true` when the function type came from a recorded signature; `false` \
         means a placeholder `fn()`.\n\
         \x20   pub typed: bool,\n\
         \x20   _f: ::core::marker::PhantomData<F>,\n\
         }\n\n\
         impl<F: Copy> Binding<F> {\n\
         \x20   /// The function at `address` as `F`.\n\
         \x20   ///\n\
         \x20   /// # Safety\n\
         \x20   ///\n\
         \x20   /// `address` must be where this anchor resolved in the running game, and `F` \
         must match the function. Untyped bindings use a placeholder type.\n\
         \x20   pub unsafe fn at(&self, address: usize) -> F {\n\
         \x20       assert!(::core::mem::size_of::<F>() == ::core::mem::size_of::<usize>());\n\
         \x20       ::core::mem::transmute_copy(&address)\n\
         \x20   }\n\
         }\n\n",
    );

    // Identifiers, made unique.
    let mut used: HashMap<String, usize> = HashMap::new();
    let idents: Vec<String> = bindings
        .bound
        .iter()
        .map(|b| {
            let base = rust_ident(&b.anchor);
            let n = used.entry(base.clone()).or_default();
            *n += 1;
            if *n == 1 {
                base
            } else {
                format!("{base}_{:X}", b.rva.0)
            }
        })
        .collect();

    src.push_str(
        "/// Function types, one per anchor.\n\
         #[allow(non_camel_case_types)]\n\
         pub mod fns {\n",
    );
    for (b, ident) in bindings.bound.iter().zip(&idents) {
        let (ty, note) = match b.record.signature.as_deref().map(FnSig::parse) {
            Some(Ok(sig)) => (sig.rust(), format!("`{sig}`")),
            Some(Err(_)) | None => (
                "unsafe extern \"C\" fn()".to_owned(),
                "signature unknown (placeholder)".to_owned(),
            ),
        };
        let _ = writeln!(src, "    /// {}: {note}", doc_text(&b.anchor));
        let _ = writeln!(src, "    pub type {ident} = {ty};");
    }
    src.push_str("}\n\n");

    src.push_str(
        "/// One constant per anchor.\npub mod bindings {\n    use super::{fns, Binding};\n\n",
    );
    for (b, ident) in bindings.bound.iter().zip(&idents) {
        let r = &b.record;
        let typed = matches!(r.signature.as_deref().map(FnSig::parse), Some(Ok(_)));
        let _ = writeln!(src, "    /// `{}`", doc_text(&b.anchor).replace('`', "'"));
        let _ = writeln!(src, "    ///");
        let _ = writeln!(
            src,
            "    /// Evidence: {} (confidence {:.2}). Signatures: {}.",
            r.evidence.word(),
            r.confidence,
            b.signature_kinds.join(", ")
        );
        for n in r.notes.iter().take(3) {
            let _ = writeln!(src, "    /// Note: {}", doc_text(n));
        }
        let _ = writeln!(
            src,
            "    pub const {ident}: Binding<fns::{ident}> = Binding {{ anchor: {:?}, rva: {:#X}, typed: {typed}, _f: ::core::marker::PhantomData }};",
            b.anchor, b.rva.0
        );
    }
    src.push_str("}\n");
    src
}
