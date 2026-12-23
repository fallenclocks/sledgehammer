//! Finding a function by the name the game itself registers it under.
//!
//! Many engines keep lists that pair a name with a function: script functions, console
//! commands, event handlers. The name is the engine's own key, so it stays when an update
//! moves or recompiles the function. [`Signature::RegisteredName`](crate::Signature) reads
//! such a list on the running build:
//!
//! * [`RegistryVia::Table`]: rows in a data section, each with a name and a function.
//! * [`RegistryVia::Call`]: one function called again and again with a name and a function
//!   as arguments.
//!
//! The same name can stand in several lists, and a name beside a function pointer is not
//! always a list. So a signature also names other entries of its list (`beside`). A list
//! counts only when more than half of them, and at least two, are in it, and the name must
//! lead to one function in all lists that count. Nothing is guessed.
//!
//! Only names and calls that are in the image are found. A list that the game builds in
//! allocated memory from other data is not.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::batch::BatchScanStats;
use crate::error::SigError;
use crate::pe::PeImage;
use crate::rva::Rva;
use crate::sig::{ambiguous, Signature};
use crate::x64;

/// Fewest other entries a signature must name.
pub const MIN_BESIDE: usize = 2;
/// Most other entries a signature may name.
pub const MAX_BESIDE: usize = 8;
/// Shortest name, in bytes.
pub const MIN_NAME_LEN: usize = 2;
/// Longest name, in bytes.
pub const MAX_NAME_LEN: usize = 256;
/// Largest table row, in bytes.
pub const MAX_ROW_SIZE: u32 = 256;

/// Furthest a function without unwind data is followed back from a name it loads.
const MAX_THUNK_BYTES: u32 = 128;

/// What a list uses as its key.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistryKey {
    /// A pointer to the NUL-terminated name.
    #[default]
    Text,
    /// A pointer to the NUL-terminated UTF-16 name (`wchar_t`).
    WideText,
    /// A 64-bit number, usually a hash of the name. Written `0x...`.
    Hash64,
    /// A 32-bit number, usually a hash of the name. Written `0x...`.
    Hash32,
}

impl RegistryKey {
    const fn is_hash(self) -> bool {
        matches!(self, Self::Hash64 | Self::Hash32)
    }
}

#[allow(clippy::trivially_copy_pass_by_ref)]
pub(crate) fn is_text(key: &RegistryKey) -> bool {
    *key == RegistryKey::Text
}

/// How a list pairs its names with its functions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum RegistryVia {
    /// Rows in a data section.
    Table {
        /// Row size in bytes. A row of 8 bytes holds two 32-bit image-relative addresses
        /// (or a 32-bit hash and one). Any other row holds 64-bit values.
        stride: u32,
        /// Offset of the name in a row.
        name_at: u32,
        /// Offset of the function in a row.
        target_at: u32,
    },
    /// Calls to one registration function.
    Call {
        /// Which argument holds the name (0 = first, at most 3).
        name_arg: u8,
        /// Which argument holds the function (0 = first, at most 3).
        target_arg: u8,
    },
}

/// Borrowed parts of a [`Signature::RegisteredName`].
#[derive(Debug, Clone, Copy)]
pub(crate) struct Query<'a> {
    pub name: &'a str,
    pub key: RegistryKey,
    pub beside: &'a [String],
    pub via: RegistryVia,
}

impl<'a> Query<'a> {
    pub(crate) fn of(sig: &'a Signature) -> Option<Self> {
        match sig {
            Signature::RegisteredName {
                name,
                key,
                beside,
                via,
            } => Some(Self {
                name,
                key: *key,
                beside,
                via: *via,
            }),
            _ => None,
        }
    }

    pub(crate) fn describe(&self) -> String {
        let place = match self.via {
            RegistryVia::Table { .. } => "table",
            RegistryVia::Call { .. } => "calls",
        };
        format!("registered name \"{}\" ({place})", self.name)
    }

    pub(crate) fn validate(&self) -> Result<(), String> {
        if !(MIN_BESIDE..=MAX_BESIDE).contains(&self.beside.len()) {
            return Err(format!(
                "registered_name needs {MIN_BESIDE} to {MAX_BESIDE} other names in 'beside', not {}",
                self.beside.len()
            ));
        }
        let mut seen = HashSet::new();
        for text in std::iter::once(self.name).chain(self.beside.iter().map(String::as_str)) {
            let wanted = Wanted::new(self.key, text)?;
            if !seen.insert(wanted) {
                return Err(format!("registered_name lists \"{text}\" twice"));
            }
        }
        match self.via {
            RegistryVia::Table {
                stride,
                name_at,
                target_at,
            } => {
                let slot = slot_size(stride);
                if !(8..=MAX_ROW_SIZE).contains(&stride) || stride % 8 != 0 {
                    return Err(format!(
                        "table stride {stride} is not a multiple of 8 up to {MAX_ROW_SIZE}"
                    ));
                }
                if stride == 8 && self.key == RegistryKey::Hash64 {
                    return Err("a row of 8 bytes has no room for a 64-bit hash".to_owned());
                }
                for at in [name_at, target_at] {
                    if at % slot != 0 || at >= stride {
                        return Err(format!(
                            "offset {at} is not a {slot}-byte slot of a row of {stride} bytes"
                        ));
                    }
                }
                if name_at == target_at {
                    return Err("name_at and target_at are the same".to_owned());
                }
            }
            RegistryVia::Call {
                name_arg,
                target_arg,
            } => {
                if name_arg > 3 || target_arg > 3 || name_arg == target_arg {
                    return Err(format!(
                        "name_arg {name_arg} and target_arg {target_arg} must be two different \
                         arguments from 0 to 3"
                    ));
                }
            }
        }
        Ok(())
    }

    /// How many of `beside` a list must hold to count.
    fn quorum(&self) -> usize {
        (self.beside.len() / 2 + 1).max(MIN_BESIDE)
    }
}

const fn slot_size(stride: u32) -> u32 {
    if stride == 8 {
        4
    } else {
        8
    }
}

/// One key looked for in the image.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Wanted<'a> {
    Text(&'a str),
    WideText(&'a str),
    Hash(RegistryKey, u64),
}

impl<'a> Wanted<'a> {
    fn new(key: RegistryKey, text: &'a str) -> Result<Self, String> {
        if !key.is_hash() {
            if !(MIN_NAME_LEN..=MAX_NAME_LEN).contains(&text.len()) || text.contains('\0') {
                return Err(format!(
                    "registered name \"{text}\" must have {MIN_NAME_LEN} to {MAX_NAME_LEN} \
                     bytes and no NUL"
                ));
            }
            return Ok(if key == RegistryKey::Text {
                Self::Text(text)
            } else {
                Self::WideText(text)
            });
        }
        let value = text
            .strip_prefix("0x")
            .and_then(|hex| u64::from_str_radix(hex, 16).ok())
            .ok_or_else(|| format!("hash '{text}' is not written as 0x and hex digits"))?;
        if value == 0 || (key == RegistryKey::Hash32 && u32::try_from(value).is_err()) {
            return Err(format!("hash '{text}' does not fit the key"));
        }
        Ok(Self::Hash(key, value))
    }
}

/// Index into the list of wanted keys.
type KeyId = usize;

/// Quickly rules out most values that are not wanted, by 16 of their bits.
struct Filter(Vec<u64>);

impl Filter {
    fn new(wanted: impl Iterator<Item = u16>) -> Self {
        let mut bits = vec![0u64; 1024];
        for w in wanted {
            bits[usize::from(w >> 6)] |= 1 << (w & 63);
        }
        Self(bits)
    }

    fn may_hold(&self, value: u16) -> bool {
        self.0[usize::from(value >> 6)] & (1 << (value & 63)) != 0
    }
}

/// Every wanted key, and where the image holds it.
#[derive(Default)]
struct Keys<'a> {
    ids: HashMap<Wanted<'a>, KeyId>,
    /// Start of every copy of a wanted text.
    text_at: HashMap<u32, KeyId>,
}

impl<'a> Keys<'a> {
    fn collect(queries: &[Query<'a>]) -> Self {
        let mut keys = Self::default();
        for q in queries {
            for text in std::iter::once(q.name).chain(q.beside.iter().map(String::as_str)) {
                if let Ok(wanted) = Wanted::new(q.key, text) {
                    let next = keys.ids.len();
                    keys.ids.entry(wanted).or_insert(next);
                }
            }
        }
        keys
    }

    fn id(&self, key: RegistryKey, text: &str) -> Option<KeyId> {
        self.ids.get(&Wanted::new(key, text).ok()?).copied()
    }

    fn hash(&self, key: RegistryKey, value: u64) -> Option<KeyId> {
        self.ids.get(&Wanted::Hash(key, value)).copied()
    }

    /// The low 16 bits of every value that a slot can hold for a wanted key. An image base
    /// is a multiple of 64 KiB, so they are the same in a pointer and in its RVA.
    fn slot_filter(&self) -> Filter {
        let hashes = self.ids.keys().filter_map(|w| match w {
            Wanted::Hash(_, v) => Some(*v as u16),
            _ => None,
        });
        Filter::new(self.text_at.keys().map(|&at| at as u16).chain(hashes))
    }

    /// Finds every NUL-terminated copy of the wanted texts, in one sweep for each width.
    fn find_texts(&mut self, image: &PeImage<'_>, stats: &mut BatchScanStats) {
        let mut narrow: HashMap<Vec<u8>, KeyId> = HashMap::new();
        let mut wide: HashMap<Vec<u8>, KeyId> = HashMap::new();
        for (wanted, &id) in &self.ids {
            match wanted {
                Wanted::Text(t) => {
                    narrow.insert(t.as_bytes().to_vec(), id);
                }
                Wanted::WideText(t) => {
                    wide.insert(t.encode_utf16().flat_map(u16::to_le_bytes).collect(), id);
                }
                Wanted::Hash(..) => {}
            }
        }
        stats.strings_scanned += narrow.len() + wide.len();
        if !narrow.is_empty() {
            stats.full_data_passes += 1;
            for (section, bytes) in image.data_sections() {
                let ends = memchr::memchr_iter(0, bytes);
                ends_with(&narrow, bytes, ends, 1, |at, id| {
                    self.text_at.insert(section.virtual_address + at as u32, id);
                });
            }
        }
        if !wide.is_empty() {
            stats.full_data_passes += 1;
            for (section, bytes) in image.data_sections() {
                let units = bytes.as_chunks::<2>().0.iter().enumerate();
                let ends = units.filter(|(_, u)| **u == [0, 0]).map(|(i, _)| i * 2);
                ends_with(&wide, bytes, ends, 2, |at, id| {
                    self.text_at.insert(section.virtual_address + at as u32, id);
                });
            }
        }
    }
}

/// Reports every wanted text that stands right before one of the terminators at `ends`,
/// and does not reach over the one before. A linker may store a text as the end of a longer
/// one, so what stands before the text does not matter.
fn ends_with(
    texts: &HashMap<Vec<u8>, KeyId>,
    bytes: &[u8],
    ends: impl Iterator<Item = usize>,
    unit: usize,
    mut found: impl FnMut(usize, KeyId),
) {
    // Every text has at least two units. The low bytes of its last two rule most out.
    let last = |text: &[u8]| {
        let at = text.len() - unit;
        u16::from_le_bytes([text[at - unit], text[at]])
    };
    let filter = Filter::new(texts.keys().map(|t| last(t)));
    let lengths: BTreeSet<usize> = texts.keys().map(Vec::len).collect();
    let mut start = 0usize;
    for end in ends {
        if end - start < 2 * unit || !filter.may_hold(last(&bytes[start..end])) {
            start = end + unit;
            continue;
        }
        for len in lengths.iter().take_while(|&&len| len <= end - start) {
            if let Some(&id) = texts.get(&bytes[end - len..end]) {
                found(end - len, id);
            }
        }
        start = end + unit;
    }
}

/// Resolves many [`Signature::RegisteredName`]s in one go, in the order given. Any other
/// kind of signature is not found.
#[must_use]
pub fn resolve_names(image: &PeImage<'_>, signatures: &[Signature]) -> Vec<Result<Rva, SigError>> {
    let queries: Vec<Query<'_>> = signatures.iter().filter_map(Query::of).collect();
    let mut found = resolve_all(image, &queries, &mut BatchScanStats::default()).into_iter();
    signatures
        .iter()
        .map(|s| {
            Query::of(s)
                .and_then(|_| found.next())
                .unwrap_or_else(|| Err(SigError::NotFound { what: s.describe() }))
        })
        .collect()
}

/// Resolves every [`Signature::RegisteredName`] of `queries`, sweeping the image a fixed
/// number of times however many there are.
pub(crate) fn resolve_all(
    image: &PeImage<'_>,
    queries: &[Query<'_>],
    stats: &mut BatchScanStats,
) -> Vec<Result<Rva, SigError>> {
    if queries.is_empty() {
        return Vec::new();
    }
    let mut keys = Keys::collect(queries);
    keys.find_texts(image, stats);
    let tables = Tables::find(image, queries, &keys, stats);
    let calls = Calls::find(image, queries, &keys, stats);
    queries
        .iter()
        .map(|q| {
            let what = q.describe();
            let targets = match q.via {
                RegistryVia::Table { .. } => tables.targets(image, q, &keys),
                RegistryVia::Call {
                    name_arg,
                    target_arg,
                } => calls.targets(q, &keys, usize::from(name_arg), usize::from(target_arg)),
            };
            let targets: Vec<u32> = targets.into_iter().collect();
            match targets.as_slice() {
                [] => Err(SigError::NotFound { what }),
                [only] => Ok(Rva(*only)),
                _ => Err(ambiguous(what, targets)),
            }
        })
        .collect()
}

/// What a data slot holds: a wanted key, by the size of the slot.
struct Tables {
    /// Places of each wanted key in a 64-bit slot.
    wide: BTreeMap<KeyId, Vec<u32>>,
    /// Places of each wanted key in a 32-bit slot.
    narrow: BTreeMap<KeyId, Vec<u32>>,
}

impl Tables {
    fn find(
        image: &PeImage<'_>,
        queries: &[Query<'_>],
        keys: &Keys<'_>,
        stats: &mut BatchScanStats,
    ) -> Self {
        let mut out = Self {
            wide: BTreeMap::new(),
            narrow: BTreeMap::new(),
        };
        let uses = |narrow: bool| {
            queries.iter().any(
                |q| matches!(q.via, RegistryVia::Table { stride, .. } if (stride == 8) == narrow),
            )
        };
        let (any_wide, any_narrow) = (uses(false), uses(true));
        if any_wide || any_narrow {
            stats.full_data_passes += 1;
        }
        let base = image.image_base();
        let filter = keys.slot_filter();
        for (section, bytes) in image.data_sections() {
            if any_wide {
                for (i, slot) in bytes.as_chunks::<8>().0.iter().enumerate() {
                    let value = u64::from_le_bytes(*slot);
                    if value == 0 || !filter.may_hold(value as u16) {
                        continue;
                    }
                    let text = value
                        .checked_sub(base)
                        .and_then(|r| u32::try_from(r).ok())
                        .and_then(|r| keys.text_at.get(&r).copied());
                    let at = section.virtual_address + (i * 8) as u32;
                    let hash32 = || {
                        (value <= u64::from(u32::MAX))
                            .then(|| keys.hash(RegistryKey::Hash32, value))
                            .flatten()
                    };
                    for id in [text, keys.hash(RegistryKey::Hash64, value), hash32()]
                        .into_iter()
                        .flatten()
                    {
                        out.wide.entry(id).or_default().push(at);
                    }
                }
            }
            if any_narrow {
                for (i, slot) in bytes.as_chunks::<4>().0.iter().enumerate() {
                    let value = u32::from_le_bytes(*slot);
                    if value == 0 || !filter.may_hold(value as u16) {
                        continue;
                    }
                    let at = section.virtual_address + (i * 4) as u32;
                    for id in [
                        keys.text_at.get(&value).copied(),
                        keys.hash(RegistryKey::Hash32, u64::from(value)),
                    ]
                    .into_iter()
                    .flatten()
                    {
                        out.narrow.entry(id).or_default().push(at);
                    }
                }
            }
        }
        out
    }

    /// Starts of the rows whose name slot holds `id`.
    fn rows(&self, id: Option<KeyId>, stride: u32, name_at: u32) -> impl Iterator<Item = u32> + '_ {
        let places = if stride == 8 {
            &self.narrow
        } else {
            &self.wide
        };
        id.and_then(|id| places.get(&id))
            .into_iter()
            .flatten()
            .filter_map(move |at| at.checked_sub(name_at))
    }

    fn targets(&self, image: &PeImage<'_>, q: &Query<'_>, keys: &Keys<'_>) -> BTreeSet<u32> {
        let RegistryVia::Table {
            stride,
            name_at,
            target_at,
        } = q.via
        else {
            return BTreeSet::new();
        };
        let table = Layout {
            image,
            key: q.key,
            stride,
            name_at,
            target_at,
        };
        let beside: Vec<Vec<u32>> = q
            .beside
            .iter()
            .map(|b| self.rows(keys.id(q.key, b), stride, name_at).collect())
            .collect();
        self.rows(keys.id(q.key, q.name), stride, name_at)
            .filter_map(|row| {
                let target = table.target(row)?;
                // Rows on both sides are read only as far as the entries looked for.
                let reach = |other: u32| {
                    other.abs_diff(row) % stride == 0
                        && (row.min(other)..=row.max(other))
                            .step_by(stride as usize)
                            .all(|r| table.target(r).is_some())
                };
                let found = beside
                    .iter()
                    .filter(|rows| rows.iter().any(|&other| other != row && reach(other)))
                    .count();
                (found >= q.quorum()).then_some(target)
            })
            .collect()
    }
}

struct Layout<'a, 'b> {
    image: &'a PeImage<'b>,
    key: RegistryKey,
    stride: u32,
    name_at: u32,
    target_at: u32,
}

impl Layout<'_, '_> {
    /// The slot at `row + at`: an image-relative address if it is a pointer.
    fn slot(&self, row: u32, at: u32) -> Option<(u64, Option<u32>)> {
        let at = Rva(row.checked_add(at)?);
        if self.stride == 8 {
            let bytes = self.image.read(at, 4)?;
            let v = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            return Some((u64::from(v), Some(v)));
        }
        let v = self.image.read_u64(at)?;
        let rva = v
            .checked_sub(self.image.image_base())
            .and_then(|r| u32::try_from(r).ok());
        Some((v, rva))
    }

    /// The function of the row at `row`, when the row has a name and a function.
    fn target(&self, row: u32) -> Option<u32> {
        let (value, pointer) = self.slot(row, self.name_at)?;
        let named = match self.key {
            RegistryKey::Text | RegistryKey::WideText => pointer.is_some_and(|r| {
                self.image
                    .section_for(u64::from(r))
                    .is_some_and(|s| !s.is_executable())
            }),
            RegistryKey::Hash64 => value != 0,
            RegistryKey::Hash32 => value != 0 && value <= u64::from(u32::MAX),
        };
        if !named {
            return None;
        }
        let target = self.slot(row, self.target_at)?.1?;
        self.image.is_code(u64::from(target)).then_some(target)
    }
}

/// What a register holds at a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Value {
    /// Address of something in a data section.
    Data(u32),
    /// Address of code.
    Code(u32),
    /// A number, and whether it was written as 64 bits.
    Number(u64, bool),
}

/// One call with at least one known argument.
struct Call {
    registrar: u32,
    args: [Option<Value>; 4],
}

/// One wanted key as an argument of a call.
struct Pass {
    registrar: u32,
    name_arg: usize,
    args: [Option<Value>; 4],
}

/// Every call that takes a wanted key, by key.
#[derive(Default)]
struct Calls(HashMap<KeyId, Vec<Pass>>);

impl Calls {
    fn find(
        image: &PeImage<'_>,
        queries: &[Query<'_>],
        keys: &Keys<'_>,
        stats: &mut BatchScanStats,
    ) -> Self {
        if !queries
            .iter()
            .any(|q| matches!(q.via, RegistryVia::Call { .. }))
        {
            return Self::default();
        }
        stats.full_code_passes += 1;
        let hashes = keys.ids.keys().any(|w| matches!(w, Wanted::Hash(..)));
        // Code ranges that load a wanted key: functions from the exception directory, and
        // small functions without an entry there.
        let mut ranges: BTreeSet<(u32, u32)> = BTreeSet::new();
        for (section, bytes) in image.code_sections() {
            let va = section.virtual_address;
            let mut hit = |rel: usize| {
                let at = va + rel as u32;
                if ranges
                    .range(..=(at, u32::MAX))
                    .next_back()
                    .is_some_and(|&(b, e)| (b..e).contains(&at))
                {
                    return;
                }
                if let Some(f) = image.runtime_function_for(at) {
                    ranges.insert((f.begin, f.end));
                } else if let Some(start) = thunk_start(image, va, bytes, rel) {
                    ranges.insert((start, thunk_end(va, bytes, start)));
                }
            };
            if !keys.text_at.is_empty() {
                for rel in memchr::memchr_iter(0x8D, bytes) {
                    if rel > 0
                        && lea_target(bytes, va, rel - 1)
                            .is_some_and(|t| keys.text_at.contains_key(&t))
                    {
                        hit(rel - 1);
                    }
                }
            }
            if hashes {
                for rel in 0..bytes.len().saturating_sub(4) {
                    if bytes[rel] & 0xF8 != 0xB8 {
                        continue;
                    }
                    let prefix = rel.checked_sub(1).map(|p| bytes[p]);
                    let at = rel - usize::from(matches!(prefix, Some(0x41 | 0x48 | 0x49)));
                    let wide = matches!(prefix, Some(0x48 | 0x49));
                    let known = if wide {
                        bytes.get(rel + 1..rel + 9).is_some_and(|b| {
                            let v = u64::from_le_bytes(b.try_into().unwrap_or_default());
                            keys.hash(RegistryKey::Hash64, v).is_some()
                        })
                    } else {
                        let b = [
                            bytes[rel + 1],
                            bytes[rel + 2],
                            bytes[rel + 3],
                            bytes[rel + 4],
                        ];
                        keys.hash(RegistryKey::Hash32, u64::from(u32::from_le_bytes(b)))
                            .is_some()
                    };
                    if known {
                        hit(at);
                    }
                }
            }
        }
        let mut calls = Vec::new();
        for (begin, end) in ranges {
            read_calls(image, begin, end, &mut calls);
        }
        let mut out = Self::default();
        for Call { registrar, args } in calls {
            for (name_arg, value) in args.iter().enumerate() {
                let id = match *value {
                    Some(Value::Data(at)) => keys.text_at.get(&at).copied(),
                    Some(Value::Number(v, true)) => keys.hash(RegistryKey::Hash64, v),
                    Some(Value::Number(v, false)) => keys.hash(RegistryKey::Hash32, v),
                    _ => None,
                };
                if let Some(id) = id {
                    out.0.entry(id).or_default().push(Pass {
                        registrar,
                        name_arg,
                        args,
                    });
                }
            }
        }
        out
    }

    fn targets(
        &self,
        q: &Query<'_>,
        keys: &Keys<'_>,
        name_arg: usize,
        target_arg: usize,
    ) -> BTreeSet<u32> {
        // Each registration function that takes `text`, with the functions it gets for it.
        let taken = |text: &str| {
            let mut out: BTreeMap<u32, BTreeSet<u32>> = BTreeMap::new();
            let passes = keys.id(q.key, text).and_then(|id| self.0.get(&id));
            for pass in passes.into_iter().flatten() {
                if let (true, Some(Value::Code(target))) =
                    (pass.name_arg == name_arg, pass.args[target_arg])
                {
                    out.entry(pass.registrar).or_default().insert(target);
                }
            }
            out
        };
        let beside: Vec<_> = q.beside.iter().map(|b| taken(b)).collect();
        taken(q.name)
            .into_iter()
            .filter(|(registrar, _)| {
                beside.iter().filter(|b| b.contains_key(registrar)).count() >= q.quorum()
            })
            .flat_map(|(_, targets)| targets)
            .collect()
    }
}

/// Target of the `lea r64, [rip+disp32]` at `rel`, if there is one.
fn lea_target(bytes: &[u8], va: u32, rel: usize) -> Option<u32> {
    let b = bytes.get(rel..rel + 7)?;
    if !matches!(b[0], 0x48 | 0x4C) || b[1] != 0x8D || b[2] & 0xC7 != 0x05 {
        return None;
    }
    let disp = i32::from_le_bytes([b[3], b[4], b[5], b[6]]);
    u32::try_from(i64::from(va) + rel as i64 + 7 + i64::from(disp)).ok()
}

/// Start of the function without unwind data that holds the instruction at `rel`: the
/// nearest 16-byte boundary behind a `ret` or padding from which decoding runs straight
/// into that instruction.
fn thunk_start(image: &PeImage<'_>, va: u32, bytes: &[u8], rel: usize) -> Option<u32> {
    let at = va + rel as u32;
    let mut start = at & !15;
    while at - start <= MAX_THUNK_BYTES && start >= va {
        let first = (start - va) as usize;
        let boundary = first == 0 || matches!(bytes[first - 1], 0xCC | 0xC3);
        if boundary && image.runtime_function_for(start).is_none() {
            let mut cur = first;
            while cur < rel {
                match decode(bytes, cur) {
                    Some((len, Flow::Next)) => cur += len,
                    _ => break,
                }
            }
            if cur == rel {
                return Some(start);
            }
        }
        start = start.checked_sub(16)?;
    }
    None
}

/// End of the function without unwind data at `start`: after its first jump or `ret`.
fn thunk_end(va: u32, bytes: &[u8], start: u32) -> u32 {
    let first = (start - va) as usize;
    let mut cur = first;
    while cur - first < 2 * MAX_THUNK_BYTES as usize {
        let Some((len, flow)) = decode(bytes, cur) else {
            break;
        };
        cur += len;
        if matches!(flow, Flow::Jump(_) | Flow::End | Flow::Other) {
            break;
        }
    }
    va + cur as u32
}

/// How an instruction passes control on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Flow {
    /// To the next instruction.
    Next,
    /// A direct call.
    Call(i32),
    /// A direct jump that is always taken.
    Jump(i32),
    /// A conditional direct jump.
    Branch(i32),
    /// Anything else that ends straight-line code: `ret`, `int3`, indirect calls.
    Other,
    /// An indirect jump or `ret`: nothing falls through.
    End,
}

/// Splits prefixes from the opcode: `(offset of the opcode, REX byte, has 66/67/F0/F2/F3)`.
fn opcode_at(insn: &[u8]) -> (usize, u8, bool) {
    let mut at = 0;
    while at < insn.len()
        && matches!(
            insn[at],
            0x66 | 0x67 | 0xF0 | 0xF2 | 0xF3 | 0x2E | 0x36 | 0x3E | 0x26 | 0x64 | 0x65
        )
    {
        at += 1;
    }
    let prefixed = at > 0;
    match insn.get(at) {
        Some(&rex) if rex & 0xF0 == 0x40 => (at + 1, rex, prefixed),
        _ => (at, 0, prefixed),
    }
}

/// Length and flow of the instruction at `at`.
fn decode(bytes: &[u8], at: usize) -> Option<(usize, Flow)> {
    let window = bytes.get(at..)?;
    let window = &window[..window.len().min(x64::MAX_INSN_LEN)];
    let len = usize::from(x64::decode_insn(window)?.len);
    let insn = &window[..len];
    let (op, ..) = opcode_at(insn);
    let near = || {
        let b = &insn[len.checked_sub(4)?..];
        Some(i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };
    let short = i32::from(insn[len - 1] as i8);
    let flow = match insn[op] {
        0xE8 => Flow::Call(near()?),
        0xE9 => Flow::Jump(near()?),
        0xEB => Flow::Jump(short),
        0x70..=0x7F | 0xE0..=0xE3 => Flow::Branch(short),
        0x0F if matches!(insn.get(op + 1), Some(0x80..=0x8F)) => Flow::Branch(near()?),
        0xC2 | 0xC3 | 0xCA | 0xCB | 0xCF => Flow::End,
        0xCC | 0xCD | 0xF1 | 0xF4 => Flow::Other,
        0xFF => match insn.get(op + 1).map(|m| (m >> 3) & 7) {
            Some(2 | 3) => Flow::Other,
            Some(4 | 5) => Flow::End,
            _ => Flow::Next,
        },
        _ => Flow::Next,
    };
    Some((len, flow))
}

/// Registers whose contents are known, tracked through straight-line code.
#[derive(Default)]
struct Registers([Option<Value>; 16]);

impl Registers {
    fn clear(&mut self) {
        self.0 = [None; 16];
    }

    /// The four integer arguments of the Windows x64 calling convention.
    fn args(&self) -> [Option<Value>; 4] {
        [self.0[1], self.0[2], self.0[8], self.0[9]]
    }

    /// Applies one instruction. Only instructions whose effect on the general registers is
    /// certain are listed. Any other one makes every register unknown.
    fn step(&mut self, image: &PeImage<'_>, insn: &[u8], next: u32) {
        let (at, rex, prefixed) = opcode_at(insn);
        let op = insn[at];
        let modrm = insn.get(at + 1).copied().unwrap_or(0);
        let reg = usize::from((modrm >> 3) & 7 | ((rex & 4) << 1));
        let rm = usize::from(modrm & 7 | ((rex & 1) << 3));
        let direct = modrm >> 6 == 3;
        let wide = rex & 8 != 0;
        // A byte register without REX can be the second byte of register 0 to 3.
        let set = |regs: &mut Self, r: usize, v: Option<Value>, byte: bool| {
            regs.0[r] = v;
            if byte && rex == 0 {
                regs.0[r & 3] = None;
            }
        };
        match op {
            0x8D => {
                let rip = modrm & 0xC7 == 0x05 && wide && !prefixed;
                let value = rip
                    .then(|| {
                        let b = insn.get(at + 2..at + 6)?;
                        let disp = i32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                        let target = u32::try_from(i64::from(next) + i64::from(disp)).ok()?;
                        Some(if image.is_code(u64::from(target)) {
                            Value::Code(target)
                        } else {
                            Value::Data(target)
                        })
                    })
                    .flatten();
                set(self, reg, value, false);
            }
            0x8B => {
                let value = (direct && wide && !prefixed).then(|| self.0[rm]).flatten();
                set(self, reg, value, false);
            }
            0x8A => set(self, reg, None, true),
            0x89 if direct => {
                let value = (wide && !prefixed).then(|| self.0[reg]).flatten();
                set(self, rm, value, false);
            }
            0x88 | 0xC6 if direct => set(self, rm, None, true),
            0xC7 if direct => set(self, rm, None, false),
            // Stores to memory leave the registers as they are.
            0x88 | 0x89 | 0xC6 | 0xC7 => {}
            0xB8..=0xBF => {
                let r = usize::from(op & 7 | ((rex & 1) << 3));
                let imm = &insn[at + 1..];
                let value = match (prefixed, wide, imm.len()) {
                    (false, true, 8) => imm
                        .try_into()
                        .ok()
                        .map(|b| Value::Number(u64::from_le_bytes(b), true)),
                    (false, false, 4) => imm
                        .try_into()
                        .ok()
                        .map(|b| Value::Number(u64::from(u32::from_le_bytes(b)), false)),
                    _ => None,
                };
                set(self, r, value, false);
            }
            0xB0..=0xB7 => set(self, usize::from(op & 7 | ((rex & 1) << 3)), None, true),
            // cmp and test write nothing but flags; push and nop nothing at all.
            0x38..=0x3D | 0x84 | 0x85 | 0xA8 | 0xA9 | 0x50..=0x57 | 0x68 | 0x6A => {}
            0x90 if rex & 1 == 0 => {}
            0x0F => match modrm {
                // movups, movaps, movsd, xorps, movdqa, pxor: vector registers and memory.
                0x10 | 0x11 | 0x28 | 0x29 | 0x57 | 0x6F | 0x7F | 0xEF | 0x1F => {}
                // movzx and movsx.
                0xB6 | 0xB7 | 0xBE | 0xBF => {
                    let modrm = insn.get(at + 2).copied().unwrap_or(0);
                    set(
                        self,
                        usize::from((modrm >> 3) & 7 | ((rex & 4) << 1)),
                        None,
                        false,
                    );
                }
                _ => self.clear(),
            },
            // add, or, adc, sbb, and, sub, xor.
            0x00..=0x37 => match op & 7 {
                0 | 1 if direct => set(self, rm, None, op & 1 == 0),
                0 | 1 => {}
                2 | 3 => set(self, reg, None, op & 1 == 0),
                4 | 5 => set(self, 0, None, false),
                _ => self.clear(),
            },
            0x80 | 0x81 | 0x83 => {
                if direct && (modrm >> 3) & 7 != 7 {
                    set(self, rm, None, op == 0x80);
                }
            }
            0x58..=0x5F => set(self, usize::from(op & 7 | ((rex & 1) << 3)), None, false),
            0x63 => set(self, reg, None, false),
            _ => self.clear(),
        }
    }
}

/// Collects the direct calls in `begin..end` and the jump that leaves it, each with the
/// arguments that the straight-line code before it sets.
fn read_calls(image: &PeImage<'_>, begin: u32, end: u32, out: &mut Vec<Call>) {
    let Some(section) = image.section_for(u64::from(begin)) else {
        return;
    };
    let Some(bytes) = image.section_bytes(section) else {
        return;
    };
    let va = section.virtual_address;
    let has_unwind = image.runtime_function_for(begin).is_some();
    let stop = ((end - va) as usize).min(bytes.len());
    let mut insns = Vec::new();
    let mut joins = HashSet::new();
    let mut at = (begin - va) as usize;
    while at < stop {
        let Some((len, flow)) = decode(bytes, at) else {
            break;
        };
        let next = va + (at + len) as u32;
        if let Flow::Jump(d) | Flow::Branch(d) = flow {
            joins.insert(i64::from(next) + i64::from(d));
        }
        insns.push((at, len, flow));
        at += len;
    }
    let mut regs = Registers::default();
    for (at, len, flow) in insns {
        let here = va + at as u32;
        let next = va + (at + len) as u32;
        // Code that jumps here may have set the registers to something else.
        if joins.contains(&i64::from(here)) {
            regs.clear();
        }
        if flow == Flow::Next {
            regs.step(image, &bytes[at..at + len], next);
            continue;
        }
        let leaves = |target: u32| !(begin..end).contains(&target) || !has_unwind;
        let registrar = match flow {
            Flow::Call(d) | Flow::Jump(d) => u32::try_from(i64::from(next) + i64::from(d))
                .ok()
                .filter(|&t| image.is_code(u64::from(t)))
                .filter(|&t| matches!(flow, Flow::Call(_)) || leaves(t)),
            _ => None,
        };
        let args = regs.args();
        if let Some(registrar) = registrar.filter(|_| args.iter().any(Option::is_some)) {
            out.push(Call { registrar, args });
        }
        regs.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{
        section_rva, Blob, PeBuilder, DEFAULT_IMAGE_BASE as BASE, SCN_CODE as CODE,
        SCN_DATA as DATA,
    };

    const NAMES: [&str; 5] = ["AddGold", "SetHealth", "GiveItem", "Teleport", "SpawnNpc"];
    const TABLE: RegistryVia = RegistryVia::Table {
        stride: 24,
        name_at: 0,
        target_at: 16,
    };
    const CALL: RegistryVia = RegistryVia::Call {
        name_arg: 1,
        target_arg: 2,
    };

    fn sig(name: &str, beside: &[&str], key: RegistryKey, via: RegistryVia) -> Signature {
        let sig = Signature::RegisteredName {
            name: name.to_owned(),
            key,
            beside: beside.iter().map(|&b| b.to_owned()).collect(),
            via,
        };
        sig.validate().unwrap();
        sig
    }

    fn text(name: &str, beside: &[&str], via: RegistryVia) -> Signature {
        sig(name, beside, RegistryKey::Text, via)
    }

    fn function(i: usize) -> u32 {
        section_rva(0) + 0x800 + 0x40 * i as u32
    }

    /// An image under construction: code in section 0, data in section 1.
    struct Game {
        code: Blob,
        data: Blob,
        next_text: usize,
    }

    impl Game {
        fn new() -> Self {
            Self {
                code: Blob::code(section_rva(0), 0x1000),
                data: Blob::data(section_rva(1), 0x1000),
                next_text: 0x801,
            }
        }

        fn string(&mut self, s: &str) -> u32 {
            let at = self.next_text;
            self.next_text += s.len() + 1;
            self.data.put_cstr(at, s)
        }

        /// Rows of `{name, 7, function}` at `at`.
        fn table(&mut self, at: usize, rows: &[(&str, u32)]) {
            for (i, (name, target)) in rows.iter().enumerate() {
                let name = self.string(name);
                let row = at + 24 * i;
                self.data.put_u64(row, BASE + u64::from(name));
                self.data.put_u64(row + 8, 7);
                self.data.put_u64(row + 16, BASE + u64::from(*target));
            }
        }

        /// `lea reg, [rip+target]` for register `reg` (0 to 15).
        fn lea(&mut self, at: usize, reg: u8, target: u32) -> usize {
            let next = self.code.rva + at as u32 + 7;
            let disp = (i64::from(target) - i64::from(next)) as i32;
            let rex = 0x48 | ((reg >> 3) << 2);
            self.code.put(at, &[rex, 0x8D, 0x05 | ((reg & 7) << 3)]);
            self.code.put(at + 3, &disp.to_le_bytes());
            at + 7
        }

        /// A function without unwind data: `f(?, name, function)` for each row, then `ret`.
        fn calls(&mut self, mut at: usize, registrar: u32, rows: &[(&str, u32)]) {
            for (name, target) in rows {
                let name = self.string(name);
                at = self.lea(at, 8, *target);
                at = self.lea(at, 2, name);
                self.code.put_call(at, registrar);
                at += 5;
            }
            self.code.put(at, &[0xC3]);
        }

        /// One dynamic initializer per row, 32 bytes apart, each ending in a jump.
        fn initializers(&mut self, at: usize, registrar: u32, rows: &[(&str, u32)]) {
            for (i, (name, target)) in rows.iter().enumerate() {
                let name = self.string(name);
                let mut at = at + 32 * i;
                at = self.lea(at, 8, *target);
                at = self.lea(at, 2, name);
                self.code.put_call(at, registrar);
                self.code.put(at, &[0xE9]);
            }
        }

        fn build(self) -> Vec<u8> {
            PeBuilder::new()
                .section(".text", CODE, self.code.bytes)
                .section(".data", DATA, self.data.bytes)
                .build_mapped()
        }

        fn resolve(self, sig: &Signature) -> Result<Rva, SigError> {
            let bytes = self.build();
            let image = PeImage::from_mapped(&bytes, BASE).unwrap();
            let one = sig.resolve(&image);
            let (many, _) = crate::batch::resolve_signatures_batched(&image, &[sig, sig], 2);
            assert_eq!(many, vec![one.clone(), one.clone()]);
            one
        }
    }

    fn rows() -> Vec<(&'static str, u32)> {
        NAMES
            .iter()
            .enumerate()
            .map(|(i, &n)| (n, function(i)))
            .collect()
    }

    fn found(result: Result<Rva, SigError>) -> u32 {
        result.unwrap().0
    }

    fn missing(result: Result<Rva, SigError>) -> bool {
        matches!(result, Err(SigError::NotFound { .. }))
    }

    #[test]
    fn a_table_row_leads_to_its_function() {
        for (i, name) in NAMES.iter().enumerate() {
            let beside: Vec<&str> = NAMES.iter().filter(|n| *n != name).copied().collect();
            let mut game = Game::new();
            game.table(0x100, &rows());
            let result = game.resolve(&text(name, &beside, TABLE));
            assert_eq!(found(result), function(i));
        }
    }

    #[test]
    fn removed_neighbours_are_tolerated_up_to_half() {
        let sig = text("GiveItem", &["AddGold", "SetHealth", "Teleport"], TABLE);
        let mut game = Game::new();
        game.table(0x100, &rows()[1..]);
        assert_eq!(found(game.resolve(&sig)), function(2));
        let mut game = Game::new();
        game.table(0x100, &rows()[2..]);
        assert!(missing(game.resolve(&sig)));
    }

    #[test]
    fn a_broken_row_ends_the_table() {
        let sig = text("GiveItem", &["AddGold", "SetHealth"], TABLE);
        let mut game = Game::new();
        let mut broken = rows();
        broken[1].1 = section_rva(1);
        game.table(0x100, &broken);
        assert!(missing(game.resolve(&sig)));
    }

    #[test]
    fn the_same_name_in_another_list_is_not_mixed_up() {
        let mut game = Game::new();
        game.table(0x100, &rows());
        game.table(
            0x300,
            &[("Open", 0x1900), ("GiveItem", 0x1A00), ("Close", 0x1B00)],
        );
        let sig = text("GiveItem", &["AddGold", "SetHealth"], TABLE);
        assert_eq!(found(game.resolve(&sig)), function(2));
    }

    #[test]
    fn two_lists_that_disagree_are_ambiguous_and_two_that_agree_are_not() {
        let sig = text("GiveItem", &["AddGold", "SetHealth"], TABLE);
        let mut game = Game::new();
        game.table(0x100, &rows());
        game.table(0x300, &rows());
        assert_eq!(found(game.resolve(&sig)), function(2));
        let mut other = rows();
        other[2].1 = function(4);
        let mut game = Game::new();
        game.table(0x100, &rows());
        game.table(0x300, &other);
        assert!(matches!(
            game.resolve(&sig),
            Err(SigError::Ambiguous { rvas, .. }) if rvas == [function(2), function(4)]
        ));
    }

    #[test]
    fn a_name_stored_as_the_end_of_a_longer_text_is_found() {
        let mut game = Game::new();
        game.table(0x100, &rows());
        let long = game.string("DebugGiveItem");
        game.data
            .put_u64(0x100 + 48, BASE + u64::from(long) + "Debug".len() as u64);
        let sig = text("GiveItem", &["AddGold", "SetHealth"], TABLE);
        assert_eq!(found(game.resolve(&sig)), function(2));
    }

    #[test]
    fn small_rows_and_inline_hashes_work() {
        let small = RegistryVia::Table {
            stride: 8,
            name_at: 0,
            target_at: 4,
        };
        let mut game = Game::new();
        for (i, (name, target)) in rows().into_iter().enumerate() {
            let name = game.string(name);
            game.data.put_u32(0x100 + 8 * i, name);
            game.data.put_u32(0x104 + 8 * i, target);
        }
        let sig_small = text("Teleport", &["AddGold", "SetHealth"], small);
        assert_eq!(found(game.resolve(&sig_small)), function(3));

        let wide = RegistryVia::Table {
            stride: 16,
            name_at: 8,
            target_at: 0,
        };
        let mut game = Game::new();
        for i in 0..4 {
            game.data
                .put_u64(0x100 + 16 * i, BASE + u64::from(function(i)));
            game.data
                .put_u64(0x108 + 16 * i, 0xA1B2_C3D4_E5F6_0708 + i as u64);
        }
        let hashed = sig(
            "0xa1b2c3d4e5f60709",
            &["0xa1b2c3d4e5f60708", "0xa1b2c3d4e5f6070b"],
            RegistryKey::Hash64,
            wide,
        );
        assert_eq!(found(game.resolve(&hashed)), function(1));
    }

    #[test]
    fn utf16_names_work() {
        let mut game = Game::new();
        for (i, (name, target)) in rows().into_iter().enumerate() {
            let at = 0x802 + 0x40 * i;
            for (k, unit) in name.encode_utf16().enumerate() {
                game.data.put(at + 2 * k, &unit.to_le_bytes());
            }
            let rva = u64::from(game.data.rva) + at as u64;
            game.data.put_u64(0x100 + 24 * i, BASE + rva);
            game.data.put_u64(0x110 + 24 * i, BASE + u64::from(target));
        }
        let beside = ["AddGold", "SetHealth"];
        let wide = sig("SpawnNpc", &beside, RegistryKey::WideText, TABLE);
        let narrow = text("SpawnNpc", &beside, TABLE);
        let bytes = game.build();
        let image = PeImage::from_mapped(&bytes, BASE).unwrap();
        assert_eq!(found(wide.resolve(&image)), function(4));
        assert!(missing(narrow.resolve(&image)));
    }

    #[test]
    fn registration_calls_lead_to_their_functions() {
        let sig = text("Teleport", &["AddGold", "SetHealth", "SpawnNpc"], CALL);
        let mut game = Game::new();
        game.calls(0x100, function(9), &rows());
        assert_eq!(found(game.resolve(&sig)), function(3));
        let mut game = Game::new();
        game.initializers(0x100, function(9), &rows());
        assert_eq!(found(game.resolve(&sig)), function(3));
        // The same arguments in other places do not count.
        let swapped = text(
            "Teleport",
            &["AddGold", "SetHealth"],
            RegistryVia::Call {
                name_arg: 0,
                target_arg: 2,
            },
        );
        let mut game = Game::new();
        game.calls(0x100, function(9), &rows());
        assert!(missing(game.resolve(&swapped)));
    }

    #[test]
    fn neighbours_must_go_to_the_same_registration_function() {
        let sig = text("Teleport", &["AddGold", "SetHealth"], CALL);
        let mut game = Game::new();
        game.calls(0x100, function(9), &rows()[..3]);
        game.calls(0x200, function(10), &rows()[3..]);
        assert!(missing(game.resolve(&sig)));
    }

    /// `prefix` stands between the loads and the call of "Teleport".
    fn with_code_before_the_call(prefix: &[u8]) -> Result<Rva, SigError> {
        let mut game = Game::new();
        game.calls(0x100, function(9), &rows()[..3]);
        let name = game.string("Teleport");
        let at = game.lea(0x200, 8, function(3));
        let at = game.lea(at, 2, name);
        game.code.put(at, prefix);
        game.code.put_call(at + prefix.len(), function(9));
        game.code.put(at + prefix.len() + 5, &[0xC3]);
        game.resolve(&text("Teleport", &["AddGold", "SetHealth"], CALL))
    }

    #[test]
    fn an_argument_that_may_have_changed_is_not_used() {
        let harmless: [&[u8]; 5] = [
            &[0x90],
            &[0x48, 0x89, 0x44, 0x24, 0x20], // mov [rsp+20h], rax
            &[0x45, 0x33, 0xC9],             // xor r9d, r9d
            &[0x48, 0x8B, 0xCB],             // mov rcx, rbx
            &[0x0F, 0x57, 0xC0],             // xorps xmm0, xmm0
        ];
        for prefix in harmless {
            let result = with_code_before_the_call(prefix);
            assert_eq!(result, Ok(Rva(function(3))), "{prefix:X?}");
        }
        let changing: [&[u8]; 9] = [
            &[0x4C, 0x8B, 0xC0],       // mov r8, rax
            &[0x4C, 0x0F, 0x44, 0xC0], // cmove r8, rax
            &[0x49, 0x83, 0xC0, 0x10], // add r8, 10h
            &[0x4C, 0x87, 0xC0],       // xchg rax, r8
            &[0x41, 0x58],             // pop r8
            &[0xB6, 0x01],             // mov dh, 1
            &[0x33, 0xD2],             // xor edx, edx
            &[0x0F, 0xA2],             // cpuid
            &[0xFF, 0xD0],             // call rax
        ];
        for prefix in changing {
            assert!(missing(with_code_before_the_call(prefix)), "{prefix:X?}");
        }
    }

    #[test]
    fn an_argument_is_forgotten_where_other_code_joins() {
        // je +0 before the loads is harmless. A jump into the middle of them is not.
        let build = |disp: u8| {
            let mut game = Game::new();
            game.calls(0x100, function(9), &rows()[..3]);
            let name = game.string("Teleport");
            game.code.put(0x200, &[0x74, disp]);
            let at = game.lea(0x202, 8, function(3));
            let at = game.lea(at, 2, name);
            game.code.put_call(at, function(9));
            game.code.put(at + 5, &[0xC3]);
            // Unwind data, so that the whole function is read.
            game.data.put_u32(0x700, section_rva(0) + 0x200);
            game.data.put_u32(0x704, section_rva(0) + 0x220);
            let bytes = PeBuilder::new()
                .section(".text", CODE, game.code.bytes)
                .section(".data", DATA, game.data.bytes)
                .data_directory(3, section_rva(1) + 0x700, 12)
                .build_mapped();
            let image = PeImage::from_mapped(&bytes, BASE).unwrap();
            assert!(image.runtime_function_for(section_rva(0) + 0x210).is_some());
            text("Teleport", &["AddGold", "SetHealth"], CALL).resolve(&image)
        };
        assert_eq!(build(0), Ok(Rva(function(3))));
        assert!(missing(build(7)));
    }

    #[test]
    fn numbers_as_names_work_in_calls() {
        for wide in [false, true] {
            let hash = |i: usize| 0x9E37_79B9 + (u64::from(wide) << 40) + i as u64;
            let mut game = Game::new();
            let mut at = 0x100;
            for i in 0..4 {
                at = game.lea(at, 8, function(i));
                if wide {
                    game.code.put(at, &[0x48, 0xBA]); // mov rdx, imm64
                    game.code.put_u64(at + 2, hash(i));
                    at += 10;
                } else {
                    game.code.put(at, &[0xBA]); // mov edx, imm32
                    game.code.put_u32(at + 1, hash(i) as u32);
                    at += 5;
                }
                game.code.put_call(at, function(9));
                at += 5;
            }
            game.code.put(at, &[0xC3]);
            let name = |i| format!("{:#x}", hash(i));
            let key = if wide {
                RegistryKey::Hash64
            } else {
                RegistryKey::Hash32
            };
            let sig = sig(&name(2), &[&name(0), &name(3)], key, CALL);
            assert_eq!(found(game.resolve(&sig)), function(2));
        }
    }

    #[test]
    fn bad_signatures_are_refused() {
        let bad = |name: &str, beside: &[&str], key, via| {
            let sig = Signature::RegisteredName {
                name: name.to_owned(),
                key,
                beside: beside.iter().map(|&b| b.to_owned()).collect(),
                via,
            };
            assert!(sig.validate().is_err(), "{sig:?}");
        };
        let two = ["AddGold", "SetHealth"];
        let table = |stride, name_at, target_at| RegistryVia::Table {
            stride,
            name_at,
            target_at,
        };
        bad("GiveItem", &["AddGold"], RegistryKey::Text, TABLE);
        bad("GiveItem", &["x1"; 9], RegistryKey::Text, TABLE);
        bad("AddGold", &two, RegistryKey::Text, TABLE);
        bad("G", &two, RegistryKey::Text, TABLE);
        bad("Give\0Item", &two, RegistryKey::Text, TABLE);
        bad("GiveItem", &two, RegistryKey::Hash64, TABLE);
        let hashes = ["0x2", "0x3"];
        bad("0x100000000", &hashes, RegistryKey::Hash32, TABLE);
        bad("0x0", &hashes, RegistryKey::Hash64, TABLE);
        bad("0x1", &hashes, RegistryKey::Hash64, table(8, 0, 4));
        for via in [
            table(0, 0, 8),
            table(20, 0, 8),
            table(264, 0, 8),
            table(16, 0, 0),
            table(16, 0, 16),
            table(16, 4, 8),
            RegistryVia::Call {
                name_arg: 1,
                target_arg: 1,
            },
            RegistryVia::Call {
                name_arg: 1,
                target_arg: 4,
            },
        ] {
            bad("GiveItem", &two, RegistryKey::Text, via);
        }
    }

    #[test]
    fn the_json_form_is_stable() {
        let sig = text("GiveItem", &["AddGold", "SetHealth"], TABLE);
        let json = serde_json::json!({
            "kind": "registered_name",
            "name": "GiveItem",
            "beside": ["AddGold", "SetHealth"],
            "via": { "table": { "stride": 24, "name_at": 0, "target_at": 16 } }
        });
        assert_eq!(serde_json::to_value(&sig).unwrap(), json);
        assert_eq!(serde_json::from_value::<Signature>(json).unwrap(), sig);
    }

    #[test]
    fn only_function_anchors_take_a_registered_name() {
        use crate::{Anchor, TargetKind};
        let sig = text("GiveItem", &["AddGold", "SetHealth"], TABLE);
        let check = |kind| Anchor::new(kind, vec![sig.clone()]).validate();
        assert!(check(TargetKind::Function).is_ok());
        assert!(check(TargetKind::Data).is_err());
        assert!(check(TargetKind::Vtable).is_err());
    }
}
