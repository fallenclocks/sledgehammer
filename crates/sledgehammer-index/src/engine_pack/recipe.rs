//! A small, bounded recipe language: find one place in an image, walk a table or a
//! list from there, read a few columns, and check the result before anything uses it.
//! A recipe can read. It cannot write, call or run anything.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};

/// Most steps one recipe may have.
pub const MAX_STEPS: usize = 32;
/// Most rows one recipe may produce, whatever its own limit says.
pub const MAX_ROWS: u32 = 1_000_000;
/// Longest text a `text_ptr` column reads, in bytes.
pub const MAX_TEXT: usize = 256;

/// Read-only view of one module. The real implementation wraps `PeImage` for a disk
/// image, or the transient private copy that the live harvest already makes.
pub trait ImageView {
    /// Preferred image base, used to turn stored pointers into RVAs.
    fn image_base(&self) -> u64;
    /// Size of the mapped image in bytes.
    fn image_size(&self) -> u32;
    /// `len` bytes at `rva`, or `None` when any of them is not mapped.
    fn read(&self, rva: u32, len: usize) -> Option<&[u8]>;
    /// Whether `rva` starts a function according to the unwind data.
    fn is_function_start(&self, rva: u32) -> bool;
    /// The one instruction that loads the unique string `text`.
    ///
    /// # Errors
    /// The string is missing, repeated, or referenced from more than one place.
    fn string_ref(&self, text: &str) -> Result<u32, String>;
    /// The primary vtable of an RTTI type.
    ///
    /// # Errors
    /// The type has no RTTI record or no primary vtable.
    fn vtable(&self, type_name: &str) -> Result<u32, String>;
    /// The one match of an IDA-style byte pattern in executable sections.
    ///
    /// # Errors
    /// No match, or more than one.
    fn pattern(&self, ida: &str) -> Result<u32, String>;
}

/// One step of a recipe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "step", rename_all = "snake_case", deny_unknown_fields)]
pub enum Step {
    /// Start at the instruction that loads a unique string.
    StringRef {
        /// The string, exactly as it sits in the image.
        text: String,
    },
    /// Start at the primary vtable of an RTTI type.
    Vtable {
        /// Decorated type name, for example `.?AVPlayer@ka@@`.
        type_name: String,
    },
    /// Start at a unique byte pattern. The weakest locator: it breaks on recompiles.
    Pattern {
        /// IDA-style pattern, `??` for any byte.
        ida: String,
    },
    /// Move the cursor by a signed number of bytes.
    Offset {
        /// Bytes to move.
        by: i32,
    },
    /// Follow the RIP-relative operand of the instruction at the cursor.
    Rip {
        /// Where the 32-bit displacement sits inside the instruction.
        disp_at: u8,
        /// Length of the whole instruction.
        len: u8,
    },
    /// Read a pointer at the cursor and go where it points, inside the image.
    Deref,
    /// Treat the cursor as the first row of a table.
    Table {
        /// Bytes per row.
        stride: u32,
        /// How the row count is found.
        count: Count,
        /// Upper bound on rows. More is an error, not a truncation.
        max_rows: u32,
    },
    /// Treat the cursor as the first node of a singly linked list.
    List {
        /// Where the next pointer sits inside a node.
        next_at: u32,
        /// Upper bound on nodes.
        max_rows: u32,
    },
    /// For every row, follow a pointer to a sub-table. Its rows replace the row and
    /// inherit the columns read so far. A row with no sub-rows drops out.
    Nested {
        /// Where the sub-table pointer sits inside a row.
        ptr_at: u32,
        /// Where the 32-bit sub-row count sits inside a row.
        count_at: u32,
        /// Bytes per sub-row.
        stride: u32,
        /// Upper bound on rows in total after the step.
        max_rows: u32,
    },
    /// Read one value per row.
    Column {
        /// Column name, unique inside the recipe.
        name: String,
        /// Where the value sits inside a row.
        at: u32,
        /// How to read it.
        kind: ColumnKind,
    },
}

/// How a table's row count is found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "by", rename_all = "snake_case", deny_unknown_fields)]
pub enum Count {
    /// A fixed number of rows.
    Fixed {
        /// The number of rows.
        rows: u32,
    },
    /// A 32-bit count stored near the first row.
    Stored {
        /// Signed distance from the first row to the count.
        at: i32,
    },
    /// Rows continue until a value inside a row is zero.
    UntilZero {
        /// Where the value sits inside a row.
        at: u32,
        /// Its width in bytes: 4 or 8.
        width: u8,
    },
}

/// How one column value is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ColumnKind {
    /// A 32-bit number.
    U32,
    /// A 64-bit number.
    U64,
    /// A 64-bit pointer into the image, returned as an RVA.
    Ptr,
    /// A 32-bit image-relative address.
    Rva32,
    /// A 64-bit pointer to NUL-terminated text inside the image.
    TextPtr,
}

/// One value a recipe read.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Cell {
    /// A number.
    Number(u64),
    /// An address relative to the image base.
    Rva(u32),
    /// Text.
    Text(String),
}

/// A property the output must have. One failure rejects the whole output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "check", rename_all = "snake_case", deny_unknown_fields)]
pub enum Invariant {
    /// At least this many rows.
    MinRows {
        /// The minimum.
        rows: u32,
    },
    /// Every value of the column is the start of a function.
    FnStarts {
        /// Column name.
        column: String,
    },
    /// No value of the column repeats.
    Unique {
        /// Column name.
        column: String,
    },
    /// Every value of the column is non-empty printable ASCII.
    Printable {
        /// Column name.
        column: String,
    },
    /// No value of the column is zero.
    NonZero {
        /// Column name.
        column: String,
    },
    /// The column's numbers rise strictly from row to row.
    Ascending {
        /// Column name.
        column: String,
    },
}

/// What a recipe read.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Rows {
    /// Column names in step order.
    pub columns: Vec<String>,
    /// One vector of cells per row, in column order.
    pub rows: Vec<Vec<Cell>>,
}

impl Rows {
    /// The cells of one column, top to bottom.
    #[must_use]
    pub fn column(&self, name: &str) -> Option<Vec<&Cell>> {
        let i = self.columns.iter().position(|c| c == name)?;
        Some(self.rows.iter().map(|r| &r[i]).collect())
    }
}

struct Row {
    start: u32,
    cells: Vec<Cell>,
}

fn u32_at(image: &dyn ImageView, rva: u32) -> Option<u32> {
    let b = image.read(rva, 4)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn u64_at(image: &dyn ImageView, rva: u32) -> Option<u64> {
    let b = image.read(rva, 8)?;
    Some(u64::from_le_bytes(b.try_into().ok()?))
}

fn ptr_to_rva(image: &dyn ImageView, pointer: u64) -> Option<u32> {
    let rva = u32::try_from(pointer.checked_sub(image.image_base())?).ok()?;
    (rva < image.image_size()).then_some(rva)
}

fn row_start(first: u32, index: u32, stride: u32) -> Option<u32> {
    first.checked_add(index.checked_mul(stride)?)
}

fn read_cell(image: &dyn ImageView, rva: u32, kind: ColumnKind) -> Option<Cell> {
    Some(match kind {
        ColumnKind::U32 => Cell::Number(u64::from(u32_at(image, rva)?)),
        ColumnKind::U64 => Cell::Number(u64_at(image, rva)?),
        ColumnKind::Ptr => Cell::Rva(ptr_to_rva(image, u64_at(image, rva)?)?),
        ColumnKind::Rva32 => Cell::Rva(u32_at(image, rva).filter(|r| *r < image.image_size())?),
        ColumnKind::TextPtr => {
            let at = ptr_to_rva(image, u64_at(image, rva)?)?;
            let mut text = Vec::new();
            loop {
                let byte = image.read(at.checked_add(u32::try_from(text.len()).ok()?)?, 1)?[0];
                if byte == 0 {
                    break;
                }
                if text.len() == MAX_TEXT {
                    return None;
                }
                text.push(byte);
            }
            Cell::Text(String::from_utf8(text).ok()?)
        }
    })
}

fn locator(index: usize, found: Result<u32, String>) -> Result<u32, String> {
    if index != 0 {
        return Err(format!(
            "step {}: a locator must be the first step",
            index + 1
        ));
    }
    found.map_err(|e| format!("step 1: {e}"))
}

fn moving(index: usize, cursor: Option<u32>, have_rows: bool) -> Result<u32, String> {
    match cursor {
        Some(c) if !have_rows => Ok(c),
        Some(_) => Err(format!(
            "step {}: the cursor cannot move after rows exist",
            index + 1
        )),
        None => Err(format!("step {}: needs a locator first", index + 1)),
    }
}

/// Runs a recipe against one image and checks every invariant.
///
/// # Errors
/// Any step that leaves the image, any limit exceeded, and any invariant that fails.
/// The message names the step or the invariant. There is no partial output.
#[allow(clippy::too_many_lines)]
pub fn run(
    image: &dyn ImageView,
    steps: &[Step],
    invariants: &[Invariant],
) -> Result<Rows, String> {
    if steps.is_empty() || steps.len() > MAX_STEPS {
        return Err(format!("a recipe needs 1 to {MAX_STEPS} steps"));
    }
    if invariants.is_empty() {
        return Err("a recipe needs at least one invariant".into());
    }
    let mut cursor: Option<u32> = None;
    let mut rows: Option<Vec<Row>> = None;
    let mut columns: Vec<String> = Vec::new();
    for (i, step) in steps.iter().enumerate() {
        let fail = |why: &str| format!("step {}: {why}", i + 1);
        match step {
            Step::StringRef { text } => cursor = Some(locator(i, image.string_ref(text))?),
            Step::Vtable { type_name } => cursor = Some(locator(i, image.vtable(type_name))?),
            Step::Pattern { ida } => cursor = Some(locator(i, image.pattern(ida))?),
            Step::Offset { by } => {
                let c = moving(i, cursor, rows.is_some())?;
                let to = c
                    .checked_add_signed(*by)
                    .filter(|r| *r < image.image_size());
                cursor = Some(to.ok_or_else(|| fail("the offset leaves the image"))?);
            }
            Step::Rip { disp_at, len } => {
                let c = moving(i, cursor, rows.is_some())?;
                let disp = c
                    .checked_add(u32::from(*disp_at))
                    .and_then(|r| u32_at(image, r))
                    .ok_or_else(|| fail("the operand is not mapped"))?;
                let target = i64::from(c) + i64::from(*len) + i64::from(disp.cast_signed());
                let to = u32::try_from(target)
                    .ok()
                    .filter(|r| *r < image.image_size());
                cursor = Some(to.ok_or_else(|| fail("the operand points outside the image"))?);
            }
            Step::Deref => {
                let c = moving(i, cursor, rows.is_some())?;
                let to = u64_at(image, c).and_then(|p| ptr_to_rva(image, p));
                cursor =
                    Some(to.ok_or_else(|| fail("the pointer is unmapped or leaves the image"))?);
            }
            Step::Table {
                stride,
                count,
                max_rows,
            } => {
                let c = moving(i, cursor, rows.is_some())?;
                let limit = (*max_rows).min(MAX_ROWS);
                if *stride == 0 {
                    return Err(fail("the stride is zero"));
                }
                let n = match *count {
                    Count::Fixed { rows } => rows,
                    Count::Stored { at } => c
                        .checked_add_signed(at)
                        .and_then(|r| u32_at(image, r))
                        .ok_or_else(|| fail("the row count is not mapped"))?,
                    Count::UntilZero { at, width } => {
                        if !matches!(width, 4 | 8) {
                            return Err(fail("the terminator width must be 4 or 8"));
                        }
                        let mut n = 0u32;
                        loop {
                            if n > limit {
                                return Err(fail("no terminator within max_rows"));
                            }
                            let cell = row_start(c, n, *stride)
                                .and_then(|r| r.checked_add(at))
                                .and_then(|r| {
                                    if width == 4 {
                                        u32_at(image, r).map(u64::from)
                                    } else {
                                        u64_at(image, r)
                                    }
                                })
                                .ok_or_else(|| fail("a row is not mapped"))?;
                            if cell == 0 {
                                break n;
                            }
                            n += 1;
                        }
                    }
                };
                if n > limit {
                    return Err(fail("more rows than max_rows"));
                }
                let mut out = Vec::with_capacity(n as usize);
                for k in 0..n {
                    let start = row_start(c, k, *stride)
                        .filter(|r| image.read(*r, *stride as usize).is_some())
                        .ok_or_else(|| fail("a row is not mapped"))?;
                    out.push(Row {
                        start,
                        cells: Vec::new(),
                    });
                }
                rows = Some(out);
            }
            Step::List { next_at, max_rows } => {
                let limit = (*max_rows).min(MAX_ROWS) as usize;
                let mut node = moving(i, cursor, rows.is_some())?;
                let mut seen = HashSet::new();
                let mut out = Vec::new();
                loop {
                    if !seen.insert(node) {
                        return Err(fail("the list loops"));
                    }
                    if out.len() >= limit {
                        return Err(fail("more nodes than max_rows"));
                    }
                    out.push(Row {
                        start: node,
                        cells: Vec::new(),
                    });
                    let next = node
                        .checked_add(*next_at)
                        .and_then(|r| u64_at(image, r))
                        .ok_or_else(|| fail("a node is not mapped"))?;
                    if next == 0 {
                        break;
                    }
                    node = ptr_to_rva(image, next)
                        .ok_or_else(|| fail("a next pointer leaves the image"))?;
                }
                rows = Some(out);
            }
            Step::Nested {
                ptr_at,
                count_at,
                stride,
                max_rows,
            } => {
                let parents = rows
                    .take()
                    .ok_or_else(|| fail("needs rows: put a table or a list first"))?;
                let limit = (*max_rows).min(MAX_ROWS) as usize;
                if *stride == 0 {
                    return Err(fail("the stride is zero"));
                }
                let mut out = Vec::new();
                for parent in parents {
                    let n = parent
                        .start
                        .checked_add(*count_at)
                        .and_then(|r| u32_at(image, r))
                        .ok_or_else(|| fail("a sub-row count is not mapped"))?;
                    if n == 0 {
                        continue;
                    }
                    if n as usize > limit - out.len() {
                        return Err(fail("more rows than max_rows"));
                    }
                    let first = parent
                        .start
                        .checked_add(*ptr_at)
                        .and_then(|r| u64_at(image, r))
                        .and_then(|p| ptr_to_rva(image, p))
                        .ok_or_else(|| fail("a sub-table pointer leaves the image"))?;
                    for k in 0..n {
                        let start = row_start(first, k, *stride)
                            .filter(|r| image.read(*r, *stride as usize).is_some())
                            .ok_or_else(|| fail("a sub-row is not mapped"))?;
                        out.push(Row {
                            start,
                            cells: parent.cells.clone(),
                        });
                    }
                }
                rows = Some(out);
            }
            Step::Column { name, at, kind } => {
                let list = rows
                    .as_mut()
                    .ok_or_else(|| fail("needs rows: put a table or a list first"))?;
                if columns.iter().any(|c| c == name) {
                    return Err(fail("the column name is repeated"));
                }
                for row in list.iter_mut() {
                    let cell = row
                        .start
                        .checked_add(*at)
                        .and_then(|r| read_cell(image, r, *kind))
                        .ok_or_else(|| fail("a value is unmapped or points outside the image"))?;
                    row.cells.push(cell);
                }
                columns.push(name.clone());
            }
        }
    }
    let rows = rows.ok_or("a recipe must read a table or a list")?;
    if columns.is_empty() {
        return Err("a recipe must read at least one column".into());
    }
    let out = Rows {
        columns,
        rows: rows.into_iter().map(|r| r.cells).collect(),
    };
    for invariant in invariants {
        check(image, &out, invariant).map_err(|e| format!("invariant failed: {e}"))?;
    }
    Ok(out)
}

fn check(image: &dyn ImageView, out: &Rows, invariant: &Invariant) -> Result<(), String> {
    let cells = |name: &str| {
        out.column(name)
            .ok_or_else(|| format!("unknown column {name:?}"))
    };
    let none_bad = |what: &str, column: &str, bad: usize| {
        if bad == 0 {
            Ok(())
        } else {
            Err(format!(
                "{what}: {bad} of {} values in {column:?}",
                out.rows.len()
            ))
        }
    };
    match invariant {
        Invariant::MinRows { rows } => {
            if out.rows.len() >= *rows as usize {
                Ok(())
            } else {
                Err(format!("min_rows: {} rows, need {rows}", out.rows.len()))
            }
        }
        Invariant::FnStarts { column } => {
            let bad = cells(column)?
                .into_iter()
                .filter(|c| !matches!(c, Cell::Rva(r) if image.is_function_start(*r)))
                .count();
            none_bad("fn_starts", column, bad)
        }
        Invariant::Unique { column } => {
            let mut seen = HashSet::new();
            let bad = cells(column)?
                .into_iter()
                .filter(|c| !seen.insert(*c))
                .count();
            none_bad("unique", column, bad)
        }
        Invariant::Printable { column } => {
            let printable = |c: &Cell| matches!(c, Cell::Text(t) if !t.is_empty() && t.bytes().all(|b| (0x20..=0x7E).contains(&b)));
            let bad = cells(column)?.into_iter().filter(|c| !printable(c)).count();
            none_bad("printable", column, bad)
        }
        Invariant::NonZero { column } => {
            let bad = cells(column)?
                .into_iter()
                .filter(|c| matches!(c, Cell::Number(0) | Cell::Rva(0)))
                .count();
            none_bad("non_zero", column, bad)
        }
        Invariant::Ascending { column } => {
            let list = cells(column)?;
            let bad = list
                .windows(2)
                .filter(|w| !matches!((w[0], w[1]), (Cell::Number(a), Cell::Number(b)) if a < b))
                .count();
            none_bad("ascending", column, bad)
        }
    }
}

/// What the generic harvest already knows about one registry, with no pack at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegistryFacts {
    /// Entries are keyed by a hash, not by text.
    pub hashed: bool,
    /// Key width in bits when hashed: 32 or 64.
    pub key_bits: u8,
    /// Number of entries.
    pub entries: u32,
    /// Built by calls to one registrar function, not stored as a static table.
    pub call_sites: bool,
}

/// Picks one harvested registry by its shape, so a pack can give it a role.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelectRegistry {
    /// Keyed by hash (`true`) or by text (`false`).
    pub hashed: bool,
    /// Required key width in bits, or 0 for any.
    pub key_bits: u8,
    /// Fewest entries.
    pub min_entries: u32,
    /// Most entries.
    pub max_entries: u32,
    /// Required construction, or `None` for either.
    pub call_sites: Option<bool>,
}

impl SelectRegistry {
    /// The index of the one registry that fits.
    ///
    /// # Errors
    /// None fits, or more than one does. A pack never guesses between registries.
    pub fn pick(&self, all: &[RegistryFacts]) -> Result<usize, String> {
        let fits: Vec<usize> = all
            .iter()
            .enumerate()
            .filter(|(_, r)| {
                r.hashed == self.hashed
                    && (self.key_bits == 0 || !r.hashed || r.key_bits == self.key_bits)
                    && (self.min_entries..=self.max_entries).contains(&r.entries)
                    && self.call_sites.is_none_or(|c| c == r.call_sites)
            })
            .map(|(i, _)| i)
            .collect();
        match fits.as_slice() {
            [one] => Ok(*one),
            [] => Err("no registry fits the selection".into()),
            many => Err(format!("{} registries fit the selection", many.len())),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::HashMap;

    use super::*;

    /// A flat in-memory image for tests.
    pub(crate) struct MemImage {
        pub base: u64,
        pub bytes: Vec<u8>,
        pub functions: HashSet<u32>,
        pub anchors: HashMap<String, u32>,
    }

    impl MemImage {
        pub fn new(size: usize) -> Self {
            Self {
                base: 0x1_4000_0000,
                bytes: vec![0; size],
                functions: HashSet::new(),
                anchors: HashMap::new(),
            }
        }
        pub fn put(&mut self, rva: u32, bytes: &[u8]) {
            self.bytes[rva as usize..rva as usize + bytes.len()].copy_from_slice(bytes);
        }
        pub fn put_ptr(&mut self, rva: u32, target: u32) {
            let value = self.base + u64::from(target);
            self.put(rva, &value.to_le_bytes());
        }
        fn anchor(&self, name: &str) -> Result<u32, String> {
            self.anchors
                .get(name)
                .copied()
                .ok_or_else(|| format!("{name:?} was not found exactly once"))
        }
    }

    impl ImageView for MemImage {
        fn image_base(&self) -> u64 {
            self.base
        }
        fn image_size(&self) -> u32 {
            self.bytes.len() as u32
        }
        fn read(&self, rva: u32, len: usize) -> Option<&[u8]> {
            self.bytes
                .get(rva as usize..(rva as usize).checked_add(len)?)
        }
        fn is_function_start(&self, rva: u32) -> bool {
            self.functions.contains(&rva)
        }
        fn string_ref(&self, text: &str) -> Result<u32, String> {
            self.anchor(text)
        }
        fn vtable(&self, type_name: &str) -> Result<u32, String> {
            self.anchor(type_name)
        }
        fn pattern(&self, ida: &str) -> Result<u32, String> {
            self.anchor(ida)
        }
    }

    /// A static table of `{ u32 hash, u32 pad, u64 handler }` rows ending in a zero
    /// handler, reached from `lea rax, [text]` followed by `lea rcx, [table]`.
    fn hashed_table() -> MemImage {
        let mut image = MemImage::new(0x1000);
        image.anchors.insert("register commands".into(), 0x100);
        // 0x107: lea rcx, [rip+disp32] -> 0x400
        image.put(0x107, &[0x48, 0x8D, 0x0D]);
        image.put(0x10A, &(0x400i32 - 0x10E).to_le_bytes());
        for (k, (hash, handler)) in [(0x11u32, 0x200u32), (0x22, 0x240), (0x33, 0x280)]
            .into_iter()
            .enumerate()
        {
            let row = 0x400 + 16 * k as u32;
            image.put(row, &hash.to_le_bytes());
            image.put_ptr(row + 8, handler);
            image.functions.insert(handler);
        }
        image
    }

    fn hashed_recipe() -> (Vec<Step>, Vec<Invariant>) {
        let steps = vec![
            Step::StringRef {
                text: "register commands".into(),
            },
            Step::Offset { by: 7 },
            Step::Rip { disp_at: 3, len: 7 },
            Step::Table {
                stride: 16,
                count: Count::UntilZero { at: 8, width: 8 },
                max_rows: 64,
            },
            Step::Column {
                name: "hash".into(),
                at: 0,
                kind: ColumnKind::U32,
            },
            Step::Column {
                name: "handler".into(),
                at: 8,
                kind: ColumnKind::Ptr,
            },
        ];
        let invariants = vec![
            Invariant::MinRows { rows: 3 },
            Invariant::FnStarts {
                column: "handler".into(),
            },
            Invariant::Unique {
                column: "hash".into(),
            },
            Invariant::NonZero {
                column: "hash".into(),
            },
            Invariant::Ascending {
                column: "hash".into(),
            },
        ];
        (steps, invariants)
    }

    #[test]
    fn a_static_hashed_table_is_read_and_checked() {
        let image = hashed_table();
        let (steps, invariants) = hashed_recipe();
        let out = run(&image, &steps, &invariants).unwrap();
        assert_eq!(out.columns, ["hash", "handler"]);
        assert_eq!(
            out.rows,
            [
                vec![Cell::Number(0x11), Cell::Rva(0x200)],
                vec![Cell::Number(0x22), Cell::Rva(0x240)],
                vec![Cell::Number(0x33), Cell::Rva(0x280)],
            ]
        );
    }

    #[test]
    fn one_bad_handler_rejects_the_whole_output() {
        let mut image = hashed_table();
        image.put_ptr(0x418, 0x244); // mid-function, not a function start
        let (steps, invariants) = hashed_recipe();
        let err = run(&image, &steps, &invariants).unwrap_err();
        assert!(err.contains("fn_starts: 1 of 3"), "{err}");
        // A pointer outside the image fails earlier, at the column.
        image.put(0x418, &0xDEAD_BEEF_0000u64.to_le_bytes());
        let err = run(&image, &steps, &invariants).unwrap_err();
        assert!(err.starts_with("step 6:"), "{err}");
    }

    #[test]
    fn a_missing_terminator_and_a_low_limit_are_errors_not_truncations() {
        let mut image = hashed_table();
        let (mut steps, invariants) = hashed_recipe();
        steps[3] = Step::Table {
            stride: 16,
            count: Count::UntilZero { at: 8, width: 8 },
            max_rows: 2,
        };
        assert!(run(&image, &steps, &invariants)
            .unwrap_err()
            .contains("no terminator within max_rows"));
        steps[3] = Step::Table {
            stride: 16,
            count: Count::Stored { at: -8 },
            max_rows: 64,
        };
        image.put(0x3F8, &3u32.to_le_bytes());
        assert_eq!(run(&image, &steps, &invariants).unwrap().rows.len(), 3);
        image.put(0x3F8, &65u32.to_le_bytes());
        assert!(run(&image, &steps, &invariants)
            .unwrap_err()
            .contains("more rows than max_rows"));
    }

    #[test]
    fn a_named_table_with_members_flattens_to_class_and_field_rows() {
        // Two class descriptors { name*, members*, u32 count } with member rows
        // { name*, u32 offset }: the shape reflection data usually has.
        let mut image = MemImage::new(0x1000);
        image.anchors.insert(".?AVTypeRegistry@ka@@".into(), 0x300);
        image.put_ptr(0x300, 0x400); // first slot of the "vtable" points at the table
        for (i, text) in ["Player", "Horse", "health", "ammo", "stamina"]
            .into_iter()
            .enumerate()
        {
            image.put(0x800 + 0x20 * i as u32, text.as_bytes());
        }
        // Player: 2 members at 0x500. Horse: 1 member at 0x540.
        image.put_ptr(0x400, 0x800);
        image.put_ptr(0x408, 0x500);
        image.put(0x410, &2u32.to_le_bytes());
        image.put_ptr(0x418, 0x820);
        image.put_ptr(0x420, 0x540);
        image.put(0x428, &1u32.to_le_bytes());
        for (row, name, offset) in [
            (0x500u32, 0x840u32, 8u32),
            (0x510, 0x860, 16),
            (0x540, 0x880, 12),
        ] {
            image.put_ptr(row, name);
            image.put(row + 8, &offset.to_le_bytes());
        }
        let steps = vec![
            Step::Vtable {
                type_name: ".?AVTypeRegistry@ka@@".into(),
            },
            Step::Deref,
            Step::Table {
                stride: 0x18,
                count: Count::Fixed { rows: 2 },
                max_rows: 16,
            },
            Step::Column {
                name: "class".into(),
                at: 0,
                kind: ColumnKind::TextPtr,
            },
            Step::Nested {
                ptr_at: 8,
                count_at: 16,
                stride: 16,
                max_rows: 64,
            },
            Step::Column {
                name: "field".into(),
                at: 0,
                kind: ColumnKind::TextPtr,
            },
            Step::Column {
                name: "offset".into(),
                at: 8,
                kind: ColumnKind::U32,
            },
        ];
        let invariants = vec![
            Invariant::MinRows { rows: 3 },
            Invariant::Printable {
                column: "class".into(),
            },
            Invariant::Printable {
                column: "field".into(),
            },
        ];
        let out = run(&image, &steps, &invariants).unwrap();
        let text = |s: &str| Cell::Text(s.into());
        assert_eq!(
            out.rows,
            [
                vec![text("Player"), text("health"), Cell::Number(8)],
                vec![text("Player"), text("ammo"), Cell::Number(16)],
                vec![text("Horse"), text("stamina"), Cell::Number(12)],
            ]
        );
        // The same field name twice is fine, the same (class) column is not unique.
        let err = run(
            &image,
            &steps,
            &[Invariant::Unique {
                column: "class".into(),
            }],
        )
        .unwrap_err();
        assert!(err.contains("unique: 1 of 3"), "{err}");
    }

    #[test]
    fn a_list_is_walked_and_a_loop_is_refused() {
        let mut image = MemImage::new(0x1000);
        image.anchors.insert("48 8B 05".into(), 0x100);
        image.put_ptr(0x100, 0x400);
        image.put_ptr(0x400, 0x440); // next
        image.put(0x408, &7u32.to_le_bytes());
        image.put_ptr(0x440, 0x480);
        image.put(0x448, &8u32.to_le_bytes());
        image.put(0x488, &9u32.to_le_bytes()); // last node: next is zero
        let steps = vec![
            Step::Pattern {
                ida: "48 8B 05".into(),
            },
            Step::Deref,
            Step::List {
                next_at: 0,
                max_rows: 16,
            },
            Step::Column {
                name: "id".into(),
                at: 8,
                kind: ColumnKind::U32,
            },
        ];
        let invariants = [Invariant::Ascending {
            column: "id".into(),
        }];
        let out = run(&image, &steps, &invariants).unwrap();
        assert_eq!(out.rows.len(), 3);
        image.put_ptr(0x480, 0x400);
        assert!(run(&image, &steps, &invariants)
            .unwrap_err()
            .contains("the list loops"));
    }

    #[test]
    fn steps_out_of_order_are_refused() {
        let image = hashed_table();
        let inv = [Invariant::MinRows { rows: 1 }];
        let column = Step::Column {
            name: "x".into(),
            at: 0,
            kind: ColumnKind::U32,
        };
        let locate = Step::StringRef {
            text: "register commands".into(),
        };
        let table = Step::Table {
            stride: 16,
            count: Count::Fixed { rows: 1 },
            max_rows: 4,
        };
        let err = |steps: &[Step]| run(&image, steps, &inv).unwrap_err();
        assert!(err(std::slice::from_ref(&column)).contains("needs rows"));
        assert!(err(&[Step::Deref]).contains("needs a locator first"));
        assert!(err(&[locate.clone(), locate.clone()]).contains("must be the first step"));
        assert!(
            err(&[locate.clone(), table.clone(), Step::Deref]).contains("cannot move after rows")
        );
        assert!(err(&[locate.clone(), table.clone()]).contains("at least one column"));
        assert!(err(std::slice::from_ref(&locate)).contains("must read a table or a list"));
        assert!(err(&[
            locate.clone(),
            table.clone(),
            column.clone(),
            column.clone()
        ])
        .contains("repeated"));
        assert!(run(&image, &[locate, table, column], &[])
            .unwrap_err()
            .contains("invariant"));
    }

    #[test]
    fn a_recipe_round_trips_through_json_and_unknown_fields_are_refused() {
        let (steps, invariants) = hashed_recipe();
        let text = serde_json::to_string(&(&steps, &invariants)).unwrap();
        let back: (Vec<Step>, Vec<Invariant>) = serde_json::from_str(&text).unwrap();
        assert_eq!(back, (steps, invariants));
        assert!(
            text.contains(r#"{"step":"rip","disp_at":3,"len":7}"#),
            "{text}"
        );
        let bad = r#"{"step":"offset","by":4,"then":"deref"}"#;
        assert!(serde_json::from_str::<Step>(bad).is_err());
        assert!(serde_json::from_str::<Step>(r#"{"step":"call","at":0}"#).is_err());
    }

    #[test]
    fn a_registry_is_picked_only_when_exactly_one_fits() {
        let natives = RegistryFacts {
            hashed: true,
            key_bits: 64,
            entries: 7040,
            call_sites: true,
        };
        let events = RegistryFacts {
            hashed: true,
            key_bits: 32,
            entries: 310,
            call_sites: true,
        };
        let commands = RegistryFacts {
            hashed: false,
            key_bits: 0,
            entries: 90,
            call_sites: false,
        };
        let select = SelectRegistry {
            hashed: true,
            key_bits: 64,
            min_entries: 5000,
            max_entries: 9000,
            call_sites: Some(true),
        };
        assert_eq!(select.pick(&[events, commands, natives]), Ok(2));
        assert!(select
            .pick(&[events, commands])
            .unwrap_err()
            .contains("no registry"));
        assert!(select
            .pick(&[natives, natives])
            .unwrap_err()
            .contains("2 registries"));
    }
}
