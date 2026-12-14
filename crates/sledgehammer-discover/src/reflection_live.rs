//! The reader seam for engine metadata that only exists once the game runs (N12).
//!
//! [`crate::reflection::ReflectionReader`] decodes metadata files: it is given bytes.
//! Some engines only describe their types and script functions in memory, after
//! start-up. A [`LiveReflectionReader`] is given the running module and a guarded way
//! to read memory ([`GuardedMemory`]), and emits the same
//! [`ReflectionField`] declarations, so everything downstream (validation,
//! reconciliation with the code that uses the fields) stays the same.
//!
//! An engine-specific reader belongs with the framework for that engine, not here.
//! [`LiveJsonLinesReflection`] is the reference implementation: it reads a JSON Lines
//! block that a test host places in its own memory, so the seam is exercised end to
//! end without any game.

use crate::reflection::{JsonLinesReflection, ReflectionField, ReflectionReader};

/// The running module a live reader looks at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LiveModule {
    /// Load address.
    pub base: usize,
    /// Size of the mapped image in bytes.
    pub size: usize,
}

impl LiveModule {
    /// `true` when `[va, va + len)` lies inside the module.
    #[must_use]
    pub fn contains(&self, va: usize, len: usize) -> bool {
        va >= self.base
            && va
                .checked_add(len)
                .is_some_and(|end| end <= self.base.saturating_add(self.size))
    }
}

/// Why a guarded read failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MemoryReadError {
    /// The range is not readable (unmapped, guard page, or the read faulted).
    Unreadable {
        /// Start of the range.
        va: usize,
        /// Length of the range.
        len: usize,
    },
    /// The reader asked for more than its budget allows.
    BudgetExceeded,
}

impl std::fmt::Display for MemoryReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unreadable { va, len } => write!(f, "{len} bytes at {va:#x} are not readable"),
            Self::BudgetExceeded => f.write_str("the read budget is spent"),
        }
    }
}

impl std::error::Error for MemoryReadError {}

/// Reads memory of the running process without crashing it.
///
/// An implementation inside the game wraps the read in the fault guard (SEH on
/// Windows); one outside it uses the debugger interface. A failed read is an error,
/// never a crash and never partial data.
pub trait GuardedMemory {
    /// Fills `out` with the bytes at `va`, or fails without changing what it promised.
    ///
    /// # Errors
    /// [`MemoryReadError`] when the range cannot be read.
    fn read(&self, va: usize, out: &mut [u8]) -> Result<(), MemoryReadError>;
}

/// Decodes engine metadata from the running module's memory.
pub trait LiveReflectionReader {
    /// Stable reader name and version for provenance tracking.
    fn identity(&self) -> (&'static str, &'static str);
    /// Reads the module's metadata and emits each declaration.
    ///
    /// # Errors
    /// Must fail on unreadable memory or malformed metadata, never guess.
    fn read_live(
        &self,
        module: &LiveModule,
        memory: &dyn GuardedMemory,
        emit: &mut dyn FnMut(ReflectionField) -> Result<(), String>,
    ) -> Result<(), String>;
}

/// Reference [`LiveReflectionReader`]: a NUL-terminated JSON Lines block at a fixed
/// RVA of the module, decoded with [`JsonLinesReflection`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LiveJsonLinesReflection {
    /// RVA of the block's first byte.
    pub rva: usize,
    /// Most bytes to read before the terminating NUL.
    pub max_len: usize,
}

/// Bytes read per guarded call while looking for the terminator.
const CHUNK: usize = 256;

impl LiveReflectionReader for LiveJsonLinesReflection {
    fn identity(&self) -> (&'static str, &'static str) {
        ("reflection-jsonl-live", "1")
    }

    fn read_live(
        &self,
        module: &LiveModule,
        memory: &dyn GuardedMemory,
        emit: &mut dyn FnMut(ReflectionField) -> Result<(), String>,
    ) -> Result<(), String> {
        let start = module
            .base
            .checked_add(self.rva)
            .filter(|&va| module.contains(va, 1))
            .ok_or_else(|| format!("RVA {:#x} is outside the module", self.rva))?;
        let mut block = Vec::new();
        let mut chunk = [0u8; CHUNK];
        loop {
            let va = start + block.len();
            let want = CHUNK
                .min(self.max_len + 1 - block.len())
                .min(module.base + module.size - va);
            if want == 0 {
                return Err("the metadata block has no terminator inside the module".into());
            }
            memory
                .read(va, &mut chunk[..want])
                .map_err(|err| err.to_string())?;
            if let Some(end) = chunk[..want].iter().position(|&b| b == 0) {
                block.extend_from_slice(&chunk[..end]);
                break;
            }
            block.extend_from_slice(&chunk[..want]);
            if block.len() > self.max_len {
                return Err(format!(
                    "the metadata block is longer than {} bytes",
                    self.max_len
                ));
            }
        }
        JsonLinesReflection.decode(&block, emit)
    }
}

/// [`GuardedMemory`] over a byte buffer that stands for a module mapped at `base`: for
/// tests and for replaying a recorded module.
#[derive(Debug, Clone)]
pub struct BufferMemory<'a> {
    /// Address byte 0 stands for.
    pub base: usize,
    /// The bytes.
    pub bytes: &'a [u8],
}

impl GuardedMemory for BufferMemory<'_> {
    fn read(&self, va: usize, out: &mut [u8]) -> Result<(), MemoryReadError> {
        let unreadable = MemoryReadError::Unreadable { va, len: out.len() };
        let offset = va.checked_sub(self.base).ok_or(unreadable.clone())?;
        let end = offset.checked_add(out.len()).ok_or(unreadable.clone())?;
        out.copy_from_slice(self.bytes.get(offset..end).ok_or(unreadable)?);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: usize = 0x1_4000_0000;

    fn module_with(block: &[u8], at: usize, size: usize) -> Vec<u8> {
        let mut bytes = vec![0xAAu8; size];
        bytes[at..at + block.len()].copy_from_slice(block);
        bytes
    }

    fn read(
        reader: &LiveJsonLinesReflection,
        bytes: &[u8],
    ) -> Result<Vec<ReflectionField>, String> {
        let module = LiveModule {
            base: BASE,
            size: bytes.len(),
        };
        let memory = BufferMemory { base: BASE, bytes };
        let mut out = Vec::new();
        reader.read_live(&module, &memory, &mut |f| {
            out.push(f);
            Ok(())
        })?;
        Ok(out)
    }

    const ROWS: &str = concat!(
        r#"{"class_name":"Player","field_name":"health","offset":640,"size":4,"type_tag":"f32"}"#,
        "\n",
        r#"{"class_name":"Player","field_name":"gold","offset":644,"size":4,"type_tag":"u32"}"#,
        "\0"
    );

    #[test]
    fn a_block_in_module_memory_is_read_and_decoded() {
        // Eight rows, longer than one read chunk, so the terminator search crosses chunks.
        let mut block = String::new();
        for i in 0..8 {
            block.push_str(&format!(
                r#"{{"class_name":"Player","field_name":"f{i}","offset":{},"size":4,"type_tag":"u32"}}"#,
                640 + 4 * i
            ));
            block.push('\n');
        }
        block.push('\0');
        let block = block.into_bytes();
        assert!(block.len() > 2 * CHUNK);
        let bytes = module_with(&block, 0x300, 0x1000);
        let reader = LiveJsonLinesReflection {
            rva: 0x300,
            max_len: 0x800,
        };
        let fields = read(&reader, &bytes).expect("decoded");
        assert_eq!(fields.len(), 8);
        assert_eq!(fields[0].field_name, "f0");
        assert_eq!(fields[0].offset, 640);
        assert_eq!(fields[7].field_name, "f7");
        assert_eq!(fields[7].offset, 668);
    }

    #[test]
    fn a_block_without_a_terminator_is_refused() {
        let rows = ROWS.trim_end_matches('\0');
        let bytes = module_with(rows.as_bytes(), 0x1000 - rows.len(), 0x1000);
        let reader = LiveJsonLinesReflection {
            rva: 0x1000 - rows.len(),
            max_len: 0x800,
        };
        assert!(read(&reader, &bytes).is_err());
    }

    #[test]
    fn a_block_longer_than_the_budget_is_refused() {
        let bytes = module_with(ROWS.as_bytes(), 0, 0x1000);
        let reader = LiveJsonLinesReflection {
            rva: 0,
            max_len: 32,
        };
        let err = read(&reader, &bytes).unwrap_err();
        assert!(err.contains("longer than 32"), "{err}");
    }

    #[test]
    fn an_rva_outside_the_module_is_refused() {
        let bytes = module_with(ROWS.as_bytes(), 0, 0x100);
        let reader = LiveJsonLinesReflection {
            rva: 0x100,
            max_len: 32,
        };
        assert!(read(&reader, &bytes).is_err());
    }

    #[test]
    fn an_unreadable_range_is_an_error_not_a_crash() {
        let memory = BufferMemory {
            base: BASE,
            bytes: &[0; 16],
        };
        let mut out = [0u8; 8];
        assert_eq!(
            memory.read(BASE + 12, &mut out),
            Err(MemoryReadError::Unreadable {
                va: BASE + 12,
                len: 8
            })
        );
        assert!(memory.read(BASE - 1, &mut out).is_err());
    }
}
