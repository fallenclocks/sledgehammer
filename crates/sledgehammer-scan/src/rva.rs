// Ported from fable-ext: crates/fablex-addrlib/src/rva.rs @ f52db8f
//! Relative virtual address newtype that serializes as a `"0x..."` hex string.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Relative virtual address inside the game image (offset from the module base).
///
/// Serialized as a hex string such as `"0x1A2B30"` so table diffs stay readable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Rva(pub u32);

impl Rva {
    /// Returns the absolute address of this RVA for a module loaded at `base`.
    #[must_use]
    pub const fn to_address(self, base: u64) -> u64 {
        base.wrapping_add(self.0 as u64)
    }
}

impl fmt::Display for Rva {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "0x{:X}", self.0)
    }
}

impl Serialize for Rva {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for Rva {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        let digits = raw
            .strip_prefix("0x")
            .or_else(|| raw.strip_prefix("0X"))
            .ok_or_else(|| serde::de::Error::custom(format!("RVA '{raw}' must start with 0x")))?;
        u32::from_str_radix(digits, 16)
            .map(Rva)
            .map_err(|e| serde::de::Error::custom(format!("invalid RVA '{raw}': {e}")))
    }
}
