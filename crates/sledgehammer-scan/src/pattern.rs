//! IDA-style byte-pattern signature parser and panic-free anchor-accelerated scanner.
//!
// Ported from fable-ext: crates/fablex-bridge-api/src/pattern.rs @ f52db8f

use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Upper bound on match offsets carried by [`ScanError::Ambiguous`].
pub const MAX_REPORTED_MATCHES: usize = 8;

/// Why a pattern string could not be parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatternError {
    /// The pattern text as given.
    pub input: String,
    /// What is wrong with it.
    pub reason: String,
}

impl fmt::Display for PatternError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid byte pattern '{}': {}", self.input, self.reason)
    }
}

impl std::error::Error for PatternError {}

/// Why [`BytePattern::scan_unique`] found no single match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanError {
    /// Nothing matched.
    NotFound,
    /// Two or more places matched; up to [`MAX_REPORTED_MATCHES`] offsets, first match first.
    Ambiguous(Vec<usize>),
}

/// Parsed IDA-style hexadecimal byte pattern supporting `?` and `??` wildcards.
///
/// Examples: `"48 8B 05 ?? ?? ?? ?? 48 85 C0"`, `"48 ? C0"`.
///
/// Wildcard slots always normalize to `(byte = 0x00, mask = false)`, so `"48 ? c0"`
/// and `"48 ?? C0"` are strictly equal under [`Eq`], [`Hash`], and [`Ord`], and format
/// identically as `"48 ?? C0"`.
#[derive(Debug, Clone)]
pub struct BytePattern {
    bytes: Vec<u8>,
    mask: Vec<bool>,
    anchor_idx: usize,
}

impl BytePattern {
    /// Parses an IDA-style whitespace-separated hex pattern (`[0-9A-Fa-f]{2}`, `?`, or `??`).
    ///
    /// Rejects empty patterns, odd-length or invalid hex tokens, non-ASCII whitespace,
    /// and all-wildcard patterns with zero concrete bytes.
    pub fn parse(pattern: &str) -> Result<Self, PatternError> {
        let mut bytes = Vec::new();
        let mut mask = Vec::new();
        let mut first_anchor: Option<usize> = None;

        for token in pattern.split_ascii_whitespace() {
            if token == "?" || token == "??" {
                bytes.push(0x00);
                mask.push(false);
            } else if token.len() == 2 && token.bytes().all(|b| b.is_ascii_hexdigit()) {
                let value = u8::from_str_radix(token, 16).map_err(|_| PatternError {
                    input: pattern.to_owned(),
                    reason: format!("invalid hexadecimal byte token '{token}'"),
                })?;
                if first_anchor.is_none() {
                    first_anchor = Some(bytes.len());
                }
                bytes.push(value);
                mask.push(true);
            } else {
                return Err(PatternError {
                    input: pattern.to_owned(),
                    reason: format!(
                        "invalid pattern token '{token}' (expected 2 hex digits, '?', or '??')"
                    ),
                });
            }
        }

        if bytes.is_empty() {
            return Err(PatternError {
                input: pattern.to_owned(),
                reason: "byte pattern must contain at least one concrete byte".to_owned(),
            });
        }

        let Some(anchor_idx) = first_anchor else {
            return Err(PatternError {
                input: pattern.to_owned(),
                reason:
                    "all-wildcard byte patterns are forbidden (require at least one concrete byte)"
                        .to_owned(),
            });
        };

        Ok(Self {
            bytes,
            mask,
            anchor_idx,
        })
    }

    /// Returns the pattern byte values (`0x00` at wildcard positions).
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Returns the parallel boolean mask (`true` = concrete byte, `false` = wildcard).
    #[must_use]
    pub fn mask(&self) -> &[bool] {
        &self.mask
    }

    /// Returns the number of bytes in this pattern.
    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Returns `true` if this pattern has zero bytes (always `false` for parsed patterns).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Returns `true` if this pattern matches `haystack` starting at `offset`.
    ///
    /// Overflow-safe: returns `false` cleanly if `offset + self.len()` overflows or
    /// exceeds `haystack.len()`.
    #[must_use]
    pub fn matches_at(&self, haystack: &[u8], offset: usize) -> bool {
        let Some(end) = offset.checked_add(self.bytes.len()) else {
            return false;
        };
        if end > haystack.len() {
            return false;
        }
        let window = &haystack[offset..end];
        for ((&h, &p), &m) in window.iter().zip(&self.bytes).zip(&self.mask) {
            if m && h != p {
                return false;
            }
        }
        true
    }

    /// Scans `haystack` and returns every matching starting offset (including overlaps).
    #[must_use]
    pub fn scan(&self, haystack: &[u8]) -> Vec<usize> {
        let pat_len = self.bytes.len();
        if haystack.len() < pat_len {
            return Vec::new();
        }
        let max_start = haystack.len() - pat_len;
        let anchor_byte = self.bytes[self.anchor_idx];
        let mut matches = Vec::new();

        for start in 0..=max_start {
            if haystack[start + self.anchor_idx] == anchor_byte && self.matches_at(haystack, start)
            {
                matches.push(start);
            }
        }
        matches
    }

    /// Scans `haystack` and returns the offset of the single match.
    ///
    /// Unlike [`Self::scan_first`], this refuses to guess: zero matches return
    /// [`ScanError::NotFound`] and two or more matches return
    /// [`ScanError::Ambiguous`]. Scanning stops early once a
    /// second match proves the pattern is not unique.
    pub fn scan_unique(&self, haystack: &[u8]) -> Result<usize, ScanError> {
        let mut found: Option<usize> = None;
        let mut extra = Vec::new();
        let pat_len = self.bytes.len();
        if haystack.len() >= pat_len {
            let anchor_byte = self.bytes[self.anchor_idx];
            for start in 0..=(haystack.len() - pat_len) {
                if haystack[start + self.anchor_idx] == anchor_byte
                    && self.matches_at(haystack, start)
                {
                    if found.is_none() {
                        found = Some(start);
                    } else {
                        extra.push(start);
                        if extra.len() >= MAX_REPORTED_MATCHES - 1 {
                            break;
                        }
                    }
                }
            }
        }
        match (found, extra.is_empty()) {
            (None, _) => Err(ScanError::NotFound),
            (Some(offset), true) => Ok(offset),
            (Some(first), false) => {
                let mut offsets = vec![first];
                offsets.extend(extra);
                Err(ScanError::Ambiguous(offsets))
            }
        }
    }

    /// Scans `haystack` and returns the first matching starting offset, if any.
    ///
    /// Prefer [`Self::scan_unique`] when resolving game addresses: a first match on a
    /// non-unique pattern silently points at the wrong function after a patch.
    #[must_use]
    pub fn scan_first(&self, haystack: &[u8]) -> Option<usize> {
        let pat_len = self.bytes.len();
        if haystack.len() < pat_len {
            return None;
        }
        let max_start = haystack.len() - pat_len;
        let anchor_byte = self.bytes[self.anchor_idx];

        (0..=max_start).find(|&start| {
            haystack[start + self.anchor_idx] == anchor_byte && self.matches_at(haystack, start)
        })
    }
}

impl PartialEq for BytePattern {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes && self.mask == other.mask
    }
}

impl Eq for BytePattern {}

impl Hash for BytePattern {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.bytes.hash(state);
        self.mask.hash(state);
    }
}

impl PartialOrd for BytePattern {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for BytePattern {
    fn cmp(&self, other: &Self) -> Ordering {
        self.bytes
            .cmp(&other.bytes)
            .then_with(|| self.mask.cmp(&other.mask))
    }
}

impl fmt::Display for BytePattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (idx, (&byte, &masked)) in self.bytes.iter().zip(&self.mask).enumerate() {
            if idx > 0 {
                f.write_str(" ")?;
            }
            if masked {
                write!(f, "{byte:02X}")?;
            } else {
                f.write_str("??")?;
            }
        }
        Ok(())
    }
}

impl FromStr for BytePattern {
    type Err = PatternError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl TryFrom<&str> for BytePattern {
    type Error = PatternError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl Serialize for BytePattern {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for BytePattern {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}
