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
    second_idx: Option<usize>,
}

/// Heuristic rarity rank for a byte in x64 machine code (higher = rarer, better anchor).
#[inline]
const fn x64_byte_rarity(b: u8) -> u8 {
    match b {
        0x00 | 0xCC | 0x90 | 0xFF | 0x48 => 0,
        0x4C | 0x8B | 0x89 | 0xE8 | 0x0F | 0x24 | 0x44 | 0x83 | 0x85 | 0xC3 | 0x41 | 0x40
        | 0x74 | 0x75 | 0xE9 | 0x8D | 0x33 | 0x55 | 0x57 | 0x56 | 0x53 | 0x01 | 0x02 | 0x04
        | 0x08 | 0x10 | 0x20 => 1,
        _ => 2,
    }
}

/// Heuristic rarity score for a consecutive two-byte pair in x64 machine code.
#[inline]
const fn x64_bigram_rarity(b0: u8, b1: u8) -> u8 {
    let base = x64_byte_rarity(b0) + x64_byte_rarity(b1);
    match (b0, b1) {
        (0x00, 0x00)
        | (0xCC, 0xCC)
        | (0x90, 0x90)
        | (0xFF, 0xFF)
        | (0x48, 0x8B)
        | (0x48, 0x89)
        | (0x48, 0x83)
        | (0x48, 0x85)
        | (0x48, 0x8D)
        | (0x4C, 0x8B)
        | (0x4C, 0x8D) => 0,
        _ => base + 1,
    }
}

impl BytePattern {
    /// Parses an IDA-style whitespace-separated hex pattern (`[0-9A-Fa-f]{2}`, `?`, or `??`).
    ///
    /// Rejects empty patterns, odd-length or invalid hex tokens, non-ASCII whitespace,
    /// and all-wildcard patterns with zero concrete bytes.
    pub fn parse(pattern: &str) -> Result<Self, PatternError> {
        let mut bytes = Vec::new();
        let mut mask = Vec::new();

        for token in pattern.split_ascii_whitespace() {
            if token == "?" || token == "??" {
                bytes.push(0x00);
                mask.push(false);
            } else if token.len() == 2 && token.bytes().all(|b| b.is_ascii_hexdigit()) {
                let value = u8::from_str_radix(token, 16).map_err(|_| PatternError {
                    input: pattern.to_owned(),
                    reason: format!("invalid hexadecimal byte token '{token}'"),
                })?;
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

        let mut best_anchor: Option<(usize, u8)> = None;
        for (i, (&b, &m)) in bytes.iter().zip(&mask).enumerate() {
            if !m {
                continue;
            }
            let rank = x64_byte_rarity(b);
            if best_anchor.is_none_or(|(_, best_rank)| rank > best_rank) {
                best_anchor = Some((i, rank));
            }
        }

        let Some((anchor_idx, _)) = best_anchor else {
            return Err(PatternError {
                input: pattern.to_owned(),
                reason:
                    "all-wildcard byte patterns are forbidden (require at least one concrete byte)"
                        .to_owned(),
            });
        };

        let mut best_second: Option<(usize, u8)> = None;
        for (i, (&b, &m)) in bytes.iter().zip(&mask).enumerate() {
            if !m || i == anchor_idx {
                continue;
            }
            let rank = x64_byte_rarity(b);
            if best_second.is_none_or(|(_, best_rank)| rank > best_rank) {
                best_second = Some((i, rank));
            }
        }

        Ok(Self {
            bytes,
            mask,
            anchor_idx,
            second_idx: best_second.map(|(i, _)| i),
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

    /// Returns `(offset, byte)` for this pattern's rarest concrete anchor byte.
    #[must_use]
    pub(crate) fn anchor(&self) -> (usize, u8) {
        (self.anchor_idx, self.bytes[self.anchor_idx])
    }

    /// Returns `(offset, byte)` for a second concrete byte, if the pattern has at least two.
    #[must_use]
    pub(crate) fn second_check(&self) -> Option<(usize, u8)> {
        self.second_idx.map(|i| (i, self.bytes[i]))
    }

    /// Returns `(offset, le_u16)` for the rarest consecutive pair of concrete bytes, if any.
    #[must_use]
    pub(crate) fn rarest_bigram(&self) -> Option<(usize, u16)> {
        let mut best: Option<(usize, u16, u8)> = None;
        for i in 0..self.bytes.len().saturating_sub(1) {
            if self.mask[i] && self.mask[i + 1] {
                let score = x64_bigram_rarity(self.bytes[i], self.bytes[i + 1]);
                if best.is_none_or(|(_, _, best_score)| score > best_score) {
                    let bigram = u16::from_le_bytes([self.bytes[i], self.bytes[i + 1]]);
                    best = Some((i, bigram, score));
                }
            }
        }
        best.map(|(off, bigram, _)| (off, bigram))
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
        let search_window = &haystack[self.anchor_idx..=max_start + self.anchor_idx];
        let second = self.second_check();
        let mut matches = Vec::new();

        for start in memchr::memchr_iter(anchor_byte, search_window) {
            if let Some((idx2, b2)) = second {
                if haystack[start + idx2] != b2 {
                    continue;
                }
            }
            if self.matches_at(haystack, start) {
                matches.push(start);
            }
        }
        matches
    }

    /// Scans `haystack` and returns the offset of the single match.
    ///
    /// Unlike [`Self::scan_first`], this refuses to guess: zero matches return
    /// [`ScanError::NotFound`] and two or more matches return
    /// [`ScanError::Ambiguous`]. Scanning stops early once enough matches prove
    /// the pattern is not unique.
    pub fn scan_unique(&self, haystack: &[u8]) -> Result<usize, ScanError> {
        let mut found: Option<usize> = None;
        let mut extra = Vec::new();
        let pat_len = self.bytes.len();
        if haystack.len() >= pat_len {
            let max_start = haystack.len() - pat_len;
            let anchor_byte = self.bytes[self.anchor_idx];
            let search_window = &haystack[self.anchor_idx..=max_start + self.anchor_idx];
            let second = self.second_check();
            for start in memchr::memchr_iter(anchor_byte, search_window) {
                if let Some((idx2, b2)) = second {
                    if haystack[start + idx2] != b2 {
                        continue;
                    }
                }
                if self.matches_at(haystack, start) {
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
        let search_window = &haystack[self.anchor_idx..=max_start + self.anchor_idx];
        let second = self.second_check();

        memchr::memchr_iter(anchor_byte, search_window).find(|&start| {
            second.is_none_or(|(idx2, b2)| haystack[start + idx2] == b2)
                && self.matches_at(haystack, start)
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
