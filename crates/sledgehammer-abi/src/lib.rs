//! Types shared between Sledgehammer and the frameworks that link it.
//!
//! This crate is internal to frameworks. Mods only ever see their framework's own
//! ABI, so nothing here is a promise to mod authors. Frameworks map [`ShStatus`]
//! to their own player-facing error codes; Sledgehammer never prints codes to players.

#![no_std]
#![forbid(unsafe_code)]

/// Version of the types in this crate. Bumped on any layout change.
pub const SLEDGEHAMMER_ABI_VERSION: u32 = 1;

/// Outcome of a Sledgehammer operation, for frameworks to map to their own codes.
#[repr(u32)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum ShStatus {
    /// The operation succeeded.
    Ok = 0,
    /// The requested module, symbol or file was not found.
    NotFound = 1,
    /// The target lies in a range the hook engine won't patch.
    GuardProtectedRange = 2,
    /// The function is too short to hold a detour.
    PrologueTooShort = 3,
    /// A structured exception was caught; game state may be inconsistent.
    SehFaultCaught = 4,
    /// The single-player safety gate refused to arm.
    SinglePlayerGateTripped = 5,
    /// An argument was invalid.
    InvalidArgument = 6,
    /// A capability domain was quarantined because one or more anchors failed.
    DomainQuarantined = 7,
}

impl ShStatus {
    /// `true` for [`ShStatus::Ok`].
    pub const fn is_ok(self) -> bool {
        matches!(self, ShStatus::Ok)
    }

    /// Converts a raw value received across an FFI boundary.
    pub const fn from_raw(raw: u32) -> Option<Self> {
        Some(match raw {
            0 => ShStatus::Ok,
            1 => ShStatus::NotFound,
            2 => ShStatus::GuardProtectedRange,
            3 => ShStatus::PrologueTooShort,
            4 => ShStatus::SehFaultCaught,
            5 => ShStatus::SinglePlayerGateTripped,
            6 => ShStatus::InvalidArgument,
            7 => ShStatus::DomainQuarantined,
            _ => return None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_values_round_trip() {
        for raw in 0..=7 {
            let status = ShStatus::from_raw(raw).expect("known value");
            assert_eq!(status as u32, raw);
        }
        assert_eq!(ShStatus::from_raw(8), None);
    }

    #[test]
    fn only_ok_is_ok() {
        assert!(ShStatus::Ok.is_ok());
        assert!(!ShStatus::SehFaultCaught.is_ok());
    }
}
