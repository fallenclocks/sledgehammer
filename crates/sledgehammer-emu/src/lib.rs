//! Runs a game's own machine code as data, away from the game. Developer only.
//!
//! [`cpu`] is a small x86-64 interpreter. `sledgehammer-diff` uses it to compare what two
//! builds' functions do.

#![deny(missing_docs)]

mod avx;
pub mod cpu;
mod simd;
