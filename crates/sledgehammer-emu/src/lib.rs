//! Runs a game's own machine code as data, away from the game. Developer only.
//!
//! [`cpu`] is a small x86-64 interpreter. `sledgehammer-diff` uses it to compare what two
//! builds' functions do. [`frozen`] calls a game's functions in a frozen copy of its memory,
//! and `process` takes that copy from a running game.

#![deny(missing_docs)]

mod avx;
pub mod cpu;
pub mod frozen;
#[cfg(windows)]
pub mod process;
mod simd;
