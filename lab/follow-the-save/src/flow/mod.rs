//! Runs a function of the frozen copy and keeps, for every byte it writes, where that byte came from.
pub mod label;
pub mod os;
pub mod taint;
mod vex;
pub mod look;
pub mod trace;
pub mod x87;
pub mod team;
