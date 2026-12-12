//! A tiny C++ game compiled into this crate's test binaries on Windows (MSVC), with a
//! known answer key, so discovery and the live link can be measured end to end: RTTI
//! classes and an override family, a script-native table registered by 32-bit joaat
//! hash (names recoverable from the image's own help text), and a health field written
//! through a virtual call.
//!
//! On other targets the crate is empty.

#![deny(missing_docs)]

/// The C++ side. Windows (MSVC) only.
#[cfg(all(windows, target_env = "msvc"))]
#[allow(unsafe_code, missing_docs)]
pub mod ffi {
    use std::ffi::{c_char, c_void};

    /// One answer-key entry: a native's name and its function.
    #[repr(C)]
    #[derive(Debug, Clone, Copy)]
    pub struct KaEntry {
        pub name: *const c_char,
        pub addr: *const c_void,
    }

    unsafe extern "C" {
        pub fn ka_start();
        pub fn ka_register_natives();
        pub fn ka_help(i: i32) -> *const c_char;
        pub fn ka_answer_key(out: *mut KaEntry, cap: usize) -> usize;
        pub fn ka_module_base() -> *const c_void;
        pub fn ka_player_health() -> *mut f32;
        pub fn ka_health_offset() -> usize;
        pub fn ka_hurt_player(amount: f32);
    }
}
