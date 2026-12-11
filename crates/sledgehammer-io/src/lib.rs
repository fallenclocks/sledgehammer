//! Engine-independent I/O hooks shared by Sledgehammer frameworks.
//!
//! - [`files`]: `CreateFileW` and DirectStorage `IDStorageFactory::OpenFile` hooks
//!   with a per-thread re-entrancy guard. The framework decides what to redirect
//!   through a [`files::RedirectPolicy`].

pub mod files;
