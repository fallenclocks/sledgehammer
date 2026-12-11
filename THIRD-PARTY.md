# Third-party code and provenance

## Code ported from fable-ext

Parts of Sledgehammer are ported from [fable-ext](https://github.com/fallenclocks/fable-ext), where they are licensed MPL-2.0. That code was written by the same author, who relicenses it here under `MIT OR Apache-2.0`. Each port records its source below with the fable-ext commit it was copied from.

| Sledgehammer path | fable-ext source | fable-ext commit |
| --- | --- | --- |
| `crates/sledgehammer-hook/src/lib.rs` (`HookBackend`, `UnsupportedBackend`) | `crates/fablex-stage/src/addressing.rs` | `fb986d3` |
| `crates/sledgehammer-hook/src/minhook_backend.rs` | `crates/fablex-stage/src/addressing.rs` | `fb986d3` |

## Vendored and linked libraries

Dependency licenses are checked by `cargo deny` (see `deny.toml`). Vendored C code, if any, is listed here with its license.

| Library | License | Used by |
| --- | --- | --- |
| [MinHook](https://github.com/TsudaKageyu/minhook), via the [`minhook`](https://crates.io/crates/minhook) crate `=0.9.0` (Windows only, built from source by the crate) | BSD-2-Clause (MinHook), MIT (crate) | `sledgehammer-hook` |
