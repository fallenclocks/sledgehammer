# Third-party code and provenance

## Code ported from fable-ext

Parts of Sledgehammer are ported from [fable-ext](https://github.com/fallenclocks/fable-ext), where they are licensed MPL-2.0. That code was written by the same author, who relicenses it here under `MIT OR Apache-2.0`. Each port records its source below with the fable-ext commit it was copied from.

| Sledgehammer path | fable-ext source | fable-ext commit |
| --- | --- | --- |
| `crates/sledgehammer-seh/src/seh_guard.c` | `crates/fablex-stage/src/seh_guard.c` | fb986d3 |
| `crates/sledgehammer-seh/src/lib.rs` | `crates/fablex-stage/src/crash_protocol.rs` | fb986d3 |

## Vendored and linked libraries

Dependency licenses are checked by `cargo deny` (see `deny.toml`). Vendored C code, if any, is listed here with its license.

| Library | License | Used by |
| --- | --- | --- |
