# Third-party code and provenance

## Code ported from fable-ext

Parts of Sledgehammer are ported from [fable-ext](https://github.com/fallenclocks/fable-ext), where they are licensed MPL-2.0. That code was written by the same author, who relicenses it here under `MIT OR Apache-2.0`. Each port records its source below with the fable-ext commit it was copied from.

| Sledgehammer path | fable-ext source | fable-ext commit |
| --- | --- | --- |
| `crates/sledgehammer-gate/src/lib.rs` | `crates/fablex-stage/src/safety_gate.rs` | `fb986d3` |
| `crates/sledgehammer-gate/src/probe.rs` | `crates/fablex-stage/src/safety_gate.rs` | `fb986d3` |

## Code ported from backlot

[backlot](https://github.com/fallenclocks/backlot) is already licensed `MIT OR Apache-2.0`.

| Sledgehammer path | backlot source | backlot commit |
| --- | --- | --- |
| `crates/sledgehammer-gate` (anti-cheat module names and fragments, online launch flags) | `crates/backlot-loader/src/lib.rs`, `crates/backlot-native/src/safety_gate.rs` | `729b764` |

## Vendored and linked libraries

Dependency licenses are checked by `cargo deny` (see `deny.toml`). Vendored C code, if any, is listed here with its license.

| Library | License | Used by |
| --- | --- | --- |
