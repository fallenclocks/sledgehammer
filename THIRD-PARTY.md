# Third-party code and provenance

## Code ported from fable-ext

Parts of Sledgehammer are ported from [fable-ext](https://github.com/fallenclocks/fable-ext), where they are licensed MPL-2.0. That code was written by the same author, who relicenses it here under `MIT OR Apache-2.0`. Each port records its source below with the fable-ext commit it was copied from.

Every ported file starts with a header comment in its first 20 lines:

```
// Ported from fable-ext: crates/fablex-proxy/src/iat.rs @ fb986d3
```

and gets one row here with the same source path and commit. The CI job "Release guards" (`scripts/release-guard.py provenance`) fails when a header has no row, a row has no header or no tracked file, or the two disagree. A file merged from several fable-ext files names its main source in the header and the row, and lists the others in its header comment below that line.

| Sledgehammer path | fable-ext source | fable-ext commit |
| --- | --- | --- |
| `crates/sledgehammer-gate/src/lib.rs` | `crates/fablex-stage/src/safety_gate.rs` | `fb986d3` |
| `crates/sledgehammer-gate/src/probe.rs` | `crates/fablex-stage/src/safety_gate.rs` | `fb986d3` |
| `crates/sledgehammer-hook/src/lib.rs` | `crates/fablex-stage/src/addressing.rs` | `fb986d3` |
| `crates/sledgehammer-hook/src/minhook_backend.rs` | `crates/fablex-stage/src/addressing.rs` | `fb986d3` |
| `crates/sledgehammer-rt/src/boot.rs` | `crates/fablex-stage/src/runtime.rs` | `fb986d3` |
| `crates/sledgehammer-rt/src/build_id.rs` | `crates/forzatech-bridge/src/build_id.rs` | `fb986d3` |
| `crates/sledgehammer-rt/src/exe_filter.rs` | `crates/fablex-stage/src/boot.rs` | `fb986d3` |
| `crates/sledgehammer-rt/src/pe_imports.rs` | `crates/forzatech-bridge/src/pe_imports.rs` | `fb986d3` |
| `crates/sledgehammer-io/src/files/guard.rs` | `crates/forzatech-bridge/src/vfs.rs` | `fb986d3` |
| `crates/sledgehammer-io/src/files/suffix.rs` | `crates/forzatech-bridge/src/vfs.rs` | `fb986d3` |
| `crates/sledgehammer-io/src/files/hooks.rs` | `crates/forzatech-bridge/src/win32/hooks.rs` | `fb986d3` |
| `crates/sledgehammer-seh/src/seh_guard.c` | `crates/fablex-stage/src/seh_guard.c` | fb986d3 |
| `crates/sledgehammer-seh/src/lib.rs` | `crates/fablex-stage/src/crash_protocol.rs` | fb986d3 |
| `crates/sledgehammer-seh/src/crashwatch/shm.rs` | `crates/fablex-stage/src/crash_protocol.rs` | `fb986d3` |
| `crates/sledgehammer-seh/src/crashwatch/host.rs` | `crates/fablex-stage/src/crash_protocol.rs` | `fb986d3` |
| `crates/sledgehammer-seh/src/crashwatch/watcher.rs` | `crates/fablex-stage/src/bin/crashwatch.rs` | `fb986d3` |
| `crates/sledgehammer-proxy/src/lib.rs` | `crates/fablex-proxy/src/lib.rs` | fb986d3 |
| `crates/sledgehammer-proxy/src/chain.rs` | `crates/fablex-proxy/src/chain.rs` | fb986d3 |
| `crates/sledgehammer-proxy/src/iat.rs` | `crates/fablex-proxy/src/iat.rs` | fb986d3 |
| `crates/sledgehammer-proxy/src/stubs.rs` | `crates/fablex-proxy/src/stubs.rs` | fb986d3 |
| `crates/sledgehammer-proxy/src/macros.rs` | `crates/fablex-proxy/src/stubs.rs` | fb986d3 |
| `crates/sledgehammer-proxy/defs/version.def` | `crates/fablex-proxy/version.def` | fb986d3 |
| `crates/sledgehammer-proxy/defs/winhttp.def` | `crates/fablex-proxy/winhttp.def` | fb986d3 |
| `tests/dummy-dx12-host/src/dx12.rs` | `tests/dummy-dx12-host/src/main.rs` | fb986d3 |
| `tests/dummy-dx12-host/faulty-plugin/src/lib.rs` | `tests/dummy-dx12-host/faulty-plugin/src/lib.rs` | fb986d3 |
| `crates/sledgehammer-io/src/classify.rs` | `crates/forzatech-bridge/src/dxgi_classify.rs` | `fb986d3` |
| `crates/sledgehammer-io/src/frame.rs` | `crates/forzatech-bridge/src/frame.rs` | `fb986d3` |
| `crates/sledgehammer-io/src/multiplexer.rs` | `crates/forzatech-bridge/src/multiplexer.rs` | `fb986d3` |
| `crates/sledgehammer-io/src/swapchain/mod.rs` | `crates/forzatech-bridge/src/win32/hooks.rs` | `fb986d3` |
| `crates/sledgehammer-io/src/swapchain/dxgi.rs` | `crates/forzatech-bridge/src/win32/hooks.rs` | `fb986d3` |
| `scripts/selftest/selftest-lib.ps1` | `scripts/selftest/selftest.ps1` | `430dff0` |
| `scripts/selftest/games/cyberpunk.psd1` | `scripts/selftest/games/cyberpunk.psd1` | `430dff0` |
| `scripts/selftest/games/rdr2.psd1` | `scripts/selftest/games/rdr2.psd1` | `430dff0` |
| `scripts/selftest/games/fh6.psd1` | `scripts/selftest/games/fh6.psd1` | `430dff0` |

## Code ported from backlot

[backlot](https://github.com/fallenclocks/backlot) is already licensed `MIT OR Apache-2.0`.

| Sledgehammer path | backlot source | backlot commit |
| --- | --- | --- |
| `crates/sledgehammer-gate` (anti-cheat module names and fragments, online launch flags) | `crates/backlot-loader/src/lib.rs`, `crates/backlot-native/src/safety_gate.rs` | `729b764` |

## Vendored and linked libraries

Dependency licenses are checked by `cargo deny` (see `deny.toml`). Vendored C code, if any, is listed here with its license.

| Library | License | Used by |
| --- | --- | --- |
| [MinHook](https://github.com/TsudaKageyu/minhook), via the [`minhook`](https://crates.io/crates/minhook) crate `=0.9.0` (Windows only, built from source by the crate) | BSD-2-Clause (MinHook), MIT (crate) | `sledgehammer-hook` |
