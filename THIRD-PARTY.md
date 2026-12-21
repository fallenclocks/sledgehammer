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
| `crates/sledgehammer-scan/src/pe_imports.rs` | `crates/forzatech-bridge/src/pe_imports.rs` | `fb986d3` |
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
| `crates/sledgehammer-index/src/discover.rs` | `crates/fablex-addrlib/src/discover.rs` | `f52db8f` |
| `crates/sledgehammer-diff/src/patch.rs` | `crates/fablex-addrlib/src/patch.rs` | `f52db8f` |
| `crates/sledgehammer-diff/src/regen.rs` | `crates/fablex-addrlib/src/regen.rs` | `f52db8f` |
| `crates/sledgehammer-diff/src/repair.rs` | `crates/fablex-addrlib/src/repair.rs` | `f52db8f` |
| `crates/sledgehammer-discover/tests/integration/regen.rs` | `crates/fablex-addrlib/tests/regen.rs` | `f52db8f` |
| `crates/sledgehammer-scan/src/anchor.rs` | `crates/fablex-addrlib/src/table.rs` | `f52db8f` |
| `crates/sledgehammer-scan/src/error.rs` | `crates/fablex-addrlib/src/error.rs` | `f52db8f` |
| `crates/sledgehammer-scan/src/lib.rs` | `crates/fablex-addrlib/src/lib.rs` | `f52db8f` |
| `crates/sledgehammer-scan/src/mock_world.rs` | `crates/fablex-addrlib/src/mockworld.rs` | `f52db8f` |
| `crates/sledgehammer-scan/src/pattern.rs` | `crates/fablex-bridge-api/src/pattern.rs` | `f52db8f` |
| `crates/sledgehammer-scan/src/pe.rs` | `crates/fablex-addrlib/src/pe.rs` | `f52db8f` |
| `crates/sledgehammer-scan/src/resolver.rs` | `crates/fablex-addrlib/src/resolver.rs` | `f52db8f` |
| `crates/sledgehammer-scan/src/rtti.rs` | `crates/fablex-addrlib/src/rtti.rs` | `f52db8f` |
| `crates/sledgehammer-scan/src/rva.rs` | `crates/fablex-addrlib/src/rva.rs` | `f52db8f` |
| `crates/sledgehammer-scan/src/sig.rs` | `crates/fablex-addrlib/src/sig.rs` | `f52db8f` |
| `crates/sledgehammer-scan/src/testing.rs` | `crates/fablex-addrlib/src/testing.rs` | `f52db8f` |
| `crates/sledgehammer-scan/tests/integration/field_ids.rs` | `crates/fablex-addrlib/tests/field_ids.rs` | `f52db8f` |
| `crates/sledgehammer-scan/tests/integration/pattern.rs` | `crates/fablex-bridge-api/tests/bridge_api.rs` | `f52db8f` |
| `crates/sledgehammer-scan/tests/integration/resolver.rs` | `crates/fablex-addrlib/tests/resolver.rs` | `f52db8f` |

## Code ported from backlot

[backlot](https://github.com/fallenclocks/backlot) is already licensed `MIT OR Apache-2.0`.

| Sledgehammer path | backlot source | backlot commit |
| --- | --- | --- |
| `crates/sledgehammer-gate` (anti-cheat module names and fragments, online launch flags) | `crates/backlot-loader/src/lib.rs`, `crates/backlot-native/src/safety_gate.rs` | `729b764` |

## Engine-pack sources

Every outside source an engine pack in `packs/` names, with the lane it was filed under (see `packs/README.md`). Nothing in this repository is copied from them: recipes cite them as the origin of an idea or a fact, and `data_list` sources only score results on the owner's machine. The block below is generated by `sledgehammer-discover pack notices packs/*.json`, and a test fails when it and the ledgers differ.

<!-- engine-pack-sources:begin -->
### `known-answer` (version 1, maintained in fallenclocks/sledgehammer)

No outside sources: every recipe, hash and hazard is our own.

### `redengine4` (version 2, maintained in fallenclocks/sledgehammer)

| Source | Lane | Licence | Read | Allowed use |
| --- | --- | --- | --- | --- |
| [Maintainer's statement about the address file that ships with the game](https://github.com/wopss/RED4ext/issues/169) (`red4ext-issue-169`) | facts | none | 2026-12-14 | cited as the source of a layout or fact; may score our results |
| The address file inside the game's own installation (`shipped-address-file`) | data_list | none | 2026-12-14 | scores our results on the owner's machine, counts only |
| [Community map of addresses between two game builds, in trust tiers](https://github.com/spuddeh/cp2077-address-map) (`cp2077-address-map`) | permissive_code | MIT | 2026-12-14 | code may be copied with its notice |

### `unity-il2cpp` (version 1, maintained in fallenclocks/sledgehammer)

| Source | Lane | Licence | Read | Allowed use |
| --- | --- | --- | --- | --- |
| [Unity Manual: IL2CPP scripting backend overview](https://docs.unity3d.com/Manual/scripting-backends-il2cpp.html) (`unity-docs-il2cpp`) | facts | none | 2026-12-16 | cited as the source of a layout or fact; may score our results |
| [Unity Manual: Managed code stripping and IL2CPP metadata](https://docs.unity3d.com/Manual/managed-code-stripping.html) (`unity-docs-metadata`) | facts | none | 2026-12-16 | cited as the source of a layout or fact; may score our results |

### `unreal` (version 1, maintained in fallenclocks/sledgehammer)

| Source | Lane | Licence | Read | Allowed use |
| --- | --- | --- | --- | --- |
| [Unreal Engine Documentation: FName and FNamePool overview](https://dev.epicgames.com/documentation/en-us/unreal-engine/fname-in-unreal-engine) (`ue-docs-fname`) | facts | none | 2026-12-16 | cited as the source of a layout or fact; may score our results |
| [Unreal Engine Documentation: Objects and UObject architecture](https://dev.epicgames.com/documentation/en-us/unreal-engine/objects-in-unreal-engine) (`ue-docs-uobject`) | facts | none | 2026-12-16 | cited as the source of a layout or fact; may score our results |
| [Unreal Engine Documentation: Zen Loader and IoStore containers (.utoc/.ucas/.pak)](https://dev.epicgames.com/documentation/en-us/unreal-engine/zen-loader-in-unreal-engine) (`ue-docs-iostore`) | facts | none | 2026-12-16 | cited as the source of a layout or fact; may score our results |
<!-- engine-pack-sources:end -->

## Vendored and linked libraries

Dependency licenses are checked by `cargo deny` (see `deny.toml`). Vendored C code, if any, is listed here with its license.

| Library | License | Used by |
| --- | --- | --- |
| [MinHook](https://github.com/TsudaKageyu/minhook), via the [`minhook`](https://crates.io/crates/minhook) crate `=0.9.0` (Windows only, built from source by the crate) | BSD-2-Clause (MinHook), MIT (crate) | `sledgehammer-hook` |
