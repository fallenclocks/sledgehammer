//! Anchor-outward discovery from imported Windows and graphics API boundaries.
//!
//! Stripped single-player games still cross fixed OS and graphics boundaries:
//! `IDXGISwapChain` / `D3D12CreateDevice`, `CreateFileW` / `ReadFile` / `DStorageGetFactory`,
//! `XInputGetState` / `GetRawInputData`, audio devices, and window lifecycle calls.
//! Tracing 1 to 4 caller hops upward from those imported API calls pins the render loop,
//! asset streaming pipeline, and input dispatch in any Windows game with zero game-specific
//! knowledge.
//!
//! [`build_api_anchors`] runs purely over a harvested [`Catalog`] and [`CallGraph`], so it
//! works identically on disk images and clean-room in-memory harvests.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::{Deserialize, Serialize};
use sledgehammer_scan::Rva;

use crate::callgraph::CallGraph;
use crate::catalog::Catalog;

/// Schema identifier for serialized [`ApiAnchorReport`] documents.
pub const API_ANCHORS_SCHEMA: &str = "sledgehammer.api-anchors/1";

/// Default caller-hop depth walked upward from direct API callers.
pub const DEFAULT_MAX_HOPS: u8 = 4;

/// Default fan-in cap above which a boundary API is treated as a noisy utility hub
/// (for example `QueryPerformanceCounter` or `GetLastError` called across the whole engine)
/// and skipped as a multi-hop BFS seed.
pub const DEFAULT_MAX_API_CALLERS: usize = 64;

/// Default caller fan-in cap for internal functions reached during the upward BFS walk.
///
/// An internal function with more than this many callers (for example an engine logger wrapping
/// `WriteFile` or a shared telemetry helper) is retained as an anchor itself with
/// [`ApiAnchorHit::hub_capped`] set, while callers above it are not expanded so one utility
/// wrapper cannot flood the entire call graph. Set to `0` to disable.
pub const DEFAULT_MAX_HOP_FANIN: usize = 32;

/// Default cap on anchored functions emitted into one [`ApiAnchorReport`].
pub const DEFAULT_MAX_NODES: usize = 2048;

/// Maximum distinct API labels retained per anchored function.
const MAX_APIS_PER_NODE: usize = 8;

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_false(v: &bool) -> bool {
    !*v
}

/// High-signal Windows/engine boundary category for an imported API.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApiCategory {
    /// Graphics device, swapchain, and rendering APIs (DXGI, D3D12, D3D11, Vulkan, OpenGL).
    Render,
    /// File system, memory mapping, and DirectStorage asset I/O APIs.
    FileIo,
    /// Gamepad, raw input, keyboard/mouse, and window input pump APIs.
    Input,
    /// Audio output and device APIs (XAudio2, DirectSound, WinMM, MMDevAPI).
    Audio,
    /// Network and HTTP APIs (Winsock, WinHTTP, WinINet).
    Network,
    /// Window creation, timing, dynamic loading, and process lifecycle APIs.
    WindowLifecycle,
    /// Any other statically imported symbol.
    Other,
}

impl ApiCategory {
    /// Stable lowercase identifier for serialization, status tags, and filtering.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Render => "render",
            Self::FileIo => "file_io",
            Self::Input => "input",
            Self::Audio => "audio",
            Self::Network => "network",
            Self::WindowLifecycle => "window_lifecycle",
            Self::Other => "other",
        }
    }

    /// `true` for high-signal game boundary categories (everything except [`Self::Other`]).
    #[must_use]
    pub const fn is_boundary(self) -> bool {
        !matches!(self, Self::Other)
    }
}

/// Classifies a `(dll, symbol)` pair from a PE import directory into an [`ApiCategory`].
///
/// Matching is ASCII case-insensitive on the DLL basename (with or without `.dll`) and
/// exact or prefix-based on well-known Windows API symbol names.
#[must_use]
pub fn classify_import(dll: &str, symbol: &str) -> ApiCategory {
    let dll_lower = dll.to_ascii_lowercase();
    let base = dll_lower.strip_suffix(".dll").unwrap_or(&dll_lower);
    let sym = symbol;

    if matches!(
        base,
        "dxgi"
            | "d3d12"
            | "d3d11"
            | "d3d9"
            | "vulkan-1"
            | "sl.interposer"
            | "amd_ags_x64"
            | "libxess"
            | "nvapi64"
    ) {
        return ApiCategory::Render;
    }
    if base == "opengl32"
        && matches!(
            sym,
            "wglSwapBuffers" | "wglCreateContext" | "wglMakeCurrent"
        )
    {
        return ApiCategory::Render;
    }

    if base == "dstorage" {
        return ApiCategory::FileIo;
    }
    if (matches!(base, "kernel32" | "kernelbase")
        || base.starts_with("api-ms-win-core-file-")
        || base.starts_with("api-ms-win-core-memory-"))
        && matches!(
            sym,
            "CreateFileW"
                | "CreateFileA"
                | "CreateFile2"
                | "ReadFile"
                | "ReadFileEx"
                | "ReadFileScatter"
                | "WriteFile"
                | "WriteFileEx"
                | "WriteFileGather"
                | "SetFilePointerEx"
                | "GetFileSizeEx"
                | "CreateFileMappingW"
                | "CreateFileMappingA"
                | "MapViewOfFile"
                | "MapViewOfFileEx"
                | "FindFirstFileW"
                | "FindFirstFileA"
                | "FindFirstFileExW"
                | "FindFirstFileExA"
                | "DeleteFileW"
                | "MoveFileExW"
        )
    {
        return ApiCategory::FileIo;
    }

    if base.starts_with("xinput") || matches!(base, "dinput8" | "dinput" | "gameinput") {
        return ApiCategory::Input;
    }
    if base == "user32" {
        if matches!(
            sym,
            "GetRawInputData"
                | "GetRawInputBuffer"
                | "RegisterRawInputDevices"
                | "GetAsyncKeyState"
                | "GetKeyState"
                | "GetKeyboardState"
                | "PeekMessageW"
                | "PeekMessageA"
                | "GetMessageW"
                | "GetMessageA"
                | "DispatchMessageW"
                | "DispatchMessageA"
                | "ClipCursor"
                | "SetCursorPos"
                | "GetCursorPos"
        ) {
            return ApiCategory::Input;
        }
        if matches!(
            sym,
            "CreateWindowExW"
                | "CreateWindowExA"
                | "ShowWindow"
                | "DestroyWindow"
                | "GetForegroundWindow"
                | "GetClientRect"
                | "SetWindowPos"
        ) {
            return ApiCategory::WindowLifecycle;
        }
    }

    if base.starts_with("xaudio2")
        || base == "dsound"
        || base == "mmdevapi"
        || base == "x3daudio1_7"
    {
        return ApiCategory::Audio;
    }
    if base == "winmm"
        && matches!(
            sym,
            "waveOutOpen" | "waveOutWrite" | "waveInOpen" | "timeGetTime" | "timeBeginPeriod"
        )
    {
        return ApiCategory::Audio;
    }

    if base == "ws2_32" {
        if matches!(
            sym,
            "WSAGetLastError" | "WSASetLastError" | "htons" | "htonl" | "ntohs" | "ntohl"
        ) {
            return ApiCategory::Other;
        }
        return ApiCategory::Network;
    }
    if matches!(base, "winhttp" | "wininet") {
        return ApiCategory::Network;
    }

    if (matches!(base, "kernel32" | "kernelbase")
        || base.starts_with("api-ms-win-core-profile-")
        || base.starts_with("api-ms-win-core-libraryloader-"))
        && matches!(
            sym,
            "QueryPerformanceCounter"
                | "LoadLibraryW"
                | "LoadLibraryA"
                | "LoadLibraryExW"
                | "GetProcAddress"
                | "ExitProcess"
        )
    {
        return ApiCategory::WindowLifecycle;
    }

    ApiCategory::Other
}

/// Knobs for [`build_api_anchors`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AnchorOptions {
    /// Maximum caller hops walked upward from direct API callers (0 = direct callers only).
    pub max_hops: u8,
    /// Boundary APIs called directly by more than this many functions are skipped as
    /// multi-hop BFS seeds so ubiquitous helpers do not drown subsystem anchors.
    pub max_api_callers: usize,
    /// Internal functions reached during BFS with more than this many callers are retained
    /// as hub anchors (`hub_capped = true`) without expanding callers above them (`0` = no cap).
    pub max_hop_fanin: usize,
    /// Maximum anchored functions returned in [`ApiAnchorReport::anchors`].
    pub max_nodes: usize,
    /// Include [`ApiCategory::Other`] imports as seeds too (default `false`).
    pub include_other: bool,
}

impl Default for AnchorOptions {
    fn default() -> Self {
        Self {
            max_hops: DEFAULT_MAX_HOPS,
            max_api_callers: DEFAULT_MAX_API_CALLERS,
            max_hop_fanin: DEFAULT_MAX_HOP_FANIN,
            max_nodes: DEFAULT_MAX_NODES,
            include_other: false,
        }
    }
}

/// One function anchored to one or more imported OS/graphics APIs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiAnchorHit {
    /// Primary function start RVA.
    pub rva: Rva,
    /// Highest-priority boundary category reached at [`Self::min_hops`].
    pub category: ApiCategory,
    /// Fewest call-graph hops to a direct imported-API caller (`0` = direct caller).
    pub min_hops: u8,
    /// Canonical `dll!Symbol` names reached at [`Self::min_hops`] (bounded, sorted).
    pub apis: Vec<String>,
    /// Shortest caller-to-callee chain from `rva` down to a hop-0 direct API caller
    /// (empty when `min_hops == 0`, otherwise ends at the hop-0 caller).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub path_to_api: Vec<Rva>,
    /// `true` when upward BFS stopped at this function because its caller count exceeded
    /// [`AnchorOptions::max_hop_fanin`] (shared engine wrapper / hub).
    #[serde(default, skip_serializing_if = "is_false")]
    pub hub_capped: bool,
}

/// Shareable aggregate counts for [`ApiAnchorReport`] (zero game strings or RVAs).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiAnchorCounts {
    /// Total distinct imported symbols referenced by code in the catalog.
    pub referenced_imports: usize,
    /// Imported symbols matching a high-signal boundary category (or all if `include_other`).
    pub boundary_imports: usize,
    /// Boundary imports skipped from BFS seeding because their direct caller count
    /// exceeded [`AnchorOptions::max_api_callers`].
    pub suppressed_hubs: usize,
    /// Internal anchored functions retained in the report whose upward caller expansion
    /// was stopped because their caller count exceeded [`AnchorOptions::max_hop_fanin`].
    #[serde(default)]
    pub suppressed_hop_hubs: usize,
    /// Distinct functions directly calling a seeded boundary import (`hop == 0`).
    pub direct_callers: usize,
    /// Total distinct functions reached within `0..=max_hops` (before truncation).
    pub total_reached: usize,
    /// Anchored functions retained in [`ApiAnchorReport::anchors`].
    pub anchored_functions: usize,
    /// Count of retained anchored functions per [`ApiCategory`].
    pub by_category: BTreeMap<ApiCategory, usize>,
}

/// Result of [`build_api_anchors`] (`sledgehammer.api-anchors/1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiAnchorReport {
    /// [`API_ANCHORS_SCHEMA`].
    pub schema: String,
    /// Maximum hop depth used to build this report.
    pub max_hops: u8,
    /// Safe shareable aggregate counts.
    pub counts: ApiAnchorCounts,
    /// Deterministic list of anchored functions ordered by `(min_hops, category, rva)`.
    pub anchors: Vec<ApiAnchorHit>,
}

struct NodeState {
    min_hops: u8,
    category: ApiCategory,
    apis: BTreeSet<String>,
    next_hop: Option<u32>,
    hub_capped: bool,
}

/// Builds an anchor-outward map walking `0..=options.max_hops` caller hops upward from
/// code-referenced boundary imports.
#[must_use]
pub fn build_api_anchors(
    catalog: &Catalog,
    graph: &CallGraph,
    options: &AnchorOptions,
) -> ApiAnchorReport {
    let mut counts = ApiAnchorCounts {
        referenced_imports: catalog.imports.len(),
        ..ApiAnchorCounts::default()
    };

    // Group hop-0 direct callers per qualifying boundary import first so we can filter out
    // high-fan-in utility hubs before running multi-hop BFS.
    let mut direct_seeds: BTreeMap<u32, (ApiCategory, BTreeSet<String>)> = BTreeMap::new();
    for imp in &catalog.imports {
        let cat = classify_import(&imp.dll, &imp.symbol);
        if !options.include_other && !cat.is_boundary() {
            continue;
        }
        counts.boundary_imports += 1;
        let callers: BTreeSet<u32> = imp
            .uses
            .iter()
            .filter_map(|u| u.function.map(|r| r.0))
            .collect();
        if callers.is_empty() {
            continue;
        }
        if options.max_api_callers > 0 && callers.len() > options.max_api_callers {
            counts.suppressed_hubs += 1;
            continue;
        }
        let label = format!("{}!{}", imp.dll.to_ascii_lowercase(), imp.symbol);
        for caller in callers {
            let entry = direct_seeds
                .entry(caller)
                .or_insert_with(|| (cat, BTreeSet::new()));
            if cat < entry.0 {
                entry.0 = cat;
            }
            entry.1.insert(label.clone());
        }
    }

    counts.direct_callers = direct_seeds.len();

    let mut nodes: BTreeMap<u32, NodeState> = BTreeMap::new();
    let mut queue: VecDeque<u32> = VecDeque::new();
    for (rva, (category, apis)) in direct_seeds {
        nodes.insert(
            rva,
            NodeState {
                min_hops: 0,
                category,
                apis,
                next_hop: None,
                hub_capped: false,
            },
        );
        queue.push_back(rva);
    }

    while let Some(callee) = queue.pop_front() {
        let (callee_hops, callee_cat, callee_apis) = {
            let state = &nodes[&callee];
            if state.min_hops >= options.max_hops {
                continue;
            }
            (state.min_hops, state.category, state.apis.clone())
        };
        let callers = graph.callers(Rva(callee));
        if options.max_hop_fanin > 0 && callers.len() > options.max_hop_fanin {
            if let Some(state) = nodes.get_mut(&callee) {
                state.hub_capped = true;
            }
            counts.suppressed_hop_hubs += 1;
            continue;
        }
        let next_hops = callee_hops + 1;
        for caller in callers {
            let c = caller.0;
            match nodes.get_mut(&c) {
                None => {
                    nodes.insert(
                        c,
                        NodeState {
                            min_hops: next_hops,
                            category: callee_cat,
                            apis: callee_apis.clone(),
                            next_hop: Some(callee),
                            hub_capped: false,
                        },
                    );
                    queue.push_back(c);
                }
                Some(existing) if existing.min_hops == next_hops => {
                    if callee_cat < existing.category {
                        existing.category = callee_cat;
                        existing.next_hop = Some(callee);
                    }
                    for api in &callee_apis {
                        if existing.apis.len() >= MAX_APIS_PER_NODE {
                            break;
                        }
                        existing.apis.insert(api.clone());
                    }
                }
                Some(_) => {}
            }
        }
    }

    counts.total_reached = nodes.len();

    let mut hits: Vec<ApiAnchorHit> = nodes
        .iter()
        .map(|(&rva, state)| {
            let mut path_to_api = Vec::new();
            let mut cursor = state.next_hop;
            let mut guard = 0usize;
            while let Some(step) = cursor {
                if guard > usize::from(options.max_hops) {
                    break;
                }
                path_to_api.push(Rva(step));
                cursor = nodes.get(&step).and_then(|s| s.next_hop);
                guard += 1;
            }
            let mut apis: Vec<String> = state.apis.iter().cloned().collect();
            apis.sort_by_key(|a| {
                let matches_primary = a
                    .split_once('!')
                    .is_some_and(|(dll, sym)| classify_import(dll, sym) == state.category);
                (!matches_primary, a.clone())
            });
            apis.truncate(MAX_APIS_PER_NODE);
            ApiAnchorHit {
                rva: Rva(rva),
                category: state.category,
                min_hops: state.min_hops,
                apis,
                path_to_api,
                hub_capped: state.hub_capped,
            }
        })
        .collect();

    hits.sort_by(|a, b| {
        a.min_hops
            .cmp(&b.min_hops)
            .then_with(|| a.category.cmp(&b.category))
            .then_with(|| a.rva.cmp(&b.rva))
    });
    hits.truncate(options.max_nodes);

    counts.anchored_functions = hits.len();
    for hit in &hits {
        *counts.by_category.entry(hit.category).or_default() += 1;
    }

    ApiAnchorReport {
        schema: API_ANCHORS_SCHEMA.to_owned(),
        max_hops: options.max_hops,
        counts,
        anchors: hits,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_core_windows_game_boundaries() {
        assert_eq!(
            classify_import("DXGI.DLL", "CreateDXGIFactory2"),
            ApiCategory::Render
        );
        assert_eq!(
            classify_import("d3d12.dll", "D3D12CreateDevice"),
            ApiCategory::Render
        );
        assert_eq!(
            classify_import("sl.interposer.dll", "slInit"),
            ApiCategory::Render
        );
        assert_eq!(
            classify_import("amd_ags_x64.dll", "agsInitialize"),
            ApiCategory::Render
        );
        assert_eq!(
            classify_import("KERNEL32.dll", "CreateFileW"),
            ApiCategory::FileIo
        );
        assert_eq!(
            classify_import("dstorage.dll", "DStorageGetFactory"),
            ApiCategory::FileIo
        );
        assert_eq!(
            classify_import("XINPUT1_4.DLL", "XInputGetState"),
            ApiCategory::Input
        );
        assert_eq!(
            classify_import("GameInput.dll", "GameInputCreate"),
            ApiCategory::Input
        );
        assert_eq!(
            classify_import("user32.dll", "GetRawInputData"),
            ApiCategory::Input
        );
        assert_eq!(
            classify_import("xaudio2_9.dll", "XAudio2Create"),
            ApiCategory::Audio
        );
        assert_eq!(
            classify_import("WS2_32.dll", "WSASend"),
            ApiCategory::Network
        );
        assert_eq!(
            classify_import("WS2_32.dll", "WSAGetLastError"),
            ApiCategory::Other
        );
        assert_eq!(classify_import("WS2_32.dll", "htons"), ApiCategory::Other);
        assert_eq!(
            classify_import("kernel32.dll", "GetCurrentThreadId"),
            ApiCategory::Other
        );
    }
}
