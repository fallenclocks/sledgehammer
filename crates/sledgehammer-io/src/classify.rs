// Ported from fable-ext: crates/forzatech-bridge/src/dxgi_classify.rs @ fb986d3
//! Pure DXGI swapchain format, color space, and DX12 command-queue classification logic.

/// Numeric `DXGI_FORMAT` values relevant to SDR / HDR10 / scRGB swapchain handling.
pub mod dxgi_formats {
    /// `DXGI_FORMAT_UNKNOWN` (`0`)
    pub const UNKNOWN: u32 = 0;
    /// `DXGI_FORMAT_R16G16B16A16_FLOAT` (`10`) — linear scRGB 16-bit floating-point HDR
    pub const R16G16B16A16_FLOAT: u32 = 10;
    /// `DXGI_FORMAT_R10G10B10A2_UNORM` (`24`) — HDR10 ST.2084 PQ 10-bit
    pub const R10G10B10A2_UNORM: u32 = 24;
    /// `DXGI_FORMAT_R8G8B8A8_UNORM` (`28`) — standard 8-bit SDR
    pub const R8G8B8A8_UNORM: u32 = 28;
    /// `DXGI_FORMAT_R8G8B8A8_UNORM_SRGB` (`29`) — standard 8-bit sRGB
    pub const R8G8B8A8_UNORM_SRGB: u32 = 29;
    /// `DXGI_FORMAT_B8G8R8A8_UNORM` (`87`) — standard 8-bit BGRA SDR
    pub const B8G8R8A8_UNORM: u32 = 87;
    /// `DXGI_FORMAT_B8G8R8A8_UNORM_SRGB` (`88`) — standard 8-bit BGRA sRGB
    pub const B8G8R8A8_UNORM_SRGB: u32 = 88;
}

/// Numeric `DXGI_COLOR_SPACE_TYPE` values.
pub mod dxgi_colorspaces {
    /// `DXGI_COLOR_SPACE_RGB_FULL_G22_NONE_P709` (`0`) — SDR sRGB
    pub const RGB_FULL_G22_NONE_P709: i32 = 0;
    /// `DXGI_COLOR_SPACE_RGB_FULL_G10_NONE_P709` (`1`) — linear scRGB
    pub const RGB_FULL_G10_NONE_P709: i32 = 1;
    /// `DXGI_COLOR_SPACE_RGB_FULL_G2084_NONE_P2020` (`12`) — HDR10 PQ
    pub const RGB_FULL_G2084_NONE_P2020: i32 = 12;
}

/// Numeric `D3D12_COMMAND_LIST_TYPE` discriminants.
pub mod d3d12_queue_types {
    /// `D3D12_COMMAND_LIST_TYPE_DIRECT` (`0`)
    pub const DIRECT: i32 = 0;
    /// `D3D12_COMMAND_LIST_TYPE_BUNDLE` (`1`)
    pub const BUNDLE: i32 = 1;
    /// `D3D12_COMMAND_LIST_TYPE_COMPUTE` (`2`)
    pub const COMPUTE: i32 = 2;
    /// `D3D12_COMMAND_LIST_TYPE_COPY` (`3`)
    pub const COPY: i32 = 3;
}

/// Color-space / tone-mapping pipeline mode derived from the active swapchain backbuffer format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum HdrColorMode {
    /// Standard 8-bit SDR (`R8G8B8A8_UNORM` / `B8G8R8A8_UNORM`).
    Sdr8,
    /// 10-bit HDR10 ST.2084 PQ (`R10G10B10A2_UNORM`).
    Hdr10,
    /// 16-bit linear scRGB (`R16G16B16A16_FLOAT`).
    ScRgb16,
}

impl HdrColorMode {
    /// Returns a human-readable pixel shader variant tag for diagnostics.
    #[must_use]
    pub const fn shader_variant(self) -> &'static str {
        match self {
            Self::Sdr8 => "sdr_8bit",
            Self::Hdr10 => "hdr10_pq",
            Self::ScRgb16 => "scrgb_linear",
        }
    }
}

/// Classifies a numeric `DXGI_FORMAT` into SDR, HDR10, or scRGB mode.
#[must_use]
pub const fn classify_dxgi_format(dxgi_format: u32) -> HdrColorMode {
    match dxgi_format {
        dxgi_formats::R10G10B10A2_UNORM => HdrColorMode::Hdr10,
        dxgi_formats::R16G16B16A16_FLOAT => HdrColorMode::ScRgb16,
        _ => HdrColorMode::Sdr8,
    }
}

/// Returns the default `DXGI_COLOR_SPACE_TYPE` associated with `mode`.
#[must_use]
pub const fn default_colorspace_for_mode(mode: HdrColorMode) -> i32 {
    match mode {
        HdrColorMode::Sdr8 => dxgi_colorspaces::RGB_FULL_G22_NONE_P709,
        HdrColorMode::Hdr10 => dxgi_colorspaces::RGB_FULL_G2084_NONE_P2020,
        HdrColorMode::ScRgb16 => dxgi_colorspaces::RGB_FULL_G10_NONE_P709,
    }
}

/// Returns `true` strictly for `D3D12_COMMAND_LIST_TYPE_DIRECT` (`0`).
///
/// `COPY` (`3`) and `COMPUTE` (`2`) queues cannot record graphics commands and must
/// be ignored cleanly to avoid `DXGI_ERROR_DEVICE_REMOVED`.
#[must_use]
pub const fn should_hook_command_queue_type(queue_type: i32) -> bool {
    queue_type == d3d12_queue_types::DIRECT
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_classify_into_modes() {
        assert_eq!(
            classify_dxgi_format(dxgi_formats::R10G10B10A2_UNORM),
            HdrColorMode::Hdr10
        );
        assert_eq!(
            classify_dxgi_format(dxgi_formats::R16G16B16A16_FLOAT),
            HdrColorMode::ScRgb16
        );
        for sdr in [
            dxgi_formats::UNKNOWN,
            dxgi_formats::R8G8B8A8_UNORM,
            dxgi_formats::R8G8B8A8_UNORM_SRGB,
            dxgi_formats::B8G8R8A8_UNORM,
            dxgi_formats::B8G8R8A8_UNORM_SRGB,
        ] {
            assert_eq!(classify_dxgi_format(sdr), HdrColorMode::Sdr8);
        }
    }

    #[test]
    fn modes_map_to_their_color_spaces() {
        assert_eq!(
            default_colorspace_for_mode(HdrColorMode::Sdr8),
            dxgi_colorspaces::RGB_FULL_G22_NONE_P709
        );
        assert_eq!(
            default_colorspace_for_mode(HdrColorMode::Hdr10),
            dxgi_colorspaces::RGB_FULL_G2084_NONE_P2020
        );
        assert_eq!(
            default_colorspace_for_mode(HdrColorMode::ScRgb16),
            dxgi_colorspaces::RGB_FULL_G10_NONE_P709
        );
        assert_eq!(HdrColorMode::Hdr10.shader_variant(), "hdr10_pq");
    }

    #[test]
    fn only_direct_queues_are_hooked() {
        assert!(should_hook_command_queue_type(d3d12_queue_types::DIRECT));
        for other in [
            d3d12_queue_types::BUNDLE,
            d3d12_queue_types::COMPUTE,
            d3d12_queue_types::COPY,
        ] {
            assert!(!should_hook_command_queue_type(other));
        }
    }
}
