// SPDX-FileCopyrightText: 2026 Ken Tobias
// SPDX-License-Identifier: GPL-3.0-or-later

//! Native Windows WDDM (`D3DKMT*` in `gdi32.dll`) GPU metadata and live telemetry.
//!
//! Queries the Windows Display Driver Model kernel thunk layer directly — the same unprivileged
//! source Windows Task Manager uses across AMD, Intel, NVIDIA, and Qualcomm GPUs — with zero
//! external dependencies, zero subprocesses, and zero PDH initialization cost.
//!
//! Pure struct layouts, filtering rules, unit conversions, and counter-delta calculations compile
//! on non-Windows targets under `#[cfg(test)]` so every CI leg verifies them.

#[cfg(all(target_os = "windows", feature = "live"))]
use std::collections::HashMap;
#[cfg(target_os = "windows")]
use std::collections::HashSet;
#[cfg(target_os = "windows")]
use std::ffi::c_void;
#[cfg(target_os = "windows")]
use std::mem::{size_of, zeroed};
#[cfg(all(target_os = "windows", feature = "live"))]
use std::time::Instant;

// `KMTQUERYADAPTERINFOTYPE` constants from Windows SDK `10.0.26100.0/shared/d3dkmthk.h`.
#[cfg(target_os = "windows")]
const KMTQAITYPE_GETSEGMENTSIZE: u32 = 3;
#[cfg(target_os = "windows")]
const KMTQAITYPE_ADAPTERADDRESS: u32 = 6;
#[cfg(target_os = "windows")]
const KMTQAITYPE_ADAPTERREGISTRYINFO: u32 = 8;
#[cfg(target_os = "windows")]
const KMTQAITYPE_ADAPTERTYPE: u32 = 15;
#[cfg(target_os = "windows")]
const KMTQAITYPE_NODEMETADATA: u32 = 25;
#[cfg(target_os = "windows")]
const KMTQAITYPE_PHYSICALADAPTERDEVICEIDS: u32 = 31;
#[cfg(target_os = "windows")]
const KMTQAITYPE_NODEPERFDATA: u32 = 61;
#[cfg(target_os = "windows")]
const KMTQAITYPE_ADAPTERPERFDATA: u32 = 62;
#[cfg(target_os = "windows")]
const KMTQAITYPE_ADAPTERPERFDATA_CAPS: u32 = 63;
#[cfg(target_os = "windows")]
const KMTQAITYPE_DRIVER_DESCRIPTION: u32 = 65;

// `D3DKMT_QUERYSTATISTICS_TYPE` constants from `d3dkmthk.h`.
#[cfg(target_os = "windows")]
const D3DKMT_QUERYSTATISTICS_ADAPTER: u32 = 0;
#[cfg(all(target_os = "windows", feature = "live"))]
const D3DKMT_QUERYSTATISTICS_PROCESS: u32 = 1;
#[cfg(target_os = "windows")]
const D3DKMT_QUERYSTATISTICS_SEGMENT: u32 = 3;
#[cfg(all(target_os = "windows", feature = "live"))]
const D3DKMT_QUERYSTATISTICS_PROCESS_SEGMENT: u32 = 4;
#[cfg(target_os = "windows")]
const D3DKMT_QUERYSTATISTICS_NODE: u32 = 5;
#[cfg(all(target_os = "windows", feature = "live"))]
const D3DKMT_QUERYSTATISTICS_PROCESS_NODE: u32 = 6;
#[cfg(all(target_os = "windows", feature = "live"))]
const D3DKMT_QUERYSTATISTICS_PROCESS_SEGMENT_GROUP: u32 = 9;

#[cfg(all(target_os = "windows", feature = "live"))]
const D3DKMT_MEMORY_SEGMENT_GROUP_LOCAL: u32 = 0;
#[cfg(all(target_os = "windows", feature = "live"))]
const D3DKMT_MEMORY_SEGMENT_GROUP_NON_LOCAL: u32 = 1;

#[cfg(target_os = "windows")]
const STATUS_BUFFER_TOO_SMALL: i32 = 0xC000_0023_u32 as i32;
#[cfg(target_os = "windows")]
const ENUM_FILTER_INCLUDE_COMPUTE_ONLY: u64 = 1 << 0;
#[cfg(target_os = "windows")]
const MAX_ENUM_ADAPTERS_CAP: u32 = 64;
#[cfg(target_os = "windows")]
const MAX_SEGMENTS_CAP: u32 = 32;
#[cfg(target_os = "windows")]
const MAX_NODES_CAP: u32 = 64;

// `D3DKMT_ADAPTERTYPE` bit flags from `d3dkmthk.h`.
const ADAPTERTYPE_RENDER_SUPPORTED: u32 = 1 << 0;
#[cfg(test)]
const ADAPTERTYPE_DISPLAY_SUPPORTED: u32 = 1 << 1;
const ADAPTERTYPE_SOFTWARE_DEVICE: u32 = 1 << 2;
const ADAPTERTYPE_HYBRID_DISCRETE: u32 = 1 << 4;
const ADAPTERTYPE_HYBRID_INTEGRATED: u32 = 1 << 5;
const ADAPTERTYPE_COMPUTE_ONLY: u32 = 1 << 11;

// `DXGK_ENGINE_TYPE` enum values from `d3dkmdt.h`.
const DXGK_ENGINE_TYPE_OTHER: u32 = 0;
const DXGK_ENGINE_TYPE_3D: u32 = 1;
const DXGK_ENGINE_TYPE_VIDEO_DECODE: u32 = 2;
const DXGK_ENGINE_TYPE_VIDEO_ENCODE: u32 = 3;
const DXGK_ENGINE_TYPE_VIDEO_PROCESSING: u32 = 4;
const DXGK_ENGINE_TYPE_SCENE_ASSEMBLY: u32 = 5;
const DXGK_ENGINE_TYPE_COPY: u32 = 6;
const DXGK_ENGINE_TYPE_OVERLAY: u32 = 7;
const DXGK_ENGINE_TYPE_CRYPTO: u32 = 8;
const DXGK_ENGINE_TYPE_VIDEO_CODEC: u32 = 9;

/// Empirically verified unit for `D3DKMT_QUERYSTATISTICS_PROCESS_NODE_INFORMATION.RunningTime`:
/// 100-nanosecond ticks (`10_000_000` per second), matching PDH `\GPU Engine`, despite the
/// misleading "micro-second" comment in `d3dkmthk.h`.
pub(crate) const RUNNING_TIME_TICKS_PER_SEC: f64 = 10_000_000.0;

const INTEGRATED_CARVEOUT_THRESHOLD_BYTES: u64 = 256 * 1024 * 1024;
const PCI_VENDOR_MICROSOFT: u32 = 0x1414;
pub(crate) const PCI_VENDOR_NVIDIA: u32 = 0x10DE;

/// Windows `LUID` identifying a WDDM graphics adapter instance.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub(crate) struct Luid {
    pub low_part: u32,
    pub high_part: i32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct D3dkmtAdapterInfo {
    pub h_adapter: u32,
    pub adapter_luid: Luid,
    pub num_of_sources: u32,
    pub b_precise_present_regions_preferred: i32,
}

#[repr(C)]
pub(crate) struct D3dkmtEnumAdapters2 {
    pub num_adapters: u32,
    pub p_adapters: *mut D3dkmtAdapterInfo,
}

#[repr(C)]
pub(crate) struct D3dkmtEnumAdapters3 {
    pub filter: u64,
    pub num_adapters: u32,
    pub p_adapters: *mut D3dkmtAdapterInfo,
}

#[repr(C)]
pub(crate) struct D3dkmtCloseAdapter {
    pub h_adapter: u32,
}

#[repr(C)]
pub(crate) struct D3dkmtQueryAdapterInfo {
    pub h_adapter: u32,
    pub info_type: u32,
    pub p_private_driver_data: *mut std::ffi::c_void,
    pub private_driver_data_size: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct D3dkmtSegmentSizeInfo {
    pub dedicated_video_memory_size: u64,
    pub dedicated_system_memory_size: u64,
    pub shared_system_memory_size: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct D3dkmtAdapterAddress {
    pub bus_number: u32,
    pub device_number: u32,
    pub function_number: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct D3dkmtAdapterRegistryInfo {
    pub adapter_string: [u16; 260],
    pub bios_string: [u16; 260],
    pub dac_type: [u16; 260],
    pub chip_type: [u16; 260],
}

impl Default for D3dkmtAdapterRegistryInfo {
    fn default() -> Self {
        Self {
            adapter_string: [0; 260],
            bios_string: [0; 260],
            dac_type: [0; 260],
            chip_type: [0; 260],
        }
    }
}

/// `D3DKMT_NODEMETADATA` from `d3dkmdt.h`, wrapped in `#pragma pack(push, 1)` (78 bytes total).
///
/// Passing a naturally-aligned 80-byte struct fails `D3DKMTQueryAdapterInfo` with
/// `STATUS_INVALID_PARAMETER` (`0xC000000D`). Copy fields by value; never take references.
#[repr(C, packed)]
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct D3dkmtNodeMetadata {
    pub node_ordinal_and_adapter_index: u32,
    pub engine_type: u32,
    pub friendly_name: [u16; 32],
    pub flags: u32,
    pub gpu_mmu_supported: u8,
    pub io_mmu_supported: u8,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct D3dkmtQueryDeviceIds {
    pub physical_adapter_index: u32,
    pub vendor_id: u32,
    pub device_id: u32,
    pub sub_vendor_id: u32,
    pub sub_system_id: u32,
    pub revision_id: u32,
    pub bus_type: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct D3dkmtNodePerfData {
    pub node_ordinal: u32,
    pub physical_adapter_index: u32,
    pub frequency: u64,
    pub max_frequency: u64,
    pub max_frequency_oc: u64,
    pub voltage: u32,
    pub voltage_max: u32,
    pub voltage_max_oc: u32,
    pub max_transition_latency: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct D3dkmtAdapterPerfData {
    pub physical_adapter_index: u32,
    pub memory_frequency: u64,
    pub max_memory_frequency: u64,
    pub max_memory_frequency_oc: u64,
    pub memory_bandwidth: u64,
    pub pcie_bandwidth: u64,
    pub fan_rpm: u32,
    /// Power draw in tenths of a percent of TDP (`20` = 2.0%), NOT watts.
    pub power: u32,
    /// Temperature in deci-Celsius (`1` = `0.1 °C`).
    pub temperature: u32,
    pub power_state_override: u8,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct D3dkmtAdapterPerfDataCaps {
    pub physical_adapter_index: u32,
    pub max_memory_bandwidth: u64,
    pub max_pcie_bandwidth: u64,
    pub max_fan_rpm: u32,
    pub temperature_max: u32,
    pub temperature_warning: u32,
}

/// `D3DKMT_QUERYSTATISTICS` from `d3dkmthk.h` (`0x328` bytes on 64-bit Windows).
#[repr(C)]
pub(crate) struct D3dkmtQueryStatistics {
    pub query_type: u32,
    pub adapter_luid: Luid,
    pub h_process: *mut std::ffi::c_void,
    pub query_result: [u64; 97],
    pub query_param: u32,
}

/// Feature-agnostic internal engine class matching `live::GpuEngineKind` without requiring the
/// `live` Cargo feature to be enabled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) enum D3dEngineClass {
    Graphics,
    Compute,
    Copy,
    VideoDecode,
    VideoEncode,
    Video,
    VideoEnhance,
    Jpeg,
    Tiler,
}

#[cfg(feature = "live")]
impl D3dEngineClass {
    pub(crate) fn to_live_kind(self) -> crate::live::GpuEngineKind {
        use crate::live::GpuEngineKind;
        match self {
            Self::Graphics => GpuEngineKind::Graphics,
            Self::Compute => GpuEngineKind::Compute,
            Self::Copy => GpuEngineKind::Copy,
            Self::VideoDecode => GpuEngineKind::VideoDecode,
            Self::VideoEncode => GpuEngineKind::VideoEncode,
            Self::Video => GpuEngineKind::Video,
            Self::VideoEnhance => GpuEngineKind::VideoEnhance,
            Self::Jpeg => GpuEngineKind::Jpeg,
            Self::Tiler => GpuEngineKind::Tiler,
        }
    }
}

/// Parsed per-segment memory counters from `D3DKMT_QUERYSTATISTICS_SEGMENT_INFORMATION`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct SegmentStats {
    pub commit_limit: u64,
    pub bytes_committed: u64,
    pub bytes_resident: u64,
    pub is_aperture: bool,
}

/// Decodes a NUL-terminated UTF-16 slice into a trimmed UTF-8 string.
pub(crate) fn utf16z_to_string(buf: &[u16]) -> String {
    let end = buf.iter().position(|&ch| ch == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end]).trim().to_string()
}

/// Returns `true` for real render-capable hardware GPUs, rejecting software rasterizers,
/// compute-only NPUs, and Microsoft Basic Render Driver (`0x1414`).
pub(crate) fn is_hardware_gpu(adapter_type: u32, vendor_id: u32) -> bool {
    if (adapter_type & ADAPTERTYPE_RENDER_SUPPORTED) == 0 {
        return false;
    }
    if (adapter_type & ADAPTERTYPE_SOFTWARE_DEVICE) != 0 {
        return false;
    }
    if (adapter_type & ADAPTERTYPE_COMPUTE_ONLY) != 0 {
        return false;
    }
    vendor_id != PCI_VENDOR_MICROSOFT
}

/// Maps a PCI vendor ID to a canonical display label.
#[cfg(any(feature = "live", test))]
pub(crate) fn classify_d3dkmt_vendor(vendor_id: u32) -> Option<&'static str> {
    match vendor_id {
        0x1002 | 0x1022 => Some("AMD"),
        PCI_VENDOR_NVIDIA => Some("NVIDIA"),
        0x8086 => Some("Intel"),
        0x5143 | 0x17CB | 0x4D4F_4351 => Some("Qualcomm"),
        _ => None,
    }
}

/// Classifies an adapter as `"Integrated"` or `"Discrete"` from WDDM flags and memory layout.
pub(crate) fn classify_d3dkmt_gpu_type(
    adapter_type: u32,
    vendor_id: u32,
    dedicated_vram: u64,
    shared_sys_mem: u64,
) -> Option<&'static str> {
    if (adapter_type & ADAPTERTYPE_HYBRID_INTEGRATED) != 0 {
        return Some("Integrated");
    }
    if (adapter_type & ADAPTERTYPE_HYBRID_DISCRETE) != 0 {
        return Some("Discrete");
    }
    if dedicated_vram == 0 && shared_sys_mem > 0 {
        return Some("Integrated");
    }
    if vendor_id == PCI_VENDOR_NVIDIA {
        return Some("Discrete");
    }
    if vendor_id == 0x8086 && dedicated_vram <= INTEGRATED_CARVEOUT_THRESHOLD_BYTES {
        return Some("Integrated");
    }
    None
}

/// Selects the most meaningful `(used_bytes, total_bytes)` VRAM pair, falling back to shared
/// system memory for iGPUs with tiny carved-out dedicated limits reporting zero dedicated usage.
pub(crate) fn select_vram_usage(
    dedicated_used: u64,
    dedicated_limit: u64,
    shared_used: u64,
    shared_limit: u64,
) -> (Option<u64>, Option<u64>) {
    if dedicated_limit > 0
        && (dedicated_used > 0
            || shared_used == 0
            || dedicated_limit >= INTEGRATED_CARVEOUT_THRESHOLD_BYTES)
    {
        (Some(dedicated_used), Some(dedicated_limit))
    } else if shared_used > 0 {
        (
            Some(shared_used),
            (shared_limit > 0).then_some(shared_limit),
        )
    } else if dedicated_limit > 0 {
        (None, Some(dedicated_limit))
    } else {
        (None, None)
    }
}

/// Classifies a WDDM engine node from `DXGK_ENGINE_TYPE` and its driver-supplied friendly name.
///
/// Returns `None` for housekeeping/non-compute nodes (`Timer`, `Security`, `Crypto`, `Overlay`,
/// `Paging`, `GSP`, or unrecognized `OTHER` nodes).
pub(crate) fn classify_d3dkmt_engine(
    engine_type: u32,
    friendly_name: &str,
) -> Option<(D3dEngineClass, &'static str)> {
    match engine_type {
        DXGK_ENGINE_TYPE_3D => Some((D3dEngineClass::Graphics, "GFX")),
        DXGK_ENGINE_TYPE_VIDEO_DECODE => Some((D3dEngineClass::VideoDecode, "Decode")),
        DXGK_ENGINE_TYPE_VIDEO_ENCODE => Some((D3dEngineClass::VideoEncode, "Encode")),
        DXGK_ENGINE_TYPE_VIDEO_PROCESSING => Some((D3dEngineClass::VideoEnhance, "VPE")),
        DXGK_ENGINE_TYPE_SCENE_ASSEMBLY => Some((D3dEngineClass::Tiler, "Tiler")),
        DXGK_ENGINE_TYPE_COPY => Some((D3dEngineClass::Copy, "Copy")),
        DXGK_ENGINE_TYPE_VIDEO_CODEC => Some((D3dEngineClass::Video, "Media")),
        DXGK_ENGINE_TYPE_OVERLAY | DXGK_ENGINE_TYPE_CRYPTO => None,
        DXGK_ENGINE_TYPE_OTHER => {
            let lower = friendly_name.trim().to_ascii_lowercase();
            if lower.is_empty()
                || lower.contains("timer")
                || lower.contains("security")
                || lower.contains("crypto")
                || lower.contains("overlay")
                || lower.contains("paging")
                || lower.contains("gsp")
            {
                return None;
            }
            if lower.contains("jpeg") {
                Some((D3dEngineClass::Jpeg, "JPEG"))
            } else if lower.contains("decode") {
                Some((D3dEngineClass::VideoDecode, "Decode"))
            } else if lower.contains("encode") {
                Some((D3dEngineClass::VideoEncode, "Encode"))
            } else if lower.contains("video processing")
                || lower.contains("video enhance")
                || lower.contains("vpe")
            {
                Some((D3dEngineClass::VideoEnhance, "VPE"))
            } else if lower.contains("video") || lower.contains("media") || lower.contains("codec")
            {
                Some((D3dEngineClass::Video, "Media"))
            } else if lower.contains("compute") || lower.contains("cuda") {
                Some((D3dEngineClass::Compute, "Compute"))
            } else if lower.contains("copy") || lower.contains("dma") || lower.contains("blt") {
                Some((D3dEngineClass::Copy, "Copy"))
            } else if lower.contains("3d") || lower.contains("gfx") || lower.contains("render") {
                Some((D3dEngineClass::Graphics, "GFX"))
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Computes sorted per-engine utilization percentages from cumulative 100-ns `RunningTime` deltas.
///
/// Combines nodes sharing the same `(class, label)` (such as `3D` and `High Priority 3D`) and
/// preserves idle classified engines at `0.0%`. Counter rollbacks clamp to `0.0%`.
#[cfg(any(feature = "live", test))]
pub(crate) fn compute_d3dkmt_engine_deltas(
    nodes: &[Option<(D3dEngineClass, &'static str)>],
    prev_ticks: &[u64],
    curr_ticks: &[u64],
    elapsed_secs: f64,
) -> Vec<(D3dEngineClass, &'static str, f32)> {
    if !elapsed_secs.is_finite() || elapsed_secs <= 0.0 {
        return Vec::new();
    }
    let count = nodes.len().min(prev_ticks.len()).min(curr_ticks.len());
    let mut totals: std::collections::BTreeMap<(D3dEngineClass, &'static str), u64> =
        std::collections::BTreeMap::new();
    for i in 0..count {
        let Some(key) = nodes[i] else {
            continue;
        };
        let prev = prev_ticks[i];
        let curr = curr_ticks[i];
        let delta = curr.saturating_sub(prev);
        totals
            .entry(key)
            .and_modify(|sum| *sum = sum.saturating_add(delta))
            .or_insert(delta);
    }

    let denom = elapsed_secs * RUNNING_TIME_TICKS_PER_SEC;
    totals
        .into_iter()
        .map(|((class, label), delta)| {
            let pct = ((delta as f64 / denom) * 100.0).clamp(0.0, 100.0) as f32;
            (class, label, pct)
        })
        .collect()
}

/// Converts WDDM deci-Celsius (`1` = `0.1 °C`) into degrees Celsius, rejecting zero/out-of-range.
pub(crate) fn parse_d3dkmt_temp_c(deci_c: u32) -> Option<f32> {
    (deci_c > 0 && deci_c <= 2000).then_some(deci_c as f32 / 10.0)
}

/// Converts WDDM frequency in Hz into MHz, rejecting zero and implausible readings.
pub(crate) fn parse_d3dkmt_freq_mhz(hz: u64) -> Option<u32> {
    u32::try_from(hz / 1_000_000)
        .ok()
        .filter(|&mhz| mhz > 0 && mhz <= 20_000)
}

/// Validates WDDM fan speed in RPM, suppressing zero readings when the adapter reports no fan.
pub(crate) fn parse_d3dkmt_fan_rpm(rpm: u32, max_fan_rpm: u32) -> Option<u32> {
    ((rpm > 0 || max_fan_rpm > 0) && rpm < 50_000).then_some(rpm)
}

/// Extracts `(nb_segments, node_count)` from `D3DKMT_QUERYSTATISTICS_ADAPTER_INFORMATION`.
pub(crate) fn parse_adapter_stats(query_result: &[u64; 97]) -> (u32, u32) {
    let word0 = query_result[0];
    (word0 as u32, (word0 >> 32) as u32)
}

/// Extracts segment capacity and residency counters from `D3DKMT_QUERYSTATISTICS_SEGMENT_INFORMATION`.
pub(crate) fn parse_segment_stats(query_result: &[u64; 97]) -> SegmentStats {
    SegmentStats {
        commit_limit: query_result[0],
        bytes_committed: query_result[1],
        bytes_resident: query_result[2],
        is_aperture: (query_result[5] as u32) != 0,
    }
}

/// Sums dedicated (`!is_aperture`) and shared (`is_aperture`) resident memory and commit limits
/// across segment snapshots, ignoring `u64::MAX` sentinel commit limits.
pub(crate) fn sum_segment_usage(segments: &[SegmentStats]) -> (u64, u64, u64) {
    let mut dedicated_used = 0u64;
    let mut dedicated_limit = 0u64;
    let mut shared_used = 0u64;
    for seg in segments {
        if seg.is_aperture {
            shared_used = shared_used.saturating_add(seg.bytes_resident);
        } else {
            dedicated_used = dedicated_used.saturating_add(seg.bytes_resident);
            if seg.commit_limit != u64::MAX {
                dedicated_limit = dedicated_limit.saturating_add(seg.commit_limit);
            }
        }
    }
    (dedicated_used, dedicated_limit, shared_used)
}

/// Sums resident memory across all segments (dedicated and aperture/shared).
pub(crate) fn sum_all_segment_resident(segments: &[SegmentStats]) -> u64 {
    segments
        .iter()
        .fold(0u64, |acc, seg| acc.saturating_add(seg.bytes_resident))
}

/// Extracts current process memory `Usage` (bytes) from
/// `D3DKMT_QUERYSTATISTICS_PROCESS_SEGMENT_GROUP_INFORMATION` (`[Budget, Requested, Usage, ...]`).
#[cfg(any(feature = "live", test))]
pub(crate) fn parse_process_segment_group_usage(query_result: &[u64; 97]) -> u64 {
    query_result[2]
}

/// Extracts cumulative 100-ns `RunningTime` ticks from `D3DKMT_QUERYSTATISTICS_PROCESS_NODE_INFORMATION`.
#[cfg(any(feature = "live", test))]
pub(crate) fn parse_process_node_running_time(query_result: &[u64; 97]) -> u64 {
    query_result[0]
}

/// Picks dedicated VRAM bytes when non-zero, otherwise shared system memory bytes (or `None`).
#[cfg(any(feature = "live", test))]
pub(crate) fn select_process_vram_bytes(dedicated: u64, shared: u64) -> Option<u64> {
    if dedicated > 0 {
        Some(dedicated)
    } else if shared > 0 {
        Some(shared)
    } else {
        None
    }
}

/// Classifies whether a process touched graphics and/or compute WDDM engine nodes.
#[cfg(any(feature = "live", test))]
pub(crate) fn classify_d3dkmt_process_kind(
    nodes: &[Option<(D3dEngineClass, &'static str)>],
    curr_ticks: &[u64],
) -> (bool, bool) {
    let mut has_gfx = false;
    let mut has_compute = false;
    for (class_opt, &ticks) in nodes.iter().zip(curr_ticks.iter()) {
        if ticks == 0 {
            continue;
        }
        if let Some((class, _)) = class_opt {
            if *class == D3dEngineClass::Compute {
                has_compute = true;
            } else {
                has_gfx = true;
            }
        }
    }
    (has_gfx, has_compute)
}

/// Computes overall utilization and per-engine deltas for one WDDM process.
///
/// Returns `(None, Vec::new())` when no prior baseline exists (first tick / new process) or
/// `elapsed_secs` is invalid, avoiding startup spikes.
#[cfg(any(feature = "live", test))]
pub(crate) fn compute_d3dkmt_process_engines(
    nodes: &[Option<(D3dEngineClass, &'static str)>],
    prev_ticks: Option<&[u64]>,
    curr_ticks: &[u64],
    elapsed_secs: f64,
) -> (Option<f32>, Vec<(D3dEngineClass, &'static str, f32)>) {
    let Some(prev) = prev_ticks else {
        return (None, Vec::new());
    };
    if !elapsed_secs.is_finite() || elapsed_secs <= 0.0 {
        return (None, Vec::new());
    }
    let count = nodes.len().min(prev.len()).min(curr_ticks.len());
    let mut totals: std::collections::BTreeMap<(D3dEngineClass, &'static str), (u64, u64)> =
        std::collections::BTreeMap::new();
    for i in 0..count {
        let Some(key) = nodes[i] else {
            continue;
        };
        let curr = curr_ticks[i];
        let delta = curr.saturating_sub(prev[i]);
        totals
            .entry(key)
            .and_modify(|(c_sum, d_sum)| {
                *c_sum = c_sum.saturating_add(curr);
                *d_sum = d_sum.saturating_add(delta);
            })
            .or_insert((curr, delta));
    }

    let denom = elapsed_secs * RUNNING_TIME_TICKS_PER_SEC;
    let mut max_util = 0.0f32;
    let mut engines = Vec::new();
    for ((class, label), (curr_sum, delta_sum)) in totals {
        let pct = ((delta_sum as f64 / denom) * 100.0).clamp(0.0, 100.0) as f32;
        if pct > max_util {
            max_util = pct;
        }
        if pct > 0.0 || curr_sum > 0 {
            engines.push((class, label, pct));
        }
    }
    (Some(max_util), engines)
}

/// Known marketing names for common NPU PCI vendor/device pairs when Windows reports a generic
/// driver description such as `"NPU Compute Accelerator Device"`.
pub(crate) fn known_npu_pci_model(vendor_id: u32, device_id: u32) -> Option<&'static str> {
    match (vendor_id, device_id) {
        (0x1022, 0x1502) => Some("AMD Ryzen AI NPU (Phoenix/Hawk Point)"),
        (0x1022, 0x17F0) => Some("AMD NPU (Strix/Krackan/Strix Halo)"),
        (0x8086, 0x7D1D) => Some("Intel AI Boost NPU (Meteor Lake)"),
        (0x8086, 0xAD1D) => Some("Intel AI Boost NPU (Arrow Lake)"),
        (0x8086, 0x643E) => Some("Intel AI Boost NPU (Lunar Lake)"),
        (0x8086, 0xB03E) => Some("Intel AI Boost NPU (Panther Lake)"),
        _ => None,
    }
}

/// Returns `true` for MCDM compute-only NPU accelerators, rejecting regular GPUs, software
/// devices, and headless discrete compute GPUs.
pub(crate) fn is_hardware_npu(
    adapter_type: u32,
    vendor_id: u32,
    device_id: u32,
    description: &str,
) -> bool {
    if (adapter_type & ADAPTERTYPE_COMPUTE_ONLY) == 0 {
        return false;
    }
    if (adapter_type & ADAPTERTYPE_SOFTWARE_DEVICE) != 0 {
        return false;
    }
    if vendor_id == PCI_VENDOR_MICROSOFT {
        return false;
    }
    if known_npu_pci_model(vendor_id, device_id).is_some() || vendor_id == 0x1022 {
        return true;
    }
    let lower = description.trim().to_ascii_lowercase();
    lower.contains("npu")
        || lower.contains("neural")
        || lower.contains("ai boost")
        || lower.contains("hexagon")
        || lower.contains("ipu")
        || lower.contains("compute accelerator")
}

/// Formats a human-readable Windows NPU name, upgrading generic placeholders via
/// [`known_npu_pci_model`] while preserving vendor-specific names verbatim.
pub(crate) fn format_windows_npu_name(vendor_id: u32, device_id: u32, description: &str) -> String {
    let trimmed = description.trim();
    let lower = trimmed.to_ascii_lowercase();
    let is_generic = lower.is_empty()
        || lower == "npu compute accelerator device"
        || lower == "compute accelerator device"
        || lower == "amd ipu device";
    if is_generic {
        if let Some(known) = known_npu_pci_model(vendor_id, device_id) {
            return known.to_string();
        }
    }
    if trimmed.is_empty() {
        "NPU".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Raw snapshot of one Windows MCDM (`ComputeOnly`) NPU sampled via `D3DKMT`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WindowsNpuSample {
    pub luid: Luid,
    pub device_id: String,
    pub name: String,
    pub mem_used_bytes: Option<u64>,
    pub freq_mhz: Option<u64>,
    pub node_ticks: Vec<u64>,
}

/// One-shot VRAM usage sample produced for `gpu_usage`.
#[cfg(target_os = "windows")]
pub(crate) struct OneShotD3dGpuUsage {
    pub vendor_id: u32,
    pub pci_bus_dev: Option<(u32, u32)>,
    pub entry: crate::gpu_usage::GpuUsageEntry,
}

/// Live WDDM GPU sample produced for `live::gpu`.
#[cfg(all(target_os = "windows", feature = "live"))]
pub(crate) struct D3dLiveGpu {
    pub name: String,
    pub vendor_id: u32,
    pub pci_bus_dev: Option<(u32, u32)>,
    pub vram_used_bytes: Option<u64>,
    pub vram_total_bytes: Option<u64>,
    pub temp_c: Option<f32>,
    pub clock_mhz: Option<u32>,
    pub mem_clock_mhz: Option<u32>,
    pub fan_rpm: Option<u32>,
    pub engines: Vec<crate::live::GpuEngineSnapshot>,
    pub processes: Vec<crate::live::GpuProcessSnapshot>,
}

#[cfg(target_os = "windows")]
type FnEnumAdapters2 = unsafe extern "system" fn(*mut D3dkmtEnumAdapters2) -> i32;
#[cfg(target_os = "windows")]
type FnEnumAdapters3 = unsafe extern "system" fn(*mut D3dkmtEnumAdapters3) -> i32;
#[cfg(target_os = "windows")]
type FnCloseAdapter = unsafe extern "system" fn(*const D3dkmtCloseAdapter) -> i32;
#[cfg(target_os = "windows")]
type FnQueryAdapterInfo = unsafe extern "system" fn(*mut D3dkmtQueryAdapterInfo) -> i32;
#[cfg(target_os = "windows")]
type FnQueryStatistics = unsafe extern "system" fn(*mut D3dkmtQueryStatistics) -> i32;

#[cfg(target_os = "windows")]
struct D3dkmtSession {
    // Field order matters: keep `lib` alive until after all adapter handles are closed.
    _lib: crate::gpu_usage::nvml::DlGuard,
    enum_adapters3: Option<FnEnumAdapters3>,
    enum_adapters2: Option<FnEnumAdapters2>,
    close_adapter: FnCloseAdapter,
    query_adapter_info: FnQueryAdapterInfo,
    query_statistics: FnQueryStatistics,
}

#[cfg(target_os = "windows")]
struct AdapterHandleGuard<'a> {
    session: &'a D3dkmtSession,
    info: D3dkmtAdapterInfo,
}

#[cfg(target_os = "windows")]
impl Drop for AdapterHandleGuard<'_> {
    fn drop(&mut self) {
        let close = D3dkmtCloseAdapter {
            h_adapter: self.info.h_adapter,
        };
        // SAFETY: `self.info.h_adapter` came from `D3DKMTEnumAdapters{2,3}` and `_lib` outlives
        // this guard.
        unsafe {
            (self.session.close_adapter)(&close);
        }
    }
}

#[cfg(target_os = "windows")]
struct CachedAdapterMeta {
    name: String,
    vendor_id: u32,
    pci_bus_dev: Option<(u32, u32)>,
    dedicated_limit: u64,
    shared_limit: u64,
    #[cfg_attr(not(feature = "live"), allow(dead_code))]
    max_fan_rpm: u32,
    nb_segments: u32,
    #[cfg_attr(not(feature = "live"), allow(dead_code))]
    segment_is_aperture: Vec<bool>,
    node_count: u32,
    #[cfg_attr(not(feature = "live"), allow(dead_code))]
    node_classes: Vec<Option<(D3dEngineClass, &'static str)>>,
    primary_gfx_node: u32,
}

#[cfg(target_os = "windows")]
impl D3dkmtSession {
    fn open() -> Option<Self> {
        use crate::gpu_api::dl;

        let lib = crate::gpu_usage::nvml::DlGuard(dl::open(c"gdi32.dll")?);
        let enum_adapters3 = dl::sym(lib.0, c"D3DKMTEnumAdapters3").map(|p| {
            // SAFETY: Win32 `gdi32.dll` export `D3DKMTEnumAdapters3`.
            unsafe { std::mem::transmute(p) }
        });
        let enum_adapters2 = dl::sym(lib.0, c"D3DKMTEnumAdapters2").map(|p| {
            // SAFETY: Win32 `gdi32.dll` export `D3DKMTEnumAdapters2`.
            unsafe { std::mem::transmute(p) }
        });
        if enum_adapters3.is_none() && enum_adapters2.is_none() {
            return None;
        }
        let close_adapter = dl::sym(lib.0, c"D3DKMTCloseAdapter").map(|p| {
            // SAFETY: Win32 `gdi32.dll` export `D3DKMTCloseAdapter`.
            unsafe { std::mem::transmute(p) }
        })?;
        let query_adapter_info = dl::sym(lib.0, c"D3DKMTQueryAdapterInfo").map(|p| {
            // SAFETY: Win32 `gdi32.dll` export `D3DKMTQueryAdapterInfo`.
            unsafe { std::mem::transmute(p) }
        })?;
        let query_statistics = dl::sym(lib.0, c"D3DKMTQueryStatistics").map(|p| {
            // SAFETY: Win32 `gdi32.dll` export `D3DKMTQueryStatistics`.
            unsafe { std::mem::transmute(p) }
        })?;

        Some(Self {
            _lib: lib,
            enum_adapters3,
            enum_adapters2,
            close_adapter,
            query_adapter_info,
            query_statistics,
        })
    }

    fn enum_raw_adapters(&self, filter: u64) -> Vec<AdapterHandleGuard<'_>> {
        if let Some(enum3) = self.enum_adapters3 {
            let mut probe = D3dkmtEnumAdapters3 {
                filter,
                num_adapters: 0,
                p_adapters: std::ptr::null_mut(),
            };
            // SAFETY: `p_adapters` is null to query the adapter count buffer bound.
            if unsafe { enum3(&mut probe) } == 0 && probe.num_adapters > 0 {
                let mut cap = probe.num_adapters.min(MAX_ENUM_ADAPTERS_CAP) as usize;
                for _ in 0..3 {
                    let mut buf = vec![D3dkmtAdapterInfo::default(); cap];
                    let mut req = D3dkmtEnumAdapters3 {
                        filter,
                        num_adapters: buf.len() as u32,
                        p_adapters: buf.as_mut_ptr(),
                    };
                    // SAFETY: `buf` holds `req.num_adapters` writable `D3dkmtAdapterInfo` entries.
                    let st = unsafe { enum3(&mut req) };
                    if st == 0 {
                        let count = (req.num_adapters as usize).min(buf.len());
                        return buf
                            .into_iter()
                            .take(count)
                            .map(|info| AdapterHandleGuard {
                                session: self,
                                info,
                            })
                            .collect();
                    }
                    if st == STATUS_BUFFER_TOO_SMALL && cap < MAX_ENUM_ADAPTERS_CAP as usize {
                        cap = (req.num_adapters.max((cap * 2) as u32)).min(MAX_ENUM_ADAPTERS_CAP)
                            as usize;
                        continue;
                    }
                    break;
                }
            }
        }

        // `ComputeOnly` MCDM enumeration requires `D3DKMTEnumAdapters3`.
        if filter != 0 {
            return Vec::new();
        }

        if let Some(enum2) = self.enum_adapters2 {
            let mut probe = D3dkmtEnumAdapters2 {
                num_adapters: 0,
                p_adapters: std::ptr::null_mut(),
            };
            // SAFETY: `p_adapters` is null to query the adapter count buffer bound.
            if unsafe { enum2(&mut probe) } == 0 && probe.num_adapters > 0 {
                let mut cap = probe.num_adapters.min(MAX_ENUM_ADAPTERS_CAP) as usize;
                for _ in 0..3 {
                    let mut buf = vec![D3dkmtAdapterInfo::default(); cap];
                    let mut req = D3dkmtEnumAdapters2 {
                        num_adapters: buf.len() as u32,
                        p_adapters: buf.as_mut_ptr(),
                    };
                    // SAFETY: `buf` holds `req.num_adapters` writable `D3dkmtAdapterInfo` entries.
                    let st = unsafe { enum2(&mut req) };
                    if st == 0 {
                        let count = (req.num_adapters as usize).min(buf.len());
                        return buf
                            .into_iter()
                            .take(count)
                            .map(|info| AdapterHandleGuard {
                                session: self,
                                info,
                            })
                            .collect();
                    }
                    if st == STATUS_BUFFER_TOO_SMALL && cap < MAX_ENUM_ADAPTERS_CAP as usize {
                        cap = (req.num_adapters.max((cap * 2) as u32)).min(MAX_ENUM_ADAPTERS_CAP)
                            as usize;
                        continue;
                    }
                    break;
                }
            }
        }

        Vec::new()
    }

    fn query_info<T>(&self, h_adapter: u32, info_type: u32, out: &mut T) -> bool {
        let mut req = D3dkmtQueryAdapterInfo {
            h_adapter,
            info_type,
            p_private_driver_data: (out as *mut T).cast::<c_void>(),
            private_driver_data_size: size_of::<T>() as u32,
        };
        // SAFETY: `h_adapter` is open and `out` has `size_of::<T>()` writable bytes.
        unsafe { (self.query_adapter_info)(&mut req) == 0 }
    }

    fn query_driver_description(&self, h_adapter: u32) -> Option<String> {
        let mut buf = vec![0u16; 4096];
        let mut req = D3dkmtQueryAdapterInfo {
            h_adapter,
            info_type: KMTQAITYPE_DRIVER_DESCRIPTION,
            p_private_driver_data: buf.as_mut_ptr().cast::<c_void>(),
            private_driver_data_size: (buf.len() * size_of::<u16>()) as u32,
        };
        // SAFETY: `buf` provides 4096 UTF-16 code units matching `D3DKMT_DRIVER_DESCRIPTION`.
        if unsafe { (self.query_adapter_info)(&mut req) } == 0 {
            let s = utf16z_to_string(&buf);
            (!s.is_empty()).then_some(s)
        } else {
            None
        }
    }

    fn query_adapter_name(&self, h_adapter: u32) -> String {
        let mut reg = D3dkmtAdapterRegistryInfo::default();
        if self.query_info(h_adapter, KMTQAITYPE_ADAPTERREGISTRYINFO, &mut reg) {
            let s = utf16z_to_string(&reg.adapter_string);
            if !s.is_empty() {
                return s;
            }
        }
        self.query_driver_description(h_adapter)
            .unwrap_or_else(|| "GPU".to_string())
    }

    fn query_stats(&self, luid: Luid, query_type: u32, query_param: u32) -> Option<[u64; 97]> {
        self.query_stats_for_process(luid, std::ptr::null_mut(), query_type, query_param)
    }

    fn query_stats_for_process(
        &self,
        luid: Luid,
        h_process: *mut c_void,
        query_type: u32,
        query_param: u32,
    ) -> Option<[u64; 97]> {
        // SAFETY: all-zero bit pattern is valid for `D3dkmtQueryStatistics`.
        let mut qs: D3dkmtQueryStatistics = unsafe { zeroed() };
        qs.query_type = query_type;
        qs.adapter_luid = luid;
        qs.h_process = h_process;
        qs.query_param = query_param;
        // SAFETY: `qs` matches `D3DKMT_QUERYSTATISTICS` (`0x328` bytes on 64-bit Windows).
        (unsafe { (self.query_statistics)(&mut qs) } == 0).then_some(qs.query_result)
    }

    fn query_adapter_meta(
        &self,
        guard: &AdapterHandleGuard<'_>,
    ) -> Option<(u32, CachedAdapterMeta)> {
        let h_adapter = guard.info.h_adapter;
        let luid = guard.info.adapter_luid;

        let mut adapter_type: u32 = 0;
        if !self.query_info(h_adapter, KMTQAITYPE_ADAPTERTYPE, &mut adapter_type) {
            return None;
        }
        let mut ids = D3dkmtQueryDeviceIds::default();
        if !self.query_info(h_adapter, KMTQAITYPE_PHYSICALADAPTERDEVICEIDS, &mut ids) {
            return None;
        }
        if !is_hardware_gpu(adapter_type, ids.vendor_id) {
            return None;
        }

        let name = self.query_adapter_name(h_adapter);
        let mut addr = D3dkmtAdapterAddress::default();
        let pci_bus_dev = self
            .query_info(h_adapter, KMTQAITYPE_ADAPTERADDRESS, &mut addr)
            .then_some((addr.bus_number, addr.device_number))
            .filter(|&(b, d)| b != u32::MAX && d != u32::MAX);

        let mut seg_size = D3dkmtSegmentSizeInfo::default();
        let _ = self.query_info(h_adapter, KMTQAITYPE_GETSEGMENTSIZE, &mut seg_size);

        let mut caps = D3dkmtAdapterPerfDataCaps::default();
        let _ = self.query_info(h_adapter, KMTQAITYPE_ADAPTERPERFDATA_CAPS, &mut caps);

        let (nb_segments, node_count) = self
            .query_stats(luid, D3DKMT_QUERYSTATISTICS_ADAPTER, 0)
            .map(|r| parse_adapter_stats(&r))
            .unwrap_or((0, 0));
        let nb_segments = nb_segments.min(MAX_SEGMENTS_CAP);
        let node_count = node_count.min(MAX_NODES_CAP);

        let mut segment_is_aperture = Vec::with_capacity(nb_segments as usize);
        for s in 0..nb_segments {
            let is_ap = self
                .query_stats(luid, D3DKMT_QUERYSTATISTICS_SEGMENT, s)
                .map(|r| parse_segment_stats(&r).is_aperture)
                .unwrap_or(false);
            segment_is_aperture.push(is_ap);
        }

        let mut node_classes = Vec::with_capacity(node_count as usize);
        let mut primary_gfx_node = 0u32;
        let mut saw_gfx = false;
        for n in 0..node_count {
            let mut nm = D3dkmtNodeMetadata {
                node_ordinal_and_adapter_index: n,
                ..D3dkmtNodeMetadata::default()
            };
            let class = if self.query_info(h_adapter, KMTQAITYPE_NODEMETADATA, &mut nm) {
                // Copy packed fields by value before use.
                let engine_type = nm.engine_type;
                let friendly = nm.friendly_name;
                classify_d3dkmt_engine(engine_type, &utf16z_to_string(&friendly))
            } else {
                None
            };
            if !saw_gfx && matches!(class, Some((D3dEngineClass::Graphics, _))) {
                primary_gfx_node = n;
                saw_gfx = true;
            }
            node_classes.push(class);
        }

        Some((
            adapter_type,
            CachedAdapterMeta {
                name,
                vendor_id: ids.vendor_id,
                pci_bus_dev,
                dedicated_limit: seg_size.dedicated_video_memory_size,
                shared_limit: seg_size.shared_system_memory_size,
                max_fan_rpm: caps.max_fan_rpm,
                nb_segments,
                segment_is_aperture,
                node_count,
                node_classes,
                primary_gfx_node,
            },
        ))
    }

    fn query_segment_usage(&self, luid: Luid, nb_segments: u32) -> (u64, u64, u64) {
        let mut segs = Vec::with_capacity(nb_segments as usize);
        for s in 0..nb_segments.min(MAX_SEGMENTS_CAP) {
            if let Some(res) = self.query_stats(luid, D3DKMT_QUERYSTATISTICS_SEGMENT, s) {
                segs.push(parse_segment_stats(&res));
            }
        }
        sum_segment_usage(&segs)
    }

    fn query_node_perf(&self, h_adapter: u32, node_ordinal: u32) -> Option<D3dkmtNodePerfData> {
        let mut np = D3dkmtNodePerfData {
            node_ordinal,
            ..D3dkmtNodePerfData::default()
        };
        self.query_info(h_adapter, KMTQAITYPE_NODEPERFDATA, &mut np)
            .then_some(np)
    }

    fn query_adapter_perf(&self, h_adapter: u32) -> Option<D3dkmtAdapterPerfData> {
        let mut pd = D3dkmtAdapterPerfData::default();
        self.query_info(h_adapter, KMTQAITYPE_ADAPTERPERFDATA, &mut pd)
            .then_some(pd)
    }

    fn query_node_ticks(&self, luid: Luid, node_count: u32) -> Vec<u64> {
        let mut ticks = Vec::with_capacity(node_count as usize);
        for n in 0..node_count.min(MAX_NODES_CAP) {
            let t = self
                .query_stats(luid, D3DKMT_QUERYSTATISTICS_NODE, n)
                .map(|r| r[0])
                .unwrap_or(0);
            ticks.push(t);
        }
        ticks
    }
}

/// Detects static Windows hardware GPU metadata via WDDM `D3DKMT`.
#[cfg(target_os = "windows")]
pub(crate) fn detect_static_gpus() -> Vec<crate::GpuInfo> {
    let Some(session) = D3dkmtSession::open() else {
        return Vec::new();
    };
    let guards = session.enum_raw_adapters(0);
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for guard in &guards {
        if !seen.insert(guard.info.adapter_luid) {
            continue;
        }
        let Some((adapter_type, meta)) = session.query_adapter_meta(guard) else {
            continue;
        };
        let clock_mhz = (meta.node_count > 0)
            .then(|| session.query_node_perf(guard.info.h_adapter, meta.primary_gfx_node))
            .flatten()
            .and_then(|np| parse_d3dkmt_freq_mhz(np.max_frequency));
        let gpu_type = classify_d3dkmt_gpu_type(
            adapter_type,
            meta.vendor_id,
            meta.dedicated_limit,
            meta.shared_limit,
        )
        .map(str::to_string);
        out.push(crate::GpuInfo {
            name: meta.name,
            vram_bytes: (meta.dedicated_limit > 0).then_some(meta.dedicated_limit),
            cores: None,
            clock_mhz,
            gpu_type,
        });
    }
    out
}

/// Collects a zero-sleep one-shot VRAM usage snapshot per Windows hardware GPU via WDDM `D3DKMT`.
#[cfg(target_os = "windows")]
pub(crate) fn sample_one_shot_gpu_usage() -> Vec<OneShotD3dGpuUsage> {
    let Some(session) = D3dkmtSession::open() else {
        return Vec::new();
    };
    let guards = session.enum_raw_adapters(0);
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for guard in &guards {
        if !seen.insert(guard.info.adapter_luid) {
            continue;
        }
        let Some((_adapter_type, meta)) = session.query_adapter_meta(guard) else {
            continue;
        };
        let (ded_used, seg_ded_limit, shared_used) =
            session.query_segment_usage(guard.info.adapter_luid, meta.nb_segments);
        let ded_limit = if meta.dedicated_limit > 0 {
            meta.dedicated_limit
        } else {
            seg_ded_limit
        };
        let (vram_used_bytes, vram_total_bytes) =
            select_vram_usage(ded_used, ded_limit, shared_used, meta.shared_limit);
        out.push(OneShotD3dGpuUsage {
            vendor_id: meta.vendor_id,
            pci_bus_dev: meta.pci_bus_dev,
            entry: crate::gpu_usage::GpuUsageEntry {
                name: Some(meta.name),
                vram_used_bytes,
                vram_total_bytes,
                ..Default::default()
            },
        });
    }
    out
}

/// Detects static Windows MCDM (`ComputeOnly`) NPU names via WDDM `D3DKMT` without querying
/// performance counters or statistics.
#[cfg(target_os = "windows")]
pub(crate) fn detect_static_npus() -> Vec<String> {
    let Some(session) = D3dkmtSession::open() else {
        return Vec::new();
    };
    let guards = session.enum_raw_adapters(ENUM_FILTER_INCLUDE_COMPUTE_ONLY);
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for guard in &guards {
        if !seen.insert(guard.info.adapter_luid) {
            continue;
        }
        let h_adapter = guard.info.h_adapter;
        let mut adapter_type: u32 = 0;
        if !session.query_info(h_adapter, KMTQAITYPE_ADAPTERTYPE, &mut adapter_type) {
            continue;
        }
        if (adapter_type & ADAPTERTYPE_COMPUTE_ONLY) == 0
            || (adapter_type & ADAPTERTYPE_SOFTWARE_DEVICE) != 0
        {
            continue;
        }
        let mut ids = D3dkmtQueryDeviceIds::default();
        if !session.query_info(h_adapter, KMTQAITYPE_PHYSICALADAPTERDEVICEIDS, &mut ids) {
            continue;
        }
        let desc = session
            .query_driver_description(h_adapter)
            .or_else(|| {
                let mut reg = D3dkmtAdapterRegistryInfo::default();
                session
                    .query_info(h_adapter, KMTQAITYPE_ADAPTERREGISTRYINFO, &mut reg)
                    .then(|| utf16z_to_string(&reg.adapter_string))
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or_default();
        if !is_hardware_npu(adapter_type, ids.vendor_id, ids.device_id, &desc) {
            continue;
        }
        out.push(format_windows_npu_name(ids.vendor_id, ids.device_id, &desc));
    }
    out
}

/// Samples point-in-time Windows MCDM (`ComputeOnly`) NPU memory, clock, and node tick counters.
#[cfg(target_os = "windows")]
pub(crate) fn sample_windows_npus() -> Vec<WindowsNpuSample> {
    let Some(session) = D3dkmtSession::open() else {
        return Vec::new();
    };
    let guards = session.enum_raw_adapters(ENUM_FILTER_INCLUDE_COMPUTE_ONLY);
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for guard in &guards {
        let luid = guard.info.adapter_luid;
        if !seen.insert(luid) {
            continue;
        }
        let h_adapter = guard.info.h_adapter;
        let mut adapter_type: u32 = 0;
        if !session.query_info(h_adapter, KMTQAITYPE_ADAPTERTYPE, &mut adapter_type) {
            continue;
        }
        if (adapter_type & ADAPTERTYPE_COMPUTE_ONLY) == 0
            || (adapter_type & ADAPTERTYPE_SOFTWARE_DEVICE) != 0
        {
            continue;
        }
        let mut ids = D3dkmtQueryDeviceIds::default();
        if !session.query_info(h_adapter, KMTQAITYPE_PHYSICALADAPTERDEVICEIDS, &mut ids) {
            continue;
        }
        let desc = session
            .query_driver_description(h_adapter)
            .or_else(|| {
                let mut reg = D3dkmtAdapterRegistryInfo::default();
                session
                    .query_info(h_adapter, KMTQAITYPE_ADAPTERREGISTRYINFO, &mut reg)
                    .then(|| utf16z_to_string(&reg.adapter_string))
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or_default();
        if !is_hardware_npu(adapter_type, ids.vendor_id, ids.device_id, &desc) {
            continue;
        }

        let (nb_segments, node_count) = session
            .query_stats(luid, D3DKMT_QUERYSTATISTICS_ADAPTER, 0)
            .map(|r| parse_adapter_stats(&r))
            .unwrap_or((0, 0));
        let nb_segments = nb_segments.min(MAX_SEGMENTS_CAP);
        let node_count = node_count.min(MAX_NODES_CAP);

        let mut segs = Vec::with_capacity(nb_segments as usize);
        for s in 0..nb_segments {
            if let Some(res) = session.query_stats(luid, D3DKMT_QUERYSTATISTICS_SEGMENT, s) {
                segs.push(parse_segment_stats(&res));
            }
        }
        let total_res = sum_all_segment_resident(&segs);
        let mem_used_bytes = (total_res > 0).then_some(total_res);

        let node_ticks = session.query_node_ticks(luid, node_count);
        let freq_mhz = (node_count > 0)
            .then(|| session.query_node_perf(h_adapter, 0))
            .flatten()
            .and_then(|np| parse_d3dkmt_freq_mhz(np.frequency))
            .map(u64::from);

        let device_id = format!("npu{}", out.len());
        let name = format_windows_npu_name(ids.vendor_id, ids.device_id, &desc);
        out.push(WindowsNpuSample {
            luid,
            device_id,
            name,
            mem_used_bytes,
            freq_mhz,
            node_ticks,
        });
    }
    out
}

/// Minimal Win32 process enumeration/handle wrapper for WDDM per-process GPU statistics.
#[cfg(all(target_os = "windows", feature = "live"))]
mod win_enum {
    use std::ffi::c_void;

    const PROCESS_QUERY_INFORMATION: u32 = 0x0400;
    const MAX_PIDS_CAP: usize = 16_384;

    #[repr(C)]
    #[derive(Default)]
    struct FileTime {
        low: u32,
        high: u32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn K32EnumProcesses(lpid_process: *mut u32, cb: u32, lpcb_needed: *mut u32) -> i32;
        fn OpenProcess(desired_access: u32, inherit_handle: i32, process_id: u32) -> *mut c_void;
        fn GetProcessTimes(
            process: *mut c_void,
            creation: *mut FileTime,
            exit: *mut FileTime,
            kernel: *mut FileTime,
            user: *mut FileTime,
        ) -> i32;
        fn CloseHandle(handle: *mut c_void) -> i32;
    }

    pub(super) struct OwnedHandle(pub(super) *mut c_void);

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `OwnedHandle` exclusively owns this valid Win32 process handle.
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    pub(super) fn list_pids() -> Vec<u32> {
        let mut cap = 1024usize;
        for _ in 0..5 {
            let mut pids = vec![0u32; cap];
            let byte_cap = (pids.len() * std::mem::size_of::<u32>()) as u32;
            let mut needed: u32 = 0;
            // SAFETY: `pids` provides `byte_cap` writable bytes and `needed` is valid.
            if unsafe { K32EnumProcesses(pids.as_mut_ptr(), byte_cap, &mut needed) } == 0 {
                return Vec::new();
            }
            if (needed as usize) < byte_cap as usize || cap >= MAX_PIDS_CAP {
                let count = (needed as usize / std::mem::size_of::<u32>()).min(pids.len());
                pids.truncate(count);
                return pids;
            }
            cap = (cap * 2).min(MAX_PIDS_CAP);
        }
        Vec::new()
    }

    pub(super) fn open_query_info(pid: u32) -> Option<OwnedHandle> {
        if pid == 0 {
            return None;
        }
        // SAFETY: `dxgkrnl` rejects `PROCESS_QUERY_LIMITED_INFORMATION` (0x1000) with
        // `STATUS_INVALID_PARAMETER` (0xC000000D) on `D3DKMTQueryStatistics` process queries;
        // `PROCESS_QUERY_INFORMATION` (0x0400) is required and inaccessible PIDs return NULL.
        let raw = unsafe { OpenProcess(PROCESS_QUERY_INFORMATION, 0, pid) };
        (!raw.is_null()).then_some(OwnedHandle(raw))
    }

    pub(super) fn query_start_id(handle: &OwnedHandle) -> Option<u64> {
        let mut creation = FileTime::default();
        let mut exit = FileTime::default();
        let mut kernel = FileTime::default();
        let mut user = FileTime::default();
        // SAFETY: all four `FileTime` pointers are valid writable stack structs.
        if unsafe { GetProcessTimes(handle.0, &mut creation, &mut exit, &mut kernel, &mut user) }
            == 0
        {
            return None;
        }
        Some((u64::from(creation.high) << 32) | u64::from(creation.low))
    }
}

/// Stateful Windows WDDM `D3DKMT` live GPU sampler carrying per-LUID metadata and engine baselines.
#[cfg(all(target_os = "windows", feature = "live"))]
pub(crate) struct D3dkmtGpuSampler {
    session: D3dkmtSession,
    meta_cache: HashMap<Luid, CachedAdapterMeta>,
    prev_nodes: HashMap<Luid, (Instant, Vec<u64>)>,
    prev_proc_nodes: HashMap<(Luid, u32, u64), (Instant, Vec<u64>)>,
}

#[cfg(all(target_os = "windows", feature = "live"))]
impl D3dkmtGpuSampler {
    /// Opens `gdi32.dll` and resolves required `D3DKMT*` entry points.
    pub(crate) fn open() -> Option<Self> {
        Some(Self {
            session: D3dkmtSession::open()?,
            meta_cache: HashMap::new(),
            prev_nodes: HashMap::new(),
            prev_proc_nodes: HashMap::new(),
        })
    }

    /// Samples all hardware GPUs, computing per-engine utilization deltas from the previous tick.
    pub(crate) fn sample(&mut self, include_processes: bool) -> Vec<D3dLiveGpu> {
        let now = Instant::now();
        let guards = self.session.enum_raw_adapters(0);
        let mut active_luids = HashSet::new();
        let mut out = Vec::new();
        let mut ordered_luids = Vec::new();

        for guard in &guards {
            let luid = guard.info.adapter_luid;
            if !active_luids.insert(luid) {
                continue;
            }

            let meta_valid = self.meta_cache.get(&luid).is_some_and(|cached| {
                self.session
                    .query_stats(luid, D3DKMT_QUERYSTATISTICS_ADAPTER, 0)
                    .map(|r| parse_adapter_stats(&r))
                    .is_some_and(|(segs, nodes)| {
                        segs.min(MAX_SEGMENTS_CAP) == cached.nb_segments
                            && nodes.min(MAX_NODES_CAP) == cached.node_count
                    })
            });
            if !meta_valid {
                self.prev_nodes.remove(&luid);
                self.prev_proc_nodes.retain(|&(l, _, _), _| l != luid);
                let Some((_adapter_type, meta)) = self.session.query_adapter_meta(guard) else {
                    self.meta_cache.remove(&luid);
                    continue;
                };
                self.meta_cache.insert(luid, meta);
            }
            let Some(meta) = self.meta_cache.get(&luid) else {
                continue;
            };

            let (ded_used, seg_ded_limit, shared_used) =
                self.session.query_segment_usage(luid, meta.nb_segments);
            let ded_limit = if meta.dedicated_limit > 0 {
                meta.dedicated_limit
            } else {
                seg_ded_limit
            };
            let (vram_used_bytes, vram_total_bytes) =
                select_vram_usage(ded_used, ded_limit, shared_used, meta.shared_limit);

            let curr_ticks = self.session.query_node_ticks(luid, meta.node_count);
            let engines = if let Some((prev_at, prev_ticks)) = self.prev_nodes.get(&luid) {
                let elapsed = now.saturating_duration_since(*prev_at).as_secs_f64();
                compute_d3dkmt_engine_deltas(&meta.node_classes, prev_ticks, &curr_ticks, elapsed)
                    .into_iter()
                    .map(|(class, label, util_pct)| crate::live::GpuEngineSnapshot {
                        name: label.to_string(),
                        kind: class.to_live_kind(),
                        util_pct,
                    })
                    .collect()
            } else {
                Vec::new()
            };
            self.prev_nodes.insert(luid, (now, curr_ticks));

            let adapter_perf = self.session.query_adapter_perf(guard.info.h_adapter);
            let temp_c = adapter_perf
                .as_ref()
                .and_then(|p| parse_d3dkmt_temp_c(p.temperature));
            let mem_clock_mhz = adapter_perf
                .as_ref()
                .and_then(|p| parse_d3dkmt_freq_mhz(p.memory_frequency));
            let fan_rpm = adapter_perf
                .as_ref()
                .and_then(|p| parse_d3dkmt_fan_rpm(p.fan_rpm, meta.max_fan_rpm));
            let clock_mhz = (meta.node_count > 0)
                .then(|| {
                    self.session
                        .query_node_perf(guard.info.h_adapter, meta.primary_gfx_node)
                })
                .flatten()
                .and_then(|np| parse_d3dkmt_freq_mhz(np.frequency));

            ordered_luids.push(luid);
            out.push(D3dLiveGpu {
                name: meta.name.clone(),
                vendor_id: meta.vendor_id,
                pci_bus_dev: meta.pci_bus_dev,
                vram_used_bytes,
                vram_total_bytes,
                temp_c,
                clock_mhz,
                mem_clock_mhz,
                fan_rpm,
                engines,
                processes: Vec::new(),
            });
        }
        drop(guards);

        if include_processes && !out.is_empty() {
            self.sample_processes(now, &ordered_luids, &mut out);
        } else if !include_processes {
            self.prev_proc_nodes
                .retain(|&(l, _, _), _| active_luids.contains(&l));
        }

        // Drop cached metadata and baselines for disconnected GPUs (for example eGPUs).
        self.meta_cache.retain(|k, _| active_luids.contains(k));
        self.prev_nodes.retain(|k, _| active_luids.contains(k));
        out
    }

    fn sample_processes(&mut self, now: Instant, luids: &[Luid], out: &mut [D3dLiveGpu]) {
        let pids = win_enum::list_pids();
        let mut seen_keys = HashSet::new();
        for pid in pids {
            let Some(handle) = win_enum::open_query_info(pid) else {
                continue;
            };
            let start_id = win_enum::query_start_id(&handle).unwrap_or(0);
            for (gpu_idx, &luid) in luids.iter().enumerate() {
                let Some(meta) = self.meta_cache.get(&luid) else {
                    continue;
                };
                if self
                    .session
                    .query_stats_for_process(luid, handle.0, D3DKMT_QUERYSTATISTICS_PROCESS, 0)
                    .is_none()
                {
                    continue;
                }
                let ded_group = self.session.query_stats_for_process(
                    luid,
                    handle.0,
                    D3DKMT_QUERYSTATISTICS_PROCESS_SEGMENT_GROUP,
                    D3DKMT_MEMORY_SEGMENT_GROUP_LOCAL,
                );
                let shared_group = self.session.query_stats_for_process(
                    luid,
                    handle.0,
                    D3DKMT_QUERYSTATISTICS_PROCESS_SEGMENT_GROUP,
                    D3DKMT_MEMORY_SEGMENT_GROUP_NON_LOCAL,
                );
                let (dedicated, shared) = match (ded_group, shared_group) {
                    (Some(d), Some(s)) => (
                        parse_process_segment_group_usage(&d),
                        parse_process_segment_group_usage(&s),
                    ),
                    (Some(d), None) => (parse_process_segment_group_usage(&d), 0),
                    (None, Some(s)) => (0, parse_process_segment_group_usage(&s)),
                    (None, None) => {
                        let mut d_sum = 0u64;
                        let mut s_sum = 0u64;
                        for seg_idx in 0..meta.nb_segments {
                            if let Some(res) = self.session.query_stats_for_process(
                                luid,
                                handle.0,
                                D3DKMT_QUERYSTATISTICS_PROCESS_SEGMENT,
                                seg_idx,
                            ) {
                                let committed = res[0];
                                let is_ap = meta
                                    .segment_is_aperture
                                    .get(seg_idx as usize)
                                    .copied()
                                    .unwrap_or(false);
                                if is_ap {
                                    s_sum = s_sum.saturating_add(committed);
                                } else {
                                    d_sum = d_sum.saturating_add(committed);
                                }
                            }
                        }
                        (d_sum, s_sum)
                    }
                };
                let mem_bytes = select_process_vram_bytes(dedicated, shared);

                let mut curr_ticks = vec![0u64; meta.node_count as usize];
                for n in 0..meta.node_count {
                    if meta
                        .node_classes
                        .get(n as usize)
                        .copied()
                        .flatten()
                        .is_none()
                    {
                        continue;
                    }
                    if let Some(res) = self.session.query_stats_for_process(
                        luid,
                        handle.0,
                        D3DKMT_QUERYSTATISTICS_PROCESS_NODE,
                        n,
                    ) {
                        curr_ticks[n as usize] = parse_process_node_running_time(&res);
                    }
                }
                if mem_bytes.is_none() && curr_ticks.iter().all(|&t| t == 0) {
                    continue;
                }

                let key = (luid, pid, start_id);
                seen_keys.insert(key);
                let prev_entry = self.prev_proc_nodes.get(&key);
                let (util_pct, engine_deltas) = if let Some((prev_at, prev_ticks)) = prev_entry {
                    let elapsed = now.saturating_duration_since(*prev_at).as_secs_f64();
                    compute_d3dkmt_process_engines(
                        &meta.node_classes,
                        Some(prev_ticks.as_slice()),
                        &curr_ticks,
                        elapsed,
                    )
                } else {
                    (None, Vec::new())
                };
                self.prev_proc_nodes.insert(key, (now, curr_ticks.clone()));
                let (has_gfx, has_compute) =
                    classify_d3dkmt_process_kind(&meta.node_classes, &curr_ticks);
                let engines = engine_deltas
                    .into_iter()
                    .map(|(class, label, pct)| crate::live::GpuEngineSnapshot {
                        name: label.to_string(),
                        kind: class.to_live_kind(),
                        util_pct: pct,
                    })
                    .collect();
                out[gpu_idx]
                    .processes
                    .push(crate::live::GpuProcessSnapshot {
                        pid,
                        kind: crate::live::classify_gpu_process_kind(has_gfx, has_compute),
                        util_pct,
                        mem_bytes,
                        engines,
                    });
            }
        }
        self.prev_proc_nodes.retain(|k, _| seen_keys.contains(k));
        for gpu in out.iter_mut() {
            crate::live::sort_gpu_processes(&mut gpu.processes);
        }
    }
}

/// Samples GPU temperature and fan RPM readings from all hardware WDDM adapters via `gdi32.dll`.
///
/// Available without the `live` Cargo feature so one-shot `retch --fields temp` shares the same
/// unprivileged source as `LiveCollector`.
#[cfg(target_os = "windows")]
pub(crate) fn sample_gpu_sensors() -> (
    Vec<crate::win_sensors::WinTempReading>,
    Vec<crate::win_sensors::WinFanReading>,
) {
    let mut temps = Vec::new();
    let mut fans = Vec::new();
    let Some(session) = D3dkmtSession::open() else {
        return (temps, fans);
    };
    let guards = session.enum_raw_adapters(0);
    for guard in &guards {
        let h_adapter = guard.info.h_adapter;
        let mut adapter_type: u32 = 0;
        if !session.query_info(h_adapter, KMTQAITYPE_ADAPTERTYPE, &mut adapter_type) {
            continue;
        }
        let mut ids = D3dkmtQueryDeviceIds::default();
        if !session.query_info(h_adapter, KMTQAITYPE_PHYSICALADAPTERDEVICEIDS, &mut ids) {
            continue;
        }
        if !is_hardware_gpu(adapter_type, ids.vendor_id) {
            continue;
        }
        let Some(perf) = session.query_adapter_perf(h_adapter) else {
            continue;
        };
        let mut caps = D3dkmtAdapterPerfDataCaps::default();
        let _ = session.query_info(h_adapter, KMTQAITYPE_ADAPTERPERFDATA_CAPS, &mut caps);
        let name = session.query_adapter_name(h_adapter);

        if let Some(temp_c) = parse_d3dkmt_temp_c(perf.temperature) {
            temps.push(crate::win_sensors::WinTempReading {
                chip: name.clone(),
                label: "GPU".to_string(),
                category: crate::win_sensors::WinTempCategory::Gpu,
                temp_c,
                high_c: parse_d3dkmt_temp_c(caps.temperature_warning),
                crit_c: parse_d3dkmt_temp_c(caps.temperature_max),
            });
        }
        if let Some(rpm) = parse_d3dkmt_fan_rpm(perf.fan_rpm, caps.max_fan_rpm) {
            fans.push(crate::win_sensors::WinFanReading {
                chip: name,
                label: "GPU Fan".to_string(),
                rpm,
                max_rpm: (caps.max_fan_rpm > 0).then_some(caps.max_fan_rpm),
            });
        }
    }
    (temps, fans)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn d3dkmt_ffi_struct_layouts_match_wddm_sdk() {
        assert_eq!(size_of::<Luid>(), 8);
        assert_eq!(offset_of!(Luid, low_part), 0);
        assert_eq!(offset_of!(Luid, high_part), 4);

        assert_eq!(size_of::<D3dkmtAdapterInfo>(), 20);
        assert_eq!(offset_of!(D3dkmtAdapterInfo, adapter_luid), 4);
        assert_eq!(offset_of!(D3dkmtAdapterInfo, num_of_sources), 12);

        assert_eq!(size_of::<D3dkmtCloseAdapter>(), 4);
        assert_eq!(size_of::<D3dkmtSegmentSizeInfo>(), 24);
        assert_eq!(size_of::<D3dkmtAdapterAddress>(), 12);
        assert_eq!(size_of::<D3dkmtAdapterRegistryInfo>(), 2080);

        // `D3DKMT_NODEMETADATA` is `#pragma pack(push, 1)` (78 bytes, NOT 80).
        assert_eq!(size_of::<D3dkmtNodeMetadata>(), 78);
        assert_eq!(offset_of!(D3dkmtNodeMetadata, engine_type), 4);
        assert_eq!(offset_of!(D3dkmtNodeMetadata, friendly_name), 8);
        assert_eq!(offset_of!(D3dkmtNodeMetadata, flags), 72);
        assert_eq!(offset_of!(D3dkmtNodeMetadata, gpu_mmu_supported), 76);
        assert_eq!(offset_of!(D3dkmtNodeMetadata, io_mmu_supported), 77);

        assert_eq!(size_of::<D3dkmtQueryDeviceIds>(), 28);
        assert_eq!(offset_of!(D3dkmtQueryDeviceIds, vendor_id), 4);
        assert_eq!(offset_of!(D3dkmtQueryDeviceIds, device_id), 8);

        assert_eq!(size_of::<D3dkmtNodePerfData>(), 56);
        assert_eq!(offset_of!(D3dkmtNodePerfData, frequency), 8);
        assert_eq!(offset_of!(D3dkmtNodePerfData, max_frequency), 16);

        assert_eq!(size_of::<D3dkmtAdapterPerfData>(), 64);
        assert_eq!(offset_of!(D3dkmtAdapterPerfData, memory_frequency), 8);
        assert_eq!(offset_of!(D3dkmtAdapterPerfData, fan_rpm), 48);
        assert_eq!(offset_of!(D3dkmtAdapterPerfData, power), 52);
        assert_eq!(offset_of!(D3dkmtAdapterPerfData, temperature), 56);

        assert_eq!(size_of::<D3dkmtAdapterPerfDataCaps>(), 40);
        assert_eq!(offset_of!(D3dkmtAdapterPerfDataCaps, max_fan_rpm), 24);

        #[cfg(target_pointer_width = "64")]
        {
            assert_eq!(size_of::<D3dkmtEnumAdapters2>(), 16);
            assert_eq!(size_of::<D3dkmtEnumAdapters3>(), 24);
            assert_eq!(size_of::<D3dkmtQueryAdapterInfo>(), 24);
            assert_eq!(size_of::<D3dkmtQueryStatistics>(), 0x328);
            assert_eq!(offset_of!(D3dkmtQueryStatistics, adapter_luid), 4);
            assert_eq!(offset_of!(D3dkmtQueryStatistics, h_process), 16);
            assert_eq!(offset_of!(D3dkmtQueryStatistics, query_result), 24);
            assert_eq!(offset_of!(D3dkmtQueryStatistics, query_param), 0x320);
        }
        #[cfg(target_pointer_width = "32")]
        {
            assert_eq!(size_of::<D3dkmtEnumAdapters2>(), 8);
            assert_eq!(size_of::<D3dkmtEnumAdapters3>(), 16);
            assert_eq!(size_of::<D3dkmtQueryAdapterInfo>(), 16);
            assert_eq!(offset_of!(D3dkmtQueryStatistics, query_result), 16);
        }
    }

    #[test]
    fn hardware_gpu_filter_vendor_and_type_classification() {
        let igpu = ADAPTERTYPE_RENDER_SUPPORTED
            | ADAPTERTYPE_DISPLAY_SUPPORTED
            | ADAPTERTYPE_HYBRID_INTEGRATED;
        let dgpu = ADAPTERTYPE_RENDER_SUPPORTED
            | ADAPTERTYPE_DISPLAY_SUPPORTED
            | ADAPTERTYPE_HYBRID_DISCRETE;
        let npu = ADAPTERTYPE_RENDER_SUPPORTED | ADAPTERTYPE_COMPUTE_ONLY;
        let warp = ADAPTERTYPE_RENDER_SUPPORTED | ADAPTERTYPE_SOFTWARE_DEVICE;

        assert!(is_hardware_gpu(igpu, 0x1002));
        assert!(is_hardware_gpu(dgpu, PCI_VENDOR_NVIDIA));
        assert!(!is_hardware_gpu(npu, 0x1022));
        assert!(!is_hardware_gpu(warp, PCI_VENDOR_MICROSOFT));
        assert!(!is_hardware_gpu(
            ADAPTERTYPE_RENDER_SUPPORTED,
            PCI_VENDOR_MICROSOFT
        ));
        assert!(!is_hardware_gpu(ADAPTERTYPE_DISPLAY_SUPPORTED, 0x8086));

        assert_eq!(classify_d3dkmt_vendor(0x1002), Some("AMD"));
        assert_eq!(classify_d3dkmt_vendor(0x1022), Some("AMD"));
        assert_eq!(classify_d3dkmt_vendor(0x10DE), Some("NVIDIA"));
        assert_eq!(classify_d3dkmt_vendor(0x8086), Some("Intel"));
        assert_eq!(classify_d3dkmt_vendor(0x5143), Some("Qualcomm"));
        assert_eq!(classify_d3dkmt_vendor(0x1234), None);

        assert_eq!(
            classify_d3dkmt_gpu_type(
                igpu,
                0x1002,
                4 * 1024 * 1024 * 1024,
                14 * 1024 * 1024 * 1024
            ),
            Some("Integrated")
        );
        assert_eq!(
            classify_d3dkmt_gpu_type(
                dgpu,
                0x10DE,
                8 * 1024 * 1024 * 1024,
                16 * 1024 * 1024 * 1024
            ),
            Some("Discrete")
        );
        assert_eq!(
            classify_d3dkmt_gpu_type(
                ADAPTERTYPE_RENDER_SUPPORTED,
                0x8086,
                0,
                8 * 1024 * 1024 * 1024
            ),
            Some("Integrated")
        );
        assert_eq!(
            classify_d3dkmt_gpu_type(
                ADAPTERTYPE_RENDER_SUPPORTED,
                0x8086,
                128 * 1024 * 1024,
                8 * 1024 * 1024 * 1024
            ),
            Some("Integrated")
        );
        assert_eq!(
            classify_d3dkmt_gpu_type(
                ADAPTERTYPE_RENDER_SUPPORTED,
                0x10DE,
                12 * 1024 * 1024 * 1024,
                16 * 1024 * 1024 * 1024
            ),
            Some("Discrete")
        );
        assert_eq!(
            classify_d3dkmt_gpu_type(
                ADAPTERTYPE_RENDER_SUPPORTED,
                0x8086,
                16 * 1024 * 1024 * 1024,
                16 * 1024 * 1024 * 1024
            ),
            None
        );
    }

    #[test]
    fn captured_amd_radeon_780m_10_node_fixture_and_delta_math() {
        // Real WDDM 3.2 node table captured on an AMD Radeon 780M (10 nodes).
        let nodes = [
            classify_d3dkmt_engine(DXGK_ENGINE_TYPE_3D, ""),
            classify_d3dkmt_engine(DXGK_ENGINE_TYPE_COPY, ""),
            classify_d3dkmt_engine(DXGK_ENGINE_TYPE_OTHER, "Compute 0"),
            classify_d3dkmt_engine(DXGK_ENGINE_TYPE_OTHER, "Compute 1"),
            classify_d3dkmt_engine(DXGK_ENGINE_TYPE_OTHER, "Timer 0"),
            classify_d3dkmt_engine(DXGK_ENGINE_TYPE_OTHER, "Security 1"),
            classify_d3dkmt_engine(DXGK_ENGINE_TYPE_OTHER, "High Priority Compute"),
            classify_d3dkmt_engine(DXGK_ENGINE_TYPE_OTHER, "High Priority 3D"),
            classify_d3dkmt_engine(DXGK_ENGINE_TYPE_OTHER, "Video JPEG 0"),
            classify_d3dkmt_engine(DXGK_ENGINE_TYPE_OTHER, "Video Codec 0"),
        ];
        assert_eq!(nodes[0], Some((D3dEngineClass::Graphics, "GFX")));
        assert_eq!(nodes[1], Some((D3dEngineClass::Copy, "Copy")));
        assert_eq!(nodes[2], Some((D3dEngineClass::Compute, "Compute")));
        assert_eq!(nodes[3], Some((D3dEngineClass::Compute, "Compute")));
        assert_eq!(nodes[4], None); // Timer 0 filtered
        assert_eq!(nodes[5], None); // Security 1 filtered
        assert_eq!(nodes[6], Some((D3dEngineClass::Compute, "Compute")));
        assert_eq!(nodes[7], Some((D3dEngineClass::Graphics, "GFX")));
        assert_eq!(nodes[8], Some((D3dEngineClass::Jpeg, "JPEG")));
        assert_eq!(nodes[9], Some((D3dEngineClass::Video, "Media")));

        let prev = [
            100_000u64, 50_000, 10_000, 0, 0, 999, 5_000, 20_000, 0, 500_000,
        ];
        // +200_000 on 3D and +92_000 on High Priority 3D = 292_000 ticks over 1.0s => 2.92%
        // Copy rolled back (50_000 -> 10_000) => clamped to 0.0%
        // Compute 0 +50_000, Compute 1 +25_000, HP Compute +25_000 = 100_000 => 1.0%
        // Video Codec 0 +1_500_000 => 15.0%
        let curr = [
            300_000u64, 10_000, 60_000, 25_000, 999_999, 999_999, 30_000, 112_000, 0, 2_000_000,
        ];
        let deltas = compute_d3dkmt_engine_deltas(&nodes, &prev, &curr, 1.0);
        assert_eq!(deltas.len(), 5);
        assert_eq!(deltas[0].0, D3dEngineClass::Graphics);
        assert_eq!(deltas[0].1, "GFX");
        assert!((deltas[0].2 - 2.92).abs() < 0.001);
        assert_eq!(deltas[1].0, D3dEngineClass::Compute);
        assert!((deltas[1].2 - 1.0).abs() < 0.001);
        assert_eq!(deltas[2].0, D3dEngineClass::Copy);
        assert_eq!(deltas[2].2, 0.0);
        assert_eq!(deltas[3].0, D3dEngineClass::Video);
        assert!((deltas[3].2 - 15.0).abs() < 0.001);
        assert_eq!(deltas[4].0, D3dEngineClass::Jpeg);
        assert_eq!(deltas[4].2, 0.0);

        assert!(compute_d3dkmt_engine_deltas(&nodes, &prev, &curr, 0.0).is_empty());
        assert!(compute_d3dkmt_engine_deltas(&nodes, &prev, &curr, f64::NAN).is_empty());
    }

    #[test]
    fn captured_amd_segments_and_intel_igpu_vram_selection() {
        // Real 5-segment snapshot captured on an AMD Radeon 780M (including u64::MAX sentinel).
        let segs = [
            SegmentStats {
                commit_limit: 268_435_456,
                bytes_committed: 40_316_928,
                bytes_resident: 48_119_808,
                is_aperture: false,
            },
            SegmentStats {
                commit_limit: 4_026_531_840,
                bytes_committed: 371_429_376,
                bytes_resident: 515_981_312,
                is_aperture: false,
            },
            SegmentStats {
                commit_limit: 6_440_353_792,
                bytes_committed: 163_577_856,
                bytes_resident: 163_577_856,
                is_aperture: true,
            },
            SegmentStats {
                commit_limit: 23_318_851_584,
                bytes_committed: 0,
                bytes_resident: 0,
                is_aperture: true,
            },
            SegmentStats {
                commit_limit: u64::MAX,
                bytes_committed: 133_754_880,
                bytes_resident: 133_754_880,
                is_aperture: true,
            },
        ];
        let (ded_used, ded_limit, shared_used) = sum_segment_usage(&segs);
        assert_eq!(ded_used, 48_119_808 + 515_981_312);
        assert_eq!(ded_limit, 4_294_967_296);
        assert_eq!(shared_used, 163_577_856 + 133_754_880);
        assert_eq!(
            select_vram_usage(ded_used, ded_limit, shared_used, 14_879_602_688),
            (Some(564_101_120), Some(4_294_967_296))
        );

        // Intel iGPU with 128 MiB carved-out dedicated limit, 0 dedicated used, 400 MiB shared used.
        assert_eq!(
            select_vram_usage(
                0,
                128 * 1024 * 1024,
                400 * 1024 * 1024,
                8 * 1024 * 1024 * 1024
            ),
            (Some(400 * 1024 * 1024), Some(8 * 1024 * 1024 * 1024))
        );

        // Dedicated-only limit with zero usage across both pools.
        assert_eq!(
            select_vram_usage(0, 512 * 1024 * 1024, 0, 0),
            (Some(0), Some(512 * 1024 * 1024))
        );
        assert_eq!(select_vram_usage(0, 0, 0, 0), (None, None));
    }

    #[test]
    fn perf_data_unit_conversions_and_utf16_decoding() {
        assert_eq!(parse_d3dkmt_temp_c(0), None);
        assert_eq!(parse_d3dkmt_temp_c(480), Some(48.0));
        assert_eq!(parse_d3dkmt_temp_c(2500), None);

        assert_eq!(parse_d3dkmt_freq_mhz(0), None);
        assert_eq!(parse_d3dkmt_freq_mhz(800_000_000), Some(800));
        assert_eq!(parse_d3dkmt_freq_mhz(2_700_000_000), Some(2700));
        assert_eq!(parse_d3dkmt_freq_mhz(25_000_000_000), None);

        assert_eq!(parse_d3dkmt_fan_rpm(0, 0), None);
        assert_eq!(parse_d3dkmt_fan_rpm(0, 3000), Some(0));
        assert_eq!(parse_d3dkmt_fan_rpm(1850, 3000), Some(1850));
        assert_eq!(parse_d3dkmt_fan_rpm(60_000, 3000), None);

        let name: Vec<u16> = "AMD Radeon(TM) 780M\0garbage".encode_utf16().collect();
        assert_eq!(utf16z_to_string(&name), "AMD Radeon(TM) 780M");
    }

    #[test]
    fn parse_adapter_and_segment_stats_extract_fields() {
        let mut adapter_res = [0u64; 97];
        adapter_res[0] = 5u64 | (10u64 << 32);
        assert_eq!(parse_adapter_stats(&adapter_res), (5, 10));

        let mut seg_res = [0u64; 97];
        seg_res[0] = 4_026_531_840;
        seg_res[1] = 371_429_376;
        seg_res[2] = 515_981_312;
        seg_res[5] = 0;
        let parsed = parse_segment_stats(&seg_res);
        assert_eq!(parsed.commit_limit, 4_026_531_840);
        assert_eq!(parsed.bytes_committed, 371_429_376);
        assert_eq!(parsed.bytes_resident, 515_981_312);
        assert!(!parsed.is_aperture);
    }

    #[test]
    fn windows_npu_filter_naming_and_segment_sum() {
        let npu_flags = ADAPTERTYPE_RENDER_SUPPORTED | ADAPTERTYPE_COMPUTE_ONLY;
        let gpu_flags = ADAPTERTYPE_RENDER_SUPPORTED | ADAPTERTYPE_DISPLAY_SUPPORTED;
        let sw_flags = npu_flags | ADAPTERTYPE_SOFTWARE_DEVICE;

        // Real AMD Phoenix/Hawk Point XDNA NPU, Intel AI Boost, and Qualcomm Hexagon.
        assert!(is_hardware_npu(
            npu_flags,
            0x1022,
            0x1502,
            "NPU Compute Accelerator Device"
        ));
        assert!(is_hardware_npu(npu_flags, 0x8086, 0x7D1D, ""));
        assert!(is_hardware_npu(
            npu_flags,
            0x5143,
            0x1234,
            "Qualcomm(R) Hexagon(TM) NPU"
        ));
        assert!(is_hardware_npu(
            npu_flags,
            0x9999,
            0x0001,
            "Generic Compute Accelerator Device"
        ));

        // Reject regular GPUs, software adapters, Microsoft, and headless compute GPUs.
        assert!(!is_hardware_npu(gpu_flags, 0x1022, 0x1502, "NPU"));
        assert!(!is_hardware_npu(sw_flags, 0x1022, 0x1502, "NPU"));
        assert!(!is_hardware_npu(
            npu_flags,
            PCI_VENDOR_MICROSOFT,
            0x008C,
            "Compute Accelerator"
        ));
        assert!(!is_hardware_npu(
            npu_flags,
            PCI_VENDOR_NVIDIA,
            0x2330,
            "NVIDIA H100 PCIe"
        ));

        assert_eq!(
            format_windows_npu_name(0x1022, 0x1502, "NPU Compute Accelerator Device"),
            "AMD Ryzen AI NPU (Phoenix/Hawk Point)"
        );
        assert_eq!(
            format_windows_npu_name(0x8086, 0x7D1D, "Intel(R) AI Boost"),
            "Intel(R) AI Boost"
        );
        assert_eq!(
            format_windows_npu_name(0x5143, 0x1234, "Qualcomm(R) Hexagon(TM) NPU"),
            "Qualcomm(R) Hexagon(TM) NPU"
        );
        assert_eq!(format_windows_npu_name(0x9999, 0x0001, "  "), "NPU");

        let segs = [
            SegmentStats {
                bytes_resident: 4 * 1024 * 1024,
                is_aperture: false,
                ..Default::default()
            },
            SegmentStats {
                bytes_resident: 12 * 1024 * 1024,
                is_aperture: true,
                ..Default::default()
            },
        ];
        assert_eq!(sum_all_segment_resident(&segs), 16 * 1024 * 1024);
    }

    #[cfg(feature = "live")]
    #[test]
    fn d3d_engine_class_maps_all_variants_to_live_kind() {
        use crate::live::GpuEngineKind;

        assert_eq!(
            D3dEngineClass::Graphics.to_live_kind(),
            GpuEngineKind::Graphics
        );
        assert_eq!(
            D3dEngineClass::Compute.to_live_kind(),
            GpuEngineKind::Compute
        );
        assert_eq!(D3dEngineClass::Copy.to_live_kind(), GpuEngineKind::Copy);
        assert_eq!(
            D3dEngineClass::VideoDecode.to_live_kind(),
            GpuEngineKind::VideoDecode
        );
        assert_eq!(
            D3dEngineClass::VideoEncode.to_live_kind(),
            GpuEngineKind::VideoEncode
        );
        assert_eq!(D3dEngineClass::Video.to_live_kind(), GpuEngineKind::Video);
        assert_eq!(
            D3dEngineClass::VideoEnhance.to_live_kind(),
            GpuEngineKind::VideoEnhance
        );
        assert_eq!(D3dEngineClass::Jpeg.to_live_kind(), GpuEngineKind::Jpeg);
        assert_eq!(D3dEngineClass::Tiler.to_live_kind(), GpuEngineKind::Tiler);
    }

    #[test]
    fn d3dkmt_process_parsers_classification_and_deltas() {
        let mut seg_group = [0u64; 97];
        seg_group[0] = 8 * 1024 * 1024 * 1024; // Budget
        seg_group[1] = 512 * 1024 * 1024; // Requested
        seg_group[2] = 256 * 1024 * 1024; // Usage
        assert_eq!(
            parse_process_segment_group_usage(&seg_group),
            256 * 1024 * 1024
        );

        let mut node_res = [0u64; 97];
        node_res[0] = 12_345_678;
        assert_eq!(parse_process_node_running_time(&node_res), 12_345_678);

        assert_eq!(select_process_vram_bytes(500, 1000), Some(500));
        assert_eq!(select_process_vram_bytes(0, 1000), Some(1000));
        assert_eq!(select_process_vram_bytes(0, 0), None);

        let nodes = [
            Some((D3dEngineClass::Graphics, "GFX")),
            Some((D3dEngineClass::Compute, "Compute")),
            None,
            Some((D3dEngineClass::VideoDecode, "Decode")),
        ];
        // Tick 1 (no baseline) reports None util and empty engine list.
        let curr1 = [1_000_000u64, 0, 999, 500_000];
        assert_eq!(
            compute_d3dkmt_process_engines(&nodes, None, &curr1, 1.0),
            (None, Vec::new())
        );
        assert_eq!(classify_d3dkmt_process_kind(&nodes, &curr1), (true, false));

        // Invalid elapsed time also returns None.
        assert_eq!(
            compute_d3dkmt_process_engines(&nodes, Some(&curr1), &curr1, 0.0),
            (None, Vec::new())
        );

        // Tick 2: GFX +2_500_000 (25%), Compute +1_000_000 (10%), Decode rolled back (0%).
        let curr2 = [3_500_000u64, 1_000_000, 1000, 100_000];
        let (util, engines) = compute_d3dkmt_process_engines(&nodes, Some(&curr1), &curr2, 1.0);
        assert_eq!(util, Some(25.0));
        assert_eq!(engines.len(), 3);
        assert_eq!(engines[0], (D3dEngineClass::Graphics, "GFX", 25.0));
        assert_eq!(engines[1], (D3dEngineClass::Compute, "Compute", 10.0));
        assert_eq!(engines[2], (D3dEngineClass::VideoDecode, "Decode", 0.0));
        assert_eq!(classify_d3dkmt_process_kind(&nodes, &curr2), (true, true));

        // Compute-only classification.
        assert_eq!(
            classify_d3dkmt_process_kind(&nodes, &[0, 500_000, 0, 0]),
            (false, true)
        );
    }
}
