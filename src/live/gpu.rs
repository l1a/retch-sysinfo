// SPDX-FileCopyrightText: 2026 Ken Tobias
// SPDX-License-Identifier: GPL-3.0-or-later

//! Live GPU utilization, VRAM, thermal, clock, power, and runtime-suspend telemetry.
//!
//! Preserves `retch-sysinfo`'s D3cold guard: suspended Linux discrete GPUs are reported with
//! `suspended: true` without touching `hwmon`, DRM performance sysfs files, or NVML.

use serde::Serialize;
#[cfg(any(target_os = "linux", test))]
use std::collections::HashMap;

/// Functional class of a hardware GPU engine queue.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[non_exhaustive]
pub enum GpuEngineKind {
    /// Graphics / 3D rendering engine (`gfx`, `rcs`, `render`, macOS `Renderer`).
    Graphics,
    /// General-purpose compute engine (`compute`, `ccs`).
    Compute,
    /// DMA / blit / copy engine (`dma`, `sdma`, `bcs`, `copy`).
    Copy,
    /// Hardware video decode engine (`dec`, `vcn_dec`, NVML decoder).
    VideoDecode,
    /// Hardware video encode engine (`enc`, `vcn_enc`, NVML encoder).
    VideoEncode,
    /// Combined hardware video codec engine (`vcn`, `vcs`, `video`).
    Video,
    /// Video post-processing / enhancement engine (`vecs`, `video-enhance`, `vpe`).
    VideoEnhance,
    /// Hardware JPEG codec engine (`jpeg`, `vcn_jpeg`).
    Jpeg,
    /// Tile-based deferred rendering tiler stage (macOS `Tiler`).
    Tiler,
    /// Unrecognized vendor-specific engine queue.
    #[default]
    Other,
}

/// Live utilization sample for a single hardware GPU engine.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[non_exhaustive]
pub struct GpuEngineSnapshot {
    /// Short display label for the engine (for example `"GFX"`, `"Compute"`, or `"Media"`).
    pub name: String,
    /// Functional engine class.
    pub kind: GpuEngineKind,
    /// Engine utilization percentage (`0.0..=100.0`).
    pub util_pct: f32,
}

/// Live metrics for one GPU adapter.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[non_exhaustive]
pub struct GpuLiveSnapshot {
    /// Human-readable adapter name or card identifier.
    pub name: String,
    /// OS card identifier (for example `"card0"` on Linux), if applicable.
    pub card_id: Option<String>,
    /// Vendor label (`"AMD"`, `"NVIDIA"`, `"Intel"`, etc.), if detected.
    pub vendor: Option<String>,
    /// `true` when the adapter is runtime-suspended (D3cold) and was intentionally not probed.
    pub suspended: bool,
    /// Core GPU engine utilization percentage (`0..=100`).
    pub util_pct: Option<u32>,
    /// Video memory occupancy percentage (`0..=100`, derived from `vram_used_bytes / vram_total_bytes`).
    pub mem_util_pct: Option<u32>,
    /// Memory controller / bus busy percentage (`0..=100`), when reported by the driver (for example NVML).
    pub mem_bus_util_pct: Option<u32>,
    /// Used dedicated or budgeted video memory in bytes.
    pub vram_used_bytes: Option<u64>,
    /// Total dedicated or budgeted video memory in bytes.
    pub vram_total_bytes: Option<u64>,
    /// GPU temperature in degrees Celsius.
    pub temp_c: Option<f32>,
    /// GPU power draw in watts.
    pub power_watts: Option<f32>,
    /// Current graphics/core clock in MHz.
    pub clock_mhz: Option<u32>,
    /// Current memory clock in MHz.
    pub mem_clock_mhz: Option<u32>,
    /// Current fan speed in RPM (never populated from percentage-only APIs).
    pub fan_rpm: Option<u32>,
    /// Per-engine utilization breakdown when exposed by the OS or driver.
    pub engines: Vec<GpuEngineSnapshot>,
}

/// Computes VRAM occupancy percentage (`0..=100`) from used and total byte counts.
pub(crate) fn compute_vram_util_pct(used: Option<u64>, total: Option<u64>) -> Option<u32> {
    let used = used?;
    let total = total.filter(|&t| t > 0)?;
    Some(
        ((used as f64 / total as f64) * 100.0)
            .clamp(0.0, 100.0)
            .round() as u32,
    )
}

/// Maps a hex PCI vendor ID (`"0x1002"`, `"10de"`, etc.) to a display vendor label.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn classify_pci_vendor(raw: &str) -> Option<&'static str> {
    let normalized = raw.trim().to_ascii_lowercase();
    let id = normalized.strip_prefix("0x").unwrap_or(&normalized);
    match id {
        "1002" => Some("AMD"),
        "10de" => Some("NVIDIA"),
        "8086" => Some("Intel"),
        _ => None,
    }
}

/// Extracts the currently active frequency (in MHz) from Linux `pp_dpm_sclk` / `pp_dpm_mclk`.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_amdgpu_dpm_active_mhz(content: &str) -> Option<u32> {
    for line in content.lines() {
        let trimmed = line.trim();
        if !trimmed.ends_with('*') {
            continue;
        }
        let body = trimmed.trim_end_matches('*').trim();
        let after_colon = body.split_once(':').map(|(_, r)| r.trim()).unwrap_or(body);
        let digits: String = after_colon
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect();
        if let Ok(mhz) = digits.parse::<u32>() {
            return (mhz > 0).then_some(mhz);
        }
    }
    None
}

/// Extracts the current graphics clock (MHz) from Intel `i915` or `xe` sysfs nodes.
///
/// Prefers the first positive frequency reading; if every present node reports `0`
/// (RC6 power-gated idle on a non-suspended Intel iGPU), returns `Some(0)`. Returns `None`
/// when none of the Intel frequency files exist or parse.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn read_intel_drm_clock_mhz(
    card_path: &std::path::Path,
    dev_path: &std::path::Path,
) -> Option<u32> {
    let candidates = [
        card_path.join("gt_act_freq_mhz"),
        card_path.join("gt_cur_freq_mhz"),
        card_path.join("gt/gt0/rps_act_freq_mhz"),
        card_path.join("gt/gt0/rps_cur_freq_mhz"),
        dev_path.join("tile0/gt0/freq0/act_freq"),
        dev_path.join("tile0/gt0/freq0/cur_freq"),
    ];
    let mut saw_zero = false;
    for path in candidates {
        if let Some(mhz) = std::fs::read_to_string(path)
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok())
        {
            if mhz > 0 {
                return Some(mhz);
            }
            saw_zero = true;
        }
    }
    saw_zero.then_some(0)
}

/// Enumerates static hardware engine classes from `/sys/class/drm/<card>/engine/*`.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn read_linux_static_gpu_engines(
    card_path: &std::path::Path,
) -> Vec<(GpuEngineKind, String)> {
    let Ok(entries) = std::fs::read_dir(card_path.join("engine")) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let raw_name = std::fs::read_to_string(path.join("name"))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| entry.file_name().to_string_lossy().into_owned());
        if raw_name.is_empty() {
            continue;
        }
        out.push(classify_drm_engine(&raw_name));
    }
    out.sort();
    out.dedup();
    out
}

/// Derives overall GPU utilization (`0..=100`) as the maximum finite engine percentage.
#[cfg(any(target_os = "linux", target_os = "windows", test))]
pub(crate) fn derive_gpu_util_from_engines(engines: &[GpuEngineSnapshot]) -> Option<u32> {
    engines
        .iter()
        .filter(|e| e.util_pct.is_finite())
        .map(|e| e.util_pct.clamp(0.0, 100.0).round() as u32)
        .max()
}

/// Converts a valid millidegree Celsius integer into degrees Celsius.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn millideg_to_c(raw: i64) -> Option<f32> {
    let c = raw as f32 / 1000.0;
    (c.is_finite() && (-100.0..=200.0).contains(&c)).then_some(c)
}

/// Converts a valid microwatt reading into watts.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn microwatts_to_watts(raw: u64) -> Option<f32> {
    let w = raw as f64 / 1_000_000.0;
    (w.is_finite() && w >= 0.0).then_some(w as f32)
}

/// Builds a [`GpuLiveSnapshot`] for a suspended adapter without touching performance counters.
#[cfg(any(target_os = "linux", test))]
fn suspended_snapshot(card_id: String, name: String, vendor: Option<String>) -> GpuLiveSnapshot {
    GpuLiveSnapshot {
        name,
        card_id: Some(card_id),
        vendor,
        suspended: true,
        ..GpuLiveSnapshot::default()
    }
}

/// Per-client cumulative DRM engine busy times, queue capacities, and memory totals.
#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct DrmClientEngines {
    engines: HashMap<String, u64>,
    capacities: HashMap<String, u32>,
    mem_resident: HashMap<String, u64>,
    mem_shared: HashMap<String, u64>,
}

/// Parsed DRM `fdinfo` metadata, per-engine busy counters, and memory counters for one GPU client fd.
#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct DrmFdinfoGpu {
    client_id: Option<String>,
    pdev: Option<String>,
    driver: Option<String>,
    data: DrmClientEngines,
}

#[cfg(any(target_os = "linux", test))]
fn parse_engine_duration_ns(raw: &str) -> Option<u64> {
    let mut parts = raw.split_ascii_whitespace();
    let num: u64 = parts.next()?.parse().ok()?;
    match parts.next() {
        Some("ns") => Some(num),
        Some("us") => num.checked_mul(1_000),
        Some("ms") => num.checked_mul(1_000_000),
        _ => None,
    }
}

/// Parses a DRM `fdinfo` memory field (e.g. `"273056 KiB"` or `"0"`) into bytes.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_drm_memory_bytes(raw: &str) -> Option<u64> {
    let mut parts = raw.split_ascii_whitespace();
    let num: u64 = parts.next()?.parse().ok()?;
    match parts.next() {
        None | Some("B") => Some(num),
        Some("KiB") => num.checked_mul(1024),
        Some("MiB") => num.checked_mul(1024 * 1024),
        Some("GiB") => num.checked_mul(1024 * 1024 * 1024),
        Some("KB") => num.checked_mul(1_000),
        Some("MB") => num.checked_mul(1_000_000),
        Some("GB") => num.checked_mul(1_000_000_000),
        _ => None,
    }
}

/// Aggregates resident DRM memory across deduplicated clients without double-counting shared buffers.
///
/// Sums private bytes (`resident - shared`) per region plus the maximum shared footprint observed
/// in that region. Prefers dedicated VRAM regions (`local*`, `vram*`) when non-zero; otherwise
/// sums system/stolen memory regions.
#[cfg(any(target_os = "linux", test))]
fn compute_drm_memory_used_bytes(clients: &HashMap<String, DrmClientEngines>) -> Option<u64> {
    let mut by_region: HashMap<&str, (u64, u64)> = HashMap::new();
    for client in clients.values() {
        for (region, &resident) in &client.mem_resident {
            let shared = client.mem_shared.get(region).copied().unwrap_or(0);
            let private = resident.saturating_sub(shared);
            by_region
                .entry(region.as_str())
                .and_modify(|(priv_sum, shared_max)| {
                    *priv_sum = priv_sum.saturating_add(private);
                    *shared_max = (*shared_max).max(shared);
                })
                .or_insert((private, shared));
        }
    }

    let mut dedicated = 0u64;
    let mut system = 0u64;
    for (region, (priv_sum, shared_max)) in by_region {
        let total = priv_sum.saturating_add(shared_max);
        if region.starts_with("local") || region.starts_with("vram") {
            dedicated = dedicated.saturating_add(total);
        } else {
            system = system.saturating_add(total);
        }
    }

    if dedicated > 0 {
        Some(dedicated)
    } else if system > 0 {
        Some(system)
    } else {
        None
    }
}

/// Classifies a Linux DRM `fdinfo` engine name into a canonical [`GpuEngineKind`] and label.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn classify_drm_engine(raw: &str) -> (GpuEngineKind, String) {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();
    let base = lower.trim_end_matches(|c: char| c.is_ascii_digit());
    match base {
        "gfx" | "rcs" | "render" => (GpuEngineKind::Graphics, "GFX".to_string()),
        "compute" | "ccs" => (GpuEngineKind::Compute, "Compute".to_string()),
        "dma" | "sdma" | "bcs" | "copy" => (GpuEngineKind::Copy, "Copy".to_string()),
        "dec" | "vcn_dec" | "uvd_dec" | "dec_" => {
            (GpuEngineKind::VideoDecode, "Decode".to_string())
        }
        "enc" | "vcn_enc" | "vce" | "uvd_enc" | "enc_" => {
            (GpuEngineKind::VideoEncode, "Encode".to_string())
        }
        "vcn" | "vcs" | "video" | "uvd" => (GpuEngineKind::Video, "Media".to_string()),
        "video-enhance" | "video_enhance" | "vecs" | "vpe" => {
            (GpuEngineKind::VideoEnhance, "VPE".to_string())
        }
        "jpeg" | "vcn_jpeg" => (GpuEngineKind::Jpeg, "JPEG".to_string()),
        _ => (GpuEngineKind::Other, trimmed.to_string()),
    }
}

/// Parses GPU engine counters (`drm-engine-*`, excluding `npu`) and memory counters
/// (`drm-resident-*`, `drm-shared-*`) from a Linux DRM `fdinfo` file.
#[cfg(any(target_os = "linux", test))]
fn parse_drm_fdinfo_gpu_engines(content: &str) -> Option<DrmFdinfoGpu> {
    let mut out = DrmFdinfoGpu::default();
    for line in content.lines() {
        let Some((key, val)) = line.split_once(':') else {
            continue;
        };
        let key = key.trim();
        let val = val.trim();
        if val.is_empty() {
            continue;
        }
        match key {
            "drm-driver" => out.driver = Some(val.to_string()),
            "drm-client-id" => out.client_id = Some(val.to_string()),
            "drm-pdev" => out.pdev = Some(val.to_ascii_lowercase()),
            _ if key.starts_with("drm-engine-capacity-") => {
                let engine = &key["drm-engine-capacity-".len()..];
                if !engine.is_empty() && !engine.eq_ignore_ascii_case("npu") {
                    if let Ok(cap) = val.parse::<u32>() {
                        if cap >= 1 {
                            out.data.capacities.insert(engine.to_string(), cap);
                        }
                    }
                }
            }
            _ if key.starts_with("drm-engine-") => {
                let engine = &key["drm-engine-".len()..];
                if !engine.is_empty() && !engine.eq_ignore_ascii_case("npu") {
                    if let Some(ns) = parse_engine_duration_ns(val) {
                        out.data.engines.insert(engine.to_string(), ns);
                    }
                }
            }
            _ if key.starts_with("drm-resident-") => {
                let region = &key["drm-resident-".len()..];
                if !region.is_empty() {
                    if let Some(bytes) = parse_drm_memory_bytes(val) {
                        out.data
                            .mem_resident
                            .insert(region.to_ascii_lowercase(), bytes);
                    }
                }
            }
            _ if key.starts_with("drm-shared-") => {
                let region = &key["drm-shared-".len()..];
                if !region.is_empty() {
                    if let Some(bytes) = parse_drm_memory_bytes(val) {
                        out.data
                            .mem_shared
                            .insert(region.to_ascii_lowercase(), bytes);
                    }
                }
            }
            _ => {}
        }
    }
    (!out.data.engines.is_empty() || !out.data.mem_resident.is_empty()).then_some(out)
}

/// Computes per-engine utilization percentages across clients present in both snapshots.
#[cfg(any(target_os = "linux", test))]
fn compute_drm_engine_deltas(
    prev_clients: &HashMap<String, DrmClientEngines>,
    curr_clients: &HashMap<String, DrmClientEngines>,
    elapsed_secs: f64,
) -> Vec<GpuEngineSnapshot> {
    if !elapsed_secs.is_finite() || elapsed_secs <= 0.0 {
        return Vec::new();
    }
    let mut totals: HashMap<(GpuEngineKind, String), (u64, u32)> = HashMap::new();
    for (client_key, curr) in curr_clients {
        let Some(prev) = prev_clients.get(client_key) else {
            continue;
        };
        for (raw_name, &curr_ns) in &curr.engines {
            let Some(&prev_ns) = prev.engines.get(raw_name) else {
                continue;
            };
            let delta_ns = curr_ns.saturating_sub(prev_ns);
            let cap = curr
                .capacities
                .get(raw_name)
                .copied()
                .or_else(|| prev.capacities.get(raw_name).copied())
                .unwrap_or(1)
                .max(1);
            let key = classify_drm_engine(raw_name);
            totals
                .entry(key)
                .and_modify(|(sum, max_cap)| {
                    *sum = sum.saturating_add(delta_ns);
                    *max_cap = (*max_cap).max(cap);
                })
                .or_insert((delta_ns, cap));
        }
    }

    let elapsed_ns = elapsed_secs * 1_000_000_000.0;
    let mut out: Vec<GpuEngineSnapshot> = totals
        .into_iter()
        .map(|((kind, name), (delta_ns, cap))| {
            let util_pct = ((delta_ns as f64 / (elapsed_ns * f64::from(cap))) * 100.0)
                .clamp(0.0, 100.0) as f32;
            GpuEngineSnapshot {
                name,
                kind,
                util_pct,
            }
        })
        .collect();
    out.sort_by(|a, b| a.kind.cmp(&b.kind).then_with(|| a.name.cmp(&b.name)));
    out
}

/// Merges DRM `fdinfo` engine deltas with hardware sysfs / `gpu_metrics` busy percentages
/// and seeds any statically exposed engine classes not already present at `0.0%`.
#[cfg(any(target_os = "linux", test))]
fn merge_linux_gpu_engines(
    mut engines: Vec<GpuEngineSnapshot>,
    gfx_busy_pct: Option<u32>,
    vcn_busy_pct: Option<u32>,
    jpeg_busy_pct: Option<u32>,
    static_engines: &[(GpuEngineKind, String)],
) -> Vec<GpuEngineSnapshot> {
    if let Some(g) = gfx_busy_pct.filter(|&v| v <= 100) {
        if let Some(existing) = engines
            .iter_mut()
            .find(|e| e.kind == GpuEngineKind::Graphics)
        {
            if existing.util_pct == 0.0 && g > 0 {
                existing.util_pct = g as f32;
            }
        } else {
            engines.push(GpuEngineSnapshot {
                name: "GFX".to_string(),
                kind: GpuEngineKind::Graphics,
                util_pct: g as f32,
            });
        }
    }
    if let Some(v) = vcn_busy_pct.filter(|&v| v <= 100) {
        let has_split_codec = engines.iter().any(|e| {
            matches!(
                e.kind,
                GpuEngineKind::VideoDecode | GpuEngineKind::VideoEncode
            )
        });
        if let Some(existing) = engines.iter_mut().find(|e| e.kind == GpuEngineKind::Video) {
            if existing.util_pct < v as f32 {
                existing.util_pct = v as f32;
            }
        } else if !has_split_codec {
            engines.push(GpuEngineSnapshot {
                name: "Media".to_string(),
                kind: GpuEngineKind::Video,
                util_pct: v as f32,
            });
        }
    }
    if let Some(j) = jpeg_busy_pct.filter(|&v| v <= 100) {
        if !engines.iter().any(|e| e.kind == GpuEngineKind::Jpeg) {
            engines.push(GpuEngineSnapshot {
                name: "JPEG".to_string(),
                kind: GpuEngineKind::Jpeg,
                util_pct: j as f32,
            });
        }
    }
    for (kind, name) in static_engines {
        if !engines.iter().any(|e| e.kind == *kind && e.name == *name) {
            engines.push(GpuEngineSnapshot {
                name: name.clone(),
                kind: *kind,
                util_pct: 0.0,
            });
        }
    }
    engines.sort_by(|a, b| a.kind.cmp(&b.kind).then_with(|| a.name.cmp(&b.name)));
    engines
}

/// Builds sorted NVML per-engine samples from core, encoder, and decoder percentages.
#[cfg(any(target_os = "linux", target_os = "windows", test))]
fn build_nvml_gpu_engines(
    util_pct: Option<u32>,
    enc_pct: Option<u32>,
    dec_pct: Option<u32>,
) -> Vec<GpuEngineSnapshot> {
    let mut out = Vec::new();
    if let Some(v) = util_pct.filter(|&v| v <= 100) {
        out.push(GpuEngineSnapshot {
            name: "GFX".to_string(),
            kind: GpuEngineKind::Graphics,
            util_pct: v as f32,
        });
    }
    if let Some(v) = dec_pct.filter(|&v| v <= 100) {
        out.push(GpuEngineSnapshot {
            name: "Decode".to_string(),
            kind: GpuEngineKind::VideoDecode,
            util_pct: v as f32,
        });
    }
    if let Some(v) = enc_pct.filter(|&v| v <= 100) {
        out.push(GpuEngineSnapshot {
            name: "Encode".to_string(),
            kind: GpuEngineKind::VideoEncode,
            util_pct: v as f32,
        });
    }
    out.sort_by(|a, b| a.kind.cmp(&b.kind).then_with(|| a.name.cmp(&b.name)));
    out
}

/// Overlays richer NVML metrics onto a Windows D3DKMT snapshot for the same NVIDIA GPU.
#[cfg(any(target_os = "windows", test))]
fn merge_windows_nvml_into_d3dkmt(d3d: &mut GpuLiveSnapshot, nvml: GpuLiveSnapshot) {
    if !nvml.name.trim().is_empty() {
        d3d.name = nvml.name;
    }
    d3d.vendor = Some("NVIDIA".to_string());
    d3d.util_pct = nvml.util_pct.or(d3d.util_pct);
    d3d.mem_bus_util_pct = nvml.mem_bus_util_pct.or(d3d.mem_bus_util_pct);
    d3d.vram_used_bytes = nvml.vram_used_bytes.or(d3d.vram_used_bytes);
    d3d.vram_total_bytes = nvml.vram_total_bytes.or(d3d.vram_total_bytes);
    d3d.mem_util_pct = compute_vram_util_pct(d3d.vram_used_bytes, d3d.vram_total_bytes);
    d3d.temp_c = nvml.temp_c.or(d3d.temp_c);
    d3d.power_watts = nvml.power_watts.or(d3d.power_watts);
    d3d.clock_mhz = nvml.clock_mhz.or(d3d.clock_mhz);
    d3d.mem_clock_mhz = nvml.mem_clock_mhz.or(d3d.mem_clock_mhz);
    d3d.fan_rpm = d3d.fan_rpm.or(nvml.fan_rpm);
    if d3d.engines.is_empty() {
        d3d.engines = nvml.engines;
    } else {
        for eng in nvml.engines {
            if !d3d.engines.iter().any(|e| e.kind == eng.kind) {
                d3d.engines.push(eng);
            }
        }
        d3d.engines
            .sort_by(|a, b| a.kind.cmp(&b.kind).then_with(|| a.name.cmp(&b.name)));
    }
}

/// Builds sorted macOS `IOAccelerator` per-engine samples from Renderer and Tiler percentages.
#[cfg(any(target_os = "macos", test))]
fn build_macos_gpu_engines(
    renderer_pct: Option<u32>,
    tiler_pct: Option<u32>,
) -> Vec<GpuEngineSnapshot> {
    let mut out = Vec::new();
    if let Some(v) = renderer_pct.filter(|&v| v <= 100) {
        out.push(GpuEngineSnapshot {
            name: "Renderer".to_string(),
            kind: GpuEngineKind::Graphics,
            util_pct: v as f32,
        });
    }
    if let Some(v) = tiler_pct.filter(|&v| v <= 100) {
        out.push(GpuEngineSnapshot {
            name: "Tiler".to_string(),
            kind: GpuEngineKind::Tiler,
            util_pct: v as f32,
        });
    }
    out.sort_by(|a, b| a.kind.cmp(&b.kind).then_with(|| a.name.cmp(&b.name)));
    out
}

#[cfg(target_os = "linux")]
type DrmFdinfoMap = HashMap<String, HashMap<String, DrmClientEngines>>;

#[cfg(target_os = "linux")]
fn scan_linux_drm_fdinfo() -> DrmFdinfoMap {
    use std::fs;
    let mut by_device: DrmFdinfoMap = HashMap::new();
    let Ok(proc_entries) = fs::read_dir("/proc") else {
        return by_device;
    };
    for proc_entry in proc_entries.flatten() {
        let pid_name = proc_entry.file_name();
        let Some(pid_str) = pid_name.to_str() else {
            continue;
        };
        if pid_str.is_empty() || !pid_str.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(fds) = fs::read_dir(proc_entry.path().join("fd")) else {
            continue;
        };
        for fd_entry in fds.flatten() {
            let Ok(target) = fs::read_link(fd_entry.path()) else {
                continue;
            };
            if !target.to_string_lossy().starts_with("/dev/dri/") {
                continue;
            }
            let fdinfo_path = proc_entry.path().join("fdinfo").join(fd_entry.file_name());
            let Ok(content) = fs::read_to_string(fdinfo_path) else {
                continue;
            };
            let Some(parsed) = parse_drm_fdinfo_gpu_engines(&content) else {
                continue;
            };
            let Some(dev_key) = parsed.pdev else {
                continue;
            };
            let cid = parsed.client_id.unwrap_or_else(|| "0".to_string());
            let client_key = format!("{pid_str}:{cid}");
            let entry = by_device
                .entry(dev_key)
                .or_default()
                .entry(client_key)
                .or_default();
            for (eng, ns) in parsed.data.engines {
                entry
                    .engines
                    .entry(eng)
                    .and_modify(|cur| *cur = (*cur).max(ns))
                    .or_insert(ns);
            }
            for (eng, cap) in parsed.data.capacities {
                entry
                    .capacities
                    .entry(eng)
                    .and_modify(|cur| *cur = (*cur).max(cap))
                    .or_insert(cap);
            }
            for (region, bytes) in parsed.data.mem_resident {
                entry
                    .mem_resident
                    .entry(region)
                    .and_modify(|cur| *cur = (*cur).max(bytes))
                    .or_insert(bytes);
            }
            for (region, bytes) in parsed.data.mem_shared {
                entry
                    .mem_shared
                    .entry(region)
                    .and_modify(|cur| *cur = (*cur).max(bytes))
                    .or_insert(bytes);
            }
        }
    }
    by_device
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
type FnGetCodecUtil =
    unsafe extern "C" fn(*mut std::ffi::c_void, *mut u32, *mut u32) -> std::ffi::c_int;

#[cfg(any(target_os = "linux", target_os = "windows"))]
struct ExtendedNvml {
    // Field order matters: `session` owns `_shutdown` before `lib`, so dropping
    // `ExtendedNvml` calls `nvmlShutdown()` before closing the shared library.
    session: crate::gpu_usage::nvml::NvmlSession,
    #[cfg(target_os = "linux")]
    get_by_pci: Option<crate::gpu_usage::nvml::FnGetHandleByPciBusId>,
    #[cfg(target_os = "windows")]
    get_count: Option<crate::gpu_usage::nvml::FnGetCount>,
    #[cfg(target_os = "windows")]
    get_by_index: Option<crate::gpu_usage::nvml::FnGetHandleByIndex>,
    #[cfg(target_os = "windows")]
    get_pci_info: Option<crate::gpu_usage::nvml::FnGetPciInfo>,
    get_temp: Option<unsafe extern "C" fn(*mut std::ffi::c_void, u32, *mut u32) -> std::ffi::c_int>,
    get_power: Option<unsafe extern "C" fn(*mut std::ffi::c_void, *mut u32) -> std::ffi::c_int>,
    get_clock:
        Option<unsafe extern "C" fn(*mut std::ffi::c_void, u32, *mut u32) -> std::ffi::c_int>,
    get_encoder_util: Option<FnGetCodecUtil>,
    get_decoder_util: Option<FnGetCodecUtil>,
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
impl ExtendedNvml {
    fn open(soname: &std::ffi::CStr) -> Option<Self> {
        use crate::gpu_api::dl;

        let session = crate::gpu_usage::nvml::open_session(soname)?;
        let lib = session.lib.0;
        let get_temp = dl::sym(lib, c"nvmlDeviceGetTemperature").map(|p| {
            // SAFETY: NVML C ABI `nvmlDeviceGetTemperature(dev, sensor_type, *mut temp_c)`.
            unsafe { std::mem::transmute(p) }
        });
        let get_power = dl::sym(lib, c"nvmlDeviceGetPowerUsage").map(|p| {
            // SAFETY: NVML C ABI `nvmlDeviceGetPowerUsage(dev, *mut milliwatts)`.
            unsafe { std::mem::transmute(p) }
        });
        let get_clock = dl::sym(lib, c"nvmlDeviceGetClockInfo").map(|p| {
            // SAFETY: NVML C ABI `nvmlDeviceGetClockInfo(dev, clock_type, *mut mhz)`.
            unsafe { std::mem::transmute(p) }
        });
        let get_encoder_util = dl::sym(lib, c"nvmlDeviceGetEncoderUtilization").map(|p| {
            // SAFETY: NVML C ABI `nvmlDeviceGetEncoderUtilization(dev, *mut util, *mut period_us)`.
            unsafe { std::mem::transmute(p) }
        });
        let get_decoder_util = dl::sym(lib, c"nvmlDeviceGetDecoderUtilization").map(|p| {
            // SAFETY: NVML C ABI `nvmlDeviceGetDecoderUtilization(dev, *mut util, *mut period_us)`.
            unsafe { std::mem::transmute(p) }
        });

        Some(Self {
            #[cfg(target_os = "linux")]
            get_by_pci: dl::sym(lib, c"nvmlDeviceGetHandleByPciBusId_v2").map(|p| {
                // SAFETY: NVML C ABI signature resolved from `libnvidia-ml.so.1`.
                unsafe { std::mem::transmute(p) }
            }),
            #[cfg(target_os = "windows")]
            get_count: dl::sym(lib, c"nvmlDeviceGetCount_v2").map(|p| {
                // SAFETY: NVML C ABI signature resolved from System32 `nvml.dll`.
                unsafe { std::mem::transmute(p) }
            }),
            #[cfg(target_os = "windows")]
            get_by_index: dl::sym(lib, c"nvmlDeviceGetHandleByIndex_v2").map(|p| {
                // SAFETY: NVML C ABI signature resolved from System32 `nvml.dll`.
                unsafe { std::mem::transmute(p) }
            }),
            #[cfg(target_os = "windows")]
            get_pci_info: dl::sym(lib, c"nvmlDeviceGetPciInfo_v3").map(|p| {
                // SAFETY: NVML C ABI signature resolved from System32 `nvml.dll`.
                unsafe { std::mem::transmute(p) }
            }),
            session,
            get_temp,
            get_power,
            get_clock,
            get_encoder_util,
            get_decoder_util,
        })
    }

    fn query_live(
        &self,
        dev: *mut std::ffi::c_void,
        card_id: Option<String>,
        fallback_name: &str,
    ) -> Option<GpuLiveSnapshot> {
        const NVML_TEMPERATURE_GPU: u32 = 0;
        const NVML_CLOCK_GRAPHICS: u32 = 0;
        const NVML_CLOCK_MEM: u32 = 2;

        let mut util = crate::gpu_usage::NvmlUtilization::default();
        // SAFETY: `dev` is a valid NVML device handle and `util` matches `nvmlUtilization_t`.
        let (util_pct, mem_bus_util_pct) =
            if unsafe { (self.session.get_util)(dev, &mut util) } == 0 {
                (
                    (util.gpu <= 100).then_some(util.gpu),
                    (util.memory <= 100).then_some(util.memory),
                )
            } else {
                (None, None)
            };

        let mut mem = crate::gpu_usage::NvmlMemory::default();
        // SAFETY: `dev` is a valid NVML device handle and `mem` matches `nvmlMemory_t` (`v1`).
        let (vram_used_bytes, vram_total_bytes) =
            if unsafe { (self.session.get_mem)(dev, &mut mem) } == 0 {
                (Some(mem.used), (mem.total > 0).then_some(mem.total))
            } else {
                (None, None)
            };

        let temp_c = self.get_temp.and_then(|f| {
            let mut raw = 0u32;
            // SAFETY: `dev` is valid and `raw` is a writable `u32`.
            (unsafe { f(dev, NVML_TEMPERATURE_GPU, &mut raw) } == 0 && raw <= 200)
                .then_some(raw as f32)
        });
        let power_watts = self.get_power.and_then(|f| {
            let mut mw = 0u32;
            // SAFETY: `dev` is valid and `mw` is a writable `u32` (milliwatts).
            (unsafe { f(dev, &mut mw) } == 0).then_some(mw as f32 / 1000.0)
        });
        let clock_mhz = self.get_clock.and_then(|f| {
            let mut mhz = 0u32;
            // SAFETY: `dev` is valid and `mhz` is a writable `u32`.
            (unsafe { f(dev, NVML_CLOCK_GRAPHICS, &mut mhz) } == 0 && mhz > 0).then_some(mhz)
        });
        let mem_clock_mhz = self.get_clock.and_then(|f| {
            let mut mhz = 0u32;
            // SAFETY: `dev` is valid and `mhz` is a writable `u32`.
            (unsafe { f(dev, NVML_CLOCK_MEM, &mut mhz) } == 0 && mhz > 0).then_some(mhz)
        });
        let enc_pct = self.get_encoder_util.and_then(|f| {
            let (mut util, mut period_us) = (0u32, 0u32);
            // SAFETY: `dev` is valid and `util`/`period_us` are writable `u32` out-parameters.
            (unsafe { f(dev, &mut util, &mut period_us) } == 0 && util <= 100).then_some(util)
        });
        let dec_pct = self.get_decoder_util.and_then(|f| {
            let (mut util, mut period_us) = (0u32, 0u32);
            // SAFETY: `dev` is valid and `util`/`period_us` are writable `u32` out-parameters.
            (unsafe { f(dev, &mut util, &mut period_us) } == 0 && util <= 100).then_some(util)
        });

        if util_pct.is_none()
            && mem_bus_util_pct.is_none()
            && vram_used_bytes.is_none()
            && temp_c.is_none()
            && power_watts.is_none()
            && clock_mhz.is_none()
            && mem_clock_mhz.is_none()
            && enc_pct.is_none()
            && dec_pct.is_none()
        {
            return None;
        }

        let name = self
            .session
            .get_name
            .and_then(|get_name| {
                let mut buf = [0 as std::ffi::c_char; 96];
                // SAFETY: `buf` is a writable 96-byte NUL-terminated output buffer.
                if unsafe { get_name(dev, buf.as_mut_ptr(), buf.len() as std::ffi::c_uint) } == 0 {
                    // SAFETY: NVML writes a NUL-terminated string on success.
                    let s = unsafe { std::ffi::CStr::from_ptr(buf.as_ptr()) }
                        .to_string_lossy()
                        .trim()
                        .to_string();
                    (!s.is_empty()).then_some(s)
                } else {
                    None
                }
            })
            .unwrap_or_else(|| fallback_name.to_string());

        let mem_util_pct = compute_vram_util_pct(vram_used_bytes, vram_total_bytes);
        let engines = build_nvml_gpu_engines(util_pct, enc_pct, dec_pct);

        // `nvmlDeviceGetFanSpeed` reports percentage (0..=100), not RPM; leave `fan_rpm` as `None`
        // so callers never misinterpret a percentage as revolutions per minute.
        Some(GpuLiveSnapshot {
            name,
            card_id,
            vendor: Some("NVIDIA".to_string()),
            suspended: false,
            util_pct,
            mem_util_pct,
            mem_bus_util_pct,
            vram_used_bytes,
            vram_total_bytes,
            temp_c,
            power_watts,
            clock_mhz,
            mem_clock_mhz,
            fan_rpm: None,
            engines,
        })
    }
}

/// Stateful GPU live-telemetry collector caching device names, `fdinfo` baselines, and NVML.
pub(crate) struct GpuCollector {
    #[cfg(target_os = "linux")]
    device_cache: HashMap<std::path::PathBuf, (Option<String>, String)>,
    #[cfg(target_os = "linux")]
    prev_fdinfo: HashMap<String, (std::time::Instant, HashMap<String, DrmClientEngines>)>,
    #[cfg(target_os = "windows")]
    d3dkmt: Option<crate::win_d3dkmt::D3dkmtGpuSampler>,
    #[cfg(target_os = "windows")]
    d3dkmt_attempted: bool,
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    nvml: Option<ExtendedNvml>,
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    nvml_attempted: bool,
    #[cfg(target_os = "macos")]
    gpu_clock: Option<crate::macos_ffi::MacGpuClockSampler>,
}

impl GpuCollector {
    pub(crate) fn new() -> Self {
        Self {
            #[cfg(target_os = "linux")]
            device_cache: HashMap::new(),
            #[cfg(target_os = "linux")]
            prev_fdinfo: HashMap::new(),
            #[cfg(target_os = "windows")]
            d3dkmt: None,
            #[cfg(target_os = "windows")]
            d3dkmt_attempted: false,
            #[cfg(any(target_os = "linux", target_os = "windows"))]
            nvml: None,
            #[cfg(any(target_os = "linux", target_os = "windows"))]
            nvml_attempted: false,
            #[cfg(target_os = "macos")]
            gpu_clock: crate::macos_ffi::MacGpuClockSampler::open(),
        }
    }

    pub(crate) fn sample(&mut self) -> Vec<GpuLiveSnapshot> {
        #[cfg(target_os = "linux")]
        {
            self.sample_linux()
        }
        #[cfg(target_os = "macos")]
        {
            self.sample_macos()
        }
        #[cfg(target_os = "windows")]
        {
            self.sample_windows()
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        {
            Vec::new()
        }
    }

    #[cfg(target_os = "windows")]
    fn ensure_d3dkmt(&mut self) -> Option<&mut crate::win_d3dkmt::D3dkmtGpuSampler> {
        if !self.d3dkmt_attempted {
            self.d3dkmt_attempted = true;
            self.d3dkmt = crate::win_d3dkmt::D3dkmtGpuSampler::open();
        }
        self.d3dkmt.as_mut()
    }

    #[cfg(any(target_os = "linux", target_os = "windows"))]
    fn ensure_nvml(&mut self, soname: &std::ffi::CStr) -> Option<&ExtendedNvml> {
        if !self.nvml_attempted {
            self.nvml_attempted = true;
            self.nvml = ExtendedNvml::open(soname);
        }
        self.nvml.as_ref()
    }

    #[cfg(target_os = "linux")]
    fn cached_vendor_and_name(
        &mut self,
        card_name: &str,
        dev_path: &std::path::Path,
        canonical_dev: &std::path::Path,
    ) -> (Option<String>, String) {
        if let Some(cached) = self.device_cache.get(canonical_dev) {
            return cached.clone();
        }
        let vendor = std::fs::read_to_string(dev_path.join("vendor"))
            .ok()
            .and_then(|raw| classify_pci_vendor(&raw).map(str::to_string));
        let slot = canonical_dev.file_name().and_then(|s| s.to_str());
        let name = slot
            .and_then(|s| std::fs::read_to_string(format!("/run/udev/data/+pci:{s}")).ok())
            .and_then(|udev| crate::gpu::parse_udev_pci_model(&udev))
            .unwrap_or_else(|| card_name.to_string());
        let entry = (vendor, name);
        self.device_cache
            .insert(canonical_dev.to_path_buf(), entry.clone());
        entry
    }

    #[cfg(target_os = "linux")]
    fn sample_linux(&mut self) -> Vec<GpuLiveSnapshot> {
        use std::collections::HashSet;

        let Ok(drm_dir) = std::fs::read_dir("/sys/class/drm") else {
            return Vec::new();
        };
        let mut cards: Vec<(String, std::path::PathBuf)> = drm_dir
            .flatten()
            .filter_map(|e| {
                let name = e.file_name().into_string().ok()?;
                crate::gpu_usage::is_drm_card_dir(&name).then(|| (name, e.path()))
            })
            .collect();
        cards.sort_by(|a, b| a.0.cmp(&b.0));

        let mut seen = HashSet::new();
        let mut out = Vec::new();
        let mut active_nvidia = Vec::new();
        let mut active_non_nvidia = Vec::new();

        for (card_name, card_path) in cards {
            let dev_path = card_path.join("device");
            let canonical_dev =
                std::fs::canonicalize(&dev_path).unwrap_or_else(|_| dev_path.clone());
            if !seen.insert(canonical_dev.clone()) {
                continue;
            }
            let (vendor, name) = self.cached_vendor_and_name(&card_name, &dev_path, &canonical_dev);

            // Check D3cold / runtime suspend BEFORE touching hwmon, DRM clocks, fdinfo, or NVML.
            let runtime_status =
                std::fs::read_to_string(dev_path.join("power/runtime_status")).ok();
            if crate::gpu_usage::is_runtime_suspended(runtime_status.as_deref()) {
                out.push(suspended_snapshot(card_name, name, vendor));
                continue;
            }

            let slot = canonical_dev
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or_default()
                .to_ascii_lowercase();
            if vendor.as_deref() == Some("NVIDIA") {
                active_nvidia.push((card_name, name, dev_path, slot));
                continue;
            }

            active_non_nvidia.push((card_name, name, vendor, card_path, dev_path, slot));
        }

        if !active_non_nvidia.is_empty() {
            let now = std::time::Instant::now();
            let curr_fdinfo = scan_linux_drm_fdinfo();
            for (card_name, name, vendor, card_path, dev_path, slot) in active_non_nvidia {
                let (fdinfo_engines, fdinfo_mem_bytes) =
                    if let Some(curr_clients) = curr_fdinfo.get(&slot) {
                        let engines =
                            if let Some((prev_at, prev_clients)) = self.prev_fdinfo.get(&slot) {
                                let elapsed = now.saturating_duration_since(*prev_at).as_secs_f64();
                                compute_drm_engine_deltas(prev_clients, curr_clients, elapsed)
                            } else {
                                Vec::new()
                            };
                        let mem = compute_drm_memory_used_bytes(curr_clients);
                        self.prev_fdinfo
                            .insert(slot.clone(), (now, curr_clients.clone()));
                        (engines, mem)
                    } else {
                        (Vec::new(), None)
                    };
                out.push(read_linux_sysfs_gpu(
                    card_name,
                    name,
                    vendor,
                    &card_path,
                    &dev_path,
                    fdinfo_engines,
                    fdinfo_mem_bytes,
                ));
            }
        }

        if !active_nvidia.is_empty() {
            let has_nvml = self.ensure_nvml(c"libnvidia-ml.so.1").is_some();
            for (card_name, name, dev_path, slot) in active_nvidia {
                let mut queried = None;
                if has_nvml {
                    if let Some(nvml) = self.nvml.as_ref() {
                        if let (Some(get_by_pci), Ok(slot_cstr)) =
                            (nvml.get_by_pci, std::ffi::CString::new(slot.as_str()))
                        {
                            let mut dev: *mut std::ffi::c_void = std::ptr::null_mut();
                            // SAFETY: `slot_cstr` is NUL-terminated and `dev` is writable.
                            if unsafe { get_by_pci(slot_cstr.as_ptr(), &mut dev) } == 0
                                && !dev.is_null()
                            {
                                queried = nvml.query_live(dev, Some(card_name.clone()), &name);
                            }
                        }
                    }
                }
                if let Some(snap) = queried {
                    out.push(snap);
                } else {
                    let card_path = std::path::PathBuf::from("/sys/class/drm").join(&card_name);
                    out.push(read_linux_sysfs_gpu(
                        card_name,
                        name,
                        Some("NVIDIA".to_string()),
                        &card_path,
                        &dev_path,
                        Vec::new(),
                        None,
                    ));
                }
            }
        }

        out.sort_by(|a, b| a.card_id.cmp(&b.card_id).then_with(|| a.name.cmp(&b.name)));
        out
    }

    #[cfg(target_os = "windows")]
    fn sample_windows(&mut self) -> Vec<GpuLiveSnapshot> {
        let d3d = self.ensure_d3dkmt().map(|s| s.sample()).unwrap_or_default();
        if !d3d.is_empty() {
            let has_nvidia = d3d
                .iter()
                .any(|d| d.vendor_id == crate::win_d3dkmt::PCI_VENDOR_NVIDIA);
            let targets: Vec<(u32, Option<(u32, u32)>)> =
                d3d.iter().map(|d| (d.vendor_id, d.pci_bus_dev)).collect();
            let mut out: Vec<GpuLiveSnapshot> = d3d
                .into_iter()
                .enumerate()
                .map(|(idx, d)| {
                    let vendor = crate::win_d3dkmt::classify_d3dkmt_vendor(d.vendor_id)
                        .or_else(|| infer_gpu_vendor_from_name(&d.name))
                        .map(str::to_string);
                    let util_pct = derive_gpu_util_from_engines(&d.engines);
                    let mem_util_pct = compute_vram_util_pct(d.vram_used_bytes, d.vram_total_bytes);
                    GpuLiveSnapshot {
                        name: d.name,
                        card_id: Some(format!("gpu{idx}")),
                        vendor,
                        suspended: false,
                        util_pct,
                        mem_util_pct,
                        mem_bus_util_pct: None,
                        vram_used_bytes: d.vram_used_bytes,
                        vram_total_bytes: d.vram_total_bytes,
                        temp_c: d.temp_c,
                        // `D3DKMT_ADAPTER_PERFDATA.Power` is % of TDP, not watts.
                        power_watts: None,
                        clock_mhz: d.clock_mhz,
                        mem_clock_mhz: d.mem_clock_mhz,
                        fan_rpm: d.fan_rpm,
                        engines: d.engines,
                    }
                })
                .collect();

            if has_nvidia {
                if let Some(nvml) = self.ensure_nvml(c"nvml.dll") {
                    if let (Some(get_count), Some(get_by_index)) =
                        (nvml.get_count, nvml.get_by_index)
                    {
                        let mut count: std::ffi::c_uint = 0;
                        // SAFETY: `count` is a valid writable `c_uint` out-parameter.
                        if unsafe { get_count(&mut count) } == 0 && count > 0 {
                            let mut matched = vec![false; out.len()];
                            for idx in 0..count.min(16) {
                                let mut dev: *mut std::ffi::c_void = std::ptr::null_mut();
                                // SAFETY: `dev` receives an opaque NVML device handle for `idx`.
                                if unsafe { get_by_index(idx, &mut dev) } == 0 && !dev.is_null() {
                                    let pci = crate::gpu_usage::nvml::query_pci_bus_dev(
                                        nvml.get_pci_info,
                                        dev,
                                    );
                                    let Some(target_idx) = crate::gpu_usage::match_nvml_target_idx(
                                        &targets, &matched, pci,
                                    ) else {
                                        continue;
                                    };
                                    let fallback = out[target_idx].name.clone();
                                    let card_id = out[target_idx].card_id.clone();
                                    if let Some(snap) = nvml.query_live(dev, card_id, &fallback) {
                                        matched[target_idx] = true;
                                        merge_windows_nvml_into_d3dkmt(&mut out[target_idx], snap);
                                    }
                                }
                            }
                        }
                    }
                }
            }
            return out;
        }

        let Some(nvml) = self.ensure_nvml(c"nvml.dll") else {
            return Vec::new();
        };
        let (Some(get_count), Some(get_by_index)) = (nvml.get_count, nvml.get_by_index) else {
            return Vec::new();
        };
        let mut count: std::ffi::c_uint = 0;
        // SAFETY: `count` is a valid writable `c_uint` out-parameter.
        if unsafe { get_count(&mut count) } != 0 || count == 0 {
            return Vec::new();
        }
        let mut out = Vec::new();
        for idx in 0..count.min(16) {
            let mut dev: *mut std::ffi::c_void = std::ptr::null_mut();
            // SAFETY: `dev` receives an opaque NVML device handle for `idx`.
            if unsafe { get_by_index(idx, &mut dev) } == 0 && !dev.is_null() {
                let fallback = format!("NVIDIA GPU {idx}");
                if let Some(snap) = nvml.query_live(dev, Some(format!("gpu{idx}")), &fallback) {
                    out.push(snap);
                }
            }
        }
        out
    }
}

#[cfg(target_os = "linux")]
fn read_linux_sysfs_gpu(
    card_name: String,
    name: String,
    vendor: Option<String>,
    card_path: &std::path::Path,
    dev_path: &std::path::Path,
    fdinfo_engines: Vec<GpuEngineSnapshot>,
    fdinfo_mem_bytes: Option<u64>,
) -> GpuLiveSnapshot {
    let read_u32 =
        |p: std::path::PathBuf| std::fs::read_to_string(p).ok()?.trim().parse::<u32>().ok();
    let read_u64 =
        |p: std::path::PathBuf| std::fs::read_to_string(p).ok()?.trim().parse::<u64>().ok();
    let read_i64 =
        |p: std::path::PathBuf| std::fs::read_to_string(p).ok()?.trim().parse::<i64>().ok();

    let metrics_v3 = std::fs::read(dev_path.join("gpu_metrics"))
        .ok()
        .and_then(|bytes| crate::gpu_usage::parse_amdgpu_metrics_v3(&bytes));
    let sysfs_util_pct = read_u32(dev_path.join("gpu_busy_percent"))
        .filter(|&u| u <= 100)
        .or_else(|| metrics_v3.as_ref().and_then(|m| m.average_gfx_activity));
    // Derive overall utilization from real fdinfo deltas before seeding idle static engines
    // so tick-1 / unreadable-client probes remain `None` instead of reporting a synthetic 0%.
    let util_pct = sysfs_util_pct.or_else(|| derive_gpu_util_from_engines(&fdinfo_engines));
    let vcn_busy_pct = read_u32(dev_path.join("vcn_busy_percent"))
        .filter(|&u| u <= 100)
        .or_else(|| metrics_v3.as_ref().and_then(|m| m.average_vcn_activity));
    let jpeg_busy_pct = read_u32(dev_path.join("jpeg_busy_percent")).filter(|&u| u <= 100);
    let static_engines = read_linux_static_gpu_engines(card_path);
    let engines = merge_linux_gpu_engines(
        fdinfo_engines,
        sysfs_util_pct,
        vcn_busy_pct,
        jpeg_busy_pct,
        &static_engines,
    );

    let vram_used_bytes = read_u64(dev_path.join("mem_info_vram_used")).or(fdinfo_mem_bytes);
    let vram_total_bytes = read_u64(dev_path.join("mem_info_vram_total")).filter(|&t| t > 0);
    let mem_util_pct = compute_vram_util_pct(vram_used_bytes, vram_total_bytes);

    let hwmon_dir = std::fs::read_dir(dev_path.join("hwmon"))
        .ok()
        .and_then(|mut it| {
            it.find_map(|e| {
                let entry = e.ok()?;
                entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with("hwmon")
                    .then(|| entry.path())
            })
        });

    let (temp_c, power_watts, fan_rpm) = if let Some(hwmon) = hwmon_dir {
        let temp_c = read_i64(hwmon.join("temp1_input")).and_then(millideg_to_c);
        let power_watts = read_u64(hwmon.join("power1_average"))
            .or_else(|| read_u64(hwmon.join("power1_input")))
            .and_then(microwatts_to_watts);
        let fan_rpm = read_u32(hwmon.join("fan1_input"));
        (temp_c, power_watts, fan_rpm)
    } else {
        (None, None, None)
    };

    let clock_mhz = std::fs::read_to_string(dev_path.join("pp_dpm_sclk"))
        .ok()
        .and_then(|c| parse_amdgpu_dpm_active_mhz(&c))
        .or_else(|| read_intel_drm_clock_mhz(card_path, dev_path));
    let mem_clock_mhz = std::fs::read_to_string(dev_path.join("pp_dpm_mclk"))
        .ok()
        .and_then(|c| parse_amdgpu_dpm_active_mhz(&c));

    GpuLiveSnapshot {
        name,
        card_id: Some(card_name),
        vendor,
        suspended: false,
        util_pct,
        mem_util_pct,
        mem_bus_util_pct: None,
        vram_used_bytes,
        vram_total_bytes,
        temp_c,
        power_watts,
        clock_mhz,
        mem_clock_mhz,
        fan_rpm,
        engines,
    }
}

#[cfg(any(target_os = "macos", target_os = "windows", test))]
pub(crate) fn infer_gpu_vendor_from_name(name: &str) -> Option<&'static str> {
    let lower = name.to_ascii_lowercase();
    if lower.contains("apple") {
        Some("Apple")
    } else if lower.contains("amd") || lower.contains("radeon") {
        Some("AMD")
    } else if lower.contains("nvidia") || lower.contains("geforce") || lower.contains("quadro") {
        Some("NVIDIA")
    } else if lower.contains("intel") {
        Some("Intel")
    } else if lower.contains("qualcomm") || lower.contains("adreno") {
        Some("Qualcomm")
    } else {
        None
    }
}

#[cfg(target_os = "macos")]
impl GpuCollector {
    fn sample_macos(&mut self) -> Vec<GpuLiveSnapshot> {
        let apple_clock_mhz = self.gpu_clock.as_mut().and_then(|s| s.sample_gpu_mhz());
        crate::macos_ffi::detect_gpu_usage()
            .into_iter()
            .map(|entry| {
                let mem_util_pct =
                    compute_vram_util_pct(entry.vram_used_bytes, entry.vram_total_bytes);
                let name = entry.name.unwrap_or_else(|| "GPU".to_string());
                let vendor = infer_gpu_vendor_from_name(&name).map(str::to_string);
                let clock_mhz = if vendor.as_deref() == Some("Apple") {
                    apple_clock_mhz
                } else {
                    None
                };
                GpuLiveSnapshot {
                    name,
                    card_id: None,
                    vendor,
                    suspended: false,
                    util_pct: entry.util_pct.filter(|&u| u <= 100),
                    mem_util_pct,
                    vram_used_bytes: entry.vram_used_bytes,
                    vram_total_bytes: entry.vram_total_bytes,
                    clock_mhz,
                    engines: build_macos_gpu_engines(entry.renderer_util_pct, entry.tiler_util_pct),
                    ..GpuLiveSnapshot::default()
                }
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_amdgpu_dpm_active_mhz_reads_starred_level() {
        let fixture = "\
0: 600Mhz
1: 1850Mhz *
2: 2900Mhz
";
        assert_eq!(parse_amdgpu_dpm_active_mhz(fixture), Some(1850));
        assert_eq!(parse_amdgpu_dpm_active_mhz("0: 0Mhz *\n"), None);
        assert_eq!(parse_amdgpu_dpm_active_mhz("0: 600Mhz\n"), None);
    }

    #[test]
    fn vendor_and_unit_conversions_validate_bounds() {
        assert_eq!(classify_pci_vendor("0x1002\n"), Some("AMD"));
        assert_eq!(classify_pci_vendor("0x10DE"), Some("NVIDIA"));
        assert_eq!(classify_pci_vendor("8086"), Some("Intel"));
        assert_eq!(classify_pci_vendor("0x1234"), None);

        assert_eq!(millideg_to_c(54_250), Some(54.25));
        assert_eq!(millideg_to_c(250_000), None);
        assert_eq!(millideg_to_c(-120_000), None);

        assert_eq!(microwatts_to_watts(12_500_000), Some(12.5));
        assert_eq!(microwatts_to_watts(0), Some(0.0));
    }

    #[test]
    fn suspended_snapshot_leaves_counters_empty() {
        let snap = suspended_snapshot(
            "card1".to_string(),
            "NVIDIA GPU".to_string(),
            Some("NVIDIA".to_string()),
        );
        assert!(snap.suspended);
        assert_eq!(snap.util_pct, None);
        assert_eq!(snap.vram_used_bytes, None);
        assert_eq!(snap.temp_c, None);
        assert_eq!(snap.power_watts, None);
        assert_eq!(snap.mem_bus_util_pct, None);
        assert!(snap.engines.is_empty());
    }

    #[test]
    fn parse_drm_fdinfo_and_compute_engine_deltas_handles_real_and_capacity_fixtures() {
        // Real captured amdgpu fdinfo snippet.
        let amd = "\
drm-driver:\tamdgpu
drm-client-id:\t42
drm-pdev:\t0000:C4:00.0
drm-engine-gfx:\t163485968594 ns
drm-engine-compute:\t561997771 ns
drm-engine-npu:\t999999 ns
";
        let parsed = parse_drm_fdinfo_gpu_engines(amd).expect("amdgpu fdinfo");
        assert_eq!(parsed.pdev.as_deref(), Some("0000:c4:00.0"));
        assert_eq!(parsed.client_id.as_deref(), Some("42"));
        assert_eq!(parsed.data.engines.get("gfx"), Some(&163_485_968_594));
        assert_eq!(parsed.data.engines.get("compute"), Some(&561_997_771));
        assert!(!parsed.data.engines.contains_key("npu"));

        // Intel i915/xe multi-instance video capacity fixture.
        let intel = "\
drm-driver:\ti915
drm-client-id:\t7
drm-pdev:\t0000:00:02.0
drm-engine-render:\t1000 us
drm-engine-video:\t500 ms
drm-engine-capacity-video:\t2
";
        let parsed_i = parse_drm_fdinfo_gpu_engines(intel).expect("intel fdinfo");
        assert_eq!(parsed_i.data.engines.get("render"), Some(&1_000_000));
        assert_eq!(parsed_i.data.engines.get("video"), Some(&500_000_000));
        assert_eq!(parsed_i.data.capacities.get("video"), Some(&2));

        let mut prev = HashMap::new();
        prev.insert(
            "100:7".to_string(),
            DrmClientEngines {
                engines: HashMap::from([
                    ("render".to_string(), 0),
                    ("video".to_string(), 100_000_000),
                    ("compute".to_string(), 50_000_000),
                ]),
                capacities: HashMap::from([("video".to_string(), 2)]),
                ..Default::default()
            },
        );
        let mut curr = HashMap::new();
        curr.insert(
            "100:7".to_string(),
            DrmClientEngines {
                engines: HashMap::from([
                    ("render".to_string(), 250_000_000),  // 25% over 1s
                    ("video".to_string(), 1_100_000_000), // 1000ms / (1s * cap 2) = 50%
                    ("compute".to_string(), 50_000_000),  // idle 0% remains visible
                ]),
                capacities: HashMap::from([("video".to_string(), 2)]),
                ..Default::default()
            },
        );
        // Brand-new client must be ignored to avoid startup spikes.
        curr.insert(
            "999:1".to_string(),
            DrmClientEngines {
                engines: HashMap::from([("render".to_string(), 9_000_000_000)]),
                ..Default::default()
            },
        );

        let deltas = compute_drm_engine_deltas(&prev, &curr, 1.0);
        assert_eq!(
            deltas,
            vec![
                GpuEngineSnapshot {
                    name: "GFX".to_string(),
                    kind: GpuEngineKind::Graphics,
                    util_pct: 25.0,
                },
                GpuEngineSnapshot {
                    name: "Compute".to_string(),
                    kind: GpuEngineKind::Compute,
                    util_pct: 0.0,
                },
                GpuEngineSnapshot {
                    name: "Media".to_string(),
                    kind: GpuEngineKind::Video,
                    util_pct: 50.0,
                },
            ]
        );
    }

    #[test]
    fn classify_and_merge_gpu_engines_cover_linux_nvml_and_macos() {
        assert_eq!(
            classify_drm_engine("rcs0"),
            (GpuEngineKind::Graphics, "GFX".to_string())
        );
        assert_eq!(
            classify_drm_engine("ccs0"),
            (GpuEngineKind::Compute, "Compute".to_string())
        );
        assert_eq!(
            classify_drm_engine("bcs0"),
            (GpuEngineKind::Copy, "Copy".to_string())
        );
        assert_eq!(
            classify_drm_engine("vcn_enc0"),
            (GpuEngineKind::VideoEncode, "Encode".to_string())
        );
        assert_eq!(
            classify_drm_engine("vecs0"),
            (GpuEngineKind::VideoEnhance, "VPE".to_string())
        );

        let merged = merge_linux_gpu_engines(
            vec![GpuEngineSnapshot {
                name: "GFX".to_string(),
                kind: GpuEngineKind::Graphics,
                util_pct: 0.0,
            }],
            Some(12),
            Some(30),
            Some(5),
            &[(GpuEngineKind::Copy, "Copy".to_string())],
        );
        assert_eq!(merged.len(), 4);
        assert_eq!(merged[0].util_pct, 12.0);
        assert_eq!(merged[1].name, "Copy");
        assert_eq!(merged[1].util_pct, 0.0);
        assert_eq!(merged[2].name, "Media");
        assert_eq!(merged[2].util_pct, 30.0);
        assert_eq!(merged[3].name, "JPEG");
        assert_eq!(merged[3].util_pct, 5.0);

        let nvml = build_nvml_gpu_engines(Some(45), Some(15), Some(20));
        assert_eq!(nvml.len(), 3);
        assert_eq!(nvml[0].name, "GFX");
        assert_eq!(nvml[1].name, "Decode");
        assert_eq!(nvml[2].name, "Encode");

        let mac = build_macos_gpu_engines(Some(60), Some(22));
        assert_eq!(mac.len(), 2);
        assert_eq!(mac[0].name, "Renderer");
        assert_eq!(mac[1].name, "Tiler");
    }

    #[test]
    fn compute_vram_util_pct_handles_normal_zero_and_clamp() {
        assert_eq!(compute_vram_util_pct(Some(250), Some(1000)), Some(25));
        assert_eq!(compute_vram_util_pct(Some(1500), Some(1000)), Some(100));
        assert_eq!(compute_vram_util_pct(Some(512), Some(0)), None);
        assert_eq!(compute_vram_util_pct(None, Some(1000)), None);
    }

    #[test]
    fn infer_gpu_vendor_from_name_maps_known_vendors() {
        assert_eq!(infer_gpu_vendor_from_name("Apple M3 Pro"), Some("Apple"));
        assert_eq!(
            infer_gpu_vendor_from_name("AMD Radeon Pro 5500M"),
            Some("AMD")
        );
        assert_eq!(
            infer_gpu_vendor_from_name("Intel Iris Plus Graphics"),
            Some("Intel")
        );
        assert_eq!(
            infer_gpu_vendor_from_name("NVIDIA GeForce RTX 4080"),
            Some("NVIDIA")
        );
        assert_eq!(
            infer_gpu_vendor_from_name("Qualcomm(R) Adreno(TM) X1-85 GPU"),
            Some("Qualcomm")
        );
        assert_eq!(infer_gpu_vendor_from_name("GPU"), None);
    }

    #[test]
    fn merge_windows_nvml_into_d3dkmt_preserves_fan_and_extra_engines() {
        let mut d3d = GpuLiveSnapshot {
            name: "NVIDIA RTX 4080".to_string(),
            card_id: Some("gpu1".to_string()),
            vendor: Some("NVIDIA".to_string()),
            suspended: false,
            util_pct: Some(12),
            mem_util_pct: Some(25),
            mem_bus_util_pct: None,
            vram_used_bytes: Some(4 * 1024 * 1024 * 1024),
            vram_total_bytes: Some(16 * 1024 * 1024 * 1024),
            temp_c: Some(50.0),
            power_watts: None,
            clock_mhz: Some(1500),
            mem_clock_mhz: Some(9000),
            fan_rpm: Some(1400),
            engines: vec![
                GpuEngineSnapshot {
                    name: "GFX".to_string(),
                    kind: GpuEngineKind::Graphics,
                    util_pct: 12.0,
                },
                GpuEngineSnapshot {
                    name: "Compute".to_string(),
                    kind: GpuEngineKind::Compute,
                    util_pct: 5.0,
                },
            ],
        };
        let nvml = GpuLiveSnapshot {
            name: "NVIDIA GeForce RTX 4080".to_string(),
            card_id: Some("gpu1".to_string()),
            vendor: Some("NVIDIA".to_string()),
            suspended: false,
            util_pct: Some(20),
            mem_util_pct: None,
            mem_bus_util_pct: Some(18),
            vram_used_bytes: Some(2 * 1024 * 1024 * 1024),
            vram_total_bytes: Some(16 * 1024 * 1024 * 1024),
            temp_c: Some(54.0),
            power_watts: Some(85.5),
            clock_mhz: Some(1920),
            mem_clock_mhz: Some(11200),
            fan_rpm: None,
            engines: vec![
                GpuEngineSnapshot {
                    name: "GFX".to_string(),
                    kind: GpuEngineKind::Graphics,
                    util_pct: 20.0,
                },
                GpuEngineSnapshot {
                    name: "Decode".to_string(),
                    kind: GpuEngineKind::VideoDecode,
                    util_pct: 33.0,
                },
            ],
        };
        merge_windows_nvml_into_d3dkmt(&mut d3d, nvml);
        assert_eq!(d3d.name, "NVIDIA GeForce RTX 4080");
        assert_eq!(d3d.util_pct, Some(20));
        assert_eq!(d3d.mem_bus_util_pct, Some(18));
        assert_eq!(d3d.mem_util_pct, Some(13));
        assert_eq!(d3d.temp_c, Some(54.0));
        assert_eq!(d3d.power_watts, Some(85.5));
        assert_eq!(d3d.clock_mhz, Some(1920));
        assert_eq!(d3d.mem_clock_mhz, Some(11200));
        assert_eq!(d3d.fan_rpm, Some(1400));
        assert_eq!(d3d.engines.len(), 3);
        assert_eq!(d3d.engines[0].name, "GFX");
        assert_eq!(d3d.engines[0].util_pct, 12.0);
        assert_eq!(d3d.engines[1].name, "Compute");
        assert_eq!(d3d.engines[2].name, "Decode");
        assert_eq!(d3d.engines[2].util_pct, 33.0);
    }

    #[test]
    fn parse_intel_fdinfo_memory_and_dedupe_shared_buffers() {
        // Captured Intel Alder Lake-P i915 fdinfo fixture.
        let fixture = "\
drm-driver:\ti915
drm-client-id:\t13
drm-pdev:\t0000:00:02.0
drm-total-system0:\t273056 KiB
drm-shared-system0:\t251984 KiB
drm-active-system0:\t0
drm-resident-system0:\t273056 KiB
drm-purgeable-system0:\t528 KiB
drm-engine-render:\t5814992664 ns
drm-engine-copy:\t0 ns
drm-engine-video:\t0 ns
drm-engine-capacity-video:\t2
drm-engine-video-enhance:\t0 ns
";
        let parsed = parse_drm_fdinfo_gpu_engines(fixture).expect("intel fdinfo");
        assert_eq!(
            parsed.data.mem_resident.get("system0"),
            Some(&(273_056 * 1024))
        );
        assert_eq!(
            parsed.data.mem_shared.get("system0"),
            Some(&(251_984 * 1024))
        );

        let clients = HashMap::from([
            ("100:13".to_string(), parsed.data),
            (
                "200:14".to_string(),
                DrmClientEngines {
                    mem_resident: HashMap::from([("system0".to_string(), 100_000)]),
                    mem_shared: HashMap::from([("system0".to_string(), 60_000)]),
                    ..Default::default()
                },
            ),
        ]);
        // private: (273056*1024 - 251984*1024) + (100000 - 60000)
        // shared max: 251984*1024
        let expected = ((273_056u64 - 251_984) * 1024) + 40_000 + (251_984 * 1024);
        assert_eq!(compute_drm_memory_used_bytes(&clients), Some(expected));

        // Discrete local VRAM takes precedence over system memory when non-zero.
        let discrete = HashMap::from([(
            "300:1".to_string(),
            DrmClientEngines {
                mem_resident: HashMap::from([
                    ("local0".to_string(), 512 * 1024 * 1024),
                    ("system0".to_string(), 64 * 1024 * 1024),
                ]),
                ..Default::default()
            },
        )]);
        assert_eq!(
            compute_drm_memory_used_bytes(&discrete),
            Some(512 * 1024 * 1024)
        );
    }

    #[test]
    fn parse_drm_memory_bytes_handles_units_and_rejects_unknown() {
        assert_eq!(parse_drm_memory_bytes("0"), Some(0));
        assert_eq!(parse_drm_memory_bytes("128 B"), Some(128));
        assert_eq!(parse_drm_memory_bytes("4 KiB"), Some(4096));
        assert_eq!(parse_drm_memory_bytes("2 MiB"), Some(2 * 1024 * 1024));
        assert_eq!(parse_drm_memory_bytes("1 GiB"), Some(1024 * 1024 * 1024));
        assert_eq!(parse_drm_memory_bytes("5 KB"), Some(5000));
        assert_eq!(parse_drm_memory_bytes("3 MB"), Some(3_000_000));
        assert_eq!(parse_drm_memory_bytes("2 GB"), Some(2_000_000_000));
        assert_eq!(parse_drm_memory_bytes("10 TiB"), None);
    }

    #[test]
    fn read_intel_drm_clock_and_static_engines_cover_i915_rc6_and_xe() {
        let base =
            std::env::temp_dir().join(format!("retch-intel-live-gpu-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);

        // Missing nodes -> None.
        let empty_card = base.join("empty");
        let empty_dev = empty_card.join("device");
        std::fs::create_dir_all(&empty_dev).unwrap();
        assert_eq!(read_intel_drm_clock_mhz(&empty_card, &empty_dev), None);
        assert!(read_linux_static_gpu_engines(&empty_card).is_empty());

        // Active RC6 idle (0 MHz) -> Some(0), positive overrides 0.
        let rc6_card = base.join("rc6");
        let rc6_dev = rc6_card.join("device");
        std::fs::create_dir_all(&rc6_dev).unwrap();
        std::fs::write(rc6_card.join("gt_act_freq_mhz"), "0\n").unwrap();
        std::fs::write(rc6_card.join("gt_cur_freq_mhz"), "0\n").unwrap();
        assert_eq!(read_intel_drm_clock_mhz(&rc6_card, &rc6_dev), Some(0));
        std::fs::write(rc6_card.join("gt_cur_freq_mhz"), "350\n").unwrap();
        assert_eq!(read_intel_drm_clock_mhz(&rc6_card, &rc6_dev), Some(350));

        // Intel xe layout.
        let xe_card = base.join("xe");
        let xe_dev = xe_card.join("device");
        std::fs::create_dir_all(xe_dev.join("tile0/gt0/freq0")).unwrap();
        std::fs::write(xe_dev.join("tile0/gt0/freq0/act_freq"), "800\n").unwrap();
        assert_eq!(read_intel_drm_clock_mhz(&xe_card, &xe_dev), Some(800));

        // Static i915 engine directory with duplicate video class (vcs0 + vcs1).
        for eng in ["bcs0", "rcs0", "vcs0", "vcs1", "vecs0"] {
            let dir = rc6_card.join("engine").join(eng);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("name"), format!("{eng}\n")).unwrap();
        }
        assert_eq!(
            read_linux_static_gpu_engines(&rc6_card),
            vec![
                (GpuEngineKind::Graphics, "GFX".to_string()),
                (GpuEngineKind::Copy, "Copy".to_string()),
                (GpuEngineKind::Video, "Media".to_string()),
                (GpuEngineKind::VideoEnhance, "VPE".to_string()),
            ]
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn derive_gpu_util_from_engines_picks_max_finite_rounded() {
        assert_eq!(derive_gpu_util_from_engines(&[]), None);
        assert_eq!(
            derive_gpu_util_from_engines(&[GpuEngineSnapshot {
                name: "GFX".to_string(),
                kind: GpuEngineKind::Graphics,
                util_pct: f32::NAN,
            }]),
            None
        );
        assert_eq!(
            derive_gpu_util_from_engines(&[
                GpuEngineSnapshot {
                    name: "GFX".to_string(),
                    kind: GpuEngineKind::Graphics,
                    util_pct: 14.4,
                },
                GpuEngineSnapshot {
                    name: "Media".to_string(),
                    kind: GpuEngineKind::Video,
                    util_pct: 47.6,
                },
            ]),
            Some(48)
        );
    }
}
