// SPDX-FileCopyrightText: 2026 Ken Tobias
// SPDX-License-Identifier: GPL-3.0-or-later

//! Live GPU utilization, VRAM, thermal, clock, power, and runtime-suspend telemetry.
//!
//! Preserves `retch-sysinfo`'s D3cold guard: suspended Linux discrete GPUs are reported with
//! `suspended: true` without touching `hwmon`, DRM performance sysfs files, or NVML.

use serde::Serialize;
#[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos", test))]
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

/// Functional class of a process's active GPU context.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[non_exhaustive]
pub enum GpuProcessKind {
    /// Graphics / rendering context (3D, compositor, video, copy).
    Graphics,
    /// General-purpose compute context (CUDA, ROCm, OpenCL, MPS).
    Compute,
    /// Process holds both graphics and compute contexts on the adapter.
    GraphicsAndCompute,
    /// Context class could not be determined.
    #[default]
    Unknown,
}

/// Live GPU usage snapshot for one process on a specific adapter.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[non_exhaustive]
pub struct GpuProcessSnapshot {
    /// Process identifier (`PID`).
    pub pid: u32,
    /// Functional context class on this adapter.
    pub kind: GpuProcessKind,
    /// Overall GPU utilization percentage (`0.0..=100.0`) over the last sample window, when known.
    pub util_pct: Option<f32>,
    /// Resident/allocated GPU memory attributed to this process in bytes, when reported.
    pub mem_bytes: Option<u64>,
    /// Per-engine utilization breakdown for this process when exposed by the OS or driver.
    pub engines: Vec<GpuEngineSnapshot>,
}

/// Classifies a GPU process from observed graphics and compute activity flags.
#[cfg(any(target_os = "linux", target_os = "windows", test))]
pub(crate) fn classify_gpu_process_kind(has_gfx: bool, has_compute: bool) -> GpuProcessKind {
    match (has_gfx, has_compute) {
        (true, true) => GpuProcessKind::GraphicsAndCompute,
        (true, false) => GpuProcessKind::Graphics,
        (false, true) => GpuProcessKind::Compute,
        (false, false) => GpuProcessKind::Unknown,
    }
}

/// Sorts GPU process rows by `util_pct` desc (`Some` before `None`), `mem_bytes` desc, `pid` asc.
pub(crate) fn sort_gpu_processes(procs: &mut [GpuProcessSnapshot]) {
    procs.sort_by(|a, b| {
        let util_a = a.util_pct.filter(|v| v.is_finite());
        let util_b = b.util_pct.filter(|v| v.is_finite());
        let util_ord = match (util_a, util_b) {
            (Some(x), Some(y)) => y.total_cmp(&x),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => std::cmp::Ordering::Equal,
        };
        util_ord
            .then_with(|| b.mem_bytes.unwrap_or(0).cmp(&a.mem_bytes.unwrap_or(0)))
            .then_with(|| a.pid.cmp(&b.pid))
    });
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
    /// Active per-process GPU usage on this adapter when [`super::LiveMask::GPU_PROCESSES`] is requested.
    pub processes: Vec<GpuProcessSnapshot>,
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

#[cfg(any(target_os = "linux", test))]
fn classify_amdgpu_ip_block(
    raw: &str,
    die_has_vce: bool,
) -> &'static [(GpuEngineKind, &'static str)] {
    let lower = raw.trim().to_ascii_lowercase();
    let base = lower.trim_end_matches(|c: char| c.is_ascii_digit());
    match base {
        "gc" | "gfx" => &[
            (GpuEngineKind::Graphics, "GFX"),
            (GpuEngineKind::Compute, "Compute"),
        ],
        "sdma" => &[(GpuEngineKind::Copy, "Copy")],
        "vpe" => &[(GpuEngineKind::VideoEnhance, "VPE")],
        "vcn" => &[(GpuEngineKind::Video, "Media")],
        // In Linux `amdgpu_discovery.c`, `VCN_HWID` and `UVD_HWID` share ID 12 and
        // `hw_id_names[]` names that directory `"UVD"`. Treat `UVD` as unified `Media`
        // unless a sibling `VCE` block marks legacy split decode/encode silicon.
        "uvd" if die_has_vce => &[(GpuEngineKind::VideoDecode, "Decode")],
        "uvd" => &[(GpuEngineKind::Video, "Media")],
        "vce" => &[(GpuEngineKind::VideoEncode, "Encode")],
        "jpeg" => &[(GpuEngineKind::Jpeg, "JPEG")],
        _ => &[],
    }
}

/// Enumerates static hardware engine classes from Linux DRM sysfs:
/// Intel `i915` (`<card>/engine/*`), Intel `xe` (`<dev>/tile*/gt*/engines/*`),
/// and AMD `amdgpu` (`<dev>/ip_discovery/die/*/*`).
#[cfg(any(target_os = "linux", test))]
pub(crate) fn read_linux_static_gpu_engines(
    card_path: &std::path::Path,
    dev_path: &std::path::Path,
) -> Vec<(GpuEngineKind, String)> {
    let mut out = Vec::new();
    // Intel i915: /sys/class/drm/<card>/engine/*
    if let Ok(entries) = std::fs::read_dir(card_path.join("engine")) {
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
    }
    // Intel xe: /sys/class/drm/<card>/device/tile*/gt*/engines/*
    if let Ok(dev_entries) = std::fs::read_dir(dev_path) {
        for tile_entry in dev_entries.flatten() {
            let tile_name = tile_entry.file_name();
            if !tile_name.to_string_lossy().starts_with("tile") {
                continue;
            }
            let tile_path = tile_entry.path();
            let Ok(gt_entries) = std::fs::read_dir(&tile_path) else {
                continue;
            };
            for gt_entry in gt_entries.flatten() {
                let gt_name = gt_entry.file_name();
                if !gt_name.to_string_lossy().starts_with("gt") {
                    continue;
                }
                let Ok(eng_entries) = std::fs::read_dir(gt_entry.path().join("engines")) else {
                    continue;
                };
                for eng_entry in eng_entries.flatten() {
                    if !eng_entry.path().is_dir() {
                        continue;
                    }
                    let raw_name = eng_entry.file_name().to_string_lossy().into_owned();
                    if raw_name.is_empty() {
                        continue;
                    }
                    out.push(classify_drm_engine(&raw_name));
                }
            }
        }
    }
    // AMD amdgpu: /sys/class/drm/<card>/device/ip_discovery/die/*/*
    if let Ok(die_entries) = std::fs::read_dir(dev_path.join("ip_discovery/die")) {
        for die_entry in die_entries.flatten() {
            let die_path = die_entry.path();
            if !die_path.is_dir() {
                continue;
            }
            let Ok(ip_entries) = std::fs::read_dir(&die_path) else {
                continue;
            };
            let ip_names: Vec<String> = ip_entries
                .flatten()
                .filter(|e| e.path().is_dir())
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect();
            let die_has_vce = ip_names.iter().any(|n| {
                n.trim()
                    .to_ascii_lowercase()
                    .trim_end_matches(|c: char| c.is_ascii_digit())
                    == "vce"
            });
            for ip_name in &ip_names {
                for &(kind, label) in classify_amdgpu_ip_block(ip_name, die_has_vce) {
                    out.push((kind, label.to_string()));
                }
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Collects sorted, deduplicated `(GpuEngineKind, label)` classes observed across all DRM
/// `fdinfo` clients (including tick-0 and brand-new clients without a prior delta baseline).
#[cfg(any(target_os = "linux", test))]
fn collect_drm_client_engine_classes(
    clients: &HashMap<DrmClientKey, DrmClientEngines>,
) -> Vec<(GpuEngineKind, String)> {
    let mut out = Vec::new();
    for client in clients.values() {
        for raw_name in client.engines.keys() {
            out.push(classify_drm_engine(raw_name));
        }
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
    mem_legacy: HashMap<String, u64>,
}

#[cfg(any(target_os = "linux", test))]
impl DrmClientEngines {
    /// Returns standardized `drm-resident-*` counters when present, else legacy `drm-memory-*`.
    fn effective_mem(&self) -> &HashMap<String, u64> {
        if !self.mem_resident.is_empty() {
            &self.mem_resident
        } else {
            &self.mem_legacy
        }
    }

    fn merge_max_from(&mut self, other: &Self) {
        for (eng, &ns) in &other.engines {
            self.engines
                .entry(eng.clone())
                .and_modify(|cur| *cur = (*cur).max(ns))
                .or_insert(ns);
        }
        for (eng, &cap) in &other.capacities {
            self.capacities
                .entry(eng.clone())
                .and_modify(|cur| *cur = (*cur).max(cap))
                .or_insert(cap);
        }
        for (region, &bytes) in &other.mem_resident {
            self.mem_resident
                .entry(region.clone())
                .and_modify(|cur| *cur = (*cur).max(bytes))
                .or_insert(bytes);
        }
        for (region, &bytes) in &other.mem_shared {
            self.mem_shared
                .entry(region.clone())
                .and_modify(|cur| *cur = (*cur).max(bytes))
                .or_insert(bytes);
        }
        for (region, &bytes) in &other.mem_legacy {
            self.mem_legacy
                .entry(region.clone())
                .and_modify(|cur| *cur = (*cur).max(bytes))
                .or_insert(bytes);
        }
    }
}

#[cfg(any(target_os = "linux", test))]
type DrmClientKey = (u32, String);

/// Deduplicates DRM clients inherited across forked PIDs by attributing each real
/// `drm-client-id` to its lowest observed PID (taking `max` across counters).
#[cfg(any(target_os = "linux", test))]
fn dedupe_drm_clients(
    raw: &HashMap<DrmClientKey, DrmClientEngines>,
) -> HashMap<DrmClientKey, DrmClientEngines> {
    let mut min_pid_by_cid: HashMap<&str, u32> = HashMap::new();
    for (pid, cid) in raw.keys() {
        if !cid.starts_with("pid:") {
            min_pid_by_cid
                .entry(cid.as_str())
                .and_modify(|cur| *cur = (*cur).min(*pid))
                .or_insert(*pid);
        }
    }
    let mut out: HashMap<DrmClientKey, DrmClientEngines> = HashMap::with_capacity(raw.len());
    for ((pid, cid), data) in raw {
        let owner_pid = if cid.starts_with("pid:") {
            *pid
        } else {
            min_pid_by_cid.get(cid.as_str()).copied().unwrap_or(*pid)
        };
        out.entry((owner_pid, cid.clone()))
            .and_modify(|existing| existing.merge_max_from(data))
            .or_insert_with(|| data.clone());
    }
    out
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
fn compute_drm_memory_used_bytes(clients: &HashMap<DrmClientKey, DrmClientEngines>) -> Option<u64> {
    let mut by_region: HashMap<&str, (u64, u64)> = HashMap::new();
    for client in clients.values() {
        for (region, &resident) in client.effective_mem() {
            if region == "cpu" {
                continue;
            }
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
        "gfx" | "rcs" | "render" | "gpu" | "panthor" | "fragment" => {
            (GpuEngineKind::Graphics, "GFX".to_string())
        }
        "vertex-tiler" => (GpuEngineKind::Tiler, "Tiler".to_string()),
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
            _ if key.starts_with("drm-memory-") => {
                let region = &key["drm-memory-".len()..];
                let lower = region.to_ascii_lowercase();
                if !lower.is_empty() && lower != "cpu" {
                    if let Some(bytes) = parse_drm_memory_bytes(val) {
                        out.data.mem_legacy.insert(lower, bytes);
                    }
                }
            }
            _ => {}
        }
    }
    (!out.data.engines.is_empty()
        || !out.data.mem_resident.is_empty()
        || !out.data.mem_legacy.is_empty())
    .then_some(out)
}

/// Computes per-engine utilization percentages across clients present in both snapshots.
#[cfg(any(target_os = "linux", test))]
fn compute_drm_engine_deltas(
    prev_clients: &HashMap<DrmClientKey, DrmClientEngines>,
    curr_clients: &HashMap<DrmClientKey, DrmClientEngines>,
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

/// Computes sorted per-process GPU snapshots from deduplicated Linux DRM `fdinfo` client maps.
#[cfg(any(target_os = "linux", test))]
fn compute_drm_process_snapshots(
    prev_clients: Option<&HashMap<DrmClientKey, DrmClientEngines>>,
    curr_clients: &HashMap<DrmClientKey, DrmClientEngines>,
    elapsed_secs: f64,
) -> Vec<GpuProcessSnapshot> {
    #[derive(Default)]
    struct PidAcc {
        has_baseline: bool,
        has_gfx: bool,
        has_compute: bool,
        any_engine_ns: bool,
        engine_totals: HashMap<(GpuEngineKind, String), (u64, u64, u32)>, // (curr_ns, delta_ns, cap)
        dedicated_mem: u64,
        system_mem: u64,
    }

    let valid_elapsed = elapsed_secs.is_finite() && elapsed_secs > 0.0;
    let mut by_pid: HashMap<u32, PidAcc> = HashMap::new();

    for (client_key, curr) in curr_clients {
        let pid = client_key.0;
        let acc = by_pid.entry(pid).or_default();

        for (region, &bytes) in curr.effective_mem() {
            if region == "cpu" {
                continue;
            }
            if region.starts_with("local") || region.starts_with("vram") {
                acc.dedicated_mem = acc.dedicated_mem.saturating_add(bytes);
            } else {
                acc.system_mem = acc.system_mem.saturating_add(bytes);
            }
        }

        let prev = prev_clients.and_then(|map| map.get(client_key));
        for (raw_name, &curr_ns) in &curr.engines {
            let (kind, label) = classify_drm_engine(raw_name);
            if curr_ns > 0 {
                acc.any_engine_ns = true;
                if kind == GpuEngineKind::Compute {
                    acc.has_compute = true;
                } else {
                    acc.has_gfx = true;
                }
            }
            let cap = curr
                .capacities
                .get(raw_name)
                .copied()
                .or_else(|| prev.and_then(|p| p.capacities.get(raw_name).copied()))
                .unwrap_or(1)
                .max(1);
            let delta_ns = if valid_elapsed {
                if let Some(&prev_ns) = prev.and_then(|p| p.engines.get(raw_name)) {
                    acc.has_baseline = true;
                    curr_ns.saturating_sub(prev_ns)
                } else {
                    0
                }
            } else {
                0
            };
            acc.engine_totals
                .entry((kind, label))
                .and_modify(|(c_sum, d_sum, max_cap)| {
                    *c_sum = c_sum.saturating_add(curr_ns);
                    *d_sum = d_sum.saturating_add(delta_ns);
                    *max_cap = (*max_cap).max(cap);
                })
                .or_insert((curr_ns, delta_ns, cap));
        }
    }

    let elapsed_ns = if valid_elapsed {
        elapsed_secs * 1_000_000_000.0
    } else {
        0.0
    };
    let mut out = Vec::new();
    for (pid, acc) in by_pid {
        let mem_bytes = if acc.dedicated_mem > 0 {
            Some(acc.dedicated_mem)
        } else if acc.system_mem > 0 {
            Some(acc.system_mem)
        } else {
            None
        };
        let mut engines = Vec::new();
        let mut util_pct = None;
        if acc.has_baseline && valid_elapsed {
            let mut max_util = 0.0f32;
            for ((kind, name), (curr_ns, delta_ns, cap)) in acc.engine_totals {
                let pct = ((delta_ns as f64 / (elapsed_ns * f64::from(cap))) * 100.0)
                    .clamp(0.0, 100.0) as f32;
                if pct > max_util {
                    max_util = pct;
                }
                if pct > 0.0 || curr_ns > 0 {
                    engines.push(GpuEngineSnapshot {
                        name,
                        kind,
                        util_pct: pct,
                    });
                }
            }
            engines.sort_by(|a, b| a.kind.cmp(&b.kind).then_with(|| a.name.cmp(&b.name)));
            util_pct = Some(max_util);
        }
        if mem_bytes.is_some() || util_pct.is_some() || acc.any_engine_ns {
            out.push(GpuProcessSnapshot {
                pid,
                kind: classify_gpu_process_kind(acc.has_gfx, acc.has_compute),
                util_pct,
                mem_bytes,
                engines,
            });
        }
    }
    sort_gpu_processes(&mut out);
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
    let has_live_split_codec = engines.iter().any(|e| {
        matches!(
            e.kind,
            GpuEngineKind::VideoDecode | GpuEngineKind::VideoEncode
        )
    });
    let has_any_split_codec = has_live_split_codec
        || static_engines
            .iter()
            .any(|(k, _)| matches!(k, GpuEngineKind::VideoDecode | GpuEngineKind::VideoEncode));
    if let Some(v) = vcn_busy_pct.filter(|&v| v <= 100) {
        if let Some(existing) = engines.iter_mut().find(|e| e.kind == GpuEngineKind::Video) {
            if existing.util_pct < v as f32 {
                existing.util_pct = v as f32;
            }
        } else if !has_live_split_codec {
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
        if *kind == GpuEngineKind::Video && has_any_split_codec {
            continue;
        }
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

/// Builds sorted NVML per-engine samples from core, encoder, decoder, and optional JPEG percentages.
#[cfg(any(target_os = "linux", target_os = "windows", test))]
fn build_nvml_gpu_engines(
    util_pct: Option<u32>,
    enc_pct: Option<u32>,
    dec_pct: Option<u32>,
    jpg_pct: Option<u32>,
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
    if let Some(v) = jpg_pct.filter(|&v| v <= 100) {
        out.push(GpuEngineSnapshot {
            name: "JPEG".to_string(),
            kind: GpuEngineKind::Jpeg,
            util_pct: v as f32,
        });
    }
    out.sort_by(|a, b| a.kind.cmp(&b.kind).then_with(|| a.name.cmp(&b.name)));
    out
}

#[cfg(any(target_os = "linux", target_os = "windows", test))]
fn merge_nvml_gpu_processes(
    gfx: &[(u32, u64)],
    compute: &[(u32, u64)],
    samples: Option<&[crate::gpu_usage::NvmlProcessUtilizationSample]>,
    last_seen_ts: &mut u64,
) -> Vec<GpuProcessSnapshot> {
    struct Entry {
        has_gfx: bool,
        has_compute: bool,
        mem_bytes: Option<u64>,
        sample: Option<(u64, u32, u32, u32)>, // (timestamp, sm, enc, dec)
    }

    let mut by_pid: HashMap<u32, Entry> = HashMap::new();
    let mut record = |pid: u32, raw_mem: u64, is_gfx: bool| {
        if pid == 0 {
            return;
        }
        let valid_mem = (raw_mem != crate::gpu_usage::NVML_VALUE_NOT_AVAILABLE).then_some(raw_mem);
        let entry = by_pid.entry(pid).or_insert(Entry {
            has_gfx: false,
            has_compute: false,
            mem_bytes: None,
            sample: None,
        });
        if is_gfx {
            entry.has_gfx = true;
        } else {
            entry.has_compute = true;
        }
        if let Some(m) = valid_mem {
            entry.mem_bytes = Some(entry.mem_bytes.map_or(m, |cur| cur.max(m)));
        }
    };

    for &(pid, mem) in gfx {
        record(pid, mem, true);
    }
    for &(pid, mem) in compute {
        record(pid, mem, false);
    }

    if let Some(sample_slice) = samples {
        let prev_ts = *last_seen_ts;
        let mut newest_ts = prev_ts;
        for s in sample_slice {
            if s.sm_util > 100 || s.enc_util > 100 || s.dec_util > 100 || s.timestamp <= prev_ts {
                continue;
            }
            let Some(entry) = by_pid.get_mut(&s.pid) else {
                continue;
            };
            if s.timestamp > newest_ts {
                newest_ts = s.timestamp;
            }
            let replace = entry
                .sample
                .is_none_or(|(cur_ts, _, _, _)| s.timestamp >= cur_ts);
            if replace {
                entry.sample = Some((s.timestamp, s.sm_util, s.enc_util, s.dec_util));
            }
        }
        *last_seen_ts = newest_ts;
    }

    let util_supported = samples.is_some();
    let mut out = Vec::with_capacity(by_pid.len());
    for (pid, entry) in by_pid {
        let kind = classify_gpu_process_kind(entry.has_gfx, entry.has_compute);
        let (util_pct, engines) = match entry.sample {
            Some((_, sm, enc, dec)) => {
                let mut engs = Vec::new();
                if sm > 0 || (enc == 0 && dec == 0) {
                    let (ekind, ename) = if entry.has_compute && !entry.has_gfx {
                        (GpuEngineKind::Compute, "Compute")
                    } else {
                        (GpuEngineKind::Graphics, "GFX")
                    };
                    engs.push(GpuEngineSnapshot {
                        name: ename.to_string(),
                        kind: ekind,
                        util_pct: sm as f32,
                    });
                }
                if dec > 0 {
                    engs.push(GpuEngineSnapshot {
                        name: "Decode".to_string(),
                        kind: GpuEngineKind::VideoDecode,
                        util_pct: dec as f32,
                    });
                }
                if enc > 0 {
                    engs.push(GpuEngineSnapshot {
                        name: "Encode".to_string(),
                        kind: GpuEngineKind::VideoEncode,
                        util_pct: enc as f32,
                    });
                }
                engs.sort_by(|a, b| a.kind.cmp(&b.kind).then_with(|| a.name.cmp(&b.name)));
                (Some(sm.max(enc).max(dec) as f32), engs)
            }
            None if util_supported => {
                let (ekind, ename) = if entry.has_compute && !entry.has_gfx {
                    (GpuEngineKind::Compute, "Compute")
                } else {
                    (GpuEngineKind::Graphics, "GFX")
                };
                (
                    Some(0.0),
                    vec![GpuEngineSnapshot {
                        name: ename.to_string(),
                        kind: ekind,
                        util_pct: 0.0,
                    }],
                )
            }
            None => (None, Vec::new()),
        };
        out.push(GpuProcessSnapshot {
            pid,
            kind,
            util_pct,
            mem_bytes: entry.mem_bytes,
            engines,
        });
    }
    sort_gpu_processes(&mut out);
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
    // Prefer WDDM D3DKMT per-process data (includes VRAM under WDDM); fall back to NVML (e.g. TCC).
    if d3d.processes.is_empty() {
        d3d.processes = nvml.processes;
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
type DrmFdinfoMap = HashMap<String, HashMap<DrmClientKey, DrmClientEngines>>;

#[cfg(any(target_os = "linux", test))]
const DRM_FULL_SCAN_INTERVAL_PROCS: std::time::Duration = std::time::Duration::from_secs(3);
#[cfg(any(target_os = "linux", test))]
const DRM_FULL_SCAN_INTERVAL_BG: std::time::Duration = std::time::Duration::from_secs(5);

#[cfg(any(target_os = "linux", test))]
pub(crate) fn should_full_scan_drm_fdinfo(
    last_full_scan: Option<std::time::Instant>,
    last_scan_included_procs: bool,
    include_processes: bool,
    now: std::time::Instant,
) -> bool {
    let Some(prev) = last_full_scan else {
        return true;
    };
    if include_processes && !last_scan_included_procs {
        return true;
    }
    let interval = if include_processes {
        DRM_FULL_SCAN_INTERVAL_PROCS
    } else {
        DRM_FULL_SCAN_INTERVAL_BG
    };
    now.saturating_duration_since(prev) >= interval
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn is_drm_dri_target(bytes: &[u8]) -> bool {
    bytes.starts_with(b"/dev/dri/")
}

#[cfg(target_os = "linux")]
fn is_drm_fd_link(pid: u32, fd: u32, cpath_buf: &mut Vec<u8>) -> bool {
    use std::io::Write;
    cpath_buf.clear();
    let _ = write!(cpath_buf, "/proc/{pid}/fd/{fd}\0");
    let mut link_buf = [0u8; 32];
    // SAFETY: `cpath_buf` is NUL-terminated ASCII with no interior NULs and `link_buf` is a
    // writable 32-byte buffer.
    let n = unsafe {
        libc::readlink(
            cpath_buf.as_ptr().cast(),
            link_buf.as_mut_ptr().cast(),
            link_buf.len(),
        )
    };
    n >= 9 && is_drm_dri_target(&link_buf[..n as usize])
}

#[cfg(target_os = "linux")]
struct DrmFdinfoScanner {
    cached_fds: Vec<(u32, u32)>,
    last_full_scan: Option<std::time::Instant>,
    last_scan_included_procs: bool,
    path_buf: String,
    cpath_buf: Vec<u8>,
    scratch_buf: Vec<u8>,
}

#[cfg(target_os = "linux")]
impl DrmFdinfoScanner {
    fn new() -> Self {
        Self {
            cached_fds: Vec::new(),
            last_full_scan: None,
            last_scan_included_procs: false,
            path_buf: String::with_capacity(64),
            cpath_buf: Vec::with_capacity(64),
            scratch_buf: Vec::with_capacity(4096),
        }
    }

    fn scan(&mut self, include_processes: bool, now: std::time::Instant) -> DrmFdinfoMap {
        use std::fmt::Write;
        let mut by_device: DrmFdinfoMap = HashMap::new();
        if should_full_scan_drm_fdinfo(
            self.last_full_scan,
            self.last_scan_included_procs,
            include_processes,
            now,
        ) {
            let Ok(proc_entries) = std::fs::read_dir("/proc") else {
                return by_device;
            };
            let mut new_cached_fds = Vec::new();
            for proc_entry in proc_entries.flatten() {
                let pid_name = proc_entry.file_name();
                let Some(pid_str) = pid_name.to_str() else {
                    continue;
                };
                if pid_str.is_empty() || !pid_str.bytes().all(|b| b.is_ascii_digit()) {
                    continue;
                }
                let Ok(pid) = pid_str.parse::<u32>() else {
                    continue;
                };
                if pid == 0 {
                    continue;
                }
                self.path_buf.clear();
                let _ = write!(self.path_buf, "/proc/{pid}/fd");
                let Ok(fds) = std::fs::read_dir(self.path_buf.as_str()) else {
                    continue;
                };
                for fd_entry in fds.flatten() {
                    let fd_name = fd_entry.file_name();
                    let Some(fd_str) = fd_name.to_str() else {
                        continue;
                    };
                    let Ok(fd) = fd_str.parse::<u32>() else {
                        continue;
                    };
                    if !is_drm_fd_link(pid, fd, &mut self.cpath_buf) {
                        continue;
                    }
                    self.path_buf.clear();
                    let _ = write!(self.path_buf, "/proc/{pid}/fdinfo/{fd}");
                    if crate::live::read_pseudo_file_bytes(
                        self.path_buf.as_str(),
                        &mut self.scratch_buf,
                        4096,
                    )
                    .is_err()
                    {
                        continue;
                    }
                    let content = String::from_utf8_lossy(&self.scratch_buf);
                    let Some(parsed) = parse_drm_fdinfo_gpu_engines(&content) else {
                        continue;
                    };
                    let Some(dev_key) = parsed.pdev else {
                        continue;
                    };
                    new_cached_fds.push((pid, fd));
                    let cid = parsed.client_id.unwrap_or_else(|| format!("pid:{pid}"));
                    by_device
                        .entry(dev_key)
                        .or_default()
                        .entry((pid, cid))
                        .and_modify(|existing| existing.merge_max_from(&parsed.data))
                        .or_insert(parsed.data);
                }
            }
            self.cached_fds = new_cached_fds;
            self.last_full_scan = Some(now);
            self.last_scan_included_procs = include_processes;
        } else {
            let Self {
                cached_fds,
                path_buf,
                scratch_buf,
                ..
            } = self;
            cached_fds.retain(|&(pid, fd)| {
                path_buf.clear();
                let _ = write!(path_buf, "/proc/{pid}/fdinfo/{fd}");
                if crate::live::read_pseudo_file_bytes(path_buf.as_str(), scratch_buf, 4096)
                    .is_err()
                {
                    return false;
                }
                let content = String::from_utf8_lossy(scratch_buf);
                let Some(parsed) = parse_drm_fdinfo_gpu_engines(&content) else {
                    return false;
                };
                let Some(dev_key) = parsed.pdev else {
                    return false;
                };
                let cid = parsed.client_id.unwrap_or_else(|| format!("pid:{pid}"));
                by_device
                    .entry(dev_key)
                    .or_default()
                    .entry((pid, cid))
                    .and_modify(|existing| existing.merge_max_from(&parsed.data))
                    .or_insert(parsed.data);
                true
            });
        }
        by_device
            .into_iter()
            .map(|(dev, raw)| (dev, dedupe_drm_clients(&raw)))
            .collect()
    }
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
type FnGetCodecUtil =
    unsafe extern "C" fn(*mut std::ffi::c_void, *mut u32, *mut u32) -> std::ffi::c_int;

#[cfg(any(target_os = "linux", target_os = "windows"))]
type FnGetProcListV2 = unsafe extern "C" fn(
    *mut std::ffi::c_void,
    *mut u32,
    *mut crate::gpu_usage::NvmlProcessInfoV2,
) -> std::ffi::c_int;

#[cfg(any(target_os = "linux", target_os = "windows"))]
type FnGetProcListV1 = unsafe extern "C" fn(
    *mut std::ffi::c_void,
    *mut u32,
    *mut crate::gpu_usage::NvmlProcessInfoV1,
) -> std::ffi::c_int;

#[cfg(any(target_os = "linux", target_os = "windows"))]
type FnGetProcessUtilization = unsafe extern "C" fn(
    *mut std::ffi::c_void,
    *mut crate::gpu_usage::NvmlProcessUtilizationSample,
    *mut u32,
    u64,
) -> std::ffi::c_int;

#[cfg(any(target_os = "linux", target_os = "windows"))]
#[derive(Clone, Copy)]
enum NvmlProcListFn {
    V2(FnGetProcListV2),
    V1(FnGetProcListV1),
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
impl NvmlProcListFn {
    fn resolve(
        lib: *mut std::ffi::c_void,
        v2_sym: &std::ffi::CStr,
        v3_sym: &std::ffi::CStr,
        v1_sym: &std::ffi::CStr,
    ) -> Option<Self> {
        use crate::gpu_api::dl;
        // Prefer `_v2` (frozen 24-byte ABI), then `_v3` (24-byte ABI on driver libs), then v1 (16-byte).
        if let Some(p) = dl::sym(lib, v2_sym).or_else(|| dl::sym(lib, v3_sym)) {
            // SAFETY: NVML C ABI signature for `nvmlDeviceGet*RunningProcesses_v{2,3}`.
            return Some(Self::V2(unsafe {
                std::mem::transmute::<*mut std::ffi::c_void, FnGetProcListV2>(p)
            }));
        }
        dl::sym(lib, v1_sym).map(|p| {
            // SAFETY: NVML C ABI signature for unversioned `nvmlDeviceGet*RunningProcesses`.
            Self::V1(unsafe { std::mem::transmute::<*mut std::ffi::c_void, FnGetProcListV1>(p) })
        })
    }

    fn query(self, dev: *mut std::ffi::c_void) -> Vec<(u32, u64)> {
        const MAX_NVML_PROCS: u32 = 4096;
        match self {
            Self::V2(f) => {
                let mut count: u32 = 0;
                // SAFETY: `dev` is a valid NVML handle; NULL buffer probes required element count.
                let st = unsafe { f(dev, &mut count, std::ptr::null_mut()) };
                if st != crate::gpu_usage::NVML_ERROR_INSUFFICIENT_SIZE || count == 0 {
                    return Vec::new();
                }
                let mut cap = count.min(MAX_NVML_PROCS) as usize;
                for _ in 0..3 {
                    let mut buf = vec![crate::gpu_usage::NvmlProcessInfoV2::default(); cap];
                    let mut got = buf.len() as u32;
                    // SAFETY: `buf` holds `got` writable `NvmlProcessInfoV2` entries.
                    let st = unsafe { f(dev, &mut got, buf.as_mut_ptr()) };
                    if st == crate::gpu_usage::NVML_SUCCESS {
                        let n = (got as usize).min(buf.len());
                        return buf[..n]
                            .iter()
                            .map(|p| (p.pid, p.used_gpu_memory))
                            .collect();
                    }
                    if st == crate::gpu_usage::NVML_ERROR_INSUFFICIENT_SIZE
                        && cap < MAX_NVML_PROCS as usize
                    {
                        cap = got.max((cap * 2) as u32).min(MAX_NVML_PROCS) as usize;
                        continue;
                    }
                    break;
                }
                Vec::new()
            }
            Self::V1(f) => {
                let mut count: u32 = 0;
                // SAFETY: `dev` is a valid NVML handle; NULL buffer probes required element count.
                let st = unsafe { f(dev, &mut count, std::ptr::null_mut()) };
                if st != crate::gpu_usage::NVML_ERROR_INSUFFICIENT_SIZE || count == 0 {
                    return Vec::new();
                }
                let mut cap = count.min(MAX_NVML_PROCS) as usize;
                for _ in 0..3 {
                    let mut buf = vec![crate::gpu_usage::NvmlProcessInfoV1::default(); cap];
                    let mut got = buf.len() as u32;
                    // SAFETY: `buf` holds `got` writable `NvmlProcessInfoV1` entries.
                    let st = unsafe { f(dev, &mut got, buf.as_mut_ptr()) };
                    if st == crate::gpu_usage::NVML_SUCCESS {
                        let n = (got as usize).min(buf.len());
                        return buf[..n]
                            .iter()
                            .map(|p| (p.pid, p.used_gpu_memory))
                            .collect();
                    }
                    if st == crate::gpu_usage::NVML_ERROR_INSUFFICIENT_SIZE
                        && cap < MAX_NVML_PROCS as usize
                    {
                        cap = got.max((cap * 2) as u32).min(MAX_NVML_PROCS) as usize;
                        continue;
                    }
                    break;
                }
                Vec::new()
            }
        }
    }
}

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
    get_jpg_util: Option<FnGetCodecUtil>,
    get_gfx_procs: Option<NvmlProcListFn>,
    get_compute_procs: Option<NvmlProcListFn>,
    get_mps_procs: Option<NvmlProcListFn>,
    get_proc_util: Option<FnGetProcessUtilization>,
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
        let get_jpg_util = dl::sym(lib, c"nvmlDeviceGetJpgUtilization").map(|p| {
            // SAFETY: NVML C ABI `nvmlDeviceGetJpgUtilization(dev, *mut util, *mut period_us)`.
            unsafe { std::mem::transmute(p) }
        });
        let get_gfx_procs = NvmlProcListFn::resolve(
            lib,
            c"nvmlDeviceGetGraphicsRunningProcesses_v2",
            c"nvmlDeviceGetGraphicsRunningProcesses_v3",
            c"nvmlDeviceGetGraphicsRunningProcesses",
        );
        let get_compute_procs = NvmlProcListFn::resolve(
            lib,
            c"nvmlDeviceGetComputeRunningProcesses_v2",
            c"nvmlDeviceGetComputeRunningProcesses_v3",
            c"nvmlDeviceGetComputeRunningProcesses",
        );
        let get_mps_procs = NvmlProcListFn::resolve(
            lib,
            c"nvmlDeviceGetMPSComputeRunningProcesses_v2",
            c"nvmlDeviceGetMPSComputeRunningProcesses_v3",
            c"nvmlDeviceGetMPSComputeRunningProcesses",
        );
        let get_proc_util = dl::sym(lib, c"nvmlDeviceGetProcessUtilization").map(|p| {
            // SAFETY: NVML C ABI `nvmlDeviceGetProcessUtilization(dev, buf, *mut count, last_ts)`.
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
            get_jpg_util,
            get_gfx_procs,
            get_compute_procs,
            get_mps_procs,
            get_proc_util,
        })
    }

    fn query_processes(
        &self,
        dev: *mut std::ffi::c_void,
        last_seen_ts: &mut u64,
    ) -> Vec<GpuProcessSnapshot> {
        const MAX_UTIL_SAMPLES: u32 = 4096;
        let gfx = self.get_gfx_procs.map(|f| f.query(dev)).unwrap_or_default();
        let mut compute = self
            .get_compute_procs
            .map(|f| f.query(dev))
            .unwrap_or_default();
        if let Some(f) = self.get_mps_procs {
            compute.extend(f.query(dev));
        }
        if gfx.is_empty() && compute.is_empty() {
            return Vec::new();
        }
        let samples = self.get_proc_util.and_then(|f| {
            let mut count: u32 = 0;
            // SAFETY: `dev` is a valid NVML device handle; NULL probes required sample count.
            let st = unsafe { f(dev, std::ptr::null_mut(), &mut count, *last_seen_ts) };
            if st == crate::gpu_usage::NVML_ERROR_NOT_FOUND {
                return Some(Vec::new());
            }
            if st != crate::gpu_usage::NVML_ERROR_INSUFFICIENT_SIZE || count == 0 {
                return None;
            }
            let cap = count.min(MAX_UTIL_SAMPLES) as usize;
            let mut buf = vec![crate::gpu_usage::NvmlProcessUtilizationSample::default(); cap];
            let mut got = buf.len() as u32;
            // SAFETY: `buf` holds `got` writable `NvmlProcessUtilizationSample` entries.
            let st = unsafe { f(dev, buf.as_mut_ptr(), &mut got, *last_seen_ts) };
            if st == crate::gpu_usage::NVML_ERROR_NOT_FOUND {
                return Some(Vec::new());
            }
            if st != crate::gpu_usage::NVML_SUCCESS {
                return None;
            }
            buf.truncate((got as usize).min(buf.len()));
            Some(buf)
        });
        merge_nvml_gpu_processes(&gfx, &compute, samples.as_deref(), last_seen_ts)
    }

    fn query_live(
        &self,
        dev: *mut std::ffi::c_void,
        card_id: Option<String>,
        fallback_name: &str,
        include_processes: bool,
        last_seen_ts: &mut u64,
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

        let (vram_used_bytes, vram_total_bytes) =
            crate::gpu_usage::nvml::query_memory(&self.session, dev);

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
        let jpg_pct = self.get_jpg_util.and_then(|f| {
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
            && jpg_pct.is_none()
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
        let engines = build_nvml_gpu_engines(util_pct, enc_pct, dec_pct, jpg_pct);
        let processes = if include_processes {
            self.query_processes(dev, last_seen_ts)
        } else {
            Vec::new()
        };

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
            processes,
        })
    }
}

/// Stateful GPU live-telemetry collector caching device names, `fdinfo` baselines, and NVML.
pub(crate) struct GpuCollector {
    #[cfg(target_os = "linux")]
    device_cache: HashMap<std::path::PathBuf, (Option<String>, String)>,
    #[cfg(target_os = "linux")]
    prev_fdinfo: HashMap<String, (std::time::Instant, HashMap<DrmClientKey, DrmClientEngines>)>,
    #[cfg(target_os = "linux")]
    drm_scanner: DrmFdinfoScanner,
    #[cfg(target_os = "windows")]
    d3dkmt: Option<crate::win_d3dkmt::D3dkmtGpuSampler>,
    #[cfg(target_os = "windows")]
    d3dkmt_attempted: bool,
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    nvml: Option<ExtendedNvml>,
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    nvml_attempted: bool,
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    nvml_last_util_ts: HashMap<String, u64>,
    #[cfg(target_os = "macos")]
    gpu_clock: Option<crate::macos_ffi::MacGpuClockSampler>,
    #[cfg(target_os = "macos")]
    prev_mac_clients: HashMap<u64, MacClientBaseline>,
}

impl GpuCollector {
    pub(crate) fn new() -> Self {
        Self {
            #[cfg(target_os = "linux")]
            device_cache: HashMap::new(),
            #[cfg(target_os = "linux")]
            prev_fdinfo: HashMap::new(),
            #[cfg(target_os = "linux")]
            drm_scanner: DrmFdinfoScanner::new(),
            #[cfg(target_os = "windows")]
            d3dkmt: None,
            #[cfg(target_os = "windows")]
            d3dkmt_attempted: false,
            #[cfg(any(target_os = "linux", target_os = "windows"))]
            nvml: None,
            #[cfg(any(target_os = "linux", target_os = "windows"))]
            nvml_attempted: false,
            #[cfg(any(target_os = "linux", target_os = "windows"))]
            nvml_last_util_ts: HashMap::new(),
            #[cfg(target_os = "macos")]
            gpu_clock: crate::macos_ffi::MacGpuClockSampler::open(),
            #[cfg(target_os = "macos")]
            prev_mac_clients: HashMap::new(),
        }
    }

    pub(crate) fn sample(&mut self, include_processes: bool) -> Vec<GpuLiveSnapshot> {
        #[cfg(target_os = "linux")]
        {
            self.sample_linux(include_processes)
        }
        #[cfg(target_os = "macos")]
        {
            self.sample_macos(include_processes)
        }
        #[cfg(target_os = "windows")]
        {
            self.sample_windows(include_processes)
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        {
            let _ = include_processes;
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
    fn sample_linux(&mut self, include_processes: bool) -> Vec<GpuLiveSnapshot> {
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
            let mut curr_fdinfo = self.drm_scanner.scan(include_processes, now);
            for (card_name, name, vendor, card_path, dev_path, slot) in active_non_nvidia {
                let (fdinfo_engines, fdinfo_observed_engines, fdinfo_mem_bytes, fdinfo_processes) =
                    if let Some(curr_clients) = curr_fdinfo.remove(&slot) {
                        let observed = collect_drm_client_engine_classes(&curr_clients);
                        let prev_entry = self.prev_fdinfo.get(&slot);
                        let (engines, elapsed) = if let Some((prev_at, prev_clients)) = prev_entry {
                            let elapsed = now.saturating_duration_since(*prev_at).as_secs_f64();
                            (
                                compute_drm_engine_deltas(prev_clients, &curr_clients, elapsed),
                                elapsed,
                            )
                        } else {
                            (Vec::new(), 0.0)
                        };
                        let processes = if include_processes {
                            compute_drm_process_snapshots(
                                prev_entry.map(|(_, c)| c),
                                &curr_clients,
                                elapsed,
                            )
                        } else {
                            Vec::new()
                        };
                        let mem = compute_drm_memory_used_bytes(&curr_clients);
                        self.prev_fdinfo.insert(slot, (now, curr_clients));
                        (engines, observed, mem, processes)
                    } else {
                        (Vec::new(), Vec::new(), None, Vec::new())
                    };
                out.push(read_linux_sysfs_gpu(
                    card_name,
                    name,
                    vendor,
                    &card_path,
                    &dev_path,
                    fdinfo_engines,
                    fdinfo_observed_engines,
                    fdinfo_mem_bytes,
                    fdinfo_processes,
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
                                let last_ts =
                                    self.nvml_last_util_ts.entry(slot.clone()).or_insert(0);
                                queried = nvml.query_live(
                                    dev,
                                    Some(card_name.clone()),
                                    &name,
                                    include_processes,
                                    last_ts,
                                );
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
                        Vec::new(),
                        None,
                        Vec::new(),
                    ));
                }
            }
        }

        out.sort_by(|a, b| a.card_id.cmp(&b.card_id).then_with(|| a.name.cmp(&b.name)));
        out
    }

    #[cfg(target_os = "windows")]
    fn sample_windows(&mut self, include_processes: bool) -> Vec<GpuLiveSnapshot> {
        let d3d = self
            .ensure_d3dkmt()
            .map(|s| s.sample(include_processes))
            .unwrap_or_default();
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
                        processes: d.processes,
                    }
                })
                .collect();

            if has_nvidia && self.ensure_nvml(c"nvml.dll").is_some() {
                if let Some(nvml) = self.nvml.as_ref() {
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
                                    let need_nvml_procs =
                                        include_processes && out[target_idx].processes.is_empty();
                                    let ts_key = format!("gpu{target_idx}");
                                    let last_ts = self.nvml_last_util_ts.entry(ts_key).or_insert(0);
                                    if let Some(snap) = nvml.query_live(
                                        dev,
                                        card_id,
                                        &fallback,
                                        need_nvml_procs,
                                        last_ts,
                                    ) {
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

        if self.ensure_nvml(c"nvml.dll").is_none() {
            return Vec::new();
        }
        let Some(nvml) = self.nvml.as_ref() else {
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
                let ts_key = format!("gpu{idx}");
                let last_ts = self.nvml_last_util_ts.entry(ts_key).or_insert(0);
                if let Some(snap) = nvml.query_live(
                    dev,
                    Some(format!("gpu{idx}")),
                    &fallback,
                    include_processes,
                    last_ts,
                ) {
                    out.push(snap);
                }
            }
        }
        out
    }
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
fn read_linux_sysfs_gpu(
    card_name: String,
    name: String,
    vendor: Option<String>,
    card_path: &std::path::Path,
    dev_path: &std::path::Path,
    fdinfo_engines: Vec<GpuEngineSnapshot>,
    fdinfo_observed_engines: Vec<(GpuEngineKind, String)>,
    fdinfo_mem_bytes: Option<u64>,
    processes: Vec<GpuProcessSnapshot>,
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
    let mut static_engines = read_linux_static_gpu_engines(card_path, dev_path);
    static_engines.extend(fdinfo_observed_engines);
    static_engines.sort();
    static_engines.dedup();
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
        processes,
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

#[cfg(any(target_os = "macos", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MacGpuClientSample {
    pub registry_entry_id: u64,
    pub pid: u32,
    pub gpu_time_ns: Option<u64>,
    pub queue_count: u32,
}

#[cfg(any(target_os = "macos", test))]
pub(crate) fn is_macos_accel_client_class(class_name: &str) -> bool {
    class_name.starts_with("AGX") || class_name.contains("Accel")
}

#[cfg(any(target_os = "macos", test))]
pub(crate) fn parse_macos_user_client_creator(raw: &str) -> Option<u32> {
    let rest = raw.trim().strip_prefix("pid ")?;
    let digits = rest.split(',').next()?.trim();
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse::<u32>().ok().filter(|&pid| pid > 0)
}

#[cfg(any(target_os = "macos", test))]
type MacClientBaseline = HashMap<(u64, u32), (std::time::Instant, u64, u32)>;

#[cfg(any(target_os = "macos", test))]
fn compute_macos_gpu_process_deltas(
    prev: &MacClientBaseline,
    curr: &[MacGpuClientSample],
    now: std::time::Instant,
) -> (Vec<GpuProcessSnapshot>, MacClientBaseline) {
    let mut next_cache: MacClientBaseline = HashMap::with_capacity(curr.len());
    let mut by_pid: HashMap<u32, Option<f32>> = HashMap::new();

    for sample in curr {
        if sample.pid == 0 {
            continue;
        }
        let key = (sample.registry_entry_id, sample.pid);
        let mut delta_pct: Option<f32> = None;
        if let Some(curr_ns) = sample.gpu_time_ns {
            if let Some(&(prev_at, prev_ns, prev_queues)) = prev.get(&key) {
                if prev_queues == sample.queue_count && curr_ns >= prev_ns && now >= prev_at {
                    let elapsed_ns = now.saturating_duration_since(prev_at).as_nanos();
                    if elapsed_ns > 0 {
                        let gpu_delta = u128::from(curr_ns - prev_ns);
                        let pct = ((gpu_delta as f64 / elapsed_ns as f64) * 100.0).clamp(0.0, 100.0)
                            as f32;
                        delta_pct = Some(pct);
                    }
                }
            }
            next_cache.insert(key, (now, curr_ns, sample.queue_count));
        }

        by_pid
            .entry(sample.pid)
            .and_modify(|acc| {
                if let Some(p) = delta_pct {
                    *acc = Some((acc.unwrap_or(0.0) + p).clamp(0.0, 100.0));
                }
            })
            .or_insert(delta_pct);
    }

    let mut out: Vec<GpuProcessSnapshot> = by_pid
        .into_iter()
        .map(|(pid, util_pct)| GpuProcessSnapshot {
            pid,
            kind: GpuProcessKind::Unknown,
            util_pct,
            mem_bytes: None,
            engines: Vec::new(),
        })
        .collect();
    sort_gpu_processes(&mut out);
    (out, next_cache)
}

#[cfg(target_os = "macos")]
impl GpuCollector {
    fn sample_macos(&mut self, include_processes: bool) -> Vec<GpuLiveSnapshot> {
        let apple_clock_mhz = self.gpu_clock.as_mut().and_then(|s| s.sample_gpu_mhz());
        let now = std::time::Instant::now();
        let mut active_ids = std::collections::HashSet::new();
        let out = crate::macos_ffi::detect_gpu_usage_live(include_processes)
            .into_iter()
            .map(|live_entry| {
                let entry = live_entry.usage;
                let mem_util_pct =
                    compute_vram_util_pct(entry.vram_used_bytes, entry.vram_total_bytes);
                let name = entry.name.unwrap_or_else(|| "GPU".to_string());
                let vendor = infer_gpu_vendor_from_name(&name).map(str::to_string);
                let clock_mhz = if vendor.as_deref() == Some("Apple") {
                    apple_clock_mhz
                } else {
                    None
                };
                let processes = if include_processes && live_entry.registry_id != 0 {
                    active_ids.insert(live_entry.registry_id);
                    let prev = self
                        .prev_mac_clients
                        .get(&live_entry.registry_id)
                        .cloned()
                        .unwrap_or_default();
                    let (procs, next) =
                        compute_macos_gpu_process_deltas(&prev, &live_entry.clients, now);
                    self.prev_mac_clients.insert(live_entry.registry_id, next);
                    procs
                } else {
                    Vec::new()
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
                    processes,
                    ..GpuLiveSnapshot::default()
                }
            })
            .collect();
        if include_processes {
            self.prev_mac_clients
                .retain(|id, _| active_ids.contains(id));
        }
        out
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
        assert!(snap.processes.is_empty());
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
            (100, "7".to_string()),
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
            (100, "7".to_string()),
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
            (999, "1".to_string()),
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

        let nvml = build_nvml_gpu_engines(Some(45), Some(15), Some(20), Some(8));
        assert_eq!(nvml.len(), 4);
        assert_eq!(nvml[0].name, "GFX");
        assert_eq!(nvml[1].name, "Decode");
        assert_eq!(nvml[2].name, "Encode");
        assert_eq!(nvml[3].name, "JPEG");
        assert_eq!(nvml[3].util_pct, 8.0);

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
            processes: vec![GpuProcessSnapshot {
                pid: 4242,
                kind: GpuProcessKind::Graphics,
                util_pct: Some(12.0),
                mem_bytes: Some(512 * 1024 * 1024),
                engines: Vec::new(),
            }],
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
            processes: vec![GpuProcessSnapshot {
                pid: 9999,
                kind: GpuProcessKind::Compute,
                util_pct: Some(50.0),
                mem_bytes: None,
                engines: Vec::new(),
            }],
        };
        let mut d3d_empty_procs = d3d.clone();
        d3d_empty_procs.processes.clear();
        let nvml_clone = nvml.clone();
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
        // D3DKMT per-process list takes precedence when non-empty.
        assert_eq!(d3d.processes.len(), 1);
        assert_eq!(d3d.processes[0].pid, 4242);
        // When D3DKMT list is empty (e.g. TCC mode), fall back to NVML processes.
        merge_windows_nvml_into_d3dkmt(&mut d3d_empty_procs, nvml_clone);
        assert_eq!(d3d_empty_procs.processes.len(), 1);
        assert_eq!(d3d_empty_procs.processes[0].pid, 9999);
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
            ((100, "13".to_string()), parsed.data),
            (
                (200, "14".to_string()),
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
            (300, "1".to_string()),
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
        assert!(read_linux_static_gpu_engines(&empty_card, &empty_dev).is_empty());

        // Active RC6 idle (0 MHz) -> Some(0), positive overrides 0.
        let rc6_card = base.join("rc6");
        let rc6_dev = rc6_card.join("device");
        std::fs::create_dir_all(&rc6_dev).unwrap();
        std::fs::write(rc6_card.join("gt_act_freq_mhz"), "0\n").unwrap();
        std::fs::write(rc6_card.join("gt_cur_freq_mhz"), "0\n").unwrap();
        assert_eq!(read_intel_drm_clock_mhz(&rc6_card, &rc6_dev), Some(0));
        std::fs::write(rc6_card.join("gt_cur_freq_mhz"), "350\n").unwrap();
        assert_eq!(read_intel_drm_clock_mhz(&rc6_card, &rc6_dev), Some(350));

        // Intel xe layout (clocks + tile0/gt0/engines).
        let xe_card = base.join("xe");
        let xe_dev = xe_card.join("device");
        std::fs::create_dir_all(xe_dev.join("tile0/gt0/freq0")).unwrap();
        std::fs::write(xe_dev.join("tile0/gt0/freq0/act_freq"), "800\n").unwrap();
        assert_eq!(read_intel_drm_clock_mhz(&xe_card, &xe_dev), Some(800));
        for eng in ["rcs", "bcs", "vcs", "vecs", "ccs"] {
            std::fs::create_dir_all(xe_dev.join("tile0/gt0/engines").join(eng)).unwrap();
        }
        assert_eq!(
            read_linux_static_gpu_engines(&xe_card, &xe_dev),
            vec![
                (GpuEngineKind::Graphics, "GFX".to_string()),
                (GpuEngineKind::Compute, "Compute".to_string()),
                (GpuEngineKind::Copy, "Copy".to_string()),
                (GpuEngineKind::Video, "Media".to_string()),
                (GpuEngineKind::VideoEnhance, "VPE".to_string()),
            ]
        );

        // Static i915 engine directory with duplicate video class (vcs0 + vcs1).
        for eng in ["bcs0", "rcs0", "vcs0", "vcs1", "vecs0"] {
            let dir = rc6_card.join("engine").join(eng);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("name"), format!("{eng}\n")).unwrap();
        }
        assert_eq!(
            read_linux_static_gpu_engines(&rc6_card, &rc6_dev),
            vec![
                (GpuEngineKind::Graphics, "GFX".to_string()),
                (GpuEngineKind::Copy, "Copy".to_string()),
                (GpuEngineKind::Video, "Media".to_string()),
                (GpuEngineKind::VideoEnhance, "VPE".to_string()),
            ]
        );

        // AMD amdgpu ip_discovery layout: real VCN-era GPUs expose `UVD` (shared HWID 12)
        // without `VCE`, which must map to unified `Media`; ignores SMU, UMC, DCN.
        let amd_card = base.join("amd");
        let amd_dev = amd_card.join("device");
        for ip in ["GC", "SDMA0", "SDMA1", "UVD", "VPE", "SMU", "UMC", "DCN"] {
            std::fs::create_dir_all(amd_dev.join("ip_discovery/die/0").join(ip)).unwrap();
        }
        assert_eq!(
            read_linux_static_gpu_engines(&amd_card, &amd_dev),
            vec![
                (GpuEngineKind::Graphics, "GFX".to_string()),
                (GpuEngineKind::Compute, "Compute".to_string()),
                (GpuEngineKind::Copy, "Copy".to_string()),
                (GpuEngineKind::Video, "Media".to_string()),
                (GpuEngineKind::VideoEnhance, "VPE".to_string()),
            ]
        );

        // Legacy AMD UVD + VCE blocks map to split Decode / Encode.
        let amd_old_card = base.join("amd_old");
        let amd_old_dev = amd_old_card.join("device");
        for ip in ["UVD", "VCE"] {
            std::fs::create_dir_all(amd_old_dev.join("ip_discovery/die/0").join(ip)).unwrap();
        }
        assert_eq!(
            read_linux_static_gpu_engines(&amd_old_card, &amd_old_dev),
            vec![
                (GpuEngineKind::VideoDecode, "Decode".to_string()),
                (GpuEngineKind::VideoEncode, "Encode".to_string()),
            ]
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn collect_drm_clients_and_split_codec_suppress_redundant_media() {
        let mut clients = HashMap::new();
        clients.insert(
            (42, "1".to_string()),
            DrmClientEngines {
                engines: HashMap::from([
                    ("gfx".to_string(), 100),
                    ("vcn_dec0".to_string(), 0),
                    ("vcn_enc0".to_string(), 0),
                ]),
                ..Default::default()
            },
        );
        let observed = collect_drm_client_engine_classes(&clients);
        assert_eq!(
            observed,
            vec![
                (GpuEngineKind::Graphics, "GFX".to_string()),
                (GpuEngineKind::VideoDecode, "Decode".to_string()),
                (GpuEngineKind::VideoEncode, "Encode".to_string()),
            ]
        );

        // Static-only split Decode/Encode + static Media with no measured vcn_busy_pct suppresses
        // duplicate static Media so only GFX, Decode, and Encode remain.
        let mut static_engines = vec![(GpuEngineKind::Video, "Media".to_string())];
        static_engines.extend(observed);
        static_engines.sort();
        static_engines.dedup();
        let merged_static_only =
            merge_linux_gpu_engines(Vec::new(), None, None, None, &static_engines);
        assert_eq!(
            merged_static_only,
            vec![
                GpuEngineSnapshot {
                    name: "GFX".to_string(),
                    kind: GpuEngineKind::Graphics,
                    util_pct: 0.0,
                },
                GpuEngineSnapshot {
                    name: "Decode".to_string(),
                    kind: GpuEngineKind::VideoDecode,
                    util_pct: 0.0,
                },
                GpuEngineSnapshot {
                    name: "Encode".to_string(),
                    kind: GpuEngineKind::VideoEncode,
                    util_pct: 0.0,
                },
            ]
        );

        // Static-only split Decode/Encode never drops a real measured vcn_busy_pct counter.
        let merged_with_vcn =
            merge_linux_gpu_engines(Vec::new(), None, Some(35), None, &static_engines);
        assert_eq!(
            merged_with_vcn,
            vec![
                GpuEngineSnapshot {
                    name: "GFX".to_string(),
                    kind: GpuEngineKind::Graphics,
                    util_pct: 0.0,
                },
                GpuEngineSnapshot {
                    name: "Decode".to_string(),
                    kind: GpuEngineKind::VideoDecode,
                    util_pct: 0.0,
                },
                GpuEngineSnapshot {
                    name: "Encode".to_string(),
                    kind: GpuEngineKind::VideoEncode,
                    util_pct: 0.0,
                },
                GpuEngineSnapshot {
                    name: "Media".to_string(),
                    kind: GpuEngineKind::Video,
                    util_pct: 35.0,
                },
            ]
        );

        // Live split Decode/Encode engines DO suppress vcn_busy_pct and static Media.
        let live_split = vec![
            GpuEngineSnapshot {
                name: "Decode".to_string(),
                kind: GpuEngineKind::VideoDecode,
                util_pct: 18.0,
            },
            GpuEngineSnapshot {
                name: "Encode".to_string(),
                kind: GpuEngineKind::VideoEncode,
                util_pct: 12.0,
            },
        ];
        let merged_live_split =
            merge_linux_gpu_engines(live_split, None, Some(35), None, &static_engines);
        assert_eq!(
            merged_live_split,
            vec![
                GpuEngineSnapshot {
                    name: "GFX".to_string(),
                    kind: GpuEngineKind::Graphics,
                    util_pct: 0.0,
                },
                GpuEngineSnapshot {
                    name: "Decode".to_string(),
                    kind: GpuEngineKind::VideoDecode,
                    util_pct: 18.0,
                },
                GpuEngineSnapshot {
                    name: "Encode".to_string(),
                    kind: GpuEngineKind::VideoEncode,
                    util_pct: 12.0,
                },
            ]
        );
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

    #[test]
    fn drm_fdinfo_legacy_memory_dedupe_and_per_process_deltas() {
        let amd_legacy = "\
drm-driver:\tamdgpu
drm-client-id:\t99
drm-pdev:\t0000:c4:00.0
drm-memory-vram:\t100 MiB
drm-memory-gtt:\t16 MiB
drm-memory-cpu:\t8 MiB
drm-engine-gfx:\t500 ms
";
        let parsed = parse_drm_fdinfo_gpu_engines(amd_legacy).expect("legacy amdgpu");
        assert_eq!(
            parsed.data.mem_legacy.get("vram"),
            Some(&(100 * 1024 * 1024))
        );
        assert_eq!(parsed.data.mem_legacy.get("gtt"), Some(&(16 * 1024 * 1024)));
        assert!(!parsed.data.mem_legacy.contains_key("cpu"));

        // Inherited client-id 99 across parent 100 and forked child 250 collapses to PID 100.
        let mut child = parsed.data.clone();
        child.engines.insert("gfx".to_string(), 750_000_000);
        let raw = HashMap::from([
            ((250, "99".to_string()), child),
            ((100, "99".to_string()), parsed.data),
            (
                (300, "pid:300".to_string()),
                DrmClientEngines {
                    engines: HashMap::from([("compute".to_string(), 200_000_000)]),
                    mem_resident: HashMap::from([("system0".to_string(), 32 * 1024 * 1024)]),
                    ..Default::default()
                },
            ),
            (
                (301, "pid:301".to_string()),
                DrmClientEngines {
                    engines: HashMap::from([("compute".to_string(), 100_000_000)]),
                    mem_resident: HashMap::from([("system0".to_string(), 16 * 1024 * 1024)]),
                    ..Default::default()
                },
            ),
        ]);
        let deduped = dedupe_drm_clients(&raw);
        assert_eq!(deduped.len(), 3);
        assert!(deduped.contains_key(&(100, "99".to_string())));
        assert!(!deduped.contains_key(&(250, "99".to_string())));
        assert_eq!(
            deduped
                .get(&(100, "99".to_string()))
                .unwrap()
                .engines
                .get("gfx"),
            Some(&750_000_000)
        );
        // Tick 1 (no baseline) reports util_pct: None while preserving VRAM and kind.
        let tick1 = compute_drm_process_snapshots(None, &deduped, 0.0);
        assert_eq!(tick1.len(), 3);
        let p100 = tick1.iter().find(|p| p.pid == 100).unwrap();
        assert_eq!(p100.kind, GpuProcessKind::Graphics);
        assert_eq!(p100.util_pct, None);
        assert_eq!(p100.mem_bytes, Some(100 * 1024 * 1024));
        let p300 = tick1.iter().find(|p| p.pid == 300).unwrap();
        assert_eq!(p300.kind, GpuProcessKind::Compute);
        assert_eq!(p300.mem_bytes, Some(32 * 1024 * 1024));

        // Tick 2: PID 100 opens second client 101 and advances GFX by 250ms over 1.0s => 25%.
        let mut curr = deduped.clone();
        curr.get_mut(&(100, "99".to_string()))
            .unwrap()
            .engines
            .insert("gfx".to_string(), 1_000_000_000);
        curr.insert(
            (100, "101".to_string()),
            DrmClientEngines {
                engines: HashMap::from([("compute".to_string(), 50_000_000)]),
                mem_legacy: HashMap::from([("vram".to_string(), 20 * 1024 * 1024)]),
                ..Default::default()
            },
        );
        // PID 300 stays idle (0%), PID 301 advances by 400ms => 40%.
        curr.get_mut(&(301, "pid:301".to_string()))
            .unwrap()
            .engines
            .insert("compute".to_string(), 500_000_000);
        let tick2 = compute_drm_process_snapshots(Some(&deduped), &curr, 1.0);
        assert_eq!(tick2[0].pid, 301);
        assert_eq!(tick2[0].util_pct, Some(40.0));
        assert_eq!(tick2[1].pid, 100);
        assert_eq!(tick2[1].kind, GpuProcessKind::GraphicsAndCompute);
        assert_eq!(tick2[1].util_pct, Some(25.0));
        assert_eq!(tick2[1].mem_bytes, Some(120 * 1024 * 1024));
        assert_eq!(tick2[2].pid, 300);
        assert_eq!(tick2[2].util_pct, Some(0.0));
    }

    #[test]
    fn merge_nvml_gpu_processes_dedupes_filters_bug110_and_handles_idle() {
        use crate::gpu_usage::{NvmlProcessUtilizationSample, NVML_VALUE_NOT_AVAILABLE};

        let gfx = [(100, 128 * 1024 * 1024), (200, NVML_VALUE_NOT_AVAILABLE)];
        let compute = [
            (100, 256 * 1024 * 1024), // same PID -> GraphicsAndCompute, max mem 256 MiB
            (300, 64 * 1024 * 1024),
        ];
        let samples = [
            // Stale timestamp (<= last_seen_ts = 1000) ignored.
            NvmlProcessUtilizationSample {
                pid: 100,
                timestamp: 900,
                sm_util: 99,
                mem_util: 0,
                enc_util: 0,
                dec_util: 0,
            },
            // Bogus >100% sample ignored (nvtop bug #110).
            NvmlProcessUtilizationSample {
                pid: 100,
                timestamp: 1500,
                sm_util: 140,
                mem_util: 0,
                enc_util: 0,
                dec_util: 0,
            },
            // Unknown PID ignored.
            NvmlProcessUtilizationSample {
                pid: 999,
                timestamp: 2000,
                sm_util: 50,
                mem_util: 0,
                enc_util: 0,
                dec_util: 0,
            },
            // Valid sample for PID 100 (GFX 30%, Decode 45%).
            NvmlProcessUtilizationSample {
                pid: 100,
                timestamp: 1800,
                sm_util: 30,
                mem_util: 10,
                enc_util: 0,
                dec_util: 45,
            },
            // Valid sample for PID 300 (Compute 70%).
            NvmlProcessUtilizationSample {
                pid: 300,
                timestamp: 1700,
                sm_util: 70,
                mem_util: 20,
                enc_util: 0,
                dec_util: 0,
            },
        ];
        let mut last_ts = 1000;
        let out = merge_nvml_gpu_processes(&gfx, &compute, Some(&samples), &mut last_ts);
        assert_eq!(last_ts, 1800);
        assert_eq!(out.len(), 3);
        assert_eq!(out[0].pid, 300);
        assert_eq!(out[0].kind, GpuProcessKind::Compute);
        assert_eq!(out[0].util_pct, Some(70.0));
        assert_eq!(out[0].engines[0].name, "Compute");
        assert_eq!(out[1].pid, 100);
        assert_eq!(out[1].kind, GpuProcessKind::GraphicsAndCompute);
        assert_eq!(out[1].util_pct, Some(45.0));
        assert_eq!(out[1].mem_bytes, Some(256 * 1024 * 1024));
        assert_eq!(out[1].engines.len(), 2);
        // PID 200 had no sample -> 0.0% with stable GFX engine row, and WDDM sentinel mem_bytes -> None.
        assert_eq!(out[2].pid, 200);
        assert_eq!(out[2].util_pct, Some(0.0));
        assert_eq!(out[2].mem_bytes, None);
        assert_eq!(
            out[2].engines,
            vec![GpuEngineSnapshot {
                name: "GFX".to_string(),
                kind: GpuEngineKind::Graphics,
                util_pct: 0.0,
            }]
        );

        // When utilization API is unsupported (`samples = None`), leave `util_pct` as `None` and `engines` empty.
        let mut ts2 = 0;
        let no_util = merge_nvml_gpu_processes(&[(200, 1024)], &[], None, &mut ts2);
        assert_eq!(no_util[0].util_pct, None);
        assert_eq!(no_util[0].mem_bytes, Some(1024));
        assert!(no_util[0].engines.is_empty());

        // When `NVML_ERROR_NOT_FOUND` yields `Some(&[])`, active PIDs report 0.0% idle with stable engines.
        let idle = merge_nvml_gpu_processes(&[(200, 1024)], &[(300, 2048)], Some(&[]), &mut ts2);
        let idle_gfx = idle.iter().find(|p| p.pid == 200).unwrap();
        assert_eq!(idle_gfx.util_pct, Some(0.0));
        assert_eq!(
            idle_gfx.engines,
            vec![GpuEngineSnapshot {
                name: "GFX".to_string(),
                kind: GpuEngineKind::Graphics,
                util_pct: 0.0,
            }]
        );
        let idle_comp = idle.iter().find(|p| p.pid == 300).unwrap();
        assert_eq!(idle_comp.util_pct, Some(0.0));
        assert_eq!(
            idle_comp.engines,
            vec![GpuEngineSnapshot {
                name: "Compute".to_string(),
                kind: GpuEngineKind::Compute,
                util_pct: 0.0,
            }]
        );
    }

    #[test]
    fn macos_gpu_process_parsing_and_delta_handling() {
        assert_eq!(
            parse_macos_user_client_creator("pid 482, WindowServer"),
            Some(482)
        );
        assert_eq!(parse_macos_user_client_creator("pid 0, kernel"), None);
        assert_eq!(parse_macos_user_client_creator("pid -1, bad"), None);
        assert_eq!(parse_macos_user_client_creator("WindowServer"), None);
        assert!(is_macos_accel_client_class("AGXDeviceUserClient"));
        assert!(is_macos_accel_client_class(
            "AMDRadeonX6000_AMDAccelContext"
        ));
        assert!(!is_macos_accel_client_class("IOUserClient"));

        let t0 = std::time::Instant::now();
        let t1 = t0 + std::time::Duration::from_secs(1);
        let tick1_samples = [
            MacGpuClientSample {
                registry_entry_id: 1,
                pid: 482,
                gpu_time_ns: Some(500_000_000),
                queue_count: 2,
            },
            MacGpuClientSample {
                registry_entry_id: 2,
                pid: 482,
                gpu_time_ns: Some(100_000_000),
                queue_count: 1,
            },
            MacGpuClientSample {
                registry_entry_id: 3,
                pid: 900,
                gpu_time_ns: Some(1_000_000_000),
                queue_count: 1,
            },
        ];
        let (p1, cache1) = compute_macos_gpu_process_deltas(&HashMap::new(), &tick1_samples, t0);
        assert_eq!(p1.len(), 2);
        assert!(p1.iter().all(|p| p.util_pct.is_none()));

        // Tick 2: PID 482 gains 350ms + 250ms = 60% over 1s; PID 900 changes queue_count -> None.
        let tick2_samples = [
            MacGpuClientSample {
                registry_entry_id: 1,
                pid: 482,
                gpu_time_ns: Some(850_000_000),
                queue_count: 2,
            },
            MacGpuClientSample {
                registry_entry_id: 2,
                pid: 482,
                gpu_time_ns: Some(350_000_000),
                queue_count: 1,
            },
            MacGpuClientSample {
                registry_entry_id: 3,
                pid: 900,
                gpu_time_ns: Some(5_000_000_000),
                queue_count: 2,
            },
        ];
        let (p2, cache2) = compute_macos_gpu_process_deltas(&cache1, &tick2_samples, t1);
        assert_eq!(p2[0].pid, 482);
        let u = p2[0].util_pct.expect("pid 482 util");
        assert!((u - 60.0).abs() < 0.01, "expected ~60%, got {u}");
        assert_eq!(p2[1].pid, 900);
        assert_eq!(p2[1].util_pct, None);

        // Counter reset on PID 482 re-baselines cleanly to `None`.
        let t2 = t1 + std::time::Duration::from_secs(1);
        let tick3_samples = [MacGpuClientSample {
            registry_entry_id: 1,
            pid: 482,
            gpu_time_ns: Some(10_000_000),
            queue_count: 2,
        }];
        let (p3, _) = compute_macos_gpu_process_deltas(&cache2, &tick3_samples, t2);
        assert_eq!(p3[0].util_pct, None);
    }

    #[test]
    fn drm_fdinfo_full_scan_cadence_and_transitions() {
        let t0 = std::time::Instant::now();
        // Tick 1 always scans.
        assert!(should_full_scan_drm_fdinfo(None, false, false, t0));
        assert!(should_full_scan_drm_fdinfo(None, false, true, t0));

        // Background cadence: 5s.
        assert!(!should_full_scan_drm_fdinfo(
            Some(t0),
            false,
            false,
            t0 + std::time::Duration::from_secs(4)
        ));
        assert!(should_full_scan_drm_fdinfo(
            Some(t0),
            false,
            false,
            t0 + std::time::Duration::from_secs(5)
        ));

        // Process cadence: 3s.
        assert!(!should_full_scan_drm_fdinfo(
            Some(t0),
            true,
            true,
            t0 + std::time::Duration::from_secs(2)
        ));
        assert!(should_full_scan_drm_fdinfo(
            Some(t0),
            true,
            true,
            t0 + std::time::Duration::from_secs(3)
        ));

        // Background -> process view triggers immediate discovery scan.
        assert!(should_full_scan_drm_fdinfo(
            Some(t0),
            false,
            true,
            t0 + std::time::Duration::from_millis(500)
        ));

        // Process -> background -> process within 3s stays on the cached fast path.
        assert!(!should_full_scan_drm_fdinfo(
            Some(t0),
            true,
            false,
            t0 + std::time::Duration::from_secs(1)
        ));
        assert!(!should_full_scan_drm_fdinfo(
            Some(t0),
            true,
            true,
            t0 + std::time::Duration::from_secs(2)
        ));
    }

    #[test]
    fn is_drm_dri_target_matches_dri_prefix_only() {
        assert!(is_drm_dri_target(b"/dev/dri/renderD128"));
        assert!(is_drm_dri_target(b"/dev/dri/card1"));
        assert!(!is_drm_dri_target(b"/dev/dri"));
        assert!(!is_drm_dri_target(b"/dev/null"));
        assert!(!is_drm_dri_target(b"pipe:[12345]"));
    }
}
