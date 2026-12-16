// SPDX-FileCopyrightText: 2026 Ken Tobias
// SPDX-License-Identifier: GPL-3.0-or-later

//! Cross-platform live Neural Processing Unit (NPU) utilization detection (`npu-usage`).
//!
//! - **macOS (Apple Silicon):** Reads cumulative `IOP State` residency ticks from `RTBuddy(ANE)`
//!   above `H11ANEIn` via `/usr/lib/libIOReport.dylib` (`IOReportCopyChannelsForDriver`, ~0.3 ms
//!   unprivileged, no `sudo`).
//! - **Linux:** Checks `device/power/runtime_status == "suspended"` first so idle devices stay
//!   asleep. Uses `device/npu_busy_time_us` (Intel `intel_vpu` / `ivpu`, kernel 6.11+) when
//!   exposed, otherwise scans readable `/proc/<pid>/fd/*` entries pointing to `/dev/accel/*` and
//!   diffs `drm-engine-npu` from `/proc/<pid>/fdinfo/<fd>` for `amdxdna` (kernel 6.14+),
//!   summing only clients present in both snapshots to avoid spikes on newly opened contexts.
//! - **Windows:** Enumerates MCDM (`ComputeOnly`) NPU adapters via WDDM `D3DKMTEnumAdapters3`
//!   (`gdi32.dll`), reading resident segment memory, node frequency (`NODEPERFDATA`), and
//!   100-ns `RunningTime` tick deltas without PDH startup cost.
//! - **Others:** Returns `None` cleanly.

#[cfg(any(target_os = "linux", test))]
use std::collections::HashMap;
#[cfg(any(target_os = "linux", target_os = "windows"))]
use std::time::Instant;

/// Raw live utilization, memory, and frequency counters for one NPU.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NpuUsageEntry {
    /// Optional human-readable accelerator name (included when multiple NPUs report metrics).
    pub name: Option<String>,
    /// OS device identifier (for example `"accel0"` on Linux or `"ane0"` on macOS).
    pub device_id: Option<String>,
    /// Core NPU utilization percentage (`0..=100`), if computed from a counter delta.
    pub util_pct: Option<u32>,
    /// Used NPU memory in bytes, if reported.
    pub mem_used_bytes: Option<u64>,
    /// Current operating frequency in MHz, if reported.
    pub freq_mhz: Option<u64>,
    /// `true` when the accelerator is runtime-suspended and was intentionally not woken.
    pub suspended: bool,
}

/// Cumulative Apple Neural Engine `IOP State` residency ticks from `IOReport`.
#[cfg(any(target_os = "macos", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MacAneTicks {
    /// Cumulative ticks spent in the active `Running` state.
    pub active_ticks: u64,
    /// Cumulative ticks across all non-negative residency states.
    pub total_ticks: u64,
}

/// Extracts [`MacAneTicks`] from `(state_name, residency_ticks)` pairs of an ANE `IOP State`
/// channel.
///
/// Returns `None` when no `Running` state is present or the total residency is zero.
#[cfg(any(target_os = "macos", test))]
pub fn extract_ane_state_ticks(states: &[(&str, i64)]) -> Option<MacAneTicks> {
    let mut active_ticks = 0u64;
    let mut total_ticks = 0u64;
    let mut saw_running = false;
    for &(name, ticks) in states {
        if ticks < 0 {
            continue;
        }
        let val = ticks as u64;
        total_ticks = total_ticks.saturating_add(val);
        if name.trim().eq_ignore_ascii_case("running") {
            saw_running = true;
            active_ticks = active_ticks.saturating_add(val);
        }
    }
    (saw_running && total_ticks > 0).then_some(MacAneTicks {
        active_ticks,
        total_ticks,
    })
}

/// Computes rounded ANE utilization percentage (`0..=100`) between two [`MacAneTicks`] snapshots.
#[cfg(any(target_os = "macos", test))]
pub fn compute_macos_ane_usage(prev: MacAneTicks, curr: MacAneTicks) -> Option<u32> {
    let delta_total = curr.total_ticks.saturating_sub(prev.total_ticks);
    if delta_total == 0 {
        return None;
    }
    let delta_active = curr.active_ticks.saturating_sub(prev.active_ticks);
    Some(
        ((delta_active as f64 / delta_total as f64) * 100.0)
            .clamp(0.0, 100.0)
            .round() as u32,
    )
}

/// Parsed NPU engine fields from a Linux `/proc/<pid>/fdinfo/<fd>` DRM client file.
#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DrmFdinfoNpu {
    /// `drm-client-id:` identifier used to deduplicate shared file descriptors.
    pub client_id: Option<String>,
    /// `drm-pdev:` PCI slot address (e.g. `0000:c5:00.1`).
    pub pdev: Option<String>,
    /// `drm-driver:` kernel driver name (e.g. `amdxdna`).
    pub driver: Option<String>,
    /// Cumulative `drm-engine-npu:` busy time converted to nanoseconds.
    pub busy_ns: u64,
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

/// Parses a Linux DRM `fdinfo` file for an NPU accelerator client (`drm-engine-npu:`).
#[cfg(any(target_os = "linux", test))]
pub fn parse_drm_fdinfo_npu(content: &str) -> Option<DrmFdinfoNpu> {
    let mut out = DrmFdinfoNpu::default();
    let mut saw_engine = false;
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
            "drm-pdev" => out.pdev = Some(val.to_string()),
            "drm-engine-npu" => {
                if let Some(ns) = parse_engine_duration_ns(val) {
                    out.busy_ns = ns;
                    saw_engine = true;
                }
            }
            _ => {}
        }
    }
    saw_engine.then_some(out)
}

/// Raw Linux counter source sampled for one `/sys/class/accel/accel*` device.
#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinuxNpuCounter {
    /// Cumulative busy microseconds from `device/npu_busy_time_us` (Intel `intel_vpu` / `ivpu`).
    BusyTimeUs(u64),
    /// Per-client cumulative busy nanoseconds keyed by `"{pid}:{client_id}"` (`amdxdna`).
    FdinfoClients(HashMap<String, u64>),
}

/// Raw snapshot for one Linux NPU device.
#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinuxNpuSample {
    /// Sysfs node name (e.g. `"accel0"`).
    pub device_id: String,
    /// Formatted accelerator display name.
    pub name: String,
    /// `true` when `device/power/runtime_status` reported `"suspended"`.
    pub suspended: bool,
    /// Optional memory usage in bytes (when exposed by the driver).
    pub mem_used_bytes: Option<u64>,
    /// Optional current operating frequency in MHz.
    pub freq_mhz: Option<u64>,
    /// Optional hardware-filtered utilization percentage (`0..=100`, e.g. AMD `gpu_metrics` IPU).
    pub hw_util_pct: Option<u32>,
    /// Raw counter snapshot used for delta computation.
    pub counter: Option<LinuxNpuCounter>,
}

/// Summarizes AMD `gpu_metrics_v3_0` per-column IPU/NPU busy percentages (`0..=100`).
#[cfg(any(target_os = "linux", test))]
pub fn summarize_amd_ipu_activity(cols: &[u32]) -> Option<u32> {
    cols.iter().copied().filter(|&v| v <= 100).max()
}

/// Computes utilization entries between two Linux NPU snapshots taken `elapsed_secs` apart.
///
/// Runtime-suspended devices report `util_pct: Some(0)` without waking hardware. For `amdxdna`
/// `fdinfo` maps, only client keys present in **both** snapshots contribute to the delta so
/// newly opened clients never produce spurious spikes; zero active clients reports `0%`.
#[cfg(any(target_os = "linux", test))]
pub fn compute_linux_npu_usage(
    prev: &[LinuxNpuSample],
    curr: &[LinuxNpuSample],
    elapsed_secs: f64,
) -> Vec<NpuUsageEntry> {
    let valid_window = elapsed_secs.is_finite() && elapsed_secs > 0.0;
    curr.iter()
        .map(|now| {
            if now.suspended {
                return NpuUsageEntry {
                    name: Some(now.name.clone()),
                    device_id: Some(now.device_id.clone()),
                    util_pct: Some(0),
                    mem_used_bytes: now.mem_used_bytes,
                    freq_mhz: now.freq_mhz,
                    suspended: true,
                };
            }
            let util_pct = if !valid_window {
                None
            } else {
                let p = prev.iter().find(|item| item.device_id == now.device_id);
                match (
                    p.and_then(|item| item.counter.as_ref()),
                    now.counter.as_ref(),
                ) {
                    (
                        Some(LinuxNpuCounter::BusyTimeUs(prev_us)),
                        Some(LinuxNpuCounter::BusyTimeUs(curr_us)),
                    ) => {
                        let delta_us = curr_us.saturating_sub(*prev_us) as f64;
                        let denom_us = elapsed_secs * 1_000_000.0;
                        Some(((delta_us / denom_us) * 100.0).clamp(0.0, 100.0).round() as u32)
                    }
                    (
                        Some(LinuxNpuCounter::FdinfoClients(prev_clients)),
                        Some(LinuxNpuCounter::FdinfoClients(curr_clients)),
                    ) => {
                        let fd_pct = if curr_clients.is_empty() {
                            Some(0)
                        } else {
                            let mut delta_ns = 0u64;
                            for (key, &curr_ns) in curr_clients {
                                if let Some(&prev_ns) = prev_clients.get(key) {
                                    delta_ns =
                                        delta_ns.saturating_add(curr_ns.saturating_sub(prev_ns));
                                }
                            }
                            let denom_ns = elapsed_secs * 1_000_000_000.0;
                            Some(
                                ((delta_ns as f64 / denom_ns) * 100.0)
                                    .clamp(0.0, 100.0)
                                    .round() as u32,
                            )
                        };
                        if matches!(fd_pct, None | Some(0))
                            && now.hw_util_pct.is_some_and(|h| h > 0)
                        {
                            now.hw_util_pct
                        } else {
                            fd_pct.or(now.hw_util_pct)
                        }
                    }
                    (_, Some(LinuxNpuCounter::FdinfoClients(curr_clients)))
                        if curr_clients.is_empty() =>
                    {
                        now.hw_util_pct.filter(|&h| h > 0).or(Some(0))
                    }
                    _ => now.hw_util_pct,
                }
            };
            NpuUsageEntry {
                name: Some(now.name.clone()),
                device_id: Some(now.device_id.clone()),
                util_pct,
                mem_used_bytes: now.mem_used_bytes,
                freq_mhz: now.freq_mhz,
                suspended: false,
            }
        })
        .collect()
}

/// Formats a byte count cleanly in `GiB` (1 decimal) or `MiB` (whole integer).
fn format_npu_mem_size(bytes: u64) -> String {
    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * 1024 * 1024;
    if bytes >= GIB {
        format!("{:.1} GiB", bytes as f64 / GIB as f64)
    } else {
        format!("{} MiB", bytes / MIB)
    }
}

/// Formats one [`NpuUsageEntry`] into a user-facing summary line, returning `None` when no
/// usable utilization or memory metric is present.
pub fn format_npu_usage_entry(entry: &NpuUsageEntry, include_name: bool) -> Option<String> {
    let util = entry.util_pct.filter(|&p| p <= 100);
    let mem = entry
        .mem_used_bytes
        .filter(|&b| b > 0)
        .map(format_npu_mem_size);

    let body = match (util, mem) {
        (Some(u), Some(m)) => format!("{u}% ({m})"),
        (Some(u), None) => format!("{u}%"),
        (None, Some(m)) => m,
        (None, None) => return None,
    };

    if include_name {
        if let Some(name) = entry
            .name
            .as_deref()
            .map(str::trim)
            .filter(|n| !n.is_empty())
        {
            return Some(format!("{name}: {body}"));
        }
    }
    Some(body)
}

/// Formats all reported NPU usage entries, prefixing device names only when multiple NPUs
/// report metrics.
pub fn format_npu_usage_entries(entries: &[NpuUsageEntry]) -> Vec<String> {
    let valid_count = entries
        .iter()
        .filter(|e| format_npu_usage_entry(e, false).is_some())
        .count();
    let include_name = valid_count > 1;
    entries
        .iter()
        .filter_map(|e| format_npu_usage_entry(e, include_name))
        .collect()
}

/// Opaque cross-platform NPU counter baseline captured at a single instant.
#[derive(Debug, Clone)]
pub(crate) struct NpuUsageSample {
    #[cfg(target_os = "linux")]
    taken_at: Instant,
    #[cfg(target_os = "linux")]
    devices: Vec<LinuxNpuSample>,
    #[cfg(target_os = "macos")]
    ane: (String, MacAneTicks),
    #[cfg(target_os = "windows")]
    taken_at: Instant,
    #[cfg(target_os = "windows")]
    devices: Vec<crate::win_d3dkmt::WindowsNpuSample>,
}

impl NpuUsageSample {
    #[cfg(test)]
    pub(crate) fn dummy_for_test() -> Self {
        Self {
            #[cfg(target_os = "linux")]
            taken_at: Instant::now(),
            #[cfg(target_os = "linux")]
            devices: Vec::new(),
            #[cfg(target_os = "macos")]
            ane: (
                "Apple Neural Engine".to_string(),
                MacAneTicks {
                    active_ticks: 0,
                    total_ticks: 1,
                },
            ),
            #[cfg(target_os = "windows")]
            taken_at: Instant::now(),
            #[cfg(target_os = "windows")]
            devices: Vec::new(),
        }
    }
}

/// Computes utilization entries between two Windows WDDM `D3DKMT` NPU snapshots taken
/// `elapsed_secs` apart (using 100-ns `RunningTime` ticks).
#[cfg(any(target_os = "windows", test))]
pub(crate) fn compute_windows_npu_usage(
    prev: &[crate::win_d3dkmt::WindowsNpuSample],
    curr: &[crate::win_d3dkmt::WindowsNpuSample],
    elapsed_secs: f64,
) -> Vec<NpuUsageEntry> {
    let valid_window = elapsed_secs.is_finite() && elapsed_secs > 0.0;
    let denom = elapsed_secs * crate::win_d3dkmt::RUNNING_TIME_TICKS_PER_SEC;
    curr.iter()
        .map(|now| {
            let util_pct = if !valid_window || now.node_ticks.is_empty() {
                None
            } else if let Some(prev_item) = prev.iter().find(|item| item.luid == now.luid) {
                if prev_item.node_ticks.len() == now.node_ticks.len() {
                    prev_item
                        .node_ticks
                        .iter()
                        .zip(now.node_ticks.iter())
                        .map(|(&p, &c)| {
                            ((c.saturating_sub(p) as f64 / denom) * 100.0).clamp(0.0, 100.0)
                        })
                        .reduce(f64::max)
                        .map(|pct| pct.round() as u32)
                } else {
                    None
                }
            } else {
                None
            };
            NpuUsageEntry {
                name: Some(now.name.clone()),
                device_id: Some(now.device_id.clone()),
                util_pct,
                mem_used_bytes: now.mem_used_bytes,
                freq_mhz: now.freq_mhz,
                suspended: false,
            }
        })
        .collect()
}

#[cfg(target_os = "linux")]
fn scan_linux_accel_fdinfo(
    slot_filter: Option<&str>,
    driver_filter: Option<&str>,
) -> HashMap<String, u64> {
    use std::fs;
    let mut clients: HashMap<String, u64> = HashMap::new();
    let Ok(proc_entries) = fs::read_dir("/proc") else {
        return clients;
    };
    for proc_entry in proc_entries.flatten() {
        let pid_name = proc_entry.file_name();
        let Some(pid_str) = pid_name.to_str() else {
            continue;
        };
        if pid_str.is_empty() || !pid_str.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let fd_dir = proc_entry.path().join("fd");
        let Ok(fds) = fs::read_dir(&fd_dir) else {
            continue;
        };
        for fd_entry in fds.flatten() {
            let Ok(target) = fs::read_link(fd_entry.path()) else {
                continue;
            };
            if !target.to_string_lossy().starts_with("/dev/accel/") {
                continue;
            }
            let fd_name = fd_entry.file_name();
            let fdinfo_path = proc_entry.path().join("fdinfo").join(fd_name);
            let Ok(content) = fs::read_to_string(fdinfo_path) else {
                continue;
            };
            let Some(parsed) = parse_drm_fdinfo_npu(&content) else {
                continue;
            };
            let matches_dev =
                if let (Some(want_slot), Some(got_slot)) = (slot_filter, parsed.pdev.as_deref()) {
                    got_slot.eq_ignore_ascii_case(want_slot)
                } else if let (Some(want_drv), Some(got_drv)) =
                    (driver_filter, parsed.driver.as_deref())
                {
                    got_drv == want_drv
                } else {
                    true
                };
            if !matches_dev {
                continue;
            }
            let cid = parsed.client_id.unwrap_or_else(|| "0".to_string());
            let key = format!("{pid_str}:{cid}");
            clients
                .entry(key)
                .and_modify(|v| *v = (*v).max(parsed.busy_ns))
                .or_insert(parsed.busy_ns);
        }
    }
    clients
}

#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, PartialEq, Eq)]
struct AmdGpuIpuCandidate {
    pci_slot: Option<String>,
    ipu_util_pct: u32,
}

#[cfg(any(target_os = "linux", test))]
fn pci_domain(slot: &str) -> Option<&str> {
    let mut parts = slot.trim().split(':');
    let domain = parts.next()?;
    let bus = parts.next()?;
    let dev_fn = parts.next()?;
    if parts.next().is_some()
        || domain.is_empty()
        || bus.is_empty()
        || dev_fn.is_empty()
        || !domain.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    Some(domain)
}

#[cfg(any(target_os = "linux", test))]
fn pci_bus(slot: &str) -> Option<&str> {
    let trimmed = slot.trim();
    pci_domain(trimmed)?;
    let (bus_prefix, dev_fn) = trimmed.rsplit_once(':')?;
    (!dev_fn.is_empty() && dev_fn.contains('.')).then_some(bus_prefix)
}

#[cfg(any(target_os = "linux", test))]
fn select_amdgpu_ipu_util_pct(
    npu_slot: Option<&str>,
    all_amd_npu_slots: &[Option<&str>],
    candidates: &[AmdGpuIpuCandidate],
) -> Option<u32> {
    if let Some(dom) = npu_slot.and_then(pci_domain) {
        let npus_in_dom = all_amd_npu_slots
            .iter()
            .filter_map(|s| s.and_then(pci_domain))
            .filter(|d| d.eq_ignore_ascii_case(dom))
            .count();
        let gpus_in_dom: Vec<&AmdGpuIpuCandidate> = candidates
            .iter()
            .filter(|c| {
                c.pci_slot
                    .as_deref()
                    .and_then(pci_domain)
                    .is_some_and(|d| d.eq_ignore_ascii_case(dom))
            })
            .collect();
        if gpus_in_dom.is_empty() {
            return None;
        }
        if npus_in_dom == 1 && gpus_in_dom.len() == 1 {
            return Some(gpus_in_dom[0].ipu_util_pct);
        }
        if let Some(bus) = npu_slot.and_then(pci_bus) {
            let npus_on_bus = all_amd_npu_slots
                .iter()
                .filter_map(|s| s.and_then(pci_bus))
                .filter(|b| b.eq_ignore_ascii_case(bus))
                .count();
            let gpus_on_bus: Vec<&AmdGpuIpuCandidate> = gpus_in_dom
                .into_iter()
                .filter(|c| {
                    c.pci_slot
                        .as_deref()
                        .and_then(pci_bus)
                        .is_some_and(|b| b.eq_ignore_ascii_case(bus))
                })
                .collect();
            if npus_on_bus == 1 && gpus_on_bus.len() == 1 {
                return Some(gpus_on_bus[0].ipu_util_pct);
            }
        }
        return None;
    }

    if all_amd_npu_slots.len() == 1 && candidates.len() == 1 {
        Some(candidates[0].ipu_util_pct)
    } else {
        None
    }
}

#[cfg(target_os = "linux")]
fn read_amdgpu_ipu_candidates() -> Vec<AmdGpuIpuCandidate> {
    use std::fs;
    let Ok(drm_dir) = fs::read_dir("/sys/class/drm") else {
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

    let mut out = Vec::new();
    for (_, card_path) in cards {
        let dev_path = card_path.join("device");
        let vendor = fs::read_to_string(dev_path.join("vendor")).unwrap_or_default();
        if !vendor.to_ascii_lowercase().contains("1002") {
            continue;
        }
        // Check runtime_status before touching gpu_metrics so suspended cards stay asleep.
        let runtime_status = fs::read_to_string(dev_path.join("power/runtime_status")).ok();
        if crate::gpu_usage::is_runtime_suspended(runtime_status.as_deref()) {
            continue;
        }
        let Ok(bytes) = fs::read(dev_path.join("gpu_metrics")) else {
            continue;
        };
        let Some(metrics) = crate::gpu_usage::parse_amdgpu_metrics_v3(&bytes) else {
            continue;
        };
        let Some(ipu_util_pct) = summarize_amd_ipu_activity(&metrics.average_ipu_activity) else {
            continue;
        };
        let uevent = fs::read_to_string(dev_path.join("uevent")).unwrap_or_default();
        let pci_slot = uevent
            .lines()
            .find_map(|line| line.strip_prefix("PCI_SLOT_NAME="))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| {
                fs::canonicalize(&dev_path)
                    .ok()
                    .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
            });
        out.push(AmdGpuIpuCandidate {
            pci_slot,
            ipu_util_pct,
        });
    }
    out
}

#[cfg(target_os = "linux")]
fn sample_linux_devices() -> Vec<LinuxNpuSample> {
    use std::fs;
    use std::path::Path;

    let accel_dir = Path::new("/sys/class/accel");
    let udev_dir = Path::new("/run/udev/data");
    let Ok(entries) = fs::read_dir(accel_dir) else {
        return Vec::new();
    };

    let mut nodes: Vec<(u32, String, std::path::PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(suffix) = name.strip_prefix("accel") else {
            continue;
        };
        let Ok(index) = suffix.parse::<u32>() else {
            continue;
        };
        nodes.push((index, name, entry.path()));
    }
    nodes.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    struct ParsedAccelNode {
        device_id: String,
        dev_dir: std::path::PathBuf,
        info: crate::npu::LinuxAccelInfo,
        name: String,
        suspended: bool,
        is_amd_npu: bool,
    }

    let read_u64 = |p: std::path::PathBuf| fs::read_to_string(p).ok()?.trim().parse::<u64>().ok();
    let mut parsed_nodes = Vec::with_capacity(nodes.len());
    for (_, device_id, node_path) in nodes {
        let dev_dir = node_path.join("device");
        let uevent = fs::read_to_string(dev_dir.join("uevent")).unwrap_or_default();
        let mut info = crate::npu::parse_linux_accel_uevent(&uevent);
        if info.pci_vendor.is_none() {
            if let Ok(raw) = fs::read_to_string(dev_dir.join("vendor")) {
                info.pci_vendor = Some(
                    raw.trim()
                        .trim_start_matches("0x")
                        .trim_start_matches("0X")
                        .to_ascii_lowercase(),
                );
            }
        }
        if info.pci_device.is_none() {
            if let Ok(raw) = fs::read_to_string(dev_dir.join("device")) {
                info.pci_device = Some(
                    raw.trim()
                        .trim_start_matches("0x")
                        .trim_start_matches("0X")
                        .to_ascii_lowercase(),
                );
            }
        }
        if info.vbnv.is_none() {
            if let Ok(raw) = fs::read_to_string(dev_dir.join("vbnv")) {
                let trimmed = raw.trim();
                if !trimmed.is_empty() {
                    info.vbnv = Some(trimmed.to_string());
                }
            }
        }
        if info.udev_model.is_none() {
            if let Some(slot) = info.pci_slot.as_deref() {
                if let Ok(raw) = fs::read_to_string(udev_dir.join(format!("+pci:{slot}"))) {
                    info.udev_model = crate::gpu::parse_udev_pci_model(&raw);
                }
            }
        }
        let name = crate::npu::format_linux_npu_name(&info).unwrap_or_else(|| device_id.clone());

        // Check runtime_status BEFORE reading busy counters or scanning fdinfo.
        let runtime_status = fs::read_to_string(dev_dir.join("power/runtime_status")).ok();
        let suspended = crate::gpu_usage::is_runtime_suspended(runtime_status.as_deref());
        let is_amd_npu =
            info.driver.as_deref() == Some("amdxdna") || info.pci_vendor.as_deref() == Some("1022");
        parsed_nodes.push(ParsedAccelNode {
            device_id,
            dev_dir,
            info,
            name,
            suspended,
            is_amd_npu,
        });
    }

    let all_amd_npu_slots: Vec<Option<String>> = parsed_nodes
        .iter()
        .filter(|n| n.is_amd_npu)
        .map(|n| n.info.pci_slot.clone())
        .collect();
    let all_amd_npu_slot_refs: Vec<Option<&str>> =
        all_amd_npu_slots.iter().map(Option::as_deref).collect();
    let need_amd_ipu = parsed_nodes.iter().any(|n| n.is_amd_npu && !n.suspended);
    let amd_gpu_candidates = if need_amd_ipu {
        read_amdgpu_ipu_candidates()
    } else {
        Vec::new()
    };

    let mut out = Vec::with_capacity(parsed_nodes.len());
    for node in parsed_nodes {
        if node.suspended {
            out.push(LinuxNpuSample {
                device_id: node.device_id,
                name: node.name,
                suspended: true,
                mem_used_bytes: None,
                freq_mhz: None,
                hw_util_pct: None,
                counter: None,
            });
            continue;
        }

        let mem_used_bytes = read_u64(node.dev_dir.join("npu_memory_utilization"));
        let freq_mhz = read_u64(node.dev_dir.join("npu_current_frequency_mhz"));
        let hw_util_pct = if node.is_amd_npu {
            select_amdgpu_ipu_util_pct(
                node.info.pci_slot.as_deref(),
                &all_amd_npu_slot_refs,
                &amd_gpu_candidates,
            )
        } else {
            None
        };
        let counter = if let Some(busy_us) = read_u64(node.dev_dir.join("npu_busy_time_us")) {
            Some(LinuxNpuCounter::BusyTimeUs(busy_us))
        } else if node.is_amd_npu {
            Some(LinuxNpuCounter::FdinfoClients(scan_linux_accel_fdinfo(
                node.info.pci_slot.as_deref(),
                node.info.driver.as_deref(),
            )))
        } else {
            None
        };

        out.push(LinuxNpuSample {
            device_id: node.device_id,
            name: node.name,
            suspended: false,
            mem_used_bytes,
            freq_mhz,
            hw_util_pct,
            counter,
        });
    }
    out
}

/// Captures a point-in-time NPU telemetry baseline, or `None` if no supported counter is exposed.
pub(crate) fn sample_npu_usage() -> Option<NpuUsageSample> {
    #[cfg(target_os = "linux")]
    {
        let taken_at = Instant::now();
        let devices = sample_linux_devices();
        let has_any = devices.iter().any(|d| d.suspended || d.counter.is_some());
        has_any.then_some(NpuUsageSample { taken_at, devices })
    }
    #[cfg(target_os = "macos")]
    {
        let ticks = crate::macos_ffi::sample_macos_ane_ticks()?;
        Some(NpuUsageSample {
            ane: ("Apple Neural Engine".to_string(), ticks),
        })
    }
    #[cfg(target_os = "windows")]
    {
        let taken_at = Instant::now();
        let devices = crate::win_d3dkmt::sample_windows_npus();
        (!devices.is_empty()).then_some(NpuUsageSample { taken_at, devices })
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        None
    }
}

/// Returns metadata-only entries from a single baseline sample (used on live tick 1).
#[cfg(feature = "live")]
pub(crate) fn baseline_entries(sample: &NpuUsageSample) -> Vec<NpuUsageEntry> {
    #[cfg(target_os = "linux")]
    {
        sample
            .devices
            .iter()
            .map(|d| NpuUsageEntry {
                name: Some(d.name.clone()),
                device_id: Some(d.device_id.clone()),
                util_pct: d.suspended.then_some(0).or(d.hw_util_pct),
                mem_used_bytes: d.mem_used_bytes,
                freq_mhz: d.freq_mhz,
                suspended: d.suspended,
            })
            .collect()
    }
    #[cfg(target_os = "macos")]
    {
        vec![NpuUsageEntry {
            name: Some(sample.ane.0.clone()),
            device_id: Some("ane0".to_string()),
            util_pct: None,
            mem_used_bytes: None,
            freq_mhz: None,
            suspended: false,
        }]
    }
    #[cfg(target_os = "windows")]
    {
        sample
            .devices
            .iter()
            .map(|d| NpuUsageEntry {
                name: Some(d.name.clone()),
                device_id: Some(d.device_id.clone()),
                util_pct: None,
                mem_used_bytes: d.mem_used_bytes,
                freq_mhz: d.freq_mhz,
                suspended: false,
            })
            .collect()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = sample;
        Vec::new()
    }
}

/// Computes [`NpuUsageEntry`] utilization deltas between two consecutive [`NpuUsageSample`]s.
pub(crate) fn compute_npu_usage(
    prev: &NpuUsageSample,
    curr: &NpuUsageSample,
) -> Vec<NpuUsageEntry> {
    #[cfg(target_os = "linux")]
    {
        let elapsed_secs = curr
            .taken_at
            .saturating_duration_since(prev.taken_at)
            .as_secs_f64();
        compute_linux_npu_usage(&prev.devices, &curr.devices, elapsed_secs)
    }
    #[cfg(target_os = "macos")]
    {
        let util_pct = compute_macos_ane_usage(prev.ane.1, curr.ane.1);
        vec![NpuUsageEntry {
            name: Some(curr.ane.0.clone()),
            device_id: Some("ane0".to_string()),
            util_pct,
            mem_used_bytes: None,
            freq_mhz: None,
            suspended: false,
        }]
    }
    #[cfg(target_os = "windows")]
    {
        let elapsed_secs = curr
            .taken_at
            .saturating_duration_since(prev.taken_at)
            .as_secs_f64();
        compute_windows_npu_usage(&prev.devices, &curr.devices, elapsed_secs)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = (prev, curr);
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_and_compute_macos_ane_residency_from_captured_fixture() {
        // Verbatim Apple M3 Pro `RTBuddy(ANE)` IOP State residency snapshot.
        let snap1 = [
            ("unused", 0),
            ("Off", 295_660_944_532),
            ("Sleep", 0),
            ("Quiesce", 0),
            ("Wait Vr", 3_961_736),
            ("Vers OK", 776_042),
            ("Ready", 427_404),
            ("Pwr Dwn", 1_323_165),
            ("Running", 9_853_477_335),
        ];
        let t1 = extract_ane_state_ticks(&snap1).expect("valid ANE residency");
        assert_eq!(t1.active_ticks, 9_853_477_335);
        assert_eq!(
            t1.total_ticks,
            295_660_944_532 + 3_961_736 + 776_042 + 427_404 + 1_323_165 + 9_853_477_335
        );

        let t2 = MacAneTicks {
            active_ticks: t1.active_ticks + 250_000,
            total_ticks: t1.total_ticks + 1_000_000,
        };
        assert_eq!(compute_macos_ane_usage(t1, t2), Some(25));
        assert_eq!(compute_macos_ane_usage(t1, t1), None);

        // Missing Running state or zero total ticks yields None.
        assert_eq!(extract_ane_state_ticks(&[("Off", 1000)]), None);
        assert_eq!(extract_ane_state_ticks(&[("Off", 0), ("Running", 0)]), None);
    }

    #[test]
    fn parse_drm_fdinfo_npu_extracts_engine_and_identity() {
        let fixture = "\
pos:\t0
flags:\t02000002
drm-driver:\tamdxdna
drm-client-id:\t42
drm-pdev:\t0000:c5:00.1
drm-engine-npu:\t14003870 ns
";
        let parsed = parse_drm_fdinfo_npu(fixture).expect("valid fdinfo");
        assert_eq!(parsed.driver.as_deref(), Some("amdxdna"));
        assert_eq!(parsed.client_id.as_deref(), Some("42"));
        assert_eq!(parsed.pdev.as_deref(), Some("0000:c5:00.1"));
        assert_eq!(parsed.busy_ns, 14_003_870);

        let us_fixture = "drm-engine-npu:\t2500 us\n";
        assert_eq!(parse_drm_fdinfo_npu(us_fixture).unwrap().busy_ns, 2_500_000);
        assert_eq!(parse_drm_fdinfo_npu("drm-driver:\tamdxdna\n"), None);
    }

    #[test]
    fn compute_linux_npu_usage_handles_busy_time_fdinfo_and_suspend() {
        let mut prev_clients = HashMap::new();
        prev_clients.insert("100:1".to_string(), 100_000_000);
        let mut curr_clients = HashMap::new();
        curr_clients.insert("100:1".to_string(), 350_000_000); // +250 ms over 1s => 25%
        curr_clients.insert("200:2".to_string(), 9_000_000_000); // new client -> ignored

        let prev = vec![
            LinuxNpuSample {
                device_id: "accel0".to_string(),
                name: "Intel AI Boost".to_string(),
                suspended: false,
                mem_used_bytes: Some(512 * 1024 * 1024),
                freq_mhz: Some(1200),
                hw_util_pct: None,
                counter: Some(LinuxNpuCounter::BusyTimeUs(1_000_000)),
            },
            LinuxNpuSample {
                device_id: "accel1".to_string(),
                name: "AMD NPU".to_string(),
                suspended: false,
                mem_used_bytes: None,
                freq_mhz: None,
                hw_util_pct: None,
                counter: Some(LinuxNpuCounter::FdinfoClients(prev_clients)),
            },
        ];
        let curr = vec![
            LinuxNpuSample {
                device_id: "accel0".to_string(),
                name: "Intel AI Boost".to_string(),
                suspended: false,
                mem_used_bytes: Some(512 * 1024 * 1024),
                freq_mhz: Some(1400),
                hw_util_pct: None,
                counter: Some(LinuxNpuCounter::BusyTimeUs(1_400_000)), // +400 ms over 1s => 40%
            },
            LinuxNpuSample {
                device_id: "accel1".to_string(),
                name: "AMD NPU".to_string(),
                suspended: false,
                mem_used_bytes: None,
                freq_mhz: None,
                hw_util_pct: None,
                counter: Some(LinuxNpuCounter::FdinfoClients(curr_clients)),
            },
            LinuxNpuSample {
                device_id: "accel2".to_string(),
                name: "Sleeping NPU".to_string(),
                suspended: true,
                mem_used_bytes: None,
                freq_mhz: None,
                hw_util_pct: None,
                counter: None,
            },
        ];

        let out = compute_linux_npu_usage(&prev, &curr, 1.0);
        assert_eq!(out.len(), 3);
        assert_eq!(out[0].util_pct, Some(40));
        assert_eq!(out[0].freq_mhz, Some(1400));
        assert_eq!(out[1].util_pct, Some(25));
        assert_eq!(out[2].util_pct, Some(0));
        assert!(out[2].suspended);

        // Zero active clients on amdxdna reports 0% cleanly.
        let idle = vec![LinuxNpuSample {
            device_id: "accel1".to_string(),
            name: "AMD NPU".to_string(),
            suspended: false,
            mem_used_bytes: None,
            freq_mhz: None,
            hw_util_pct: None,
            counter: Some(LinuxNpuCounter::FdinfoClients(HashMap::new())),
        }];
        assert_eq!(
            compute_linux_npu_usage(&prev, &idle, 1.0)[0].util_pct,
            Some(0)
        );
    }

    #[test]
    fn summarize_amd_ipu_activity_picks_peak_valid_column() {
        assert_eq!(summarize_amd_ipu_activity(&[]), None);
        assert_eq!(
            summarize_amd_ipu_activity(&[0, 0, 0, 0, 0, 0, 0, 0]),
            Some(0)
        );
        assert_eq!(
            summarize_amd_ipu_activity(&[80, 60, 40, 20, 0, 0, 0, 0]),
            Some(80)
        );
        assert_eq!(summarize_amd_ipu_activity(&[101, 255, 35, 12]), Some(35));
    }

    #[test]
    fn compute_linux_npu_usage_falls_back_to_hw_ipu_when_fdinfo_is_empty() {
        let mut prev_clients = HashMap::new();
        prev_clients.insert("100:1".to_string(), 100_000_000);
        let mut curr_active = HashMap::new();
        curr_active.insert("100:1".to_string(), 450_000_000); // 35%

        let prev = vec![LinuxNpuSample {
            device_id: "accel0".to_string(),
            name: "AMD NPU".to_string(),
            suspended: false,
            mem_used_bytes: None,
            freq_mhz: None,
            hw_util_pct: None,
            counter: Some(LinuxNpuCounter::FdinfoClients(prev_clients)),
        }];
        // Active fdinfo (>0%) wins over hw_util_pct.
        let active = vec![LinuxNpuSample {
            device_id: "accel0".to_string(),
            name: "AMD NPU".to_string(),
            suspended: false,
            mem_used_bytes: None,
            freq_mhz: None,
            hw_util_pct: Some(20),
            counter: Some(LinuxNpuCounter::FdinfoClients(curr_active)),
        }];
        assert_eq!(
            compute_linux_npu_usage(&prev, &active, 1.0)[0].util_pct,
            Some(35)
        );

        // Empty fdinfo falls back to hw_util_pct.
        let hw_only = vec![LinuxNpuSample {
            device_id: "accel0".to_string(),
            name: "AMD NPU".to_string(),
            suspended: false,
            mem_used_bytes: None,
            freq_mhz: None,
            hw_util_pct: Some(62),
            counter: Some(LinuxNpuCounter::FdinfoClients(HashMap::new())),
        }];
        assert_eq!(
            compute_linux_npu_usage(&prev, &hw_only, 1.0)[0].util_pct,
            Some(62)
        );

        // Suspended stays 0% even if hw_util_pct is somehow populated.
        let susp = vec![LinuxNpuSample {
            device_id: "accel0".to_string(),
            name: "AMD NPU".to_string(),
            suspended: true,
            mem_used_bytes: None,
            freq_mhz: None,
            hw_util_pct: Some(99),
            counter: None,
        }];
        assert_eq!(
            compute_linux_npu_usage(&prev, &susp, 1.0)[0].util_pct,
            Some(0)
        );
    }

    #[test]
    fn select_amdgpu_ipu_util_pct_matches_by_pci_topology_and_rejects_ambiguity() {
        let single_gpu = [AmdGpuIpuCandidate {
            pci_slot: Some("0000:c4:00.0".to_string()),
            ipu_util_pct: 42,
        }];
        assert_eq!(
            select_amdgpu_ipu_util_pct(Some("0000:c5:00.1"), &[Some("0000:c5:00.1")], &single_gpu),
            Some(42)
        );

        // Multi-domain dual-APU matches strictly within each PCI domain.
        let dual_domain_gpus = [
            AmdGpuIpuCandidate {
                pci_slot: Some("0000:c4:00.0".to_string()),
                ipu_util_pct: 15,
            },
            AmdGpuIpuCandidate {
                pci_slot: Some("0001:c4:00.0".to_string()),
                ipu_util_pct: 88,
            },
        ];
        let dual_domain_npus = [Some("0000:c5:00.1"), Some("0001:c5:00.1")];
        assert_eq!(
            select_amdgpu_ipu_util_pct(Some("0000:c5:00.1"), &dual_domain_npus, &dual_domain_gpus),
            Some(15)
        );
        assert_eq!(
            select_amdgpu_ipu_util_pct(Some("0001:c5:00.1"), &dual_domain_npus, &dual_domain_gpus),
            Some(88)
        );

        // Multiple GPUs in the same domain on different buses stay ambiguous.
        let same_domain_gpus = [
            AmdGpuIpuCandidate {
                pci_slot: Some("0000:c4:00.0".to_string()),
                ipu_util_pct: 20,
            },
            AmdGpuIpuCandidate {
                pci_slot: Some("0000:c6:00.0".to_string()),
                ipu_util_pct: 90,
            },
        ];
        assert_eq!(
            select_amdgpu_ipu_util_pct(
                Some("0000:c5:00.1"),
                &[Some("0000:c5:00.1")],
                &same_domain_gpus
            ),
            None
        );

        // Multiple NPUs in the same domain stay ambiguous even with one GPU.
        assert_eq!(
            select_amdgpu_ipu_util_pct(
                Some("0000:c5:00.1"),
                &[Some("0000:c5:00.1"), Some("0000:c6:00.1")],
                &single_gpu
            ),
            None
        );

        // Exact same-bus pairing resolves ambiguity inside a multi-GPU domain.
        let same_bus_gpus = [
            AmdGpuIpuCandidate {
                pci_slot: Some("0000:c5:00.0".to_string()),
                ipu_util_pct: 33,
            },
            AmdGpuIpuCandidate {
                pci_slot: Some("0000:c6:00.0".to_string()),
                ipu_util_pct: 77,
            },
        ];
        assert_eq!(
            select_amdgpu_ipu_util_pct(
                Some("0000:c5:00.1"),
                &[Some("0000:c5:00.1")],
                &same_bus_gpus
            ),
            Some(33)
        );

        // Missing NPU slot matches only when there is a single NPU and single GPU.
        assert_eq!(
            select_amdgpu_ipu_util_pct(None, &[None], &single_gpu),
            Some(42)
        );
        assert_eq!(
            select_amdgpu_ipu_util_pct(None, &[None], &same_domain_gpus),
            None
        );
        assert_eq!(
            select_amdgpu_ipu_util_pct(None, &[None, None], &single_gpu),
            None
        );
    }

    #[test]
    fn format_npu_usage_entries_handles_single_multi_and_invalid() {
        let single = NpuUsageEntry {
            name: Some("Apple Neural Engine".to_string()),
            device_id: Some("ane0".to_string()),
            util_pct: Some(14),
            mem_used_bytes: None,
            freq_mhz: None,
            suspended: false,
        };
        assert_eq!(
            format_npu_usage_entries(std::slice::from_ref(&single)),
            vec!["14%".to_string()]
        );

        let with_mem = NpuUsageEntry {
            name: Some("Intel AI Boost".to_string()),
            device_id: Some("accel0".to_string()),
            util_pct: Some(40),
            mem_used_bytes: Some(512 * 1024 * 1024),
            freq_mhz: Some(1400),
            suspended: false,
        };
        assert_eq!(
            format_npu_usage_entries(&[single, with_mem]),
            vec![
                "Apple Neural Engine: 14%".to_string(),
                "Intel AI Boost: 40% (512 MiB)".to_string(),
            ]
        );

        assert_eq!(
            format_npu_usage_entry(
                &NpuUsageEntry {
                    util_pct: Some(255),
                    ..Default::default()
                },
                false,
            ),
            None
        );
    }

    #[test]
    fn compute_windows_npu_usage_handles_deltas_rollback_and_empty_nodes() {
        use crate::win_d3dkmt::{Luid, WindowsNpuSample};

        let luid0 = Luid {
            low_part: 0x14D29,
            high_part: 0,
        };
        let luid1 = Luid {
            low_part: 0x14D30,
            high_part: 0,
        };
        let luid2 = Luid {
            low_part: 0x14D31,
            high_part: 0,
        };

        let prev = vec![
            WindowsNpuSample {
                luid: luid0,
                device_id: "npu0".to_string(),
                name: "AMD Ryzen AI NPU (Phoenix/Hawk Point)".to_string(),
                mem_used_bytes: Some(16 * 1024 * 1024),
                freq_mhz: Some(1000),
                node_ticks: vec![1_000_000, 200_000],
            },
            WindowsNpuSample {
                luid: luid1,
                device_id: "npu1".to_string(),
                name: "Rollback NPU".to_string(),
                mem_used_bytes: None,
                freq_mhz: None,
                node_ticks: vec![500_000],
            },
        ];
        let curr = vec![
            WindowsNpuSample {
                luid: luid0,
                device_id: "npu0".to_string(),
                name: "AMD Ryzen AI NPU (Phoenix/Hawk Point)".to_string(),
                mem_used_bytes: Some(32 * 1024 * 1024),
                freq_mhz: Some(1200),
                // node0: +2_500_000 ticks over 1s = 25%, node1: +4_000_000 ticks = 40% (peak wins)
                node_ticks: vec![3_500_000, 4_200_000],
            },
            WindowsNpuSample {
                luid: luid1,
                device_id: "npu1".to_string(),
                name: "Rollback NPU".to_string(),
                mem_used_bytes: None,
                freq_mhz: None,
                node_ticks: vec![100_000],
            },
            WindowsNpuSample {
                luid: luid2,
                device_id: "npu2".to_string(),
                name: "Empty Nodes NPU".to_string(),
                mem_used_bytes: None,
                freq_mhz: None,
                node_ticks: Vec::new(),
            },
        ];

        let out = compute_windows_npu_usage(&prev, &curr, 1.0);
        assert_eq!(out.len(), 3);
        assert_eq!(out[0].util_pct, Some(40));
        assert_eq!(out[0].mem_used_bytes, Some(32 * 1024 * 1024));
        assert_eq!(out[0].freq_mhz, Some(1200));
        assert_eq!(out[1].util_pct, Some(0));
        assert_eq!(out[2].util_pct, None);

        // Zero / NaN window yields None utilization safely.
        assert_eq!(
            compute_windows_npu_usage(&prev, &curr, 0.0)[0].util_pct,
            None
        );
        assert_eq!(
            compute_windows_npu_usage(&prev, &curr, f64::NAN)[0].util_pct,
            None
        );
    }
}
