// SPDX-FileCopyrightText: 2026 Ken Tobias
// SPDX-License-Identifier: GPL-3.0-or-later

//! Live GPU utilization and VRAM usage detection (`gpu-usage`).
//!
//! Uses unprivileged Linux sysfs counters (`gpu_busy_percent` / `mem_info_vram_*`) plus
//! optional dynamic loading of `libnvidia-ml.so.1` (gated strictly on having at least one
//! `power/runtime_status != "suspended"` NVIDIA device, and querying only active PCI slots via
//! `nvmlDeviceGetHandleByPciBusId_v2` with sysfs fallback so idle D3cold hybrid dGPUs stay
//! untouched), macOS IOKit `IOAccelerator` `PerformanceStatistics`, and Windows dynamic
//! `nvml.dll` when an NVIDIA driver is installed, and Windows native WDDM `D3DKMT` (`gdi32.dll`)
//! with optional `nvml.dll` enrichment for NVIDIA GPUs.

#[cfg(any(target_os = "linux", target_os = "windows", test))]
#[allow(dead_code)]
pub(crate) const NVML_SUCCESS: std::ffi::c_int = 0;

#[cfg(any(target_os = "linux", target_os = "windows", test))]
#[allow(dead_code)]
pub(crate) const NVML_ERROR_NOT_FOUND: std::ffi::c_int = 6;

#[cfg(any(target_os = "linux", target_os = "windows", test))]
#[allow(dead_code)]
pub(crate) const NVML_ERROR_INSUFFICIENT_SIZE: std::ffi::c_int = 7;

#[cfg(any(target_os = "linux", target_os = "windows", test))]
#[allow(dead_code)]
pub(crate) const NVML_VALUE_NOT_AVAILABLE: u64 = u64::MAX;

#[cfg(any(target_os = "linux", target_os = "windows", test))]
#[allow(dead_code)]
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct NvmlProcessInfoV1 {
    pub pid: u32,
    pub used_gpu_memory: u64,
}

#[cfg(any(target_os = "linux", target_os = "windows", test))]
#[allow(dead_code)]
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct NvmlProcessInfoV2 {
    pub pid: u32,
    pub used_gpu_memory: u64,
    pub gpu_instance_id: u32,
    pub compute_instance_id: u32,
}

#[cfg(any(target_os = "linux", target_os = "windows", test))]
#[allow(dead_code)]
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct NvmlProcessUtilizationSample {
    pub pid: u32,
    pub timestamp: u64,
    pub sm_util: u32,
    pub mem_util: u32,
    pub enc_util: u32,
    pub dec_util: u32,
}

#[cfg(any(target_os = "linux", target_os = "windows", test))]
#[allow(dead_code)]
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct NvmlUtilization {
    pub gpu: u32,
    pub memory: u32,
}

#[cfg(any(target_os = "linux", target_os = "windows", test))]
#[allow(dead_code)]
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct NvmlMemory {
    pub total: u64,
    pub free: u64,
    pub used: u64,
}

#[cfg(any(target_os = "linux", target_os = "windows", test))]
#[allow(dead_code)]
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct NvmlMemoryV2 {
    pub version: u32,
    pub total: u64,
    pub reserved: u64,
    pub free: u64,
    pub used: u64,
}

#[cfg(any(target_os = "linux", target_os = "windows", test))]
#[allow(dead_code)]
pub(crate) const NVML_MEMORY_V2: u32 = (std::mem::size_of::<NvmlMemoryV2>() as u32) | (2 << 24);

#[cfg(any(target_os = "windows", test))]
#[allow(dead_code)]
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct NvmlPciInfo {
    pub bus_id_legacy: [std::ffi::c_char; 16],
    pub domain: u32,
    pub bus: u32,
    pub device: u32,
    pub pci_device_id: u32,
    pub pci_sub_system_id: u32,
    pub bus_id: [std::ffi::c_char; 32],
}

/// Raw live utilization and memory counters for one GPU.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GpuUsageEntry {
    /// Optional human-readable adapter name (included when multiple GPUs report usage).
    pub name: Option<String>,
    /// Core GPU utilization percentage (`0..=100`), if reported by the OS/driver.
    pub util_pct: Option<u32>,
    /// Renderer/3D engine utilization percentage (`0..=100`), when reported separately (e.g. macOS).
    pub renderer_util_pct: Option<u32>,
    /// Tiler engine utilization percentage (`0..=100`), when reported separately (e.g. macOS).
    pub tiler_util_pct: Option<u32>,
    /// Used video memory in bytes, if reported.
    pub vram_used_bytes: Option<u64>,
    /// Total dedicated or budgeted video memory in bytes, if reported.
    pub vram_total_bytes: Option<u64>,
}

/// Parsed utilization fields from an AMD SMU v14 `struct gpu_metrics_v3_0` binary table.
#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct AmdGpuMetricsV3 {
    /// Time-filtered GFX engine busy percentage (`0..=100`).
    pub average_gfx_activity: Option<u32>,
    /// Time-filtered VCN (video encode/decode) busy percentage (`0..=100`).
    pub average_vcn_activity: Option<u32>,
    /// Time-filtered IPU/NPU per-column busy percentages (`0..=100`).
    pub average_ipu_activity: Vec<u32>,
}

/// Parses utilization fields from a raw AMD `gpu_metrics` v3.0+ binary blob without `unsafe`.
///
/// Validates `format_revision == 3` and table size `>= 62` bytes (covering `average_gfx_activity`,
/// `average_vcn_activity`, and all 8 `average_ipu_activity` `u16` entries) and discards `0xFFFF`
/// or `> 100` sentinel values.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_amdgpu_metrics_v3(bytes: &[u8]) -> Option<AmdGpuMetricsV3> {
    if bytes.len() < 62 {
        return None;
    }
    let structure_size = u16::from_le_bytes([bytes[0], bytes[1]]);
    let format_revision = bytes[2];
    if format_revision != 3 || usize::from(structure_size) < 62 {
        return None;
    }
    let read_pct = |offset: usize| -> Option<u32> {
        let raw = u16::from_le_bytes([bytes[offset], bytes[offset + 1]]);
        (raw <= 100).then_some(u32::from(raw))
    };
    let average_gfx_activity = read_pct(42);
    let average_vcn_activity = read_pct(44);
    let average_ipu_activity = (0..8).filter_map(|i| read_pct(46 + i * 2)).collect();
    Some(AmdGpuMetricsV3 {
        average_gfx_activity,
        average_vcn_activity,
        average_ipu_activity,
    })
}

/// Formats a byte count cleanly in `GiB` (1 decimal) or `MiB` (whole integer).
fn format_vram_size(bytes: u64) -> String {
    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * 1024 * 1024;
    if bytes >= GIB {
        format!("{:.1} GiB", bytes as f64 / GIB as f64)
    } else {
        format!("{} MiB", bytes / MIB)
    }
}

/// Formats a `(used, total_opt)` VRAM pair into `(display_pair, optional_percent)`.
fn format_vram_usage(used: u64, total: Option<u64>) -> (String, Option<u32>) {
    const GIB: u64 = 1024 * 1024 * 1024;
    match total.filter(|&t| t > 0) {
        Some(tot) => {
            let pct = ((used as f64 / tot as f64) * 100.0)
                .clamp(0.0, 100.0)
                .round() as u32;
            let text = if used >= GIB && tot >= GIB {
                format!(
                    "{:.1} / {:.1} GiB",
                    used as f64 / GIB as f64,
                    tot as f64 / GIB as f64
                )
            } else {
                format!("{} / {}", format_vram_size(used), format_vram_size(tot))
            };
            (text, Some(pct))
        }
        None => (format_vram_size(used), None),
    }
}

/// Formats one [`GpuUsageEntry`] into a user-facing summary line, returning `None` if no
/// usable counter was present.
pub fn format_gpu_usage_entry(entry: &GpuUsageEntry, include_name: bool) -> Option<String> {
    let util = entry.util_pct.filter(|&p| p <= 100);
    let vram = entry
        .vram_used_bytes
        .filter(|&u| entry.vram_total_bytes.is_some_and(|t| t > 0) || u > 0)
        .map(|u| format_vram_usage(u, entry.vram_total_bytes));

    let body = match (util, vram) {
        (Some(u), Some((vram_str, Some(vp)))) => format!("{u}% (VRAM: {vram_str}, {vp}%)"),
        (Some(u), Some((vram_str, None))) => format!("{u}% (VRAM: {vram_str})"),
        (Some(u), None) => format!("{u}%"),
        (None, Some((vram_str, Some(vp)))) => format!("VRAM: {vram_str} ({vp}%)"),
        (None, Some((vram_str, None))) => format!("VRAM: {vram_str}"),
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

/// Formats all reported GPU usage entries, prefixing device names only when multiple GPUs
/// report metrics.
pub fn format_gpu_usage_entries(entries: &[GpuUsageEntry]) -> Vec<String> {
    let valid_count = entries
        .iter()
        .filter(|e| format_gpu_usage_entry(e, false).is_some())
        .count();
    let include_name = valid_count > 1;
    entries
        .iter()
        .filter_map(|e| format_gpu_usage_entry(e, include_name))
        .collect()
}

/// Returns `true` for primary Linux DRM card directories (`card0`, `card1`, …) and `false` for
/// connectors (`card1-DP-1`) or render nodes (`renderD128`).
#[cfg(any(target_os = "linux", test))]
pub(crate) fn is_drm_card_dir(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("card") else {
        return false;
    };
    !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit())
}

/// Returns `true` when `power/runtime_status` explicitly reports `"suspended"` (D3cold/runtime
/// suspended), so probes never wake an idle discrete GPU.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn is_runtime_suspended(status: Option<&str>) -> bool {
    status.map(str::trim) == Some("suspended")
}

/// Detects live GPU utilization and VRAM usage across GPUs without spawning child processes.
pub fn detect_gpu_usage() -> Vec<String> {
    #[cfg(target_os = "linux")]
    {
        linux_gpu_usage::detect()
    }

    #[cfg(target_os = "macos")]
    {
        let entries = crate::macos_ffi::detect_gpu_usage();
        format_gpu_usage_entries(&entries)
    }

    #[cfg(target_os = "windows")]
    {
        windows_gpu_usage::detect()
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        Vec::new()
    }
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
pub(crate) mod nvml {
    use super::{GpuUsageEntry, NvmlMemory, NvmlUtilization};
    use crate::gpu_api::dl;
    use std::ffi::{c_char, c_int, c_uint, c_void, CStr};

    pub(crate) struct DlGuard(pub(crate) *mut c_void);
    impl Drop for DlGuard {
        fn drop(&mut self) {
            dl::close(self.0);
        }
    }

    pub(crate) struct NvmlShutdownGuard(pub(crate) unsafe extern "C" fn() -> c_int);
    impl Drop for NvmlShutdownGuard {
        fn drop(&mut self) {
            // SAFETY: pairs successful NVML initialization before the shared library is closed.
            unsafe {
                (self.0)();
            }
        }
    }

    pub(crate) type FnInit = unsafe extern "C" fn() -> c_int;
    pub(crate) type FnShutdown = unsafe extern "C" fn() -> c_int;
    #[cfg(target_os = "windows")]
    pub(crate) type FnGetCount = unsafe extern "C" fn(*mut c_uint) -> c_int;
    #[cfg(target_os = "windows")]
    pub(crate) type FnGetHandleByIndex = unsafe extern "C" fn(c_uint, *mut *mut c_void) -> c_int;
    #[cfg(target_os = "windows")]
    pub(crate) type FnGetPciInfo =
        unsafe extern "C" fn(*mut c_void, *mut super::NvmlPciInfo) -> c_int;
    #[cfg(target_os = "linux")]
    pub(crate) type FnGetHandleByPciBusId =
        unsafe extern "C" fn(*const c_char, *mut *mut c_void) -> c_int;
    pub(crate) type FnGetUtil = unsafe extern "C" fn(*mut c_void, *mut NvmlUtilization) -> c_int;
    pub(crate) type FnGetMem = unsafe extern "C" fn(*mut c_void, *mut NvmlMemory) -> c_int;
    pub(crate) type FnGetMemV2 =
        unsafe extern "C" fn(*mut c_void, *mut super::NvmlMemoryV2) -> c_int;
    pub(crate) type FnGetName = unsafe extern "C" fn(*mut c_void, *mut c_char, c_uint) -> c_int;

    pub(crate) struct NvmlSession {
        // Struct fields drop in declaration order: `_shutdown` MUST precede `lib` so
        // `nvmlShutdown()` runs while the library is still mapped before `dl::close()`.
        pub(crate) _shutdown: NvmlShutdownGuard,
        pub(crate) lib: DlGuard,
        pub(crate) get_util: FnGetUtil,
        pub(crate) get_mem_v2: Option<FnGetMemV2>,
        pub(crate) get_mem: Option<FnGetMem>,
        pub(crate) get_name: Option<FnGetName>,
    }

    /// Initializes NVML from `soname` via `nvmlInit_v2()`.
    pub(crate) fn open_session(soname: &CStr) -> Option<NvmlSession> {
        let lib = DlGuard(dl::open(soname)?);
        let p_init = dl::sym(lib.0, c"nvmlInit_v2")?;
        let p_shutdown = dl::sym(lib.0, c"nvmlShutdown")?;
        let p_util = dl::sym(lib.0, c"nvmlDeviceGetUtilizationRates")?;
        let p_mem_v2 = dl::sym(lib.0, c"nvmlDeviceGetMemoryInfo_v2");
        let p_mem = dl::sym(lib.0, c"nvmlDeviceGetMemoryInfo");
        if p_mem_v2.is_none() && p_mem.is_none() {
            return None;
        }

        // SAFETY: NVML C ABI signature resolved from the loaded NVML shared library.
        let init_fn: FnInit = unsafe { std::mem::transmute(p_init) };
        // SAFETY: NVML C ABI signatures resolved from the loaded NVML shared library.
        let shutdown_fn: FnShutdown = unsafe { std::mem::transmute(p_shutdown) };
        // SAFETY: NVML C ABI signature resolved from the loaded NVML shared library.
        let get_util: FnGetUtil = unsafe { std::mem::transmute(p_util) };
        let get_mem_v2 = p_mem_v2.map(|p| {
            // SAFETY: NVML C ABI signature resolved from the loaded NVML shared library.
            unsafe { std::mem::transmute(p) }
        });
        let get_mem = p_mem.map(|p| {
            // SAFETY: NVML C ABI signature resolved from the loaded NVML shared library.
            unsafe { std::mem::transmute(p) }
        });
        let get_name = dl::sym(lib.0, c"nvmlDeviceGetName").map(|p| {
            // SAFETY: NVML C ABI signature resolved from the loaded NVML shared library.
            unsafe { std::mem::transmute(p) }
        });

        // SAFETY: zero-arg NVML initialization; `_shutdown` guard runs before `lib` drops.
        if unsafe { init_fn() } != 0 {
            return None;
        }

        Some(NvmlSession {
            _shutdown: NvmlShutdownGuard(shutdown_fn),
            lib,
            get_util,
            get_mem_v2,
            get_mem,
            get_name,
        })
    }

    /// Queries GPU memory via `nvmlDeviceGetMemoryInfo_v2` (excluding GSP-reserved memory from
    /// `used`, matching `nvidia-smi`), falling back to unversioned `nvmlDeviceGetMemoryInfo`.
    pub(crate) fn query_memory(
        session: &NvmlSession,
        dev: *mut c_void,
    ) -> (Option<u64>, Option<u64>) {
        if let Some(get_mem_v2) = session.get_mem_v2 {
            let mut mem = super::NvmlMemoryV2 {
                version: super::NVML_MEMORY_V2,
                ..super::NvmlMemoryV2::default()
            };
            // SAFETY: `dev` is a valid NVML device handle and `mem` matches `nvmlMemory_v2_t`
            // with `version` initialized to `NVML_MEMORY_V2`.
            if unsafe { get_mem_v2(dev, &mut mem) } == 0 {
                return (Some(mem.used), (mem.total > 0).then_some(mem.total));
            }
        }
        if let Some(get_mem) = session.get_mem {
            let mut mem = NvmlMemory::default();
            // SAFETY: `dev` is a valid NVML device handle and `mem` matches `nvmlMemory_t` (`v1`).
            if unsafe { get_mem(dev, &mut mem) } == 0 {
                return (Some(mem.used), (mem.total > 0).then_some(mem.total));
            }
        }
        (None, None)
    }

    #[cfg(target_os = "windows")]
    pub(crate) fn query_pci_bus_dev(
        get_pci_info: Option<FnGetPciInfo>,
        dev: *mut c_void,
    ) -> Option<(u32, u32)> {
        let f = get_pci_info?;
        let mut info = super::NvmlPciInfo::default();
        // SAFETY: `dev` is a valid NVML device handle and `info` matches `nvmlPciInfo_t`.
        (unsafe { f(dev, &mut info) } == 0).then_some((info.bus, info.device))
    }

    pub(crate) fn query_handle(session: &NvmlSession, dev: *mut c_void) -> Option<GpuUsageEntry> {
        let mut util = NvmlUtilization::default();
        // SAFETY: `dev` is a valid NVML device handle and `util` matches `nvmlUtilization_t`.
        let util_pct = if unsafe { (session.get_util)(dev, &mut util) } == 0 && util.gpu <= 100 {
            Some(util.gpu)
        } else {
            None
        };
        let (vram_used_bytes, vram_total_bytes) = query_memory(session, dev);
        if util_pct.is_none() && vram_used_bytes.is_none() {
            return None;
        }
        let name = session.get_name.and_then(|get_name| {
            let mut buf = [0 as c_char; 96];
            // SAFETY: `buf` is a writable 96-byte NUL-terminated output buffer.
            if unsafe { get_name(dev, buf.as_mut_ptr(), buf.len() as c_uint) } == 0 {
                // SAFETY: NVML writes a NUL-terminated ASCII/UTF-8 string on success.
                let s = unsafe { CStr::from_ptr(buf.as_ptr()) }
                    .to_string_lossy()
                    .trim()
                    .to_string();
                (!s.is_empty()).then_some(s)
            } else {
                None
            }
        });
        Some(GpuUsageEntry {
            name,
            util_pct,
            vram_used_bytes,
            vram_total_bytes,
            ..GpuUsageEntry::default()
        })
    }
}

#[cfg(target_os = "linux")]
mod linux_gpu_usage {
    use super::nvml::{self, FnGetHandleByPciBusId};
    use super::{format_gpu_usage_entries, is_drm_card_dir, is_runtime_suspended, GpuUsageEntry};
    use crate::gpu_api::dl;
    use std::collections::HashSet;
    use std::ffi::{c_void, CString};
    use std::fs;
    use std::path::{Path, PathBuf};

    fn read_u32(path: PathBuf) -> Option<u32> {
        fs::read_to_string(path).ok()?.trim().parse::<u32>().ok()
    }

    fn read_u64(path: PathBuf) -> Option<u64> {
        fs::read_to_string(path).ok()?.trim().parse::<u64>().ok()
    }

    fn read_sysfs_gpu_entry(card_name: &str, dev_path: &Path) -> Option<GpuUsageEntry> {
        let util_pct = read_u32(dev_path.join("gpu_busy_percent")).filter(|&u| u <= 100);
        let vram_used = read_u64(dev_path.join("mem_info_vram_used"));
        let vram_total = read_u64(dev_path.join("mem_info_vram_total")).filter(|&t| t > 0);
        (util_pct.is_some() || vram_used.is_some()).then(|| GpuUsageEntry {
            name: Some(card_name.to_string()),
            util_pct,
            vram_used_bytes: vram_used,
            vram_total_bytes: vram_total,
            ..GpuUsageEntry::default()
        })
    }

    struct ActiveNvidiaSlot {
        card_name: String,
        dev_path: PathBuf,
        pci_slot: String,
    }

    fn probe_nvidia_slots(slots: &[ActiveNvidiaSlot], entries: &mut Vec<GpuUsageEntry>) {
        // `NVML_INIT_FLAG_NO_ATTACH` causes `nvmlDeviceGetHandleByPciBusId_v2` to return
        // `NVML_ERROR_NOT_FOUND`, so we initialize with `nvmlInit_v2()` (only reached when at
        // least one NVIDIA card is already non-suspended) and query only active PCI slots.
        if let Some(session) = nvml::open_session(c"libnvidia-ml.so.1") {
            let get_by_pci: Option<FnGetHandleByPciBusId> =
                dl::sym(session.lib.0, c"nvmlDeviceGetHandleByPciBusId_v2").map(|p| {
                    // SAFETY: NVML C ABI signature resolved from `libnvidia-ml.so.1`.
                    unsafe { std::mem::transmute(p) }
                });
            if let Some(get_by_pci) = get_by_pci {
                for slot in slots {
                    if let Ok(pci_cstr) = CString::new(slot.pci_slot.as_str()) {
                        let mut dev: *mut c_void = std::ptr::null_mut();
                        // SAFETY: `pci_cstr` is a valid NUL-terminated PCI bus ID string and `dev` is writable.
                        if unsafe { get_by_pci(pci_cstr.as_ptr(), &mut dev) } == 0 && !dev.is_null()
                        {
                            if let Some(entry) = nvml::query_handle(&session, dev) {
                                entries.push(entry);
                                continue;
                            }
                        }
                    }
                    if let Some(fallback) = read_sysfs_gpu_entry(&slot.card_name, &slot.dev_path) {
                        entries.push(fallback);
                    }
                }
                return;
            }
        }

        // Fall back to sysfs counters for non-suspended NVIDIA cards when NVML is absent or
        // cannot resolve by PCI bus ID (e.g. open drivers or stripped containers).
        for slot in slots {
            if let Some(fallback) = read_sysfs_gpu_entry(&slot.card_name, &slot.dev_path) {
                entries.push(fallback);
            }
        }
    }

    pub fn detect() -> Vec<String> {
        let Ok(drm_dir) = fs::read_dir("/sys/class/drm") else {
            return Vec::new();
        };
        let mut cards: Vec<(String, PathBuf)> = drm_dir
            .flatten()
            .filter_map(|e| {
                let name = e.file_name().into_string().ok()?;
                is_drm_card_dir(&name).then(|| (name, e.path()))
            })
            .collect();
        cards.sort_by(|a, b| a.0.cmp(&b.0));

        let mut seen_devices = HashSet::new();
        let mut entries = Vec::new();
        let mut active_nvidia = Vec::new();

        for (card_name, card_path) in cards {
            let dev_path = card_path.join("device");
            let canonical_dev = fs::canonicalize(&dev_path).unwrap_or_else(|_| dev_path.clone());
            if !seen_devices.insert(canonical_dev.clone()) {
                continue;
            }
            let runtime_status = fs::read_to_string(dev_path.join("power/runtime_status")).ok();
            if is_runtime_suspended(runtime_status.as_deref()) {
                continue;
            }
            let vendor = fs::read_to_string(dev_path.join("vendor"))
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase();
            if vendor == "0x10de" {
                let pci_slot = canonical_dev
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or_default()
                    .to_string();
                active_nvidia.push(ActiveNvidiaSlot {
                    card_name,
                    dev_path,
                    pci_slot,
                });
                continue;
            }

            if let Some(entry) = read_sysfs_gpu_entry(&card_name, &dev_path) {
                entries.push(entry);
            }
        }

        if !active_nvidia.is_empty() {
            probe_nvidia_slots(&active_nvidia, &mut entries);
        }

        format_gpu_usage_entries(&entries)
    }
}

#[cfg(any(target_os = "windows", test))]
pub(crate) fn match_nvml_target_idx(
    targets: &[(u32, Option<(u32, u32)>)],
    matched: &[bool],
    pci_bus_dev: Option<(u32, u32)>,
) -> Option<usize> {
    const PCI_VENDOR_NVIDIA: u32 = 0x10DE;
    if let Some(pci) = pci_bus_dev {
        if let Some(idx) = targets
            .iter()
            .enumerate()
            .position(|(i, &(v, p))| !matched[i] && v == PCI_VENDOR_NVIDIA && p == Some(pci))
        {
            return Some(idx);
        }
    }
    targets
        .iter()
        .enumerate()
        .position(|(i, &(v, _))| !matched[i] && v == PCI_VENDOR_NVIDIA)
}

#[cfg(target_os = "windows")]
mod windows_gpu_usage {
    use super::nvml::{self, FnGetCount, FnGetHandleByIndex, FnGetPciInfo};
    use super::{format_gpu_usage_entries, match_nvml_target_idx};
    use crate::gpu_api::dl;
    use std::ffi::{c_uint, c_void};

    fn enrich_with_nvml(d3d: &mut [crate::win_d3dkmt::OneShotD3dGpuUsage]) {
        let Some(session) = nvml::open_session(c"nvml.dll") else {
            return;
        };
        let (Some(p_count), Some(p_handle)) = (
            dl::sym(session.lib.0, c"nvmlDeviceGetCount_v2"),
            dl::sym(session.lib.0, c"nvmlDeviceGetHandleByIndex_v2"),
        ) else {
            return;
        };
        // SAFETY: NVML C ABI signatures resolved from System32 `nvml.dll`.
        let nvml_count: FnGetCount = unsafe { std::mem::transmute(p_count) };
        // SAFETY: NVML C ABI signature resolved from System32 `nvml.dll`.
        let nvml_handle: FnGetHandleByIndex = unsafe { std::mem::transmute(p_handle) };
        let get_pci_info: Option<FnGetPciInfo> = dl::sym(session.lib.0, c"nvmlDeviceGetPciInfo_v3")
            .map(|p| {
                // SAFETY: NVML C ABI signature resolved from System32 `nvml.dll`.
                unsafe { std::mem::transmute(p) }
            });

        let mut count: c_uint = 0;
        // SAFETY: `count` is a valid writable `c_uint` out-parameter.
        if unsafe { nvml_count(&mut count) } != 0 || count == 0 {
            return;
        }
        let targets: Vec<(u32, Option<(u32, u32)>)> =
            d3d.iter().map(|d| (d.vendor_id, d.pci_bus_dev)).collect();
        let mut matched = vec![false; d3d.len()];

        for idx in 0..count.min(16) {
            let mut dev: *mut c_void = std::ptr::null_mut();
            // SAFETY: `dev` receives an opaque NVML device handle for `idx`.
            if unsafe { nvml_handle(idx, &mut dev) } == 0 && !dev.is_null() {
                let pci = nvml::query_pci_bus_dev(get_pci_info, dev);
                let Some(target_idx) = match_nvml_target_idx(&targets, &matched, pci) else {
                    continue;
                };
                if let Some(entry) = nvml::query_handle(&session, dev) {
                    matched[target_idx] = true;
                    let dst = &mut d3d[target_idx].entry;
                    if entry.name.is_some() {
                        dst.name = entry.name;
                    }
                    if entry.util_pct.is_some() {
                        dst.util_pct = entry.util_pct;
                    }
                    if entry.vram_used_bytes.is_some() {
                        dst.vram_used_bytes = entry.vram_used_bytes;
                    }
                    if entry.vram_total_bytes.is_some() {
                        dst.vram_total_bytes = entry.vram_total_bytes;
                    }
                }
            }
        }
    }

    pub fn detect() -> Vec<String> {
        let mut d3d = crate::win_d3dkmt::sample_one_shot_gpu_usage();
        if !d3d.is_empty() {
            if d3d
                .iter()
                .any(|d| d.vendor_id == crate::win_d3dkmt::PCI_VENDOR_NVIDIA)
            {
                enrich_with_nvml(&mut d3d);
            }
            let entries: Vec<_> = d3d.into_iter().map(|d| d.entry).collect();
            return format_gpu_usage_entries(&entries);
        }

        let Some(session) = nvml::open_session(c"nvml.dll") else {
            return Vec::new();
        };
        let (Some(p_count), Some(p_handle)) = (
            dl::sym(session.lib.0, c"nvmlDeviceGetCount_v2"),
            dl::sym(session.lib.0, c"nvmlDeviceGetHandleByIndex_v2"),
        ) else {
            return Vec::new();
        };
        // SAFETY: NVML C ABI signatures resolved from System32 `nvml.dll`.
        let nvml_count: FnGetCount = unsafe { std::mem::transmute(p_count) };
        // SAFETY: NVML C ABI signature resolved from System32 `nvml.dll`.
        let nvml_handle: FnGetHandleByIndex = unsafe { std::mem::transmute(p_handle) };

        let mut count: c_uint = 0;
        // SAFETY: `count` is a valid writable `c_uint` out-parameter.
        if unsafe { nvml_count(&mut count) } != 0 || count == 0 {
            return Vec::new();
        }

        let mut entries = Vec::new();
        for idx in 0..count.min(16) {
            let mut dev: *mut c_void = std::ptr::null_mut();
            // SAFETY: `dev` receives an opaque NVML device handle for `idx`.
            if unsafe { nvml_handle(idx, &mut dev) } == 0 && !dev.is_null() {
                if let Some(entry) = nvml::query_handle(&session, dev) {
                    entries.push(entry);
                }
            }
        }
        format_gpu_usage_entries(&entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn test_ffi_struct_layouts() {
        assert_eq!(size_of::<NvmlUtilization>(), 8);
        assert_eq!(offset_of!(NvmlUtilization, gpu), 0);
        assert_eq!(offset_of!(NvmlUtilization, memory), 4);

        assert_eq!(size_of::<NvmlMemory>(), 24);
        assert_eq!(offset_of!(NvmlMemory, total), 0);
        assert_eq!(offset_of!(NvmlMemory, free), 8);
        assert_eq!(offset_of!(NvmlMemory, used), 16);

        assert_eq!(size_of::<NvmlMemoryV2>(), 40);
        assert_eq!(offset_of!(NvmlMemoryV2, version), 0);
        assert_eq!(offset_of!(NvmlMemoryV2, total), 8);
        assert_eq!(offset_of!(NvmlMemoryV2, reserved), 16);
        assert_eq!(offset_of!(NvmlMemoryV2, free), 24);
        assert_eq!(offset_of!(NvmlMemoryV2, used), 32);
        assert_eq!(NVML_MEMORY_V2, 0x0200_0028);

        assert_eq!(size_of::<NvmlPciInfo>(), 68);
        assert_eq!(offset_of!(NvmlPciInfo, domain), 16);
        assert_eq!(offset_of!(NvmlPciInfo, bus), 20);
        assert_eq!(offset_of!(NvmlPciInfo, device), 24);
        assert_eq!(offset_of!(NvmlPciInfo, bus_id), 36);

        assert_eq!(size_of::<NvmlProcessInfoV1>(), 16);
        assert_eq!(offset_of!(NvmlProcessInfoV1, pid), 0);
        assert_eq!(offset_of!(NvmlProcessInfoV1, used_gpu_memory), 8);

        assert_eq!(size_of::<NvmlProcessInfoV2>(), 24);
        assert_eq!(offset_of!(NvmlProcessInfoV2, pid), 0);
        assert_eq!(offset_of!(NvmlProcessInfoV2, used_gpu_memory), 8);
        assert_eq!(offset_of!(NvmlProcessInfoV2, gpu_instance_id), 16);
        assert_eq!(offset_of!(NvmlProcessInfoV2, compute_instance_id), 20);

        assert_eq!(size_of::<NvmlProcessUtilizationSample>(), 32);
        assert_eq!(offset_of!(NvmlProcessUtilizationSample, pid), 0);
        assert_eq!(offset_of!(NvmlProcessUtilizationSample, timestamp), 8);
        assert_eq!(offset_of!(NvmlProcessUtilizationSample, sm_util), 16);
        assert_eq!(offset_of!(NvmlProcessUtilizationSample, mem_util), 20);
        assert_eq!(offset_of!(NvmlProcessUtilizationSample, enc_util), 24);
        assert_eq!(offset_of!(NvmlProcessUtilizationSample, dec_util), 28);
    }

    #[test]
    fn match_nvml_target_idx_prefers_pci_then_unmatched_nvidia() {
        let targets = [
            (0x8086, Some((0, 2))),
            (0x10DE, Some((1, 0))),
            (0x10DE, Some((6, 0))),
        ];
        let mut matched = [false; 3];
        // Matches second NVIDIA GPU directly by PCI (bus, device).
        let idx = match_nvml_target_idx(&targets, &matched, Some((6, 0)));
        assert_eq!(idx, Some(2));
        matched[2] = true;
        // Missing PCI falls back to the remaining unmatched NVIDIA GPU, never Intel.
        let idx2 = match_nvml_target_idx(&targets, &matched, None);
        assert_eq!(idx2, Some(1));
        matched[1] = true;
        assert_eq!(
            match_nvml_target_idx(&targets, &matched, Some((1, 0))),
            None
        );
    }

    #[test]
    fn test_drm_and_runtime_suspend_guards() {
        assert!(is_drm_card_dir("card0"));
        assert!(is_drm_card_dir("card12"));
        assert!(!is_drm_card_dir("card0-DP-1"));
        assert!(!is_drm_card_dir("renderD128"));
        assert!(!is_drm_card_dir("version"));

        assert!(is_runtime_suspended(Some("suspended\n")));
        assert!(!is_runtime_suspended(Some("active\n")));
        assert!(!is_runtime_suspended(None));
    }

    #[test]
    fn test_format_gpu_usage_entries() {
        let single_amd = GpuUsageEntry {
            name: Some("card0".to_string()),
            util_pct: Some(23),
            vram_used_bytes: Some(2_400_000_000),
            vram_total_bytes: Some(8 * 1024 * 1024 * 1024),
            ..GpuUsageEntry::default()
        };
        assert_eq!(
            format_gpu_usage_entry(&single_amd, false).as_deref(),
            Some("23% (VRAM: 2.2 / 8.0 GiB, 28%)")
        );
        assert_eq!(
            format_gpu_usage_entries(std::slice::from_ref(&single_amd)),
            vec!["23% (VRAM: 2.2 / 8.0 GiB, 28%)".to_string()]
        );

        let apple_unified = GpuUsageEntry {
            name: Some("Apple M3 Pro".to_string()),
            util_pct: Some(14),
            vram_used_bytes: Some(512 * 1024 * 1024),
            vram_total_bytes: None,
            ..GpuUsageEntry::default()
        };
        assert_eq!(
            format_gpu_usage_entry(&apple_unified, false).as_deref(),
            Some("14% (VRAM: 512 MiB)")
        );

        let win_nvml = GpuUsageEntry {
            name: Some("NVIDIA GeForce RTX 4080".to_string()),
            util_pct: Some(12),
            vram_used_bytes: Some(2 * 1024 * 1024 * 1024),
            vram_total_bytes: Some(16 * 1024 * 1024 * 1024),
            ..GpuUsageEntry::default()
        };
        assert_eq!(
            format_gpu_usage_entry(&win_nvml, false).as_deref(),
            Some("12% (VRAM: 2.0 / 16.0 GiB, 13%)")
        );

        assert_eq!(
            format_gpu_usage_entries(&[single_amd, win_nvml]),
            vec![
                "card0: 23% (VRAM: 2.2 / 8.0 GiB, 28%)".to_string(),
                "NVIDIA GeForce RTX 4080: 12% (VRAM: 2.0 / 16.0 GiB, 13%)".to_string(),
            ]
        );

        // Out-of-range utilization or completely empty entries are omitted safely.
        assert_eq!(
            format_gpu_usage_entry(
                &GpuUsageEntry {
                    util_pct: Some(255),
                    ..Default::default()
                },
                false
            ),
            None
        );
    }

    #[test]
    fn parse_amdgpu_metrics_v3_validates_header_and_filters_sentinels() {
        let mut blob = vec![0u8; 264];
        blob[0..2].copy_from_slice(&264u16.to_le_bytes());
        blob[2] = 3; // format_revision = 3
        blob[3] = 0; // content_revision = 0
        blob[42..44].copy_from_slice(&17u16.to_le_bytes());
        blob[44..46].copy_from_slice(&42u16.to_le_bytes());
        for (i, val) in [10u16, 25, 0, 50, 0xFFFF, 101, 5, 0]
            .into_iter()
            .enumerate()
        {
            let off = 46 + i * 2;
            blob[off..off + 2].copy_from_slice(&val.to_le_bytes());
        }
        let parsed = parse_amdgpu_metrics_v3(&blob).expect("valid v3.0 blob");
        assert_eq!(parsed.average_gfx_activity, Some(17));
        assert_eq!(parsed.average_vcn_activity, Some(42));
        assert_eq!(parsed.average_ipu_activity, vec![10, 25, 0, 50, 5, 0]);

        // Rejects short buffers and non-v3 format revisions.
        assert_eq!(parse_amdgpu_metrics_v3(&blob[..61]), None);
        let mut v2 = blob.clone();
        v2[2] = 2;
        assert_eq!(parse_amdgpu_metrics_v3(&v2), None);
        let mut bad_hdr = blob;
        bad_hdr[0..2].copy_from_slice(&40u16.to_le_bytes());
        assert_eq!(parse_amdgpu_metrics_v3(&bad_hdr), None);
    }
}
