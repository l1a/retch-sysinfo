// SPDX-FileCopyrightText: 2026 Ken Tobias
// SPDX-License-Identifier: GPL-3.0-or-later

//! Live GPU utilization, VRAM, thermal, clock, power, and runtime-suspend telemetry.
//!
//! Preserves `retch-sysinfo`'s D3cold guard: suspended Linux discrete GPUs are reported with
//! `suspended: true` without touching `hwmon`, DRM performance sysfs files, or NVML.

use serde::Serialize;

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
    get_temp: Option<unsafe extern "C" fn(*mut std::ffi::c_void, u32, *mut u32) -> std::ffi::c_int>,
    get_power: Option<unsafe extern "C" fn(*mut std::ffi::c_void, *mut u32) -> std::ffi::c_int>,
    get_clock:
        Option<unsafe extern "C" fn(*mut std::ffi::c_void, u32, *mut u32) -> std::ffi::c_int>,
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
            session,
            get_temp,
            get_power,
            get_clock,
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

        if util_pct.is_none()
            && mem_bus_util_pct.is_none()
            && vram_used_bytes.is_none()
            && temp_c.is_none()
            && power_watts.is_none()
            && clock_mhz.is_none()
            && mem_clock_mhz.is_none()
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
        })
    }
}

/// Stateful GPU live-telemetry collector caching device names and an optional NVML session.
pub(crate) struct GpuCollector {
    #[cfg(target_os = "linux")]
    device_cache: std::collections::HashMap<std::path::PathBuf, (Option<String>, String)>,
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    nvml: Option<ExtendedNvml>,
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    nvml_attempted: bool,
}

impl GpuCollector {
    pub(crate) fn new() -> Self {
        Self {
            #[cfg(target_os = "linux")]
            device_cache: std::collections::HashMap::new(),
            #[cfg(any(target_os = "linux", target_os = "windows"))]
            nvml: None,
            #[cfg(any(target_os = "linux", target_os = "windows"))]
            nvml_attempted: false,
        }
    }

    pub(crate) fn sample(&mut self) -> Vec<GpuLiveSnapshot> {
        #[cfg(target_os = "linux")]
        {
            self.sample_linux()
        }
        #[cfg(target_os = "macos")]
        {
            sample_macos()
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

        for (card_name, card_path) in cards {
            let dev_path = card_path.join("device");
            let canonical_dev =
                std::fs::canonicalize(&dev_path).unwrap_or_else(|_| dev_path.clone());
            if !seen.insert(canonical_dev.clone()) {
                continue;
            }
            let (vendor, name) = self.cached_vendor_and_name(&card_name, &dev_path, &canonical_dev);

            // Check D3cold / runtime suspend BEFORE touching hwmon, DRM clocks, or NVML.
            let runtime_status =
                std::fs::read_to_string(dev_path.join("power/runtime_status")).ok();
            if crate::gpu_usage::is_runtime_suspended(runtime_status.as_deref()) {
                out.push(suspended_snapshot(card_name, name, vendor));
                continue;
            }

            if vendor.as_deref() == Some("NVIDIA") {
                let slot = canonical_dev
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or_default()
                    .to_string();
                active_nvidia.push((card_name, name, dev_path, slot));
                continue;
            }

            out.push(read_linux_sysfs_gpu(card_name, name, vendor, &dev_path));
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
                    out.push(read_linux_sysfs_gpu(
                        card_name,
                        name,
                        Some("NVIDIA".to_string()),
                        &dev_path,
                    ));
                }
            }
        }

        out.sort_by(|a, b| a.card_id.cmp(&b.card_id).then_with(|| a.name.cmp(&b.name)));
        out
    }

    #[cfg(target_os = "windows")]
    fn sample_windows(&mut self) -> Vec<GpuLiveSnapshot> {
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
    dev_path: &std::path::Path,
) -> GpuLiveSnapshot {
    let read_u32 =
        |p: std::path::PathBuf| std::fs::read_to_string(p).ok()?.trim().parse::<u32>().ok();
    let read_u64 =
        |p: std::path::PathBuf| std::fs::read_to_string(p).ok()?.trim().parse::<u64>().ok();
    let read_i64 =
        |p: std::path::PathBuf| std::fs::read_to_string(p).ok()?.trim().parse::<i64>().ok();

    let util_pct = read_u32(dev_path.join("gpu_busy_percent")).filter(|&u| u <= 100);
    let vram_used_bytes = read_u64(dev_path.join("mem_info_vram_used"));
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
        .and_then(|c| parse_amdgpu_dpm_active_mhz(&c));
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
    }
}

#[cfg(target_os = "macos")]
fn sample_macos() -> Vec<GpuLiveSnapshot> {
    crate::macos_ffi::detect_gpu_usage()
        .into_iter()
        .map(|entry| {
            let mem_util_pct = compute_vram_util_pct(entry.vram_used_bytes, entry.vram_total_bytes);
            GpuLiveSnapshot {
                name: entry.name.unwrap_or_else(|| "GPU".to_string()),
                card_id: None,
                vendor: None,
                suspended: false,
                util_pct: entry.util_pct.filter(|&u| u <= 100),
                mem_util_pct,
                vram_used_bytes: entry.vram_used_bytes,
                vram_total_bytes: entry.vram_total_bytes,
                ..GpuLiveSnapshot::default()
            }
        })
        .collect()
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
    }

    #[test]
    fn compute_vram_util_pct_handles_normal_zero_and_clamp() {
        assert_eq!(compute_vram_util_pct(Some(250), Some(1000)), Some(25));
        assert_eq!(compute_vram_util_pct(Some(1500), Some(1000)), Some(100));
        assert_eq!(compute_vram_util_pct(Some(512), Some(0)), None);
        assert_eq!(compute_vram_util_pct(None, Some(1000)), None);
    }
}
