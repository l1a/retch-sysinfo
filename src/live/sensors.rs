// SPDX-FileCopyrightText: 2026 Ken Tobias
// SPDX-License-Identifier: GPL-3.0-or-later

//! Live hardware temperature, fan RPM, RAPL power draw, and battery telemetry.

use serde::Serialize;

/// Subsystem category used for grouping thermal readings.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[non_exhaustive]
pub enum SensorCategory {
    /// CPU package, die, or core sensors.
    Cpu,
    /// Graphics processor sensors.
    Gpu,
    /// NVMe, SATA, or block storage sensors.
    Storage,
    /// Memory DIMM thermal sensors.
    Memory,
    /// Battery or USB-PD power-supply sensors.
    Battery,
    /// Motherboard, ACPI, or embedded controller sensors.
    Motherboard,
    /// Wireless radio sensors.
    Wifi,
    /// Unclassified sensors.
    #[default]
    Other,
}

/// Temperature reading from a hardware monitor chip.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[non_exhaustive]
pub struct TempReading {
    /// Driver or chip name (`k10temp`, `amdgpu`, `nvme`, etc.).
    pub chip: String,
    /// Channel label (`Tctl`, `edge`, `Composite`, etc.).
    pub label: String,
    /// Classified sensor subsystem.
    pub category: SensorCategory,
    /// Current temperature in degrees Celsius.
    pub temp_c: f32,
    /// High warning threshold in degrees Celsius, if exposed.
    pub high_c: Option<f32>,
    /// Critical threshold in degrees Celsius, if exposed.
    pub crit_c: Option<f32>,
}

/// Fan speed reading from a hardware monitor chip.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct FanReading {
    /// Driver or chip name.
    pub chip: String,
    /// Fan channel label.
    pub label: String,
    /// Current rotational speed in RPM.
    pub rpm: u32,
    /// Maximum rated speed in RPM, if exposed.
    pub max_rpm: Option<u32>,
}

/// Instantaneous power draw reading (from `hwmon` or `intel-rapl`).
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[non_exhaustive]
pub struct PowerReading {
    /// Source identifier (`intel-rapl:0`, `amdgpu`, etc.).
    pub source: String,
    /// Human-readable domain label (`package-0`, `core`, `PPT`, etc.).
    pub label: String,
    /// Power consumption in watts.
    pub watts: f64,
}

/// Live battery charge, health, electrical draw, and identity snapshot.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[non_exhaustive]
pub struct BatteryLiveSnapshot {
    /// Current state of charge as a percentage (`0.0..=100.0`).
    pub percentage: f32,
    /// Design-capacity health ratio as a percentage, if available.
    pub health_pct: Option<f32>,
    /// Current charging/discharging state.
    pub state: crate::BatteryState,
    /// Estimated time remaining to empty or full, in seconds.
    pub time_remaining_secs: Option<u64>,
    /// Live charge/discharge power draw in watts, if exposed.
    pub power_watts: Option<f32>,
    /// Live battery terminal voltage in volts, if exposed.
    pub voltage_v: Option<f32>,
    /// Cumulative charge cycle count, if exposed.
    pub cycle_count: Option<u32>,
    /// Battery manufacturer name, if reported.
    pub vendor: Option<String>,
    /// Battery model name, if reported.
    pub model: Option<String>,
}

/// Combined snapshot of thermal, fan, and power sensors.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[non_exhaustive]
pub struct SensorsSnapshot {
    /// Sorted temperature readings.
    pub temperatures: Vec<TempReading>,
    /// Sorted fan speed readings.
    pub fans: Vec<FanReading>,
    /// Sorted power draw readings.
    pub power: Vec<PowerReading>,
}

/// Classifies a hardware sensor into a [`SensorCategory`] from its chip and label strings.
#[cfg(any(not(target_os = "windows"), test))]
pub(crate) fn classify_sensor(chip: &str, label: &str) -> SensorCategory {
    let chip_l = chip.to_ascii_lowercase();
    let label_l = label.to_ascii_lowercase();

    // Check memory before CPU so `peci_dimmtemp` is not captured by `peci`.
    if ["spd5118", "jc42", "peci_dimmtemp"]
        .iter()
        .any(|k| chip_l.contains(k))
        || label_l.contains("dimm")
    {
        return SensorCategory::Memory;
    }
    if ["k10temp", "coretemp", "zenpower", "cpu_thermal", "peci"]
        .iter()
        .any(|k| chip_l.contains(k))
        || label_l.contains("tctl")
        || label_l.contains("tdie")
        || label_l.contains("cpu")
        || label_l.contains("core ")
        || label_l.contains("xeon")
        || label_l.contains("package id")
    {
        return SensorCategory::Cpu;
    }
    if ["amdgpu", "nouveau", "i915", "nvidia"]
        .iter()
        .any(|k| chip_l.contains(k))
        || chip_l == "xe"
        || chip_l.starts_with("xe-")
        || chip_l.starts_with("xe_")
        || label_l.contains("gpu")
    {
        return SensorCategory::Gpu;
    }
    if ["nvme", "drivetemp", "sata"]
        .iter()
        .any(|k| chip_l.contains(k))
        || label_l.contains("nvme")
        || label_l.contains("nand")
    {
        return SensorCategory::Storage;
    }
    if chip_l == "bat"
        || chip_l.starts_with("bat")
        || chip_l.contains("ucsi")
        || label_l.contains("battery")
    {
        return SensorCategory::Battery;
    }
    if ["iwlwifi", "mt7921", "rtw88", "rtw89"]
        .iter()
        .any(|k| chip_l.contains(k))
        || chip_l.starts_with("ath")
        || label_l.contains("wifi")
    {
        return SensorCategory::Wifi;
    }
    if [
        "acpitz", "nct", "it87", "thinkpad", "asus", "dell_smm", "hp_wmi", "gigabyte", "cros_ec",
    ]
    .iter()
    .any(|k| chip_l.contains(k))
        || chip_l == "ec"
        || chip_l.ends_with("_ec")
        || chip_l.ends_with("-ec")
        || chip_l.starts_with("ec_")
        || chip_l.starts_with("ec-")
    {
        return SensorCategory::Motherboard;
    }
    SensorCategory::Other
}

/// Computes average power draw in watts from two RAPL `energy_uj` counters.
///
/// Handles counter wraparound using `max_range_uj`, rejects non-positive/non-finite intervals,
/// and suppresses implausible spikes above 10 kW.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn compute_rapl_watts(
    prev_uj: u64,
    curr_uj: u64,
    max_range_uj: u64,
    elapsed_secs: f64,
) -> Option<f64> {
    if !elapsed_secs.is_finite() || elapsed_secs <= 0.0 {
        return None;
    }
    let delta_uj = if curr_uj >= prev_uj {
        curr_uj - prev_uj
    } else if max_range_uj > prev_uj {
        (max_range_uj - prev_uj).saturating_add(curr_uj)
    } else {
        return None;
    };
    let watts = delta_uj as f64 / 1_000_000.0 / elapsed_secs;
    (watts.is_finite() && (0.0..=10_000.0).contains(&watts)).then_some(watts)
}

/// Computes battery power draw in watts from Linux hwmon `curr1_input` (mA) and `in0_input` (mV).
#[cfg(any(target_os = "linux", test))]
pub(crate) fn compute_hwmon_battery_power_watts(curr_ma: i64, volt_mv: i64) -> Option<f64> {
    let watts = (curr_ma as f64).abs() * (volt_mv as f64).abs() / 1_000_000.0;
    (watts.is_finite() && (0.0..=10_000.0).contains(&watts)).then_some(watts)
}

#[cfg(any(target_os = "linux", test))]
fn parse_hwmon_temp_c(path: &std::path::Path) -> Option<f32> {
    let raw = std::fs::read_to_string(path)
        .ok()?
        .trim()
        .parse::<i64>()
        .ok()?;
    let c = raw as f32 / 1000.0;
    (c.is_finite() && (-100.0..=200.0).contains(&c)).then_some(c)
}

#[cfg(any(target_os = "linux", test))]
struct RawHwmonFan {
    reading: FanReading,
    stem: String,
    has_explicit_label: bool,
}

/// Coalesces duplicate Linux Dell WMI fan channels exposed by both `dell_ddv` and `dell_smm`.
///
/// Retains `dell_ddv`'s entry and label while borrowing `max_rpm` (and fallback label/RPM) from
/// the matching `dell_smm` `fanN` channel. Leaves unmatched channels and other chips untouched.
#[cfg(any(target_os = "linux", test))]
fn coalesce_dell_wmi_fans(mut raw_fans: Vec<RawHwmonFan>) -> Vec<FanReading> {
    let has_ddv = raw_fans.iter().any(|f| f.reading.chip == "dell_ddv");
    let has_smm = raw_fans.iter().any(|f| f.reading.chip == "dell_smm");
    if !(has_ddv && has_smm) {
        return raw_fans.into_iter().map(|f| f.reading).collect();
    }

    let mut consumed = vec![false; raw_fans.len()];
    for i in 0..raw_fans.len() {
        if raw_fans[i].reading.chip != "dell_ddv" {
            continue;
        }
        let match_idx = (0..raw_fans.len()).find(|&j| {
            !consumed[j]
                && raw_fans[j].reading.chip == "dell_smm"
                && raw_fans[j].stem == raw_fans[i].stem
        });
        if let Some(j) = match_idx {
            consumed[j] = true;
            let smm_has_label = raw_fans[j].has_explicit_label;
            let smm_label = raw_fans[j].reading.label.clone();
            let smm_rpm = raw_fans[j].reading.rpm;
            let smm_max = raw_fans[j].reading.max_rpm;
            let ddv = &mut raw_fans[i];
            if !ddv.has_explicit_label && smm_has_label {
                ddv.reading.label = smm_label;
            }
            if ddv.reading.rpm == 0 && smm_rpm > 0 {
                ddv.reading.rpm = smm_rpm;
            }
            ddv.reading.max_rpm = ddv
                .reading
                .max_rpm
                .filter(|&m| m > 0)
                .or_else(|| smm_max.filter(|&m| m > 0))
                .or(ddv.reading.max_rpm)
                .or(smm_max);
        }
    }

    raw_fans
        .into_iter()
        .enumerate()
        .filter_map(|(idx, f)| (!consumed[idx]).then_some(f.reading))
        .collect()
}

/// Scans a Linux `hwmon` directory tree (`hwmon*`), skipping runtime-suspended devices.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_hwmon_in(
    hwmon_root: &std::path::Path,
) -> (Vec<TempReading>, Vec<FanReading>, Vec<PowerReading>) {
    let mut temps = Vec::new();
    let mut raw_fans = Vec::new();
    let mut power = Vec::new();

    let Ok(entries) = std::fs::read_dir(hwmon_root) else {
        return (temps, Vec::new(), power);
    };
    for entry in entries.flatten() {
        let dir = entry.path();
        if !entry.file_name().to_string_lossy().starts_with("hwmon") {
            continue;
        }
        // Preserve the D3cold runtime-suspend guard so sleeping GPUs are never woken.
        let status = std::fs::read_to_string(dir.join("device/power/runtime_status")).ok();
        if crate::gpu_usage::is_runtime_suspended(status.as_deref()) {
            continue;
        }
        let chip = std::fs::read_to_string(dir.join("name"))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| entry.file_name().to_string_lossy().into_owned());

        let Ok(files) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut names: Vec<String> = files
            .flatten()
            .filter_map(|f| f.file_name().into_string().ok())
            .collect();
        names.sort();
        let power_before = power.len();

        for fname in &names {
            if let Some(stem) = fname.strip_suffix("_input") {
                if let Some(idx) = stem.strip_prefix("temp") {
                    if !idx.is_empty() && idx.bytes().all(|b| b.is_ascii_digit()) {
                        let Some(temp_c) = parse_hwmon_temp_c(&dir.join(fname)) else {
                            continue;
                        };
                        let label = read_trimmed(&dir.join(format!("{stem}_label")))
                            .unwrap_or_else(|| stem.to_string());
                        let high_c = parse_hwmon_temp_c(&dir.join(format!("{stem}_max")));
                        let crit_c = parse_hwmon_temp_c(&dir.join(format!("{stem}_crit")));
                        let category = classify_sensor(&chip, &label);
                        temps.push(TempReading {
                            chip: chip.clone(),
                            label,
                            category,
                            temp_c,
                            high_c,
                            crit_c,
                        });
                    }
                } else if let Some(idx) = stem.strip_prefix("fan") {
                    if !idx.is_empty() && idx.bytes().all(|b| b.is_ascii_digit()) {
                        let Some(rpm) =
                            read_trimmed(&dir.join(fname)).and_then(|s| s.parse::<u32>().ok())
                        else {
                            continue;
                        };
                        let explicit_label = read_trimmed(&dir.join(format!("{stem}_label")));
                        let has_explicit_label = explicit_label.is_some();
                        let label = explicit_label.unwrap_or_else(|| stem.to_string());
                        let max_rpm = read_trimmed(&dir.join(format!("{stem}_max")))
                            .and_then(|s| s.parse::<u32>().ok());
                        raw_fans.push(RawHwmonFan {
                            reading: FanReading {
                                chip: chip.clone(),
                                label,
                                rpm,
                                max_rpm,
                            },
                            stem: stem.to_string(),
                            has_explicit_label,
                        });
                    }
                } else if let Some(idx) = stem.strip_prefix("power") {
                    if !idx.is_empty() && idx.bytes().all(|b| b.is_ascii_digit()) {
                        // Prefer `powerN_average` when present; otherwise use `powerN_input`.
                        if dir.join(format!("{stem}_average")).exists() {
                            continue;
                        }
                        if let Some(uw) =
                            read_trimmed(&dir.join(fname)).and_then(|s| s.parse::<u64>().ok())
                        {
                            let watts = uw as f64 / 1_000_000.0;
                            if watts.is_finite() && watts >= 0.0 {
                                let label = read_trimmed(&dir.join(format!("{stem}_label")))
                                    .unwrap_or_else(|| stem.to_string());
                                power.push(PowerReading {
                                    source: chip.clone(),
                                    label,
                                    watts,
                                });
                            }
                        }
                    }
                }
            } else if let Some(stem) = fname.strip_suffix("_average") {
                if let Some(idx) = stem.strip_prefix("power") {
                    if !idx.is_empty() && idx.bytes().all(|b| b.is_ascii_digit()) {
                        if let Some(uw) =
                            read_trimmed(&dir.join(fname)).and_then(|s| s.parse::<u64>().ok())
                        {
                            let watts = uw as f64 / 1_000_000.0;
                            if watts.is_finite() && watts >= 0.0 {
                                let label = read_trimmed(&dir.join(format!("{stem}_label")))
                                    .unwrap_or_else(|| stem.to_string());
                                power.push(PowerReading {
                                    source: chip.clone(),
                                    label,
                                    watts,
                                });
                            }
                        }
                    }
                }
            }
        }

        if power.len() == power_before && classify_sensor(&chip, "") == SensorCategory::Battery {
            let curr_ma =
                read_trimmed(&dir.join("curr1_input")).and_then(|s| s.parse::<i64>().ok());
            let volt_mv = read_trimmed(&dir.join("in0_input"))
                .or_else(|| read_trimmed(&dir.join("in1_input")))
                .and_then(|s| s.parse::<i64>().ok());
            if let (Some(ma), Some(mv)) = (curr_ma, volt_mv) {
                if let Some(watts) = compute_hwmon_battery_power_watts(ma, mv) {
                    power.push(PowerReading {
                        source: chip,
                        label: "power1".to_string(),
                        watts,
                    });
                }
            }
        }
    }

    temps.sort_by(|a, b| {
        a.category
            .cmp(&b.category)
            .then_with(|| a.chip.cmp(&b.chip))
            .then_with(|| a.label.cmp(&b.label))
    });
    let mut fans = coalesce_dell_wmi_fans(raw_fans);
    fans.sort_by(|a, b| a.chip.cmp(&b.chip).then_with(|| a.label.cmp(&b.label)));
    power.sort_by(|a, b| a.source.cmp(&b.source).then_with(|| a.label.cmp(&b.label)));
    (temps, fans, power)
}

#[cfg(any(target_os = "linux", test))]
fn read_trimmed(path: &std::path::Path) -> Option<String> {
    let s = std::fs::read_to_string(path).ok()?;
    let trimmed = s.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

/// Builds a [`TempReading`] from a non-Linux `sysinfo::Component` sample.
///
/// `sysinfo::Component::max()` tracks the highest temperature observed in the current
/// process session rather than a hardware high warning threshold, so `high_c` is left
/// `None` instead of misreporting session peaks as thermal limits.
#[cfg(any(not(any(target_os = "linux", target_os = "windows")), test))]
pub(crate) fn temp_reading_from_sysinfo_component(
    label: &str,
    temp_c: Option<f32>,
    crit_c: Option<f32>,
) -> Option<TempReading> {
    if crate::fetch::is_ignored_sensor_label(label) {
        return None;
    }
    let temp_c = temp_c.filter(|c| c.is_finite() && (-100.0..=200.0).contains(c))?;
    let crit_c = crit_c.filter(|c| c.is_finite() && (-100.0..=200.0).contains(c));
    let category = classify_sensor("", label);
    Some(TempReading {
        chip: label.to_string(),
        label: label.to_string(),
        category,
        temp_c,
        high_c: None,
        crit_c,
    })
}

/// Stateful sensors collector tracking RAPL baselines on Linux, native Win32/PerfLib/EMI/D3DKMT
/// probes on Windows, and `sysinfo::Components` (+ `AppleSMC` on macOS) elsewhere.
pub(crate) struct SensorsCollector {
    #[cfg(target_os = "linux")]
    prev_rapl: std::collections::HashMap<std::path::PathBuf, (u64, std::time::Instant)>,
    #[cfg(target_os = "windows")]
    perf_thermal: Option<crate::win_sensors::WinPerfThermalQuery>,
    #[cfg(target_os = "windows")]
    emi: Option<crate::win_sensors::WinEmiSampler>,
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    components: Option<sysinfo::Components>,
    #[cfg(target_os = "macos")]
    smc: Option<crate::macos_ffi::MacSmcConnection>,
}

impl SensorsCollector {
    pub(crate) fn new() -> Self {
        Self {
            #[cfg(target_os = "linux")]
            prev_rapl: std::collections::HashMap::new(),
            #[cfg(target_os = "windows")]
            perf_thermal: crate::win_sensors::WinPerfThermalQuery::open(),
            #[cfg(target_os = "windows")]
            emi: crate::win_sensors::WinEmiSampler::open(),
            #[cfg(not(any(target_os = "linux", target_os = "windows")))]
            components: sysinfo::Components::new_with_refreshed_list().ok(),
            #[cfg(target_os = "macos")]
            smc: crate::macos_ffi::MacSmcConnection::open(),
        }
    }

    pub(crate) fn sample_sensors(&mut self) -> SensorsSnapshot {
        #[cfg(target_os = "linux")]
        {
            let (temperatures, fans, mut power) =
                parse_hwmon_in(std::path::Path::new("/sys/class/hwmon"));
            power.extend(self.sample_rapl());
            power.sort_by(|a, b| a.source.cmp(&b.source).then_with(|| a.label.cmp(&b.label)));
            SensorsSnapshot {
                temperatures,
                fans,
                power,
            }
        }
        #[cfg(target_os = "windows")]
        {
            let mut raw_temps = self
                .perf_thermal
                .as_ref()
                .map(|q| q.sample())
                .unwrap_or_default();
            let (gpu_temps, gpu_fans) = crate::win_d3dkmt::sample_gpu_sensors();
            raw_temps.extend(gpu_temps);
            raw_temps.extend(crate::win_sensors::read_windows_storage_temperatures());

            let mut temperatures: Vec<TempReading> = raw_temps
                .into_iter()
                .map(|t| TempReading {
                    chip: t.chip,
                    label: t.label,
                    category: match t.category {
                        crate::win_sensors::WinTempCategory::Gpu => SensorCategory::Gpu,
                        crate::win_sensors::WinTempCategory::Storage => SensorCategory::Storage,
                        crate::win_sensors::WinTempCategory::Motherboard => {
                            SensorCategory::Motherboard
                        }
                    },
                    temp_c: t.temp_c,
                    high_c: t.high_c,
                    crit_c: t.crit_c,
                })
                .collect();
            temperatures.sort_by(|a, b| {
                a.category
                    .cmp(&b.category)
                    .then_with(|| a.chip.cmp(&b.chip))
                    .then_with(|| a.label.cmp(&b.label))
            });

            let mut fans: Vec<FanReading> = gpu_fans
                .into_iter()
                .map(|f| FanReading {
                    chip: f.chip,
                    label: f.label,
                    rpm: f.rpm,
                    max_rpm: f.max_rpm,
                })
                .collect();
            fans.sort_by(|a, b| a.chip.cmp(&b.chip).then_with(|| a.label.cmp(&b.label)));

            let mut power: Vec<PowerReading> = self
                .emi
                .as_mut()
                .map(|e| e.sample())
                .unwrap_or_default()
                .into_iter()
                .map(|p| PowerReading {
                    source: p.source,
                    label: p.label,
                    watts: p.watts,
                })
                .collect();
            if let Some(w) = crate::battery::get_windows_battery_electrical()
                .0
                .filter(|&w| w.is_finite() && w > 0.0)
            {
                power.push(PowerReading {
                    source: "battery".to_string(),
                    label: "power1".to_string(),
                    watts: f64::from(w),
                });
            }
            power.sort_by(|a, b| a.source.cmp(&b.source).then_with(|| a.label.cmp(&b.label)));

            SensorsSnapshot {
                temperatures,
                fans,
                power,
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        {
            let mut temperatures = Vec::new();
            if let Some(ref mut comps) = self.components {
                comps.refresh(false);
                for comp in comps.iter() {
                    if let Some(reading) = temp_reading_from_sysinfo_component(
                        comp.label(),
                        comp.temperature(),
                        comp.critical(),
                    ) {
                        temperatures.push(reading);
                    }
                }
            }
            temperatures.sort_by(|a, b| {
                a.category
                    .cmp(&b.category)
                    .then_with(|| a.chip.cmp(&b.chip))
                    .then_with(|| a.label.cmp(&b.label))
            });
            #[cfg(target_os = "macos")]
            let (mut fans, mut power) = match self.smc.as_mut() {
                Some(smc) => (smc.sample_fans(), smc.sample_power()),
                None => (Vec::new(), Vec::new()),
            };
            #[cfg(target_os = "macos")]
            {
                fans.sort_by(|a, b| a.chip.cmp(&b.chip).then_with(|| a.label.cmp(&b.label)));
                power.sort_by(|a, b| a.source.cmp(&b.source).then_with(|| a.label.cmp(&b.label)));
            }
            #[cfg(not(target_os = "macos"))]
            let (fans, power) = (Vec::new(), Vec::new());
            SensorsSnapshot {
                temperatures,
                fans,
                power,
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn sample_rapl(&mut self) -> Vec<PowerReading> {
        use std::collections::HashSet;

        let root = std::path::Path::new("/sys/class/powercap");
        let Ok(entries) = std::fs::read_dir(root) else {
            return Vec::new();
        };
        let now = std::time::Instant::now();
        let mut seen = HashSet::new();
        let mut candidates = Vec::new();

        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !name.starts_with("intel-rapl:") {
                continue;
            }
            let path = entry.path();
            if let Ok(canon) = std::fs::canonicalize(&path) {
                if seen.insert(canon.clone()) {
                    candidates.push((name, canon));
                }
            }
            // Include immediate sub-domains if not already exposed as top-level symlinks.
            if let Ok(children) = std::fs::read_dir(&path) {
                for child in children.flatten() {
                    let cname = child.file_name().to_string_lossy().into_owned();
                    if cname.starts_with("intel-rapl:") {
                        if let Ok(canon) = std::fs::canonicalize(child.path()) {
                            if seen.insert(canon.clone()) {
                                candidates.push((cname, canon));
                            }
                        }
                    }
                }
            }
        }

        let mut readings = Vec::new();
        for (source, path) in candidates {
            let Some(curr_uj) =
                read_trimmed(&path.join("energy_uj")).and_then(|s| s.parse::<u64>().ok())
            else {
                // Skip unreadable (`EACCES`) or non-energy domains silently.
                continue;
            };
            let max_range_uj = read_trimmed(&path.join("max_energy_range_uj"))
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            let label = read_trimmed(&path.join("name")).unwrap_or_else(|| source.clone());

            if let Some(&(prev_uj, prev_at)) = self.prev_rapl.get(&path) {
                let elapsed = now.saturating_duration_since(prev_at).as_secs_f64();
                if let Some(watts) = compute_rapl_watts(prev_uj, curr_uj, max_range_uj, elapsed) {
                    readings.push(PowerReading {
                        source,
                        label,
                        watts,
                    });
                }
            }
            self.prev_rapl.insert(path, (curr_uj, now));
        }
        readings
    }
}

/// Samples live battery metrics enriched with wattage, voltage, and cycle count where exposed.
pub(crate) fn sample_battery_live() -> Option<BatteryLiveSnapshot> {
    let base = crate::battery::get_battery_info()?;

    #[cfg(target_os = "linux")]
    let (power_watts, voltage_v, cycle_count) = read_linux_battery_electrical();
    #[cfg(target_os = "macos")]
    let (power_watts, voltage_v, cycle_count) = crate::macos_ffi::get_battery_raw()
        .map(|r| compute_macos_battery_electrical(r.voltage_mv, r.amperage_ma, r.cycle_count))
        .unwrap_or((None, None, None));
    #[cfg(target_os = "windows")]
    let (power_watts, voltage_v, cycle_count) = crate::battery::get_windows_battery_electrical();
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    let (power_watts, voltage_v, cycle_count) = (None, None, None);

    Some(BatteryLiveSnapshot {
        percentage: base.percentage,
        health_pct: base.health,
        state: base.state,
        time_remaining_secs: base.time_remaining.map(|d| d.as_secs()),
        power_watts,
        voltage_v,
        cycle_count,
        vendor: base.vendor,
        model: base.model,
    })
}

/// Converts macOS `AppleSmartBattery` voltage (mV), amperage (mA), and cycle count into live units.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn compute_macos_battery_electrical(
    voltage_mv: Option<u64>,
    amperage_ma: Option<i64>,
    cycle_count: Option<u32>,
) -> (Option<f32>, Option<f32>, Option<u32>) {
    let valid_mv = voltage_mv.filter(|&v| v > 0);
    let voltage_v = valid_mv.map(|mv| mv as f32 / 1000.0);
    let power_watts = match (valid_mv, amperage_ma) {
        (Some(mv), Some(ma)) => {
            let w = (mv as f64 * (ma as f64).abs()) / 1_000_000.0;
            w.is_finite().then_some(w as f32)
        }
        _ => None,
    };
    (power_watts, voltage_v, cycle_count)
}

/// Computes battery power draw in watts from Linux sysfs readings.
///
/// Linux `power_supply` allows signed negative `power_now` (µW) and `current_now` (µA)
/// while discharging; magnitude is returned so callers always observe non-negative watts.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn compute_battery_power_watts(
    power_now_uw: Option<f64>,
    current_now_ua: Option<f64>,
    voltage_now_uv: Option<f64>,
) -> Option<f32> {
    if let Some(uw) = power_now_uw.filter(|v| v.is_finite()) {
        let w = (uw.abs() / 1_000_000.0) as f32;
        if w.is_finite() {
            return Some(w);
        }
    }
    let ua = current_now_ua.filter(|v| v.is_finite())?;
    let uv = voltage_now_uv.filter(|v| v.is_finite())?;
    let w = (ua.abs() * uv.abs() / 1_000_000_000_000.0) as f32;
    w.is_finite().then_some(w)
}

#[cfg(target_os = "linux")]
fn read_linux_battery_electrical() -> (Option<f32>, Option<f32>, Option<u32>) {
    let Ok(entries) = std::fs::read_dir("/sys/class/power_supply") else {
        return (None, None, None);
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.starts_with("BAT") && !name.starts_with("sb-") {
            continue;
        }
        if read_trimmed(&path.join("type")).as_deref() != Some("Battery") {
            continue;
        }
        let voltage_uv =
            read_trimmed(&path.join("voltage_now")).and_then(|s| s.parse::<f64>().ok());
        let power_uw = read_trimmed(&path.join("power_now")).and_then(|s| s.parse::<f64>().ok());
        let current_ua =
            read_trimmed(&path.join("current_now")).and_then(|s| s.parse::<f64>().ok());
        let power_watts = compute_battery_power_watts(power_uw, current_ua, voltage_uv);
        let voltage_v = voltage_uv
            .map(|uv| (uv / 1_000_000.0) as f32)
            .filter(|v| v.is_finite() && *v > 0.0);
        let cycle_count =
            read_trimmed(&path.join("cycle_count")).and_then(|s| s.parse::<u32>().ok());
        return (power_watts, voltage_v, cycle_count);
    }
    (None, None, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compute_battery_power_watts_handles_signed_discharge_and_fallback() {
        assert_eq!(
            compute_battery_power_watts(Some(15_500_000.0), None, None),
            Some(15.5)
        );
        // Signed negative discharge reading from kernel power_supply ABI.
        assert_eq!(
            compute_battery_power_watts(Some(-12_250_000.0), None, None),
            Some(12.25)
        );
        // Fallback to current_now * voltage_now with negative discharge current.
        assert_eq!(
            compute_battery_power_watts(None, Some(-2_000_000.0), Some(11_500_000.0)),
            Some(23.0)
        );
        // Non-finite power_now falls through to current/voltage; NaN rejects cleanly.
        assert_eq!(
            compute_battery_power_watts(Some(f64::NAN), Some(1_000_000.0), Some(12_000_000.0)),
            Some(12.0)
        );
        assert_eq!(
            compute_battery_power_watts(Some(f64::NAN), Some(f64::INFINITY), Some(12_000_000.0)),
            None
        );
    }

    #[test]
    fn classify_sensor_covers_all_categories() {
        assert_eq!(classify_sensor("k10temp", "Tctl"), SensorCategory::Cpu);
        assert_eq!(classify_sensor("amdgpu", "edge"), SensorCategory::Gpu);
        assert_eq!(
            classify_sensor("nvme", "Composite"),
            SensorCategory::Storage
        );
        assert_eq!(classify_sensor("spd5118", "temp1"), SensorCategory::Memory);
        assert_eq!(classify_sensor("BAT0", "temp1"), SensorCategory::Battery);
        assert_eq!(classify_sensor("iwlwifi_1", "temp1"), SensorCategory::Wifi);
        assert_eq!(
            classify_sensor("acpitz", "temp1"),
            SensorCategory::Motherboard
        );
        assert_eq!(classify_sensor("mystery", "aux"), SensorCategory::Other);
    }

    #[test]
    fn classify_sensor_avoids_short_substring_collisions() {
        assert_eq!(
            classify_sensor("peci_cputemp", "Package id 0"),
            SensorCategory::Cpu
        );
        assert_eq!(
            classify_sensor("peci_dimmtemp", "DIMM A1"),
            SensorCategory::Memory
        );
        assert_eq!(classify_sensor("xe", "temp1"), SensorCategory::Gpu);
        assert_eq!(classify_sensor("xe-pci-0300", "temp1"), SensorCategory::Gpu);
        assert_eq!(
            classify_sensor("", "Intel Xeon Package 0"),
            SensorCategory::Cpu
        );
        assert_eq!(
            classify_sensor("Intel Xeon", "Intel Xeon"),
            SensorCategory::Cpu
        );
        assert_eq!(
            classify_sensor("asus-ec-sensors", "Motherboard"),
            SensorCategory::Motherboard
        );
        assert_eq!(
            classify_sensor("cros_ec", "local"),
            SensorCategory::Motherboard
        );
        assert_eq!(
            classify_sensor("nct7802", "temp1"),
            SensorCategory::Motherboard
        );
        assert_eq!(
            classify_sensor("", "PCIe Controller"),
            SensorCategory::Other
        );
        assert_eq!(
            classify_sensor("", "NVMe Composite"),
            SensorCategory::Storage
        );
        assert_eq!(
            classify_sensor("", "NAND CH0 temp"),
            SensorCategory::Storage
        );
        assert_eq!(classify_sensor("", "PMU tdie10"), SensorCategory::Cpu);
        assert_eq!(
            classify_sensor("", "gas gauge battery"),
            SensorCategory::Battery
        );
    }

    #[test]
    fn compute_rapl_watts_handles_normal_wraparound_and_guards() {
        assert_eq!(
            compute_rapl_watts(10_000_000, 25_000_000, 100_000_000, 1.0),
            Some(15.0)
        );
        // Wraparound across max_energy_range_uj = 100_000_000.
        assert_eq!(
            compute_rapl_watts(95_000_000, 5_000_000, 100_000_000, 2.0),
            Some(5.0)
        );
        // Reset without usable range returns None.
        assert_eq!(compute_rapl_watts(50_000, 10_000, 0, 1.0), None);
        // Zero / NaN interval returns None.
        assert_eq!(compute_rapl_watts(0, 10_000, 100_000, 0.0), None);
        assert_eq!(compute_rapl_watts(0, 10_000, 100_000, f64::NAN), None);
        // Implausible huge delta suppressed.
        assert_eq!(
            compute_rapl_watts(0, 20_000_000_000, 50_000_000_000, 1.0),
            None
        );
    }

    #[test]
    fn parse_hwmon_in_reads_sensors_and_skips_suspended_devices() {
        let dir = std::env::temp_dir().join(format!("retch-hwmon-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);

        // Active CPU hwmon
        let h0 = dir.join("hwmon0");
        std::fs::create_dir_all(&h0).unwrap();
        std::fs::write(h0.join("name"), "k10temp\n").unwrap();
        std::fs::write(h0.join("temp1_input"), "54250\n").unwrap();
        std::fs::write(h0.join("temp1_label"), "Tctl\n").unwrap();
        std::fs::write(h0.join("temp1_max"), "95000\n").unwrap();
        std::fs::write(h0.join("temp2_input"), "999000\n").unwrap(); // out of range -> skipped
        std::fs::write(h0.join("fan1_input"), "2400\n").unwrap();
        std::fs::write(h0.join("fan1_label"), "CPU Fan\n").unwrap();
        std::fs::write(h0.join("power1_input"), "10000000\n").unwrap();
        std::fs::write(h0.join("power1_average"), "12500000\n").unwrap();
        std::fs::write(h0.join("power1_label"), "PPT\n").unwrap();

        // Suspended GPU hwmon -> must be skipped!
        let h1 = dir.join("hwmon1");
        std::fs::create_dir_all(h1.join("device/power")).unwrap();
        std::fs::write(h1.join("name"), "amdgpu\n").unwrap();
        std::fs::write(h1.join("device/power/runtime_status"), "suspended\n").unwrap();
        std::fs::write(h1.join("temp1_input"), "40000\n").unwrap();

        let (temps, fans, power) = parse_hwmon_in(&dir);
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(temps.len(), 1);
        assert_eq!(temps[0].chip, "k10temp");
        assert_eq!(temps[0].label, "Tctl");
        assert_eq!(temps[0].category, SensorCategory::Cpu);
        assert_eq!(temps[0].temp_c, 54.25);
        assert_eq!(temps[0].high_c, Some(95.0));

        assert_eq!(fans.len(), 1);
        assert_eq!(fans[0].rpm, 2400);

        assert_eq!(power.len(), 1);
        assert_eq!(power[0].label, "PPT");
        assert!((power[0].watts - 12.5).abs() < 0.001);
    }

    #[test]
    fn parse_hwmon_in_coalesces_dell_ddv_and_dell_smm_fans() {
        let fwd_dir =
            std::env::temp_dir().join(format!("retch-hwmon-dell-test-fwd-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&fwd_dir);

        let h5 = fwd_dir.join("hwmon5");
        std::fs::create_dir_all(&h5).unwrap();
        std::fs::write(h5.join("name"), "dell_ddv\n").unwrap();
        std::fs::write(h5.join("fan1_input"), "2597\n").unwrap();
        std::fs::write(h5.join("fan1_label"), "CPU Fan\n").unwrap();
        std::fs::write(h5.join("fan2_input"), "2800\n").unwrap();
        std::fs::write(h5.join("fan2_label"), "Video Fan\n").unwrap();

        let h6 = fwd_dir.join("hwmon6");
        std::fs::create_dir_all(&h6).unwrap();
        std::fs::write(h6.join("name"), "dell_smm\n").unwrap();
        std::fs::write(h6.join("fan1_input"), "2597\n").unwrap();
        std::fs::write(h6.join("fan1_label"), "\n").unwrap();
        std::fs::write(h6.join("fan1_max"), "4500\n").unwrap();
        std::fs::write(h6.join("fan2_input"), "2800\n").unwrap();
        std::fs::write(h6.join("fan2_max"), "5200\n").unwrap();
        std::fs::write(h6.join("fan3_input"), "1900\n").unwrap();
        std::fs::write(h6.join("fan3_max"), "4000\n").unwrap();

        let h7 = fwd_dir.join("hwmon7");
        std::fs::create_dir_all(&h7).unwrap();
        std::fs::write(h7.join("name"), "amdgpu\n").unwrap();
        std::fs::write(h7.join("fan1_input"), "1500\n").unwrap();
        std::fs::write(h7.join("fan1_max"), "3200\n").unwrap();

        let (_, fans, _) = parse_hwmon_in(&fwd_dir);
        let _ = std::fs::remove_dir_all(&fwd_dir);

        assert_eq!(fans.len(), 4);
        assert_eq!(
            fans,
            vec![
                FanReading {
                    chip: "amdgpu".to_string(),
                    label: "fan1".to_string(),
                    rpm: 1500,
                    max_rpm: Some(3200),
                },
                FanReading {
                    chip: "dell_ddv".to_string(),
                    label: "CPU Fan".to_string(),
                    rpm: 2597,
                    max_rpm: Some(4500),
                },
                FanReading {
                    chip: "dell_ddv".to_string(),
                    label: "Video Fan".to_string(),
                    rpm: 2800,
                    max_rpm: Some(5200),
                },
                FanReading {
                    chip: "dell_smm".to_string(),
                    label: "fan3".to_string(),
                    rpm: 1900,
                    max_rpm: Some(4000),
                },
            ]
        );

        // Reverse directory order (`dell_smm` before `dell_ddv`) produces identical result.
        let rev_dir =
            std::env::temp_dir().join(format!("retch-hwmon-dell-test-rev-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&rev_dir);

        let r0 = rev_dir.join("hwmon0");
        std::fs::create_dir_all(&r0).unwrap();
        std::fs::write(r0.join("name"), "dell_smm\n").unwrap();
        std::fs::write(r0.join("fan1_input"), "2597\n").unwrap();
        std::fs::write(r0.join("fan1_max"), "4500\n").unwrap();

        let r1 = rev_dir.join("hwmon1");
        std::fs::create_dir_all(&r1).unwrap();
        std::fs::write(r1.join("name"), "dell_ddv\n").unwrap();
        std::fs::write(r1.join("fan1_input"), "2597\n").unwrap();
        std::fs::write(r1.join("fan1_label"), "CPU Fan\n").unwrap();

        let (_, rev_fans, _) = parse_hwmon_in(&rev_dir);
        let _ = std::fs::remove_dir_all(&rev_dir);

        assert_eq!(
            rev_fans,
            vec![FanReading {
                chip: "dell_ddv".to_string(),
                label: "CPU Fan".to_string(),
                rpm: 2597,
                max_rpm: Some(4500),
            }]
        );
    }

    #[test]
    fn coalesce_dell_wmi_fans_handles_fallbacks_and_single_driver() {
        // Fallback label, max_rpm=Some(0), and rpm=0 borrowed from dell_smm.
        let merged = coalesce_dell_wmi_fans(vec![
            RawHwmonFan {
                reading: FanReading {
                    chip: "dell_ddv".to_string(),
                    label: "fan1".to_string(),
                    rpm: 0,
                    max_rpm: Some(0),
                },
                stem: "fan1".to_string(),
                has_explicit_label: false,
            },
            RawHwmonFan {
                reading: FanReading {
                    chip: "dell_smm".to_string(),
                    label: "Processor Fan".to_string(),
                    rpm: 2400,
                    max_rpm: Some(4500),
                },
                stem: "fan1".to_string(),
                has_explicit_label: true,
            },
        ]);
        assert_eq!(
            merged,
            vec![FanReading {
                chip: "dell_ddv".to_string(),
                label: "Processor Fan".to_string(),
                rpm: 2400,
                max_rpm: Some(4500),
            }]
        );

        // Single-driver inputs remain untouched.
        let smm_only = coalesce_dell_wmi_fans(vec![RawHwmonFan {
            reading: FanReading {
                chip: "dell_smm".to_string(),
                label: "fan1".to_string(),
                rpm: 2100,
                max_rpm: Some(4500),
            },
            stem: "fan1".to_string(),
            has_explicit_label: false,
        }]);
        assert_eq!(smm_only.len(), 1);
        assert_eq!(smm_only[0].chip, "dell_smm");
        assert_eq!(smm_only[0].max_rpm, Some(4500));

        let ddv_only = coalesce_dell_wmi_fans(vec![RawHwmonFan {
            reading: FanReading {
                chip: "dell_ddv".to_string(),
                label: "CPU Fan".to_string(),
                rpm: 2100,
                max_rpm: None,
            },
            stem: "fan1".to_string(),
            has_explicit_label: true,
        }]);
        assert_eq!(ddv_only.len(), 1);
        assert_eq!(ddv_only[0].chip, "dell_ddv");
        assert_eq!(ddv_only[0].max_rpm, None);
    }

    #[test]
    fn parse_hwmon_in_synthesizes_battery_power_only_when_missing() {
        let dir = std::env::temp_dir().join(format!("retch-hwmon-bat-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);

        // Battery hwmon without power1_input (e.g. curr1_input mA * in0_input mV).
        let b0 = dir.join("hwmon0");
        std::fs::create_dir_all(&b0).unwrap();
        std::fs::write(b0.join("name"), "BAT0\n").unwrap();
        std::fs::write(b0.join("curr1_input"), "1\n").unwrap();
        std::fs::write(b0.join("in0_input"), "12396\n").unwrap();

        // Discharging battery with signed negative current.
        let b1 = dir.join("hwmon1");
        std::fs::create_dir_all(&b1).unwrap();
        std::fs::write(b1.join("name"), "BAT1\n").unwrap();
        std::fs::write(b1.join("curr1_input"), "-1500\n").unwrap();
        std::fs::write(b1.join("in1_input"), "12000\n").unwrap();

        // Battery already exposing power1_input must not duplicate.
        let b2 = dir.join("hwmon2");
        std::fs::create_dir_all(&b2).unwrap();
        std::fs::write(b2.join("name"), "BAT2\n").unwrap();
        std::fs::write(b2.join("power1_input"), "9000000\n").unwrap();
        std::fs::write(b2.join("curr1_input"), "1000\n").unwrap();
        std::fs::write(b2.join("in0_input"), "12000\n").unwrap();

        let (_temps, _fans, power) = parse_hwmon_in(&dir);
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(power.len(), 3);
        assert_eq!(power[0].source, "BAT0");
        assert_eq!(power[0].label, "power1");
        assert!((power[0].watts - 0.012_396).abs() < 0.000_001);
        assert_eq!(power[1].source, "BAT1");
        assert_eq!(power[1].label, "power1");
        assert!((power[1].watts - 18.0).abs() < 0.001);
        assert_eq!(power[2].source, "BAT2");
        assert!((power[2].watts - 9.0).abs() < 0.001);
    }

    #[test]
    fn compute_macos_battery_electrical_handles_ac_discharge_and_missing_voltage() {
        let (pw, vv, cyc) = compute_macos_battery_electrical(Some(12_447), Some(0), Some(56));
        assert_eq!(pw, Some(0.0));
        assert!((vv.unwrap() - 12.447).abs() < 0.001);
        assert_eq!(cyc, Some(56));

        let (pw, vv, cyc) = compute_macos_battery_electrical(Some(12_000), Some(-1_250), Some(0));
        assert!((pw.unwrap() - 15.0).abs() < 0.001);
        assert!((vv.unwrap() - 12.0).abs() < 0.001);
        assert_eq!(cyc, Some(0));

        assert_eq!(
            compute_macos_battery_electrical(None, Some(-1_000), Some(10)),
            (None, None, Some(10))
        );
    }

    #[test]
    fn temp_reading_from_sysinfo_component_omits_high_and_validates_bounds() {
        let normal = temp_reading_from_sysinfo_component("PMU tdie10", Some(42.5), None)
            .expect("valid temperature");
        assert_eq!(normal.chip, "PMU tdie10");
        assert_eq!(normal.label, "PMU tdie10");
        assert_eq!(normal.category, SensorCategory::Cpu);
        assert_eq!(normal.temp_c, 42.5);
        assert_eq!(normal.high_c, None);
        assert_eq!(normal.crit_c, None);

        let with_crit =
            temp_reading_from_sysinfo_component("CPU Proximity", Some(55.0), Some(105.0))
                .expect("valid temperature with critical limit");
        assert_eq!(with_crit.high_c, None);
        assert_eq!(with_crit.crit_c, Some(105.0));

        assert_eq!(
            temp_reading_from_sysinfo_component("CPU", Some(50.0), Some(f32::NAN))
                .unwrap()
                .crit_c,
            None
        );
        assert_eq!(
            temp_reading_from_sysinfo_component("CPU", Some(50.0), Some(500.0))
                .unwrap()
                .crit_c,
            None
        );

        assert_eq!(temp_reading_from_sysinfo_component("CPU", None, None), None);
        assert_eq!(
            temp_reading_from_sysinfo_component("CPU", Some(f32::NAN), None),
            None
        );
        assert_eq!(
            temp_reading_from_sysinfo_component("CPU", Some(250.0), None),
            None
        );
        assert_eq!(
            temp_reading_from_sysinfo_component("CPU", Some(-150.0), None),
            None
        );
        assert_eq!(
            temp_reading_from_sysinfo_component("PMU tcal", Some(52.0), None),
            None
        );
    }
}
