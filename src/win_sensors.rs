// SPDX-FileCopyrightText: 2026 Ken Tobias
// SPDX-License-Identifier: GPL-3.0-or-later

//! Native, unprivileged Windows thermal and power-rail probes.
//!
//! Uses three zero-elevation Win32 sources verified against Windows SDK `10.0.26100.0`:
//! - **PerfLib v2** (`advapi32.dll`) `Thermal Zone Information` counter set for ACPI temperatures
//!   (unlike WMI `MSAcpi_ThermalZoneTemperature`, which fails without elevation).
//! - **`IOCTL_STORAGE_QUERY_PROPERTY`** (`StorageDeviceTemperatureProperty = 52` on a zero-access
//!   `\\.\PhysicalDriveN` handle) for NVMe and SATA composite/secondary temperatures and limits.
//! - **`GUID_DEVICE_ENERGY_METER`** (`emi.h` V1/V2 `IOCTL_EMI_GET_MEASUREMENT`) for CPU RAPL
//!   energy deltas converted directly to watts.
//!
//! Pure decoding helpers and ABI layout tests compile on every OS under `#[cfg(test)]` so Linux
//! and macOS CI verify parser behavior and struct layouts without Windows headers.

/// Feature-agnostic thermal category matching `live::SensorCategory` without requiring `live`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum WinTempCategory {
    Gpu,
    Storage,
    Motherboard,
}

/// Temperature reading produced by native Windows probes.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct WinTempReading {
    pub chip: String,
    pub label: String,
    pub category: WinTempCategory,
    pub temp_c: f32,
    pub high_c: Option<f32>,
    pub crit_c: Option<f32>,
}

/// Fan speed reading produced by native Windows GPU probes.
#[cfg(target_os = "windows")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WinFanReading {
    pub chip: String,
    pub label: String,
    pub rpm: u32,
    pub max_rpm: Option<u32>,
}

/// Instantaneous power-rail reading produced by native Windows EMI probes.
#[cfg(any(all(target_os = "windows", feature = "live"), test))]
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct WinPowerReading {
    pub source: String,
    pub label: String,
    pub watts: f64,
}

/// Parsed channel metadata from an `EMI_METADATA_V1` or `EMI_METADATA_V2` payload.
#[cfg(any(feature = "live", test))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EmiChannelMeta {
    pub name: String,
    pub unit: u32,
}

/// Windows `GUID` layout matching `guiddef.h` (16 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct WinGuid {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

/// `PERF_COUNTER_IDENTIFIER` from `perflib.h` (40 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct PerfCounterIdentifier {
    pub counter_set_guid: WinGuid,
    pub status: u32,
    pub size: u32,
    pub counter_id: u32,
    pub instance_id: u32,
    pub index: u32,
    pub reserved: u32,
}

/// `STORAGE_PROPERTY_QUERY` from `winioctl.h` (12 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct StoragePropertyQuery {
    pub property_id: u32,
    pub query_type: u32,
    pub additional_parameters: [u8; 4],
}

/// `STORAGE_TEMPERATURE_INFO` from `winioctl.h` (16 bytes).
#[cfg(test)]
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct StorageTemperatureInfo {
    pub index: u16,
    pub temperature: i16,
    pub over_threshold: i16,
    pub under_threshold: i16,
    pub over_threshold_changeable: u8,
    pub under_threshold_changeable: u8,
    pub event_generated: u8,
    pub reserved0: u8,
    pub reserved1: u32,
}

/// Fixed 24-byte header of `STORAGE_TEMPERATURE_DATA_DESCRIPTOR` from `winioctl.h`.
#[cfg(test)]
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct StorageTemperatureDataDescriptorHeader {
    pub version: u32,
    pub size: u32,
    pub critical_temperature: i16,
    pub warning_temperature: i16,
    pub info_count: u16,
    pub reserved0: u16,
    pub reserved1: u32,
    pub reserved2: u32,
}

/// `EMI_CHANNEL_MEASUREMENT_DATA` from `emi.h` (16 bytes).
#[cfg(any(feature = "live", test))]
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct EmiChannelMeasurementData {
    pub absolute_energy: u64,
    pub absolute_time: u64,
}

const PERF_DATA_HEADER_SIZE: usize = 48;
const PERF_COUNTER_HEADER_SIZE: usize = 16;
const PERF_TYPE_MULTIPLE_INSTANCES: u32 = 4;
const PERF_TYPE_COUNTERSET: u32 = 6;

const STORAGE_TEMP_HEADER_SIZE: usize = 24;
const STORAGE_TEMP_INFO_SIZE: usize = 16;

#[cfg(all(target_os = "windows", feature = "live"))]
const EMI_UNIT_PICOWATT_HOURS: u32 = 0;
#[cfg(any(feature = "live", test))]
const EMI_V1_HEADER_SIZE: usize = 72;
#[cfg(any(feature = "live", test))]
const EMI_V2_HEADER_SIZE: usize = 68;
#[cfg(any(feature = "live", test))]
const EMI_V2_CHANNEL_HEADER_SIZE: usize = 6;

fn read_u16_le(buf: &[u8], off: usize) -> Option<u16> {
    let bytes: [u8; 2] = buf.get(off..off.checked_add(2)?)?.try_into().ok()?;
    Some(u16::from_le_bytes(bytes))
}

fn read_i16_le(buf: &[u8], off: usize) -> Option<i16> {
    let bytes: [u8; 2] = buf.get(off..off.checked_add(2)?)?.try_into().ok()?;
    Some(i16::from_le_bytes(bytes))
}

fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let bytes: [u8; 4] = buf.get(off..off.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

fn decode_utf16le_z(bytes: &[u8]) -> String {
    let mut units = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.as_chunks::<2>().0 {
        let u = u16::from_le_bytes([chunk[0], chunk[1]]);
        if u == 0 {
            break;
        }
        units.push(u);
    }
    String::from_utf16_lossy(&units).trim().to_string()
}

/// Cleans a Windows thermal zone instance name such as `\_TZ.THM0` into `THM0`.
pub(crate) fn clean_thermal_zone_name(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("_Total") {
        return String::new();
    }
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 5 && trimmed[..5].eq_ignore_ascii_case(r"\_TZ.") {
        return trimmed[5..].trim().to_string();
    }
    if bytes.len() >= 4 && trimmed[..4].eq_ignore_ascii_case(r"\TZ.") {
        return trimmed[4..].trim().to_string();
    }
    trimmed.to_string()
}

/// Parses a `PERF_STRING_BUFFER_HEADER` from `PerfQueryCounterSetRegistrationInfo` to resolve
/// `(high_precision_temperature_id, temperature_id)`.
pub(crate) fn parse_perflib_counter_names(buf: &[u8]) -> (Option<u32>, Option<u32>) {
    let Some(count) = read_u32_le(buf, 4) else {
        return (None, None);
    };
    let mut high_prec_id = None;
    let mut temp_id = None;
    let max_count = (buf.len().saturating_sub(8)) / 8;
    for i in 0..(count as usize).min(max_count) {
        let entry_off = 8 + i * 8;
        let (Some(id), Some(str_off)) =
            (read_u32_le(buf, entry_off), read_u32_le(buf, entry_off + 4))
        else {
            break;
        };
        let Some(tail) = buf.get(str_off as usize..) else {
            continue;
        };
        let name = decode_utf16le_z(tail);
        if name.eq_ignore_ascii_case("High Precision Temperature") {
            high_prec_id = Some(id);
        } else if name.eq_ignore_ascii_case("Temperature") {
            temp_id = Some(id);
        }
    }
    (high_prec_id, temp_id)
}

fn kelvin_to_celsius_if_plausible(raw: u64, divisor: f32) -> Option<f32> {
    if raw == 0 {
        return None;
    }
    let c = (raw as f32 / divisor) - 273.15;
    (c.is_finite() && (-100.0..=200.0).contains(&c)).then_some(c)
}

/// Parses a `PERF_DATA_HEADER` buffer for Windows `Thermal Zone Information` instances.
pub(crate) fn parse_perflib_thermal_zones(
    buf: &[u8],
    high_prec_id: Option<u32>,
    temp_id: Option<u32>,
) -> Vec<WinTempReading> {
    let mut out = Vec::new();
    if buf.len() < PERF_DATA_HEADER_SIZE {
        return out;
    }
    let Some(num_headers) = read_u32_le(buf, 4) else {
        return out;
    };
    let mut pos = PERF_DATA_HEADER_SIZE;

    for _ in 0..num_headers {
        let Some(block_end) = pos
            .checked_add(PERF_COUNTER_HEADER_SIZE)
            .filter(|&e| e <= buf.len())
        else {
            break;
        };
        let _ = block_end;
        let (Some(status), Some(hdr_type), Some(hdr_size_u32)) = (
            read_u32_le(buf, pos),
            read_u32_le(buf, pos + 4),
            read_u32_le(buf, pos + 8),
        ) else {
            break;
        };
        let hdr_size = hdr_size_u32 as usize;
        if hdr_size < PERF_COUNTER_HEADER_SIZE {
            break;
        }
        let Some(next_pos) = pos.checked_add(hdr_size).filter(|&e| e <= buf.len()) else {
            break;
        };

        if status == 0
            && (hdr_type == PERF_TYPE_COUNTERSET || hdr_type == PERF_TYPE_MULTIPLE_INSTANCES)
        {
            let mut cur = pos + PERF_COUNTER_HEADER_SIZE;
            let counter_ids: Vec<u32> = if hdr_type == PERF_TYPE_COUNTERSET {
                let (Some(mc_size), Some(mc_count)) =
                    (read_u32_le(buf, cur), read_u32_le(buf, cur + 4))
                else {
                    pos = next_pos;
                    continue;
                };
                let mc_size = mc_size as usize;
                if mc_size < 8 || cur.checked_add(mc_size).is_none_or(|e| e > next_pos) {
                    pos = next_pos;
                    continue;
                }
                let max_ids = (mc_size - 8) / 4;
                let mut ids = Vec::with_capacity((mc_count as usize).min(max_ids));
                for c in 0..(mc_count as usize).min(max_ids) {
                    if let Some(id) = read_u32_le(buf, cur + 8 + c * 4) {
                        ids.push(id);
                    }
                }
                cur += mc_size;
                ids
            } else {
                match temp_id.or(high_prec_id) {
                    Some(id) => vec![id],
                    None => {
                        pos = next_pos;
                        continue;
                    }
                }
            };

            let Some(mi_count) = cur
                .checked_add(8)
                .filter(|&e| e <= next_pos)
                .and_then(|_| read_u32_le(buf, cur + 4))
            else {
                pos = next_pos;
                continue;
            };
            let mut inst_pos = cur + 8;

            for _ in 0..mi_count {
                let Some(inst_hdr_size_u32) = inst_pos
                    .checked_add(8)
                    .filter(|&e| e <= next_pos)
                    .and_then(|_| read_u32_le(buf, inst_pos))
                else {
                    break;
                };
                let inst_hdr_size = inst_hdr_size_u32 as usize;
                if inst_hdr_size < 8 {
                    break;
                }
                let Some(val_start) = inst_pos
                    .checked_add(inst_hdr_size)
                    .filter(|&e| e <= next_pos)
                else {
                    break;
                };
                let raw_name = decode_utf16le_z(&buf[inst_pos + 8..val_start]);
                let label = clean_thermal_zone_name(&raw_name);

                let mut val_pos = val_start;
                let mut high_prec_raw: Option<u64> = None;
                let mut whole_k_raw: Option<u64> = None;
                for &cid in &counter_ids {
                    let (Some(data_sz), Some(cd_sz_u32)) = (
                        val_pos
                            .checked_add(8)
                            .filter(|&e| e <= next_pos)
                            .and_then(|_| read_u32_le(buf, val_pos)),
                        read_u32_le(buf, val_pos + 4),
                    ) else {
                        val_pos = next_pos;
                        break;
                    };
                    let cd_sz = cd_sz_u32 as usize;
                    if cd_sz < 8 {
                        val_pos = next_pos;
                        break;
                    }
                    let Some(next_val) = val_pos.checked_add(cd_sz).filter(|&e| e <= next_pos)
                    else {
                        val_pos = next_pos;
                        break;
                    };
                    let val = if data_sz == 8 && val_pos + 16 <= next_val {
                        let b: [u8; 8] = buf[val_pos + 8..val_pos + 16].try_into().unwrap();
                        Some(u64::from_le_bytes(b))
                    } else if data_sz == 4 && val_pos + 12 <= next_val {
                        read_u32_le(buf, val_pos + 8).map(u64::from)
                    } else {
                        None
                    };
                    if let Some(v) = val {
                        if Some(cid) == high_prec_id {
                            high_prec_raw = Some(v);
                        } else if Some(cid) == temp_id {
                            whole_k_raw = Some(v);
                        }
                    }
                    val_pos = next_val;
                }

                if !label.is_empty() {
                    let temp_c = high_prec_raw
                        .and_then(|v| kelvin_to_celsius_if_plausible(v, 10.0))
                        .or_else(|| {
                            whole_k_raw.and_then(|v| kelvin_to_celsius_if_plausible(v, 1.0))
                        });
                    if let Some(temp_c) = temp_c {
                        out.push(WinTempReading {
                            chip: "acpi".to_string(),
                            label,
                            category: WinTempCategory::Motherboard,
                            temp_c,
                            high_c: None,
                            crit_c: None,
                        });
                    }
                }
                inst_pos = val_pos;
            }
        }

        pos = next_pos;
    }

    out
}

/// Validates a signed Celsius temperature from `STORAGE_TEMPERATURE_INFO`, rejecting the
/// `0x8000` (`i16::MIN`) sentinel and implausible firmware sentinels such as `-274`.
pub(crate) fn valid_storage_temp(raw: i16) -> Option<f32> {
    if raw == i16::MIN || !(-100..=200).contains(&raw) {
        return None;
    }
    Some(f32::from(raw))
}

/// Parses a `STORAGE_TEMPERATURE_DATA_DESCRIPTOR` buffer from `IOCTL_STORAGE_QUERY_PROPERTY`.
pub(crate) fn parse_storage_temperature_descriptor(buf: &[u8], chip: &str) -> Vec<WinTempReading> {
    if buf.len() < STORAGE_TEMP_HEADER_SIZE {
        return Vec::new();
    }
    let crit_hdr = read_i16_le(buf, 8).and_then(valid_storage_temp);
    let warn_hdr = read_i16_le(buf, 10).and_then(valid_storage_temp);
    let Some(info_count) = read_u16_le(buf, 12) else {
        return Vec::new();
    };
    let max_entries = (buf.len() - STORAGE_TEMP_HEADER_SIZE) / STORAGE_TEMP_INFO_SIZE;
    let mut out = Vec::new();

    for i in 0..(info_count as usize).min(max_entries) {
        let off = STORAGE_TEMP_HEADER_SIZE + i * STORAGE_TEMP_INFO_SIZE;
        let (Some(index), Some(temp_raw), Some(over_raw)) = (
            read_u16_le(buf, off),
            read_i16_le(buf, off + 2),
            read_i16_le(buf, off + 4),
        ) else {
            break;
        };
        let Some(temp_c) = valid_storage_temp(temp_raw) else {
            continue;
        };
        let (label, high_c, crit_c) = if index == 0 {
            (
                "Composite".to_string(),
                valid_storage_temp(over_raw).or(warn_hdr),
                crit_hdr,
            )
        } else {
            (
                format!("Sensor {index}"),
                valid_storage_temp(over_raw),
                None,
            )
        };
        out.push(WinTempReading {
            chip: chip.to_string(),
            label,
            category: WinTempCategory::Storage,
            temp_c,
            high_c,
            crit_c,
        });
    }
    out
}

/// Parses an `EMI_METADATA_V1` buffer from `IOCTL_EMI_GET_METADATA`.
#[cfg(any(feature = "live", test))]
pub(crate) fn parse_emi_metadata_v1(buf: &[u8]) -> Option<Vec<EmiChannelMeta>> {
    if buf.len() < EMI_V1_HEADER_SIZE {
        return None;
    }
    let unit = read_u32_le(buf, 0)?;
    let name_sz = read_u16_le(buf, 70)? as usize;
    if name_sz == 0 || EMI_V1_HEADER_SIZE + name_sz > buf.len() {
        return None;
    }
    let name = decode_utf16le_z(&buf[EMI_V1_HEADER_SIZE..EMI_V1_HEADER_SIZE + name_sz]);
    (!name.is_empty()).then(|| vec![EmiChannelMeta { name, unit }])
}

/// Parses an `EMI_METADATA_V2` buffer from `IOCTL_EMI_GET_METADATA`.
///
/// Channels are packed back-to-back with stride `6 + ChannelNameSize` (no 4-byte inter-channel
/// padding), matching `EMI_CHANNEL_V2_NEXT_CHANNEL` in `emi.h` and live multi-channel captures.
#[cfg(any(feature = "live", test))]
pub(crate) fn parse_emi_metadata_v2(buf: &[u8]) -> Option<Vec<EmiChannelMeta>> {
    if buf.len() < EMI_V2_HEADER_SIZE {
        return None;
    }
    let count = read_u16_le(buf, 66)? as usize;
    let mut off = EMI_V2_HEADER_SIZE;
    let mut channels = Vec::with_capacity(count);
    for _ in 0..count {
        if off + EMI_V2_CHANNEL_HEADER_SIZE > buf.len() {
            break;
        }
        let unit = read_u32_le(buf, off)?;
        let name_sz = read_u16_le(buf, off + 4)? as usize;
        if name_sz == 0 {
            break;
        }
        let name_start = off + EMI_V2_CHANNEL_HEADER_SIZE;
        let Some(name_end) = name_start.checked_add(name_sz).filter(|&e| e <= buf.len()) else {
            break;
        };
        let name = decode_utf16le_z(&buf[name_start..name_end]);
        channels.push(EmiChannelMeta { name, unit });
        off = name_end;
    }
    (!channels.is_empty()).then_some(channels)
}

/// Computes average power draw in watts between two `EMI_CHANNEL_MEASUREMENT_DATA` samples
/// (`AbsoluteEnergy` in picowatt-hours, `AbsoluteTime` in 100-ns ticks).
#[cfg(any(feature = "live", test))]
pub(crate) fn compute_emi_watts(
    prev_energy_pwh: u64,
    prev_time_100ns: u64,
    curr_energy_pwh: u64,
    curr_time_100ns: u64,
) -> Option<f64> {
    if curr_time_100ns <= prev_time_100ns || curr_energy_pwh < prev_energy_pwh {
        return None;
    }
    let de = (curr_energy_pwh - prev_energy_pwh) as f64;
    let dt = (curr_time_100ns - prev_time_100ns) as f64;
    // 1 pWh = 3.6e-9 J; 1 tick = 1e-7 s => (3.6e-9 / 1e-7) = 0.036 W per (pWh / tick).
    let watts = de * 0.036 / dt;
    (watts.is_finite() && (0.0..=10_000.0).contains(&watts)).then_some(watts)
}

/// Normalizes a Windows EMI channel identifier (for example `RAPL_Package0_PKG` or
/// `RAPL_Package0_Core3_CORE`) into `(source, label)` so package rails sort ahead of core rails.
#[cfg(any(feature = "live", test))]
pub(crate) fn format_emi_channel_label(raw: &str) -> (String, String) {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("RAPL_Package") {
        if let Some((pkg, suffix)) = rest.split_once('_') {
            if !pkg.is_empty() && pkg.bytes().all(|b| b.is_ascii_digit()) {
                if suffix.eq_ignore_ascii_case("PKG") {
                    return (format!("rapl:{pkg}"), "package".to_string());
                }
                if let Some(core_rest) = suffix
                    .strip_prefix("Core")
                    .and_then(|s| s.strip_suffix("_CORE"))
                {
                    if !core_rest.is_empty() && core_rest.bytes().all(|b| b.is_ascii_digit()) {
                        return (format!("rapl:{pkg}:core"), format!("core-{core_rest}"));
                    }
                }
                return (format!("rapl:{pkg}"), suffix.to_ascii_lowercase());
            }
        }
    }
    ("emi".to_string(), trimmed.to_string())
}

/// Formats a [`WinTempReading`] as a `retch` `temp` display line matching `consolidate_temps()`.
pub(crate) fn format_windows_temp_line(
    t: &WinTempReading,
    unit: crate::fetch::TempUnit,
) -> Option<String> {
    if !t.temp_c.is_finite() || t.temp_c <= 0.0 {
        return None;
    }
    let name = match t.category {
        WinTempCategory::Gpu => {
            let lower = t.chip.to_ascii_lowercase();
            if lower.contains("gpu") || lower.contains("radeon") || lower.contains("amdgpu") {
                t.chip.clone()
            } else {
                format!("GPU {}", t.chip)
            }
        }
        WinTempCategory::Storage => format!("{} {}", t.chip, t.label),
        WinTempCategory::Motherboard => format!("ACPI {}", t.label),
    };
    Some(format!("{name}: {}", unit.format_celsius(t.temp_c)))
}

#[cfg(target_os = "windows")]
mod os {
    use super::*;
    #[cfg(feature = "live")]
    use crate::win_setupapi::Guid;
    use std::ffi::{c_void, OsStr};
    use std::mem::size_of;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;

    type Handle = *mut c_void;
    const INVALID_HANDLE_VALUE: Handle = -1isize as Handle;
    #[cfg(feature = "live")]
    const GENERIC_READ: u32 = 0x8000_0000;
    const FILE_SHARE_READ: u32 = 0x0000_0001;
    const FILE_SHARE_WRITE: u32 = 0x0000_0002;
    const OPEN_EXISTING: u32 = 3;

    const PERF_WILDCARD_COUNTER: u32 = 0xFFFF_FFFF;
    const PERF_WILDCARD_INSTANCE: u32 = 0xFFFF_FFFF;
    const PERF_REG_COUNTER_NAME_STRINGS: u32 = 5;
    const ERROR_SUCCESS: u32 = 0;
    const ERROR_NOT_ENOUGH_MEMORY: u32 = 8;
    const ERROR_MORE_DATA: u32 = 234;

    const THERMAL_ZONE_SET_GUID: WinGuid = WinGuid {
        data1: 0x52bc_5412,
        data2: 0xdac2,
        data3: 0x449c,
        data4: [0x8b, 0xc2, 0x96, 0x44, 0x38, 0x88, 0xfe, 0x6b],
    };

    #[cfg(feature = "live")]
    const GUID_DEVICE_ENERGY_METER: Guid = Guid {
        data1: 0x45bd_8344,
        data2: 0x7ed6,
        data3: 0x49cf,
        data4: [0xa4, 0x40, 0xc2, 0x76, 0xc9, 0x33, 0xb0, 0x53],
    };

    const IOCTL_STORAGE_QUERY_PROPERTY: u32 = 0x002D_1400;
    const STORAGE_DEVICE_PROPERTY: u32 = 0;
    const STORAGE_DEVICE_TEMPERATURE_PROPERTY: u32 = 52;
    const PROPERTY_STANDARD_QUERY: u32 = 0;
    const BUS_TYPE_NVME: u32 = 17;
    const MAX_STORAGE_DRIVES: u32 = 16;

    #[cfg(feature = "live")]
    const IOCTL_EMI_GET_VERSION: u32 = 0x0022_4000;
    #[cfg(feature = "live")]
    const IOCTL_EMI_GET_METADATA_SIZE: u32 = 0x0022_4004;
    #[cfg(feature = "live")]
    const IOCTL_EMI_GET_METADATA: u32 = 0x0022_4008;
    #[cfg(feature = "live")]
    const IOCTL_EMI_GET_MEASUREMENT: u32 = 0x0022_400C;

    #[link(name = "advapi32")]
    extern "system" {
        fn PerfOpenQueryHandle(sz_machine: *const u16, ph_query: *mut Handle) -> u32;
        fn PerfCloseQueryHandle(h_query: Handle) -> u32;
        fn PerfQueryCounterSetRegistrationInfo(
            sz_machine: *const u16,
            p_counter_set_id: *const WinGuid,
            request_code: u32,
            request_lang_id: u32,
            pb_reg_info: *mut u8,
            cb_reg_info: u32,
            pcb_reg_info_actual: *mut u32,
        ) -> u32;
        fn PerfAddCounters(h_query: Handle, p_counters: *mut u8, cb_counters: u32) -> u32;
        fn PerfQueryCounterData(
            h_query: Handle,
            p_counter_block: *mut u8,
            cb_counter_block: u32,
            pcb_counter_block_actual: *mut u32,
        ) -> u32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateFileW(
            lp_file_name: *const u16,
            dw_desired_access: u32,
            dw_share_mode: u32,
            lp_security_attributes: *mut c_void,
            dw_creation_disposition: u32,
            dw_flags_and_attributes: u32,
            h_template_file: Handle,
        ) -> Handle;
        fn DeviceIoControl(
            h_device: Handle,
            dw_io_control_code: u32,
            lp_in_buffer: *const c_void,
            n_in_buffer_size: u32,
            lp_out_buffer: *mut c_void,
            n_out_buffer_size: u32,
            lp_bytes_returned: *mut u32,
            lp_overlapped: *mut c_void,
        ) -> i32;
        fn CloseHandle(h_object: Handle) -> i32;
    }

    /// Persistent PerfLib v2 handle querying Windows `Thermal Zone Information` unprivileged.
    pub(crate) struct WinPerfThermalQuery {
        handle: Handle,
        high_prec_id: Option<u32>,
        temp_id: Option<u32>,
    }

    impl Drop for WinPerfThermalQuery {
        fn drop(&mut self) {
            if !self.handle.is_null() && self.handle != INVALID_HANDLE_VALUE {
                // SAFETY: `self.handle` came from a successful `PerfOpenQueryHandle`.
                unsafe {
                    PerfCloseQueryHandle(self.handle);
                }
            }
        }
    }

    impl WinPerfThermalQuery {
        /// Opens a PerfLib v2 query subscribed to all ACPI thermal zone instances.
        pub(crate) fn open() -> Option<Self> {
            let (high_prec_id, temp_id) = query_thermal_zone_counter_ids();
            let mut handle: Handle = ptr::null_mut();
            // SAFETY: null machine selects the local host; `handle` is initialized on success.
            if unsafe { PerfOpenQueryHandle(ptr::null(), &mut handle) } != ERROR_SUCCESS
                || handle.is_null()
            {
                return None;
            }
            let query = Self {
                handle,
                high_prec_id,
                temp_id,
            };

            // 40-byte `PERF_COUNTER_IDENTIFIER` + L"*\0" (4 bytes) + 4-byte alignment pad.
            let mut id_buf = [0u8; 48];
            let ident = PerfCounterIdentifier {
                counter_set_guid: THERMAL_ZONE_SET_GUID,
                status: 0,
                size: id_buf.len() as u32,
                counter_id: PERF_WILDCARD_COUNTER,
                instance_id: PERF_WILDCARD_INSTANCE,
                index: 0,
                reserved: 0,
            };
            // SAFETY: `PerfCounterIdentifier` is `#[repr(C)]` with no padding/uninit bytes and
            // fits within the first 40 bytes of `id_buf`.
            unsafe {
                ptr::copy_nonoverlapping(
                    (&ident as *const PerfCounterIdentifier).cast::<u8>(),
                    id_buf.as_mut_ptr(),
                    size_of::<PerfCounterIdentifier>(),
                );
            }
            id_buf[40..42].copy_from_slice(&(b'*' as u16).to_le_bytes());

            // SAFETY: `query.handle` is valid and `id_buf` is 48 writable bytes as declared.
            let err =
                unsafe { PerfAddCounters(query.handle, id_buf.as_mut_ptr(), id_buf.len() as u32) };
            let status = read_u32_le(&id_buf, 16).unwrap_or(1);
            if err != ERROR_SUCCESS || status != ERROR_SUCCESS {
                return None;
            }
            Some(query)
        }

        /// Reads the latest ACPI thermal zone temperatures without elevation.
        pub(crate) fn sample(&self) -> Vec<WinTempReading> {
            let mut required: u32 = 0;
            // SAFETY: querying required size with null/0 buffer is documented by PerfLib v2.
            let err =
                unsafe { PerfQueryCounterData(self.handle, ptr::null_mut(), 0, &mut required) };
            if (err != ERROR_NOT_ENOUGH_MEMORY && err != ERROR_MORE_DATA && err != ERROR_SUCCESS)
                || required < PERF_DATA_HEADER_SIZE as u32
                || required > 1024 * 1024
            {
                return Vec::new();
            }
            let mut buf = vec![0u8; required as usize];
            // SAFETY: `buf` holds `required` writable bytes matching `cb_counter_block`.
            let err = unsafe {
                PerfQueryCounterData(
                    self.handle,
                    buf.as_mut_ptr(),
                    buf.len() as u32,
                    &mut required,
                )
            };
            if err != ERROR_SUCCESS {
                return Vec::new();
            }
            buf.truncate((required as usize).min(buf.len()));
            parse_perflib_thermal_zones(&buf, self.high_prec_id, self.temp_id)
        }
    }

    fn query_thermal_zone_counter_ids() -> (Option<u32>, Option<u32>) {
        let mut required: u32 = 0;
        // SAFETY: sizing query for local `Thermal Zone Information` counter names.
        unsafe {
            PerfQueryCounterSetRegistrationInfo(
                ptr::null(),
                &THERMAL_ZONE_SET_GUID,
                PERF_REG_COUNTER_NAME_STRINGS,
                0,
                ptr::null_mut(),
                0,
                &mut required,
            );
        }
        if required == 0 || required > 65536 {
            return (Some(3), Some(0));
        }
        let mut buf = vec![0u8; required as usize];
        // SAFETY: `buf` holds `required` writable bytes matching `cb_reg_info`.
        let err = unsafe {
            PerfQueryCounterSetRegistrationInfo(
                ptr::null(),
                &THERMAL_ZONE_SET_GUID,
                PERF_REG_COUNTER_NAME_STRINGS,
                0,
                buf.as_mut_ptr(),
                buf.len() as u32,
                &mut required,
            )
        };
        if err != ERROR_SUCCESS {
            return (Some(3), Some(0));
        }
        buf.truncate((required as usize).min(buf.len()));
        let (hp, tp) = parse_perflib_counter_names(&buf);
        if hp.is_none() && tp.is_none() {
            (Some(3), Some(0))
        } else {
            (hp, tp)
        }
    }

    /// Reads storage temperatures via `StorageDeviceTemperatureProperty` (52) on zero-access
    /// handles to `\\.\PhysicalDrive0..16`.
    pub(crate) fn read_windows_storage_temperatures() -> Vec<WinTempReading> {
        let mut out = Vec::new();
        for index in 0..MAX_STORAGE_DRIVES {
            let path = format!(r"\\.\PhysicalDrive{index}");
            let wide: Vec<u16> = OsStr::new(&path).encode_wide().chain(Some(0)).collect();
            // SAFETY: zero desired access is sufficient for `FILE_ANY_ACCESS` storage queries.
            let handle = unsafe {
                CreateFileW(
                    wide.as_ptr(),
                    0,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    ptr::null_mut(),
                    OPEN_EXISTING,
                    0,
                    ptr::null_mut(),
                )
            };
            if handle == INVALID_HANDLE_VALUE || handle.is_null() {
                continue;
            }

            let is_nvme = query_storage_is_nvme(handle);
            let chip = if is_nvme {
                format!("nvme{index}")
            } else {
                format!("disk{index}")
            };
            let query = StoragePropertyQuery {
                property_id: STORAGE_DEVICE_TEMPERATURE_PROPERTY,
                query_type: PROPERTY_STANDARD_QUERY,
                additional_parameters: [0; 4],
            };
            let mut buf = [0u8; 512];
            let mut returned: u32 = 0;
            // SAFETY: `query` is initialized (12 bytes) and `buf` is 512 writable bytes.
            let ok = unsafe {
                DeviceIoControl(
                    handle,
                    IOCTL_STORAGE_QUERY_PROPERTY,
                    (&query as *const StoragePropertyQuery).cast::<c_void>(),
                    size_of::<StoragePropertyQuery>() as u32,
                    buf.as_mut_ptr().cast::<c_void>(),
                    buf.len() as u32,
                    &mut returned,
                    ptr::null_mut(),
                )
            };
            // SAFETY: `handle` came from a successful `CreateFileW` and is closed once.
            unsafe {
                CloseHandle(handle);
            }
            if ok != 0 {
                let len = (returned as usize).min(buf.len());
                out.extend(parse_storage_temperature_descriptor(&buf[..len], &chip));
            }
        }
        out
    }

    fn query_storage_is_nvme(handle: Handle) -> bool {
        let query = StoragePropertyQuery {
            property_id: STORAGE_DEVICE_PROPERTY,
            query_type: PROPERTY_STANDARD_QUERY,
            additional_parameters: [0; 4],
        };
        let mut buf = [0u8; 512];
        let mut returned: u32 = 0;
        // SAFETY: `query` is initialized (12 bytes) and `buf` is 512 writable bytes.
        let ok = unsafe {
            DeviceIoControl(
                handle,
                IOCTL_STORAGE_QUERY_PROPERTY,
                (&query as *const StoragePropertyQuery).cast::<c_void>(),
                size_of::<StoragePropertyQuery>() as u32,
                buf.as_mut_ptr().cast::<c_void>(),
                buf.len() as u32,
                &mut returned,
                ptr::null_mut(),
            )
        };
        // `BusType` sits at offset 28 in `STORAGE_DEVICE_DESCRIPTOR` (40 bytes minimum).
        ok != 0 && returned >= 32 && read_u32_le(&buf, 28) == Some(BUS_TYPE_NVME)
    }

    #[cfg(feature = "live")]
    struct EmiDevice {
        handle: Handle,
        channels: Vec<(String, String, u32)>,
        prev: Vec<Option<EmiChannelMeasurementData>>,
    }

    #[cfg(feature = "live")]
    impl Drop for EmiDevice {
        fn drop(&mut self) {
            if !self.handle.is_null() && self.handle != INVALID_HANDLE_VALUE {
                // SAFETY: `self.handle` came from a successful `CreateFileW`.
                unsafe {
                    CloseHandle(self.handle);
                }
            }
        }
    }

    #[cfg(feature = "live")]
    impl EmiDevice {
        fn read_measurements(&self) -> Option<Vec<EmiChannelMeasurementData>> {
            let count = self.channels.len();
            if count == 0 {
                return None;
            }
            let mut out = vec![EmiChannelMeasurementData::default(); count];
            let bytes = count * size_of::<EmiChannelMeasurementData>();
            let mut returned: u32 = 0;
            // SAFETY: `out` provides `bytes` writable bytes for `count` measurement structs.
            let ok = unsafe {
                DeviceIoControl(
                    self.handle,
                    IOCTL_EMI_GET_MEASUREMENT,
                    ptr::null(),
                    0,
                    out.as_mut_ptr().cast::<c_void>(),
                    bytes as u32,
                    &mut returned,
                    ptr::null_mut(),
                )
            };
            let got = (returned as usize) / size_of::<EmiChannelMeasurementData>();
            if ok == 0 || got == 0 {
                return None;
            }
            out.truncate(got.min(count));
            Some(out)
        }
    }

    /// Persistent `GUID_DEVICE_ENERGY_METER` sampler emitting live RAPL watts from energy deltas.
    #[cfg(feature = "live")]
    pub(crate) struct WinEmiSampler {
        devices: Vec<EmiDevice>,
    }

    #[cfg(feature = "live")]
    impl WinEmiSampler {
        /// Opens all unprivileged Windows energy meter interfaces and captures baseline counters.
        pub(crate) fn open() -> Option<Self> {
            let paths =
                crate::win_setupapi::present_interface_device_paths(&GUID_DEVICE_ENERGY_METER);
            let mut devices = Vec::new();
            for path in paths {
                let wide: Vec<u16> = OsStr::new(&path).encode_wide().chain(Some(0)).collect();
                // SAFETY: `GENERIC_READ` is required for `IOCTL_EMI_*` (`FILE_READ_ACCESS`).
                let handle = unsafe {
                    CreateFileW(
                        wide.as_ptr(),
                        GENERIC_READ,
                        FILE_SHARE_READ | FILE_SHARE_WRITE,
                        ptr::null_mut(),
                        OPEN_EXISTING,
                        0,
                        ptr::null_mut(),
                    )
                };
                if handle == INVALID_HANDLE_VALUE || handle.is_null() {
                    continue;
                }
                let mut dev = EmiDevice {
                    handle,
                    channels: Vec::new(),
                    prev: Vec::new(),
                };
                let Some(meta) = query_emi_metadata(dev.handle) else {
                    continue;
                };
                dev.channels = meta
                    .into_iter()
                    .map(|c| {
                        let (src, lbl) = format_emi_channel_label(&c.name);
                        (src, lbl, c.unit)
                    })
                    .collect();
                let n = dev.channels.len();
                dev.prev = match dev.read_measurements() {
                    Some(m) => {
                        let mut v = vec![None; n];
                        for (slot, item) in v.iter_mut().zip(m) {
                            *slot = Some(item);
                        }
                        v
                    }
                    None => vec![None; n],
                };
                devices.push(dev);
            }
            (!devices.is_empty()).then_some(Self { devices })
        }

        /// Computes average watts since the previous sample for every picowatt-hour channel.
        pub(crate) fn sample(&mut self) -> Vec<WinPowerReading> {
            let mut out = Vec::new();
            for dev in &mut self.devices {
                let Some(curr) = dev.read_measurements() else {
                    continue;
                };
                for ((chan, prev_slot), sample) in
                    dev.channels.iter().zip(dev.prev.iter_mut()).zip(curr)
                {
                    if chan.2 == EMI_UNIT_PICOWATT_HOURS {
                        if let Some(prev) = *prev_slot {
                            if let Some(watts) = compute_emi_watts(
                                prev.absolute_energy,
                                prev.absolute_time,
                                sample.absolute_energy,
                                sample.absolute_time,
                            ) {
                                out.push(WinPowerReading {
                                    source: chan.0.clone(),
                                    label: chan.1.clone(),
                                    watts,
                                });
                            }
                        }
                    }
                    *prev_slot = Some(sample);
                }
            }
            out
        }
    }

    #[cfg(feature = "live")]
    fn query_emi_metadata(handle: Handle) -> Option<Vec<EmiChannelMeta>> {
        let mut ver_buf = [0u8; 4];
        let mut returned: u32 = 0;
        // SAFETY: `ver_buf` is 4 writable bytes for `EMI_VERSION` (2 bytes).
        let ok_ver = unsafe {
            DeviceIoControl(
                handle,
                IOCTL_EMI_GET_VERSION,
                ptr::null(),
                0,
                ver_buf.as_mut_ptr().cast::<c_void>(),
                ver_buf.len() as u32,
                &mut returned,
                ptr::null_mut(),
            )
        };
        if ok_ver == 0 || returned < 2 {
            return None;
        }
        let version = read_u16_le(&ver_buf, 0)?;

        let mut sz_buf = [0u8; 8];
        // SAFETY: `sz_buf` is 8 writable bytes for `EMI_METADATA_SIZE` (4 bytes).
        let ok_sz = unsafe {
            DeviceIoControl(
                handle,
                IOCTL_EMI_GET_METADATA_SIZE,
                ptr::null(),
                0,
                sz_buf.as_mut_ptr().cast::<c_void>(),
                sz_buf.len() as u32,
                &mut returned,
                ptr::null_mut(),
            )
        };
        if ok_sz == 0 || returned < 4 {
            return None;
        }
        let meta_size = read_u32_le(&sz_buf, 0)? as usize;
        if meta_size == 0 || meta_size > 65536 {
            return None;
        }
        let mut meta_buf = vec![0u8; meta_size];
        // SAFETY: `meta_buf` holds `meta_size` writable bytes matching the driver's reported size.
        let ok_meta = unsafe {
            DeviceIoControl(
                handle,
                IOCTL_EMI_GET_METADATA,
                ptr::null(),
                0,
                meta_buf.as_mut_ptr().cast::<c_void>(),
                meta_buf.len() as u32,
                &mut returned,
                ptr::null_mut(),
            )
        };
        if ok_meta == 0 {
            return None;
        }
        meta_buf.truncate((returned as usize).min(meta_buf.len()));
        match version {
            1 => parse_emi_metadata_v1(&meta_buf),
            2 => parse_emi_metadata_v2(&meta_buf),
            _ => None,
        }
    }

    /// Reads all unprivileged Windows temperature readings once (ACPI, GPU, storage).
    pub(crate) fn read_windows_temperatures_oneshot() -> Vec<WinTempReading> {
        let mut temps = WinPerfThermalQuery::open()
            .map(|q| q.sample())
            .unwrap_or_default();
        let (gpu_temps, _) = crate::win_d3dkmt::sample_gpu_sensors();
        temps.extend(gpu_temps);
        temps.extend(read_windows_storage_temperatures());
        temps
    }

    /// Formats all unprivileged Windows temperatures for `SystemInfo::temps`.
    pub(crate) fn windows_temp_lines(unit: crate::fetch::TempUnit) -> Vec<String> {
        read_windows_temperatures_oneshot()
            .iter()
            .filter_map(|t| format_windows_temp_line(t, unit))
            .collect()
    }
}

#[cfg(target_os = "windows")]
pub(crate) use os::windows_temp_lines;
#[cfg(all(target_os = "windows", feature = "live"))]
pub(crate) use os::{read_windows_storage_temperatures, WinEmiSampler, WinPerfThermalQuery};

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    fn push_utf16z(dst: &mut Vec<u8>, s: &str) {
        for u in s.encode_utf16() {
            dst.extend_from_slice(&u.to_le_bytes());
        }
        dst.extend_from_slice(&0u16.to_le_bytes());
    }

    #[test]
    fn win_sensor_ffi_struct_layouts_match_windows_sdk() {
        assert_eq!(size_of::<WinGuid>(), 16);
        assert_eq!(size_of::<PerfCounterIdentifier>(), 40);
        assert_eq!(offset_of!(PerfCounterIdentifier, status), 16);
        assert_eq!(offset_of!(PerfCounterIdentifier, size), 20);
        assert_eq!(offset_of!(PerfCounterIdentifier, counter_id), 24);
        assert_eq!(offset_of!(PerfCounterIdentifier, instance_id), 28);
        assert_eq!(offset_of!(PerfCounterIdentifier, index), 32);
        assert_eq!(offset_of!(PerfCounterIdentifier, reserved), 36);

        assert_eq!(size_of::<StoragePropertyQuery>(), 12);
        assert_eq!(offset_of!(StoragePropertyQuery, query_type), 4);

        assert_eq!(size_of::<StorageTemperatureInfo>(), 16);
        assert_eq!(offset_of!(StorageTemperatureInfo, temperature), 2);
        assert_eq!(offset_of!(StorageTemperatureInfo, over_threshold), 4);

        assert_eq!(size_of::<StorageTemperatureDataDescriptorHeader>(), 24);
        assert_eq!(
            offset_of!(StorageTemperatureDataDescriptorHeader, critical_temperature),
            8
        );
        assert_eq!(
            offset_of!(StorageTemperatureDataDescriptorHeader, warning_temperature),
            10
        );
        assert_eq!(
            offset_of!(StorageTemperatureDataDescriptorHeader, info_count),
            12
        );

        assert_eq!(size_of::<EmiChannelMeasurementData>(), 16);
        assert_eq!(offset_of!(EmiChannelMeasurementData, absolute_time), 8);
    }

    #[test]
    fn perflib_counter_names_and_thermal_zones_parse_real_fixture() {
        // Build PERF_STRING_BUFFER_HEADER matching Windows `Thermal Zone Information`.
        let mut names = Vec::new();
        names.extend_from_slice(&0u32.to_le_bytes()); // dwSize (patched below)
        names.extend_from_slice(&4u32.to_le_bytes()); // dwCounters
        let table_end = 8 + 4 * 8;
        names.resize(table_end, 0);
        let pairs = [
            (0u32, "Temperature"),
            (1u32, "% Passive Limit"),
            (2u32, "Throttle Reasons"),
            (3u32, "High Precision Temperature"),
        ];
        for (idx, (cid, text)) in pairs.iter().enumerate() {
            let off = names.len() as u32;
            push_utf16z(&mut names, text);
            names[8 + idx * 8..8 + idx * 8 + 4].copy_from_slice(&cid.to_le_bytes());
            names[8 + idx * 8 + 4..8 + idx * 8 + 8].copy_from_slice(&off.to_le_bytes());
        }
        let nsz = names.len() as u32;
        names[0..4].copy_from_slice(&nsz.to_le_bytes());
        assert_eq!(parse_perflib_counter_names(&names), (Some(3), Some(0)));

        // Build PERF_DATA_HEADER + PERF_COUNTERSET matching captured `\_TZ.THM0` (3192 dK = 46.05 C).
        let mut inst_block = Vec::new();
        let mut inst_hdr = vec![0u8; 8];
        push_utf16z(&mut inst_hdr, r"\_TZ.THM0");
        while !inst_hdr.len().is_multiple_of(8) {
            inst_hdr.push(0);
        }
        let inst_hdr_sz = inst_hdr.len() as u32;
        inst_hdr[0..4].copy_from_slice(&inst_hdr_sz.to_le_bytes());
        inst_block.extend_from_slice(&inst_hdr);
        for val in [319u32, 100, 0, 3192] {
            inst_block.extend_from_slice(&4u32.to_le_bytes()); // dwDataSize
            inst_block.extend_from_slice(&16u32.to_le_bytes()); // dwSize
            inst_block.extend_from_slice(&val.to_le_bytes());
            inst_block.extend_from_slice(&0u32.to_le_bytes()); // pad to 8 bytes
        }

        let mut mc = Vec::new();
        mc.extend_from_slice(&24u32.to_le_bytes()); // dwSize = 8 + 4*4
        mc.extend_from_slice(&4u32.to_le_bytes());
        for cid in [0u32, 1, 2, 3] {
            mc.extend_from_slice(&cid.to_le_bytes());
        }

        let mut mi = Vec::new();
        let mi_sz = (8 + inst_block.len()) as u32;
        mi.extend_from_slice(&mi_sz.to_le_bytes());
        mi.extend_from_slice(&1u32.to_le_bytes()); // dwInstances
        mi.extend_from_slice(&inst_block);

        let ch_sz = (16 + mc.len() + mi.len()) as u32;
        let mut buf = vec![0u8; PERF_DATA_HEADER_SIZE];
        let total = PERF_DATA_HEADER_SIZE as u32 + ch_sz;
        buf[0..4].copy_from_slice(&total.to_le_bytes());
        buf[4..8].copy_from_slice(&1u32.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes()); // dwStatus
        buf.extend_from_slice(&PERF_TYPE_COUNTERSET.to_le_bytes());
        buf.extend_from_slice(&ch_sz.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes()); // Reserved
        buf.extend_from_slice(&mc);
        buf.extend_from_slice(&mi);

        let parsed = parse_perflib_thermal_zones(&buf, Some(3), Some(0));
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].chip, "acpi");
        assert_eq!(parsed[0].label, "THM0");
        assert_eq!(parsed[0].category, WinTempCategory::Motherboard);
        assert!((parsed[0].temp_c - 46.05).abs() < 0.01);

        // Also cover PERF_MULTIPLE_INSTANCES (dwType == 4) and clean_thermal_zone_name edge cases.
        assert_eq!(clean_thermal_zone_name(r"\_TZ.THM0"), "THM0");
        assert_eq!(clean_thermal_zone_name(r"\tz.TZ01"), "TZ01");
        assert_eq!(clean_thermal_zone_name("_Total"), "");
        assert_eq!(clean_thermal_zone_name("  "), "");

        let mut mi4_inst = vec![0u8; 8];
        push_utf16z(&mut mi4_inst, "TZ00");
        while !mi4_inst.len().is_multiple_of(8) {
            mi4_inst.push(0);
        }
        let ih4 = mi4_inst.len() as u32;
        mi4_inst[0..4].copy_from_slice(&ih4.to_le_bytes());
        mi4_inst.extend_from_slice(&4u32.to_le_bytes());
        mi4_inst.extend_from_slice(&16u32.to_le_bytes());
        mi4_inst.extend_from_slice(&323u32.to_le_bytes());
        mi4_inst.extend_from_slice(&0u32.to_le_bytes());
        let mut buf4 = vec![0u8; PERF_DATA_HEADER_SIZE];
        let mi4_sz = (8 + mi4_inst.len()) as u32;
        let ch4_sz = 16 + mi4_sz;
        buf4[0..4].copy_from_slice(&(PERF_DATA_HEADER_SIZE as u32 + ch4_sz).to_le_bytes());
        buf4[4..8].copy_from_slice(&1u32.to_le_bytes());
        buf4.extend_from_slice(&0u32.to_le_bytes());
        buf4.extend_from_slice(&PERF_TYPE_MULTIPLE_INSTANCES.to_le_bytes());
        buf4.extend_from_slice(&ch4_sz.to_le_bytes());
        buf4.extend_from_slice(&0u32.to_le_bytes());
        buf4.extend_from_slice(&mi4_sz.to_le_bytes());
        buf4.extend_from_slice(&1u32.to_le_bytes());
        buf4.extend_from_slice(&mi4_inst);

        let parsed4 = parse_perflib_thermal_zones(&buf4, None, Some(0));
        assert_eq!(parsed4.len(), 1);
        assert_eq!(parsed4[0].label, "TZ00");
        assert!((parsed4[0].temp_c - 49.85).abs() < 0.01);
    }

    #[test]
    fn storage_temperature_descriptor_parses_captured_nvme_fixture() {
        // Real 72-byte NVMe payload: crit=87 C, warn=86 C, 3 sensors (43/38/37 C; -274 sentinel).
        let mut buf = vec![0u8; STORAGE_TEMP_HEADER_SIZE];
        buf[0..4].copy_from_slice(&1u32.to_le_bytes());
        buf[4..8].copy_from_slice(&72u32.to_le_bytes());
        buf[8..10].copy_from_slice(&87i16.to_le_bytes());
        buf[10..12].copy_from_slice(&86i16.to_le_bytes());
        buf[12..14].copy_from_slice(&3u16.to_le_bytes());

        for (idx, temp, over) in [(0u16, 43i16, 86i16), (1, 38, -274), (2, 37, i16::MIN)] {
            let mut e = [0u8; STORAGE_TEMP_INFO_SIZE];
            e[0..2].copy_from_slice(&idx.to_le_bytes());
            e[2..4].copy_from_slice(&temp.to_le_bytes());
            e[4..6].copy_from_slice(&over.to_le_bytes());
            buf.extend_from_slice(&e);
        }

        let temps = parse_storage_temperature_descriptor(&buf, "nvme0");
        assert_eq!(temps.len(), 3);
        assert_eq!(temps[0].label, "Composite");
        assert_eq!(temps[0].temp_c, 43.0);
        assert_eq!(temps[0].high_c, Some(86.0));
        assert_eq!(temps[0].crit_c, Some(87.0));
        assert_eq!(temps[1].label, "Sensor 1");
        assert_eq!(temps[1].temp_c, 38.0);
        assert_eq!(temps[1].high_c, None);
        assert_eq!(temps[2].label, "Sensor 2");
        assert_eq!(temps[2].temp_c, 37.0);
        assert_eq!(temps[2].high_c, None);
    }

    #[test]
    fn emi_metadata_v1_v2_and_watts_delta_math() {
        // Unpadded V2 payload with 2 channels matching live AMD Ryzen capture (`ret = 280`).
        let mut v2 = vec![0u8; EMI_V2_HEADER_SIZE];
        v2[66..68].copy_from_slice(&2u16.to_le_bytes());
        for name in ["RAPL_Package0_PKG", "RAPL_Package0_Core0_CORE"] {
            let mut name_bytes = Vec::new();
            push_utf16z(&mut name_bytes, name);
            v2.extend_from_slice(&0u32.to_le_bytes());
            v2.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            v2.extend_from_slice(&name_bytes);
        }
        let ch = parse_emi_metadata_v2(&v2).unwrap();
        assert_eq!(ch.len(), 2);
        assert_eq!(ch[0].name, "RAPL_Package0_PKG");
        assert_eq!(ch[1].name, "RAPL_Package0_Core0_CORE");

        // V1 metadata payload.
        let mut v1 = vec![0u8; EMI_V1_HEADER_SIZE];
        let mut name_v1 = Vec::new();
        push_utf16z(&mut name_v1, "RAPL_Package0_PKG");
        v1[0..4].copy_from_slice(&0u32.to_le_bytes());
        v1[70..72].copy_from_slice(&(name_v1.len() as u16).to_le_bytes());
        v1.extend_from_slice(&name_v1);
        let ch1 = parse_emi_metadata_v1(&v1).unwrap();
        assert_eq!(ch1.len(), 1);
        assert_eq!(ch1[0].name, "RAPL_Package0_PKG");

        // Verified against live PowerMeterCounter capture (~4.84 W over 1.508 s).
        let w = compute_emi_watts(
            3_211_873_587_500,
            4_857_381_700_000,
            3_213_900_816_666,
            4_857_396_782_896,
        )
        .unwrap();
        assert!((w - 4.838).abs() < 0.01);
        assert_eq!(compute_emi_watts(100, 100, 200, 100), None);
        assert_eq!(compute_emi_watts(200, 100, 100, 200), None);

        assert_eq!(
            format_emi_channel_label("RAPL_Package0_PKG"),
            ("rapl:0".to_string(), "package".to_string())
        );
        assert_eq!(
            format_emi_channel_label("RAPL_Package0_Core3_CORE"),
            ("rapl:0:core".to_string(), "core-3".to_string())
        );
        assert_eq!(
            format_emi_channel_label("RAPL_Package0_DRAM"),
            ("rapl:0".to_string(), "dram".to_string())
        );
        assert_eq!(
            format_emi_channel_label("CustomRail"),
            ("emi".to_string(), "CustomRail".to_string())
        );

        let line = format_windows_temp_line(
            &WinTempReading {
                chip: "AMD Radeon(TM) 780M".into(),
                label: "GPU".into(),
                category: WinTempCategory::Gpu,
                temp_c: 58.0,
                high_c: None,
                crit_c: None,
            },
            crate::fetch::TempUnit::Celsius,
        );
        assert_eq!(line.as_deref(), Some("AMD Radeon(TM) 780M: 58°C"));
        assert_eq!(
            format_windows_temp_line(
                &WinTempReading {
                    chip: "nvme0".into(),
                    label: "Composite".into(),
                    category: WinTempCategory::Storage,
                    temp_c: 43.0,
                    high_c: Some(86.0),
                    crit_c: Some(87.0),
                },
                crate::fetch::TempUnit::Celsius,
            )
            .as_deref(),
            Some("nvme0 Composite: 43°C")
        );
        assert_eq!(
            format_windows_temp_line(
                &WinTempReading {
                    chip: "acpi".into(),
                    label: "THM0".into(),
                    category: WinTempCategory::Motherboard,
                    temp_c: 46.0,
                    high_c: None,
                    crit_c: None,
                },
                crate::fetch::TempUnit::Celsius,
            )
            .as_deref(),
            Some("ACPI THM0: 46°C")
        );
        // Ensure WinPowerReading is constructed in cross-platform tests (no dead_code warning).
        let _p = WinPowerReading {
            source: "rapl:0".into(),
            label: "package".into(),
            watts: w,
        };
        assert!(_p.watts > 0.0);
    }
}
