// SPDX-FileCopyrightText: 2026 Ken Tobias
// SPDX-License-Identifier: GPL-3.0-or-later

//! Battery charge, health, state, and remaining time detection.

#[cfg(target_os = "linux")]
use std::fs;
#[cfg(target_os = "linux")]
use std::path::Path;

/// Charging state of a system battery.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
pub enum BatteryState {
    /// Battery is actively charging from external power.
    Charging,
    /// Battery is supplying system power and discharging.
    Discharging,
    /// Battery is full (or held at its configured charge threshold).
    Full,
    /// Battery is connected to external power and held at a charge threshold without charging.
    NotCharging,
    /// Charging state could not be determined from the OS backend.
    #[default]
    Unknown,
}

/// Snapshot of the primary battery's charge, health, state, and identity.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct BatteryInfo {
    /// Current state of charge as a percentage (`0.0` to `100.0`).
    pub percentage: f32,
    /// Design-capacity health ratio as a percentage when available.
    pub health: Option<f32>,
    /// Current charging or discharging state.
    pub state: BatteryState,
    /// Estimated time remaining to empty or full charge, when reported.
    pub time_remaining: Option<std::time::Duration>,
    /// Battery manufacturer name, if reported by firmware/OS.
    pub vendor: Option<String>,
    /// Battery model identifier, if reported by firmware/OS.
    pub model: Option<String>,
}

/// Maps a Linux `/sys/class/power_supply/BAT*/status` string to a [`BatteryState`].
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_linux_battery_status(raw: &str) -> BatteryState {
    match raw.trim() {
        "Charging" => BatteryState::Charging,
        "Discharging" => BatteryState::Discharging,
        "Full" => BatteryState::Full,
        "Not charging" => BatteryState::NotCharging,
        _ => BatteryState::Unknown,
    }
}

/// Probes the primary system battery via Linux sysfs power supply entries.
#[cfg(target_os = "linux")]
pub fn get_battery_info() -> Option<BatteryInfo> {
    let power_supply = Path::new("/sys/class/power_supply");
    if !power_supply.exists() {
        return None;
    }

    let entries = fs::read_dir(power_supply).ok()?;
    for entry in entries.flatten() {
        let path = entry.path();
        let name = path.file_name()?.to_string_lossy();
        if name.starts_with("BAT") || name.starts_with("sb-") {
            // Read type to confirm it's a battery
            if let Some(supply_type) = read_file_to_string(path.join("type")) {
                if supply_type != "Battery" {
                    continue;
                }
            }

            // Read capacity
            let percentage = read_file_to_num::<f32, _>(path.join("capacity"))?;

            // Read status
            let state_str = read_file_to_string(path.join("status")).unwrap_or_default();
            let state = parse_linux_battery_status(&state_str);

            // Read vendor & model
            let vendor = read_file_to_string(path.join("manufacturer"))
                .or_else(|| read_file_to_string(path.join("vendor")));
            let model = read_file_to_string(path.join("model_name"))
                .or_else(|| read_file_to_string(path.join("model")));

            // Compute health
            let mut health = None;
            if let (Some(full), Some(design)) = (
                read_file_to_num::<f32, _>(path.join("energy_full")),
                read_file_to_num::<f32, _>(path.join("energy_full_design")),
            ) {
                if design > 0.0 {
                    health = Some((full / design) * 100.0);
                }
            } else if let (Some(full), Some(design)) = (
                read_file_to_num::<f32, _>(path.join("charge_full")),
                read_file_to_num::<f32, _>(path.join("charge_full_design")),
            ) {
                if design > 0.0 {
                    health = Some((full / design) * 100.0);
                }
            }

            // Compute time remaining
            let mut time_remaining = None;
            if state == BatteryState::Charging || state == BatteryState::Discharging {
                if let (Some(power), Some(energy_now)) = (
                    read_file_to_num::<f64, _>(path.join("power_now")),
                    read_file_to_num::<f64, _>(path.join("energy_now")),
                ) {
                    if power > 0.0 {
                        let hours = match state {
                            BatteryState::Discharging => energy_now / power,
                            BatteryState::Charging => {
                                let energy_full =
                                    read_file_to_num::<f64, _>(path.join("energy_full"))
                                        .unwrap_or(energy_now);
                                (energy_full - energy_now).max(0.0) / power
                            }
                            _ => 0.0,
                        };
                        time_remaining = Some(std::time::Duration::from_secs_f64(hours * 3600.0));
                    }
                } else if let (Some(current), Some(charge_now)) = (
                    read_file_to_num::<f64, _>(path.join("current_now")),
                    read_file_to_num::<f64, _>(path.join("charge_now")),
                ) {
                    if current > 0.0 {
                        let hours = match state {
                            BatteryState::Discharging => charge_now / current,
                            BatteryState::Charging => {
                                let charge_full =
                                    read_file_to_num::<f64, _>(path.join("charge_full"))
                                        .unwrap_or(charge_now);
                                (charge_full - charge_now).max(0.0) / current
                            }
                            _ => 0.0,
                        };
                        time_remaining = Some(std::time::Duration::from_secs_f64(hours * 3600.0));
                    }
                }
            }

            return Some(BatteryInfo {
                percentage,
                health,
                state,
                time_remaining,
                vendor,
                model,
            });
        }
    }

    None
}

/// Classify a macOS `AppleSmartBattery` reading.
///
/// `IsCharging = No` does not mean the Mac is on battery: on AC, macOS holds the charge
/// (the 80% charge limit, Optimized Battery Charging), and the battery then neither
/// charges nor discharges. That case is `NotCharging`, which renders as `not charging`, the
/// same as Linux's sysfs `Not charging`. Without `ExternalConnected` the old answer,
/// `Discharging`, is kept.
#[cfg(any(target_os = "macos", test))]
fn mac_battery_state(
    fully_charged: bool,
    is_charging: bool,
    external_connected: Option<bool>,
) -> BatteryState {
    if fully_charged {
        BatteryState::Full
    } else if is_charging {
        BatteryState::Charging
    } else if external_connected == Some(true) {
        BatteryState::NotCharging
    } else {
        BatteryState::Discharging
    }
}

/// Probes the primary system battery via IOKit on macOS.
#[cfg(target_os = "macos")]
pub fn get_battery_info() -> Option<BatteryInfo> {
    let raw = crate::macos_ffi::get_battery_raw()?;

    let max_cap = raw.max_mah? as f32;
    let cur_cap = raw.current_mah? as f32;

    let percentage = if max_cap > 0.0 {
        (cur_cap / max_cap) * 100.0
    } else {
        0.0
    };

    let health = raw.design_mah.and_then(|design| {
        if design == 0 {
            return None;
        }
        let h_max = raw.raw_max_mah.or(raw.max_mah)? as f32;
        Some((h_max / design as f32) * 100.0)
    });

    let state = mac_battery_state(raw.fully_charged, raw.is_charging, raw.external_connected);

    let time_remaining = raw
        .time_remaining_mins
        .map(|m| std::time::Duration::from_secs(m * 60));

    Some(BatteryInfo {
        percentage,
        health,
        state,
        time_remaining,
        vendor: raw.vendor,
        model: raw.model,
    })
}

#[cfg(target_os = "windows")]
mod win32 {
    #[repr(C)]
    pub struct SYSTEM_POWER_STATUS {
        pub ac_line_status: u8,
        pub battery_flag: u8,
        pub battery_life_percent: u8,
        pub system_status: u8,
        pub battery_life_time: u32,
        pub battery_full_life_time: u32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        pub fn GetSystemPowerStatus(lpSystemPowerStatus: *mut SYSTEM_POWER_STATUS) -> i32;
    }
}

/// Classifies a Windows battery state from `BATTERY_STATUS.PowerState` with `ac_line_status` fallback.
#[cfg(any(target_os = "windows", test))]
pub(crate) fn classify_windows_battery_state(
    power_state: Option<u32>,
    ac_line_status: u8,
    percentage: f32,
) -> BatteryState {
    const BATTERY_POWER_ON_LINE: u32 = 0x0000_0001;
    const BATTERY_DISCHARGING: u32 = 0x0000_0002;
    const BATTERY_CHARGING: u32 = 0x0000_0004;

    if let Some(ps) = power_state.filter(|&v| v != 0) {
        if (ps & BATTERY_CHARGING) != 0 {
            return BatteryState::Charging;
        }
        if (ps & BATTERY_DISCHARGING) != 0 {
            return BatteryState::Discharging;
        }
        if (ps & BATTERY_POWER_ON_LINE) != 0 {
            return if percentage >= 100.0 {
                BatteryState::Full
            } else {
                BatteryState::NotCharging
            };
        }
    }
    match ac_line_status {
        1 => {
            if percentage >= 100.0 {
                BatteryState::Full
            } else {
                BatteryState::Charging
            }
        }
        0 => BatteryState::Discharging,
        _ => BatteryState::Unknown,
    }
}

/// Converts Windows `BATTERY_STATUS` voltage (mV), rate (mW), and `BATTERY_INFORMATION.CycleCount`
/// into live snapshot units `(power_watts, voltage_v, cycle_count)`.
#[cfg(any(all(target_os = "windows", feature = "live"), test))]
pub(crate) fn compute_windows_battery_electrical(
    voltage_mv: Option<u32>,
    rate_mw: Option<i32>,
    cycle_count: Option<u32>,
) -> (Option<f32>, Option<f32>, Option<u32>) {
    let voltage_v = voltage_mv
        .filter(|&v| v > 0 && v != u32::MAX)
        .map(|v| v as f32 / 1000.0);
    let power_watts = rate_mw
        .filter(|&r| r != i32::MIN && r != 0)
        .map(|r| (r as f64).abs() as f32 / 1000.0);
    let cycle_count = cycle_count.filter(|&c| c > 0);
    (power_watts, voltage_v, cycle_count)
}

/// Returns live Windows battery electrical telemetry `(power_watts, voltage_v, cycle_count)`.
#[cfg(all(target_os = "windows", feature = "live"))]
pub(crate) fn get_windows_battery_electrical() -> (Option<f32>, Option<f32>, Option<u32>) {
    win_battery::first_battery()
        .map(|d| compute_windows_battery_electrical(d.voltage_mv, d.rate_mw, d.cycle_count))
        .unwrap_or((None, None, None))
}

/// Probes the primary system battery via Win32 power APIs and battery IOCTLs.
#[cfg(target_os = "windows")]
pub fn get_battery_info() -> Option<BatteryInfo> {
    let mut status = win32::SYSTEM_POWER_STATUS {
        ac_line_status: 255,
        battery_flag: 255,
        battery_life_percent: 255,
        system_status: 0,
        battery_life_time: 0xffffffff,
        battery_full_life_time: 0xffffffff,
    };

    let res = unsafe { win32::GetSystemPowerStatus(&mut status) };
    if res == 0 || status.battery_life_percent == 255 {
        return None;
    }

    let percentage = status.battery_life_percent as f32;

    let time_remaining = if status.battery_life_time != 0xffffffff {
        Some(std::time::Duration::from_secs(
            status.battery_life_time as u64,
        ))
    } else {
        None
    };

    let mut info = BatteryInfo {
        percentage,
        health: None,
        state: classify_windows_battery_state(None, status.ac_line_status, percentage),
        time_remaining,
        vendor: None,
        model: None,
    };

    // Health, vendor, model, and electrical status come from the battery device itself.
    if let Some(device) = win_battery::first_battery() {
        info.state =
            classify_windows_battery_state(device.power_state, status.ac_line_status, percentage);
        if let (Some(design), Some(full)) = (device.designed_capacity, device.full_charged_capacity)
        {
            if design > 0 {
                info.health = Some((full as f32 / design as f32) * 100.0);
            }
        }
        info.vendor = device.manufacturer;
        info.model = device.device_name;
    }

    Some(info)
}

/// Battery details read straight from the device via `IOCTL_BATTERY_QUERY_INFORMATION` and
/// `IOCTL_BATTERY_QUERY_STATUS`.
///
/// Every field is optional because a battery miniport may answer some queries and not
/// others; a partial answer is reported as such rather than discarded.
#[cfg(target_os = "windows")]
#[derive(Default)]
struct WinBattery {
    designed_capacity: Option<u32>,
    full_charged_capacity: Option<u32>,
    cycle_count: Option<u32>,
    power_state: Option<u32>,
    voltage_mv: Option<u32>,
    rate_mw: Option<i32>,
    manufacturer: Option<String>,
    device_name: Option<String>,
}

/// Native battery interrogation over the `GUID_DEVICE_BATTERY` device interface.
///
/// **Access rights were established by measurement, not copied from the MSDN sample.**
/// The battery IOCTLs are `FILE_READ_ACCESS`, and a handle opened with **zero** desired
/// access fails them with `ERROR_ACCESS_DENIED` (5) - unlike the storage IOCTLs in
/// `disk.rs`, which are `FILE_ANY_ACCESS` and work on a zero-access handle. `GENERIC_READ`
/// alone is sufficient and is what this uses; the common sample code asks for
/// `GENERIC_READ | GENERIC_WRITE`, which is more than the work requires. No elevation is
/// needed either way - confirmed from an unelevated shell.
#[cfg(target_os = "windows")]
mod win_battery {
    use super::WinBattery;
    use crate::win_setupapi::Guid;
    use std::ffi::{c_void, OsStr};
    use std::mem::size_of;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;

    type Handle = *mut c_void;
    const INVALID_HANDLE_VALUE: Handle = -1isize as Handle;
    const GENERIC_READ: u32 = 0x8000_0000;
    const FILE_SHARE_READ: u32 = 0x0000_0001;
    const FILE_SHARE_WRITE: u32 = 0x0000_0002;
    const OPEN_EXISTING: u32 = 3;

    /// `GUID_DEVICE_BATTERY` = {72631e54-78A4-11d0-bcf7-00aa00b7b32a}.
    const GUID_DEVICE_BATTERY: Guid = Guid {
        data1: 0x7263_1e54,
        data2: 0x78A4,
        data3: 0x11d0,
        data4: [0xbc, 0xf7, 0x00, 0xaa, 0x00, 0xb7, 0xb3, 0x2a],
    };

    // CTL_CODE(FILE_DEVICE_BATTERY = 0x29, function, METHOD_BUFFERED, FILE_READ_ACCESS).
    const IOCTL_BATTERY_QUERY_TAG: u32 = 0x0029_4040;
    const IOCTL_BATTERY_QUERY_INFORMATION: u32 = 0x0029_4044;
    const IOCTL_BATTERY_QUERY_STATUS: u32 = 0x0029_404C;

    // BATTERY_QUERY_INFORMATION_LEVEL values.
    const BATTERY_INFORMATION_LEVEL: u32 = 0;
    const BATTERY_DEVICE_NAME: u32 = 4;
    const BATTERY_MANUFACTURE_NAME: u32 = 6;

    /// `BATTERY_WAIT_STATUS` (20 bytes) input for `IOCTL_BATTERY_QUERY_STATUS`.
    #[repr(C)]
    #[derive(Default)]
    struct BatteryWaitStatus {
        battery_tag: u32,
        timeout: u32,
        power_state: u32,
        low_capacity: u32,
        high_capacity: u32,
    }

    /// `BATTERY_STATUS` (16 bytes) output from `IOCTL_BATTERY_QUERY_STATUS`.
    #[repr(C)]
    #[derive(Default)]
    struct BatteryStatus {
        power_state: u32,
        capacity: u32,
        voltage: u32,
        rate: i32,
    }

    /// `BATTERY_QUERY_INFORMATION` - the input every information query takes.
    #[repr(C)]
    struct BatteryQueryInformation {
        battery_tag: u32,
        information_level: u32,
        at_rate: i32,
    }

    /// `BATTERY_INFORMATION`.
    ///
    /// **36 bytes, not 32** - `Technology` plus its 3 reserved bytes and the 4-byte
    /// `Chemistry` array fill two words before the six `ULONG`s. A probe written against a
    /// predicted 32 printed the correct capacities anyway, which is the useful part: the
    /// values validated the layout, the prediction did not.
    #[repr(C)]
    #[derive(Default)]
    struct BatteryInformation {
        capabilities: u32,
        technology: u8,
        reserved: [u8; 3],
        chemistry: [u8; 4],
        designed_capacity: u32,
        full_charged_capacity: u32,
        default_alert1: u32,
        default_alert2: u32,
        critical_bias: u32,
        cycle_count: u32,
    }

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

    /// The first battery that answers, or `None` on a machine with none.
    ///
    /// A desktop reports no battery interfaces at all, which is a normal answer rather
    /// than a failure - the field is simply absent, as it was before.
    pub fn first_battery() -> Option<WinBattery> {
        crate::win_setupapi::present_interface_device_paths(&GUID_DEVICE_BATTERY)
            .into_iter()
            .find_map(|path| read_battery(&path))
    }

    fn read_battery(path: &str) -> Option<WinBattery> {
        let wide: Vec<u16> = OsStr::new(path).encode_wide().chain(Some(0)).collect();
        // SAFETY: `wide` is a valid NUL-terminated wide string; the handle is checked
        // before use and closed on every path below.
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
            return None;
        }
        let out = read_with_handle(handle);
        // SAFETY: `handle` came from a successful CreateFileW and is closed exactly once.
        unsafe {
            CloseHandle(handle);
        }
        out
    }

    fn read_with_handle(handle: Handle) -> Option<WinBattery> {
        // Every information query is keyed by the battery tag, which changes when the
        // battery is swapped - so it must be fetched first and cannot be cached.
        let mut tag: u32 = 0;
        let mut returned: u32 = 0;
        let wait: u32 = 0;
        // SAFETY: both buffers are locals of the sizes declared to the call.
        let ok = unsafe {
            DeviceIoControl(
                handle,
                IOCTL_BATTERY_QUERY_TAG,
                &wait as *const u32 as *const c_void,
                size_of::<u32>() as u32,
                &mut tag as *mut u32 as *mut c_void,
                size_of::<u32>() as u32,
                &mut returned,
                ptr::null_mut(),
            )
        };
        if ok == 0 || tag == 0 {
            return None;
        }

        let mut battery = WinBattery {
            manufacturer: query_string(handle, tag, BATTERY_MANUFACTURE_NAME),
            device_name: query_string(handle, tag, BATTERY_DEVICE_NAME),
            ..Default::default()
        };

        let query = BatteryQueryInformation {
            battery_tag: tag,
            information_level: BATTERY_INFORMATION_LEVEL,
            at_rate: 0,
        };
        let mut info = BatteryInformation::default();
        // SAFETY: `query` is a fully initialised input of the declared size and `info` a
        // writable output of its own size.
        let ok = unsafe {
            DeviceIoControl(
                handle,
                IOCTL_BATTERY_QUERY_INFORMATION,
                &query as *const _ as *const c_void,
                size_of::<BatteryQueryInformation>() as u32,
                &mut info as *mut _ as *mut c_void,
                size_of::<BatteryInformation>() as u32,
                &mut returned,
                ptr::null_mut(),
            )
        };
        if ok != 0 {
            // Zero means "not reported" for these, and a zero design capacity would make
            // the health calculation a division by zero rather than a useful number.
            battery.designed_capacity =
                (info.designed_capacity > 0).then_some(info.designed_capacity);
            battery.full_charged_capacity =
                (info.full_charged_capacity > 0).then_some(info.full_charged_capacity);
            battery.cycle_count = (info.cycle_count > 0).then_some(info.cycle_count);
        }

        let wait_status = BatteryWaitStatus {
            battery_tag: tag,
            ..BatteryWaitStatus::default()
        };
        let mut live_status = BatteryStatus::default();
        // SAFETY: `wait_status` is a fully initialized 20-byte input and `live_status` is a
        // writable 16-byte output buffer matching `IOCTL_BATTERY_QUERY_STATUS`.
        let ok_status = unsafe {
            DeviceIoControl(
                handle,
                IOCTL_BATTERY_QUERY_STATUS,
                &wait_status as *const _ as *const c_void,
                size_of::<BatteryWaitStatus>() as u32,
                &mut live_status as *mut _ as *mut c_void,
                size_of::<BatteryStatus>() as u32,
                &mut returned,
                ptr::null_mut(),
            )
        };
        if ok_status != 0 && returned as usize >= size_of::<BatteryStatus>() {
            battery.power_state = Some(live_status.power_state);
            battery.voltage_mv = Some(live_status.voltage);
            battery.rate_mw = Some(live_status.rate);
        }
        Some(battery)
    }

    /// Read one of the string information levels, or `None` when unreported.
    fn query_string(handle: Handle, tag: u32, level: u32) -> Option<String> {
        let query = BatteryQueryInformation {
            battery_tag: tag,
            information_level: level,
            at_rate: 0,
        };
        let mut buf = [0u16; 128];
        let mut returned: u32 = 0;
        // SAFETY: `query` is a valid input of the declared size; `buf` is written with its
        // own byte length as the bound.
        let ok = unsafe {
            DeviceIoControl(
                handle,
                IOCTL_BATTERY_QUERY_INFORMATION,
                &query as *const _ as *const c_void,
                size_of::<BatteryQueryInformation>() as u32,
                buf.as_mut_ptr() as *mut c_void,
                std::mem::size_of_val(&buf) as u32,
                &mut returned,
                ptr::null_mut(),
            )
        };
        if ok == 0 || returned == 0 {
            return None;
        }
        let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        let s = String::from_utf16_lossy(&buf[..end]).trim().to_string();
        (!s.is_empty()).then_some(s)
    }

    #[cfg(test)]
    mod layout {
        use std::mem::{offset_of, size_of};

        // These are passed to a driver by pointer and read by offset. The capacities sit
        // at 12 and 16 only because Technology + Reserved + Chemistry fill exactly two
        // words ahead of them, which is the part that is easy to get wrong.
        #[test]
        fn ffi_struct_layout() {
            assert_eq!(size_of::<super::BatteryQueryInformation>(), 12);
            assert_eq!(size_of::<super::BatteryInformation>(), 36);
            assert_eq!(offset_of!(super::BatteryInformation, chemistry), 8);
            assert_eq!(offset_of!(super::BatteryInformation, designed_capacity), 12);
            assert_eq!(
                offset_of!(super::BatteryInformation, full_charged_capacity),
                16
            );
            assert_eq!(offset_of!(super::BatteryInformation, cycle_count), 32);
            assert_eq!(size_of::<super::BatteryWaitStatus>(), 20);
            assert_eq!(size_of::<super::BatteryStatus>(), 16);
            assert_eq!(offset_of!(super::BatteryStatus, voltage), 8);
            assert_eq!(offset_of!(super::BatteryStatus, rate), 12);
        }
    }
}

/// Returns `None` on unsupported platforms without a native battery backend.
#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
pub fn get_battery_info() -> Option<BatteryInfo> {
    None
}

// Helpers
#[cfg(target_os = "linux")]
fn read_file_to_string<P: AsRef<Path>>(path: P) -> Option<String> {
    fs::read_to_string(path).ok().map(|s| s.trim().to_string())
}

#[cfg(target_os = "linux")]
fn read_file_to_num<T: std::str::FromStr, P: AsRef<Path>>(path: P) -> Option<T> {
    read_file_to_string(path).and_then(|s| s.parse().ok())
}

#[cfg(test)]
mod tests {
    use super::{
        classify_windows_battery_state, compute_windows_battery_electrical, mac_battery_state,
        parse_linux_battery_status, BatteryState,
    };

    #[test]
    fn parse_linux_battery_status_maps_all_sysfs_states() {
        assert_eq!(
            parse_linux_battery_status("Charging"),
            BatteryState::Charging
        );
        assert_eq!(
            parse_linux_battery_status("Discharging\n"),
            BatteryState::Discharging
        );
        assert_eq!(parse_linux_battery_status("Full"), BatteryState::Full);
        assert_eq!(
            parse_linux_battery_status("Not charging"),
            BatteryState::NotCharging
        );
        assert_eq!(parse_linux_battery_status("Unknown"), BatteryState::Unknown);
        assert_eq!(parse_linux_battery_status(""), BatteryState::Unknown);
    }

    // The reported case: plugged in, battery held at 80% by macOS. IOKit says
    // IsCharging = No, FullyCharged = No, ExternalConnected = Yes. This printed
    // "discharging" until it checked the adapter.
    #[test]
    fn mac_on_ac_holding_charge_is_not_discharging() {
        assert_eq!(
            mac_battery_state(false, false, Some(true)),
            BatteryState::NotCharging
        );
    }

    #[test]
    fn mac_on_battery_is_discharging() {
        assert_eq!(
            mac_battery_state(false, false, Some(false)),
            BatteryState::Discharging
        );
    }

    // No ExternalConnected property: keep the answer retch gave before it was read.
    #[test]
    fn mac_without_adapter_property_keeps_old_answer() {
        assert_eq!(
            mac_battery_state(false, false, None),
            BatteryState::Discharging
        );
    }

    #[test]
    fn mac_charging_and_full_win_over_the_adapter_flag() {
        assert_eq!(
            mac_battery_state(false, true, Some(true)),
            BatteryState::Charging
        );
        assert_eq!(
            mac_battery_state(true, false, Some(true)),
            BatteryState::Full
        );
        assert_eq!(mac_battery_state(true, true, None), BatteryState::Full);
    }

    #[test]
    fn windows_battery_state_and_electrical_conversion() {
        // Real laptop plugged in and held at 81% charge: PowerState = 0x1 (POWER_ON_LINE).
        assert_eq!(
            classify_windows_battery_state(Some(0x1), 1, 81.0),
            BatteryState::NotCharging
        );
        assert_eq!(
            classify_windows_battery_state(Some(0x1), 1, 100.0),
            BatteryState::Full
        );
        assert_eq!(
            classify_windows_battery_state(Some(0x5), 1, 60.0),
            BatteryState::Charging
        );
        assert_eq!(
            classify_windows_battery_state(Some(0x2), 0, 50.0),
            BatteryState::Discharging
        );
        assert_eq!(
            classify_windows_battery_state(None, 1, 81.0),
            BatteryState::Charging
        );
        assert_eq!(
            classify_windows_battery_state(None, 0, 50.0),
            BatteryState::Discharging
        );
        assert_eq!(
            classify_windows_battery_state(None, 255, 50.0),
            BatteryState::Unknown
        );

        assert_eq!(
            compute_windows_battery_electrical(Some(16_688), Some(0), Some(217)),
            (None, Some(16.688), Some(217))
        );
        assert_eq!(
            compute_windows_battery_electrical(Some(11_400), Some(-12_500), Some(42)),
            (Some(12.5), Some(11.4), Some(42))
        );
        assert_eq!(
            compute_windows_battery_electrical(Some(u32::MAX), Some(i32::MIN), Some(0)),
            (None, None, None)
        );
    }
}
