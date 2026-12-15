// SPDX-FileCopyrightText: 2026 Ken Tobias
// SPDX-License-Identifier: GPL-3.0-or-later

//! Display detection and EDID parsing.
//!
//! This module provides cross-platform detection of connected displays,
//! including resolution, refresh rate, and monitor name/serial extraction
//! from raw EDID blobs.
//!
//! ## Platform Support
//!
//! - **Linux**: Reads natively from `/sys/class/drm` (status, modes, and raw EDID
//!   bytes). Falls back to `xrandr --current` when no sysfs displays are found.
//! - **macOS**: Queries CoreGraphics with an IOKit (`IOMobileFramebuffer` / `IODisplayConnect`) fallback.
//! - **Windows**: Calls `EnumDisplayDevicesW` + `EnumDisplaySettingsW` via user32.dll FFI.

/// Parse PNP Vendor ID from EDID bytes 8–9 and map to human-readable vendor name.
#[allow(dead_code)]
pub fn parse_monitor_vendor_from_edid(edid: &[u8]) -> Option<&'static str> {
    if edid.len() < 10 {
        return None;
    }
    let val = ((edid[8] as u16) << 8) | (edid[9] as u16);
    let c1 = (((val >> 10) & 0x1F) as u8 + b'@') as char;
    let c2 = (((val >> 5) & 0x1F) as u8 + b'@') as char;
    let c3 = ((val & 0x1F) as u8 + b'@') as char;

    let pnp_id = format!("{}{}{}", c1, c2, c3);
    match pnp_id.as_str() {
        "SDC" | "SEC" => Some("Samsung"),
        "GSM" | "LGD" | "LPL" => Some("LG"),
        "DEL" => Some("Dell"),
        "AUS" | "ACI" => Some("ASUS"),
        "BEN" => Some("BenQ"),
        "AOC" => Some("AOC"),
        "ACR" => Some("Acer"),
        "LEN" => Some("Lenovo"),
        "HPN" | "HPQ" => Some("HP"),
        "MSI" => Some("MSI"),
        "SNY" => Some("Sony"),
        "GBT" => Some("Gigabyte"),
        "VSC" => Some("ViewSonic"),
        "APP" => Some("Apple"),
        "NEC" => Some("NEC"),
        "PHL" => Some("Philips"),
        _ => None,
    }
}

/// Parse the monitor's human-readable name from a raw EDID binary blob.
///
/// Searches the four 18-byte descriptor blocks (at EDID offsets 54, 72, 90,
/// and 108) for a Monitor Name Descriptor (tag `0xFC`) and returns the name
/// string, or `None` if no such descriptor is found or the EDID is too short.
/// Prepends vendor name if parsed from PNP ID and not already present.
#[allow(dead_code)]
pub fn parse_monitor_name_from_edid(edid: &[u8]) -> Option<String> {
    if edid.len() < 128 {
        return None;
    }
    let vendor = parse_monitor_vendor_from_edid(edid);
    let offsets = [54, 72, 90, 108];
    for &offset in &offsets {
        if offset + 18 <= edid.len() {
            let block = &edid[offset..offset + 18];
            if block[0] == 0x00 && block[1] == 0x00 && block[2] == 0x00 && block[3] == 0xFC {
                let name_bytes = &block[4..17];
                let name = String::from_utf8_lossy(name_bytes);
                let cleaned: String = name.chars().filter(|c| !c.is_control()).collect();
                let cleaned = cleaned.trim().to_string();
                if !cleaned.is_empty() {
                    if let Some(v) = vendor {
                        if !cleaned.to_lowercase().starts_with(&v.to_lowercase()) {
                            return Some(format!("{} {}", v, cleaned));
                        }
                    }
                    return Some(cleaned);
                }
            }
        }
    }
    None
}

/// Parse the refresh rate (in Hz) from the first Detailed Timing Descriptor
/// (DTD) block in a raw EDID binary blob.
///
/// Reads the pixel clock, horizontal/vertical active and blanking values from
/// bytes 54–71 of the EDID and computes the refresh rate as:
/// `pixel_clock_hz / (h_total * v_total)`.
///
/// Returns `None` if the EDID is too short or the pixel clock is zero.
#[allow(dead_code)]
pub fn parse_refresh_rate_from_edid(edid: &[u8]) -> Option<f64> {
    if edid.len() < 72 {
        return None;
    }
    let block = &edid[54..72];
    let pixel_clock = ((block[1] as u32) << 8) | (block[0] as u32);
    if pixel_clock == 0 {
        return None;
    }
    let pixel_clock_hz = pixel_clock * 10_000;
    let h_active = (block[2] as u32) | (((block[4] as u32) & 0xF0) << 4);
    let h_blanking = (block[3] as u32) | (((block[4] as u32) & 0x0F) << 8);
    let v_active = (block[5] as u32) | (((block[7] as u32) & 0xF0) << 4);
    let v_blanking = (block[6] as u32) | (((block[7] as u32) & 0x0F) << 8);

    let h_total = h_active + h_blanking;
    let v_total = v_active + v_blanking;
    if h_total == 0 || v_total == 0 {
        return None;
    }

    let refresh = (pixel_clock_hz as f64) / ((h_total * v_total) as f64);
    Some((refresh * 100.0).round() / 100.0)
}

/// Format a refresh rate value for display.
///
/// Integers (e.g. 60.0) are rendered without decimals; non-integer values
/// (e.g. 59.94) are rounded to two decimal places.
#[allow(dead_code)]
pub fn format_refresh_rate(refresh: f64) -> String {
    if (refresh - refresh.round()).abs() < 0.01 {
        format!("{:.0}", refresh)
    } else {
        format!("{:.2}", refresh)
    }
}

/// Parse the serial number from a raw EDID binary blob.
///
/// First searches for an ASCII Serial Number Descriptor (tag `0xFF`) in the
/// four 18-byte descriptor blocks at offsets 54, 72, 90, and 108. If not
/// found, falls back to the 32-bit numeric serial number at EDID bytes 12–15.
///
/// Returns `None` if no serial number is found or the EDID is too short.
#[allow(dead_code)]
pub fn parse_serial_number_from_edid(edid: &[u8]) -> Option<String> {
    if edid.len() < 128 {
        return None;
    }
    // 1. Try finding ASCII Serial Number descriptor block (tag 0xFF)
    let offsets = [54, 72, 90, 108];
    for &offset in &offsets {
        if offset + 18 <= edid.len() {
            let block = &edid[offset..offset + 18];
            if block[0] == 0x00 && block[1] == 0x00 && block[2] == 0x00 && block[3] == 0xFF {
                let serial_bytes = &block[4..17];
                let serial = String::from_utf8_lossy(serial_bytes);
                let cleaned: String = serial.chars().filter(|c| !c.is_control()).collect();
                let cleaned = cleaned.trim().to_string();
                if !cleaned.is_empty() {
                    return Some(cleaned);
                }
            }
        }
    }

    // 2. Fallback to the 32-bit numeric serial number at offset 12-15
    let serial_num = ((edid[15] as u32) << 24)
        | ((edid[14] as u32) << 16)
        | ((edid[13] as u32) << 8)
        | (edid[12] as u32);
    if serial_num != 0 && serial_num != 0xFFFFFFFF {
        return Some(serial_num.to_string());
    }

    None
}

/// Parse the physical active image size in millimetres `(width_mm, height_mm)` from a raw
/// EDID blob.
///
/// Prefers the centimetre-precision basic display parameters at EDID offsets 21–22 (which
/// monitor vendors round to match the marketed diagonal class, e.g. `70 cm x 40 cm` -> `32"`
/// on 31.5" 4K panels whose active matrix is `697 x 392 mm` = `31.48"`), falling back to the
/// first Detailed Timing Descriptor (DTD bytes at offsets 66–68 when the DTD pixel clock at
/// offsets 54–55 is non-zero).
#[allow(dead_code)]
pub fn parse_edid_physical_mm(edid: &[u8]) -> Option<(u32, u32)> {
    if edid.len() >= 23 && edid[21] > 0 && edid[22] > 0 {
        return Some(((edid[21] as u32) * 10, (edid[22] as u32) * 10));
    }
    if edid.len() >= 72 {
        let pixel_clock = ((edid[55] as u16) << 8) | (edid[54] as u16);
        if pixel_clock != 0 {
            let h_mm = (edid[66] as u32) | (((edid[68] as u32) & 0xF0) << 4);
            let v_mm = (edid[67] as u32) | (((edid[68] as u32) & 0x0F) << 8);
            if h_mm > 0 && v_mm > 0 {
                return Some((h_mm, v_mm));
            }
        }
    }
    None
}

/// Convert physical display dimensions in millimetres to a rounded diagonal size in inches.
///
/// Returns `None` for implausible sizes outside `5..=120` inches (e.g. projector/virtual
/// EDIDs that report bogus dimensions).
#[allow(dead_code)]
pub fn diagonal_inches_from_mm(width_mm: u32, height_mm: u32) -> Option<u32> {
    if width_mm == 0 || height_mm == 0 {
        return None;
    }
    let diag_mm = (width_mm as f64).hypot(height_mm as f64);
    let inches = (diag_mm / 25.4).round() as u32;
    (5..=120).contains(&inches).then_some(inches)
}

/// Return `true` when a DRM connector name (e.g. `"eDP-1"`, `"card1-eDP-1"`, `"LVDS-1"`,
/// `"DSI-1"`) represents an internal laptop/tablet panel rather than an external port.
#[allow(dead_code)]
pub fn is_builtin_connector(port: &str) -> bool {
    let clean = match port.split_once('-') {
        Some((prefix, rest)) if prefix.starts_with("card") => rest,
        _ => port,
    };
    let lower = clean.to_ascii_lowercase();
    lower.starts_with("edp") || lower.starts_with("lvds") || lower.starts_with("dsi")
}

/// Parse a `/proc/acpi/button/lid/*/state` file and return `true` when the lid is closed.
#[allow(dead_code)]
pub fn parse_lid_closed(content: &str) -> bool {
    for line in content.lines() {
        if let Some((key, val)) = line.split_once(':') {
            if key.trim().eq_ignore_ascii_case("state") && val.trim().eq_ignore_ascii_case("closed")
            {
                return true;
            }
        }
    }
    false
}

/// Check whether any ACPI laptop lid switch under `/proc/acpi/button/lid` reports a
/// `"closed"` state.
#[allow(dead_code)]
pub fn is_laptop_lid_closed() -> bool {
    let Ok(entries) = std::fs::read_dir("/proc/acpi/button/lid") else {
        return false;
    };
    for entry in entries.flatten() {
        if let Ok(state) = std::fs::read_to_string(entry.path().join("state")) {
            if parse_lid_closed(&state) {
                return true;
            }
        }
    }
    false
}

/// Return `true` when at least one external (non-built-in) DRM connector under
/// `/sys/class/drm` is `"connected"` with at least one mode.
#[allow(dead_code)]
pub fn has_connected_external_drm_display() -> bool {
    has_connected_external_drm_display_in(std::path::Path::new("/sys/class/drm"))
}

/// Testable core of [`has_connected_external_drm_display`] parameterised over the DRM sysfs
/// directory.
#[allow(dead_code)]
pub fn has_connected_external_drm_display_in(drm_dir: &std::path::Path) -> bool {
    let Ok(entries) = std::fs::read_dir(drm_dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(port) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if is_builtin_connector(port) {
            continue;
        }
        let Ok(status) = std::fs::read_to_string(path.join("status")) else {
            continue;
        };
        if status.trim() != "connected" {
            continue;
        }
        if let Ok(modes) = std::fs::read_to_string(path.join("modes")) {
            if modes.lines().any(|l| !l.trim().is_empty()) {
                return true;
            }
        }
    }
    false
}

/// Format a Linux DRM display entry with resolution, optional diagonal screen size in
/// inches (`in 32"`), refresh rate, and `[Built-in]` / `[External]` connection tag.
#[allow(dead_code)]
pub fn format_drm_display(
    display_name: &str,
    res: &str,
    diagonal_in: Option<u32>,
    refresh_hz: Option<f64>,
    builtin: bool,
) -> String {
    let size_str = match diagonal_in.filter(|&d| (5..=120).contains(&d)) {
        Some(d) => format!(" in {d}\""),
        None => String::new(),
    };
    let rr_str = match refresh_hz.filter(|&r| r > 0.0) {
        Some(r) => {
            let rr = format_refresh_rate(r);
            if !size_str.is_empty() {
                format!(", {rr}Hz")
            } else {
                format!(" @ {rr}Hz")
            }
        }
        None => String::new(),
    };
    let loc = if builtin { "Built-in" } else { "External" };
    format!("{display_name} ({res}{size_str}{rr_str}) [{loc}]")
}

/// Look up the monitor name for a given DRM connector port name by reading
/// the EDID from sysfs (`/sys/class/drm/<entry>/edid`).
///
/// Iterates `/sys/class/drm` for entries whose name ends with `port`, reads
/// the EDID bytes, and extracts the monitor name via [`parse_monitor_name_from_edid`].
/// Returns `None` if not found on Linux or not compiled for Linux.
#[allow(dead_code)]
pub fn get_monitor_name_for_port(port: &str) -> Option<String> {
    if let Ok(entries) = std::fs::read_dir("/sys/class/drm") {
        for entry in entries.filter_map(|e| e.ok()) {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.ends_with(port) {
                let edid_path = entry.path().join("edid");
                if edid_path.exists() {
                    if let Ok(edid_bytes) = std::fs::read(&edid_path) {
                        if let Some(monitor_name) = parse_monitor_name_from_edid(&edid_bytes) {
                            return Some(monitor_name);
                        }
                    }
                }
            }
        }
    }
    None
}

/// Detect connected displays and return a list of human-readable strings
/// describing each display (name, resolution, and refresh rate).
///
/// Platform-specific implementations:
/// - **Linux**: Reads `/sys/class/drm` natively; falls back to `xrandr --current`.
/// - **macOS**: Queries CoreGraphics with an IOKit (`IOMobileFramebuffer` / `IODisplayConnect`) fallback.
/// - **Windows**: Calls `EnumDisplayDevicesW` + `EnumDisplaySettingsW` via user32.dll FFI.
pub fn detect_displays() -> Vec<String> {
    #[cfg(target_os = "macos")]
    {
        crate::macos_ffi::get_displays()
    }

    #[cfg(target_os = "windows")]
    {
        // Enumerate displays via Win32 EnumDisplayDevicesW + EnumDisplaySettingsW (user32.dll).
        // This avoids spawning wmic and works on all modern Windows versions.
        #[repr(C)]
        struct DisplayDevice {
            cb: u32,
            device_name: [u16; 32],
            device_string: [u16; 128],
            state_flags: u32,
            device_id: [u16; 128],
            device_key: [u16; 128],
        }

        // Full DEVMODEW layout (220 bytes). Offsets must match winuser.h exactly
        // to avoid stack corruption when EnumDisplaySettingsW writes into this.
        #[repr(C)]
        struct DevMode {
            device_name: [u16; 32], // offset   0, 64 bytes
            spec_version: u16,      // offset  64
            driver_version: u16,    // offset  66
            size: u16,              // offset  68
            driver_extra: u16,      // offset  70
            fields: u32,            // offset  72
            // display union: dmPosition(8) + dmDisplayOrientation(4) + dmDisplayFixedOutput(4)
            position_x: i32,           // offset  76
            position_y: i32,           // offset  80
            display_orientation: u32,  // offset  84
            display_fixed_output: u32, // offset  88
            // post-union fields
            color: u16,             // offset  92
            duplex: u16,            // offset  94
            y_resolution: u16,      // offset  96
            tt_option: u16,         // offset  98
            collate: u16,           // offset 100
            form_name: [u16; 32],   // offset 102, 64 bytes
            log_pixels: u16,        // offset 166
            bits_per_pel: u32,      // offset 168 (4-byte aligned)
            pels_width: u32,        // offset 172
            pels_height: u32,       // offset 176
            display_flags: u32,     // offset 180
            display_frequency: u32, // offset 184
            // extended fields
            icm_method: u32,     // offset 188
            icm_intent: u32,     // offset 192
            media_type: u32,     // offset 196
            dither_type: u32,    // offset 200
            reserved1: u32,      // offset 204
            reserved2: u32,      // offset 208
            panning_width: u32,  // offset 212
            panning_height: u32, // offset 216
        } // total: 220 bytes

        #[link(name = "user32")]
        extern "system" {
            fn EnumDisplayDevicesW(
                lpDevice: *const u16,
                iDevNum: u32,
                lpDisplayDevice: *mut DisplayDevice,
                dwFlags: u32,
            ) -> i32;

            fn EnumDisplaySettingsW(
                lpszDeviceName: *const u16,
                iModeNum: u32,
                lpDevMode: *mut DevMode,
            ) -> i32;
        }

        const DISPLAY_DEVICE_ACTIVE: u32 = 0x00000001;
        const ENUM_CURRENT_SETTINGS: u32 = 0xFFFF_FFFF;

        fn u16_to_string(buf: &[u16]) -> String {
            let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
            String::from_utf16_lossy(&buf[..len])
        }

        fn get_monitor_name(adapter_device_name: &[u16], fallback_adapter: &str) -> String {
            let mut monitor_dd = DisplayDevice {
                cb: std::mem::size_of::<DisplayDevice>() as u32,
                device_name: [0u16; 32],
                device_string: [0u16; 128],
                state_flags: 0,
                device_id: [0u16; 128],
                device_key: [0u16; 128],
            };

            let ok =
                unsafe { EnumDisplayDevicesW(adapter_device_name.as_ptr(), 0, &mut monitor_dd, 0) };

            if ok != 0 {
                let mon_string = u16_to_string(&monitor_dd.device_string);
                let mon_id = u16_to_string(&monitor_dd.device_id);
                let clean_id = mon_id
                    .trim_start_matches("\\\\?\\")
                    .trim_start_matches("\\\\.\\");

                // Extract Hardware ID (e.g., "SDC41B0" from "MONITOR\SDC41B0\{...}\0002")
                let parts: Vec<&str> = clean_id.split('\\').collect();
                let mut candidate_hw_ids = Vec::new();
                if parts.len() >= 2 {
                    candidate_hw_ids.push(parts[1].to_string());
                }

                // Try reading EDID for hardware ID instances under DISPLAY\<HwID>\<Instance>\Device Parameters
                for hw_id in candidate_hw_ids {
                    let dev_key = format!("SYSTEM\\CurrentControlSet\\Enum\\DISPLAY\\{}", hw_id);
                    let instances = crate::win_reg::enum_reg_subkeys(
                        crate::win_reg::HKEY_LOCAL_MACHINE,
                        &dev_key,
                    );
                    for inst in instances {
                        let subkey = format!(
                            "SYSTEM\\CurrentControlSet\\Enum\\DISPLAY\\{}\\{}\\Device Parameters",
                            hw_id, inst
                        );
                        if let Some(edid) = crate::win_reg::get_reg_bytes(
                            crate::win_reg::HKEY_LOCAL_MACHINE,
                            &subkey,
                            "EDID",
                        ) {
                            if let Some(edid_name) = parse_monitor_name_from_edid(&edid) {
                                return edid_name;
                            }
                        }
                    }
                }

                // Global fallback: check all monitors under HKLM\SYSTEM\CurrentControlSet\Enum\DISPLAY
                let display_devices = crate::win_reg::enum_reg_subkeys(
                    crate::win_reg::HKEY_LOCAL_MACHINE,
                    "SYSTEM\\CurrentControlSet\\Enum\\DISPLAY",
                );
                for dev in display_devices {
                    let instances = crate::win_reg::enum_reg_subkeys(
                        crate::win_reg::HKEY_LOCAL_MACHINE,
                        &format!("SYSTEM\\CurrentControlSet\\Enum\\DISPLAY\\{}", dev),
                    );
                    for inst in instances {
                        let subkey = format!(
                            "SYSTEM\\CurrentControlSet\\Enum\\DISPLAY\\{}\\{}\\Device Parameters",
                            dev, inst
                        );
                        if let Some(edid) = crate::win_reg::get_reg_bytes(
                            crate::win_reg::HKEY_LOCAL_MACHINE,
                            &subkey,
                            "EDID",
                        ) {
                            if let Some(edid_name) = parse_monitor_name_from_edid(&edid) {
                                return edid_name;
                            }
                        }
                    }
                }

                if !mon_string.is_empty()
                    && mon_string != "Generic PnP Monitor"
                    && mon_string != "Generic Monitor"
                {
                    return mon_string;
                }
            }

            fallback_adapter.to_string()
        }

        let mut displays = Vec::new();
        let mut dev_num = 0u32;
        loop {
            let mut dd = DisplayDevice {
                cb: std::mem::size_of::<DisplayDevice>() as u32,
                device_name: [0u16; 32],
                device_string: [0u16; 128],
                state_flags: 0,
                device_id: [0u16; 128],
                device_key: [0u16; 128],
            };
            let ok = unsafe { EnumDisplayDevicesW(std::ptr::null(), dev_num, &mut dd, 0) };
            if ok == 0 {
                break;
            }
            dev_num += 1;

            if dd.state_flags & DISPLAY_DEVICE_ACTIVE == 0 {
                continue;
            }

            let adapter_name = u16_to_string(&dd.device_string);
            let display_name = get_monitor_name(&dd.device_name, &adapter_name);

            let mut dm = unsafe { std::mem::zeroed::<DevMode>() };
            dm.size = std::mem::size_of::<DevMode>() as u16;
            let settings_ok = unsafe {
                EnumDisplaySettingsW(dd.device_name.as_ptr(), ENUM_CURRENT_SETTINGS, &mut dm)
            };

            let entry = if settings_ok != 0 && dm.pels_width > 0 && dm.pels_height > 0 {
                if dm.display_frequency > 0 {
                    format!(
                        "{} ({}x{} @ {}Hz)",
                        display_name, dm.pels_width, dm.pels_height, dm.display_frequency
                    )
                } else {
                    format!("{} ({}x{})", display_name, dm.pels_width, dm.pels_height)
                }
            } else {
                display_name
            };

            if !entry.is_empty() {
                displays.push(entry);
            }
        }

        displays
    }

    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let mut raw_displays: Vec<(String, bool, String)> = Vec::new();

        // Try reading directly from sysfs first for best performance
        if let Ok(entries) = std::fs::read_dir("/sys/class/drm") {
            for entry in entries.filter_map(|e| e.ok()) {
                let path = entry.path();
                let status_path = path.join("status");
                let modes_path = path.join("modes");
                let edid_path = path.join("edid");
                if status_path.exists() && modes_path.exists() {
                    if let Ok(status) = std::fs::read_to_string(&status_path) {
                        if status.trim() == "connected" {
                            if let Ok(modes) = std::fs::read_to_string(&modes_path) {
                                if let Some(first_mode) = modes.lines().next() {
                                    let res = first_mode.trim().to_string();
                                    let port = entry.file_name().to_string_lossy().to_string();
                                    let clean_port = if let Some(idx) = port.find('-') {
                                        port[idx + 1..].to_string()
                                    } else {
                                        port.clone()
                                    };
                                    let builtin = is_builtin_connector(&clean_port);

                                    let edid_bytes = if edid_path.exists() {
                                        std::fs::read(&edid_path).ok()
                                    } else {
                                        None
                                    };

                                    let name = edid_bytes
                                        .as_ref()
                                        .and_then(|bytes| parse_monitor_name_from_edid(bytes))
                                        .unwrap_or_else(|| clean_port.clone());

                                    let refresh = edid_bytes
                                        .as_ref()
                                        .and_then(|bytes| parse_refresh_rate_from_edid(bytes));

                                    let serial = edid_bytes
                                        .as_ref()
                                        .and_then(|bytes| parse_serial_number_from_edid(bytes));

                                    let diagonal_in = edid_bytes
                                        .as_ref()
                                        .and_then(|bytes| parse_edid_physical_mm(bytes))
                                        .and_then(|(w, h)| diagonal_inches_from_mm(w, h));

                                    let display_name = if let Some(ref s) = serial {
                                        format!("{} #{}", name, s)
                                    } else {
                                        name
                                    };

                                    let formatted = format_drm_display(
                                        &display_name,
                                        &res,
                                        diagonal_in,
                                        refresh,
                                        builtin,
                                    );
                                    raw_displays.push((port, builtin, formatted));
                                }
                            }
                        }
                    }
                }
            }
        }

        raw_displays.sort_by(|a, b| a.0.cmp(&b.0));

        // When the laptop lid is closed in clamshell mode and at least one external display
        // is connected, omit the built-in panel (which DRM sysfs still reports as "connected").
        let lid_closed = is_laptop_lid_closed();
        let has_external = raw_displays.iter().any(|(_, builtin, _)| !*builtin);
        let mut displays: Vec<String> = raw_displays
            .into_iter()
            .filter(|(_, builtin, _)| !(lid_closed && has_external && *builtin))
            .map(|(_, _, s)| s)
            .collect();

        // Fallback to xrandr only if sysfs yielded no connected displays and an X11 DISPLAY is set
        if displays.is_empty() && std::env::var_os("DISPLAY").is_some_and(|v| !v.is_empty()) {
            if let Ok(output) = std::process::Command::new("xrandr")
                .arg("--current")
                .output()
            {
                if let Ok(stdout) = String::from_utf8(output.stdout) {
                    displays = parse_xrandr_displays(&stdout);
                }
            }
        }

        displays
    }
}

/// Parse connected display information from `system_profiler SPDisplaysDataType` output.
///
/// Returns a list of strings in the form `"<Name> (<Resolution> @ <Rate>)"`.
#[cfg(target_os = "macos")]
pub fn parse_macos_displays(stdout: &str) -> Vec<String> {
    let mut displays = Vec::new();
    let mut current_name = None;
    let mut current_res = None;
    let mut in_displays = false;

    for line in stdout.lines() {
        let trimmed = line.trim();
        let indent = line.len() - line.trim_start().len();

        if trimmed.starts_with("Displays:") {
            in_displays = true;
            continue;
        }

        if in_displays {
            if indent < 8 && !trimmed.is_empty() && !trimmed.starts_with("Displays:") {
                in_displays = false;
                continue;
            }

            if trimmed.ends_with(':') && !trimmed.starts_with("UI Looks like:") {
                let name = trimmed.trim_end_matches(':').trim().to_string();
                current_name = Some(name);
            } else if trimmed.starts_with("Resolution:") {
                let res = trimmed.strip_prefix("Resolution:").unwrap_or("").trim();
                let cleaned = res.replace(" ", "");
                current_res = Some(cleaned);
            } else if trimmed.starts_with("UI Looks like:") {
                if let Some(res) = current_res.take() {
                    let name_str = current_name.take().unwrap_or_else(|| "Display".to_string());
                    if let Some(idx) = trimmed.find('@') {
                        let freq = trimmed[idx..].trim();
                        let freq_clean = freq.replace(" ", "").replace(".00", "");
                        displays.push(format!(
                            "{} ({} @ {})",
                            name_str,
                            res,
                            freq_clean.trim_start_matches('@')
                        ));
                    } else {
                        displays.push(format!("{} ({})", name_str, res));
                    }
                }
            }
        }
    }
    if let Some(res) = current_res {
        let name_str = current_name.unwrap_or_else(|| "Display".to_string());
        displays.push(format!("{} ({})", name_str, res));
    }
    displays
}

/// Parse connected display information from `xrandr --current` output.
///
/// Returns a list of strings in the form `"<Name> (<Resolution> @ <Rate>Hz)"`.
/// For each connected port, looks up the monitor name from EDID via
/// [`get_monitor_name_for_port`], falling back to the port name itself.
#[cfg(not(any(target_os = "macos", target_os = "windows")))]
pub fn parse_xrandr_displays(stdout: &str) -> Vec<String> {
    parse_xrandr_displays_with(stdout, get_monitor_name_for_port)
}

/// Pure core of `parse_xrandr_displays`, parameterised over the port→monitor-name
/// resolver so the parsing logic can be unit-tested without touching live `/sys/class/drm`
/// EDID data.
///
/// `resolve` maps an xrandr connector name (e.g. `"DP-1"`) to a human-readable monitor
/// model, or `None` when no EDID model is available — in which case the connector name is
/// used verbatim. Production passes [`get_monitor_name_for_port`]; tests pass a stub
/// (typically `|_| None`) so assertions see the fixture's connector names rather than
/// whatever monitors happen to be plugged into the machine running the test suite.
pub fn parse_xrandr_displays_with(
    stdout: &str,
    resolve: impl Fn(&str) -> Option<String>,
) -> Vec<String> {
    let mut displays = Vec::new();
    let mut current_display = None;
    let mut current_port = None;
    for line in stdout.lines() {
        let line = line.trim();
        if line.contains(" connected ") {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if let Some(&port) = parts.first() {
                current_port = Some(port.to_string());
            }
            for part in parts {
                if part.contains('x') && part.contains('+') {
                    if let Some(res) = part.split('+').next() {
                        current_display = Some(res.to_string());
                    }
                }
            }
        } else if line.contains('*') {
            if let Some(res) = current_display.take() {
                let port = current_port.take().unwrap_or_default();
                let name = resolve(&port).unwrap_or_else(|| port.clone());
                let parts: Vec<&str> = line.split_whitespace().collect();
                let mut added = false;
                for part in parts {
                    if part.contains('*') {
                        let freq = part.trim_end_matches(['*', '+']);
                        displays.push(format!("{} ({} @ {}Hz)", name, res, freq));
                        added = true;
                        break;
                    }
                }
                if !added {
                    displays.push(format!("{} ({})", name, res));
                }
            }
        }
    }
    displays
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── EDID helpers ─────────────────────────────────────────────────────────

    /// Build a 128-byte all-zero EDID with the 1080p60 DTD at offset 54.
    fn edid_1080p60() -> Vec<u8> {
        let mut edid = vec![0u8; 128];
        // Pixel clock 14850 (x 10 kHz = 148.5 MHz)
        edid[54] = 0x02;
        edid[55] = 0x3A;
        // H Active 1920, H Blanking 280
        edid[56] = 0x80;
        edid[57] = 0x18;
        edid[58] = 0x71;
        // V Active 1080, V Blanking 45
        edid[59] = 0x38;
        edid[60] = 0x2D;
        edid[61] = 0x40;
        edid
    }

    /// Inject a Monitor Name Descriptor (tag 0xFC) at EDID offset 72.
    fn inject_monitor_name(edid: &mut [u8], name: &[u8]) {
        edid[72] = 0x00;
        edid[73] = 0x00;
        edid[74] = 0x00;
        edid[75] = 0xFC;
        for (i, &b) in name.iter().enumerate().take(13) {
            edid[76 + i] = b;
        }
    }

    // ── parse_monitor_name_from_edid ──────────────────────────────────────────

    #[test]
    fn test_parse_monitor_vendor_from_edid() {
        let mut edid = vec![0u8; 128];
        // SDC (Samsung): 0x4C83
        edid[8] = 0x4C;
        edid[9] = 0x83;
        assert_eq!(parse_monitor_vendor_from_edid(&edid), Some("Samsung"));

        // GSM (LG): 0x1E6D
        edid[8] = 0x1E;
        edid[9] = 0x6D;
        assert_eq!(parse_monitor_vendor_from_edid(&edid), Some("LG"));
    }

    #[test]
    fn test_monitor_name_prepends_vendor() {
        let mut edid = vec![0u8; 128];
        edid[8] = 0x4C;
        edid[9] = 0x83; // SDC -> Samsung
        inject_monitor_name(&mut edid, b"ATNA33AA08-0");
        assert_eq!(
            parse_monitor_name_from_edid(&edid),
            Some("Samsung ATNA33AA08-0".to_string())
        );
    }

    #[test]
    fn test_monitor_name_does_not_duplicate_vendor() {
        let mut edid = vec![0u8; 128];
        edid[8] = 0x1E;
        edid[9] = 0x6D; // GSM -> LG
        inject_monitor_name(&mut edid, b"LG HDR 4K");
        assert_eq!(
            parse_monitor_name_from_edid(&edid),
            Some("LG HDR 4K".to_string())
        );
    }

    #[test]
    fn test_monitor_name_too_short_edid() {
        assert_eq!(parse_monitor_name_from_edid(&[0u8; 64]), None);
    }

    #[test]
    fn test_monitor_name_no_descriptor() {
        // 128-byte EDID with no 0xFC descriptor block -> None
        assert_eq!(parse_monitor_name_from_edid(&[0u8; 128]), None);
    }

    #[test]
    fn test_monitor_name_at_offset_72() {
        let mut edid = vec![0u8; 128];
        inject_monitor_name(&mut edid, b"DELL S3422DW\n");
        assert_eq!(
            parse_monitor_name_from_edid(&edid),
            Some("DELL S3422DW".to_string())
        );
    }

    #[test]
    fn test_monitor_name_at_offset_54() {
        let mut edid = vec![0u8; 128];
        edid[54] = 0x00;
        edid[55] = 0x00;
        edid[56] = 0x00;
        edid[57] = 0xFC;
        let name = b"LG 27UK850\n  ";
        for (i, &b) in name.iter().enumerate().take(13) {
            edid[58 + i] = b;
        }
        assert_eq!(
            parse_monitor_name_from_edid(&edid),
            Some("LG 27UK850".to_string())
        );
    }

    // ── parse_refresh_rate_from_edid ──────────────────────────────────────────

    #[test]
    fn test_parse_refresh_rate_from_edid() {
        let edid = edid_1080p60();
        let refresh = parse_refresh_rate_from_edid(&edid);
        assert!(refresh.is_some());
        // 148,500,000 / ((1920 + 280) * (1080 + 45)) = 60 Hz
        assert_eq!(refresh.unwrap(), 60.0);
    }

    #[test]
    fn test_refresh_rate_too_short_edid() {
        assert_eq!(parse_refresh_rate_from_edid(&[0u8; 71]), None);
    }

    #[test]
    fn test_refresh_rate_zero_pixel_clock() {
        // All-zero bytes -> pixel clock == 0 -> None
        let edid = vec![0u8; 128];
        assert_eq!(parse_refresh_rate_from_edid(&edid), None);
    }

    #[test]
    fn test_refresh_rate_zero_totals() {
        // Non-zero pixel clock but all dimension bytes zero -> h_total == 0 -> None
        let mut edid = vec![0u8; 128];
        edid[54] = 0x01; // pixel clock byte != 0
                         // all active/blanking bytes remain 0
        assert_eq!(parse_refresh_rate_from_edid(&edid), None);
    }

    // ── format_refresh_rate ───────────────────────────────────────────────────

    #[test]
    fn test_format_refresh_rate() {
        assert_eq!(format_refresh_rate(60.0), "60");
        assert_eq!(format_refresh_rate(59.94), "59.94");
        assert_eq!(format_refresh_rate(143.971), "143.97");
        assert_eq!(format_refresh_rate(120.0), "120");
        assert_eq!(format_refresh_rate(240.0), "240");
    }

    // ── parse_serial_number_from_edid ─────────────────────────────────────────

    #[test]
    fn test_serial_too_short_edid() {
        assert_eq!(parse_serial_number_from_edid(&[0u8; 64]), None);
    }

    #[test]
    fn test_parse_serial_number_from_edid() {
        let mut edid = vec![0u8; 128];
        // 1. Fallback 32-bit numeric serial
        edid[12] = 0x78;
        edid[13] = 0x56;
        edid[14] = 0x34;
        edid[15] = 0x12; // 0x12345678 = 305419896
        assert_eq!(
            parse_serial_number_from_edid(&edid),
            Some("305419896".to_string())
        );

        // 2. ASCII Monitor Serial Number descriptor block (tag 0xFF) at offset 72
        edid[72] = 0x00;
        edid[73] = 0x00;
        edid[74] = 0x00;
        edid[75] = 0xFF; // ASCII Serial Number descriptor tag
        let serial_str = b"CN0123456789\n";
        edid[76..76 + serial_str.len()].copy_from_slice(serial_str);
        assert_eq!(
            parse_serial_number_from_edid(&edid),
            Some("CN0123456789".to_string())
        );
    }

    #[test]
    fn test_serial_numeric_zero_is_none() {
        // All-zero EDID -> serial_num == 0 -> None
        let edid = vec![0u8; 128];
        assert_eq!(parse_serial_number_from_edid(&edid), None);
    }

    #[test]
    fn test_serial_numeric_all_ff_is_none() {
        let mut edid = vec![0u8; 128];
        edid[12] = 0xFF;
        edid[13] = 0xFF;
        edid[14] = 0xFF;
        edid[15] = 0xFF;
        assert_eq!(parse_serial_number_from_edid(&edid), None);
    }

    #[test]
    fn test_serial_ascii_takes_precedence_over_numeric() {
        let mut edid = vec![0u8; 128];
        // Non-zero numeric serial
        edid[12] = 0x01;
        edid[13] = 0x02;
        edid[14] = 0x03;
        edid[15] = 0x04;
        // ASCII serial descriptor at offset 54
        edid[54] = 0x00;
        edid[55] = 0x00;
        edid[56] = 0x00;
        edid[57] = 0xFF;
        let serial = b"ASCIIWIN0001\n";
        for (i, &b) in serial.iter().enumerate().take(13) {
            edid[58 + i] = b;
        }
        // ASCII descriptor should win over the numeric value
        assert_eq!(
            parse_serial_number_from_edid(&edid),
            Some("ASCIIWIN0001".to_string())
        );
    }

    // ── parse_xrandr_displays ─────────────────────────────────────────────────

    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    #[test]
    fn test_parse_xrandr_displays() {
        let sample = "Screen 0: minimum 320 x 200, current 2560 x 1440\n\
                      DP-1 connected primary 2560x1440+0+0\n\
                         2560x1440     143.97*+\n\
                         1920x1080     60.00\n";
        let parsed = parse_xrandr_displays_with(sample, |_| None);
        assert_eq!(parsed, vec!["DP-1 (2560x1440 @ 143.97Hz)".to_string()]);
    }

    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    #[test]
    fn test_parse_xrandr_multiple_displays() {
        let sample = "Screen 0: minimum 320 x 200, current 3840 x 1080\n\
                      HDMI-1 connected 1920x1080+0+0\n\
                         1920x1080     60.00*+\n\
                      DP-1 connected 1920x1080+1920+0\n\
                         1920x1080    144.00*+\n";
        let parsed = parse_xrandr_displays_with(sample, |_| None);
        assert_eq!(
            parsed,
            vec![
                "HDMI-1 (1920x1080 @ 60.00Hz)".to_string(),
                "DP-1 (1920x1080 @ 144.00Hz)".to_string(),
            ]
        );
    }

    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    #[test]
    fn test_parse_xrandr_resolver_substitutes_monitor_name() {
        // When the resolver returns a model name, it must replace the connector name;
        // when it returns None, the connector name is kept verbatim.
        let sample = "Screen 0: minimum 320 x 200, current 3840 x 1080\n\
                      HDMI-1 connected 1920x1080+0+0\n\
                         1920x1080     60.00*+\n\
                      DP-1 connected 1920x1080+1920+0\n\
                         1920x1080    144.00*+\n";
        let parsed = parse_xrandr_displays_with(sample, |port| {
            (port == "DP-1").then(|| "DELL S3422DW".to_string())
        });
        assert_eq!(
            parsed,
            vec![
                "HDMI-1 (1920x1080 @ 60.00Hz)".to_string(),
                "DELL S3422DW (1920x1080 @ 144.00Hz)".to_string(),
            ]
        );
    }

    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    #[test]
    fn test_parse_xrandr_no_connected_displays() {
        let sample = "Screen 0: minimum 320 x 200, current 0 x 0\n\
                      HDMI-1 disconnected\n\
                      DP-1 disconnected\n";
        assert_eq!(
            parse_xrandr_displays_with(sample, |_| None),
            Vec::<String>::new()
        );
    }

    // ── parse_macos_displays ──────────────────────────────────────────────────

    #[cfg(target_os = "macos")]
    #[test]
    fn test_parse_macos_displays() {
        let sample = "Graphics/Displays:\n\n    Apple M2:\n\n      Chipset Model: Apple M2\n      Displays:\n        Color LCD:\n          Resolution: 3024 x 1964\n          UI Looks like: 1512 x 982 @ 60.00Hz\n";
        let parsed = parse_macos_displays(sample);
        assert_eq!(parsed, vec!["Color LCD (3024x1964 @ 60Hz)".to_string()]);
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn test_windows_detect_displays_does_not_panic() {
        let displays = detect_displays();
        for d in displays {
            assert!(!d.is_empty());
        }
    }

    #[test]
    fn test_edid_strips_control_and_escape_characters() {
        let mut edid = vec![0u8; 128];
        // Monitor Name descriptor (tag 0xFC) at offset 54 containing an ESC sequence
        edid[54..58].copy_from_slice(&[0x00, 0x00, 0x00, 0xFC]);
        edid[58..71].copy_from_slice(b"\x1b[31mU2723QE\n");
        // Serial Number descriptor (tag 0xFF) at offset 72 containing an ESC sequence
        edid[72..76].copy_from_slice(&[0x00, 0x00, 0x00, 0xFF]);
        edid[76..89].copy_from_slice(b"\x1b]2;SN12345\x07\n");

        assert_eq!(
            parse_monitor_name_from_edid(&edid),
            Some("[31mU2723QE".to_string())
        );
        assert_eq!(
            parse_serial_number_from_edid(&edid),
            Some("]2;SN12345".to_string())
        );
    }

    #[test]
    fn test_parse_edid_physical_mm_and_diagonal() {
        let mut edid = edid_1080p60();
        // Basic display parameters: 70 cm x 40 cm (preferred over DTD 697x392 mm so 31.5"
        // monitors report 32" matching their marketed class)
        edid[21] = 70;
        edid[22] = 40;
        edid[66] = 0xB9;
        edid[67] = 0x88;
        edid[68] = 0x21;

        let (w_mm, h_mm) = parse_edid_physical_mm(&edid).expect("basic display parameters");
        assert_eq!((w_mm, h_mm), (700, 400));
        assert_eq!(diagonal_inches_from_mm(w_mm, h_mm), Some(32));

        // Zero basic parameters (21..=22 == 0) falls back to DTD bytes 66..=68
        edid[21] = 0;
        edid[22] = 0;
        assert_eq!(parse_edid_physical_mm(&edid), Some((697, 392)));
        assert_eq!(diagonal_inches_from_mm(286, 179), Some(13));
        assert_eq!(diagonal_inches_from_mm(0, 0), None);
    }

    #[test]
    fn test_is_builtin_connector_and_lid_closed() {
        assert!(is_builtin_connector("eDP-1"));
        assert!(is_builtin_connector("card1-eDP-1"));
        assert!(is_builtin_connector("LVDS-1"));
        assert!(is_builtin_connector("DSI-1"));
        assert!(!is_builtin_connector("DP-4"));
        assert!(!is_builtin_connector("card1-HDMI-A-1"));

        assert!(parse_lid_closed("state:      closed\n"));
        assert!(!parse_lid_closed("state:      open\n"));
        assert!(!parse_lid_closed(""));

        let tmp = std::env::temp_dir().join(format!("retch_drm_ext_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let edp = tmp.join("card1-eDP-1");
        std::fs::create_dir_all(&edp).unwrap();
        std::fs::write(edp.join("status"), "connected\n").unwrap();
        std::fs::write(edp.join("modes"), "2880x1800\n").unwrap();
        // Only built-in eDP connected -> no external display
        assert!(!has_connected_external_drm_display_in(&tmp));

        // External DP connected with modes -> true
        let dp = tmp.join("card1-DP-4");
        std::fs::create_dir_all(&dp).unwrap();
        std::fs::write(dp.join("status"), "connected\n").unwrap();
        std::fs::write(dp.join("modes"), "3840x2160\n").unwrap();
        assert!(has_connected_external_drm_display_in(&tmp));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_format_drm_display() {
        assert_eq!(
            format_drm_display(
                "LG HDR 4K #205259",
                "3840x2160",
                Some(32),
                Some(60.0),
                false
            ),
            "LG HDR 4K #205259 (3840x2160 in 32\", 60Hz) [External]"
        );
        assert_eq!(
            format_drm_display(
                "Samsung ATNA33AA08-0",
                "2880x1800",
                Some(13),
                Some(60.0),
                true
            ),
            "Samsung ATNA33AA08-0 (2880x1800 in 13\", 60Hz) [Built-in]"
        );
        assert_eq!(
            format_drm_display("DP-1", "2560x1440", None, Some(143.97), false),
            "DP-1 (2560x1440 @ 143.97Hz) [External]"
        );
    }
}
