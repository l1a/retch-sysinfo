// SPDX-FileCopyrightText: 2026 Ken Tobias
// SPDX-License-Identifier: GPL-3.0-or-later

//! BIOS / firmware version detection.

pub(crate) fn detect_bios() -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        crate::macos_ffi::get_firmware_version()
    }

    #[cfg(target_os = "windows")]
    {
        use crate::win_reg;
        let manufacturer = win_reg::get_reg_string(
            win_reg::HKEY_LOCAL_MACHINE,
            "HARDWARE\\DESCRIPTION\\System\\BIOS",
            "BIOSVendor",
        )
        .unwrap_or_default();
        let version = win_reg::get_reg_string(
            win_reg::HKEY_LOCAL_MACHINE,
            "HARDWARE\\DESCRIPTION\\System\\BIOS",
            "BIOSVersion",
        )
        .unwrap_or_default();
        let raw_date = win_reg::get_reg_string(
            win_reg::HKEY_LOCAL_MACHINE,
            "HARDWARE\\DESCRIPTION\\System\\BIOS",
            "BIOSReleaseDate",
        )
        .unwrap_or_default();

        let manufacturer = manufacturer.trim();
        let version = version.trim();
        let raw_date = raw_date.trim();

        let date = if raw_date.len() >= 8 {
            let year = &raw_date[0..4];
            let month = &raw_date[4..6];
            let day = &raw_date[6..8];
            format!("{}/{}/{}", month, day, year)
        } else {
            raw_date.to_string()
        };

        let mut parts = Vec::new();
        if !manufacturer.is_empty() {
            parts.push(manufacturer.to_string());
        }
        if !version.is_empty() {
            parts.push(version.to_string());
        }
        let mut res = parts.join(" ");
        if !date.is_empty() {
            if res.is_empty() {
                res = date;
            } else {
                res = format!("{} ({})", res, date);
            }
        }
        if !res.is_empty() {
            return Some(res);
        }
        None
    }

    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let vendor = std::fs::read_to_string("/sys/class/dmi/id/bios_vendor").ok();
        let version = std::fs::read_to_string("/sys/class/dmi/id/bios_version").ok();
        let date = std::fs::read_to_string("/sys/class/dmi/id/bios_date").ok();
        let is_uefi = std::path::Path::new("/sys/firmware/efi").exists();

        format_linux_bios(
            vendor.as_deref(),
            version.as_deref(),
            date.as_deref(),
            is_uefi,
        )
    }
}

/// Format Linux DMI BIOS fields into a human-readable firmware string, appending `[UEFI]`
/// when the system booted via UEFI (`/sys/firmware/efi` exists).
#[cfg(any(not(any(target_os = "macos", target_os = "windows")), test))]
pub fn format_linux_bios(
    vendor: Option<&str>,
    version: Option<&str>,
    date: Option<&str>,
    is_uefi: bool,
) -> Option<String> {
    let mut parts = Vec::new();
    if let Some(v) = vendor.map(str::trim).filter(|s| !s.is_empty()) {
        parts.push(v.to_string());
    }
    if let Some(ver) = version {
        let mut ver_cleaned = ver.trim().to_string();
        while ver_cleaned.contains(" )") {
            ver_cleaned = ver_cleaned.replace(" )", ")");
        }
        let ver_cleaned = ver_cleaned.trim().to_string();
        if !ver_cleaned.is_empty() {
            parts.push(ver_cleaned);
        }
    }
    let mut res = parts.join(" ");
    if let Some(d) = date.map(str::trim).filter(|s| !s.is_empty()) {
        if res.is_empty() {
            res = d.to_string();
        } else {
            res = format!("{res} ({d})");
        }
    }
    if res.is_empty() {
        return None;
    }
    if is_uefi {
        res.push_str(" [UEFI]");
    }
    Some(res)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_format_linux_bios() {
        assert_eq!(
            format_linux_bios(
                Some("American Megatrends International, LLC.\n"),
                Some("HN7306EAC.318\n"),
                Some("01/29/2026\n"),
                true,
            ),
            Some(
                "American Megatrends International, LLC. HN7306EAC.318 (01/29/2026) [UEFI]"
                    .to_string()
            )
        );
        assert_eq!(
            format_linux_bios(Some("SeaBIOS"), Some("1.16.3"), None, false),
            Some("SeaBIOS 1.16.3".to_string())
        );
        assert_eq!(format_linux_bios(None, None, None, true), None);
    }
}
