// SPDX-FileCopyrightText: 2026 Ken Tobias
// SPDX-License-Identifier: GPL-3.0-or-later

//! Active OS power profile detection.
//!
//! Reads Linux ACPI `platform_profile` (falling back to cpufreq
//! `energy_performance_preference`), macOS `NSProcessInfo.isLowPowerModeEnabled` via the
//! Objective-C runtime, and Windows `PowerGetActiveScheme` / `PowerReadFriendlyName` with
//! dynamic `PowerGetEffectiveOverlayScheme` lookup.

/// Standard Win32/COM GUID structure (16 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[allow(dead_code)]
pub(crate) struct Guid {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

/// Converts a snake-case or kebab-case power profile token into Title Case words.
#[cfg(any(target_os = "linux", test))]
fn title_case_tokens(raw: &str) -> Option<String> {
    let words: Vec<String> = raw
        .trim()
        .split(['-', '_'])
        .filter(|w| !w.is_empty())
        .map(|w| {
            let mut chars = w.chars();
            match chars.next() {
                Some(first) => {
                    let mut s = first.to_uppercase().to_string();
                    s.push_str(&chars.as_str().to_ascii_lowercase());
                    s
                }
                None => String::new(),
            }
        })
        .collect();
    (!words.is_empty()).then(|| words.join(" "))
}

/// Formats Linux `/sys/firmware/acpi/platform_profile` values for display.
#[cfg(any(target_os = "linux", test))]
pub fn format_linux_platform_profile(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    match trimmed {
        "low-power" => Some("Power Saver".to_string()),
        "quiet" => Some("Quiet".to_string()),
        "cool" => Some("Cool".to_string()),
        "balanced" => Some("Balanced".to_string()),
        "balanced-performance" => Some("Balanced Performance".to_string()),
        "performance" => Some("Performance".to_string()),
        other => title_case_tokens(other),
    }
}

/// Formats Linux `energy_performance_preference` values for display.
#[cfg(any(target_os = "linux", test))]
pub fn format_linux_epp(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    match trimmed {
        "power" => Some("Power Saver".to_string()),
        "balance_power" => Some("Balanced Power".to_string()),
        "default" => Some("Balanced".to_string()),
        "balance_performance" => Some("Balanced Performance".to_string()),
        "performance" => Some("Performance".to_string()),
        other => title_case_tokens(other),
    }
}

/// Formats macOS Low Power Mode state (`NSProcessInfo.isLowPowerModeEnabled`).
#[cfg(any(target_os = "macos", test))]
pub fn format_macos_low_power(low_power: bool) -> &'static str {
    if low_power {
        "Low Power"
    } else {
        "Automatic"
    }
}

/// Maps well-known Windows effective power overlay GUIDs to user-facing labels.
#[allow(dead_code)]
pub(crate) fn classify_windows_overlay_guid(guid: &Guid) -> Option<&'static str> {
    // Best Power Efficiency (961cc777-2547-4f9d-8174-7d86181b8a7a)
    const BEST_EFFICIENCY: Guid = Guid {
        data1: 0x961c_c777,
        data2: 0x2547,
        data3: 0x4f9d,
        data4: [0x81, 0x74, 0x7d, 0x86, 0x18, 0x1b, 0x8a, 0x7a],
    };
    // Better Performance (3af9b8d9-7c97-431d-ad78-34a8bfea439f)
    const BETTER_PERFORMANCE: Guid = Guid {
        data1: 0x3af9_b8d9,
        data2: 0x7c97,
        data3: 0x431d,
        data4: [0xad, 0x78, 0x34, 0xa8, 0xbf, 0xea, 0x43, 0x9f],
    };
    // Best Performance (ded574b5-45a0-4f42-8737-46345c09c238)
    const BEST_PERFORMANCE: Guid = Guid {
        data1: 0xded5_74b5,
        data2: 0x45a0,
        data3: 0x4f42,
        data4: [0x87, 0x37, 0x46, 0x34, 0x5c, 0x09, 0xc2, 0x38],
    };

    if *guid == BEST_EFFICIENCY {
        Some("Best Power Efficiency")
    } else if *guid == BETTER_PERFORMANCE {
        Some("Better Performance")
    } else if *guid == BEST_PERFORMANCE {
        Some("Best Performance")
    } else {
        None
    }
}

/// Formats a Windows power plan friendly name and optional overlay mode into one display string.
#[cfg(any(target_os = "windows", test))]
pub fn format_windows_power_profile(
    scheme_name: Option<&str>,
    overlay: Option<&str>,
) -> Option<String> {
    let base = scheme_name.map(str::trim).filter(|s| !s.is_empty());
    let ov = overlay.map(str::trim).filter(|s| !s.is_empty());
    match (base, ov) {
        (None, Some(o)) => Some(o.to_string()),
        (Some(b), Some(o)) if b.eq_ignore_ascii_case("Balanced") => Some(o.to_string()),
        (Some(b), Some(o)) => Some(format!("{b} ({o})")),
        (Some(b), None) => Some(b.to_string()),
        (None, None) => None,
    }
}

/// Detects the active OS power profile without spawning external processes.
pub fn detect_power_profile() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        if let Ok(raw) = std::fs::read_to_string("/sys/firmware/acpi/platform_profile") {
            if let Some(formatted) = format_linux_platform_profile(&raw) {
                return Some(formatted);
            }
        }
        if let Ok(raw) = std::fs::read_to_string(
            "/sys/devices/system/cpu/cpufreq/policy0/energy_performance_preference",
        ) {
            if let Some(formatted) = format_linux_epp(&raw) {
                return Some(formatted);
            }
        }
        None
    }

    #[cfg(target_os = "macos")]
    {
        crate::macos_ffi::detect_power_profile()
    }

    #[cfg(target_os = "windows")]
    {
        windows_power::detect()
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        None
    }
}

#[cfg(target_os = "windows")]
mod windows_power {
    use super::{classify_windows_overlay_guid, format_windows_power_profile, Guid};
    use crate::gpu_api::dl;
    use std::ffi::c_void;
    use std::ptr;

    #[link(name = "powrprof")]
    extern "system" {
        fn PowerGetActiveScheme(
            user_root_power_key: *mut c_void,
            active_policy_guid: *mut *mut Guid,
        ) -> u32;
        fn PowerReadFriendlyName(
            root_power_key: *const c_void,
            scheme_guid: *const Guid,
            sub_group_of_power_settings_guid: *const Guid,
            power_setting_guid: *const Guid,
            buffer: *mut u8,
            buffer_size: *mut u32,
        ) -> u32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    }

    struct LocalMem(*mut Guid);
    impl Drop for LocalMem {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: pointer was allocated by `PowerGetActiveScheme` and must be freed via `LocalFree`.
                unsafe {
                    LocalFree(self.0.cast());
                }
            }
        }
    }

    struct DlGuard(*mut c_void);
    impl Drop for DlGuard {
        fn drop(&mut self) {
            dl::close(self.0);
        }
    }

    fn read_active_scheme_name() -> Option<String> {
        let mut scheme_ptr: *mut Guid = ptr::null_mut();
        // SAFETY: passing null root key and a valid out-pointer to `PowerGetActiveScheme`.
        let status = unsafe { PowerGetActiveScheme(ptr::null_mut(), &mut scheme_ptr) };
        if status != 0 || scheme_ptr.is_null() {
            return None;
        }
        let _owned_scheme = LocalMem(scheme_ptr);

        let mut bytes_needed: u32 = 0;
        // SAFETY: probing required buffer size with null buffer and valid `scheme_ptr`.
        let probe_status = unsafe {
            PowerReadFriendlyName(
                ptr::null(),
                scheme_ptr,
                ptr::null(),
                ptr::null(),
                ptr::null_mut(),
                &mut bytes_needed,
            )
        };
        if probe_status != 0 && probe_status != 234
        /* ERROR_MORE_DATA */
        {
            return None;
        }
        if !(2..=65_536).contains(&bytes_needed) {
            return None;
        }

        let mut buf = vec![0u8; bytes_needed as usize];
        // SAFETY: `buf` has capacity `bytes_needed` writable bytes.
        let read_status = unsafe {
            PowerReadFriendlyName(
                ptr::null(),
                scheme_ptr,
                ptr::null(),
                ptr::null(),
                buf.as_mut_ptr(),
                &mut bytes_needed,
            )
        };
        if read_status != 0 {
            return None;
        }
        let valid_len = (bytes_needed as usize).min(buf.len());
        let units: Vec<u16> = buf[..valid_len]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_le_bytes(c))
            .take_while(|&u| u != 0)
            .collect();
        let name = String::from_utf16_lossy(&units).trim().to_string();
        (!name.is_empty()).then_some(name)
    }

    fn read_effective_overlay() -> Option<&'static str> {
        let powrprof = DlGuard(dl::open(c"powrprof.dll")?);
        let sym = dl::sym(powrprof.0, c"PowerGetEffectiveOverlayScheme")?;
        type FnGetOverlay = unsafe extern "system" fn(*mut Guid) -> u32;
        // SAFETY: symbol resolved from System32 `powrprof.dll` with `(GUID*) -> DWORD` ABI.
        let get_overlay: FnGetOverlay = unsafe { std::mem::transmute(sym) };
        let mut guid = Guid::default();
        // SAFETY: `guid` is a valid writable 16-byte `GUID` out-parameter.
        if unsafe { get_overlay(&mut guid) } == 0 {
            classify_windows_overlay_guid(&guid)
        } else {
            None
        }
    }

    pub fn detect() -> Option<String> {
        let scheme = read_active_scheme_name();
        let overlay = read_effective_overlay();
        format_windows_power_profile(scheme.as_deref(), overlay)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn test_guid_layout() {
        assert_eq!(size_of::<Guid>(), 16);
        assert_eq!(offset_of!(Guid, data1), 0);
        assert_eq!(offset_of!(Guid, data2), 4);
        assert_eq!(offset_of!(Guid, data3), 6);
        assert_eq!(offset_of!(Guid, data4), 8);
    }

    #[test]
    fn test_format_linux_profiles() {
        assert_eq!(
            format_linux_platform_profile("low-power\n"),
            Some("Power Saver".to_string())
        );
        assert_eq!(
            format_linux_platform_profile("balanced\n"),
            Some("Balanced".to_string())
        );
        assert_eq!(
            format_linux_platform_profile("balanced-performance"),
            Some("Balanced Performance".to_string())
        );
        assert_eq!(
            format_linux_platform_profile("custom-turbo"),
            Some("Custom Turbo".to_string())
        );
        assert_eq!(format_linux_platform_profile("  \n"), None);

        assert_eq!(
            format_linux_epp("balance_performance\n"),
            Some("Balanced Performance".to_string())
        );
        assert_eq!(format_linux_epp("power"), Some("Power Saver".to_string()));
        assert_eq!(format_linux_epp(""), None);
    }

    #[test]
    fn test_format_macos_and_windows_profiles() {
        assert_eq!(format_macos_low_power(true), "Low Power");
        assert_eq!(format_macos_low_power(false), "Automatic");

        let best_perf = Guid {
            data1: 0xded5_74b5,
            data2: 0x45a0,
            data3: 0x4f42,
            data4: [0x87, 0x37, 0x46, 0x34, 0x5c, 0x09, 0xc2, 0x38],
        };
        assert_eq!(
            classify_windows_overlay_guid(&best_perf),
            Some("Best Performance")
        );
        assert_eq!(classify_windows_overlay_guid(&Guid::default()), None);

        assert_eq!(
            format_windows_power_profile(Some("Balanced"), Some("Best Power Efficiency")),
            Some("Best Power Efficiency".to_string())
        );
        assert_eq!(
            format_windows_power_profile(Some("High performance"), Some("Better Performance")),
            Some("High performance (Better Performance)".to_string())
        );
        assert_eq!(
            format_windows_power_profile(Some("Balanced"), None),
            Some("Balanced".to_string())
        );
        assert_eq!(format_windows_power_profile(None, None), None);
    }
}
