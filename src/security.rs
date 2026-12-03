// SPDX-FileCopyrightText: 2026 Ken Tobias
// SPDX-License-Identifier: GPL-3.0-or-later

//! Security posture detection (Secure Boot, SELinux/AppArmor, SIP/FileVault, HVCI/BitLocker).
//!
//! Uses unprivileged kernel interfaces on Linux (`/sys/firmware/efi/efivars`,
//! `/sys/fs/selinux/enforce`, `/sys/module/apparmor/parameters/enabled`), standard macOS tools
//! (`/usr/bin/csrutil`, `/usr/bin/fdesetup`), and unprivileged `win_reg` queries on Windows.

/// Parses EFI variable `SecureBoot-*` (and optional `SetupMode-*`) raw bytes.
///
/// The first 4 bytes are EFI variable attributes (LE `u32`); byte 4 is the boolean state.
#[cfg(any(not(any(target_os = "macos", target_os = "windows")), test))]
pub(crate) fn parse_efi_secure_boot(
    sb_bytes: &[u8],
    setup_bytes: Option<&[u8]>,
) -> Option<&'static str> {
    let sb = *sb_bytes.get(4)?;
    let setup_mode = setup_bytes.is_some_and(|s| s.get(4) == Some(&1));
    match sb {
        0 | 1 if setup_mode => Some("Secure Boot (Setup Mode)"),
        1 => Some("Secure Boot (On)"),
        0 => Some("Secure Boot (Off)"),
        _ => None,
    }
}

/// Parses `/sys/fs/selinux/enforce` (`"1"` enforcing, `"0"` permissive).
#[cfg(any(not(any(target_os = "macos", target_os = "windows")), test))]
pub(crate) fn parse_selinux_enforce(content: &str) -> Option<&'static str> {
    match content.trim() {
        "1" => Some("SELinux (Enforcing)"),
        "0" => Some("SELinux (Permissive)"),
        _ => None,
    }
}

/// Parses `/sys/module/apparmor/parameters/enabled`.
#[cfg(any(not(any(target_os = "macos", target_os = "windows")), test))]
pub(crate) fn parse_apparmor_enabled(content: &str) -> Option<&'static str> {
    match content.trim() {
        "Y" | "y" | "1" => Some("AppArmor (Enabled)"),
        _ => None,
    }
}

/// Parses `/usr/bin/csrutil status` output on macOS.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn parse_csrutil_status(output: &str) -> Option<&'static str> {
    let lower = output.to_ascii_lowercase();
    if lower.contains("status: enabled") {
        Some("SIP (Enabled)")
    } else if lower.contains("status: disabled") {
        Some("SIP (Disabled)")
    } else if lower.contains("custom configuration") {
        Some("SIP (Custom)")
    } else {
        None
    }
}

/// Parses `/usr/bin/fdesetup status` output on macOS.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn parse_fdesetup_status(output: &str) -> Option<&'static str> {
    let lower = output.to_ascii_lowercase();
    if lower.contains("filevault is on") {
        Some("FileVault (On)")
    } else if lower.contains("filevault is off") {
        Some("FileVault (Off)")
    } else if lower.contains("encryption in progress") {
        Some("FileVault (Encrypting)")
    } else if lower.contains("decryption in progress") {
        Some("FileVault (Decrypting)")
    } else {
        None
    }
}

/// Builds Windows security labels from unprivileged registry DWORD values.
#[cfg(any(target_os = "windows", test))]
pub(crate) fn classify_windows_security(
    secure_boot: Option<u32>,
    hvci: Option<u32>,
    bitlocker_boot_status: Option<u32>,
) -> Vec<&'static str> {
    let mut items = Vec::new();
    match secure_boot {
        Some(1) => items.push("Secure Boot (On)"),
        Some(0) => items.push("Secure Boot (Off)"),
        _ => {}
    }
    match hvci {
        Some(1) => items.push("HVCI (On)"),
        Some(0) => items.push("HVCI (Off)"),
        _ => {}
    }
    if bitlocker_boot_status == Some(1) {
        items.push("BitLocker (On)");
    }
    items
}

/// Formats active security status labels as a comma-separated string.
pub fn format_security_items(items: &[&str]) -> Option<String> {
    if items.is_empty() {
        None
    } else {
        Some(items.join(", "))
    }
}

/// Detects active OS security posture indicators without elevated privileges.
pub fn detect_security() -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        use std::process::{Command, Stdio};
        let mut items = Vec::new();
        if let Ok(out) = Command::new("/usr/bin/csrutil")
            .arg("status")
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
        {
            if let Ok(text) = String::from_utf8(out.stdout) {
                if let Some(sip) = parse_csrutil_status(&text) {
                    items.push(sip);
                }
            }
        }
        if let Ok(out) = Command::new("/usr/bin/fdesetup")
            .arg("status")
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
        {
            if let Ok(text) = String::from_utf8(out.stdout) {
                if let Some(fv) = parse_fdesetup_status(&text) {
                    items.push(fv);
                }
            }
        }
        format_security_items(&items)
    }

    #[cfg(target_os = "windows")]
    {
        use crate::win_reg::{get_reg_u32, HKEY_LOCAL_MACHINE};
        let sb = get_reg_u32(
            HKEY_LOCAL_MACHINE,
            "SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State",
            "UEFISecureBootEnabled",
        );
        let hvci = get_reg_u32(
            HKEY_LOCAL_MACHINE,
            "SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity",
            "Enabled",
        );
        let bitlocker = get_reg_u32(
            HKEY_LOCAL_MACHINE,
            "SYSTEM\\CurrentControlSet\\Control\\BitLockerStatus",
            "BootStatus",
        );
        let items = classify_windows_security(sb, hvci, bitlocker);
        format_security_items(&items)
    }

    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let mut items = Vec::new();
        if let Ok(sb) = std::fs::read(
            "/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c",
        ) {
            let setup = std::fs::read(
                "/sys/firmware/efi/efivars/SetupMode-8be4df61-93ca-11d2-aa0d-00e098032b8c",
            )
            .ok();
            if let Some(label) = parse_efi_secure_boot(&sb, setup.as_deref()) {
                items.push(label);
            }
        }
        if let Ok(selinux) = std::fs::read_to_string("/sys/fs/selinux/enforce") {
            if let Some(label) = parse_selinux_enforce(&selinux) {
                items.push(label);
            }
        }
        if let Ok(aa) = std::fs::read_to_string("/sys/module/apparmor/parameters/enabled") {
            if let Some(label) = parse_apparmor_enabled(&aa) {
                items.push(label);
            }
        }
        format_security_items(&items)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_efi_secure_boot() {
        assert_eq!(
            parse_efi_secure_boot(&[6, 0, 0, 0, 1], Some(&[6, 0, 0, 0, 0])),
            Some("Secure Boot (On)")
        );
        assert_eq!(
            parse_efi_secure_boot(&[6, 0, 0, 0, 0], None),
            Some("Secure Boot (Off)")
        );
        assert_eq!(
            parse_efi_secure_boot(&[6, 0, 0, 0, 1], Some(&[6, 0, 0, 0, 1])),
            Some("Secure Boot (Setup Mode)")
        );
        assert_eq!(
            parse_efi_secure_boot(&[6, 0, 0, 0, 255], Some(&[6, 0, 0, 0, 1])),
            None
        );
        assert_eq!(parse_efi_secure_boot(&[6, 0, 0], None), None);
    }

    #[test]
    fn test_parse_linux_lsm() {
        assert_eq!(parse_selinux_enforce("1\n"), Some("SELinux (Enforcing)"));
        assert_eq!(parse_selinux_enforce("0"), Some("SELinux (Permissive)"));
        assert_eq!(parse_selinux_enforce(""), None);

        assert_eq!(parse_apparmor_enabled("Y\n"), Some("AppArmor (Enabled)"));
        assert_eq!(parse_apparmor_enabled("N\n"), None);
    }

    #[test]
    fn test_parse_macos_security() {
        assert_eq!(
            parse_csrutil_status("System Integrity Protection status: enabled.\n"),
            Some("SIP (Enabled)")
        );
        assert_eq!(
            parse_csrutil_status("System Integrity Protection status: disabled.\n"),
            Some("SIP (Disabled)")
        );
        assert_eq!(
            parse_fdesetup_status("FileVault is On.\n"),
            Some("FileVault (On)")
        );
        assert_eq!(
            parse_fdesetup_status("FileVault is Off.\n"),
            Some("FileVault (Off)")
        );
    }

    #[test]
    fn test_classify_windows_security() {
        assert_eq!(
            classify_windows_security(Some(1), Some(1), Some(1)),
            vec!["Secure Boot (On)", "HVCI (On)", "BitLocker (On)"]
        );
        // BootStatus == 0 must be omitted rather than claiming BitLocker is off.
        assert_eq!(
            classify_windows_security(Some(0), None, Some(0)),
            vec!["Secure Boot (Off)"]
        );
    }

    #[test]
    fn test_format_security_items() {
        assert_eq!(format_security_items(&[]), None);
        assert_eq!(
            format_security_items(&["Secure Boot (On)", "SELinux (Enforcing)"]),
            Some("Secure Boot (On), SELinux (Enforcing)".to_string())
        );
    }
}
