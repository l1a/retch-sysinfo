// SPDX-FileCopyrightText: 2026 Ken Tobias
// SPDX-License-Identifier: GPL-3.0-or-later

//! Security posture detection (Secure Boot, SELinux/AppArmor, LUKS/dm-crypt, SIP/FileVault,
//! HVCI/BitLocker).
//!
//! Uses unprivileged kernel interfaces on Linux (`/sys/firmware/efi/efivars`,
//! `/sys/fs/selinux/enforce`, `/sys/module/apparmor/parameters/enabled`, `/proc/self/mountinfo`
//! with `/sys/dev/block`/`/sys/block/*/dm/uuid`), standard macOS tools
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

/// Parses `/proc/self/mountinfo` to find `(major:minor, optional mount_source)` for `/`.
///
/// Selects the last `/` entry so `pivot_root`/stacked mounts report the live root filesystem.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_mountinfo_root(content: &str) -> Option<(String, Option<String>)> {
    let mut found = None;
    for line in content.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let mut left_fields = left.split_whitespace();
        let Some(maj_min) = left_fields.nth(2) else {
            continue;
        };
        let Some(mount_point) = left_fields.nth(1) else {
            continue;
        };
        if mount_point == "/" {
            let mount_source = right.split_whitespace().nth(1).map(str::to_string);
            found = Some((maj_min.to_string(), mount_source));
        }
    }
    found
}

/// Classifies a Linux device-mapper `dm/uuid` value (`CRYPT-LUKS2-...`, `CRYPT-LUKS1-...`,
/// or `CRYPT-...`).
#[cfg(any(target_os = "linux", test))]
pub(crate) fn classify_dm_uuid(uuid: &str) -> Option<&'static str> {
    let trimmed = uuid.trim();
    if trimmed.starts_with("CRYPT-LUKS2-") {
        Some("LUKS2 (On)")
    } else if trimmed.starts_with("CRYPT-LUKS1-") {
        Some("LUKS1 (On)")
    } else if trimmed.starts_with("CRYPT-") {
        Some("dm-crypt (On)")
    } else {
        None
    }
}

#[cfg(target_os = "linux")]
fn inspect_dm_block_tree(
    dir: &std::path::Path,
    depth: usize,
    visited: &mut std::collections::HashSet<std::path::PathBuf>,
) -> Option<&'static str> {
    const MAX_SLAVE_DEPTH: usize = 4;
    if depth > MAX_SLAVE_DEPTH {
        return None;
    }
    let canonical = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    if !visited.insert(canonical.clone()) {
        return None;
    }
    if let Ok(uuid) = std::fs::read_to_string(canonical.join("dm/uuid")) {
        if let Some(label) = classify_dm_uuid(&uuid) {
            return Some(label);
        }
    }
    let Ok(slaves) = std::fs::read_dir(canonical.join("slaves")) else {
        return None;
    };
    for entry in slaves.flatten() {
        if let Some(label) = inspect_dm_block_tree(&entry.path(), depth + 1, visited) {
            return Some(label);
        }
    }
    None
}

/// Detects whether `/` is backed by LUKS/dm-crypt using only unprivileged procfs/sysfs reads.
#[cfg(target_os = "linux")]
fn detect_linux_root_encryption() -> Option<&'static str> {
    use std::os::unix::fs::MetadataExt;
    use std::path::PathBuf;

    let mountinfo = std::fs::read_to_string("/proc/self/mountinfo").ok()?;
    let (maj_min, mount_source) = parse_mountinfo_root(&mountinfo)?;

    let mut candidate_dirs: Vec<PathBuf> = Vec::new();
    if !maj_min.starts_with("0:") {
        let p = PathBuf::from(format!("/sys/dev/block/{maj_min}"));
        if p.exists() {
            candidate_dirs.push(p);
        }
    }

    // Filesystems such as btrfs report anonymous `0:<minor>` devices in mountinfo while naming
    // the backing device (e.g. `/dev/mapper/luks-...`) in the right-hand mount source column.
    if candidate_dirs.is_empty() {
        if let Some(src) = mount_source {
            if let Ok(meta) = std::fs::metadata(&src) {
                let rdev = meta.rdev() as libc::dev_t;
                let (maj, min) = (libc::major(rdev), libc::minor(rdev));
                let p = PathBuf::from(format!("/sys/dev/block/{maj}:{min}"));
                if p.exists() {
                    candidate_dirs.push(p);
                }
            }
            if candidate_dirs.is_empty() {
                if let Some(mapper_name) = src.strip_prefix("/dev/mapper/") {
                    if let Ok(entries) = std::fs::read_dir("/sys/block") {
                        for entry in entries.flatten() {
                            let name = entry.file_name();
                            if name.to_string_lossy().starts_with("dm-") {
                                if let Ok(dm_name) =
                                    std::fs::read_to_string(entry.path().join("dm/name"))
                                {
                                    if dm_name.trim() == mapper_name {
                                        candidate_dirs.push(entry.path());
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let mut visited = std::collections::HashSet::new();
    for dir in candidate_dirs {
        if let Some(label) = inspect_dm_block_tree(&dir, 0, &mut visited) {
            return Some(label);
        }
    }
    None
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
        #[cfg(target_os = "linux")]
        if let Some(label) = detect_linux_root_encryption() {
            items.push(label);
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
    fn test_parse_mountinfo_and_dm_uuid() {
        let mountinfo = "\
46 1 0:38 /root / rw,relatime shared:1 - btrfs /dev/mapper/luks-abc rw,seclabel,subvol=/root\n\
62 46 0:38 /home /home rw,relatime shared:163 - btrfs /dev/mapper/luks-abc rw,subvol=/home\n";
        assert_eq!(
            parse_mountinfo_root(mountinfo),
            Some(("0:38".to_string(), Some("/dev/mapper/luks-abc".to_string())))
        );

        let stacked = "\
10 1 0:2 / / rw,relatime - tmpfs tmpfs rw\n\
22 10 253:1 / / rw,relatime - ext4 /dev/mapper/vg0-root rw\n";
        assert_eq!(
            parse_mountinfo_root(stacked),
            Some((
                "253:1".to_string(),
                Some("/dev/mapper/vg0-root".to_string())
            ))
        );
        assert_eq!(
            parse_mountinfo_root("22 10 253:1 / /boot rw - ext4 /dev/sda1 rw\n"),
            None
        );

        assert_eq!(
            classify_dm_uuid("CRYPT-LUKS2-1234-root\n"),
            Some("LUKS2 (On)")
        );
        assert_eq!(classify_dm_uuid("CRYPT-LUKS1-abcd"), Some("LUKS1 (On)"));
        assert_eq!(classify_dm_uuid("CRYPT-PLAIN-swap"), Some("dm-crypt (On)"));
        assert_eq!(classify_dm_uuid("LVM-xyz"), None);
        assert_eq!(classify_dm_uuid(""), None);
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
