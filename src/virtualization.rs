// SPDX-FileCopyrightText: 2026 Ken Tobias
// SPDX-License-Identifier: GPL-3.0-or-later

//! Virtualization, hypervisor, WSL, container, and sandbox detection.
//!
//! Uses in-process kernel sysfs/procfs/efivars probes on Linux, `sysctlbyname` on macOS,
//! and SMBIOS/BIOS registry keys on Windows with zero subprocess spawning.

/// Classifies a hypervisor/VM from SMBIOS/DMI or Windows BIOS identification strings.
///
/// Requires explicit VM product markers alongside vendor names such as `"Microsoft"` or
/// `"Oracle"` (never bare vendor strings) to avoid false positives on Surface or server hardware.
#[cfg(any(not(target_os = "macos"), test))]
pub(crate) fn classify_dmi_hypervisor(fields: &[&str]) -> Option<&'static str> {
    let lowered: Vec<String> = fields
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    if lowered.is_empty() {
        return None;
    }

    let has_any = |needles: &[&str]| -> bool {
        lowered
            .iter()
            .any(|s| needles.iter().any(|n| s.contains(n)))
    };
    let has_token = |needles: &[&str]| -> bool {
        lowered.iter().any(|s| {
            s.split(|c: char| !c.is_ascii_alphanumeric() && c != '-')
                .any(|tok| needles.contains(&tok))
        })
    };

    if has_any(&["vmware"]) {
        Some("VMware")
    } else if has_any(&["virtualbox", "innotek"]) || has_token(&["vbox"]) {
        Some("VirtualBox")
    } else if has_any(&["parallels"]) {
        Some("Parallels")
    } else if has_any(&["hyper-v"]) || (has_any(&["microsoft"]) && has_any(&["virtual machine"])) {
        Some("Hyper-V")
    } else if has_any(&["bhyve"]) {
        Some("bhyve")
    } else if has_any(&["apple virtualization"]) || (has_any(&["apple"]) && has_any(&["virtual"])) {
        Some("Apple Virtualization")
    } else if has_any(&[
        "qemu",
        "bochs",
        "virtio",
        "proxmox",
        "google compute engine",
    ]) || has_token(&["kvm"])
    {
        Some("KVM/QEMU")
    } else if has_any(&["nutanix"]) || has_token(&["ahv"]) {
        Some("Nutanix AHV")
    } else if has_token(&["xen"]) {
        Some("Xen")
    } else {
        None
    }
}

/// Detects WSL1 vs WSL2 from `/proc/sys/kernel/osrelease` and `/run/WSL`.
#[cfg(any(not(any(target_os = "macos", target_os = "windows")), test))]
pub(crate) fn classify_wsl_osrelease(osrelease: &str, has_run_wsl: bool) -> Option<&'static str> {
    let lower = osrelease.to_ascii_lowercase();
    if !lower.contains("microsoft") && !lower.contains("wsl") {
        return None;
    }
    if lower.contains("wsl2") || lower.contains("standard") || has_run_wsl {
        Some("WSL2")
    } else {
        Some("WSL1")
    }
}

/// Identifies the container runtime from `/run/.containerenv` and Toolbox/Distrobox markers.
#[cfg(any(not(any(target_os = "macos", target_os = "windows")), test))]
pub(crate) fn parse_containerenv(
    content: &str,
    is_toolbox: bool,
    is_distrobox: bool,
) -> &'static str {
    let lower = content.to_ascii_lowercase();
    if is_distrobox || lower.contains("distrobox") {
        "Distrobox"
    } else if is_toolbox || lower.contains("toolbox") {
        "Toolbox"
    } else if lower.contains("engine=\"docker") || lower.contains("engine='docker") {
        "Docker"
    } else {
        "Podman"
    }
}

/// Maps `/run/systemd/container` tokens to human-readable container/WSL labels.
#[cfg(any(not(any(target_os = "macos", target_os = "windows")), test))]
pub(crate) fn classify_systemd_container(content: &str) -> Option<&'static str> {
    match content.trim().to_ascii_lowercase().as_str() {
        "docker" => Some("Docker"),
        "podman" => Some("Podman"),
        "lxc" | "lxc-libvirt" => Some("LXC"),
        "systemd-nspawn" => Some("systemd-nspawn"),
        "wsl" => Some("WSL2"),
        "openvz" => Some("OpenVZ"),
        "rkt" => Some("rkt"),
        _ => None,
    }
}

/// Detects container runtime markers inside `/proc/1/cgroup`.
#[cfg(any(not(any(target_os = "macos", target_os = "windows")), test))]
pub(crate) fn classify_cgroup_container(content: &str) -> Option<&'static str> {
    let lower = content.to_ascii_lowercase();
    if lower.contains("/docker/") || lower.contains("/docker-") || lower.contains("docker.scope") {
        Some("Docker")
    } else if lower.contains("/libpod-") || lower.contains("libpod-") {
        Some("Podman")
    } else if lower.contains("/lxc/") || lower.contains("/lxc.payload") {
        Some("LXC")
    } else {
        None
    }
}

/// Formats optional hypervisor and container/sandbox layers into one concise label.
#[cfg(any(not(any(target_os = "macos", target_os = "windows")), test))]
pub(crate) fn format_virtualization(
    hypervisor: Option<&str>,
    container: Option<&str>,
) -> Option<String> {
    match (hypervisor, container) {
        (Some(vm), Some(ct)) => Some(format!("{vm} ({ct})")),
        (Some(vm), None) => Some(vm.to_string()),
        (None, Some(ct)) => Some(ct.to_string()),
        (None, None) => None,
    }
}

/// Classifies macOS hypervisor presence from `kern.hv_vmm_present` and `hw.model`.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn classify_macos_hypervisor(
    vmm_present: Option<i32>,
    hw_model: Option<&str>,
) -> Option<String> {
    if vmm_present != Some(1) {
        return None;
    }
    let model = hw_model.unwrap_or("").to_ascii_lowercase();
    let label = if model.contains("vmware") {
        "VMware"
    } else if model.contains("virtualmac") || model.contains("apple") {
        "Apple Virtualization"
    } else if model.contains("qemu") {
        "KVM/QEMU"
    } else if model.contains("parallels") {
        "Parallels"
    } else {
        "Virtual Machine"
    };
    Some(label.to_string())
}

#[cfg(target_os = "macos")]
fn sysctl_int(name: &[u8]) -> Option<i32> {
    let mut val: libc::c_int = 0;
    let mut size = std::mem::size_of::<libc::c_int>();
    // SAFETY: `name` is NUL-terminated; `val` and `size` point to valid writable stack memory.
    let rc = unsafe {
        libc::sysctlbyname(
            name.as_ptr().cast::<libc::c_char>(),
            (&mut val as *mut libc::c_int).cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc == 0 {
        Some(val)
    } else {
        None
    }
}

#[cfg(target_os = "macos")]
fn sysctl_str(name: &[u8]) -> Option<String> {
    let mut size: usize = 0;
    // SAFETY: `name` is NUL-terminated; passing null `oldp` queries the required buffer size.
    let rc = unsafe {
        libc::sysctlbyname(
            name.as_ptr().cast::<libc::c_char>(),
            std::ptr::null_mut(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 || size == 0 {
        return None;
    }
    let mut buf = vec![0u8; size];
    // SAFETY: `buf` is uniquely owned with `size` bytes matching the preceding `sysctlbyname` probe.
    let rc = unsafe {
        libc::sysctlbyname(
            name.as_ptr().cast::<libc::c_char>(),
            buf.as_mut_ptr().cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 {
        return None;
    }
    let written = &buf[..size.min(buf.len())];
    let end = written
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(written.len());
    String::from_utf8(written[..end].to_vec()).ok()
}

/// Detects the active hypervisor, WSL environment, container, or sandbox runtime.
pub fn detect_virtualization() -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        let vmm = sysctl_int(b"kern.hv_vmm_present\0");
        let hw_model = sysctl_str(b"hw.model\0");
        classify_macos_hypervisor(vmm, hw_model.as_deref())
    }

    #[cfg(target_os = "windows")]
    {
        use crate::win_reg::{get_reg_string, HKEY_LOCAL_MACHINE};
        let subkey = "HARDWARE\\DESCRIPTION\\System\\BIOS";
        let owned: Vec<String> = [
            "SystemManufacturer",
            "SystemProductName",
            "BIOSVendor",
            "BaseBoardManufacturer",
            "BaseBoardProduct",
        ]
        .iter()
        .filter_map(|val| get_reg_string(HKEY_LOCAL_MACHINE, subkey, val))
        .collect();
        let refs: Vec<&str> = owned.iter().map(String::as_str).collect();
        classify_dmi_hypervisor(&refs).map(ToString::to_string)
    }

    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let osrelease = std::fs::read_to_string("/proc/sys/kernel/osrelease").ok();
        let wsl = osrelease
            .as_deref()
            .and_then(|s| classify_wsl_osrelease(s, std::path::Path::new("/run/WSL").exists()));

        let dmi_files = [
            "/sys/class/dmi/id/product_name",
            "/sys/class/dmi/id/sys_vendor",
            "/sys/class/dmi/id/bios_vendor",
            "/sys/class/dmi/id/board_vendor",
            "/sys/class/dmi/id/board_name",
            "/sys/class/dmi/id/chassis_vendor",
            "/proc/device-tree/hypervisor/compatible",
        ];
        let mut owned: Vec<String> = dmi_files
            .iter()
            .filter_map(|p| std::fs::read_to_string(p).ok())
            .collect();
        if let Ok(hyp_type) = std::fs::read_to_string("/sys/hypervisor/type") {
            let trimmed = hyp_type.trim();
            if trimmed.eq_ignore_ascii_case("xen") {
                let is_dom0 = std::fs::read_to_string("/proc/xen/capabilities")
                    .map(|c| c.contains("control_d"))
                    .unwrap_or(false);
                if !is_dom0 {
                    owned.push(trimmed.to_string());
                }
            } else {
                owned.push(trimmed.to_string());
            }
        }
        let refs: Vec<&str> = owned.iter().map(String::as_str).collect();
        let hypervisor = wsl.or_else(|| classify_dmi_hypervisor(&refs));

        let container = if std::path::Path::new("/.flatpak-info").exists()
            || std::path::Path::new("/run/flatpak-info").exists()
            || std::env::var_os("FLATPAK_ID").is_some_and(|v| !v.is_empty())
        {
            Some("Flatpak")
        } else if let Ok(content) = std::fs::read_to_string("/run/.containerenv") {
            let is_toolbox = std::path::Path::new("/run/.toolboxenv").exists();
            let is_distrobox =
                std::env::var_os("DISTROBOX_ENTER_PATH").is_some_and(|v| !v.is_empty());
            Some(parse_containerenv(&content, is_toolbox, is_distrobox))
        } else if std::path::Path::new("/.dockerenv").exists() {
            Some("Docker")
        } else if let Some(sd) = std::fs::read_to_string("/run/systemd/container")
            .ok()
            .and_then(|c| classify_systemd_container(&c))
        {
            Some(sd)
        } else {
            std::fs::read_to_string("/proc/1/cgroup")
                .ok()
                .and_then(|cg| classify_cgroup_container(&cg))
        };

        // Avoid displaying redundant "WSL2 (WSL2)" if systemd/container also reports "wsl".
        let container = match (hypervisor, container) {
            (Some(vm), Some(ct)) if vm == ct => None,
            _ => container,
        };

        format_virtualization(hypervisor, container)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_classify_dmi_hypervisor() {
        assert_eq!(
            classify_dmi_hypervisor(&["QEMU", "Standard PC (Q35 + ICH9, 2009)"]),
            Some("KVM/QEMU")
        );
        assert_eq!(
            classify_dmi_hypervisor(&["VMware, Inc.", "VMware20,1"]),
            Some("VMware")
        );
        assert_eq!(
            classify_dmi_hypervisor(&["innotek GmbH", "VirtualBox"]),
            Some("VirtualBox")
        );
        assert_eq!(
            classify_dmi_hypervisor(&["Microsoft Corporation", "Virtual Machine"]),
            Some("Hyper-V")
        );
        assert_eq!(
            classify_dmi_hypervisor(&["Parallels Software International Inc.", "Parallels20,1"]),
            Some("Parallels")
        );
        // Must NOT false-positive on Surface laptops or Oracle/ASUS bare metal hardware.
        assert_eq!(
            classify_dmi_hypervisor(&["Microsoft Corporation", "Surface Laptop Studio 2"]),
            None
        );
        assert_eq!(
            classify_dmi_hypervisor(&["Oracle Corporation", "SPARC T8-1"]),
            None
        );
        assert_eq!(
            classify_dmi_hypervisor(&["ASUSTeK COMPUTER INC.", "ProArt PX13 HN7306WV"]),
            None
        );
        assert_eq!(classify_dmi_hypervisor(&["GA-Z97-AHV"]), None);
        assert_eq!(classify_dmi_hypervisor(&["Xenon Workstation"]), None);
        assert_eq!(classify_dmi_hypervisor(&["linux,kvm\0"]), Some("KVM/QEMU"));
        assert_eq!(classify_dmi_hypervisor(&["AHV"]), Some("Nutanix AHV"));
    }

    #[test]
    fn test_classify_wsl_osrelease() {
        assert_eq!(
            classify_wsl_osrelease("5.15.153.1-microsoft-standard-WSL2", true),
            Some("WSL2")
        );
        assert_eq!(
            classify_wsl_osrelease("4.4.0-19041-Microsoft", false),
            Some("WSL1")
        );
        assert_eq!(
            classify_wsl_osrelease("6.17.1-300.fc43.x86_64", false),
            None
        );
    }

    #[test]
    fn test_parse_containerenv_and_systemd() {
        assert_eq!(
            parse_containerenv(
                "engine=\"podman-5.2\"\nname=\"fedora-toolbox-41\"",
                true,
                false
            ),
            "Toolbox"
        );
        assert_eq!(
            parse_containerenv("engine=\"podman-5.2\"\nname=\"arch\"", false, true),
            "Distrobox"
        );
        assert_eq!(
            parse_containerenv("engine=\"podman-5.2\"\nname=\"app\"", false, false),
            "Podman"
        );
        assert_eq!(
            classify_systemd_container("systemd-nspawn\n"),
            Some("systemd-nspawn")
        );
        assert_eq!(classify_systemd_container("lxc-libvirt\n"), Some("LXC"));
        assert_eq!(classify_systemd_container(""), None);
    }

    #[test]
    fn test_classify_cgroup_container() {
        assert_eq!(
            classify_cgroup_container("0::/system.slice/docker-abc123.scope\n"),
            Some("Docker")
        );
        assert_eq!(
            classify_cgroup_container("0::/user.slice/user-1000.slice/libpod-deadbeef.scope\n"),
            Some("Podman")
        );
        assert_eq!(
            classify_cgroup_container("0::/user.slice/user-1000.slice/session-2.scope\n"),
            None
        );
    }

    #[test]
    fn test_classify_macos_hypervisor() {
        assert_eq!(classify_macos_hypervisor(Some(0), Some("Mac15,9")), None);
        assert_eq!(
            classify_macos_hypervisor(Some(1), Some("VirtualMac2,1")),
            Some("Apple Virtualization".to_string())
        );
        assert_eq!(
            classify_macos_hypervisor(Some(1), Some("VMware20,1")),
            Some("VMware".to_string())
        );
    }

    #[test]
    fn test_format_virtualization() {
        assert_eq!(format_virtualization(None, None), None);
        assert_eq!(
            format_virtualization(Some("KVM/QEMU"), None),
            Some("KVM/QEMU".to_string())
        );
        assert_eq!(
            format_virtualization(Some("KVM/QEMU"), Some("Podman")),
            Some("KVM/QEMU (Podman)".to_string())
        );
    }
}
