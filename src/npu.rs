// SPDX-FileCopyrightText: 2026 Ken Tobias
// SPDX-License-Identifier: GPL-3.0-or-later

//! Cross-platform Neural Processing Unit (NPU) detection.
//!
//! Reads Linux `/sys/class/accel/accel*` sysfs + udev metadata (`amdxdna`, `intel_vpu`/`ivpu`,
//! `qaic`, `habanalabs`, and Device Tree accelerators), macOS IOKit Apple Neural Engine
//! (`H11ANEIn` / `IODeviceTree:/arm-io/ane`), and Windows MCDM (`ComputeOnly`) NPUs via WDDM
//! `D3DKMT` (`gdi32.dll`) with SetupAPI `ComputeAccelerator` fallback, without spawning
//! external subprocesses.

#[cfg(any(target_os = "windows", test))]
use std::collections::HashSet;
#[cfg(any(target_os = "linux", target_os = "android", test))]
use std::fs;
#[cfg(any(target_os = "linux", target_os = "android", test))]
use std::path::Path;

/// Parsed metadata for a Linux `/sys/class/accel/accel*` device.
#[cfg(any(target_os = "linux", target_os = "android", test))]
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct LinuxAccelInfo {
    /// Kernel driver name from `DRIVER=` in `device/uevent`.
    pub driver: Option<String>,
    /// Lowercase 4-hex-digit PCI vendor ID (without `0x`).
    pub pci_vendor: Option<String>,
    /// Lowercase 4-hex-digit PCI device ID (without `0x`).
    pub pci_device: Option<String>,
    /// PCI slot address from `PCI_SLOT_NAME=` (e.g. `0000:c5:00.1`).
    pub pci_slot: Option<String>,
    /// Marketing / board string exposed by `device/vbnv` (e.g. `NPU Strix Halo`).
    pub vbnv: Option<String>,
    /// PCI database model string from `/run/udev/data/+pci:<slot>`.
    pub udev_model: Option<String>,
    /// Device Tree `OF_NAME=` property for SoC accelerators.
    pub of_name: Option<String>,
    /// Device Tree `OF_COMPATIBLE_0=` property for SoC accelerators.
    pub of_compatible: Option<String>,
}

#[cfg(any(target_os = "linux", target_os = "android", test))]
fn non_empty_trimmed(s: &str) -> Option<String> {
    let trimmed = s.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

#[cfg(any(target_os = "linux", target_os = "android", test))]
fn parse_hex_id(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let hex = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    (!hex.is_empty() && hex.len() <= 8 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| hex.to_ascii_lowercase())
}

/// Parses a Linux `/sys/class/accel/accel*/device/uevent` file into [`LinuxAccelInfo`].
#[cfg(any(target_os = "linux", target_os = "android", test))]
pub fn parse_linux_accel_uevent(content: &str) -> LinuxAccelInfo {
    let mut info = LinuxAccelInfo::default();
    for line in content.lines() {
        let Some((key, val)) = line.split_once('=') else {
            continue;
        };
        let Some(clean) = non_empty_trimmed(val) else {
            continue;
        };
        match key.trim() {
            "DRIVER" => info.driver = Some(clean),
            "PCI_SLOT_NAME" => info.pci_slot = Some(clean),
            "OF_NAME" => info.of_name = Some(clean),
            "OF_COMPATIBLE_0" => info.of_compatible = Some(clean),
            "PCI_ID" => {
                if let Some((vendor, device)) = clean.split_once(':') {
                    info.pci_vendor = parse_hex_id(vendor);
                    info.pci_device = parse_hex_id(device);
                }
            }
            _ => {}
        }
    }
    info
}

#[cfg(any(target_os = "linux", target_os = "android", test))]
fn linux_npu_vendor_prefix(vendor: Option<&str>) -> Option<&'static str> {
    match vendor? {
        "1022" => Some("AMD"),
        "8086" => Some("Intel"),
        "17cb" | "5143" => Some("Qualcomm"),
        "10de" => Some("NVIDIA"),
        "1da3" => Some("Habana"),
        _ => None,
    }
}

#[cfg(any(target_os = "linux", target_os = "android", test))]
fn prepend_vendor_if_missing(vendor: Option<&str>, model: &str) -> String {
    let trimmed = model.trim();
    match vendor {
        Some(v)
            if trimmed.len() >= v.len()
                && trimmed
                    .get(..v.len())
                    .is_some_and(|p| p.eq_ignore_ascii_case(v))
                && (trimmed.len() == v.len()
                    || !trimmed.as_bytes()[v.len()].is_ascii_alphanumeric()) =>
        {
            trimmed.to_string()
        }
        Some(v) => format!("{v} {trimmed}"),
        None => trimmed.to_string(),
    }
}

#[cfg(any(target_os = "linux", target_os = "android", test))]
fn linux_npu_pci_model(vendor: &str, device: &str) -> Option<&'static str> {
    match (vendor, device) {
        ("1022", "1502") => Some("AMD Ryzen AI NPU (Phoenix/Hawk Point)"),
        ("1022", "17f0") => Some("AMD NPU (Strix/Krackan/Strix Halo)"),
        ("8086", "7d1d") => Some("Intel AI Boost NPU (Meteor Lake)"),
        ("8086", "ad1d") => Some("Intel AI Boost NPU (Arrow Lake)"),
        ("8086", "643e") => Some("Intel AI Boost NPU (Lunar Lake)"),
        ("8086", "b03e") => Some("Intel AI Boost NPU (Panther Lake)"),
        _ => None,
    }
}

#[cfg(any(target_os = "linux", target_os = "android", test))]
fn format_linux_driver_fallback(driver: &str, vendor: Option<&str>) -> String {
    match driver {
        "amdxdna" => "AMD XDNA NPU".to_string(),
        "intel_vpu" | "ivpu" => "Intel AI Boost NPU".to_string(),
        "qaic" => "Qualcomm Cloud AI".to_string(),
        "habanalabs" => "Habana Gaudi".to_string(),
        other => prepend_vendor_if_missing(vendor, other),
    }
}

/// Formats a human-readable Linux NPU display name from parsed [`LinuxAccelInfo`].
///
/// Resolution order:
/// 1. Vendor-prefixed `device/vbnv` string (e.g., `AMD NPU Strix Halo`).
/// 2. Built-in PCI vendor:device table for known Ryzen AI / Intel AI Boost NPUs.
/// 3. Vendor-prefixed udev `ID_MODEL_FROM_DATABASE`.
/// 4. Device Tree `OF_COMPATIBLE_0` / `OF_NAME`.
/// 5. Driver name fallback (`amdxdna`, `intel_vpu`, `qaic`, `habanalabs`, or raw driver).
#[cfg(any(target_os = "linux", target_os = "android", test))]
pub fn format_linux_npu_name(info: &LinuxAccelInfo) -> Option<String> {
    let vendor_prefix = linux_npu_vendor_prefix(info.pci_vendor.as_deref());

    if let Some(vbnv) = info.vbnv.as_deref().and_then(non_empty_trimmed) {
        return Some(prepend_vendor_if_missing(vendor_prefix, &vbnv));
    }

    if let (Some(vendor), Some(device)) = (info.pci_vendor.as_deref(), info.pci_device.as_deref()) {
        if let Some(known) = linux_npu_pci_model(vendor, device) {
            return Some(known.to_string());
        }
    }

    if let Some(udev_model) = info.udev_model.as_deref().and_then(non_empty_trimmed) {
        return Some(prepend_vendor_if_missing(vendor_prefix, &udev_model));
    }

    if let Some(compat) = info.of_compatible.as_deref().and_then(non_empty_trimmed) {
        return Some(compat);
    }

    if let Some(of_name) = info.of_name.as_deref().and_then(non_empty_trimmed) {
        return Some(of_name);
    }

    info.driver
        .as_deref()
        .and_then(non_empty_trimmed)
        .map(|drv| format_linux_driver_fallback(&drv, vendor_prefix))
}

/// Formats the macOS Apple Neural Engine display string with an optional core count.
#[cfg(any(target_os = "macos", test))]
pub fn format_macos_ane(cores: Option<u64>) -> String {
    match cores.filter(|&n| n > 0) {
        Some(n) => format!("Apple Neural Engine ({n} cores)"),
        None => "Apple Neural Engine".to_string(),
    }
}

#[cfg(any(target_os = "windows", test))]
fn push_unique(out: &mut Vec<String>, seen: &mut HashSet<String>, value: String) {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return;
    }
    let candidate = trimmed.to_string();
    if seen.insert(candidate.clone()) {
        out.push(candidate);
    }
}

/// Filters, trims, and deduplicates raw Windows `ComputeAccelerator` device names.
#[cfg(any(target_os = "windows", test))]
pub fn filter_windows_npu_names(raw: Vec<String>) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for name in raw {
        push_unique(&mut out, &mut seen, name);
    }
    out
}

/// Enumerates and formats Linux accel devices inside `accel_dir` using `udev_dir` for PCI hints.
#[cfg(any(target_os = "linux", target_os = "android", test))]
pub fn detect_linux_npus_in(accel_dir: &Path, udev_dir: &Path) -> Vec<String> {
    let Ok(entries) = fs::read_dir(accel_dir) else {
        return Vec::new();
    };

    let mut nodes: Vec<(u32, String, std::path::PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(suffix) = name.strip_prefix("accel") else {
            continue;
        };
        let Ok(index) = suffix.parse::<u32>() else {
            continue;
        };
        nodes.push((index, name, entry.path()));
    }
    nodes.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    let mut out = Vec::new();
    for (_, _, node_path) in nodes {
        let dev_dir = node_path.join("device");
        let uevent = fs::read_to_string(dev_dir.join("uevent")).unwrap_or_default();
        let mut info = parse_linux_accel_uevent(&uevent);

        if info.pci_vendor.is_none() {
            if let Ok(vendor_raw) = fs::read_to_string(dev_dir.join("vendor")) {
                info.pci_vendor = parse_hex_id(&vendor_raw);
            }
        }
        if info.pci_device.is_none() {
            if let Ok(device_raw) = fs::read_to_string(dev_dir.join("device")) {
                info.pci_device = parse_hex_id(&device_raw);
            }
        }
        if info.vbnv.is_none() {
            if let Ok(vbnv_raw) = fs::read_to_string(dev_dir.join("vbnv")) {
                info.vbnv = non_empty_trimmed(&vbnv_raw);
            }
        }
        if info.udev_model.is_none() {
            if let Some(slot) = info.pci_slot.as_deref() {
                if let Ok(udev_raw) = fs::read_to_string(udev_dir.join(format!("+pci:{slot}"))) {
                    info.udev_model = crate::gpu::parse_udev_pci_model(&udev_raw);
                }
            }
        }

        if let Some(formatted) = format_linux_npu_name(&info) {
            let trimmed = formatted.trim();
            if !trimmed.is_empty() {
                out.push(trimmed.to_string());
            }
        }
    }
    out
}

/// Detects Neural Processing Units (NPUs) on the current host.
///
/// Returns an empty vector when no NPU is exposed by the OS.
pub fn detect_npus() -> Vec<String> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        detect_linux_npus_in(Path::new("/sys/class/accel"), Path::new("/run/udev/data"))
    }
    #[cfg(target_os = "macos")]
    {
        crate::macos_ffi::get_macos_ane()
            .map(format_macos_ane)
            .into_iter()
            .collect()
    }
    #[cfg(target_os = "windows")]
    {
        let d3d = crate::win_d3dkmt::detect_static_npus();
        if !d3d.is_empty() {
            return d3d;
        }
        filter_windows_npu_names(crate::win_setupapi::present_device_names(
            &crate::win_setupapi::GUID_DEVCLASS_COMPUTEACCELERATOR,
        ))
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "windows"
    )))]
    {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const AMD_STRIX_HALO_UEVENT: &str = "\
DRIVER=amdxdna
PCI_CLASS=118000
PCI_ID=1022:17F0
PCI_SUBSYS_ID=1043:20CF
PCI_SLOT_NAME=0000:c5:00.1
MODALIAS=pci:v00001022d000017F0sv00001043sd000020CFbc11sc80i00
";

    const AMD_STRIX_HALO_UDEV: &str = "\
E:PCI_CLASS=118000
E:ID_VENDOR_FROM_DATABASE=Advanced Micro Devices, Inc. [AMD]
E:ID_MODEL_FROM_DATABASE=Strix/Krackan/Strix Halo Neural Processing Unit
";

    #[test]
    fn parses_captured_amd_xdna_fixture_and_avoids_duplicate_vendor() {
        let mut info = parse_linux_accel_uevent(AMD_STRIX_HALO_UEVENT);
        assert_eq!(info.driver.as_deref(), Some("amdxdna"));
        assert_eq!(info.pci_vendor.as_deref(), Some("1022"));
        assert_eq!(info.pci_device.as_deref(), Some("17f0"));
        assert_eq!(info.pci_slot.as_deref(), Some("0000:c5:00.1"));

        info.vbnv = Some("NPU Strix Halo".to_string());
        info.udev_model = crate::gpu::parse_udev_pci_model(AMD_STRIX_HALO_UDEV);
        assert_eq!(
            format_linux_npu_name(&info).as_deref(),
            Some("AMD NPU Strix Halo")
        );

        // Existing vendor prefix must not be doubled.
        info.vbnv = Some("AMD Ryzen AI NPU".to_string());
        assert_eq!(
            format_linux_npu_name(&info).as_deref(),
            Some("AMD Ryzen AI NPU")
        );
    }

    #[test]
    fn falls_back_through_pci_table_udev_dt_and_driver() {
        // Known AMD PCI ID without vbnv hits built-in table.
        let amd_pci = parse_linux_accel_uevent(AMD_STRIX_HALO_UEVENT);
        assert_eq!(
            format_linux_npu_name(&amd_pci).as_deref(),
            Some("AMD NPU (Strix/Krackan/Strix Halo)")
        );

        // Known Intel Lunar Lake PCI ID.
        let intel = parse_linux_accel_uevent("DRIVER=intel_vpu\nPCI_ID=8086:643E\n");
        assert_eq!(
            format_linux_npu_name(&intel).as_deref(),
            Some("Intel AI Boost NPU (Lunar Lake)")
        );

        // Unknown PCI ID uses udev model with vendor prefix.
        let mut custom_pci = parse_linux_accel_uevent("DRIVER=amdxdna\nPCI_ID=1022:9999\n");
        custom_pci.udev_model = Some("Future XDNA NPU".to_string());
        assert_eq!(
            format_linux_npu_name(&custom_pci).as_deref(),
            Some("AMD Future XDNA NPU")
        );

        // Device Tree SoC accelerator.
        let dt = parse_linux_accel_uevent("OF_NAME=npu\nOF_COMPATIBLE_0=rockchip,rk3588-rknpu\n");
        assert_eq!(
            format_linux_npu_name(&dt).as_deref(),
            Some("rockchip,rk3588-rknpu")
        );

        // Driver-only fallback.
        let drv = parse_linux_accel_uevent("DRIVER=ivpu\n");
        assert_eq!(
            format_linux_npu_name(&drv).as_deref(),
            Some("Intel AI Boost NPU")
        );
        assert_eq!(format_linux_npu_name(&LinuxAccelInfo::default()), None);
    }

    #[test]
    fn detects_linux_npus_from_sysfs_tree_in_numeric_order() {
        let root = std::env::temp_dir().join(format!("retch_test_npu_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let accel = root.join("accel");
        let udev = root.join("udev");

        fs::create_dir_all(accel.join("accel12/device")).unwrap();
        fs::create_dir_all(accel.join("accel11/device")).unwrap();
        fs::create_dir_all(accel.join("accel10/device")).unwrap();
        fs::create_dir_all(accel.join("accel2/device")).unwrap();
        fs::create_dir_all(accel.join("ignored/device")).unwrap();
        fs::create_dir_all(&udev).unwrap();

        fs::write(accel.join("accel2/device/uevent"), AMD_STRIX_HALO_UEVENT).unwrap();
        fs::write(accel.join("accel2/device/vbnv"), "NPU Strix Halo\n").unwrap();

        // Second device uses vendor/device files without PCI_ID in uevent (no colon filenames
        // so this test runs cleanly on Windows NTFS as well).
        fs::write(accel.join("accel10/device/uevent"), "DRIVER=intel_vpu\n").unwrap();
        fs::write(accel.join("accel10/device/vendor"), "0x8086\n").unwrap();
        fs::write(accel.join("accel10/device/device"), "0x643e\n").unwrap();

        // Two distinct physical cards resolving to the same driver string must both be reported.
        fs::write(accel.join("accel11/device/uevent"), "DRIVER=habanalabs\n").unwrap();
        fs::write(accel.join("accel12/device/uevent"), "DRIVER=habanalabs\n").unwrap();

        let npus = detect_linux_npus_in(&accel, &udev);
        let _ = fs::remove_dir_all(&root);

        assert_eq!(
            npus,
            vec![
                "AMD NPU Strix Halo".to_string(),
                "Intel AI Boost NPU (Lunar Lake)".to_string(),
                "Habana Gaudi".to_string(),
                "Habana Gaudi".to_string(),
            ]
        );
    }

    #[cfg(unix)]
    #[test]
    fn detects_linux_npus_udev_fallback_from_pci_slot() {
        let root = std::env::temp_dir().join(format!("retch_test_npu_udev_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let accel = root.join("accel");
        let udev = root.join("udev");

        fs::create_dir_all(accel.join("accel0/device")).unwrap();
        fs::create_dir_all(&udev).unwrap();
        fs::write(
            accel.join("accel0/device/uevent"),
            "DRIVER=intel_vpu\nPCI_SLOT_NAME=0000:00:0b.0\n",
        )
        .unwrap();
        fs::write(accel.join("accel0/device/vendor"), "0x8086\n").unwrap();
        fs::write(accel.join("accel0/device/device"), "0xabcd\n").unwrap();
        fs::write(
            udev.join("+pci:0000:00:0b.0"),
            "E:ID_MODEL_FROM_DATABASE=NextGen VPU\n",
        )
        .unwrap();

        let npus = detect_linux_npus_in(&accel, &udev);
        let _ = fs::remove_dir_all(&root);
        assert_eq!(npus, vec!["Intel NextGen VPU".to_string()]);
    }

    #[test]
    fn formats_macos_ane_and_filters_windows_names() {
        assert_eq!(format_macos_ane(Some(16)), "Apple Neural Engine (16 cores)");
        assert_eq!(format_macos_ane(Some(0)), "Apple Neural Engine");
        assert_eq!(format_macos_ane(None), "Apple Neural Engine");

        assert_eq!(
            filter_windows_npu_names(vec![
                "  Intel(R) AI Boost  ".to_string(),
                "".to_string(),
                "Intel(R) AI Boost".to_string(),
                "Qualcomm Hexagon NPU".to_string(),
            ]),
            vec![
                "Intel(R) AI Boost".to_string(),
                "Qualcomm Hexagon NPU".to_string(),
            ]
        );
    }
}
