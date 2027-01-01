// SPDX-FileCopyrightText: 2026 Ken Tobias
// SPDX-License-Identifier: GPL-3.0-or-later

//! Non-CPU hardware, OS identity, boot manager, sensor, brightness, and environment helpers.

use super::TempUnit;
use sysinfo::Components;

/// Returns `true` for factory calibration pseudo-sensors that should be excluded from thermal
/// output (for example Apple Silicon's `PMU tcal`, which is a fixed calibration reference reading
/// ~20–28°C hotter than actual die temperatures).
pub(crate) fn is_ignored_sensor_label(label: &str) -> bool {
    label.trim().eq_ignore_ascii_case("pmu tcal")
}

/// Display lines for every sensor that reported a positive temperature.
pub(super) fn temp_lines(components: &Components, unit: TempUnit) -> Vec<String> {
    components
        .iter()
        .filter_map(|c| {
            if is_ignored_sensor_label(c.label()) {
                return None;
            }
            c.temperature().and_then(|t| {
                (t > 0.0).then(|| format!("{}: {}", c.label(), unit.format_celsius(t)))
            })
        })
        .collect()
}

/// CPU and core readings first; other sensors keep their relative order after them.
pub(super) fn sort_temps_cpu_first(temps: &mut [String]) {
    temps.sort_by_key(|a| std::cmp::Reverse(is_cpu_temp(a)));
}

pub(super) fn is_cpu_temp(line: &str) -> bool {
    let lower = line.to_lowercase();
    lower.contains("cpu") || lower.contains("core")
}

/// Whether to call `System::load_average()` at all.
///
/// Two reasons to skip it, and the second is Windows-only:
///
/// 1. It was ungated, so a run that never displays `Load` still paid for it — `load` is
///    `min_mode: Standard` in `retch-cli`'s field table, so `--short` and any narrow
///    `--fields` selection excludes it.
/// 2. On Windows the answer is always `0.0, 0.0, 0.0`. sysinfo has no native
///    load-average source there, so it synthesises one: `init_load_avg()` opens a PDH
///    query on `\System\Cpu Queue Length` and registers a callback that decays a
///    process-local static, with `SAMPLING_INTERVAL = 5` **seconds** between samples.
///    The static starts at zero and retch exits long before the first callback fires,
///    so the caller's `avg.one > 0.0` guard has never once been true on Windows — while
///    the PDH setup itself measured ~183–194 ms. That is why NOTES §6a lists `load`
///    under "deliberately not implemented on Windows"; this makes the code agree.
pub(super) fn should_probe_load(want_load: bool) -> bool {
    want_load && !cfg!(target_os = "windows")
}

/// Whether `sys` must be built with the process list.
///
/// `procs` counts processes, and `shell` and `terminal` depend on the list just as much:
/// both identify the running program by walking the process tree up from retch's own
/// pid, and `sys.process(pid)` finds nothing in a list that was never loaded. Keyed on
/// `procs`/`audio` alone, that walk only worked when one of those happened to be selected
/// as well, so `--fields shell` on its own fell through to guessing from the environment
/// — on Windows under PowerShell 7 it reported `powershell 5.1`, the shell `PSModulePath`
/// implies, instead of the `pwsh` running it.
///
/// **`audio` is not a consumer.** It used to be listed, but only the Linux arm ever read
/// the table, and that moved to `/proc` in v0.19.1; macOS and Windows never read it. The
/// default mode selects `audio` and none of the other three, so on macOS it loaded the
/// table for nothing: 6.6–11.8 ms of `sys-init` on macOS arm64, with `audio` waiting behind it.
///
/// **Never on Linux or macOS**: on Linux `procs`, `shell`, and `terminal` read `/proc`
/// directly through `crate::proc_tree`, and on macOS `procs`, `shell`, `terminal`, and `wm`
/// query `libproc` (`proc_listallpids`, `PROC_PIDTBSDINFO`, `proc_pidpath`) directly through
/// `crate::macos_ffi` — avoiding `sysinfo`'s full-table walk (`KERN_PROCARGS2` on every PID
/// on macOS, or per-thread `/proc` walks on Linux) when none of them needs more than a count,
/// an ancestor chain, or a BSD process name check.
///
/// Takes the same field predicate `collect` uses, so the tests can hand it a real field
/// selection (the default mode's, or `audio` alone) rather than pre-digested booleans.
pub(super) fn needs_process_list(should_collect: impl Fn(&str) -> bool) -> bool {
    !cfg!(any(target_os = "linux", target_os = "macos"))
        && (should_collect("procs")
            || should_collect("shell")
            || should_collect("terminal")
            || should_collect("terminal-font")
            || should_collect("terminal font")
            || should_collect("terminal_font")
            || should_collect("terminal-theme")
            || should_collect("terminal theme")
            || should_collect("terminal_theme"))
}

/// Whether `collect` must resolve the default-route `active_interface`.
///
/// `net-io` relies on `active_interface` just as much as `net` does:
/// [`crate::io::select_net_rates`] keeps the default-route interface displayed even when
/// idle (`0 B/s`), and only falls back to interfaces that moved bytes during the window
/// when `active_interface` is `None`. Keying resolution on `want_net` alone meant bare
/// `--watch` (which collects `net-io` without `net`) and standalone `--fields net-io`
/// always passed `None`, causing `Net IO:` lines to appear and vanish across ticks.
pub(super) fn needs_active_interface(want_net: bool, want_net_io: bool) -> bool {
    want_net || want_net_io
}

pub(super) fn detect_wm_for_collect(want_wm: bool) -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        crate::wm::detect_wm().map(|base| {
            if want_wm {
                crate::wm::enrich_macos_wm_native(base)
            } else {
                base
            }
        })
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = want_wm;
        crate::wm::detect_wm()
    }
}

/// Resolve the active login user name from platform-appropriate environment variables.
///
/// Empty or whitespace-only values are ignored so blank variables never emit an empty `User`
/// field. Windows prefers `%USERNAME%` (falling back to `$USER`), while Unix prefers `$USER`
/// (falling back to `$LOGNAME`).
pub(super) fn resolve_current_user(
    user: Option<&str>,
    logname: Option<&str>,
    username: Option<&str>,
    is_windows: bool,
) -> Option<String> {
    let pick = |candidates: &[Option<&str>]| -> Option<String> {
        candidates
            .iter()
            .flatten()
            .map(|s| s.trim())
            .find(|s| !s.is_empty())
            .map(ToString::to_string)
    };
    if is_windows {
        pick(&[username, user])
    } else {
        pick(&[user, logname])
    }
}

/// Formats battery state, time remaining, health, and hardware identity from [`crate::battery`].
pub(super) fn format_battery_info() -> Option<String> {
    crate::battery::get_battery_info().map(|bat| {
        let pct = bat.percentage;
        let state = match bat.state {
            crate::battery::BatteryState::Charging => "charging",
            crate::battery::BatteryState::Discharging => "discharging",
            crate::battery::BatteryState::Full => "full",
            crate::battery::BatteryState::NotCharging => "not charging",
            _ => "not charging",
        };
        let vendor = bat.vendor;
        let model = bat.model;

        let time_str = match bat.state {
            crate::battery::BatteryState::Charging => bat.time_remaining.map(|d| {
                let total_mins = d.as_secs() / 60;
                let hours = total_mins / 60;
                let mins = total_mins % 60;
                if hours >= 24 {
                    let days = hours / 24;
                    let rem_hours = hours % 24;
                    format!("{}d {}h until full", days, rem_hours)
                } else if hours > 0 {
                    format!("{}h {}m until full", hours, mins)
                } else {
                    format!("{}m until full", mins)
                }
            }),
            crate::battery::BatteryState::Discharging => bat.time_remaining.map(|d| {
                let total_mins = d.as_secs() / 60;
                let hours = total_mins / 60;
                let mins = total_mins % 60;
                if hours >= 24 {
                    let days = hours / 24;
                    let rem_hours = hours % 24;
                    format!("{}d {}h remaining", days, rem_hours)
                } else if hours > 0 {
                    format!("{}h {}m remaining", hours, mins)
                } else {
                    format!("{}m remaining", mins)
                }
            }),
            _ => None,
        };

        let mut parts = vec![state.to_string()];
        if let Some(t) = time_str {
            parts.insert(0, t);
        }
        if let Some(health) = bat.health {
            if health < 99.0 {
                parts.push(format!("{:.0}% health", health));
            }
        }

        let base = format!("{:.0}% ({})", pct, parts.join(", "));

        match (vendor, model) {
            (Some(v), Some(m)) => format!("{} [{} {}]", base, v, m),
            (Some(v), None) => format!("{} [{}]", base, v),
            _ => base,
        }
    })
}

#[cfg(not(target_os = "linux"))]
pub(super) fn detect_desktop_from_proc() -> Option<String> {
    None
}

#[cfg(target_os = "linux")]
pub(super) fn detect_desktop_from_proc() -> Option<String> {
    const DE_PROCS: &[(&str, &str)] = &[
        ("gnome-shell", "GNOME"),
        ("plasmashell", "KDE Plasma"),
        ("xfce4-session", "XFCE"),
        ("mate-session", "MATE"),
        ("cinnamon", "Cinnamon"),
        ("budgie-daemon", "Budgie"),
        ("budgie-panel", "Budgie"),
        ("lxsession", "LXDE"),
        ("lxqt-session", "LXQt"),
        ("deepin-session", "Deepin"),
        ("dde-session-daemon", "Deepin"),
        ("gala", "Pantheon"),
        ("enlightenment", "Enlightenment"),
        ("cosmic-comp", "COSMIC"),
        ("umbriel", "Umbriel"),
    ];
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return None;
    };
    for entry in entries.filter_map(|e| e.ok()) {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let Ok(comm) = std::fs::read_to_string(path.join("comm")) else {
            continue;
        };
        let comm = comm.trim().to_lowercase();
        for (proc_name, de_name) in DE_PROCS {
            if comm == *proc_name || comm.starts_with(proc_name) {
                return Some(de_name.to_string());
            }
        }
    }
    None
}

pub(super) fn normalize_desktop_name(raw: &str) -> String {
    let s = raw.trim();
    // Canonical casing for well-known desktop environments
    match s.to_lowercase().as_str() {
        "gnome" => "GNOME".to_string(),
        "kde" | "kde plasma" | "plasma" => "KDE Plasma".to_string(),
        "xfce" => "XFCE".to_string(),
        "lxde" => "LXDE".to_string(),
        "lxqt" => "LXQt".to_string(),
        "mate" => "MATE".to_string(),
        "cinnamon" => "Cinnamon".to_string(),
        "budgie" => "Budgie".to_string(),
        "deepin" => "Deepin".to_string(),
        "pantheon" => "Pantheon".to_string(),
        "unity" => "Unity".to_string(),
        "cosmic" => "COSMIC".to_string(),
        "enlightenment" | "e" => "Enlightenment".to_string(),
        _ => {
            // Title-case if it's all lowercase; otherwise preserve as-is
            if s.chars().all(|c| c.is_lowercase() || !c.is_alphabetic()) {
                let mut chars = s.chars();
                match chars.next() {
                    None => String::new(),
                    Some(c) => c.to_uppercase().collect::<String>() + chars.as_str(),
                }
            } else {
                s.to_string()
            }
        }
    }
}

/// Parse `PRETTY_NAME` from an `/etc/os-release` payload and wrap it as `"Linux (<PRETTY_NAME>)"`
/// so edition/variant suffixes (e.g. `"Fedora Linux 44 (Workstation Edition)"`) are preserved.
#[cfg(any(target_os = "linux", test))]
pub(super) fn parse_os_release_pretty_name(content: &str) -> Option<String> {
    for line in content.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("PRETTY_NAME=") {
            let val = rest.trim().trim_matches('"').trim_matches('\'').trim();
            if !val.is_empty() {
                return Some(format!("Linux ({val})"));
            }
        }
    }
    None
}

#[cfg(target_os = "linux")]
pub(super) fn detect_linux_os() -> Option<String> {
    std::fs::read_to_string("/etc/os-release")
        .or_else(|_| std::fs::read_to_string("/usr/lib/os-release"))
        .ok()
        .and_then(|s| parse_os_release_pretty_name(&s))
}

/// Extract a systemd version string from a list of library filenames in `/usr/lib*/systemd`
/// (e.g. `"libsystemd-shared-259.10-1.fc44.so"` -> `"259.10-1.fc44"`).
#[cfg(any(target_os = "linux", test))]
pub(super) fn parse_systemd_shared_lib_version(filenames: &[&str]) -> Option<String> {
    for name in filenames {
        if let Some(rest) = name.strip_prefix("libsystemd-shared-") {
            let ver = rest.split(".so").next().unwrap_or("").trim();
            if !ver.is_empty() {
                return Some(ver.to_string());
            }
        }
    }
    None
}

#[cfg(target_os = "linux")]
pub(super) fn detect_systemd_version() -> Option<String> {
    const SYSTEMD_LIB_DIRS: &[&str] = &[
        "/usr/lib64/systemd",
        "/usr/lib/systemd",
        "/lib64/systemd",
        "/lib/systemd",
        "/usr/lib/x86_64-linux-gnu/systemd",
        "/usr/lib/aarch64-linux-gnu/systemd",
    ];
    for dir in SYSTEMD_LIB_DIRS {
        if let Ok(entries) = std::fs::read_dir(dir) {
            let names: Vec<String> = entries
                .flatten()
                .filter_map(|e| e.file_name().into_string().ok())
                .collect();
            let refs: Vec<&str> = names.iter().map(String::as_str).collect();
            if let Some(ver) = parse_systemd_shared_lib_version(&refs) {
                return Some(ver);
            }
        }
    }
    None
}

/// Return `true` when `name` is a recognised init daemon rather than a PID-namespace
/// wrapper binary (such as `bwrap` or `exe` inside a sandbox).
#[cfg(any(target_os = "linux", test))]
pub(super) fn is_known_init_daemon(name: &str) -> bool {
    matches!(
        name,
        "systemd"
            | "init"
            | "openrc-init"
            | "runit"
            | "runit-init"
            | "s6-svscan"
            | "dinit"
            | "shepherd"
            | "tini"
            | "dumb-init"
    )
}

pub(super) fn detect_init_system() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        let comm = std::fs::read_to_string("/proc/1/comm")
            .map(|s| s.trim().to_string())
            .ok()
            .filter(|s| !s.is_empty())
            .or_else(|| {
                std::fs::read_link("/proc/1/exe").ok().and_then(|p| {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .map(|s| s.to_string())
                })
            });

        // Inside a PID-namespaced sandbox (e.g. bwrap), PID 1's comm/exe may be `exe` or
        // `bwrap` rather than the host's init system. Fall back to `/sbin/init`'s symlink
        // target when PID 1 is not a recognised init daemon.
        let init_name = match comm {
            Some(ref name) if is_known_init_daemon(name) => Some(name.clone()),
            other => std::fs::read_link("/sbin/init")
                .or_else(|_| std::fs::read_link("/usr/sbin/init"))
                .ok()
                .and_then(|p| {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .map(|s| s.to_string())
                })
                .filter(|name| is_known_init_daemon(name))
                .or(other),
        }?;

        if init_name == "systemd" {
            if let Some(ver) = detect_systemd_version() {
                return Some(format!("systemd {ver}"));
            }
        }
        Some(init_name)
    }
    #[cfg(target_os = "macos")]
    {
        let ver = std::fs::read("/sbin/launchd")
            .ok()
            .and_then(|bytes| parse_embedded_launchd_version(&bytes));
        Some(match ver {
            Some(v) => format!("launchd {v}"),
            None => "launchd".to_string(),
        })
    }
    #[cfg(target_os = "windows")]
    {
        Some("SCM".to_string())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        None
    }
}

/// Map an SMBIOS / DMI enclosure `chassis_type` code to its human-readable label.
#[cfg(any(target_os = "linux", test))]
pub(super) fn dmi_chassis_label(chassis_type: u32) -> Option<&'static str> {
    match chassis_type {
        3 => Some("Desktop"),
        4 => Some("Low-Profile Desktop"),
        6 => Some("Mini Tower"),
        7 => Some("Tower"),
        8 | 9 | 10 | 14 => Some("Laptop"),
        11 => Some("Handheld"),
        13 => Some("All-in-One"),
        17 => Some("Main Server"),
        23 => Some("Rack Server"),
        28 => Some("Blade"),
        30 => Some("Tablet"),
        31 => Some("Convertible"),
        32 => Some("Detachable"),
        35 => Some("Mini PC"),
        36 => Some("Stick PC"),
        _ => None,
    }
}

pub(super) fn detect_chassis() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        let raw = std::fs::read_to_string("/sys/class/dmi/id/chassis_type").ok()?;
        let n: u32 = raw.trim().parse().ok()?;
        dmi_chassis_label(n).map(str::to_string)
    }
    #[cfg(target_os = "macos")]
    {
        let info = crate::macos_ffi::get_macos_platform_info();
        classify_macos_chassis(
            info.product_name.as_deref(),
            None,
            info.model.as_deref(),
            info.builtin_battery,
        )
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        None
    }
}

/// Decode a NUL-terminated UTF-16LE string from a Linux efivars payload (4-byte EFI variable
/// attribute header followed by UTF-16LE code units), such as `LoaderInfo`.
#[cfg(any(target_os = "linux", test))]
pub(super) fn parse_efi_utf16le_var(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 6 {
        return None;
    }
    let body = &bytes[4..];
    let units: Vec<u16> = body
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_le_bytes(c))
        .take_while(|&u| u != 0)
        .collect();
    let s = String::from_utf16_lossy(&units);
    let cleaned: String = s.chars().filter(|c| !c.is_control()).collect();
    let trimmed = cleaned.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

/// Parse an `EFI_LOAD_OPTION` efivar payload (`BootXXXX-8be4df61-...`) into
/// `(description, optional_media_file_path)`.
#[cfg(any(target_os = "linux", test))]
pub(super) fn parse_efi_boot_option(bytes: &[u8]) -> Option<(String, Option<String>)> {
    // 4-byte efivar attributes + 4-byte Attributes + 2-byte FilePathListLength = 10 bytes min
    if bytes.len() < 12 {
        return None;
    }
    let fp_list_len = u16::from_le_bytes([bytes[8], bytes[9]]) as usize;
    let mut pos = 10usize;
    let mut desc_units = Vec::new();
    while pos + 2 <= bytes.len() {
        let u = u16::from_le_bytes([bytes[pos], bytes[pos + 1]]);
        pos += 2;
        if u == 0 {
            break;
        }
        desc_units.push(u);
    }
    let desc: String = String::from_utf16_lossy(&desc_units)
        .chars()
        .filter(|c| !c.is_control())
        .collect();
    let desc = desc.trim().to_string();
    if desc.is_empty() {
        return None;
    }

    let fp_end = (pos + fp_list_len).min(bytes.len());
    let mut file_path: Option<String> = None;
    let mut cur = pos;
    while cur + 4 <= fp_end {
        let dev_type = bytes[cur];
        let sub_type = bytes[cur + 1];
        let node_len = u16::from_le_bytes([bytes[cur + 2], bytes[cur + 3]]) as usize;
        if node_len < 4 || cur + node_len > fp_end {
            break;
        }
        // Media Device Path (4), File Path Media Device Path (4)
        if dev_type == 4 && sub_type == 4 && node_len > 4 {
            let units: Vec<u16> = bytes[cur + 4..cur + node_len]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&c| u16::from_le_bytes(c))
                .take_while(|&u| u != 0)
                .collect();
            let p: String = String::from_utf16_lossy(&units)
                .chars()
                .filter(|c| !c.is_control())
                .collect();
            let p = p.trim();
            if !p.is_empty() {
                file_path = Some(p.to_string());
                break;
            }
        }
        if dev_type == 0x7f {
            break;
        }
        cur += node_len;
    }

    Some((desc, file_path))
}

/// Format a Linux UEFI boot manager string from `LoaderInfo` and/or `BootCurrent` (`BootXXXX`).
#[cfg(any(target_os = "linux", test))]
pub(super) fn format_efi_bootmgr(
    loader_info: Option<&str>,
    boot_option: Option<(&str, Option<&str>)>,
) -> Option<String> {
    let entry_str = boot_option.map(|(desc, path)| match path {
        Some(p) => format!("{desc} - {p}"),
        None => desc.to_string(),
    });
    match (loader_info, entry_str) {
        (Some(loader), Some(entry)) => Some(format!("{loader} ({entry})")),
        (Some(loader), None) => Some(loader.to_string()),
        (None, Some(entry)) => Some(entry),
        (None, None) => None,
    }
}

#[cfg(target_os = "linux")]
pub(super) fn detect_efi_bootmgr() -> Option<String> {
    use std::path::Path;
    let efivars = Path::new("/sys/firmware/efi/efivars");
    if !efivars.is_dir() {
        return None;
    }
    let loader_info =
        std::fs::read(efivars.join("LoaderInfo-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f"))
            .ok()
            .and_then(|b| parse_efi_utf16le_var(&b));

    let boot_option =
        std::fs::read(efivars.join("BootCurrent-8be4df61-93ca-11d2-aa0d-00e098032b8c"))
            .ok()
            .filter(|b| b.len() >= 6)
            .map(|b| u16::from_le_bytes([b[4], b[5]]))
            .and_then(|num| {
                let name = format!("Boot{num:04X}-8be4df61-93ca-11d2-aa0d-00e098032b8c");
                std::fs::read(efivars.join(name)).ok()
            })
            .and_then(|b| parse_efi_boot_option(&b));

    format_efi_bootmgr(
        loader_info.as_deref(),
        boot_option
            .as_ref()
            .map(|(d, p)| (d.as_str(), p.as_deref())),
    )
}

pub(super) fn detect_bootmgr() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        use std::path::Path;
        if let Some(efi) = detect_efi_bootmgr() {
            return Some(efi);
        }
        let is_uefi = Path::new("/sys/firmware/efi").exists();
        if Path::new("/boot/grub2/grub.cfg").exists() || Path::new("/boot/grub2").exists() {
            return Some("GRUB 2".to_string());
        }
        if Path::new("/boot/grub/grub.cfg").exists() || Path::new("/boot/grub").exists() {
            return Some("GRUB".to_string());
        }
        if Path::new("/boot/loader/loader.conf").exists()
            || Path::new("/efi/loader/loader.conf").exists()
        {
            return Some("systemd-boot".to_string());
        }
        if is_uefi {
            Some("UEFI".to_string())
        } else {
            Some("BIOS".to_string())
        }
    }
    #[cfg(target_os = "macos")]
    {
        Some(crate::macos_ffi::get_macos_bootmgr())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        None
    }
}

/// Detects the active display/login manager (GDM, SDDM, LightDM, …).
///
/// Linux only. Resolves the `display-manager.service` systemd alias symlink
/// (`/etc/systemd/system/display-manager.service` → e.g. `…/gdm.service`) and prettifies
/// the unit name via [`login_manager_from_unit`]. This is the cheapest reliable signal on
/// any systemd system (no subprocess, single `read_link`); non-systemd setups return `None`.
pub(super) fn detect_login_manager() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        let target = std::fs::read_link("/etc/systemd/system/display-manager.service").ok()?;
        let unit = target.file_name().and_then(|n| n.to_str())?;
        login_manager_from_unit(unit)
    }
    #[cfg(target_os = "macos")]
    {
        // macOS has exactly one login manager and always has: loginwindow. There is no
        // choice to detect, so the only informative part is its version, which is what
        // fastfetch reports too ("Login Window 9.0").
        let plist = std::fs::read_to_string(LOGINWINDOW_PLIST).ok()?;
        Some(format_login_window(parse_plist_string(
            &plist,
            "CFBundleShortVersionString",
        )))
    }
    #[cfg(target_os = "windows")]
    {
        Some(format_windows_logon_ui(windows_logon_ui_version()))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        None
    }
}

/// Renders the Windows login manager (`LogonUI.exe`) with its product version when readable.
#[cfg(any(target_os = "windows", test))]
pub(super) fn format_windows_logon_ui(version: Option<String>) -> String {
    match version {
        Some(v) => format!("Logon User Interface {v}"),
        None => "Logon User Interface".to_string(),
    }
}

/// Reads the `VS_FIXEDFILEINFO` product version of `C:\Windows\System32\LogonUI.exe` via
/// `version.dll`.
#[cfg(target_os = "windows")]
pub(super) fn windows_logon_ui_version() -> Option<String> {
    use std::ffi::c_void;
    use std::ptr;

    #[repr(C)]
    struct VsFixedFileInfo {
        signature: u32,
        struc_version: u32,
        file_version_ms: u32,
        file_version_ls: u32,
        product_version_ms: u32,
        product_version_ls: u32,
        file_flags_mask: u32,
        file_flags: u32,
        file_os: u32,
        file_type: u32,
        file_subtype: u32,
        file_date_ms: u32,
        file_date_ls: u32,
    }

    #[link(name = "version")]
    extern "system" {
        fn GetFileVersionInfoSizeW(filename: *const u16, handle: *mut u32) -> u32;
        fn GetFileVersionInfoW(
            filename: *const u16,
            handle: u32,
            len: u32,
            data: *mut c_void,
        ) -> i32;
        fn VerQueryValueW(
            block: *const c_void,
            sub_block: *const u16,
            buffer: *mut *const c_void,
            len: *mut u32,
        ) -> i32;
    }

    let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    let path_str = format!(r"{sys_root}\System32\LogonUI.exe");
    let mut path_wide: Vec<u16> = path_str.encode_utf16().collect();
    path_wide.push(0);

    let mut dummy = 0u32;
    // SAFETY: `path_wide` is a null-terminated UTF-16 string and `dummy` is writable.
    let size = unsafe { GetFileVersionInfoSizeW(path_wide.as_ptr(), &mut dummy) };
    if size == 0 {
        return None;
    }
    let mut buf = vec![0u8; size as usize];
    // SAFETY: `buf` is allocated to `size` bytes as requested by `GetFileVersionInfoSizeW`.
    if unsafe { GetFileVersionInfoW(path_wide.as_ptr(), 0, size, buf.as_mut_ptr() as *mut c_void) }
        == 0
    {
        return None;
    }

    let root_block: [u16; 2] = [b'\\' as u16, 0];
    let mut ffi_ptr: *const c_void = ptr::null();
    let mut ffi_len = 0u32;
    // SAFETY: `buf` holds valid version info data; `root_block` is `L"\\"` requesting the
    // root `VS_FIXEDFILEINFO` struct.
    if unsafe {
        VerQueryValueW(
            buf.as_ptr() as *const c_void,
            root_block.as_ptr(),
            &mut ffi_ptr,
            &mut ffi_len,
        )
    } == 0
        || ffi_ptr.is_null()
        || (ffi_len as usize) < std::mem::size_of::<VsFixedFileInfo>()
    {
        return None;
    }

    // SAFETY: `ffi_ptr` points within `buf` to at least `sizeof(VsFixedFileInfo)` bytes.
    let info = unsafe { ptr::read_unaligned(ffi_ptr as *const VsFixedFileInfo) };
    if info.signature != 0xFEEF_04BD {
        return None;
    }
    let major = info.product_version_ms >> 16;
    let minor = info.product_version_ms & 0xFFFF;
    let build = info.product_version_ls >> 16;
    let rev = info.product_version_ls & 0xFFFF;
    Some(format!("{major}.{minor}.{build}.{rev}"))
}

/// Path to loginwindow's bundle metadata.
#[cfg(target_os = "macos")]
pub(super) const LOGINWINDOW_PLIST: &str =
    "/System/Library/CoreServices/loginwindow.app/Contents/Info.plist";

/// Extract a `<string>` value for `key` from an XML property list.
///
/// **Deliberately a small scanner rather than a plist dependency or a `defaults` call.**
/// This file is plain XML on macOS 26 (verified: it begins `<?xml ve`, not `bplist`), the
/// crate has a zero-subprocess policy for detection, and pulling in a plist parser to read
/// one string would be disproportionate. It is pure, so it is unit-tested against a
/// verbatim excerpt rather than the host's own file.
///
/// Returns `None` rather than guessing if the structure is not the expected
/// `<key>K</key><string>V</string>` pairing — a version is better omitted than invented.
#[cfg(any(target_os = "macos", test))]
pub(super) fn parse_plist_string(xml: &str, key: &str) -> Option<String> {
    let needle = format!("<key>{key}</key>");
    let rest = xml.split_once(&needle)?.1;
    let open = rest.find("<string>")?;
    // Guard against the key's value being a non-string type: if another <key> appears
    // before the next <string>, this key does not have a string value.
    if let Some(next_key) = rest.find("<key>") {
        if next_key < open {
            return None;
        }
    }
    let after = &rest[open + "<string>".len()..];
    let end = after.find("</string>")?;
    let value = after[..end].trim();
    (!value.is_empty()).then(|| value.to_string())
}

/// Render the macOS login manager, with its version when one could be read.
///
/// Pure and separate from the file read so the formatting is testable without `/System`.
#[cfg(any(target_os = "macos", test))]
pub(super) fn format_login_window(version: Option<String>) -> String {
    match version {
        Some(v) => format!("Login Window {v}"),
        None => "Login Window".to_string(),
    }
}

/// Pure helper: maps a systemd display-manager unit file name to a display name.
///
/// Strips a trailing `.service` and prettifies well-known managers; unknown managers are
/// Title-cased so new ones still render reasonably. Returns `None` for an empty stem.
/// Split out from [`detect_login_manager`] so it is unit-testable without touching `/etc`.
#[cfg(target_os = "linux")]
pub(super) fn login_manager_from_unit(unit: &str) -> Option<String> {
    let stem = unit.strip_suffix(".service").unwrap_or(unit).trim();
    if stem.is_empty() {
        return None;
    }
    let pretty = match stem.to_lowercase().as_str() {
        "gdm" | "gdm3" => "GDM",
        "sddm" => "SDDM",
        "lightdm" => "LightDM",
        "lxdm" => "LXDM",
        "xdm" => "XDM",
        "ly" => "Ly",
        "greetd" => "greetd",
        "slim" => "SLiM",
        "nodm" => "nodm",
        "entrance" => "Entrance",
        _ => {
            // Title-case the first letter, keep the rest as-is (e.g. "emptty" → "Emptty").
            let mut chars = stem.chars();
            return chars
                .next()
                .map(|c| c.to_uppercase().collect::<String>() + chars.as_str());
        }
    };
    Some(pretty.to_string())
}

/// Detects the current backlight brightness as a percentage.
///
/// Linux only. Reads `brightness` and `max_brightness` from the first
/// `/sys/class/backlight/*` device (preferring a vendor backlight over a raw ACPI one), and
/// formats via [`brightness_percent`]. Machines with no backlight (most desktops) return
/// `None`, so the field simply does not render.
pub(super) fn detect_brightness() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        use std::path::Path;
        // In laptop clamshell mode (lid closed while an external display is connected), the
        // built-in panel is inactive even though `/sys/class/backlight/*` continues to report
        // the last non-zero PWM duty cycle. Require `has_connected_external_drm_display()` to
        // match `detect_displays()`, so convertibles in tablet/tent mode do not drop the
        // built-in backlight when the internal panel is still the only connected display.
        if crate::display::is_laptop_lid_closed()
            && crate::display::has_connected_external_drm_display()
        {
            return None;
        }
        let dir = Path::new("/sys/class/backlight");
        if !dir.exists() {
            return None;
        }
        // Collect device dirs; prefer a vendor/GPU backlight (e.g. intel_backlight,
        // amdgpu_bl0) over a generic ACPI one (acpi_video0) when several are present.
        let mut devices: Vec<std::path::PathBuf> = std::fs::read_dir(dir)
            .ok()?
            .flatten()
            .map(|e| e.path())
            .collect();
        devices.sort_by_key(|p| {
            let name = p
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("")
                .to_lowercase();
            // Lower sort key = higher preference.
            if name.contains("acpi") || name.contains("video") {
                1
            } else {
                0
            }
        });
        for dev in devices {
            let cur = std::fs::read_to_string(dev.join("brightness"))
                .ok()
                .and_then(|s| s.trim().parse::<u64>().ok());
            let max = std::fs::read_to_string(dev.join("max_brightness"))
                .ok()
                .and_then(|s| s.trim().parse::<u64>().ok());
            if let (Some(cur), Some(max)) = (cur, max) {
                if let Some(pct) = brightness_percent(cur, max) {
                    return Some(pct);
                }
            }
        }
        None
    }
    #[cfg(target_os = "macos")]
    {
        crate::macos_ffi::get_macos_brightness()
    }
    #[cfg(target_os = "windows")]
    {
        let level = windows_lcd_brightness()?;
        brightness_percent(level as u64, 100)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        None
    }
}

/// Selects the active brightness percentage (`0..=100`) from `DISPLAY_BRIGHTNESS`
/// (`ucDisplayPolicy`: `1` = AC, `2` = DC).
#[cfg(any(target_os = "windows", test))]
pub(super) fn windows_display_brightness_level(policy: u8, ac: u8, dc: u8) -> u8 {
    if policy == 1 {
        ac
    } else {
        dc
    }
}

/// Queries the internal laptop display brightness (`0..=100`) on Windows via `\\.\LCD` and
/// `IOCTL_VIDEO_QUERY_DISPLAY_BRIGHTNESS`.
#[cfg(target_os = "windows")]
pub(super) fn windows_lcd_brightness() -> Option<u8> {
    use std::ffi::c_void;
    use std::ptr;

    #[repr(C)]
    struct DisplayBrightness {
        uc_display_policy: u8,
        uc_ac_brightness: u8,
        uc_dc_brightness: u8,
    }

    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const FILE_SHARE_READ: u32 = 0x0000_0001;
    const FILE_SHARE_WRITE: u32 = 0x0000_0002;
    const OPEN_EXISTING: u32 = 3;
    const INVALID_HANDLE_VALUE: *mut c_void = -1isize as *mut c_void;
    const IOCTL_VIDEO_QUERY_DISPLAY_BRIGHTNESS: u32 = 0x0023_0498;

    extern "system" {
        fn CreateFileW(
            file_name: *const u16,
            desired_access: u32,
            share_mode: u32,
            security_attributes: *mut c_void,
            creation_disposition: u32,
            flags_and_attributes: u32,
            template_file: *mut c_void,
        ) -> *mut c_void;
        fn DeviceIoControl(
            device: *mut c_void,
            io_control_code: u32,
            in_buffer: *const c_void,
            in_buffer_size: u32,
            out_buffer: *mut c_void,
            out_buffer_size: u32,
            bytes_returned: *mut u32,
            overlapped: *mut c_void,
        ) -> i32;
        fn CloseHandle(object: *mut c_void) -> i32;
    }

    let lcd_path: [u16; 8] = [
        b'\\' as u16,
        b'\\' as u16,
        b'.' as u16,
        b'\\' as u16,
        b'L' as u16,
        b'C' as u16,
        b'D' as u16,
        0,
    ];

    // SAFETY: `lcd_path` is a null-terminated wide string `L"\\\\.\\LCD"`.
    let mut handle = unsafe {
        CreateFileW(
            lcd_path.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            ptr::null_mut(),
            OPEN_EXISTING,
            0,
            ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        // SAFETY: fallback open with `GENERIC_READ` only.
        handle = unsafe {
            CreateFileW(
                lcd_path.as_ptr(),
                GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                ptr::null_mut(),
                OPEN_EXISTING,
                0,
                ptr::null_mut(),
            )
        };
    }
    if handle == INVALID_HANDLE_VALUE {
        return None;
    }

    let mut db = DisplayBrightness {
        uc_display_policy: 0,
        uc_ac_brightness: 0,
        uc_dc_brightness: 0,
    };
    let mut returned = 0u32;
    // SAFETY: `handle` is an open file handle to `\\.\LCD`, and `db` is a writable 3-byte
    // `DISPLAY_BRIGHTNESS` buffer.
    let ok = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_VIDEO_QUERY_DISPLAY_BRIGHTNESS,
            ptr::null(),
            0,
            &mut db as *mut DisplayBrightness as *mut c_void,
            std::mem::size_of::<DisplayBrightness>() as u32,
            &mut returned,
            ptr::null_mut(),
        )
    };
    // SAFETY: `handle` is closed exactly once after use.
    unsafe { CloseHandle(handle) };

    if ok == 0 || (returned as usize) < std::mem::size_of::<DisplayBrightness>() {
        return None;
    }
    Some(windows_display_brightness_level(
        db.uc_display_policy,
        db.uc_ac_brightness,
        db.uc_dc_brightness,
    ))
}

/// Pure helper: formats a raw brightness/max pair as a rounded percentage string.
///
/// Returns `None` when `max` is 0 (divide-by-zero guard). Split out from
/// [`detect_brightness`] so it is unit-testable without a real backlight device.
///
/// Shared by all backlight arms: Linux passes the raw `brightness`/`max_brightness`
/// pair, macOS passes the `AppleARMBacklight` triple rebased onto a zero floor, and Windows
/// passes `(level, 100)` from `IOCTL_VIDEO_QUERY_DISPLAY_BRIGHTNESS`.
#[cfg(any(target_os = "linux", target_os = "windows", test))]
pub(super) fn brightness_percent(cur: u64, max: u64) -> Option<String> {
    if max == 0 {
        return None;
    }
    let pct = (cur as f64 / max as f64 * 100.0).round() as u64;
    Some(format!("{}%", pct))
}

/// Detects the AC power adapter (name + connection state).
///
/// Linux scans `/sys/class/power_supply/*` for a `Mains`-type supply (the AC
/// adapter), reads its `online` flag, and formats via [`format_power_adapter`]. macOS reads
/// wattage via IOKit. Windows reads `ACLineStatus` and `BatteryFlag` via
/// `GetSystemPowerStatus`. Returns `None` when no AC adapter / battery subsystem is present
/// (e.g. a desktop PC).
pub(super) fn detect_power_adapter() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        use std::path::Path;
        let dir = Path::new("/sys/class/power_supply");
        if !dir.exists() {
            return None;
        }
        for entry in std::fs::read_dir(dir).ok()?.flatten() {
            let path = entry.path();
            let supply_type = std::fs::read_to_string(path.join("type"))
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            if supply_type != "Mains" {
                continue;
            }
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("AC")
                .to_string();
            let online = std::fs::read_to_string(path.join("online"))
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            return Some(format_power_adapter(&name, &online));
        }
        None
    }
    #[cfg(target_os = "macos")]
    {
        // `IOPSCopyExternalPowerAdapterDetails` returns NULL on battery, so absence *is*
        // the unplugged signal and there is no separate flag to read. It also exposes no
        // `Name`, so macOS reports the wattage the Linux arm cannot — the reverse of the
        // Linux trade, and the reason these two arms format differently.
        let watts = crate::macos_ffi::get_power_adapter_watts()?;
        Some(format_power_adapter_watts(watts))
    }
    #[cfg(target_os = "windows")]
    {
        #[repr(C)]
        struct SystemPowerStatus {
            ac_line_status: u8,
            battery_flag: u8,
            battery_life_percent: u8,
            system_status_flag: u8,
            battery_life_time: u32,
            battery_full_life_time: u32,
        }
        extern "system" {
            fn GetSystemPowerStatus(status: *mut SystemPowerStatus) -> i32;
        }
        let mut sps = SystemPowerStatus {
            ac_line_status: 255,
            battery_flag: 255,
            battery_life_percent: 255,
            system_status_flag: 0,
            battery_life_time: 0,
            battery_full_life_time: 0,
        };
        // SAFETY: `sps` is a valid, writable `SYSTEM_POWER_STATUS` struct.
        if unsafe { GetSystemPowerStatus(&mut sps) } == 0 {
            return None;
        }
        windows_power_adapter_status(sps.ac_line_status, sps.battery_flag)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        None
    }
}

/// Maps `SYSTEM_POWER_STATUS.ACLineStatus` and `BatteryFlag` to an AC adapter display string.
///
/// Desktop PCs with no system battery report `BatteryFlag & 128 != 0` (or `255` unknown) and
/// return `None`, matching Linux desktops that expose no `Mains` power supply.
#[cfg(any(target_os = "windows", test))]
pub(super) fn windows_power_adapter_status(ac_line_status: u8, battery_flag: u8) -> Option<String> {
    if battery_flag == 255 || (battery_flag & 128) != 0 {
        return None;
    }
    match ac_line_status {
        1 => Some(format_power_adapter("AC", "1")),
        0 => Some(format_power_adapter("AC", "0")),
        _ => None,
    }
}

/// Render a macOS power adapter from its wattage.
///
/// Separate from [`format_power_adapter`] because the two platforms have different facts
/// to report: Linux has a supply *name* and an `online` flag but no wattage; macOS has
/// wattage and no name, and reports nothing at all when unplugged. A non-positive wattage
/// is dropped rather than printed — `0W (connected)` describes no real adapter.
#[cfg(any(target_os = "macos", test))]
pub(super) fn format_power_adapter_watts(watts: i64) -> String {
    if watts > 0 {
        format!("{watts}W (connected)")
    } else {
        "connected".to_string()
    }
}

/// Pure helper: formats an AC adapter name + `online` flag ("0"/"1") into a display string.
///
/// Split out from [`detect_power_adapter`] so it is unit-testable without a real adapter.
#[cfg(any(target_os = "linux", target_os = "windows", test))]
pub(super) fn format_power_adapter(name: &str, online: &str) -> String {
    let state = match online.trim() {
        "1" => "connected",
        "0" => "not connected",
        _ => "unknown",
    };
    format!("{} ({})", name, state)
}

/// Detects the Trusted Platform Module's specification version (e.g. "2.0").
///
/// Linux reads `tpm_version_major` from the first `/sys/class/tpm/*` device. Windows calls
/// `Tbsi_GetDeviceInfo` in `tbs.dll`. Both format via [`format_tpm_version`].
pub(super) fn detect_tpm() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        use std::path::Path;
        let dir = Path::new("/sys/class/tpm");
        if !dir.exists() {
            return None;
        }
        let mut devices: Vec<std::path::PathBuf> = std::fs::read_dir(dir)
            .ok()?
            .flatten()
            .map(|e| e.path())
            .collect();
        // `tpm0` before `tpm1`, so a multi-TPM machine reports a stable one run to run.
        devices.sort();
        for dev in devices {
            if let Ok(major) = std::fs::read_to_string(dev.join("tpm_version_major")) {
                if let Some(v) = format_tpm_version(major.trim()) {
                    return Some(v);
                }
            }
        }
        None
    }
    #[cfg(target_os = "windows")]
    {
        #[repr(C)]
        struct TpmDeviceInfo {
            struct_version: u32,
            tpm_version: u32,
            tpm_interface_type: u32,
            tpm_imp_revision: u32,
        }
        #[link(name = "tbs")]
        extern "system" {
            fn Tbsi_GetDeviceInfo(size: u32, info: *mut TpmDeviceInfo) -> u32;
        }
        let mut info = TpmDeviceInfo {
            struct_version: 0,
            tpm_version: 0,
            tpm_interface_type: 0,
            tpm_imp_revision: 0,
        };
        // SAFETY: `info` is a valid, writable 16-byte `TPM_DEVICE_INFO` struct.
        let rc =
            unsafe { Tbsi_GetDeviceInfo(std::mem::size_of::<TpmDeviceInfo>() as u32, &mut info) };
        if rc != 0 {
            return None;
        }
        format_tpm_version(&info.tpm_version.to_string())
    }
    #[cfg(target_os = "macos")]
    {
        crate::macos_ffi::get_macos_tpm()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        None
    }
}

/// Pure helper: maps sysfs `tpm_version_major` / `TPM_DEVICE_INFO.tpmVersion` to a TPM
/// specification version string.
///
/// The kernel and TBS expose only the major number (`1` or `2`), but the published
/// specification names are "1.2" and "2.0" — not "1.0"/"2.0" — so the minor part is a
/// lookup, not arithmetic. An unrecognised or unparseable major yields `None` rather than an
/// invented version. Split out from [`detect_tpm`] so it is unit-testable without a real TPM.
#[cfg(any(target_os = "linux", target_os = "windows", test))]
pub(super) fn format_tpm_version(major: &str) -> Option<String> {
    match major.trim() {
        "1" => Some("1.2".to_string()),
        "2" => Some("2.0".to_string()),
        _ => None,
    }
}

/// Formats the macOS release string with its marketing codename and build number
/// (e.g. `"macOS Golden Gate 27.2 (26B123)"` or `"macOS Sequoia 15.4 (24E248)"`).
#[cfg(any(target_os = "macos", test))]
pub(crate) fn format_macos_os(os_version: Option<&str>, build: Option<&str>) -> Option<String> {
    let ver = os_version.map(str::trim).filter(|s| !s.is_empty())?;
    let major = ver
        .split('.')
        .next()
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);
    let codename = match major {
        27 => Some("Golden Gate"),
        26 => Some("Tahoe"),
        15 => Some("Sequoia"),
        14 => Some("Sonoma"),
        13 => Some("Ventura"),
        12 => Some("Monterey"),
        11 => Some("Big Sur"),
        _ => None,
    };
    let mut out = match codename {
        Some(name) => format!("macOS {} {}", name, ver),
        None => format!("macOS {}", ver),
    };
    if let Some(b) = build.map(str::trim).filter(|s| !s.is_empty()) {
        out.push_str(&format!(" ({})", b));
    }
    Some(out)
}

/// Direct Linux `/proc/meminfo` totals matching `sysinfo::System`'s memory and swap math.
#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct LinuxMeminfoSummary {
    pub(super) mem_total: u64,
    pub(super) mem_used: u64,
    pub(super) swap_total: u64,
    pub(super) swap_used: u64,
}

/// Parses Linux `/proc/meminfo` KiB counters into bytes matching `sysinfo 0.40.5`'s
/// `refresh_memory_specifics`, `used_memory`, and `used_swap` calculations.
#[cfg(any(target_os = "linux", test))]
pub(super) fn parse_linux_meminfo_summary(content: &str) -> Option<LinuxMeminfoSummary> {
    let mut saw_mem_total = false;
    let mut saw_mem_available = false;
    let mut mem_total = 0u64;
    let mut mem_free = 0u64;
    let mut mem_available = 0u64;
    let mut buffers = 0u64;
    let mut cached = 0u64;
    let mut shmem = 0u64;
    let mut sreclaimable = 0u64;
    let mut swap_total = 0u64;
    let mut swap_free = 0u64;

    for line in content.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        let Some(value_kib) = rest
            .split_ascii_whitespace()
            .next()
            .and_then(|s| s.parse::<u64>().ok())
        else {
            continue;
        };
        let bytes = value_kib.saturating_mul(1_024);
        match key {
            "MemTotal" => {
                saw_mem_total = true;
                mem_total = bytes;
            }
            "MemFree" => mem_free = bytes,
            "MemAvailable" => {
                saw_mem_available = true;
                mem_available = bytes;
            }
            "Buffers" => buffers = bytes,
            "Cached" => cached = bytes,
            "Shmem" => shmem = bytes,
            "SReclaimable" => sreclaimable = bytes,
            "SwapTotal" => swap_total = bytes,
            "SwapFree" => swap_free = bytes,
            _ => {}
        }
    }

    if !saw_mem_total {
        return None;
    }
    if !saw_mem_available {
        mem_available = mem_free
            .saturating_add(buffers)
            .saturating_add(cached)
            .saturating_add(sreclaimable)
            .saturating_sub(shmem);
    }
    let mem_used = mem_total.saturating_sub(mem_available.min(mem_total));
    let swap_used = swap_total.saturating_sub(swap_free);
    Some(LinuxMeminfoSummary {
        mem_total,
        mem_used,
        swap_total,
        swap_used,
    })
}

/// Reads Linux `/proc/meminfo` into a 4 KiB stack buffer until EOF (spilling to a heap buffer
/// only if the file reaches 4 KiB) so short `seq_file` reads never truncate output and
/// `--short` / `Standard` avoid creating `sysinfo::System`.
#[cfg(target_os = "linux")]
pub(super) fn read_linux_meminfo_summary() -> Option<LinuxMeminfoSummary> {
    use std::io::Read;
    let mut file = std::fs::File::open("/proc/meminfo").ok()?;
    let mut buf = [0u8; 4096];
    let mut len = 0usize;
    while len < buf.len() {
        match file.read(&mut buf[len..]) {
            Ok(0) => {
                let text = std::str::from_utf8(&buf[..len]).ok()?;
                return parse_linux_meminfo_summary(text);
            }
            Ok(n) => len += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
    let mut full = Vec::with_capacity(8192);
    full.extend_from_slice(&buf[..len]);
    file.read_to_end(&mut full).ok()?;
    let text = std::str::from_utf8(&full).ok()?;
    parse_linux_meminfo_summary(text)
}

/// Reads `(release, nodename)` from a single Linux `uname(2)` syscall instead of separate
/// `System::kernel_version()` (`uname`) and `System::host_name()` (`sysconf` + `gethostname`)
/// calls.
#[cfg(target_os = "linux")]
pub(super) fn read_linux_uname() -> Option<(String, String)> {
    fn field_to_string(field: &[libc::c_char]) -> String {
        let mut buf = [0u8; 256];
        let mut len = 0usize;
        for &c in field {
            if c == 0 || len == buf.len() {
                break;
            }
            buf[len] = c as u8;
            len += 1;
        }
        String::from_utf8_lossy(&buf[..len]).into_owned()
    }

    // SAFETY: `libc::utsname` is a plain C struct of fixed char arrays valid when zeroed.
    let mut uts: libc::utsname = unsafe { std::mem::zeroed() };
    // SAFETY: `&mut uts` points to live writable storage for the duration of `uname`.
    if unsafe { libc::uname(&mut uts) } != 0 {
        return None;
    }
    Some((
        field_to_string(&uts.release),
        field_to_string(&uts.nodename),
    ))
}

/// Formats used and total memory/swap bytes as `"X.Y / Z.W GB (P%)"`.
pub(crate) fn format_memory_usage(used_bytes: u64, total_bytes: u64) -> String {
    let total_gb = total_bytes as f64 / (1024.0 * 1024.0 * 1024.0);
    let used_gb = used_bytes as f64 / (1024.0 * 1024.0 * 1024.0);
    let pct = if total_bytes > 0 {
        ((used_bytes as f64 / total_bytes as f64) * 100.0).round() as u64
    } else {
        0
    };
    format!("{:.1} / {:.1} GB ({}%)", used_gb, total_gb, pct)
}

/// Formats a logical disk mount with free space, total capacity, and used percentage
/// (e.g. `"/ (apfs): 453.9 GB free / 926.4 GB (51%)"`).
pub(crate) fn format_logical_disk(
    mount: &str,
    total_bytes: u64,
    avail_bytes: u64,
    fs: &str,
) -> String {
    let total_gb = total_bytes as f64 / (1024.0 * 1024.0 * 1024.0);
    let avail_gb = avail_bytes as f64 / (1024.0 * 1024.0 * 1024.0);
    let used_bytes = total_bytes.saturating_sub(avail_bytes);
    let used_pct = if total_bytes > 0 {
        ((used_bytes as f64 / total_bytes as f64) * 100.0).round() as u64
    } else {
        0
    };
    format!(
        "{} ({}): {:.1} GB free / {:.1} GB ({}%)",
        mount, fs, avail_gb, total_gb, used_pct
    )
}

/// Extracts the embedded `CFBundleShortVersionString` from `/sbin/launchd`'s `__TEXT,__info_plist`
/// section bytes.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn parse_embedded_launchd_version(bytes: &[u8]) -> Option<String> {
    const KEY: &[u8] = b"<key>CFBundleShortVersionString</key>";
    let pos = bytes.windows(KEY.len()).position(|w| w == KEY)?;
    let window_end = (pos + 256).min(bytes.len());
    let snippet = String::from_utf8_lossy(&bytes[pos..window_end]);
    parse_plist_string(&snippet, "CFBundleShortVersionString")
}

/// Classifies a Mac's chassis type from `IODeviceTree` properties (`product-name`,
/// `product-description`, `model`, and `builtin-battery`).
#[cfg(any(target_os = "macos", test))]
pub(crate) fn classify_macos_chassis(
    product_name: Option<&str>,
    product_description: Option<&str>,
    model: Option<&str>,
    has_builtin_battery: bool,
) -> Option<String> {
    for candidate in [product_name, product_description, model]
        .into_iter()
        .flatten()
    {
        let lower = candidate.to_ascii_lowercase();
        if lower.contains("macbook") {
            return Some("Laptop".to_string());
        }
        if lower.contains("mac mini") || lower.contains("macmini") || lower.contains("mac studio") {
            return Some("Mini PC".to_string());
        }
        if lower.contains("imac") {
            return Some("All-in-One".to_string());
        }
        if lower.contains("mac pro") || lower.contains("macpro") {
            return Some("Desktop".to_string());
        }
    }
    if has_builtin_battery {
        return Some("Laptop".to_string());
    }
    None
}

/// Parses the first line of an editor's `--version` output into `"<editor> <version>"`.
pub(crate) fn parse_editor_version_output(editor_name: &str, stdout: &str) -> Option<String> {
    let first_line = stdout.lines().map(str::trim).find(|l| !l.is_empty())?;
    for token in first_line.split_whitespace() {
        let cleaned = token
            .trim_start_matches('v')
            .trim_matches(|c: char| matches!(c, ',' | ';' | '(' | ')' | '[' | ']'));
        if cleaned.chars().next().is_some_and(|c| c.is_ascii_digit()) && cleaned.contains('.') {
            return Some(format!("{} {}", editor_name, cleaned));
        }
    }
    None
}

/// Resolves `$VISUAL` / `$EDITOR` into an editor name and version (e.g. `"/opt/homebrew/bin/hx"`
/// → `"hx 25.07.1"`).
pub(super) fn resolve_editor(raw: &str) -> Option<String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    let bin_token = raw.split_whitespace().next()?;
    let basename = std::path::Path::new(bin_token)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(bin_token);
    let stem = basename.strip_suffix(".exe").unwrap_or(basename);
    if matches!(
        stem.to_ascii_lowercase().as_str(),
        "hx" | "helix" | "nvim" | "vim" | "nano" | "emacs" | "micro" | "kak" | "code" | "zed"
    ) {
        if let Ok(output) = std::process::Command::new(bin_token)
            .arg("--version")
            .output()
        {
            if output.status.success() {
                let text = String::from_utf8_lossy(&output.stdout);
                if let Some(versioned) = parse_editor_version_output(stem, &text) {
                    return Some(versioned);
                }
            }
        }
    }
    Some(stem.to_string())
}
